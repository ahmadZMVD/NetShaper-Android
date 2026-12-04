package engine

import (
	"context"
	"errors"
	"fmt"
	"math"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// ErrBootAbortedForHandover is returned by BootAndQualify when a network handover or
// offline pause cancels an in-flight dial/handshake/probe so superviseWorker resets cleanly.
var ErrBootAbortedForHandover = errors.New("boot aborted for network handover or offline pause")

type TunnelState string

const (
	TunnelStarting TunnelState = "STARTING"
	TunnelHealthy  TunnelState = "HEALTHY"
	TunnelDegraded TunnelState = "DEGRADED"
	TunnelDraining TunnelState = "DRAINING"
	TunnelParked   TunnelState = "PARKED" // IDLE_DEEP mobile power-saving state (distinct from DEAD/DEGRADED)
	TunnelDead     TunnelState = "DEAD"
)

type TunnelSnapshot struct {
	ID               string      `json:"id"`
	State            TunnelState `json:"state"`
	SlowLaneDegraded bool        `json:"slow_lane_degraded"`
	WANRemote        string      `json:"wan_remote"`
	PMTU576Active    bool        `json:"pmtu576_active"`
	ActiveStreams    int64       `json:"active_streams"`
	MaxStreams       int         `json:"max_streams"`
	EWMARTTMS        float64     `json:"ewma_rtt_ms"`
	EWMAJitterMS     float64     `json:"ewma_jitter_ms"`
	RelativeRho      float64     `json:"relative_rho"`
	StreamErrorRate  float64     `json:"stream_error_rate"`
	TotalRouted      uint64      `json:"total_routed"`
	DialFailures     uint64      `json:"dial_failures"`
	BootRetries      int         `json:"boot_retries"`
	Restarts         int64       `json:"restarts"`
	LastBootMS       int64       `json:"last_boot_ms"`
	Badge            string      `json:"badge,omitempty"`
}

// TunnelInstance owns one in-process multiplexed SSH WorkerSession (zero subprocesses).
type TunnelInstance struct {
	id        string
	cfg       Config
	transport WorkerTransport
	probeFn   func(ctx context.Context, sess WorkerSession, target string, timeout time.Duration) (time.Duration, error)
	microFn   func(ctx context.Context, sess WorkerSession, target string, timeout time.Duration) (time.Duration, error)
	sampleDel time.Duration
	retryDel  time.Duration

	logger  *EventLogger
	metrics *MetricsEmitter
	guard   *GitHubGuard

	maxStreams         int
	activeStreams      atomic.Int64
	totalRouted        atomic.Uint64
	dialFailures       atomic.Uint64
	restarts           atomic.Int64
	lastWANBytes       atomic.Int64
	lastDownWANBytesNS atomic.Int64
	totalWANBytes      atomic.Uint64
	healthySinceNano   atomic.Int64
	ewmaRTTBits        atomic.Uint64
	ewmaJitterBits     atomic.Uint64
	lastRTTBits        atomic.Uint64
	prevProbeRTTBits   atomic.Uint64
	lastProbeRTTBits   atomic.Uint64
	everProbed         atomic.Bool
	streamErrRateBit   atomic.Uint64
	streamErrUpdatedNS atomic.Int64
	slowLaneDegraded   atomic.Bool
	evictionTriggered  atomic.Bool
	evictDeferLogged   atomic.Bool
	softDrainLogged    atomic.Bool
	vmReached          atomic.Bool

	nowFn             func() time.Time
	underlayBlockedFn func() bool

	stateMu       sync.RWMutex
	state         TunnelState
	lastBootMS    int64
	bootRetries   int
	wanRemote     string
	pmtu576Active bool
	slowLaneSince time.Time
	onVMReached   func()

	sessMu  sync.RWMutex
	session WorkerSession

	bootCancelMu      sync.Mutex
	activeBootCancel  context.CancelFunc
	bootAbortReason   string
	managedByPool     atomic.Bool
	lastBootElapsedMS atomic.Int64

	evictCh chan string
}

func NewTunnelInstance(
	id string,
	cfg Config,
	transport WorkerTransport,
	probeFn func(context.Context, WorkerSession, string, time.Duration) (time.Duration, error),
	microFn func(context.Context, WorkerSession, string, time.Duration) (time.Duration, error),
	logger *EventLogger,
	metrics *MetricsEmitter,
	guard *GitHubGuard,
) *TunnelInstance {
	capPer := cfg.PerTunnelMaxConns
	if capPer < 1 {
		capPer = DefaultPerTunnelMaxConns
	}
	if probeFn == nil {
		probeFn = ProbeDirectSSH
	}
	if microFn == nil {
		microFn = ProbeDirectSSHMicroPayload
	}
	ti := &TunnelInstance{
		id:         id,
		cfg:        cfg,
		transport:  transport,
		probeFn:    probeFn,
		microFn:    microFn,
		sampleDel:  120 * time.Millisecond,
		retryDel:   1500 * time.Millisecond,
		logger:     logger,
		metrics:    metrics,
		guard:      guard,
		maxStreams: capPer,
		state:      TunnelStarting,
		evictCh:    make(chan string, 2),
		nowFn:      time.Now,
	}
	ti.ewmaRTTBits.Store(math.Float64bits(350.0))
	ti.ewmaJitterBits.Store(math.Float64bits(0.0))
	ti.lastRTTBits.Store(math.Float64bits(0.0))
	ti.prevProbeRTTBits.Store(math.Float64bits(0.0))
	ti.lastProbeRTTBits.Store(math.Float64bits(0.0))
	ti.streamErrRateBit.Store(math.Float64bits(0.0))
	return ti
}

func (t *TunnelInstance) now() time.Time {
	if t.nowFn != nil {
		return t.nowFn()
	}
	return time.Now()
}

func (t *TunnelInstance) ID() string { return t.id }

func (t *TunnelInstance) SetOnVMReached(fn func()) {
	t.stateMu.Lock()
	t.onVMReached = fn
	t.stateMu.Unlock()
}

func (t *TunnelInstance) HasReachedVM() bool { return t.vmReached.Load() }

func (t *TunnelInstance) State() TunnelState {
	t.stateMu.RLock()
	defer t.stateMu.RUnlock()
	return t.state
}

func (t *TunnelInstance) setState(next TunnelState) {
	t.stateMu.Lock()
	prev := t.state
	t.state = next
	if next == TunnelStarting || next == TunnelDead || next == TunnelParked {
		t.slowLaneSince = time.Time{}
	}
	t.stateMu.Unlock()
	if next == TunnelHealthy && prev != TunnelHealthy {
		t.healthySinceNano.Store(time.Now().UnixNano())
	} else if next == TunnelStarting || next == TunnelDead || next == TunnelParked {
		t.healthySinceNano.Store(0)
		t.slowLaneDegraded.Store(false)
		t.ResetEvictionState()
	}
	if prev != next && t.metrics != nil {
		t.metrics.Emit("tunnel", map[string]any{
			"tunnel_id": t.id,
			"event":     "state_change",
			"from":      string(prev),
			"to":        string(next),
		})
	}
}

func (t *TunnelInstance) Session() WorkerSession {
	t.sessMu.RLock()
	s := t.session
	t.sessMu.RUnlock()
	return s
}

func (t *TunnelInstance) setSession(s WorkerSession) {
	t.sessMu.Lock()
	old := t.session
	t.session = s
	t.sessMu.Unlock()
	if old != nil && old != s {
		_ = old.Close()
	}
}

// DialTarget opens an RFC 4254 direct-tcpip stream through this worker's active WorkerSession.
func (t *TunnelInstance) DialTarget(ctx context.Context, host string, port uint16) (net.Conn, error) {
	s := t.Session()
	if s == nil {
		return nil, errors.New("tunnel worker has no active ssh session")
	}
	return s.DialTarget(ctx, host, port)
}

func (t *TunnelInstance) IsSlowLaneDegraded() bool { return t.slowLaneDegraded.Load() }

func (t *TunnelInstance) SetSlowLaneDegraded(degraded bool) {
	prev := t.slowLaneDegraded.Swap(degraded)
	if !degraded {
		t.softDrainLogged.Store(false)
	}
	if prev != degraded && t.metrics != nil {
		t.metrics.Emit("tunnel", map[string]any{
			"tunnel_id":          t.id,
			"event":              "slow_lane_flag_change",
			"slow_lane_degraded": degraded,
		})
	}
}

func (t *TunnelInstance) IsEvictionTriggered() bool { return t.evictionTriggered.Load() }
func (t *TunnelInstance) MarkEvictionTriggered() bool {
	return t.evictionTriggered.CompareAndSwap(false, true)
}
func (t *TunnelInstance) MarkEvictDeferLogged() bool {
	return t.evictDeferLogged.CompareAndSwap(false, true)
}
func (t *TunnelInstance) MarkSoftDrainLogged() bool {
	return t.softDrainLogged.CompareAndSwap(false, true)
}
func (t *TunnelInstance) ResetSoftDrainLogged() {
	t.softDrainLogged.Store(false)
}
func (t *TunnelInstance) ResetEvictionState() {
	t.evictionTriggered.Store(false)
	t.evictDeferLogged.Store(false)
	t.softDrainLogged.Store(false)
}

func (t *TunnelInstance) setActiveBootCancel(cancel context.CancelFunc) {
	t.bootCancelMu.Lock()
	t.activeBootCancel = cancel
	t.bootAbortReason = ""
	t.bootCancelMu.Unlock()
}

func (t *TunnelInstance) clearActiveBootCancel() string {
	t.bootCancelMu.Lock()
	reason := t.bootAbortReason
	t.activeBootCancel = nil
	t.bootAbortReason = ""
	t.bootCancelMu.Unlock()
	return reason
}

func (t *TunnelInstance) currentBootAbortReason() string {
	t.bootCancelMu.Lock()
	reason := t.bootAbortReason
	t.bootCancelMu.Unlock()
	return reason
}

func (t *TunnelInstance) LastBootElapsedMS() int64 {
	return t.lastBootElapsedMS.Load()
}

func (t *TunnelInstance) TriggerEviction(reason string) bool {
	var bootCancel context.CancelFunc
	if reason == "network_handover" || reason == "paused_offline" {
		t.bootCancelMu.Lock()
		if t.activeBootCancel != nil {
			if t.bootAbortReason == "" {
				t.bootAbortReason = reason
			}
			bootCancel = t.activeBootCancel
		}
		t.bootCancelMu.Unlock()
	}
	if bootCancel != nil {
		bootCancel()
	}
	select {
	case t.evictCh <- reason:
		return true
	default:
		return bootCancel != nil
	}
}

func (t *TunnelInstance) drainEvictSignal() {
	for {
		select {
		case <-t.evictCh:
		default:
			return
		}
	}
}

func (t *TunnelInstance) PMTU576Active() bool {
	t.stateMu.RLock()
	defer t.stateMu.RUnlock()
	return t.pmtu576Active
}

const (
	streamErrDecayTauSec = 30.0
	streamErrDecayFloor  = 0.001
)

func (t *TunnelInstance) EWMARTTMS() float64    { return math.Float64frombits(t.ewmaRTTBits.Load()) }
func (t *TunnelInstance) EWMAJitterMS() float64 { return math.Float64frombits(t.ewmaJitterBits.Load()) }

func (t *TunnelInstance) decayedStreamErrRate(raw float64, nowNS int64) float64 {
	if raw <= 0 {
		return 0.0
	}
	updatedNS := t.streamErrUpdatedNS.Load()
	if updatedNS <= 0 || nowNS <= updatedNS {
		if raw < streamErrDecayFloor {
			return 0.0
		}
		return raw
	}
	elapsedSec := float64(nowNS-updatedNS) / float64(time.Second)
	decayed := raw * math.Exp(-elapsedSec/streamErrDecayTauSec)
	if decayed < streamErrDecayFloor {
		return 0.0
	}
	return decayed
}

// StreamErrorRate returns the continuously time-decayed EWMA stream error rate (tau = 30s).
func (t *TunnelInstance) StreamErrorRate() float64 {
	raw := math.Float64frombits(t.streamErrRateBit.Load())
	return t.decayedStreamErrRate(raw, t.now().UnixNano())
}

func (t *TunnelInstance) Rho(baselineMS float64) float64 {
	return ComputeRelativeOverhead(t.EWMARTTMS(), baselineMS)
}

// IsRecoveringFromSpike returns true when the last two probe RTT samples show the spike is
// isolated (prev < strictCeilingMS) or trending downward (last <= prev) (GOLD-BUG-03 / AND-BUG-08).
func (t *TunnelInstance) IsRecoveringFromSpike(strictCeilingMS float64) bool {
	if strictCeilingMS <= 0 {
		strictCeilingMS = float64(DefaultDegradedRTTThreshold.Milliseconds())
	}
	prev := math.Float64frombits(t.prevProbeRTTBits.Load())
	last := math.Float64frombits(t.lastProbeRTTBits.Load())
	return last > 0 && prev > 0 && (last <= prev || prev < strictCeilingMS)
}

func (t *TunnelInstance) RecordRTT(d time.Duration) {
	ms := float64(d.Microseconds()) / 1000.0
	if ms <= 0 {
		ms = 1.0
	}
	prevProbe := t.lastProbeRTTBits.Swap(math.Float64bits(ms))
	t.prevProbeRTTBits.Store(prevProbe)
	t.everProbed.Store(true)
	prevSample := math.Float64frombits(t.lastRTTBits.Swap(math.Float64bits(ms)))
	if prevSample > 0 {
		delta := math.Abs(ms - prevSample)
		for {
			oldJBits := t.ewmaJitterBits.Load()
			oldJ := math.Float64frombits(oldJBits)
			nextJ := 0.75*oldJ + 0.25*delta
			if t.ewmaJitterBits.CompareAndSwap(oldJBits, math.Float64bits(nextJ)) {
				break
			}
		}
	}
	for {
		oldBits := t.ewmaRTTBits.Load()
		oldVal := math.Float64frombits(oldBits)
		nextVal := 0.75*oldVal + 0.25*ms
		if oldVal <= 0 {
			nextVal = ms
		}
		if t.ewmaRTTBits.CompareAndSwap(oldBits, math.Float64bits(nextVal)) {
			break
		}
	}
}

func (t *TunnelInstance) SetEWMARTT(d time.Duration) {
	ms := float64(d.Microseconds()) / 1000.0
	if ms <= 0 {
		ms = 1.0
	}
	t.ewmaRTTBits.Store(math.Float64bits(ms))
	t.lastRTTBits.Store(math.Float64bits(ms))
	t.prevProbeRTTBits.Store(math.Float64bits(ms))
	t.lastProbeRTTBits.Store(math.Float64bits(ms))
	t.everProbed.Store(true)
}

func (t *TunnelInstance) RecordStreamSuccess() {
	nowNS := t.now().UnixNano()
	for {
		oldBits := t.streamErrRateBit.Load()
		oldVal := math.Float64frombits(oldBits)
		decayed := t.decayedStreamErrRate(oldVal, nowNS)
		nextVal := 0.85 * decayed
		if nextVal < streamErrDecayFloor {
			nextVal = 0.0
		}
		if t.streamErrRateBit.CompareAndSwap(oldBits, math.Float64bits(nextVal)) {
			t.streamErrUpdatedNS.Store(nowNS)
			break
		}
	}
}

func (t *TunnelInstance) RecordStreamError() {
	nowNS := t.now().UnixNano()
	for {
		oldBits := t.streamErrRateBit.Load()
		oldVal := math.Float64frombits(oldBits)
		decayed := t.decayedStreamErrRate(oldVal, nowNS)
		nextVal := 0.85*decayed + 0.15
		if nextVal > 1.0 {
			nextVal = 1.0
		}
		if t.streamErrRateBit.CompareAndSwap(oldBits, math.Float64bits(nextVal)) {
			t.streamErrUpdatedNS.Store(nowNS)
			break
		}
	}
}

func (t *TunnelInstance) ActiveConns() int64 {
	return t.activeStreams.Load()
}

func (t *TunnelInstance) TotalWANBytes() uint64 {
	return t.totalWANBytes.Load()
}

func (t *TunnelInstance) RecordWANBytes(n uint64) {
	if n > 0 {
		t.totalWANBytes.Add(n)
		t.lastWANBytes.Store(time.Now().UnixNano())
	}
}

func (t *TunnelInstance) LastWANBytesAt() time.Time {
	ns := t.lastWANBytes.Load()
	if ns == 0 {
		return time.Time{}
	}
	return time.Unix(0, ns)
}

// NotifyDownstreamWANBytes records verified downstream bytes arriving from the remote peer (wait-free).
// Local client uploads must NOT call this so uploads can never veto zombie circuit-breaker detection (AND-BUG-13).
func (t *TunnelInstance) NotifyDownstreamWANBytes(n int64) {
	if n > 0 {
		t.lastDownWANBytesNS.Store(t.now().UnixNano())
	}
}

func (t *TunnelInstance) LastDownstreamWANBytesAt() time.Time {
	ns := t.lastDownWANBytesNS.Load()
	if ns == 0 {
		return time.Time{}
	}
	return time.Unix(0, ns)
}

// IsActivelyFlowing returns true (100% lock-free) when this tunnel carries live streams with
// acceptable error rate and recent bidirectional WAN byte flow (or fresh healthy grace window).
func (t *TunnelInstance) IsActivelyFlowing(now time.Time, livenessWindow time.Duration, maxErrRate float64) bool {
	if t.ActiveConns() <= 0 {
		return false
	}
	if maxErrRate <= 0 {
		maxErrRate = DefaultActiveStreamMaxErrRate
	}
	if t.StreamErrorRate() >= maxErrRate {
		return false
	}
	if livenessWindow <= 0 {
		livenessWindow = DefaultActiveStreamLivenessWindow
	}
	last := t.LastWANBytesAt()
	if !last.IsZero() {
		d := now.Sub(last)
		if d >= -time.Minute && d <= livenessWindow {
			return true
		}
	}
	if hs := t.healthySinceNano.Load(); hs > 0 {
		d := now.Sub(time.Unix(0, hs))
		if d >= -time.Minute && d <= livenessWindow {
			return true
		}
	}
	return false
}

// IsStreamBlackholed returns true (100% lock-free) ONLY when active streams experience genuine
// transport/channel errors (StreamErrorRate >= blackholeErrRate). Pure idle-time silence
// (e.g. idle HTTP/2, SSE keepalive pause) is NEVER a standalone blackhole trigger (AND-BUG-04 / L163).
func (t *TunnelInstance) IsStreamBlackholed(_ time.Time, _ time.Duration, blackholeErrRate float64) bool {
	if t.ActiveConns() <= 0 {
		return false
	}
	if blackholeErrRate <= 0 {
		blackholeErrRate = DefaultBlackholeErrRate
	}
	return t.StreamErrorRate() >= blackholeErrRate
}

func (t *TunnelInstance) TryAcquireSlotWithCap(capLimit int) bool {
	if capLimit < 1 {
		return false
	}
	for {
		cur := t.activeStreams.Load()
		if cur >= int64(capLimit) {
			return false
		}
		if t.activeStreams.CompareAndSwap(cur, cur+1) {
			t.totalRouted.Add(1)
			return true
		}
	}
}

func (t *TunnelInstance) ReleaseSlot() {
	for {
		cur := t.activeStreams.Load()
		if cur <= 0 {
			return
		}
		if t.activeStreams.CompareAndSwap(cur, cur-1) {
			return
		}
	}
}

// QualityScore computes the Stage-2 multi-metric composite health score (lower is healthier).
func (t *TunnelInstance) QualityScore(baselineMS float64) float64 {
	denom := baselineMS
	if denom < 50.0 {
		denom = 50.0
	}
	rtt := t.EWMARTTMS()
	if rtt <= 0 {
		rtt = denom
	}
	rho := rtt / denom
	jitterNorm := t.EWMAJitterMS() / denom
	errRate := t.StreamErrorRate()
	perCap := t.cfg.PerTunnelMaxConns
	if perCap <= 0 {
		perCap = DefaultPerTunnelMaxConns
	}
	loadRatio := float64(t.ActiveConns()) / float64(perCap)
	score := rho + 0.35*jitterNorm + 8.0*errRate + 0.15*loadRatio
	if t.IsSlowLaneDegraded() || t.State() == TunnelDegraded {
		score += 4.0
	}
	return score
}

func (t *TunnelInstance) RoutingScore() float64 {
	active := float64(t.activeStreams.Load())
	if active < 0 {
		active = 0
	}
	rtt := t.EWMARTTMS()
	if rtt < 1.0 {
		rtt = 1.0
	}
	penalty := 1.0 + 8.0*t.StreamErrorRate() + 0.35*(t.EWMAJitterMS()/200.0)
	if t.State() == TunnelDegraded || t.IsSlowLaneDegraded() {
		penalty *= 4.0
	}
	return (active + 1.0) * (rtt + 50.0) * penalty
}

// ResolveTunnelBadge returns the canonical human-facing badge for a tunnel worker
// ("STARTING", "OFFLINE", "SLOW", "ACTIVE", "BACKUP", "STANDBY", or "SHARED").
func ResolveTunnelBadge(routingProfile, routingMode string, healthyWorkers int, activeID string, w TunnelSnapshot) string {
	switch w.State {
	case TunnelStarting:
		return "STARTING"
	case TunnelDead, TunnelDraining, TunnelParked:
		return "OFFLINE"
	case TunnelDegraded:
		return "SLOW"
	}
	if w.SlowLaneDegraded {
		return "SLOW"
	}
	profile := strings.ToLower(strings.TrimSpace(routingProfile))
	if profile == "sticky" {
		if activeID != "" {
			if w.ID == activeID {
				return "ACTIVE"
			}
			if w.ActiveStreams > 0 {
				return "BACKUP"
			}
			return "STANDBY"
		}
		if healthyWorkers <= 1 {
			return "ACTIVE"
		}
		if w.ActiveStreams > 0 {
			return "BACKUP"
		}
		return "STANDBY"
	}
	if routingMode == "balanced" && healthyWorkers >= 2 {
		return "SHARED"
	}
	if activeID != "" && w.ID == activeID {
		return "ACTIVE"
	}
	if healthyWorkers <= 1 {
		return "ACTIVE"
	}
	return "STANDBY"
}

func (t *TunnelInstance) SnapshotWithBaseline(baselineMS float64) TunnelSnapshot {
	t.stateMu.RLock()
	st := t.state
	lb := t.lastBootMS
	br := t.bootRetries
	wan := t.wanRemote
	pmtu576 := t.pmtu576Active
	t.stateMu.RUnlock()

	exportedRTT := 0.0
	exportedRho := 0.0
	if t.everProbed.Load() && st != TunnelStarting && st != TunnelDead && st != TunnelDraining && st != TunnelParked {
		exportedRTT = round2(t.EWMARTTMS())
		exportedRho = round2(t.Rho(baselineMS))
	}

	return TunnelSnapshot{
		ID:               t.id,
		State:            st,
		SlowLaneDegraded: t.slowLaneDegraded.Load(),
		WANRemote:        wan,
		PMTU576Active:    pmtu576,
		ActiveStreams:    t.activeStreams.Load(),
		MaxStreams:       t.maxStreams,
		EWMARTTMS:        exportedRTT,
		EWMAJitterMS:     round2(t.EWMAJitterMS()),
		RelativeRho:      exportedRho,
		StreamErrorRate:  round2(t.StreamErrorRate()),
		TotalRouted:      t.totalRouted.Load(),
		DialFailures:     t.dialFailures.Load(),
		BootRetries:      br,
		Restarts:         t.restarts.Load(),
		LastBootMS:       lb,
	}
}

// BootAndQualify connects an in-process WorkerSession and executes the Two-Stage 5-Tuple Boot Quality Gate.
func (t *TunnelInstance) BootAndQualify(
	ctx context.Context,
	peerMedianFn func(excludeID string) float64,
	underlayBaselineFn func() float64,
) (WorkerSession, BootQualityReport, error) {
	t.setState(TunnelStarting)
	t.drainEvictSignal()

	qualityRetries := 0
	for {
		if err := ctx.Err(); err != nil {
			return nil, BootQualityReport{}, err
		}
		bootStart := time.Now()
		effBootTimeout := t.cfg.BootTimeout
		if effBootTimeout >= 60*time.Second && effBootTimeout < 120*time.Second {
			effBootTimeout = 120 * time.Second
		}
		attemptCtx, cancelAttempt := context.WithCancel(ctx)
		t.setActiveBootCancel(cancelAttempt)

		bootCtx, cancelBoot := context.WithTimeout(attemptCtx, effBootTimeout)
		sess, err := t.transport.Connect(bootCtx, t.id)
		cancelBoot()
		if err != nil {
			abortReason := t.clearActiveBootCancel()
			cancelAttempt()
			if abortReason != "" && ctx.Err() == nil {
				if sess != nil {
					_ = sess.Close()
				}
				return nil, BootQualityReport{}, fmt.Errorf("%w: %s", ErrBootAbortedForHandover, abortReason)
			}
			var fatalErr *FatalBootError
			if errors.As(err, &fatalErr) {
				if t.logger != nil {
					t.logger.Log("FATAL_BOOT_ERROR", map[string]any{
						"tunnel_id": t.id,
						"code":      fatalErr.Code,
						"message":   fatalErr.Message,
					})
				}
				return nil, BootQualityReport{}, fatalErr
			}
			elapsedMS := time.Since(bootStart).Milliseconds()
			t.lastBootElapsedMS.Store(elapsedMS)
			if t.logger != nil && ctx.Err() == nil && !t.managedByPool.Load() {
				t.logger.Log("WORKER_BOOT_FAIL", map[string]any{
					"tunnel_id":  t.id,
					"elapsed_ms": elapsedMS,
					"error":      RedactSecrets(err.Error()),
				})
			}
			return nil, BootQualityReport{}, err
		}

		// Stage 1: Initial E2E direct-tcpip RTT sample(s).
		rtts := make([]time.Duration, 0, max(1, t.cfg.BootQualitySamples))
		failures := 0
		samples := t.cfg.BootQualitySamples
		if samples < 1 {
			samples = 1
		}
		for i := 0; i < samples; i++ {
			if i > 0 && t.sampleDel > 0 {
				tm := time.NewTimer(t.sampleDel)
				select {
				case <-attemptCtx.Done():
					tm.Stop()
					abortReason := t.clearActiveBootCancel()
					cancelAttempt()
					_ = sess.Close()
					if abortReason != "" && ctx.Err() == nil {
						return nil, BootQualityReport{}, fmt.Errorf("%w: %s", ErrBootAbortedForHandover, abortReason)
					}
					return nil, BootQualityReport{}, ctx.Err()
				case <-sess.Done():
					tm.Stop()
					t.clearActiveBootCancel()
					cancelAttempt()
					_ = sess.Close()
					return nil, BootQualityReport{}, errors.New("session dropped during boot qualification")
				case <-tm.C:
				}
			}
			rtt, pErr := t.probeFn(attemptCtx, sess, t.cfg.ProbeTarget, t.cfg.ProbeTimeout)
			if pErr != nil {
				if abortReason := t.currentBootAbortReason(); abortReason != "" && ctx.Err() == nil {
					t.clearActiveBootCancel()
					cancelAttempt()
					_ = sess.Close()
					return nil, BootQualityReport{}, fmt.Errorf("%w: %s", ErrBootAbortedForHandover, abortReason)
				}
				if t.logger != nil && ctx.Err() == nil {
					t.logger.Log("WORKER_PROBE_FAIL", map[string]any{
						"tunnel_id": t.id,
						"target":    t.cfg.ProbeTarget,
						"sample":    i + 1,
						"error":     RedactSecrets(pErr.Error()),
					})
				}
				failures++
				break
			}
			if i == 0 {
				t.vmReached.Store(true)
				t.stateMu.RLock()
				cb := t.onVMReached
				t.stateMu.RUnlock()
				if cb != nil {
					cb()
				}
			}
			rtts = append(rtts, rtt)
		}

		// Stage 2: Micro-payload bidirectional byte transit check.
		microOK := true
		var microRTT time.Duration
		if t.cfg.BootMicroPayloadCheck && failures == 0 && t.cfg.BootQualitySamples > 1 {
			microTimeout := t.cfg.ProbeTimeout
			if microTimeout <= 0 {
				microTimeout = DefaultProbeTimeout
			}
			var maxObsRTT time.Duration
			for _, r := range rtts {
				if r > maxObsRTT {
					maxObsRTT = r
				}
			}
			if needed := 2*maxObsRTT + 4*time.Second; needed > microTimeout {
				if needed > 25*time.Second {
					needed = 25 * time.Second
				}
				microTimeout = needed
			}
			var mpErr error
			microRTT, mpErr = t.microFn(attemptCtx, sess, t.cfg.ProbeTarget, microTimeout)
			if mpErr != nil {
				if abortReason := t.currentBootAbortReason(); abortReason != "" && ctx.Err() == nil {
					t.clearActiveBootCancel()
					cancelAttempt()
					_ = sess.Close()
					return nil, BootQualityReport{}, fmt.Errorf("%w: %s", ErrBootAbortedForHandover, abortReason)
				}
				microOK = false
				if t.logger != nil && ctx.Err() == nil {
					t.logger.Log("WORKER_PROBE_FAIL", map[string]any{
						"tunnel_id": t.id,
						"target":    t.cfg.ProbeTarget,
						"sample":    "micro_payload",
						"error":     RedactSecrets(mpErr.Error()),
					})
				}
			}
		}

		bootDuration := time.Since(bootStart)
		var peerMedian float64
		if peerMedianFn != nil {
			peerMedian = peerMedianFn(t.id)
		}
		var underlayRaw float64
		if underlayBaselineFn != nil {
			underlayRaw = underlayBaselineFn()
		}
		qRep := EvaluateFastLaneGateNormalized(t.cfg, bootDuration, rtts, failures, peerMedian, underlayRaw, microOK, microRTT)
		wan := sess.WANRemote()
		pmtu576 := sess.PMTU576Active() || (t.cfg.PMTU576SafeMode && IsPMTU576RelayIP(wan))

		canRetry := true
		deferReason := ""
		if !qRep.Accepted && t.guard != nil {
			if ok, why := t.guard.CanAllowNonConsuming(); !ok && why != "min_call_spacing" {
				canRetry = false
				deferReason = why
			}
		}

		// Generalized Stage-2 Slow-Network Admission: never reject/lock out a working sole tunnel
		// (0 failures + micro-payload verified + usable <= 6000ms RTT) on bufferbloated 500 KB/s or 500 kbps links,
		// and extend congested-underlay Attempt-1 admission to Worker #2 when underlay >= ceiling or blocked (AND-BUG-12).
		soleMaxRTTMS := t.cfg.SoleWorkingMaxRTT.Milliseconds()
		if soleMaxRTTMS <= 0 {
			soleMaxRTTMS = DefaultSoleWorkingMaxRTT.Milliseconds()
		}
		underlayCeilingMS := float64(t.cfg.SlowLaneUnderlayCeiling.Milliseconds())
		if underlayCeilingMS <= 0 {
			underlayCeilingMS = float64(DefaultSlowLaneUnderlayCeiling.Milliseconds())
		}
		underlayBlocked := t.underlayBlockedFn != nil && t.underlayBlockedFn()
		congestedUnderlay := (underlayRaw > 0 && underlayRaw >= underlayCeilingMS) || underlayBlocked

		soleWorkingTunnelAccept := !qRep.Accepted &&
			(peerMedian == 0 || congestedUnderlay) &&
			qRep.Failures == 0 &&
			qRep.MicroPayloadOK &&
			len(rtts) > 0 &&
			IsSlowLinkLatencyReason(qRep.Reason) &&
			qRep.P50MS <= soleMaxRTTMS

		shouldRetryQuality := !qRep.Accepted &&
			!soleWorkingTunnelAccept &&
			qualityRetries < t.cfg.BootQualityMaxRetries &&
			(canRetry || qRep.Failures > 0 || !qRep.MicroPayloadOK || (len(rtts) > 0 && qRep.P50MS > soleMaxRTTMS))

		if shouldRetryQuality {
			qualityRetries++
			if t.logger != nil {
				t.logger.Log("BOOT_QUALITY_REJECT", map[string]any{
					"tunnel_id":     t.id,
					"reason":        qRep.Reason,
					"p50_ms":        qRep.P50MS,
					"jitter_ms":     qRep.JitterMS,
					"relative_rho":  qRep.RelativeRho,
					"quality_retry": qualityRetries,
					"wan_remote":    wan,
				})
			}
			_ = sess.Close()
			tm := time.NewTimer(t.retryDel)
			select {
			case <-attemptCtx.Done():
				tm.Stop()
				abortReason := t.clearActiveBootCancel()
				cancelAttempt()
				if abortReason != "" && ctx.Err() == nil {
					return nil, BootQualityReport{}, fmt.Errorf("%w: %s", ErrBootAbortedForHandover, abortReason)
				}
				return nil, BootQualityReport{}, ctx.Err()
			case <-tm.C:
			}
			t.clearActiveBootCancel()
			cancelAttempt()
			continue
		}

		abortReason := t.clearActiveBootCancel()
		cancelAttempt()
		if abortReason != "" && ctx.Err() == nil {
			_ = sess.Close()
			return nil, BootQualityReport{}, fmt.Errorf("%w: %s", ErrBootAbortedForHandover, abortReason)
		}

		if qRep.Failures > 0 && len(rtts) == 0 {
			_ = sess.Close()
			t.lastBootElapsedMS.Store(bootDuration.Milliseconds())
			return nil, BootQualityReport{}, fmt.Errorf("boot qualification failed: 0/%d probes succeeded (target=%s)", samples, t.cfg.ProbeTarget)
		}
		if qRep.Failures > 0 || !qRep.MicroPayloadOK || (len(rtts) > 0 && qRep.P50MS > soleMaxRTTMS) {
			_ = sess.Close()
			t.lastBootElapsedMS.Store(bootDuration.Milliseconds())
			return nil, BootQualityReport{}, fmt.Errorf("boot qualification failed: reason=%s failures=%d micro_ok=%v p50=%dms",
				qRep.Reason, qRep.Failures, qRep.MicroPayloadOK, qRep.P50MS)
		}

		if soleWorkingTunnelAccept && t.logger != nil {
			t.logger.Log("BOOT_QUALITY_SOLE_ACCEPT", map[string]any{
				"tunnel_id":    t.id,
				"reason":       qRep.Reason,
				"p50_ms":       qRep.P50MS,
				"jitter_ms":    qRep.JitterMS,
				"relative_rho": qRep.RelativeRho,
				"wan_remote":   wan,
			})
		} else if !qRep.Accepted && t.logger != nil {
			t.logger.Log("BOOT_QUALITY_ACCEPTED_BEST_EFFORT", map[string]any{
				"tunnel_id":          t.id,
				"reason":             qRep.Reason,
				"p50_ms":             qRep.P50MS,
				"jitter_ms":          qRep.JitterMS,
				"relative_rho":       qRep.RelativeRho,
				"budget_constrained": !canRetry,
				"defer_reason":       deferReason,
			})
		}

		t.setSession(sess)
		if t.logger != nil {
			t.logger.Log("WORKER_BOOT_OK", map[string]any{
				"tunnel_id":  t.id,
				"p50_ms":     qRep.P50MS,
				"wan_remote": wan,
				"pmtu576":    pmtu576,
			})
		}
		if qRep.P50MS > 0 {
			t.SetEWMARTT(time.Duration(qRep.P50MS) * time.Millisecond)
		} else if len(rtts) > 0 {
			t.SetEWMARTT(rtts[0])
		}
		t.streamErrRateBit.Store(math.Float64bits(0.0))
		t.streamErrUpdatedNS.Store(0)
		t.ewmaJitterBits.Store(math.Float64bits(float64(qRep.JitterMS)))
		t.slowLaneDegraded.Store(false)

		t.stateMu.Lock()
		t.lastBootMS = bootDuration.Milliseconds()
		t.bootRetries = qualityRetries
		t.wanRemote = wan
		t.pmtu576Active = pmtu576
		t.slowLaneSince = time.Time{}
		t.stateMu.Unlock()
		t.setState(TunnelHealthy)

		if t.metrics != nil {
			t.metrics.Emit("tunnel", map[string]any{
				"tunnel_id":        t.id,
				"event":            "boot_ready",
				"boot_ms":          bootDuration.Milliseconds(),
				"p50_ms":           qRep.P50MS,
				"jitter_ms":        qRep.JitterMS,
				"relative_rho":     qRep.RelativeRho,
				"micro_payload_ok": qRep.MicroPayloadOK,
				"wan_remote":       wan,
				"pmtu576_active":   pmtu576,
			})
		}
		return sess, qRep, nil
	}
}

// DrainAndClose gracefully drains active streams up to drainTimeout and closes the in-process SSH session.
func (t *TunnelInstance) DrainAndClose(drainTimeout time.Duration, finalState TunnelState) {
	t.setState(TunnelDraining)
	if drainTimeout > 0 {
		deadline := time.Now().Add(drainTimeout)
		for t.activeStreams.Load() > 0 && time.Now().Before(deadline) {
			time.Sleep(15 * time.Millisecond)
		}
	}
	t.setSession(nil)
	t.setState(finalState)
}
