package engine

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

type ControllerState string

const (
	CtrlStopped       ControllerState = "STOPPED"
	CtrlStarting      ControllerState = "STARTING"
	CtrlRunning       ControllerState = "RUNNING"
	CtrlDegraded      ControllerState = "DEGRADED"
	CtrlPausedOffline ControllerState = "PAUSED_OFFLINE"
	CtrlStopping      ControllerState = "STOPPING"
)

var codespaceNameRe = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9._-]{1,127}$`)

func ValidateCodespaceName(name string) error {
	trimmed := strings.TrimSpace(name)
	if trimmed == "" {
		return errors.New("codespace name cannot be empty")
	}
	if trimmed != name {
		return errors.New("codespace name must not have leading or trailing whitespace")
	}
	if strings.HasPrefix(trimmed, "-") {
		return errors.New("codespace name must not start with '-'")
	}
	if !codespaceNameRe.MatchString(trimmed) {
		return errors.New("codespace name must be 2..128 alphanumeric/._- characters")
	}
	return nil
}

// MobileSnapshot is the immutable JSON contract returned wait-free by mobilecore.GetSnapshotJSON().
type MobileSnapshot struct {
	CoreVersion         string           `json:"core_version"`
	State               ControllerState  `json:"state"`
	SupervisorState     SupervisorState  `json:"supervisor_state"`
	PowerState          PowerState       `json:"power_state"`
	CodespaceName       string           `json:"codespace_name"`
	LocalHost           string           `json:"local_host"`
	LocalPort           int              `json:"local_port"`
	LocalAddr           string           `json:"local_addr"`
	V2RayNGURI          string           `json:"v2rayng_uri"`
	NetworkType         string           `json:"network_type"`
	IsMetered           bool             `json:"is_metered"`
	AppInForeground     bool             `json:"app_in_foreground"`
	PoolSize            int              `json:"pool_size"`
	HealthyWorkers      int              `json:"healthy_workers"`
	DegradedWorkers     int              `json:"degraded_workers"`
	ParkedWorkers       int              `json:"parked_workers"`
	RoutingProfile      string           `json:"routing_profile"`
	RoutingMode         string           `json:"routing_mode"`
	PrimaryTunnelID     string           `json:"primary_tunnel_id"`
	StickyAnchorID      string           `json:"sticky_anchor_id,omitempty"`
	LatencyP50MS        float64          `json:"latency_p50_ms"`
	UnderlayMS          float64          `json:"underlay_ms"`
	UnderlayBlocked     bool             `json:"underlay_blocked"`
	ActiveConns         int64            `json:"active_conns"`
	PeakConns           int64            `json:"peak_conns"`
	MaxActiveConns      int              `json:"max_active_conns"`
	QueuedConns         int64            `json:"queued_conns"`
	SemaphoreRejects    uint64           `json:"semaphore_rejects"`
	BytesUp             uint64           `json:"bytes_up"`
	BytesDown           uint64           `json:"bytes_down"`
	UptimeSec           int64            `json:"uptime_sec"`
	GuardCalls5Min      int              `json:"guard_calls_5m"`
	GuardMax5Min        int              `json:"guard_max_5m"`
	GuardCallsHour      int              `json:"guard_calls_hour"`
	GuardMaxHour        int              `json:"guard_max_hour"`
	GuardCooldownMS     int64            `json:"guard_cooldown_ms"`
	GuardBudgetWaitMS   int64            `json:"guard_budget_wait_ms"`
	GuardThrottleWaitMS int64            `json:"guard_throttle_wait_ms"`
	GuardThrottleReason        string           `json:"guard_throttle_reason,omitempty"`
	GuardRateLimits            int64            `json:"guard_rate_limits"`
	Workers                    []TunnelSnapshot `json:"workers"`
	LastError                  string           `json:"last_error,omitempty"`
	AutoDisconnectActive       bool             `json:"auto_disconnect_active"`
	AutoDisconnectStopServer   bool             `json:"auto_disconnect_stop_server"`
	AutoDisconnectEndsAtUnix   int64            `json:"auto_disconnect_ends_at_unix"`
	AutoDisconnectRemainingSec int64            `json:"auto_disconnect_remaining_sec"`
}

// BuildV2RayNGProfileURI formats a standard no-auth SOCKS5 profile URI compatible with v2rayNG SocksFmt.
func BuildV2RayNGProfileURI(host string, port uint16) string {
	host = strings.TrimSpace(host)
	if host == "" {
		host = DefaultLocalHost
	}
	if port == 0 {
		port = DefaultLocalPort
	}
	return fmt.Sprintf("socks://%s#NetShaper", net.JoinHostPort(host, strconv.Itoa(int(port))))
}

type ControllerCallbacks struct {
	OnStateChange func(state, detail string)
	OnLogLine     func(seq int64, level, text string)
	OnError       func(code, message string)
}

type ControllerOverrides struct {
	TransportFactory func(cfg Config, creds *CredentialManager, resolver *AntiPoisonResolver, hb *HeartbeatCoordinator, logger *EventLogger) WorkerTransport
	StopCodespace    func(ctx context.Context, cfg Config) error
	PoolHooks        PoolHooks
	Resolver         *AntiPoisonResolver
	APIClient        *GitHubAPIClient
	Guard            *GitHubGuard
	Logs                *TerminalRingBuffer
	SnapshotInterval    time.Duration
	AutoDiscDurOverride func(minutes int64) time.Duration
}

// SessionController owns the serialized mobile engine lifecycle, wait-free atomic snapshots,
// trailing-edge network handover debouncing (1500ms), and foreground/background telemetry throttling.
type SessionController struct {
	cfg       Config
	callbacks ControllerCallbacks
	overrides ControllerOverrides
	guard     *GitHubGuard
	resolver  *AntiPoisonResolver
	apiClient *GitHubAPIClient
	logs      *TerminalRingBuffer

	mu              sync.RWMutex
	ctrlState       ControllerState
	lastErr         string
	sessionAt       time.Time
	networkType     string
	isMetered       bool
	appInForeground atomic.Bool
	stopOnExit      atomic.Bool
	inDoze          atomic.Bool

	runMu           sync.Mutex
	activeSupRef    *Supervisor
	activeRunCancel context.CancelFunc
	activeHB        *HeartbeatCoordinator

	// Trailing-edge network handover debouncer & auto-disconnect timer.
	netMu                       sync.Mutex
	netDebounceTimer            *time.Timer
	autoDiscTimer               *time.Timer
	netPendingType              string
	netPendingMeter             bool
	netLastApplied              string
	netHasApplied               bool
	netSawOfflineDuringDebounce bool
	netSameTypeRefreshPending   bool

	autoDiscActive         atomic.Bool
	autoDiscStopServer     atomic.Bool
	autoDiscDeadlineBootNS atomic.Int64
	autoDiscGen            atomic.Int64
	autoDiscTriggered      atomic.Bool
	stopOutcomePtr         atomic.Pointer[string]

	// Internal test hooks (unexported).
	bootNowFn           func() int64
	wallNowFn           func() time.Time
	autoDiscDurOverride func(minutes int64) time.Duration

	activeSup   atomic.Pointer[Supervisor]
	latestSnap  atomic.Pointer[MobileSnapshot]
	shuttingDwn atomic.Bool
	runDoneCh   chan struct{}

	stopCtx    context.Context
	stopCancel context.CancelFunc
	wg         sync.WaitGroup
	startOnce  sync.Once
	stopOnce   sync.Once
}

func NewSessionController(cfg Config, cb ControllerCallbacks, overrides ControllerOverrides) *SessionController {
	resolver := overrides.Resolver
	if resolver == nil {
		resolver = NewAntiPoisonResolver(nil, nil)
	}
	guard := overrides.Guard
	if guard == nil {
		guard = NewGitHubGuard(cfg, nil, nil)
	}
	apiClient := overrides.APIClient
	if apiClient == nil {
		apiClient = NewGitHubAPIClient(cfg.GitHubAPIBaseURL, cfg.GitHubOAuthBaseURL, resolver, guard)
	}
	logs := overrides.Logs
	if logs == nil {
		logs = NewTerminalRingBuffer()
	}
	if overrides.SnapshotInterval <= 0 {
		overrides.SnapshotInterval = 1 * time.Second
	}
	stopCtx, stopCancel := context.WithCancel(context.Background())
	c := &SessionController{
		cfg:         cfg,
		callbacks:   cb,
		overrides:   overrides,
		guard:       guard,
		resolver:    resolver,
		apiClient:   apiClient,
		logs:        logs,
		ctrlState:   CtrlStopped,
		networkType: "unknown",
		runDoneCh:   make(chan struct{}),
		stopCtx:             stopCtx,
		stopCancel:          stopCancel,
		autoDiscDurOverride: overrides.AutoDiscDurOverride,
	}
	c.appInForeground.Store(true)
	c.stopOnExit.Store(cfg.StopOnExit)
	c.logs.SetListener(func(ln TerminalLine) {
		if c.appInForeground.Load() && c.callbacks.OnLogLine != nil {
			c.callbacks.OnLogLine(ln.Seq, ln.Level, ln.Text)
		}
	})
	c.publishSnapshotNow()
	return c
}

func (c *SessionController) Guard() *GitHubGuard       { return c.guard }
func (c *SessionController) Logs() *TerminalRingBuffer { return c.logs }

func (c *SessionController) bootNowNS() int64 {
	if c != nil && c.bootNowFn != nil {
		return c.bootNowFn()
	}
	return bootTimeNowNS()
}

func (c *SessionController) wallNow() time.Time {
	if c != nil && c.wallNowFn != nil {
		return c.wallNowFn()
	}
	return time.Now()
}

func (c *SessionController) StopOutcome() string {
	if c == nil {
		return ""
	}
	if p := c.stopOutcomePtr.Load(); p != nil {
		return *p
	}
	return ""
}

func (c *SessionController) setStopOutcome(outcome string) {
	if c == nil || outcome == "" {
		return
	}
	cp := outcome
	c.stopOutcomePtr.Store(&cp)
}

func (c *SessionController) populateAutoDisconnectSnapshot(snap *MobileSnapshot) {
	if c == nil || snap == nil {
		return
	}
	if !c.autoDiscActive.Load() {
		snap.AutoDisconnectActive = false
		snap.AutoDisconnectStopServer = false
		snap.AutoDisconnectEndsAtUnix = 0
		snap.AutoDisconnectRemainingSec = 0
		return
	}
	deadline := c.autoDiscDeadlineBootNS.Load()
	remNS := deadline - c.bootNowNS()
	var remSec int64
	if remNS > 0 {
		remSec = (remNS + int64(time.Second) - 1) / int64(time.Second)
	}
	snap.AutoDisconnectActive = true
	snap.AutoDisconnectStopServer = c.autoDiscStopServer.Load()
	snap.AutoDisconnectRemainingSec = remSec
	snap.AutoDisconnectEndsAtUnix = c.wallNow().Unix() + remSec
}

func (c *SessionController) SetAutoDisconnect(minutes int64, stopServer bool) error {
	if c == nil {
		return errors.New("session controller is nil")
	}
	if minutes < 1 || minutes > 720 {
		return fmt.Errorf("auto-disconnect minutes must be in 1..720, got %d", minutes)
	}
	c.mu.RLock()
	st := c.ctrlState
	c.mu.RUnlock()
	if c.shuttingDwn.Load() || st == CtrlStopped || st == CtrlStopping {
		return errors.New("cannot set auto-disconnect timer while tunnel is stopped")
	}
	dur := time.Duration(minutes) * time.Minute
	if c.autoDiscDurOverride != nil {
		dur = c.autoDiscDurOverride(minutes)
	}
	deadlineBoot := c.bootNowNS() + dur.Nanoseconds()

	c.netMu.Lock()
	if c.shuttingDwn.Load() {
		c.netMu.Unlock()
		return errors.New("cannot set auto-disconnect timer while tunnel is stopped")
	}
	if c.autoDiscTimer != nil {
		c.autoDiscTimer.Stop()
	}
	gen := c.autoDiscGen.Add(1)
	c.autoDiscStopServer.Store(stopServer)
	c.autoDiscDeadlineBootNS.Store(deadlineBoot)
	c.autoDiscActive.Store(true)
	c.autoDiscTimer = time.AfterFunc(dur, func() {
		c.onAutoDisconnectTimerFired(gen)
	})
	c.netMu.Unlock()

	c.logs.Append(LogInfo, fmt.Sprintf("[Timer] Auto-disconnect armed (%dm, stop_server=%v)", minutes, stopServer))
	c.publishSnapshotNow()
	return nil
}

func (c *SessionController) CancelAutoDisconnect() {
	if c == nil {
		return
	}
	c.netMu.Lock()
	c.autoDiscGen.Add(1)
	if c.autoDiscTimer != nil {
		c.autoDiscTimer.Stop()
		c.autoDiscTimer = nil
	}
	wasActive := c.autoDiscActive.Swap(false)
	c.autoDiscStopServer.Store(false)
	c.autoDiscDeadlineBootNS.Store(0)
	c.netMu.Unlock()
	if wasActive {
		c.logs.Append(LogInfo, "[Timer] Auto-disconnect cancelled")
	}
	c.publishSnapshotNow()
}

func (c *SessionController) checkAutoDisconnectExpired() bool {
	if c == nil || !c.autoDiscActive.Load() || c.shuttingDwn.Load() {
		return false
	}
	deadline := c.autoDiscDeadlineBootNS.Load()
	gen := c.autoDiscGen.Load()
	if deadline > 0 && c.bootNowNS() >= deadline {
		c.onAutoDisconnectTimerFired(gen)
		return true
	}
	return false
}

func (c *SessionController) onAutoDisconnectTimerFired(gen int64) {
	if gen != c.autoDiscGen.Load() || c.shuttingDwn.Load() {
		return
	}
	if !c.autoDiscActive.CompareAndSwap(true, false) {
		return
	}
	stopServer := c.autoDiscStopServer.Load()
	c.autoDiscDeadlineBootNS.Store(0)
	c.autoDiscTriggered.Store(true)
	c.SetStopOnExit(stopServer)
	c.logs.Append(LogWarn, fmt.Sprintf("[Timer] Auto-disconnect expired — stopping tunnel (stop_server=%v)", stopServer))
	c.setCtrlState(CtrlStopping, "auto_disconnect")
	safeGo(nil, "ctrl_auto_disconnect_stop", func() {
		c.SetStopOnExit(stopServer)
		waitTimeout := c.cfg.StopTimeout + 5*time.Second
		if waitTimeout < 20*time.Second {
			waitTimeout = 20 * time.Second
		}
		c.StopAndWait(waitTimeout)
		outcome := c.StopOutcome()
		if outcome == "" {
			if stopServer {
				outcome = "server_stopped"
			} else {
				outcome = "kept_running"
			}
		}
		c.setCtrlState(CtrlStopped, "auto_disconnect:"+outcome)
	})
}

func (c *SessionController) Snapshot() MobileSnapshot {
	c.checkAutoDisconnectExpired()
	if p := c.latestSnap.Load(); p != nil {
		snap := *p
		c.populateAutoDisconnectSnapshot(&snap)
		return snap
	}
	c.mu.RLock()
	cfg := c.cfg
	c.mu.RUnlock()
	rp := strings.ToLower(strings.TrimSpace(cfg.RoutingProfile))
	if rp != "balanced" && rp != "sticky" {
		rp = DefaultRoutingProfile
	}
	return MobileSnapshot{
		CoreVersion:    CoreVersionString,
		State:          CtrlStopped,
		RoutingProfile: rp,
		LocalHost:      cfg.LocalHost,
		LocalPort:      int(cfg.LocalPort),
		LocalAddr:      cfg.LocalAddr(),
		V2RayNGURI:     BuildV2RayNGProfileURI(cfg.LocalHost, cfg.LocalPort),
	}
}

func (c *SessionController) SnapshotJSON() string {
	b, err := json.Marshal(c.Snapshot())
	if err != nil {
		return `{"state":"ERROR"}`
	}
	return string(b)
}

func (c *SessionController) LogsJSON(sinceSeq int64) string {
	lines := c.logs.Since(sinceSeq)
	if lines == nil {
		lines = []TerminalLine{}
	}
	b, err := json.Marshal(lines)
	if err != nil {
		return "[]"
	}
	return string(b)
}

func (c *SessionController) SetAppForeground(inForeground bool) {
	c.appInForeground.Store(inForeground)
	c.publishSnapshotNow()
}

func (c *SessionController) SetStopOnExit(enabled bool) {
	if c == nil {
		return
	}
	c.stopOnExit.Store(enabled)
	if sup := c.activeSup.Load(); sup != nil {
		sup.SetStopOnExit(enabled)
	}
}

func (c *SessionController) StopOnExit() bool {
	if c == nil {
		return false
	}
	return c.stopOnExit.Load()
}

func (c *SessionController) SetRoutingProfile(profile string) error {
	if c == nil {
		return nil
	}
	rp := strings.ToLower(strings.TrimSpace(profile))
	if rp != "balanced" && rp != "sticky" {
		return fmt.Errorf("invalid routing profile %q: must be \"balanced\" or \"sticky\"", profile)
	}
	c.mu.Lock()
	c.cfg.RoutingProfile = rp
	c.mu.Unlock()
	if sup := c.activeSup.Load(); sup != nil {
		if err := sup.SetRoutingProfile(rp); err != nil {
			return err
		}
	}
	c.publishSnapshotNow()
	return nil
}

// NotifyDozeState handles Android Doze enter/exit transitions, triggering soft probe-before-kill on exit.
func (c *SessionController) NotifyDozeState(inDoze bool) {
	if c == nil || c.shuttingDwn.Load() {
		return
	}
	prev := c.inDoze.Swap(inDoze)
	sup := c.activeSup.Load()
	if inDoze {
		if !prev {
			c.logs.Append(LogInfo, "[Power] Android Doze entered")
		}
		if sup != nil {
			sup.NotifyDozeState(true)
		}
		return
	}
	if c.checkAutoDisconnectExpired() {
		return
	}
	c.logs.Append(LogInfo, "[Power] Android Doze exited — probing live tunnels")
	c.resolver.FlushCache()
	c.apiClient.CloseIdleConnections()
	c.resolver.CloseIdleConnections()
	if sup != nil {
		sup.NotifyDozeState(false)
		c.netMu.Lock()
		if c.shuttingDwn.Load() || c.stopCtx.Err() != nil {
			c.netMu.Unlock()
			return
		}
		c.wg.Add(1)
		c.netMu.Unlock()
		safeGo(nil, "ctrl_doze_probe", func() {
			defer c.wg.Done()
			if c.shuttingDwn.Load() || c.stopCtx.Err() != nil {
				return
			}
			sup.NotifyHandoverMode(false)
			c.publishSnapshotNow()
		})
	}
}

// NotifyNetworkChange debounces Android ConnectivityManager flaps (1500ms trailing-edge default).
func (c *SessionController) NotifyNetworkChange(networkType string, isMetered bool) {
	if c.shuttingDwn.Load() {
		return
	}
	nt := strings.ToLower(strings.TrimSpace(networkType))
	if nt == "" {
		nt = "unknown"
	}
	debounce := c.cfg.NetworkDebounceInterval
	if debounce <= 0 {
		debounce = DefaultNetworkDebounceInterval
	}

	c.netMu.Lock()
	c.netPendingType = nt
	c.netPendingMeter = isMetered
	if nt == "none" {
		c.netSawOfflineDuringDebounce = true
		c.netSameTypeRefreshPending = false
	} else if c.netHasApplied && c.netLastApplied == nt {
		c.netSameTypeRefreshPending = true
	}
	if c.netDebounceTimer != nil {
		c.netDebounceTimer.Stop()
	}
	c.netDebounceTimer = time.AfterFunc(debounce, func() {
		c.applyDebouncedNetworkChange()
	})
	c.netMu.Unlock()
}

func (c *SessionController) applyDebouncedNetworkChange() {
	if c.shuttingDwn.Load() {
		return
	}
	if c.checkAutoDisconnectExpired() {
		return
	}
	c.netMu.Lock()
	if c.shuttingDwn.Load() {
		c.netMu.Unlock()
		return
	}
	nt := c.netPendingType
	metered := c.netPendingMeter
	prev := c.netLastApplied
	wasApplied := c.netHasApplied
	sawOffline := c.netSawOfflineDuringDebounce
	sameTypeRefresh := c.netSameTypeRefreshPending
	c.netLastApplied = nt
	c.netHasApplied = true
	c.netSawOfflineDuringDebounce = false
	c.netSameTypeRefreshPending = false
	c.netMu.Unlock()

	c.mu.Lock()
	c.networkType = nt
	c.isMetered = metered
	c.mu.Unlock()

	c.resolver.FlushCache()
	c.apiClient.CloseIdleConnections()
	c.resolver.CloseIdleConnections()
	sup := c.activeSup.Load()
	if sup != nil {
		sup.SetNetworkInfo(nt, metered)
	}

	if nt == "none" {
		if !wasApplied || prev != "none" {
			c.logs.Append(LogWarn, "[Net] Connectivity lost — entering PAUSED_OFFLINE (0 API calls)")
		}
		if sup != nil {
			sup.SetPausedOffline(true)
		}
		c.setCtrlState(CtrlPausedOffline, "network_offline")
		return
	}

	needHandover := false
	switch {
	case prev == "none":
		c.logs.Append(LogSuccess, fmt.Sprintf("[Net] Connectivity restored (%s) — resuming tunnels", nt))
		needHandover = true
	case sawOffline:
		c.logs.Append(LogInfo, fmt.Sprintf("[Net] Brief connectivity dropout recovered (%s) — probing live tunnels", nt))
		needHandover = true
	case prev != "" && prev != nt:
		c.logs.Append(LogInfo, fmt.Sprintf("[Net] Handover %s -> %s — resetting underlay & refreshing sockets", prev, nt))
		needHandover = true
	case sameTypeRefresh:
		c.logs.Append(LogInfo, fmt.Sprintf("[Net] Interface refreshed (%s) — probing live tunnels", nt))
		needHandover = true
	}

	if needHandover {
		hardSwitch := (prev == "none") || (prev != "" && prev != nt)
		c.mu.RLock()
		stillPaused := c.ctrlState == CtrlPausedOffline
		c.mu.RUnlock()
		if stillPaused {
			c.setCtrlState(CtrlStarting, "network_restored")
		}
		if sup != nil && c.stopCtx.Err() == nil && !c.shuttingDwn.Load() {
			sup.NotifyHandoverMode(hardSwitch)
		}
		c.publishSnapshotNow()
	}
}

func (c *SessionController) setCtrlState(st ControllerState, detail string) {
	c.mu.Lock()
	changed := c.ctrlState != st
	c.ctrlState = st
	c.mu.Unlock()
	c.publishSnapshotNow()
	if changed && c.callbacks.OnStateChange != nil {
		c.callbacks.OnStateChange(string(st), detail)
	}
}

// Start launches the supervised mobile engine asynchronously and begins 1Hz wait-free snapshot publishing.
func (c *SessionController) Start() {
	c.startOnce.Do(func() {
		c.wg.Add(2)
		safeGo(nil, "ctrl_lifecycle", c.runSession)
		safeGo(nil, "ctrl_snapshot_pub", c.snapshotPublisher)
	})
}

func (c *SessionController) runSession() {
	defer c.wg.Done()
	defer close(c.runDoneCh)

	c.setCtrlState(CtrlStarting, "booting")
	c.guard.ClearSessionStopped()

	logPath := ""
	metricsPath := ""
	if strings.TrimSpace(c.cfg.DataDir) != "" {
		logPath = filepath.Join(c.cfg.DataDir, DefaultLogFileName)
		if c.cfg.EnableMetricsLog {
			metricsPath = filepath.Join(c.cfg.DataDir, DefaultMetricsFileName)
		}
	}
	eventLogger, err := NewEventLoggerWithArchive(logPath, c.cfg.MaxLogFileBytes, c.cfg.MaxArchiveTotalBytes, c.cfg.LogClusterWindow)
	if err != nil {
		// Fall back cleanly to observer-only in-memory logging rather than failing start.
		eventLogger, _ = NewEventLoggerWithArchive("", c.cfg.MaxLogFileBytes, c.cfg.MaxArchiveTotalBytes, c.cfg.LogClusterWindow)
	}
	eventLogger.SetObserver(func(rec LogRecord) {
		sev, line := FormatLogRecord(rec)
		ts := time.Now()
		if rec.UnixMS > 0 {
			ts = time.UnixMilli(rec.UnixMS)
		}
		c.logs.AppendAt(ts, sev, line)
	})

	var metricsEmitter *MetricsEmitter
	if metricsPath != "" {
		if m, merr := NewMetricsEmitter(metricsPath, eventLogger.SessionID()); merr == nil {
			metricsEmitter = m
		}
	}
	c.guard.SetSinks(eventLogger, metricsEmitter)
	defer c.guard.SetSinks(nil, nil)

	hb := NewHeartbeatCoordinator(time.Duration(c.cfg.SSHServerAliveInterval) * time.Second)
	creds := NewCredentialManager(c.apiClient, c.cfg.GitHubToken, c.cfg.CodespaceName)
	creds.SetLogger(eventLogger)

	c.mu.RLock()
	cfgCopy := c.cfg
	c.mu.RUnlock()
	initRP := strings.ToLower(strings.TrimSpace(cfgCopy.RoutingProfile))
	if initRP != "balanced" && initRP != "sticky" {
		initRP = DefaultRoutingProfile
	}
	cfgCopy.StopOnExit = c.stopOnExit.Load()
	cfgCopy.RoutingProfile = initRP

	var transport WorkerTransport
	if c.overrides.TransportFactory != nil {
		transport = c.overrides.TransportFactory(cfgCopy, creds, c.resolver, hb, eventLogger)
	} else {
		transport = NewDevTunnelSSHTransport(cfgCopy, creds, c.resolver, hb, eventLogger)
	}

	stopFn := c.overrides.StopCodespace
	if stopFn == nil {
		stopFn = func(sctx context.Context, cfg Config) error {
			return c.apiClient.StopCodespace(sctx, cfg.GitHubToken, cfg.CodespaceName)
		}
	}

	hooks := c.overrides.PoolHooks
	if hooks.UnderlayProbeFunc == nil && c.overrides.TransportFactory == nil {
		hooks.UnderlayProbeFunc = MeasureUnderlayBaseline
	}
	sup := NewSupervisor(cfgCopy, eventLogger, SupervisorDeps{
		Transport:     transport,
		StopCodespace: stopFn,
		PoolHooks:     hooks,
		Metrics:       metricsEmitter,
		GitHubGuard:   c.guard,
		OnStateChange: func(_, to SupervisorState) {
			switch to {
			case StateHealthy:
				c.mu.Lock()
				if c.sessionAt.IsZero() {
					c.sessionAt = time.Now()
				}
				c.mu.Unlock()
				c.setCtrlState(CtrlRunning, "healthy")
			case StateDegraded:
				c.setCtrlState(CtrlDegraded, "degraded")
			case StatePausedOffline:
				c.setCtrlState(CtrlPausedOffline, "offline")
			case StateShutdown:
				c.setCtrlState(CtrlStopping, "shutdown")
			default:
				if !c.shuttingDwn.Load() {
					c.setCtrlState(CtrlStarting, string(to))
				}
			}
		},
	})
	c.mu.RLock()
	initNT, initMetered := c.networkType, c.isMetered
	c.mu.RUnlock()
	if initNT == "" || initNT == "unknown" {
		c.netMu.Lock()
		if c.netPendingType != "" {
			initNT = c.netPendingType
			initMetered = c.netPendingMeter
		}
		c.netMu.Unlock()
	}
	sup.SetNetworkInfo(initNT, initMetered)

	runCtx, runCancel := context.WithCancel(context.Background())
	c.runMu.Lock()
	c.activeSupRef = sup
	c.activeRunCancel = runCancel
	c.activeHB = hb
	c.runMu.Unlock()
	c.activeSup.Store(sup)
	sup.SetStopOnExit(c.stopOnExit.Load())
	c.mu.RLock()
	curRP := strings.ToLower(strings.TrimSpace(c.cfg.RoutingProfile))
	c.mu.RUnlock()
	if curRP == "balanced" || curRP == "sticky" {
		_ = sup.SetRoutingProfile(curRP)
	}

	if c.shuttingDwn.Load() {
		sup.RequestShutdown("stop_before_run")
		runCancel()
	}

	runErr := sup.Run(runCtx)
	runCancel()
	hb.Close()
	if outcome := sup.StopOutcome(); outcome != "" {
		c.setStopOutcome(outcome)
	}

	c.runMu.Lock()
	c.activeSupRef = nil
	c.activeRunCancel = nil
	c.activeHB = nil
	c.runMu.Unlock()
	c.activeSup.Store(nil)

	if runErr != nil && !c.shuttingDwn.Load() {
		c.mu.Lock()
		c.lastErr = RedactSecrets(runErr.Error())
		c.mu.Unlock()
		code := "runtime_error"
		var fe *FatalBootError
		if errors.As(runErr, &fe) {
			code = fe.Code
		}
		if c.callbacks.OnError != nil {
			c.callbacks.OnError(code, RedactSecrets(runErr.Error()))
		}
	}

	c.mu.Lock()
	c.sessionAt = time.Time{}
	c.mu.Unlock()
	outcome := c.StopOutcome()
	if outcome == "" {
		if c.stopOnExit.Load() {
			outcome = "server_stopped"
		} else {
			outcome = "kept_running"
		}
	}
	detail := "mobile_stop:" + outcome
	if c.autoDiscTriggered.Load() {
		detail = "auto_disconnect:" + outcome
	}
	c.setCtrlState(CtrlStopped, detail)
}

func (c *SessionController) snapshotPublisher() {
	defer c.wg.Done()
	nextSnapInterval := func() time.Duration {
		interval := c.overrides.SnapshotInterval
		if !c.appInForeground.Load() && interval < 15*time.Second {
			// Background screen-off telemetry throttle to hit 240 wakeups/hr (event callbacks fire immediately on transition).
			interval = 15 * time.Second
		}
		return interval
	}
	tm := time.NewTimer(nextSnapInterval())
	defer tm.Stop()
	for {
		select {
		case <-c.stopCtx.Done():
			return
		case <-tm.C:
			c.checkAutoDisconnectExpired()
			c.publishSnapshotNow()
			tm.Reset(nextSnapInterval())
		}
	}
}

func (c *SessionController) publishSnapshotNow() {
	c.mu.RLock()
	st := c.ctrlState
	lastErr := c.lastErr
	sessAt := c.sessionAt
	nt := c.networkType
	metered := c.isMetered
	cfg := c.cfg
	c.mu.RUnlock()
	rp := strings.ToLower(strings.TrimSpace(cfg.RoutingProfile))
	if rp != "balanced" && rp != "sticky" {
		rp = DefaultRoutingProfile
	}

	var uptimeSec int64
	if !sessAt.IsZero() && (st == CtrlRunning || st == CtrlDegraded) {
		if d := time.Since(sessAt); d > 0 {
			uptimeSec = int64(d.Seconds())
		}
	}

	localHost := cfg.LocalHost
	localPort := cfg.LocalPort
	localAddr := cfg.LocalAddr()

	snap := MobileSnapshot{
		CoreVersion:     CoreVersionString,
		State:           st,
		SupervisorState: StateShutdown,
		PowerState:      PowerActive,
		CodespaceName:   cfg.CodespaceName,
		LocalHost:       localHost,
		LocalPort:       int(localPort),
		LocalAddr:       localAddr,
		V2RayNGURI:      BuildV2RayNGProfileURI(localHost, localPort),
		NetworkType:     nt,
		IsMetered:       metered,
		AppInForeground: c.appInForeground.Load(),
		PoolSize:        cfg.PoolSize,
		RoutingProfile:  rp,
		MaxActiveConns:  cfg.MaxActiveConns,
		UptimeSec:       uptimeSec,
		LastError:       lastErr,
		Workers:         []TunnelSnapshot{},
	}

	if c.guard != nil {
		gs := c.guard.CachedSnapshot()
		snap.GuardCalls5Min = gs.CallsLast5Min
		snap.GuardMax5Min = gs.MaxCallsPer5Min
		snap.GuardCallsHour = gs.CallsLastHour
		snap.GuardMaxHour = gs.MaxCallsPerHour
		snap.GuardCooldownMS = gs.CooldownRemainingMS
		snap.GuardBudgetWaitMS = gs.BudgetWaitMS
		snap.GuardThrottleWaitMS = gs.ThrottleWaitMS
		snap.GuardThrottleReason = gs.ThrottleReason
		snap.GuardRateLimits = gs.RateLimitHits
	}

	if sup := c.activeSup.Load(); sup != nil {
		snap.SupervisorState = sup.AtomicState()
		if ba := sup.AtomicBoundLocalAddr(); ba != "" {
			snap.LocalAddr = ba
			if h, p, err := splitHostPortUint16(ba); err == nil {
				snap.LocalHost = h
				snap.LocalPort = int(p)
				snap.V2RayNGURI = BuildV2RayNGProfileURI(h, p)
			}
		}
		pt := sup.AtomicProxyTelemetry()
		snap.ActiveConns = pt.ActiveConns
		snap.PeakConns = pt.PeakConns
		snap.QueuedConns = pt.QueuedConns
		snap.SemaphoreRejects = pt.SemaphoreRejects
		snap.BytesUp = pt.TotalBytesUp
		snap.BytesDown = pt.TotalBytesDown

		ps := sup.AtomicPoolSnapshot()
		if ps.PoolSize > 0 {
			snap.PoolSize = ps.PoolSize
		}
		snap.PowerState = ps.PowerState
		snap.HealthyWorkers = ps.HealthyWorkers
		snap.DegradedWorkers = ps.DegradedWorkers
		snap.ParkedWorkers = ps.ParkedWorkers
		if ps.RoutingProfile != "" {
			snap.RoutingProfile = ps.RoutingProfile
		}
		snap.RoutingMode = ps.RoutingMode
		snap.PrimaryTunnelID = ps.PrimaryTunnelID
		snap.StickyAnchorID = ps.StickyAnchorID
		snap.LatencyP50MS = ps.AggregateP50MS
		snap.UnderlayMS = ps.UnderlayBaselineMS
		snap.UnderlayBlocked = ps.UnderlayBlocked
		if len(ps.Workers) > 0 {
			snap.Workers = make([]TunnelSnapshot, len(ps.Workers))
			copy(snap.Workers, ps.Workers)
		}
	}

	c.populateAutoDisconnectSnapshot(&snap)
	c.latestSnap.Store(&snap)
}

// StopAndWait performs an idempotent, bounded ordered shutdown with 0 leaked goroutines.
func (c *SessionController) StopAndWait(timeout time.Duration) {
	c.stopOnce.Do(func() {
		c.netMu.Lock()
		c.shuttingDwn.Store(true)
		c.autoDiscGen.Add(1)
		if c.autoDiscTimer != nil {
			c.autoDiscTimer.Stop()
			c.autoDiscTimer = nil
		}
		c.autoDiscActive.Store(false)
		c.autoDiscDeadlineBootNS.Store(0)
		if c.netDebounceTimer != nil {
			c.netDebounceTimer.Stop()
			c.netDebounceTimer = nil
		}
		c.netMu.Unlock()

		c.runMu.Lock()
		sup := c.activeSupRef
		cancel := c.activeRunCancel
		c.runMu.Unlock()
		if sup != nil {
			reason := "mobile_stop"
			if c.autoDiscTriggered.Load() {
				reason = "auto_disconnect"
			}
			sup.RequestShutdown(reason)
		}
		if cancel != nil {
			cancel()
		}
		c.stopCancel()

		done := make(chan struct{})
		go func() {
			c.wg.Wait()
			close(done)
		}()
		if timeout <= 0 {
			timeout = c.cfg.StopTimeout + 4*time.Second
		}
		select {
		case <-done:
		case <-time.After(timeout):
		}
		if sup != nil {
			if outcome := sup.StopOutcome(); outcome != "" {
				c.setStopOutcome(outcome)
			}
		}
		c.logs.SetListener(nil)
		c.apiClient.CloseIdleConnections()
		c.resolver.CloseIdleConnections()
		c.publishSnapshotNow()
	})
}
