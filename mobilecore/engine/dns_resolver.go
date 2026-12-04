package engine

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
)

const (
	defaultDoHCooldown        = 60 * time.Second
	defaultDoHEndpointTimeout = 3500 * time.Millisecond
	defaultDoHRaceStagger     = 25 * time.Millisecond
	defaultHappyEyeballsDelay = 250 * time.Millisecond
	maxHappyEyeballsConcur    = 3
)

var defaultDoHEndpoints = []string{
	"https://1.1.1.1/dns-query",
	"https://8.8.8.8/dns-query",
	"https://9.9.9.9/dns-query",
	"https://[2606:4700:4700::1111]/dns-query",
}

// IsPMTU576RelayIP detects the legacy Azure Dev Tunnels Relay VIP (20.120.56.11) across IPv4,
// IPv4-mapped IPv6 (::ffff:20.120.56.11), and RFC 6052 NAT64 IPv6 (64:ff9b::1478:380b).
func IsPMTU576RelayIP(remoteEndpoint string) bool {
	s := strings.TrimSpace(remoteEndpoint)
	if s == "" {
		return false
	}
	host := s
	if h, _, err := net.SplitHostPort(s); err == nil {
		host = h
	}
	host = strings.Trim(host, "[]")
	ip := net.ParseIP(host)
	if ip == nil {
		return false
	}
	if ip4 := ip.To4(); ip4 != nil {
		return ip4[0] == 20 && ip4[1] == 120 && ip4[2] == 56 && ip4[3] == 11
	}
	ip16 := ip.To16()
	if ip16 == nil {
		return false
	}
	// RFC 6052 Well-Known Prefix 64:ff9b::/96 or local-use 64:ff9b:1::/48 -> embedded IPv4 in bytes 12..15.
	if ip16[0] == 0x00 && ip16[1] == 0x64 && ip16[2] == 0xff && ip16[3] == 0x9b {
		return ip16[12] == 20 && ip16[13] == 120 && ip16[14] == 56 && ip16[15] == 11
	}
	return false
}

// IsPoisonedPublicIP returns true when an ISP DNS resolver hijacks a public domain to an RFC 1918,
// CG-NAT, loopback, link-local, FakeDNS (198.18.0.0/15), RFC 5737 doc block, Iranian sinkhole
// (e.g. 10.10.34.34-36), or RFC 6052 NAT64-wrapped poisoned IPv4 (64:ff9b::10.10.34.34-36).
func IsPoisonedPublicIP(ip net.IP) bool {
	if ip == nil {
		return true
	}
	if ip.IsLoopback() || ip.IsUnspecified() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsMulticast() || ip.IsPrivate() {
		return true
	}
	if ip4 := ip.To4(); ip4 != nil {
		// 100.64.0.0/10 carrier-grade NAT sinkhole / 0.0.0.0/8 / 198.18.0.0/15 FakeDNS / RFC 5737 doc blocks.
		if ip4[0] == 100 && (ip4[1]&0xc0) == 64 {
			return true
		}
		if ip4[0] == 0 {
			return true
		}
		if ip4[0] == 198 && (ip4[1]&0xfe) == 18 {
			return true
		}
		if (ip4[0] == 192 && ip4[1] == 0 && ip4[2] == 2) ||
			(ip4[0] == 198 && ip4[1] == 51 && ip4[2] == 100) ||
			(ip4[0] == 203 && ip4[1] == 0 && ip4[2] == 113) {
			return true
		}
		return false
	}
	if ip16 := ip.To16(); ip16 != nil {
		// Unwrap RFC 6052 Well-Known Prefix 64:ff9b::/96 or local-use 64:ff9b:1::/48 -> embedded IPv4 in bytes 12..15.
		if ip16[0] == 0x00 && ip16[1] == 0x64 && ip16[2] == 0xff && ip16[3] == 0x9b {
			embedded := net.IPv4(ip16[12], ip16[13], ip16[14], ip16[15])
			return IsPoisonedPublicIP(embedded)
		}
	}
	return false
}

func isLocalHostname(host string) bool {
	h := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(host), "."))
	return h == "localhost" || strings.HasSuffix(h, ".local") || h == "127.0.0.1" || h == "::1"
}

type dnsCacheEntry struct {
	ips       []net.IP
	expiresAt time.Time
}

// AntiPoisonResolver performs dual-stack resolution with automatic Iranian DNS poisoning detection
// (10.10.34.x / bogon rejection) and pure-Go RFC 8484 direct-IP DoH fallback.
type AntiPoisonResolver struct {
	sysLookup    func(ctx context.Context, host string) ([]net.IP, error)
	dohEndpoints []string
	dohClient    *http.Client
	cacheMu      sync.RWMutex
	cache        map[string]dnsCacheEntry
	failUntil    []time.Time
	cacheTTL     time.Duration

	// Optional tunables (defaulted in NewAntiPoisonResolver; overridable in package tests).
	dohCooldown        time.Duration
	perEndpointTimeout time.Duration
	staggerDelay       time.Duration
	dialIPFn           func(ctx context.Context, ip net.IP, port string, timeout, keepAlive, userTimeout time.Duration) (net.Conn, error)
}

func NewAntiPoisonResolver(dohEndpoints []string, sysLookup func(context.Context, string) ([]net.IP, error)) *AntiPoisonResolver {
	if len(dohEndpoints) == 0 {
		dohEndpoints = defaultDoHEndpoints
	}
	if sysLookup == nil {
		sysLookup = func(ctx context.Context, host string) ([]net.IP, error) {
			addrs, err := net.DefaultResolver.LookupIPAddr(ctx, host)
			if err != nil {
				return nil, err
			}
			ips := make([]net.IP, 0, len(addrs))
			for _, a := range addrs {
				ips = append(ips, a.IP)
			}
			return ips, nil
		}
	}
	tr := &http.Transport{
		DialContext: (&net.Dialer{
			Timeout:   4 * time.Second,
			KeepAlive: 8 * time.Second,
		}).DialContext,
		TLSHandshakeTimeout: 4 * time.Second,
		MaxIdleConns:        4,
		IdleConnTimeout:     30 * time.Second,
	}
	return &AntiPoisonResolver{
		sysLookup:          sysLookup,
		dohEndpoints:       dohEndpoints,
		dohClient:          &http.Client{Transport: tr, Timeout: 5 * time.Second},
		cache:              make(map[string]dnsCacheEntry),
		failUntil:          make([]time.Time, len(dohEndpoints)),
		cacheTTL:           2 * time.Minute,
		dohCooldown:        defaultDoHCooldown,
		perEndpointTimeout: defaultDoHEndpointTimeout,
		staggerDelay:       defaultHappyEyeballsDelay,
	}
}

func (r *AntiPoisonResolver) FlushCache() {
	if r == nil {
		return
	}
	r.cacheMu.Lock()
	r.cache = make(map[string]dnsCacheEntry)
	for i := range r.failUntil {
		r.failUntil[i] = time.Time{}
	}
	r.cacheMu.Unlock()
}

func (r *AntiPoisonResolver) CloseIdleConnections() {
	if r == nil || r.dohClient == nil {
		return
	}
	if tr, ok := r.dohClient.Transport.(*http.Transport); ok {
		tr.CloseIdleConnections()
	}
}

var (
	errDoHEndpointDown = errors.New("doh endpoint unreachable")
	errDoHNoRecords    = errors.New("doh returned no clean records")
)

func (r *AntiPoisonResolver) endpointCooldown() time.Duration {
	if r.dohCooldown > 0 {
		return r.dohCooldown
	}
	return defaultDoHCooldown
}

func (r *AntiPoisonResolver) endpointTimeout() time.Duration {
	if r.perEndpointTimeout > 0 {
		return r.perEndpointTimeout
	}
	return defaultDoHEndpointTimeout
}

func (r *AntiPoisonResolver) happyEyeballsDelay() time.Duration {
	if r.staggerDelay > 0 {
		return r.staggerDelay
	}
	return defaultHappyEyeballsDelay
}

func (r *AntiPoisonResolver) partitionEndpointIndices() (healthy []int, cooled []int) {
	n := len(r.dohEndpoints)
	healthy = make([]int, 0, n)
	cooled = make([]int, 0, n)
	now := time.Now()
	r.cacheMu.RLock()
	for i := 0; i < n; i++ {
		if i < len(r.failUntil) && now.Before(r.failUntil[i]) {
			cooled = append(cooled, i)
		} else {
			healthy = append(healthy, i)
		}
	}
	r.cacheMu.RUnlock()
	return healthy, cooled
}

func (r *AntiPoisonResolver) orderedEndpointIndices() []int {
	healthy, cooled := r.partitionEndpointIndices()
	return append(healthy, cooled...)
}

func (r *AntiPoisonResolver) markEndpointFail(idx int) {
	if idx < 0 || idx >= len(r.dohEndpoints) {
		return
	}
	until := time.Now().Add(r.endpointCooldown())
	r.cacheMu.Lock()
	if len(r.failUntil) < len(r.dohEndpoints) {
		grown := make([]time.Time, len(r.dohEndpoints))
		copy(grown, r.failUntil)
		r.failUntil = grown
	}
	r.failUntil[idx] = until
	r.cacheMu.Unlock()
}

func (r *AntiPoisonResolver) clearEndpointFail(idx int) {
	if idx < 0 || idx >= len(r.dohEndpoints) {
		return
	}
	r.cacheMu.Lock()
	if idx < len(r.failUntil) {
		r.failUntil[idx] = time.Time{}
	}
	r.cacheMu.Unlock()
}

// ResolveHost returns clean public IPs for host (preferring IPv4 first while retaining IPv6 for NAT64/dual-stack).
func (r *AntiPoisonResolver) ResolveHost(ctx context.Context, host string) ([]net.IP, bool, error) {
	host = strings.Trim(strings.TrimSpace(host), "[]")
	if ip := net.ParseIP(host); ip != nil {
		return []net.IP{ip}, false, nil
	}
	if isLocalHostname(host) {
		ips, err := r.sysLookup(ctx, host)
		return ips, false, err
	}

	r.cacheMu.RLock()
	if ent, ok := r.cache[host]; ok && time.Now().Before(ent.expiresAt) && len(ent.ips) > 0 {
		out := append([]net.IP(nil), ent.ips...)
		r.cacheMu.RUnlock()
		return out, false, nil
	}
	r.cacheMu.RUnlock()

	// 1. Try system DNS first (preserves carrier NAT64/DNS64 synthesized IPv6 on IPv6-only LTE/5G).
	sysIPs, sysErr := r.sysLookup(ctx, host)
	if sysErr == nil && len(sysIPs) > 0 {
		poisoned := false
		for _, ip := range sysIPs {
			if IsPoisonedPublicIP(ip) {
				poisoned = true
				break
			}
		}
		if !poisoned {
			ordered := orderIPv4Preferred(sysIPs)
			r.putCache(host, ordered)
			return ordered, false, nil
		}
	}

	// 2. Fallback to pure-Go RFC 8484 wire-format DoH directly against public IP literals.
	// Query A first; if no clean A records are returned, immediately query AAAA for IPv6-only hosts.
	dohIPs, dohErr := r.lookupDoH(ctx, host, "A")
	if len(dohIPs) == 0 && ctx.Err() == nil && !errors.Is(dohErr, errDoHEndpointDown) {
		aaaaIPs, aaaaErr := r.lookupDoH(ctx, host, "AAAA")
		if aaaaErr == nil && len(aaaaIPs) > 0 {
			dohIPs = aaaaIPs
			dohErr = nil
		} else if dohErr == nil {
			dohErr = aaaaErr
		}
	}
	if dohErr == nil && len(dohIPs) > 0 {
		ordered := orderIPv4Preferred(dohIPs)
		r.putCache(host, ordered)
		return ordered, true, nil
	}
	if sysErr != nil {
		return nil, false, fmt.Errorf("dns resolve %s: sys=%v doh=%v", host, sysErr, dohErr)
	}
	return nil, false, fmt.Errorf("dns resolve %s: system returned poisoned IP and DoH failed: %v", host, dohErr)
}

func (r *AntiPoisonResolver) putCache(host string, ips []net.IP) {
	r.cacheMu.Lock()
	r.cache[host] = dnsCacheEntry{
		ips:       append([]net.IP(nil), ips...),
		expiresAt: time.Now().Add(r.cacheTTL),
	}
	r.cacheMu.Unlock()
}

func orderIPv4Preferred(ips []net.IP) []net.IP {
	var v4, v6 []net.IP
	for _, ip := range ips {
		if ip4 := ip.To4(); ip4 != nil {
			v4 = append(v4, ip4)
		} else if ip16 := ip.To16(); ip16 != nil {
			v6 = append(v6, ip16)
		}
	}
	return append(v4, v6...)
}

func hasIPv6(ips []net.IP) bool {
	for _, ip := range ips {
		if ip.To4() == nil && ip.To16() != nil {
			return true
		}
	}
	return false
}

func isIPv4UnreachableErr(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, syscall.ENETUNREACH) || errors.Is(err, syscall.EHOSTUNREACH) {
		return true
	}
	msg := strings.ToLower(err.Error())
	return strings.Contains(msg, "network is unreachable") ||
		strings.Contains(msg, "no route to host") ||
		strings.Contains(msg, "unreachable network") ||
		strings.Contains(msg, "unreachable host")
}

func (r *AntiPoisonResolver) dialSingleIP(ctx context.Context, ip net.IP, port string, timeout, keepAlive, userTimeout time.Duration) (net.Conn, error) {
	if r.dialIPFn != nil {
		return r.dialIPFn(ctx, ip, port, timeout, keepAlive, userTimeout)
	}
	target := net.JoinHostPort(ip.String(), port)
	d := &net.Dialer{
		Timeout:   timeout,
		KeepAlive: keepAlive,
		Control: func(_, _ string, c syscall.RawConn) error {
			_ = setTCPUserTimeout(c, userTimeout)
			return nil
		},
	}
	conn, derr := d.DialContext(ctx, "tcp", target)
	if derr != nil {
		return nil, derr
	}
	if tc, ok := conn.(*net.TCPConn); ok {
		_ = tc.SetNoDelay(true)
		_ = tc.SetKeepAlive(true)
		_ = tc.SetKeepAlivePeriod(keepAlive)
		// Re-apply Linux/Android keepalive interval/count + TCP_USER_TIMEOUT after SetKeepAlivePeriod
		// so Go's SetKeepAlivePeriod cannot overwrite TCP_KEEPINTVL=4 / TCP_KEEPCNT=3.
		if rawConn, rerr := tc.SyscallConn(); rerr == nil {
			_ = setTCPUserTimeout(rawConn, userTimeout)
		}
	}
	return conn, nil
}

// dialHappyEyeballs dials ips with 250ms staggered concurrency (capped at maxHappyEyeballsConcur),
// cancelling losing dials on first success and closing any extra succeeded connection.
func (r *AntiPoisonResolver) dialHappyEyeballs(ctx context.Context, ips []net.IP, port string, timeout, keepAlive, userTimeout time.Duration) (net.Conn, bool, error) {
	if len(ips) == 0 {
		return nil, false, errors.New("no IP addresses to dial")
	}
	if len(ips) == 1 {
		conn, err := r.dialSingleIP(ctx, ips[0], port, timeout, keepAlive, userTimeout)
		if err != nil {
			return nil, ips[0].To4() != nil && isIPv4UnreachableErr(err), err
		}
		return conn, false, nil
	}

	dialCtx, dialCancel := context.WithTimeout(ctx, timeout)
	defer dialCancel()

	type dialResult struct {
		ip   net.IP
		conn net.Conn
		err  error
	}

	resCh := make(chan dialResult, len(ips))
	var won atomic.Bool

	stagger := r.happyEyeballsDelay()
	nextIdx := 0
	inFlight := 0
	var lastErr error
	sawIPv4Unreach := false

	launchNext := func() {
		ip := ips[nextIdx]
		nextIdx++
		inFlight++
		go func(targetIP net.IP) {
			conn, err := r.dialSingleIP(dialCtx, targetIP, port, timeout, keepAlive, userTimeout)
			if err == nil && conn != nil {
				if !won.CompareAndSwap(false, true) {
					_ = conn.Close()
					resCh <- dialResult{ip: targetIP, err: context.Canceled}
					return
				}
				resCh <- dialResult{ip: targetIP, conn: conn}
				dialCancel()
				return
			}
			resCh <- dialResult{ip: targetIP, err: err}
		}(ip)
	}

	launchNext()

	for inFlight > 0 || nextIdx < len(ips) {
		var staggerTimer *time.Timer
		var timerCh <-chan time.Time
		if nextIdx < len(ips) && inFlight < maxHappyEyeballsConcur {
			staggerTimer = time.NewTimer(stagger)
			timerCh = staggerTimer.C
		}
		stopStagger := func() {
			if staggerTimer != nil {
				if !staggerTimer.Stop() {
					select {
					case <-staggerTimer.C:
					default:
					}
				}
			}
		}

		select {
		case res := <-resCh:
			stopStagger()
			inFlight--
			if res.conn != nil {
				dialCancel()
				return res.conn, false, nil
			}
			if res.err != nil {
				lastErr = res.err
				if res.ip.To4() != nil && isIPv4UnreachableErr(res.err) {
					sawIPv4Unreach = true
				}
			}
			if nextIdx < len(ips) && inFlight < maxHappyEyeballsConcur && dialCtx.Err() == nil {
				launchNext()
			}
		case <-timerCh:
			if nextIdx < len(ips) && inFlight < maxHappyEyeballsConcur && dialCtx.Err() == nil {
				launchNext()
			}
		case <-dialCtx.Done():
			stopStagger()
			if !won.CompareAndSwap(false, true) {
				for inFlight > 0 {
					res := <-resCh
					inFlight--
					if res.conn != nil {
						if ctx.Err() == nil {
							return res.conn, false, nil
						}
						_ = res.conn.Close()
						break
					}
				}
			}
			if lastErr != nil && ctx.Err() == nil {
				return nil, sawIPv4Unreach, lastErr
			}
			return nil, sawIPv4Unreach, dialCtx.Err()
		}
	}

	if lastErr == nil {
		lastErr = fmt.Errorf("failed to dial any resolved IP for port %s", port)
	}
	return nil, sawIPv4Unreach, lastErr
}

// DialContext dials network/address using AntiPoisonResolver + 250ms Happy Eyeballs +
// IPv6-only NAT64 AAAA fallback + TCP keepalive/TCP_USER_TIMEOUT.
func (r *AntiPoisonResolver) DialContext(ctx context.Context, network, address string, timeout, keepAlive, userTimeout time.Duration) (net.Conn, error) {
	host, port, err := net.SplitHostPort(address)
	if err != nil {
		return nil, err
	}
	ips, _, err := r.ResolveHost(ctx, host)
	if err != nil {
		return nil, err
	}
	if len(ips) == 0 {
		return nil, fmt.Errorf("no IP addresses resolved for %s", host)
	}
	if timeout <= 0 {
		timeout = 10 * time.Second
	}
	if keepAlive <= 0 {
		keepAlive = DefaultTCPKeepAlivePeriod
	}

	conn, sawIPv4Unreach, derr := r.dialHappyEyeballs(ctx, ips, port, timeout, keepAlive, userTimeout)
	if derr == nil {
		return conn, nil
	}

	// IPv6-only NAT64 fallback: when IPv4 fails with ENETUNREACH/EHOSTUNREACH and we have no
	// IPv6 candidates yet, immediately query AAAA via DoH and dial the IPv6 answers.
	if sawIPv4Unreach && !hasIPv6(ips) && net.ParseIP(host) == nil && !isLocalHostname(host) && ctx.Err() == nil {
		aaaaIPs, aaaaErr := r.lookupDoH(ctx, host, "AAAA")
		if aaaaErr == nil && len(aaaaIPs) > 0 {
			combined := make([]net.IP, 0, len(aaaaIPs)+len(ips))
			combined = append(combined, aaaaIPs...)
			combined = append(combined, ips...)
			r.putCache(host, combined)
			v6Conn, _, v6Err := r.dialHappyEyeballs(ctx, aaaaIPs, port, timeout, keepAlive, userTimeout)
			if v6Err == nil {
				return v6Conn, nil
			}
			return nil, v6Err
		}
	}
	return nil, derr
}

func (r *AntiPoisonResolver) lookupDoH(ctx context.Context, host, qtype string) ([]net.IP, error) {
	wireType := uint16(1) // A
	if strings.EqualFold(strings.TrimSpace(qtype), "AAAA") {
		wireType = 28
	}
	healthy, cooled := r.partitionEndpointIndices()
	if len(healthy)+len(cooled) == 0 {
		return nil, errDoHEndpointDown
	}

	type dohRaceRes struct {
		idx int
		ips []net.IP
		err error
	}

	epTimeout := r.endpointTimeout()
	var lastErr error
	anyCleanResponse := false

	// Run 2-way parallel race batches over healthy endpoints first; only fall back to
	// cooled-down endpoints if all healthy endpoints fail (never mixing cooled peers into a healthy batch).
	for _, group := range [][]int{healthy, cooled} {
		for i := 0; i < len(group); i += 2 {
			if ctx.Err() != nil {
				return nil, ctx.Err()
			}
			end := i + 2
			if end > len(group) {
				end = len(group)
			}
			batch := group[i:end]

			batchCtx, batchCancel := context.WithCancel(ctx)
			resCh := make(chan dohRaceRes, len(batch))

			launch := func(epIdx int) {
				epURL := r.dohEndpoints[epIdx]
				go func() {
					epCtx, epCancel := context.WithTimeout(batchCtx, epTimeout)
					defer epCancel()
					rawIPs, err := r.queryDoHType(epCtx, epURL, host, wireType)
					if err != nil {
						resCh <- dohRaceRes{idx: epIdx, err: err}
						return
					}
					var clean []net.IP
					for _, ip := range rawIPs {
						if !IsPoisonedPublicIP(ip) {
							clean = append(clean, ip)
						}
					}
					resCh <- dohRaceRes{idx: epIdx, ips: clean}
				}()
			}

			var winnerIPs []net.IP
			winnerIdx := -1
			cleanResponded := make(map[int]bool, len(batch))
			launched := 0
			inFlight := 0

			// Launch primary peer in batch immediately; if a 2nd peer exists, give primary a
			// brief 25ms head-start (avoiding redundant queries when primary is fast/fast-failing
			// like HTTP 503, while still racing peer #2 in parallel if primary stalls/blackholes).
			launch(batch[0])
			launched = 1
			inFlight = 1

			for inFlight > 0 || launched < len(batch) {
				var headStartTimer *time.Timer
				var staggerCh <-chan time.Time
				if launched < len(batch) {
					headStartTimer = time.NewTimer(defaultDoHRaceStagger)
					staggerCh = headStartTimer.C
				}
				stopTimer := func() {
					if headStartTimer != nil {
						if !headStartTimer.Stop() {
							select {
							case <-headStartTimer.C:
							default:
							}
						}
					}
				}

				select {
				case <-ctx.Done():
					stopTimer()
					batchCancel()
					return nil, ctx.Err()
				case <-staggerCh:
					if launched < len(batch) {
						launch(batch[launched])
						launched++
						inFlight++
					}
				case res := <-resCh:
					stopTimer()
					inFlight--
					if res.err == nil {
						r.clearEndpointFail(res.idx)
						cleanResponded[res.idx] = true
						if len(res.ips) > 0 {
							winnerIPs = res.ips
							winnerIdx = res.idx
							batchCancel()
							break
						}
						anyCleanResponse = true
					} else {
						if ctx.Err() == nil && errors.Is(res.err, errDoHEndpointDown) {
							r.markEndpointFail(res.idx)
						}
						lastErr = res.err
					}
					// Fast-failover: if primary failed or returned empty before stagger,
					// launch the 2nd peer immediately without waiting the remaining stagger.
					if launched < len(batch) {
						launch(batch[launched])
						launched++
						inFlight++
					}
				}
				if len(winnerIPs) > 0 {
					break
				}
			}
			batchCancel()
			if len(winnerIPs) > 0 {
				// Place any slower/hung launched losing peer(s) in this race batch on cooldown
				// so subsequent DoH lookups hit the proven-healthy winner directly.
				for _, epIdx := range batch[:launched] {
					if epIdx != winnerIdx && !cleanResponded[epIdx] {
						r.markEndpointFail(epIdx)
					}
				}
				return winnerIPs, nil
			}
		}
	}

	if anyCleanResponse {
		return nil, errDoHNoRecords
	}
	if lastErr == nil {
		lastErr = errDoHNoRecords
	}
	return nil, lastErr
}

func (r *AntiPoisonResolver) queryDoHType(ctx context.Context, endpoint, host string, qtype uint16) ([]net.IP, error) {
	wireReq, err := buildDNSQuery(host, qtype)
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(wireReq))
	if err != nil {
		return nil, fmt.Errorf("%w: %v", errDoHEndpointDown, err)
	}
	req.Header.Set("Content-Type", "application/dns-message")
	req.Header.Set("Accept", "application/dns-message")

	resp, err := r.dohClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", errDoHEndpointDown, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("%w: doh %s status %d", errDoHEndpointDown, endpoint, resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 64*1024))
	if err != nil {
		return nil, fmt.Errorf("%w: %v", errDoHEndpointDown, err)
	}
	return parseDNSResponseIPs(body)
}

// buildDNSQuery encodes a minimal RFC 1035 DNS query for host and qtype (1=A, 28=AAAA).
func buildDNSQuery(host string, qtype uint16) ([]byte, error) {
	host = strings.TrimSuffix(strings.TrimSpace(host), ".")
	if host == "" {
		return nil, errors.New("empty DNS hostname")
	}
	var buf bytes.Buffer
	// Header: ID=0x1234, Flags=0x0100 (RD=1), QDCOUNT=1, AN=0, NS=0, AR=0.
	hdr := [12]byte{0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0}
	buf.Write(hdr[:])
	for _, label := range strings.Split(host, ".") {
		if len(label) == 0 || len(label) > 63 {
			return nil, fmt.Errorf("invalid DNS label %q", label)
		}
		buf.WriteByte(byte(len(label)))
		buf.WriteString(label)
	}
	buf.WriteByte(0x00)
	var tail [4]byte
	binary.BigEndian.PutUint16(tail[0:2], qtype)
	binary.BigEndian.PutUint16(tail[2:4], 1) // IN
	buf.Write(tail[:])
	return buf.Bytes(), nil
}

// parseDNSResponseIPs extracts A and AAAA answer IPs from a raw RFC 1035 DNS message.
func parseDNSResponseIPs(msg []byte) ([]net.IP, error) {
	if len(msg) < 12 {
		return nil, errors.New("dns response too short")
	}
	rcode := msg[3] & 0x0f
	if rcode != 0 {
		return nil, fmt.Errorf("dns rcode=%d", rcode)
	}
	qdCount := int(binary.BigEndian.Uint16(msg[4:6]))
	anCount := int(binary.BigEndian.Uint16(msg[6:8]))
	off := 12

	skipName := func(pos int) (int, error) {
		for jumps := 0; jumps < 64; jumps++ {
			if pos >= len(msg) {
				return 0, errors.New("dns name truncated")
			}
			b := msg[pos]
			if b == 0 {
				return pos + 1, nil
			}
			if (b & 0xc0) == 0xc0 {
				if pos+1 >= len(msg) {
					return 0, errors.New("dns pointer truncated")
				}
				return pos + 2, nil
			}
			pos += 1 + int(b)
		}
		return 0, errors.New("dns name loop")
	}

	var err error
	for i := 0; i < qdCount; i++ {
		if off, err = skipName(off); err != nil {
			return nil, err
		}
		if off+4 > len(msg) {
			return nil, errors.New("dns question truncated")
		}
		off += 4
	}

	var ips []net.IP
	for i := 0; i < anCount; i++ {
		if off, err = skipName(off); err != nil {
			return nil, err
		}
		if off+10 > len(msg) {
			return nil, errors.New("dns answer header truncated")
		}
		rtype := binary.BigEndian.Uint16(msg[off : off+2])
		rdlen := int(binary.BigEndian.Uint16(msg[off+8 : off+10]))
		off += 10
		if off+rdlen > len(msg) {
			return nil, errors.New("dns rdata truncated")
		}
		if rtype == 1 && rdlen == 4 {
			ip := make(net.IP, 4)
			copy(ip, msg[off:off+4])
			ips = append(ips, ip)
		} else if rtype == 28 && rdlen == 16 {
			ip := make(net.IP, 16)
			copy(ip, msg[off:off+16])
			ips = append(ips, ip)
		}
		off += rdlen
	}
	return ips, nil
}
