package engine

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/coder/websocket"
	"golang.org/x/crypto/ssh"
	"golang.org/x/net/http2"
)

// =============================================================================
// Protocol-Faithful In-Process Mock Dev Tunnels + Outer SSH + h2c gRPC (16634) + Inner SSH Server
// =============================================================================

type mockDevTunnelStack struct {
	srv                 *httptest.Server
	outerHostKey        ssh.Signer
	outerHostPubLine    string
	innerHostKey        ssh.Signer
	subprotocolMode     string // devTunnelWSProtoV1 or devTunnelWSProtoV2
	connectToken        string
	manageToken         string
	sshdPort            uint16
	tcpipForwardOK      atomic.Bool
	tcpipForwardReplyOk atomic.Bool
	portPutCalled       atomic.Bool
	portPutIfNoneMatch  atomic.Bool
	portPutProtocolHTTP atomic.Bool
	rpcAuthBearerSeen   atomic.Bool
	useRawB64HostKey    atomic.Bool
	keepalivesReceived  atomic.Int64
	blackholeKeepalive  atomic.Bool

	mu               sync.Mutex
	authorizedPubs   map[string]bool
	portExposed      bool
	observedDestHost []string
	activeConns      []io.Closer
	restStatusFn     func(tunnelID string) int
	rpcFaultFn       func(attempt int) (grpcStatus string, grpcMsg string, rejectMsg string)
	rpcCalls         atomic.Int32
	wg               sync.WaitGroup
}

func startMockDevTunnelStack(t *testing.T, subprotocolMode string, preExposeSSHD bool) *mockDevTunnelStack {
	t.Helper()
	_, oPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("outer keygen: %v", err)
	}
	oSigner, _ := ssh.NewSignerFromKey(oPriv)
	_, iPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("inner keygen: %v", err)
	}
	iSigner, _ := ssh.NewSignerFromKey(iPriv)

	st := &mockDevTunnelStack{
		outerHostKey:     oSigner,
		outerHostPubLine: strings.TrimSpace(string(ssh.MarshalAuthorizedKey(oSigner.PublicKey()))),
		innerHostKey:     iSigner,
		subprotocolMode:  subprotocolMode,
		connectToken:     makeMockJWT(time.Now().Add(2 * time.Hour)),
		manageToken:      "mock-manage-token-xyz",
		sshdPort:         2222,
		authorizedPubs:   make(map[string]bool),
		portExposed:      preExposeSSHD,
	}

	mux := http.NewServeMux()
	mux.HandleFunc("/tunnels/", func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPut && strings.Contains(r.URL.Path, "/ports/") {
			if r.Header.Get("Authorization") != "tunnel "+st.manageToken {
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			if r.Header.Get("If-None-Match") == "*" {
				st.portPutIfNoneMatch.Store(true)
			}
			putRaw, _ := io.ReadAll(io.LimitReader(r.Body, 4096))
			if strings.Contains(string(putRaw), `"protocol":"http"`) {
				st.portPutProtocolHTTP.Store(true)
			}
			st.portPutCalled.Store(true)
			st.mu.Lock()
			st.portExposed = true
			st.mu.Unlock()
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"portNumber":2222,"protocol":"http"}`))
			return
		}
		if r.Header.Get("Authorization") != "tunnel "+st.connectToken {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		reqTunnelID := strings.TrimPrefix(r.URL.Path, "/tunnels/")
		if idx := strings.IndexByte(reqTunnelID, '/'); idx >= 0 {
			reqTunnelID = reqTunnelID[:idx]
		}
		st.mu.Lock()
		statusFn := st.restStatusFn
		st.mu.Unlock()
		if statusFn != nil {
			if code := statusFn(reqTunnelID); code != 0 && code != http.StatusOK {
				w.WriteHeader(code)
				_, _ = fmt.Fprintf(w, `{"title":"Error %d","status":%d}`, code, code)
				return
			}
		}
		wsURL := "ws" + strings.TrimPrefix(st.srv.URL, "http") + "/relay"
		hostPub := st.outerHostPubLine
		if st.useRawB64HostKey.Load() {
			hostPub = base64.StdEncoding.EncodeToString(st.outerHostKey.PublicKey().Marshal())
		}
		doc := map[string]any{
			"tunnelId":  "tun-mock-1",
			"clusterId": "euw",
			"endpoints": []map[string]any{
				{
					"id":             "ep-1",
					"connectionMode": "TunnelRelay",
					"clientRelayUri": wsURL,
					"hostPublicKeys": []string{hostPub},
				},
			},
			"ports": []map[string]any{{"portNumber": 16634}},
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(doc)
	})

	mux.HandleFunc("/relay", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "tunnel "+st.connectToken {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		wsConn, err := websocket.Accept(w, r, &websocket.AcceptOptions{
			Subprotocols:       []string{st.subprotocolMode},
			InsecureSkipVerify: true,
		})
		if err != nil {
			return
		}
		wsConn.SetReadLimit(-1)
		netConn := websocket.NetConn(r.Context(), wsConn, websocket.MessageBinary)
		st.mu.Lock()
		st.activeConns = append(st.activeConns, netConn)
		st.mu.Unlock()
		defer netConn.Close()

		if st.subprotocolMode == devTunnelWSProtoV2 {
			st.serveRelayV2(netConn)
			return
		}
		st.serveOuterSSH(netConn)
	})

	st.srv = httptest.NewServer(mux)
	return st
}

func (st *mockDevTunnelStack) DropAllSessions() {
	st.mu.Lock()
	conns := st.activeConns
	st.activeConns = nil
	st.mu.Unlock()
	for _, c := range conns {
		if c != nil {
			_ = c.Close()
		}
	}
}

func (st *mockDevTunnelStack) Close() {
	st.DropAllSessions()
	st.srv.Close()
	st.wg.Wait()
}

func (st *mockDevTunnelStack) TunnelProperties() TunnelProperties {
	return TunnelProperties{
		ConnectAccessToken:     st.connectToken,
		ManagePortsAccessToken: st.manageToken,
		ServiceURI:             st.srv.URL,
		TunnelID:               "tun-mock-1",
		ClusterID:              "euw",
		Domain:                 "euw.devtunnels.ms",
	}
}

func (st *mockDevTunnelStack) serveRelayV2(conn net.Conn) {
	srvCfg := &ssh.ServerConfig{NoClientAuth: true}
	srvCfg.AddHostKey(st.outerHostKey)
	sConn, chans, reqs, err := ssh.NewServerConn(conn, srvCfg)
	if err != nil {
		return
	}
	defer sConn.Close()
	go ssh.DiscardRequests(reqs)
	for nc := range chans {
		if nc.ChannelType() != devTunnelV2StreamChanType {
			_ = nc.Reject(ssh.UnknownChannelType, "unknown")
			continue
		}
		ch, chReqs, err := nc.Accept()
		if err != nil {
			continue
		}
		go ssh.DiscardRequests(chReqs)
		st.wg.Add(1)
		go func() {
			defer st.wg.Done()
			st.serveOuterSSH(NewDeadlineSSHConn(ch, "v2-stream"))
		}()
	}
}

func (st *mockDevTunnelStack) serveOuterSSH(conn net.Conn) {
	srvCfg := &ssh.ServerConfig{NoClientAuth: true}
	srvCfg.AddHostKey(st.outerHostKey)
	sConn, chans, reqs, err := ssh.NewServerConn(conn, srvCfg)
	if err != nil {
		return
	}
	defer sConn.Close()

	// Send Dev Tunnels host-initiated `tcpip-forward` for port 16634 and verify client replies true!
	st.wg.Add(1)
	go func() {
		defer st.wg.Done()
		ok, replyBytes, err := sConn.SendRequest("tcpip-forward", true, ssh.Marshal(tcpipForwardPayload{
			BindAddr: "127.0.0.1",
			BindPort: codespaceRPCPort,
		}))
		if err == nil && ok {
			st.tcpipForwardOK.Store(true)
			if len(replyBytes) == 4 && binary.BigEndian.Uint32(replyBytes) == codespaceRPCPort {
				st.tcpipForwardReplyOk.Store(true)
			}
		}
	}()

	st.wg.Add(1)
	go func() {
		defer st.wg.Done()
		for req := range reqs {
			if req.Type == "RefreshPorts" {
				if req.WantReply {
					_ = req.Reply(true, nil)
				}
				st.mu.Lock()
				exp := st.portExposed
				st.mu.Unlock()
				if exp {
					_, _, _ = sConn.SendRequest("tcpip-forward", true, ssh.Marshal(tcpipForwardPayload{
						BindAddr: "127.0.0.1",
						BindPort: uint32(st.sshdPort),
					}))
				}
				continue
			}
			if req.WantReply {
				_ = req.Reply(false, nil)
			}
		}
	}()

	for nc := range chans {
		if nc.ChannelType() != "forwarded-tcpip" {
			_ = nc.Reject(ssh.UnknownChannelType, "expected forwarded-tcpip")
			continue
		}
		var p forwardedTCPIPPayload
		if err := ssh.Unmarshal(nc.ExtraData(), &p); err != nil {
			_ = nc.Reject(ssh.Prohibited, "bad payload")
			continue
		}
		ch, chReqs, err := nc.Accept()
		if err != nil {
			continue
		}
		go ssh.DiscardRequests(chReqs)
		switch p.ConnectedPort {
		case codespaceRPCPort:
			st.wg.Add(1)
			go func() {
				defer st.wg.Done()
				st.serveH2CGRPC(NewDeadlineSSHConn(ch, "rpc:16634"))
			}()
		case uint32(st.sshdPort):
			st.wg.Add(1)
			go func() {
				defer st.wg.Done()
				st.serveInnerSSHD(NewDeadlineSSHConn(ch, "inner-sshd"))
			}()
		default:
			_ = ch.Close()
		}
	}
}

func (st *mockDevTunnelStack) serveH2CGRPC(conn net.Conn) {
	defer conn.Close()
	h2s := &http2.Server{}
	h2s.ServeConn(conn, &http2.ServeConnOpts{
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path != startSSHServerGRPCPath {
				w.WriteHeader(http.StatusNotFound)
				return
			}
			if r.Header.Get("Authorization") == "Bearer token" {
				st.rpcAuthBearerSeen.Store(true)
			}
			raw, _ := io.ReadAll(r.Body)
			if len(raw) < 5 {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			mLen := int(binary.BigEndian.Uint32(raw[1:5]))
			if 5+mLen <= len(raw) {
				// Decode field 1 (UserPublicKey) from StartRemoteServerRequest.
				msg := raw[5 : 5+mLen]
				if len(msg) > 2 && msg[0] == ((1<<3)|2) {
					strLen, n, err := decodeProtobufVarint(msg[1:])
					if err == nil && 1+n+int(strLen) <= len(msg) {
						pubLine := string(msg[1+n : 1+n+int(strLen)])
						if pk, _, _, _, perr := ssh.ParseAuthorizedKey([]byte(pubLine)); perr == nil {
							st.mu.Lock()
							st.authorizedPubs[string(pk.Marshal())] = true
							st.mu.Unlock()
						}
					}
				}
			}
			rpcAttempt := int(st.rpcCalls.Add(1))
			st.mu.Lock()
			rfn := st.rpcFaultFn
			st.mu.Unlock()
			if rfn != nil {
				gStatus, gMsg, rejMsg := rfn(rpcAttempt)
				if gStatus != "" {
					w.Header().Set("Content-Type", "application/grpc")
					w.Header().Set("Grpc-Status", gStatus)
					w.Header().Set("Grpc-Message", gMsg)
					w.WriteHeader(http.StatusOK)
					return
				}
				if rejMsg != "" {
					var rejPB []byte
					rejPB = append(rejPB, (1<<3)|0, 0) // Result = false
					rejPB = append(rejPB, (4<<3)|2)
					rejPB = encodeProtobufVarint(rejPB, uint64(len(rejMsg)))
					rejPB = append(rejPB, rejMsg...)
					w.Header().Set("Content-Type", "application/grpc")
					w.Header().Set("Trailer", "Grpc-Status, Grpc-Message")
					w.WriteHeader(http.StatusOK)
					_, _ = w.Write(FrameGRPCMessage(rejPB))
					w.Header().Set("Grpc-Status", "0")
					return
				}
			}
			// Encode StartRemoteServerResponse{ Result=true (1), ServerPort="2222" (2, string!), User="codespace" (3) }.
			var respPB []byte
			respPB = append(respPB, (1<<3)|0, 1) // Result = true
			portStr := strconv.Itoa(int(st.sshdPort))
			respPB = append(respPB, (2<<3)|2)
			respPB = encodeProtobufVarint(respPB, uint64(len(portStr)))
			respPB = append(respPB, portStr...)
			userStr := "codespace"
			respPB = append(respPB, (3<<3)|2)
			respPB = encodeProtobufVarint(respPB, uint64(len(userStr)))
			respPB = append(respPB, userStr...)

			w.Header().Set("Content-Type", "application/grpc")
			w.Header().Set("Trailer", "Grpc-Status, Grpc-Message")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write(FrameGRPCMessage(respPB))
			w.Header().Set("Grpc-Status", "0")
		}),
	})
}

func (st *mockDevTunnelStack) serveInnerSSHD(conn net.Conn) {
	defer conn.Close()
	srvCfg := &ssh.ServerConfig{
		PublicKeyCallback: func(c ssh.ConnMetadata, pubKey ssh.PublicKey) (*ssh.Permissions, error) {
			st.mu.Lock()
			ok := st.authorizedPubs[string(pubKey.Marshal())]
			st.mu.Unlock()
			if !ok {
				return nil, errors.New("unauthorized ephemeral key")
			}
			return &ssh.Permissions{}, nil
		},
	}
	srvCfg.AddHostKey(st.innerHostKey)
	sConn, chans, reqs, err := ssh.NewServerConn(conn, srvCfg)
	if err != nil {
		return
	}
	defer sConn.Close()

	st.wg.Add(1)
	go func() {
		defer st.wg.Done()
		for req := range reqs {
			if req.Type == "keepalive@openssh.com" {
				st.keepalivesReceived.Add(1)
				if st.blackholeKeepalive.Load() {
					// Simulate CG-NAT silent blackhole: never reply!
					continue
				}
				if req.WantReply {
					_ = req.Reply(true, nil)
				}
				continue
			}
			if req.WantReply {
				_ = req.Reply(false, nil)
			}
		}
	}()

	for nc := range chans {
		if nc.ChannelType() != "direct-tcpip" {
			_ = nc.Reject(ssh.UnknownChannelType, "expected direct-tcpip")
			continue
		}
		var p directTCPIPPayload
		if err := ssh.Unmarshal(nc.ExtraData(), &p); err != nil {
			_ = nc.Reject(ssh.Prohibited, "bad direct-tcpip")
			continue
		}
		st.mu.Lock()
		st.observedDestHost = append(st.observedDestHost, p.DestAddr)
		st.mu.Unlock()
		ch, chReqs, err := nc.Accept()
		if err != nil {
			continue
		}
		go ssh.DiscardRequests(chReqs)
		st.wg.Add(1)
		go func(c ssh.Channel) {
			defer st.wg.Done()
			defer c.Close()
			buf := make([]byte, 16*1024)
			for {
				n, rerr := c.Read(buf)
				if n > 0 {
					if _, werr := c.Write(buf[:n]); werr != nil {
						return
					}
				}
				if rerr != nil {
					_ = c.CloseWrite()
					return
				}
			}
		}(ch)
	}
}

func makeMockJWT(exp time.Time) string {
	hdr := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"HS256","typ":"JWT"}`))
	pay := base64.RawURLEncoding.EncodeToString([]byte(fmt.Sprintf(`{"exp":%d}`, exp.Unix())))
	return hdr + "." + pay + ".mocksignature"
}

func makeTestPayload(size int, seed byte) []byte {
	b := make([]byte, size)
	for i := range b {
		b[i] = byte((i*31 + int(seed)) & 0xff)
	}
	return b
}

func performSOCKS5DomainEcho(proxyAddr, domain string, port uint16, payload []byte, timeout time.Duration) error {
	c, err := net.DialTimeout("tcp", proxyAddr, timeout)
	if err != nil {
		return err
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(timeout))
	if _, err := c.Write([]byte{0x05, 0x01, 0x00}); err != nil {
		return err
	}
	var m [2]byte
	if _, err := io.ReadFull(c, m[:]); err != nil {
		return err
	}
	if m[0] != 0x05 || m[1] != 0x00 {
		return fmt.Errorf("bad socks5 method %x", m)
	}
	req := make([]byte, 0, 7+len(domain))
	req = append(req, 0x05, 0x01, 0x00, 0x03, byte(len(domain)))
	req = append(req, domain...)
	req = append(req, byte(port>>8), byte(port))
	if _, err := c.Write(req); err != nil {
		return err
	}
	var rep [10]byte
	if _, err := io.ReadFull(c, rep[:]); err != nil {
		return err
	}
	if rep[0] != 0x05 || rep[1] != 0x00 {
		return fmt.Errorf("socks5 connect rejected rep=0x%02x", rep[1])
	}
	if _, err := c.Write(payload); err != nil {
		return err
	}
	if tc, ok := c.(*net.TCPConn); ok {
		_ = tc.CloseWrite()
	}
	got, err := io.ReadAll(c)
	if err != nil {
		return err
	}
	if len(got) != len(payload) || sha256.Sum256(got) != sha256.Sum256(payload) {
		return fmt.Errorf("echo mismatch got=%d want=%d", len(got), len(payload))
	}
	return nil
}

func waitUntilCond(t *testing.T, timeout time.Duration, desc string, cond func() bool) {
	t.Helper()
	dl := time.Now().Add(timeout)
	for time.Now().Before(dl) {
		if cond() {
			return
		}
		time.Sleep(15 * time.Millisecond)
	}
	t.Fatalf("timed out after %s waiting for: %s", timeout, desc)
}

func assertGoroutinesClean(t *testing.T, base int, tol int) {
	t.Helper()
	dl := time.Now().Add(2500 * time.Millisecond)
	for time.Now().Before(dl) {
		runtime.GC()
		if runtime.NumGoroutine() <= base+tol {
			return
		}
		time.Sleep(25 * time.Millisecond)
	}
	t.Fatalf("goroutine leak detected: baseline=%d current=%d (tol=%d)", base, runtime.NumGoroutine(), tol)
}

// =============================================================================
// MT-01: Full In-Process Dev Tunnels Mock (v1 & v2) + Outer SSH + h2c gRPC 16634 + Inner SSH + SOCKS5
// =============================================================================
func TestMT01_InProcessDevTunnelMockEndToEndSOCKS5(t *testing.T) {
	for _, proto := range []string{devTunnelWSProtoV1, devTunnelWSProtoV2} {
		t.Run(proto, func(t *testing.T) {
			baseG := runtime.NumGoroutine()
			stack := startMockDevTunnelStack(t, proto, false)
			defer stack.Close()

			ghSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				_ = json.NewEncoder(w).Encode(map[string]any{
					"name":  "mt01-space",
					"state": "Available",
					"connection": map[string]any{
						"tunnel_properties": stack.TunnelProperties(),
					},
				})
			}))
			defer ghSrv.Close()

			cfg := DefaultConfig()
			cfg.CodespaceName = "mt01-space"
			cfg.GitHubToken = "gho_mocktoken_mt01_secret"
			cfg.GitHubAPIBaseURL = ghSrv.URL
			cfg.LocalPort = 0
			cfg.PoolSize = 2
			cfg.BootQualitySamples = 2
			cfg.BootMicroPayloadCheck = true
			cfg.StopOnExit = false
			cfg.GitHubMinCallSpacing = 0

			resolver := NewAntiPoisonResolver(nil, nil)
			guard := NewGitHubGuard(cfg, nil, nil)
			api := NewGitHubAPIClient(ghSrv.URL, ghSrv.URL, resolver, guard)
			creds := NewCredentialManager(api, cfg.GitHubToken, cfg.CodespaceName)
			hb := NewHeartbeatCoordinator(2 * time.Second)
			defer hb.Close()
			tr := NewDevTunnelSSHTransport(cfg, creds, resolver, hb, nil)

			sup := NewSupervisor(cfg, nil, SupervisorDeps{
				Transport:   tr,
				GitHubGuard: guard,
				PoolHooks: PoolHooks{
					SampleDelay: 10 * time.Millisecond,
					RetryDelay:  20 * time.Millisecond,
				},
			})

			ctx, cancel := context.WithCancel(context.Background())
			done := make(chan error, 1)
			go func() { done <- sup.Run(ctx) }()

			waitUntilCond(t, 5*time.Second, "MT-01 pool 2/2 healthy", func() bool {
				return sup.State() == StateHealthy && sup.AtomicPoolSnapshot().HealthyWorkers == 2
			})

			if !stack.tcpipForwardOK.Load() {
				t.Fatal("MT-01 outer Dev Tunnels SSH did not reply true to host tcpip-forward")
			}
			if !stack.portPutCalled.Load() {
				t.Fatal("MT-01 expected PUT /tunnels/{id}/ports/2222 for unexposed sshd port")
			}

			// Verify remote DNS domain preservation through SOCKS5 ATYP=0x03 -> direct-tcpip!
			payload := makeTestPayload(48*1024, 0x42)
			if err := performSOCKS5DomainEcho(sup.AtomicBoundLocalAddr(), "blocked-domain.example.com", 443, payload, 4*time.Second); err != nil {
				cancel()
				<-done
				t.Fatalf("MT-01 SOCKS5 echo failed: %v", err)
			}

			stack.mu.Lock()
			sawDomain := false
			for _, h := range stack.observedDestHost {
				if h == "blocked-domain.example.com" {
					sawDomain = true
				}
			}
			stack.mu.Unlock()
			if !sawDomain {
				cancel()
				<-done
				t.Fatalf("MT-01 domain name was resolved locally instead of sent verbatim in direct-tcpip: %v", stack.observedDestHost)
			}

			cancel()
			<-done
			hb.Close()
			stack.Close()
			ghSrv.Close()
			assertGoroutinesClean(t, baseG, 10)
		})
	}
}

// =============================================================================
// MT-02: 64-Stream Channel Saturation + PMTU=576 (8 KiB) + 20s<25s Deadlock Freedom
// =============================================================================
func TestMT02_ChannelSaturation64StreamsAndPMTU576AndDeadlockFreedom(t *testing.T) {
	baseG := runtime.NumGoroutine()
	stack := startMockDevTunnelStack(t, devTunnelWSProtoV1, true)
	defer stack.Close()

	ghSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"name":  "mt02-space",
			"state": "Available",
			"connection": map[string]any{
				"tunnel_properties": stack.TunnelProperties(),
			},
		})
	}))
	defer ghSrv.Close()

	cfg := DefaultConfig()
	cfg.CodespaceName = "mt02-space"
	cfg.GitHubToken = "gho_mt02"
	cfg.GitHubAPIBaseURL = ghSrv.URL
	cfg.LocalPort = 0
	cfg.PoolSize = 2
	cfg.MaxActiveConns = 64
	cfg.PerTunnelMaxConns = 32
	cfg.MaxQueuedConns = 128
	cfg.BootQualitySamples = 1
	cfg.BootMicroPayloadCheck = false
	cfg.StopOnExit = false
	cfg.GitHubMinCallSpacing = 0

	// Verify PMTU=576 NAT64 + IPv4 detection & deadlock inequality.
	if !IsPMTU576RelayIP("20.120.56.11:443") || !IsPMTU576RelayIP("[::ffff:20.120.56.11]:443") || !IsPMTU576RelayIP("[64:ff9b::1478:380b]:443") {
		t.Fatal("MT-02 IsPMTU576RelayIP failed NAT64/IPv4-mapped detection")
	}
	if cfg.StreamingPressureIdleTimeout >= cfg.SemaphoreWaitTimeout {
		t.Fatal("MT-02 deadlock-freedom invariant violated")
	}

	resolver := NewAntiPoisonResolver(nil, nil)
	guard := NewGitHubGuard(cfg, nil, nil)
	api := NewGitHubAPIClient(ghSrv.URL, ghSrv.URL, resolver, guard)
	creds := NewCredentialManager(api, cfg.GitHubToken, cfg.CodespaceName)
	tr := NewDevTunnelSSHTransport(cfg, creds, resolver, nil, nil)

	dir := t.TempDir()
	metricsPath := filepath.Join(dir, "mt02_metrics.ndjson")
	metrics, err := NewMetricsEmitter(metricsPath, "mt02")
	if err != nil {
		t.Fatalf("MT-02 metrics: %v", err)
	}

	// Wrap transport so WANRemote reports NAT64 PMTU=576 address -> activates 8 KiB copy buffer pool!
	pmtuTr := &pmtuOverrideTransport{inner: tr, wan: "[64:ff9b::1478:380b]:443"}
	sup := NewSupervisor(cfg, nil, SupervisorDeps{
		Transport:   pmtuTr,
		Metrics:     metrics,
		GitHubGuard: guard,
	})

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- sup.Run(ctx) }()

	waitUntilCond(t, 5*time.Second, "MT-02 2/2 pool healthy", func() bool {
		return sup.State() == StateHealthy && sup.AtomicPoolSnapshot().HealthyWorkers == 2
	})

	addr := sup.AtomicBoundLocalAddr()
	const totalClients = 64
	payload := makeTestPayload(16*1024, 0x55)
	var okCnt atomic.Int64
	var wg sync.WaitGroup
	gate := make(chan struct{})
	for i := 0; i < totalClients; i++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			<-gate
			if err := performSOCKS5DomainEcho(addr, fmt.Sprintf("h%d.example.com", id), 443, payload, 10*time.Second); err == nil {
				okCnt.Add(1)
			}
		}(i)
	}
	close(gate)
	wg.Wait()

	if okCnt.Load() != totalClients {
		cancel()
		<-done
		t.Fatalf("MT-02 expected 64/64 multiplexed SSH channels OK, got %d/64", okCnt.Load())
	}

	cancel()
	<-done
	_ = metrics.Close()

	// Verify 8192B PMTU=576 copy buffer path activated in metrics.
	rawMetrics, _ := os.ReadFile(metricsPath)
	if !strings.Contains(string(rawMetrics), `"copy_buffer_bytes":8192`) {
		t.Fatalf("MT-02 expected adaptive 8192B PMTU=576 copy buffer in metrics")
	}

	stack.Close()
	ghSrv.Close()
	assertGoroutinesClean(t, baseG, 12)
}

type pmtuOverrideTransport struct {
	inner WorkerTransport
	wan   string
}

func (p *pmtuOverrideTransport) Connect(ctx context.Context, workerID string) (WorkerSession, error) {
	s, err := p.inner.Connect(ctx, workerID)
	if err != nil {
		return nil, err
	}
	return &pmtuOverrideSession{WorkerSession: s, wan: p.wan}, nil
}

type pmtuOverrideSession struct {
	WorkerSession
	wan string
}

func (s *pmtuOverrideSession) WANRemote() string   { return s.wan }
func (s *pmtuOverrideSession) PMTU576Active() bool { return IsPMTU576RelayIP(s.wan) }

// =============================================================================
// MT-03: Generation-Guarded DeadlineSSHConn (-race stress + stale timer safety)
// =============================================================================
func TestMT03_DeadlineSSHConnRaceAndGenerationGuard(t *testing.T) {
	baseG := runtime.NumGoroutine()

	// 1. Direct generation-guard proof: stale onReadTimeout(oldGen) racing with extended deadline MUST NOT close stream!
	fch := newFakeSSHChannel()
	dc := NewDeadlineSSHConn(fch, "test:443")

	_ = dc.SetReadDeadline(time.Now().Add(40 * time.Millisecond))
	dc.mu.Lock()
	staleGen := dc.readGen
	dc.mu.Unlock()

	// Extend deadline to 10s (bumps readGen -> staleGen+1), then manually fire stale callback!
	_ = dc.SetReadDeadline(time.Now().Add(10 * time.Second))
	dc.onReadTimeout(staleGen)

	if fch.closed.Load() {
		t.Fatal("MT-03 stale readGen timer callback closed freshly extended stream!")
	}
	// Stream must still read data cleanly.
	fch.inCh <- []byte("alive-after-stale-timer")
	buf := make([]byte, 32)
	n, err := dc.Read(buf)
	if err != nil || string(buf[:n]) != "alive-after-stale-timer" {
		t.Fatalf("MT-03 read after stale timer failed: n=%d err=%v", n, err)
	}

	// 2. Concurrent -race storm: SetReadDeadline / SetWriteDeadline / Read / Write / CloseWrite / Close.
	var wg sync.WaitGroup
	stop := make(chan struct{})
	wg.Add(3)
	go func() {
		defer wg.Done()
		for i := 0; i < 400; i++ {
			_ = dc.SetReadDeadline(time.Now().Add(200 * time.Millisecond))
			_ = dc.SetWriteDeadline(time.Now().Add(200 * time.Millisecond))
			if i%50 == 0 {
				_ = dc.SetDeadline(time.Time{})
			}
		}
		close(stop)
	}()
	go func() {
		defer wg.Done()
		for {
			select {
			case <-stop:
				return
			default:
				_, _ = dc.Write([]byte("ping"))
			}
		}
	}()
	go func() {
		defer wg.Done()
		var tmp [16]byte
		for {
			select {
			case <-stop:
				return
			default:
				select {
				case fch.inCh <- []byte("pong"):
				default:
				}
				_, _ = dc.Read(tmp[:])
			}
		}
	}()
	wg.Wait()
	_ = dc.CloseWrite()
	if !fch.eofSent.Load() {
		t.Fatal("MT-03 CloseWrite did not propagate SSH_MSG_CHANNEL_EOF")
	}
	_ = dc.Close()

	// 3. Real timeout returns net.Error with Timeout()==true.
	fch2 := newFakeSSHChannel()
	dc2 := NewDeadlineSSHConn(fch2, "timeout:443")
	_ = dc2.SetReadDeadline(time.Now().Add(30 * time.Millisecond))
	_, rErr := dc2.Read(buf)
	var ne net.Error
	if !errors.As(rErr, &ne) || !ne.Timeout() {
		t.Fatalf("MT-03 expected net.Error Timeout()=true, got %v", rErr)
	}
	_ = dc2.Close()

	assertGoroutinesClean(t, baseG, 4)
}

type fakeSSHChannel struct {
	inCh    chan []byte
	closeCh chan struct{}
	closed  atomic.Bool
	eofSent atomic.Bool
	once    sync.Once
}

func newFakeSSHChannel() *fakeSSHChannel {
	return &fakeSSHChannel{
		inCh:    make(chan []byte, 16),
		closeCh: make(chan struct{}),
	}
}

func (f *fakeSSHChannel) Read(b []byte) (int, error) {
	select {
	case data := <-f.inCh:
		return copy(b, data), nil
	case <-f.closeCh:
		return 0, io.EOF
	}
}

func (f *fakeSSHChannel) Write(b []byte) (int, error) {
	if f.closed.Load() {
		return 0, io.ErrClosedPipe
	}
	return len(b), nil
}

func (f *fakeSSHChannel) Close() error {
	f.once.Do(func() {
		f.closed.Store(true)
		close(f.closeCh)
	})
	return nil
}

func (f *fakeSSHChannel) CloseWrite() error {
	f.eofSent.Store(true)
	return nil
}

func (f *fakeSSHChannel) SendRequest(string, bool, []byte) (bool, error) { return true, nil }
func (f *fakeSSHChannel) Stderr() io.ReadWriter                          { return bytes.NewBuffer(nil) }

// =============================================================================
// MT-04: SOCKS5 Instant UDP/BIND Reject (0x07) & Self-Loop Protection (0x02)
// =============================================================================
func TestMT04_SOCKS5UDPRejectAndSelfLoopProtection(t *testing.T) {
	cfg := DefaultConfig()
	cfg.LocalPort = 0
	cfg.CodespaceName = "mt04-space"

	px := NewPooledProxyServer(cfg, nil, nil, nil)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	addr, err := px.Start(ctx)
	if err != nil {
		t.Fatalf("MT-04 proxy start: %v", err)
	}
	defer px.Stop(true)
	boundPort := px.BoundPort()

	sendRawReq := func(cmd byte, hostIP [4]byte, port uint16) byte {
		c, derr := net.DialTimeout("tcp", addr, time.Second)
		if derr != nil {
			t.Fatalf("MT-04 dial: %v", derr)
		}
		defer c.Close()
		_ = c.SetDeadline(time.Now().Add(time.Second))
		_, _ = c.Write([]byte{0x05, 0x01, 0x00})
		var m [2]byte
		_, _ = io.ReadFull(c, m[:])
		req := []byte{0x05, cmd, 0x00, 0x01, hostIP[0], hostIP[1], hostIP[2], hostIP[3], byte(port >> 8), byte(port)}
		_, _ = c.Write(req)
		var rep [10]byte
		if _, rerr := io.ReadFull(c, rep[:]); rerr != nil {
			t.Fatalf("MT-04 read reply: %v", rerr)
		}
		return rep[1]
	}

	// UDP ASSOCIATE (0x03) -> instant REP=0x07
	start := time.Now()
	if rep := sendRawReq(socks5CmdUDPAssoc, [4]byte{1, 1, 1, 1}, 443); rep != socks5RepCmdNotSupported {
		t.Fatalf("MT-04 UDP ASSOCIATE expected REP=0x07, got 0x%02x", rep)
	}
	if time.Since(start) > 100*time.Millisecond {
		t.Fatalf("MT-04 UDP reject too slow: %s", time.Since(start))
	}
	// BIND (0x02) -> instant REP=0x07
	if rep := sendRawReq(socks5CmdBind, [4]byte{1, 1, 1, 1}, 443); rep != socks5RepCmdNotSupported {
		t.Fatalf("MT-04 BIND expected REP=0x07, got 0x%02x", rep)
	}
	// Self-loop 127.0.0.1:<boundPort> -> instant REP=0x02
	if rep := sendRawReq(socks5CmdConnect, [4]byte{127, 0, 0, 1}, boundPort); rep != socks5RepNotAllowed {
		t.Fatalf("MT-04 self-loop expected REP=0x02, got 0x%02x", rep)
	}
}

// =============================================================================
// Lightweight In-Memory Mock WorkerTransport for Pool/Handover/Idle/Hysteresis Chaos Tests
// =============================================================================

type mockTransport struct {
	connects atomic.Int64
	mu       sync.Mutex
	onConn   func(workerID string, seq int64) (*mockWorkerSession, error)
}

func (m *mockTransport) Connect(ctx context.Context, workerID string) (WorkerSession, error) {
	n := m.connects.Add(1)
	m.mu.Lock()
	fn := m.onConn
	m.mu.Unlock()
	if fn != nil {
		return fn(workerID, n)
	}
	return newMockWorkerSession("20.93.53.155:443"), nil
}

type mockWorkerSession struct {
	wan       string
	doneCh    chan error
	once      sync.Once
	keepalive func(ctx context.Context) error
}

func newMockWorkerSession(wan string) *mockWorkerSession {
	return &mockWorkerSession{
		wan:    wan,
		doneCh: make(chan error, 1),
	}
}

func (s *mockWorkerSession) DialTarget(ctx context.Context, host string, port uint16) (net.Conn, error) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, err
	}
	go func() {
		defer ln.Close()
		c, aerr := ln.Accept()
		if aerr != nil {
			return
		}
		defer c.Close()
		_, _ = io.Copy(c, c)
		if tc, ok := c.(*net.TCPConn); ok {
			_ = tc.CloseWrite()
		}
	}()
	return (&net.Dialer{Timeout: 2 * time.Second}).DialContext(ctx, "tcp", ln.Addr().String())
}

func (s *mockWorkerSession) SendKeepalive(ctx context.Context) error {
	if s.keepalive != nil {
		return s.keepalive(ctx)
	}
	return nil
}

func (s *mockWorkerSession) WANRemote() string   { return s.wan }
func (s *mockWorkerSession) PMTU576Active() bool { return IsPMTU576RelayIP(s.wan) }
func (s *mockWorkerSession) Done() <-chan error  { return s.doneCh }
func (s *mockWorkerSession) Close() error {
	s.once.Do(func() {
		s.doneCh <- net.ErrClosed
		close(s.doneCh)
	})
	return nil
}

// =============================================================================
// MT-05: Network Handover Flap Storm + Trailing-Edge Debounce + PAUSED_OFFLINE
// =============================================================================
func TestMT05_NetworkHandoverFlapStormAndPausedOffline(t *testing.T) {
	baseG := runtime.NumGoroutine()
	tr := &mockTransport{}

	cfg := DefaultConfig()
	cfg.CodespaceName = "mt05-space"
	cfg.LocalPort = 0
	cfg.PoolSize = 2
	cfg.BootQualitySamples = 1
	cfg.BootMicroPayloadCheck = false
	cfg.StopOnExit = false
	cfg.NetworkDebounceInterval = 120 * time.Millisecond
	cfg.BackoffMin = 30 * time.Millisecond
	cfg.BackoffMax = 60 * time.Millisecond
	cfg.GitHubMinCallSpacing = 0

	ctrl := NewSessionController(cfg, ControllerCallbacks{}, ControllerOverrides{
		TransportFactory: func(_ Config, _ *CredentialManager, _ *AntiPoisonResolver, _ *HeartbeatCoordinator, _ *EventLogger) WorkerTransport {
			return tr
		},
		PoolHooks: PoolHooks{
			ProbeFunc: func(_ context.Context, _ WorkerSession, _ string, _ time.Duration) (time.Duration, error) {
				return 120 * time.Millisecond, nil
			},
		},
		SnapshotInterval: 50 * time.Millisecond,
	})
	ctrl.Start()
	defer ctrl.StopAndWait(4 * time.Second)

	waitUntilCond(t, 4*time.Second, "MT-05 RUNNING 2/2", func() bool {
		s := ctrl.Snapshot()
		return s.State == CtrlRunning && s.HealthyWorkers == 2
	})

	// Fire 15 rapid network flap callbacks within 30ms ending in "none" -> debouncer collapses to 1 PAUSED_OFFLINE!
	for i := 0; i < 14; i++ {
		if i%2 == 0 {
			ctrl.NotifyNetworkChange("wifi", false)
		} else {
			ctrl.NotifyNetworkChange("cellular", true)
		}
	}
	ctrl.NotifyNetworkChange("none", false)

	waitUntilCond(t, 2*time.Second, "MT-05 enters PAUSED_OFFLINE", func() bool {
		return ctrl.Snapshot().State == CtrlPausedOffline
	})
	connCountOffline := tr.connects.Load()
	time.Sleep(250 * time.Millisecond)
	if tr.connects.Load() != connCountOffline {
		t.Fatalf("MT-05 workers attempted reconnects while PAUSED_OFFLINE: before=%d after=%d", connCountOffline, tr.connects.Load())
	}

	// Restore on cellular -> cleanly resumes to 2/2 HEALTHY with GuardCalls5Min <= 6!
	ctrl.NotifyNetworkChange("cellular", true)
	waitUntilCond(t, 4*time.Second, "MT-05 recovers to RUNNING 2/2 on cellular", func() bool {
		s := ctrl.Snapshot()
		return s.State == CtrlRunning && s.HealthyWorkers == 2 && s.NetworkType == "cellular"
	})
	if gs := ctrl.Guard().CachedSnapshot(); gs.CallsLast5Min > 6 {
		t.Fatalf("MT-05 WAF budget exceeded: %d > 6", gs.CallsLast5Min)
	}

	ctrl.StopAndWait(4 * time.Second)
	assertGoroutinesClean(t, baseG, 10)
}

// =============================================================================
// MT-06: Adaptive Idle Scaling (ACTIVE -> IDLE_LIGHT -> IDLE_DEEP 2->1) & 0ms Wake-Up
// =============================================================================
func TestMT06_AdaptiveIdleScalingAndZeroMSWakeUp(t *testing.T) {
	baseG := runtime.NumGoroutine()
	tr := &mockTransport{}

	cfg := DefaultConfig()
	cfg.CodespaceName = "mt06-space"
	cfg.LocalPort = 0
	cfg.PoolSize = 2
	cfg.BootQualitySamples = 1
	cfg.BootMicroPayloadCheck = false
	cfg.StopOnExit = false
	cfg.EnableIdleParking = true
	cfg.IdleLightAfter = 120 * time.Millisecond
	cfg.IdleDeepAfter = 300 * time.Millisecond
	cfg.IdleMinActiveDwell = 50 * time.Millisecond
	cfg.GitHubMinCallSpacing = 0

	sup := NewSupervisor(cfg, nil, SupervisorDeps{
		Transport: tr,
		PoolHooks: PoolHooks{
			ProbeFunc: func(_ context.Context, _ WorkerSession, _ string, _ time.Duration) (time.Duration, error) {
				return 110 * time.Millisecond, nil
			},
		},
	})
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- sup.Run(ctx) }()

	waitUntilCond(t, 4*time.Second, "MT-06 initial 2/2 HEALTHY", func() bool {
		return sup.State() == StateHealthy && sup.AtomicPoolSnapshot().HealthyWorkers == 2
	})

	// Wait for IDLE_DEEP -> worker #2 parks cleanly with 0 failovers & 0 slow-lane evictions!
	waitUntilCond(t, 3*time.Second, "MT-06 enters IDLE_DEEP and parks tunnel-2", func() bool {
		ps := sup.AtomicPoolSnapshot()
		return ps.PowerState == PowerIdleDeep && ps.HealthyWorkers == 1 && ps.ParkedWorkers == 1
	})
	psIdle := sup.AtomicPoolSnapshot()
	if psIdle.TotalFailovers != 0 || psIdle.SlowLaneEvictions != 0 {
		cancel()
		<-done
		t.Fatalf("MT-06 IDLE_DEEP parking falsely triggered failover/eviction: %+v", psIdle)
	}

	// First incoming SOCKS5 packet succeeds IMMEDIATELY (0ms wake-up) over tunnel-1 AND unparks tunnel-2!
	start := time.Now()
	if err := performSOCKS5DomainEcho(sup.AtomicBoundLocalAddr(), "wake.example.com", 443, []byte("hello-wake"), 2*time.Second); err != nil {
		cancel()
		<-done
		t.Fatalf("MT-06 wake-up transfer failed: %v", err)
	}
	if time.Since(start) > 500*time.Millisecond {
		cancel()
		<-done
		t.Fatalf("MT-06 wake-up transfer stalled (%s) instead of instant tunnel-1 burst", time.Since(start))
	}

	waitUntilCond(t, 4*time.Second, "MT-06 tunnel-2 unparked back to 2/2 HEALTHY", func() bool {
		ps := sup.AtomicPoolSnapshot()
		return ps.PowerState == PowerActive && ps.HealthyWorkers == 2 && ps.ParkedWorkers == 0
	})

	cancel()
	<-done
	assertGoroutinesClean(t, baseG, 10)
}

// =============================================================================
// MT-09: GitHub API Cold-Boot Adaptive Polling (<=4 calls) + Singleflight JWT Refresh + 403 Billing Isolation
// =============================================================================
func TestMT09_GitHubAPIColdBootAndSingleflightJWTRefresh(t *testing.T) {
	var getCalls atomic.Int32
	var startCalls atomic.Int32
	expTime := time.Now().Add(90 * time.Minute).Truncate(time.Second)
	jwt := makeMockJWT(expTime)

	// 1. Local zero-API JWT `exp` parser check.
	parsedExp, ok := ParseJWTExpiryLocally(jwt)
	if !ok || !parsedExp.Equal(expTime.UTC()) {
		t.Fatalf("MT-09 ParseJWTExpiryLocally mismatch: got=%v ok=%v want=%v", parsedExp, ok, expTime)
	}

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/start"):
			startCalls.Add(1)
			_ = json.NewEncoder(w).Encode(map[string]any{"name": "cold-cs", "state": "Starting"})
		case r.Method == http.MethodGet && strings.Contains(r.URL.Path, "/user/codespaces/cold-cs"):
			n := getCalls.Add(1)
			state := "Shutdown"
			if n == 2 {
				state = "Starting"
			} else if n >= 3 {
				state = "Available"
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"name":  "cold-cs",
				"state": state,
				"connection": map[string]any{
					"tunnel_properties": map[string]any{
						"connect_access_token": jwt,
						"tunnel_id":            "tun-cold",
						"service_uri":          "https://euw.rel.tunnels.api.visualstudio.com",
					},
				},
			})
		case r.Method == http.MethodGet && r.URL.Path == "/user/codespaces":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"codespaces": []map[string]any{{
					"name": "cold-cs", "state": "Available",
					"owner":   map[string]any{"login": "octo"},
					"machine": map[string]any{"name": "basic", "display_name": "2 cores", "cpus": 2, "memory_in_bytes": int64(8) << 30},
				}},
			})
		case strings.Contains(r.URL.Path, "/billing/usage"):
			w.WriteHeader(http.StatusForbidden)
			_, _ = w.Write([]byte(`{"message":"Resource not accessible by integration (missing billing scope)"}`))
		case r.URL.Path == "/login/device/code":
			_ = json.NewEncoder(w).Encode(map[string]any{"device_code": "dc-1", "user_code": "ABCD-1234", "verification_uri": "https://github.com/login/device", "expires_in": 900, "interval": 5})
		case r.URL.Path == "/login/oauth/access_token":
			_ = json.NewEncoder(w).Encode(map[string]any{"access_token": "gho_device_flow_ok", "token_type": "bearer", "scope": "codespace"})
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	cfg := DefaultConfig()
	cfg.CodespaceName = "cold-cs"
	cfg.GitHubMinCallSpacing = 0
	guard := NewGitHubGuard(cfg, nil, nil)
	api := NewGitHubAPIClient(srv.URL, srv.URL, NewAntiPoisonResolver(nil, nil), guard)
	api.SetColdPollDelays([]time.Duration{15 * time.Millisecond, 15 * time.Millisecond})

	// 2. Singleflight concurrent cold boot across 2 workers -> strictly <= 4 API calls total!
	creds := NewCredentialManager(api, "gho_test", "cold-cs")
	var wg sync.WaitGroup
	errs := make(chan error, 2)
	for i := 0; i < 2; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			p, err := creds.Get(context.Background(), false)
			if err != nil || p.TunnelID != "tun-cold" {
				errs <- fmt.Errorf("creds.Get err=%v p=%+v", err, p)
			}
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatal(err)
	}
	totalColdCalls := int(getCalls.Load() + startCalls.Load())
	if totalColdCalls > 4 || startCalls.Load() != 1 {
		t.Fatalf("MT-09 cold boot exceeded 4 calls or raced /start: get=%d start=%d", getCalls.Load(), startCalls.Load())
	}

	// Subsequent call hits cached valid JWT with 0 network calls!
	before := getCalls.Load()
	if _, err := creds.Get(context.Background(), false); err != nil || getCalls.Load() != before {
		t.Fatalf("MT-09 cached JWT triggered unexpected API call")
	}

	// 3. OAuth Device Flow + Quota 403 billing isolation (0 WAF cooldown).
	dStart, err := api.StartDeviceAuth(context.Background(), "cid-123")
	if err != nil || dStart.UserCode != "ABCD-1234" {
		t.Fatalf("MT-09 StartDeviceAuth failed: %+v err=%v", dStart, err)
	}
	dPoll, err := api.PollDeviceAuth(context.Background(), "cid-123", dStart.DeviceCode)
	if err != nil || dPoll.Status != "authorized" || dPoll.AccessToken != "gho_device_flow_ok" {
		t.Fatalf("MT-09 PollDeviceAuth failed: %+v err=%v", dPoll, err)
	}
	qInfo, err := api.CheckQuota(context.Background(), "gho_test", "cold-cs")
	if err != nil || qInfo.CPUs != 2 || qInfo.BillingAvailable || guard.CachedSnapshot().CooldownRemainingMS != 0 {
		t.Fatalf("MT-09 CheckQuota 403 isolation failed: q=%+v err=%v cooldown=%d", qInfo, err, guard.CachedSnapshot().CooldownRemainingMS)
	}
}

// =============================================================================
// MT-10: Anti-Poisoning DNS Resolver (10.10.34.x -> RFC 8484 DoH Fallback) & NAT64 PMTU
// =============================================================================
func TestMT10_DNSPoisoningDetectionAndDoHFallback(t *testing.T) {
	// Mock RFC 8484 wire-format DoH server returning clean public IP 140.82.121.4.
	var dohHits atomic.Int32
	dohSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		dohHits.Add(1)
		q, _ := io.ReadAll(r.Body)
		if len(q) < 12 {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		// Echo query header with QR=1, ANCOUNT=1 + answer A record 140.82.121.4.
		resp := append([]byte(nil), q...)
		resp[2] = 0x81
		resp[3] = 0x80
		binary.BigEndian.PutUint16(resp[6:8], 1)
		// Pointer to QNAME at offset 12 (0xC00C), TYPE=A(1), CLASS=IN(1), TTL=60, RDLEN=4, IP=140.82.121.4
		resp = append(resp, 0xc0, 0x0c, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x3c, 0x00, 0x04, 140, 82, 121, 4)
		w.Header().Set("Content-Type", "application/dns-message")
		_, _ = w.Write(resp)
	}))
	defer dohSrv.Close()

	// Poisoned system resolver returning Iranian sinkhole 10.10.34.35!
	poisonedSys := func(_ context.Context, _ string) ([]net.IP, error) {
		return []net.IP{net.ParseIP("10.10.34.35")}, nil
	}
	res := NewAntiPoisonResolver([]string{dohSrv.URL}, poisonedSys)
	ips, usedDoH, err := res.ResolveHost(context.Background(), "api.github.com")
	if err != nil || !usedDoH || dohHits.Load() < 1 {
		t.Fatalf("MT-10 expected DoH fallback on 10.10.34.35 poisoning: ips=%v usedDoH=%v hits=%d err=%v", ips, usedDoH, dohHits.Load(), err)
	}
	if len(ips) == 0 || ips[0].String() != "140.82.121.4" {
		t.Fatalf("MT-10 unexpected resolved IP: %v", ips)
	}

	// Verify NAT64 PMTU=576 matrix.
	for _, tc := range []struct {
		ep   string
		want bool
	}{
		{"20.120.56.11:443", true},
		{"[::ffff:20.120.56.11]:443", true},
		{"[64:ff9b::1478:380b]:443", true},
		{"1.1.1.1:443", false},
		{"[2606:4700:4700::1111]:443", false},
	} {
		if got := IsPMTU576RelayIP(tc.ep); got != tc.want {
			t.Fatalf("MT-10 IsPMTU576RelayIP(%q)=%v, want %v", tc.ep, got, tc.want)
		}
	}
}

// =============================================================================
// MT-11: SSH Keepalive Watchdog (Silent CG-NAT Blackhole) & Phase-Locked HeartbeatCoordinator
// =============================================================================
func TestMT11_SSHKeepaliveWatchdogAndPhaseLockedHeartbeat(t *testing.T) {
	baseG := runtime.NumGoroutine()
	stack := startMockDevTunnelStack(t, devTunnelWSProtoV1, true)
	defer stack.Close()

	ghSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"name":  "mt11-space",
			"state": "Available",
			"connection": map[string]any{
				"tunnel_properties": stack.TunnelProperties(),
			},
		})
	}))
	defer ghSrv.Close()

	cfg := DefaultConfig()
	cfg.CodespaceName = "mt11-space"
	cfg.GitHubToken = "gho_mt11"
	cfg.SSHServerAliveInterval = 1
	cfg.SSHServerAliveCountMax = 2
	cfg.GitHubMinCallSpacing = 0

	hb := NewHeartbeatCoordinator(150 * time.Millisecond)
	defer hb.Close()

	// Verify HeartbeatCoordinator phase-locks 2 subscribers within <25ms.
	ch1, unsub1 := hb.Subscribe()
	ch2, unsub2 := hb.Subscribe()
	defer unsub1()
	defer unsub2()
	var t1, t2 time.Time
	var pwg sync.WaitGroup
	pwg.Add(2)
	go func() { defer pwg.Done(); <-ch1; t1 = time.Now() }()
	go func() { defer pwg.Done(); <-ch2; t2 = time.Now() }()
	pwg.Wait()
	if diff := t1.Sub(t2); diff < -25*time.Millisecond || diff > 25*time.Millisecond {
		t.Fatalf("MT-11 HeartbeatCoordinator not phase-locked: delta=%s", diff)
	}

	// Verify keepalive@openssh.com watchdog detects silent CG-NAT blackhole and terminates session cleanly.
	resolver := NewAntiPoisonResolver(nil, nil)
	api := NewGitHubAPIClient(ghSrv.URL, ghSrv.URL, resolver, NewGitHubGuard(cfg, nil, nil))
	creds := NewCredentialManager(api, cfg.GitHubToken, cfg.CodespaceName)
	tr := NewDevTunnelSSHTransport(cfg, creds, resolver, hb, nil)

	sess, err := tr.Connect(context.Background(), "tunnel-1")
	if err != nil {
		t.Fatalf("MT-11 Connect: %v", err)
	}
	waitUntilCond(t, 2*time.Second, "MT-11 initial keepalive received", func() bool {
		return stack.keepalivesReceived.Load() >= 1
	})

	// Trigger silent CG-NAT blackhole (server stops replying to keepalives).
	stack.blackholeKeepalive.Store(true)
	select {
	case <-sess.Done():
	case <-time.After(4 * time.Second):
		_ = sess.Close()
		t.Fatal("MT-11 keepalive watchdog failed to detect silent CG-NAT blackhole")
	}
	_ = sess.Close()
	hb.Close()
	stack.Close()
	ghSrv.Close()
	assertGoroutinesClean(t, baseG, 8)
}

// =============================================================================
// MT-12: Schmitt-Trigger Hysteresis, Guard-Gated Slow-Lane Eviction & IsGitHubHost Guard
// =============================================================================
func TestMT12_SchmittHysteresisAndSlowLaneEvictionInProcess(t *testing.T) {
	if _, _, err := MeasureUnderlayBaseline(context.Background(), []string{"api.github.com:443"}, 100*time.Millisecond); err == nil {
		t.Fatal("MT-12 MeasureUnderlayBaseline allowed api.github.com")
	}

	cfg := DefaultConfig()
	cfg.PoolSize = 2
	cfg.HysteresisDwellWindow = 5 * time.Second
	cfg.HysteresisRelMargin = 0.30
	cfg.HysteresisAbsMargin = 100 * time.Millisecond
	cfg.SlowLaneEvictRatio = 3.5
	cfg.SlowLaneEvictWindow = 10 * time.Second
	cfg.GitHubMinCallSpacing = 0

	now := time.Date(2026, 11, 23, 12, 0, 0, 0, time.UTC)
	guard := NewGitHubGuard(cfg, nil, nil)
	guard.nowFn = func() time.Time { return now }

	pool := NewTunnelPool(cfg, &mockTransport{}, nil, nil, guard, PoolHooks{})
	pool.SetUnderlayBaselineMS(200.0)
	w1 := pool.workers[0]
	w2 := pool.workers[1]
	w1.setState(TunnelHealthy)
	w2.setState(TunnelDegraded) // BUG-05 parity: TunnelDegraded slow lanes must also be evicted!
	w1.SetEWMARTT(240 * time.Millisecond)
	w2.SetEWMARTT(4200 * time.Millisecond) // rho = 21.0x

	// Engage 429 cooldown -> CheckSlowLaneEviction MUST divert without destructive eviction!
	guard.RecordFailure("HTTP 429 Too Many Requests\nRetry-After: 60")
	pool.CheckSlowLaneEviction(now)
	if n := pool.CheckSlowLaneEviction(now.Add(15 * time.Second)); n != 0 || !w2.IsSlowLaneDegraded() || w2.IsEvictionTriggered() {
		t.Fatalf("MT-12 expected deferred eviction during 429 cooldown: n=%d slowFlag=%v trig=%v",
			n, w2.IsSlowLaneDegraded(), w2.IsEvictionTriggered())
	}

	// Advance past 429 cooldown -> deferred eviction fires cleanly!
	now = now.Add(75 * time.Second)
	if n := pool.CheckSlowLaneEviction(now); n != 1 || !w2.IsEvictionTriggered() {
		t.Fatalf("MT-12 expected deferred eviction to fire after cooldown: n=%d trig=%v", n, w2.IsEvictionTriggered())
	}

	// Verify Schmitt-trigger dwell anti-flapping.
	w2.setState(TunnelHealthy)
	w2.SetSlowLaneDegraded(false)
	w2.SetEWMARTT(1200 * time.Millisecond)
	pool.EvaluateRoutingMode(now)
	pool.EvaluateRoutingMode(now.Add(4 * time.Second))
	if m, _ := pool.RoutingMode(); m != "balanced" {
		t.Fatalf("MT-12 promoted primary before 5s dwell: %s", m)
	}
	pool.EvaluateRoutingMode(now.Add(6 * time.Second))
	if m, pri := pool.RoutingMode(); m != "primary_preferred" || pri != w1.ID() {
		t.Fatalf("MT-12 expected primary_preferred on %s, got mode=%s pri=%s", w1.ID(), m, pri)
	}
}

// =============================================================================
// MT-13: Android Doze Suspend-to-RAM Clock-Jump Detector (wallDelta - monoDelta > 14s)
// =============================================================================
func TestMT13_SuspendToRAMClockJumpDetection(t *testing.T) {
	baseG := runtime.NumGoroutine()
	var suspendProbeHit atomic.Int32
	var jumpInjected atomic.Bool

	tr := &mockTransport{
		onConn: func(workerID string, seq int64) (*mockWorkerSession, error) {
			s := newMockWorkerSession("20.93.53.155:443")
			s.keepalive = func(_ context.Context) error {
				if jumpInjected.Load() && seq <= 2 {
					suspendProbeHit.Add(1)
					return errors.New("cgnat dropped during suspend")
				}
				return nil
			}
			return s, nil
		},
	}

	var wallOffsetNS atomic.Int64
	cfg := DefaultConfig()
	cfg.CodespaceName = "mt13-space"
	cfg.LocalPort = 0
	cfg.PoolSize = 2
	cfg.BootQualitySamples = 1
	cfg.BootMicroPayloadCheck = false
	cfg.StopOnExit = false
	cfg.ProbeInterval = 30 * time.Second // Long normal interval proves suspend jump woke it early!
	cfg.SuspendJumpThreshold = 14 * time.Second
	cfg.BackoffMin = 30 * time.Millisecond
	cfg.BackoffMax = 60 * time.Millisecond

	sup := NewSupervisor(cfg, nil, SupervisorDeps{
		Transport: tr,
		PoolHooks: PoolHooks{
			ProbeFunc: func(_ context.Context, _ WorkerSession, _ string, _ time.Duration) (time.Duration, error) {
				return 100 * time.Millisecond, nil
			},
			ClockHook: func() (time.Time, int64) {
				now := time.Now()
				return now, now.UnixNano() + wallOffsetNS.Load()
			},
		},
	})
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- sup.Run(ctx) }()

	waitUntilCond(t, 4*time.Second, "MT-13 initial 2/2 HEALTHY", func() bool {
		return sup.State() == StateHealthy && sup.AtomicPoolSnapshot().HealthyWorkers == 2
	})

	// Simulate 25-second Doze Suspend-to-RAM (wall clock jumps +25s while monotonic clock stays steady).
	jumpInjected.Store(true)
	wallOffsetNS.Store(int64(25 * time.Second))

	waitUntilCond(t, 3*time.Second, "MT-13 suspend clock-jump triggered immediate keepalive + reconnect on BOTH workers", func() bool {
		return suspendProbeHit.Load() >= 2 && tr.connects.Load() >= 4
	})

	cancel()
	<-done
	assertGoroutinesClean(t, baseG, 8)
}

// =============================================================================
// MT-14: Secret Token Redaction, Rotating Flash Log Cap & SetAppForeground Throttle
// =============================================================================
func TestMT14_TokenRedactionLogRotationAndAppForegroundThrottle(t *testing.T) {
	dir := t.TempDir()
	logPath := filepath.Join(dir, "rot.log")

	// Small 4 KiB rotation threshold to verify size-capped flash log rotation.
	logger, err := NewEventLogger(logPath, 4096)
	if err != nil {
		t.Fatalf("MT-14 NewEventLogger: %v", err)
	}
	rb := NewTerminalRingBuffer()
	logger.SetObserver(func(rec LogRecord) {
		sev, line := FormatLogRecord(rec)
		rb.Append(sev, line)
	})

	secrets := []string{
		"gho_SuperSecretToken1234567890",
		"ghp_AnotherSecretPAT0987654321",
		"github_pat_11ABCDEFGH_0123456789abcdef",
		"eyJhbGciOiJIUzI1NiJ9.eyJleHAiOjE5MDAwMDAwMDB9.SecretSignatureValue",
	}
	for i := 0; i < 60; i++ {
		logger.Log("TEST_REDACT", map[string]any{
			"error":         fmt.Sprintf("auth failed Bearer %s tunnel %s seq=%d", secrets[i%len(secrets)], secrets[(i+1)%len(secrets)], i),
			"connect_token": secrets[0],
		})
	}
	_ = logger.Close()

	// Verify 0 secret leakage in TerminalRingBuffer AND on disk (both active and rotated .1 file).
	for _, ln := range rb.Since(0) {
		for _, sec := range secrets {
			if strings.Contains(ln.Text, sec) {
				t.Fatalf("MT-14 secret leaked into TerminalRingBuffer: %s", ln.Text)
			}
		}
	}
	for _, p := range []string{logPath, logPath + ".1"} {
		data, rerr := os.ReadFile(p)
		if rerr != nil {
			continue
		}
		for _, sec := range secrets {
			if strings.Contains(string(data), sec) {
				t.Fatalf("MT-14 secret leaked into disk log %s", p)
			}
		}
	}
	if _, err := os.Stat(logPath + ".1"); err != nil {
		t.Fatalf("MT-14 expected rotated backup file %s.1 to exist under 4KiB cap", logPath)
	}

	// Verify SetAppForeground(false) suppresses live OnLogLine JNI callbacks while still retaining ring buffer!
	var cbLogHits atomic.Int32
	cfg := DefaultConfig()
	cfg.CodespaceName = "mt14-space"
	cfg.LocalPort = 0
	ctrl := NewSessionController(cfg, ControllerCallbacks{
		OnLogLine: func(int64, string, string) { cbLogHits.Add(1) },
	}, ControllerOverrides{})

	ctrl.SetAppForeground(true)
	ctrl.Logs().Append(LogInfo, "fg-line-1")
	if cbLogHits.Load() != 1 {
		t.Fatalf("MT-14 expected 1 callback in foreground, got %d", cbLogHits.Load())
	}
	ctrl.SetAppForeground(false)
	ctrl.Logs().Append(LogInfo, "bg-line-2")
	if cbLogHits.Load() != 1 {
		t.Fatalf("MT-14 expected 0 callbacks while backgrounded, got %d", cbLogHits.Load())
	}
	if len(ctrl.Logs().Since(0)) != 2 {
		t.Fatalf("MT-14 expected ring buffer to still retain background lines for catch-up")
	}
}

// =============================================================================
// MT-19: Live GitHub camelCase `tunnelProperties`, Cold-Boot Budget <=5/6, & Singleflight Cache
// =============================================================================
func TestMT19_CamelCaseTunnelPropertiesColdBootBudgetAndCachedRetry(t *testing.T) {
	var getCalls, startCalls atomic.Int32
	expTime := time.Now().Add(45 * time.Minute).Truncate(time.Second)
	jwt := makeMockJWT(expTime)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-GitHub-Api-Version") != "2022-11-28" {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/start"):
			startCalls.Add(1)
			_ = json.NewEncoder(w).Encode(map[string]any{"name": "p5-camel-cs", "state": "Queued"})
		case r.Method == http.MethodGet && strings.Contains(r.URL.Path, "/user/codespaces/p5-camel-cs"):
			n := getCalls.Add(1)
			state := "Shutdown"
			switch {
			case n == 2:
				state = "Starting"
			case n == 3:
				state = "Starting"
			case n >= 4:
				state = "Available"
			}
			payload := map[string]any{
				"name":  "p5-camel-cs",
				"state": state,
			}
			if state == "Available" {
				payload["connection"] = map[string]any{
					"tunnelProperties": map[string]any{
						"connectAccessToken":     jwt,
						"managePortsAccessToken": "mgt_camel_secret",
						"serviceUri":             "https://global.rel.tunnels.api.visualstudio.com/",
						"tunnelId":               "camel-tun-99",
						"clusterId":              "usw2",
						"domain":                 "app.github.dev",
						"hostPublicKeys":         []string{"AAAAC3NzaC1lZDI1NTE5AAAAIMockKey"},
					},
				}
			}
			_ = json.NewEncoder(w).Encode(payload)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	cfg := DefaultConfig()
	cfg.CodespaceName = "p5-camel-cs"
	cfg.GitHubToken = "gho_camel_secret_token"
	cfg.GitHubMinCallSpacing = 0
	guard := NewGitHubGuard(cfg, nil, nil)
	api := NewGitHubAPIClient(srv.URL, srv.URL, NewAntiPoisonResolver(nil, nil), guard)
	if len(api.coldPollWait) < 3 {
		t.Fatalf("MT-19 expected 3 adaptive coldPollWait intervals, got %d", len(api.coldPollWait))
	}
	api.SetColdPollDelays([]time.Duration{10 * time.Millisecond, 10 * time.Millisecond, 10 * time.Millisecond})

	creds := NewCredentialManager(api, cfg.GitHubToken, cfg.CodespaceName)
	var wg sync.WaitGroup
	errs := make(chan error, 2)
	for i := 0; i < 2; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			p, err := creds.Get(context.Background(), false)
			if err != nil {
				errs <- err
				return
			}
			if p.ConnectAccessToken != jwt || p.TunnelID != "camel-tun-99" || p.ClusterID != "usw2" || p.ServiceURI == "" {
				errs <- fmt.Errorf("unexpected camelCase TunnelProperties: %+v", p)
			}
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatalf("MT-19: %v", err)
	}
	totalCalls := int(getCalls.Load() + startCalls.Load())
	if totalCalls > 5 || startCalls.Load() != 1 {
		t.Fatalf("MT-19 cold boot exceeded 5-call WAF budget or missed single start: get=%d start=%d", getCalls.Load(), startCalls.Load())
	}

	// Second worker calling Get(false) must consume 0 GitHub API calls while cached JWT is fresh.
	beforeGet := getCalls.Load()
	if _, err := creds.Get(context.Background(), false); err != nil || getCalls.Load() != beforeGet {
		t.Fatalf("MT-19 expected 0 extra API calls on cached JWT")
	}

	// Verify normalized cluster routing from global.rel -> <clusterId>.rel (dt_manager.go parity).
	gotClusterURL := normalizeDevTunnelsAPIBase("https://global.rel.tunnels.api.visualstudio.com/", "usw2")
	if gotClusterURL != "https://usw2.rel.tunnels.api.visualstudio.com" {
		t.Fatalf("MT-19 normalizeDevTunnelsAPIBase mismatch: got=%q", gotClusterURL)
	}
	gotExplicitURL := normalizeDevTunnelsAPIBase("https://euw.rel.tunnels.api.visualstudio.com/api/v1/", "euw")
	if gotExplicitURL != "https://euw.rel.tunnels.api.visualstudio.com" {
		t.Fatalf("MT-19 expected /api/v1 stripped cleanly, got=%q", gotExplicitURL)
	}
}

// =============================================================================
// MT-20: DevTunnels Canonical Paths, Base64 Wire hostPublicKeys, 16634 Bearer Auth, Stage Logs & Redaction
// =============================================================================
func TestMT20_DevTunnelBase64HostKeysAndStageDiagnosticsAndRedaction(t *testing.T) {
	baseG := runtime.NumGoroutine()
	stack := startMockDevTunnelStack(t, devTunnelWSProtoV1, false)
	stack.useRawB64HostKey.Store(true) // Real Microsoft Dev Tunnels format (no "ssh-ed25519 " prefix!)
	defer stack.Close()

	// Verify buildOuterHostKeyCallback rejects wrong keys and accepts raw base64 wire keys.
	_, badPriv, _ := ed25519.GenerateKey(rand.Reader)
	badSigner, _ := ssh.NewSignerFromKey(badPriv)
	rawValidB64 := base64.StdEncoding.EncodeToString(stack.outerHostKey.PublicKey().Marshal())
	cb, parsedN := buildOuterHostKeyCallback([]string{rawValidB64})
	if parsedN != 1 {
		t.Fatalf("MT-20 expected 1 parsed raw base64 host key, got %d", parsedN)
	}
	if err := cb("relay", nil, stack.outerHostKey.PublicKey()); err != nil {
		t.Fatalf("MT-20 valid outer host key rejected: %v", err)
	}
	if err := cb("relay", nil, badSigner.PublicKey()); err == nil {
		t.Fatal("MT-20 expected mismatched outer host key to be rejected")
	}

	ghSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		p := stack.TunnelProperties()
		_ = json.NewEncoder(w).Encode(map[string]any{
			"name":  "mt20-space",
			"state": "Available",
			"connection": map[string]any{
				"tunnelProperties": map[string]any{
					"connectAccessToken":     p.ConnectAccessToken,
					"managePortsAccessToken": p.ManagePortsAccessToken,
					"serviceUri":             p.ServiceURI,
					"tunnelId":               p.TunnelID,
					"clusterId":              p.ClusterID,
					"domain":                 p.Domain,
				},
			},
		})
	}))
	defer ghSrv.Close()

	dir := t.TempDir()
	logger, err := NewEventLogger(filepath.Join(dir, "events.jsonl"), 256*1024)
	if err != nil {
		t.Fatalf("MT-20 logger: %v", err)
	}
	rb := NewTerminalRingBuffer()
	logger.SetObserver(func(rec LogRecord) {
		sev, line := FormatLogRecord(rec)
		rb.Append(sev, line)
	})

	cfg := DefaultConfig()
	cfg.CodespaceName = "mt20-space"
	cfg.GitHubToken = "gho_mt20_super_secret_oauth_token"
	cfg.GitHubAPIBaseURL = ghSrv.URL
	cfg.LocalPort = 0
	cfg.PoolSize = 1
	cfg.BootQualitySamples = 1
	cfg.BootMicroPayloadCheck = false
	cfg.GitHubMinCallSpacing = 0

	resolver := NewAntiPoisonResolver(nil, nil)
	guard := NewGitHubGuard(cfg, logger, nil)
	api := NewGitHubAPIClient(ghSrv.URL, ghSrv.URL, resolver, guard)
	creds := NewCredentialManager(api, cfg.GitHubToken, cfg.CodespaceName)
	creds.SetLogger(logger)
	hb := NewHeartbeatCoordinator(2 * time.Second)
	defer hb.Close()
	tr := NewDevTunnelSSHTransport(cfg, creds, resolver, hb, logger)

	sess, err := tr.Connect(context.Background(), "tunnel-1")
	if err != nil {
		_ = logger.Close()
		t.Fatalf("MT-20 Connect failed: %v", err)
	}
	defer sess.Close()

	if !stack.tcpipForwardReplyOk.Load() {
		t.Fatal("MT-20 expected 4-byte PortForwardSuccess uint32 reply to tcpip-forward")
	}
	if !stack.rpcAuthBearerSeen.Load() {
		t.Fatal("MT-20 expected Authorization: Bearer token on port 16634 h2c gRPC call")
	}
	if !stack.portPutCalled.Load() || !stack.portPutIfNoneMatch.Load() || !stack.portPutProtocolHTTP.Load() {
		t.Fatalf("MT-20 expected PUT /tunnels/.../ports/2222 with If-None-Match:* & protocol=http (called=%v inm=%v proto=%v)",
			stack.portPutCalled.Load(), stack.portPutIfNoneMatch.Load(), stack.portPutProtocolHTTP.Load())
	}

	_ = sess.Close()
	hb.Close()
	_ = logger.Close()

	lines := rb.Since(0)
	var sawStages [8]bool
	secrets := []string{cfg.GitHubToken, stack.connectToken, stack.manageToken}
	for _, ln := range lines {
		for _, sec := range secrets {
			if sec != "" && strings.Contains(ln.Text, sec) {
				t.Fatalf("MT-20 secret leaked in terminal log: %s", ln.Text)
			}
		}
		for s := 1; s <= 7; s++ {
			if strings.Contains(ln.Text, fmt.Sprintf("[Boot %d/7]", s)) {
				sawStages[s] = true
			}
		}
	}
	for s := 1; s <= 7; s++ {
		if !sawStages[s] {
			t.Fatalf("MT-20 missing stage log [Boot %d/7] in ring buffer", s)
		}
	}
	// Verify RedactSecrets handles camelCase JSON secret fields & URL query token params.
	rawSample := `{"connectAccessToken":"tokSecret99"}&access_token=abc12345678&token=xyzSecret000 tunnel ` + stack.connectToken
	redacted := RedactSecrets(rawSample)
	if strings.Contains(redacted, "tokSecret99") || strings.Contains(redacted, "abc12345678") ||
		strings.Contains(redacted, "xyzSecret000") || strings.Contains(redacted, stack.connectToken) {
		t.Fatalf("MT-20 RedactSecrets failed to scrub camelCase/query/tunnel secrets: %s", redacted)
	}

	stack.Close()
	ghSrv.Close()
	assertGoroutinesClean(t, baseG, 10)
}

// =============================================================================
// MT-21: Available Empty `tunnelProperties` Fail-Fast + Sole Cellular Gate + Failure Logs
// =============================================================================
func TestMT21_EmptyTunnelPropertiesFailFastAndNoSilentConnectErrors(t *testing.T) {
	baseG := runtime.NumGoroutine()
	var getCalls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.Contains(r.URL.Path, "/user/codespaces/empty-props-cs") {
			getCalls.Add(1)
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"name":       "empty-props-cs",
				"state":      "Available",
				"connection": map[string]any{"tunnelProperties": map[string]any{}},
			})
			return
		}
		w.WriteHeader(http.StatusNotFound)
	}))
	defer srv.Close()

	logger, _ := NewEventLogger(filepath.Join(t.TempDir(), "mt21.jsonl"), 128*1024)
	rb := NewTerminalRingBuffer()
	logger.SetObserver(func(rec LogRecord) {
		sev, line := FormatLogRecord(rec)
		rb.Append(sev, line)
	})

	cfg := DefaultConfig()
	cfg.CodespaceName = "empty-props-cs"
	cfg.GitHubToken = "ghp_limited_pat_secret_123456"
	cfg.GitHubMinCallSpacing = 0
	guard := NewGitHubGuard(cfg, logger, nil)
	api := NewGitHubAPIClient(srv.URL, srv.URL, NewAntiPoisonResolver(nil, nil), guard)
	api.SetColdPollDelays([]time.Duration{10 * time.Millisecond, 10 * time.Millisecond, 10 * time.Millisecond})
	creds := NewCredentialManager(api, cfg.GitHubToken, cfg.CodespaceName)
	creds.SetLogger(logger)

	_, err := creds.Get(context.Background(), false)
	var fatalErr *FatalBootError
	if !errors.As(err, &fatalErr) || fatalErr.Code != "missing_tunnel_props" {
		t.Fatalf("MT-21 expected FatalBootError(missing_tunnel_props), got err=%v", err)
	}
	if getCalls.Load() != 2 {
		t.Fatalf("MT-21 expected strictly 2 API calls (initial + 1 verify) on empty Available props, got %d", getCalls.Load())
	}

	// Verify sole cellular worker (underlay=101ms, RTT=380ms -> rho=3.76 > 3.5, peerMedian=0)
	// accepts on attempt 1 WITHOUT discarding valid tunnels twice, AND non-fatal Connect errors log WORKER_BOOT_FAIL.
	var connectAttempts atomic.Int32
	tr := &mockTransport{
		onConn: func(workerID string, seq int64) (*mockWorkerSession, error) {
			if connectAttempts.Add(1) == 1 {
				return nil, errors.New("[3/7 wss dial http=502] simulated bad gateway tunnel " + "eyJhbGciOiJIUzI1NiJ9.eyJleHAiOjE5MDAwMDAwMDB9.LeakTestSig")
			}
			return newMockWorkerSession("20.120.56.11:443"), nil
		},
	}
	bootCfg := DefaultConfig()
	bootCfg.BootQualitySamples = 2
	bootCfg.BootQualityMaxRetries = 2
	bootCfg.BootQualityMaxRTT = 1000 * time.Millisecond
	bootCfg.BootMicroPayloadCheck = true
	ti := NewTunnelInstance(
		"tunnel-1",
		bootCfg,
		tr,
		func(context.Context, WorkerSession, string, time.Duration) (time.Duration, error) {
			return 380 * time.Millisecond, nil // rho = 380 / 101 = 3.76 > 3.5!
		},
		func(context.Context, WorkerSession, string, time.Duration) (time.Duration, error) {
			return 385 * time.Millisecond, nil
		},
		logger,
		nil,
		guard,
	)
	ti.sampleDel = time.Millisecond
	ti.retryDel = time.Millisecond
	if _, _, err := ti.BootAndQualify(context.Background(), func(string) float64 { return 0 }, func() float64 { return 101.0 }); err == nil {
		t.Fatal("MT-21 expected attempt 1 Connect error to surface and log")
	}
	sess, rep, err := ti.BootAndQualify(context.Background(), func(string) float64 { return 0 }, func() float64 { return 101.0 })
	if err != nil {
		t.Fatalf("MT-21 sole cellular worker failed instead of accepting on attempt 1: %v", err)
	}
	_ = sess.Close()
	if connectAttempts.Load() != 2 {
		t.Fatalf("MT-21 expected 1 failed + 1 sole cellular accept (2 Connect calls), got %d (P50=%dms rho=%.2f)", connectAttempts.Load(), rep.P50MS, rep.RelativeRho)
	}

	_ = logger.Close()
	var sawPropsMissing, sawBootFail, sawBootOK bool
	for _, ln := range rb.Since(0) {
		if strings.Contains(ln.Text, "LeakTestSig") || strings.Contains(ln.Text, cfg.GitHubToken) {
			t.Fatalf("MT-21 secret leaked in log: %s", ln.Text)
		}
		if strings.Contains(ln.Text, "missing tunnelProperties") {
			sawPropsMissing = true
		}
		if strings.Contains(ln.Text, "[Boot] tunnel-1 failed:") {
			sawBootFail = true
		}
		if strings.Contains(ln.Text, "[Boot] tunnel-1 online") {
			sawBootOK = true
		}
	}
	if !sawPropsMissing || !sawBootFail || !sawBootOK {
		t.Fatalf("MT-21 missing expected diagnostics: props=%v fail=%v ok=%v", sawPropsMissing, sawBootFail, sawBootOK)
	}
	srv.Close()
	assertGoroutinesClean(t, baseG, 8)
}

// =============================================================================
// MT-22: Stale tunnel_id HTTP 404 Auto-Wake + Singleflight + Zero-Clobber Epoch CAS
// =============================================================================
func TestMT22_StaleTunnelHTTP404AutoWakeAndZeroClobber(t *testing.T) {
	baseG := runtime.NumGoroutine()
	stack := startMockDevTunnelStack(t, devTunnelWSProtoV1, true)
	defer stack.Close()

	var currentTID atomic.Value
	currentTID.Store("old-tunnel-A")
	var vmShutdown atomic.Bool
	var vmStarting atomic.Bool
	var startCalls atomic.Int32
	var getCalls atomic.Int32
	jwt := makeMockJWT(time.Now().Add(2 * time.Hour))

	stack.mu.Lock()
	stack.restStatusFn = func(tid string) int {
		if vmShutdown.Load() && tid == "old-tunnel-A" {
			return http.StatusNotFound
		}
		return http.StatusOK
	}
	stack.mu.Unlock()

	ghSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/start"):
			startCalls.Add(1)
			vmStarting.Store(true)
			_ = json.NewEncoder(w).Encode(map[string]any{"name": "mt22-space", "state": "Starting"})
		case r.Method == http.MethodGet && strings.Contains(r.URL.Path, "/user/codespaces/mt22-space"):
			getCalls.Add(1)
			state := "Available"
			if vmShutdown.Load() {
				if vmStarting.Swap(false) {
					vmShutdown.Store(false)
					currentTID.Store("new-tunnel-B")
					state = "Available"
				} else {
					state = "Shutdown"
				}
			}
			tid := currentTID.Load().(string)
			payload := map[string]any{
				"name":  "mt22-space",
				"state": state,
			}
			if state == "Available" {
				payload["connection"] = map[string]any{
					"tunnelProperties": map[string]any{
						"connectAccessToken":     stack.connectToken,
						"managePortsAccessToken": stack.manageToken,
						"serviceUri":             stack.srv.URL,
						"tunnelId":               tid,
						"clusterId":              "euw",
						"domain":                 "euw.devtunnels.ms",
					},
				}
			}
			_ = json.NewEncoder(w).Encode(payload)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer ghSrv.Close()

	// Part A: Direct Epoch-CAS Zero-Clobber check (delayed worker 2 carrying gen=1 MUST NOT clobber gen=2).
	var partAGet atomic.Int32
	var partATID atomic.Value
	partATID.Store("old-tunnel-A")
	partASrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		partAGet.Add(1)
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"name":  "mt22-cas",
			"state": "Available",
			"connection": map[string]any{
				"tunnelProperties": map[string]any{
					"connectAccessToken": jwt,
					"serviceUri":         "https://euw.rel.tunnels.api.visualstudio.com",
					"tunnelId":           partATID.Load().(string),
					"clusterId":          "euw",
				},
			},
		})
	}))
	defer partASrv.Close()

	casCfg := DefaultConfig()
	casCfg.CodespaceName = "mt22-cas"
	casCfg.GitHubMinCallSpacing = 0
	casAPI := NewGitHubAPIClient(partASrv.URL, partASrv.URL, NewAntiPoisonResolver(nil, nil), NewGitHubGuard(casCfg, nil, nil))
	casCreds := NewCredentialManager(casAPI, "gho_cas", "mt22-cas")
	casCreds.SetMinInvalidateCooldown(10 * time.Millisecond)

	p1, g1, err := casCreds.GetWithGen(context.Background(), false)
	if err != nil || p1.TunnelID != "old-tunnel-A" || g1 != 1 {
		t.Fatalf("MT-22A initial GetWithGen failed: tid=%s gen=%d err=%v", p1.TunnelID, g1, err)
	}
	inv1, _ := casCreds.InvalidateIfMatch(g1, "http_404")
	if !inv1 {
		t.Fatal("MT-22A expected gen=1 invalidation to succeed")
	}
	partATID.Store("new-tunnel-B")
	p2, g2, err := casCreds.GetWithGen(context.Background(), true)
	if err != nil || p2.TunnelID != "new-tunnel-B" || g2 != 2 {
		t.Fatalf("MT-22A refresh GetWithGen failed: tid=%s gen=%d err=%v", p2.TunnelID, g2, err)
	}
	// Delayed worker 2 arrives late with stale gen=1!
	if invLate, coolLate := casCreds.InvalidateIfMatch(g1, "http_404"); invLate || coolLate != 0 {
		t.Fatalf("MT-22A delayed worker clobbered gen=2! inv=%v cool=%s", invLate, coolLate)
	}
	beforeGet := partAGet.Load()
	pCur, gCur, err := casCreds.GetWithGen(context.Background(), false)
	if err != nil || pCur.TunnelID != "new-tunnel-B" || gCur != 2 || partAGet.Load() != beforeGet {
		t.Fatalf("MT-22A expected cached new-tunnel-B gen=2 with 0 API calls, got tid=%s gen=%d callsDelta=%d",
			pCur.TunnelID, gCur, partAGet.Load()-beforeGet)
	}

	// Part B: Full Supervisor 2/2 recovery replay of 10.txt / 18.txt HTTP 404 stale tunnel.
	cfg := DefaultConfig()
	cfg.CodespaceName = "mt22-space"
	cfg.GitHubToken = "gho_mt22_secret"
	cfg.GitHubAPIBaseURL = ghSrv.URL
	cfg.LocalPort = 0
	cfg.PoolSize = 2
	cfg.BootQualitySamples = 1
	cfg.BootMicroPayloadCheck = false
	cfg.StopOnExit = false
	cfg.BackoffMin = 25 * time.Millisecond
	cfg.BackoffMax = 60 * time.Millisecond
	cfg.GitHubMinCallSpacing = 0

	res := NewAntiPoisonResolver(nil, nil)
	guard := NewGitHubGuard(cfg, nil, nil)
	api := NewGitHubAPIClient(ghSrv.URL, ghSrv.URL, res, guard)
	api.SetColdPollDelays([]time.Duration{15 * time.Millisecond, 15 * time.Millisecond, 15 * time.Millisecond})
	creds := NewCredentialManager(api, cfg.GitHubToken, cfg.CodespaceName)
	creds.SetMinInvalidateCooldown(25 * time.Millisecond)
	hb := NewHeartbeatCoordinator(2 * time.Second)
	defer hb.Close()
	tr := NewDevTunnelSSHTransport(cfg, creds, res, hb, nil)

	sup := NewSupervisor(cfg, nil, SupervisorDeps{
		Transport:   tr,
		GitHubGuard: guard,
		PoolHooks:   PoolHooks{SampleDelay: 5 * time.Millisecond, RetryDelay: 10 * time.Millisecond},
	})
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- sup.Run(ctx) }()

	waitUntilCond(t, 5*time.Second, "MT-22 initial 2/2 healthy on old-tunnel-A", func() bool {
		return sup.State() == StateHealthy && sup.AtomicPoolSnapshot().HealthyWorkers == 2
	})

	// Simulate Windows shutting down the Codespace while Android is connected.
	getCalls.Store(0)
	startCalls.Store(0)
	vmShutdown.Store(true)
	stack.DropAllSessions()

	waitUntilCond(t, 6*time.Second, "MT-22 auto-wake recovery to 2/2 healthy on new-tunnel-B", func() bool {
		return currentTID.Load().(string) == "new-tunnel-B" &&
			sup.State() == StateHealthy &&
			sup.AtomicPoolSnapshot().HealthyWorkers == 2
	})

	if startCalls.Load() != 1 {
		cancel()
		<-done
		t.Fatalf("MT-22 expected exactly 1 singleflight POST /start during dual-worker 404 storm, got %d", startCalls.Load())
	}
	if gs := guard.CachedSnapshot(); gs.CallsLast5Min > 6 {
		cancel()
		<-done
		t.Fatalf("MT-22 WAF 5m budget exceeded: %d > 6", gs.CallsLast5Min)
	}
	if err := performSOCKS5DomainEcho(sup.AtomicBoundLocalAddr(), "recovered-mt22.example.com", 443, []byte("mt22-ok"), 3*time.Second); err != nil {
		cancel()
		<-done
		t.Fatalf("MT-22 post-recovery SOCKS5 echo failed: %v", err)
	}

	cancel()
	<-done
	hb.Close()
	stack.Close()
	ghSrv.Close()
	assertGoroutinesClean(t, baseG, 10)
}

// =============================================================================
// MT-23: Dead-VM StartRemoteServerAsync Rejected + Consecutive Deadline Exceeded + WAN Negative Guard
// =============================================================================
func TestMT23_DeadVMRPCRejectionAndConsecutiveDeadlineInvalidation(t *testing.T) {
	baseG := runtime.NumGoroutine()
	stack := startMockDevTunnelStack(t, devTunnelWSProtoV1, true)
	defer stack.Close()

	var currentTID atomic.Value
	currentTID.Store("rpc-dead-A")
	var ghGetCalls atomic.Int32

	stack.mu.Lock()
	stack.rpcFaultFn = func(_ int) (string, string, string) {
		switch currentTID.Load().(string) {
		case "rpc-dead-A":
			return "", "", "Please check if an SSH server is installed in the container."
		case "rpc-zombie-C":
			return "4", "Deadline Exceeded", ""
		default:
			return "", "", ""
		}
	}
	stack.mu.Unlock()

	ghSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ghGetCalls.Add(1)
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"name":  "mt23-space",
			"state": "Available",
			"connection": map[string]any{
				"tunnelProperties": map[string]any{
					"connectAccessToken":     stack.connectToken,
					"managePortsAccessToken": stack.manageToken,
					"serviceUri":             stack.srv.URL,
					"tunnelId":               currentTID.Load().(string),
					"clusterId":              "euw",
					"domain":                 "euw.devtunnels.ms",
				},
			},
		})
	}))
	defer ghSrv.Close()

	cfg := DefaultConfig()
	cfg.CodespaceName = "mt23-space"
	cfg.GitHubToken = "gho_mt23"
	cfg.GitHubMinCallSpacing = 0

	res := NewAntiPoisonResolver(nil, nil)
	guard := NewGitHubGuard(cfg, nil, nil)
	api := NewGitHubAPIClient(ghSrv.URL, ghSrv.URL, res, guard)
	creds := NewCredentialManager(api, cfg.GitHubToken, cfg.CodespaceName)
	creds.SetMinInvalidateCooldown(0)
	tr := NewDevTunnelSSHTransport(cfg, creds, res, nil, nil)

	// Part A: StartRemoteServerAsync rejected -> invalidates gen=1 immediately -> next Connect refreshes to rpc-fresh-B.
	if _, err := tr.Connect(context.Background(), "tunnel-1"); err == nil || !strings.Contains(err.Error(), "StartRemoteServerAsync rejected") {
		t.Fatalf("MT-23A expected StartRemoteServerAsync rejected, got: %v", err)
	}
	currentTID.Store("rpc-fresh-B")
	sessB, err := tr.Connect(context.Background(), "tunnel-1")
	if err != nil {
		t.Fatalf("MT-23A expected recovery on rpc-fresh-B, got: %v", err)
	}
	_ = sessB.Close()

	// Part B: Consecutive grpc status 4: Deadline Exceeded -> 1st failure does NOT invalidate; 2nd DOES invalidate.
	creds2 := NewCredentialManager(api, cfg.GitHubToken, cfg.CodespaceName)
	creds2.SetMinInvalidateCooldown(0)
	tr2 := NewDevTunnelSSHTransport(cfg, creds2, res, nil, nil)
	currentTID.Store("rpc-zombie-C")
	ghBefore := ghGetCalls.Load()

	if _, err := tr2.Connect(context.Background(), "tunnel-1"); err == nil || !strings.Contains(err.Error(), "grpc status 4") {
		t.Fatalf("MT-23B attempt 1 expected grpc status 4, got: %v", err)
	}
	if _, gAfter1, _ := creds2.GetWithGen(context.Background(), false); gAfter1 != 1 || ghGetCalls.Load() != ghBefore+1 {
		t.Fatalf("MT-23B expected gen=1 preserved after single Deadline Exceeded, got gen=%d calls=%d", gAfter1, ghGetCalls.Load()-ghBefore)
	}

	if _, err := tr2.Connect(context.Background(), "tunnel-2"); err == nil || !strings.Contains(err.Error(), "grpc status 4") {
		t.Fatalf("MT-23B attempt 2 expected grpc status 4, got: %v", err)
	}
	currentTID.Store("rpc-fresh-D")
	sessD, err := tr2.Connect(context.Background(), "tunnel-1")
	if err != nil {
		t.Fatalf("MT-23B expected recovery after 2nd consecutive Deadline Exceeded, got: %v", err)
	}
	_ = sessD.Close()
	if _, gFinal, _ := creds2.GetWithGen(context.Background(), false); gFinal != 2 {
		t.Fatalf("MT-23B expected credential generation advanced to 2, got %d", gFinal)
	}

	// Part C (Negative Guard): Local WAN connection-refused / dial errors NEVER invalidate credentials!
	deadPortLn, _ := net.Listen("tcp", "127.0.0.1:0")
	deadAddr := deadPortLn.Addr().String()
	_ = deadPortLn.Close()
	ghDeadSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ghGetCalls.Add(1)
		_ = json.NewEncoder(w).Encode(map[string]any{
			"name":  "mt23-wan",
			"state": "Available",
			"connection": map[string]any{
				"tunnelProperties": map[string]any{
					"connectAccessToken": stack.connectToken,
					"serviceUri":         "http://" + deadAddr,
					"tunnelId":           "wan-only-tun",
					"clusterId":          "euw",
				},
			},
		})
	}))
	defer ghDeadSrv.Close()
	apiDead := NewGitHubAPIClient(ghDeadSrv.URL, ghDeadSrv.URL, res, NewGitHubGuard(cfg, nil, nil))
	credsWAN := NewCredentialManager(apiDead, cfg.GitHubToken, "mt23-wan")
	credsWAN.SetMinInvalidateCooldown(0)
	trWAN := NewDevTunnelSSHTransport(cfg, credsWAN, res, nil, nil)

	callsBeforeWAN := ghGetCalls.Load()
	for i := 0; i < 3; i++ {
		if _, err := trWAN.Connect(context.Background(), "tunnel-1"); err == nil {
			t.Fatal("MT-23C expected local WAN dial failure")
		}
	}
	if delta := ghGetCalls.Load() - callsBeforeWAN; delta != 1 {
		t.Fatalf("MT-23C local WAN error caused %d GitHub API calls (want strictly 1 initial fetch, 0 invalidations)", delta)
	}

	stack.Close()
	ghSrv.Close()
	assertGoroutinesClean(t, baseG, 10)
}

// =============================================================================
// MT-24: Iranian CSFB Phone Call (Brief Dropout + Same-Type Refresh + Hung Boot Abort + Broadcast Wake)
// =============================================================================
func TestMT24_PhoneCallCSFBAndBriefDropoutHandoverRecovery(t *testing.T) {
	baseG := runtime.NumGoroutine()

	// Part A & B: Brief <150ms dropout inside debounce window AND same-type "cellular"->"cellular" refresh.
	var sessGen24 sync.Map
	var curGen24, minHealthyGen24 atomic.Int32
	tr := &mockTransport{
		onConn: func(_ string, _ int64) (*mockWorkerSession, error) {
			s := newMockWorkerSession("20.93.53.155:443")
			sessGen24.Store(s, curGen24.Load())
			return s, nil
		},
	}
	cfg := DefaultConfig()
	cfg.CodespaceName = "mt24-csfb"
	cfg.LocalPort = 0
	cfg.PoolSize = 2
	cfg.BootQualitySamples = 1
	cfg.BootMicroPayloadCheck = false
	cfg.StopOnExit = false
	cfg.NetworkDebounceInterval = 90 * time.Millisecond
	cfg.BackoffMin = 20 * time.Millisecond
	cfg.BackoffMax = 40 * time.Millisecond
	cfg.GitHubMinCallSpacing = 0

	ctrl := NewSessionController(cfg, ControllerCallbacks{}, ControllerOverrides{
		TransportFactory: func(_ Config, _ *CredentialManager, _ *AntiPoisonResolver, _ *HeartbeatCoordinator, _ *EventLogger) WorkerTransport {
			return tr
		},
		PoolHooks: PoolHooks{
			ProbeFunc: func(_ context.Context, sess WorkerSession, _ string, _ time.Duration) (time.Duration, error) {
				if g, ok := sessGen24.Load(sess); ok && g.(int32) < minHealthyGen24.Load() {
					return 0, errors.New("simulated dead socket on CSFB/dropout")
				}
				return 110 * time.Millisecond, nil
			},
		},
		SnapshotInterval: 40 * time.Millisecond,
	})
	ctrl.Start()

	ctrl.NotifyNetworkChange("cellular", true)
	waitUntilCond(t, 4*time.Second, "MT-24 initial 2/2 on cellular", func() bool {
		s := ctrl.Snapshot()
		return s.State == CtrlRunning && s.HealthyWorkers == 2 && s.NetworkType == "cellular"
	})
	if got := tr.connects.Load(); got != 2 {
		ctrl.StopAndWait(4 * time.Second)
		t.Fatalf("MT-24 initial NotifyNetworkChange must NOT trigger spurious handover reconnect: connects=%d", got)
	}

	// Part A: Brief dropout "none" -> 30ms -> "cellular" coalesced inside 90ms debounce!
	beforeA := tr.connects.Load()
	curGen24.Store(1)
	minHealthyGen24.Store(1)
	ctrl.NotifyNetworkChange("none", false)
	time.Sleep(30 * time.Millisecond)
	ctrl.NotifyNetworkChange("cellular", true)
	waitUntilCond(t, 3*time.Second, "MT-24A both workers reconnect after brief dropout", func() bool {
		s := ctrl.Snapshot()
		return tr.connects.Load() >= beforeA+2 && s.State == CtrlRunning && s.HealthyWorkers == 2
	})

	// Part B: Same-type interface refresh ("cellular" -> "cellular" from Android networkHandle/IP swap).
	beforeB := tr.connects.Load()
	curGen24.Store(2)
	minHealthyGen24.Store(2)
	ctrl.NotifyNetworkChange("cellular", true)
	waitUntilCond(t, 3*time.Second, "MT-24B both workers reconnect on same-type CSFB cellular refresh", func() bool {
		s := ctrl.Snapshot()
		return tr.connects.Load() >= beforeB+2 && s.State == CtrlRunning && s.HealthyWorkers == 2
	})
	if ctrl.Guard().CachedSnapshot().CallsLast5Min != 0 {
		ctrl.StopAndWait(4 * time.Second)
		t.Fatalf("MT-24A/B handovers must consume 0 GitHub API calls, got %d", ctrl.Guard().CachedSnapshot().CallsLast5Min)
	}
	ctrl.StopAndWait(4 * time.Second)

	// Part C: Hung 60s boot abort (<500ms) on tunnel-1 + 15s backoff broadcast wake on tunnel-2.
	var phase atomic.Int32 // 0=initial ok, 1=tunnel-1 hangs & tunnel-2 fails into 15s backoff, 2=wifi handover ok
	hungEntered := make(chan struct{}, 4)
	t2FailedOnce := make(chan struct{}, 4)
	var t1Once, t2Once sync.Once

	trC := &mockTransport{
		onConn: func(workerID string, seq int64) (*mockWorkerSession, error) {
			if phase.Load() == 1 {
				if workerID == "tunnel-1" {
					t1Once.Do(func() { close(hungEntered) })
					return nil, errors.New("unreachable")
				}
				t2Once.Do(func() { close(t2FailedOnce) })
				return nil, errors.New("simulated cellular drop into backoff")
			}
			return newMockWorkerSession("20.93.53.155:443"), nil
		},
	}
	// Wrap mockTransport so tunnel-1 blocks on ctx.Done() in phase 1!
	hungTr := &ctxAwareFuncTransport{
		fn: func(ctx context.Context, workerID string) (WorkerSession, error) {
			if phase.Load() == 1 && workerID == "tunnel-1" {
				t1Once.Do(func() { close(hungEntered) })
				<-ctx.Done()
				return nil, ctx.Err()
			}
			return trC.Connect(ctx, workerID)
		},
	}

	cfgC := DefaultConfig()
	cfgC.CodespaceName = "mt24-hung"
	cfgC.LocalPort = 0
	cfgC.PoolSize = 2
	cfgC.BootQualitySamples = 1
	cfgC.BootMicroPayloadCheck = false
	cfgC.StopOnExit = false
	cfgC.NetworkDebounceInterval = 60 * time.Millisecond
	cfgC.BackoffMin = 15 * time.Second
	cfgC.BackoffMax = 30 * time.Second
	cfgC.GitHubMinCallSpacing = 0

	ctrlC := NewSessionController(cfgC, ControllerCallbacks{}, ControllerOverrides{
		TransportFactory: func(_ Config, _ *CredentialManager, _ *AntiPoisonResolver, _ *HeartbeatCoordinator, _ *EventLogger) WorkerTransport {
			return hungTr
		},
		PoolHooks: PoolHooks{
			ProbeFunc: func(_ context.Context, _ WorkerSession, _ string, _ time.Duration) (time.Duration, error) {
				if phase.Load() == 1 {
					return 0, errors.New("simulated CSFB dead socket")
				}
				return 95 * time.Millisecond, nil
			},
		},
		SnapshotInterval: 30 * time.Millisecond,
	})
	ctrlC.NotifyNetworkChange("cellular", true)
	ctrlC.Start()
	defer ctrlC.StopAndWait(4 * time.Second)

	waitUntilCond(t, 4*time.Second, "MT-24C initial 2/2 healthy", func() bool {
		s := ctrlC.Snapshot()
		return s.State == CtrlRunning && s.HealthyWorkers == 2 && s.NetworkType == "cellular"
	})

	// Trigger phase 1 via CSFB cellular glitch handover: tunnel-1 hangs in dial, tunnel-2 fails and sleeps in 15s backoff.
	phase.Store(1)
	ctrlC.NotifyNetworkChange("cellular", true)
	select {
	case <-hungEntered:
	case <-time.After(3 * time.Second):
		t.Fatal("MT-24C tunnel-1 did not enter hung Connect")
	}
	select {
	case <-t2FailedOnce:
	case <-time.After(3 * time.Second):
		t.Fatal("MT-24C tunnel-2 did not fail into 15s backoff")
	}
	time.Sleep(80 * time.Millisecond) // Ensure tunnel-2 is asleep inside 15s backoff timer.

	// Trigger handover to Wi-Fi! Both hung tunnel-1 AND 15s-sleeping tunnel-2 MUST recover in <2.5s!
	tHandover := time.Now()
	phase.Store(2)
	ctrlC.NotifyNetworkChange("wifi", false)
	waitUntilCond(t, 2500*time.Millisecond, "MT-24C BOTH hung boot + 15s backoff wake and recover to 2/2", func() bool {
		s := ctrlC.Snapshot()
		return s.State == CtrlRunning && s.HealthyWorkers == 2 && s.NetworkType == "wifi"
	})
	if elapsed := time.Since(tHandover); elapsed > 2500*time.Millisecond {
		t.Fatalf("MT-24C recovery took %s (>2.5s)", elapsed)
	}

	ctrlC.StopAndWait(4 * time.Second)
	assertGoroutinesClean(t, baseG, 10)
}

type ctxAwareFuncTransport struct {
	fn func(ctx context.Context, workerID string) (WorkerSession, error)
}

func (f *ctxAwareFuncTransport) Connect(ctx context.Context, workerID string) (WorkerSession, error) {
	return f.fn(ctx, workerID)
}

// =============================================================================
// MT-25: Persistent 404 WAF Budget Protection & Exponential Same-Tunnel Cooldown
// =============================================================================
func TestMT25_Persistent404WAFBudgetProtectionAndSameTunnelBackoff(t *testing.T) {
	baseG := runtime.NumGoroutine()
	stack := startMockDevTunnelStack(t, devTunnelWSProtoV1, true)
	defer stack.Close()

	var azureOutage atomic.Bool
	azureOutage.Store(true)
	var devTunnel404Hits atomic.Int32
	var ghCalls atomic.Int32

	stack.mu.Lock()
	stack.restStatusFn = func(tid string) int {
		if azureOutage.Load() {
			devTunnel404Hits.Add(1)
			return http.StatusNotFound
		}
		return http.StatusOK
	}
	stack.mu.Unlock()

	ghSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ghCalls.Add(1)
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"name":  "mt25-space",
			"state": "Available",
			"connection": map[string]any{
				"tunnelProperties": map[string]any{
					"connectAccessToken":     stack.connectToken,
					"managePortsAccessToken": stack.manageToken,
					"serviceUri":             stack.srv.URL,
					"tunnelId":               "stuck-same-id",
					"clusterId":              "euw",
					"domain":                 "euw.devtunnels.ms",
				},
			},
		})
	}))
	defer ghSrv.Close()

	cfg := DefaultConfig()
	cfg.CodespaceName = "mt25-space"
	cfg.GitHubToken = "gho_mt25"
	cfg.GitHubAPIBaseURL = ghSrv.URL
	cfg.LocalPort = 0
	cfg.PoolSize = 2
	cfg.BootQualitySamples = 1
	cfg.BootMicroPayloadCheck = false
	cfg.StopOnExit = false
	cfg.BackoffMin = 15 * time.Millisecond
	cfg.BackoffMax = 25 * time.Millisecond
	cfg.GitHubMinCallSpacing = 0

	res := NewAntiPoisonResolver(nil, nil)
	guard := NewGitHubGuard(cfg, nil, nil)
	api := NewGitHubAPIClient(ghSrv.URL, ghSrv.URL, res, guard)
	creds := NewCredentialManager(api, cfg.GitHubToken, cfg.CodespaceName)
	creds.SetMinInvalidateCooldown(180 * time.Millisecond)
	tr := NewDevTunnelSSHTransport(cfg, creds, res, nil, nil)

	sup := NewSupervisor(cfg, nil, SupervisorDeps{
		Transport:   tr,
		GitHubGuard: guard,
		PoolHooks:   PoolHooks{SampleDelay: 5 * time.Millisecond, RetryDelay: 10 * time.Millisecond},
	})
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- sup.Run(ctx) }()

	// Wait through >= 12 persistent 404 failures; same-tunnel backoff MUST keep GitHub calls <= 5!
	waitUntilCond(t, 5*time.Second, "MT-25 >= 12 DevTunnels 404 errors observed", func() bool {
		return devTunnel404Hits.Load() >= 12
	})
	gs := guard.CachedSnapshot()
	if gs.CallsLast5Min > 6 || gs.CooldownRemainingMS != 0 {
		cancel()
		<-done
		t.Fatalf("MT-25 WAF budget violated or hit cooldown during persistent 404: 5m=%d cooldown=%d", gs.CallsLast5Min, gs.CooldownRemainingMS)
	}
	if ghCalls.Load() >= devTunnel404Hits.Load() {
		cancel()
		<-done
		t.Fatalf("MT-25 expected same-tunnel cooldown to throttle GitHub calls (%d) well below 404 hits (%d)", ghCalls.Load(), devTunnel404Hits.Load())
	}

	// Recover Azure DevTunnels -> pool reaches 2/2 HEALTHY and resets sameTunnelInvalidateStreak via MarkTunnelHealthy.
	azureOutage.Store(false)
	waitUntilCond(t, 5*time.Second, "MT-25 recovers to 2/2 healthy once Azure 404 clears", func() bool {
		return sup.State() == StateHealthy && sup.AtomicPoolSnapshot().HealthyWorkers == 2
	})

	_, gen, gerr := creds.GetWithGen(context.Background(), false)
	if gerr != nil || gen == 0 {
		cancel()
		<-done
		t.Fatalf("MT-25 GetWithGen post-recovery failed: gen=%d err=%v", gen, gerr)
	}
	if invNow, remNow := creds.InvalidateIfMatch(gen, "http_404"); !invNow || remNow != 0 {
		cancel()
		<-done
		t.Fatalf("MT-25 MarkTunnelHealthy did not clear cooldown streak: inv=%v rem=%s", invNow, remNow)
	}

	cancel()
	<-done
	stack.Close()
	ghSrv.Close()
	assertGoroutinesClean(t, baseG, 10)
}

// =============================================================================
// MT-26: Zero Duplicate WORKER_BOOT_FAIL Logs + Immediate CtrlPausedOffline Exit
// =============================================================================
func TestMT26_ZeroDuplicateWorkerBootFailLogsAndCleanOfflineExit(t *testing.T) {
	baseG := runtime.NumGoroutine()

	// Part A: Force 3 consecutive boot failures on tunnel-1 -> MUST emit EXACTLY 3 WORKER_BOOT_FAIL lines (not 6!).
	var attemptsA atomic.Int32
	trA := &ctxAwareFuncTransport{
		fn: func(_ context.Context, _ string) (WorkerSession, error) {
			if attemptsA.Add(1) <= 3 {
				return nil, errors.New("simulated dial fail")
			}
			return newMockWorkerSession("20.93.53.155:443"), nil
		},
	}
	cfgA := DefaultConfig()
	cfgA.CodespaceName = "mt26-logs"
	cfgA.LocalPort = 0
	cfgA.PoolSize = 1
	cfgA.BootQualitySamples = 1
	cfgA.BootMicroPayloadCheck = false
	cfgA.StopOnExit = false
	cfgA.BackoffMin = 15 * time.Millisecond
	cfgA.BackoffMax = 25 * time.Millisecond
	cfgA.GitHubMinCallSpacing = 0

	ctrlA := NewSessionController(cfgA, ControllerCallbacks{}, ControllerOverrides{
		TransportFactory: func(_ Config, _ *CredentialManager, _ *AntiPoisonResolver, _ *HeartbeatCoordinator, _ *EventLogger) WorkerTransport {
			return trA
		},
		PoolHooks: PoolHooks{
			ProbeFunc: func(_ context.Context, _ WorkerSession, _ string, _ time.Duration) (time.Duration, error) {
				return 90 * time.Millisecond, nil
			},
		},
		SnapshotInterval: 40 * time.Millisecond,
	})
	ctrlA.Start()
	waitUntilCond(t, 4*time.Second, "MT-26A reaches RUNNING after 3 failed boots", func() bool {
		return ctrlA.Snapshot().State == CtrlRunning && ctrlA.Snapshot().HealthyWorkers == 1
	})
	ctrlA.StopAndWait(4 * time.Second)

	failLogCount := 0
	for _, ln := range ctrlA.Logs().Since(0) {
		if strings.Contains(ln.Text, "[Boot] tunnel-1 failed:") {
			failLogCount++
		}
	}
	if failLogCount != 3 {
		t.Fatalf("MT-26A expected EXACTLY 3 [Boot] tunnel-1 failed: lines (zero duplicates), got %d", failLogCount)
	}

	// Part B: Verify immediate exit out of CtrlPausedOffline before workers even finish booting.
	var gateActive atomic.Bool
	restoreGate := make(chan struct{})
	trB := &ctxAwareFuncTransport{
		fn: func(ctx context.Context, _ string) (WorkerSession, error) {
			if gateActive.Load() {
				select {
				case <-restoreGate:
				case <-ctx.Done():
					return nil, ctx.Err()
				}
			}
			return newMockWorkerSession("20.93.53.155:443"), nil
		},
	}
	cfgB := DefaultConfig()
	cfgB.CodespaceName = "mt26-offline"
	cfgB.LocalPort = 0
	cfgB.PoolSize = 2
	cfgB.BootQualitySamples = 1
	cfgB.BootMicroPayloadCheck = false
	cfgB.StopOnExit = false
	cfgB.NetworkDebounceInterval = 60 * time.Millisecond
	cfgB.BackoffMin = 20 * time.Millisecond
	cfgB.BackoffMax = 40 * time.Millisecond
	cfgB.GitHubMinCallSpacing = 0

	ctrlB := NewSessionController(cfgB, ControllerCallbacks{}, ControllerOverrides{
		TransportFactory: func(_ Config, _ *CredentialManager, _ *AntiPoisonResolver, _ *HeartbeatCoordinator, _ *EventLogger) WorkerTransport {
			return trB
		},
		PoolHooks: PoolHooks{
			ProbeFunc: func(_ context.Context, _ WorkerSession, _ string, _ time.Duration) (time.Duration, error) {
				return 95 * time.Millisecond, nil
			},
		},
		SnapshotInterval: 30 * time.Millisecond,
	})
	ctrlB.Start()
	defer ctrlB.StopAndWait(4 * time.Second)

	waitUntilCond(t, 4*time.Second, "MT-26B initial 2/2 running", func() bool {
		s := ctrlB.Snapshot()
		return s.State == CtrlRunning && s.HealthyWorkers == 2
	})

	ctrlB.NotifyNetworkChange("none", false)
	waitUntilCond(t, 2*time.Second, "MT-26B enters PAUSED_OFFLINE", func() bool {
		return ctrlB.Snapshot().State == CtrlPausedOffline
	})

	gateActive.Store(true)
	ctrlB.NotifyNetworkChange("wifi", false)
	waitUntilCond(t, 1*time.Second, "MT-26B exits PAUSED_OFFLINE immediately while workers still booting", func() bool {
		return ctrlB.Snapshot().State != CtrlPausedOffline
	})

	close(restoreGate)
	waitUntilCond(t, 4*time.Second, "MT-26B recovers fully to CtrlRunning 2/2", func() bool {
		s := ctrlB.Snapshot()
		return s.State == CtrlRunning && s.HealthyWorkers == 2
	})

	ctrlB.StopAndWait(4 * time.Second)
	assertGoroutinesClean(t, baseG, 10)
}

// =============================================================================
// Stage-2 Helper: Deterministic Token-Bucket Slow-Link Wrapper (500 KB/s & 500 kbps)
// =============================================================================

type throttledConn struct {
	net.Conn
	bytesPerSec int64
	mu          sync.Mutex
	nextReadAt  time.Time
	nextWriteAt time.Time
}

func newThrottledConn(c net.Conn, bytesPerSec int64) *throttledConn {
	return &throttledConn{Conn: c, bytesPerSec: bytesPerSec}
}

func (t *throttledConn) pace(n int, isWrite bool) {
	if t.bytesPerSec <= 0 || n <= 0 {
		return
	}
	dur := time.Duration(int64(n)*int64(time.Second)/t.bytesPerSec) / 2
	if dur <= 0 {
		return
	}
	t.mu.Lock()
	now := time.Now()
	slot := &t.nextReadAt
	if isWrite {
		slot = &t.nextWriteAt
	}
	if slot.Before(now) {
		*slot = now
	}
	*slot = slot.Add(dur)
	wait := slot.Sub(now)
	t.mu.Unlock()
	if wait > 0 {
		time.Sleep(wait)
	}
}

func (t *throttledConn) Read(p []byte) (int, error) {
	n, err := t.Conn.Read(p)
	if n > 0 {
		t.pace(n, false)
	}
	return n, err
}

func (t *throttledConn) Write(p []byte) (int, error) {
	t.pace(len(p), true)
	return t.Conn.Write(p)
}

func (t *throttledConn) CloseWrite() error {
	if cw, ok := t.Conn.(closeWriter); ok {
		return cw.CloseWrite()
	}
	return nil
}

// =============================================================================
// MT-27: Active-Stream Shield Zero-Drop SSE / Colab Protection + Clean Idle Eviction
// =============================================================================
func TestMT27_ActiveStreamShieldZeroDropSSEColabProtection(t *testing.T) {
	baseG := runtime.NumGoroutine()
	tr := &mockTransport{}

	cfg := DefaultConfig()
	cfg.CodespaceName = "mt27-sse"
	cfg.LocalPort = 0
	cfg.PoolSize = 2
	cfg.BootQualitySamples = 1
	cfg.BootMicroPayloadCheck = false
	cfg.StopOnExit = false
	cfg.EnableIdleParking = true
	cfg.IdleLightAfter = 40 * time.Millisecond
	cfg.IdleDeepAfter = 80 * time.Millisecond
	cfg.IdleMinActiveDwell = 10 * time.Millisecond
	cfg.SlowLaneEvictRatio = 3.5
	cfg.SlowLaneEvictWindow = 60 * time.Millisecond
	cfg.ActiveStreamShieldEnabled = true
	cfg.ActiveStreamLivenessWindow = 220 * time.Millisecond
	cfg.ActiveStreamStallWindow = 450 * time.Millisecond
	cfg.SlowLaneAbsoluteFloor = 900 * time.Millisecond
	cfg.GitHubMinCallSpacing = 0

	var t1RTTNS atomic.Int64
	var t2RTTNS atomic.Int64
	t1RTTNS.Store(int64(320 * time.Millisecond))
	t2RTTNS.Store(int64(210 * time.Millisecond))

	var rb = NewTerminalRingBuffer()
	logger, err := NewEventLogger("", cfg.MaxLogFileBytes)
	if err != nil {
		t.Fatalf("MT-27 NewEventLogger: %v", err)
	}
	var softDrainEvents atomic.Int32
	logger.SetObserver(func(rec LogRecord) {
		if rec.Event == "WORKER_SLOW_LANE_SOFT_DRAIN" {
			softDrainEvents.Add(1)
		}
		sev, line := FormatLogRecord(rec)
		rb.Append(sev, line)
	})
	defer logger.Close()

	sup := NewSupervisor(cfg, logger, SupervisorDeps{
		Transport: tr,
		PoolHooks: PoolHooks{
			UnderlayProbeFunc: func(_ context.Context, _ []string, _ time.Duration) (time.Duration, string, error) {
				return 115 * time.Millisecond, "1.1.1.1:443", nil
			},
			ProbeFunc: func(_ context.Context, _ WorkerSession, _ string, _ time.Duration) (time.Duration, error) {
				return 210 * time.Millisecond, nil
			},
		},
	})

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- sup.Run(ctx) }()

	waitUntilCond(t, 4*time.Second, "MT-27 2/2 HEALTHY", func() bool {
		return sup.State() == StateHealthy && sup.AtomicPoolSnapshot().HealthyWorkers == 2
	})

	sup.poolMu.Lock()
	pool := sup.activePool
	sup.poolMu.Unlock()
	w1 := pool.workers[0]
	w2 := pool.workers[1]
	w1.SetEWMARTT(time.Duration(t1RTTNS.Load()))
	w2.SetEWMARTT(time.Duration(t2RTTNS.Load()))

	// Pin an active SSE/Colab stream onto tunnel-2 (currently lower RTT than tunnel-1).
	sseConn, err := net.DialTimeout("tcp", sup.AtomicBoundLocalAddr(), 2*time.Second)
	if err != nil {
		cancel()
		<-done
		t.Fatalf("MT-27 SSE dial: %v", err)
	}
	_ = sseConn.SetDeadline(time.Now().Add(8 * time.Second))
	_, _ = sseConn.Write([]byte{0x05, 0x01, 0x00})
	var mrep [2]byte
	_, _ = io.ReadFull(sseConn, mrep[:])
	dom := "aistudio.google.com"
	req := append([]byte{0x05, 0x01, 0x00, 0x03, byte(len(dom))}, dom...)
	req = append(req, 0x01, 0xbb)
	_, _ = sseConn.Write(req)
	var srep [10]byte
	if _, err := io.ReadFull(sseConn, srep[:]); err != nil || srep[1] != 0x00 {
		_ = sseConn.Close()
		cancel()
		<-done
		t.Fatalf("MT-27 SSE SOCKS5 connect failed: err=%v rep=%v", err, srep)
	}
	waitUntilCond(t, 2*time.Second, "MT-27 SSE stream active on tunnel-2", func() bool {
		return w2.ActiveConns() == 1
	})

	// Replay 18.txt: tunnel-1 becomes fast (220ms), tunnel-2 hits 435ms (rho=3.78) then 1150ms (rho=10.0)!
	w1.SetEWMARTT(220 * time.Millisecond)
	w2.SetEWMARTT(435 * time.Millisecond)
	pool.CheckSlowLaneEviction(time.Now())

	// Stream ticks SSE tokens every 25ms across > 10x SlowLaneEvictWindow (650ms) including a 260ms AI thinking silence (<450ms)!
	totalSent := 0
	for i := 0; i < 16; i++ {
		w1.SetEWMARTT(220 * time.Millisecond)
		if i == 4 {
			w2.SetEWMARTT(1150 * time.Millisecond) // Worsen well past 900ms floor while stream is alive!
		}
		chunk := []byte(fmt.Sprintf("data: token-%02d\n\n", i))
		if _, werr := sseConn.Write(chunk); werr != nil {
			_ = sseConn.Close()
			cancel()
			<-done
			t.Fatalf("MT-27 active SSE stream dropped on chunk %d: %v", i, werr)
		}
		got := make([]byte, len(chunk))
		if _, rerr := io.ReadFull(sseConn, got); rerr != nil || !bytes.Equal(got, chunk) {
			_ = sseConn.Close()
			cancel()
			<-done
			t.Fatalf("MT-27 active SSE read failed on chunk %d: err=%v", i, rerr)
		}
		totalSent += len(chunk)
		if i == 8 {
			time.Sleep(260 * time.Millisecond) // AI reasoning pause (> livenessWindow 220ms, < stallWindow 450ms)
		} else {
			time.Sleep(30 * time.Millisecond)
		}
		pool.CheckSlowLaneEviction(time.Now())
	}

	if !w2.IsSlowLaneDegraded() {
		_ = sseConn.Close()
		cancel()
		<-done
		t.Fatal("MT-27 expected tunnel-2 to be Soft-Demoted (SlowLaneDegraded=true)")
	}
	if pool.SlowLaneEvictions() != 0 {
		_ = sseConn.Close()
		cancel()
		<-done
		t.Fatalf("MT-27 Active-Stream Shield failed: expected 0 destructive evictions, got %d", pool.SlowLaneEvictions())
	}
	if pool.PowerState() != PowerActive {
		_ = sseConn.Close()
		cancel()
		<-done
		t.Fatalf("MT-27 IDLE_DEEP must not park tunnel-2 while SSE stream active: power=%s", pool.PowerState())
	}
	if softDrainEvents.Load() < 1 {
		_ = sseConn.Close()
		cancel()
		<-done
		t.Fatal("MT-27 expected WORKER_SLOW_LANE_SOFT_DRAIN log event")
	}

	// Verify 100% of new dials route to tunnel-1 while tunnel-2 stays soft-demoted!
	routed2Before := w2.totalRouted.Load()
	routed1Before := w1.totalRouted.Load()
	for i := 0; i < 10; i++ {
		if err := performSOCKS5DomainEcho(sup.AtomicBoundLocalAddr(), fmt.Sprintf("newdial-%d.example.com", i), 443, []byte("fast-peer"), 2*time.Second); err != nil {
			_ = sseConn.Close()
			cancel()
			<-done
			t.Fatalf("MT-27 new dial %d failed: %v", i, err)
		}
	}
	if w2.totalRouted.Load() != routed2Before || w1.totalRouted.Load() < routed1Before+10 {
		_ = sseConn.Close()
		cancel()
		<-done
		t.Fatalf("MT-27 new dials leaked onto soft-demoted tunnel-2: t1Delta=%d t2Delta=%d",
			w1.totalRouted.Load()-routed1Before, w2.totalRouted.Load()-routed2Before)
	}

	// Close SSE stream cleanly (0 bytes lost) and verify clean idle eviction fires once ActiveConns == 0!
	_ = sseConn.Close()
	waitUntilCond(t, 2*time.Second, "MT-27 tunnel-2 ActiveConns returns to 0", func() bool {
		return w2.ActiveConns() == 0
	})
	w1.SetEWMARTT(220 * time.Millisecond)
	w2.SetEWMARTT(1150 * time.Millisecond)
	waitUntilCond(t, 3*time.Second, "MT-27 clean idle eviction fires after stream finishes", func() bool {
		pool.CheckSlowLaneEviction(time.Now())
		return pool.SlowLaneEvictions() == 1
	})

	cancel()
	<-done
	_ = logger.Close()
	assertGoroutinesClean(t, baseG, 10)
}

// =============================================================================
// MT-28: Blackholed Stream Shield Override & Single-Error Geometric Immunity
// =============================================================================
func TestMT28_BlackholedStreamShieldOverrideAndSingleErrorImmunity(t *testing.T) {
	baseG := runtime.NumGoroutine()

	cfg := DefaultConfig()
	cfg.PoolSize = 2
	cfg.SlowLaneEvictRatio = 3.5
	cfg.SlowLaneEvictWindow = 40 * time.Millisecond
	cfg.ActiveStreamShieldEnabled = true
	cfg.ActiveStreamLivenessWindow = 120 * time.Millisecond
	cfg.ActiveStreamStallWindow = 180 * time.Millisecond
	cfg.ActiveStreamMaxErrRate = 0.20
	cfg.BlackholeErrRate = 0.35
	cfg.SlowLaneAbsoluteFloor = 900 * time.Millisecond
	cfg.GitHubMinCallSpacing = 0

	// Part A: Single isolated error (E_1 = 0.15 < 0.20) MUST keep Active-Stream Shield armed!
	pool := NewTunnelPool(cfg, &mockTransport{}, nil, nil, NewGitHubGuard(cfg, nil, nil), PoolHooks{})
	pool.SetUnderlayBaselineMS(115.0)
	w1, w2 := pool.workers[0], pool.workers[1]
	w1.setState(TunnelHealthy)
	w2.setState(TunnelHealthy)
	w1.SetEWMARTT(220 * time.Millisecond)
	w2.SetEWMARTT(1300 * time.Millisecond)
	w2.TryAcquireSlotWithCap(32)
	w2.RecordWANBytes(2048)

	w2.RecordStreamError() // E_1 = 0.15 < 0.20
	if got := w2.StreamErrorRate(); got < 0.149 || got > 0.151 {
		t.Fatalf("MT-28A expected E_1=0.15, got %.4f", got)
	}
	now := time.Now()
	if !w2.IsActivelyFlowing(now, cfg.ActiveStreamLivenessWindow, cfg.ActiveStreamMaxErrRate) {
		t.Fatal("MT-28A single isolated error (0.15 < 0.20) falsely disarmed IsActivelyFlowing")
	}
	pool.CheckSlowLaneEviction(now)
	if n := pool.CheckSlowLaneEviction(now.Add(60 * time.Millisecond)); n != 0 || !w2.IsSlowLaneDegraded() || w2.IsEvictionTriggered() {
		t.Fatalf("MT-28A single isolated error falsely evicted active stream: n=%d slow=%v trig=%v",
			n, w2.IsSlowLaneDegraded(), w2.IsEvictionTriggered())
	}

	// Part B: Pure idle WAN silence >= ActiveStreamStallWindow with 0 errors MUST NOT trigger blackhole (AND-BUG-04 / L163).
	w2.streamErrRateBit.Store(math.Float64bits(0.0))
	w2.streamErrUpdatedNS.Store(0)
	staleAt := now.Add(220 * time.Millisecond)
	if w2.IsStreamBlackholed(staleAt, cfg.ActiveStreamStallWindow, cfg.BlackholeErrRate) {
		t.Fatal("MT-28B expected IsStreamBlackholed()==false on pure idle WAN silence with 0 errors (AND-BUG-04)")
	}
	// Genuine stream blackhole (ActiveConns > 0 && StreamErrorRate >= BlackholeErrRate) triggers eviction!
	w2.RecordStreamError()
	w2.RecordStreamError()
	w2.RecordStreamError() // E_3 = 0.3859 >= 0.35
	if !w2.IsStreamBlackholed(staleAt, cfg.ActiveStreamStallWindow, cfg.BlackholeErrRate) {
		t.Fatal("MT-28B expected IsStreamBlackholed()==true when ActiveConns>0 and StreamErrorRate>=BlackholeErrRate")
	}
	if n := pool.CheckSlowLaneEviction(staleAt); n != 1 || !w2.IsEvictionTriggered() {
		t.Fatalf("MT-28B blackholed high-error stream was not evicted: n=%d trig=%v", n, w2.IsEvictionTriggered())
	}

	// Part C: 3 consecutive stream errors (E_3 = 0.3859 >= 0.35) -> IsStreamBlackholed() overrides even fresh WAN bytes!
	poolC := NewTunnelPool(cfg, &mockTransport{}, nil, nil, NewGitHubGuard(cfg, nil, nil), PoolHooks{})
	poolC.SetUnderlayBaselineMS(115.0)
	c1, c2 := poolC.workers[0], poolC.workers[1]
	c1.setState(TunnelHealthy)
	c2.setState(TunnelHealthy)
	c1.SetEWMARTT(220 * time.Millisecond)
	c2.SetEWMARTT(1300 * time.Millisecond)
	c2.TryAcquireSlotWithCap(32)
	c2.RecordWANBytes(4096)

	c2.RecordStreamError()
	c2.RecordStreamError()
	c2.RecordStreamError() // E_3 = 0.385875 >= 0.35
	if c2.StreamErrorRate() < 0.38 {
		t.Fatalf("MT-28C expected E_3 >= 0.38, got %.4f", c2.StreamErrorRate())
	}
	nowC := time.Now()
	if !c2.IsStreamBlackholed(nowC, cfg.ActiveStreamStallWindow, cfg.BlackholeErrRate) {
		t.Fatal("MT-28C expected IsStreamBlackholed()==true after 3 consecutive stream errors")
	}
	poolC.CheckSlowLaneEviction(nowC)
	if n := poolC.CheckSlowLaneEviction(nowC.Add(60 * time.Millisecond)); n != 1 || !c2.IsEvictionTriggered() {
		t.Fatalf("MT-28C blackholed 3-error stream was not evicted: n=%d trig=%v", n, c2.IsEvictionTriggered())
	}

	assertGoroutinesClean(t, baseG, 8)
}

// =============================================================================
// MT-29: Slow Iranian Wi-Fi (500 KB/s & 500 kbps) + Bufferbloat Boot Admission
// =============================================================================
func TestMT29_SlowWiFi500KBpsAnd500KbpsBufferbloatBootAdmission(t *testing.T) {
	baseG := runtime.NumGoroutine()

	// Part A: Replay 10.txt (22:51:55 idle_jitter_exceeded) on 500 KB/s link -> Attempt-1 sole acceptance!
	cfgA := DefaultConfig()
	cfgA.CodespaceName = "mt29-500kbps-b"
	cfgA.BootQualitySamples = 3
	cfgA.BootQualityMaxRetries = 2
	cfgA.BootMicroPayloadCheck = true
	cfgA.SoleWorkingMaxRTT = 6000 * time.Millisecond

	loggerA, err := NewEventLogger("", cfgA.MaxLogFileBytes)
	if err != nil {
		t.Fatalf("MT-29A NewEventLogger: %v", err)
	}
	rbA := NewTerminalRingBuffer()
	loggerA.SetObserver(func(rec LogRecord) {
		sev, line := FormatLogRecord(rec)
		rbA.Append(sev, line)
	})

	var connectsA atomic.Int32
	trA := &mockTransport{
		onConn: func(workerID string, seq int64) (*mockWorkerSession, error) {
			connectsA.Add(1)
			return newMockWorkerSession("20.120.56.11:443"), nil
		},
	}
	rtts500KB := []time.Duration{480 * time.Millisecond, 1420 * time.Millisecond, 560 * time.Millisecond} // jitter = 940ms (> 700ms!)
	var probeIdxA atomic.Int32
	tiA := NewTunnelInstance(
		"tunnel-1",
		cfgA,
		trA,
		func(_ context.Context, _ WorkerSession, _ string, _ time.Duration) (time.Duration, error) {
			i := int(probeIdxA.Add(1)-1) % len(rtts500KB)
			return rtts500KB[i], nil
		},
		func(_ context.Context, _ WorkerSession, _ string, _ time.Duration) (time.Duration, error) {
			return 520 * time.Millisecond, nil
		},
		loggerA,
		nil,
		NewGitHubGuard(cfgA, nil, nil),
	)
	tiA.sampleDel = time.Millisecond
	tiA.retryDel = 2 * time.Millisecond

	sessA, repA, err := tiA.BootAndQualify(context.Background(), func(string) float64 { return 0 }, func() float64 { return 115.0 })
	if err != nil {
		_ = loggerA.Close()
		t.Fatalf("MT-29A 500 KB/s sole working tunnel rejected: %v", err)
	}
	_ = sessA.Close()
	_ = loggerA.Close()
	if connectsA.Load() != 1 {
		t.Fatalf("MT-29A expected Attempt-1 admission (1 Connect), got %d (reason=%s p50=%d jitter=%d)",
			connectsA.Load(), repA.Reason, repA.P50MS, repA.JitterMS)
	}
	sawSoleAccept := false
	for _, ln := range rbA.Since(0) {
		if strings.Contains(ln.Text, "accepted on slow link") && strings.Contains(ln.Text, "idle_jitter_exceeded") {
			sawSoleAccept = true
			break
		}
	}
	if !sawSoleAccept {
		t.Fatal("MT-29A expected BOOT_QUALITY_SOLE_ACCEPT log for idle_jitter_exceeded")
	}

	// Part B: Full Supervisor pool on extreme 500 kbps (62.5 KB/s) throttled relay with 1050ms jitter & 1950ms peak RTT.
	throttledTr := &ctxAwareFuncTransport{
		fn: func(_ context.Context, _ string) (WorkerSession, error) {
			base := newMockWorkerSession("20.120.56.11:443")
			return &throttledWorkerSession{WorkerSession: base, bytesPerSec: 62_500}, nil
		},
	}
	cfgB := DefaultConfig()
	cfgB.CodespaceName = "mt29-500kbps"
	cfgB.LocalPort = 0
	cfgB.PoolSize = 2
	cfgB.BootQualitySamples = 3
	cfgB.BootQualityMaxRetries = 2
	cfgB.BootMicroPayloadCheck = true
	cfgB.SoleWorkingMaxRTT = 6000 * time.Millisecond
	cfgB.StopOnExit = false
	cfgB.GitHubMinCallSpacing = 0

	rtts500kb := []time.Duration{900 * time.Millisecond, 1950 * time.Millisecond, 1100 * time.Millisecond} // P50=1100ms, Jitter=1050ms
	var probeIdxB atomic.Int32
	sup := NewSupervisor(cfgB, nil, SupervisorDeps{
		Transport: throttledTr,
		PoolHooks: PoolHooks{
			UnderlayProbeFunc: func(_ context.Context, _ []string, _ time.Duration) (time.Duration, string, error) {
				return 115 * time.Millisecond, "1.1.1.1:443", nil
			},
			ProbeFunc: func(_ context.Context, _ WorkerSession, _ string, _ time.Duration) (time.Duration, error) {
				i := int(probeIdxB.Add(1)-1) % len(rtts500kb)
				return rtts500kb[i], nil
			},
			MicroPayloadProbeFunc: func(_ context.Context, _ WorkerSession, _ string, _ time.Duration) (time.Duration, error) {
				return 1150 * time.Millisecond, nil
			},
			SampleDelay: 2 * time.Millisecond,
			RetryDelay:  5 * time.Millisecond,
		},
	})

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- sup.Run(ctx) }()

	waitUntilCond(t, 6*time.Second, "MT-29B 500 kbps pool reaches 2/2 HEALTHY", func() bool {
		return sup.State() == StateHealthy && sup.AtomicPoolSnapshot().HealthyWorkers == 2
	})

	payload := makeTestPayload(24*1024, 0x77) // ~0.4s wire time at 62.5 KB/s
	if err := performSOCKS5DomainEcho(sup.AtomicBoundLocalAddr(), "slow-500kbps.example.com", 443, payload, 6*time.Second); err != nil {
		cancel()
		<-done
		t.Fatalf("MT-29B 500 kbps SOCKS5 echo failed: %v", err)
	}

	cancel()
	<-done
	assertGoroutinesClean(t, baseG, 10)
}

type throttledWorkerSession struct {
	WorkerSession
	bytesPerSec int64
}

func (s *throttledWorkerSession) DialTarget(ctx context.Context, host string, port uint16) (net.Conn, error) {
	c, err := s.WorkerSession.DialTarget(ctx, host, port)
	if err != nil {
		return nil, err
	}
	return newThrottledConn(c, s.bytesPerSec), nil
}

// =============================================================================
// MT-30: Multi-Metric Composite Routing & Sticky Profile (60s Dwell, Zero Idle Churn)
// =============================================================================
func TestMT30_MultiMetricCompositeRoutingAndStickyProfile(t *testing.T) {
	baseG := runtime.NumGoroutine()

	// Part A: Lossy low-RTT (210ms, err>=0.25) MUST lose primary to clean higher-RTT (320ms, err=0.0)!
	cfgA := DefaultConfig()
	cfgA.PoolSize = 2
	cfgA.RoutingProfile = "balanced"
	poolA := NewTunnelPool(cfgA, &mockTransport{}, nil, nil, NewGitHubGuard(cfgA, nil, nil), PoolHooks{})
	poolA.SetUnderlayBaselineMS(115.0)
	w1, w2 := poolA.workers[0], poolA.workers[1]
	w1.setState(TunnelHealthy)
	w2.setState(TunnelHealthy)
	w1.SetEWMARTT(210 * time.Millisecond)
	w2.SetEWMARTT(320 * time.Millisecond)
	w1.ewmaJitterBits.Store(math.Float64bits(20.0))
	w2.ewmaJitterBits.Store(math.Float64bits(25.0))
	w1.streamErrRateBit.Store(math.Float64bits(0.25))
	w2.streamErrRateBit.Store(math.Float64bits(0.0))

	if q1, q2 := w1.QualityScore(115.0), w2.QualityScore(115.0); !(q2 < q1) {
		t.Fatalf("MT-30A expected clean 320ms Q2 (%.2f) < lossy 210ms Q1 (%.2f)", q2, q1)
	}
	now := time.Now()
	poolA.EvaluateRoutingMode(now)
	if mode, pri := poolA.RoutingMode(); mode != "primary_preferred" || pri != "tunnel-2" {
		t.Fatalf("MT-30A expected lossy tunnel-1 demoted in favor of tunnel-2, got mode=%s pri=%s", mode, pri)
	}

	// Part B: Sticky profile enforces >= 60s dwell & blocks non-blackholed idle eviction while still rescuing blackholes!
	cfgB := DefaultConfig()
	cfgB.PoolSize = 2
	cfgB.RoutingProfile = "sticky"
	cfgB.HysteresisDwellWindow = 25 * time.Second
	cfgB.SlowLaneEvictRatio = 3.5
	cfgB.SlowLaneEvictWindow = 30 * time.Second
	cfgB.ActiveStreamStallWindow = 45 * time.Second
	cfgB.SlowLaneAbsoluteFloor = 900 * time.Millisecond
	cfgB.GitHubMinCallSpacing = 0

	poolB := NewTunnelPool(cfgB, &mockTransport{}, nil, nil, NewGitHubGuard(cfgB, nil, nil), PoolHooks{})
	poolB.SetUnderlayBaselineMS(115.0)
	s1, s2 := poolB.workers[0], poolB.workers[1]
	s1.setState(TunnelHealthy)
	s2.setState(TunnelHealthy)
	s1.SetEWMARTT(200 * time.Millisecond)
	s2.SetEWMARTT(360 * time.Millisecond) // rho=3.13 <= 3.5, relGain=0.44 >= 0.40, absGain=160ms >= 80ms

	poolB.EvaluateRoutingMode(now)
	poolB.EvaluateRoutingMode(now.Add(30 * time.Second))
	if mode, _ := poolB.RoutingMode(); mode != "balanced" {
		t.Fatalf("MT-30B sticky profile promoted before 60s dwell: %s", mode)
	}
	poolB.EvaluateRoutingMode(now.Add(61 * time.Second))
	if mode, pri := poolB.RoutingMode(); mode != "primary_preferred" || pri != "tunnel-1" {
		t.Fatalf("MT-30B sticky profile did not promote after 60s dwell: mode=%s pri=%s", mode, pri)
	}

	// Slow idle s2 in sticky mode -> Soft Demoted ONLY, 0 destructive evictions!
	s2.SetEWMARTT(1200 * time.Millisecond)
	poolB.CheckSlowLaneEviction(now)
	if n := poolB.CheckSlowLaneEviction(now.Add(35 * time.Second)); n != 0 || !s2.IsSlowLaneDegraded() || poolB.SlowLaneEvictions() != 0 {
		t.Fatalf("MT-30B sticky profile evicted non-blackholed idle tunnel: n=%d slow=%v evicts=%d",
			n, s2.IsSlowLaneDegraded(), poolB.SlowLaneEvictions())
	}

	// Pure idle WAN silence on active s2 with 0 stream errors MUST NOT trigger blackhole or evict in sticky mode (AND-BUG-04 / L163)!
	s2.TryAcquireSlotWithCap(32)
	s2.RecordWANBytes(1024)
	if s2.IsStreamBlackholed(now.Add(50*time.Second), cfgB.ActiveStreamStallWindow, cfgB.BlackholeErrRate) {
		t.Fatal("MT-30B expected IsStreamBlackholed()==false on pure idle WAN silence with 0 stream errors (AND-BUG-04)")
	}
	if n := poolB.CheckSlowLaneEviction(now.Add(50 * time.Second)); n != 0 || s2.IsEvictionTriggered() {
		t.Fatalf("MT-30B sticky profile evicted non-blackholed idle active stream: n=%d trig=%v", n, s2.IsEvictionTriggered())
	}

	// Genuine stream blackhole (ActiveConns > 0 && elevated StreamErrorRate) in sticky mode -> STILL evicted to rescue user!
	s2.RecordStreamError()
	s2.RecordStreamError()
	s2.RecordStreamError() // E_3 = 0.3859 >= 0.35
	if !s2.IsStreamBlackholed(now.Add(50*time.Second), cfgB.ActiveStreamStallWindow, cfgB.BlackholeErrRate) {
		t.Fatal("MT-30B expected IsStreamBlackholed()==true when ActiveConns>0 and StreamErrorRate>=BlackholeErrRate")
	}
	if n := poolB.CheckSlowLaneEviction(now.Add(50 * time.Second)); n != 1 || !s2.IsEvictionTriggered() {
		t.Fatalf("MT-30B sticky profile failed blackhole rescue eviction: n=%d trig=%v", n, s2.IsEvictionTriggered())
	}

	assertGoroutinesClean(t, baseG, 8)
}

// =============================================================================
// MT-31: Dual-Degraded Anti-Starvation & Bidirectional Upstream NotifyWANBytes
// =============================================================================
func TestMT31_DualDegradedAntiStarvationAndBidirectionalWANBytes(t *testing.T) {
	baseG := runtime.NumGoroutine()

	// Part A: ISP-wide peak congestion pushes BOTH workers > 1000ms vs 115ms -> 0 evictions, 0 starvation!
	cfgA := DefaultConfig()
	cfgA.PoolSize = 2
	cfgA.SlowLaneEvictRatio = 3.5
	cfgA.SlowLaneEvictWindow = 20 * time.Millisecond
	pool := NewTunnelPool(cfgA, &mockTransport{}, nil, nil, NewGitHubGuard(cfgA, nil, nil), PoolHooks{})
	pool.SetUnderlayBaselineMS(115.0)
	w1, w2 := pool.workers[0], pool.workers[1]
	w1.setState(TunnelHealthy)
	w2.setState(TunnelHealthy)
	w2.SetSlowLaneDegraded(true)
	w1.SetEWMARTT(1050 * time.Millisecond)
	w2.SetEWMARTT(1120 * time.Millisecond)

	now := time.Now()
	pool.CheckSlowLaneEviction(now)
	if n := pool.CheckSlowLaneEviction(now.Add(40 * time.Millisecond)); n != 0 || pool.SlowLaneEvictions() != 0 {
		t.Fatalf("MT-31A dual-congested pool triggered eviction: n=%d evicts=%d", n, pool.SlowLaneEvictions())
	}
	if w1.IsSlowLaneDegraded() || w2.IsSlowLaneDegraded() {
		t.Fatalf("MT-31A anti-starvation guard did not clear SlowLaneDegraded flags: w1=%v w2=%v",
			w1.IsSlowLaneDegraded(), w2.IsSlowLaneDegraded())
	}
	for i := 0; i < 4; i++ {
		lease, lerr := pool.AcquireEndpoint(context.Background())
		if lerr != nil {
			t.Fatalf("MT-31A AcquireEndpoint starved on attempt %d: %v", i, lerr)
		}
		lease.Release()
	}

	// Part B: Pure upstream upload (0 downstream bytes sent) updates TotalWANBytes & LastWANBytesAt!
	sinkDone := make(chan uint64, 1)
	sinkTr := &ctxAwareFuncTransport{
		fn: func(_ context.Context, _ string) (WorkerSession, error) {
			return &uploadSinkSession{WorkerSession: newMockWorkerSession("20.120.56.11:443"), sinkDone: sinkDone}, nil
		},
	}
	cfgB := DefaultConfig()
	cfgB.CodespaceName = "mt31-upload"
	cfgB.LocalPort = 0
	cfgB.PoolSize = 1
	cfgB.BootQualitySamples = 1
	cfgB.BootMicroPayloadCheck = false
	cfgB.StopOnExit = false

	sup := NewSupervisor(cfgB, nil, SupervisorDeps{
		Transport: sinkTr,
		PoolHooks: PoolHooks{
			ProbeFunc: func(_ context.Context, _ WorkerSession, _ string, _ time.Duration) (time.Duration, error) {
				return 120 * time.Millisecond, nil
			},
		},
	})
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- sup.Run(ctx) }()

	waitUntilCond(t, 4*time.Second, "MT-31B pool 1/1 healthy", func() bool {
		return sup.State() == StateHealthy && sup.AtomicPoolSnapshot().HealthyWorkers == 1
	})

	sup.poolMu.Lock()
	uw := sup.activePool.workers[0]
	sup.poolMu.Unlock()
	if uw.TotalWANBytes() != 0 || !uw.LastWANBytesAt().IsZero() {
		cancel()
		<-done
		t.Fatalf("MT-31B expected zero initial WAN bytes, got total=%d at=%v", uw.TotalWANBytes(), uw.LastWANBytesAt())
	}

	upPayload := makeTestPayload(64*1024, 0x99)
	c, err := net.DialTimeout("tcp", sup.AtomicBoundLocalAddr(), 2*time.Second)
	if err != nil {
		cancel()
		<-done
		t.Fatalf("MT-31B dial: %v", err)
	}
	_ = c.SetDeadline(time.Now().Add(4 * time.Second))
	_, _ = c.Write([]byte{0x05, 0x01, 0x00})
	var m [2]byte
	_, _ = io.ReadFull(c, m[:])
	dom := "upload-only.example.com"
	req := append([]byte{0x05, 0x01, 0x00, 0x03, byte(len(dom))}, dom...)
	req = append(req, 0x01, 0xbb)
	_, _ = c.Write(req)
	var rep [10]byte
	_, _ = io.ReadFull(c, rep[:])
	if _, err := c.Write(upPayload); err != nil {
		_ = c.Close()
		cancel()
		<-done
		t.Fatalf("MT-31B upload write failed: %v", err)
	}
	if tc, ok := c.(*net.TCPConn); ok {
		_ = tc.CloseWrite()
	}
	_, _ = io.ReadAll(c)
	_ = c.Close()

	select {
	case sinkBytes := <-sinkDone:
		if sinkBytes != uint64(len(upPayload)) {
			cancel()
			<-done
			t.Fatalf("MT-31B upload sink mismatch: got=%d want=%d", sinkBytes, len(upPayload))
		}
	case <-time.After(3 * time.Second):
		cancel()
		<-done
		t.Fatal("MT-31B timed out waiting for upload sink")
	}

	if uw.TotalWANBytes() < uint64(len(upPayload)) || uw.LastWANBytesAt().IsZero() {
		cancel()
		<-done
		t.Fatalf("MT-31B upstream chunks did not update WAN telemetry: total=%d at=%v", uw.TotalWANBytes(), uw.LastWANBytesAt())
	}

	cancel()
	<-done
	assertGoroutinesClean(t, baseG, 10)
}

type uploadSinkSession struct {
	WorkerSession
	sinkDone chan uint64
}

func (s *uploadSinkSession) DialTarget(ctx context.Context, host string, port uint16) (net.Conn, error) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, err
	}
	go func() {
		defer ln.Close()
		c, aerr := ln.Accept()
		if aerr != nil {
			return
		}
		defer c.Close()
		n, _ := io.Copy(io.Discard, c)
		select {
		case s.sinkDone <- uint64(n):
		default:
		}
	}()
	return (&net.Dialer{Timeout: 2 * time.Second}).DialContext(ctx, "tcp", ln.Addr().String())
}

// =============================================================================
// MT-32: Stage-1 CSFB Handover + Stage-2 Active-Stream Shield Coexistence
// =============================================================================
func TestMT32_Stage1PlusStage2CombinedHandoverWithActiveStreams(t *testing.T) {
	baseG := runtime.NumGoroutine()
	var sessGen32 sync.Map
	var curGen32, minHealthyGen32 atomic.Int32
	tr := &mockTransport{
		onConn: func(_ string, _ int64) (*mockWorkerSession, error) {
			s := newMockWorkerSession("20.93.53.155:443")
			sessGen32.Store(s, curGen32.Load())
			return s, nil
		},
	}

	cfg := DefaultConfig()
	cfg.CodespaceName = "mt32-s1-s2"
	cfg.LocalPort = 0
	cfg.PoolSize = 2
	cfg.BootQualitySamples = 1
	cfg.BootMicroPayloadCheck = false
	cfg.StopOnExit = false
	cfg.NetworkDebounceInterval = 70 * time.Millisecond
	cfg.BackoffMin = 20 * time.Millisecond
	cfg.BackoffMax = 40 * time.Millisecond
	cfg.SlowLaneEvictRatio = 3.5
	cfg.SlowLaneEvictWindow = 50 * time.Millisecond
	cfg.ActiveStreamShieldEnabled = true
	cfg.ActiveStreamLivenessWindow = 250 * time.Millisecond
	cfg.ActiveStreamStallWindow = 450 * time.Millisecond
	cfg.SlowLaneAbsoluteFloor = 900 * time.Millisecond
	cfg.GitHubMinCallSpacing = 0

	ctrl := NewSessionController(cfg, ControllerCallbacks{}, ControllerOverrides{
		TransportFactory: func(_ Config, _ *CredentialManager, _ *AntiPoisonResolver, _ *HeartbeatCoordinator, _ *EventLogger) WorkerTransport {
			return tr
		},
		PoolHooks: PoolHooks{
			UnderlayProbeFunc: func(_ context.Context, _ []string, _ time.Duration) (time.Duration, string, error) {
				return 115 * time.Millisecond, "1.1.1.1:443", nil
			},
			ProbeFunc: func(_ context.Context, sess WorkerSession, _ string, _ time.Duration) (time.Duration, error) {
				if g, ok := sessGen32.Load(sess); ok && g.(int32) < minHealthyGen32.Load() {
					return 0, errors.New("simulated CSFB dead socket")
				}
				return 200 * time.Millisecond, nil
			},
		},
		SnapshotInterval: 40 * time.Millisecond,
	})
	ctrl.NotifyNetworkChange("cellular", true)
	ctrl.Start()
	defer ctrl.StopAndWait(4 * time.Second)

	waitUntilCond(t, 4*time.Second, "MT-32 initial 2/2 on cellular", func() bool {
		s := ctrl.Snapshot()
		return s.State == CtrlRunning && s.HealthyWorkers == 2
	})

	sup := ctrl.activeSup.Load()
	sup.poolMu.Lock()
	pool := sup.activePool
	sup.poolMu.Unlock()
	w1, w2 := pool.workers[0], pool.workers[1]
	w1.SetEWMARTT(320 * time.Millisecond)
	w2.SetEWMARTT(200 * time.Millisecond)

	// Open active SSE stream pinned to tunnel-2, then arm Stage-2 Active-Stream Shield on tunnel-2.
	sseConn, err := net.DialTimeout("tcp", ctrl.Snapshot().LocalAddr, 2*time.Second)
	if err != nil {
		t.Fatalf("MT-32 dial: %v", err)
	}
	_ = sseConn.SetDeadline(time.Now().Add(5 * time.Second))
	_, _ = sseConn.Write([]byte{0x05, 0x01, 0x00})
	var m [2]byte
	_, _ = io.ReadFull(sseConn, m[:])
	dom := "gemini.google.com"
	req := append([]byte{0x05, 0x01, 0x00, 0x03, byte(len(dom))}, dom...)
	req = append(req, 0x01, 0xbb)
	_, _ = sseConn.Write(req)
	var rep [10]byte
	_, _ = io.ReadFull(sseConn, rep[:])
	_, _ = sseConn.Write([]byte("sse-init"))
	var initAck [8]byte
	_, _ = io.ReadFull(sseConn, initAck[:])

	waitUntilCond(t, 2*time.Second, "MT-32 active SSE on tunnel-2", func() bool {
		return w2.ActiveConns() == 1
	})
	w1.SetEWMARTT(200 * time.Millisecond)
	w2.SetEWMARTT(1150 * time.Millisecond)
	pool.CheckSlowLaneEviction(time.Now())
	time.Sleep(70 * time.Millisecond)
	pool.CheckSlowLaneEviction(time.Now())

	if !w2.IsSlowLaneDegraded() || pool.SlowLaneEvictions() != 0 {
		_ = sseConn.Close()
		t.Fatalf("MT-32 Stage-2 shield did not soft-drain tunnel-2 cleanly: slow=%v evicts=%d",
			w2.IsSlowLaneDegraded(), pool.SlowLaneEvictions())
	}

	// Trigger Stage-1 CSFB same-type cellular handover WHILE Stage-2 shield is armed!
	beforeConn := tr.connects.Load()
	curGen32.Store(1)
	minHealthyGen32.Store(1)
	tHandover := time.Now()
	ctrl.NotifyNetworkChange("cellular", true)
	waitUntilCond(t, 2500*time.Millisecond, "MT-32 Stage-1 CSFB handover recovers 2/2", func() bool {
		s := ctrl.Snapshot()
		return tr.connects.Load() >= beforeConn+2 && s.State == CtrlRunning && s.HealthyWorkers == 2
	})
	if time.Since(tHandover) > 2500*time.Millisecond {
		_ = sseConn.Close()
		t.Fatalf("MT-32 handover exceeded 2.5s budget: %s", time.Since(tHandover))
	}
	if ctrl.Guard().CachedSnapshot().CallsLast5Min != 0 {
		_ = sseConn.Close()
		t.Fatalf("MT-32 handover consumed %d GitHub calls (want 0)", ctrl.Guard().CachedSnapshot().CallsLast5Min)
	}
	_ = sseConn.Close()

	if err := performSOCKS5DomainEcho(ctrl.Snapshot().LocalAddr, "post-csfb.example.com", 443, []byte("mt32-recovered"), 2*time.Second); err != nil {
		t.Fatalf("MT-32 post-handover SOCKS5 echo failed: %v", err)
	}

	ctrl.StopAndWait(4 * time.Second)
	assertGoroutinesClean(t, baseG, 10)
}

// =============================================================================
// MT-33..MT-38: Phase 6 Stage 3 — Gzip Archive, Clustering, IDLE_DEEP, Ring 2500 & Clock Parity
// =============================================================================

func TestMT33_Stage3ArchiveGzipRotationAndFIFOCap(t *testing.T) {
	baseG := runtime.NumGoroutine()
	dir := t.TempDir()
	logPath := filepath.Join(dir, DefaultLogFileName)

	// Pre-plant orphaned crash artifacts to prove startup recovery deletes only .tmp/.rotating.*
	staleTmp := filepath.Join(dir, "archive_20260101_000000_000001.jsonl.gz.tmp")
	staleRot := logPath + ".rotating.99"
	if err := os.WriteFile(staleTmp, []byte("partial"), 0o600); err != nil {
		t.Fatalf("MT-33 write stale tmp: %v", err)
	}
	if err := os.WriteFile(staleRot, []byte("rotating"), 0o600); err != nil {
		t.Fatalf("MT-33 write stale rot: %v", err)
	}

	const maxSeg = int64(2048)
	const maxCap = int64(3200)
	l, err := newEventLoggerForTest(logPath, maxSeg, maxCap, true, 60*time.Second, 200*time.Millisecond)
	if err != nil {
		t.Fatalf("MT-33 new logger: %v", err)
	}

	if _, err := os.Stat(staleTmp); !os.IsNotExist(err) {
		_ = l.Close()
		t.Fatalf("MT-33 startup cleanup did not remove stale tmp: %v", err)
	}
	if _, err := os.Stat(staleRot); !os.IsNotExist(err) {
		_ = l.Close()
		t.Fatalf("MT-33 startup cleanup did not remove stale rotating file: %v", err)
	}

	// Emit 220 diverse records (~55-65 KiB raw JSONL -> ~25+ segment rotations -> FIFO pruning down to <= 3200B cap).
	for i := 0; i < 220; i++ {
		l.Log("POOL_SUMMARY", map[string]any{
			"seq_idx":          i,
			"state":            "RUNNING",
			"power_state":      "ACTIVE",
			"routing_mode":     "balanced",
			"healthy_workers":  2,
			"pool_size":        2,
			"active_conns":     (i % 19) + 1,
			"aggregate_p50_ms": 210.5 + float64(i%37)*0.7,
			"total_bytes_up":   uint64(i * 4096),
			"total_bytes_down": uint64(i * 32768),
			"network_type":     "cellular",
			"note":             fmt.Sprintf("entropy-%04d-%x", i, sha256.Sum256([]byte(fmt.Sprintf("k-%d", i)))),
		})
	}

	if err := l.Close(); err != nil {
		t.Fatalf("MT-33 logger close: %v", err)
	}
	if dropped := l.DroppedCount(); dropped != 0 {
		t.Fatalf("MT-33 unexpected dropped records: %d", dropped)
	}

	archives := listArchiveFiles(dir)
	if len(archives) < 2 {
		t.Fatalf("MT-33 expected >= 2 gzipped archives retained, got %d", len(archives))
	}
	if len(archives) >= 12 {
		t.Fatalf("MT-33 FIFO pruning failed to trim excess segments: still have %d archives", len(archives))
	}

	var archTotal int64
	decodedTotal := 0
	for _, ap := range archives {
		info, err := os.Stat(ap)
		if err != nil {
			t.Fatalf("MT-33 stat archive %s: %v", ap, err)
		}
		archTotal += info.Size()

		f, err := os.Open(ap)
		if err != nil {
			t.Fatalf("MT-33 open archive %s: %v", ap, err)
		}
		gz, err := gzip.NewReader(f)
		if err != nil {
			_ = f.Close()
			t.Fatalf("MT-33 gzip reader %s: %v", ap, err)
		}
		rawBytes, err := io.ReadAll(gz)
		_ = gz.Close()
		_ = f.Close()
		if err != nil {
			t.Fatalf("MT-33 decompress %s: %v", ap, err)
		}
		for _, ln := range strings.Split(strings.TrimSpace(string(rawBytes)), "\n") {
			if ln == "" {
				continue
			}
			var rec LogRecord
			if err := json.Unmarshal([]byte(ln), &rec); err != nil {
				t.Fatalf("MT-33 invalid JSONL inside %s: %v (%s)", ap, err, ln)
			}
			if rec.SchemaVersion != 1 || rec.UnixMS <= 0 || rec.Event == "" {
				t.Fatalf("MT-33 invalid archived record fields in %s: %+v", ap, rec)
			}
			decodedTotal++
		}
	}

	if archTotal > maxCap {
		t.Fatalf("MT-33 archive total %d exceeded maxArchiveBytes %d", archTotal, maxCap)
	}
	if decodedTotal == 0 {
		t.Fatalf("MT-33 expected decoded records across gzipped archives, got 0")
	}
	if _, segs := l.ArchiveStats(); segs != len(archives) {
		t.Fatalf("MT-33 ArchiveStats count=%d != disk count=%d", segs, len(archives))
	}

	entries, _ := os.ReadDir(dir)
	for _, ent := range entries {
		name := ent.Name()
		if strings.HasSuffix(name, ".tmp") || strings.Contains(name, ".rotating.") {
			t.Fatalf("MT-33 leftover temporary file after rotation: %s", name)
		}
	}

	assertGoroutinesClean(t, baseG, 5)
}

func TestMT34_Stage3ErrorBurstClusteringAndSecretRedaction(t *testing.T) {
	baseG := runtime.NumGoroutine()
	dir := t.TempDir()
	logPath := filepath.Join(dir, DefaultLogFileName)

	l, err := newEventLoggerForTest(logPath, 512*1024, 32*1024*1024, true, 90*time.Millisecond, 30*time.Millisecond)
	if err != nil {
		t.Fatalf("MT-34 new logger: %v", err)
	}

	rawGitHub := "ghp_AbCdEfGhIjKlMnOpQrStUvWxYz1234567890"
	rawBearer := "superSecretJwtPayloadValue987654"
	rawTunnel := "dtSecretTunnelTokenXYZ123"
	rawTrace := "0af123456789abcdef0123456789abcdef"

	for i := 0; i < 48; i++ {
		l.Log("SOCKS_STREAM_ERR", map[string]any{
			"tunnel_id": "tunnel-1",
			"error": fmt.Sprintf(
				"dial failure 10.0.0.1:%d token=%s Authorization: Bearer %s X-Tunnel-Authorization: %s &traceId=%s",
				20000+i, rawGitHub, rawBearer, rawTunnel, rawTrace,
			),
		})
	}
	for i := 0; i < 10; i++ {
		l.Log("WORKER_BOOT_FAIL", map[string]any{
			"tunnel_id": "tunnel-2",
			"error":     fmt.Sprintf("ssh handshake timeout 192.168.1.50:%d &traceId=%s", 30000+i, rawTrace),
		})
	}

	// Wait past clusterWindow (90ms) so clusters auto-flush before Close() as well.
	time.Sleep(180 * time.Millisecond)
	if err := l.Close(); err != nil {
		t.Fatalf("MT-34 close: %v", err)
	}

	rawDisk, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatalf("MT-34 read log: %v", err)
	}
	diskText := string(rawDisk)
	for _, secret := range []string{rawGitHub, rawBearer, rawTunnel} {
		if strings.Contains(diskText, secret) {
			t.Fatalf("MT-34 leaked secret %q into archived JSONL: %s", secret, diskText)
		}
	}

	lines := strings.Split(strings.TrimSpace(diskText), "\n")
	if len(lines) > 6 {
		t.Fatalf("MT-34 clustering failed to coalesce 58 burst errors: got %d JSONL lines", len(lines))
	}

	foundStreamCluster := false
	for _, ln := range lines {
		var rec LogRecord
		if err := json.Unmarshal([]byte(ln), &rec); err != nil {
			t.Fatalf("MT-34 invalid JSONL: %v", err)
		}
		if rec.Event == "SOCKS_STREAM_ERR" && rec.RepeatCount > 0 {
			foundStreamCluster = true
			if rec.RepeatCount != 47 {
				t.Fatalf("MT-34 expected RepeatCount=47 coalesced duplicates, got %d", rec.RepeatCount)
			}
			if rec.ClusterSig == "" || rec.FirstUnixMS <= 0 || rec.LastUnixMS < rec.FirstUnixMS {
				t.Fatalf("MT-34 incomplete cluster metadata: %+v", rec)
			}
			for _, tok := range []string{rawGitHub, rawBearer, rawTunnel, rawTrace} {
				if strings.Contains(rec.ClusterSig, tok) {
					t.Fatalf("MT-34 secret/trace leaked into cluster_sig: %s", rec.ClusterSig)
				}
			}
			_, formatted := FormatLogRecord(rec)
			if !strings.Contains(formatted, "(x47 clustered)") {
				t.Fatalf("MT-34 FormatLogRecord missing clustered suffix: %s", formatted)
			}
		}
	}
	if !foundStreamCluster {
		t.Fatalf("MT-34 missing clustered SOCKS_STREAM_ERR record; disk=%s", diskText)
	}

	deduped, _ := l.ArchiveStats()
	if deduped < 56 {
		t.Fatalf("MT-34 expected >= 56 deduped burst errors, got %d", deduped)
	}
	assertGoroutinesClean(t, baseG, 5)
}

func TestMT35_Stage3EnrichedPoolSummaryAndSessionRollup(t *testing.T) {
	baseG := runtime.NumGoroutine()
	tr := &mockTransport{}
	dataDir := t.TempDir()

	cfg := DefaultConfig()
	cfg.DataDir = dataDir
	cfg.CodespaceName = "mt35-rollup"
	cfg.LocalPort = 0
	cfg.PoolSize = 2
	cfg.BootQualitySamples = 1
	cfg.BootMicroPayloadCheck = false
	cfg.StopOnExit = false
	cfg.NetworkDebounceInterval = 40 * time.Millisecond
	cfg.BackoffMin = 20 * time.Millisecond
	cfg.BackoffMax = 40 * time.Millisecond
	cfg.GitHubMinCallSpacing = 0

	ctrl := NewSessionController(cfg, ControllerCallbacks{}, ControllerOverrides{
		TransportFactory: func(_ Config, _ *CredentialManager, _ *AntiPoisonResolver, _ *HeartbeatCoordinator, _ *EventLogger) WorkerTransport {
			return tr
		},
		PoolHooks: PoolHooks{
			UnderlayProbeFunc: func(_ context.Context, _ []string, _ time.Duration) (time.Duration, string, error) {
				return 112 * time.Millisecond, "1.1.1.1:443", nil
			},
			ProbeFunc: func(_ context.Context, _ WorkerSession, _ string, _ time.Duration) (time.Duration, error) {
				return 195 * time.Millisecond, nil
			},
		},
		SnapshotInterval: 40 * time.Millisecond,
	})
	ctrl.NotifyNetworkChange("wifi", false)
	ctrl.Start()

	waitUntilCond(t, 4*time.Second, "MT-35 2/2 healthy", func() bool {
		s := ctrl.Snapshot()
		return s.State == CtrlRunning && s.HealthyWorkers == 2
	})

	if err := performSOCKS5DomainEcho(ctrl.Snapshot().LocalAddr, "api.example.com", 443, []byte("mt35-summary-traffic"), 2*time.Second); err != nil {
		ctrl.StopAndWait(4 * time.Second)
		t.Fatalf("MT-35 SOCKS5 echo failed: %v", err)
	}

	sup := ctrl.activeSup.Load()
	if sup == nil {
		ctrl.StopAndWait(4 * time.Second)
		t.Fatalf("MT-35 activeSup nil")
	}
	sup.emitPoolSummary(sup.activeProxyPtr.Load(), sup.activePoolPtr.Load())

	ctrl.StopAndWait(4 * time.Second)

	logPath := filepath.Join(dataDir, DefaultLogFileName)
	rawBytes, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatalf("MT-35 read jsonl: %v", err)
	}

	var gotPoolSummary, gotSessionRollup bool
	for _, ln := range strings.Split(strings.TrimSpace(string(rawBytes)), "\n") {
		if ln == "" {
			continue
		}
		var rec LogRecord
		if err := json.Unmarshal([]byte(ln), &rec); err != nil {
			t.Fatalf("MT-35 invalid jsonl: %v", err)
		}
		switch rec.Event {
		case "POOL_SUMMARY":
			gotPoolSummary = true
			for _, reqKey := range []string{
				"state", "power_state", "routing_mode", "healthy_workers", "pool_size",
				"aggregate_p50_ms", "rtt_p95_ms", "rtt_p99_ms", "network_type", "is_metered",
				"total_bytes_up", "total_bytes_down", "waf_5m", "waf_max_5m",
				"t1_state", "t1_rtt_ms", "t1_jitter_ms", "t1_err_rate", "t1_rho", "t1_pmtu576",
				"t2_state", "t2_rtt_ms",
			} {
				if _, ok := rec.Fields[reqKey]; !ok {
					t.Fatalf("MT-35 POOL_SUMMARY missing enriched field %q: %+v", reqKey, rec.Fields)
				}
			}
			if gotNet, _ := rec.Fields["network_type"].(string); gotNet != "wifi" {
				t.Fatalf("MT-35 POOL_SUMMARY network_type=%q want wifi", gotNet)
			}
			if _, txt := FormatLogRecord(rec); !strings.Contains(txt, "[Summary]") {
				t.Fatalf("MT-35 FormatLogRecord(POOL_SUMMARY) unexpected format: %s", txt)
			}
		case "SESSION_ROLLUP":
			gotSessionRollup = true
			for _, reqKey := range []string{
				"duration_sec", "total_bytes_up", "total_bytes_down",
				"total_failovers", "primary_switches", "slow_lane_evictions",
				"clustered_errors_deduped", "archive_segments_count", "stop_reason",
			} {
				if _, ok := rec.Fields[reqKey]; !ok {
					t.Fatalf("MT-35 SESSION_ROLLUP missing field %q: %+v", reqKey, rec.Fields)
				}
			}
			if _, txt := FormatLogRecord(rec); !strings.Contains(txt, "[Session]") {
				t.Fatalf("MT-35 FormatLogRecord(SESSION_ROLLUP) unexpected format: %s", txt)
			}
		}
	}

	if !gotPoolSummary {
		t.Fatalf("MT-35 no POOL_SUMMARY recorded in %s", logPath)
	}
	if !gotSessionRollup {
		t.Fatalf("MT-35 no SESSION_ROLLUP recorded in %s", logPath)
	}
	assertGoroutinesClean(t, baseG, 10)
}

func TestMT36_Stage3DirtyBufferIdleDeepZeroWakeups(t *testing.T) {
	baseG := runtime.NumGoroutine()
	logPath := filepath.Join(t.TempDir(), DefaultLogFileName)

	// Short 35ms flush cadence so idle wakeup multiplication is exposed rapidly.
	l, err := newEventLoggerForTest(logPath, 512*1024, 32*1024*1024, true, 60*time.Second, 35*time.Millisecond)
	if err != nil {
		t.Fatalf("MT-36 new logger: %v", err)
	}

	// Clean at boot: zero logs -> timer must remain disarmed for 160ms (> 4x cadence).
	time.Sleep(160 * time.Millisecond)
	if wakes := l.timerWakeCount.Load(); wakes != 0 {
		_ = l.Close()
		t.Fatalf("MT-36 idle logger woke up %d times before any dirty write (want 0)", wakes)
	}
	if flushes := l.flushCount.Load(); flushes != 0 {
		_ = l.Close()
		t.Fatalf("MT-36 idle logger flushed %d times cleanly (want 0)", flushes)
	}

	// Write 1 dirty event: timer arms once, flushes cleanly within ~35ms.
	l.Log("BOOT_READY", map[string]any{"healthy_workers": 2, "pool_size": 2})
	waitUntilCond(t, 500*time.Millisecond, "MT-36 single dirty flush executes", func() bool {
		return l.flushCount.Load() == 1
	})

	raw, err := os.ReadFile(logPath)
	if err != nil || !strings.Contains(string(raw), "BOOT_READY") {
		_ = l.Close()
		t.Fatalf("MT-36 flushed log missing BOOT_READY: err=%v raw=%q", err, string(raw))
	}

	wakesBeforeIdle := l.timerWakeCount.Load()
	flushesBeforeIdle := l.flushCount.Load()

	// Sustained silence (IDLE_DEEP): wait 260ms (~7.4x cadence) and prove ZERO wakeups/flushes occur.
	time.Sleep(260 * time.Millisecond)
	if gotW := l.timerWakeCount.Load(); gotW != wakesBeforeIdle {
		_ = l.Close()
		t.Fatalf("MT-36 timer woke %d extra times during clean IDLE_DEEP silence (want 0)", gotW-wakesBeforeIdle)
	}
	if gotF := l.flushCount.Load(); gotF != flushesBeforeIdle {
		_ = l.Close()
		t.Fatalf("MT-36 disk flushed %d extra times during clean IDLE_DEEP silence (want 0)", gotF-flushesBeforeIdle)
	}

	if err := l.Close(); err != nil {
		t.Fatalf("MT-36 close: %v", err)
	}
	assertGoroutinesClean(t, baseG, 5)
}

func TestMT37_Stage3RingBuffer2500AndClearPreservesArchive(t *testing.T) {
	baseG := runtime.NumGoroutine()
	dir := t.TempDir()
	logPath := filepath.Join(dir, DefaultLogFileName)

	l, err := newEventLoggerForTest(logPath, 2048, 256*1024, true, 60*time.Second, 200*time.Millisecond)
	if err != nil {
		t.Fatalf("MT-37 logger: %v", err)
	}

	rb := NewTerminalRingBuffer()
	l.SetObserver(func(rec LogRecord) {
		sev, line := FormatLogRecord(rec)
		rb.AppendAt(time.UnixMilli(rec.UnixMS), sev, line)
	})

	// Fill archive + exceed 2500-line ring buffer (3100 entries with multi-byte UTF-8 payloads > 384 bytes).
	longSuffix := strings.Repeat("آ", 180) + " 🔒 utf8-boundary-test-tail"
	for i := 0; i < 3100; i++ {
		if i < 60 {
			l.Log("POOL_SUMMARY", map[string]any{
				"state":           "RUNNING",
				"power_state":     "ACTIVE",
				"routing_mode":    "balanced",
				"healthy_workers": 2,
				"pool_size":       2,
				"padding":         fmt.Sprintf("%04d-%s", i, longSuffix),
			})
		} else {
			rb.AppendAt(time.UnixMilli(1780000000000+int64(i)*1000), LogInfo, fmt.Sprintf("[Line-%04d] %s", i, longSuffix))
		}
	}
	if err := l.Close(); err != nil {
		t.Fatalf("MT-37 close: %v", err)
	}

	if rb.Len() != TerminalRingCapacity || TerminalRingCapacity != 2500 {
		t.Fatalf("MT-37 ring capacity=%d len=%d (want 2500)", TerminalRingCapacity, rb.Len())
	}

	lines := rb.Since(0)
	if len(lines) != 2500 {
		t.Fatalf("MT-37 Since(0) returned %d lines, want 2500", len(lines))
	}
	if lines[0].Seq != lines[len(lines)-1].Seq-2499 {
		t.Fatalf("MT-37 non-contiguous ring eviction sequences: first=%d last=%d", lines[0].Seq, lines[len(lines)-1].Seq)
	}
	for idx, ln := range lines {
		if ln.UnixMS <= 0 {
			t.Fatalf("MT-37 line %d missing UnixMS: %+v", idx, ln)
		}
		if len(ln.Text) > TerminalMaxLineBytes {
			t.Fatalf("MT-37 line %d exceeded max bytes %d: len=%d", idx, TerminalMaxLineBytes, len(ln.Text))
		}
		if !utf8.ValidString(ln.Text) {
			t.Fatalf("MT-37 line %d broken UTF-8 truncation: %q", idx, ln.Text)
		}
	}

	archivesBefore := listArchiveFiles(dir)
	if len(archivesBefore) == 0 {
		t.Fatalf("MT-37 expected rotated gzip archive files before Clear()")
	}
	beforeSizes := make(map[string]int64, len(archivesBefore)+1)
	if info, err := os.Stat(logPath); err == nil {
		beforeSizes[logPath] = info.Size()
	}
	for _, ap := range archivesBefore {
		info, err := os.Stat(ap)
		if err != nil {
			t.Fatalf("MT-37 stat before clear %s: %v", ap, err)
		}
		beforeSizes[ap] = info.Size()
	}

	// Clearing the UI ring buffer MUST preserve all disk archives byte-for-byte.
	rb.Clear()
	if rb.Len() != 0 || len(rb.Since(0)) != 0 {
		t.Fatalf("MT-37 ring buffer not empty after Clear()")
	}
	for path, wantSize := range beforeSizes {
		info, err := os.Stat(path)
		if err != nil || info.Size() != wantSize {
			t.Fatalf("MT-37 Clear() mutated archive %s (want=%d gotErr=%v)", path, wantSize, err)
		}
	}

	assertGoroutinesClean(t, baseG, 5)
}

func TestMT38_Stage3UnixMSClockParityAndUTF8Truncation(t *testing.T) {
	baseG := runtime.NumGoroutine()
	rb := NewTerminalRingBuffer()

	utcInstant := time.Date(2026, 7, 1, 12, 0, 0, 0, time.UTC)
	irstZone := time.FixedZone("IRST", 3*3600+1800)
	irstInstant := utcInstant.In(irstZone)

	lUTC := rb.AppendAt(utcInstant, LogInfo, "[Ready] instant-utc")
	lIRST := rb.AppendAt(irstInstant, LogInfo, "[Ready] instant-irst")

	if lUTC.UnixMS != lIRST.UnixMS || lUTC.UnixMS != utcInstant.UnixMilli() {
		t.Fatalf("MT-38 UnixMS mismatch across timezones: utc=%d irst=%d want=%d",
			lUTC.UnixMS, lIRST.UnixMS, utcInstant.UnixMilli())
	}

	// Simulate Android formatting from unix_ms in Asia/Tehran (+03:30) — both render identically!
	gotFromUTC := time.UnixMilli(lUTC.UnixMS).In(irstZone).Format("15:04:05")
	gotFromIRST := time.UnixMilli(lIRST.UnixMS).In(irstZone).Format("15:04:05")
	if gotFromUTC != "15:30:00" || gotFromIRST != "15:30:00" {
		t.Fatalf("MT-38 timezone unification mismatch: fromUTC=%s fromIRST=%s want=15:30:00", gotFromUTC, gotFromIRST)
	}

	rawJSON, err := json.Marshal(rb.Since(0))
	if err != nil {
		t.Fatalf("MT-38 json marshal TerminalLine: %v", err)
	}
	var decoded []map[string]any
	if err := json.Unmarshal(rawJSON, &decoded); err != nil || len(decoded) != 2 {
		t.Fatalf("MT-38 json decode TerminalLine failed: %v (%s)", err, string(rawJSON))
	}
	for _, key := range []string{"seq", "unix_ms", "ts", "level", "text"} {
		if _, ok := decoded[0][key]; !ok {
			t.Fatalf("MT-38 TerminalLine JSON missing field %q: %s", key, string(rawJSON))
		}
	}

	// Verify rune-boundary-safe UTF-8 truncation with 4-byte emoji straddling maxBytes=10.
	sample := "ab😀cd😀ef"
	trunc := truncateUTF8(sample, 5)
	if !utf8.ValidString(trunc) || len(trunc) > 5 {
		t.Fatalf("MT-38 invalid UTF-8 truncation result: %q (len=%d)", trunc, len(trunc))
	}

	assertGoroutinesClean(t, baseG, 5)
}

// =============================================================================
// MT-39..MT-42: Phase 6 Stage 4 — Live Mid-Session SetStopOnExit & Race Safety
// =============================================================================

func readShutdownCompleteRecord(t *testing.T, logPath string) LogRecord {
	t.Helper()
	raw, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatalf("read session log %s: %v", logPath, err)
	}
	for _, ln := range strings.Split(strings.TrimSpace(string(raw)), "\n") {
		if strings.TrimSpace(ln) == "" {
			continue
		}
		var rec LogRecord
		if err := json.Unmarshal([]byte(ln), &rec); err != nil {
			continue
		}
		if rec.Event == "SHUTDOWN_COMPLETE" {
			return rec
		}
	}
	t.Fatalf("SHUTDOWN_COMPLETE record not found in %s", logPath)
	return LogRecord{}
}

func TestMT39_LiveStopOnExitMidSessionDisablePreventsVMStop(t *testing.T) {
	baseG := runtime.NumGoroutine()
	tr := &mockTransport{}
	var stopCalls atomic.Int32
	dataDir := t.TempDir()

	cfg := DefaultConfig()
	cfg.DataDir = dataDir
	cfg.CodespaceName = "mt39-space"
	cfg.LocalPort = 0
	cfg.PoolSize = 2
	cfg.BootQualitySamples = 1
	cfg.BootMicroPayloadCheck = false
	cfg.StopOnExit = true
	cfg.GitHubMinCallSpacing = 0

	ctrl := NewSessionController(cfg, ControllerCallbacks{}, ControllerOverrides{
		TransportFactory: func(_ Config, _ *CredentialManager, _ *AntiPoisonResolver, _ *HeartbeatCoordinator, _ *EventLogger) WorkerTransport {
			return tr
		},
		StopCodespace: func(_ context.Context, _ Config) error {
			stopCalls.Add(1)
			return nil
		},
		PoolHooks: PoolHooks{
			ProbeFunc: func(_ context.Context, _ WorkerSession, _ string, _ time.Duration) (time.Duration, error) {
				return 90 * time.Millisecond, nil
			},
			SampleDelay: 5 * time.Millisecond,
			RetryDelay:  10 * time.Millisecond,
		},
		SnapshotInterval: 40 * time.Millisecond,
	})
	ctrl.Start()

	waitUntilCond(t, 4*time.Second, "MT-39 CtrlRunning 2/2", func() bool {
		s := ctrl.Snapshot()
		return s.State == CtrlRunning && s.HealthyWorkers == 2
	})

	// Disable StopOnExit live mid-session (replays 10.txt / 14.txt PC+phone coexistence fix).
	ctrl.SetStopOnExit(false)
	if ctrl.StopOnExit() {
		ctrl.StopAndWait(4 * time.Second)
		t.Fatal("MT-39 expected controller StopOnExit() == false")
	}

	ctrl.StopAndWait(4 * time.Second)
	if got := stopCalls.Load(); got != 0 {
		t.Fatalf("MT-39 expected 0 StopCodespace calls after mid-session disable, got %d", got)
	}
	rec := readShutdownCompleteRecord(t, filepath.Join(dataDir, DefaultLogFileName))
	if invoked, _ := rec.Fields["stop_codespace_invoked"].(bool); invoked {
		t.Fatalf("MT-39 expected stop_codespace_invoked=false in SHUTDOWN_COMPLETE, got true: %+v", rec.Fields)
	}
	assertGoroutinesClean(t, baseG, 10)
}

func TestMT40_LiveStopOnExitMidSessionEnableTriggersVMStop(t *testing.T) {
	baseG := runtime.NumGoroutine()
	tr := &mockTransport{}
	var stopCalls atomic.Int32
	dataDir := t.TempDir()

	cfg := DefaultConfig()
	cfg.DataDir = dataDir
	cfg.CodespaceName = "mt40-space"
	cfg.LocalPort = 0
	cfg.PoolSize = 2
	cfg.BootQualitySamples = 1
	cfg.BootMicroPayloadCheck = false
	cfg.StopOnExit = false
	cfg.GitHubMinCallSpacing = 0

	ctrl := NewSessionController(cfg, ControllerCallbacks{}, ControllerOverrides{
		TransportFactory: func(_ Config, _ *CredentialManager, _ *AntiPoisonResolver, _ *HeartbeatCoordinator, _ *EventLogger) WorkerTransport {
			return tr
		},
		StopCodespace: func(_ context.Context, _ Config) error {
			stopCalls.Add(1)
			return nil
		},
		PoolHooks: PoolHooks{
			ProbeFunc: func(_ context.Context, _ WorkerSession, _ string, _ time.Duration) (time.Duration, error) {
				return 90 * time.Millisecond, nil
			},
			SampleDelay: 5 * time.Millisecond,
			RetryDelay:  10 * time.Millisecond,
		},
		SnapshotInterval: 40 * time.Millisecond,
	})
	ctrl.Start()

	waitUntilCond(t, 4*time.Second, "MT-40 CtrlRunning 2/2", func() bool {
		s := ctrl.Snapshot()
		return s.State == CtrlRunning && s.HealthyWorkers == 2
	})

	// Enable StopOnExit live mid-session.
	ctrl.SetStopOnExit(true)
	if !ctrl.StopOnExit() {
		ctrl.StopAndWait(4 * time.Second)
		t.Fatal("MT-40 expected controller StopOnExit() == true")
	}

	ctrl.StopAndWait(4 * time.Second)
	if got := stopCalls.Load(); got != 1 {
		t.Fatalf("MT-40 expected 1 StopCodespace call after mid-session enable, got %d", got)
	}
	rec := readShutdownCompleteRecord(t, filepath.Join(dataDir, DefaultLogFileName))
	if invoked, _ := rec.Fields["stop_codespace_invoked"].(bool); !invoked {
		t.Fatalf("MT-40 expected stop_codespace_invoked=true in SHUTDOWN_COMPLETE, got false: %+v", rec.Fields)
	}
	assertGoroutinesClean(t, baseG, 10)
}

func TestMT41_StopOnExitFalseNeverStopsEvenAfterColdWake(t *testing.T) {
	baseG := runtime.NumGoroutine()
	tr := &mockTransport{}
	var stopCalls atomic.Int32
	dataDir := t.TempDir()

	cfg := DefaultConfig()
	cfg.DataDir = dataDir
	cfg.CodespaceName = "mt41-space"
	cfg.LocalPort = 0
	cfg.PoolSize = 1
	cfg.BootQualitySamples = 2
	cfg.BootMicroPayloadCheck = true
	cfg.StopOnExit = false
	cfg.BackoffMin = 20 * time.Millisecond
	cfg.BackoffMax = 40 * time.Millisecond
	cfg.GitHubMinCallSpacing = 0

	ctrl := NewSessionController(cfg, ControllerCallbacks{}, ControllerOverrides{
		TransportFactory: func(_ Config, _ *CredentialManager, _ *AntiPoisonResolver, _ *HeartbeatCoordinator, _ *EventLogger) WorkerTransport {
			return tr
		},
		StopCodespace: func(_ context.Context, _ Config) error {
			stopCalls.Add(1)
			return nil
		},
		PoolHooks: PoolHooks{
			ProbeFunc: func(_ context.Context, _ WorkerSession, _ string, _ time.Duration) (time.Duration, error) {
				return 80 * time.Millisecond, nil
			},
			MicroPayloadProbeFunc: func(ctx context.Context, _ WorkerSession, _ string, _ time.Duration) (time.Duration, error) {
				<-ctx.Done()
				return 0, ctx.Err()
			},
			SampleDelay: 5 * time.Millisecond,
			RetryDelay:  10 * time.Millisecond,
		},
		SnapshotInterval: 40 * time.Millisecond,
	})
	ctrl.Start()

	waitUntilCond(t, 4*time.Second, "MT-41 supervisor vmWoken == true before healthy", func() bool {
		sup := ctrl.activeSup.Load()
		return sup != nil && sup.vmWoken.Load()
	})

	ctrl.StopAndWait(4 * time.Second)
	if got := stopCalls.Load(); got != 0 {
		t.Fatalf("MT-41 expected 0 StopCodespace calls with StopOnExit=false after cold wake, got %d", got)
	}
	rec := readShutdownCompleteRecord(t, filepath.Join(dataDir, DefaultLogFileName))
	if vmWoken, _ := rec.Fields["vm_woken"].(bool); !vmWoken {
		t.Fatalf("MT-41 expected vm_woken=true in SHUTDOWN_COMPLETE, got %+v", rec.Fields)
	}
	if invoked, _ := rec.Fields["stop_codespace_invoked"].(bool); invoked {
		t.Fatalf("MT-41 expected stop_codespace_invoked=false, got true: %+v", rec.Fields)
	}
	assertGoroutinesClean(t, baseG, 10)
}

func TestMT42_ConcurrentSetStopOnExitAndShutdownRaceSafety(t *testing.T) {
	baseG := runtime.NumGoroutine()
	tr := &mockTransport{}

	for cycle := 0; cycle < 4; cycle++ {
		cfg := DefaultConfig()
		cfg.CodespaceName = "mt42-space"
		cfg.LocalPort = 0
		cfg.PoolSize = 2
		cfg.BootQualitySamples = 1
		cfg.BootMicroPayloadCheck = false
		cfg.StopOnExit = cycle%2 == 0
		cfg.GitHubMinCallSpacing = 0

		ctrl := NewSessionController(cfg, ControllerCallbacks{}, ControllerOverrides{
			TransportFactory: func(_ Config, _ *CredentialManager, _ *AntiPoisonResolver, _ *HeartbeatCoordinator, _ *EventLogger) WorkerTransport {
				return tr
			},
			StopCodespace: func(_ context.Context, _ Config) error { return nil },
			PoolHooks: PoolHooks{
				ProbeFunc: func(_ context.Context, _ WorkerSession, _ string, _ time.Duration) (time.Duration, error) {
					return 60 * time.Millisecond, nil
				},
				SampleDelay: 5 * time.Millisecond,
				RetryDelay:  10 * time.Millisecond,
			},
			SnapshotInterval: 25 * time.Millisecond,
		})

		stopToggle := make(chan struct{})
		var toggleWG sync.WaitGroup
		for g := 0; g < 4; g++ {
			toggleWG.Add(1)
			go func(id int) {
				defer toggleWG.Done()
				for i := 0; ; i++ {
					select {
					case <-stopToggle:
						return
					default:
						ctrl.SetStopOnExit((i+id)%2 == 0)
						_ = ctrl.StopOnExit()
					}
				}
			}(g)
		}

		ctrl.Start()
		waitUntilCond(t, 4*time.Second, "MT-42 CtrlRunning 2/2", func() bool {
			s := ctrl.Snapshot()
			return s.State == CtrlRunning && s.HealthyWorkers == 2
		})
		ctrl.StopAndWait(4 * time.Second)
		close(stopToggle)
		toggleWG.Wait()
	}

	assertGoroutinesClean(t, baseG, 10)
}

// =============================================================================
// MT-43: Download HoL Keepalive Silence Gating, Single-Flight & Bounded Handshake (AND-BUG-02)
// =============================================================================
func TestMT43_DownloadHoLKeepaliveSilenceGatingAndSingleFlight(t *testing.T) {
	baseG := runtime.NumGoroutine()

	// Part A: Continuous inbound RX timestamps every 40ms for 500ms (> 4x aliveInterval=120ms)
	// while keepaliveFn blocks -> 0 keepalive calls sent and doneCh remains open.
	var lastRxNS atomic.Int64
	lastRxNS.Store(time.Now().UnixNano())
	var kaCalls atomic.Int32
	releaseKA := make(chan struct{})
	defer func() {
		select {
		case <-releaseKA:
		default:
			close(releaseKA)
		}
	}()

	sessCtx, sessCancel := context.WithCancel(context.Background())
	sess := &devTunnelSession{
		workerID:      "mt43-tunnel-1",
		sessCtx:       sessCtx,
		sessCancel:    sessCancel,
		doneCh:        make(chan error, 1),
		aliveInterval: 120 * time.Millisecond,
		maxMisses:     3,
		lastRxAtFn: func() time.Time {
			return time.Unix(0, lastRxNS.Load())
		},
		keepaliveFn: func() error {
			kaCalls.Add(1)
			select {
			case <-releaseKA:
				return errors.New("keepalive unblocked")
			case <-time.After(5 * time.Second):
				return context.DeadlineExceeded
			}
		},
	}
	sess.startWatchdogs()

	// Also verify wsBinaryConn.LastRxAt() updates on Read(n > 0).
	p1, p2 := net.Pipe()
	wsRx := newWSBinaryConn(p1, 16*1024)
	wsRx.lastRxNano.Store(time.Now().Add(-5 * time.Second).UnixNano())
	beforeRx := wsRx.LastRxAt()
	go func() {
		_, _ = p2.Write([]byte("rx"))
		_ = p2.Close()
	}()
	var rxBuf [8]byte
	nRx, errRx := wsRx.Read(rxBuf[:])
	if errRx != nil || nRx != 2 || !wsRx.LastRxAt().After(beforeRx) {
		_ = sess.Close()
		_ = wsRx.Close()
		t.Fatalf("MT-43A wsBinaryConn.LastRxAt() did not advance on Read: n=%d err=%v before=%v after=%v",
			nRx, errRx, beforeRx, wsRx.LastRxAt())
	}
	_ = wsRx.Close()

	// Drive continuous inbound RX every 40ms for 520ms (> 4 x 120ms).
	rxTicker := time.NewTicker(40 * time.Millisecond)
	rxEnd := time.After(520 * time.Millisecond)
rxLoop:
	for {
		select {
		case <-rxTicker.C:
			lastRxNS.Store(time.Now().UnixNano())
		case <-rxEnd:
			break rxLoop
		}
	}
	rxTicker.Stop()

	if got := kaCalls.Load(); got != 0 {
		_ = sess.Close()
		t.Fatalf("MT-43A expected 0 keepalive calls while inbound RX active, got %d", got)
	}
	select {
	case err := <-sess.Done():
		t.Fatalf("MT-43A doneCh closed prematurely during active inbound RX: %v", err)
	default:
	}

	// Part B: Stop inbound RX and let keepaliveFn block across 3 ticks ->
	// single-flight kaInFlight prevents stacking (kaCalls == 1) and session closes cleanly after maxMisses=3.
	select {
	case doneErr := <-sess.Done():
		if doneErr == nil {
			t.Fatal("MT-43B expected non-nil keepalive timeout error on doneCh")
		}
	case <-time.After(2 * time.Second):
		_ = sess.Close()
		t.Fatal("MT-43B timed out waiting for keepalive watchdog to close session after maxMisses=3")
	}

	if got := kaCalls.Load(); got != 1 {
		t.Fatalf("MT-43B single-flight kaInFlight failed: expected kaCalls==1, got %d", got)
	}
	close(releaseKA)
	waitUntilCond(t, 1*time.Second, "MT-43B kaInFlight clears after blocker released", func() bool {
		return !sess.kaInFlight.Load()
	})
	_ = sess.Close()

	// Part C: Verify newSSHClientConnBounded aborts a hung SSH handshake cleanly when timeout expires.
	hsC1, hsC2 := net.Pipe()
	defer hsC2.Close()
	hsStart := time.Now()
	_, _, _, hsErr := newSSHClientConnBounded(
		context.Background(),
		hsC1,
		"127.0.0.1:22",
		&ssh.ClientConfig{
			User:            "tunnel",
			HostKeyCallback: ssh.InsecureIgnoreHostKey(),
		},
		120*time.Millisecond,
	)
	hsElapsed := time.Since(hsStart)
	_ = hsC1.Close()
	if hsErr == nil {
		t.Fatal("MT-43C expected hung SSH handshake to fail on bounded timeout")
	}
	if !strings.Contains(hsErr.Error(), "ssh handshake timeout") {
		t.Fatalf("MT-43C expected ssh handshake timeout error, got: %v", hsErr)
	}
	if hsElapsed > 700*time.Millisecond {
		t.Fatalf("MT-43C bounded SSH handshake took too long: %s", hsElapsed)
	}

	// Part D (MT-43D): Non-timeout keepaliveFn error (io.EOF) fast-fails and closes doneCh on Miss #1 immediately.
	var kaCallsD atomic.Int32
	sessCtxD, sessCancelD := context.WithCancel(context.Background())
	sessD := &devTunnelSession{
		workerID:      "mt43d-tunnel",
		sessCtx:       sessCtxD,
		sessCancel:    sessCancelD,
		doneCh:        make(chan error, 1),
		aliveInterval: 40 * time.Millisecond,
		maxMisses:     3,
		lastRxAtFn: func() time.Time {
			return time.Now().Add(-5 * time.Second)
		},
		keepaliveFn: func() error {
			kaCallsD.Add(1)
			return io.EOF
		},
	}
	tStartD := time.Now()
	sessD.startWatchdogs()
	select {
	case doneErrD := <-sessD.Done():
		if doneErrD == nil || !errors.Is(doneErrD, io.EOF) || !strings.Contains(doneErrD.Error(), "ssh keepalive failed") {
			_ = sessD.Close()
			t.Fatalf("MT-43D expected ssh keepalive failed wrapping io.EOF, got: %v", doneErrD)
		}
	case <-time.After(500 * time.Millisecond):
		_ = sessD.Close()
		t.Fatal("MT-43D timed out waiting for fast-fail doneCh close on io.EOF")
	}
	if elapsedD := time.Since(tStartD); elapsedD >= 250*time.Millisecond {
		_ = sessD.Close()
		t.Fatalf("MT-43D fast-fail took too long: %s", elapsedD)
	}
	if got := kaCallsD.Load(); got != 1 {
		_ = sessD.Close()
		t.Fatalf("MT-43D expected immediate fast-fail on Miss #1 (kaCalls==1), got %d", got)
	}
	_ = sessD.Close()

	assertGoroutinesClean(t, baseG, 6)
}

// =============================================================================
// MT-44: Remote OpenChannelError Isolation & StreamErrorRate Time Decay (AND-BUG-01 / L056)
// =============================================================================

type mt44MockSelector struct {
	w               *TunnelInstance
	notifyFailCalls atomic.Int32
}

func (s *mt44MockSelector) AcquireEndpoint(_ context.Context) (UpstreamLease, error) {
	return UpstreamLease{
		TunnelID: s.w.ID(),
		DialTarget: func(_ context.Context, _ string, _ uint16) (net.Conn, error) {
			return nil, &ssh.OpenChannelError{
				Reason:  ssh.ConnectionFailed,
				Message: "connect failed",
			}
		},
		release: func() {},
	}, nil
}

func (s *mt44MockSelector) NotifyDialFailure(_ string, _ error) {
	s.notifyFailCalls.Add(1)
	s.w.RecordStreamError()
}

func (s *mt44MockSelector) NotifyDialSuccess(_ string, _ time.Duration) {
	s.w.RecordStreamSuccess()
}

func (s *mt44MockSelector) NotifyWANBytes(_ string, n uint64) {
	s.w.RecordWANBytes(n)
}

func TestMT44_RemoteOpenChannelErrorIsolationAndErrorRateTimeDecay(t *testing.T) {
	baseG := runtime.NumGoroutine()

	cfg := DefaultConfig()
	cfg.CodespaceName = "mt44-space"
	cfg.LocalPort = 0

	var fakeNowNS atomic.Int64
	baseTime := time.Now()
	fakeNowNS.Store(baseTime.UnixNano())

	w := NewTunnelInstance("tunnel-1", cfg, &mockTransport{}, nil, nil, nil, nil, nil)
	w.nowFn = func() time.Time { return time.Unix(0, fakeNowNS.Load()) }
	sel := &mt44MockSelector{w: w}

	px := NewPooledProxyServer(cfg, sel, nil, nil)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	addr, err := px.Start(ctx)
	if err != nil {
		t.Fatalf("MT-44A proxy start: %v", err)
	}
	defer px.Stop(true)

	// Part A: 10x remote ssh.OpenChannelError(ConnectionFailed) ->
	// 0 NotifyDialFailure calls, StreamErrorRate == 0.0, SOCKS5 client receives clean 0x05 reply.
	for i := 0; i < 10; i++ {
		c, derr := net.DialTimeout("tcp", addr, time.Second)
		if derr != nil {
			t.Fatalf("MT-44A dial #%d: %v", i, derr)
		}
		_ = c.SetDeadline(time.Now().Add(2 * time.Second))
		if _, werr := c.Write([]byte{0x05, 0x01, 0x00}); werr != nil {
			_ = c.Close()
			t.Fatalf("MT-44A greeting write #%d: %v", i, werr)
		}
		var m [2]byte
		if _, rerr := io.ReadFull(c, m[:]); rerr != nil || m[0] != 0x05 || m[1] != 0x00 {
			_ = c.Close()
			t.Fatalf("MT-44A greeting read #%d: m=%x err=%v", i, m, rerr)
		}
		domain := "closed-port.example.com"
		req := make([]byte, 0, 7+len(domain))
		req = append(req, 0x05, 0x01, 0x00, 0x03, byte(len(domain)))
		req = append(req, domain...)
		req = append(req, 0x01, 0xbb) // port 443
		if _, werr := c.Write(req); werr != nil {
			_ = c.Close()
			t.Fatalf("MT-44A connect write #%d: %v", i, werr)
		}
		var rep [10]byte
		if _, rerr := io.ReadFull(c, rep[:]); rerr != nil {
			_ = c.Close()
			t.Fatalf("MT-44A connect reply #%d: %v", i, rerr)
		}
		_ = c.Close()
		if rep[0] != 0x05 || rep[1] != 0x05 {
			t.Fatalf("MT-44A attempt #%d expected SOCKS5 REP=0x05 (Connection Refused), got ver=0x%02x rep=0x%02x", i, rep[0], rep[1])
		}
	}

	px.Stop(true)
	if got := sel.notifyFailCalls.Load(); got != 0 {
		t.Fatalf("MT-44A remote OpenChannelError falsely triggered NotifyDialFailure %d times", got)
	}
	if rate := w.StreamErrorRate(); rate != 0.0 {
		t.Fatalf("MT-44A expected StreamErrorRate()==0.0 after remote OpenChannelErrors, got %.6f", rate)
	}

	// Part B: 3x genuine transport errors -> E0 >= 0.35; +30s -> E0 * e^-1 (< 0.20); +60s -> < 0.06 (L056).
	w.RecordStreamError()
	w.RecordStreamError()
	w.RecordStreamError()
	e0 := w.StreamErrorRate()
	if e0 < 0.35 {
		t.Fatalf("MT-44B expected E0 >= 0.35 after 3 transport errors, got %.6f", e0)
	}

	fakeNowNS.Store(baseTime.Add(30 * time.Second).UnixNano())
	e30 := w.StreamErrorRate()
	want30 := e0 * math.Exp(-1.0)
	if math.Abs(e30-want30) > 0.002 || e30 >= 0.20 {
		t.Fatalf("MT-44B +30s decay mismatch: got=%.6f want≈%.6f (<0.20)", e30, want30)
	}

	fakeNowNS.Store(baseTime.Add(60 * time.Second).UnixNano())
	e60 := w.StreamErrorRate()
	want60 := e0 * math.Exp(-2.0)
	if math.Abs(e60-want60) > 0.002 || e60 >= 0.06 {
		t.Fatalf("MT-44B +60s decay mismatch: got=%.6f want≈%.6f (<0.06)", e60, want60)
	}

	assertGoroutinesClean(t, baseG, 6)
}

// =============================================================================
// MT-45: Half-Open Upload Does Not Veto Zombie Breaker (AND-BUG-13) & AND-BUG-16a
// =============================================================================
func TestMT45_HalfOpenUploadDoesNotVetoZombieBreaker(t *testing.T) {
	baseG := runtime.NumGoroutine()

	// Part A: Pushing 65536+ bytes via RecordWANBytes/NotifyWANBytes WITHOUT NotifyDownstreamWANBytes
	// preserves TotalWANBytes >= 65536 (MT-31), keeps LastDownstreamWANBytesAt().IsZero() == true,
	// and MUST NOT veto monitorSingleWorker's sustained_e2e_blackhole zombie circuit breaker!
	cfg := DefaultConfig()
	cfg.PoolSize = 1
	cfg.ProbeInterval = 30 * time.Millisecond
	cfg.DegradedProbeInterval = 30 * time.Millisecond
	cfg.BreakerThreshold = 3
	cfg.BreakerMinWindow = 80 * time.Millisecond
	cfg.ProbeTimeout = 100 * time.Millisecond

	pool := NewTunnelPool(cfg, &mockTransport{}, nil, nil, nil, PoolHooks{
		ProbeFunc: func(_ context.Context, _ WorkerSession, _ string, _ time.Duration) (time.Duration, error) {
			return 0, errors.New("e2e blackhole timeout")
		},
	})
	w := pool.workers[0]
	w.setState(TunnelHealthy)
	sess := newMockWorkerSession("20.93.53.155:443")
	defer sess.Close()
	failCh := make(chan error, 4)

	// Push 65536 upload bytes immediately and keep uploading every 15ms WITHOUT downstream bytes.
	pool.NotifyWANBytes(w.ID(), 65536)
	stopUp := make(chan struct{})
	var upWG sync.WaitGroup
	upWG.Add(1)
	go func() {
		defer upWG.Done()
		tk := time.NewTicker(15 * time.Millisecond)
		defer tk.Stop()
		for {
			select {
			case <-stopUp:
				return
			case <-tk.C:
				pool.NotifyWANBytes(w.ID(), 4096)
			}
		}
	}()

	monCtx, monCancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer monCancel()
	reasonCh := make(chan string, 1)
	go func() {
		reasonCh <- pool.monitorSingleWorker(monCtx, 0, w, sess, failCh)
	}()

	var reason string
	select {
	case reason = <-reasonCh:
	case <-time.After(2 * time.Second):
		close(stopUp)
		upWG.Wait()
		monCancel()
		t.Fatal("MT-45A monitorSingleWorker timed out — half-open upload vetoed zombie breaker!")
	}
	close(stopUp)
	upWG.Wait()

	if reason != "sustained_e2e_blackhole" {
		t.Fatalf("MT-45A expected sustained_e2e_blackhole, got %q", reason)
	}
	if got := w.TotalWANBytes(); got < 65536 {
		t.Fatalf("MT-45A MT-31 regression: expected TotalWANBytes >= 65536, got %d", got)
	}
	if !w.LastDownstreamWANBytesAt().IsZero() {
		t.Fatalf("MT-45A expected LastDownstreamWANBytesAt().IsZero()==true, got %v", w.LastDownstreamWANBytesAt())
	}

	// Part B (AND-BUG-16a): DeadlineSSHConn.Read MUST return errSSHTimeout (not io.EOF)
	// when underlying ssh.Channel.Read returns io.EOF while writeTimedOut is true.
	fch := newFakeSSHChannel()
	dc := NewDeadlineSSHConn(fch, "and-bug-16a:443")
	readErrCh := make(chan error, 1)
	go func() {
		var buf [16]byte
		_, rerr := dc.Read(buf[:])
		readErrCh <- rerr
	}()
	// Arm a short write deadline (without arming read deadline) so onWriteTimeout closes fch -> Read gets io.EOF!
	if err := dc.SetWriteDeadline(time.Now().Add(30 * time.Millisecond)); err != nil {
		_ = dc.Close()
		t.Fatalf("MT-45B SetWriteDeadline: %v", err)
	}
	select {
	case rerr := <-readErrCh:
		if rerr == nil || errors.Is(rerr, io.EOF) {
			_ = dc.Close()
			t.Fatalf("MT-45B expected errSSHTimeout (not io.EOF) when writeTimedOut==true, got %v", rerr)
		}
		if !errors.Is(rerr, errSSHTimeout) {
			_ = dc.Close()
			t.Fatalf("MT-45B expected errors.Is(err, errSSHTimeout), got %v", rerr)
		}
		var ne net.Error
		if !errors.As(rerr, &ne) || !ne.Timeout() {
			_ = dc.Close()
			t.Fatalf("MT-45B expected net.Error Timeout()==true, got %v", rerr)
		}
	case <-time.After(1 * time.Second):
		_ = dc.Close()
		t.Fatal("MT-45B DeadlineSSHConn.Read blocked after write timeout")
	}
	_ = dc.Close()

	assertGoroutinesClean(t, baseG, 6)
}

// =============================================================================
// MT-46: Parallel DoH Race, Endpoint Cooldown & IPv6-Only AAAA Fallback (AND-BUG-09)
// =============================================================================

func buildMockDNSWireResponse(ips []net.IP) []byte {
	var buf bytes.Buffer
	// Header: ID=0x1234, Flags=0x8180 (QR=1, RD=1, RA=1, RCODE=0), QD=0, AN=len(ips), NS=0, AR=0.
	hdr := [12]byte{0x12, 0x34, 0x81, 0x80, 0x00, 0x00, byte(len(ips) >> 8), byte(len(ips)), 0, 0, 0, 0}
	buf.Write(hdr[:])
	for _, ip := range ips {
		buf.WriteByte(0x00) // root name
		if ip4 := ip.To4(); ip4 != nil {
			buf.Write([]byte{0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x3c, 0x00, 0x04})
			buf.Write(ip4)
		} else if ip16 := ip.To16(); ip16 != nil {
			buf.Write([]byte{0x00, 0x1c, 0x00, 0x01, 0x00, 0x00, 0x00, 0x3c, 0x00, 0x10})
			buf.Write(ip16)
		}
	}
	return buf.Bytes()
}

func extractDNSQueryType(reqBody []byte) uint16 {
	if len(reqBody) < 16 {
		return 0
	}
	return binary.BigEndian.Uint16(reqBody[len(reqBody)-4 : len(reqBody)-2])
}

func TestMT46_ParallelDoHRaceAndIPv6OnlyAAAAFallback(t *testing.T) {
	baseG := runtime.NumGoroutine()

	unblockEp1 := make(chan struct{})
	defer close(unblockEp1)

	var ep1SawFirst atomic.Bool
	var ep1SawSecond atomic.Bool
	var ep2Hits atomic.Int32

	// Endpoint #1: hangs 5s (unblocked cleanly on request cancel or test cleanup).
	srv1 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(io.LimitReader(r.Body, 4096))
		if bytes.Contains(body, []byte("first")) {
			ep1SawFirst.Store(true)
		}
		if bytes.Contains(body, []byte("second")) {
			ep1SawSecond.Store(true)
		}
		select {
		case <-r.Context().Done():
		case <-unblockEp1:
		case <-time.After(5 * time.Second):
		}
	}))
	defer srv1.Close()

	// Endpoint #2: responds in 10ms with valid RFC 8484 DNS wire-format A record.
	srv2 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.ReadAll(io.LimitReader(r.Body, 4096))
		ep2Hits.Add(1)
		time.Sleep(10 * time.Millisecond)
		w.Header().Set("Content-Type", "application/dns-message")
		_, _ = w.Write(buildMockDNSWireResponse([]net.IP{net.ParseIP("140.82.121.4")}))
	}))
	defer srv2.Close()

	resolver := NewAntiPoisonResolver([]string{srv1.URL, srv2.URL}, func(_ context.Context, _ string) ([]net.IP, error) {
		return []net.IP{net.ParseIP("10.10.34.35")}, nil // simulated Iranian DNS poison
	})
	defer resolver.CloseIdleConnections()

	// Part A: 1st lookupDoH resolves in < 500ms via parallel race despite Endpoint #1 hanging 5s.
	t0 := time.Now()
	ips1, err := resolver.lookupDoH(context.Background(), "first.example.com", "A")
	elapsed1 := time.Since(t0)
	if err != nil {
		t.Fatalf("MT-46A 1st lookupDoH failed: %v", err)
	}
	if len(ips1) != 1 || ips1[0].String() != "140.82.121.4" {
		t.Fatalf("MT-46A unexpected resolved IPs: %v", ips1)
	}
	if elapsed1 >= 500*time.Millisecond {
		t.Fatalf("MT-46A parallel DoH race too slow: %s (expected < 500ms)", elapsed1)
	}

	// Part B: 2nd lookupDoH hits Endpoint #2 immediately because Endpoint #1 is in cooldown.
	hitsBeforeSecond := ep2Hits.Load()
	t1 := time.Now()
	ips2, err := resolver.lookupDoH(context.Background(), "second.example.com", "A")
	elapsed2 := time.Since(t1)
	if err != nil {
		t.Fatalf("MT-46B 2nd lookupDoH failed: %v", err)
	}
	if len(ips2) != 1 || ips2[0].String() != "140.82.121.4" {
		t.Fatalf("MT-46B unexpected resolved IPs: %v", ips2)
	}
	if elapsed2 >= 300*time.Millisecond {
		t.Fatalf("MT-46B 2nd lookupDoH too slow: %s", elapsed2)
	}
	if ep2Hits.Load() != hitsBeforeSecond+1 {
		t.Fatalf("MT-46B expected Endpoint #2 hit count %d, got %d", hitsBeforeSecond+1, ep2Hits.Load())
	}
	if ep1SawSecond.Load() {
		t.Fatal("MT-46B 2nd lookupDoH hit Endpoint #1 despite cooldown!")
	}
	_ = ep1SawFirst.Load()

	// Part C: Mock IPv6-only AAAA DoH server (empty A, 2606:4700::1 for AAAA) -> resolves cleanly!
	srvV6 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(io.LimitReader(r.Body, 4096))
		qtype := extractDNSQueryType(body)
		w.Header().Set("Content-Type", "application/dns-message")
		if qtype == 28 { // AAAA
			_, _ = w.Write(buildMockDNSWireResponse([]net.IP{net.ParseIP("2606:4700::1")}))
			return
		}
		// Empty A response for IPv6-only host.
		_, _ = w.Write(buildMockDNSWireResponse(nil))
	}))
	defer srvV6.Close()

	v6Resolver := NewAntiPoisonResolver([]string{srvV6.URL}, func(_ context.Context, _ string) ([]net.IP, error) {
		return []net.IP{net.ParseIP("10.10.34.35")}, nil
	})
	defer v6Resolver.CloseIdleConnections()

	// Direct lookupDoH("AAAA")
	v6Direct, err := v6Resolver.lookupDoH(context.Background(), "v6direct.example.com", "AAAA")
	if err != nil || len(v6Direct) != 1 || v6Direct[0].String() != "2606:4700::1" {
		t.Fatalf("MT-46C direct lookupDoH(AAAA) failed: ips=%v err=%v", v6Direct, err)
	}
	// ResolveHost automatic A->AAAA fallback on poisoned system DNS + IPv6-only DoH!
	v6Fallback, usedDoH, err := v6Resolver.ResolveHost(context.Background(), "v6only.example.com")
	if err != nil || !usedDoH || len(v6Fallback) != 1 || v6Fallback[0].String() != "2606:4700::1" {
		t.Fatalf("MT-46C ResolveHost IPv6-only AAAA fallback failed: ips=%v usedDoH=%v err=%v", v6Fallback, usedDoH, err)
	}

	// Part D1 (MT-46D): Happy Eyeballs stagger via dialIPFn — IP #1 blocks on <-ctx.Done(),
	// IP #2 succeeds in 10ms, DialContext returns in <250ms and cancels IP #1 with zero leaks.
	var ip1Started, ip1Canceled atomic.Bool
	var pipePeers []net.Conn
	heResolver := NewAntiPoisonResolver(nil, func(_ context.Context, _ string) ([]net.IP, error) {
		return []net.IP{net.ParseIP("140.82.121.4"), net.ParseIP("140.82.121.5")}, nil
	})
	heResolver.staggerDelay = 50 * time.Millisecond
	heResolver.dialIPFn = func(ctx context.Context, ip net.IP, _ string, _, _, _ time.Duration) (net.Conn, error) {
		if ip.String() == "140.82.121.4" {
			ip1Started.Store(true)
			<-ctx.Done()
			ip1Canceled.Store(true)
			return nil, ctx.Err()
		}
		select {
		case <-time.After(10 * time.Millisecond):
		case <-ctx.Done():
			return nil, ctx.Err()
		}
		c1, c2 := net.Pipe()
		pipePeers = append(pipePeers, c2)
		return c1, nil
	}
	tHE := time.Now()
	heConn, err := heResolver.DialContext(context.Background(), "tcp", "he.example.com:443", 2*time.Second, 0, 0)
	heElapsed := time.Since(tHE)
	if err != nil || heConn == nil {
		t.Fatalf("MT-46D Happy Eyeballs DialContext failed: conn=%v err=%v", heConn, err)
	}
	_ = heConn.Close()
	for _, p := range pipePeers {
		_ = p.Close()
	}
	if heElapsed >= 250*time.Millisecond {
		t.Fatalf("MT-46D Happy Eyeballs DialContext too slow: %s (expected < 250ms)", heElapsed)
	}
	if !ip1Started.Load() {
		t.Fatal("MT-46D expected IP #1 dial to be started first")
	}
	waitUntilCond(t, 500*time.Millisecond, "MT-46D IP #1 ctx canceled", ip1Canceled.Load)
	heResolver.CloseIdleConnections()

	// Part D2 (MT-46D): DialContext IPv4 syscall.ENETUNREACH -> automatic DoH AAAA fallback
	// and IPv6 dial success on first call.
	var aaaaHits atomic.Int32
	srvV6Fallback := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(io.LimitReader(r.Body, 4096))
		qtype := extractDNSQueryType(body)
		w.Header().Set("Content-Type", "application/dns-message")
		if qtype == 28 {
			aaaaHits.Add(1)
			_, _ = w.Write(buildMockDNSWireResponse([]net.IP{net.ParseIP("2606:4700::1")}))
			return
		}
		_, _ = w.Write(buildMockDNSWireResponse(nil))
	}))
	defer srvV6Fallback.Close()

	var v4DialCount, v6DialCount atomic.Int32
	var v6PipePeer net.Conn
	v6DialResolver := NewAntiPoisonResolver([]string{srvV6Fallback.URL}, func(_ context.Context, _ string) ([]net.IP, error) {
		return []net.IP{net.ParseIP("140.82.121.4")}, nil
	})
	v6DialResolver.dialIPFn = func(_ context.Context, ip net.IP, _ string, _, _, _ time.Duration) (net.Conn, error) {
		if ip.To4() != nil {
			v4DialCount.Add(1)
			return nil, syscall.ENETUNREACH
		}
		v6DialCount.Add(1)
		c1, c2 := net.Pipe()
		v6PipePeer = c2
		return c1, nil
	}
	v6Conn, err := v6DialResolver.DialContext(context.Background(), "tcp", "nat64-v6only.example.com:443", 2*time.Second, 0, 0)
	if err != nil || v6Conn == nil {
		t.Fatalf("MT-46D DialContext IPv4 ENETUNREACH -> AAAA fallback failed: conn=%v err=%v", v6Conn, err)
	}
	_ = v6Conn.Close()
	if v6PipePeer != nil {
		_ = v6PipePeer.Close()
	}
	if v4DialCount.Load() != 1 || v6DialCount.Load() != 1 || aaaaHits.Load() < 1 {
		t.Fatalf("MT-46D unexpected fallback counts: v4=%d v6=%d aaaa=%d", v4DialCount.Load(), v6DialCount.Load(), aaaaHits.Load())
	}
	v6DialResolver.CloseIdleConnections()
	srvV6Fallback.Close()

	resolver.CloseIdleConnections()
	v6Resolver.CloseIdleConnections()
	srv1.Close()
	srv2.Close()
	srvV6.Close()
	assertGoroutinesClean(t, baseG, 10)
}

// =============================================================================
// MT-47: True Sticky Pinning, Cold-Boot Anchor, Burst Spillover & Zero Snap-Back (AND-BUG-05)
// =============================================================================
func TestMT47_TrueStickyPinningColdBootFailoverAndBurstSpill(t *testing.T) {
	baseG := runtime.NumGoroutine()

	cfg := DefaultConfig()
	cfg.RoutingProfile = "sticky"
	cfg.PoolSize = 2
	cfg.PerTunnelMaxConns = 4
	cfg.MaxActiveConns = 8
	cfg.GitHubMinCallSpacing = 0

	pool := NewTunnelPool(cfg, &mockTransport{}, nil, nil, nil, PoolHooks{})
	pool.SetUnderlayBaselineMS(100.0)
	t1, t2 := pool.workers[0], pool.workers[1]

	// Part A: Cold boot only tunnel-1 healthy (len(order)==1) -> acquire stream #1 -> StickyAnchorID == "tunnel-1".
	t1.setState(TunnelHealthy)
	t1.SetEWMARTT(220 * time.Millisecond)
	t2.setState(TunnelStarting)

	lease1, err := pool.AcquireEndpoint(context.Background())
	if err != nil {
		t.Fatalf("MT-47A AcquireEndpoint #1 failed: %v", err)
	}
	if lease1.TunnelID != "tunnel-1" || pool.StickyAnchorID() != "tunnel-1" {
		lease1.Release()
		t.Fatalf("MT-47A expected tunnel-1 & anchor=tunnel-1, got lease=%q anchor=%q", lease1.TunnelID, pool.StickyAnchorID())
	}

	// Part B: Bring tunnel-2 healthy with LOWER RTT (150ms vs 220ms) -> streams #2..4 ALL pin to "tunnel-1".
	t2.setState(TunnelHealthy)
	t2.SetEWMARTT(150 * time.Millisecond)

	leases := []UpstreamLease{lease1}
	for i := 2; i <= 4; i++ {
		l, lerr := pool.AcquireEndpoint(context.Background())
		if lerr != nil {
			for _, x := range leases {
				x.Release()
			}
			t.Fatalf("MT-47B AcquireEndpoint #%d failed: %v", i, lerr)
		}
		leases = append(leases, l)
		if l.TunnelID != "tunnel-1" {
			for _, x := range leases {
				x.Release()
			}
			t.Fatalf("MT-47B stream #%d broke sticky pin to faster peer: got %q want tunnel-1", i, l.TunnelID)
		}
	}
	if pool.StickyAnchorID() != "tunnel-1" {
		for _, x := range leases {
			x.Release()
		}
		t.Fatalf("MT-47B StickyAnchorID changed unexpectedly: %q", pool.StickyAnchorID())
	}

	// Part C: While tunnel-1 holds 4 active streams (at PerTunnelMaxConns), acquire burst streams #5..6 ->
	// spill to "tunnel-2", while StickyAnchorID() stays "tunnel-1".
	for i := 5; i <= 6; i++ {
		l, lerr := pool.AcquireEndpoint(context.Background())
		if lerr != nil {
			for _, x := range leases {
				x.Release()
			}
			t.Fatalf("MT-47C burst AcquireEndpoint #%d failed: %v", i, lerr)
		}
		leases = append(leases, l)
		if l.TunnelID != "tunnel-2" {
			for _, x := range leases {
				x.Release()
			}
			t.Fatalf("MT-47C burst stream #%d expected spill to tunnel-2, got %q", i, l.TunnelID)
		}
	}
	if pool.StickyAnchorID() != "tunnel-1" {
		for _, x := range leases {
			x.Release()
		}
		t.Fatalf("MT-47C StickyAnchorID changed during burst spill: got %q want tunnel-1", pool.StickyAnchorID())
	}

	// Release leases 1..6 before failover step.
	for _, x := range leases {
		x.Release()
	}

	// Part D: Mark tunnel-1 dead (len(order)==1), acquire stream #7 -> fails over to "tunnel-2" & updates StickyAnchorID.
	t1.setState(TunnelDead)
	lease7, err := pool.AcquireEndpoint(context.Background())
	if err != nil {
		t.Fatalf("MT-47D failover AcquireEndpoint #7 failed: %v", err)
	}
	defer lease7.Release()
	if lease7.TunnelID != "tunnel-2" || pool.StickyAnchorID() != "tunnel-2" {
		t.Fatalf("MT-47D expected failover to tunnel-2 & anchor=tunnel-2, got lease=%q anchor=%q", lease7.TunnelID, pool.StickyAnchorID())
	}

	// Part E: Bring tunnel-1 back healthy (even with lower RTT), acquire stream #8 -> stays on "tunnel-2" (ZERO snap-back!).
	t1.setState(TunnelHealthy)
	t1.SetEWMARTT(100 * time.Millisecond)
	lease8, err := pool.AcquireEndpoint(context.Background())
	if err != nil {
		t.Fatalf("MT-47E AcquireEndpoint #8 failed: %v", err)
	}
	defer lease8.Release()
	if lease8.TunnelID != "tunnel-2" || pool.StickyAnchorID() != "tunnel-2" {
		t.Fatalf("MT-47E sticky anchor snapped back to tunnel-1! lease=%q anchor=%q", lease8.TunnelID, pool.StickyAnchorID())
	}

	assertGoroutinesClean(t, baseG, 6)
}

// =============================================================================
// MT-48: Blocked Underlay Freshness Guard & Per-Target Timeout (AND-BUG-06)
// =============================================================================
func TestMT48_BlockedUnderlayFreshnessGuardAndPerTargetTimeout(t *testing.T) {
	baseG := runtime.NumGoroutine()

	// Part A: MeasureUnderlayBaseline with target #1 blackholed (accepts TCP, never responds for 5s)
	// + target #2 responding in 15ms, parent timeout 5s -> succeeds via target #2 in < 2.8s.
	stopListeners := make(chan struct{})
	defer close(stopListeners)

	bhLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("MT-48A listen blackhole: %v", err)
	}
	defer bhLn.Close()
	go func() {
		for {
			c, aerr := bhLn.Accept()
			if aerr != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				select {
				case <-stopListeners:
				case <-time.After(5 * time.Second):
				}
			}(c)
		}
	}()

	goodLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("MT-48A listen good: %v", err)
	}
	defer goodLn.Close()
	go func() {
		for {
			c, aerr := goodLn.Accept()
			if aerr != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				var buf [128]byte
				_, _ = conn.Read(buf[:])
				time.Sleep(15 * time.Millisecond)
				// Minimal TLS record response header (5 bytes)
				_, _ = conn.Write([]byte{0x16, 0x03, 0x03, 0x00, 0x02})
			}(c)
		}
	}()

	unusedLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("MT-48A listen unused: %v", err)
	}
	defer unusedLn.Close()

	tStart := time.Now()
	rtt, usedTarget, mErr := MeasureUnderlayBaseline(
		context.Background(),
		[]string{bhLn.Addr().String(), goodLn.Addr().String(), unusedLn.Addr().String()},
		5*time.Second,
	)
	elapsed := time.Since(tStart)
	if mErr != nil {
		t.Fatalf("MT-48A MeasureUnderlayBaseline failed: %v (elapsed=%s)", mErr, elapsed)
	}
	if usedTarget != goodLn.Addr().String() {
		t.Fatalf("MT-48A expected target #2 (%s), got %s", goodLn.Addr().String(), usedTarget)
	}
	if rtt <= 0 || elapsed >= 2800*time.Millisecond {
		t.Fatalf("MT-48A expected success in < 2.8s with rtt > 0, got rtt=%s elapsed=%s", rtt, elapsed)
	}

	// Part B: 3x consecutive all-target failures -> IsUnderlayBlocked()==true,
	// underlayProbeInterval() scales 4x, CheckSlowLaneEviction with stale B_raw=90ms and RTT=400ms (rho=4.44>3.5)
	// returns 0 evictions; 1 successful sample resets IsUnderlayBlocked()==false.
	cfg := DefaultConfig()
	cfg.PoolSize = 2
	cfg.UnderlayProbeInterval = 35 * time.Second
	cfg.SlowLaneEvictRatio = 3.5
	cfg.SlowLaneEvictWindow = 20 * time.Millisecond
	cfg.SlowLaneAbsoluteFloor = 100 * time.Millisecond
	cfg.SlowLanePeerAdvantageMS = 50
	cfg.SlowLanePeerAdvantageRatio = 1.5
	cfg.GitHubMinCallSpacing = 0

	pool := NewTunnelPool(cfg, &mockTransport{}, nil, nil, nil, PoolHooks{})
	pool.SetUnderlayBaselineMS(90.0)
	baseInterval := pool.underlayProbeInterval()
	if baseInterval != 35*time.Second {
		t.Fatalf("MT-48B expected base underlayProbeInterval=35s, got %s", baseInterval)
	}

	w1, w2 := pool.workers[0], pool.workers[1]
	w1.setState(TunnelHealthy)
	w2.setState(TunnelHealthy)
	w1.SetEWMARTT(110 * time.Millisecond)
	w2.SetEWMARTT(400 * time.Millisecond) // rho = 400/90 = 4.44 > 3.5

	pool.recordUnderlayFailure()
	pool.recordUnderlayFailure()
	if pool.IsUnderlayBlocked() {
		t.Fatal("MT-48B IsUnderlayBlocked() became true after only 2 failures")
	}
	pool.recordUnderlayFailure()
	if !pool.IsUnderlayBlocked() {
		t.Fatal("MT-48B expected IsUnderlayBlocked()==true after 3 consecutive failures")
	}
	if got := pool.underlayProbeInterval(); got != baseInterval*4 {
		t.Fatalf("MT-48B expected 4x underlayProbeInterval (%s), got %s", baseInterval*4, got)
	}

	now := time.Now()
	pool.CheckSlowLaneEviction(now)
	if n := pool.CheckSlowLaneEviction(now.Add(50 * time.Millisecond)); n != 0 || w2.IsEvictionTriggered() {
		t.Fatalf("MT-48B CheckSlowLaneEviction evicted worker despite IsUnderlayBlocked()==true: n=%d trig=%v", n, w2.IsEvictionTriggered())
	}

	// 1 successful underlay sample resets IsUnderlayBlocked()==false and restores normal interval.
	pool.recordUnderlaySample(95*time.Millisecond, "1.1.1.1:443")
	if pool.IsUnderlayBlocked() {
		t.Fatal("MT-48B expected IsUnderlayBlocked()==false after 1 successful underlay sample")
	}
	if got := pool.underlayProbeInterval(); got != baseInterval {
		t.Fatalf("MT-48B expected restored underlayProbeInterval=%s, got %s", baseInterval, got)
	}

	_ = bhLn.Close()
	_ = goodLn.Close()
	_ = unusedLn.Close()
	assertGoroutinesClean(t, baseG, 8)
}

// =============================================================================
// MT-49: Spike Recovery Hysteresis, Smart Probe Pacing & L163 Idle HTTP/2 (AND-BUG-08 / AND-BUG-04)
// =============================================================================
func TestMT49_SpikeRecoverySmartProbePacingAndL163IdleH2(t *testing.T) {
	baseG := runtime.NumGoroutine()

	// Part A: Feed 5500ms then 4200ms probe RTT -> IsRecoveringFromSpike(4000.0) == true.
	cfg := DefaultConfig()
	cfg.PoolSize = 1
	cfg.ProbeInterval = 140 * time.Millisecond
	cfg.DegradedProbeInterval = 140 * time.Millisecond
	cfg.ActiveStreamStallWindow = 45 * time.Second
	cfg.BlackholeErrRate = 0.35

	var probeCalls atomic.Int32
	pool := NewTunnelPool(cfg, &mockTransport{}, nil, nil, nil, PoolHooks{
		ProbeFunc: func(_ context.Context, _ WorkerSession, _ string, _ time.Duration) (time.Duration, error) {
			probeCalls.Add(1)
			return 50 * time.Millisecond, nil
		},
	})
	w := pool.workers[0]
	w.RecordRTT(5500 * time.Millisecond)
	w.RecordRTT(4200 * time.Millisecond)
	if !w.IsRecoveringFromSpike(4000.0) {
		t.Fatal("MT-49A expected IsRecoveringFromSpike(4000.0)==true for 5500ms -> 4200ms downward trend")
	}

	// Part B: Feed verified downstream WAN bytes within ProbeInterval ->
	// monitorSingleWorker skips tick 1 (maxActiveSkips=1), executes probe on tick 2 and resets activeSkips=0
	// (so tick 3 skips again and tick 4 executes probe #2).
	w.setState(TunnelHealthy)
	sess := newMockWorkerSession("20.93.53.155:443")
	defer sess.Close()
	failCh := make(chan error, 4)

	pool.NotifyDownstreamWANBytes(w.ID(), 4096)
	stopDown := make(chan struct{})
	var downWG sync.WaitGroup
	downWG.Add(1)
	go func() {
		defer downWG.Done()
		tk := time.NewTicker(40 * time.Millisecond)
		defer tk.Stop()
		for {
			select {
			case <-stopDown:
				return
			case <-tk.C:
				pool.NotifyDownstreamWANBytes(w.ID(), 1024)
			}
		}
	}()

	monCtx, monCancel := context.WithCancel(context.Background())
	monDone := make(chan struct{})
	startAt := time.Now()
	go func() {
		defer close(monDone)
		_ = pool.monitorSingleWorker(monCtx, 0, w, sess, failCh)
	}()

	// Wait for probe #1: must occur after tick 2 (~280ms), NOT tick 1 (~140ms).
	waitUntilCond(t, 1200*time.Millisecond, "MT-49B probe #1 executes on tick 2", func() bool {
		return probeCalls.Load() >= 1
	})
	firstProbeAt := time.Now()
	if firstElapsed := firstProbeAt.Sub(startAt); firstElapsed < 220*time.Millisecond {
		monCancel()
		<-monDone
		close(stopDown)
		downWG.Wait()
		t.Fatalf("MT-49B tick 1 did not skip E2E probe despite fresh downstream WAN bytes (first probe at %s < 220ms)", firstElapsed)
	}

	// Wait for probe #2: because activeSkips reset to 0 on probe #1, tick 3 skips and probe #2 runs on tick 4 (~280ms later).
	waitUntilCond(t, 1200*time.Millisecond, "MT-49B probe #2 executes on tick 4 after activeSkips reset", func() bool {
		return probeCalls.Load() >= 2
	})
	if secondDelta := time.Since(firstProbeAt); secondDelta < 220*time.Millisecond {
		monCancel()
		<-monDone
		close(stopDown)
		downWG.Wait()
		t.Fatalf("MT-49B activeSkips did not reset after tick 2 probe (second probe delta=%s < 220ms)", secondDelta)
	}

	monCancel()
	<-monDone
	close(stopDown)
	downWG.Wait()

	// Part C: Open 1 active HTTP/2 stream (ActiveConns == 1), advance clock 60s with 0 bytes
	// and StreamErrorRate == 0.0 -> IsStreamBlackholed(...) == false (L163 / AND-BUG-04).
	wIdle := NewTunnelInstance("tunnel-h2", cfg, &mockTransport{}, nil, nil, nil, nil, nil)
	var h2NowNS atomic.Int64
	tBase := time.Now()
	h2NowNS.Store(tBase.UnixNano())
	wIdle.nowFn = func() time.Time { return time.Unix(0, h2NowNS.Load()) }
	wIdle.setState(TunnelHealthy)
	if !wIdle.TryAcquireSlotWithCap(32) || wIdle.ActiveConns() != 1 {
		t.Fatalf("MT-49C expected ActiveConns()==1, got %d", wIdle.ActiveConns())
	}
	tPlus60 := tBase.Add(60 * time.Second)
	h2NowNS.Store(tPlus60.UnixNano())
	if wIdle.StreamErrorRate() != 0.0 {
		t.Fatalf("MT-49C expected StreamErrorRate()==0.0, got %.4f", wIdle.StreamErrorRate())
	}
	if wIdle.IsStreamBlackholed(tPlus60, cfg.ActiveStreamStallWindow, cfg.BlackholeErrRate) {
		t.Fatal("MT-49C idle HTTP/2 stream with 0 errors falsely flagged as blackholed (L163 violation)")
	}
	wIdle.ReleaseSlot()

	assertGoroutinesClean(t, baseG, 6)
}

// =============================================================================
// MT-50: Zero Phantom RTT, Canonical Tunnel Badges & Sticky POOL_SUMMARY (AND-BUG-12 / AND-BUG-15)
// =============================================================================
func TestMT50_ZeroPhantomRTTAndCanonicalTunnelBadges(t *testing.T) {
	baseG := runtime.NumGoroutine()

	// Part A: Fresh unprobed TunnelStarting/TunnelDead/TunnelParked -> EWMARTTMS == 0.0;
	// unsampled TunnelPool -> UnderlayBaselineMS == 0.0.
	cfg := DefaultConfig()
	cfg.PoolSize = 2
	pool := NewTunnelPool(cfg, &mockTransport{}, nil, nil, nil, PoolHooks{})
	if snap := pool.PoolSnapshot(); snap.UnderlayBaselineMS != 0.0 {
		t.Fatalf("MT-50A unsampled TunnelPool leaked phantom UnderlayBaselineMS=%.2f (want 0.0)", snap.UnderlayBaselineMS)
	}
	for _, st := range []TunnelState{TunnelStarting, TunnelDead, TunnelParked} {
		w := NewTunnelInstance("tunnel-unprobed", cfg, &mockTransport{}, nil, nil, nil, nil, nil)
		w.setState(st)
		if ws := w.SnapshotWithBaseline(115.0); ws.EWMARTTMS != 0.0 {
			t.Fatalf("MT-50A unprobed %s worker leaked phantom EWMARTTMS=%.2f (want 0.0)", st, ws.EWMARTTMS)
		}
	}

	// Part B: Exercise ResolveTunnelBadge across all 7 canonical badge states.
	badgeCases := []struct {
		name           string
		routingProfile string
		routingMode    string
		healthyWorkers int
		activeID       string
		snap           TunnelSnapshot
		want           string
	}{
		{
			name:           "ACTIVE (sticky anchor)",
			routingProfile: "sticky",
			routingMode:    "balanced",
			healthyWorkers: 2,
			activeID:       "tunnel-1",
			snap:           TunnelSnapshot{ID: "tunnel-1", State: TunnelHealthy, ActiveStreams: 3},
			want:           "ACTIVE",
		},
		{
			name:           "BACKUP (sticky non-anchor carrying burst)",
			routingProfile: "sticky",
			routingMode:    "balanced",
			healthyWorkers: 2,
			activeID:       "tunnel-1",
			snap:           TunnelSnapshot{ID: "tunnel-2", State: TunnelHealthy, ActiveStreams: 2},
			want:           "BACKUP",
		},
		{
			name:           "STANDBY (sticky idle non-anchor)",
			routingProfile: "sticky",
			routingMode:    "balanced",
			healthyWorkers: 2,
			activeID:       "tunnel-1",
			snap:           TunnelSnapshot{ID: "tunnel-2", State: TunnelHealthy, ActiveStreams: 0},
			want:           "STANDBY",
		},
		{
			name:           "SHARED (balanced 2-worker pool)",
			routingProfile: "balanced",
			routingMode:    "balanced",
			healthyWorkers: 2,
			activeID:       "",
			snap:           TunnelSnapshot{ID: "tunnel-1", State: TunnelHealthy},
			want:           "SHARED",
		},
		{
			name:           "SLOW (degraded / slow-lane)",
			routingProfile: "sticky",
			routingMode:    "balanced",
			healthyWorkers: 2,
			activeID:       "tunnel-1",
			snap:           TunnelSnapshot{ID: "tunnel-2", State: TunnelHealthy, SlowLaneDegraded: true},
			want:           "SLOW",
		},
		{
			name:           "STARTING",
			routingProfile: "sticky",
			routingMode:    "starting",
			healthyWorkers: 0,
			activeID:       "",
			snap:           TunnelSnapshot{ID: "tunnel-1", State: TunnelStarting},
			want:           "STARTING",
		},
		{
			name:           "OFFLINE (dead/parked)",
			routingProfile: "sticky",
			routingMode:    "single_primary",
			healthyWorkers: 1,
			activeID:       "tunnel-1",
			snap:           TunnelSnapshot{ID: "tunnel-2", State: TunnelDead},
			want:           "OFFLINE",
		},
	}
	for _, tc := range badgeCases {
		got := ResolveTunnelBadge(tc.routingProfile, tc.routingMode, tc.healthyWorkers, tc.activeID, tc.snap)
		if got != tc.want {
			t.Fatalf("MT-50B ResolveTunnelBadge(%s): got %q want %q", tc.name, got, tc.want)
		}
	}

	// Part C: Format POOL_SUMMARY with routing_profile="sticky", sticky_anchor_id="tunnel-2" ->
	// FormatLogRecord emits mode=sticky(tunnel-2).
	rec := LogRecord{
		Event: "POOL_SUMMARY",
		Fields: map[string]any{
			"state":                string(StateHealthy),
			"power_state":          string(PowerActive),
			"routing_profile":      "sticky",
			"routing_mode":         "balanced",
			"sticky_anchor_id":     "tunnel-2",
			"healthy_workers":      2,
			"pool_size":            2,
			"active_conns":         3,
			"aggregate_p50_ms":     180.0,
			"underlay_baseline_ms": 95.0,
			"total_bytes_up":       uint64(2048),
			"total_bytes_down":     uint64(8192),
			"waf_5m":               1,
			"waf_max_5m":           6,
		},
	}
	_, line := FormatLogRecord(rec)
	if !strings.Contains(line, "mode=sticky(tunnel-2)") {
		t.Fatalf("MT-50C expected FormatLogRecord POOL_SUMMARY to contain 'mode=sticky(tunnel-2)', got: %q", line)
	}

	// Part D (MT-50D): Worker #2 congested-4G admission (peerMedian > 0, underlayBlockedFn or
	// underlayRaw >= SlowLaneUnderlayCeiling, 0 failures, MicroPayloadOK == true, RTT ~3800ms <= 6000ms)
	// must admit on Attempt #1 without boot-quality rejection/retry.
	slowProbe := func(_ context.Context, _ WorkerSession, _ string, _ time.Duration) (time.Duration, error) {
		return 3800 * time.Millisecond, nil
	}
	slowMicro := func(_ context.Context, _ WorkerSession, _ string, _ time.Duration) (time.Duration, error) {
		return 3800 * time.Millisecond, nil
	}
	for _, tc := range []struct {
		name        string
		blocked     bool
		underlayRaw float64
	}{
		{name: "underlayBlockedFn", blocked: true, underlayRaw: 100.0},
		{name: "underlayCeiling", blocked: false, underlayRaw: float64(DefaultSlowLaneUnderlayCeiling.Milliseconds())},
	} {
		tr50 := &mockTransport{}
		cfg50 := DefaultConfig()
		cfg50.BootQualitySamples = 2
		cfg50.BootMicroPayloadCheck = true
		cfg50.BootQualityMaxRetries = 2
		w2 := NewTunnelInstance("tunnel-2", cfg50, tr50, slowProbe, slowMicro, nil, nil, nil)
		w2.sampleDel = 5 * time.Millisecond
		w2.retryDel = 10 * time.Millisecond
		if tc.blocked {
			w2.underlayBlockedFn = func() bool { return true }
		}
		sess50, qRep50, err50 := w2.BootAndQualify(
			context.Background(),
			func(string) float64 { return 250.0 },
			func() float64 { return tc.underlayRaw },
		)
		if err50 != nil {
			t.Fatalf("MT-50D (%s) BootAndQualify failed: %v", tc.name, err50)
		}
		_ = sess50.Close()
		w2.DrainAndClose(0, TunnelDead)
		if tr50.connects.Load() != 1 || w2.SnapshotWithBaseline(tc.underlayRaw).BootRetries != 0 {
			t.Fatalf("MT-50D (%s) expected Attempt #1 admission: connects=%d boot_retries=%d report=%+v",
				tc.name, tr50.connects.Load(), w2.SnapshotWithBaseline(tc.underlayRaw).BootRetries, qRep50)
		}
		if qRep50.Failures != 0 || !qRep50.MicroPayloadOK || qRep50.P50MS != 3800 {
			t.Fatalf("MT-50D (%s) unexpected BootQualityReport: %+v", tc.name, qRep50)
		}
	}

	assertGoroutinesClean(t, baseG, 6)
}

// =============================================================================
// MT-51: GitHubGuard Classification, ResetCooldown & CheckQuota 60s TTL Cache
// =============================================================================
func TestMT51_GitHubGuardClassificationResetAndQuotaCache(t *testing.T) {
	baseG := runtime.NumGoroutine()

	cfg := DefaultConfig()
	cfg.GitHubMinCallSpacing = 0
	cfg.GitHubMaxCallsPer5Min = 6
	cfg.GitHubMaxCallsPerHour = 24
	cfg.GitHubRateLimitBase = 100 * time.Millisecond
	cfg.GitHubRateLimitMax = 5 * time.Second

	g := NewGitHubGuard(cfg, nil, nil)

	// Consume 2 budget calls first to verify ResetCooldown preserves 5m/1h counters.
	for i := 0; i < 2; i++ {
		ok, _, why := g.TryAllow(fmt.Sprintf("pre_%d", i))
		if !ok {
			t.Fatalf("MT-51 pre-call %d unexpectedly blocked: %s", i, why)
		}
	}

	// Part A: HTTP 401 -> FailureAuthOrStopped (0 rate-limit hits, 0 cooldown)
	cls401, cd401 := g.RecordHTTPResponse(http.StatusUnauthorized, nil, "Bad credentials")
	if cls401 != FailureAuthOrStopped || cd401 != 0 {
		t.Fatalf("MT-51A HTTP 401 got (%s, %s), want (FailureAuthOrStopped, 0)", cls401, cd401)
	}
	if got := ClassifyErrorText("HTTP 401 Unauthorized: forbidden resource"); got != FailureAuthOrStopped {
		t.Fatalf("MT-51A ClassifyErrorText 401+forbidden got %s, want FailureAuthOrStopped", got)
	}

	// HTTP 503 without WAF headers -> FailureNetworkLane (0 rate-limit hits, 0 cooldown)
	cls503, cd503 := g.RecordHTTPResponse(http.StatusServiceUnavailable, nil, "Service Unavailable")
	if cls503 != FailureNetworkLane || cd503 != 0 {
		t.Fatalf("MT-51A HTTP 503 got (%s, %s), want (FailureNetworkLane, 0)", cls503, cd503)
	}
	if snap := g.CachedSnapshot(); snap.RateLimitHits != 0 || snap.CooldownRemainingMS != 0 {
		t.Fatalf("MT-51A 401/503 polluted rateLimitHits or cooldown: %+v", snap)
	}

	// Billing/scope 403 without WAF headers -> FailureAuthOrStopped (0 rate-limit hits)
	cls403, _ := g.RecordHTTPResponse(http.StatusForbidden, nil, "Resource not accessible by personal access token (scope)")
	if cls403 != FailureAuthOrStopped {
		t.Fatalf("MT-51A billing 403 got %s, want FailureAuthOrStopped", cls403)
	}
	if got := ClassifyErrorText("HTTP 403 Forbidden: must have admin rights"); got != FailureAuthOrStopped {
		t.Fatalf("MT-51A ClassifyErrorText billing 403 got %s, want FailureAuthOrStopped", got)
	}
	if snap := g.CachedSnapshot(); snap.RateLimitHits != 0 {
		t.Fatalf("MT-51A billing-403 polluted rateLimitHits: %+v", snap)
	}
	g.ResetCooldown()

	// HTTP 429 with Retry-After: 2 -> FailureAPIRateLimit honoring Retry-After
	hdr429 := http.Header{}
	hdr429.Set("Retry-After", "2")
	cls429, cd429 := g.RecordHTTPResponse(http.StatusTooManyRequests, hdr429, "too many requests")
	if cls429 != FailureAPIRateLimit || cd429 < 1900*time.Millisecond || cd429 > cfg.GitHubRateLimitMax {
		t.Fatalf("MT-51A HTTP 429 got (%s, %s), want FailureAPIRateLimit with ~2s Retry-After", cls429, cd429)
	}
	if snap := g.CachedSnapshot(); snap.RateLimitHits != 1 || snap.CooldownRemainingMS <= 0 {
		t.Fatalf("MT-51A expected RateLimitHits=1 and active cooldown, got %+v", snap)
	}

	// Part B: ResetCooldown clears active cooldown while preserving 5m/1h call counters.
	if ok, _, why := g.TryAllow("during_cooldown"); ok || why != "api_rate_limit_cooldown" {
		t.Fatalf("MT-51B expected TryAllow blocked during cooldown, got ok=%v why=%q", ok, why)
	}
	g.ResetCooldown()
	snapAfterReset := g.CachedSnapshot()
	if snapAfterReset.CooldownRemainingMS != 0 {
		t.Fatalf("MT-51B ResetCooldown did not clear CooldownRemainingMS: %d", snapAfterReset.CooldownRemainingMS)
	}
	if snapAfterReset.CallsLast5Min != 2 || snapAfterReset.CallsLastHour != 2 {
		t.Fatalf("MT-51B ResetCooldown failed to preserve 5m/1h counters: 5m=%d 1h=%d",
			snapAfterReset.CallsLast5Min, snapAfterReset.CallsLastHour)
	}
	if ok, _, why := g.TryAllow("post_reset"); !ok {
		t.Fatalf("MT-51B TryAllow after ResetCooldown failed: %s", why)
	}

	// Part C: CheckQuota 60s TTL cache + per-token key isolation + TTL expiry + billing 403 isolation.
	var csHits, billingHits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/user/codespaces":
			csHits.Add(1)
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"codespaces": []map[string]any{{
					"name":  "my-space",
					"state": "Available",
					"owner": map[string]any{"login": "alice"},
					"machine": map[string]any{
						"name":             "standardLinux32gb",
						"display_name":     "4 cores, 16 GB RAM",
						"cpus":             4,
						"memory_in_bytes":  int64(16) * 1024 * 1024 * 1024,
						"storage_in_bytes": int64(32) * 1024 * 1024 * 1024,
					},
				}},
			})
		case "/users/alice/settings/billing/usage":
			billingHits.Add(1)
			w.WriteHeader(http.StatusForbidden)
			_, _ = w.Write([]byte(`{"message":"Resource not accessible by personal access token"}`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	res := NewAntiPoisonResolver(nil, nil)
	defer res.CloseIdleConnections()
	apiCfg := cfg
	apiCfg.GitHubMaxCallsPer5Min = 20
	apiCfg.GitHubMaxCallsPerHour = 40
	apiGuard := NewGitHubGuard(apiCfg, nil, nil)
	api := NewGitHubAPIClient(srv.URL, srv.URL, res, apiGuard)
	defer api.CloseIdleConnections()

	ctx := context.Background()
	q1, err := api.CheckQuota(ctx, "gho_token_alpha", "my-space")
	if err != nil {
		t.Fatalf("MT-51C initial CheckQuota failed: %v", err)
	}
	if q1.BillingAvailable || q1.CPUs != 4 || !strings.Contains(q1.BillingNote, "403") {
		t.Fatalf("MT-51C unexpected QuotaInfo on billing 403: %+v", q1)
	}
	if apiGuard.CachedSnapshot().RateLimitHits != 0 || apiGuard.CachedSnapshot().CooldownRemainingMS != 0 {
		t.Fatalf("MT-51C billing 403 triggered guard penalty: %+v", apiGuard.CachedSnapshot())
	}
	if csHits.Load() != 1 || billingHits.Load() != 1 {
		t.Fatalf("MT-51C expected 1 codespaces + 1 billing hit, got cs=%d billing=%d", csHits.Load(), billingHits.Load())
	}

	// Repeat tap within 60s TTL -> 0 API calls
	q2, err := api.CheckQuota(ctx, "gho_token_alpha", "my-space")
	if err != nil || q2.CPUs != 4 {
		t.Fatalf("MT-51C cached CheckQuota failed: q=%+v err=%v", q2, err)
	}
	if csHits.Load() != 1 || billingHits.Load() != 1 {
		t.Fatalf("MT-51C cache hit should make 0 API calls, got cs=%d billing=%d", csHits.Load(), billingHits.Load())
	}

	// Different token -> isolated cache key, hits server
	q3, err := api.CheckQuota(ctx, "gho_token_beta", "my-space")
	if err != nil || q3.CPUs != 4 {
		t.Fatalf("MT-51C different-token CheckQuota failed: q=%+v err=%v", q3, err)
	}
	if csHits.Load() != 2 || billingHits.Load() != 2 {
		t.Fatalf("MT-51C different token must bypass alpha cache: cs=%d billing=%d", csHits.Load(), billingHits.Load())
	}

	// TTL expiry -> refetches after TTL elapses
	api.ClearQuotaCache()
	api.SetQuotaCacheTTL(60 * time.Millisecond)
	if _, err := api.CheckQuota(ctx, "gho_token_alpha", "my-space"); err != nil {
		t.Fatalf("MT-51C pre-expiry CheckQuota failed: %v", err)
	}
	if csHits.Load() != 3 {
		t.Fatalf("MT-51C expected csHits=3 after ClearQuotaCache, got %d", csHits.Load())
	}
	time.Sleep(85 * time.Millisecond)
	q4, err := api.CheckQuota(ctx, "gho_token_alpha", "my-space")
	if err != nil || q4.GuardBlocked != "" {
		t.Fatalf("MT-51C post-expiry CheckQuota failed: q=%+v err=%v", q4, err)
	}
	if csHits.Load() != 4 {
		t.Fatalf("MT-51C expected csHits=4 after TTL expiry, got %d", csHits.Load())
	}

	srv.Close()
	api.CloseIdleConnections()
	res.CloseIdleConnections()
	assertGoroutinesClean(t, baseG, 6)
}

// =============================================================================
// MT-52: Probe-Before-Kill Soft Refresh Handover (AND-BUG-03)
// =============================================================================
func TestMT52_ProbeBeforeKillSoftRefreshHandover(t *testing.T) {
	baseG := runtime.NumGoroutine()

	var sessGen sync.Map
	var curGen, minHealthyGen atomic.Int32
	var deadT2 atomic.Pointer[mockWorkerSession]
	tr := &mockTransport{
		onConn: func(workerID string, _ int64) (*mockWorkerSession, error) {
			s := newMockWorkerSession("20.93.53.155:443")
			sessGen.Store(s, curGen.Load())
			if workerID == "tunnel-2" && deadT2.Load() == nil {
				deadT2.Store(s)
			}
			return s, nil
		},
	}

	var probeCalls atomic.Int32
	cfg := DefaultConfig()
	cfg.CodespaceName = "mt52-soft"
	cfg.LocalPort = 0
	cfg.PoolSize = 2
	cfg.BootQualitySamples = 1
	cfg.BootMicroPayloadCheck = false
	cfg.StopOnExit = false
	cfg.NetworkDebounceInterval = 50 * time.Millisecond
	cfg.BackoffMin = 20 * time.Millisecond
	cfg.BackoffMax = 40 * time.Millisecond
	cfg.GitHubMinCallSpacing = 0

	ctrl := NewSessionController(cfg, ControllerCallbacks{}, ControllerOverrides{
		TransportFactory: func(_ Config, _ *CredentialManager, _ *AntiPoisonResolver, _ *HeartbeatCoordinator, _ *EventLogger) WorkerTransport {
			return tr
		},
		PoolHooks: PoolHooks{
			ProbeFunc: func(_ context.Context, sess WorkerSession, _ string, _ time.Duration) (time.Duration, error) {
				probeCalls.Add(1)
				if g, ok := sessGen.Load(sess); ok && g.(int32) < minHealthyGen.Load() && sess == deadT2.Load() {
					return 0, errors.New("simulated dead tunnel-2 socket")
				}
				return 85 * time.Millisecond, nil
			},
		},
		SnapshotInterval: 30 * time.Millisecond,
	})
	ctrl.NotifyNetworkChange("cellular", true)
	ctrl.Start()
	defer ctrl.StopAndWait(4 * time.Second)

	waitUntilCond(t, 4*time.Second, "MT-52 initial 2/2 healthy", func() bool {
		s := ctrl.Snapshot()
		return s.State == CtrlRunning && s.HealthyWorkers == 2 && s.NetworkType == "cellular"
	})

	sup := ctrl.activeSup.Load()
	sup.poolMu.Lock()
	pool := sup.activePool
	sup.poolMu.Unlock()
	w1, w2 := pool.workers[0], pool.workers[1]
	sess1Before := w1.Session()
	sess2Before := w2.Session()

	// Part A: Both survive soft refresh -> 0 evictions, 0 restarts, 0 API calls, underlay reset.
	pool.SetUnderlayBaselineMS(420.0)
	if pool.PoolSnapshot().UnderlayBaselineMS != 420.0 {
		t.Fatalf("MT-52A expected seeded UnderlayBaselineMS=420, got %.1f", pool.PoolSnapshot().UnderlayBaselineMS)
	}
	connectsBefore := tr.connects.Load()
	probesBeforeA := probeCalls.Load()
	ctrl.NotifyNetworkChange("cellular", true)

	waitUntilCond(t, 3*time.Second, "MT-52A soft refresh probes both live workers", func() bool {
		return probeCalls.Load() >= probesBeforeA+2 && pool.PoolSnapshot().UnderlayBaselineMS == 0.0
	})
	if tr.connects.Load() != connectsBefore {
		t.Fatalf("MT-52A surviving soft refresh must not reconnect: before=%d after=%d", connectsBefore, tr.connects.Load())
	}
	if w1.restarts.Load() != 0 || w2.restarts.Load() != 0 || pool.totalFailovers.Load() != 0 {
		t.Fatalf("MT-52A expected 0 restarts/failovers, got w1=%d w2=%d failovers=%d",
			w1.restarts.Load(), w2.restarts.Load(), pool.totalFailovers.Load())
	}
	if w1.Session() != sess1Before || w2.Session() != sess2Before {
		t.Fatal("MT-52A surviving worker sessions were replaced unnecessarily")
	}
	if ctrl.Guard().CachedSnapshot().CallsLast5Min != 0 {
		t.Fatalf("MT-52A soft refresh consumed %d API calls (want 0)", ctrl.Guard().CachedSnapshot().CallsLast5Min)
	}

	// Part B: 1 survives (tunnel-1) + 1 dead (tunnel-2) -> ONLY dead worker evicted & restarted.
	curGen.Store(1)
	minHealthyGen.Store(1)
	ctrl.NotifyNetworkChange("cellular", true)

	waitUntilCond(t, 4*time.Second, "MT-52B only dead tunnel-2 evicted and recovered", func() bool {
		s := ctrl.Snapshot()
		return tr.connects.Load() == connectsBefore+1 && s.HealthyWorkers == 2 && w2.Session() != sess2Before
	})
	if w1.Session() != sess1Before || w1.restarts.Load() != 0 {
		t.Fatalf("MT-52B surviving tunnel-1 must remain intact: sameSess=%v restarts=%d",
			w1.Session() == sess1Before, w1.restarts.Load())
	}
	if w2.restarts.Load() != 1 {
		t.Fatalf("MT-52B dead tunnel-2 expected 1 restart, got %d", w2.restarts.Load())
	}
	if ctrl.Guard().CachedSnapshot().CallsLast5Min != 0 {
		t.Fatalf("MT-52B partial handover consumed %d API calls (want 0)", ctrl.Guard().CachedSnapshot().CallsLast5Min)
	}

	ctrl.StopAndWait(4 * time.Second)
	assertGoroutinesClean(t, baseG, 8)
}



// =============================================================================
// MT-53: Hard-Switch Handover Immediate Reconnect (Skips 2.5s Probe)
// =============================================================================
func TestMT53_HardSwitchHandoverImmediateReconnect(t *testing.T) {
	baseG := runtime.NumGoroutine()
	tr := &mockTransport{}

	cfg := DefaultConfig()
	cfg.CodespaceName = "mt53-hard"
	cfg.LocalPort = 0
	cfg.PoolSize = 2
	cfg.BootQualitySamples = 1
	cfg.BootMicroPayloadCheck = false
	cfg.StopOnExit = false
	cfg.NetworkDebounceInterval = 50 * time.Millisecond
	cfg.BackoffMin = 20 * time.Millisecond
	cfg.BackoffMax = 40 * time.Millisecond
	cfg.GitHubMinCallSpacing = 0

	ctrl := NewSessionController(cfg, ControllerCallbacks{}, ControllerOverrides{
		TransportFactory: func(_ Config, _ *CredentialManager, _ *AntiPoisonResolver, _ *HeartbeatCoordinator, _ *EventLogger) WorkerTransport {
			return tr
		},
		PoolHooks: PoolHooks{
			ProbeFunc: func(_ context.Context, _ WorkerSession, _ string, _ time.Duration) (time.Duration, error) {
				return 75 * time.Millisecond, nil
			},
		},
		SnapshotInterval: 30 * time.Millisecond,
	})
	ctrl.NotifyNetworkChange("wifi", false)
	ctrl.Start()
	defer ctrl.StopAndWait(4 * time.Second)

	waitUntilCond(t, 4*time.Second, "MT-53 initial 2/2 on wifi", func() bool {
		s := ctrl.Snapshot()
		return s.State == CtrlRunning && s.HealthyWorkers == 2 && s.NetworkType == "wifi"
	})

	sup := ctrl.activeSup.Load()
	sup.poolMu.Lock()
	pool := sup.activePool
	sup.poolMu.Unlock()
	w1, w2 := pool.workers[0], pool.workers[1]
	sess1Before := w1.Session()
	sess2Before := w2.Session()

	var handoverProbes atomic.Int32
	pool.handoverProbeFn = func(_ context.Context, _ *TunnelInstance) (time.Duration, error) {
		handoverProbes.Add(1)
		return 50 * time.Millisecond, nil
	}

	// Hard switch: wifi -> cellular skips probe-before-kill and reconnects immediately.
	connectsBefore := tr.connects.Load()
	tHard := time.Now()
	ctrl.NotifyNetworkChange("cellular", true)
	waitUntilCond(t, 2500*time.Millisecond, "MT-53 wifi->cellular immediate reconnect", func() bool {
		s := ctrl.Snapshot()
		return tr.connects.Load() >= connectsBefore+2 && s.State == CtrlRunning && s.HealthyWorkers == 2 && s.NetworkType == "cellular"
	})
	if time.Since(tHard) >= 1500*time.Millisecond {
		t.Fatalf("MT-53 hard switch took too long: %s", time.Since(tHard))
	}
	if handoverProbes.Load() != 0 {
		t.Fatalf("MT-53 hard switch must skip probe-before-kill (expected 0 probes, got %d)", handoverProbes.Load())
	}
	if w1.Session() == sess1Before || w2.Session() == sess2Before {
		t.Fatal("MT-53 hard switch did not replace both worker sessions")
	}

	// Hard switch: none -> wifi also skips probe and reconnects cleanly.
	ctrl.NotifyNetworkChange("none", false)
	waitUntilCond(t, 2*time.Second, "MT-53 enters PAUSED_OFFLINE", func() bool {
		return ctrl.Snapshot().State == CtrlPausedOffline
	})
	connectsBeforeRestore := tr.connects.Load()
	ctrl.NotifyNetworkChange("wifi", false)
	waitUntilCond(t, 2500*time.Millisecond, "MT-53 none->wifi immediate reconnect", func() bool {
		s := ctrl.Snapshot()
		return tr.connects.Load() >= connectsBeforeRestore+2 && s.State == CtrlRunning && s.HealthyWorkers == 2 && s.NetworkType == "wifi"
	})
	if handoverProbes.Load() != 0 {
		t.Fatalf("MT-53 none->wifi hard switch must skip probe-before-kill (got %d probes)", handoverProbes.Load())
	}

	ctrl.StopAndWait(4 * time.Second)
	assertGoroutinesClean(t, baseG, 8)
}



// =============================================================================
// MT-54: Live RoutingProfile Switch & MobileSnapshot JSON Parity (AND-BUG-14)
// =============================================================================
func TestMT54_LiveRoutingProfileSwitchAndMobileSnapshotParity(t *testing.T) {
	baseG := runtime.NumGoroutine()
	tr := &mockTransport{}

	cfg := DefaultConfig()
	cfg.CodespaceName = "mt54-profile"
	cfg.LocalPort = 0
	cfg.PoolSize = 2
	cfg.RoutingProfile = "balanced"
	cfg.BootQualitySamples = 1
	cfg.BootMicroPayloadCheck = false
	cfg.StopOnExit = false
	cfg.GitHubMinCallSpacing = 0

	ctrl := NewSessionController(cfg, ControllerCallbacks{}, ControllerOverrides{
		TransportFactory: func(_ Config, _ *CredentialManager, _ *AntiPoisonResolver, _ *HeartbeatCoordinator, _ *EventLogger) WorkerTransport {
			return tr
		},
		PoolHooks: PoolHooks{
			ProbeFunc: func(_ context.Context, _ WorkerSession, _ string, _ time.Duration) (time.Duration, error) {
				return 70 * time.Millisecond, nil
			},
		},
		SnapshotInterval: 30 * time.Millisecond,
	})
	ctrl.Start()
	defer ctrl.StopAndWait(4 * time.Second)

	waitUntilCond(t, 4*time.Second, "MT-54 initial 2/2 balanced", func() bool {
		s := ctrl.Snapshot()
		return s.State == CtrlRunning && s.HealthyWorkers == 2 && s.RoutingProfile == "balanced"
	})

	// Verify initial balanced JSON parity.
	var rawBal map[string]any
	if err := json.Unmarshal([]byte(ctrl.SnapshotJSON()), &rawBal); err != nil {
		t.Fatalf("MT-54 unmarshal initial SnapshotJSON: %v", err)
	}
	if rawBal["routing_profile"] != "balanced" {
		t.Fatalf("MT-54 expected routing_profile=balanced, got %v", rawBal["routing_profile"])
	}
	if _, hasAnchor := rawBal["sticky_anchor_id"]; hasAnchor {
		t.Fatalf("MT-54 expected sticky_anchor_id omitted when balanced, got %v", rawBal["sticky_anchor_id"])
	}
	if ub, ok := rawBal["underlay_blocked"].(bool); !ok || ub {
		t.Fatalf("MT-54 expected underlay_blocked=false, got %v", rawBal["underlay_blocked"])
	}
	for _, w := range ctrl.Snapshot().Workers {
		if w.Badge != "SHARED" {
			t.Fatalf("MT-54 expected SHARED badge in 2-worker balanced mode, got %q for %s", w.Badge, w.ID)
		}
	}

	// Reject invalid profile without mutating active state.
	if err := ctrl.SetRoutingProfile("split"); err == nil {
		t.Fatal("MT-54 expected error for invalid routing profile 'split'")
	}
	if ctrl.Snapshot().RoutingProfile != "balanced" {
		t.Fatalf("MT-54 invalid SetRoutingProfile mutated state to %q", ctrl.Snapshot().RoutingProfile)
	}

	// Concurrent AcquireEndpoint + live SetRoutingProfile switches (balanced <-> sticky).
	sup := ctrl.activeSup.Load()
	sup.poolMu.Lock()
	pool := sup.activePool
	sup.poolMu.Unlock()

	stopTraffic := make(chan struct{})
	var trafficErr atomic.Value
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			select {
			case <-stopTraffic:
				return
			default:
			}
			lease, err := pool.AcquireEndpoint(context.Background())
			if err != nil {
				trafficErr.Store(err)
				return
			}
			lease.Release()
		}
	}()

	for i := 0; i < 6; i++ {
		if err := ctrl.SetRoutingProfile("sticky"); err != nil {
			close(stopTraffic)
			wg.Wait()
			t.Fatalf("MT-54 SetRoutingProfile(sticky) failed: %v", err)
		}
		time.Sleep(10 * time.Millisecond)
		if err := ctrl.SetRoutingProfile("balanced"); err != nil {
			close(stopTraffic)
			wg.Wait()
			t.Fatalf("MT-54 SetRoutingProfile(balanced) failed: %v", err)
		}
		time.Sleep(10 * time.Millisecond)
	}
	if err := ctrl.SetRoutingProfile("sticky"); err != nil {
		close(stopTraffic)
		wg.Wait()
		t.Fatalf("MT-54 final SetRoutingProfile(sticky) failed: %v", err)
	}
	close(stopTraffic)
	wg.Wait()
	if v := trafficErr.Load(); v != nil {
		t.Fatalf("MT-54 concurrent AcquireEndpoint error: %v", v)
	}

	// Verify sticky snapshot JSON fields & badges (ACTIVE + STANDBY).
	pool.underlayConsecFails.Store(3)
	pool.publishSnapshot()
	ctrl.publishSnapshotNow()
	var rawSticky map[string]any
	if err := json.Unmarshal([]byte(ctrl.SnapshotJSON()), &rawSticky); err != nil {
		t.Fatalf("MT-54 unmarshal sticky SnapshotJSON: %v", err)
	}
	if rawSticky["routing_profile"] != "sticky" {
		t.Fatalf("MT-54 expected routing_profile=sticky, got %v", rawSticky["routing_profile"])
	}
	anchor, _ := rawSticky["sticky_anchor_id"].(string)
	if anchor == "" {
		t.Fatalf("MT-54 expected non-empty sticky_anchor_id in sticky mode, got %+v", rawSticky)
	}
	if ub, ok := rawSticky["underlay_blocked"].(bool); !ok || !ub {
		t.Fatalf("MT-54 expected underlay_blocked=true when consecFails>=3, got %v", rawSticky["underlay_blocked"])
	}
	snapSticky := ctrl.Snapshot()
	activeCount, standbyCount := 0, 0
	for _, w := range snapSticky.Workers {
		if w.Badge == "ACTIVE" {
			activeCount++
		} else if w.Badge == "STANDBY" {
			standbyCount++
		} else {
			t.Fatalf("MT-54 unexpected badge %q in sticky idle state", w.Badge)
		}
	}
	if activeCount != 1 || standbyCount != 1 {
		t.Fatalf("MT-54 expected 1 ACTIVE + 1 STANDBY badge, got active=%d standby=%d", activeCount, standbyCount)
	}

	// Switch back to balanced and verify sticky_anchor_id clears.
	if err := ctrl.SetRoutingProfile("balanced"); err != nil {
		t.Fatalf("MT-54 switch back to balanced failed: %v", err)
	}
	snapBal := ctrl.Snapshot()
	if snapBal.RoutingProfile != "balanced" || snapBal.StickyAnchorID != "" {
		t.Fatalf("MT-54 expected balanced with empty sticky_anchor_id, got profile=%q anchor=%q",
			snapBal.RoutingProfile, snapBal.StickyAnchorID)
	}

	ctrl.StopAndWait(4 * time.Second)
	assertGoroutinesClean(t, baseG, 8)
}



// =============================================================================
// MT-55: Doze Exit Wakeup Probe-Before-Kill (AND-BUG-03)
// =============================================================================
func TestMT55_DozeExitWakeupProbeBeforeKill(t *testing.T) {
	baseG := runtime.NumGoroutine()
	tr := &mockTransport{}

	cfg := DefaultConfig()
	cfg.CodespaceName = "mt55-doze"
	cfg.LocalPort = 0
	cfg.PoolSize = 2
	cfg.BootQualitySamples = 1
	cfg.BootMicroPayloadCheck = false
	cfg.StopOnExit = false
	cfg.BackoffMin = 20 * time.Millisecond
	cfg.BackoffMax = 40 * time.Millisecond
	cfg.GitHubMinCallSpacing = 0

	ctrl := NewSessionController(cfg, ControllerCallbacks{}, ControllerOverrides{
		TransportFactory: func(_ Config, _ *CredentialManager, _ *AntiPoisonResolver, _ *HeartbeatCoordinator, _ *EventLogger) WorkerTransport {
			return tr
		},
		PoolHooks: PoolHooks{
			ProbeFunc: func(_ context.Context, _ WorkerSession, _ string, _ time.Duration) (time.Duration, error) {
				return 80 * time.Millisecond, nil
			},
		},
		SnapshotInterval: 30 * time.Millisecond,
	})
	ctrl.Start()
	defer ctrl.StopAndWait(4 * time.Second)

	waitUntilCond(t, 4*time.Second, "MT-55 initial 2/2 healthy", func() bool {
		s := ctrl.Snapshot()
		return s.State == CtrlRunning && s.HealthyWorkers == 2
	})

	sup := ctrl.activeSup.Load()
	sup.poolMu.Lock()
	pool := sup.activePool
	sup.poolMu.Unlock()
	w1, w2 := pool.workers[0], pool.workers[1]
	sess1Before := w1.Session()
	sess2Before := w2.Session()

	var handoverProbes atomic.Int32
	pool.handoverProbeFn = func(_ context.Context, ti *TunnelInstance) (time.Duration, error) {
		handoverProbes.Add(1)
		if ti.ID() == "tunnel-2" {
			return 0, errors.New("doze dead socket on tunnel-2")
		}
		return 90 * time.Millisecond, nil
	}

	connectsBefore := tr.connects.Load()
	// Enter Doze: must NOT trigger probes or reconnects.
	ctrl.NotifyDozeState(true)
	time.Sleep(60 * time.Millisecond)
	if handoverProbes.Load() != 0 || tr.connects.Load() != connectsBefore {
		t.Fatalf("MT-55 NotifyDozeState(true) must not probe or reconnect: probes=%d connects=%d",
			handoverProbes.Load(), tr.connects.Load())
	}

	// Exit Doze: triggers probe-before-kill -> tunnel-1 survives, dead tunnel-2 evicted & reconnected.
	ctrl.NotifyDozeState(false)
	waitUntilCond(t, 4*time.Second, "MT-55 Doze exit probes and recovers dead tunnel-2", func() bool {
		s := ctrl.Snapshot()
		return handoverProbes.Load() >= 2 && tr.connects.Load() == connectsBefore+1 && s.HealthyWorkers == 2 && w2.Session() != sess2Before
	})
	if w1.Session() != sess1Before || w1.restarts.Load() != 0 {
		t.Fatalf("MT-55 surviving tunnel-1 must stay intact after Doze exit: sameSess=%v restarts=%d",
			w1.Session() == sess1Before, w1.restarts.Load())
	}
	if w2.restarts.Load() != 1 {
		t.Fatalf("MT-55 dead tunnel-2 expected 1 restart after Doze exit, got %d", w2.restarts.Load())
	}

	logsJSON := ctrl.LogsJSON(0)
	if !strings.Contains(logsJSON, "[Power] Android Doze entered") || !strings.Contains(logsJSON, "[Power] Android Doze exited") {
		t.Fatalf("MT-55 expected Doze enter/exit log lines, got: %s", logsJSON)
	}

	ctrl.StopAndWait(4 * time.Second)
	assertGoroutinesClean(t, baseG, 8)
}

// =============================================================================
// MT-57: Auto-Disconnect Validation, Live Re-Arm & Idempotent Cancel
// =============================================================================
func TestMT57_AutoDisconnectValidationReArmAndIdempotentCancel(t *testing.T) {
	baseG := runtime.NumGoroutine()
	tr := &mockTransport{}

	cfg := DefaultConfig()
	cfg.CodespaceName = "mt57-timer"
	cfg.LocalPort = 0
	cfg.PoolSize = 2
	cfg.BootQualitySamples = 1
	cfg.BootMicroPayloadCheck = false
	cfg.StopOnExit = false
	cfg.GitHubMinCallSpacing = 0

	ctrl := NewSessionController(cfg, ControllerCallbacks{}, ControllerOverrides{
		TransportFactory: func(_ Config, _ *CredentialManager, _ *AntiPoisonResolver, _ *HeartbeatCoordinator, _ *EventLogger) WorkerTransport {
			return tr
		},
		PoolHooks: PoolHooks{
			ProbeFunc: func(_ context.Context, _ WorkerSession, _ string, _ time.Duration) (time.Duration, error) {
				return 80 * time.Millisecond, nil
			},
		},
		SnapshotInterval: 30 * time.Millisecond,
		AutoDiscDurOverride: func(minutes int64) time.Duration {
			if minutes == 1 {
				return 80 * time.Millisecond
			}
			return time.Duration(minutes) * time.Minute
		},
	})

	// Stopped rejection
	if err := ctrl.SetAutoDisconnect(15, true); err == nil {
		t.Fatal("MT-57 expected error when arming auto-disconnect while stopped")
	}

	ctrl.Start()
	defer ctrl.StopAndWait(4 * time.Second)

	waitUntilCond(t, 4*time.Second, "MT-57 reaches CtrlRunning", func() bool {
		return ctrl.Snapshot().State == CtrlRunning
	})

	// Invalid minutes rejection (0, -5, 721)
	for _, bad := range []int64{0, -5, 721} {
		if err := ctrl.SetAutoDisconnect(bad, true); err == nil {
			t.Fatalf("MT-57 expected error for invalid minutes=%d", bad)
		}
	}

	// Arm 15m + JSON verification
	if err := ctrl.SetAutoDisconnect(15, true); err != nil {
		t.Fatalf("MT-57 SetAutoDisconnect(15, true): %v", err)
	}
	var snap MobileSnapshot
	if err := json.Unmarshal([]byte(ctrl.SnapshotJSON()), &snap); err != nil {
		t.Fatalf("MT-57 unmarshal SnapshotJSON: %v", err)
	}
	if !snap.AutoDisconnectActive || !snap.AutoDisconnectStopServer ||
		snap.AutoDisconnectRemainingSec < 890 || snap.AutoDisconnectRemainingSec > 900 ||
		snap.AutoDisconnectEndsAtUnix <= time.Now().Unix() {
		t.Fatalf("MT-57 unexpected armed snapshot: %+v", snap)
	}

	// Invalid 0 must NEVER cancel an armed timer
	if err := ctrl.SetAutoDisconnect(0, false); err == nil {
		t.Fatal("MT-57 expected error for minutes=0 while armed")
	}
	if !ctrl.Snapshot().AutoDisconnectActive {
		t.Fatal("MT-57 minutes=0 unexpectedly cancelled armed timer")
	}

	// Live re-arm: 80ms -> re-arm to 30m at 20ms -> wait 150ms -> still CtrlRunning, stop_server=false
	if err := ctrl.SetAutoDisconnect(1, true); err != nil {
		t.Fatalf("MT-57 SetAutoDisconnect(1, true): %v", err)
	}
	time.Sleep(20 * time.Millisecond)
	if err := ctrl.SetAutoDisconnect(30, false); err != nil {
		t.Fatalf("MT-57 re-arm SetAutoDisconnect(30, false): %v", err)
	}
	time.Sleep(150 * time.Millisecond)
	rearmed := ctrl.Snapshot()
	if rearmed.State != CtrlRunning || !rearmed.AutoDisconnectActive || rearmed.AutoDisconnectStopServer {
		t.Fatalf("MT-57 re-arm failed or stale timer fired: state=%s active=%v stopServer=%v",
			rearmed.State, rearmed.AutoDisconnectActive, rearmed.AutoDisconnectStopServer)
	}

	// Idempotent double cancel
	ctrl.CancelAutoDisconnect()
	ctrl.CancelAutoDisconnect()
	cleared := ctrl.Snapshot()
	if cleared.AutoDisconnectActive || cleared.AutoDisconnectStopServer ||
		cleared.AutoDisconnectEndsAtUnix != 0 || cleared.AutoDisconnectRemainingSec != 0 {
		t.Fatalf("MT-57 cancel did not reset fields: %+v", cleared)
	}

	ctrl.StopAndWait(4 * time.Second)
	assertGoroutinesClean(t, baseG, 8)
}

// =============================================================================
// MT-58: Auto-Disconnect Expiry & Single-Owner VM Stop (Online / Keep / Offline Skip)
// =============================================================================
func TestMT58_AutoDisconnectExpiryAndSingleOwnerVMStop(t *testing.T) {
	baseG := runtime.NumGoroutine()

	runSub := func(t *testing.T, name string, stopServer bool, offline bool, wantCalls int32, wantOutcome string) {
		t.Helper()
		tr := &mockTransport{}
		var stopCalls atomic.Int32
		var evMu sync.Mutex
		type stateEv struct{ state, detail string }
		var events []stateEv

		cfg := DefaultConfig()
		cfg.CodespaceName = "mt58-" + name
		cfg.LocalPort = 0
		cfg.PoolSize = 2
		cfg.BootQualitySamples = 1
		cfg.BootMicroPayloadCheck = false
		cfg.StopOnExit = !stopServer // opposite of timer flag to verify timer overrides stopOnExit
		cfg.NetworkDebounceInterval = 30 * time.Millisecond
		cfg.GitHubMinCallSpacing = 0

		ctrl := NewSessionController(cfg, ControllerCallbacks{
			OnStateChange: func(state, detail string) {
				evMu.Lock()
				events = append(events, stateEv{state: state, detail: detail})
				evMu.Unlock()
			},
		}, ControllerOverrides{
			TransportFactory: func(_ Config, _ *CredentialManager, _ *AntiPoisonResolver, _ *HeartbeatCoordinator, _ *EventLogger) WorkerTransport {
				return tr
			},
			StopCodespace: func(_ context.Context, _ Config) error {
				stopCalls.Add(1)
				return nil
			},
			PoolHooks: PoolHooks{
				ProbeFunc: func(_ context.Context, _ WorkerSession, _ string, _ time.Duration) (time.Duration, error) {
					return 70 * time.Millisecond, nil
				},
			},
			SnapshotInterval: 30 * time.Millisecond,
			AutoDiscDurOverride: func(_ int64) time.Duration {
				return 120 * time.Millisecond
			},
		})
		ctrl.Start()
		defer ctrl.StopAndWait(4 * time.Second)

		waitUntilCond(t, 4*time.Second, "MT-58 "+name+" running", func() bool {
			return ctrl.Snapshot().State == CtrlRunning
		})

		if offline {
			ctrl.NotifyNetworkChange("none", false)
			waitUntilCond(t, 2*time.Second, "MT-58 "+name+" paused offline", func() bool {
				return ctrl.Snapshot().State == CtrlPausedOffline
			})
		}

		tArm := time.Now()
		if err := ctrl.SetAutoDisconnect(1, stopServer); err != nil {
			t.Fatalf("MT-58 %s SetAutoDisconnect: %v", name, err)
		}

		waitUntilCond(t, 4*time.Second, "MT-58 "+name+" auto-disconnected to STOPPED", func() bool {
			return ctrl.Snapshot().State == CtrlStopped
		})
		elapsed := time.Since(tArm)
		if offline && elapsed > 600*time.Millisecond {
			t.Fatalf("MT-58 %s offline skip took too long: %v", name, elapsed)
		}

		if got := stopCalls.Load(); got != wantCalls {
			t.Fatalf("MT-58 %s StopCodespace calls=%d, want %d", name, got, wantCalls)
		}

		evMu.Lock()
		evsCopy := append([]stateEv(nil), events...)
		evMu.Unlock()

		var sawStopping, sawStopped bool
		for _, ev := range evsCopy {
			if ev.state == string(CtrlStopping) && ev.detail == "auto_disconnect" {
				sawStopping = true
			}
			if ev.state == string(CtrlStopped) && strings.Contains(ev.detail, "auto_disconnect:"+wantOutcome) {
				sawStopped = true
			}
		}
		if !sawStopping || !sawStopped {
			t.Fatalf("MT-58 %s missing expected callbacks (stopping=%v stopped=%v want=auto_disconnect:%s): %+v",
				name, sawStopping, sawStopped, wantOutcome, evsCopy)
		}
	}

	t.Run("A_StopServerOnline", func(t *testing.T) {
		runSub(t, "a", true, false, 1, "server_stopped")
	})
	t.Run("B_KeepServerOnline", func(t *testing.T) {
		runSub(t, "b", false, false, 0, "kept_running")
	})
	t.Run("C_StopServerOfflineSkip", func(t *testing.T) {
		runSub(t, "c", true, true, 0, "offline_skipped")
	})

	assertGoroutinesClean(t, baseG, 10)
}

// =============================================================================
// MT-59: Auto-Disconnect CLOCK_BOOTTIME Doze Catch-Up & NTP Immunity
// =============================================================================
func TestMT59_AutoDisconnectBoottimeDozeCatchUpAndNTPImmunity(t *testing.T) {
	baseG := runtime.NumGoroutine()
	tr := &mockTransport{}
	var stopCalls atomic.Int32
	var bootNS atomic.Int64
	var wallUnix atomic.Int64
	baseWall := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC).Unix()
	bootNS.Store(int64(1000 * time.Second))
	wallUnix.Store(baseWall)

	cfg := DefaultConfig()
	cfg.CodespaceName = "mt59-boot"
	cfg.LocalPort = 0
	cfg.PoolSize = 2
	cfg.BootQualitySamples = 1
	cfg.BootMicroPayloadCheck = false
	cfg.StopOnExit = false
	cfg.GitHubMinCallSpacing = 0

	ctrl := NewSessionController(cfg, ControllerCallbacks{}, ControllerOverrides{
		TransportFactory: func(_ Config, _ *CredentialManager, _ *AntiPoisonResolver, _ *HeartbeatCoordinator, _ *EventLogger) WorkerTransport {
			return tr
		},
		StopCodespace: func(_ context.Context, _ Config) error {
			stopCalls.Add(1)
			return nil
		},
		PoolHooks: PoolHooks{
			ProbeFunc: func(_ context.Context, _ WorkerSession, _ string, _ time.Duration) (time.Duration, error) {
				return 75 * time.Millisecond, nil
			},
		},
		SnapshotInterval: 40 * time.Millisecond,
	})
	ctrl.bootNowFn = func() int64 { return bootNS.Load() }
	ctrl.wallNowFn = func() time.Time { return time.Unix(wallUnix.Load(), 0) }

	ctrl.Start()
	defer ctrl.StopAndWait(4 * time.Second)

	waitUntilCond(t, 4*time.Second, "MT-59 running", func() bool {
		return ctrl.Snapshot().State == CtrlRunning
	})

	if err := ctrl.SetAutoDisconnect(30, true); err != nil {
		t.Fatalf("MT-59 SetAutoDisconnect(30, true): %v", err)
	}

	// (A) +3h wall jump, +5m boot -> still CtrlRunning, remSec == 1500, endsAt == wallNow + 1500
	wallUnix.Store(baseWall + 3*3600)
	bootNS.Add(int64(5 * time.Minute))
	snapA := ctrl.Snapshot()
	if snapA.State != CtrlRunning || !snapA.AutoDisconnectActive ||
		snapA.AutoDisconnectRemainingSec != 1500 || snapA.AutoDisconnectEndsAtUnix != wallUnix.Load()+1500 {
		t.Fatalf("MT-59A failed NTP forward immunity: state=%s active=%v rem=%d endsAt=%d wantEndsAt=%d",
			snapA.State, snapA.AutoDisconnectActive, snapA.AutoDisconnectRemainingSec, snapA.AutoDisconnectEndsAtUnix, wallUnix.Load()+1500)
	}

	// (B) -3h wall jump (boot still +5m) -> remSec == 1500, endsAt == wallNow + 1500
	wallUnix.Store(baseWall - 3*3600)
	snapB := ctrl.Snapshot()
	if snapB.State != CtrlRunning || !snapB.AutoDisconnectActive ||
		snapB.AutoDisconnectRemainingSec != 1500 || snapB.AutoDisconnectEndsAtUnix != wallUnix.Load()+1500 {
		t.Fatalf("MT-59B failed NTP backward immunity: state=%s active=%v rem=%d endsAt=%d wantEndsAt=%d",
			snapB.State, snapB.AutoDisconnectActive, snapB.AutoDisconnectRemainingSec, snapB.AutoDisconnectEndsAtUnix, wallUnix.Load()+1500)
	}

	// (C) +35m boot jump + NotifyDozeState(false) -> catches up and stops cleanly, stopCalls == 1
	ctrl.NotifyDozeState(true)
	bootNS.Add(int64(35 * time.Minute))
	ctrl.NotifyDozeState(false)

	waitUntilCond(t, 4*time.Second, "MT-59C Doze exit catch-up stops controller", func() bool {
		return ctrl.Snapshot().State == CtrlStopped
	})
	if got := stopCalls.Load(); got != 1 {
		t.Fatalf("MT-59C expected 1 StopCodespace call, got %d", got)
	}

	ctrl.StopAndWait(4 * time.Second)
	assertGoroutinesClean(t, baseG, 10)
}

// =============================================================================
// MT-60: Auto-Disconnect Concurrent Expiry, Manual Stop & Cancel Race Storm
// =============================================================================
func TestMT60_AutoDisconnectConcurrentExpiryManualStopAndCancelRace(t *testing.T) {
	baseG := runtime.NumGoroutine()

	for cycle := 0; cycle < 10; cycle++ {
		tr := &mockTransport{}
		var stopCalls atomic.Int32

		cfg := DefaultConfig()
		cfg.CodespaceName = fmt.Sprintf("mt60-race-%d", cycle)
		cfg.LocalPort = 0
		cfg.PoolSize = 1
		cfg.BootQualitySamples = 1
		cfg.BootMicroPayloadCheck = false
		cfg.StopOnExit = true
		cfg.GitHubMinCallSpacing = 0

		ctrl := NewSessionController(cfg, ControllerCallbacks{}, ControllerOverrides{
			TransportFactory: func(_ Config, _ *CredentialManager, _ *AntiPoisonResolver, _ *HeartbeatCoordinator, _ *EventLogger) WorkerTransport {
				return tr
			},
			StopCodespace: func(_ context.Context, _ Config) error {
				stopCalls.Add(1)
				return nil
			},
			PoolHooks: PoolHooks{
				ProbeFunc: func(_ context.Context, _ WorkerSession, _ string, _ time.Duration) (time.Duration, error) {
					return 40 * time.Millisecond, nil
				},
			},
			SnapshotInterval: 20 * time.Millisecond,
			AutoDiscDurOverride: func(minutes int64) time.Duration {
				if minutes == 1 {
					return 30 * time.Millisecond
				}
				return 5 * time.Minute
			},
		})
		ctrl.Start()

		waitUntilCond(t, 4*time.Second, fmt.Sprintf("MT-60 cycle %d running", cycle), func() bool {
			return ctrl.Snapshot().State == CtrlRunning
		})

		if err := ctrl.SetAutoDisconnect(1, true); err != nil {
			ctrl.StopAndWait(3 * time.Second)
			t.Fatalf("MT-60 cycle %d SetAutoDisconnect: %v", cycle, err)
		}

		time.Sleep(25 * time.Millisecond)

		var wg sync.WaitGroup
		wg.Add(8)
		go func() { defer wg.Done(); ctrl.StopAndWait(3 * time.Second) }()
		go func() { defer wg.Done(); ctrl.StopAndWait(3 * time.Second) }()
		go func() { defer wg.Done(); ctrl.CancelAutoDisconnect() }()
		go func() { defer wg.Done(); ctrl.CancelAutoDisconnect() }()
		go func() { defer wg.Done(); _ = ctrl.SetAutoDisconnect(10, false) }()
		go func() { defer wg.Done(); _ = ctrl.SetAutoDisconnect(10, false) }()
		go func() { defer wg.Done(); _ = ctrl.Snapshot() }()
		go func() { defer wg.Done(); _ = ctrl.Snapshot() }()
		wg.Wait()

		ctrl.StopAndWait(3 * time.Second)
		if got := stopCalls.Load(); got > 1 {
			t.Fatalf("MT-60 cycle %d double StopCodespace call detected: %d", cycle, got)
		}
	}

	assertGoroutinesClean(t, baseG, 10)
}
