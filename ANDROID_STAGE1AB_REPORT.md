# NetShaper-Android Stage 1A + 1B Verification Report

## 1. Frozen-File SHA-256 Proof & Scope Lock
- **Frozen Snapshot**: 84/84 frozen files match `frozen_hashes_step0.json` byte-for-byte (**0 mismatches, 0 missing**): 29 root desktop `*.go`, `config.json`, `go.mod`, `verify_static.py`, `.github/workflows/build-android.yml`, 40 recursive `android/` files, and 11 frozen `mobilecore/` files (`mobile.go`, `mobile_test.go`, `go.mod`, `go.sum`, `verify_mobile_parity.py`, `github_guard.go`, `github_api.go`, `controller.go`, `socks5_server.go`, `metrics.go`, `sockopt_other.go`).
- **27 Parity-Locked Constants**: `mobilecore/verify_mobile_parity.py` verified **100% constant parity** across all 27 v6.4 `Default*` invariants vs root `config.go`.
- **Authorized Diff Scope**: Compared against the original archive, **0 files added**, **0 removed**, and **12 files modified** — exclusively authorized Stage 1A+1B files inside `mobilecore/engine/`: `config.go`, `devtunnel_transport.go`, `dns_resolver.go`, `logger.go`, `mobile_tests_test.go`, `probe.go`, `proxy.go`, `sockopt_linux.go`, `ssh_deadline_conn.go`, `supervisor.go`, `tunnel_instance.go`, `tunnel_pool.go`.
- **Concurrency & Lock-DAG Audit**: **0 new `sync.Mutex`/`sync.RWMutex`** across all 11 production files (`delta=+0` each); `L0->L1->L2->L3` DAG is intact. All new state uses wait-free `sync/atomic` primitives (`lastRxNano`, `kaInFlight`, `streamErrUpdatedNS`, `lastDownWANBytesNS`, `prevProbeRTTBits`, `lastProbeRTTBits`, `everProbed`, `stickyAnchorID`, `underlaySampled`, `underlayLastOKNano`, `underlayConsecFails`) or existing leaf `cacheMu` (`failUntil`).

## 2. Stage 1A & 1B Bug Resolution Table (12/12 Resolved)
| Bug ID | File(s) | Key Symbol(s) | Mathematical / Behavioral Proof Summary |
|---|---|---|---|
| `AND-BUG-01` | `proxy.go`, `tunnel_instance.go` | `isRemoteDestinationOpenErr`, `remoteDestinationOpenSOCKS5Rep`, `StreamErrorRate`, `RecordStreamError`, `RecordStreamSuccess` | Remote `*ssh.OpenChannelError` (`ConnectionFailed`/`Prohibited`/`UnknownChannelType`) maps to SOCKS5 `0x05`/`0x02`/`0x04` with `0` `NotifyDialFailure` / `RecordStreamError`. EWMA error rate decays continuously with `tau=30s` (`E(t)=E0*exp(-dt/30)`, `<0.001->0`); proven by `TestMT44`. |
| `AND-BUG-02` | `devtunnel_transport.go` | `wsBinaryConn.LastRxAt`, `devTunnelSession.kaInFlight`, `startWatchdogs`, `newSSHClientConnBounded` | OpenSSH `clientloop.c` RX silence gating (`time.Since(lastRxAt) < aliveInterval` skips keepalive & resets `misses=0`), `kaInFlight` CAS single-flight prevents stacked goroutines, stale-tick drain avoids 0ms back-to-back misses, and `20s` `context.AfterFunc` bounds outer/inner SSH handshakes; proven by `TestMT43`. |
| `AND-BUG-04` | `tunnel_instance.go` | `TunnelInstance.IsStreamBlackholed` | Pure idle WAN silence removed (fixes `L163` false positives on idle HTTP/2 & SSE); triggers solely when `ActiveConns() > 0 && StreamErrorRate() >= blackholeErrRate`; proven by `TestMT28`, `TestMT30`, `TestMT49`. |
| `AND-BUG-05` | `config.go`, `tunnel_pool.go` | `MobileConfigJSON.RoutingProfile`, `TunnelPool.stickyAnchorID`, `AcquireEndpoint`, `StickyAnchorID` | Wait-free `atomic.Pointer[string]` anchor pins flows in sticky mode to cold-boot anchor against lower-RTT peers, spills bursts at `PerTunnelMaxConns`, fails over on anchor loss, and never snaps back; proven by `TestMT47`. |
| `AND-BUG-06` | `probe.go`, `tunnel_pool.go` | `MeasureUnderlayBaseline`, `recordUnderlayFailure`, `IsUnderlayBlocked`, `underlayProbeInterval`, `CheckSlowLaneEviction` | Per-target probe timeout `clamp(timeout/N, 1500ms..2500ms)` rescues single blackholed target; `>=3` consecutive underlay failures set `UnderlayBlocked=true`, apply `4x` probe backoff, and suppress stale-baseline slow-lane evictions; 1 clean sample resets; proven by `TestMT48`. |
| `AND-BUG-07d` | `sockopt_linux.go`, `dns_resolver.go` | `applyLinuxTCPSockOpts`, `dialSingleIP` | Explicitly sets `SO_KEEPALIVE=1`, `TCP_KEEPIDLE=8`, `TCP_KEEPINTVL=4`, `TCP_KEEPCNT=3`, and `TCP_USER_TIMEOUT` (`ENOPROTOOPT`/`EOPNOTSUPP` ignored); re-applied after `SetKeepAlivePeriod`. Verified via `GOOS=linux GOARCH=arm64 go build ./...`. |
| `AND-BUG-08` | `tunnel_instance.go`, `tunnel_pool.go` | `IsRecoveringFromSpike`, `currentWorkerProbeInterval`, `monitorSingleWorker` | `SSHAliveInterval=10s` preserved; Smart Probe Pacing (`maxActiveSkips=1` gated on downstream WAN bytes), `2x` idle probe interval (`120s`), offline pause, spike-recovery hysteresis (`last<=prev \|\| prev<strictCeilingMS`), and immediate `publishSnapshot()` on transitions; proven by `TestMT49`. |
| `AND-BUG-09` | `dns_resolver.go` | `lookupDoH`, `partitionEndpointIndices`, `failUntil`, `dialHappyEyeballs`, `ResolveHost`, `DialContext` | Per-endpoint `60s` cooldown under `cacheMu`; 2-way parallel DoH race (`25ms` primary head-start + `3.5s` per-endpoint timeout, buffered `resCh`); IPv6-only NAT64 `AAAA` fallback on empty `A` or IPv4 `ENETUNREACH`/`EHOSTUNREACH`; `250ms`-staggered Happy Eyeballs (cap 3); proven by `TestMT18`, `TestMT46`. |
| `AND-BUG-12` | `tunnel_instance.go`, `tunnel_pool.go` | `everProbed`, `SnapshotWithBaseline`, `BootAndQualify`, `underlaySampled`, `PoolSnapshot` | Exports `EWMARTTMS=0` / `RelativeRho=0` when unprobed or `STARTING`/`DEAD`/`DRAINING`/`PARKED`, and `UnderlayBaselineMS=0` until sampled with healthy workers; extends congested-underlay `<=6000ms` boot admission to Worker #2; proven by `TestMT50`. |
| `AND-BUG-13` | `proxy.go`, `tunnel_instance.go`, `tunnel_pool.go` | `downstreamWANNotifier`, `NotifyDownstreamWANBytes`, `LastDownstreamWANBytesAt`, `monitorSingleWorker` | Bidirectional `NotifyWANBytes` preserved for `MT-31` (`TotalWANBytes`), while zombie breaker and active-skip consult strictly downstream `LastDownstreamWANBytesAt()`; half-open upload traffic cannot veto `sustained_e2e_blackhole`; proven by `TestMT31`, `TestMT45`. |
| `AND-BUG-15` | `tunnel_instance.go`, `tunnel_pool.go`, `supervisor.go`, `logger.go` | `TunnelSnapshot.Badge`, `ResolveTunnelBadge`, `PoolSnapshot.{RoutingProfile,StickyAnchorID,UnderlayBlocked}`, `emitPoolSummary`, `FormatLogRecord` | Canonical 7-state badges (`ACTIVE`, `BACKUP`, `STANDBY`, `SHARED`, `SLOW`, `STARTING`, `OFFLINE`) and `POOL_SUMMARY` `mode=sticky(<anchor>)` formatting; proven by `TestMT35`, `TestMT50`. |
| `AND-BUG-16a` | `ssh_deadline_conn.go` | `DeadlineSSHConn.Read` | Preserves `MT-03` monotonic `readGen`/`writeGen` guards; converts `io.EOF` during `writeTimedOut && !readTimedOut` into `errSSHTimeout`; proven by `TestMT03`, `TestMT45`. |

## 3. Verbatim Gate Outputs
### Parity Verifiers (3/3 PASS)
```text
$ python verify_static.py
... (29 .go files, 71 tests UT-01..49 / ST-01..22, 0 unresolved symbols)
RESULT: PASS (exit 0)

$ python mobilecore/verify_mobile_parity.py
OK:   21 mobilecore .go files lexically balanced & newline-terminated
OK:   0 unused imports across all 21 mobilecore .go files
OK:   0 unsafe.Pointer(uintptr) casts across mobilecore
OK:   100% constant parity verified across 27 v6.4 invariants vs ../config.go
OK:   gomobile bind type compliance verified across all 14 exported symbols
OK:   panic firewall (defer recover) verified on every exported FFI entry point
OK:   0 exec.Command / os.Executable() / os.UserConfigDir() calls in mobilecore engine
OK:   all 15 mobile chaos tests (MT-01..MT-15) present exactly once
OK:   mobile tests strictly isolated (no t.Parallel, ephemeral LocalPort=0 only)
OK:   live smoke CLI present: mobilecore/cmd/smoke/main.go
RESULT: PASS (exit 0)

$ python android/verify_android_parity.py
... (37 Android files, 100% Go<->Kotlin JSON parity across 8 structs, 14/14 gomobile ABI methods, 6 CI gates)
RESULT: PASS (exit 0)
```

### Go Vet, Linux/ARM64 Cross-Compile, Smoke Build & Full Test Suite (50/50 PASS)
```text
$ cd mobilecore && go vet ./...                       -> exit 0 (0 warnings)
$ GOOS=linux GOARCH=arm64 go build ./...              -> exit 0 (sockopt_linux.go verified)
$ go build -o smoke_verify.exe ./cmd/smoke            -> exit 0 (binary deleted immediately after)
$ go test -count=1 -v ./...
ok  	netshaper/mobilecore       	4.230s  (6/6: TestMT07, 08, 15, 16, 17, 18 PASS)
?   	netshaper/mobilecore/cmd/smoke	[no test files]
ok  	netshaper/mobilecore/engine	15.212s (44/44: TestMT01..06, 09..14, 19..50 PASS)
```
- **Stage 1A+1B Adversarial Suite (`TestMT43..50`)**: `MT43` (1.22s), `MT44` (0.03s), `MT45` (0.17s), `MT46` (0.06s), `MT47` (0.00s), `MT48` (1.69s), `MT49` (0.57s), `MT50` (0.00s) — **8/8 PASS**.
- **Race Detector Disclosure**: Host environment (`go1.27.1 windows/amd64`) has `CGO_ENABLED=0`, no `gcc`/`clang`/MinGW in `PATH` or standard directories, and WSL is not installed (`go test -race` fails with `cgo: C compiler "gcc" not found`). Compensating static concurrency audit confirmed 0 new mutexes, wait-free atomics/CAS loops on all new shared fields, and buffered channels on all new goroutines; CI (`build-android.yml` on Linux) will additionally execute `-race`.

## 4. Stage 1C + 1D Handoff Notes (Additive Go -> Kotlin JSON Fields)
- `PoolSnapshot` (`mobilecore/engine/tunnel_pool.go`):
  - `RoutingProfile string` (`json:"routing_profile"`): Active profile (`"sticky"` or `"split"`).
  - `StickyAnchorID string` (`json:"sticky_anchor_id,omitempty"`): Current pinned worker ID when in sticky mode.
  - `UnderlayBlocked bool` (`json:"underlay_blocked"`): `true` after `>=3` consecutive underlay probe failures (cleared on 1 clean sample).
- `TunnelSnapshot` (`mobilecore/engine/tunnel_instance.go`):
  - `Badge string` (`json:"badge,omitempty"`): Canonical badge (`ACTIVE`, `BACKUP`, `STANDBY`, `SHARED`, `SLOW`, `STARTING`, `OFFLINE`) computed by `ResolveTunnelBadge`.
- All 4 fields are strictly additive (frozen Kotlin `NetShaperModels.kt` safely ignores unknown keys in Stage 1A+1B; Stage 1C/1D will wire them into Kotlin models and Compose UI).
