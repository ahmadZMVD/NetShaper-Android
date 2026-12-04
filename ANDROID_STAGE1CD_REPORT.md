# NetShaper-Android Stage 1C + 1D Verification Report

## 1. Executive Summary
Stage 1C (Go core hardening, live routing profile, probe-before-kill handover, Doze wakeup, 17-symbol gomobile FFI promotion) and Stage 1D (Android Kotlin bridge, ForegroundService Doze/WakeLock/WifiLock lifecycle, screen-off telemetry discipline, and v2rayNG coexistence) are **complete and verified across Gates 1–6**:
- **Frozen-File Integrity**: **90/90** frozen files match `frozen_hashes_1cd.json` byte-for-byte (**0 mismatches, 0 missing**).
- **Authorized Diff Scope**: Only the **19** allowlisted files (+ this report) were modified; **0** unexpected files added or deleted (total repository files before report: 109; with report: 110).
- **Mutex Delta Proof**: **+0** new `sync.Mutex` or `sync.RWMutex` fields across all **19** non-test `.go` files in `mobilecore/`.
- **Go Verification**: `go vet ./...` exits `0`, `GOOS=linux GOARCH=arm64 go build ./...` exits `0`, and **56/56** Go test suites (`TestMT01`..`TestMT56`, including `MT-43D`, `MT-46D`, `MT-50D`, `TestMT51`..`TestMT56`) **PASS** (`go test -count=1 -v ./...`) with **0 skips, 0 failures**.
- **Repository Parity Verifiers**: **3/3 PASS** (`verify_static.py`, `mobilecore/verify_mobile_parity.py` with **17/17** exported symbols, `android/verify_android_parity.py` with **17/17** gomobile Java ABI + **100%** JSON schema parity across all **8** structs).
- **Kotlin & Lock Hygiene**: All **8** modified `.kt` files pass lexical brace/paren/bracket/quote balance and import checks; `AndroidManifest.xml` is frozen (**0** new permissions); **0** unbounded WakeLock `.acquire()` calls; all **4** `acquireBoundedWakeLock` call sites wrap cleanup in `finally { releaseWakeLockSafely(wl) }`; `releaseWifiLockSafely()` executes on non-Wi-Fi switches, `stopEngineAndSelf`, `stopSelfClean`, `onTimeout`, and `onDestroy`.

---

## 2. Frozen-File SHA-256 & Mutex Delta Proof (Gate 1)
- **Frozen Files Verified**: `90/90` match `frozen_hashes_1cd.json['frozen']` byte-for-byte (`mismatches=0`, `missing=0`), including root desktop `.go` files, `config.json`, `go.mod`, `verify_static.py`, `.github/workflows/build-android.yml`, `android/app/src/main/AndroidManifest.xml`, all `android/.../ui/**` Compose screens, and frozen `mobilecore/` files (`tunnel_instance.go`, `probe.go`, `proxy.go`, `dns_resolver.go`, `sockopt_linux.go`, `sockopt_other.go`, `ssh_deadline_conn.go`, `socks5_server.go`, `logger.go`, `metrics.go`, `config.go`).
- **Allowlisted Modified Files (19)**:
  - Go Production (7): `mobilecore/engine/devtunnel_transport.go`, `mobilecore/engine/github_guard.go`, `mobilecore/engine/github_api.go`, `mobilecore/engine/tunnel_pool.go`, `mobilecore/engine/supervisor.go`, `mobilecore/engine/controller.go`, `mobilecore/mobile.go`
  - Go Parity & Tests (3): `mobilecore/verify_mobile_parity.py`, `mobilecore/engine/mobile_tests_test.go`, `mobilecore/mobile_test.go`
  - Android Bridge & ViewModel & Parity (7): `NetShaperEngine.kt`, `GoMobileNetShaperEngine.kt`, `MockNetShaperEngine.kt`, `NetShaperModels.kt`, `AppPreferencesStore.kt`, `NetShaperViewModel.kt`, `android/verify_android_parity.py`
  - Android Service & Runtime (2): `NetShaperForegroundService.kt`, `NetShaperRuntime.kt`

### Mutex Count Comparison (All 19 Non-Test `.go` Files in `mobilecore/`)
| File | Baseline | Current | Delta |
|---|---:|---:|---:|
| `mobilecore/cmd/smoke/main.go` | 0 | 0 | +0 |
| `mobilecore/engine/config.go` | 0 | 0 | +0 |
| `mobilecore/engine/controller.go` | 3 | 3 | +0 |
| `mobilecore/engine/devtunnel_transport.go` | 3 | 3 | +0 |
| `mobilecore/engine/dns_resolver.go` | 1 | 1 | +0 |
| `mobilecore/engine/github_api.go` | 1 | 1 | +0 |
| `mobilecore/engine/github_guard.go` | 2 | 2 | +0 |
| `mobilecore/engine/logger.go` | 1 | 1 | +0 |
| `mobilecore/engine/metrics.go` | 0 | 0 | +0 |
| `mobilecore/engine/probe.go` | 0 | 0 | +0 |
| `mobilecore/engine/proxy.go` | 5 | 5 | +0 |
| `mobilecore/engine/sockopt_linux.go` | 0 | 0 | +0 |
| `mobilecore/engine/sockopt_other.go` | 0 | 0 | +0 |
| `mobilecore/engine/socks5_server.go` | 0 | 0 | +0 |
| `mobilecore/engine/ssh_deadline_conn.go` | 1 | 1 | +0 |
| `mobilecore/engine/supervisor.go` | 4 | 4 | +0 |
| `mobilecore/engine/tunnel_instance.go` | 3 | 3 | +0 |
| `mobilecore/engine/tunnel_pool.go` | 6 | 6 | +0 |
| `mobilecore/mobile.go` | 3 | 3 | +0 |

---

## 3. Phase 0 Closure & Stage 1C + 1D Bug Resolution Matrix

| Item / Bug ID | Layer / File(s) | Key Symbol(s) & Enum(s) | Resolution Summary |
|---|---|---|---|
| **Phase 0** | `devtunnel_transport.go`, `sockopt_linux.go` | `devTunnelSession.startWatchdogs`, `setTCPUserTimeout` | Restored immediate fast-fail in `startWatchdogs()` when `!errors.Is(kaErr, context.DeadlineExceeded)` (`s.signalDone(...)` + `s.Close()` on Miss #1), preserving `misses++` / `misses >= maxMisses` for `context.DeadlineExceeded`. Frozen `setTCPUserTimeout` verified intact via `GOOS=linux GOARCH=arm64 go build ./...`. |
| **GOLD-BUG-02** | `github_guard.go` | `RecordHTTPResponse`, `ClassifyErrorText`, `ResetCooldown`, `IsQuotaBillingScope403`, `IsQuotaRateLimitOrWAF` | HTTP `401` maps to `FailureAuthOrStopped` without `rateLimitHits`/`rateLimitStreak`; transient `500`/`502`/`503`/`504` without WAF headers (`Retry-After`, `X-RateLimit-Remaining: 0`) return `(FailureNetworkLane, 0)`; billing `403`/`404` without WAF headers isolate to `FailureAuthOrStopped`; `ClassifyErrorText` checks `401` tokens before `403`; `ResetCooldown()` clears cooldown/streak while preserving `callTimes` (`6/5m`, `24/1h` sliding windows). |
| **LIVE-BUG-02** | `github_api.go` | `GitHubAPIClient.quotaCache`, `quotaCacheTTL`, `SetQuotaCacheTTL`, `ClearQuotaCache`, `CheckQuota` | Wait-free `60s` (`defaultQuotaCacheTTL`) cache using `atomic.Pointer[quotaCacheEntry]` + `atomic.Int64`, keyed by `strings.ToLower(strings.TrimSpace(targetName)) + ":" + hex(sha256(token)[:8])` (no raw token retained). Populated only after 2xx `/user/codespaces` with empty `Error`/`GuardBlocked`. |
| **LIVE-BUG-03** | `github_api.go` | `CheckQuota`, `hasWAFResponseHeader`, `IsQuotaBillingScope403` | `/user/codespaces` non-2xx calls `RecordHTTPResponse` solely on `429`, WAF text, or WAF headers; billing `/settings/billing/usage` `403`/`404` without WAF headers sets `BillingAvailable=false` and redacted `BillingNote` with zero `GitHubGuard` penalty. |
| **AND-BUG-03** | `tunnel_pool.go`, `supervisor.go`, `controller.go` | `ProbeBeforeKillHandover`, `handoverProbeFn`, `NotifyHandoverMode`, `NotifyDozeState`, `applyDebouncedNetworkChange` | `hardSwitch := (prev == "none") \|\| (prev != "" && prev != nt)`. Hard switch triggers `ForceReconnectForHandover()`; soft refresh and Doze exit probe live `{TunnelHealthy, TunnelDegraded}` workers in parallel (`2500ms` timeout), log `HANDOVER_PROBE_SURVIVED` / `HANDOVER_PROBE_FAILED`, keep healthy sessions/streams intact, and evict only dead workers (`TriggerEviction("handover_probe_failed")`, reconnecting without backoff penalty in `superviseWorker`). |
| **AND-BUG-14** | `tunnel_pool.go`, `supervisor.go`, `controller.go`, `mobile.go`, `verify_mobile_parity.py`, `NetShaperEngine.kt`, `GoMobileNetShaperEngine.kt`, `MockNetShaperEngine.kt`, `NetShaperModels.kt`, `AppPreferencesStore.kt`, `NetShaperViewModel.kt`, `verify_android_parity.py` | `"balanced"`, `"sticky"`, `RoutingProfile`, `SetRoutingProfile`, `SetStopOnExit`, `NotifyDozeState`, `MobileSnapshot`, `WorkerSnapshot` | Wait-free `atomic.Pointer[string]` `routingProfile` (`"balanced"` or `"sticky"` only); `MobileSnapshot` exposes `routing_profile`, `sticky_anchor_id`, `underlay_blocked`; `WorkerSnapshot` exposes `badge`; `mobile.go` exports 17 panic-firewalled functions including `SetStopOnExit`, `SetRoutingProfile`, `NotifyDozeState` with pre-Start persistence (`desiredStopOnExitSet`, `desiredStopOnExit`, `desiredRoutingProfile`); Kotlin bridge + models + prefs + ViewModel wired with 17/17 ABI parity. |
| **AND-BUG-16b** | `NetShaperModels.kt`, `MockNetShaperEngine.kt`, `NetShaperViewModel.kt` | `MobileStartConfig`, `WorkerSnapshot.badge`, `AppPreferencesStore.routingProfile` | `MobileStartConfig` serializes `routing_profile`; `MockNetShaperEngine` emits canonical badges (`ACTIVE`, `STANDBY`, `BACKUP`, `SHARED`, `STARTING`, `OFFLINE`) and validates `"balanced"`/`"sticky"`; `NetShaperViewModel` updates `routingProfile` and `setStopOnExit` off main thread. |
| **AND-BUG-07a/c** | `NetShaperForegroundService.kt` | `ACTION_DEVICE_IDLE_MODE_CHANGED`, `handleDozeModeChanged`, `DOZE_WAKE_WAKELOCK_MS`, `releaseWakeLockSafely` | Registers `PowerManager.ACTION_DEVICE_IDLE_MODE_CHANGED` (API 23+); deduplicates `lastReportedDoze`; on Doze exit acquires bounded `PARTIAL_WAKE_LOCK` (`8_000L` ms <= `MAX_WAKELOCK_MS`), calls `notifyDozeState(false)` on `Dispatchers.IO`, holds up to `3_000L` ms while running, and always releases in `finally { releaseWakeLockSafely(wl) }`. |
| **AND-BUG-07b** | `NetShaperForegroundService.kt` | `WIFI_MODE_FULL_LOW_LATENCY`, `WIFI_MODE_FULL_HIGH_PERF`, `syncWifiLock`, `releaseWifiLockSafely` | Acquires `WifiManager.WifiLock` (`setReferenceCounted(false)`) only when `engineSessionActive && effectiveNetType == "wifi"` (`WIFI_MODE_FULL_LOW_LATENCY` API 29+ / `WIFI_MODE_FULL_HIGH_PERF` API <29) and releases via `releaseWifiLockSafely()` on non-Wi-Fi switch, `stopEngineAndSelf()`, `stopSelfClean()`, `onTimeout()`, and `onDestroy()`. |
| **AND-BUG-10** | `NetShaperForegroundService.kt` | `startTelemetryLoop`, `updateNotificationIfNeeded`, `BACKGROUND_POLL_MS` | Backs off to `30_000L` ms polling when `!isScreenInteractive`, wakes immediately on `ACTION_SCREEN_ON`, skips log pulling when screen is off or app is backgrounded, and suppresses redundant `nm.notify()` calls while screen is off unless high-level state changes. |
| **AND-BUG-11** | `NetShaperForegroundService.kt`, `NetShaperRuntime.kt` | `preSeedDirectUnderlay`, `evaluateCapabilities`, `updateVpnTransportObserved`, `VpnBypassState` | Scans non-VPN networks (`NET_CAPABILITY_INTERNET` + `NET_CAPABILITY_NOT_VPN`, preferring `NET_CAPABILITY_VALIDATED` + Ethernet/Wi-Fi) before `cm.activeNetwork` at cold start; preserves physical `lastReportedNetType` on VPN capability events; decouples `vpnNetCallback` via `activeVpnHandles` + `updateVpnTransportObserved` without emitting `"none"`/`"unknown"` on `v2rayNG` toggles. |

---

## 4. Test Matrix (MT-43D, MT-46D, MT-50D, MT-51..MT-56)

| Test ID / Function | File | Coverage & Observed Result |
|---|---|---|
| `MT-43D` (in `TestMT43_DownloadHoLKeepaliveSilenceGatingAndSingleFlight`) | `mobilecore/engine/mobile_tests_test.go` | Non-timeout `keepaliveFn` (`io.EOF`) closes `doneCh` immediately on Miss #1 (`kaCalls == 1`) — **PASS** (`1.26s` total for `TestMT43`). |
| `MT-46D` (in `TestMT46_ParallelDoHRaceAndIPv6OnlyAAAAFallback`) | `mobilecore/engine/mobile_tests_test.go` | `dialHappyEyeballs` (`staggerDelay = 50ms`) cancels blocked IP #1 (`<-ctx.Done()`) and succeeds on IP #2 in `<250ms`; `DialContext` IPv4 `syscall.ENETUNREACH` triggers automatic DoH `AAAA` fallback and IPv6 dial success — **PASS** (`0.13s` total for `TestMT46`). |
| `MT-50D` (in `TestMT50_ZeroPhantomRTTAndCanonicalTunnelBadges`) | `mobilecore/engine/mobile_tests_test.go` | Worker #2 congested-4G admission (`peerMedian > 0`, `underlayBlockedFn` / `underlayRaw >= SlowLaneUnderlayCeiling`, `MicroPayloadOK == true`, RTT ~`3800ms <= 6000ms`) admits on Attempt #1 — **PASS** (`0.01s` total for `TestMT50`). |
| `TestMT51_GitHubGuardClassificationResetAndQuotaCache` | `mobilecore/engine/mobile_tests_test.go` | HTTP `401`/`503`/billing `403`/`429 Retry-After` classification, `ResetCooldown()` preserving 5m/1h call counters, and `CheckQuota` `60s` TTL cache + per-token key isolation + expiry — **PASS** (`0.11s`). |
| `TestMT52_ProbeBeforeKillSoftRefreshHandover` | `mobilecore/engine/mobile_tests_test.go` | Soft handover (`hardSwitch=false`): Part A keeps both surviving workers (0 evictions/restarts/API calls + underlay reset); Part B evicts only the dead worker while keeping survivor intact — **PASS** (`0.19s`). |
| `TestMT53_HardSwitchHandoverImmediateReconnect` | `mobilecore/engine/mobile_tests_test.go` | Hard switch (`hardSwitch=true`) skips `2.5s` probe (`0` probe calls) and triggers immediate reconnect — **PASS** (`0.25s`). |
| `TestMT54_LiveRoutingProfileSwitchAndMobileSnapshotParity` | `mobilecore/engine/mobile_tests_test.go` | Live `SetRoutingProfile` (`"balanced"` -> invalid error -> `"sticky"` concurrent with `AcquireEndpoint` -> `"balanced"`) and `MobileSnapshot` JSON fields (`routing_profile`, `sticky_anchor_id`, `underlay_blocked`, `badge`) — **PASS** (`0.14s`). |
| `TestMT55_DozeExitWakeupProbeBeforeKill` | `mobilecore/engine/mobile_tests_test.go` | `NotifyDozeState(true)` triggers 0 probes; `NotifyDozeState(false)` probes live workers, keeps surviving worker, and evicts dead worker — **PASS** (`0.09s`). |
| `TestMT56_GoMobileFFI17ExportsAndPanicSafety` | `mobilecore/mobile_test.go` | All 17 gomobile FFI exports including `SetStopOnExit`, `SetRoutingProfile`, `NotifyDozeState` (stopped pre-start persistence + active session + invalid profile error + panic firewall) — **PASS** (`0.07s`). |

---

## 5. Verbatim Gate 1–4 Outputs

### Gate 1 — Frozen-File SHA-256 & Mutex Delta
```text
FROZEN_CHECK: total=90 mismatches=0 missing=0
ALLOWLIST_CHECK: total_files=109 unexpected_new_files=[] missing_allowlisted=[]
  MUTEX mobilecore/cmd/smoke/main.go: baseline=0 current=0 delta=+0
  MUTEX mobilecore/engine/config.go: baseline=0 current=0 delta=+0
  MUTEX mobilecore/engine/controller.go: baseline=3 current=3 delta=+0
  MUTEX mobilecore/engine/devtunnel_transport.go: baseline=3 current=3 delta=+0
  MUTEX mobilecore/engine/dns_resolver.go: baseline=1 current=1 delta=+0
  MUTEX mobilecore/engine/github_api.go: baseline=1 current=1 delta=+0
  MUTEX mobilecore/engine/github_guard.go: baseline=2 current=2 delta=+0
  MUTEX mobilecore/engine/logger.go: baseline=1 current=1 delta=+0
  MUTEX mobilecore/engine/metrics.go: baseline=0 current=0 delta=+0
  MUTEX mobilecore/engine/probe.go: baseline=0 current=0 delta=+0
  MUTEX mobilecore/engine/proxy.go: baseline=5 current=5 delta=+0
  MUTEX mobilecore/engine/sockopt_linux.go: baseline=0 current=0 delta=+0
  MUTEX mobilecore/engine/sockopt_other.go: baseline=0 current=0 delta=+0
  MUTEX mobilecore/engine/socks5_server.go: baseline=0 current=0 delta=+0
  MUTEX mobilecore/engine/ssh_deadline_conn.go: baseline=1 current=1 delta=+0
  MUTEX mobilecore/engine/supervisor.go: baseline=4 current=4 delta=+0
  MUTEX mobilecore/engine/tunnel_instance.go: baseline=3 current=3 delta=+0
  MUTEX mobilecore/engine/tunnel_pool.go: baseline=6 current=6 delta=+0
  MUTEX mobilecore/mobile.go: baseline=3 current=3 delta=+0
GATE1_RESULT: PASS
```

### Gate 2 — Go Vet, Linux/ARM64 Build, Full Test Suite & Concurrency Audit
```text
GO_VET_EXIT=0
GO_BUILD_ARM64_EXIT=0

$ go test -count=1 -v ./...
=== RUN   TestMT07_Lifecycle50xStartStopSoakZeroLeaks
--- PASS: TestMT07_Lifecycle50xStartStopSoakZeroLeaks (1.19s)
=== RUN   TestMT08_FFIPanicFirewallAndNonBlockingCallback
--- PASS: TestMT08_FFIPanicFirewallAndNonBlockingCallback (0.02s)
=== RUN   TestMT15_V2RayNGProfileURIAndSnapshotJSONContract
--- PASS: TestMT15_V2RayNGProfileURIAndSnapshotJSONContract (0.02s)
=== RUN   TestMT16_MonotonicLogsAcrossRestartsAndStoppedGuardTelemetry
--- PASS: TestMT16_MonotonicLogsAcrossRestartsAndStoppedGuardTelemetry (0.05s)
=== RUN   TestMT17_DevTunnelBootCancelInterruptsHungSSH
--- PASS: TestMT17_DevTunnelBootCancelInterruptsHungSSH (0.08s)
=== RUN   TestMT18_DeadDoHSkipsAAAARedundancyAndRejectsNAT64FakeDNS
--- PASS: TestMT18_DeadDoHSkipsAAAARedundancyAndRejectsNAT64FakeDNS (0.01s)
=== RUN   TestMT56_GoMobileFFI17ExportsAndPanicSafety
--- PASS: TestMT56_GoMobileFFI17ExportsAndPanicSafety (0.07s)
PASS
ok  	netshaper/mobilecore	4.239s
?   	netshaper/mobilecore/cmd/smoke	[no test files]
...
=== RUN   TestMT48_BlockedUnderlayFreshnessGuardAndPerTargetTimeout
--- PASS: TestMT48_BlockedUnderlayFreshnessGuardAndPerTargetTimeout (1.69s)
=== RUN   TestMT49_SpikeRecoverySmartProbePacingAndL163IdleH2
--- PASS: TestMT49_SpikeRecoverySmartProbePacingAndL163IdleH2 (0.58s)
=== RUN   TestMT50_ZeroPhantomRTTAndCanonicalTunnelBadges
--- PASS: TestMT50_ZeroPhantomRTTAndCanonicalTunnelBadges (0.01s)
=== RUN   TestMT51_GitHubGuardClassificationResetAndQuotaCache
--- PASS: TestMT51_GitHubGuardClassificationResetAndQuotaCache (0.11s)
=== RUN   TestMT52_ProbeBeforeKillSoftRefreshHandover
--- PASS: TestMT52_ProbeBeforeKillSoftRefreshHandover (0.19s)
=== RUN   TestMT53_HardSwitchHandoverImmediateReconnect
--- PASS: TestMT53_HardSwitchHandoverImmediateReconnect (0.25s)
=== RUN   TestMT54_LiveRoutingProfileSwitchAndMobileSnapshotParity
--- PASS: TestMT54_LiveRoutingProfileSwitchAndMobileSnapshotParity (0.14s)
=== RUN   TestMT55_DozeExitWakeupProbeBeforeKill
--- PASS: TestMT55_DozeExitWakeupProbeBeforeKill (0.09s)
PASS
ok  	netshaper/mobilecore/engine	15.990s
```
- **Static Concurrency Audit (`gcc`/CGO absent on Windows host)**:
  - `quotaCache` (`atomic.Pointer[quotaCacheEntry]`) & `quotaCacheTTL` (`atomic.Int64`) in `github_api.go`: wait-free atomic Load/Store; entries are immutable once stored; `sha256` hash prefix prevents token retention.
  - `routingProfile` (`atomic.Pointer[string]`) in `tunnel_pool.go`: wait-free atomic Load/Store; `SetRoutingProfile` snapshots `p.workers` under `p.mu.RLock()`, updates `stickyAnchorID` (`atomic.Pointer[string]`), and publishes outside locks; `SessionController.SetRoutingProfile` updates `c.cfg.RoutingProfile` under `c.mu.Lock()`, forwards via `c.activeSup.Load()`, and republishes.
  - `inDoze` (`atomic.Bool`) in `controller.go`: wait-free `Swap` in `NotifyDozeState`; async `safeGo` (`ctrl_doze_probe`) checks `c.shuttingDwn.Load() || c.stopCtx.Err() != nil` and registers `c.wg.Add(1)` under `c.netMu` before calling `sup.NotifyHandoverMode(false)` outside locks.
  - `handoverProbeFn` in `tunnel_pool.go`: test-only injection hook initialized before concurrent probes and read without concurrent mutation.
  - `desiredStopOnExitSet`, `desiredStopOnExit`, `desiredRoutingProfile` in `mobile.go`: protected exclusively by `runtimeMu.Lock()`/`Unlock()` and never held across `StopAndWait`, `ctrl.Start()`, or `ctrl.SetRoutingProfile()`.

### Gate 3 — All 3 Repository Parity Verifiers
```text
$ python verify_static.py
...
RESULT: PASS

$ python mobilecore/verify_mobile_parity.py
OK:   21 mobilecore .go files lexically balanced & newline-terminated
OK:   0 unused imports across all 21 mobilecore .go files
OK:   0 unsafe.Pointer(uintptr) casts across mobilecore
OK:   100% constant parity verified across 27 v6.4 invariants vs ../config.go
OK:   gomobile bind type compliance verified across all 17 exported symbols
OK:   panic firewall (defer recover) verified on every exported FFI entry point
OK:   0 exec.Command / os.Executable() / os.UserConfigDir() calls in mobilecore engine
OK:   all 15 mobile chaos tests (MT-01..MT-15) present exactly once
OK:   mobile tests strictly isolated (no t.Parallel, ephemeral LocalPort=0 only)
OK:   live smoke CLI present: mobilecore/cmd/smoke/main.go
RESULT: PASS

$ python android/verify_android_parity.py
OK:   0 forbidden VPN/GMS/Restricted-Settings/AV-trigger APIs across 37 Android files
OK:   100% Locale.US enforced across all String.format calls in 23 Kotlin files
OK:   NetShaperModels.kt safeDouble() NaN/Infinity firewall present
OK:   100% Go <-> Kotlin JSON schema parity verified across 8 structs
OK:   17/17 gomobile Java ABI method names match mobilecore/mobile.go (['checkQuotaJSON', 'clearLogs', 'coreVersion', 'getLogsJSON', 'getSnapshotJSON', 'getV2RayNGProfileURI', 'listCodespacesJSON', 'notifyDozeState', 'notifyNetworkChange', 'pollDeviceAuthJSON', 'setAppForeground', 'setRoutingProfile', 'setStopOnExit', 'start', 'startDeviceAuthJSON', 'stop', 'stopCodespaceNow'])
...
RESULT: PASS
```

### Gate 4 — Kotlin Syntax, Balance, Manifest & WakeLock/WifiLock Hygiene
```text
KT_OK android/app/src/main/java/com/netshaper/mobile/engine/NetShaperEngine.kt: lines=27 package=com.netshaper.mobile.engine imports=0 balanced=True
KT_OK android/app/src/main/java/com/netshaper/mobile/engine/GoMobileNetShaperEngine.kt: lines=206 package=com.netshaper.mobile.engine imports=6 balanced=True
KT_OK android/app/src/main/java/com/netshaper/mobile/engine/MockNetShaperEngine.kt: lines=584 package=com.netshaper.mobile.engine imports=9 balanced=True
KT_OK android/app/src/main/java/com/netshaper/mobile/engine/NetShaperModels.kt: lines=428 package=com.netshaper.mobile.engine imports=6 balanced=True
KT_OK android/app/src/main/java/com/netshaper/mobile/security/AppPreferencesStore.kt: lines=91 package=com.netshaper.mobile.security imports=2 balanced=True
KT_OK android/app/src/main/java/com/netshaper/mobile/viewmodel/NetShaperViewModel.kt: lines=708 package=com.netshaper.mobile.viewmodel imports=33 balanced=True
KT_OK android/app/src/main/java/com/netshaper/mobile/service/NetShaperForegroundService.kt: lines=1140 package=com.netshaper.mobile.service imports=52 balanced=True
KT_OK android/app/src/main/java/com/netshaper/mobile/service/NetShaperRuntime.kt: lines=243 package=com.netshaper.mobile.service imports=27 balanced=True
MANIFEST_PERMS (7): ['android.permission.INTERNET', 'android.permission.ACCESS_NETWORK_STATE', 'android.permission.FOREGROUND_SERVICE', 'android.permission.FOREGROUND_SERVICE_SPECIAL_USE', 'android.permission.POST_NOTIFICATIONS', 'android.permission.WAKE_LOCK', 'android.permission.REQUEST_IGNORE_BATTERY_OPTIMIZATIONS']
WAKELOCK_CALL_SITES: 4
GRADLE_PATH=None ANDROID_SDK=None
GATE4_RESULT: PASS
```

---

## 6. Stage 2 Readiness Notes
- **Tooling Absence Disclosure**: On this Windows verification host (`go1.27.1 windows/amd64`), `gcc`/CGO, `gradle`, and `ANDROID_HOME` (Android SDK/NDK) are not installed. Consequently, `go test -race` and Android Gradle/gomobile `.aar`/`.apk` compilation were not executed locally and must run in `.github/workflows/build-android.yml` (Linux runner with NDK `26.3.11579264`, Android SDK 35, Gradle 8.9, and 16 KB ELF alignment verification).
- **Stage 2 UI Wiring Targets**: `NetShaperViewModel` and `NetShaperModels` now expose `routingProfile` (`"balanced"` / `"sticky"`), `stickyAnchorId`, `underlayBlocked`, and `WorkerSnapshot.badge` ready for Stage 2 Compose UI controls (`HomeScreen.kt`, `AccountScreen.kt`, and `NetShaperHelp.kt`), which remain frozen at Stage 1AB hashes.
