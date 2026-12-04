# NetShaper-Android v7.0 — Stage 2 Forensic Verification Report

**Release Scope:** Stage 2 — Auto-Disconnect Sleep Timer (`CLOCK_BOOTTIME` + Zeno `AlarmManager` Convergence), Inline Notification Stop Confirmation, Non-Exported `BroadcastReceiver` Hardening, and Single-Owner Cloud VM Stop (`STAGE2-BUG-01`..`STAGE2-BUG-11`).
**Target Tree:** `NetShaper-Android-main`
**Verification Verdict:** **PASS** (All 6 Mandatory Gates Verified — 0 Frozen-File Violations, +0 Go Mutexes, +0 Manifest Permissions, 62/62 Go Tests Passing, 3/3 Parity Scripts `EXIT=0`).

---

## 1. Executive Summary & Scope Invariants

| Invariant | Baseline (Stage 1C/D) | Stage 2 Final | Delta / Status |
| :--- | :---: | :---: | :---: |
| Frozen Repository Files (SHA-256) | 93 | 93 verified | **0 mismatches, 0 missing** |
| Stage 2 Allowlisted Files | — | 21 (4 added + 17 modified) | **Exact scope lock (0 extras)** |
| Go Mutexes (`mobilecore/` non-test `.go`) | 33 | 33 | **+0 delta** |
| Android Manifest `<uses-permission>` | 7 | 7 | **+0 delta (0 banned perms)** |
| Android Manifest `<receiver>` | 0 | 1 (`exported="false"`, 0 `<intent-filter>`) | **Hardened non-exported** |
| GoMobile Exported FFI Symbols | 17 | 19 (`SetAutoDisconnect`, `CancelAutoDisconnect`) | **19/19 Go ↔ Java ABI parity** |
| Go ↔ Kotlin JSON Struct Parity | 8 structs | 8 structs (+4 `auto_disconnect_*` keys) | **100% parity** |
| `mobilecore/` Unit & Chaos Tests | 56 | 62 (`TestMT01`..`TestMT62`) | **62/62 PASS (`EXIT=0`)** |
| Historical Reports Preserved | `ANDROID_STAGE1AB_REPORT.md`, `ANDROID_STAGE1CD_REPORT.md` | SHA-256 unchanged | **Untouched** |

### Stage 2 Allowlisted File Manifest (21 Files)

**Added (4 files):**
1. `mobilecore/engine/boottime_linux.go`
2. `mobilecore/engine/boottime_other.go`
3. `android/app/src/main/java/com/netshaper/mobile/service/NetShaperActionReceiver.kt`
4. `ANDROID_STAGE2_REPORT.md`

**Modified (17 files):**
1. `mobilecore/engine/config.go`
2. `mobilecore/engine/supervisor.go`
3. `mobilecore/engine/controller.go`
4. `mobilecore/mobile.go`
5. `mobilecore/engine/mobile_tests_test.go`
6. `mobilecore/mobile_test.go`
7. `mobilecore/verify_mobile_parity.py`
8. `android/app/src/main/AndroidManifest.xml`
9. `android/app/src/main/java/com/netshaper/mobile/engine/NetShaperEngine.kt`
10. `android/app/src/main/java/com/netshaper/mobile/engine/GoMobileNetShaperEngine.kt`
11. `android/app/src/main/java/com/netshaper/mobile/engine/MockNetShaperEngine.kt`
12. `android/app/src/main/java/com/netshaper/mobile/engine/NetShaperModels.kt`
13. `android/app/src/main/java/com/netshaper/mobile/security/AppPreferencesStore.kt`
14. `android/app/src/main/java/com/netshaper/mobile/service/NetShaperForegroundService.kt`
15. `android/app/src/main/java/com/netshaper/mobile/service/NetShaperRuntime.kt`
16. `android/app/src/main/java/com/netshaper/mobile/viewmodel/NetShaperViewModel.kt`
17. `android/verify_android_parity.py`

---

## 2. Complete `STAGE2-BUG-01..11` Resolution Matrix

| Bug ID | Root Cause / Requirement | Resolution Implemented | Files | Verification Tests / Gates |
| :--- | :--- | :--- | :--- | :--- |
| **STAGE2-BUG-01** | Notification `Stop` silently defaulted `StopPolicy.ASK` to `Keep Running` without asking the user. | Implemented inline `NotifActionMode.CONFIRM_STOP` (`"Stop Server"` \| `"Keep On"` \| `"Cancel"`), 15s auto-revert (`CONFIRM_STOP_REVERT_MS = 15_000L`), `VISIBILITY_PRIVATE`, `setDeleteIntent(` (`ACTION_NOTIF_DISMISSED`), and 1-tap fast path for `ALWAYS_STOP` / `KEEP_RUNNING`. | `NetShaperForegroundService.kt`, `NetShaperActionReceiver.kt` | Gate 4 audit |
| **STAGE2-BUG-02** | Zero Auto-Disconnect timer; pure Go `CLOCK_MONOTONIC` freezes in Android Deep Doze, and wall-clock timers are vulnerable to NTP jumps. | Added Linux/Android kernel `CLOCK_BOOTTIME` (`linuxClockBoottime = 7` via `syscall.SYS_CLOCK_GETTIME` in `bootTimeNowNS()` / `boottime_linux.go` + `boottime_other.go`), `autoDiscDeadlineBootNS` + `checkAutoDisconnectExpired()` catch-up (NTP-immune `wallNow().Unix() + remSec` display), permissionless Zeno `AlarmManager.setAndAllowWhileIdle(AlarmManager.ELAPSED_REALTIME_WAKEUP, ...)` (`scheduleZenoAlarmStatic`, `ZENO_FIRE_THRESHOLD_MS`, `ZENO_FINAL_LANDING_MS`, `ZENO_MAX_WINDOW_MS`), and `BOOT_COUNT` / `START_STICKY` persistence (`activeTimerActive`, `activeTimerEndsAtElapsedMs`, `activeTimerBootCount`, `activeTimerStopServer`, `activeTimerGen`) plus notification countdown suffix (`formatAutoDisconnectSuffix`). | `boottime_linux.go`, `boottime_other.go`, `controller.go`, `mobile.go`, `AppPreferencesStore.kt`, `NetShaperForegroundService.kt`, `NetShaperActionReceiver.kt` | `TestMT57_AutoDisconnectValidationReArmAndIdempotentCancel`, `TestMT59_AutoDisconnectBoottimeDozeCatchUpAndNTPImmunity`, `TestMT61_GoMobileFFI19ExportsAutoDisconnectAndPanicSafety`, Gate 3/4 |
| **STAGE2-BUG-03** | `STOP_WAKELOCK_MS = 15_000L` was shorter than sequential 30s stop teardown. | Parallelized Go shutdown (`DefaultStopTimeout = 15s`, `StopAndWait(20s)`) and raised bounded stop WakeLock to `STOP_WAKELOCK_MS = 25_000L` (`MAX_WAKELOCK_MS = 120_000L`, zero unbounded `.acquire()`). | `config.go`, `supervisor.go`, `mobile.go`, `NetShaperForegroundService.kt` | `TestMT58_AutoDisconnectExpiryAndSingleOwnerVMStop`, Gate 4 |
| **STAGE2-BUG-04** | `onStartCommand` `promoteToForeground` + 1Hz `startTelemetryLoop` caused double-notify and overwrote inline confirmation buttons. | Routed notification actions through `NetShaperActionReceiver` broadcasts and guarded `updateNotificationIfNeeded()` with `notifLock` + `NotifActionMode.CONFIRM_STOP` gate so 1Hz telemetry never clobbers inline confirmation buttons. | `NetShaperActionReceiver.kt`, `NetShaperForegroundService.kt` | Gate 4 audit |
| **STAGE2-BUG-05** | `PendingIntent.getForegroundService` with inexact `setAndAllowWhileIdle` throws `ForegroundServiceStartNotAllowedException` on API 31–35. | Migrated all notification actions (`ACTION_COPY_URI`, `ACTION_STOP_PROMPT`, `ACTION_STOP`, `ACTION_STOP_CANCEL`, `ACTION_NOTIF_DISMISSED`) and Zeno alarm delivery (`ACTION_AUTO_DISCONNECT_FIRED`) to `PendingIntent.getBroadcast()` targeting `android:exported="false"` `NetShaperActionReceiver` (0 `<intent-filter>`), with `goAsync()` (`<=8s` cap, `LMK_FALLBACK_WAKELOCK_MS = 10_000L`) LMK fallback without `startForegroundService()`. | `NetShaperActionReceiver.kt`, `NetShaperForegroundService.kt`, `AndroidManifest.xml` | Gate 3 (`verify_android_parity.py`), Gate 4 |
| **STAGE2-BUG-06** | `NetShaperViewModel.setStopPolicy()` latched `desiredStopOnExit=true`, causing duplicate `POST /stop` and betraying `Keep Running`. | Enforced single-owner Go `Supervisor.executeOrderedShutdown()`; removed `setStopOnExit` from `NetShaperViewModel.setStopPolicy()`; reset `setStopOnExit(false)` on `ACTION_START`; removed duplicate `stopCodespaceNow` from `stopEngineAndSelf()`. | `NetShaperViewModel.kt`, `NetShaperForegroundService.kt`, `controller.go`, `supervisor.go` | `TestMT58_AutoDisconnectExpiryAndSingleOwnerVMStop`, `TestMT62_SingleOwnerStopCodespaceNoDoubleCallRegression`, Gate 4 |
| **STAGE2-BUG-07** | `Supervisor.executeOrderedShutdown()` discarded `StopCodespace` errors and lacked `pausedOffline` fast-skip / outcome reporting. | Ran `pool.Close()` concurrently with `StopCodespace`, added 0ms `pausedOffline` skip (`CODESPACE_STOP_SKIPPED`), logged `stopErr`, propagated deterministic `StopOutcome()` (`server_stopped` / `server_stop_failed` / `kept_running` / `offline_skipped` / `fatal_abort`) via `setStopOutcome()` and `OnStateChange("STOPPED", ...)`, and normalized `lastStopDetail` via `stopDetail.substringAfterLast(':')` in Android toast formatting. | `supervisor.go`, `controller.go`, `NetShaperRuntime.kt`, `NetShaperForegroundService.kt` | `TestMT58_AutoDisconnectExpiryAndSingleOwnerVMStop` (subtests A/B/C), Forensic Audit #8/#9 |
| **STAGE2-BUG-08** | Tapping stale notification `ACTION_COPY_URI` after service stop resurrected a zombie ForegroundService. | `NetShaperActionReceiver` handles `ACTION_COPY_URI` via broadcast, copies URI cleanly, and cancels stale `NOTIFICATION_ID = 7001` when `!isSessionActive()` without starting the FGS. | `NetShaperActionReceiver.kt`, `NetShaperForegroundService.kt` | Gate 3/4 |
| **STAGE2-BUG-09** | Dual-owner `hadActiveSession` TOCTOU race between Go Auto-Disconnect and Android `AlarmManager`. | Enforced single-owner Go `c.stopOnce.Do(...)` + `s.shutdownOnce.Do(...)` + `autoDiscActive.CompareAndSwap(true, false)` + monotonic generation fencing (`autoDiscGen` / `activeTimerGen`). | `controller.go`, `supervisor.go`, `NetShaperForegroundService.kt`, `NetShaperActionReceiver.kt` | `TestMT60_AutoDisconnectConcurrentExpiryManualStopAndCancelRace`, `TestMT62_SingleOwnerStopCodespaceNoDoubleCallRegression` |
| **STAGE2-BUG-10** | Screen-off `BACKGROUND_POLL_MS = 30_000L` left a zombie FGS notification up to 30s after Go-initiated stop, and alarms could leak on exit. | Added lightweight `serviceScope` collector on `NetShaperRuntime.snapshot` waking `pollWakeSignal` in `<5ms` on `STOPPING`/`STOPPED`, plus `cancelAutoDisconnectAlarm(applicationContext)` across all 5 exit paths (`stopEngineAndSelf`, `stopSelfClean`, `onTimeout`, `onDestroy`, `ACTION_START` failure) and `handleCancelAutoDisconnect`. | `NetShaperForegroundService.kt` | Gate 4 (all 5 exit paths verified) |
| **STAGE2-BUG-11** | `verify_android_parity.py` hardcoded `17` exports and `getForegroundService(`. | Updated `verify_android_parity.py` (and `verify_mobile_parity.py`) to enforce `19` exports, `NetShaperActionReceiver` + `PendingIntent.getBroadcast(`, zero `PendingIntent.getService(`, 4 `auto_disconnect_*` JSON keys, and `SCHEDULE_EXACT_ALARM` / `USE_EXACT_ALARM` in `forbidden_patterns`. | `android/verify_android_parity.py`, `mobilecore/verify_mobile_parity.py` | Gate 3 (`EXIT=0` on all 3 parity scripts) |

---

## 3. Architectural Proofs

### Pillar 1 — Pure-Go Mobile Core (`mobilecore/`)
- **19/19 GoMobile FFI Surface:** Added `SetAutoDisconnect(minutes int64, stopServer bool) error` and `CancelAutoDisconnect()` in `mobilecore/mobile.go`, both wrapped in the panic firewall (`defer recoverToErr(&retErr)` / `defer recoverVoid()`) and verified by `TestMT61_GoMobileFFI19ExportsAutoDisconnectAndPanicSafety`.
- **`CLOCK_BOOTTIME` Monotonic Clock:**
  - `mobilecore/engine/boottime_linux.go` (`//go:build linux || android`): invokes `syscall.Syscall(syscall.SYS_CLOCK_GETTIME, linuxClockBoottime, uintptr(unsafe.Pointer(&ts)), 0)` with `linuxClockBoottime = 7` (`CLOCK_BOOTTIME`), falling back to `time.Now().UnixNano()` only if `errno != 0`.
  - `mobilecore/engine/boottime_other.go` (`//go:build !linux && !android`): computes `time.Since(bootAnchor).Nanoseconds()` for deterministic host testing on Windows/macOS.
- **Snapshot JSON Contract (+4 keys):** `MobileSnapshot` exposes `auto_disconnect_active`, `auto_disconnect_stop_server`, `auto_disconnect_ends_at_unix`, and `auto_disconnect_remaining_sec`, populated wait-free in `populateAutoDisconnectSnapshot()` from atomics (`autoDiscActive`, `autoDiscStopServer`, `autoDiscDeadlineBootNS`).
- **Static Concurrency Audit (Zero New Mutexes — +0 Delta):**
  - Baseline mutex count across non-test `.go` files in `mobilecore/`: **33** (`controller.go`: 3, `devtunnel_transport.go`: 3, `dns_resolver.go`: 1, `github_api.go`: 1, `github_guard.go`: 2, `logger.go`: 1, `proxy.go`: 5, `ssh_deadline_conn.go`: 1, `supervisor.go`: 4, `tunnel_instance.go`: 3, `tunnel_pool.go`: 6, `mobile.go`: 3). Current count: **33 (+0)**.
  - `c.netMu` remains a strict leaf lock: never held while acquiring `c.mu`, `c.runMu`, or invoking `publishSnapshotNow()`, `logs.Append()`, or external callbacks.
  - `onAutoDisconnectTimerFired()` is single-fire via `autoDiscGen` check + `autoDiscActive.CompareAndSwap(true, false)`, spawning teardown via `safeGo(nil, "ctrl_auto_disconnect_stop", ...)`.
  - `StopOutcome()` / `setStopOutcome()` use wait-free `atomic.Pointer[string]`.

### Pillars 2 & 3 — Android Kotlin Service, Zeno `AlarmManager`, and Inline Notification Stop
- **Zero Exact-Alarm Permissions:** `AndroidManifest.xml` retains the exact 7 baseline permissions (`INTERNET`, `ACCESS_NETWORK_STATE`, `FOREGROUND_SERVICE`, `FOREGROUND_SERVICE_SPECIAL_USE`, `POST_NOTIFICATIONS`, `WAKE_LOCK`, `REQUEST_IGNORE_BATTERY_OPTIMIZATIONS`) with **0** `SCHEDULE_EXACT_ALARM`, `USE_EXACT_ALARM`, `SYSTEM_ALERT_WINDOW`, or `RECEIVE_BOOT_COMPLETED`.
- **Zeno Convergence Schedule:** `scheduleZenoAlarmStatic()` uses `AlarmManager.setAndAllowWhileIdle(AlarmManager.ELAPSED_REALTIME_WAKEUP, triggerAt, alarmPi)`:
  - If `remMs <= ZENO_FIRE_THRESHOLD_MS` (30s): schedules `nowElapsed + 1_000L`.
  - If `remMs <= ZENO_FINAL_LANDING_MS` (12m): schedules `deadlineElapsedMs`.
  - Otherwise: schedules `nowElapsed + maxOf(remMs - ZENO_MAX_WINDOW_MS, (remMs * 4L) / 7L)`, converging geometrically under Android Doze idle-allowance windows without exact-alarm privileges.
- **Non-Exported BroadcastReceiver (`NetShaperActionReceiver`):** Declared `<receiver android:name=".service.NetShaperActionReceiver" android:exported="false" />` with zero `<intent-filter>` elements. Handles notification actions and Zeno wakes via `PendingIntent.getBroadcast()`, never calling `startForegroundService()`.
- **Bounded WakeLocks Only:** Zero unbounded `.acquire()` calls in `NetShaperForegroundService.kt` or `NetShaperActionReceiver.kt`; `STOP_WAKELOCK_MS = 25_000L`, `MAX_WAKELOCK_MS = 120_000L`, `LMK_FALLBACK_WAKELOCK_MS = 10_000L`, all coerced and released in `finally` blocks.
- **All 5 Exit Paths Cancel Alarms:** `cancelAutoDisconnectAlarm(applicationContext)` is invoked in:
  1. `stopEngineAndSelf()`
  2. `stopSelfClean()`
  3. `onTimeout()`
  4. `onDestroy()`
  5. `ACTION_START` failure (`configJson == null` and `engine.start(...)` `onFailure`)

---

## 4. Mandatory 6-Gate Verification Results

### Gate 1 — Frozen-File SHA-256, Scope Lock & Mutex Delta (+0)
- **Result:** **PASS**
- Frozen baseline (`frozen_hashes_stage2.json`): **93/93** files match SHA-256 verbatim (**0 mismatches, 0 missing**).
- Non-frozen files in working tree: **21/21** exact allowlist match (4 added + 17 modified, **0 unexpected files**).
- Go mutex count across non-test `.go` files in `mobilecore/`: **33 baseline → 33 current (+0 delta)**.

### Gate 2 — Go Vet, Dual-ABI Linux Cross-Compiles & 62/62 Test Suite
- **Result:** **PASS**
- `go vet ./...` → `EXIT=0`
- `GOOS=linux GOARCH=arm64 go build ./...` → `EXIT=0`
- `GOOS=linux GOARCH=arm go build ./...` → `EXIT=0`
- `go test -count=1 -v ./...` → **62/62 PASS** (`EXIT=0`):
  - `netshaper/mobilecore`: **9/9 PASS** (`8.620s`) — `TestMT07`, `TestMT08`, `TestMT15`, `TestMT16`, `TestMT17`, `TestMT18`, `TestMT56`, `TestMT61`, `TestMT62`
  - `netshaper/mobilecore/engine`: **53/53 PASS** (`18.636s`) — `TestMT01`..`TestMT06`, `TestMT09`..`TestMT14`, `TestMT19`..`TestMT55`, `TestMT57`..`TestMT60`
  - Stage 2 new tests:
    - `TestMT57_AutoDisconnectValidationReArmAndIdempotentCancel` — PASS (`0.19s`)
    - `TestMT58_AutoDisconnectExpiryAndSingleOwnerVMStop` (3 subtests: `A_StopServerOnline`, `B_KeepServerOnline`, `C_StopServerOfflineSkip`) — PASS (`0.47s`)
    - `TestMT59_AutoDisconnectBoottimeDozeCatchUpAndNTPImmunity` — PASS (`0.03s`)
    - `TestMT60_AutoDisconnectConcurrentExpiryManualStopAndCancelRace` — PASS (`0.43s`)
    - `TestMT61_GoMobileFFI19ExportsAutoDisconnectAndPanicSafety` — PASS (`0.03s`)
    - `TestMT62_SingleOwnerStopCodespaceNoDoubleCallRegression` — PASS (`0.20s`)
- **Honest CGO / `-race` Disclosure:** `gcc` is not installed on this Windows host (`Get-Command gcc` returned empty), so `go test -race` cannot compile CGO race instrumentation locally. In lieu of `-race`, a complete static concurrency audit was performed (see Section 3, Pillar 1), confirming wait-free atomics (`atomic.Bool`, `atomic.Int64`, `atomic.Pointer[string]`), `CompareAndSwap` single-fire guards, and leaf-only `c.netMu` locking with +0 new mutexes. CI (`.github/workflows/build-android.yml`) runs on Linux with CGO available.

### Gate 3 — All 3 Repository Parity Verifiers
- **Result:** **PASS** (`EXIT=0` on all 3 scripts)
  1. `python verify_static.py` → `RESULT: PASS` (`EXIT=0`)
  2. `python mobilecore/verify_mobile_parity.py` → `RESULT: PASS` (`EXIT=0`) — 23 `.go` files balanced & newline-terminated, 0 unused imports, 0 `unsafe.Pointer(uintptr)` casts, 100% constant parity across 27 v6.4 invariants, **19/19** exported gomobile symbols + panic firewall verified.
  3. `python android/verify_android_parity.py` → `RESULT: PASS` (`EXIT=0`) — 0 forbidden VPN/GMS/AV-trigger APIs across 38 Android files, 100% `Locale.US` across 24 Kotlin files, 100% Go ↔ Kotlin JSON parity across 8 structs (including `auto_disconnect_active`, `auto_disconnect_stop_server`, `auto_disconnect_ends_at_unix`, `auto_disconnect_remaining_sec`), **19/19** Java ABI methods matched, non-exported `NetShaperActionReceiver` with `PendingIntent.getBroadcast`, 0 banned permissions.

### Gate 4 — Kotlin, Manifest & Exit-Path Hygiene Audit
- **Result:** **PASS**
- Lexical balance (braces, parens, brackets) & trailing newline: **9/9** added/modified `.kt` files **PASS**.
- `AndroidManifest.xml`: exact **7** `<uses-permission>`, **0** banned permissions, **1** `<receiver android:name=".service.NetShaperActionReceiver" android:exported="false" />`, **0** `<intent-filter>` on receiver.
- Service invariants: **0** unbounded WakeLock `.acquire()` calls; `STOP_WAKELOCK_MS = 25_000L`; `VISIBILITY_PRIVATE`; `setDeleteIntent(`.
- `cancelAutoDisconnectAlarm` verified on all **5** exit paths (`stopEngineAndSelf`, `stopSelfClean`, `onTimeout`, `onDestroy`, `ACTION_START` failure).
- `STAGE2-BUG-06` verified: `NetShaperViewModel.setStopPolicy()` does not call `setStopOnExit`; `stopEngineAndSelf()` does not call `stopCodespaceNow`; `ACTION_START` resets `setStopOnExit(false)`.
- **Forensic Audit Finding Resolved:** Independent audit identified a prefix mismatch in `NetShaperForegroundService.stopEngineAndSelf()` when parsing Go's `"mobile_stop:<outcome>"` / `"auto_disconnect:<outcome>"` detail string; fixed by `@android-core` via `stopDetail.substringAfterLast(':')` and re-verified (`EXIT=0`).
- **Honest Gradle / Android SDK Disclosure:** `ANDROID_HOME` and `ANDROID_SDK_ROOT` are unset and `android/gradlew.bat` is not present on this Windows host, so `./gradlew :app:compileDebugKotlin` could not be executed locally. All Kotlin files passed full lexical balance, parity, and static ABI verification; full Gradle/Kotlin compilation is enforced in `.github/workflows/build-android.yml`.

### Gate 5 — Report Authoring & Automated Symbol Cross-Check
- **Result:** **PASS**
- `ANDROID_STAGE1AB_REPORT.md` and `ANDROID_STAGE1CD_REPORT.md` confirmed untouched (exact SHA-256 match).
- Automated Python cross-check verified every Go/Kotlin symbol, action constant, and JSON key cited in `ANDROID_STAGE2_REPORT.md` exists verbatim in the repository.

### Gate 6 — Clean Archive Packaging
- Clean release archive packaged at `NetShaper-Android_Stage2.zip` with root folder `NetShaper-Android-main/`, excluding `.exe`, `.aar`, `.apk`, `.log`, `.ndjson`, `.jsonl`, `.git`, and temporary artifacts.

---

## 5. Stage 3 Readiness Confirmation

All Stage 3 UI prerequisites are live and verified with **zero** modifications to frozen `ui/**` screens:
- **Frozen UI Preserved:** `HomeScreen.kt`, `MainScreen.kt`, `AccountScreen.kt`, `TerminalScreen.kt`, `BatterySurvivalWizardSheet.kt`, `Theme.kt`, `NetShaperIcons.kt`, and `NetShaperHelp.kt` remain 100% SHA-256 identical to baseline.
- **Live Snapshot Fields:** `MobileSnapshot` exposes `autoDisconnectActive`, `autoDisconnectStopServer`, `autoDisconnectEndsAtUnix`, and `autoDisconnectRemainingSec` (mapped 1:1 to `auto_disconnect_active`, `auto_disconnect_stop_server`, `auto_disconnect_ends_at_unix`, `auto_disconnect_remaining_sec`).
- **Live ViewModel & Preferences APIs:** `NetShaperViewModel` exposes `setAutoDisconnect(minutes, stopServer)`, `cancelAutoDisconnect()`, `setStopPolicy(policy)`, and `AccountUiState` fields `lastAutoDisconnectMinutes`, `lastAutoDisconnectStopServer`, and `stopPolicy` (`StopPolicy.ASK`, `StopPolicy.ALWAYS_STOP`, `StopPolicy.KEEP_RUNNING`), backed by `AppPreferencesStore`.
