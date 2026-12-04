# NetShaper-Android v7.0 — Stage 3 + Stage 4 Verification Report

**Release Scope:** Phase 0 (`STAGE2-RACE-01` surgical fix) + Stage 3 (Apple-Minimal Dynamic Light/Dark Theme, WCAG 2.1 AA Palette, 360dp / 1.3x Layout & Zero-GPU Motion Discipline, Tabular Numerals & Sheet/Terminal Polish) + Stage 4 (`HelpScreen` 5-Step Onboarding + `v2rayNG` Coexistence Guide & Frictionless GitHub Device Flow).
**Target Tree:** `NetShaper-Android-main`
**Verification Verdict:** **PASS** (All 5 Mandatory Gates Verified — 101/101 Frozen Files Intact, Exact 16-File Delta, 62/62 Go Tests Passing, 3/3 Parity Scripts `EXIT=0`, 26/26 Kotlin Files Lexically & Symbol-Verified).

---

## 1. Executive Summary & Exact 16-File Manifest

| Invariant | Baseline (Stage 2) | Stage 3 + Stage 4 Final | Delta / Status |
| :--- | :---: | :---: | :---: |
| Frozen Repository Files (SHA-256) | 101 | 101 verified | **0 mismatches, 0 missing** |
| Stage 3+4 Allowlisted Files | — | 16 (3 added + 13 modified) | **Exact scope lock (0 extras)** |
| `mobilecore/` Go & Dual-ABI Build | `arm64` + `arm` | `go vet` + `arm64` + `arm` clean | **0 regressions** |
| `mobilecore/` Unit & Chaos Tests | 62 | 62 (`TestMT01`..`TestMT62`) | **62/62 PASS (`EXIT=0`)** |
| Repository Parity Verifiers | 3 scripts | 3 scripts (+7 Stage 3+4 checks) | **3/3 PASS (`EXIT=0`)** |
| Kotlin Source Files Audited | 24 | 26 (+`HelpScreen.kt`, `NetShaperSheets.kt`) | **0 lexical / import / symbol errors** |
| `ui/**/*.kt` Typography Floor | Unenforced | Strict `>= 12.sp` across 10 UI files | **0 sub-12.sp violations** |
| Legacy `object NetShaperColors` | Present | Removed (`LocalNetShaperColors`) | **0 unresolved references** |

### Exact 16-File Delta Manifest

**Added (3 files):**
1. `android/app/src/main/java/com/netshaper/mobile/ui/screens/HelpScreen.kt`
2. `android/app/src/main/java/com/netshaper/mobile/ui/theme/NetShaperSheets.kt`
3. `ANDROID_STAGE34_REPORT.md`

**Modified (13 files):**
1. `android/app/src/main/java/com/netshaper/mobile/MainActivity.kt`
2. `android/app/src/main/java/com/netshaper/mobile/security/AppPreferencesStore.kt`
3. `android/app/src/main/java/com/netshaper/mobile/service/NetShaperForegroundService.kt`
4. `android/app/src/main/java/com/netshaper/mobile/ui/screens/AccountScreen.kt`
5. `android/app/src/main/java/com/netshaper/mobile/ui/screens/BatterySurvivalWizardSheet.kt`
6. `android/app/src/main/java/com/netshaper/mobile/ui/screens/HomeScreen.kt`
7. `android/app/src/main/java/com/netshaper/mobile/ui/screens/MainScreen.kt`
8. `android/app/src/main/java/com/netshaper/mobile/ui/screens/TerminalScreen.kt`
9. `android/app/src/main/java/com/netshaper/mobile/ui/theme/NetShaperHelp.kt`
10. `android/app/src/main/java/com/netshaper/mobile/ui/theme/NetShaperIcons.kt`
11. `android/app/src/main/java/com/netshaper/mobile/ui/theme/Theme.kt`
12. `android/app/src/main/java/com/netshaper/mobile/viewmodel/NetShaperViewModel.kt`
13. `android/verify_android_parity.py`

**Frozen (101 files):** Verified byte-for-byte against `frozen_hashes_stage34.json` (all Go desktop files, all `mobilecore/` files, CI workflow, Gradle scripts, manifest, ProGuard rules, resources, and historical Stage 1A/B, 1C/D, and Stage 2 reports untouched).

---

## 2. Phase 0 — `STAGE2-RACE-01` Surgical Fix

- **Root Cause:** When the Go engine initiated an auto-disconnect stop (e.g., sleep timer expiry), `NetShaperForegroundService` observed the `STOPPED` snapshot transition and called `stopEngineAndSelf(gen, null)`. Previously, `stopEngineAndSelf()` unconditionally called `NetShaperRuntime.engine.setStopOnExit(shouldStopServer)` derived from `prefsStopPolicy` before calling `engine.stop()`, risking a race with Go's auto-disconnect `stopServer` decision and misreporting the fallback toast notice when `stopOutcome` was empty.
- **Surgical Fix (`NetShaperForegroundService.kt`):**
  1. Added `fromGoInitiatedStop: Boolean = false` parameter to `stopEngineAndSelf(...)`.
  2. In the snapshot observer's Go-initiated stop branch, passed `stopEngineAndSelf(gen, null, fromGoInitiatedStop = true)`.
  3. Guarded `NetShaperRuntime.engine.setStopOnExit(shouldStopServer)` with `if (!fromGoInitiatedStop)` so a Go-initiated stop never overwrites the engine's authoritative timer stop policy.
  4. Computed `val fallbackStopServer = if (fromGoInitiatedStop) preStopSnap.autoDisconnectStopServer else shouldStopServer` so the disconnect toast accurately reflects the timer's server-stop flag even if `stopOutcome` is blank.

---

## 3. Stage 3 — WCAG 2.1 AA Dynamic Light & Dark Palette (`Theme.kt`)

Replaced the static `object NetShaperColors` singleton with an `@Immutable data class NetShaperColorPalette` provided via `LocalNetShaperColors` (`staticCompositionLocalOf`) and controlled by `AppThemeMode` (`AUTO`, `DARK`, `LIGHT` persisted in `AppPreferencesStore.kt` and wired through `NetShaperViewModel` into `MainActivity.kt` -> `NetShaperTheme`).

| Token | `DarkNetShaperPalette` | `LightNetShaperPalette` | Role / Contrast Notes (WCAG 2.1 AA) |
| :--- | :---: | :---: | :--- |
| `isDark` | `true` | `false` | Surface & system-bar luminance selector |
| `bgWindow` | `0xFF16181E` | `0xFFF2F4F8` | Primary window canvas |
| `glassSurface1` | `0xFF20242E` | `0xFFFFFFFF` | Elevated card surface (`GlassCard`) |
| `glassSurface2` | `0xFF1A1E27` | `0xFFE6EAF2` | Recessed track / secondary surface |
| `glassSurface3` | `0xE62A303E` | `0xF5FFFFFF` | Active pill / segmented thumb fill |
| `glassBorder` | `0x1AFFFFFF` | `0x160F172A` | Hairline 1dp translucent border |
| `glassSpecularTop` | `0x24FFFFFF` | `0xEBFFFFFF` | Subtle top specular highlight |
| `termBg` | `0xEB0C0F15` | `0xF0F6F8FB` | Terminal console viewport |
| `inputBg` | `0xE00E1118` | `0xEBFFFFFF` | Text input field fill |
| `sheetCard` | `0xF0222734` | `0xF5FFFFFF` | Modal bottom sheet / dialog container |
| `textPrimary` | `0xFFF5F7FA` | `0xFF14161C` | Primary ink (`> 13:1` on `glassSurface1`) |
| `textSecondary` | `0xFFCBD2DE` | `0xFF3E4450` | Secondary body ink (`> 7:1` AA/AAA) |
| `textTertiary` | `0xFFAAB4C4` | `0xFF4B5362` | Captions & metadata (`>= 4.5:1` AA on `glassSurface1` & `bgWindow`) |
| `accentBlue` | `0xFF4DA6FF` | `0xFF005BBF` | Interactive links & active indicators (`>= 4.5:1` AA) |
| `btnPrimaryBg` | `0xFF0071E3` | `0xFF0071E3` | Primary CTA button fill (`>= 4.5:1` with `#FFFFFF` label) |
| `statusGreen` | `0xFF30D158` | `0xFF116E28` | Connected / healthy status (`>= 4.5:1` AA) |
| `statusAmber` | `0xFFFFA81A` | `0xFF964B00` | Warning / connecting / timer active (`>= 4.5:1` AA) |
| `statusRed` | `0xFFFF7A73` | `0xFFBA111C` | Destructive / error status (`>= 4.5:1` AA) |
| `statusSlate` | `0xFF9EA6B4` | `0xFF565E6C` | Idle / neutral status (`>= 4.5:1` AA) |
| `tunnelActiveBorder` | `0x8C30D158` | `0xA8116E28` | Active tunnel card border accent |

---

## 4. Stage 3 — 360dp / 1.3x Layout, `tnum` & Zero-GPU Motion Compliance

- **Typography Floor (`>= 12.sp`):** Verified **0** occurrences of `fontSize < 12.sp` across all 10 files under `ui/**/*.kt`.
- **Tabular Figures (`fontFeatureSettings = "tnum"`):** Applied across live telemetry speeds, latency, uptime, timer countdowns, terminal timestamps, quota figures, and sheet controls in `HomeScreen.kt`, `TerminalScreen.kt`, `AccountScreen.kt`, and `NetShaperSheets.kt` to eliminate horizontal digit jitter on 360dp screens and at 1.3x system font scaling.
- **Concentric Geometry & Spring Easing:** Standardized `CardRadius = 16.dp`, `InnerRadius = 12.dp`, `TrackRadius = 11.dp`, `ThumbRadius = 8.dp`, `ControlRadius = 10.dp`, and `AppleSpringEasing = CubicBezierEasing(0.32f, 0.72f, 0f, 1f)`.
- **Zero-GPU & Reduced-Motion Discipline:**
  - **0** `Modifier.blur(`, **0** `rememberInfiniteTransition(`, and **0** `HelpExclamationBadge` across `MainScreen.kt`, `HomeScreen.kt`, `AccountScreen.kt`, and `HelpScreen.kt`.
  - `isReducedMotionEnabled(context)` reads `Settings.Global.ANIMATOR_DURATION_SCALE` in `Theme.kt` and gates animations in `HomeScreen.kt` and `AccountScreen.kt` (`TrafficModeSchematic` uses lifecycle-gated `drawWithCache` + `withFrameNanos`, paused when off-screen or when reduced motion is enabled).
- **Terminal & Sheet Hardening:**
  - `TerminalScreen.kt` places `SelectionContainer` strictly inside `LazyColumn` item rows (after `items(items = logs`) while preserving outer `BoxWithConstraints`, `.horizontalScroll(hScroll)`, and `logs.lastOrNull()?.seq` auto-scroll keying.
  - `NetShaperSheets.kt` (`NetShaperBottomSheet`, `DisconnectBottomSheet`, `AutoDisconnectTimerSheet`, `StopServerConfirmDialog`) configures `DialogWindowProvider` for clean edge-to-edge modal presentation with **0** `.imePadding(` calls.
  - `BatterySurvivalWizardSheet.kt` consumes `LocalNetShaperColors.current` with **0** hardcoded `Color(0xFF101621)` dark backgrounds.

---

## 5. Stage 4 — `HelpScreen` Onboarding & Frictionless Device Flow

- **4-Tab Navigation (`MainTab.HELP`):** Added `HELP` to `enum class MainTab` in `NetShaperViewModel.kt` and wired the 4th tab (`Home`, `Terminal`, `Account`, `Help`) in `MainScreen.kt`.
- **Stateless `HelpScreen.kt`:**
  - 5-step beginner guide covering GitHub account creation (`github.com/signup`), Codespace creation (`github.com/codespaces/new`), interactive LTR `CodespaceUrlAnatomyDiagram` highlighting `glowing-space-7x4w9v2p`, one-tap copy/open URL pills (`CopyGlyph` / `ExternalLinkGlyph`), and direct `"Open Account Tab →"` CTA.
  - Step 6 `v2rayNG` coexistence card explaining why NetShaper intentionally avoids `VpnService` so `v2rayNG` retains the Android VPN slot, paired with `"Open Survival & Bypass Wizard →"`.
- **Frictionless Device Flow & Calm Quota (`AccountScreen.kt`):**
  - Signed-out state leads with a single 48dp primary `"Sign In with GitHub"` button, tucking custom OAuth Client ID and PAT entry under a collapsed-by-default `"Advanced Sign-In"` disclosure.
  - Active Device Flow card renders a `26.sp` monospace `tnum` user code pill with `"Copied ✓"` feedback, `"Copy Code & Open GitHub"` CTA, and 15s polling status.
  - Quota display intercepts `!q.billingAvailable` gracefully with calm free-tier guidance and sanitized error text (**0** raw `"HTTP 403"` strings shown in UI).

---

## 6. Mandatory 5-Gate Verification Results (Verbatim)

### Gate 1 — Frozen SHA-256 & Scope Lock Proof
```text
FROZEN_TOTAL=101 MATCHED=101 MISSING=0 MODIFIED=0
ALL_FILES=117 NON_FROZEN=16 (3 added + 13 modified)
```
- **Result:** **PASS** (101/101 frozen files match `frozen_hashes_stage34.json` byte-for-byte; exact 16-file Stage 3+4 delta).

### Gate 2 — Go & Dual-ABI Regression Proof (`mobilecore/`)
Commands executed:
- `go vet ./...` -> `EXIT=0`
- `GOOS=linux GOARCH=arm64 go build ./...` -> `EXIT=0`
- `GOOS=linux GOARCH=arm go build ./...` -> `EXIT=0`
- `go test -v -count=1 ./...` -> `EXIT=0`

```text
TOP_PASS=62 TOP_FAIL=0 EXIT=0

ok  	netshaper/mobilecore	4.425s
?   	netshaper/mobilecore/cmd/smoke	[no test files]
ok  	netshaper/mobilecore/engine	16.629s
```
- **Result:** **PASS** (62/62 top-level Go tests passing, zero vet or dual-ABI build warnings/errors).

### Gate 3 — All 3 Repository Parity Verifiers (`EXIT=0`)
```text
=== verify_static.py ===
RESULT: PASS
EXIT=0

=== verify_mobile_parity.py ===
RESULT: PASS
EXIT=0

=== verify_android_parity.py ===
OK:   0 forbidden VPN/GMS/Restricted-Settings/AV-trigger APIs across 40 Android files
OK:   100% Locale.US enforced across all String.format calls in 26 Kotlin files
OK:   NetShaperModels.kt safeDouble() NaN/Infinity firewall present
OK:   100% Go <-> Kotlin JSON schema parity verified across 8 structs
OK:   19/19 gomobile Java ABI method names match mobilecore/mobile.go (...)
OK:   GoMobileNetShaperEngine.isAarPresent() uses non-initializing Class.forName(..., false, ...)
OK:   GoMobileNetShaperEngine wires go.Seq.setContext off UI thread
OK:   EngineProvider auto-detects netshaper-core.aar cleanly
OK:   TerminalScreen wraps LazyColumn in finite-width outer horizontalScroll + keys on logs.lastOrNull()?.seq
OK:   SecureTokenStore hardened with process-wide vaultLock, Direct-Boot check & KeyStore auto-recovery
OK:   NetShaperRuntime avoids static Main-thread JNI init and exposes VpnBypassState
OK:   NetShaperViewModel offloads KeyStore & JNI operations onto Dispatchers.IO
OK:   NetShaperForegroundService enforces Mutex/sessionGen, Direct-Boot guard, BroadcastReceiver actions & battery throttling
OK:   MainActivity delegates foreground tracking to NetShaperApp & refreshes readiness onResume()
OK:   BatterySurvivalHelper provides PermissionReadinessState + crash-proof OEM/notification/battery fallbacks
OK:   AndroidManifest.xml enforces usesCleartextTraffic=false, allowBackup=false, and flavor label placeholder
OK:   AndroidManifest.xml declares non-exported NetShaperActionReceiver with zero intent-filters
OK:   proguard-rules.pro preserves gomobile classes, interfaces, members, and attributes for R8 full-mode
OK:   app/build.gradle.kts verified (conditional .aar, ABI splits without conflict, useLegacyPackaging=false, v2/v3 signing)
OK:   .github/workflows/build-android.yml passes all 6 CI gates, 16KB ELF check, Gradle 8.9, signing & SHA256SUMS
OK:   mobilecore/ verified: 96 MiB ceiling, x509 fallback, lifecycleMu, processLogs, context.AfterFunc, NAT64/DoH, 0 idle polling spins
OK:   Stage 3 Theme.kt/AppPreferencesStore.kt define LocalNetShaperColors, NetShaperColorPalette, AppThemeMode with 0 object NetShaperColors
OK:   Stage 3/4 screens (Main/Home/Account/Help) have 0 HelpExclamationBadge, 0 Modifier.blur(, 0 rememberInfiniteTransition(
OK:   Stage 3 fontFeatureSettings = "tnum" verified in HomeScreen, TerminalScreen, AccountScreen, and NetShaperSheets
OK:   Stage 3 TerminalScreen places SelectionContainer strictly after items(items = logs alongside BoxWithConstraints/horizontalScroll/seq
OK:   Stage 4 HelpScreen.kt + MainTab.HELP verified with GitHub signup/Codespaces/URL-anatomy/v2rayNG guide
OK:   Stage 3/4 polish & STAGE2-RACE-01 verified (DialogWindowProvider, fromGoInitiatedStop, 0 hardcoded wizard dark bg, 0 sheet imePadding, 0 raw HTTP 403)
OK:   Stage 3 strict >= 12.sp typography floor verified across 10 ui/**/*.kt files

RESULT: PASS
EXIT=0
```
- **Result:** **PASS** (3/3 parity scripts exit 0).

### Gate 4 — Kotlin Lexical, Cross-File Symbol, `Locale.US`, Typography Floor & Accessibility Audit
```text
Audited 26 Kotlin files across 8 packages.
Internal import errors: 0
NetShaperColorPalette fields: 20 | Bad palette accesses: []
Total Gate 4 failures: 0
GATE 4 RESULT: PASS
```
- **Host Gradle / Android SDK Disclosure:** `GRADLE=False JAVA=True ANDROID_HOME= ANDROID_SDK_ROOT=`. Neither Gradle nor the Android SDK is installed on this Windows host, so no local `gradle assembleDebug` / `lint` pass was executed or fabricated. Full Gradle 8.9 compilation, R8 minification, `netshaper-core.aar` binding, and 16KB ELF page-alignment verification execute in GitHub Actions (`.github/workflows/build-android.yml`).

### Gate 5 — Report Symbol Cross-Check & Clean Archive Packaging
- Verified every referenced Kotlin symbol (`LocalNetShaperColors`, `NetShaperColorPalette`, `DarkNetShaperPalette`, `LightNetShaperPalette`, `AppThemeMode`, `MainTab.HELP`, `HelpScreen`, `NetShaperBottomSheet`, `DisconnectBottomSheet`, `AutoDisconnectTimerSheet`, `StopServerConfirmDialog`, `DialogWindowProvider`, `isReducedMotionEnabled`, `ANIMATOR_DURATION_SCALE`, `fromGoInitiatedStop`, `CodespaceUrlAnatomyDiagram`, `TrafficModeSchematic`, `BatterySurvivalWizardSheet`) exists verbatim in the repository.
- Packaged clean release archive `NetShaper-Android_Stage34.zip` rooted at `NetShaper-Android-main/` with zero build/cache/log artifacts (`.exe`, `.aar`, `.apk`, `.log`, `.ndjson`, `.jsonl`, `__pycache__`, `.pytest_cache` excluded).

---

## 7. Stage 5 Readiness

All Phase 0 (`STAGE2-RACE-01`), Stage 3 (Dynamic Apple-Minimal Light/Dark UI & Accessibility), and Stage 4 (`HelpScreen` Onboarding & Frictionless Device Flow) deliverables are verified and locked with 0 frozen-file regressions and 62/62 Go tests passing. The repository is ready for **Stage 5** (CI Gradle build, APK signing, device smoke testing, and release packaging).
