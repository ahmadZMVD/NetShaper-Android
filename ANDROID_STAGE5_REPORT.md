# NetShaper-Android v7.0 — Stage 5 Release Readiness & Compliance Report

## 1. Executive Summary

Stage 5 hardens **NetShaper-Android v7.0** (`com.netshaper.mobile`, `versionCode = 700`, `versionName = "7.0.0"`) for dual-channel production release (**GitHub Direct APK** and **Google Play App Bundle / AAB**) on **Android 16 (API 36)** with strict 16 KB ELF page-size compliance, R8 full-mode JNI/gomobile safety, zero-fallback release signing, universal OEM background-survival coverage across 9 vendor families, and zero regressions to the frozen desktop and Go `mobilecore` codebases.

- **Baseline Input Archive SHA-256:** `153926f4756f9b0cc4ad8231c47a774ab470512d195c4c27c8f1b880c958e065`
- **Frozen File Integrity (Gate 1):** `109 / 109` frozen files matched byte-for-byte (`0` mismatches, `0` missing, `0` unexpected files).
- **Go & Dual-ABI Regression (Gate 2):** `go vet ./...`, `GOOS=linux GOARCH=arm64 go build ./...`, `GOOS=linux GOARCH=arm go build ./...`, and `go test -v -count=1 ./...` (`62 / 62` top-level Go tests PASS) all exited `0` with zero modifications to `mobilecore/**`.
- **Repository Parity Verifiers (Gate 3):** `verify_static.py`, `mobilecore/verify_mobile_parity.py`, and `android/verify_android_parity.py` all exited `0` (`RESULT: PASS`).
- **Static Hygiene Audit (Gate 4):** All 3 `AndroidManifest.xml` files (`main`, `github`, `play`), all 6 modified/added `.kt`/`.kts` files, and `.github/workflows/build-android.yml` passed structural, balance, permission-isolation, typography (`>= 12.sp`), and `Locale.US` audits.

### Exact 14-File Allowlist Delta

| # | Status | Repository Path | Stage 5 Responsibility |
|---|---|---|---|
| 1 | Modified | `android/build.gradle.kts` | Pin AGP `8.9.1` (`com.android.application`) for SDK 36 & 16 KB page alignment |
| 2 | Modified | `android/app/build.gradle.kts` | SDK 36, config-cache-safe signing + `-PrequireReleaseSigning=true`, `github`/`play` flavors, conflict-free `splits.abi` + `bundle` |
| 3 | Modified | `android/app/proguard-rules.pro` | R8 full-mode JNI/gomobile/reflective engine/component keep rules & crash symbolication attributes |
| 4 | Modified | `android/app/src/main/AndroidManifest.xml` | Remove `REQUEST_IGNORE_BATTERY_OPTIMIZATIONS` (6 Play-safe permissions), add 3 OEM `<queries>` packages (13 total), upgrade `PROPERTY_SPECIAL_USE_FGS_SUBTYPE` |
| 5 | Modified | `android/app/src/main/java/com/netshaper/mobile/oem/BatterySurvivalHelper.kt` | Add `HONOR`, `ONEPLUS`, `TRANSSION` OEMs; delegate direct exemption to `BatteryExemptionLauncher`; add Xiaomi extras & `activityInfo.permission` pre-flight check |
| 6 | Modified | `android/app/src/main/java/com/netshaper/mobile/ui/screens/BatterySurvivalWizardSheet.kt` | Gate Step 2 UI on `BuildConfig.ALLOW_DIRECT_BATTERY_EXEMPTION`; add Step 3 guidance for `HONOR`, `ONEPLUS`, `TRANSSION` |
| 7 | Modified | `.github/workflows/build-android.yml` | 7-gate CI pipeline: SDK 36, NDK `28.2.13676358`, Gradle `8.11.1`, `tags: ['v*']`, 16 KB `PT_LOAD`/`GNU_RELRO` ELF audit, `zipalign -c -P 16`, `bundletool-all-1.17.2.jar`, `SHA256SUMS.txt`, `mapping.txt` |
| 8 | Modified | `android/verify_android_parity.py` | Preserve Stage 1–4 checks and add Stage 5 enforcement across manifests, flavors, Gradle, ProGuard, CI, and compliance docs |
| 9 | Added | `android/app/src/github/AndroidManifest.xml` | GitHub-flavor-only `android.permission.REQUEST_IGNORE_BATTERY_OPTIMIZATIONS` declaration |
| 10 | Added | `android/app/src/play/AndroidManifest.xml` | Play-flavor `tools:node="remove"` manifest merger firewall for `REQUEST_IGNORE_BATTERY_OPTIMIZATIONS` |
| 11 | Added | `android/app/src/github/java/com/netshaper/mobile/oem/BatteryExemptionLauncher.kt` | GitHub-flavor direct 1-tap `ACTION_REQUEST_IGNORE_BATTERY_OPTIMIZATIONS` launcher |
| 12 | Added | `android/app/src/play/java/com/netshaper/mobile/oem/BatteryExemptionLauncher.kt` | Play-flavor no-op launcher (`0` references to `ACTION_REQUEST_IGNORE_BATTERY_OPTIMIZATIONS`) |
| 13 | Added | `docs/PLAY_STORE_COMPLIANCE.md` | Play Console reviewer pack: flavor matrix, `FOREGROUND_SERVICE_SPECIAL_USE` declaration & 35s video script, Data Safety matrix, keystore/Play App Signing guide, 16 KB & AV clean-reputation summary |
| 14 | Added | `ANDROID_STAGE5_REPORT.md` | This Stage 5 forensic verification report |

---

## 2. STAGE5-BUG-01..10 Forensic Resolution Matrix

| Bug ID | Root Cause / Risk | Resolution Implemented | Primary Files & Symbols |
|---|---|---|---|
| `STAGE5-BUG-01` | AGP `8.7.3` and `compileSdk`/`targetSdk` 35 did not meet Android 16 (API 36) Play target requirements or AGP 8.9+ 16 KB packaging defaults. | Upgraded `com.android.application` to `8.9.1`, set `compileSdk = 36`, `targetSdk = 36`, kept `minSdk = 26`, `useLegacyPackaging = false`, and pinned CI to SDK 36 / Build-Tools `36.0.0` / NDK `28.2.13676358` / Gradle `8.11.1`. | `android/build.gradle.kts`, `android/app/build.gradle.kts`, `.github/workflows/build-android.yml` |
| `STAGE5-BUG-02` | `System.getenv(...)` broke Gradle configuration cache and silently fell back to the debug keystore in release builds when secrets were missing. | Replaced with `providers.environmentVariable(...).orNull` supporting both `RELEASE_KEYSTORE_*` and `NETSHAPER_*` names, enabled v2/v3 signing (`enableV1Signing = false`, `enableV2Signing = true`, `enableV3Signing = true`, `enableV4Signing = false`), and added fail-fast `-PrequireReleaseSigning=true` guard throwing `GradleException`. | `android/app/build.gradle.kts` (`requireReleaseSigning`, `signingConfigs`), `.github/workflows/build-android.yml` (`has_keystore`) |
| `STAGE5-BUG-03` | Unconditional `splits.abi` conflicts with AAB `bundle` tasks, and `defaultConfig.ndk.abiFilters` would break split APKs/AABs. | Added `isBundleBuild` task detection disabling `splits.abi` during `bundle*` invocations, enabled universal + per-ABI (`arm64-v8a`, `armeabi-v7a`, `x86_64`) splits for APK builds, configured `bundle { abi; density; language }`, and verified zero `ndk.abiFilters`. | `android/app/build.gradle.kts` (`isBundleBuild`, `splits`, `bundle`) |
| `STAGE5-BUG-04` | R8 full mode can strip JNI native methods, gomobile bridge proxies, inner classes, or manifest-instantiated components and obscure Play crash stack traces. | Hardened `proguard-rules.pro` with `-keepattributes InnerClasses,Signature,Exceptions,EnclosingMethod,SourceFile,LineNumberTable`, `-renamesourcefileattribute SourceFile`, `native <methods>;` keep, full `mobilecore.**`/`go.**` keeps, `GoMobileNetShaperEngine`/`Bindings` keeps, and component `<init>()` keeps. | `android/app/proguard-rules.pro` |
| `STAGE5-BUG-05` | Declaring `REQUEST_IGNORE_BATTERY_OPTIMIZATIONS` or referencing `ACTION_REQUEST_IGNORE_BATTERY_OPTIMIZATIONS` in the Play build triggers Google Play policy rejection. | Introduced `distribution` flavor dimension (`github` and `play`) with `ALLOW_DIRECT_BATTERY_EXEMPTION` & `DISTRIBUTION_CHANNEL` `BuildConfig` fields; removed permission from `src/main/AndroidManifest.xml` (6 permissions remain); isolated permission to `src/github/AndroidManifest.xml`; added `tools:node="remove"` firewall in `src/play/AndroidManifest.xml`; split `BatteryExemptionLauncher.kt` across `src/github` and `src/play`. | `android/app/build.gradle.kts`, `android/app/src/main/AndroidManifest.xml`, `android/app/src/github/AndroidManifest.xml`, `android/app/src/play/AndroidManifest.xml`, `android/app/src/github/java/com/netshaper/mobile/oem/BatteryExemptionLauncher.kt`, `android/app/src/play/java/com/netshaper/mobile/oem/BatteryExemptionLauncher.kt` |
| `STAGE5-BUG-06` | `BatterySurvivalWizardSheet.kt` always advertised the 1-tap system exemption dialog even on Play builds where direct exemption is prohibited. | Gated Step 2 UI copy and button action on `BuildConfig.ALLOW_DIRECT_BATTERY_EXEMPTION` so Play builds guide users to system Battery Settings without invoking `ACTION_REQUEST_IGNORE_BATTERY_OPTIMIZATIONS`. | `android/app/src/main/java/com/netshaper/mobile/ui/screens/BatterySurvivalWizardSheet.kt` |
| `STAGE5-BUG-07` | OEM background-survival detection lacked Honor (MagicOS), OnePlus (OxygenOS), and Transsion (Tecno/Infinix/itel); Xiaomi `HiddenAppsConfigActivity` lacked required extras; launching permission-guarded OEM activities could throw `SecurityException`. | Added `HONOR`, `ONEPLUS`, `TRANSSION` to `OemVendor` and sub-brand-first `detectOemVendor()`, added `<queries>` packages (`com.hihonor.systemmanager`, `com.oneplus.security`, `com.transsion.phonemaster`), added Xiaomi `package_name`/`package_label` extras, and added `activityInfo.permission` pre-flight `ContextCompat.checkSelfPermission` guard in `internal fun launchIfResolvable`. | `android/app/src/main/java/com/netshaper/mobile/oem/BatterySurvivalHelper.kt`, `android/app/src/main/AndroidManifest.xml`, `android/app/src/main/java/com/netshaper/mobile/ui/screens/BatterySurvivalWizardSheet.kt` |
| `STAGE5-BUG-08` | Google Play requires explicit `FOREGROUND_SERVICE_SPECIAL_USE` justification explaining why neither `VpnService` nor `dataSync` can be used, plus reviewer documentation. | Upgraded `android.app.PROPERTY_SPECIAL_USE_FGS_SUBTYPE` on `NetShaperForegroundService` and created `docs/PLAY_STORE_COMPLIANCE.md` with copy-paste Play Console declaration, 5-step 35s demo video script, and Data Safety matrix. | `android/app/src/main/AndroidManifest.xml`, `docs/PLAY_STORE_COMPLIANCE.md` |
| `STAGE5-BUG-09` | CI workflow lacked release tag trigger, ran mutating `go mod tidy`, did not enforce 16 KB ELF `PT_LOAD`/`GNU_RELRO` alignment or AAB/APK post-build verification, and omitted `mapping.txt` and `.aab` from release artifacts/`SHA256SUMS.txt`. | Upgraded `.github/workflows/build-android.yml` with `tags: ['v*']`, `arm64`/`arm` cross-builds, deterministic `-trimpath -buildid=` `gomobile bind`, strict per-segment `PT_LOAD >= 0x4000` & `GNU_RELRO` verifier (Gate 5), dual `assembleGithubRelease`/`bundlePlayRelease` with `-PrequireReleaseSigning=true` (Gates 6A/6B), `zipalign -c -P 16` + `aapt2 dump permissions` + `bundletool-all-1.17.2.jar` `PAGE_ALIGNMENT_16K` audit (Gate 7), deterministic `SHA256SUMS.txt`, and `mapping/*/mapping.txt` upload. | `.github/workflows/build-android.yml` |
| `STAGE5-BUG-10` | Repository parity verifier needed Stage 5 regression coverage so future edits cannot reintroduce Play policy violations, R8 omissions, or CI gate regressions. | Extended `android/verify_android_parity.py` (preserving all Stage 1–4 assertions) to enforce manifest permission counts, `tools:node="remove"`, zero `ACTION_REQUEST_IGNORE_BATTERY_OPTIMIZATIONS` outside `src/github/`, OEM coverage, AGP `8.9.1`, SDK 36, flavors, ProGuard rules, 7 CI gates, and `docs/PLAY_STORE_COMPLIANCE.md`. | `android/verify_android_parity.py` |

---

## 3. Universal OEM Compatibility Matrix

All 9 `OemVendor` entries in `BatterySurvivalHelper.kt` are matched in sub-brand-first order (`detectOemVendor()`) and protected by `internal fun launchIfResolvable` (which checks `resolveActivity`, `activityInfo.exported`, and `activityInfo.permission` via `ContextCompat.checkSelfPermission`, falling back cleanly to `ACTION_APPLICATION_DETAILS_SETTINGS`). All OEM packages are declared in `android/app/src/main/AndroidManifest.xml` `<queries>` (13 packages total, including `com.v2ray.ang`).

| `OemVendor` | Display Name | Match Fingerprint (`MANUFACTURER` / `BRAND`) | `<queries>` Packages | Primary Component Intent Fallback Chain |
|---|---|---|---|---|
| `HONOR` | Honor (MagicOS) | `honor` (matched before `huawei`) | `com.hihonor.systemmanager`, `com.huawei.systemmanager` | `StartupNormalAppListActivity` -> `StartupAppControlActivity` -> Huawei fallback -> App Details |
| `HUAWEI` | Huawei EMUI / HarmonyOS | `huawei` | `com.huawei.systemmanager` | `StartupNormalAppListActivity` -> `ProtectActivity` -> `StartupAppControlActivity` -> App Details |
| `XIAOMI` | Xiaomi MIUI / HyperOS | `xiaomi`, `redmi`, `poco` | `com.miui.securitycenter`, `com.miui.powerkeeper` | `AutoStartManagementActivity` -> `HiddenAppsConfigActivity` (with `package_name`, `package_label`) -> App Details |
| `SAMSUNG` | Samsung OneUI | `samsung` | `com.samsung.android.lool`, `com.samsung.android.sm` | `com.samsung.android.lool/...BatteryActivity` -> `com.samsung.android.sm/...BatteryActivity` -> `sm.ui.battery.BatteryActivity` -> App Details |
| `ONEPLUS` | OnePlus (OxygenOS) | `oneplus` (matched before `oppo`) | `com.oplus.battery`, `com.oneplus.security`, `com.coloros.safecenter` | `PowerUsageModelActivity` -> `ChainLaunchAppListActivity` -> `StartupAppListActivity` -> App Details |
| `OPPO` | Oppo / Realme ColorOS | `oppo`, `realme` | `com.coloros.safecenter`, `com.oplus.battery` | `permission.startup.StartupAppListActivity` -> `startupapp.StartupAppListActivity` -> `PowerUsageModelActivity` -> App Details |
| `VIVO` | Vivo / iQOO FuntouchOS | `vivo`, `iqoo` | `com.iqoo.secure`, `com.vivo.permissionmanager` | `BgStartUpManager` -> `BgStartUpManagerActivity` -> App Details |
| `TRANSSION` | Tecno / Infinix / itel (HiOS / XOS) | `tecno`, `infinix`, `itel`, `transsion` | `com.transsion.phonemaster` | `com.cyin.himgr.autostart.AutoStartActivity` -> `applicationmanager.view.activities.AutoStartActivity` -> `StartupManagerActivity` -> App Details |
| `GENERIC` | Android (AOSP / Pixel) | fallback | — | Direct `ACTION_APPLICATION_DETAILS_SETTINGS` |

---

## 4. Verification Results (Gates 1–4)

### Gate 1 — Frozen SHA-256 & Scope Lock Proof

```text
=== GATE 1: FROZEN SHA-256 & SCOPE LOCK ===
Frozen files checked: 109
Frozen mismatches: 0
Frozen missing: 0
Modified allowlist present: 8/8
Added allowlist present: 6/6 (including ANDROID_STAGE5_REPORT.md)
Unexpected extra files: []
```

### Gate 2 — Go & Dual-ABI Regression Proof (`mobilecore/`)

```text
=== GATE 2: GO & DUAL-ABI REGRESSION PROOF ===
--- go vet ./... -> EXIT=0 ---
--- GOOS=linux GOARCH=arm64 go build ./... -> EXIT=0 ---
--- GOOS=linux GOARCH=arm go build ./... -> EXIT=0 ---
--- go test -v -count=1 ./... -> EXIT=0 ---
Top-level PASS tests: 62, FAIL tests: 0
  PASS
  ok  	netshaper/mobilecore	6.113s
  PASS
  ok  	netshaper/mobilecore/engine	17.984s
```

### Gate 3 — All 3 Repository Parity Verifiers

```text
--- python verify_static.py -> EXIT=0 ---
OK:   all 71 tests present exactly once (UT-01..UT-49, ST-01..ST-22)
OK:   cross-file symbol audit: 434 package declarations, 0 unresolved unqualified calls/literals across 29 .go files
RESULT: PASS

--- python mobilecore/verify_mobile_parity.py -> EXIT=0 ---
OK:   23 mobilecore .go files lexically balanced & newline-terminated
OK:   100% constant parity verified across 27 v6.4 invariants vs ../config.go
OK:   gomobile bind type compliance verified across all 19 exported symbols
OK:   all 15 mobile chaos tests (MT-01..MT-15) present exactly once
RESULT: PASS

--- python android/verify_android_parity.py -> EXIT=0 ---
OK:   0 forbidden VPN/GMS/Restricted-Settings/AV-trigger APIs across 44 Android files
OK:   100% Locale.US enforced across all String.format calls in 28 Kotlin files
OK:   19/19 gomobile Java ABI method names match mobilecore/mobile.go
OK:   src/main/AndroidManifest.xml declares strictly 6 <uses-permission> entries with 0 REQUEST_IGNORE_BATTERY_OPTIMIZATIONS
OK:   src/main/AndroidManifest.xml <queries> declares strictly 13 <package> entries including HONOR/OnePlus/Transsion
OK:   src/github/AndroidManifest.xml declares REQUEST_IGNORE_BATTERY_OPTIMIZATIONS
OK:   src/play/AndroidManifest.xml strips REQUEST_IGNORE_BATTERY_OPTIMIZATIONS via tools:node="remove"
OK:   0 ACTION_REQUEST_IGNORE_BATTERY_OPTIMIZATIONS references in src/main or src/play Kotlin sources
OK:   proguard-rules.pro preserves gomobile classes, native methods, R8 full-mode attributes, GoMobileNetShaperEngine & NetShaperActionReceiver
OK:   android/build.gradle.kts pins AGP 8.9.1
OK:   app/build.gradle.kts verified (SDK 36, github/play flavors, requireReleaseSigning, v2/v3 signing, bundle-aware ABI splits, useLegacyPackaging=false)
OK:   .github/workflows/build-android.yml passes all 7 CI gates, SDK 36/NDK 28.2, Gradle 8.11.1, 16KB ELF/zipalign/AAB checks, mapping.txt & SHA256SUMS
OK:   docs/PLAY_STORE_COMPLIANCE.md exists and documents FOREGROUND_SERVICE_SPECIAL_USE and Data Safety
RESULT: PASS
```

### Gate 4 — XML, Kotlin, Gradle & YAML Static Hygiene + Host Toolchain Disclosure

```text
Manifest [main]: uses-permission count=6 (expected 6) -> ['android.permission.INTERNET', 'android.permission.ACCESS_NETWORK_STATE', 'android.permission.FOREGROUND_SERVICE', 'android.permission.FOREGROUND_SERVICE_SPECIAL_USE', 'android.permission.POST_NOTIFICATIONS', 'android.permission.WAKE_LOCK']
  main <queries> packages (13): ['com.huawei.systemmanager', 'com.hihonor.systemmanager', 'com.miui.securitycenter', 'com.miui.powerkeeper', 'com.samsung.android.lool', 'com.samsung.android.sm', 'com.coloros.safecenter', 'com.oplus.battery', 'com.oneplus.security', 'com.iqoo.secure', 'com.vivo.permissionmanager', 'com.transsion.phonemaster', 'com.v2ray.ang']
  main FGS subtype: User-initiated persistent local SOCKS5 SSH/WebSocket proxy tunnel; cannot use VpnService (reserved for companion v2rayNG) or dataSync (6h API 35+ timeout disrupts continuous user proxy sessions).
Manifest [github]: uses-permission count=1 (expected 1) -> ['android.permission.REQUEST_IGNORE_BATTERY_OPTIMIZATIONS']
Manifest [play]: uses-permission count=1 (expected 1) -> ['android.permission.REQUEST_IGNORE_BATTERY_OPTIMIZATIONS'] (tools:node="remove")
KT/KTS balanced & trailing newline: 6/6 PASS
BatterySurvivalWizardSheet.kt .sp values: [12, 13, 14, 17, 18], min=12
ACTION_REQUEST_IGNORE_BATTERY_OPTIMIZATIONS in src/github/: ['android/app/src/github/java/com/netshaper/mobile/oem/BatteryExemptionLauncher.kt']
ACTION_REQUEST_IGNORE_BATTERY_OPTIMIZATIONS outside src/github/: []
YAML (.github/workflows/build-android.yml): 0 tabs, trailing newline verified, Gate 5 embedded Python compiled cleanly
```

#### Honest Host Toolchain Disclosure
- **Available on host:** `Python 3.11.9`, `Go 1.27.1 (windows/amd64)`, `Java 1.8.0_513`.
- **Not installed on host:** `gradle` is not on `PATH`, and `ANDROID_HOME` / `ANDROID_SDK_ROOT` (Android SDK 36, Build-Tools 36.0.0, NDK 28.2.13676358, `aapt2`, `zipalign`, `bundletool`) are unset.
- **Verification boundary:** All Go compilation, dual-ABI cross-builds (`linux/arm64`, `linux/arm`), 62/62 Go tests, 109/109 frozen SHA-256 checks, 3/3 repository parity verifiers, XML/Kotlin/Gradle/YAML static audits, and report symbol audits were executed directly on this host. Full Gradle compilation (`assembleGithubRelease`, `assembleGithubDebug`, `bundlePlayRelease`), R8 full-mode shrinking, `gomobile bind` AAR assembly, `zipalign -c -P 16`, and `bundletool` AAB inspection execute on GitHub Actions via `.github/workflows/build-android.yml`.
