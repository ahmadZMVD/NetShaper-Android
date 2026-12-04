#!/usr/bin/env python3
"""Cross-boundary Stage-5 static verifier for NetShaper Android + mobilecore + CI."""

import os
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
REPO_ROOT = os.path.dirname(HERE)
ANDROID_ROOT = HERE
MOBILE_ROOT = os.path.join(REPO_ROOT, "mobilecore")
CI_WORKFLOW = os.path.join(REPO_ROOT, ".github", "workflows", "build-android.yml")

fails = []


def ok(msg):
    print(f"OK:   {msg}")


def fail(msg):
    print(f"FAIL: {msg}")
    fails.append(msg)


def read(path):
    with open(path, "r", encoding="utf-8") as f:
        return f.read()


def collect_files(root, exts):
    out = []
    for r, _, files in sorted(os.walk(root)):
        for fn in sorted(files):
            if fn.endswith(exts):
                out.append(os.path.join(r, fn))
    return out


# 1. Zero VpnService, Zero GMS, Zero Firebase, Zero security-crypto, Zero cm.allNetworks, Zero Restricted Settings
android_sources = collect_files(ANDROID_ROOT, (".kt", ".xml", ".kts", ".pro"))
forbidden_patterns = [
    ("BIND_VPN_SERVICE", "Android VpnService permission conflict with v2rayNG"),
    ("VpnService", "Direct VpnService usage forbidden (v2rayNG owns VPN slot)"),
    ("com.google.android.gms", "Google Play Services forbidden (Zero-GMS required)"),
    ("com.google.firebase", "Firebase forbidden (Zero-GMS required)"),
    ("security-crypto", "Deprecated androidx.security:security-crypto forbidden"),
    (".allNetworks", "Deprecated ConnectivityManager.allNetworks forbidden"),
    ("BIND_ACCESSIBILITY_SERVICE", "Restricted-Settings Accessibility permission forbidden"),
    ("BIND_NOTIFICATION_LISTENER_SERVICE", "Restricted-Settings NotificationListener permission forbidden"),
    ("SYSTEM_ALERT_WINDOW", "High-friction overlay permission forbidden"),
    ("QUERY_ALL_PACKAGES", "Play-Protect/AV-flagged QUERY_ALL_PACKAGES forbidden"),
    ("REQUEST_INSTALL_PACKAGES", "AV-flagged REQUEST_INSTALL_PACKAGES forbidden"),
    ("READ_LOGS", "Privileged/AV-flagged READ_LOGS permission forbidden"),
    ("READ_PHONE_STATE", "High-risk telemetry permission READ_PHONE_STATE forbidden"),
    ("ACCESS_FINE_LOCATION", "Location permission forbidden"),
    ("RECEIVE_BOOT_COMPLETED", "Unused boot receiver permission inflates AV risk"),
    ("SCHEDULE_EXACT_ALARM", "Play-Store friction exact alarm permission forbidden"),
    ("USE_EXACT_ALARM", "Play-Store restricted exact alarm permission forbidden"),
    ("DexClassLoader", "Dynamic dex loading triggers Play Protect / AV heuristics"),
]
clean_forbidden = True
for path in android_sources:
    rel = os.path.relpath(path, REPO_ROOT)
    src = read(path)
    for pat, why in forbidden_patterns:
        for i, line in enumerate(src.splitlines(), 1):
            # Ignore explanatory comments in manifests/docs mentioning what is avoided
            stripped_line = line.strip()
            if stripped_line.startswith(("//", "/*", "*", "<!--", "#")):
                continue
            if pat in line:
                # Allow Play Store PROPERTY_SPECIAL_USE_FGS_SUBTYPE explanation of why VpnService is not used
                if pat == "VpnService" and path.endswith(".xml") and "cannot use VpnService" in line:
                    continue
                fail(f"{rel}:{i}: forbidden reference {pat!r} ({why})")
                clean_forbidden = False
if clean_forbidden:
    ok(f"0 forbidden VPN/GMS/Restricted-Settings/AV-trigger APIs across {len(android_sources)} Android files")

# 2. Locale.US check across ALL Kotlin String.format calls + safeDouble NaN/Inf guard
kt_files = collect_files(ANDROID_ROOT, (".kt",))
locale_ok = True
for path in kt_files:
    rel = os.path.relpath(path, REPO_ROOT)
    for i, line in enumerate(read(path).splitlines(), 1):
        if "String.format(" in line and "Locale.US" not in line:
            fail(f"{rel}:{i}: String.format missing explicit Locale.US")
            locale_ok = False
if locale_ok:
    ok(f"100% Locale.US enforced across all String.format calls in {len(kt_files)} Kotlin files")

models_path = os.path.join(ANDROID_ROOT, "app/src/main/java/com/netshaper/mobile/engine/NetShaperModels.kt")
models_src = read(models_path)
if "safeDouble(" in models_src and "isNaN()" in models_src and "isInfinite()" in models_src:
    ok("NetShaperModels.kt safeDouble() NaN/Infinity firewall present")
else:
    fail("NetShaperModels.kt missing safeDouble() NaN/Infinity guard")

# 3. Go <-> Kotlin JSON field parity & 17/17 gomobile ABI method name parity
go_structs = {}
for rel in ("engine/controller.go", "engine/tunnel_instance.go", "engine/github_api.go", "engine/logger.go"):
    src = read(os.path.join(MOBILE_ROOT, rel))
    for m in re.finditer(r"type\s+(\w+)\s+struct\s*\{(.*?)\n\}", src, re.S):
        go_structs[m.group(1)] = set(re.findall(r'`json:"([^",]+)', m.group(2)))

struct_pairs = [
    ("MobileSnapshot", "MobileSnapshot"),
    ("WorkerSnapshot", "TunnelSnapshot"),
    ("TerminalLogLine", "TerminalLine"),
    ("DeviceAuthStart", "DeviceAuthStartResponse"),
    ("DeviceAuthPoll", "DeviceAuthPollResponse"),
    ("CodespaceMachineInfo", "CodespaceMachine"),
    ("CodespaceItem", "CodespaceSummary"),
    ("QuotaReport", "QuotaInfo"),
]
json_ok = True
for kt_cls, go_cls in struct_pairs:
    idx = models_src.find(f"data class {kt_cls}(")
    nxt = models_src.find("data class ", idx + 20)
    if nxt == -1:
        nxt = models_src.find("object Formatters", idx)
    chunk = models_src[idx:nxt]
    if kt_cls == "MobileSnapshot":
        cut = chunk.find("val workersArr =")
        if cut != -1:
            chunk = chunk[:cut]
    if kt_cls == "CodespaceItem":
        cut = chunk.find("val m = o.optJSONObject")
        if cut != -1:
            chunk = chunk[:cut]
    kt_keys = set(re.findall(r'(?:safeDouble|optString|optInt|optLong|optBoolean)\(\s*"([^"]+)"', chunk))
    missing = sorted(kt_keys - go_structs.get(go_cls, set()))
    if missing:
        fail(f"JSON schema drift in {kt_cls} vs Go {go_cls}: missing keys {missing}")
        json_ok = False
if json_ok:
    ok(f"100% Go <-> Kotlin JSON schema parity verified across {len(struct_pairs)} structs")

mob_go = read(os.path.join(MOBILE_ROOT, "mobile.go"))
gm_path = os.path.join(ANDROID_ROOT, "app/src/main/java/com/netshaper/mobile/engine/GoMobileNetShaperEngine.kt")
gm_src = read(gm_path)
go_exports = {x[0].lower() + x[1:] for x in re.findall(r"^func\s+([A-Z]\w*)\(", mob_go, re.M)}
kt_methods = set(re.findall(r'coreClass\.getMethod\(\s*"([^"]+)"', gm_src))
if go_exports == kt_methods and len(go_exports) == 19:
    ok(f"19/19 gomobile Java ABI method names match mobilecore/mobile.go ({sorted(go_exports)})")
else:
    fail(f"gomobile method mismatch: go={sorted(go_exports)} kotlin={sorted(kt_methods)}")

if 'Class.forName(\n                "mobilecore.Mobilecore",\n                false' in gm_src or re.search(
    r'Class\.forName\(\s*"mobilecore\.Mobilecore"\s*,\s*false', gm_src
):
    ok("GoMobileNetShaperEngine.isAarPresent() uses non-initializing Class.forName(..., false, ...)")
else:
    fail("GoMobileNetShaperEngine.isAarPresent() must pass initialize=false to avoid Main-thread JNI init")

if "go.Seq" in gm_src and "setContext" in gm_src:
    ok("GoMobileNetShaperEngine wires go.Seq.setContext off UI thread")
else:
    fail("GoMobileNetShaperEngine missing go.Seq.setContext initialization")

# 4. EngineProvider Phase-4 auto-detection (no hardcoded Mock-only return)
ep_src = read(os.path.join(ANDROID_ROOT, "app/src/main/java/com/netshaper/mobile/engine/EngineProvider.kt"))
if "isNativeCore" in ep_src and "GoMobileNetShaperEngine()" in ep_src:
    ok("EngineProvider auto-detects netshaper-core.aar cleanly")
else:
    fail("EngineProvider still hardcodes MockNetShaperEngine")

# 5. TerminalScreen LazyColumn crash fix + seq auto-scroll key
term_src = read(os.path.join(ANDROID_ROOT, "app/src/main/java/com/netshaper/mobile/ui/screens/TerminalScreen.kt"))
if "BoxWithConstraints" in term_src and ".horizontalScroll(hScroll)" in term_src and "logs.lastOrNull()?.seq" in term_src:
    # Ensure horizontalScroll does not appear inside items(...)
    items_idx = term_src.find("items(items = logs")
    if items_idx != -1 and "horizontalScroll(" not in term_src[items_idx:]:
        ok("TerminalScreen wraps LazyColumn in finite-width outer horizontalScroll + keys on logs.lastOrNull()?.seq")
    else:
        fail("TerminalScreen still uses horizontalScroll inside LazyColumn item rows")
else:
    fail("TerminalScreen missing BoxWithConstraints / outer horizontalScroll / logs.lastOrNull()?.seq fix")

# 6. SecureTokenStore process-wide vaultLock + invalidation recovery + atomic commit()
vault_src = read(os.path.join(ANDROID_ROOT, "app/src/main/java/com/netshaper/mobile/security/SecureTokenStore.kt"))
for req_tok, msg in [
    ("vaultLock", "SecureTokenStore missing process-wide vaultLock"),
    ("KeyPermanentlyInvalidatedException", "SecureTokenStore missing KeyPermanentlyInvalidatedException handler"),
    ("AEADBadTagException", "SecureTokenStore missing AEADBadTagException handler"),
    ("deleteEntry(", "SecureTokenStore missing KeyStore alias deletion on invalidation"),
    (".commit()", "SecureTokenStore missing atomic .commit()"),
    ("isUserUnlocked", "SecureTokenStore missing Direct-Boot UserManager.isUserUnlocked check"),
]:
    if req_tok not in vault_src:
        fail(msg)
if not any("SecureTokenStore" in f for f in fails):
    ok("SecureTokenStore hardened with process-wide vaultLock, Direct-Boot check & KeyStore auto-recovery")

# 7. NetShaperRuntime & ViewModel & App/Activity Main-thread hygiene + ForegroundService guarantees
rt_src = read(os.path.join(ANDROID_ROOT, "app/src/main/java/com/netshaper/mobile/service/NetShaperRuntime.kt"))
if "MutableStateFlow(MobileSnapshot())" in rt_src and "initializeAsync(" in rt_src and "VpnBypassState" in rt_src:
    ok("NetShaperRuntime avoids static Main-thread JNI init and exposes VpnBypassState")
else:
    fail("NetShaperRuntime missing zero-Main-thread-JNI or VpnBypassState contract")

vm_src = read(os.path.join(ANDROID_ROOT, "app/src/main/java/com/netshaper/mobile/viewmodel/NetShaperViewModel.kt"))
if "Dispatchers.IO" in vm_src and "refreshReadinessStatus" in vm_src:
    ok("NetShaperViewModel offloads KeyStore & JNI operations onto Dispatchers.IO")
else:
    fail("NetShaperViewModel missing Dispatchers.IO KeyStore/JNI offloading")

fgs_src = read(os.path.join(ANDROID_ROOT, "app/src/main/java/com/netshaper/mobile/service/NetShaperForegroundService.kt"))
for req_tok, msg in [
    ("Mutex", "NetShaperForegroundService missing serviceMutex"),
    ("sessionGen", "NetShaperForegroundService missing sessionGen"),
    ("isUserUnlocked", "NetShaperForegroundService missing START_STICKY isUserUnlocked guard"),
    ("NOTIF_MIN_INTERVAL_BG_MS", "NetShaperForegroundService missing 30s background notification rate limit"),
    ("BACKGROUND_POLL_MS", "NetShaperForegroundService missing background poll throttle"),
    ("NetShaperActionReceiver", "NetShaperForegroundService notification actions must route through NetShaperActionReceiver"),
    ("PendingIntent.getBroadcast(", "NetShaperForegroundService notification actions must use PendingIntent.getBroadcast"),
    ("NetShaperRuntime.engine.stop()", "NetShaperForegroundService.onDestroy missing Go engine teardown"),
]:
    if req_tok not in fgs_src:
        fail(msg)
if "PendingIntent.getService(" in fgs_src:
    fail("NetShaperForegroundService must not use PendingIntent.getService in notification actions")
if "PendingIntent.getForegroundService(" in fgs_src:
    fail("NetShaperForegroundService must not use PendingIntent.getForegroundService in notification actions")
if not any("NetShaperForegroundService" in f for f in fails):
    ok("NetShaperForegroundService enforces Mutex/sessionGen, Direct-Boot guard, BroadcastReceiver actions & battery throttling")

ma_src = read(os.path.join(ANDROID_ROOT, "app/src/main/java/com/netshaper/mobile/MainActivity.kt"))
if "setAppForeground(" not in ma_src and "onResume()" in ma_src and "refreshReadinessStatus()" in ma_src:
    ok("MainActivity delegates foreground tracking to NetShaperApp & refreshes readiness onResume()")
else:
    fail("MainActivity must not duplicate setAppForeground() and must refresh readiness in onResume()")

oem_src = read(os.path.join(ANDROID_ROOT, "app/src/main/java/com/netshaper/mobile/oem/BatterySurvivalHelper.kt"))
oem_ok = True
for tok, msg in [
    ("ActivityNotFoundException", "BatterySurvivalHelper missing ActivityNotFoundException fallback"),
    ("SecurityException", "BatterySurvivalHelper missing SecurityException fallback"),
    ("PermissionReadinessState", "BatterySurvivalHelper missing PermissionReadinessState"),
    ("ACTION_APP_NOTIFICATION_SETTINGS", "BatterySurvivalHelper missing ACTION_APP_NOTIFICATION_SETTINGS"),
    ("OemVendor.HONOR", "BatterySurvivalHelper missing OemVendor.HONOR"),
    ("OemVendor.ONEPLUS", "BatterySurvivalHelper missing OemVendor.ONEPLUS"),
    ("OemVendor.TRANSSION", "BatterySurvivalHelper missing OemVendor.TRANSSION"),
    ("package_name", "BatterySurvivalHelper missing Xiaomi package_name extra"),
]:
    if tok not in oem_src:
        fail(msg)
        oem_ok = False
if not re.search(r"activityInfo\??\.permission", oem_src):
    fail("BatterySurvivalHelper missing activityInfo?.permission / activityInfo.permission guard")
    oem_ok = False
if oem_ok:
    ok("BatterySurvivalHelper provides PermissionReadinessState, HONOR/ONEPLUS/TRANSSION OEMs, activityInfo permission guard, Xiaomi package_name & crash-proof fallbacks")

# 8. Manifest, Flavor Isolation, ProGuard, Gradle, CI, and Play Store Compliance checks
man_src = read(os.path.join(ANDROID_ROOT, "app/src/main/AndroidManifest.xml"))
man_no_comments = re.sub(r"<!--.*?-->", "", man_src, flags=re.S)
if 'android:usesCleartextTraffic="false"' in man_no_comments and 'android:allowBackup="false"' in man_no_comments and 'android:label="${appName}"' in man_no_comments:
    ok("AndroidManifest.xml enforces usesCleartextTraffic=false, allowBackup=false, and flavor label placeholder")
else:
    fail("AndroidManifest.xml missing usesCleartextTraffic=false, allowBackup=false, or ${appName}")

if re.search(r'<receiver\b[^>]*android:name="\.service\.NetShaperActionReceiver"[^>]*android:exported="false"\s*/>', man_no_comments, re.S):
    ok("AndroidManifest.xml declares non-exported NetShaperActionReceiver with zero intent-filters")
else:
    fail("AndroidManifest.xml missing self-closing exported=\"false\" .service.NetShaperActionReceiver")

main_perms = re.findall(r"<uses-permission\b", man_no_comments)
if len(main_perms) == 6 and "REQUEST_IGNORE_BATTERY_OPTIMIZATIONS" not in man_no_comments:
    ok("src/main/AndroidManifest.xml declares strictly 6 <uses-permission> entries with 0 REQUEST_IGNORE_BATTERY_OPTIMIZATIONS")
else:
    fail(f"src/main/AndroidManifest.xml must declare strictly 6 <uses-permission> entries and 0 REQUEST_IGNORE_BATTERY_OPTIMIZATIONS (found {len(main_perms)})")

queries_match = re.search(r"<queries\b[^>]*>(.*?)</queries>", man_no_comments, re.S)
queries_block = queries_match.group(1) if queries_match else ""
query_pkgs = re.findall(r"<package\b", queries_block)
required_oem_pkgs = ("com.hihonor.systemmanager", "com.oneplus.security", "com.transsion.phonemaster")
if len(query_pkgs) == 13 and all(pkg in queries_block for pkg in required_oem_pkgs):
    ok("src/main/AndroidManifest.xml <queries> declares strictly 13 <package> entries including HONOR/OnePlus/Transsion")
else:
    fail(f"src/main/AndroidManifest.xml <queries> must declare 13 <package> entries including {required_oem_pkgs} (found {len(query_pkgs)})")

github_man_path = os.path.join(ANDROID_ROOT, "app/src/github/AndroidManifest.xml")
if os.path.exists(github_man_path) and "REQUEST_IGNORE_BATTERY_OPTIMIZATIONS" in re.sub(r"<!--.*?-->", "", read(github_man_path), flags=re.S):
    ok("src/github/AndroidManifest.xml declares REQUEST_IGNORE_BATTERY_OPTIMIZATIONS")
else:
    fail("src/github/AndroidManifest.xml missing or does not declare REQUEST_IGNORE_BATTERY_OPTIMIZATIONS")

play_man_path = os.path.join(ANDROID_ROOT, "app/src/play/AndroidManifest.xml")
play_man_clean = re.sub(r"<!--.*?-->", "", read(play_man_path), flags=re.S) if os.path.exists(play_man_path) else ""
if os.path.exists(play_man_path) and re.search(
    r'<uses-permission\b[^>]*(?:REQUEST_IGNORE_BATTERY_OPTIMIZATIONS[^>]*tools:node="remove"|tools:node="remove"[^>]*REQUEST_IGNORE_BATTERY_OPTIMIZATIONS)',
    play_man_clean,
    re.S,
):
    ok('src/play/AndroidManifest.xml strips REQUEST_IGNORE_BATTERY_OPTIMIZATIONS via tools:node="remove"')
else:
    fail('src/play/AndroidManifest.xml missing or does not strip REQUEST_IGNORE_BATTERY_OPTIMIZATIONS via tools:node="remove"')

battery_action_ok = True
allowed_battery_launcher = os.path.normpath(
    os.path.join(ANDROID_ROOT, "app/src/github/java/com/netshaper/mobile/oem/BatteryExemptionLauncher.kt")
)
for path in kt_files:
    norm_path = os.path.normpath(path)
    if norm_path == allowed_battery_launcher:
        continue
    rel = os.path.relpath(path, REPO_ROOT)
    for i, line in enumerate(read(path).splitlines(), 1):
        stripped_line = line.strip()
        if stripped_line.startswith(("//", "/*", "*")):
            continue
        if "ACTION_REQUEST_IGNORE_BATTERY_OPTIMIZATIONS" in line:
            fail(f"{rel}:{i}: ACTION_REQUEST_IGNORE_BATTERY_OPTIMIZATIONS is allowed ONLY in src/github/.../BatteryExemptionLauncher.kt")
            battery_action_ok = False
if battery_action_ok:
    ok("0 ACTION_REQUEST_IGNORE_BATTERY_OPTIMIZATIONS references in src/main or src/play Kotlin sources")

pg_src = read(os.path.join(ANDROID_ROOT, "app/proguard-rules.pro"))
pg_ok = True
for tok in (
    "-keepattributes InnerClasses,Signature,Exceptions",
    "EnclosingMethod",
    "SourceFile",
    "LineNumberTable",
    "-renamesourcefileattribute SourceFile",
    "native <methods>",
    "-keepclassmembers class mobilecore.**",
    "-keepclassmembers class go.**",
    "GoMobileNetShaperEngine",
    "NetShaperActionReceiver",
):
    if tok not in pg_src:
        fail(f"proguard-rules.pro missing {tok!r}")
        pg_ok = False
if pg_ok:
    ok("proguard-rules.pro preserves gomobile classes, native methods, R8 full-mode attributes, GoMobileNetShaperEngine & NetShaperActionReceiver")

def strip_line_comments(src, marker):
    return "\n".join(line.split(marker, 1)[0] for line in src.splitlines())


root_gradle_src = read(os.path.join(ANDROID_ROOT, "build.gradle.kts"))
root_gradle_code = strip_line_comments(re.sub(r"/\*.*?\*/", "", root_gradle_src, flags=re.S), "//")
if "8.9.1" in root_gradle_code:
    ok("android/build.gradle.kts pins AGP 8.9.1")
else:
    fail("android/build.gradle.kts must pin AGP 8.9.1")

gradle_src = read(os.path.join(ANDROID_ROOT, "app/build.gradle.kts"))
gradle_code = strip_line_comments(re.sub(r"/\*.*?\*/", "", gradle_src, flags=re.S), "//")
gradle_ok = True
if "abiFilters" in gradle_code:
    fail("app/build.gradle.kts sets abiFilters alongside splits.abi (hard AGP build error)")
    gradle_ok = False
for tok in (
    "compileSdk = 36",
    "targetSdk = 36",
    'flavorDimensions += "distribution"',
    "ALLOW_DIRECT_BATTERY_EXEMPTION",
    "providers.environmentVariable",
    "requireReleaseSigning",
    "enableV1Signing = false",
    "enableV2Signing = true",
    "enableV3Signing = true",
    "enableV4Signing = false",
    "isEnable = !isBundleBuild",
    "useLegacyPackaging = false",
    'val coreAar = file("libs/netshaper-core.aar")',
    "RELEASE_KEYSTORE_PATH",
):
    if tok not in gradle_code:
        fail(f"app/build.gradle.kts missing {tok!r}")
        gradle_ok = False
for flavor in ("github", "play"):
    if not re.search(rf'(?:create|register)\(\s*"{flavor}"\s*\)', gradle_code):
        fail(f"app/build.gradle.kts missing {flavor!r} product flavor")
        gradle_ok = False
if gradle_ok:
    ok("app/build.gradle.kts verified (SDK 36, github/play flavors, requireReleaseSigning, v2/v3 signing, bundle-aware ABI splits, useLegacyPackaging=false)")

ci_src = read(CI_WORKFLOW)
ci_code = strip_line_comments(ci_src, "#")
ci_ok = True
if re.search(r"\./gradlew|\bchmod\s+\+x\s+gradlew", ci_code):
    fail(".github/workflows/build-android.yml still references missing ./gradlew binary")
    ci_ok = False
if "go mod tidy" in ci_code:
    fail(".github/workflows/build-android.yml must not run go mod tidy in CI")
    ci_ok = False
for tok in (
    "gradle/actions/setup-gradle@v4",
    "gradle-version: '8.11.1'",
    "platforms;android-36",
    "build-tools;36.0.0",
    "ndk;28.2.13676358",
    "max-page-size=16384",
    "-trimpath",
    "-buildid=",
    "readelf",
    "-lW",
    "0x4000",
    "assembleGithubRelease",
    "bundlePlayRelease",
    "zipalign",
    "PAGE_ALIGNMENT_16K",
    "mapping.txt",
    "*.aab",
    "verify_static.py",
    "verify_mobile_parity.py",
    "verify_android_parity.py",
    "SHA256SUMS.txt",
):
    if tok not in ci_code:
        fail(f".github/workflows/build-android.yml missing {tok!r}")
        ci_ok = False
if ci_ok:
    ok(".github/workflows/build-android.yml passes all 7 CI gates, SDK 36/NDK 28.2, Gradle 8.11.1, 16KB ELF/zipalign/AAB checks, mapping.txt & SHA256SUMS")

compliance_path = os.path.join(REPO_ROOT, "docs/PLAY_STORE_COMPLIANCE.md")
if os.path.exists(compliance_path):
    comp_src = read(compliance_path)
    if "FOREGROUND_SERVICE_SPECIAL_USE" in comp_src and "Data Safety" in comp_src:
        ok("docs/PLAY_STORE_COMPLIANCE.md exists and documents FOREGROUND_SERVICE_SPECIAL_USE and Data Safety")
    else:
        fail("docs/PLAY_STORE_COMPLIANCE.md missing FOREGROUND_SERVICE_SPECIAL_USE or Data Safety sections")
else:
    fail("docs/PLAY_STORE_COMPLIANCE.md does not exist")

# 9. Cross-check mobilecore/ Phase-4 fixes
mob_ctrl = read(os.path.join(MOBILE_ROOT, "engine/controller.go"))
mob_dt = read(os.path.join(MOBILE_ROOT, "engine/devtunnel_transport.go"))
mob_dns = read(os.path.join(MOBILE_ROOT, "engine/dns_resolver.go"))
mob_pool = read(os.path.join(MOBILE_ROOT, "engine/tunnel_pool.go"))
mob_checks = [
    ("96 << 20" in mob_go, "mobilecore/mobile.go missing 96 MiB ceiling"),
    ("golang.org/x/crypto/x509roots/fallback" in mob_go, "mobilecore/mobile.go missing x509roots/fallback"),
    ("lifecycleMu" in mob_go, "mobilecore/mobile.go missing lifecycleMu"),
    ("processLogs" in mob_go, "mobilecore/mobile.go missing processLogs"),
    ("context.AfterFunc" in mob_dt, "mobilecore/engine/devtunnel_transport.go missing context.AfterFunc"),
    ("errDoHEndpointDown" in mob_dns, "mobilecore/engine/dns_resolver.go missing errDoHEndpointDown fast-fail"),
    ("0x64" in mob_dns, "mobilecore/engine/dns_resolver.go missing 64:ff9b::/96 NAT64 unwrap"),
    ("time.After(200" not in mob_pool, "mobilecore/engine/tunnel_pool.go still contains time.After(200...)"),
    ("time.After(250" not in mob_pool, "mobilecore/engine/tunnel_pool.go still contains time.After(250...)"),
    (bool(re.search(r"\bLogs\s+\*TerminalRingBuffer\b", mob_ctrl)), "mobilecore/engine/controller.go missing Logs override"),
]
mob_phase4_ok = True
for cond, msg in mob_checks:
    if not cond:
        fail(msg)
        mob_phase4_ok = False
if mob_phase4_ok:
    ok("mobilecore/ verified: 96 MiB ceiling, x509 fallback, lifecycleMu, processLogs, context.AfterFunc, NAT64/DoH, 0 idle polling spins")

# 10. Stage 3 + Stage 4 Apple-Minimal UI, Theme & STAGE2-RACE-01 Parity
ui_root = os.path.join(ANDROID_ROOT, "app/src/main/java/com/netshaper/mobile/ui")
theme_src = read(os.path.join(ui_root, "theme/Theme.kt"))
prefs_src = read(os.path.join(ANDROID_ROOT, "app/src/main/java/com/netshaper/mobile/security/AppPreferencesStore.kt"))
sheets_path = os.path.join(ui_root, "theme/NetShaperSheets.kt")
sheets_src = read(sheets_path) if os.path.exists(sheets_path) else ""
main_src = read(os.path.join(ui_root, "screens/MainScreen.kt"))
home_src = read(os.path.join(ui_root, "screens/HomeScreen.kt"))
acct_src = read(os.path.join(ui_root, "screens/AccountScreen.kt"))
help_path = os.path.join(ui_root, "screens/HelpScreen.kt")
help_src = read(help_path) if os.path.exists(help_path) else ""
wizard_src = read(os.path.join(ui_root, "screens/BatterySurvivalWizardSheet.kt"))

s34_ok = True

# 10.1 Dynamic Light/Dark theme contract in Theme.kt & AppPreferencesStore.kt
if (
    "LocalNetShaperColors" in theme_src
    and "NetShaperColorPalette" in theme_src
    and "enum class AppThemeMode" in prefs_src
    and "object NetShaperColors" not in theme_src
):
    ok("Stage 3 Theme.kt/AppPreferencesStore.kt define LocalNetShaperColors, NetShaperColorPalette, AppThemeMode with 0 object NetShaperColors")
else:
    fail("Stage 3 missing LocalNetShaperColors/NetShaperColorPalette/AppThemeMode or Theme.kt still contains object NetShaperColors")
    s34_ok = False

# 10.2 Zero HelpExclamationBadge, Modifier.blur(, rememberInfiniteTransition( across 4 main screens
screen_sources = {
    "MainScreen.kt": main_src,
    "HomeScreen.kt": home_src,
    "AccountScreen.kt": acct_src,
    "HelpScreen.kt": help_src,
}
banned_ui_ok = True
for sname, ssrc in screen_sources.items():
    for banned in ("HelpExclamationBadge", "Modifier.blur(", "rememberInfiniteTransition("):
        if banned in ssrc:
            fail(f"Stage 3/4 {sname} contains forbidden pattern {banned!r}")
            banned_ui_ok = False
            s34_ok = False
if banned_ui_ok:
    ok("Stage 3/4 screens (Main/Home/Account/Help) have 0 HelpExclamationBadge, 0 Modifier.blur(, 0 rememberInfiniteTransition(")

# 10.3 Tabular figures (tnum) across numeric screens and sheets
tnum_ok = True
for sname, ssrc in (
    ("HomeScreen.kt", home_src),
    ("TerminalScreen.kt", term_src),
    ("AccountScreen.kt", acct_src),
    ("NetShaperSheets.kt", sheets_src),
):
    if 'fontFeatureSettings = "tnum"' not in ssrc:
        fail(f"Stage 3 {sname} missing fontFeatureSettings = \"tnum\"")
        tnum_ok = False
        s34_ok = False
if tnum_ok:
    ok('Stage 3 fontFeatureSettings = "tnum" verified in HomeScreen, TerminalScreen, AccountScreen, and NetShaperSheets')

# 10.4 TerminalScreen SelectionContainer strictly inside item rows (after items(items = logs)
term_items_idx = term_src.find("items(items = logs")
if (
    term_items_idx != -1
    and "SelectionContainer" in term_src[term_items_idx:]
    and "BoxWithConstraints" in term_src
    and ".horizontalScroll(hScroll)" in term_src
    and "logs.lastOrNull()?.seq" in term_src
):
    ok("Stage 3 TerminalScreen places SelectionContainer strictly after items(items = logs alongside BoxWithConstraints/horizontalScroll/seq")
else:
    fail("Stage 3 TerminalScreen missing SelectionContainer after items(items = logs or outer scroll invariants")
    s34_ok = False

# 10.5 Stage 4 HelpScreen & MainTab.HELP onboarding tokens
help_ok = True
if not os.path.exists(help_path):
    fail("Stage 4 HelpScreen.kt does not exist")
    help_ok = False
    s34_ok = False
else:
    if not (re.search(r"enum\s+class\s+MainTab\b[^}]*\bHELP\b", vm_src, re.S) and "MainTab.HELP" in main_src):
        fail("Stage 4 MainTab.HELP missing from NetShaperViewModel.kt or MainScreen.kt")
        help_ok = False
        s34_ok = False
    for tok in ("github.com/signup", "github.com/codespaces/new", "glowing-space-7x4w9v2p", "v2rayNG"):
        if tok not in help_src:
            fail(f"Stage 4 HelpScreen.kt missing required onboarding token {tok!r}")
            help_ok = False
            s34_ok = False
if help_ok:
    ok("Stage 4 HelpScreen.kt + MainTab.HELP verified with GitHub signup/Codespaces/URL-anatomy/v2rayNG guide")

# 10.6 STAGE2-RACE-01, DialogWindowProvider, sheet/wizard/account polish invariants
polish_checks = [
    ("DialogWindowProvider" in sheets_src, "Stage 3 NetShaperSheets.kt missing DialogWindowProvider"),
    ("fromGoInitiatedStop" in fgs_src, "Phase 0 NetShaperForegroundService.kt missing STAGE2-RACE-01 fromGoInitiatedStop guard"),
    ("Color(0xFF101621)" not in wizard_src, "Stage 3 BatterySurvivalWizardSheet.kt still hardcodes Color(0xFF101621)"),
    (".imePadding(" not in sheets_src, "Stage 3 NetShaperSheets.kt must not use .imePadding("),
    ('"HTTP 403"' not in acct_src, 'Stage 4 AccountScreen.kt must not display raw "HTTP 403"'),
]
polish_ok = True
for cond, msg in polish_checks:
    if not cond:
        fail(msg)
        polish_ok = False
        s34_ok = False
if polish_ok:
    ok("Stage 3/4 polish & STAGE2-RACE-01 verified (DialogWindowProvider, fromGoInitiatedStop, 0 hardcoded wizard dark bg, 0 sheet imePadding, 0 raw HTTP 403)")

# 10.7 Strict >= 12.sp typography floor across all ui/**/*.kt files
ui_kt_files = collect_files(ui_root, (".kt",))
typo_ok = True
sub12_re = re.compile(r"fontSize\s*=\s*(?:[0-9]|1[01])\.sp\b")
for path in ui_kt_files:
    rel = os.path.relpath(path, REPO_ROOT)
    for i, line in enumerate(read(path).splitlines(), 1):
        stripped_line = line.strip()
        if stripped_line.startswith(("//", "/*", "*")):
            continue
        if sub12_re.search(line):
            fail(f"{rel}:{i}: sub-12.sp typography violation ({stripped_line})")
            typo_ok = False
            s34_ok = False
if typo_ok:
    ok(f"Stage 3 strict >= 12.sp typography floor verified across {len(ui_kt_files)} ui/**/*.kt files")

print()
print("RESULT:", "PASS" if not fails else f"FAIL ({len(fails)} problems)")
sys.exit(1 if fails else 0)
