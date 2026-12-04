# NetShaper Android — Google Play Store & Distribution Compliance Guide

This document provides reviewer-ready, copy-pasteable declarations and release engineering procedures for publishing **NetShaper** (`com.netshaper.mobile`) to Google Play and GitHub Releases.

---

## 1. Distribution Flavor Matrix (`playRelease` vs `githubRelease`)

Both flavors share the exact same `applicationId = "com.netshaper.mobile"`, core Go engine (`netshaper-core.aar`), and UI, differing strictly in battery-exemption permission policy and packaging format:

| Dimension | `playRelease` (Google Play) | `githubRelease` (GitHub Releases / Direct) |
| :--- | :--- | :--- |
| **Application ID** | `com.netshaper.mobile` | `com.netshaper.mobile` |
| **Artifact Format** | Android App Bundle (`app-play-release.aab`) | Universal + ABI-Split APKs (`arm64-v8a`, `armeabi-v7a`, `x86_64`, `universal`) |
| **Declared Permissions** | **6** (`INTERNET`, `ACCESS_NETWORK_STATE`, `FOREGROUND_SERVICE`, `FOREGROUND_SERVICE_SPECIAL_USE`, `POST_NOTIFICATIONS`, `WAKE_LOCK`) | **7** (the 6 base permissions + `REQUEST_IGNORE_BATTERY_OPTIMIZATIONS`) |
| **Battery Exemption UX** | Play-compliant: opens system `ACTION_IGNORE_BATTERY_OPTIMIZATION_SETTINGS` list (`ALLOW_DIRECT_BATTERY_EXEMPTION = false`; `tools:node="remove"` strips the permission at merge time) | Direct system prompt via `ACTION_REQUEST_IGNORE_BATTERY_OPTIMIZATIONS` (`ALLOW_DIRECT_BATTERY_EXEMPTION = true`) with graceful settings fallback |
| **Signing Scheme** | JAR-signed `.aab` with Publisher Upload Key (Play App Signing re-signs delivered APKs) | APK Signature Scheme **v2 + v3** (`enableV1Signing = false`, `enableV2Signing = true`, `enableV3Signing = true`, `enableV4Signing = false`) |
| **16 KB Page Alignment** | `PAGE_ALIGNMENT_16K` verified via `bundletool dump config` | `zipalign -c -P 16 -v 4` verified on every release APK |
| **R8 / ProGuard Mapping** | `mapping/playRelease/mapping.txt` uploaded to Play Console | `mapping/githubRelease/mapping.txt` archived in CI |

---

## 2. Play Console `FOREGROUND_SERVICE_SPECIAL_USE` Declaration & Demo Video Script

### 2.1 Copy-Paste Declaration for Google Play Console

> **App Content → Foreground service permissions → `specialUse`**

```text
NetShaper operates a user-initiated local SOCKS5 proxy server (bound strictly to loopback 127.0.0.1:1080) that tunnels traffic over encrypted, multiplexed SSH/WebSocket connections to the user's own GitHub Codespaces via Microsoft Dev Tunnels.

Why FOREGROUND_SERVICE_SPECIAL_USE is required:
1. Why VpnService cannot be used: NetShaper is specifically engineered to act as a local upstream proxy for companion VPN clients (such as v2rayNG). Android permits only one active VpnService per device at any time; claiming VpnService would terminate the user's VPN client and break the core workflow.
2. Why dataSync cannot be used: On Android 15+ (API 35+), dataSync foreground services are capped at a 6-hour rolling execution timeout, which would abruptly sever active user-controlled proxy sessions and drop in-progress developer/SSH/tunnel connections.
3. User visibility & control: The service starts exclusively when the user taps "Start Server" and remains visible at all times via an ongoing notification displaying live status, throughput, an optional Doze-proof Auto-Disconnect Timer, and direct one-tap notification actions ("Stop Server", "Keep On", and "Cancel") so the user can terminate or extend the session at any moment.
```

### 2.2 5-Step Reviewer Demo Video Script (~35 Seconds)

Record a single uncut screen recording (MP4, 720p/1080p) showing the exact user journey:

1. **0:00–0:06 — Launch & Home Screen**: Open NetShaper; show the idle Home screen displaying `127.0.0.1:1080` and the configured Dev Tunnel / Codespace target.
2. **0:06–0:13 — User-Initiated Start**: Tap **Start Server**; show the connection transitioning to **Running** with live worker status and throughput counters.
3. **0:13–0:21 — Persistent Foreground Notification**: Pull down the Android notification shade; show the active NetShaper ongoing notification with live telemetry and visible action buttons (`Stop Server`, `Keep On`, `Cancel`).
4. **0:21–0:28 — Background Continuity & Companion Use**: Return to the Android home screen or open a companion client (`v2rayNG` / browser) while the notification remains visible, demonstrating uninterrupted local SOCKS5 loopback operation without claiming `VpnService`.
5. **0:28–0:35 — User-Initiated Stop**: Pull down the notification shade and tap **Stop Server** (or return to NetShaper and tap **Stop**); confirm the foreground service and notification dismiss immediately.

---

## 3. Play Console Data Safety Form Matrix

NetShaper is a **Zero-GMS, Zero-Firebase, Zero-Telemetry** open-source client.

| Play Console Data Safety Question | Answer | Technical Justification |
| :--- | :--- | :--- |
| **Does your app collect or share any of the required user data types?** | **No** | Zero analytics SDKs, zero ads, zero Crashlytics, zero Google Play Services (`com.google.android.gms`), and zero Firebase. |
| **Data Collected** | **None** | All proxy traffic flows directly between the user's device and the user's own GitHub Codespace / Microsoft Dev Tunnel; NetShaper operates no backend servers. |
| **Data Shared with Third Parties** | **None** | No user data is transmitted to any NetShaper-controlled or third-party analytics endpoint. |
| **Is all user data encrypted in transit?** | **Yes** | All external connections use TLS 1.3 (GitHub OAuth & Dev Tunnels WebSocket) and SSH transport encryption (`android:usesCleartextTraffic="false"` enforced). |
| **Local Credential Storage** | **Hardware-backed Encryption** | The user's GitHub OAuth device token is stored strictly on-device in `AndroidKeyStore` using `AES-256-GCM` (`SecureTokenStore`), with `android:allowBackup="false"`, `backup_rules.xml`, and `data_extraction_rules.xml` preventing cloud or ADB extraction. |
| **Can users request or perform data deletion?** | **Yes (On-device, Immediate)** | Tapping **Sign Out** in Account Settings atomically wipes the encrypted token and KeyStore entry; clearing app storage or uninstalling removes all local preferences and ring-buffer logs. |

---

## 4. Publisher Signing Keystore, Play App Signing & GitHub Secrets Setup

### 4.1 Generate the Publisher Release Keystore (4096-bit RSA, 25-Year Validity)

Run locally on a trusted machine and back up `release.jks` securely offline (never commit to git):

```bash
keytool -genkeypair -v \
  -keystore release.jks \
  -alias netshaper \
  -keyalg RSA \
  -keysize 4096 \
  -validity 9125
```

### 4.2 Base64-Encode the Keystore for GitHub Actions

**Linux / macOS:**
```bash
base64 -w 0 release.jks > release.jks.b64
```

**Windows (PowerShell):**
```powershell
[Convert]::ToBase64String([IO.File]::ReadAllBytes("release.jks")) | Set-Content -NoNewline release.jks.b64
```

### 4.3 Configure the 4 GitHub Repository Secrets

In GitHub → **Settings → Secrets and variables → Actions → New repository secret**, add:

| Secret Name | Value |
| :--- | :--- |
| `RELEASE_KEYSTORE_BASE64` | Single-line Base64 contents of `release.jks` |
| `RELEASE_KEYSTORE_PASSWORD` | Keystore password chosen during `keytool -genkeypair` |
| `RELEASE_KEY_ALIAS` | `netshaper` (or the alias passed to `-alias`) |
| `RELEASE_KEY_PASSWORD` | Key password chosen during `keytool -genkeypair` |

> **Fail-Fast Guarantee:** Tagged builds (`refs/tags/v*`) and builds with a configured keystore automatically pass `-PrequireReleaseSigning=true` to Gradle, aborting the build if signing credentials are missing or invalid.

### 4.4 Play App Signing & R8 Mapping Upload

1. In Google Play Console, enroll `com.netshaper.mobile` in **Play App Signing** (Google manages the app signing key; `release.jks` acts as your **Upload Key**).
2. Upload `app-play-release.aab` from the `netshaper-android-artifacts` CI artifact bundle.
3. Under **App bundle explorer → Downloads / Deobfuscation files**, upload `android/app/build/outputs/mapping/playRelease/mapping.txt` for each release version so Play Console crash/ANR stack traces are deobfuscated automatically.

---

## 5. 16 KB Page-Size & Antivirus Clean-Reputation Summary

NetShaper satisfies Android 15/16 (API 35/36) 16 KB memory page-size requirements and avoids heuristic AV / Play Protect false positives:

- **NDK 28.2 & 16 KB ELF Linker Flags**: Native Go/JNI libraries (`libgojni.so` for `arm64-v8a` and `x86_64`) are compiled with Android NDK `28.2.13676358` and `CGO_LDFLAGS="-O2 -Wl,-z,max-page-size=16384 -Wl,-z,common-page-size=16384"`.
- **Per-Segment ELF Verification (CI Gate 5)**: Every `PT_LOAD` segment in `arm64-v8a` and `x86_64` `libgojni.so` is verified via `readelf -lW` to have alignment `>= 0x4000`, with `GNU_RELRO` preserved.
- **Uncompressed 16 KB-Aligned Packaging (CI Gate 7)**: `useLegacyPackaging = false`, every GitHub release APK passes `zipalign -c -P 16 -v 4`, and the Play `.aab` is verified via `bundletool-all-1.17.2.jar dump config` to declare `PAGE_ALIGNMENT_16K` (with zero `PAGE_ALIGNMENT_4K`).
- **Reproducible, Unpacked Binaries**: Built with `GOFLAGS="-buildvcs=false"` and `gomobile bind -trimpath -ldflags="-s -w -buildid="` with **zero** binary packers, UPX, or dynamic `DexClassLoader`.
- **Zero High-Risk / Banned Permissions**: Verified across source, merged Play manifest, APKs (`aapt2 dump permissions`), and `.aab` (`bundletool dump manifest`) to contain zero `SCHEDULE_EXACT_ALARM`, `USE_EXACT_ALARM`, `QUERY_ALL_PACKAGES`, `SYSTEM_ALERT_WINDOW`, `RECEIVE_BOOT_COMPLETED`, `BIND_VPN_SERVICE`, `BIND_ACCESSIBILITY_SERVICE`, `REQUEST_INSTALL_PACKAGES`, or `READ_LOGS`.
