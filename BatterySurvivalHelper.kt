package com.netshaper.mobile.oem

import android.Manifest
import android.content.ActivityNotFoundException
import android.content.ComponentName
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.net.Uri
import android.os.Build
import android.os.PowerManager
import android.provider.Settings
import androidx.core.app.NotificationManagerCompat
import androidx.core.content.ContextCompat
import com.netshaper.mobile.BuildConfig
import com.netshaper.mobile.engine.VpnBypassState
import java.util.Locale

enum class OemVendor(val displayName: String) {
    HUAWEI("Huawei EMUI / HarmonyOS"),
    HONOR("Honor (MagicOS)"),
    XIAOMI("Xiaomi MIUI / HyperOS"),
    SAMSUNG("Samsung OneUI"),
    ONEPLUS("OnePlus (OxygenOS)"),
    OPPO("Oppo / Realme ColorOS"),
    VIVO("Vivo / iQOO FuntouchOS"),
    TRANSSION("Tecno / Infinix / itel (HiOS / XOS)"),
    GENERIC("Android (AOSP / Pixel)")
}

data class PermissionReadinessState(
    val notificationsGranted: Boolean = true,
    val canPromptPostNotifications: Boolean = false,
    val batteryOptimizationIgnored: Boolean = false,
    val vpnBypassState: VpnBypassState = VpnBypassState.NO_VPN,
    val oemVendor: OemVendor = OemVendor.GENERIC,
    val appPackageId: String = BuildConfig.APPLICATION_ID
) {
    val allCriticalReady: Boolean
        get() = notificationsGranted &&
            batteryOptimizationIgnored &&
            vpnBypassState != VpnBypassState.ROUTING_LOOP_DETECTED
}

object BatterySurvivalHelper {

    fun detectOemVendor(): OemVendor {
        val fp = "${Build.MANUFACTURER} ${Build.BRAND}".lowercase(Locale.US)
        return when {
            fp.contains("honor") -> OemVendor.HONOR
            fp.contains("huawei") -> OemVendor.HUAWEI
            fp.contains("xiaomi") || fp.contains("redmi") || fp.contains("poco") -> OemVendor.XIAOMI
            fp.contains("samsung") -> OemVendor.SAMSUNG
            fp.contains("oneplus") -> OemVendor.ONEPLUS
            fp.contains("oppo") || fp.contains("realme") -> OemVendor.OPPO
            fp.contains("vivo") || fp.contains("iqoo") -> OemVendor.VIVO
            fp.contains("tecno") || fp.contains("infinix") || fp.contains("itel") || fp.contains("transsion") -> OemVendor.TRANSSION
            else -> OemVendor.GENERIC
        }
    }

    fun inspectReadiness(
        context: Context,
        vpnBypassState: VpnBypassState = VpnBypassState.NO_VPN
    ): PermissionReadinessState {
        val appCtx = context.applicationContext
        val runtimeGranted = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            ContextCompat.checkSelfPermission(
                appCtx,
                Manifest.permission.POST_NOTIFICATIONS
            ) == PackageManager.PERMISSION_GRANTED
        } else {
            true
        }
        val osNotifsEnabled = runCatching {
            NotificationManagerCompat.from(appCtx).areNotificationsEnabled()
        }.getOrDefault(true)

        return PermissionReadinessState(
            notificationsGranted = runtimeGranted && osNotifsEnabled,
            canPromptPostNotifications = Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU && !runtimeGranted,
            batteryOptimizationIgnored = isIgnoringBatteryOptimizations(appCtx),
            vpnBypassState = vpnBypassState,
            oemVendor = detectOemVendor(),
            appPackageId = BuildConfig.APPLICATION_ID
        )
    }

    fun isIgnoringBatteryOptimizations(context: Context): Boolean {
        val pm = context.getSystemService(Context.POWER_SERVICE) as? PowerManager ?: return false
        return runCatching { pm.isIgnoringBatteryOptimizations(context.packageName) }.getOrDefault(false)
    }

    fun openNotificationSettings(context: Context): Boolean {
        val specific = Intent(Settings.ACTION_APP_NOTIFICATION_SETTINGS).apply {
            putExtra(Settings.EXTRA_APP_PACKAGE, context.packageName)
            addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
        }
        if (launchIfResolvable(context, specific)) return true
        return openAppDetailsSettings(context)
    }

    fun requestIgnoreBatteryOptimizations(context: Context): Boolean {
        if (BatteryExemptionLauncher.launchDirectExemption(context)) return true

        val fallback = Intent(Settings.ACTION_IGNORE_BATTERY_OPTIMIZATION_SETTINGS).apply {
            addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
        }
        if (launchIfResolvable(context, fallback)) return true

        return openAppDetailsSettings(context)
    }

    fun openOemBackgroundSettings(context: Context, vendor: OemVendor = detectOemVendor()): Boolean {
        val candidates = when (vendor) {
            OemVendor.HUAWEI -> listOf(
                componentIntent("com.huawei.systemmanager", "com.huawei.systemmanager.startupmgr.ui.StartupNormalAppListActivity"),
                componentIntent("com.huawei.systemmanager", "com.huawei.systemmanager.optimize.process.ProtectActivity"),
                componentIntent("com.huawei.systemmanager", "com.huawei.systemmanager.appcontrol.activity.StartupAppControlActivity")
            )
            OemVendor.HONOR -> listOf(
                componentIntent("com.hihonor.systemmanager", "com.hihonor.systemmanager.startupmgr.ui.StartupNormalAppListActivity"),
                componentIntent("com.hihonor.systemmanager", "com.hihonor.systemmanager.appcontrol.activity.StartupAppControlActivity"),
                componentIntent("com.huawei.systemmanager", "com.huawei.systemmanager.startupmgr.ui.StartupNormalAppListActivity")
            )
            OemVendor.XIAOMI -> listOf(
                componentIntent("com.miui.securitycenter", "com.miui.permcenter.autostart.AutoStartManagementActivity"),
                componentIntent("com.miui.powerkeeper", "com.miui.powerkeeper.ui.HiddenAppsConfigActivity").apply {
                    putExtra("package_name", context.packageName)
                    putExtra("package_label", "NetShaper")
                }
            )
            OemVendor.SAMSUNG -> listOf(
                componentIntent("com.samsung.android.lool", "com.samsung.android.sm.battery.ui.BatteryActivity"),
                componentIntent("com.samsung.android.sm", "com.samsung.android.sm.battery.ui.BatteryActivity"),
                componentIntent("com.samsung.android.lool", "com.samsung.android.sm.ui.battery.BatteryActivity")
            )
            OemVendor.ONEPLUS -> listOf(
                componentIntent("com.oplus.battery", "com.oplus.powermanager.fuelgaue.PowerUsageModelActivity"),
                componentIntent("com.oneplus.security", "com.oneplus.security.chainlaunch.view.ChainLaunchAppListActivity"),
                componentIntent("com.coloros.safecenter", "com.coloros.safecenter.permission.startup.StartupAppListActivity")
            )
            OemVendor.OPPO -> listOf(
                componentIntent("com.coloros.safecenter", "com.coloros.safecenter.permission.startup.StartupAppListActivity"),
                componentIntent("com.coloros.safecenter", "com.coloros.safecenter.startupapp.StartupAppListActivity"),
                componentIntent("com.oplus.battery", "com.oplus.powermanager.fuelgaue.PowerUsageModelActivity")
            )
            OemVendor.VIVO -> listOf(
                componentIntent("com.iqoo.secure", "com.iqoo.secure.ui.phoneoptimize.BgStartUpManager"),
                componentIntent("com.vivo.permissionmanager", "com.vivo.permissionmanager.activity.BgStartUpManagerActivity")
            )
            OemVendor.TRANSSION -> listOf(
                componentIntent("com.transsion.phonemaster", "com.cyin.himgr.autostart.AutoStartActivity"),
                componentIntent("com.transsion.phonemaster", "com.cyin.himgr.applicationmanager.view.activities.AutoStartActivity"),
                componentIntent("com.transsion.phonemaster", "com.transsion.phonemaster.startupmanager.StartupManagerActivity")
            )
            OemVendor.GENERIC -> emptyList()
        }

        for (intent in candidates) {
            if (launchIfResolvable(context, intent)) return true
        }
        return openAppDetailsSettings(context)
    }

    fun openAppDetailsSettings(context: Context): Boolean {
        val intent = Intent(Settings.ACTION_APPLICATION_DETAILS_SETTINGS).apply {
            data = Uri.parse("package:${context.packageName}")
            addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
        }
        return launchIfResolvable(context, intent)
    }

    fun openExternalBrowser(context: Context, url: String): Boolean {
        val intent = Intent(Intent.ACTION_VIEW, Uri.parse(url)).apply {
            addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
        }
        return launchIfResolvable(context, intent)
    }

    private fun componentIntent(pkg: String, cls: String): Intent = Intent().apply {
        component = ComponentName(pkg, cls)
        addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
    }

    internal fun launchIfResolvable(context: Context, intent: Intent): Boolean {
        return try {
            val pm = context.packageManager
            val resolved = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                pm.resolveActivity(intent, PackageManager.ResolveInfoFlags.of(0L))
            } else {
                @Suppress("DEPRECATION")
                pm.resolveActivity(intent, 0)
            }
            val activityInfo = resolved?.activityInfo ?: return false
            if (!activityInfo.exported) return false
            val reqPerm = activityInfo.permission
            if (!reqPerm.isNullOrBlank() &&
                ContextCompat.checkSelfPermission(context, reqPerm) != PackageManager.PERMISSION_GRANTED
            ) {
                return false
            }
            context.startActivity(intent)
            true
        } catch (_: ActivityNotFoundException) {
            false
        } catch (_: SecurityException) {
            false
        } catch (_: Throwable) {
            false
        }
    }
}
