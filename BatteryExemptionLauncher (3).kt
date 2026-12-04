package com.netshaper.mobile.oem

import android.content.Context

/**
 * Google Play flavor: intentionally no-ops the direct battery exemption intent so it never
 * enters playDebug/playRelease DEX. Caller immediately falls through to Play-compliant
 * Settings.ACTION_IGNORE_BATTERY_OPTIMIZATION_SETTINGS.
 */
internal object BatteryExemptionLauncher {
    fun launchDirectExemption(@Suppress("UNUSED_PARAMETER") context: Context): Boolean = false
}
