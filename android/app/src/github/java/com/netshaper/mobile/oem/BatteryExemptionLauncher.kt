package com.netshaper.mobile.oem

import android.annotation.SuppressLint
import android.content.Context
import android.content.Intent
import android.net.Uri
import android.provider.Settings

/**
 * GitHub sideload flavor: launches the direct 1-tap system battery optimization exemption dialog.
 * Strictly isolated to src/github/ so zero references compile into Play Store DEX bytecode.
 */
internal object BatteryExemptionLauncher {
    @SuppressLint("BatteryLife")
    fun launchDirectExemption(context: Context): Boolean {
        val direct = Intent(Settings.ACTION_REQUEST_IGNORE_BATTERY_OPTIMIZATIONS).apply {
            data = Uri.parse("package:${context.packageName}")
            addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
        }
        return BatterySurvivalHelper.launchIfResolvable(context, direct)
    }
}
