package com.netshaper.mobile.ui.screens

import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.LocalLayoutDirection
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.LayoutDirection
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.netshaper.mobile.BuildConfig
import com.netshaper.mobile.engine.VpnBypassState
import com.netshaper.mobile.oem.BatterySurvivalHelper
import com.netshaper.mobile.oem.OemVendor
import com.netshaper.mobile.oem.PermissionReadinessState
import com.netshaper.mobile.ui.theme.ControlRadius
import com.netshaper.mobile.ui.theme.InnerRadius
import com.netshaper.mobile.ui.theme.NetShaperBottomSheet
import com.netshaper.mobile.ui.theme.NetShaperTheme
import com.netshaper.mobile.ui.theme.tintAlpha

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun BatterySurvivalWizardSheet(
    readiness: PermissionReadinessState,
    onRequestNotifications: () -> Unit,
    onCopyPackageId: (String) -> Unit,
    onRefreshStatus: () -> Unit,
    onDismiss: () -> Unit
) {
    val context = LocalContext.current
    val colors = NetShaperTheme.colors

    NetShaperBottomSheet(onDismissRequest = onDismiss) {
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .verticalScroll(rememberScrollState())
                .padding(horizontal = 20.dp, vertical = 8.dp),
            verticalArrangement = Arrangement.spacedBy(12.dp)
        ) {
            Text(
                text = "Permissions & Survival Wizard",
                fontSize = 18.sp,
                fontWeight = FontWeight.Bold,
                color = colors.textPrimary
            )
            Text(
                text = "Detected Device: ${readiness.oemVendor.displayName}",
                fontSize = 12.sp,
                color = colors.accentBlue,
                fontWeight = FontWeight.SemiBold
            )

            // Step 1: Persistent Foreground Service Notifications (API 33+ runtime + permanent-denial fallback)
            WizardStepCard(
                step = "Step 1 · Persistent Status Notification",
                status = if (readiness.notificationsGranted) "GRANTED ✓" else "ACTION NEEDED",
                statusColor = if (readiness.notificationsGranted) colors.statusGreen else colors.statusAmber,
                instructions = listOf(
                    "Keeps NetShaper visible as an active specialUse service notification with 1-tap Copy URI & Stop controls.",
                    "Zero Restricted-Settings permissions required — works cleanly from Android 8 through Android 15."
                ),
                buttonLabel = if (readiness.notificationsGranted) {
                    "Notification Settings (Enabled ✓)"
                } else if (readiness.canPromptPostNotifications) {
                    "Grant Notification Permission"
                } else {
                    "Open App Notification Settings"
                },
                onClick = {
                    onRequestNotifications()
                    onRefreshStatus()
                }
            )

            // Step 2: Standard Android Doze Battery Optimization Exemption
            val step2Instructions = if (BuildConfig.ALLOW_DIRECT_BATTERY_EXEMPTION) {
                listOf(
                    "Exempt NetShaper from Android Doze so the local 127.0.0.1:1080 SOCKS5 proxy survives screen-off periods alongside v2rayNG."
                )
            } else {
                listOf(
                    "Tap 'All apps' → find NetShaper → select 'Don't optimize' or 'Unrestricted' so Android Doze won't pause the local proxy."
                )
            }
            WizardStepCard(
                step = "Step 2 · Android Battery Exemption",
                status = if (readiness.batteryOptimizationIgnored) "UNRESTRICTED ✓" else "OPTIMIZED",
                statusColor = if (readiness.batteryOptimizationIgnored) colors.statusGreen else colors.statusAmber,
                instructions = step2Instructions,
                buttonLabel = if (readiness.batteryOptimizationIgnored) {
                    "Battery Optimization Unrestricted ✓"
                } else if (BuildConfig.ALLOW_DIRECT_BATTERY_EXEMPTION) {
                    "Disable Battery Optimization"
                } else {
                    "Open Battery Optimization Settings"
                },
                onClick = {
                    BatterySurvivalHelper.requestIgnoreBatteryOptimizations(context)
                    onRefreshStatus()
                }
            )

            // Step 3: OEM-Specific PowerGenie / MagicOS / MIUI / OneUI / OxygenOS / ColorOS / FuntouchOS / HiOS Survival Steps
            val (oemTitle, oemSteps, oemBtn) = when (readiness.oemVendor) {
                OemVendor.HUAWEI -> Triple(
                    "Step 3 · Huawei EMUI / HarmonyOS PowerGenie",
                    listOf(
                        "1. Open App Launch -> locate NetShaper",
                        "2. Toggle OFF 'Manage automatically' to Manage Manually",
                        "3. Enable Auto-launch, Secondary launch, and Run in background"
                    ),
                    "Open Huawei App Launch Settings"
                )
                OemVendor.HONOR -> Triple(
                    "Step 3 · Honor MagicOS App Launch",
                    listOf(
                        "1. Open App Launch -> locate NetShaper",
                        "2. Toggle OFF 'Manage automatically' to Manage Manually",
                        "3. Enable Auto-launch, Secondary launch, and Run in background"
                    ),
                    "Open Honor App Launch Settings"
                )
                OemVendor.XIAOMI -> Triple(
                    "Step 3 · Xiaomi MIUI / HyperOS AutoStart",
                    listOf(
                        "1. Open Autostart and enable NetShaper",
                        "2. Set Battery Saver to 'No restrictions'",
                        "3. Lock NetShaper in Recents so memory cleaner keeps 127.0.0.1:1080 alive"
                    ),
                    "Open Xiaomi AutoStart Settings"
                )
                OemVendor.SAMSUNG -> Triple(
                    "Step 3 · Samsung OneUI & Auto Blocker Notes",
                    listOf(
                        "1. App Info -> Battery -> select 'Unrestricted'",
                        "2. Device Care -> Battery -> Never sleeping apps -> add NetShaper",
                        "3. Sideloading on OneUI 6.1+: if Auto Blocker prompts once, tap 'Install anyway' (APK uses zero accessibility or hidden permissions)."
                    ),
                    "Open Samsung Battery Settings"
                )
                OemVendor.ONEPLUS -> Triple(
                    "Step 3 · OnePlus OxygenOS Battery",
                    listOf(
                        "1. Battery Usage -> allow Background activity and Foreground activity",
                        "2. Enable Auto-launch so the local SOCKS5 proxy restarts cleanly"
                    ),
                    "Open OnePlus Battery Settings"
                )
                OemVendor.OPPO -> Triple(
                    "Step 3 · Oppo / Realme ColorOS",
                    listOf(
                        "1. Battery -> App Battery Management -> allow Foreground & Background activity",
                        "2. Enable Auto-launch so background tunnel restarts cleanly"
                    ),
                    "Open ColorOS Background Settings"
                )
                OemVendor.VIVO -> Triple(
                    "Step 3 · Vivo / iQOO FuntouchOS",
                    listOf(
                        "1. Background Power Consumption -> select 'High background power usage'",
                        "2. Enable Autostart in iManager if listed"
                    ),
                    "Open Vivo Background Settings"
                )
                OemVendor.TRANSSION -> Triple(
                    "Step 3 · Tecno / Infinix / itel Phone Master",
                    listOf(
                        "1. Open Phone Master -> Auto-start Management -> enable NetShaper",
                        "2. Battery Optimization -> allow NetShaper to run unrestricted in background"
                    ),
                    "Open Phone Master Settings"
                )
                OemVendor.GENERIC -> Triple(
                    "Step 3 · Background Battery Policy",
                    listOf(
                        "1. Open App Info -> App Battery Usage -> select 'Unrestricted'",
                        "2. Ensure 'Pause app activity if unused' is disabled"
                    ),
                    "Open App Info Settings"
                )
            }

            WizardStepCard(
                step = oemTitle,
                status = "RECOMMENDED",
                statusColor = colors.accentBlue,
                instructions = oemSteps,
                buttonLabel = oemBtn,
                onClick = {
                    BatterySurvivalHelper.openOemBackgroundSettings(context, readiness.oemVendor)
                    onRefreshStatus()
                }
            )

            // Step 4: v2rayNG Per-App Bypass Reminder with live BuildConfig package ID
            val (vpnStatus, vpnColor) = when (readiness.vpnBypassState) {
                VpnBypassState.ROUTING_LOOP_DETECTED -> "LOOP DETECTED" to colors.statusRed
                VpnBypassState.VPN_BYPASSED_SAFE -> "BYPASSED SAFE ✓" to colors.statusGreen
                VpnBypassState.NO_VPN -> "CRITICAL" to colors.accentBlue
            }

            Column(
                modifier = Modifier
                    .fillMaxWidth()
                    .clip(RoundedCornerShape(InnerRadius))
                    .background(colors.glassSurface1)
                    .border(
                        1.dp,
                        if (readiness.vpnBypassState == VpnBypassState.ROUTING_LOOP_DETECTED) {
                            colors.statusRed
                        } else {
                            colors.glassBorder
                        },
                        RoundedCornerShape(InnerRadius)
                    )
                    .padding(14.dp),
                verticalArrangement = Arrangement.spacedBy(8.dp)
            ) {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Text(
                        text = "Step 4 · v2rayNG Routing-Loop Prevention",
                        fontSize = 13.sp,
                        fontWeight = FontWeight.SemiBold,
                        color = colors.textPrimary,
                        modifier = Modifier.weight(1f)
                    )
                    Text(
                        text = vpnStatus,
                        fontSize = 12.sp,
                        fontWeight = FontWeight.Bold,
                        color = vpnColor,
                        modifier = Modifier
                            .clip(RoundedCornerShape(6.dp))
                            .background(vpnColor.copy(alpha = tintAlpha(colors.isDark)))
                            .padding(horizontal = 6.dp, vertical = 2.dp)
                    )
                }

                CompositionLocalProvider(LocalLayoutDirection provides LayoutDirection.Ltr) {
                    Text(
                        text = "Target Package ID: ${readiness.appPackageId}",
                        fontFamily = FontFamily.Monospace,
                        fontSize = 12.sp,
                        color = colors.accentBlue
                    )
                }

                listOf(
                    "1. In v2rayNG -> Settings -> Per-app Proxy -> enable 'Bypass mode'.",
                    "2. Check '${readiness.appPackageId}' so NetShaper's outer Dev Tunnels TLS traffic goes directly to Wi-Fi/Cellular.",
                    "3. Import NetShaper's SOCKS5 URI (socks://127.0.0.1:1080#NetShaper)."
                ).forEach { line ->
                    Text(
                        text = line,
                        fontSize = 12.sp,
                        lineHeight = 17.sp,
                        color = colors.textSecondary
                    )
                }

                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(8.dp)
                ) {
                    Button(
                        onClick = { onCopyPackageId(readiness.appPackageId) },
                        modifier = Modifier
                            .weight(1f)
                            .height(40.dp),
                        shape = RoundedCornerShape(ControlRadius),
                        colors = ButtonDefaults.buttonColors(
                            containerColor = colors.btnPrimaryBg,
                            contentColor = Color.White
                        )
                    ) {
                        Text(text = "Copy Package ID", fontSize = 12.sp, fontWeight = FontWeight.SemiBold)
                    }
                    Button(
                        onClick = { BatterySurvivalHelper.openAppDetailsSettings(context) },
                        modifier = Modifier
                            .weight(1f)
                            .height(40.dp),
                        shape = RoundedCornerShape(ControlRadius),
                        colors = ButtonDefaults.buttonColors(
                            containerColor = colors.glassSurface2,
                            contentColor = colors.textPrimary
                        )
                    ) {
                        Text(text = "App Info", fontSize = 12.sp, fontWeight = FontWeight.SemiBold)
                    }
                }
            }

            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.End
            ) {
                TextButton(onClick = onDismiss) {
                    Text(
                        text = "Done",
                        fontSize = 14.sp,
                        color = colors.textPrimary,
                        fontWeight = FontWeight.SemiBold
                    )
                }
            }
            Spacer(modifier = Modifier.height(16.dp))
        }
    }
}

@Composable
private fun WizardStepCard(
    step: String,
    status: String,
    statusColor: Color,
    instructions: List<String>,
    buttonLabel: String,
    onClick: () -> Unit
) {
    val colors = NetShaperTheme.colors
    Column(
        modifier = Modifier
            .fillMaxWidth()
            .clip(RoundedCornerShape(InnerRadius))
            .background(colors.glassSurface1)
            .border(1.dp, colors.glassBorder, RoundedCornerShape(InnerRadius))
            .padding(14.dp),
        verticalArrangement = Arrangement.spacedBy(8.dp)
    ) {
        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.SpaceBetween,
            verticalAlignment = Alignment.CenterVertically
        ) {
            Text(
                text = step,
                fontSize = 13.sp,
                fontWeight = FontWeight.SemiBold,
                color = colors.textPrimary,
                modifier = Modifier.weight(1f)
            )
            Text(
                text = status,
                fontSize = 12.sp,
                fontWeight = FontWeight.Bold,
                color = statusColor,
                modifier = Modifier
                    .clip(RoundedCornerShape(6.dp))
                    .background(statusColor.copy(alpha = tintAlpha(colors.isDark)))
                    .padding(horizontal = 6.dp, vertical = 2.dp)
            )
        }

        instructions.forEach { line ->
            Text(
                text = line,
                fontSize = 12.sp,
                lineHeight = 17.sp,
                color = colors.textSecondary
            )
        }

        Button(
            onClick = onClick,
            modifier = Modifier
                .fillMaxWidth()
                .height(40.dp),
            shape = RoundedCornerShape(ControlRadius),
            colors = ButtonDefaults.buttonColors(
                containerColor = colors.glassSurface2,
                contentColor = colors.textPrimary
            )
        ) {
            Text(text = buttonLabel, fontSize = 12.sp, fontWeight = FontWeight.SemiBold)
        }
    }
}
