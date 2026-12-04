package com.netshaper.mobile.ui.screens

import android.Manifest
import android.content.pm.PackageManager
import android.os.Build
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.animation.animateColorAsState
import androidx.compose.animation.core.animateDpAsState
import androidx.compose.animation.core.tween
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.BoxWithConstraints
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxHeight
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.offset
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Snackbar
import androidx.compose.material3.SnackbarHost
import androidx.compose.material3.SnackbarHostState
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.core.app.ActivityCompat
import androidx.core.content.ContextCompat
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import com.netshaper.mobile.engine.VpnBypassState
import com.netshaper.mobile.oem.BatterySurvivalHelper
import com.netshaper.mobile.ui.theme.AppleSpringEasing
import com.netshaper.mobile.ui.theme.AutoDisconnectTimerSheet
import com.netshaper.mobile.ui.theme.ControlRadius
import com.netshaper.mobile.ui.theme.DisconnectBottomSheet
import com.netshaper.mobile.ui.theme.GlassCard
import com.netshaper.mobile.ui.theme.InnerRadius
import com.netshaper.mobile.ui.theme.MoonGlyph
import com.netshaper.mobile.ui.theme.NetShaperTheme
import com.netshaper.mobile.ui.theme.StopServerConfirmDialog
import com.netshaper.mobile.ui.theme.SunGlyph
import com.netshaper.mobile.ui.theme.ThumbRadius
import com.netshaper.mobile.ui.theme.TrackRadius
import com.netshaper.mobile.ui.theme.WaveBrandGlyph
import com.netshaper.mobile.ui.theme.tintAlpha
import com.netshaper.mobile.viewmodel.AccountUiState
import com.netshaper.mobile.viewmodel.MainTab
import com.netshaper.mobile.viewmodel.NetShaperViewModel
import kotlinx.coroutines.flow.distinctUntilChanged
import kotlinx.coroutines.flow.map

@Composable
fun MainScreen(viewModel: NetShaperViewModel) {
    val context = LocalContext.current
    val colors = NetShaperTheme.colors

    // Recomposition-isolated state scoping: MainScreen NEVER collects the 1Hz snapshot directly.
    val selectedTab by viewModel.selectedTab.collectAsStateWithLifecycle()
    val vpnBypassState by viewModel.vpnBypassState.collectAsStateWithLifecycle()
    val accountState by viewModel.accountState.collectAsStateWithLifecycle()
    val headerState by remember(viewModel) {
        viewModel.snapshot.map { it.state }.distinctUntilChanged()
    }.collectAsStateWithLifecycle(initialValue = "STOPPED")
    val canEditCodespace by remember(viewModel) {
        viewModel.snapshot.map { it.canEditCodespace }.distinctUntilChanged()
    }.collectAsStateWithLifecycle(initialValue = true)

    val snackbarHostState = remember { SnackbarHostState() }
    var showBatteryWizard by remember { mutableStateOf(false) }
    var notifPromptedOnce by remember { mutableStateOf(false) }

    val notifLauncher = rememberLauncherForActivityResult(
        contract = ActivityResultContracts.RequestPermission(),
        onResult = { viewModel.refreshReadinessStatus() }
    )

    LaunchedEffect(Unit) {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            val granted = ContextCompat.checkSelfPermission(
                context,
                Manifest.permission.POST_NOTIFICATIONS
            ) == PackageManager.PERMISSION_GRANTED
            if (!granted) {
                notifPromptedOnce = true
                notifLauncher.launch(Manifest.permission.POST_NOTIFICATIONS)
            }
        }
    }

    LaunchedEffect(Unit) {
        viewModel.snackbarEvents.collect { msg ->
            snackbarHostState.showSnackbar(msg)
        }
    }

    LaunchedEffect(headerState) {
        if (headerState == "STOPPED" && accountState.showDisconnectDialog) {
            viewModel.dismissDisconnectDialog()
        }
    }

    val ambientColor by animateColorAsState(
        targetValue = when {
            vpnBypassState == VpnBypassState.ROUTING_LOOP_DETECTED ->
                colors.statusRed.copy(alpha = if (colors.isDark) 0.14f else 0.09f)
            headerState == "RUNNING" ->
                colors.statusGreen.copy(alpha = if (colors.isDark) 0.12f else 0.08f)
            headerState == "STARTING" || headerState == "DEGRADED" || headerState == "STOPPING" || headerState == "PAUSED_OFFLINE" ->
                colors.statusAmber.copy(alpha = if (colors.isDark) 0.10f else 0.07f)
            else ->
                colors.accentBlue.copy(alpha = if (colors.isDark) 0.07f else 0.05f)
        },
        animationSpec = tween(420),
        label = "ambientAura"
    )

    Scaffold(
        containerColor = colors.bgWindow,
        snackbarHost = {
            SnackbarHost(hostState = snackbarHostState) { data ->
                Snackbar(
                    snackbarData = data,
                    containerColor = colors.sheetCard,
                    contentColor = colors.textPrimary,
                    shape = RoundedCornerShape(InnerRadius)
                )
            }
        }
    ) { innerPadding ->
        Box(
            modifier = Modifier
                .fillMaxSize()
                .background(colors.bgWindow)
                .background(
                    Brush.verticalGradient(
                        colors = listOf(ambientColor, Color.Transparent),
                        startY = 0f,
                        endY = 640f
                    )
                )
                .padding(innerPadding)
        ) {
            Column(
                modifier = Modifier
                    .fillMaxSize()
                    .padding(horizontal = 16.dp)
            ) {
                Spacer(modifier = Modifier.height(10.dp))
                TopStatusHeader(
                    state = headerState,
                    hasReadinessWarning = !accountState.readiness.allCriticalReady,
                    onOpenBatteryWizard = {
                        viewModel.refreshReadinessStatus()
                        showBatteryWizard = true
                    },
                    onToggleTheme = { viewModel.toggleThemeMode(colors.isDark) }
                )

                when (vpnBypassState) {
                    VpnBypassState.ROUTING_LOOP_DETECTED -> {
                        Spacer(modifier = Modifier.height(10.dp))
                        RoutingLoopCriticalBanner(
                            onOpenWizard = {
                                viewModel.refreshReadinessStatus()
                                showBatteryWizard = true
                            }
                        )
                    }
                    VpnBypassState.VPN_BYPASSED_SAFE -> {
                        if (!accountState.vpnBannerDismissed) {
                            Spacer(modifier = Modifier.height(10.dp))
                            VpnBypassSafeBanner(onDismiss = viewModel::dismissVpnBanner)
                        }
                    }
                    VpnBypassState.NO_VPN -> Unit
                }

                Spacer(modifier = Modifier.height(12.dp))
                SegmentedTabControl(
                    selectedTab = selectedTab,
                    onSelectTab = viewModel::selectTab
                )
                Spacer(modifier = Modifier.height(12.dp))

                Box(modifier = Modifier.weight(1f)) {
                    when (selectedTab) {
                        MainTab.HOME -> HomeScreen(viewModel = viewModel)

                        MainTab.TERMINAL -> TerminalScreen(viewModel = viewModel)

                        MainTab.ACCOUNT -> AccountScreen(
                            accountState = accountState,
                            canEditCodespace = canEditCodespace,
                            onStartDeviceAuth = { clientId -> viewModel.startDeviceAuth(clientId) },
                            onCancelDeviceAuth = { viewModel.cancelDeviceAuth() },
                            onSavePatToken = { token -> viewModel.savePatToken(token) },
                            onSignOut = { viewModel.signOutAndWipeToken() },
                            onUpdateCodespaceName = { name -> viewModel.updateCodespaceName(name) },
                            onRefreshCodespaces = { viewModel.refreshCodespaces() },
                            onCheckQuota = { viewModel.checkQuotaNow() },
                            onRequestStopCodespaceNow = { viewModel.requestStopCodespaceNow() },
                            onUpdateRoutingProfile = { profile -> viewModel.updateRoutingProfile(profile) },
                            onSetThemeMode = { mode -> viewModel.setThemeMode(mode) },
                            onSetStopPolicy = { policy -> viewModel.setStopPolicy(policy) },
                            onSetIdleParking = { enabled -> viewModel.setEnableIdleParking(enabled) },
                            onOpenBatteryWizard = {
                                viewModel.refreshReadinessStatus()
                                showBatteryWizard = true
                            },
                            onCopyText = { label, value ->
                                viewModel.copyText(label, value, "Copied $label")
                            }
                        )

                        MainTab.HELP -> HelpScreen(
                            onOpenAccountTab = { viewModel.selectTab(MainTab.ACCOUNT) },
                            onOpenBatteryWizard = {
                                viewModel.refreshReadinessStatus()
                                showBatteryWizard = true
                            },
                            onCopyText = { label, value ->
                                viewModel.copyText(label, value, "Copied $label")
                            }
                        )
                    }
                }
            }
        }
    }

    if (accountState.showDisconnectDialog) {
        DisconnectBottomSheet(
            onStopServer = { remember ->
                viewModel.confirmDisconnect(stopServer = true, rememberChoice = remember)
            },
            onKeepRunning = { remember ->
                viewModel.confirmDisconnect(stopServer = false, rememberChoice = remember)
            },
            onDismiss = viewModel::dismissDisconnectDialog
        )
    }

    if (accountState.showTimerSheet) {
        AutoDisconnectTimerSheetHost(
            viewModel = viewModel,
            accountState = accountState
        )
    }

    if (accountState.showStopServerConfirmDialog) {
        StopServerConfirmDialog(
            codespaceName = accountState.codespaceName,
            onConfirm = viewModel::confirmStopCodespaceNow,
            onDismiss = viewModel::dismissStopServerConfirmDialog
        )
    }

    if (showBatteryWizard) {
        BatterySurvivalWizardSheet(
            readiness = accountState.readiness,
            onRequestNotifications = {
                val activity = context as? android.app.Activity
                val canShowSystemDialog = Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU &&
                    ContextCompat.checkSelfPermission(context, Manifest.permission.POST_NOTIFICATIONS) != PackageManager.PERMISSION_GRANTED &&
                    (!notifPromptedOnce || (activity != null && ActivityCompat.shouldShowRequestPermissionRationale(activity, Manifest.permission.POST_NOTIFICATIONS)))
                if (canShowSystemDialog) {
                    notifPromptedOnce = true
                    notifLauncher.launch(Manifest.permission.POST_NOTIFICATIONS)
                } else {
                    BatterySurvivalHelper.openNotificationSettings(context)
                }
            },
            onCopyPackageId = { pkg ->
                viewModel.copyText("NetShaper Package ID", pkg, "Copied package ID: $pkg")
            },
            onRefreshStatus = viewModel::refreshReadinessStatus,
            onDismiss = { showBatteryWizard = false }
        )
    }
}

@Composable
private fun AutoDisconnectTimerSheetHost(
    viewModel: NetShaperViewModel,
    accountState: AccountUiState
) {
    val snap by viewModel.snapshot.collectAsStateWithLifecycle()
    AutoDisconnectTimerSheet(
        isActive = snap.autoDisconnectActive,
        remainingSec = snap.autoDisconnectRemainingSec.toInt(),
        currentStopServer = snap.autoDisconnectStopServer,
        defaultMinutes = accountState.lastAutoDisconnectMinutes,
        defaultStopServer = accountState.lastAutoDisconnectStopServer,
        onSetTimer = { minutes, stopServer ->
            viewModel.setAutoDisconnect(minutes, stopServer)
            viewModel.dismissTimerSheet()
        },
        onCancelTimer = {
            viewModel.cancelAutoDisconnect()
            viewModel.dismissTimerSheet()
        },
        onDismiss = viewModel::dismissTimerSheet
    )
}

@Composable
private fun TopStatusHeader(
    state: String,
    hasReadinessWarning: Boolean,
    onOpenBatteryWizard: () -> Unit,
    onToggleTheme: () -> Unit
) {
    val colors = NetShaperTheme.colors
    val dotColor = when (state) {
        "RUNNING" -> colors.statusGreen
        "STARTING", "DEGRADED", "STOPPING", "PAUSED_OFFLINE" -> colors.statusAmber
        "ERROR" -> colors.statusRed
        else -> colors.statusSlate
    }

    Row(
        modifier = Modifier.fillMaxWidth(),
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.SpaceBetween
    ) {
        Row(
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(8.dp)
        ) {
            WaveBrandGlyph(color = colors.accentBlue, size = 20.dp)
            Text(
                text = "NetShaper",
                fontSize = 20.sp,
                fontWeight = FontWeight.Bold,
                letterSpacing = (-0.2).sp,
                color = colors.textPrimary,
                maxLines = 1,
                softWrap = false
            )
            Box(
                modifier = Modifier
                    .size(8.dp)
                    .clip(CircleShape)
                    .background(dotColor)
            )
        }

        Row(
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(8.dp)
        ) {
            if (hasReadinessWarning) {
                Row(
                    modifier = Modifier
                        .heightIn(min = 36.dp)
                        .clip(CircleShape)
                        .background(colors.statusAmber.copy(alpha = tintAlpha(colors.isDark)))
                        .border(0.75.dp, colors.statusAmber.copy(alpha = 0.45f), CircleShape)
                        .clickable(onClick = onOpenBatteryWizard)
                        .padding(horizontal = 10.dp),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(6.dp)
                ) {
                    Box(
                        modifier = Modifier
                            .size(7.dp)
                            .clip(CircleShape)
                            .background(colors.statusAmber)
                    )
                    Text(
                        text = "Battery",
                        fontSize = 12.sp,
                        fontWeight = FontWeight.SemiBold,
                        color = colors.statusAmber,
                        maxLines = 1,
                        softWrap = false
                    )
                }
            }

            Box(
                modifier = Modifier
                    .size(36.dp)
                    .clip(CircleShape)
                    .background(colors.glassSurface2)
                    .border(0.75.dp, colors.glassBorder, CircleShape)
                    .clickable(onClick = onToggleTheme),
                contentAlignment = Alignment.Center
            ) {
                if (colors.isDark) {
                    SunGlyph(color = colors.textPrimary, size = 18.dp)
                } else {
                    MoonGlyph(color = colors.textPrimary, size = 18.dp)
                }
            }
        }
    }
}

@Composable
private fun RoutingLoopCriticalBanner(
    onOpenWizard: () -> Unit
) {
    val colors = NetShaperTheme.colors
    GlassCard(
        modifier = Modifier.fillMaxWidth(),
        shape = RoundedCornerShape(InnerRadius),
        backgroundColor = colors.statusRed.copy(alpha = tintAlpha(colors.isDark)),
        borderColor = colors.statusRed.copy(alpha = 0.60f),
        borderWidth = 1.dp,
        contentPadding = PaddingValues(horizontal = 12.dp, vertical = 10.dp)
    ) {
        Row(
            modifier = Modifier.fillMaxWidth(),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(10.dp)
        ) {
            Column(
                modifier = Modifier.weight(1f),
                verticalArrangement = Arrangement.spacedBy(2.dp)
            ) {
                Text(
                    text = "v2rayNG Routing Loop",
                    fontSize = 13.sp,
                    fontWeight = FontWeight.SemiBold,
                    color = colors.textPrimary,
                    maxLines = 1,
                    softWrap = false,
                    overflow = TextOverflow.Ellipsis
                )
                Text(
                    text = "Exclude NetShaper in v2rayNG Per-App Proxy.",
                    fontSize = 12.sp,
                    color = colors.textSecondary,
                    maxLines = 2,
                    overflow = TextOverflow.Ellipsis
                )
            }
            Box(
                modifier = Modifier
                    .heightIn(min = 34.dp)
                    .clip(RoundedCornerShape(ControlRadius))
                    .background(colors.statusRed)
                    .clickable(onClick = onOpenWizard)
                    .padding(horizontal = 12.dp),
                contentAlignment = Alignment.Center
            ) {
                Text(
                    text = "Fix",
                    fontSize = 12.sp,
                    fontWeight = FontWeight.Bold,
                    color = Color.White,
                    maxLines = 1,
                    softWrap = false
                )
            }
        }
    }
}

@Composable
private fun VpnBypassSafeBanner(onDismiss: () -> Unit) {
    val colors = NetShaperTheme.colors
    GlassCard(
        modifier = Modifier.fillMaxWidth(),
        shape = RoundedCornerShape(InnerRadius),
        backgroundColor = colors.statusGreen.copy(alpha = tintAlpha(colors.isDark)),
        borderColor = colors.statusGreen.copy(alpha = 0.45f),
        borderWidth = 0.85.dp,
        contentPadding = PaddingValues(horizontal = 12.dp, vertical = 8.dp)
    ) {
        Row(
            modifier = Modifier.fillMaxWidth(),
            verticalAlignment = Alignment.CenterVertically
        ) {
            Text(
                text = "v2rayNG active · Bypassed safely",
                fontSize = 12.sp,
                color = colors.textPrimary,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis,
                modifier = Modifier.weight(1f)
            )
            Spacer(modifier = Modifier.width(8.dp))
            Text(
                text = "Hide",
                fontSize = 12.sp,
                fontWeight = FontWeight.SemiBold,
                color = colors.statusGreen,
                maxLines = 1,
                softWrap = false,
                modifier = Modifier
                    .clip(RoundedCornerShape(ThumbRadius))
                    .clickable(onClick = onDismiss)
                    .padding(horizontal = 8.dp, vertical = 4.dp)
            )
        }
    }
}

@Composable
private fun SegmentedTabControl(
    selectedTab: MainTab,
    onSelectTab: (MainTab) -> Unit
) {
    val colors = NetShaperTheme.colors
    val tabs = listOf(
        MainTab.HOME to "Home",
        MainTab.TERMINAL to "Terminal",
        MainTab.ACCOUNT to "Account",
        MainTab.HELP to "Help"
    )
    val selectedIndex = tabs.indexOfFirst { it.first == selectedTab }.coerceAtLeast(0)
    val trackShape = RoundedCornerShape(TrackRadius)
    val thumbShape = RoundedCornerShape(ThumbRadius)

    Box(
        modifier = Modifier
            .fillMaxWidth()
            .heightIn(min = 44.dp)
            .clip(trackShape)
            .background(colors.glassSurface2)
            .border(0.75.dp, colors.glassBorder, trackShape)
            .padding(3.dp)
    ) {
        BoxWithConstraints(
            modifier = Modifier
                .fillMaxWidth()
                .height(38.dp)
        ) {
            val slotWidth = maxWidth / tabs.size
            val thumbOffset by animateDpAsState(
                targetValue = slotWidth * selectedIndex,
                animationSpec = tween(durationMillis = 260, easing = AppleSpringEasing),
                label = "segmentedThumbOffset"
            )

            Box(
                modifier = Modifier
                    .offset(x = thumbOffset)
                    .width(slotWidth)
                    .fillMaxHeight()
                    .clip(thumbShape)
                    .background(colors.glassSurface3)
                    .border(0.75.dp, colors.glassBorder, thumbShape)
            )

            Row(modifier = Modifier.fillMaxSize()) {
                tabs.forEach { (tab, title) ->
                    val active = tab == selectedTab
                    Box(
                        modifier = Modifier
                            .weight(1f)
                            .fillMaxHeight()
                            .clip(thumbShape)
                            .clickable { onSelectTab(tab) }
                            .padding(horizontal = 4.dp),
                        contentAlignment = Alignment.Center
                    ) {
                        Text(
                            text = title,
                            fontSize = 12.sp,
                            fontWeight = if (active) FontWeight.SemiBold else FontWeight.Medium,
                            color = if (active) colors.textPrimary else colors.textTertiary,
                            maxLines = 1,
                            softWrap = false,
                            overflow = TextOverflow.Ellipsis
                        )
                    }
                }
            }
        }
    }
}
