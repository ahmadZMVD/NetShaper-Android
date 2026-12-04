package com.netshaper.mobile.ui.screens

import androidx.compose.animation.AnimatedVisibility
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.OutlinedTextFieldDefaults
import androidx.compose.material3.Switch
import androidx.compose.material3.SwitchDefaults
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableFloatStateOf
import androidx.compose.runtime.mutableLongStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.runtime.withFrameNanos
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.draw.drawWithCache
import androidx.compose.ui.geometry.CornerRadius
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.geometry.Size
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.PathEffect
import androidx.compose.ui.graphics.StrokeCap
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.LocalLayoutDirection
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.LayoutDirection
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.compose.LocalLifecycleOwner
import androidx.lifecycle.compose.currentStateAsState
import com.netshaper.mobile.engine.CodespaceItem
import com.netshaper.mobile.engine.QuotaReport
import com.netshaper.mobile.oem.BatterySurvivalHelper
import com.netshaper.mobile.security.AppPreferencesStore
import com.netshaper.mobile.security.AppThemeMode
import com.netshaper.mobile.security.StopPolicy
import com.netshaper.mobile.ui.theme.CardRadius
import com.netshaper.mobile.ui.theme.CheckGlyph
import com.netshaper.mobile.ui.theme.ControlRadius
import com.netshaper.mobile.ui.theme.ExternalLinkGlyph
import com.netshaper.mobile.ui.theme.GlassCard
import com.netshaper.mobile.ui.theme.InnerRadius
import com.netshaper.mobile.ui.theme.NetShaperTheme
import com.netshaper.mobile.ui.theme.PadlockGlyph
import com.netshaper.mobile.ui.theme.ThumbRadius
import com.netshaper.mobile.ui.theme.TrackRadius
import com.netshaper.mobile.ui.theme.isReducedMotionEnabled
import com.netshaper.mobile.ui.theme.tintAlpha
import com.netshaper.mobile.viewmodel.AccountUiState
import kotlinx.coroutines.delay
import java.util.Locale

@Composable
fun AccountScreen(
    accountState: AccountUiState,
    canEditCodespace: Boolean,
    onStartDeviceAuth: (String) -> Unit,
    onCancelDeviceAuth: () -> Unit,
    onSavePatToken: (String) -> Unit,
    onSignOut: () -> Unit,
    onUpdateCodespaceName: (String) -> Unit,
    onRefreshCodespaces: () -> Unit,
    onCheckQuota: () -> Unit,
    onRequestStopCodespaceNow: () -> Unit,
    onUpdateRoutingProfile: (String) -> Unit,
    onSetThemeMode: (AppThemeMode) -> Unit,
    onSetStopPolicy: (StopPolicy) -> Unit,
    onSetIdleParking: (Boolean) -> Unit,
    onOpenBatteryWizard: () -> Unit,
    onCopyText: (String, String) -> Unit
) {
    val context = LocalContext.current
    val colors = NetShaperTheme.colors
    val lifecycleState by LocalLifecycleOwner.current.lifecycle.currentStateAsState()
    val reducedMotion = remember(context) { isReducedMotionEnabled(context) }
    val animActive = lifecycleState.isAtLeast(Lifecycle.State.RESUMED) && !reducedMotion

    var customClientId by remember {
        mutableStateOf(
            if (accountState.oauthClientId == AppPreferencesStore.DEFAULT_OAUTH_CLIENT_ID) {
                ""
            } else {
                accountState.oauthClientId
            }
        )
    }
    var patInput by remember { mutableStateOf("") }
    var codespaceInput by remember { mutableStateOf(accountState.codespaceName) }
    var showAdvancedSignIn by remember { mutableStateOf(false) }

    LaunchedEffect(accountState.codespaceName) {
        codespaceInput = accountState.codespaceName
    }
    LaunchedEffect(accountState.oauthClientId) {
        customClientId = if (accountState.oauthClientId == AppPreferencesStore.DEFAULT_OAUTH_CLIENT_ID) {
            ""
        } else {
            accountState.oauthClientId
        }
    }

    Column(
        modifier = Modifier
            .fillMaxSize()
            .verticalScroll(rememberScrollState()),
        verticalArrangement = Arrangement.spacedBy(12.dp)
    ) {
        // Section 1 — GitHub Account & Cloud Server
        GlassCard(
            modifier = Modifier.fillMaxWidth(),
            shape = RoundedCornerShape(CardRadius),
            contentPadding = PaddingValues(16.dp)
        ) {
            Column(
                modifier = Modifier.fillMaxWidth(),
                verticalArrangement = Arrangement.spacedBy(12.dp)
            ) {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Text(
                        text = "GITHUB ACCOUNT & CLOUD SERVER",
                        fontSize = 12.sp,
                        fontWeight = FontWeight.SemiBold,
                        letterSpacing = 0.4.sp,
                        color = colors.textTertiary,
                        maxLines = 1,
                        softWrap = false,
                        overflow = TextOverflow.Ellipsis,
                        modifier = Modifier.weight(1f)
                    )
                    if (accountState.hasToken) {
                        Spacer(modifier = Modifier.width(8.dp))
                        Box(
                            modifier = Modifier
                                .clip(RoundedCornerShape(ControlRadius))
                                .background(colors.statusRed.copy(alpha = tintAlpha(colors.isDark)))
                                .border(
                                    width = 0.85.dp,
                                    color = colors.statusRed.copy(alpha = 0.35f),
                                    shape = RoundedCornerShape(ControlRadius)
                                )
                                .clickable(onClick = onSignOut)
                                .padding(horizontal = 10.dp, vertical = 5.dp),
                            contentAlignment = Alignment.Center
                        ) {
                            Text(
                                text = "Sign Out",
                                fontSize = 12.sp,
                                fontWeight = FontWeight.SemiBold,
                                color = colors.statusRed,
                                maxLines = 1,
                                softWrap = false
                            )
                        }
                    }
                }

                if (accountState.hasToken) {
                    Row(
                        modifier = Modifier
                            .fillMaxWidth()
                            .clip(RoundedCornerShape(InnerRadius))
                            .background(colors.statusGreen.copy(alpha = tintAlpha(colors.isDark)))
                            .border(
                                width = 0.85.dp,
                                color = colors.statusGreen.copy(alpha = 0.35f),
                                shape = RoundedCornerShape(InnerRadius)
                            )
                            .padding(horizontal = 12.dp, vertical = 10.dp),
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.spacedBy(8.dp)
                    ) {
                        CheckGlyph(color = colors.statusGreen, size = 14.dp)
                        Text(
                            text = "Signed in · ${accountState.maskedToken ?: "••••"}",
                            fontSize = 13.sp,
                            fontWeight = FontWeight.Medium,
                            color = colors.statusGreen,
                            maxLines = 1,
                            overflow = TextOverflow.Ellipsis
                        )
                    }
                }

                val activeDevice = accountState.deviceAuth
                if (activeDevice != null) {
                    DeviceAuthActiveCard(
                        userCode = activeDevice.userCode,
                        verificationUri = activeDevice.verificationUri,
                        expiresInSec = activeDevice.expiresIn,
                        expiresAtMs = accountState.deviceAuthExpiresAtMs,
                        isPolling = accountState.isPollingDeviceAuth,
                        statusNote = accountState.deviceAuthStatusNote,
                        onCopyCode = { onCopyText("GitHub Code", activeDevice.userCode) },
                        onOpenGitHub = {
                            onCopyText("GitHub Code", activeDevice.userCode)
                            BatterySurvivalHelper.openExternalBrowser(context, activeDevice.verificationUri)
                        },
                        onCancel = onCancelDeviceAuth
                    )
                } else {
                    if (!accountState.hasToken) {
                        Button(
                            onClick = {
                                onStartDeviceAuth(
                                    customClientId.trim().ifBlank { AppPreferencesStore.DEFAULT_OAUTH_CLIENT_ID }
                                )
                            },
                            modifier = Modifier
                                .fillMaxWidth()
                                .height(48.dp),
                            shape = RoundedCornerShape(ControlRadius),
                            colors = ButtonDefaults.buttonColors(
                                containerColor = colors.btnPrimaryBg,
                                contentColor = Color.White
                            )
                        ) {
                            Text(
                                text = "Sign In with GitHub",
                                fontSize = 14.sp,
                                fontWeight = FontWeight.SemiBold,
                                maxLines = 1,
                                softWrap = false
                            )
                        }
                    }

                    // Collapsible Advanced Sign-In disclosure (collapsed by default)
                    Column(
                        modifier = Modifier
                            .fillMaxWidth()
                            .clip(RoundedCornerShape(InnerRadius))
                            .background(colors.glassSurface2)
                            .border(0.85.dp, colors.glassBorder, RoundedCornerShape(InnerRadius))
                    ) {
                        Row(
                            modifier = Modifier
                                .fillMaxWidth()
                                .clickable { showAdvancedSignIn = !showAdvancedSignIn }
                                .padding(horizontal = 12.dp, vertical = 10.dp),
                            horizontalArrangement = Arrangement.SpaceBetween,
                            verticalAlignment = Alignment.CenterVertically
                        ) {
                            Text(
                                text = "Advanced Sign-In",
                                fontSize = 13.sp,
                                fontWeight = FontWeight.Medium,
                                color = colors.textSecondary,
                                maxLines = 1,
                                softWrap = false
                            )
                            Text(
                                text = if (showAdvancedSignIn) "Hide" else "Show",
                                fontSize = 12.sp,
                                fontWeight = FontWeight.SemiBold,
                                color = colors.accentBlue,
                                maxLines = 1,
                                softWrap = false
                            )
                        }

                        AnimatedVisibility(visible = showAdvancedSignIn) {
                            Column(
                                modifier = Modifier
                                    .fillMaxWidth()
                                    .padding(start = 12.dp, end = 12.dp, bottom = 12.dp),
                                verticalArrangement = Arrangement.spacedBy(10.dp)
                            ) {
                                HorizontalDivider(color = colors.glassBorder, thickness = 0.85.dp)
                                Text(
                                    text = "Custom OAuth Client ID (Optional)",
                                    fontSize = 12.sp,
                                    fontWeight = FontWeight.Medium,
                                    color = colors.textSecondary
                                )
                                CompositionLocalProvider(LocalLayoutDirection provides LayoutDirection.Ltr) {
                                    OutlinedTextField(
                                        value = customClientId,
                                        onValueChange = { customClientId = it },
                                        modifier = Modifier.fillMaxWidth(),
                                        singleLine = true,
                                        placeholder = {
                                            Text(
                                                text = AppPreferencesStore.DEFAULT_OAUTH_CLIENT_ID,
                                                fontSize = 12.sp,
                                                color = colors.textTertiary
                                            )
                                        },
                                        colors = accountTextFieldColors(),
                                        shape = RoundedCornerShape(ControlRadius)
                                    )
                                }

                                if (accountState.hasToken) {
                                    Button(
                                        onClick = {
                                            onStartDeviceAuth(
                                                customClientId.trim()
                                                    .ifBlank { AppPreferencesStore.DEFAULT_OAUTH_CLIENT_ID }
                                            )
                                        },
                                        modifier = Modifier
                                            .fillMaxWidth()
                                            .height(42.dp),
                                        shape = RoundedCornerShape(ControlRadius),
                                        colors = ButtonDefaults.buttonColors(
                                            containerColor = colors.btnPrimaryBg,
                                            contentColor = Color.White
                                        )
                                    ) {
                                        Text(
                                            text = "Re-Sign In with GitHub",
                                            fontSize = 13.sp,
                                            fontWeight = FontWeight.SemiBold,
                                            maxLines = 1,
                                            softWrap = false
                                        )
                                    }
                                }

                                Text(
                                    text = "Personal Access Token (ghp_...)",
                                    fontSize = 12.sp,
                                    fontWeight = FontWeight.Medium,
                                    color = colors.textSecondary
                                )
                                Row(
                                    modifier = Modifier.fillMaxWidth(),
                                    horizontalArrangement = Arrangement.spacedBy(8.dp),
                                    verticalAlignment = Alignment.CenterVertically
                                ) {
                                    CompositionLocalProvider(LocalLayoutDirection provides LayoutDirection.Ltr) {
                                        OutlinedTextField(
                                            value = patInput,
                                            onValueChange = { patInput = it },
                                            modifier = Modifier.weight(1f),
                                            singleLine = true,
                                            visualTransformation = PasswordVisualTransformation(),
                                            placeholder = {
                                                Text(
                                                    text = "ghp_... or gho_...",
                                                    fontSize = 12.sp,
                                                    color = colors.textTertiary
                                                )
                                            },
                                            colors = accountTextFieldColors(),
                                            shape = RoundedCornerShape(ControlRadius)
                                        )
                                    }
                                    Button(
                                        onClick = {
                                            onSavePatToken(patInput)
                                            patInput = ""
                                        },
                                        modifier = Modifier.height(52.dp),
                                        shape = RoundedCornerShape(ControlRadius),
                                        colors = ButtonDefaults.buttonColors(
                                            containerColor = colors.glassSurface1,
                                            contentColor = colors.textPrimary
                                        ),
                                        contentPadding = PaddingValues(horizontal = 16.dp)
                                    ) {
                                        Text(
                                            text = "Save",
                                            fontSize = 13.sp,
                                            fontWeight = FontWeight.SemiBold,
                                            maxLines = 1,
                                            softWrap = false
                                        )
                                    }
                                }
                            }
                        }
                    }
                }

                HorizontalDivider(color = colors.glassBorder, thickness = 0.85.dp)

                // Cloud Server (Codespace) selector
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Text(
                        text = "Cloud Server",
                        fontSize = 14.sp,
                        fontWeight = FontWeight.SemiBold,
                        color = colors.textPrimary,
                        maxLines = 1,
                        softWrap = false
                    )
                    Row(
                        modifier = Modifier
                            .clip(RoundedCornerShape(ControlRadius))
                            .background(colors.glassSurface2)
                            .border(0.85.dp, colors.glassBorder, RoundedCornerShape(ControlRadius))
                            .clickable(enabled = !accountState.isLoadingCodespaces, onClick = onRefreshCodespaces)
                            .padding(horizontal = 10.dp, vertical = 6.dp),
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.spacedBy(6.dp)
                    ) {
                        if (accountState.isLoadingCodespaces) {
                            CircularProgressIndicator(
                                modifier = Modifier.size(12.dp),
                                strokeWidth = 1.8.dp,
                                color = colors.accentBlue
                            )
                        }
                        Text(
                            text = "Refresh",
                            fontSize = 12.sp,
                            fontWeight = FontWeight.SemiBold,
                            color = colors.textPrimary,
                            maxLines = 1,
                            softWrap = false
                        )
                    }
                }

                if (accountState.codespaces.isNotEmpty()) {
                    Column(verticalArrangement = Arrangement.spacedBy(6.dp)) {
                        accountState.codespaces.forEach { item ->
                            CodespaceSelectorRow(
                                item = item,
                                selected = item.name == accountState.codespaceName,
                                enabled = canEditCodespace,
                                onSelect = {
                                    codespaceInput = item.name
                                    onUpdateCodespaceName(item.name)
                                }
                            )
                        }
                    }
                }

                val codespaceDirty = codespaceInput.trim() != accountState.codespaceName
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(8.dp),
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    CompositionLocalProvider(LocalLayoutDirection provides LayoutDirection.Ltr) {
                        OutlinedTextField(
                            value = codespaceInput,
                            onValueChange = { codespaceInput = it },
                            enabled = canEditCodespace,
                            modifier = Modifier.weight(1f),
                            singleLine = true,
                            placeholder = {
                                Text(
                                    text = "codespace-name",
                                    fontSize = 12.sp,
                                    color = colors.textTertiary
                                )
                            },
                            colors = accountTextFieldColors(),
                            shape = RoundedCornerShape(ControlRadius)
                        )
                    }
                    if (!canEditCodespace) {
                        Box(
                            modifier = Modifier
                                .size(40.dp)
                                .clip(RoundedCornerShape(ControlRadius))
                                .background(colors.glassSurface2)
                                .border(0.85.dp, colors.glassBorder, RoundedCornerShape(ControlRadius)),
                            contentAlignment = Alignment.Center
                        ) {
                            PadlockGlyph(color = colors.textTertiary, size = 16.dp)
                        }
                    } else if (codespaceDirty) {
                        Button(
                            onClick = { onUpdateCodespaceName(codespaceInput.trim()) },
                            modifier = Modifier.height(52.dp),
                            shape = RoundedCornerShape(ControlRadius),
                            colors = ButtonDefaults.buttonColors(
                                containerColor = colors.btnPrimaryBg,
                                contentColor = Color.White
                            ),
                            contentPadding = PaddingValues(horizontal = 14.dp)
                        ) {
                            Text(
                                text = "Apply",
                                fontSize = 13.sp,
                                fontWeight = FontWeight.SemiBold,
                                maxLines = 1,
                                softWrap = false
                            )
                        }
                    }
                }

                if (!canEditCodespace) {
                    Text(
                        text = "Disconnect to switch server",
                        fontSize = 12.sp,
                        color = colors.textTertiary,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis
                    )
                }

                // Calm Quota Row (intercepts unavailable billing cleanly)
                val quota = accountState.quotaReport
                if (quota != null && quota.checked) {
                    CalmQuotaRow(quota = quota)
                }

                HorizontalDivider(color = colors.glassBorder, thickness = 0.85.dp)

                // Section 1 Footer: Check Quota + Stop Server Now
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(8.dp)
                ) {
                    Button(
                        onClick = onCheckQuota,
                        enabled = !accountState.isCheckingQuota,
                        modifier = Modifier
                            .weight(1f)
                            .height(42.dp),
                        shape = RoundedCornerShape(ControlRadius),
                        colors = ButtonDefaults.buttonColors(
                            containerColor = colors.glassSurface2,
                            contentColor = colors.textPrimary
                        ),
                        contentPadding = PaddingValues(horizontal = 10.dp)
                    ) {
                        if (accountState.isCheckingQuota) {
                            CircularProgressIndicator(
                                modifier = Modifier.size(14.dp),
                                strokeWidth = 2.dp,
                                color = colors.accentBlue
                            )
                            Spacer(modifier = Modifier.width(6.dp))
                        }
                        Text(
                            text = "Check Quota",
                            fontSize = 12.sp,
                            fontWeight = FontWeight.SemiBold,
                            maxLines = 1,
                            softWrap = false,
                            overflow = TextOverflow.Ellipsis
                        )
                    }

                    Button(
                        onClick = onRequestStopCodespaceNow,
                        enabled = !accountState.isStoppingCodespace,
                        modifier = Modifier
                            .weight(1f)
                            .height(42.dp),
                        shape = RoundedCornerShape(ControlRadius),
                        colors = ButtonDefaults.buttonColors(
                            containerColor = colors.statusRed.copy(alpha = tintAlpha(colors.isDark)),
                            contentColor = colors.statusRed
                        ),
                        contentPadding = PaddingValues(horizontal = 10.dp)
                    ) {
                        Text(
                            text = if (accountState.isStoppingCodespace) "Stopping..." else "Stop Server Now",
                            fontSize = 12.sp,
                            fontWeight = FontWeight.SemiBold,
                            maxLines = 1,
                            softWrap = false,
                            overflow = TextOverflow.Ellipsis
                        )
                    }
                }
            }
        }

        // Section 2 — Traffic Mode & Preferences
        GlassCard(
            modifier = Modifier.fillMaxWidth(),
            shape = RoundedCornerShape(CardRadius),
            contentPadding = PaddingValues(16.dp)
        ) {
            Column(
                modifier = Modifier.fillMaxWidth(),
                verticalArrangement = Arrangement.spacedBy(12.dp)
            ) {
                Text(
                    text = "TRAFFIC MODE & PREFERENCES",
                    fontSize = 12.sp,
                    fontWeight = FontWeight.SemiBold,
                    letterSpacing = 0.4.sp,
                    color = colors.textTertiary,
                    maxLines = 1,
                    softWrap = false
                )

                val isSticky = accountState.routingProfile.equals("sticky", ignoreCase = true)

                TrafficModeSchematic(
                    isSticky = isSticky,
                    isAnimating = animActive
                )

                Text(
                    text = if (isSticky) {
                        "Keeps one stable IP for banking & games; auto-failover"
                    } else {
                        "Splits traffic across 2 tunnels for peak speed"
                    },
                    fontSize = 12.sp,
                    color = colors.textSecondary
                )

                SegmentedControlRow(
                    options = listOf("balanced" to "Balanced", "sticky" to "Sticky"),
                    selectedValue = if (isSticky) "sticky" else "balanced",
                    onSelect = onUpdateRoutingProfile
                )

                HorizontalDivider(color = colors.glassBorder, thickness = 0.85.dp)

                // Appearance: Auto | Dark | Light
                Column(verticalArrangement = Arrangement.spacedBy(6.dp)) {
                    Text(
                        text = "Appearance",
                        fontSize = 13.sp,
                        fontWeight = FontWeight.SemiBold,
                        color = colors.textPrimary
                    )
                    SegmentedControlRow(
                        options = listOf(
                            AppThemeMode.SYSTEM to "Auto",
                            AppThemeMode.DARK to "Dark",
                            AppThemeMode.LIGHT to "Light"
                        ),
                        selectedValue = accountState.themeMode,
                        onSelect = onSetThemeMode
                    )
                }

                // On Disconnect: Ask | Stop | Keep
                Column(verticalArrangement = Arrangement.spacedBy(6.dp)) {
                    Text(
                        text = "On Disconnect",
                        fontSize = 13.sp,
                        fontWeight = FontWeight.SemiBold,
                        color = colors.textPrimary
                    )
                    SegmentedControlRow(
                        options = listOf(
                            StopPolicy.ASK to "Ask",
                            StopPolicy.ALWAYS_STOP to "Stop",
                            StopPolicy.KEEP_RUNNING to "Keep"
                        ),
                        selectedValue = accountState.stopPolicy,
                        onSelect = onSetStopPolicy
                    )
                    Text(
                        text = "Ask confirms each time; Stop saves monthly hours",
                        fontSize = 12.sp,
                        color = colors.textTertiary
                    )
                }

                HorizontalDivider(color = colors.glassBorder, thickness = 0.85.dp)

                // Idle Parking toggle
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Column(
                        modifier = Modifier.weight(1f),
                        verticalArrangement = Arrangement.spacedBy(2.dp)
                    ) {
                        Text(
                            text = "Idle Parking",
                            fontSize = 13.sp,
                            fontWeight = FontWeight.SemiBold,
                            color = colors.textPrimary
                        )
                        Text(
                            text = "Pauses 2nd tunnel after 10m idle",
                            fontSize = 12.sp,
                            color = colors.textTertiary
                        )
                    }
                    Spacer(modifier = Modifier.width(12.dp))
                    Switch(
                        checked = accountState.enableIdleParking,
                        onCheckedChange = onSetIdleParking,
                        colors = SwitchDefaults.colors(
                            checkedThumbColor = Color.White,
                            checkedTrackColor = colors.btnPrimaryBg,
                            uncheckedThumbColor = colors.textSecondary,
                            uncheckedTrackColor = colors.glassSurface2,
                            uncheckedBorderColor = colors.glassBorder
                        )
                    )
                }

                // Background & Battery Setup tappable row
                val hasWarning = !accountState.readiness.allCriticalReady
                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .clip(RoundedCornerShape(InnerRadius))
                        .background(colors.glassSurface2)
                        .border(0.85.dp, colors.glassBorder, RoundedCornerShape(InnerRadius))
                        .clickable(onClick = onOpenBatteryWizard)
                        .padding(horizontal = 12.dp, vertical = 12.dp),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Column(
                        modifier = Modifier.weight(1f),
                        verticalArrangement = Arrangement.spacedBy(2.dp)
                    ) {
                        Text(
                            text = "Background & Battery Setup",
                            fontSize = 13.sp,
                            fontWeight = FontWeight.SemiBold,
                            color = colors.textPrimary,
                            maxLines = 1,
                            overflow = TextOverflow.Ellipsis
                        )
                        Text(
                            text = if (hasWarning) {
                                "Setup recommended to keep tunnel alive in sleep"
                            } else {
                                "Unrestricted background use active"
                            },
                            fontSize = 12.sp,
                            color = if (hasWarning) colors.textSecondary else colors.statusGreen,
                            maxLines = 1,
                            overflow = TextOverflow.Ellipsis
                        )
                    }
                    Spacer(modifier = Modifier.width(10.dp))
                    Row(
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.spacedBy(8.dp)
                    ) {
                        if (hasWarning) {
                            Box(
                                modifier = Modifier
                                    .size(8.dp)
                                    .clip(CircleShape)
                                    .background(colors.statusAmber)
                            )
                        }
                        Text(
                            text = "›",
                            fontSize = 18.sp,
                            fontWeight = FontWeight.Medium,
                            color = colors.textTertiary,
                            maxLines = 1,
                            softWrap = false
                        )
                    }
                }
            }
        }

        Spacer(modifier = Modifier.height(14.dp))
    }
}

@Composable
private fun DeviceAuthActiveCard(
    userCode: String,
    verificationUri: String,
    expiresInSec: Int,
    expiresAtMs: Long,
    isPolling: Boolean,
    statusNote: String?,
    onCopyCode: () -> Unit,
    onOpenGitHub: () -> Unit,
    onCancel: () -> Unit
) {
    val colors = NetShaperTheme.colors
    var codeCopied by remember(userCode) { mutableStateOf(false) }
    var nowMs by remember(userCode) { mutableLongStateOf(System.currentTimeMillis()) }

    LaunchedEffect(codeCopied) {
        if (codeCopied) {
            delay(2000L)
            codeCopied = false
        }
    }

    LaunchedEffect(isPolling, expiresAtMs) {
        if (!isPolling) return@LaunchedEffect
        while (true) {
            nowMs = System.currentTimeMillis()
            delay(15_000L)
        }
    }

    val remMin = remember(nowMs, expiresAtMs, expiresInSec) {
        if (expiresAtMs > 0L) {
            val remainingMs = (expiresAtMs - nowMs).coerceAtLeast(0L)
            ((remainingMs + 59_999L) / 60_000L).coerceAtLeast(1L)
        } else {
            ((expiresInSec + 59) / 60).toLong().coerceAtLeast(1L)
        }
    }

    Column(
        modifier = Modifier
            .fillMaxWidth()
            .clip(RoundedCornerShape(InnerRadius))
            .background(colors.accentBlue.copy(alpha = tintAlpha(colors.isDark)))
            .border(
                width = 1.dp,
                color = colors.accentBlue.copy(alpha = 0.45f),
                shape = RoundedCornerShape(InnerRadius)
            )
            .padding(14.dp),
        horizontalAlignment = Alignment.CenterHorizontally,
        verticalArrangement = Arrangement.spacedBy(10.dp)
    ) {
        Text(
            text = "ENTER CODE ON GITHUB",
            fontSize = 12.sp,
            fontWeight = FontWeight.SemiBold,
            letterSpacing = 0.5.sp,
            color = colors.textSecondary,
            maxLines = 1,
            softWrap = false
        )

        Column(
            modifier = Modifier
                .clip(RoundedCornerShape(ControlRadius))
                .background(colors.inputBg)
                .border(0.85.dp, colors.glassBorder, RoundedCornerShape(ControlRadius))
                .clickable {
                    onCopyCode()
                    codeCopied = true
                }
                .padding(horizontal = 18.dp, vertical = 10.dp),
            horizontalAlignment = Alignment.CenterHorizontally,
            verticalArrangement = Arrangement.spacedBy(4.dp)
        ) {
            CompositionLocalProvider(LocalLayoutDirection provides LayoutDirection.Ltr) {
                Text(
                    text = userCode,
                    fontFamily = FontFamily.Monospace,
                    fontSize = 26.sp,
                    fontWeight = FontWeight.Bold,
                    letterSpacing = 3.sp,
                    color = colors.textPrimary,
                    style = TextStyle(fontFeatureSettings = "tnum"),
                    maxLines = 1,
                    softWrap = false
                )
            }
            Row(
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(4.dp)
            ) {
                if (codeCopied) {
                    CheckGlyph(color = colors.statusGreen, size = 14.dp)
                    Text(
                        text = "Copied \u2713",
                        fontSize = 12.sp,
                        fontWeight = FontWeight.SemiBold,
                        color = colors.statusGreen,
                        maxLines = 1,
                        softWrap = false
                    )
                } else {
                    Text(
                        text = "Tap code to copy · ${verificationUri.removePrefix("https://")}",
                        fontSize = 12.sp,
                        color = colors.textTertiary,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis
                    )
                }
            }
        }

        Button(
            onClick = {
                codeCopied = true
                onOpenGitHub()
            },
            modifier = Modifier
                .fillMaxWidth()
                .height(48.dp),
            shape = RoundedCornerShape(ControlRadius),
            colors = ButtonDefaults.buttonColors(
                containerColor = colors.btnPrimaryBg,
                contentColor = Color.White
            )
        ) {
            Text(
                text = "Copy Code & Open GitHub",
                fontSize = 14.sp,
                fontWeight = FontWeight.SemiBold,
                maxLines = 1,
                softWrap = false
            )
            Spacer(modifier = Modifier.width(8.dp))
            ExternalLinkGlyph(color = Color.White, size = 14.dp)
        }

        Row(
            modifier = Modifier.fillMaxWidth(),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.SpaceBetween
        ) {
            if (isPolling) {
                Row(
                    modifier = Modifier.weight(1f),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(8.dp)
                ) {
                    CircularProgressIndicator(
                        modifier = Modifier.size(14.dp),
                        strokeWidth = 2.dp,
                        color = colors.accentBlue
                    )
                    Text(
                        text = "Waiting for GitHub approval · ${remMin}m left",
                        fontSize = 12.sp,
                        color = colors.textSecondary,
                        style = TextStyle(fontFeatureSettings = "tnum"),
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis
                    )
                }
            } else {
                Spacer(modifier = Modifier.weight(1f))
            }
            TextButton(onClick = onCancel) {
                Text(
                    text = "Cancel",
                    fontSize = 12.sp,
                    fontWeight = FontWeight.SemiBold,
                    color = colors.textSecondary,
                    maxLines = 1,
                    softWrap = false
                )
            }
        }

        if (!statusNote.isNullOrBlank()) {
            Text(
                text = statusNote,
                fontSize = 12.sp,
                color = colors.statusAmber,
                maxLines = 2,
                overflow = TextOverflow.Ellipsis
            )
        }
    }
}

@Composable
private fun CodespaceSelectorRow(
    item: CodespaceItem,
    selected: Boolean,
    enabled: Boolean,
    onSelect: () -> Unit
) {
    val colors = NetShaperTheme.colors
    val isAvailable = item.state.equals("Available", ignoreCase = true)
    val stateColor = if (isAvailable) colors.statusGreen else colors.textTertiary
    val borderColor = if (selected) colors.accentBlue else colors.glassBorder
    val bgColor = if (selected) {
        colors.accentBlue.copy(alpha = tintAlpha(colors.isDark))
    } else {
        colors.glassSurface2
    }

    Row(
        modifier = Modifier
            .fillMaxWidth()
            .clip(RoundedCornerShape(ControlRadius))
            .background(bgColor)
            .border(1.dp, borderColor, RoundedCornerShape(ControlRadius))
            .clickable(enabled = enabled, onClick = onSelect)
            .padding(horizontal = 12.dp, vertical = 10.dp),
        horizontalArrangement = Arrangement.SpaceBetween,
        verticalAlignment = Alignment.CenterVertically
    ) {
        Column(
            modifier = Modifier.weight(1f),
            verticalArrangement = Arrangement.spacedBy(2.dp)
        ) {
            CompositionLocalProvider(LocalLayoutDirection provides LayoutDirection.Ltr) {
                Text(
                    text = item.name,
                    fontSize = 13.sp,
                    fontWeight = FontWeight.SemiBold,
                    color = colors.textPrimary,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis
                )
            }
            val meta = buildString {
                if (item.repository.isNotBlank()) append(item.repository)
                if (item.machine.cpus > 0) {
                    if (isNotEmpty()) append(" · ")
                    append("${item.machine.cpus}-core")
                    if (item.machine.memoryGb > 0) {
                        append(" (${item.machine.memoryGb} GB)")
                    }
                }
            }
            if (meta.isNotBlank()) {
                Text(
                    text = meta,
                    fontSize = 12.sp,
                    color = colors.textSecondary,
                    style = TextStyle(fontFeatureSettings = "tnum"),
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis
                )
            }
        }
        Spacer(modifier = Modifier.width(8.dp))
        Text(
            text = item.state.ifBlank { "Unknown" },
            fontSize = 12.sp,
            fontWeight = FontWeight.SemiBold,
            color = stateColor,
            maxLines = 1,
            softWrap = false
        )
    }
}

@Composable
private fun CalmQuotaRow(quota: QuotaReport) {
    val colors = NetShaperTheme.colors
    Column(
        modifier = Modifier
            .fillMaxWidth()
            .clip(RoundedCornerShape(InnerRadius))
            .background(colors.glassSurface2)
            .border(0.85.dp, colors.glassBorder, RoundedCornerShape(InnerRadius))
            .padding(12.dp),
        verticalArrangement = Arrangement.spacedBy(6.dp)
    ) {
        when {
            quota.billingAvailable -> {
                val fraction = if (quota.coreHoursIncluded > 0.0) {
                    (quota.coreHoursUsed / quota.coreHoursIncluded).toFloat().coerceIn(0f, 1f)
                } else {
                    0f
                }
                val barColor = if (fraction >= 0.85f) colors.statusAmber else colors.accentBlue
                Box(
                    modifier = Modifier
                        .fillMaxWidth()
                        .height(6.dp)
                        .clip(CircleShape)
                        .background(colors.glassBorder)
                ) {
                    Box(
                        modifier = Modifier
                            .fillMaxWidth(fraction)
                            .height(6.dp)
                            .clip(CircleShape)
                            .background(barColor)
                    )
                }
                Text(
                    text = "${formatCoreHours(quota.coreHoursUsed)} / ${formatCoreHours(quota.coreHoursIncluded)} core-hrs used",
                    fontSize = 12.sp,
                    fontWeight = FontWeight.SemiBold,
                    color = colors.textPrimary,
                    style = TextStyle(fontFeatureSettings = "tnum"),
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis
                )
                if (quota.cpus > 0) {
                    Text(
                        text = "${quota.codespaceState.ifBlank { "Ready" }} · ${quota.cpus}-core (${quota.memoryGb} GB RAM)",
                        fontSize = 12.sp,
                        color = colors.textSecondary,
                        style = TextStyle(fontFeatureSettings = "tnum"),
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis
                    )
                }
            }

            quota.error.isBlank() && quota.guardBlocked.isBlank() -> {
                val tierText = if (quota.cpus > 0) {
                    "Free tier: 120 core-hrs/mo · ${quota.cpus}-core (${quota.memoryGb} GB RAM)"
                } else {
                    "Free tier: 120 core-hrs/mo"
                }
                Text(
                    text = tierText,
                    fontSize = 12.sp,
                    color = colors.textSecondary,
                    style = TextStyle(fontFeatureSettings = "tnum"),
                    maxLines = 2,
                    overflow = TextOverflow.Ellipsis
                )
            }

            quota.guardBlocked.isNotBlank() -> {
                Text(
                    text = "Paused briefly to protect API limit — try again shortly",
                    fontSize = 12.sp,
                    color = colors.statusAmber,
                    maxLines = 2,
                    overflow = TextOverflow.Ellipsis
                )
            }

            else -> {
                val sanitizedError = if (quota.error.contains("403", ignoreCase = true)) {
                    "Usage details temporarily unavailable for this token"
                } else {
                    quota.error
                }
                Text(
                    text = sanitizedError,
                    fontSize = 12.sp,
                    color = colors.statusRed,
                    maxLines = 2,
                    overflow = TextOverflow.Ellipsis
                )
            }
        }
    }
}

@Composable
private fun TrafficModeSchematic(
    isSticky: Boolean,
    isAnimating: Boolean,
    modifier: Modifier = Modifier
) {
    val colors = NetShaperTheme.colors
    val phase = remember { mutableFloatStateOf(0f) }

    LaunchedEffect(isAnimating) {
        if (!isAnimating) return@LaunchedEffect
        var lastNanos = 0L
        while (true) {
            withFrameNanos { now ->
                if (lastNanos != 0L) {
                    val dt = ((now - lastNanos) / 1_000_000_000f).coerceIn(0f, 0.1f)
                    phase.floatValue = (phase.floatValue + dt * 0.45f) % 1f
                }
                lastNanos = now
            }
        }
    }

    Box(
        modifier = modifier
            .fillMaxWidth()
            .height(68.dp)
            .clip(RoundedCornerShape(InnerRadius))
            .background(colors.glassSurface2)
            .border(0.85.dp, colors.glassBorder, RoundedCornerShape(InnerRadius))
            .drawWithCache {
                val padX = 16.dp.toPx()
                val nodeW = 40.dp.toPx()
                val nodeH = 38.dp.toPx()
                val nodeY = (size.height - nodeH) / 2f
                val leftNodeX = padX
                val rightNodeX = size.width - padX - nodeW
                val laneStartX = leftNodeX + nodeW + 8.dp.toPx()
                val laneEndX = rightNodeX - 8.dp.toPx()
                val lane1Y = size.height * 0.34f
                val lane2Y = size.height * 0.66f
                val laneStroke = 2.dp.toPx()
                val nodeCorner = CornerRadius(10.dp.toPx(), 10.dp.toPx())
                val nodeBorderStroke = Stroke(width = 1.2.dp.toPx())
                val glyphStroke = Stroke(width = 1.5.dp.toPx(), cap = StrokeCap.Round)
                val dashedEffect = PathEffect.dashPathEffect(floatArrayOf(10f, 8f), 0f)
                val haloRadius = 6.dp.toPx()
                val coreRadius = 3.dp.toPx()

                val nodeBg = colors.glassSurface1
                val nodeBorder = colors.glassBorder
                val iconColor = colors.textSecondary
                val green = colors.statusGreen
                val greenHalo = colors.statusGreen.copy(alpha = 0.28f)
                val slate = colors.statusSlate

                onDrawBehind {
                    val p = phase.floatValue

                    // Lane 1 (always active solid green)
                    drawLine(
                        color = green.copy(alpha = 0.7f),
                        start = Offset(laneStartX, lane1Y),
                        end = Offset(laneEndX, lane1Y),
                        strokeWidth = laneStroke,
                        cap = StrokeCap.Round
                    )

                    // Lane 2 (solid green in Balanced; dashed slate standby in Sticky)
                    if (isSticky) {
                        drawLine(
                            color = slate.copy(alpha = 0.65f),
                            start = Offset(laneStartX, lane2Y),
                            end = Offset(laneEndX, lane2Y),
                            strokeWidth = laneStroke * 0.9f,
                            cap = StrokeCap.Round,
                            pathEffect = dashedEffect
                        )
                    } else {
                        drawLine(
                            color = green.copy(alpha = 0.7f),
                            start = Offset(laneStartX, lane2Y),
                            end = Offset(laneEndX, lane2Y),
                            strokeWidth = laneStroke,
                            cap = StrokeCap.Round
                        )
                    }

                    // Animated packet dots along active lane(s)
                    val span = (laneEndX - laneStartX).coerceAtLeast(1f)
                    for (i in 0 until 3) {
                        val t1 = (p + i / 3f) % 1f
                        val x1 = laneStartX + span * t1
                        drawCircle(color = greenHalo, radius = haloRadius, center = Offset(x1, lane1Y))
                        drawCircle(color = green, radius = coreRadius, center = Offset(x1, lane1Y))

                        if (!isSticky) {
                            val t2 = (p + i / 3f + 0.16f) % 1f
                            val x2 = laneStartX + span * t2
                            drawCircle(color = greenHalo, radius = haloRadius, center = Offset(x2, lane2Y))
                            drawCircle(color = green, radius = coreRadius, center = Offset(x2, lane2Y))
                        }
                    }

                    // Left [Phone] node
                    drawRoundRect(
                        color = nodeBg,
                        topLeft = Offset(leftNodeX, nodeY),
                        size = Size(nodeW, nodeH),
                        cornerRadius = nodeCorner
                    )
                    drawRoundRect(
                        color = nodeBorder,
                        topLeft = Offset(leftNodeX, nodeY),
                        size = Size(nodeW, nodeH),
                        cornerRadius = nodeCorner,
                        style = nodeBorderStroke
                    )
                    // Minimal phone glyph inside left node
                    val phoneW = 12.dp.toPx()
                    val phoneH = 19.dp.toPx()
                    val phoneX = leftNodeX + (nodeW - phoneW) / 2f
                    val phoneY = nodeY + (nodeH - phoneH) / 2f
                    drawRoundRect(
                        color = iconColor,
                        topLeft = Offset(phoneX, phoneY),
                        size = Size(phoneW, phoneH),
                        cornerRadius = CornerRadius(2.5.dp.toPx(), 2.5.dp.toPx()),
                        style = glyphStroke
                    )
                    drawLine(
                        color = iconColor,
                        start = Offset(phoneX + phoneW * 0.32f, phoneY + phoneH - 3.dp.toPx()),
                        end = Offset(phoneX + phoneW * 0.68f, phoneY + phoneH - 3.dp.toPx()),
                        strokeWidth = 1.4.dp.toPx(),
                        cap = StrokeCap.Round
                    )

                    // Right [Cloud] node
                    drawRoundRect(
                        color = nodeBg,
                        topLeft = Offset(rightNodeX, nodeY),
                        size = Size(nodeW, nodeH),
                        cornerRadius = nodeCorner
                    )
                    drawRoundRect(
                        color = nodeBorder,
                        topLeft = Offset(rightNodeX, nodeY),
                        size = Size(nodeW, nodeH),
                        cornerRadius = nodeCorner,
                        style = nodeBorderStroke
                    )
                    // Minimal cloud glyph inside right node
                    val cloudCx = rightNodeX + nodeW / 2f
                    val cloudCy = nodeY + nodeH / 2f + 2.dp.toPx()
                    drawCircle(
                        color = iconColor,
                        radius = 5.5.dp.toPx(),
                        center = Offset(cloudCx - 2.dp.toPx(), cloudCy - 2.5.dp.toPx()),
                        style = glyphStroke
                    )
                    drawCircle(
                        color = iconColor,
                        radius = 4.dp.toPx(),
                        center = Offset(cloudCx + 5.dp.toPx(), cloudCy - 0.5.dp.toPx()),
                        style = glyphStroke
                    )
                    drawLine(
                        color = iconColor,
                        start = Offset(cloudCx - 7.5.dp.toPx(), cloudCy + 3.5.dp.toPx()),
                        end = Offset(cloudCx + 8.5.dp.toPx(), cloudCy + 3.5.dp.toPx()),
                        strokeWidth = 1.5.dp.toPx(),
                        cap = StrokeCap.Round
                    )
                }
            }
    )
}

@Composable
private fun <T> SegmentedControlRow(
    options: List<Pair<T, String>>,
    selectedValue: T,
    onSelect: (T) -> Unit
) {
    val colors = NetShaperTheme.colors
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .clip(RoundedCornerShape(TrackRadius))
            .background(colors.glassSurface2)
            .border(0.85.dp, colors.glassBorder, RoundedCornerShape(TrackRadius))
            .padding(3.dp),
        horizontalArrangement = Arrangement.spacedBy(4.dp)
    ) {
        options.forEach { (value, label) ->
            val active = value == selectedValue
            Box(
                modifier = Modifier
                    .weight(1f)
                    .height(34.dp)
                    .clip(RoundedCornerShape(ThumbRadius))
                    .background(if (active) colors.glassSurface1 else Color.Transparent)
                    .then(
                        if (active) {
                            Modifier.border(
                                width = 0.85.dp,
                                color = colors.accentBlue.copy(alpha = 0.45f),
                                shape = RoundedCornerShape(ThumbRadius)
                            )
                        } else {
                            Modifier
                        }
                    )
                    .clickable { onSelect(value) },
                contentAlignment = Alignment.Center
            ) {
                Text(
                    text = label,
                    fontSize = 12.sp,
                    fontWeight = if (active) FontWeight.SemiBold else FontWeight.Medium,
                    color = if (active) colors.accentBlue else colors.textSecondary,
                    maxLines = 1,
                    softWrap = false,
                    overflow = TextOverflow.Ellipsis
                )
            }
        }
    }
}

@Composable
private fun accountTextFieldColors() = OutlinedTextFieldDefaults.colors(
    focusedTextColor = NetShaperTheme.colors.textPrimary,
    unfocusedTextColor = NetShaperTheme.colors.textPrimary,
    disabledTextColor = NetShaperTheme.colors.textTertiary,
    focusedContainerColor = NetShaperTheme.colors.inputBg,
    unfocusedContainerColor = NetShaperTheme.colors.inputBg,
    disabledContainerColor = NetShaperTheme.colors.inputBg.copy(alpha = 0.65f),
    focusedBorderColor = NetShaperTheme.colors.accentBlue,
    unfocusedBorderColor = NetShaperTheme.colors.glassBorder,
    disabledBorderColor = NetShaperTheme.colors.glassBorder.copy(alpha = 0.5f),
    cursorColor = NetShaperTheme.colors.accentBlue
)

private fun formatCoreHours(hours: Double): String {
    return if (hours == hours.toLong().toDouble()) {
        String.format(Locale.US, "%.0f", hours)
    } else {
        String.format(Locale.US, "%.1f", hours)
    }
}
