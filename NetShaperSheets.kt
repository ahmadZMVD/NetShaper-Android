package com.netshaper.mobile.ui.theme

import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ColumnScope
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.BottomSheetDefaults
import androidx.compose.material3.Checkbox
import androidx.compose.material3.CheckboxDefaults
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.ModalBottomSheet
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.OutlinedTextFieldDefaults
import androidx.compose.material3.SheetState
import androidx.compose.material3.Text
import androidx.compose.material3.rememberModalBottomSheetState
import androidx.compose.runtime.Composable
import androidx.compose.runtime.SideEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.alpha
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalView
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.compose.ui.window.DialogWindowProvider
import androidx.core.view.WindowCompat
import java.util.Locale

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun NetShaperBottomSheet(
    onDismissRequest: () -> Unit,
    sheetState: SheetState = rememberModalBottomSheetState(skipPartiallyExpanded = true),
    content: @Composable ColumnScope.() -> Unit
) {
    val colors = NetShaperTheme.colors
    ModalBottomSheet(
        onDismissRequest = onDismissRequest,
        sheetState = sheetState,
        containerColor = colors.sheetCard,
        contentColor = colors.textPrimary,
        shape = RoundedCornerShape(topStart = 20.dp, topEnd = 20.dp),
        contentWindowInsets = { BottomSheetDefaults.windowInsets },
        dragHandle = {
            Box(
                modifier = Modifier
                    .padding(top = 10.dp, bottom = 6.dp)
                    .size(width = 36.dp, height = 4.dp)
                    .clip(CircleShape)
                    .background(colors.textTertiary.copy(alpha = 0.35f))
            )
        }
    ) {
        val view = LocalView.current
        SideEffect {
            (view.parent as? DialogWindowProvider)?.window?.let { w ->
                WindowCompat.getInsetsController(w, w.decorView).apply {
                    isAppearanceLightStatusBars = !colors.isDark
                    isAppearanceLightNavigationBars = !colors.isDark
                }
            }
        }
        content()
    }
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun DisconnectBottomSheet(
    onStopServer: (rememberChoice: Boolean) -> Unit,
    onKeepRunning: (rememberChoice: Boolean) -> Unit,
    onDismiss: () -> Unit
) {
    val colors = NetShaperTheme.colors
    var rememberChoice by remember { mutableStateOf(false) }

    NetShaperBottomSheet(onDismissRequest = onDismiss) {
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .padding(horizontal = 20.dp, vertical = 8.dp),
            verticalArrangement = Arrangement.spacedBy(10.dp)
        ) {
            Text(
                text = "Disconnect NetShaper?",
                fontSize = 17.sp,
                fontWeight = FontWeight.SemiBold,
                color = colors.textPrimary
            )
            Text(
                text = "Choose whether to stop your cloud server to save free monthly hours.",
                fontSize = 13.sp,
                lineHeight = 18.sp,
                color = colors.textSecondary
            )

            Spacer(modifier = Modifier.height(2.dp))

            val destructiveFill = colors.statusRed.copy(alpha = if (colors.isDark) 0.15f else 0.10f)
            Box(
                modifier = Modifier
                    .fillMaxWidth()
                    .height(48.dp)
                    .clip(RoundedCornerShape(ControlRadius))
                    .background(destructiveFill)
                    .border(1.dp, colors.statusRed.copy(alpha = 0.45f), RoundedCornerShape(ControlRadius))
                    .clickable { onStopServer(rememberChoice) },
                contentAlignment = Alignment.Center
            ) {
                Text(
                    text = "Stop Server",
                    fontSize = 14.sp,
                    fontWeight = FontWeight.SemiBold,
                    color = colors.statusRed,
                    maxLines = 1,
                    softWrap = false
                )
            }

            Box(
                modifier = Modifier
                    .fillMaxWidth()
                    .height(48.dp)
                    .clip(RoundedCornerShape(ControlRadius))
                    .background(colors.glassSurface2)
                    .border(0.85.dp, colors.glassBorder, RoundedCornerShape(ControlRadius))
                    .clickable { onKeepRunning(rememberChoice) },
                contentAlignment = Alignment.Center
            ) {
                Text(
                    text = "Keep Running",
                    fontSize = 14.sp,
                    fontWeight = FontWeight.SemiBold,
                    color = colors.textPrimary,
                    maxLines = 1,
                    softWrap = false
                )
            }

            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .clip(RoundedCornerShape(ThumbRadius))
                    .clickable { rememberChoice = !rememberChoice }
                    .padding(vertical = 2.dp),
                verticalAlignment = Alignment.CenterVertically
            ) {
                Checkbox(
                    checked = rememberChoice,
                    onCheckedChange = { rememberChoice = it },
                    colors = CheckboxDefaults.colors(
                        checkedColor = colors.btnPrimaryBg,
                        uncheckedColor = colors.textTertiary,
                        checkmarkColor = Color.White
                    )
                )
                Text(
                    text = "Remember my choice",
                    fontSize = 13.sp,
                    color = colors.textSecondary,
                    maxLines = 1,
                    softWrap = false
                )
            }

            Box(
                modifier = Modifier
                    .fillMaxWidth()
                    .height(44.dp)
                    .clip(RoundedCornerShape(ControlRadius))
                    .clickable(onClick = onDismiss),
                contentAlignment = Alignment.Center
            ) {
                Text(
                    text = "Cancel",
                    fontSize = 14.sp,
                    fontWeight = FontWeight.Medium,
                    color = colors.textTertiary,
                    maxLines = 1,
                    softWrap = false
                )
            }

            Spacer(modifier = Modifier.height(12.dp))
        }
    }
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun AutoDisconnectTimerSheet(
    isActive: Boolean,
    remainingSec: Int,
    currentStopServer: Boolean,
    defaultMinutes: Int,
    defaultStopServer: Boolean,
    onSetTimer: (minutes: Int, stopServer: Boolean) -> Unit,
    onCancelTimer: () -> Unit,
    onDismiss: () -> Unit
) {
    val colors = NetShaperTheme.colors
    var minutesText by remember(defaultMinutes) {
        mutableStateOf(defaultMinutes.coerceIn(1, 720).toString())
    }
    var stopServer by remember(isActive, currentStopServer, defaultStopServer) {
        mutableStateOf(if (isActive) currentStopServer else defaultStopServer)
    }

    val parsedMinutes = minutesText.toIntOrNull()
    val isValidMinutes = parsedMinutes != null && parsedMinutes in 1..720
    val presets = listOf(15 to "15m", 30 to "30m", 60 to "1h", 120 to "2h", 240 to "4h")

    NetShaperBottomSheet(onDismissRequest = onDismiss) {
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .verticalScroll(rememberScrollState())
                .padding(horizontal = 20.dp, vertical = 8.dp),
            verticalArrangement = Arrangement.spacedBy(12.dp)
        ) {
            Text(
                text = "Auto-Disconnect Timer",
                fontSize = 17.sp,
                fontWeight = FontWeight.SemiBold,
                color = colors.textPrimary
            )

            if (isActive) {
                val actionText = if (currentStopServer) "Stop Server" else "Keep On"
                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .clip(RoundedCornerShape(InnerRadius))
                        .background(colors.accentBlue.copy(alpha = tintAlpha(colors.isDark)))
                        .border(1.dp, colors.accentBlue.copy(alpha = 0.40f), RoundedCornerShape(InnerRadius))
                        .padding(horizontal = 12.dp, vertical = 10.dp),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Text(
                        text = "Active ($actionText)",
                        fontSize = 13.sp,
                        fontWeight = FontWeight.Medium,
                        color = colors.accentBlue
                    )
                    Text(
                        text = formatRemainingTimer(remainingSec),
                        fontSize = 13.sp,
                        fontWeight = FontWeight.SemiBold,
                        color = colors.accentBlue,
                        style = TextStyle(fontFeatureSettings = "tnum")
                    )
                }
            }

            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.spacedBy(6.dp)
            ) {
                presets.forEach { (mins, label) ->
                    val selected = parsedMinutes == mins
                    Box(
                        modifier = Modifier
                            .weight(1f)
                            .height(38.dp)
                            .clip(RoundedCornerShape(ControlRadius))
                            .background(
                                if (selected) {
                                    colors.accentBlue.copy(alpha = tintAlpha(colors.isDark))
                                } else {
                                    colors.glassSurface2
                                }
                            )
                            .border(
                                width = if (selected) 1.dp else 0.85.dp,
                                color = if (selected) colors.accentBlue else colors.glassBorder,
                                shape = RoundedCornerShape(ControlRadius)
                            )
                            .clickable { minutesText = mins.toString() },
                        contentAlignment = Alignment.Center
                    ) {
                        Text(
                            text = label,
                            fontSize = 12.sp,
                            fontWeight = FontWeight.SemiBold,
                            color = if (selected) colors.accentBlue else colors.textSecondary,
                            style = TextStyle(fontFeatureSettings = "tnum"),
                            maxLines = 1,
                            softWrap = false
                        )
                    }
                }
            }

            OutlinedTextField(
                value = minutesText,
                onValueChange = { raw ->
                    minutesText = raw.filter { it.isDigit() }.take(3)
                },
                modifier = Modifier.fillMaxWidth(),
                label = {
                    Text(
                        text = "Custom minutes (1–720)",
                        fontSize = 12.sp
                    )
                },
                singleLine = true,
                isError = minutesText.isNotEmpty() && !isValidMinutes,
                keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Number),
                textStyle = TextStyle(
                    fontSize = 14.sp,
                    fontFeatureSettings = "tnum",
                    color = colors.textPrimary
                ),
                shape = RoundedCornerShape(ControlRadius),
                colors = OutlinedTextFieldDefaults.colors(
                    focusedContainerColor = colors.inputBg,
                    unfocusedContainerColor = colors.inputBg,
                    focusedBorderColor = colors.accentBlue,
                    unfocusedBorderColor = colors.glassBorder,
                    errorBorderColor = colors.statusRed,
                    focusedLabelColor = colors.accentBlue,
                    unfocusedLabelColor = colors.textTertiary,
                    cursorColor = colors.accentBlue
                )
            )

            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .clip(RoundedCornerShape(TrackRadius))
                    .background(colors.glassSurface2)
                    .border(0.85.dp, colors.glassBorder, RoundedCornerShape(TrackRadius))
                    .padding(4.dp),
                horizontalArrangement = Arrangement.spacedBy(4.dp)
            ) {
                TimerActionPill(
                    label = "Stop Server",
                    selected = stopServer,
                    onClick = { stopServer = true },
                    modifier = Modifier.weight(1f)
                )
                TimerActionPill(
                    label = "Keep On",
                    selected = !stopServer,
                    onClick = { stopServer = false },
                    modifier = Modifier.weight(1f)
                )
            }

            Box(
                modifier = Modifier
                    .fillMaxWidth()
                    .height(48.dp)
                    .alpha(if (isValidMinutes) 1f else 0.45f)
                    .clip(RoundedCornerShape(ControlRadius))
                    .background(colors.btnPrimaryBg)
                    .clickable(enabled = isValidMinutes) {
                        parsedMinutes?.let { onSetTimer(it, stopServer) }
                    },
                contentAlignment = Alignment.Center
            ) {
                Text(
                    text = "Set Timer",
                    fontSize = 14.sp,
                    fontWeight = FontWeight.SemiBold,
                    color = Color.White,
                    maxLines = 1,
                    softWrap = false
                )
            }

            if (isActive) {
                val destructiveFill = colors.statusRed.copy(alpha = if (colors.isDark) 0.15f else 0.10f)
                Box(
                    modifier = Modifier
                        .fillMaxWidth()
                        .height(44.dp)
                        .clip(RoundedCornerShape(ControlRadius))
                        .background(destructiveFill)
                        .border(1.dp, colors.statusRed.copy(alpha = 0.45f), RoundedCornerShape(ControlRadius))
                        .clickable(onClick = onCancelTimer),
                    contentAlignment = Alignment.Center
                ) {
                    Text(
                        text = "Cancel Active Timer",
                        fontSize = 13.sp,
                        fontWeight = FontWeight.SemiBold,
                        color = colors.statusRed,
                        maxLines = 1,
                        softWrap = false
                    )
                }
            }

            Spacer(modifier = Modifier.height(16.dp))
        }
    }
}

@Composable
private fun TimerActionPill(
    label: String,
    selected: Boolean,
    onClick: () -> Unit,
    modifier: Modifier = Modifier
) {
    val colors = NetShaperTheme.colors
    Box(
        modifier = modifier
            .height(38.dp)
            .clip(RoundedCornerShape(ThumbRadius))
            .background(if (selected) colors.glassSurface1 else Color.Transparent)
            .border(
                width = if (selected) 0.85.dp else 0.dp,
                color = if (selected) colors.glassBorder else Color.Transparent,
                shape = RoundedCornerShape(ThumbRadius)
            )
            .clickable(onClick = onClick),
        contentAlignment = Alignment.Center
    ) {
        Text(
            text = label,
            fontSize = 12.sp,
            fontWeight = FontWeight.SemiBold,
            color = if (selected) colors.textPrimary else colors.textTertiary,
            maxLines = 1,
            softWrap = false
        )
    }
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun StopServerConfirmDialog(
    codespaceName: String,
    onConfirm: () -> Unit,
    onDismiss: () -> Unit
) {
    val colors = NetShaperTheme.colors

    NetShaperBottomSheet(onDismissRequest = onDismiss) {
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .padding(horizontal = 20.dp, vertical = 8.dp),
            verticalArrangement = Arrangement.spacedBy(12.dp)
        ) {
            Text(
                text = "Stop Cloud Server Now?",
                fontSize = 17.sp,
                fontWeight = FontWeight.SemiBold,
                color = colors.textPrimary
            )
            Text(
                text = "Any connected device using '$codespaceName' will lose access until the server starts again.",
                fontSize = 13.sp,
                lineHeight = 19.sp,
                color = colors.textSecondary
            )

            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.spacedBy(10.dp)
            ) {
                Box(
                    modifier = Modifier
                        .weight(1f)
                        .height(48.dp)
                        .clip(RoundedCornerShape(ControlRadius))
                        .background(colors.glassSurface2)
                        .border(0.85.dp, colors.glassBorder, RoundedCornerShape(ControlRadius))
                        .clickable(onClick = onDismiss),
                    contentAlignment = Alignment.Center
                ) {
                    Text(
                        text = "Cancel",
                        fontSize = 14.sp,
                        fontWeight = FontWeight.Medium,
                        color = colors.textPrimary,
                        maxLines = 1,
                        softWrap = false
                    )
                }

                val destructiveFill = colors.statusRed.copy(alpha = if (colors.isDark) 0.15f else 0.10f)
                Box(
                    modifier = Modifier
                        .weight(1f)
                        .height(48.dp)
                        .clip(RoundedCornerShape(ControlRadius))
                        .background(destructiveFill)
                        .border(1.dp, colors.statusRed.copy(alpha = 0.45f), RoundedCornerShape(ControlRadius))
                        .clickable(onClick = onConfirm),
                    contentAlignment = Alignment.Center
                ) {
                    Text(
                        text = "Stop Server",
                        fontSize = 14.sp,
                        fontWeight = FontWeight.SemiBold,
                        color = colors.statusRed,
                        maxLines = 1,
                        softWrap = false,
                        overflow = TextOverflow.Ellipsis
                    )
                }
            }

            Spacer(modifier = Modifier.height(12.dp))
        }
    }
}

private fun formatRemainingTimer(totalSeconds: Int): String {
    val clamped = totalSeconds.coerceAtLeast(0)
    val hours = clamped / 3600
    val mins = (clamped % 3600) / 60
    val secs = clamped % 60
    return if (hours > 0) {
        String.format(Locale.US, "%dh %02dm %02ds", hours, mins, secs)
    } else {
        String.format(Locale.US, "%02dm %02ds", mins, secs)
    }
}
