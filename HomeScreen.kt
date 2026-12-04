package com.netshaper.mobile.ui.screens

import android.content.Intent
import android.widget.Toast
import androidx.compose.animation.animateColorAsState
import androidx.compose.animation.core.animateFloatAsState
import androidx.compose.animation.core.tween
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.interaction.MutableInteractionSource
import androidx.compose.foundation.interaction.collectIsPressedAsState
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.IntrinsicSize
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxHeight
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableFloatStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.runtime.withFrameNanos
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.draw.drawWithCache
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.Path
import androidx.compose.ui.graphics.StrokeCap
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.graphics.graphicsLayer
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.LocalLayoutDirection
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.LayoutDirection
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.compose.LocalLifecycleOwner
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import androidx.lifecycle.compose.currentStateAsState
import com.netshaper.mobile.engine.Formatters
import com.netshaper.mobile.engine.MobileSnapshot
import com.netshaper.mobile.engine.WorkerSnapshot
import com.netshaper.mobile.ui.theme.AppleSpringEasing
import com.netshaper.mobile.ui.theme.CardRadius
import com.netshaper.mobile.ui.theme.ControlRadius
import com.netshaper.mobile.ui.theme.CopyGlyph
import com.netshaper.mobile.ui.theme.ExternalLinkGlyph
import com.netshaper.mobile.ui.theme.GlassCard
import com.netshaper.mobile.ui.theme.IecPowerGlyph
import com.netshaper.mobile.ui.theme.InnerRadius
import com.netshaper.mobile.ui.theme.NetShaperTheme
import com.netshaper.mobile.ui.theme.TimerGlyph
import com.netshaper.mobile.ui.theme.isReducedMotionEnabled
import com.netshaper.mobile.ui.theme.tintAlpha
import com.netshaper.mobile.viewmodel.NetShaperViewModel
import java.util.Locale
import kotlin.math.PI
import kotlin.math.roundToInt
import kotlin.math.sin

@Composable
fun HomeScreen(viewModel: NetShaperViewModel) {
    val snap by viewModel.snapshot.collectAsStateWithLifecycle()
    val colors = NetShaperTheme.colors

    Column(
        modifier = Modifier
            .fillMaxSize()
            .verticalScroll(rememberScrollState()),
        verticalArrangement = Arrangement.spacedBy(12.dp)
    ) {
        HeroPowerCard(
            snap = snap,
            onToggleTunnel = viewModel::toggleTunnel,
            onCopyAddr = {
                viewModel.copyText(
                    label = "Proxy Address",
                    text = snap.localAddr,
                    toast = "Copied ${snap.localAddr}"
                )
            },
            onOpenTimer = viewModel::openTimerSheet
        )

        WorkerLiveStrip(snap = snap)

        Row(
            modifier = Modifier
                .fillMaxWidth()
                .height(IntrinsicSize.Min),
            horizontalArrangement = Arrangement.spacedBy(8.dp)
        ) {
            val latencyText = if (snap.latencyP50Ms > 0.0) {
                "${snap.latencyP50Ms.roundToInt()} ms"
            } else {
                "-- ms"
            }
            MetricPillCard(
                modifier = Modifier
                    .weight(1f)
                    .fillMaxHeight(),
                label = "Latency",
                value = latencyText,
                valueColor = colors.textPrimary
            )
            MetricPillCard(
                modifier = Modifier
                    .weight(1f)
                    .fillMaxHeight(),
                label = "Pool",
                value = "${snap.healthyWorkers} / ${snap.poolSize}",
                valueColor = if (snap.healthyWorkers > 0) colors.statusGreen else colors.textSecondary
            )
            MetricPillCard(
                modifier = Modifier
                    .weight(1f)
                    .fillMaxHeight(),
                label = "Streams",
                value = "${snap.activeConns}",
                valueColor = colors.accentBlue
            )
        }

        TransferAndGuardCard(snap = snap)

        V2RayNGQuickConnectCard(
            onCopyUri = viewModel::copyV2RayNGProfile
        )

        Spacer(modifier = Modifier.height(12.dp))
    }
}

@Composable
private fun HeroPowerCard(
    snap: MobileSnapshot,
    onToggleTunnel: () -> Unit,
    onCopyAddr: () -> Unit,
    onOpenTimer: () -> Unit
) {
    val context = LocalContext.current
    val colors = NetShaperTheme.colors
    val lifecycleState by LocalLifecycleOwner.current.lifecycle.currentStateAsState()
    val reducedMotion = remember(context) { isReducedMotionEnabled(context) }

    val waveActive = (snap.state == "RUNNING" || snap.state == "STARTING") &&
        lifecycleState.isAtLeast(Lifecycle.State.RESUMED) &&
        !reducedMotion

    val waveColor = when (snap.state) {
        "RUNNING" -> colors.statusGreen
        "STARTING", "DEGRADED", "STOPPING" -> colors.statusAmber
        else -> colors.statusSlate
    }

    val ringColor by animateColorAsState(
        targetValue = when (snap.state) {
            "RUNNING" -> colors.statusGreen
            "STARTING", "DEGRADED", "STOPPING", "PAUSED_OFFLINE" -> colors.statusAmber
            "ERROR" -> colors.statusRed
            else -> colors.statusSlate
        },
        animationSpec = tween(320),
        label = "powerRingColor"
    )
    val fillColor by animateColorAsState(
        targetValue = when (snap.state) {
            "RUNNING" -> colors.statusGreen.copy(alpha = tintAlpha(colors.isDark, 0.16f, 0.12f))
            "STARTING", "DEGRADED", "STOPPING", "PAUSED_OFFLINE" ->
                colors.statusAmber.copy(alpha = tintAlpha(colors.isDark, 0.16f, 0.12f))
            "ERROR" -> colors.statusRed.copy(alpha = tintAlpha(colors.isDark, 0.16f, 0.12f))
            else -> colors.glassSurface2
        },
        animationSpec = tween(320),
        label = "powerFillColor"
    )

    val interactionSource = remember { MutableInteractionSource() }
    val isPressed by interactionSource.collectIsPressedAsState()
    val pressScale by animateFloatAsState(
        targetValue = if (isPressed) 0.94f else 1f,
        animationSpec = tween(durationMillis = 160, easing = AppleSpringEasing),
        label = "powerPressScale"
    )

    val (statusTitle, statusColor) = when (snap.state) {
        "RUNNING" -> "Connected" to colors.statusGreen
        "STARTING" -> "Connecting\u2026" to colors.statusAmber
        "DEGRADED" -> "Limited" to colors.statusAmber
        "STOPPING" -> "Disconnecting\u2026" to colors.statusAmber
        "PAUSED_OFFLINE" -> "Offline" to colors.statusAmber
        "ERROR" -> "Error" to colors.statusRed
        else -> if (snap.lastError.isNotBlank()) {
            "Error" to colors.statusRed
        } else {
            "Disconnected" to colors.textSecondary
        }
    }

    GlassCard(
        modifier = Modifier.fillMaxWidth(),
        shape = RoundedCornerShape(CardRadius),
        contentPadding = PaddingValues(0.dp)
    ) {
        Box(modifier = Modifier.fillMaxWidth()) {
            LiveSineWaveBackdrop(
                isAnimating = waveActive,
                isFlat = snap.state != "RUNNING" && snap.state != "STARTING",
                waveColor = waveColor,
                modifier = Modifier
                    .matchParentSize()
                    .clip(RoundedCornerShape(CardRadius))
            )

            Column(
                modifier = Modifier
                    .fillMaxWidth()
                    .padding(horizontal = 16.dp, vertical = 18.dp),
                horizontalAlignment = Alignment.CenterHorizontally
            ) {
                // Concentric halo + animated IEC Power Ring
                Box(
                    modifier = Modifier.size(124.dp),
                    contentAlignment = Alignment.Center
                ) {
                    if (snap.state == "RUNNING" || snap.state == "STARTING") {
                        Box(
                            modifier = Modifier
                                .fillMaxSize()
                                .clip(CircleShape)
                                .background(
                                    Brush.radialGradient(
                                        colors = listOf(
                                            ringColor.copy(alpha = if (colors.isDark) 0.24f else 0.16f),
                                            Color.Transparent
                                        )
                                    )
                                )
                        )
                    }

                    Box(
                        modifier = Modifier
                            .size(100.dp)
                            .graphicsLayer {
                                scaleX = pressScale
                                scaleY = pressScale
                            }
                            .clip(CircleShape)
                            .background(fillColor)
                            .border(2.5.dp, ringColor, CircleShape)
                            .clickable(
                                interactionSource = interactionSource,
                                indication = null,
                                onClick = onToggleTunnel
                            ),
                        contentAlignment = Alignment.Center
                    ) {
                        IecPowerGlyph(
                            modifier = Modifier.size(38.dp),
                            color = if (snap.state == "STOPPED") colors.textPrimary else ringColor
                        )
                    }
                }

                Spacer(modifier = Modifier.height(10.dp))

                Text(
                    text = statusTitle,
                    fontSize = 18.sp,
                    fontWeight = FontWeight.SemiBold,
                    color = statusColor,
                    maxLines = 1,
                    softWrap = false
                )

                if (snap.state == "STARTING" && snap.guardThrottleWaitMs > 0L) {
                    Spacer(modifier = Modifier.height(4.dp))
                    Text(
                        text = "Rate limited · retry in ${Formatters.formatCountdownMs(snap.guardThrottleWaitMs)}",
                        fontSize = 12.sp,
                        color = colors.statusAmber,
                        style = TextStyle(fontFeatureSettings = "tnum"),
                        textAlign = TextAlign.Center,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis
                    )
                } else if (snap.underlayBlocked && snap.state == "RUNNING") {
                    Spacer(modifier = Modifier.height(4.dp))
                    Text(
                        text = "Direct ping blocked · tunnels active",
                        fontSize = 12.sp,
                        color = colors.textTertiary,
                        textAlign = TextAlign.Center,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis
                    )
                } else if (snap.state == "STOPPED" && snap.lastError.isNotBlank()) {
                    Spacer(modifier = Modifier.height(4.dp))
                    Text(
                        text = snap.lastError,
                        fontSize = 12.sp,
                        color = colors.statusRed,
                        textAlign = TextAlign.Center,
                        maxLines = 2,
                        overflow = TextOverflow.Ellipsis
                    )
                }

                Spacer(modifier = Modifier.height(12.dp))

                // 2-Tier Action Rows (zero overflow @ 360dp / 1.3x)
                CompositionLocalProvider(LocalLayoutDirection provides LayoutDirection.Ltr) {
                    // Row 1: Copyable address + uptime pill
                    Row(
                        modifier = Modifier
                            .heightIn(min = 36.dp)
                            .clip(CircleShape)
                            .background(colors.glassSurface2)
                            .border(0.75.dp, colors.glassBorder, CircleShape)
                            .clickable(onClick = onCopyAddr)
                            .padding(horizontal = 12.dp, vertical = 6.dp),
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.spacedBy(8.dp)
                    ) {
                        Text(
                            text = "${snap.localAddr} · ${Formatters.formatUptime(snap.uptimeSec)}",
                            fontSize = 12.sp,
                            fontFamily = FontFamily.Monospace,
                            fontWeight = FontWeight.Medium,
                            color = colors.textPrimary,
                            style = TextStyle(fontFeatureSettings = "tnum"),
                            maxLines = 1,
                            softWrap = false,
                            overflow = TextOverflow.Ellipsis
                        )
                        CopyGlyph(color = colors.textTertiary, size = 14.dp)
                    }

                    // Row 2: Interactive Auto-Disconnect Timer pill (active/transitioning only)
                    if (snap.isActiveOrTransitioning) {
                        Spacer(modifier = Modifier.height(8.dp))
                        val timerActive = snap.autoDisconnectActive
                        val timerBg = if (timerActive) {
                            colors.accentBlue.copy(alpha = tintAlpha(colors.isDark))
                        } else {
                            colors.glassSurface2
                        }
                        val timerBorder = if (timerActive) {
                            colors.accentBlue.copy(alpha = 0.45f)
                        } else {
                            colors.glassBorder
                        }
                        val timerFg = if (timerActive) colors.accentBlue else colors.textSecondary
                        val timerLabel = if (timerActive) {
                            val action = if (snap.autoDisconnectStopServer) "Stop Server" else "Keep On"
                            "${formatTimerShort(snap.autoDisconnectRemainingSec)} · $action"
                        } else {
                            "Timer"
                        }

                        Row(
                            modifier = Modifier
                                .heightIn(min = 36.dp)
                                .clip(CircleShape)
                                .background(timerBg)
                                .border(0.85.dp, timerBorder, CircleShape)
                                .clickable(onClick = onOpenTimer)
                                .padding(horizontal = 14.dp, vertical = 6.dp),
                            verticalAlignment = Alignment.CenterVertically,
                            horizontalArrangement = Arrangement.spacedBy(6.dp)
                        ) {
                            TimerGlyph(color = timerFg, size = 14.dp)
                            Text(
                                text = timerLabel,
                                fontSize = 12.sp,
                                fontWeight = FontWeight.SemiBold,
                                color = timerFg,
                                style = TextStyle(fontFeatureSettings = "tnum"),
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
}

@Composable
private fun LiveSineWaveBackdrop(
    isAnimating: Boolean,
    isFlat: Boolean,
    waveColor: Color,
    modifier: Modifier = Modifier
) {
    var phase by remember { mutableFloatStateOf(0f) }

    LaunchedEffect(isAnimating) {
        if (!isAnimating) return@LaunchedEffect
        var lastFrameNs = 0L
        while (true) {
            withFrameNanos { frameNs ->
                if (lastFrameNs != 0L) {
                    val dt = ((frameNs - lastFrameNs) / 1_000_000_000f).coerceIn(0f, 0.05f)
                    phase = (phase + dt * 2.2f) % (2f * PI.toFloat())
                }
                lastFrameNs = frameNs
            }
        }
    }

    Box(
        modifier = modifier.drawWithCache {
            val path = Path()
            val strokeThin = Stroke(width = 1.5.dp.toPx(), cap = StrokeCap.Round)
            val strokeMed = Stroke(width = 2.dp.toPx(), cap = StrokeCap.Round)
            onDrawBehind {
                val w = size.width
                val h = size.height
                if (w <= 0f || h <= 0f) return@onDrawBehind
                val centerY = h * 0.42f

                if (isFlat) {
                    path.rewind()
                    path.moveTo(0f, centerY)
                    path.lineTo(w, centerY)
                    drawPath(
                        path = path,
                        color = waveColor.copy(alpha = 0.14f),
                        style = strokeThin
                    )
                    return@onDrawBehind
                }

                val p = phase
                val samples = 40
                val twoPi = 2f * PI.toFloat()

                // Layer 1 (primary wave)
                path.rewind()
                for (i in 0..samples) {
                    val frac = i.toFloat() / samples
                    val x = frac * w
                    val envelope = sin(frac * PI.toFloat())
                    val y = centerY + sin(frac * twoPi * 1.8f + p) * (h * 0.11f) * envelope
                    if (i == 0) path.moveTo(x, y) else path.lineTo(x, y)
                }
                drawPath(path = path, color = waveColor.copy(alpha = 0.22f), style = strokeMed)

                // Layer 2 (secondary harmonic)
                path.rewind()
                for (i in 0..samples) {
                    val frac = i.toFloat() / samples
                    val x = frac * w
                    val envelope = sin(frac * PI.toFloat())
                    val y = centerY + sin(frac * twoPi * 2.4f - p * 1.3f + 1.1f) * (h * 0.08f) * envelope
                    if (i == 0) path.moveTo(x, y) else path.lineTo(x, y)
                }
                drawPath(path = path, color = waveColor.copy(alpha = 0.14f), style = strokeThin)

                // Layer 3 (soft backdrop ribbon)
                path.rewind()
                for (i in 0..samples) {
                    val frac = i.toFloat() / samples
                    val x = frac * w
                    val envelope = sin(frac * PI.toFloat())
                    val y = centerY + sin(frac * twoPi * 1.3f + p * 0.7f + 2.4f) * (h * 0.13f) * envelope
                    if (i == 0) path.moveTo(x, y) else path.lineTo(x, y)
                }
                drawPath(path = path, color = waveColor.copy(alpha = 0.09f), style = strokeThin)
            }
        }
    )
}

@Composable
private fun WorkerLiveStrip(snap: MobileSnapshot) {
    val displayWorkers = if (snap.workers.isNotEmpty()) {
        snap.workers.take(2)
    } else {
        listOf(
            WorkerSnapshot(id = "tunnel-1", state = "OFFLINE", badge = "OFFLINE"),
            WorkerSnapshot(id = "tunnel-2", state = "OFFLINE", badge = "OFFLINE")
        )
    }

    Row(
        modifier = Modifier
            .fillMaxWidth()
            .height(IntrinsicSize.Min),
        horizontalArrangement = Arrangement.spacedBy(10.dp)
    ) {
        displayWorkers.forEachIndexed { index, worker ->
            WorkerMiniCard(
                index = index,
                worker = worker,
                modifier = Modifier
                    .weight(1f)
                    .fillMaxHeight()
            )
        }
    }
}

@Composable
private fun WorkerMiniCard(
    index: Int,
    worker: WorkerSnapshot,
    modifier: Modifier = Modifier
) {
    val colors = NetShaperTheme.colors
    val badge = worker.badge.ifBlank { worker.state }.uppercase(Locale.US)

    val (borderWidth, targetBorderColor) = when (badge) {
        "ACTIVE", "SHARED" -> 1.5.dp to colors.tunnelActiveBorder
        "SLOW", "STARTING", "DEGRADED", "DRAINING" -> 1.dp to colors.statusAmber.copy(alpha = 0.45f)
        else -> 0.85.dp to colors.glassBorder
    }
    val borderColor by animateColorAsState(
        targetValue = targetBorderColor,
        animationSpec = tween(280),
        label = "workerBorderColor"
    )

    val (dotColor, badgeTextColor, badgeBg) = when (badge) {
        "ACTIVE" -> Triple(
            colors.statusGreen,
            colors.statusGreen,
            colors.statusGreen.copy(alpha = tintAlpha(colors.isDark))
        )
        "SHARED" -> Triple(
            colors.accentBlue,
            colors.accentBlue,
            colors.accentBlue.copy(alpha = tintAlpha(colors.isDark))
        )
        "SLOW", "STARTING", "DEGRADED", "DRAINING" -> Triple(
            colors.statusAmber,
            colors.statusAmber,
            colors.statusAmber.copy(alpha = tintAlpha(colors.isDark))
        )
        "BACKUP", "STANDBY", "READY" -> Triple(
            colors.textSecondary,
            colors.textSecondary,
            colors.glassSurface2
        )
        else -> Triple(
            colors.statusSlate,
            colors.textTertiary,
            colors.glassSurface2
        )
    }

    val rttLabel = if (worker.ewmaRttMs > 0.0) {
        "${worker.ewmaRttMs.roundToInt()} ms"
    } else {
        "-- ms"
    }

    GlassCard(
        modifier = modifier,
        shape = RoundedCornerShape(InnerRadius),
        borderColor = borderColor,
        borderWidth = borderWidth,
        contentPadding = PaddingValues(12.dp)
    ) {
        Column(
            modifier = Modifier.fillMaxWidth(),
            verticalArrangement = Arrangement.spacedBy(8.dp)
        ) {
            // Row 1: Status dot + Tunnel N
            Row(
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(6.dp)
            ) {
                Box(
                    modifier = Modifier
                        .size(8.dp)
                        .clip(CircleShape)
                        .background(dotColor)
                )
                Text(
                    text = "Tunnel ${index + 1}",
                    fontSize = 13.sp,
                    fontWeight = FontWeight.SemiBold,
                    color = colors.textPrimary,
                    maxLines = 1,
                    softWrap = false,
                    overflow = TextOverflow.Ellipsis
                )
            }

            // Row 2: Authoritative canonical badge pill
            Text(
                text = badge,
                fontSize = 12.sp,
                fontWeight = FontWeight.SemiBold,
                color = badgeTextColor,
                maxLines = 1,
                softWrap = false,
                overflow = TextOverflow.Ellipsis,
                modifier = Modifier
                    .clip(CircleShape)
                    .background(badgeBg)
                    .padding(horizontal = 8.dp, vertical = 2.dp)
            )

            // Row 3: RTT & active streams (tnum)
            CompositionLocalProvider(LocalLayoutDirection provides LayoutDirection.Ltr) {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Text(
                        text = rttLabel,
                        fontSize = 12.sp,
                        fontWeight = FontWeight.Medium,
                        color = colors.textPrimary,
                        style = TextStyle(fontFeatureSettings = "tnum"),
                        maxLines = 1,
                        softWrap = false
                    )
                    Text(
                        text = "${worker.activeStreams} ch",
                        fontSize = 12.sp,
                        fontWeight = FontWeight.Normal,
                        color = colors.textTertiary,
                        style = TextStyle(fontFeatureSettings = "tnum"),
                        maxLines = 1,
                        softWrap = false
                    )
                }
            }
        }
    }
}

@Composable
private fun MetricPillCard(
    modifier: Modifier = Modifier,
    label: String,
    value: String,
    valueColor: Color
) {
    val colors = NetShaperTheme.colors
    GlassCard(
        modifier = modifier,
        shape = RoundedCornerShape(InnerRadius),
        contentPadding = PaddingValues(horizontal = 8.dp, vertical = 12.dp)
    ) {
        Column(
            modifier = Modifier.fillMaxSize(),
            horizontalAlignment = Alignment.CenterHorizontally,
            verticalArrangement = Arrangement.Center
        ) {
            Text(
                text = label,
                fontSize = 12.sp,
                fontWeight = FontWeight.Medium,
                color = colors.textTertiary,
                maxLines = 1,
                softWrap = false,
                overflow = TextOverflow.Ellipsis
            )
            Spacer(modifier = Modifier.height(4.dp))
            Text(
                text = value,
                fontSize = 14.sp,
                fontWeight = FontWeight.Bold,
                color = valueColor,
                style = TextStyle(fontFeatureSettings = "tnum"),
                maxLines = 1,
                softWrap = false,
                overflow = TextOverflow.Ellipsis
            )
        }
    }
}

@Composable
private fun TransferAndGuardCard(snap: MobileSnapshot) {
    val colors = NetShaperTheme.colors
    GlassCard(
        modifier = Modifier.fillMaxWidth(),
        shape = RoundedCornerShape(CardRadius),
        contentPadding = PaddingValues(14.dp)
    ) {
        Column(
            modifier = Modifier.fillMaxWidth(),
            verticalArrangement = Arrangement.spacedBy(10.dp)
        ) {
            CompositionLocalProvider(LocalLayoutDirection provides LayoutDirection.Ltr) {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Text(
                        text = "\u2191 ${Formatters.formatBytesShort(snap.bytesUp)}",
                        fontSize = 14.sp,
                        fontWeight = FontWeight.SemiBold,
                        color = colors.textPrimary,
                        style = TextStyle(fontFeatureSettings = "tnum"),
                        maxLines = 1,
                        softWrap = false
                    )
                    Text(
                        text = "\u2193 ${Formatters.formatBytesShort(snap.bytesDown)}",
                        fontSize = 14.sp,
                        fontWeight = FontWeight.SemiBold,
                        color = colors.statusGreen,
                        style = TextStyle(fontFeatureSettings = "tnum"),
                        maxLines = 1,
                        softWrap = false
                    )
                }
            }

            if (snap.guardCooldownMs > 0L) {
                Text(
                    text = "API Guard paused · ${Formatters.formatCountdownMs(snap.guardCooldownMs)}",
                    fontSize = 12.sp,
                    fontWeight = FontWeight.Medium,
                    color = colors.statusAmber,
                    style = TextStyle(fontFeatureSettings = "tnum"),
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis
                )
            } else if (snap.guardBudgetWaitMs > 0L) {
                Text(
                    text = "API Guard wait · ${Formatters.formatCountdownMs(snap.guardBudgetWaitMs)}",
                    fontSize = 12.sp,
                    fontWeight = FontWeight.Medium,
                    color = colors.statusAmber,
                    style = TextStyle(fontFeatureSettings = "tnum"),
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis
                )
            }

            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.spacedBy(12.dp)
            ) {
                GuardMeterBar(
                    label = "5m",
                    used = snap.guardCalls5m,
                    max = snap.guardMax5m,
                    modifier = Modifier.weight(1f)
                )
                GuardMeterBar(
                    label = "1h",
                    used = snap.guardCallsHour,
                    max = snap.guardMaxHour,
                    modifier = Modifier.weight(1f)
                )
            }
        }
    }
}

@Composable
private fun GuardMeterBar(
    label: String,
    used: Int,
    max: Int,
    modifier: Modifier = Modifier
) {
    val colors = NetShaperTheme.colors
    val fraction = if (max > 0) (used.toFloat() / max.toFloat()).coerceIn(0f, 1f) else 0f
    val fillColor = when {
        fraction >= 1f -> colors.statusRed
        fraction >= 0.8f -> colors.statusAmber
        else -> colors.accentBlue
    }

    Column(
        modifier = modifier,
        verticalArrangement = Arrangement.spacedBy(4.dp)
    ) {
        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.SpaceBetween,
            verticalAlignment = Alignment.CenterVertically
        ) {
            Text(
                text = "API $label",
                fontSize = 12.sp,
                color = colors.textTertiary,
                maxLines = 1,
                softWrap = false
            )
            Text(
                text = "$used/$max",
                fontSize = 12.sp,
                fontWeight = FontWeight.Medium,
                color = colors.textSecondary,
                style = TextStyle(fontFeatureSettings = "tnum"),
                maxLines = 1,
                softWrap = false
            )
        }
        Box(
            modifier = Modifier
                .fillMaxWidth()
                .height(4.dp)
                .clip(CircleShape)
                .background(colors.glassSurface2)
        ) {
            if (fraction > 0f) {
                Box(
                    modifier = Modifier
                        .fillMaxWidth(fraction.coerceAtLeast(0.05f))
                        .height(4.dp)
                        .clip(CircleShape)
                        .background(fillColor)
                )
            }
        }
    }
}

@Composable
private fun V2RayNGQuickConnectCard(
    onCopyUri: () -> Unit
) {
    val context = LocalContext.current
    val colors = NetShaperTheme.colors

    GlassCard(
        modifier = Modifier.fillMaxWidth(),
        shape = RoundedCornerShape(CardRadius),
        contentPadding = PaddingValues(horizontal = 14.dp, vertical = 12.dp)
    ) {
        Row(
            modifier = Modifier.fillMaxWidth(),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(8.dp)
        ) {
            Text(
                text = "v2rayNG Proxy",
                fontSize = 13.sp,
                fontWeight = FontWeight.SemiBold,
                color = colors.textPrimary,
                maxLines = 1,
                softWrap = false,
                overflow = TextOverflow.Ellipsis,
                modifier = Modifier.weight(1f)
            )

            Row(
                modifier = Modifier
                    .heightIn(min = 36.dp)
                    .clip(RoundedCornerShape(ControlRadius))
                    .background(colors.btnPrimaryBg)
                    .clickable(onClick = onCopyUri)
                    .padding(horizontal = 12.dp),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(5.dp)
            ) {
                CopyGlyph(color = Color.White, size = 13.dp)
                Text(
                    text = "Copy URI",
                    fontSize = 12.sp,
                    fontWeight = FontWeight.SemiBold,
                    color = Color.White,
                    maxLines = 1,
                    softWrap = false
                )
            }

            Row(
                modifier = Modifier
                    .heightIn(min = 36.dp)
                    .clip(RoundedCornerShape(ControlRadius))
                    .background(colors.glassSurface2)
                    .border(0.85.dp, colors.glassBorder, RoundedCornerShape(ControlRadius))
                    .clickable {
                        val launchIntent = runCatching {
                            context.packageManager.getLaunchIntentForPackage("com.v2ray.ang")
                        }.getOrNull()
                        if (launchIntent != null) {
                            launchIntent.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
                            runCatching { context.startActivity(launchIntent) }
                        } else {
                            Toast.makeText(context, "v2rayNG is not installed", Toast.LENGTH_SHORT).show()
                        }
                    }
                    .padding(horizontal = 10.dp),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(5.dp)
            ) {
                ExternalLinkGlyph(color = colors.textPrimary, size = 13.dp)
                Text(
                    text = "Open",
                    fontSize = 12.sp,
                    fontWeight = FontWeight.SemiBold,
                    color = colors.textPrimary,
                    maxLines = 1,
                    softWrap = false
                )
            }
        }
    }
}

private fun formatTimerShort(totalSec: Long): String {
    val clamped = totalSec.coerceAtLeast(0L)
    val h = clamped / 3600L
    val m = (clamped % 3600L) / 60L
    val s = clamped % 60L
    return when {
        h > 0L -> String.format(Locale.US, "%dh %02dm", h, m)
        m > 0L -> String.format(Locale.US, "%dm %02ds", m, s)
        else -> String.format(Locale.US, "%ds", s)
    }
}
