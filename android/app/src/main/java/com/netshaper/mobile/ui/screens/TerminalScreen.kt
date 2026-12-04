package com.netshaper.mobile.ui.screens

import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.animation.AnimatedVisibility
import androidx.compose.animation.fadeIn
import androidx.compose.animation.fadeOut
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.interaction.DragInteraction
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
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.lazy.rememberLazyListState
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.selection.SelectionContainer
import androidx.compose.material3.DropdownMenu
import androidx.compose.material3.DropdownMenuItem
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.derivedStateOf
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableLongStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.runtime.snapshotFlow
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.platform.LocalLayoutDirection
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.LayoutDirection
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import com.netshaper.mobile.engine.LogExportHelper
import com.netshaper.mobile.ui.theme.CardRadius
import com.netshaper.mobile.ui.theme.ControlRadius
import com.netshaper.mobile.ui.theme.DownArrowGlyph
import com.netshaper.mobile.ui.theme.GlassCard
import com.netshaper.mobile.ui.theme.InnerRadius
import com.netshaper.mobile.ui.theme.NetShaperTheme
import com.netshaper.mobile.ui.theme.tintAlpha
import com.netshaper.mobile.viewmodel.NetShaperViewModel
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import java.util.Locale
import kotlin.math.abs

@Composable
fun TerminalScreen(viewModel: NetShaperViewModel) {
    val logs by viewModel.logs.collectAsStateWithLifecycle()
    val colors = NetShaperTheme.colors

    val listState = rememberLazyListState()
    val hScroll = rememberScrollState()
    val coroutineScope = rememberCoroutineScope()

    var highlightedSeq by remember { mutableLongStateOf(-1L) }
    var exportMenuExpanded by remember { mutableStateOf(false) }
    var autoFollow by remember { mutableStateOf(true) }
    var programmaticScroll by remember { mutableStateOf(false) }

    val recentLogLauncher = rememberLauncherForActivityResult(
        contract = ActivityResultContracts.CreateDocument("text/plain")
    ) { uri ->
        if (uri != null) {
            viewModel.exportRecentLogsToUri(uri)
        }
    }

    val fullArchiveLauncher = rememberLauncherForActivityResult(
        contract = ActivityResultContracts.CreateDocument("application/zip")
    ) { uri ->
        if (uri != null) {
            viewModel.exportFullArchiveToUri(uri)
        }
    }

    val isAtBottom by remember {
        derivedStateOf {
            val info = listState.layoutInfo
            val total = info.totalItemsCount
            if (total == 0) {
                true
            } else {
                val lastVisible = info.visibleItemsInfo.lastOrNull()
                lastVisible != null &&
                    lastVisible.index >= total - 1 &&
                    (lastVisible.offset + lastVisible.size) <= info.viewportEndOffset + 32
            }
        }
    }

    // Open immediately at the latest log entry when entering the Terminal tab.
    LaunchedEffect(Unit) {
        if (logs.isNotEmpty()) {
            programmaticScroll = true
            try {
                listState.scrollToItem(logs.lastIndex)
            } finally {
                programmaticScroll = false
            }
        }
    }

    // Genuine user touch drags cancel programmatic scroll so upward inspection pauses auto-follow immediately.
    LaunchedEffect(listState) {
        listState.interactionSource.interactions.collect { interaction ->
            if (interaction is DragInteraction.Start) {
                programmaticScroll = false
            }
        }
    }

    LaunchedEffect(listState) {
        var sawUserScroll = false
        snapshotFlow { Triple(listState.isScrollInProgress, isAtBottom, programmaticScroll) }
            .collect { (scrolling, atBottom, prog) ->
                if (scrolling && !prog) {
                    sawUserScroll = true
                    if (!atBottom) {
                        autoFollow = false
                    }
                } else if (!scrolling && sawUserScroll && !prog) {
                    sawUserScroll = false
                    autoFollow = atBottom
                }
            }
    }

    // Key on last seq (NOT logs.size, which stalls once the ring buffer saturates).
    LaunchedEffect(logs.lastOrNull()?.seq) {
        if (autoFollow && logs.isNotEmpty()) {
            programmaticScroll = true
            try {
                val lastVisibleIndex = listState.layoutInfo.visibleItemsInfo.lastOrNull()?.index ?: 0
                if (abs(logs.lastIndex - lastVisibleIndex) > 25) {
                    listState.scrollToItem(logs.lastIndex)
                } else {
                    listState.animateScrollToItem(logs.lastIndex)
                }
            } finally {
                programmaticScroll = false
            }
        }
    }

    LaunchedEffect(highlightedSeq) {
        if (highlightedSeq >= 0L) {
            delay(850L)
            highlightedSeq = -1L
        }
    }

    Column(
        modifier = Modifier.fillMaxSize(),
        verticalArrangement = Arrangement.spacedBy(8.dp)
    ) {
        // Clean Toolbar: Live/Paused chip + Copy All + Export + Clear
        Row(
            modifier = Modifier.fillMaxWidth(),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.SpaceBetween
        ) {
            val statusColor = if (autoFollow) colors.statusGreen else colors.statusAmber
            Row(
                modifier = Modifier
                    .heightIn(min = 34.dp)
                    .clip(CircleShape)
                    .background(statusColor.copy(alpha = tintAlpha(colors.isDark)))
                    .border(0.75.dp, statusColor.copy(alpha = 0.40f), CircleShape)
                    .clickable {
                        autoFollow = true
                        if (logs.isNotEmpty()) {
                            coroutineScope.launch {
                                programmaticScroll = true
                                try {
                                    listState.animateScrollToItem(logs.lastIndex)
                                } finally {
                                    programmaticScroll = false
                                }
                            }
                        }
                    }
                    .padding(horizontal = 10.dp),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(6.dp)
            ) {
                Box(
                    modifier = Modifier
                        .size(7.dp)
                        .clip(CircleShape)
                        .background(statusColor)
                )
                Text(
                    text = if (autoFollow) "Live" else "Paused",
                    fontSize = 12.sp,
                    fontWeight = FontWeight.SemiBold,
                    color = statusColor,
                    maxLines = 1,
                    softWrap = false
                )
            }

            Row(
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(6.dp)
            ) {
                TerminalBarButton(
                    label = "Copy All",
                    onClick = viewModel::copyAllLogs
                )

                Box {
                    TerminalBarButton(
                        label = "Export",
                        onClick = { exportMenuExpanded = true }
                    )
                    DropdownMenu(
                        expanded = exportMenuExpanded,
                        onDismissRequest = { exportMenuExpanded = false },
                        containerColor = colors.sheetCard,
                        shape = RoundedCornerShape(InnerRadius),
                        border = BorderStroke(0.85.dp, colors.glassBorder)
                    ) {
                        DropdownMenuItem(
                            text = {
                                Column {
                                    Text(
                                        text = "Recent Logs (.txt)",
                                        fontSize = 13.sp,
                                        fontWeight = FontWeight.SemiBold,
                                        color = colors.textPrimary,
                                        maxLines = 1,
                                        softWrap = false
                                    )
                                    Text(
                                        text = "Last ${logs.size} lines in local time",
                                        fontSize = 12.sp,
                                        color = colors.textTertiary,
                                        style = TextStyle(fontFeatureSettings = "tnum"),
                                        maxLines = 1,
                                        softWrap = false
                                    )
                                }
                            },
                            onClick = {
                                exportMenuExpanded = false
                                recentLogLauncher.launch(LogExportHelper.defaultRecentFilename())
                            }
                        )
                        DropdownMenuItem(
                            text = {
                                Column {
                                    Text(
                                        text = "Full Archive (.zip)",
                                        fontSize = 13.sp,
                                        fontWeight = FontWeight.SemiBold,
                                        color = colors.textPrimary,
                                        maxLines = 1,
                                        softWrap = false
                                    )
                                    Text(
                                        text = "Compressed history & summary",
                                        fontSize = 12.sp,
                                        color = colors.textTertiary,
                                        maxLines = 1,
                                        softWrap = false
                                    )
                                }
                            },
                            onClick = {
                                exportMenuExpanded = false
                                fullArchiveLauncher.launch(LogExportHelper.defaultArchiveFilename())
                            }
                        )
                    }
                }

                TerminalBarButton(
                    label = "Clear",
                    onClick = viewModel::clearLogs
                )
            }
        }

        // Single outer horizontalScroll + dynamic finite contentWidth around LazyColumn prevents
        // Compose Foundation ScrollingLayoutNode.measure crash when scrolling horizontally across rows.
        GlassCard(
            modifier = Modifier
                .fillMaxWidth()
                .weight(1f)
                .padding(bottom = 12.dp),
            shape = RoundedCornerShape(CardRadius),
            backgroundColor = colors.termBg,
            contentPadding = PaddingValues(0.dp)
        ) {
            if (logs.isEmpty()) {
                Box(modifier = Modifier.fillMaxSize(), contentAlignment = Alignment.Center) {
                    Text(
                        text = "No logs yet.",
                        fontFamily = FontFamily.Monospace,
                        fontSize = 12.sp,
                        color = colors.textTertiary
                    )
                }
            } else {
                CompositionLocalProvider(LocalLayoutDirection provides LayoutDirection.Ltr) {
                    BoxWithConstraints(modifier = Modifier.fillMaxSize()) {
                        val fontScale = LocalDensity.current.fontScale
                        val contentWidth = remember(logs.lastOrNull()?.seq, maxWidth, fontScale) {
                            val maxChars = logs.maxOfOrNull { it.text.length + 12 } ?: 80
                            maxOf(maxWidth, minOf(2400.dp, (maxChars * 7.4f * fontScale + 32f).dp))
                        }

                        LazyColumn(
                            state = listState,
                            modifier = Modifier
                                .fillMaxHeight()
                                .horizontalScroll(hScroll)
                                .width(contentWidth),
                            contentPadding = PaddingValues(top = 10.dp, bottom = 56.dp)
                        ) {
                            items(items = logs, key = { it.seq }) { line ->
                                val levelColor = when (line.level.uppercase(Locale.US)) {
                                    "SUCCESS" -> colors.statusGreen
                                    "WARN" -> colors.statusAmber
                                    "ERROR" -> colors.statusRed
                                    else -> colors.textPrimary
                                }
                                val rowBg = if (highlightedSeq == line.seq) {
                                    colors.accentBlue.copy(alpha = tintAlpha(colors.isDark))
                                } else {
                                    Color.Transparent
                                }

                                Row(
                                    modifier = Modifier
                                        .fillMaxWidth()
                                        .background(rowBg)
                                        .padding(horizontal = 12.dp, vertical = 3.dp),
                                    verticalAlignment = Alignment.CenterVertically
                                ) {
                                    Text(
                                        text = line.formattedLocalTime(),
                                        fontFamily = FontFamily.Monospace,
                                        fontSize = 12.sp,
                                        lineHeight = 17.sp,
                                        color = colors.textTertiary,
                                        style = TextStyle(fontFeatureSettings = "tnum"),
                                        softWrap = false,
                                        maxLines = 1,
                                        modifier = Modifier
                                            .clip(RoundedCornerShape(4.dp))
                                            .clickable {
                                                highlightedSeq = line.seq
                                                viewModel.copyText(
                                                    label = "NetShaper Log Line",
                                                    text = "${line.formattedLocalTime()} [${line.level}] ${line.text}",
                                                    toast = "Copied log line"
                                                )
                                            }
                                            .padding(end = 2.dp)
                                    )
                                    Spacer(modifier = Modifier.width(8.dp))
                                    SelectionContainer {
                                        Text(
                                            text = line.text,
                                            color = levelColor,
                                            fontFamily = FontFamily.Monospace,
                                            fontSize = 12.sp,
                                            lineHeight = 17.sp,
                                            style = TextStyle(fontFeatureSettings = "tnum"),
                                            maxLines = 1,
                                            softWrap = false
                                        )
                                    }
                                }
                            }
                        }

                        val showJumpToBottom = logs.isNotEmpty() && (!autoFollow || !isAtBottom)
                        AnimatedVisibility(
                            visible = showJumpToBottom,
                            enter = fadeIn(),
                            exit = fadeOut(),
                            modifier = Modifier
                                .align(Alignment.BottomEnd)
                                .padding(12.dp)
                        ) {
                            Box(
                                modifier = Modifier
                                    .size(38.dp)
                                    .clip(CircleShape)
                                    .background(colors.sheetCard)
                                    .border(1.dp, colors.accentBlue, CircleShape)
                                    .clickable {
                                        autoFollow = true
                                        if (logs.isNotEmpty()) {
                                            coroutineScope.launch {
                                                programmaticScroll = true
                                                try {
                                                    listState.animateScrollToItem(logs.lastIndex)
                                                } finally {
                                                    programmaticScroll = false
                                                }
                                            }
                                        }
                                    },
                                contentAlignment = Alignment.Center
                            ) {
                                DownArrowGlyph(
                                    modifier = Modifier.size(18.dp),
                                    color = colors.accentBlue
                                )
                            }
                        }
                    }
                }
            }
        }
    }
}

@Composable
private fun TerminalBarButton(label: String, onClick: () -> Unit) {
    val colors = NetShaperTheme.colors
    Box(
        modifier = Modifier
            .heightIn(min = 34.dp)
            .clip(RoundedCornerShape(ControlRadius))
            .background(colors.glassSurface2)
            .border(0.75.dp, colors.glassBorder, RoundedCornerShape(ControlRadius))
            .clickable(onClick = onClick)
            .padding(horizontal = 9.dp),
        contentAlignment = Alignment.Center
    ) {
        Text(
            text = label,
            fontSize = 12.sp,
            fontWeight = FontWeight.SemiBold,
            color = colors.textPrimary,
            softWrap = false,
            maxLines = 1,
            overflow = TextOverflow.Ellipsis
        )
    }
}
