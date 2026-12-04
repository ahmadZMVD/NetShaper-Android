package com.netshaper.mobile.ui.screens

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
import androidx.compose.material3.Text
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
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.LayoutDirection
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.netshaper.mobile.oem.BatterySurvivalHelper
import com.netshaper.mobile.ui.theme.CardRadius
import com.netshaper.mobile.ui.theme.ControlRadius
import com.netshaper.mobile.ui.theme.CopyGlyph
import com.netshaper.mobile.ui.theme.ExternalLinkGlyph
import com.netshaper.mobile.ui.theme.GlassCard
import com.netshaper.mobile.ui.theme.InnerRadius
import com.netshaper.mobile.ui.theme.NetShaperTheme
import com.netshaper.mobile.ui.theme.tintAlpha

@Composable
fun HelpScreen(
    onOpenAccountTab: () -> Unit,
    onOpenBatteryWizard: () -> Unit,
    onCopyText: (String, String) -> Unit
) {
    val context = LocalContext.current
    val colors = NetShaperTheme.colors

    Column(
        modifier = Modifier
            .fillMaxSize()
            .verticalScroll(rememberScrollState()),
        verticalArrangement = Arrangement.spacedBy(12.dp)
    ) {
        // Intro Header
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .padding(horizontal = 2.dp, vertical = 2.dp),
            verticalArrangement = Arrangement.spacedBy(4.dp)
        ) {
            Text(
                text = "Setup Guide",
                fontSize = 18.sp,
                fontWeight = FontWeight.Bold,
                color = colors.textPrimary
            )
            Text(
                text = "Get your free private tunnel running in 5 minutes.",
                fontSize = 13.sp,
                color = colors.textSecondary
            )
        }

        // Step 1 — Create a GitHub Account
        GuideStepCard(
            stepNumber = 1,
            title = "Create a GitHub Account"
        ) {
            Text(
                text = "Sign up for a free personal GitHub account if you don't already have one.",
                fontSize = 13.sp,
                lineHeight = 19.sp,
                color = colors.textSecondary
            )
            UrlActionPill(
                displayUrl = "github.com/signup",
                onCopy = { onCopyText("GitHub Signup URL", "https://github.com/signup") },
                onOpen = { BatterySurvivalHelper.openExternalBrowser(context, "https://github.com/signup") }
            )
        }

        // Step 2 — Create a Repository
        GuideStepCard(
            stepNumber = 2,
            title = "Create a Repository"
        ) {
            Text(
                text = "Enter any repository name, check Add a README file, and tap Create repository.",
                fontSize = 13.sp,
                lineHeight = 19.sp,
                color = colors.textSecondary
            )
            UrlActionPill(
                displayUrl = "github.com/new",
                onCopy = { onCopyText("GitHub New Repo URL", "https://github.com/new") },
                onOpen = { BatterySurvivalHelper.openExternalBrowser(context, "https://github.com/new") }
            )
        }

        // Step 3 — Launch a 2-Core Codespace
        GuideStepCard(
            stepNumber = 3,
            title = "Launch a 2-Core Codespace"
        ) {
            Text(
                text = "Select your repo, pick 2-core (maximizes free monthly hours), choose US East or US West (Recommended), and tap Create codespace.",
                fontSize = 13.sp,
                lineHeight = 19.sp,
                color = colors.textSecondary
            )
            UrlActionPill(
                displayUrl = "github.com/codespaces/new",
                onCopy = { onCopyText("GitHub Codespaces URL", "https://github.com/codespaces/new") },
                onOpen = { BatterySurvivalHelper.openExternalBrowser(context, "https://github.com/codespaces/new") }
            )
        }

        // Step 4 — Copy the Codespace Name from URL
        GuideStepCard(
            stepNumber = 4,
            title = "Copy the Codespace Name from URL"
        ) {
            Text(
                text = "Once your Codespace opens in the browser, copy the highlighted name from its address bar.",
                fontSize = 13.sp,
                lineHeight = 19.sp,
                color = colors.textSecondary
            )
            CodespaceUrlAnatomyDiagram()
        }

        // Step 5 — Sign In & Connect in NetShaper
        GuideStepCard(
            stepNumber = 5,
            title = "Sign In & Connect in NetShaper"
        ) {
            Text(
                text = "Sign in once on the Account tab, pick your Codespace, and tap Connect on Home.",
                fontSize = 13.sp,
                lineHeight = 19.sp,
                color = colors.textSecondary
            )
            Button(
                onClick = onOpenAccountTab,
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
                    text = "Open Account Tab \u2192",
                    fontSize = 14.sp,
                    fontWeight = FontWeight.SemiBold,
                    maxLines = 1,
                    softWrap = false
                )
            }
        }

        // Step 6 — Connect All Apps via v2rayNG (Android Coexistence Card)
        GuideStepCard(
            stepNumber = 6,
            title = "Connect All Apps via v2rayNG"
        ) {
            Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                CoexistenceStepRow(
                    index = 1,
                    text = "Copy socks://127.0.0.1:1080#NetShaper from the Home tab."
                )
                CoexistenceStepRow(
                    index = 2,
                    text = "In v2rayNG, tap + \u2192 Import config from clipboard."
                )
                CoexistenceStepRow(
                    index = 3,
                    text = "In v2rayNG Settings \u2192 Per-app Proxy, enable Bypass mode and check NetShaper (com.netshaper.mobile) to prevent routing loops."
                )
            }

            Box(
                modifier = Modifier
                    .clip(RoundedCornerShape(ControlRadius))
                    .clickable(onClick = onOpenBatteryWizard)
                    .padding(vertical = 4.dp)
            ) {
                Text(
                    text = "Open Survival & Bypass Wizard \u2192",
                    fontSize = 13.sp,
                    fontWeight = FontWeight.SemiBold,
                    color = colors.accentBlue,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis
                )
            }
        }

        Spacer(modifier = Modifier.height(14.dp))
    }
}

@Composable
private fun GuideStepCard(
    stepNumber: Int,
    title: String,
    content: @Composable () -> Unit
) {
    val colors = NetShaperTheme.colors
    GlassCard(
        modifier = Modifier.fillMaxWidth(),
        shape = RoundedCornerShape(CardRadius),
        contentPadding = PaddingValues(16.dp)
    ) {
        Column(
            modifier = Modifier.fillMaxWidth(),
            verticalArrangement = Arrangement.spacedBy(10.dp)
        ) {
            Row(
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(10.dp)
            ) {
                Box(
                    modifier = Modifier
                        .size(24.dp)
                        .clip(CircleShape)
                        .background(colors.accentBlue.copy(alpha = tintAlpha(colors.isDark)))
                        .border(
                            width = 0.85.dp,
                            color = colors.accentBlue.copy(alpha = 0.4f),
                            shape = CircleShape
                        ),
                    contentAlignment = Alignment.Center
                ) {
                    Text(
                        text = stepNumber.toString(),
                        fontSize = 12.sp,
                        fontWeight = FontWeight.Bold,
                        color = colors.accentBlue,
                        maxLines = 1,
                        softWrap = false
                    )
                }
                Text(
                    text = title,
                    fontSize = 14.sp,
                    fontWeight = FontWeight.SemiBold,
                    color = colors.textPrimary,
                    maxLines = 2,
                    overflow = TextOverflow.Ellipsis
                )
            }
            content()
        }
    }
}

@Composable
private fun UrlActionPill(
    displayUrl: String,
    onCopy: () -> Unit,
    onOpen: () -> Unit
) {
    val colors = NetShaperTheme.colors
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .clip(RoundedCornerShape(ControlRadius))
            .background(colors.glassSurface2)
            .border(0.85.dp, colors.glassBorder, RoundedCornerShape(ControlRadius))
            .clickable(onClick = onOpen)
            .padding(start = 12.dp, end = 6.dp, top = 6.dp, bottom = 6.dp),
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.SpaceBetween
    ) {
        CompositionLocalProvider(LocalLayoutDirection provides LayoutDirection.Ltr) {
            Text(
                text = displayUrl,
                fontFamily = FontFamily.Monospace,
                fontSize = 12.sp,
                fontWeight = FontWeight.Medium,
                color = colors.accentBlue,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis,
                modifier = Modifier.weight(1f)
            )
        }
        Spacer(modifier = Modifier.width(8.dp))
        Row(
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(4.dp)
        ) {
            Box(
                modifier = Modifier
                    .size(32.dp)
                    .clip(RoundedCornerShape(8.dp))
                    .background(colors.glassSurface1)
                    .border(0.85.dp, colors.glassBorder, RoundedCornerShape(8.dp))
                    .clickable(onClick = onCopy),
                contentAlignment = Alignment.Center
            ) {
                CopyGlyph(color = colors.textSecondary, size = 14.dp)
            }
            Box(
                modifier = Modifier
                    .size(32.dp)
                    .clip(RoundedCornerShape(8.dp))
                    .background(colors.accentBlue.copy(alpha = tintAlpha(colors.isDark)))
                    .border(
                        width = 0.85.dp,
                        color = colors.accentBlue.copy(alpha = 0.4f),
                        shape = RoundedCornerShape(8.dp)
                    )
                    .clickable(onClick = onOpen),
                contentAlignment = Alignment.Center
            ) {
                ExternalLinkGlyph(color = colors.accentBlue, size = 14.dp)
            }
        }
    }
}

@Composable
private fun CodespaceUrlAnatomyDiagram() {
    val colors = NetShaperTheme.colors
    Column(
        modifier = Modifier
            .fillMaxWidth()
            .clip(RoundedCornerShape(InnerRadius))
            .background(colors.glassSurface2)
            .border(0.85.dp, colors.glassBorder, RoundedCornerShape(InnerRadius))
            .padding(10.dp),
        verticalArrangement = Arrangement.spacedBy(8.dp)
    ) {
        // Mini browser chrome header
        Row(
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(6.dp)
        ) {
            Row(horizontalArrangement = Arrangement.spacedBy(4.dp)) {
                repeat(3) {
                    Box(
                        modifier = Modifier
                            .size(6.dp)
                            .clip(CircleShape)
                            .background(colors.textTertiary.copy(alpha = 0.45f))
                    )
                }
            }
            Text(
                text = "Browser Address Bar",
                fontSize = 12.sp,
                color = colors.textTertiary,
                maxLines = 1,
                softWrap = false
            )
        }

        // LTR Address well
        CompositionLocalProvider(LocalLayoutDirection provides LayoutDirection.Ltr) {
            Column(
                modifier = Modifier
                    .fillMaxWidth()
                    .clip(RoundedCornerShape(ControlRadius))
                    .background(colors.inputBg)
                    .border(0.85.dp, colors.glassBorder, RoundedCornerShape(ControlRadius))
                    .padding(10.dp),
                verticalArrangement = Arrangement.spacedBy(4.dp)
            ) {
                Text(
                    text = "https://",
                    fontFamily = FontFamily.Monospace,
                    fontSize = 12.sp,
                    color = colors.textTertiary
                )
                Box(
                    modifier = Modifier
                        .clip(RoundedCornerShape(6.dp))
                        .background(colors.accentBlue.copy(alpha = tintAlpha(colors.isDark)))
                        .border(
                            width = 1.dp,
                            color = colors.accentBlue.copy(alpha = 0.45f),
                            shape = RoundedCornerShape(6.dp)
                        )
                        .padding(horizontal = 6.dp, vertical = 3.dp)
                ) {
                    Text(
                        text = "glowing-space-7x4w9v2p",
                        fontFamily = FontFamily.Monospace,
                        fontSize = 12.sp,
                        fontWeight = FontWeight.SemiBold,
                        color = colors.accentBlue,
                        softWrap = true
                    )
                }
                Text(
                    text = ".github.dev",
                    fontFamily = FontFamily.Monospace,
                    fontSize = 12.sp,
                    color = colors.textTertiary
                )
            }
        }

        // Pointer below
        Text(
            text = "\u2191 Copy this Codespace name",
            fontSize = 12.sp,
            fontWeight = FontWeight.SemiBold,
            color = colors.accentBlue,
            maxLines = 1,
            overflow = TextOverflow.Ellipsis
        )
    }
}

@Composable
private fun CoexistenceStepRow(
    index: Int,
    text: String
) {
    val colors = NetShaperTheme.colors
    Row(
        modifier = Modifier.fillMaxWidth(),
        horizontalArrangement = Arrangement.spacedBy(8.dp),
        verticalAlignment = Alignment.Top
    ) {
        Text(
            text = "$index.",
            fontSize = 13.sp,
            fontWeight = FontWeight.SemiBold,
            color = colors.accentBlue,
            maxLines = 1,
            softWrap = false
        )
        Text(
            text = text,
            fontSize = 13.sp,
            lineHeight = 19.sp,
            color = colors.textSecondary,
            modifier = Modifier.weight(1f)
        )
    }
}
