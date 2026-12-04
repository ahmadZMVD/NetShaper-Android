package com.netshaper.mobile.ui.theme

import android.content.Context
import android.provider.Settings
import androidx.compose.animation.core.CubicBezierEasing
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ColumnScope
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Typography
import androidx.compose.material3.darkColorScheme
import androidx.compose.material3.lightColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.runtime.Immutable
import androidx.compose.runtime.ReadOnlyComposable
import androidx.compose.runtime.staticCompositionLocalOf
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.Shape
import androidx.compose.ui.graphics.SolidColor
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp

@Immutable
data class NetShaperColorPalette(
    val isDark: Boolean,
    val bgWindow: Color,
    val glassSurface1: Color,
    val glassSurface2: Color,
    val glassSurface3: Color,
    val glassBorder: Color,
    val glassSpecularTop: Color,
    val termBg: Color,
    val inputBg: Color,
    val sheetCard: Color,
    val textPrimary: Color,
    val textSecondary: Color,
    val textTertiary: Color,
    val accentBlue: Color,
    val btnPrimaryBg: Color,
    val statusGreen: Color,
    val statusAmber: Color,
    val statusRed: Color,
    val statusSlate: Color,
    val tunnelActiveBorder: Color
)

val DarkNetShaperPalette = NetShaperColorPalette(
    isDark = true,
    bgWindow = Color(0xFF16181E),
    glassSurface1 = Color(0xFF20242E),
    glassSurface2 = Color(0xFF1A1E27),
    glassSurface3 = Color(0xE62A303E),
    glassBorder = Color(0x1AFFFFFF),
    glassSpecularTop = Color(0x24FFFFFF),
    termBg = Color(0xEB0C0F15),
    inputBg = Color(0xE00E1118),
    sheetCard = Color(0xF0222734),
    textPrimary = Color(0xFFF5F7FA),
    textSecondary = Color(0xFFCBD2DE),
    textTertiary = Color(0xFFAAB4C4),
    accentBlue = Color(0xFF4DA6FF),
    btnPrimaryBg = Color(0xFF0071E3),
    statusGreen = Color(0xFF30D158),
    statusAmber = Color(0xFFFFA81A),
    statusRed = Color(0xFFFF7A73),
    statusSlate = Color(0xFF9EA6B4),
    tunnelActiveBorder = Color(0x8C30D158)
)

val LightNetShaperPalette = NetShaperColorPalette(
    isDark = false,
    bgWindow = Color(0xFFF2F4F8),
    glassSurface1 = Color(0xFFFFFFFF),
    glassSurface2 = Color(0xFFE6EAF2),
    glassSurface3 = Color(0xF5FFFFFF),
    glassBorder = Color(0x160F172A),
    glassSpecularTop = Color(0xEBFFFFFF),
    termBg = Color(0xF0F6F8FB),
    inputBg = Color(0xEBFFFFFF),
    sheetCard = Color(0xF5FFFFFF),
    textPrimary = Color(0xFF14161C),
    textSecondary = Color(0xFF3E4450),
    textTertiary = Color(0xFF4B5362),
    accentBlue = Color(0xFF005BBF),
    btnPrimaryBg = Color(0xFF0071E3),
    statusGreen = Color(0xFF116E28),
    statusAmber = Color(0xFF964B00),
    statusRed = Color(0xFFBA111C),
    statusSlate = Color(0xFF565E6C),
    tunnelActiveBorder = Color(0xA8116E28)
)

val LocalNetShaperColors = staticCompositionLocalOf { DarkNetShaperPalette }

object NetShaperTheme {
    val colors: NetShaperColorPalette
        @Composable
        @ReadOnlyComposable
        get() = LocalNetShaperColors.current
}

// Concentric corner radii across cards, segmented tracks, thumbs, and controls.
val CardRadius = 16.dp
val InnerRadius = 12.dp
val TrackRadius = 11.dp
val ThumbRadius = 8.dp
val ControlRadius = 10.dp

val AppleSpringEasing = CubicBezierEasing(0.32f, 0.72f, 0f, 1f)

private val NetShaperDarkColorScheme = darkColorScheme(
    primary = DarkNetShaperPalette.accentBlue,
    onPrimary = Color.White,
    secondary = DarkNetShaperPalette.statusGreen,
    onSecondary = DarkNetShaperPalette.bgWindow,
    tertiary = DarkNetShaperPalette.statusAmber,
    background = DarkNetShaperPalette.bgWindow,
    onBackground = DarkNetShaperPalette.textPrimary,
    surface = DarkNetShaperPalette.glassSurface1,
    onSurface = DarkNetShaperPalette.textPrimary,
    surfaceVariant = DarkNetShaperPalette.glassSurface2,
    onSurfaceVariant = DarkNetShaperPalette.textSecondary,
    outline = DarkNetShaperPalette.glassBorder,
    error = DarkNetShaperPalette.statusRed,
    onError = DarkNetShaperPalette.bgWindow
)

private val NetShaperLightColorScheme = lightColorScheme(
    primary = LightNetShaperPalette.accentBlue,
    onPrimary = Color.White,
    secondary = LightNetShaperPalette.statusGreen,
    onSecondary = Color.White,
    tertiary = LightNetShaperPalette.statusAmber,
    background = LightNetShaperPalette.bgWindow,
    onBackground = LightNetShaperPalette.textPrimary,
    surface = LightNetShaperPalette.glassSurface1,
    onSurface = LightNetShaperPalette.textPrimary,
    surfaceVariant = LightNetShaperPalette.glassSurface2,
    onSurfaceVariant = LightNetShaperPalette.textSecondary,
    outline = LightNetShaperPalette.glassBorder,
    error = LightNetShaperPalette.statusRed,
    onError = Color.White
)

private val NetShaperTypography = Typography(
    titleLarge = TextStyle(
        fontFamily = FontFamily.SansSerif,
        fontWeight = FontWeight.Bold,
        fontSize = 20.sp,
        letterSpacing = (-0.2).sp
    ),
    titleMedium = TextStyle(
        fontFamily = FontFamily.SansSerif,
        fontWeight = FontWeight.SemiBold,
        fontSize = 16.sp
    ),
    bodyMedium = TextStyle(
        fontFamily = FontFamily.SansSerif,
        fontWeight = FontWeight.Normal,
        fontSize = 13.sp
    ),
    labelMedium = TextStyle(
        fontFamily = FontFamily.SansSerif,
        fontWeight = FontWeight.SemiBold,
        fontSize = 12.sp,
        letterSpacing = 0.4.sp
    ),
    labelSmall = TextStyle(
        fontFamily = FontFamily.SansSerif,
        fontWeight = FontWeight.Medium,
        fontSize = 12.sp
    )
)

@Composable
fun NetShaperTheme(
    darkTheme: Boolean = isSystemInDarkTheme(),
    content: @Composable () -> Unit
) {
    val palette = if (darkTheme) DarkNetShaperPalette else LightNetShaperPalette
    CompositionLocalProvider(LocalNetShaperColors provides palette) {
        MaterialTheme(
            colorScheme = if (darkTheme) NetShaperDarkColorScheme else NetShaperLightColorScheme,
            typography = NetShaperTypography,
            content = content
        )
    }
}

/**
 * Reusable frosted Apple-Glass container with a top specular rim and zero GPU blur.
 */
@Composable
fun GlassCard(
    modifier: Modifier = Modifier,
    shape: Shape = RoundedCornerShape(CardRadius),
    borderColor: Color? = null,
    borderWidth: Dp = 0.85.dp,
    backgroundColor: Color? = null,
    contentPadding: PaddingValues = PaddingValues(16.dp),
    content: @Composable ColumnScope.() -> Unit
) {
    val colors = NetShaperTheme.colors
    val borderBrush: Brush = borderColor?.let { SolidColor(it) }
        ?: Brush.verticalGradient(listOf(colors.glassSpecularTop, colors.glassBorder))
    Column(
        modifier = modifier
            .clip(shape)
            .background(backgroundColor ?: colors.glassSurface1)
            .border(width = borderWidth, brush = borderBrush, shape = shape)
            .padding(contentPadding),
        content = content
    )
}

fun isReducedMotionEnabled(context: Context): Boolean = runCatching {
    Settings.Global.getFloat(
        context.contentResolver,
        Settings.Global.ANIMATOR_DURATION_SCALE,
        1f
    ) == 0f
}.getOrDefault(false)

fun tintAlpha(
    isDark: Boolean,
    darkAlpha: Float = 0.14f,
    lightAlpha: Float = 0.11f
): Float = if (isDark) darkAlpha else lightAlpha
