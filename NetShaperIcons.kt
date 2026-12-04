package com.netshaper.mobile.ui.theme

import androidx.compose.foundation.Canvas
import androidx.compose.foundation.layout.size
import androidx.compose.runtime.Composable
import androidx.compose.ui.Modifier
import androidx.compose.ui.geometry.CornerRadius
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.geometry.Size
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.Path
import androidx.compose.ui.graphics.StrokeCap
import androidx.compose.ui.graphics.StrokeJoin
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.dp
import kotlin.math.PI
import kotlin.math.cos
import kotlin.math.sin

/**
 * Crisp custom Canvas IEC Power symbol matching `drawIECPowerGlyph` in Windows v7.0 (`ui_windows.go`):
 * open 280-degree arc + rounded top stem.
 */
@Composable
fun IecPowerGlyph(
    modifier: Modifier = Modifier.size(38.dp),
    color: Color = NetShaperTheme.colors.textPrimary,
    strokeWidth: Dp = 3.5.dp
) {
    Canvas(modifier = modifier) {
        val sw = strokeWidth.toPx()
        val inset = sw * 1.4f
        val arcSize = size.minDimension - inset * 2f
        val topLeft = Offset((size.width - arcSize) / 2f, (size.height - arcSize) / 2f + sw * 0.4f)

        // Open 280° arc leaving an 80° gap centered at 12 o'clock (-90°).
        drawArc(
            color = color,
            startAngle = -50f,
            sweepAngle = 280f,
            useCenter = false,
            topLeft = topLeft,
            size = Size(arcSize, arcSize),
            style = Stroke(width = sw, cap = StrokeCap.Round)
        )

        // Centered vertical power stem cleanly inside the top opening.
        val cx = size.width / 2f
        val stemTop = topLeft.y - sw * 0.8f
        val stemBottom = size.height / 2f + sw * 0.35f
        drawLine(
            color = color,
            start = Offset(cx, stemTop),
            end = Offset(cx, stemBottom),
            strokeWidth = sw,
            cap = StrokeCap.Round
        )
    }
}

/**
 * Compact crisp downward arrow drawn via custom Compose Canvas vectors.
 */
@Composable
fun DownArrowGlyph(
    modifier: Modifier = Modifier.size(18.dp),
    color: Color = NetShaperTheme.colors.textPrimary,
    strokeWidth: Dp = 2.2.dp
) {
    Canvas(modifier = modifier) {
        val sw = strokeWidth.toPx()
        val cx = size.width / 2f
        val topY = size.height * 0.22f
        val tipY = size.height * 0.78f
        val wingX = size.width * 0.26f
        val wingY = tipY - size.height * 0.24f

        drawLine(
            color = color,
            start = Offset(cx, topY),
            end = Offset(cx, tipY - sw * 0.35f),
            strokeWidth = sw,
            cap = StrokeCap.Round
        )

        val chevron = Path().apply {
            moveTo(cx - wingX, wingY)
            lineTo(cx, tipY)
            lineTo(cx + wingX, wingY)
        }
        drawPath(
            path = chevron,
            color = color,
            style = Stroke(
                width = sw,
                cap = StrokeCap.Round,
                join = StrokeJoin.Round
            )
        )
    }
}

@Composable
fun SunGlyph(
    color: Color,
    size: Dp = 18.dp,
    modifier: Modifier = Modifier
) {
    Canvas(modifier = modifier.size(size)) {
        val sw = 1.6.dp.toPx()
        val cx = this.size.width / 2f
        val cy = this.size.height / 2f
        val dim = this.size.minDimension
        val coreRadius = dim * 0.21f
        val rayInner = dim * 0.34f
        val rayOuter = dim * 0.44f

        drawCircle(
            color = color,
            radius = coreRadius,
            center = Offset(cx, cy),
            style = Stroke(width = sw, cap = StrokeCap.Round)
        )

        for (i in 0 until 8) {
            val rad = (i * 45.0) * (PI / 180.0)
            val cosA = cos(rad).toFloat()
            val sinA = sin(rad).toFloat()
            drawLine(
                color = color,
                start = Offset(cx + cosA * rayInner, cy + sinA * rayInner),
                end = Offset(cx + cosA * rayOuter, cy + sinA * rayOuter),
                strokeWidth = sw,
                cap = StrokeCap.Round
            )
        }
    }
}

@Composable
fun MoonGlyph(
    color: Color,
    size: Dp = 18.dp,
    modifier: Modifier = Modifier
) {
    Canvas(modifier = modifier.size(size)) {
        val sw = 1.6.dp.toPx()
        val w = this.size.width
        val h = this.size.height
        val path = Path().apply {
            moveTo(w * 0.62f, h * 0.16f)
            cubicTo(
                w * 0.34f, h * 0.20f,
                w * 0.20f, h * 0.46f,
                w * 0.30f, h * 0.70f
            )
            cubicTo(
                w * 0.40f, h * 0.88f,
                w * 0.68f, h * 0.88f,
                w * 0.82f, h * 0.68f
            )
            cubicTo(
                w * 0.62f, h * 0.72f,
                w * 0.46f, h * 0.56f,
                w * 0.50f, h * 0.36f
            )
            cubicTo(
                w * 0.52f, h * 0.26f,
                w * 0.56f, h * 0.20f,
                w * 0.62f, h * 0.16f
            )
            close()
        }
        drawPath(
            path = path,
            color = color,
            style = Stroke(width = sw, cap = StrokeCap.Round, join = StrokeJoin.Round)
        )
    }
}

@Composable
fun PadlockGlyph(
    color: Color,
    size: Dp = 16.dp,
    modifier: Modifier = Modifier
) {
    Canvas(modifier = modifier.size(size)) {
        val sw = 1.6.dp.toPx()
        val w = this.size.width
        val h = this.size.height

        // Shackle arc
        val shackleLeft = w * 0.30f
        val shackleRight = w * 0.70f
        val shackleTop = h * 0.14f
        val shackleBottom = h * 0.46f
        val shacklePath = Path().apply {
            moveTo(shackleLeft, shackleBottom)
            lineTo(shackleLeft, h * 0.32f)
            cubicTo(
                shackleLeft, shackleTop,
                shackleRight, shackleTop,
                shackleRight, h * 0.32f
            )
            lineTo(shackleRight, shackleBottom)
        }
        drawPath(
            path = shacklePath,
            color = color,
            style = Stroke(width = sw, cap = StrokeCap.Round, join = StrokeJoin.Round)
        )

        // Lock body
        drawRoundRect(
            color = color,
            topLeft = Offset(w * 0.18f, shackleBottom),
            size = Size(w * 0.64f, h * 0.42f),
            cornerRadius = CornerRadius(w * 0.14f, w * 0.14f),
            style = Stroke(width = sw, cap = StrokeCap.Round, join = StrokeJoin.Round)
        )
    }
}

@Composable
fun TimerGlyph(
    color: Color,
    size: Dp = 15.dp,
    modifier: Modifier = Modifier
) {
    Canvas(modifier = modifier.size(size)) {
        val sw = 1.6.dp.toPx()
        val w = this.size.width
        val h = this.size.height
        val cx = w / 2f
        val cy = h * 0.56f
        val radius = this.size.minDimension * 0.34f

        // Top crown bar
        drawLine(
            color = color,
            start = Offset(cx - w * 0.14f, h * 0.12f),
            end = Offset(cx + w * 0.14f, h * 0.12f),
            strokeWidth = sw,
            cap = StrokeCap.Round
        )

        // Outer dial circle
        drawCircle(
            color = color,
            radius = radius,
            center = Offset(cx, cy),
            style = Stroke(width = sw, cap = StrokeCap.Round)
        )

        // Clock hands
        drawLine(
            color = color,
            start = Offset(cx, cy),
            end = Offset(cx, cy - radius * 0.58f),
            strokeWidth = sw,
            cap = StrokeCap.Round
        )
        drawLine(
            color = color,
            start = Offset(cx, cy),
            end = Offset(cx + radius * 0.44f, cy + radius * 0.24f),
            strokeWidth = sw,
            cap = StrokeCap.Round
        )
    }
}

@Composable
fun WaveBrandGlyph(
    color: Color,
    size: Dp = 20.dp,
    modifier: Modifier = Modifier
) {
    Canvas(modifier = modifier.size(size)) {
        val sw = 1.6.dp.toPx()
        val w = this.size.width
        val h = this.size.height

        val upperWave = Path().apply {
            moveTo(w * 0.10f, h * 0.42f)
            cubicTo(w * 0.26f, h * 0.16f, w * 0.42f, h * 0.16f, w * 0.50f, h * 0.42f)
            cubicTo(w * 0.58f, h * 0.68f, w * 0.74f, h * 0.68f, w * 0.90f, h * 0.42f)
        }
        val lowerWave = Path().apply {
            moveTo(w * 0.10f, h * 0.68f)
            cubicTo(w * 0.26f, h * 0.42f, w * 0.42f, h * 0.42f, w * 0.50f, h * 0.68f)
            cubicTo(w * 0.58f, h * 0.90f, w * 0.74f, h * 0.90f, w * 0.90f, h * 0.68f)
        }
        val stroke = Stroke(width = sw, cap = StrokeCap.Round, join = StrokeJoin.Round)
        drawPath(path = upperWave, color = color, style = stroke)
        drawPath(path = lowerWave, color = color.copy(alpha = 0.65f), style = stroke)
    }
}

@Composable
fun CopyGlyph(
    color: Color,
    size: Dp = 14.dp,
    modifier: Modifier = Modifier
) {
    Canvas(modifier = modifier.size(size)) {
        val sw = 1.6.dp.toPx()
        val w = this.size.width
        val h = this.size.height
        val corner = CornerRadius(w * 0.12f, w * 0.12f)

        // Front sheet
        drawRoundRect(
            color = color,
            topLeft = Offset(w * 0.34f, h * 0.34f),
            size = Size(w * 0.52f, h * 0.52f),
            cornerRadius = corner,
            style = Stroke(width = sw, cap = StrokeCap.Round, join = StrokeJoin.Round)
        )

        // Back sheet top-left L edge
        val backPath = Path().apply {
            moveTo(w * 0.24f, h * 0.66f)
            lineTo(w * 0.16f, h * 0.66f)
            lineTo(w * 0.16f, h * 0.16f)
            lineTo(w * 0.66f, h * 0.16f)
            lineTo(w * 0.66f, h * 0.24f)
        }
        drawPath(
            path = backPath,
            color = color,
            style = Stroke(width = sw, cap = StrokeCap.Round, join = StrokeJoin.Round)
        )
    }
}

@Composable
fun CheckGlyph(
    color: Color,
    size: Dp = 14.dp,
    modifier: Modifier = Modifier
) {
    Canvas(modifier = modifier.size(size)) {
        val sw = 1.6.dp.toPx()
        val w = this.size.width
        val h = this.size.height
        val path = Path().apply {
            moveTo(w * 0.18f, h * 0.52f)
            lineTo(w * 0.42f, h * 0.76f)
            lineTo(w * 0.84f, h * 0.26f)
        }
        drawPath(
            path = path,
            color = color,
            style = Stroke(width = sw, cap = StrokeCap.Round, join = StrokeJoin.Round)
        )
    }
}

@Composable
fun ExternalLinkGlyph(
    color: Color,
    size: Dp = 14.dp,
    modifier: Modifier = Modifier
) {
    Canvas(modifier = modifier.size(size)) {
        val sw = 1.6.dp.toPx()
        val w = this.size.width
        val h = this.size.height

        // Open box on bottom-left
        val boxPath = Path().apply {
            moveTo(w * 0.52f, h * 0.20f)
            lineTo(w * 0.20f, h * 0.20f)
            lineTo(w * 0.20f, h * 0.80f)
            lineTo(w * 0.80f, h * 0.80f)
            lineTo(w * 0.80f, h * 0.48f)
        }
        drawPath(
            path = boxPath,
            color = color,
            style = Stroke(width = sw, cap = StrokeCap.Round, join = StrokeJoin.Round)
        )

        // Diagonal arrow shaft
        drawLine(
            color = color,
            start = Offset(w * 0.46f, h * 0.54f),
            end = Offset(w * 0.82f, h * 0.18f),
            strokeWidth = sw,
            cap = StrokeCap.Round
        )

        // Arrow head
        val headPath = Path().apply {
            moveTo(w * 0.58f, h * 0.18f)
            lineTo(w * 0.82f, h * 0.18f)
            lineTo(w * 0.82f, h * 0.42f)
        }
        drawPath(
            path = headPath,
            color = color,
            style = Stroke(width = sw, cap = StrokeCap.Round, join = StrokeJoin.Round)
        )
    }
}
