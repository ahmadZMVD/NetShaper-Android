package com.netshaper.mobile.engine

import java.util.Locale

/**
 * Formats instantaneous transfer throughput (bytes/sec) into compact US-locale strings
 * for the 1Hz foreground notification (`0B/s`, `12KB/s`, `1.4MB/s`).
 */
fun Formatters.formatSpeedShort(bytesPerSec: Long): String {
    val bps = bytesPerSec.coerceAtLeast(0L)
    return when {
        bps >= 1024L * 1024L -> String.format(Locale.US, "%.1fMB/s", bps / (1024.0 * 1024.0))
        bps >= 1024L -> String.format(Locale.US, "%dKB/s", bps / 1024L)
        else -> "${bps}B/s"
    }
}
