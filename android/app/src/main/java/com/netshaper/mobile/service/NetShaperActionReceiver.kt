package com.netshaper.mobile.service

import android.app.NotificationManager
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.os.PowerManager
import android.os.SystemClock
import android.provider.Settings
import android.widget.Toast
import com.netshaper.mobile.engine.GoMobileNetShaperEngine
import com.netshaper.mobile.security.AppPreferencesStore
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.launch
import kotlinx.coroutines.withTimeoutOrNull

/**
 * Non-exported BroadcastReceiver handling notification actions and Zeno AlarmManager wakes
 * without resurrecting the ForegroundService via PendingIntent.getForegroundService().
 */
internal class NetShaperActionReceiver : BroadcastReceiver() {

    override fun onReceive(context: Context, intent: Intent?) {
        val action = intent?.action ?: return
        val appCtx = context.applicationContext
        val svc = NetShaperForegroundService.activeInstance

        when (action) {
            NetShaperForegroundService.ACTION_COPY_URI -> {
                if (svc != null && svc.isSessionActive()) {
                    svc.handleCopyUriFromNotification()
                } else {
                    val uri = NetShaperRuntime.snapshot.value.v2rayngUri
                        .ifBlank { "socks://127.0.0.1:1080#NetShaper" }
                    NetShaperRuntime.copyToClipboard(appCtx, "NetShaper v2rayNG Profile", uri)
                    runCatching {
                        Toast.makeText(appCtx, "Copied $uri", Toast.LENGTH_SHORT).show()
                    }
                    cancelStaleNotification(appCtx)
                }
            }

            NetShaperForegroundService.ACTION_STOP_PROMPT -> {
                if (svc != null && svc.isSessionActive()) {
                    svc.handleStopPromptFromNotification()
                } else {
                    cancelStaleNotification(appCtx)
                }
            }

            NetShaperForegroundService.ACTION_STOP -> {
                val explicitStop: Boolean? = if (intent.hasExtra(NetShaperForegroundService.EXTRA_STOP_SERVER)) {
                    intent.getBooleanExtra(NetShaperForegroundService.EXTRA_STOP_SERVER, false)
                } else {
                    null
                }
                if (svc != null) {
                    svc.handleExplicitStopFromBroadcast(explicitStop)
                } else {
                    cancelStaleNotification(appCtx)
                }
            }

            NetShaperForegroundService.ACTION_STOP_CANCEL -> {
                if (svc != null && svc.isSessionActive()) {
                    svc.handleStopCancelFromNotification()
                } else {
                    cancelStaleNotification(appCtx)
                }
            }

            NetShaperForegroundService.ACTION_NOTIF_DISMISSED -> {
                svc?.handleNotificationDismissed()
            }

            NetShaperForegroundService.ACTION_AUTO_DISCONNECT_FIRED -> {
                val timerGen = intent.getLongExtra(NetShaperForegroundService.EXTRA_TIMER_GEN, -1L)
                val stopServer = intent.getBooleanExtra(NetShaperForegroundService.EXTRA_STOP_SERVER, true)
                val deadlineElapsedMs = intent.getLongExtra(
                    NetShaperForegroundService.EXTRA_TIMER_DEADLINE_ELAPSED_MS,
                    0L
                )
                val remMs = deadlineElapsedMs - SystemClock.elapsedRealtime()

                if (svc != null && svc.isSessionActive()) {
                    if (timerGen != svc.currentTimerGen()) return
                    if (remMs > NetShaperForegroundService.ZENO_FIRE_THRESHOLD_MS) {
                        svc.scheduleNextAutoDisconnectAlarm(deadlineElapsedMs, timerGen, stopServer)
                        return
                    }
                    val wl = acquireBoundedWakeLock(
                        appCtx,
                        "auto_disconnect",
                        NetShaperForegroundService.STOP_WAKELOCK_MS
                    )
                    svc.handleAutoDisconnectFired(timerGen, stopServer, wl)
                } else {
                    // LMK-killed FGS fallback — ZERO startForegroundService() call!
                    val prefs = AppPreferencesStore(appCtx)
                    if (!prefs.activeTimerActive ||
                        prefs.activeTimerGen != timerGen ||
                        prefs.activeTimerBootCount != readBootCount(appCtx)
                    ) {
                        return
                    }
                    val persistedEndsAt = prefs.activeTimerEndsAtElapsedMs
                    val persistedStopServer = prefs.activeTimerStopServer
                    if (persistedEndsAt - SystemClock.elapsedRealtime() >
                        NetShaperForegroundService.ZENO_FIRE_THRESHOLD_MS
                    ) {
                        NetShaperForegroundService.scheduleZenoAlarmStatic(
                            appCtx,
                            persistedEndsAt,
                            timerGen,
                            persistedStopServer
                        )
                        return
                    }

                    prefs.clearActiveTimer()
                    cancelStaleNotification(appCtx)
                    val csName = prefs.codespaceName
                    if (persistedStopServer && csName.isNotBlank()) {
                        val pending = goAsync()
                        val wl = acquireBoundedWakeLock(appCtx, "lmk_stop", LMK_FALLBACK_WAKELOCK_MS)
                        CoroutineScope(SupervisorJob() + Dispatchers.IO).launch {
                            try {
                                if (NetShaperRuntime.isNativeCore) {
                                    GoMobileNetShaperEngine.setGoAndroidContext(appCtx)
                                }
                                val token = NetShaperRuntime.tokenStore(appCtx).loadToken().orEmpty()
                                    .ifBlank { if (!NetShaperRuntime.isNativeCore) "gho_phase4_mock_token" else "" }
                                if (token.isNotBlank()) {
                                    withTimeoutOrNull(LMK_FALLBACK_STOP_TIMEOUT_MS) {
                                        NetShaperRuntime.engine.stopCodespaceNow(token, csName)
                                    }
                                }
                            } finally {
                                releaseWakeLockSafely(wl)
                                runCatching { pending.finish() }
                            }
                        }
                    }
                }
            }
        }
    }

    companion object {
        private const val LMK_FALLBACK_WAKELOCK_MS = 10_000L
        private const val LMK_FALLBACK_STOP_TIMEOUT_MS = 8_000L

        internal fun readBootCount(context: Context): Int = runCatching {
            Settings.Global.getInt(context.contentResolver, Settings.Global.BOOT_COUNT, -1)
        }.getOrDefault(-1)

        internal fun cancelStaleNotification(context: Context) {
            runCatching {
                val nm = context.applicationContext.getSystemService(Context.NOTIFICATION_SERVICE)
                    as? NotificationManager
                nm?.cancel(NetShaperForegroundService.NOTIFICATION_ID)
            }
        }

        private fun acquireBoundedWakeLock(
            context: Context,
            reason: String,
            timeoutMs: Long
        ): PowerManager.WakeLock? {
            val boundedMs = timeoutMs.coerceIn(1_000L, NetShaperForegroundService.MAX_WAKELOCK_MS)
            val pm = context.applicationContext.getSystemService(Context.POWER_SERVICE) as? PowerManager
                ?: return null
            return runCatching {
                pm.newWakeLock(PowerManager.PARTIAL_WAKE_LOCK, "NetShaper:Bounded_$reason").apply {
                    setReferenceCounted(false)
                    acquire(boundedMs)
                }
            }.getOrNull()
        }

        private fun releaseWakeLockSafely(wl: PowerManager.WakeLock?) {
            runCatching {
                if (wl != null && wl.isHeld) wl.release()
            }
        }
    }
}
