package com.netshaper.mobile.service

import android.app.AlarmManager
import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.app.Service
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.content.pm.ServiceInfo
import android.net.ConnectivityManager
import android.net.LinkProperties
import android.net.Network
import android.net.NetworkCapabilities
import android.net.NetworkRequest
import android.net.wifi.WifiManager
import android.os.Build
import android.os.Handler
import android.os.IBinder
import android.os.Looper
import android.os.PowerManager
import android.os.SystemClock
import android.os.UserManager
import android.widget.Toast
import androidx.core.app.NotificationCompat
import androidx.core.app.ServiceCompat
import androidx.core.content.ContextCompat
import com.netshaper.mobile.MainActivity
import com.netshaper.mobile.R
import com.netshaper.mobile.engine.Formatters
import com.netshaper.mobile.engine.GoMobileNetShaperEngine
import com.netshaper.mobile.engine.MobileSnapshot
import com.netshaper.mobile.engine.MobileStartConfig
import com.netshaper.mobile.engine.VpnBypassState
import com.netshaper.mobile.engine.formatSpeedShort
import com.netshaper.mobile.security.StopPolicy
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.channels.Channel
import kotlinx.coroutines.delay
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeoutOrNull
import java.net.InetAddress
import java.util.concurrent.atomic.AtomicLong
import kotlin.math.roundToInt

/**
 * Persistent `specialUse` ForegroundService running NetShaper's local SOCKS5 engine on 127.0.0.1:1080.
 *
 * - NO VpnService (preserves Android's single VpnService slot exclusively for v2rayNG).
 * - Immediate `promoteToForeground()` on every entry path before async work or stopSelf().
 * - Serializes Start/Stop via [serviceMutex] + [sessionGen] to prevent concurrency races.
 * - Uses modern per-UID `ConnectivityManager` callbacks (zero `cm.allNetworks`).
 * - Screen-state-aware telemetry: 1000ms live 1Hz updates while screen is ON, 30000ms power-saving cadence while screen is OFF,
 *   with instant conflated wake on `ACTION_SCREEN_ON`.
 */
class NetShaperForegroundService : Service() {

    private val serviceScope = CoroutineScope(SupervisorJob() + Dispatchers.Default)
    private val serviceMutex = Mutex()
    private val sessionGen = AtomicLong(0L)
    private val activeTimerGen = AtomicLong(0L)

    private var pollJob: Job? = null
    private var snapshotStopCollectorJob: Job? = null
    private val pollWakeSignal = Channel<Unit>(Channel.CONFLATED)
    @Volatile private var isScreenInteractive: Boolean = true
    private var screenStateReceiver: BroadcastReceiver? = null

    private val dozeStateLock = Any()
    @Volatile private var lastReportedDoze: Boolean? = null
    private var dozeWakeJob: Job? = null

    private val wifiLockLock = Any()
    private var wifiLock: WifiManager.WifiLock? = null
    @Volatile private var engineSessionActive: Boolean = false

    private val netStateLock = Any()
    private val activeVpnHandles = HashSet<Long>()
    private var lastReportedNetType: String? = null
    private var lastReportedMetered: Boolean? = null
    private var lastReportedNetHandle: Long? = null
    private var lastReportedIpFingerprint: String? = null

    private var hasDirectUnderlay: Boolean = false
    private var underlayNetType: String? = null
    private var underlayMetered: Boolean = false
    private var underlayNetHandle: Long? = null
    private var underlayIpFingerprint: String? = null
    private var defaultNetHandle: Long? = null
    private var defaultIpFingerprint: String? = null

    private data class UnderlaySnapshot(
        val hasDirect: Boolean,
        val type: String?,
        val metered: Boolean,
        val handle: Long?,
        val ip: String?
    )

    private data class LiveSpeed(
        val upBps: Long,
        val downBps: Long
    )

    private enum class NotifActionMode {
        DEFAULT,
        CONFIRM_STOP
    }

    @Volatile private var isInForegroundState: Boolean = false
    private val notifLock = Any()
    @Volatile private var notifActionMode: NotifActionMode = NotifActionMode.DEFAULT
    private var confirmStopRevertJob: Job? = null
    private var lastNotifState: String? = null
    private var lastNotifPower: String? = null
    private var lastNotifText: String? = null
    private var lastNotifLoop: Boolean = false
    private var lastNotifHealthyWorkers: Int = -1
    private var lastNotifPoolSize: Int = -1
    private var lastNotifAutoDiscActive: Boolean = false
    private var lastNotifAutoDiscStopServer: Boolean = false
    private var lastNotifAtElapsedMs: Long = 0L

    private var lastSpeedBytesUp: Long = 0L
    private var lastSpeedBytesDown: Long = 0L
    private var lastSpeedAtElapsedMs: Long = 0L

    private var defaultNetCallback: ConnectivityManager.NetworkCallback? = null
    private var underlayNetCallback: ConnectivityManager.NetworkCallback? = null
    private var vpnNetCallback: ConnectivityManager.NetworkCallback? = null
    private val mainHandler = Handler(Looper.getMainLooper())

    override fun onBind(intent: Intent?): IBinder? = null

    override fun onCreate() {
        super.onCreate()
        activeInstance = this
        ensureNotificationChannel()
        registerScreenStateReceiver()
        registerNetworkMonitors()
        startSnapshotStopCollector()
    }

    private fun startSnapshotStopCollector() {
        snapshotStopCollectorJob?.cancel()
        snapshotStopCollectorJob = serviceScope.launch {
            NetShaperRuntime.snapshot.collect { snap ->
                if (engineSessionActive && (snap.state == "STOPPING" || snap.state == "STOPPED")) {
                    pollWakeSignal.trySend(Unit)
                    val gen = sessionGen.incrementAndGet()
                    serviceScope.launch {
                        serviceMutex.withLock {
                            if (engineSessionActive || isInForegroundState) {
                                stopEngineAndSelf(gen, null, fromGoInitiatedStop = true)
                            }
                        }
                    }
                }
            }
        }
    }

    internal fun isSessionActive(): Boolean = engineSessionActive

    internal fun currentTimerGen(): Long = activeTimerGen.get()

    internal fun scheduleNextAutoDisconnectAlarm(deadlineElapsedMs: Long, timerGen: Long, stopServer: Boolean) {
        if (!engineSessionActive || timerGen != activeTimerGen.get()) return
        scheduleZenoAlarmStatic(applicationContext, deadlineElapsedMs, timerGen, stopServer)
    }

    internal fun handleAutoDisconnectFired(
        timerGen: Long,
        stopServer: Boolean,
        externalWakeLock: PowerManager.WakeLock?
    ) {
        if (!engineSessionActive || timerGen != activeTimerGen.get()) {
            releaseWakeLockSafely(externalWakeLock)
            return
        }
        resetConfirmStopModeLocked()
        val gen = sessionGen.incrementAndGet()
        serviceScope.launch {
            serviceMutex.withLock {
                stopEngineAndSelf(gen, stopServer, externalWakeLock)
            }
        }
    }

    internal fun handleCopyUriFromNotification() {
        serviceScope.launch {
            val uri = withContext(Dispatchers.IO) { NetShaperRuntime.engine.getV2RayNGProfileUri() }
            withContext(Dispatchers.Main) {
                NetShaperRuntime.copyToClipboard(this@NetShaperForegroundService, "NetShaper v2rayNG Profile", uri)
                Toast.makeText(applicationContext, "Copied $uri", Toast.LENGTH_SHORT).show()
            }
        }
    }

    internal fun handleStopPromptFromNotification() {
        serviceScope.launch {
            val policy = withContext(Dispatchers.IO) {
                NetShaperRuntime.prefsStore(this@NetShaperForegroundService).stopPolicy
            }
            when (policy) {
                StopPolicy.ALWAYS_STOP -> handleExplicitStopFromBroadcast(true)
                StopPolicy.KEEP_RUNNING -> handleExplicitStopFromBroadcast(false)
                StopPolicy.ASK -> {
                    val myGen = sessionGen.get()
                    synchronized(notifLock) {
                        confirmStopRevertJob?.cancel()
                        notifActionMode = NotifActionMode.CONFIRM_STOP
                        confirmStopRevertJob = serviceScope.launch {
                            delay(CONFIRM_STOP_REVERT_MS)
                            val shouldRevert = synchronized(notifLock) {
                                if (notifActionMode == NotifActionMode.CONFIRM_STOP &&
                                    engineSessionActive &&
                                    myGen == sessionGen.get()
                                ) {
                                    notifActionMode = NotifActionMode.DEFAULT
                                    confirmStopRevertJob = null
                                    true
                                } else {
                                    false
                                }
                            }
                            if (shouldRevert) {
                                forcePostNotificationNow()
                            }
                        }
                    }
                    forcePostNotificationNow()
                }
            }
        }
    }

    internal fun handleStopCancelFromNotification() {
        resetConfirmStopModeLocked()
        forcePostNotificationNow()
    }

    internal fun handleNotificationDismissed() {
        resetConfirmStopModeLocked()
    }

    internal fun handleExplicitStopFromBroadcast(explicitStop: Boolean?) {
        resetConfirmStopModeLocked()
        val gen = sessionGen.incrementAndGet()
        serviceScope.launch {
            serviceMutex.withLock {
                stopEngineAndSelf(gen, explicitStop)
            }
        }
    }

    internal fun handleSetAutoDisconnect(minutes: Int, stopServer: Boolean) {
        val clamped = minutes.coerceIn(1, 720)
        serviceScope.launch {
            val res = withContext(Dispatchers.IO) {
                NetShaperRuntime.engine.setAutoDisconnect(clamped.toLong(), stopServer)
            }
            res.onSuccess {
                val gen = activeTimerGen.incrementAndGet()
                val deadlineElapsedMs = SystemClock.elapsedRealtime() + clamped * 60_000L
                val bootCount = NetShaperActionReceiver.readBootCount(applicationContext)
                val snap = withContext(Dispatchers.IO) {
                    NetShaperRuntime.prefsStore(applicationContext).saveActiveTimer(
                        endsAtElapsedMs = deadlineElapsedMs,
                        bootCount = bootCount,
                        stopServer = stopServer,
                        gen = gen
                    )
                    NetShaperRuntime.refreshSnapshot()
                }
                scheduleZenoAlarmStatic(applicationContext, deadlineElapsedMs, gen, stopServer)
                updateNotificationIfNeeded(snap, isScreenInteractive)
            }.onFailure { err ->
                NetShaperRuntime.emitStatusNotice("Timer failed: ${err.message ?: "error"}")
            }
        }
    }

    internal fun handleCancelAutoDisconnect() {
        serviceScope.launch {
            activeTimerGen.incrementAndGet()
            cancelAutoDisconnectAlarm(applicationContext)
            val snap = withContext(Dispatchers.IO) {
                NetShaperRuntime.engine.cancelAutoDisconnect()
                NetShaperRuntime.prefsStore(applicationContext).clearActiveTimer()
                NetShaperRuntime.refreshSnapshot()
            }
            updateNotificationIfNeeded(snap, isScreenInteractive)
        }
    }

    private fun resetConfirmStopModeLocked() {
        synchronized(notifLock) {
            confirmStopRevertJob?.cancel()
            confirmStopRevertJob = null
            notifActionMode = NotifActionMode.DEFAULT
        }
    }

    private fun forcePostNotificationNow() {
        if (!isInForegroundState) return
        val nm = getSystemService(Context.NOTIFICATION_SERVICE) as? NotificationManager ?: return
        val snap = NetShaperRuntime.snapshot.value
        val screenOn = isScreenInteractive
        val loopDetected = NetShaperRuntime.vpnBypassState.value == VpnBypassState.ROUTING_LOOP_DETECTED
        val text = formatNotificationText(snap, loopDetected, screenOn)
        runCatching {
            nm.notify(NOTIFICATION_ID, buildNotification(snap, text))
            synchronized(notifLock) {
                lastNotifState = snap.state
                lastNotifPower = snap.powerState
                lastNotifLoop = loopDetected
                lastNotifHealthyWorkers = snap.healthyWorkers
                lastNotifPoolSize = snap.poolSize
                lastNotifAutoDiscActive = snap.autoDisconnectActive
                lastNotifAutoDiscStopServer = snap.autoDisconnectStopServer
                lastNotifText = text
                lastNotifAtElapsedMs = SystemClock.elapsedRealtime()
            }
        }
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        val action = intent?.action
        if (action == ACTION_START || action == ACTION_STOP || action == null) {
            resetConfirmStopModeLocked()
        }
        // Satisfy Android 12-15 startForeground() 5s contract on EVERY entry path without blocking Main thread.
        promoteToForeground(NetShaperRuntime.snapshot.value)

        if (intent == null) {
            // START_STICKY OS restart: validate CE storage unlocked before touching AndroidKeyStore.
            val um = getSystemService(Context.USER_SERVICE) as? UserManager
            if (um != null && !runCatching { um.isUserUnlocked }.getOrDefault(true)) {
                stopSelfClean()
                return START_NOT_STICKY
            }
        }

        when (action) {
            ACTION_COPY_URI -> {
                handleCopyUriFromNotification()
                return START_STICKY
            }

            ACTION_SET_AUTO_DISCONNECT -> {
                val mins = intent?.getIntExtra(EXTRA_TIMER_MINUTES, 60) ?: 60
                val stopSrv = intent?.getBooleanExtra(EXTRA_STOP_SERVER, true) ?: true
                handleSetAutoDisconnect(mins, stopSrv)
                return START_STICKY
            }

            ACTION_CANCEL_AUTO_DISCONNECT -> {
                handleCancelAutoDisconnect()
                return START_STICKY
            }

            ACTION_STOP -> {
                val explicitStop = if (intent.hasExtra(EXTRA_STOP_SERVER)) {
                    intent.getBooleanExtra(EXTRA_STOP_SERVER, false)
                } else {
                    null
                }
                val gen = sessionGen.incrementAndGet()
                serviceScope.launch {
                    serviceMutex.withLock {
                        stopEngineAndSelf(gen, explicitStop)
                    }
                }
                return START_NOT_STICKY
            }

            ACTION_START, null -> {
                val isStickyRestart = intent == null
                val extraConfig = intent?.getStringExtra(EXTRA_CONFIG_JSON)
                val gen = sessionGen.incrementAndGet()
                serviceScope.launch {
                    val startedOk = serviceMutex.withLock {
                        if (gen != sessionGen.get()) return@withLock false
                        if (NetShaperRuntime.isNativeCore) {
                            withContext(Dispatchers.IO) {
                                GoMobileNetShaperEngine.setGoAndroidContext(applicationContext)
                            }
                        }

                        var stickyReArmRemMs: Long? = null
                        var stickyReArmStopServer = true
                        if (isStickyRestart) {
                            val prefs = withContext(Dispatchers.IO) {
                                NetShaperRuntime.prefsStore(applicationContext)
                            }
                            if (prefs.activeTimerActive) {
                                val currentBoot = NetShaperActionReceiver.readBootCount(applicationContext)
                                if (prefs.activeTimerBootCount != currentBoot) {
                                    withContext(Dispatchers.IO) { prefs.clearActiveTimer() }
                                    cancelAutoDisconnectAlarm(applicationContext)
                                } else {
                                    val remMs = prefs.activeTimerEndsAtElapsedMs - SystemClock.elapsedRealtime()
                                    val wantStopVm = prefs.activeTimerStopServer
                                    if (remMs <= 0L) {
                                        withContext(Dispatchers.IO) { prefs.clearActiveTimer() }
                                        cancelAutoDisconnectAlarm(applicationContext)
                                        stopEngineAndSelf(gen, wantStopVm)
                                        return@withLock false
                                    } else {
                                        stickyReArmRemMs = remMs
                                        stickyReArmStopServer = wantStopVm
                                    }
                                }
                            }
                        }

                        val configJson = extraConfig ?: withContext(Dispatchers.IO) { buildConfigFromStores() }
                        if (configJson == null) {
                            cancelAutoDisconnectAlarm(applicationContext)
                            stopSelfClean()
                            return@withLock false
                        }
                        val result = withContext(Dispatchers.IO) {
                            NetShaperRuntime.engine.setStopOnExit(false)
                            NetShaperRuntime.engine.start(configJson, NetShaperRuntime.engineCallback)
                        }
                        result.onFailure { err ->
                            NetShaperRuntime.engineCallback.onError("start_failed", err.message ?: "Unable to start engine")
                            withContext(Dispatchers.IO) {
                                NetShaperRuntime.refreshSnapshot()
                                NetShaperRuntime.pullNewLogs()
                            }
                            cancelAutoDisconnectAlarm(applicationContext)
                            stopSelfClean()
                            return@withLock false
                        }
                        if (gen != sessionGen.get()) return@withLock false
                        engineSessionActive = true
                        synchronized(dozeStateLock) {
                            lastReportedDoze = null
                        }
                        refreshScreenInteractiveState()
                        resetSpeedBaseline()
                        reportInitialNetworkCapabilities()
                        val initialNetType = synchronized(netStateLock) { lastReportedNetType }
                        syncWifiLock(initialNetType)

                        if (stickyReArmRemMs != null) {
                            val reArmMinutes = ((stickyReArmRemMs + 59_999L) / 60_000L).coerceIn(1L, 720L)
                            val timerGen = activeTimerGen.incrementAndGet()
                            val newDeadlineElapsed = SystemClock.elapsedRealtime() + stickyReArmRemMs
                            val bootCount = NetShaperActionReceiver.readBootCount(applicationContext)
                            withContext(Dispatchers.IO) {
                                NetShaperRuntime.engine.setAutoDisconnect(reArmMinutes, stickyReArmStopServer)
                                NetShaperRuntime.prefsStore(applicationContext).saveActiveTimer(
                                    endsAtElapsedMs = newDeadlineElapsed,
                                    bootCount = bootCount,
                                    stopServer = stickyReArmStopServer,
                                    gen = timerGen
                                )
                            }
                            scheduleZenoAlarmStatic(applicationContext, newDeadlineElapsed, timerGen, stickyReArmStopServer)
                        }

                        startTelemetryLoop(gen)
                        true
                    }
                    if (startedOk && gen == sessionGen.get()) {
                        holdBootWakeLockUntilSettled(gen)
                    }
                }
                return START_STICKY
            }
        }
        return START_NOT_STICKY
    }

    private fun buildConfigFromStores(): String? {
        val prefs = NetShaperRuntime.prefsStore(this)
        val token = NetShaperRuntime.tokenStore(this).loadToken().orEmpty()
        if (token.isBlank() && NetShaperRuntime.isNativeCore) {
            return null
        }
        return MobileStartConfig(
            githubToken = token.ifBlank { "gho_phase4_mock_token" },
            codespaceName = prefs.codespaceName,
            localHost = "127.0.0.1",
            localPort = 1080,
            dataDir = NetShaperRuntime.dataDirPath(this),
            poolSize = 2,
            stopOnExit = false,
            enableIdleParking = prefs.enableIdleParking,
            enableMetricsLog = false,
            routingProfile = prefs.routingProfile
        ).toJson()
    }

    private suspend fun holdBootWakeLockUntilSettled(myGen: Long) {
        val wl = acquireBoundedWakeLock("boot", MAX_WAKELOCK_MS)
        try {
            // Hold boot WakeLock outside serviceMutex so ACTION_STOP interrupts immediately (0ms wait).
            val deadline = System.currentTimeMillis() + MAX_WAKELOCK_MS
            while (myGen == sessionGen.get() && System.currentTimeMillis() < deadline) {
                val st = withContext(Dispatchers.IO) { NetShaperRuntime.refreshSnapshot().state }
                if (st == "RUNNING" || st == "STOPPED") break
                delay(250L)
            }
        } finally {
            releaseWakeLockSafely(wl)
        }
    }

    private suspend fun stopEngineAndSelf(
        myGen: Long,
        stopServerOverride: Boolean? = null,
        externalWakeLock: PowerManager.WakeLock? = null,
        fromGoInitiatedStop: Boolean = false
    ) {
        engineSessionActive = false
        resetConfirmStopModeLocked()
        activeTimerGen.incrementAndGet()
        cancelAutoDisconnectAlarm(applicationContext)
        dozeWakeJob?.cancel()
        dozeWakeJob = null
        pollJob?.cancel()
        pollJob = null
        releaseWifiLockSafely()
        resetSpeedBaseline()
        val wl = externalWakeLock ?: acquireBoundedWakeLock("stop", STOP_WAKELOCK_MS)
        try {
            val preStopSnap = NetShaperRuntime.snapshot.value
            val hadActiveSession = preStopSnap.isActiveOrTransitioning
            val prefsStopPolicy = withContext(Dispatchers.IO) {
                val p = NetShaperRuntime.prefsStore(this@NetShaperForegroundService)
                p.clearActiveTimer()
                p.stopPolicy
            }
            val shouldStopServer = stopServerOverride ?: (prefsStopPolicy == StopPolicy.ALWAYS_STOP)

            withContext(Dispatchers.IO) {
                if (!fromGoInitiatedStop) {
                    NetShaperRuntime.engine.setStopOnExit(shouldStopServer)
                }
                NetShaperRuntime.engine.stop()
                NetShaperRuntime.refreshSnapshot()
                NetShaperRuntime.pullNewLogs()
            }

            val stopDetail = NetShaperRuntime.consumeLastStopDetail()
            val stopOutcome = stopDetail.substringAfterLast(':')
            if (stopOutcome != "fatal_abort" && (hadActiveSession || stopOutcome.isNotBlank())) {
                val fallbackStopServer = if (fromGoInitiatedStop) preStopSnap.autoDisconnectStopServer else shouldStopServer
                val notice = when (stopOutcome) {
                    "server_stopped" -> "Disconnected · Server stopped"
                    "server_stop_failed" -> "Disconnected · Server stop failed"
                    "offline_skipped" -> "Disconnected · Offline (server stop skipped)"
                    "kept_running" -> "Disconnected · Server kept running"
                    else -> if (fallbackStopServer) {
                        "Disconnected · Server stopped"
                    } else {
                        "Disconnected · Server kept running"
                    }
                }
                NetShaperRuntime.emitStatusNotice(notice)
                withContext(Dispatchers.Main) {
                    runCatching {
                        Toast.makeText(applicationContext, notice, Toast.LENGTH_SHORT).show()
                    }
                }
            }
        } finally {
            releaseWifiLockSafely()
            releaseWakeLockSafely(wl)
            if (myGen == sessionGen.get()) {
                stopSelfClean()
            }
        }
    }

    private fun stopSelfClean() {
        engineSessionActive = false
        isInForegroundState = false
        cancelAutoDisconnectAlarm(applicationContext)
        releaseWifiLockSafely()
        resetSpeedBaseline()
        runCatching { ServiceCompat.stopForeground(this, ServiceCompat.STOP_FOREGROUND_REMOVE) }
        stopSelf()
    }

    private fun refreshScreenInteractiveState() {
        val pm = getSystemService(Context.POWER_SERVICE) as? PowerManager
        isScreenInteractive = pm?.isInteractive ?: true
    }

    private fun registerScreenStateReceiver() {
        refreshScreenInteractiveState()
        val receiver = object : BroadcastReceiver() {
            override fun onReceive(context: Context?, intent: Intent?) {
                when (intent?.action) {
                    Intent.ACTION_SCREEN_ON -> {
                        isScreenInteractive = true
                        pollWakeSignal.trySend(Unit)
                    }
                    Intent.ACTION_SCREEN_OFF -> {
                        isScreenInteractive = false
                        pollWakeSignal.trySend(Unit)
                    }
                    PowerManager.ACTION_DEVICE_IDLE_MODE_CHANGED -> {
                        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.M) {
                            val pm = (context?.getSystemService(Context.POWER_SERVICE) as? PowerManager)
                                ?: (getSystemService(Context.POWER_SERVICE) as? PowerManager)
                            val isIdle = pm?.isDeviceIdleMode == true
                            handleDozeModeChanged(isIdle)
                        }
                    }
                }
            }
        }
        val filter = IntentFilter().apply {
            addAction(Intent.ACTION_SCREEN_ON)
            addAction(Intent.ACTION_SCREEN_OFF)
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.M) {
                addAction(PowerManager.ACTION_DEVICE_IDLE_MODE_CHANGED)
            }
        }
        runCatching {
            ContextCompat.registerReceiver(this, receiver, filter, ContextCompat.RECEIVER_NOT_EXPORTED)
            screenStateReceiver = receiver
        }
    }

    private fun handleDozeModeChanged(inDoze: Boolean) {
        synchronized(dozeStateLock) {
            if (lastReportedDoze == inDoze) return
            lastReportedDoze = inDoze
            dozeWakeJob?.cancel()
            if (inDoze) {
                dozeWakeJob = serviceScope.launch {
                    withContext(Dispatchers.IO) {
                        NetShaperRuntime.engine.notifyDozeState(true)
                    }
                }
            } else {
                val myGen = sessionGen.get()
                dozeWakeJob = serviceScope.launch {
                    val wl = acquireBoundedWakeLock("doze_wake", DOZE_WAKE_WAKELOCK_MS)
                    try {
                        withContext(Dispatchers.IO) {
                            NetShaperRuntime.engine.notifyDozeState(false)
                        }
                        pollWakeSignal.trySend(Unit)
                        val deadline = SystemClock.elapsedRealtime() + DOZE_WAKE_HOLD_MS
                        while (isActive && engineSessionActive && myGen == sessionGen.get() &&
                            SystemClock.elapsedRealtime() < deadline
                        ) {
                            val st = NetShaperRuntime.snapshot.value.state
                            if (st == "STOPPED" || st == "STOPPING") break
                            delay(250L)
                        }
                    } finally {
                        releaseWakeLockSafely(wl)
                    }
                }
            }
        }
    }

    private fun unregisterScreenStateReceiver() {
        screenStateReceiver?.let { r ->
            runCatching { unregisterReceiver(r) }
            screenStateReceiver = null
        }
    }

    private fun startTelemetryLoop(myGen: Long) {
        pollJob?.cancel()
        pollJob = serviceScope.launch {
            pollWakeSignal.tryReceive()
            while (isActive && myGen == sessionGen.get()) {
                val screenOn = isScreenInteractive
                val inFg = NetShaperRuntime.isAppInForeground
                val snap = withContext(Dispatchers.IO) {
                    val s = NetShaperRuntime.refreshSnapshot()
                    if (screenOn && inFg) {
                        NetShaperRuntime.pullNewLogs()
                    }
                    s
                }
                updateNotificationIfNeeded(snap, screenOn)
                if (snap.state == "STOPPED") {
                    stopSelfClean()
                    break
                }
                val delayMs = if (screenOn) FOREGROUND_POLL_MS else BACKGROUND_POLL_MS
                withTimeoutOrNull(delayMs) { pollWakeSignal.receive() }
            }
        }
    }

    private fun registerNetworkMonitors() {
        val cm = getSystemService(Context.CONNECTIVITY_SERVICE) as? ConnectivityManager ?: return
        NetShaperRuntime.probeCurrentVpnBypassState(this)

        // 1. Track clean non-VPN physical underlay transport type, metered state, networkHandle & IP fingerprint without cm.allNetworks.
        val underlayReq = NetworkRequest.Builder()
            .addCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
            .addCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)
            .build()
        val underlayCb = object : ConnectivityManager.NetworkCallback() {
            override fun onAvailable(network: Network) {
                val handle = network.networkHandle
                val caps = runCatching { cm.getNetworkCapabilities(network) }.getOrNull()
                val lp = runCatching { cm.getLinkProperties(network) }.getOrNull()
                val ipFp = extractLinkIpFingerprint(lp)
                synchronized(netStateLock) {
                    hasDirectUnderlay = true
                    underlayNetHandle = handle
                    if (caps != null) {
                        underlayNetType = mapTransportType(caps)
                        underlayMetered = !caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_METERED)
                    }
                    if (!ipFp.isNullOrEmpty()) {
                        underlayIpFingerprint = ipFp
                    }
                }
                if (caps != null) {
                    evaluateCombinedNetwork(cm)
                }
            }

            override fun onCapabilitiesChanged(network: Network, networkCapabilities: NetworkCapabilities) {
                val handle = network.networkHandle
                val type = mapTransportType(networkCapabilities)
                val metered = !networkCapabilities.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_METERED)
                synchronized(netStateLock) {
                    hasDirectUnderlay = true
                    underlayNetHandle = handle
                    underlayNetType = type
                    underlayMetered = metered
                }
                evaluateCombinedNetwork(cm)
            }

            override fun onLinkPropertiesChanged(network: Network, linkProperties: LinkProperties) {
                val handle = network.networkHandle
                val ipFp = extractLinkIpFingerprint(linkProperties)
                synchronized(netStateLock) {
                    hasDirectUnderlay = true
                    underlayNetHandle = handle
                    underlayIpFingerprint = ipFp
                }
                evaluateCombinedNetwork(cm)
            }

            override fun onLost(network: Network) {
                val handle = network.networkHandle
                synchronized(netStateLock) {
                    if (underlayNetHandle == null || underlayNetHandle == handle) {
                        hasDirectUnderlay = false
                        underlayNetType = null
                        underlayMetered = false
                        underlayNetHandle = null
                        underlayIpFingerprint = null
                    }
                }
                evaluateCombinedNetwork(cm)
            }
        }
        runCatching {
            cm.registerNetworkCallback(underlayReq, underlayCb)
            underlayNetCallback = underlayCb
        }

        // 2. Track UID-scoped active network to detect routing loops & same-transport CSFB/handover IP/handle swaps immediately.
        val defaultCb = object : ConnectivityManager.NetworkCallback() {
            override fun onAvailable(network: Network) {
                val handle = network.networkHandle
                val lp = runCatching { cm.getLinkProperties(network) }.getOrNull()
                val ipFp = extractLinkIpFingerprint(lp)
                synchronized(netStateLock) {
                    defaultNetHandle = handle
                    defaultIpFingerprint = ipFp
                }
                evaluateCombinedNetwork(cm, network, lp)
            }

            override fun onCapabilitiesChanged(network: Network, networkCapabilities: NetworkCapabilities) {
                val loop = networkCapabilities.hasTransport(NetworkCapabilities.TRANSPORT_VPN)
                if (loop) {
                    NetShaperRuntime.updateVpnTransportObserved(this@NetShaperForegroundService, true)
                } else {
                    NetShaperRuntime.probeCurrentVpnBypassState(this@NetShaperForegroundService)
                }
                val handle = network.networkHandle
                val cachedIp = synchronized(netStateLock) {
                    if (defaultNetHandle == handle) defaultIpFingerprint else null
                }
                evaluateCapabilities(network, networkCapabilities, cachedIp)
            }

            override fun onLinkPropertiesChanged(network: Network, linkProperties: LinkProperties) {
                val handle = network.networkHandle
                val ipFp = extractLinkIpFingerprint(linkProperties)
                synchronized(netStateLock) {
                    defaultNetHandle = handle
                    defaultIpFingerprint = ipFp
                }
                evaluateCombinedNetwork(cm, network, linkProperties)
            }

            override fun onLost(network: Network) {
                NetShaperRuntime.probeCurrentVpnBypassState(this@NetShaperForegroundService)
                val lostHandle = network.networkHandle
                synchronized(netStateLock) {
                    if (defaultNetHandle == lostHandle) {
                        defaultNetHandle = null
                        defaultIpFingerprint = null
                    }
                }
                val activeNet = runCatching { cm.activeNetwork }.getOrNull()
                if (activeNet == null || activeNet == network) {
                    val u = synchronized(netStateLock) {
                        UnderlaySnapshot(hasDirectUnderlay, underlayNetType, underlayMetered, underlayNetHandle, underlayIpFingerprint)
                    }
                    if (u.hasDirect && u.type != null) {
                        notifyEngineNetwork(u.type, u.metered, u.handle, u.ip)
                    } else {
                        notifyEngineNetwork("none", false, null, null)
                    }
                } else {
                    evaluateCombinedNetwork(cm, activeNet)
                }
            }
        }
        runCatching {
            cm.registerDefaultNetworkCallback(defaultCb)
            defaultNetCallback = defaultCb
        }

        // 3. Dedicated VPN overlay observer distinguishing NO_VPN vs VPN_BYPASSED_SAFE vs ROUTING_LOOP_DETECTED.
        val vpnReq = NetworkRequest.Builder()
            .addTransportType(NetworkCapabilities.TRANSPORT_VPN)
            .removeCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)
            .build()
        val vpnCb = object : ConnectivityManager.NetworkCallback() {
            override fun onAvailable(network: Network) {
                val hasAnyVpn = synchronized(netStateLock) {
                    activeVpnHandles.add(network.networkHandle)
                    activeVpnHandles.isNotEmpty()
                }
                val prev = NetShaperRuntime.vpnBypassState.value
                val next = NetShaperRuntime.updateVpnTransportObserved(this@NetShaperForegroundService, hasAnyVpn)
                if (next != prev && isInForegroundState) {
                    updateNotificationIfNeeded(NetShaperRuntime.snapshot.value, isScreenInteractive)
                }
            }

            override fun onLost(network: Network) {
                val hasAnyVpn = synchronized(netStateLock) {
                    activeVpnHandles.remove(network.networkHandle)
                    activeVpnHandles.isNotEmpty()
                }
                val prev = NetShaperRuntime.vpnBypassState.value
                val next = NetShaperRuntime.updateVpnTransportObserved(this@NetShaperForegroundService, hasAnyVpn)
                if (next != prev && isInForegroundState) {
                    updateNotificationIfNeeded(NetShaperRuntime.snapshot.value, isScreenInteractive)
                }
            }
        }
        runCatching {
            cm.registerNetworkCallback(vpnReq, vpnCb)
            vpnNetCallback = vpnCb
        }
    }

    private fun reportInitialNetworkCapabilities() {
        val cm = getSystemService(Context.CONNECTIVITY_SERVICE) as? ConnectivityManager ?: return
        preSeedDirectUnderlay(cm)
        evaluateCombinedNetwork(cm, runCatching { cm.activeNetwork }.getOrNull())
    }

    private fun preSeedDirectUnderlay(cm: ConnectivityManager) {
        // Cold-start scan before async NetworkCallbacks settle; uses getAllNetworks() strictly once here.
        @Suppress("DEPRECATION")
        val networks = runCatching { cm.getAllNetworks() }.getOrNull() ?: return

        var bestNet: Network? = null
        var bestCaps: NetworkCapabilities? = null
        var bestType: String? = null
        var bestScore = Int.MIN_VALUE
        var vpnDetected = false

        for (net in networks) {
            val caps = runCatching { cm.getNetworkCapabilities(net) }.getOrNull() ?: continue
            if (caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN)) {
                vpnDetected = true
                synchronized(netStateLock) {
                    activeVpnHandles.add(net.networkHandle)
                }
                continue
            }
            if (!caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)) continue
            if (!caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)) continue
            val type = mapTransportType(caps) ?: continue

            var score = 0
            if (caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED)) score += 100
            score += when (type) {
                "ethernet" -> 30
                "wifi" -> 20
                "cellular" -> 10
                else -> 0
            }
            if (caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_METERED)) score += 2

            if (score > bestScore) {
                bestScore = score
                bestNet = net
                bestCaps = caps
                bestType = type
            }
        }

        if (vpnDetected) {
            NetShaperRuntime.updateVpnTransportObserved(this, true)
        }

        if (bestNet != null && bestCaps != null && bestType != null) {
            val lp = runCatching { cm.getLinkProperties(bestNet) }.getOrNull()
            val ipFp = extractLinkIpFingerprint(lp)
            val metered = !bestCaps.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_METERED)
            val handle = bestNet.networkHandle
            synchronized(netStateLock) {
                if (!hasDirectUnderlay || underlayNetType == null) {
                    hasDirectUnderlay = true
                    underlayNetType = bestType
                    underlayMetered = metered
                    underlayNetHandle = handle
                    if (!ipFp.isNullOrEmpty()) {
                        underlayIpFingerprint = ipFp
                    }
                }
            }
        }
    }

    private fun extractLinkIpFingerprint(linkProperties: LinkProperties?): String? {
        if (linkProperties == null) return null
        return runCatching {
            val addrs = linkProperties.linkAddresses
                .mapNotNull { la ->
                    val addr: InetAddress? = la.address
                    if (addr == null || addr.isLinkLocalAddress || addr.isLoopbackAddress || addr.isMulticastAddress) {
                        return@mapNotNull null
                    }
                    addr.hostAddress?.substringBefore('%')
                }
                .filter { it.isNotBlank() }
                .distinct()
                .sorted()
            if (addrs.isEmpty()) null else addrs.joinToString(",")
        }.getOrNull()
    }

    private fun evaluateCombinedNetwork(
        cm: ConnectivityManager,
        network: Network? = runCatching { cm.activeNetwork }.getOrNull(),
        knownLinkProps: LinkProperties? = null
    ) {
        NetShaperRuntime.probeCurrentVpnBypassState(this)
        if (network == null) {
            val u = synchronized(netStateLock) {
                UnderlaySnapshot(hasDirectUnderlay, underlayNetType, underlayMetered, underlayNetHandle, underlayIpFingerprint)
            }
            if (u.hasDirect && u.type != null) {
                notifyEngineNetwork(u.type, u.metered, u.handle, u.ip)
            } else {
                notifyEngineNetwork("none", false, null, null)
            }
            return
        }
        val caps = runCatching { cm.getNetworkCapabilities(network) }.getOrNull()
        if (caps == null) {
            val u = synchronized(netStateLock) {
                UnderlaySnapshot(hasDirectUnderlay, underlayNetType, underlayMetered, underlayNetHandle, underlayIpFingerprint)
            }
            notifyEngineNetwork(u.type ?: "none", u.metered, u.handle, u.ip)
            return
        }
        val handle = network.networkHandle
        val ipFp = extractLinkIpFingerprint(knownLinkProps)
            ?: synchronized(netStateLock) {
                if (defaultNetHandle == handle) defaultIpFingerprint else null
            }
            ?: extractLinkIpFingerprint(runCatching { cm.getLinkProperties(network) }.getOrNull())
        evaluateCapabilities(network, caps, ipFp)
    }

    private fun evaluateCapabilities(network: Network?, caps: NetworkCapabilities, directIpFp: String?) {
        var type = mapTransportType(caps)
        var metered = !caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_METERED)
        var netHandle: Long? = network?.networkHandle
        var ipFp: String? = directIpFp
        if (caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN)) {
            synchronized(netStateLock) {
                if (underlayNetType != null) {
                    type = underlayNetType
                    metered = underlayMetered
                    netHandle = underlayNetHandle
                    ipFp = underlayIpFingerprint
                } else if (type == null && isPhysicalTransport(lastReportedNetType)) {
                    return
                }
            }
        }
        notifyEngineNetwork(type ?: "unknown", metered, netHandle, ipFp)
    }

    private fun isPhysicalTransport(type: String?): Boolean =
        type == "wifi" || type == "cellular" || type == "ethernet"

    private fun mapTransportType(caps: NetworkCapabilities): String? = when {
        caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) -> "wifi"
        caps.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR) -> "cellular"
        caps.hasTransport(NetworkCapabilities.TRANSPORT_ETHERNET) -> "ethernet"
        else -> null
    }

    private fun notifyEngineNetwork(
        networkType: String,
        isMetered: Boolean,
        netHandle: Long? = null,
        ipFingerprint: String? = null
    ) {
        val isHandover: Boolean
        synchronized(netStateLock) {
            val prevType = lastReportedNetType
            val prevMetered = lastReportedMetered
            val prevHandle = lastReportedNetHandle
            val prevIp = lastReportedIpFingerprint

            val handleChanged = prevHandle != null && netHandle != null && prevHandle != netHandle
            val ipChanged = !prevIp.isNullOrEmpty() && !ipFingerprint.isNullOrEmpty() && prevIp != ipFingerprint
            val sameBase = prevType == networkType && prevMetered == isMetered

            if (sameBase && !handleChanged && !ipChanged) {
                if (prevHandle == null && netHandle != null) lastReportedNetHandle = netHandle
                if (prevIp.isNullOrEmpty() && !ipFingerprint.isNullOrEmpty()) lastReportedIpFingerprint = ipFingerprint
                return
            }

            isHandover = prevType != null && networkType != "none" &&
                (prevType != networkType || handleChanged || ipChanged)
            lastReportedNetType = networkType
            lastReportedMetered = isMetered
            lastReportedNetHandle = netHandle
            lastReportedIpFingerprint = ipFingerprint
        }

        syncWifiLock(networkType)

        serviceScope.launch {
            val wl = if (isHandover) acquireBoundedWakeLock("handover", HANDOVER_WAKELOCK_MS) else null
            try {
                withContext(Dispatchers.IO) {
                    NetShaperRuntime.engine.notifyNetworkChange(networkType, isMetered)
                }
                if (isHandover) delay(2_500L)
            } finally {
                releaseWakeLockSafely(wl)
            }
        }
    }

    private fun acquireBoundedWakeLock(reason: String, timeoutMs: Long): PowerManager.WakeLock? {
        val boundedMs = timeoutMs.coerceIn(1_000L, MAX_WAKELOCK_MS)
        val pm = getSystemService(Context.POWER_SERVICE) as? PowerManager ?: return null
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

    private fun syncWifiLock(effectiveNetType: String?) {
        if (engineSessionActive && effectiveNetType == "wifi") {
            acquireWifiLockSafely()
        } else {
            releaseWifiLockSafely()
        }
    }

    private fun acquireWifiLockSafely() {
        runCatching {
            synchronized(wifiLockLock) {
                val existing = wifiLock
                if (existing != null && existing.isHeld) return
                val wm = applicationContext.getSystemService(Context.WIFI_SERVICE) as? WifiManager ?: return
                val mode = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
                    WifiManager.WIFI_MODE_FULL_LOW_LATENCY
                } else {
                    @Suppress("DEPRECATION")
                    WifiManager.WIFI_MODE_FULL_HIGH_PERF
                }
                val lock = wm.createWifiLock(mode, "NetShaper:TunnelWifiLock").apply {
                    setReferenceCounted(false)
                    acquire()
                }
                wifiLock = lock
            }
        }
    }

    private fun releaseWifiLockSafely() {
        runCatching {
            synchronized(wifiLockLock) {
                val existing = wifiLock
                wifiLock = null
                if (existing != null && existing.isHeld) {
                    existing.release()
                }
            }
        }
    }

    private fun ensureNotificationChannel() {
        val nm = getSystemService(Context.NOTIFICATION_SERVICE) as? NotificationManager ?: return
        val channel = NotificationChannel(
            CHANNEL_ID,
            getString(R.string.notification_channel_name),
            NotificationManager.IMPORTANCE_LOW
        ).apply {
            description = getString(R.string.notification_channel_desc)
            setShowBadge(false)
            enableLights(false)
            enableVibration(false)
        }
        nm.createNotificationChannel(channel)
    }

    private fun resetSpeedBaseline() {
        synchronized(notifLock) {
            lastSpeedBytesUp = 0L
            lastSpeedBytesDown = 0L
            lastSpeedAtElapsedMs = 0L
        }
    }

    private fun computeLiveSpeed(snap: MobileSnapshot, nowElapsedMs: Long, screenOn: Boolean): LiveSpeed {
        if (!screenOn || snap.state != "RUNNING") {
            lastSpeedBytesUp = snap.bytesUp
            lastSpeedBytesDown = snap.bytesDown
            lastSpeedAtElapsedMs = nowElapsedMs
            return LiveSpeed(0L, 0L)
        }
        val prevAt = lastSpeedAtElapsedMs
        val prevUp = lastSpeedBytesUp
        val prevDown = lastSpeedBytesDown

        // First sample or counter reset after restart: initialize baseline cleanly.
        if (prevAt <= 0L || snap.bytesUp < prevUp || snap.bytesDown < prevDown) {
            lastSpeedBytesUp = snap.bytesUp
            lastSpeedBytesDown = snap.bytesDown
            lastSpeedAtElapsedMs = nowElapsedMs
            return LiveSpeed(0L, 0L)
        }

        val dtMs = nowElapsedMs - prevAt
        // Guard against rapid <500ms wakeups (prevents artificial speed spikes) or >5000ms screen-off gaps.
        if (dtMs < 500L) {
            return LiveSpeed(0L, 0L)
        }
        if (dtMs > 5_000L) {
            lastSpeedBytesUp = snap.bytesUp
            lastSpeedBytesDown = snap.bytesDown
            lastSpeedAtElapsedMs = nowElapsedMs
            return LiveSpeed(0L, 0L)
        }

        val upBps = ((snap.bytesUp - prevUp) * 1_000L) / dtMs
        val downBps = ((snap.bytesDown - prevDown) * 1_000L) / dtMs
        lastSpeedBytesUp = snap.bytesUp
        lastSpeedBytesDown = snap.bytesDown
        lastSpeedAtElapsedMs = nowElapsedMs
        return LiveSpeed(upBps.coerceAtLeast(0L), downBps.coerceAtLeast(0L))
    }

    private fun promoteToForeground(snap: MobileSnapshot) {
        val screenOn = isScreenInteractive
        val loopDetected = NetShaperRuntime.vpnBypassState.value == VpnBypassState.ROUTING_LOOP_DETECTED
        val text = formatNotificationText(snap, loopDetected, screenOn)
        val notification = buildNotification(snap, text)
        val fgsType = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
            ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE
        } else {
            0
        }
        ServiceCompat.startForeground(this, NOTIFICATION_ID, notification, fgsType)
        isInForegroundState = true
        synchronized(notifLock) {
            lastNotifState = snap.state
            lastNotifPower = snap.powerState
            lastNotifLoop = loopDetected
            lastNotifHealthyWorkers = snap.healthyWorkers
            lastNotifPoolSize = snap.poolSize
            lastNotifAutoDiscActive = snap.autoDisconnectActive
            lastNotifAutoDiscStopServer = snap.autoDisconnectStopServer
            lastNotifText = text
            lastNotifAtElapsedMs = SystemClock.elapsedRealtime()
        }
    }

    private fun updateNotificationIfNeeded(snap: MobileSnapshot, screenOn: Boolean) {
        if (!isInForegroundState) return
        if (notifActionMode == NotifActionMode.CONFIRM_STOP) return
        val nowElapsed = SystemClock.elapsedRealtime()
        val loopDetected = NetShaperRuntime.vpnBypassState.value == VpnBypassState.ROUTING_LOOP_DETECTED
        val nm = getSystemService(Context.NOTIFICATION_SERVICE) as? NotificationManager ?: return

        val textToNotify: String? = synchronized(notifLock) {
            if (notifActionMode == NotifActionMode.CONFIRM_STOP) return@synchronized null
            val speed = computeLiveSpeed(snap, nowElapsed, screenOn)
            val text = formatNotificationText(snap, loopDetected, screenOn, speed)
            val stateChanged = snap.state != lastNotifState ||
                snap.powerState != lastNotifPower ||
                loopDetected != lastNotifLoop ||
                snap.healthyWorkers != lastNotifHealthyWorkers ||
                snap.poolSize != lastNotifPoolSize ||
                snap.autoDisconnectActive != lastNotifAutoDiscActive ||
                snap.autoDisconnectStopServer != lastNotifAutoDiscStopServer
            if (!screenOn && !stateChanged) return@synchronized null
            if (!stateChanged && text == lastNotifText) return@synchronized null

            val minInterval = if (screenOn) NOTIF_MIN_INTERVAL_FG_MS else NOTIF_MIN_INTERVAL_BG_MS
            if (!stateChanged && nowElapsed - lastNotifAtElapsedMs < minInterval) return@synchronized null
            text
        }
        if (textToNotify == null) return

        runCatching {
            nm.notify(NOTIFICATION_ID, buildNotification(snap, textToNotify))
            synchronized(notifLock) {
                lastNotifState = snap.state
                lastNotifPower = snap.powerState
                lastNotifLoop = loopDetected
                lastNotifHealthyWorkers = snap.healthyWorkers
                lastNotifPoolSize = snap.poolSize
                lastNotifAutoDiscActive = snap.autoDisconnectActive
                lastNotifAutoDiscStopServer = snap.autoDisconnectStopServer
                lastNotifText = textToNotify
                lastNotifAtElapsedMs = nowElapsed
            }
        }
    }

    private fun formatAutoDisconnectSuffix(snap: MobileSnapshot): String {
        if (!snap.autoDisconnectActive || snap.autoDisconnectRemainingSec <= 0L) return ""
        val remMin = ((snap.autoDisconnectRemainingSec + 59L) / 60L).coerceAtLeast(1L)
        val hours = remMin / 60L
        val mins = remMin % 60L
        return when {
            hours > 0L && mins > 0L -> " · ⏱ ${hours}h${mins}m"
            hours > 0L -> " · ⏱ ${hours}h"
            else -> " · ⏱ ${mins}m"
        }
    }

    private fun formatNotificationText(
        snap: MobileSnapshot,
        loopDetected: Boolean,
        screenOn: Boolean = isScreenInteractive,
        speed: LiveSpeed = LiveSpeed(0L, 0L)
    ): String {
        if (loopDetected) {
            return "v2rayNG Loop: Exclude NetShaper in Per-App Proxy"
        }
        val statusLabel = when (snap.state) {
            "RUNNING" -> "CONNECTED"
            "PAUSED_OFFLINE" -> "OFFLINE"
            else -> snap.state
        }
        val rttPart = if (snap.latencyP50Ms > 0.0) "${snap.latencyP50Ms.roundToInt()}ms" else "--"
        val idleSuffix = if (snap.powerState == "IDLE_DEEP") " · Power Saver" else ""
        val timerSuffix = formatAutoDisconnectSuffix(snap)
        val trafficPart = if (screenOn && snap.state == "RUNNING" && (speed.upBps > 0L || speed.downBps > 0L)) {
            "↑${Formatters.formatSpeedShort(speed.upBps)} ↓${Formatters.formatSpeedShort(speed.downBps)}"
        } else {
            "↑${Formatters.formatBytesShort(snap.bytesUp)} ↓${Formatters.formatBytesShort(snap.bytesDown)}"
        }
        return "$statusLabel · $rttPart · ${snap.healthyWorkers}/${snap.poolSize} · $trafficPart$idleSuffix$timerSuffix"
    }

    private fun buildBroadcastPi(
        requestCode: Int,
        action: String,
        stopServer: Boolean? = null
    ): PendingIntent {
        val intent = Intent(this, NetShaperActionReceiver::class.java).apply {
            this.action = action
            if (stopServer != null) {
                putExtra(EXTRA_STOP_SERVER, stopServer)
            }
        }
        return PendingIntent.getBroadcast(
            this,
            requestCode,
            intent,
            PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT
        )
    }

    private fun buildNotification(snap: MobileSnapshot, contentText: String): Notification {
        val openIntent = Intent(this, MainActivity::class.java).apply {
            flags = Intent.FLAG_ACTIVITY_SINGLE_TOP or Intent.FLAG_ACTIVITY_CLEAR_TOP
        }
        val openPi = PendingIntent.getActivity(
            this,
            REQUEST_OPEN_APP,
            openIntent,
            PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT
        )
        val dismissedPi = buildBroadcastPi(REQUEST_NOTIF_DISMISSED, ACTION_NOTIF_DISMISSED)

        val builder = NotificationCompat.Builder(this, CHANNEL_ID)
            .setSmallIcon(R.drawable.ic_stat_netshaper)
            .setOngoing(true)
            .setOnlyAlertOnce(true)
            .setSilent(true)
            .setCategory(NotificationCompat.CATEGORY_SERVICE)
            .setPriority(NotificationCompat.PRIORITY_LOW)
            .setVisibility(NotificationCompat.VISIBILITY_PRIVATE)
            .setContentIntent(openPi)
            .setDeleteIntent(dismissedPi)

        if (notifActionMode == NotifActionMode.CONFIRM_STOP) {
            val confirmText = "Stop Server shuts down your cloud server to save quota. Keep On disconnects only."
            return builder
                .setContentTitle("Stop NetShaper?")
                .setContentText(confirmText)
                .setStyle(NotificationCompat.BigTextStyle().bigText(confirmText))
                .addAction(0, "Stop Server", buildBroadcastPi(REQUEST_STOP_SERVER, ACTION_STOP, stopServer = true))
                .addAction(0, "Keep On", buildBroadcastPi(REQUEST_KEEP_RUNNING, ACTION_STOP, stopServer = false))
                .addAction(0, "Cancel", buildBroadcastPi(REQUEST_STOP_CANCEL, ACTION_STOP_CANCEL))
                .build()
        }

        val copyPi = buildBroadcastPi(REQUEST_COPY_URI, ACTION_COPY_URI)
        val stopPromptPi = buildBroadcastPi(REQUEST_STOP_PROMPT, ACTION_STOP_PROMPT)
        return builder
            .setContentTitle("NetShaper · ${snap.localAddr}")
            .setContentText(contentText)
            .addAction(0, "Copy URI", copyPi)
            .addAction(0, "Stop", stopPromptPi)
            .build()
    }

    override fun onTimeout(startId: Int, fgsType: Int) {
        engineSessionActive = false
        cancelAutoDisconnectAlarm(applicationContext)
        releaseWifiLockSafely()
        val gen = sessionGen.incrementAndGet()
        serviceScope.launch(Dispatchers.IO) {
            serviceMutex.withLock {
                stopEngineAndSelf(gen, null)
            }
        }
    }

    override fun onDestroy() {
        if (activeInstance === this) {
            activeInstance = null
        }
        engineSessionActive = false
        isInForegroundState = false
        resetConfirmStopModeLocked()
        cancelAutoDisconnectAlarm(applicationContext)
        snapshotStopCollectorJob?.cancel()
        snapshotStopCollectorJob = null
        dozeWakeJob?.cancel()
        dozeWakeJob = null
        pollJob?.cancel()
        releaseWifiLockSafely()
        mainHandler.removeCallbacksAndMessages(null)
        unregisterScreenStateReceiver()
        val cm = getSystemService(Context.CONNECTIVITY_SERVICE) as? ConnectivityManager
        defaultNetCallback?.let { cb -> runCatching { cm?.unregisterNetworkCallback(cb) } }
        underlayNetCallback?.let { cb -> runCatching { cm?.unregisterNetworkCallback(cb) } }
        vpnNetCallback?.let { cb -> runCatching { cm?.unregisterNetworkCallback(cb) } }

        if (NetShaperRuntime.snapshot.value.isActiveOrTransitioning) {
            Thread({
                runCatching { NetShaperRuntime.engine.stop() }
            }, "netshaper-fgs-teardown").start()
        }
        serviceScope.cancel()
        super.onDestroy()
    }

    companion object {
        @Volatile
        internal var activeInstance: NetShaperForegroundService? = null

        private const val CHANNEL_ID = "netshaper_tunnel_channel"
        internal const val NOTIFICATION_ID = 7001

        internal const val MAX_WAKELOCK_MS = 120_000L
        internal const val STOP_WAKELOCK_MS = 25_000L
        internal const val ZENO_FIRE_THRESHOLD_MS = 30_000L
        internal const val ZENO_FINAL_LANDING_MS = 12 * 60_000L
        internal const val ZENO_MAX_WINDOW_MS = 60 * 60_000L
        private const val CONFIRM_STOP_REVERT_MS = 15_000L
        private const val HANDOVER_WAKELOCK_MS = 12_000L
        private const val DOZE_WAKE_WAKELOCK_MS = 8_000L
        private const val DOZE_WAKE_HOLD_MS = 3_000L
        private const val FOREGROUND_POLL_MS = 1_000L
        private const val BACKGROUND_POLL_MS = 30_000L
        private const val NOTIF_MIN_INTERVAL_FG_MS = 1_000L
        private const val NOTIF_MIN_INTERVAL_BG_MS = 30_000L

        const val ACTION_START = "com.netshaper.mobile.action.START"
        const val ACTION_STOP = "com.netshaper.mobile.action.STOP"
        const val ACTION_COPY_URI = "com.netshaper.mobile.action.COPY_URI"
        const val ACTION_STOP_PROMPT = "com.netshaper.mobile.action.STOP_PROMPT"
        const val ACTION_STOP_CANCEL = "com.netshaper.mobile.action.STOP_CANCEL"
        const val ACTION_NOTIF_DISMISSED = "com.netshaper.mobile.action.NOTIF_DISMISSED"
        const val ACTION_AUTO_DISCONNECT_FIRED = "com.netshaper.mobile.action.AUTO_DISCONNECT_FIRED"
        const val ACTION_SET_AUTO_DISCONNECT = "com.netshaper.mobile.action.SET_AUTO_DISCONNECT"
        const val ACTION_CANCEL_AUTO_DISCONNECT = "com.netshaper.mobile.action.CANCEL_AUTO_DISCONNECT"

        const val EXTRA_CONFIG_JSON = "extra_config_json"
        const val EXTRA_STOP_SERVER = "com.netshaper.mobile.EXTRA_STOP_SERVER"
        const val EXTRA_TIMER_MINUTES = "com.netshaper.mobile.EXTRA_TIMER_MINUTES"
        const val EXTRA_TIMER_GEN = "com.netshaper.mobile.EXTRA_TIMER_GEN"
        const val EXTRA_TIMER_DEADLINE_ELAPSED_MS = "com.netshaper.mobile.EXTRA_TIMER_DEADLINE_ELAPSED_MS"

        private const val REQUEST_OPEN_APP = 0
        private const val REQUEST_COPY_URI = 1
        private const val REQUEST_STOP_PROMPT = 2
        private const val REQUEST_STOP_SERVER = 3
        private const val REQUEST_KEEP_RUNNING = 4
        private const val REQUEST_STOP_CANCEL = 5
        private const val REQUEST_AUTO_DISCONNECT_ALARM = 6
        private const val REQUEST_NOTIF_DISMISSED = 7

        internal fun scheduleZenoAlarmStatic(
            context: Context,
            deadlineElapsedMs: Long,
            timerGen: Long,
            stopServer: Boolean
        ) {
            val appCtx = context.applicationContext
            val am = appCtx.getSystemService(Context.ALARM_SERVICE) as? AlarmManager ?: return
            val nowElapsed = SystemClock.elapsedRealtime()
            val remMs = deadlineElapsedMs - nowElapsed
            val triggerAt = when {
                remMs <= ZENO_FIRE_THRESHOLD_MS -> nowElapsed + 1_000L
                remMs <= ZENO_FINAL_LANDING_MS -> deadlineElapsedMs
                else -> nowElapsed + maxOf(remMs - ZENO_MAX_WINDOW_MS, (remMs * 4L) / 7L)
            }
            val intent = Intent(appCtx, NetShaperActionReceiver::class.java).apply {
                action = ACTION_AUTO_DISCONNECT_FIRED
                putExtra(EXTRA_TIMER_GEN, timerGen)
                putExtra(EXTRA_STOP_SERVER, stopServer)
                putExtra(EXTRA_TIMER_DEADLINE_ELAPSED_MS, deadlineElapsedMs)
            }
            val alarmPi = PendingIntent.getBroadcast(
                appCtx,
                REQUEST_AUTO_DISCONNECT_ALARM,
                intent,
                PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT
            )
            runCatching {
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.M) {
                    am.setAndAllowWhileIdle(AlarmManager.ELAPSED_REALTIME_WAKEUP, triggerAt, alarmPi)
                } else {
                    am.set(AlarmManager.ELAPSED_REALTIME_WAKEUP, triggerAt, alarmPi)
                }
            }
        }

        internal fun cancelAutoDisconnectAlarm(context: Context) {
            val appCtx = context.applicationContext
            val am = appCtx.getSystemService(Context.ALARM_SERVICE) as? AlarmManager ?: return
            val intent = Intent(appCtx, NetShaperActionReceiver::class.java).apply {
                action = ACTION_AUTO_DISCONNECT_FIRED
            }
            val pi = PendingIntent.getBroadcast(
                appCtx,
                REQUEST_AUTO_DISCONNECT_ALARM,
                intent,
                PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_NO_CREATE
            )
            if (pi != null) {
                runCatching { am.cancel(pi) }
                runCatching { pi.cancel() }
            }
        }

        fun requestSetAutoDisconnect(context: Context, minutes: Int, stopServer: Boolean) {
            val svc = activeInstance
            if (svc != null && svc.isSessionActive()) {
                svc.handleSetAutoDisconnect(minutes, stopServer)
                return
            }
            val intent = Intent(context, NetShaperForegroundService::class.java).apply {
                action = ACTION_SET_AUTO_DISCONNECT
                putExtra(EXTRA_TIMER_MINUTES, minutes.coerceIn(1, 720))
                putExtra(EXTRA_STOP_SERVER, stopServer)
            }
            runCatching { context.startService(intent) }
        }

        fun requestCancelAutoDisconnect(context: Context) {
            val svc = activeInstance
            if (svc != null) {
                svc.handleCancelAutoDisconnect()
                return
            }
            cancelAutoDisconnectAlarm(context)
            runCatching {
                NetShaperRuntime.prefsStore(context).clearActiveTimer()
                NetShaperRuntime.engine.cancelAutoDisconnect()
            }
        }

        fun startTunnel(context: Context, config: MobileStartConfig) {
            val intent = Intent(context, NetShaperForegroundService::class.java).apply {
                action = ACTION_START
                putExtra(EXTRA_CONFIG_JSON, config.toJson())
            }
            ContextCompat.startForegroundService(context, intent)
        }

        fun stopTunnel(context: Context, stopServer: Boolean? = null) {
            val intent = Intent(context, NetShaperForegroundService::class.java).apply {
                action = ACTION_STOP
                if (stopServer != null) {
                    putExtra(EXTRA_STOP_SERVER, stopServer)
                }
            }
            val started = runCatching {
                context.startService(intent)
                true
            }.getOrDefault(false)
            if (!started) {
                runCatching { ContextCompat.startForegroundService(context, intent) }
            }
        }
    }
}
