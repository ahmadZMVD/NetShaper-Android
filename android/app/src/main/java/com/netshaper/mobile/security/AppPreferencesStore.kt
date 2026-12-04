package com.netshaper.mobile.security

import android.content.Context
import java.util.Locale

enum class AppThemeMode(val key: String) {
    SYSTEM("system"),
    DARK("dark"),
    LIGHT("light");

    companion object {
        fun fromKey(raw: String?): AppThemeMode {
            return entries.firstOrNull { it.key.equals(raw?.trim(), ignoreCase = true) } ?: SYSTEM
        }
    }
}

enum class StopPolicy(val key: String) {
    ASK("ask"),
    ALWAYS_STOP("always_stop"),
    KEEP_RUNNING("keep_running");

    companion object {
        fun fromKey(raw: String?): StopPolicy = when (raw?.trim()?.lowercase(Locale.US)) {
            ALWAYS_STOP.key -> ALWAYS_STOP
            KEEP_RUNNING.key -> KEEP_RUNNING
            else -> ASK
        }
    }
}

/**
 * Non-secret user preferences stored in MODE_PRIVATE SharedPreferences.
 * GitHub tokens are NEVER placed here — they live strictly in [SecureTokenStore].
 */
class AppPreferencesStore(context: Context) {

    private val prefs = context.applicationContext.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)

    var codespaceName: String
        get() = prefs.getString(KEY_CODESPACE_NAME, DEFAULT_CODESPACE) ?: DEFAULT_CODESPACE
        set(value) { prefs.edit().putString(KEY_CODESPACE_NAME, value.trim()).apply() }

    var oauthClientId: String
        get() {
            val saved = prefs.getString(KEY_OAUTH_CLIENT_ID, "")?.trim().orEmpty()
            return saved.ifBlank { DEFAULT_OAUTH_CLIENT_ID }
        }
        set(value) { prefs.edit().putString(KEY_OAUTH_CLIENT_ID, value.trim()).apply() }

    var stopPolicy: StopPolicy
        get() {
            val raw = prefs.getString(KEY_STOP_POLICY, null)
            if (raw != null) {
                return StopPolicy.fromKey(raw)
            }
            if (prefs.contains(KEY_STOP_ON_EXIT) && !prefs.getBoolean(KEY_STOP_ON_EXIT, true)) {
                return StopPolicy.KEEP_RUNNING
            }
            return StopPolicy.ASK
        }
        set(value) {
            prefs.edit()
                .putString(KEY_STOP_POLICY, value.key)
                .putBoolean(KEY_STOP_ON_EXIT, value == StopPolicy.ALWAYS_STOP)
                .apply()
        }

    var stopOnExit: Boolean
        get() = stopPolicy == StopPolicy.ALWAYS_STOP
        set(value) {
            stopPolicy = if (value) StopPolicy.ALWAYS_STOP else StopPolicy.KEEP_RUNNING
        }

    var enableIdleParking: Boolean
        get() = prefs.getBoolean(KEY_ENABLE_IDLE_PARKING, true)
        set(value) { prefs.edit().putBoolean(KEY_ENABLE_IDLE_PARKING, value).apply() }

    var routingProfile: String
        get() = normalizeRoutingProfile(prefs.getString(KEY_ROUTING_PROFILE, DEFAULT_ROUTING_PROFILE))
        set(value) { prefs.edit().putString(KEY_ROUTING_PROFILE, normalizeRoutingProfile(value)).apply() }

    var vpnBannerDismissed: Boolean
        get() = prefs.getBoolean(KEY_VPN_BANNER_DISMISSED, false)
        set(value) { prefs.edit().putBoolean(KEY_VPN_BANNER_DISMISSED, value).apply() }

    var themeMode: AppThemeMode
        get() = AppThemeMode.fromKey(prefs.getString(KEY_THEME_MODE, AppThemeMode.SYSTEM.key))
        set(value) {
            prefs.edit().putString(KEY_THEME_MODE, value.key).apply()
        }

    var lastAutoDisconnectMinutes: Int
        get() = prefs.getInt(KEY_LAST_AUTO_DISCONNECT_MINUTES, DEFAULT_AUTO_DISCONNECT_MINUTES).coerceIn(1, 720)
        set(value) { prefs.edit().putInt(KEY_LAST_AUTO_DISCONNECT_MINUTES, value.coerceIn(1, 720)).apply() }

    var lastAutoDisconnectStopServer: Boolean
        get() = prefs.getBoolean(KEY_LAST_AUTO_DISCONNECT_STOP_SERVER, DEFAULT_AUTO_DISCONNECT_STOP_SERVER)
        set(value) { prefs.edit().putBoolean(KEY_LAST_AUTO_DISCONNECT_STOP_SERVER, value).apply() }

    val activeTimerActive: Boolean
        get() = prefs.getBoolean(KEY_ACTIVE_TIMER_ACTIVE, false)

    val activeTimerEndsAtElapsedMs: Long
        get() = prefs.getLong(KEY_ACTIVE_TIMER_ENDS_AT_ELAPSED_MS, 0L)

    val activeTimerBootCount: Int
        get() = prefs.getInt(KEY_ACTIVE_TIMER_BOOT_COUNT, -1)

    val activeTimerStopServer: Boolean
        get() = prefs.getBoolean(KEY_ACTIVE_TIMER_STOP_SERVER, true)

    val activeTimerGen: Long
        get() = prefs.getLong(KEY_ACTIVE_TIMER_GEN, 0L)

    fun saveActiveTimer(endsAtElapsedMs: Long, bootCount: Int, stopServer: Boolean, gen: Long) {
        prefs.edit()
            .putBoolean(KEY_ACTIVE_TIMER_ACTIVE, true)
            .putLong(KEY_ACTIVE_TIMER_ENDS_AT_ELAPSED_MS, endsAtElapsedMs)
            .putInt(KEY_ACTIVE_TIMER_BOOT_COUNT, bootCount)
            .putBoolean(KEY_ACTIVE_TIMER_STOP_SERVER, stopServer)
            .putLong(KEY_ACTIVE_TIMER_GEN, gen)
            .apply()
    }

    fun clearActiveTimer() {
        prefs.edit()
            .putBoolean(KEY_ACTIVE_TIMER_ACTIVE, false)
            .remove(KEY_ACTIVE_TIMER_ENDS_AT_ELAPSED_MS)
            .remove(KEY_ACTIVE_TIMER_BOOT_COUNT)
            .remove(KEY_ACTIVE_TIMER_STOP_SERVER)
            .remove(KEY_ACTIVE_TIMER_GEN)
            .apply()
    }

    companion object {
        private const val PREFS_NAME = "netshaper_app_prefs"
        private const val KEY_CODESPACE_NAME = "codespace_name"
        private const val KEY_OAUTH_CLIENT_ID = "oauth_client_id"
        private const val KEY_STOP_POLICY = "stop_policy"
        private const val KEY_STOP_ON_EXIT = "stop_on_exit"
        private const val KEY_ENABLE_IDLE_PARKING = "enable_idle_parking"
        private const val KEY_ROUTING_PROFILE = "routing_profile"
        private const val KEY_VPN_BANNER_DISMISSED = "vpn_banner_dismissed"
        private const val KEY_THEME_MODE = "theme_mode"
        private const val KEY_LAST_AUTO_DISCONNECT_MINUTES = "last_auto_disconnect_minutes"
        private const val KEY_LAST_AUTO_DISCONNECT_STOP_SERVER = "last_auto_disconnect_stop_server"
        private const val KEY_ACTIVE_TIMER_ACTIVE = "active_timer_active"
        private const val KEY_ACTIVE_TIMER_ENDS_AT_ELAPSED_MS = "active_timer_ends_at_elapsed_ms"
        private const val KEY_ACTIVE_TIMER_BOOT_COUNT = "active_timer_boot_count"
        private const val KEY_ACTIVE_TIMER_STOP_SERVER = "active_timer_stop_server"
        private const val KEY_ACTIVE_TIMER_GEN = "active_timer_gen"
        const val DEFAULT_CODESPACE = "netshaper-edge-prod"
        const val DEFAULT_OAUTH_CLIENT_ID = "178c6fc778ccc68e1d6a"
        const val DEFAULT_ROUTING_PROFILE = "balanced"
        const val DEFAULT_AUTO_DISCONNECT_MINUTES = 60
        const val DEFAULT_AUTO_DISCONNECT_STOP_SERVER = true

        fun normalizeRoutingProfile(raw: String?): String =
            if (raw?.trim()?.lowercase(Locale.US) == "sticky") "sticky" else DEFAULT_ROUTING_PROFILE
    }
}
