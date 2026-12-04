package com.netshaper.mobile

import android.graphics.Color
import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.SystemBarStyle
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.remember
import androidx.lifecycle.ViewModelProvider
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import com.netshaper.mobile.security.AppThemeMode
import com.netshaper.mobile.service.NetShaperRuntime
import com.netshaper.mobile.ui.screens.MainScreen
import com.netshaper.mobile.ui.theme.NetShaperTheme
import com.netshaper.mobile.viewmodel.NetShaperViewModel
import kotlinx.coroutines.flow.distinctUntilChanged
import kotlinx.coroutines.flow.map

class MainActivity : ComponentActivity() {

    private val viewModel: NetShaperViewModel by lazy {
        ViewModelProvider(this)[NetShaperViewModel::class.java]
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        enableEdgeToEdge(
            statusBarStyle = SystemBarStyle.dark(Color.TRANSPARENT),
            navigationBarStyle = SystemBarStyle.dark(Color.TRANSPARENT)
        )
        super.onCreate(savedInstanceState)

        setContent {
            val themeMode by remember(viewModel) {
                viewModel.accountState.map { it.themeMode }.distinctUntilChanged()
            }.collectAsStateWithLifecycle(initialValue = AppThemeMode.SYSTEM)

            val systemDark = isSystemInDarkTheme()
            val isDark = when (themeMode) {
                AppThemeMode.DARK -> true
                AppThemeMode.LIGHT -> false
                AppThemeMode.SYSTEM -> systemDark
            }

            DisposableEffect(isDark) {
                enableEdgeToEdge(
                    statusBarStyle = if (isDark) {
                        SystemBarStyle.dark(Color.TRANSPARENT)
                    } else {
                        SystemBarStyle.light(Color.TRANSPARENT, 0x66000000)
                    },
                    navigationBarStyle = if (isDark) {
                        SystemBarStyle.dark(Color.TRANSPARENT)
                    } else {
                        SystemBarStyle.light(Color.TRANSPARENT, 0x66000000)
                    }
                )
                onDispose {}
            }

            NetShaperTheme(darkTheme = isDark) {
                MainScreen(viewModel = viewModel)
            }
        }
    }

    override fun onResume() {
        super.onResume()
        // Refresh live permissions, OEM battery exemption, and UID-scoped v2rayNG bypass state
        // every time user returns from Android / OEM system Settings.
        NetShaperRuntime.probeCurrentVpnBypassState(this)
        viewModel.refreshReadinessStatus()
    }
}
