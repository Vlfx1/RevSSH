package dev.revssh.android.ui

import android.os.Bundle
import android.view.WindowManager
import android.widget.Button
import android.widget.TextView
import android.widget.Toast
import androidx.appcompat.app.AlertDialog
import androidx.appcompat.app.AppCompatActivity
import androidx.lifecycle.lifecycleScope
import com.google.android.material.materialswitch.MaterialSwitch
import dev.revssh.android.R
import dev.revssh.android.adb.AdbControlResult
import dev.revssh.android.adb.AdbControlState
import dev.revssh.android.config.BootstrapParser
import dev.revssh.android.config.ImportResult
import dev.revssh.android.config.LoadResult
import dev.revssh.android.core.AppGraph
import dev.revssh.android.core.KeepAlivePrefs
import dev.revssh.android.core.RuntimeState
import dev.revssh.android.service.KeepAliveInspector
import dev.revssh.android.service.ServiceController
import dev.revssh.android.service.UserStopSignals
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

class SettingsActivity : AppCompatActivity() {
    private lateinit var switchKeepAlive: MaterialSwitch
    private lateinit var switchAutoStart: MaterialSwitch
    private lateinit var switchExcludeRecents: MaterialSwitch
    private lateinit var switchAdbTcp: MaterialSwitch
    private lateinit var textBatteryValue: TextView
    private lateinit var textAccessibilityValue: TextView
    private lateinit var textAdbStatus: TextView
    private lateinit var textIdentityFingerprint: TextView
    private lateinit var buttonBatterySettings: Button
    private lateinit var buttonAccessibilitySettings: Button
    private lateinit var buttonAdbDisable: Button
    private lateinit var buttonResetIdentity: Button
    private var suppressListeners = false
    private var currentAdbPort = BootstrapParser.DEFAULT_ADB_PORT

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        window.setFlags(WindowManager.LayoutParams.FLAG_SECURE, WindowManager.LayoutParams.FLAG_SECURE)
        setContentView(R.layout.activity_settings)
        switchKeepAlive = findViewById(R.id.switchKeepAlive)
        switchAutoStart = findViewById(R.id.switchAutoStart)
        switchExcludeRecents = findViewById(R.id.switchExcludeRecents)
        switchAdbTcp = findViewById(R.id.switchAdbTcp)
        textBatteryValue = findViewById(R.id.textBatteryValue)
        textAccessibilityValue = findViewById(R.id.textAccessibilityValue)
        textAdbStatus = findViewById(R.id.textAdbStatus)
        textIdentityFingerprint = findViewById(R.id.textIdentityFingerprint)
        buttonBatterySettings = findViewById(R.id.buttonBatterySettings)
        buttonAccessibilitySettings = findViewById(R.id.buttonAccessibilitySettings)
        buttonAdbDisable = findViewById(R.id.buttonAdbDisable)
        buttonResetIdentity = findViewById(R.id.buttonResetIdentity)

        val prefs = KeepAlivePrefs(this)
        switchKeepAlive.isChecked = prefs.keepAliveEnabled
        switchAutoStart.isChecked = prefs.autoStartOnBoot
        switchExcludeRecents.isChecked = prefs.excludeFromRecents

        switchKeepAlive.setOnCheckedChangeListener { _, checked ->
            if (!suppressListeners) {
                prefs.keepAliveEnabled = checked
                if (checked) {
                    val result = ServiceController.startService(applicationContext)
                    if (result.isFailure) {
                        val detail = result.exceptionOrNull()?.javaClass?.simpleName ?: "error"
                        Toast.makeText(
                            this,
                            getString(R.string.status_start_failed, detail),
                            Toast.LENGTH_SHORT,
                        ).show()
                    }
                } else {
                    ServiceController.stopService(applicationContext)
                }
            }
        }
        switchAutoStart.setOnCheckedChangeListener { _, checked ->
            if (!suppressListeners) prefs.autoStartOnBoot = checked
        }
        switchExcludeRecents.setOnCheckedChangeListener { _, checked ->
            if (!suppressListeners) {
                prefs.excludeFromRecents = checked
                ServiceController.applyExcludeFromRecents(applicationContext, checked)
            }
        }
        switchAdbTcp.setOnCheckedChangeListener { _, checked ->
            if (!suppressListeners) {
                if (checked) enableAdb() else disableAdb()
            }
        }
        buttonBatterySettings.setOnClickListener {
            ServiceController.openBatteryWhitelistSettings(this)
        }
        buttonAccessibilitySettings.setOnClickListener {
            ServiceController.openAccessibilitySettings(this)
        }
        buttonAdbDisable.setOnClickListener { disableAdb() }
        buttonResetIdentity.setOnClickListener { confirmResetFirst() }
    }

    override fun onResume() {
        super.onResume()
        refresh()
    }

    private fun refresh() {
        val prefs = KeepAlivePrefs(this)
        suppressListeners = true
        switchKeepAlive.isChecked = prefs.keepAliveEnabled
        switchAutoStart.isChecked = prefs.autoStartOnBoot
        switchExcludeRecents.isChecked = prefs.excludeFromRecents
        suppressListeners = false

        val batteryAllowed = KeepAliveInspector.isIgnoringBatteryOptimizations(this)
        val batteryText = getString(
            if (batteryAllowed) R.string.settings_battery_allowed else R.string.settings_battery_not_allowed,
        )
        textBatteryValue.text = getString(R.string.settings_battery_status, batteryText)

        val accessibilityEnabled = KeepAliveInspector.isAccessibilityEnabled(this)
        val accessibilityText = getString(
            if (accessibilityEnabled) R.string.settings_accessibility_enabled
            else R.string.settings_accessibility_disabled,
        )
        textAccessibilityValue.text =
            getString(R.string.settings_accessibility_status, accessibilityText)

        lifecycleScope.launch {
            val loaded = withContext(Dispatchers.IO) {
                AppGraph.configRepository(applicationContext).load()
            }
            when (loaded) {
                is LoadResult.Loaded -> {
                    currentAdbPort = loaded.config.bootstrap.adbPort
                    textIdentityFingerprint.text = loaded.config.identity.fingerprint
                }
                is LoadResult.IdentityOnly -> {
                    currentAdbPort = BootstrapParser.DEFAULT_ADB_PORT
                    textIdentityFingerprint.text = loaded.identity.fingerprint
                }
                else -> {
                    textIdentityFingerprint.text = getString(R.string.no_config)
                }
            }
            val probe = withContext(Dispatchers.IO) {
                AppGraph.localAdbController(applicationContext).probeState()
            }
            RuntimeState.adbState.value = probe
            updateAdbUi()
        }
    }

    private fun enableAdb() {
        UserStopSignals.markUserStop()
        lifecycleScope.launch {
            val result = withContext(Dispatchers.IO) {
                AppGraph.localAdbController(applicationContext).enableTcp(currentAdbPort)
            }
            if (result is AdbControlResult.Failure) {
                RuntimeState.adbState.value = AdbControlState.Error(result.detail)
                Toast.makeText(
                    this@SettingsActivity,
                    getString(R.string.settings_adb_error, result.detail),
                    Toast.LENGTH_LONG,
                ).show()
                updateAdbUi()
            } else {
                val probe = withContext(Dispatchers.IO) {
                    AppGraph.localAdbController(applicationContext).probeState()
                }
                RuntimeState.adbState.value = probe
                updateAdbUi()
            }
        }
    }

    private fun disableAdb() {
        UserStopSignals.markUserStop()
        lifecycleScope.launch {
            val result = withContext(Dispatchers.IO) {
                AppGraph.localAdbController(applicationContext).disableTcp()
            }
            if (result is AdbControlResult.Failure) {
                RuntimeState.adbState.value = AdbControlState.Error(result.detail)
                Toast.makeText(
                    this@SettingsActivity,
                    getString(R.string.settings_adb_error, result.detail),
                    Toast.LENGTH_LONG,
                ).show()
            } else {
                RuntimeState.adbState.value = AdbControlState.Disabled
            }
            updateAdbUi()
        }
    }

    private fun updateAdbUi() {
        val state = RuntimeState.adbState.value
        textAdbStatus.text = getString(R.string.settings_adb_status, UiText.adbLabel(this, state))
        val listening = (state as? AdbControlState.Ready)?.listening == true
        suppressListeners = true
        switchAdbTcp.isChecked = listening
        suppressListeners = false
    }

    private fun confirmResetFirst() {
        AlertDialog.Builder(this)
            .setTitle(R.string.settings_reset_confirm_title)
            .setMessage(R.string.settings_reset_confirm_first)
            .setNegativeButton(android.R.string.cancel, null)
            .setPositiveButton(android.R.string.ok) { _, _ -> confirmResetSecond() }
            .show()
    }

    private fun confirmResetSecond() {
        AlertDialog.Builder(this)
            .setTitle(R.string.settings_reset_confirm_title)
            .setMessage(R.string.settings_reset_confirm_second)
            .setNegativeButton(android.R.string.cancel, null)
            .setPositiveButton(android.R.string.ok) { _, _ -> performResetIdentity() }
            .show()
    }

    private fun performResetIdentity() {
        lifecycleScope.launch {
            try {
                val result = withContext(Dispatchers.IO) {
                    AppGraph.configRepository(applicationContext).resetDeviceIdentity()
                }
                when (result) {
                    is ImportResult.Success -> {
                        Toast.makeText(
                            this@SettingsActivity,
                            R.string.settings_reset_done,
                            Toast.LENGTH_LONG,
                        ).show()
                        refresh()
                    }
                    is ImportResult.IdentityReset -> {
                        Toast.makeText(
                            this@SettingsActivity,
                            R.string.settings_reset_cleared,
                            Toast.LENGTH_LONG,
                        ).show()
                        refresh()
                    }
                    is ImportResult.Failure -> {
                        Toast.makeText(
                            this@SettingsActivity,
                            getString(R.string.settings_reset_failed, result.detail),
                            Toast.LENGTH_LONG,
                        ).show()
                    }
                }
            } catch (e: Exception) {
                Toast.makeText(
                    this@SettingsActivity,
                    getString(
                        R.string.settings_reset_failed,
                        e.message ?: e.javaClass.simpleName,
                    ),
                    Toast.LENGTH_LONG,
                ).show()
            }
        }
    }
}
