package dev.revssh.android.ui

import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import android.content.Intent
import android.os.Bundle
import android.view.WindowManager
import android.widget.Button
import android.widget.TextView
import android.widget.Toast
import androidx.appcompat.app.AppCompatActivity
import androidx.core.content.ContextCompat
import androidx.lifecycle.lifecycleScope
import dev.revssh.android.R
import dev.revssh.android.config.BootstrapParser
import dev.revssh.android.config.LoadResult
import dev.revssh.android.core.AppGraph
import dev.revssh.android.core.RuntimeState
import dev.revssh.android.core.ServiceState
import dev.revssh.android.tunnel.TunnelState
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

class MainActivity : AppCompatActivity() {
    private lateinit var textStatusLamp: TextView
    private lateinit var textServiceStatus: TextView
    private lateinit var textTunnelState: TextView
    private lateinit var textFingerprint: TextView
    private lateinit var textApproveCommand: TextView
    private lateinit var buttonCopyFingerprint: Button
    private lateinit var buttonImport: Button
    private lateinit var buttonSettings: Button
    private var currentFingerprint: String = ""
    private var currentAdbPort: Int = BootstrapParser.DEFAULT_ADB_PORT

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        window.setFlags(WindowManager.LayoutParams.FLAG_SECURE, WindowManager.LayoutParams.FLAG_SECURE)
        setContentView(R.layout.activity_main)
        textStatusLamp = findViewById(R.id.textStatusLamp)
        textServiceStatus = findViewById(R.id.textServiceStatus)
        textTunnelState = findViewById(R.id.textTunnelState)
        textFingerprint = findViewById(R.id.textFingerprint)
        textApproveCommand = findViewById(R.id.textApproveCommand)
        buttonCopyFingerprint = findViewById(R.id.buttonCopyFingerprint)
        buttonImport = findViewById(R.id.buttonImport)
        buttonSettings = findViewById(R.id.buttonSettings)

        buttonCopyFingerprint.setOnClickListener { copyFingerprint() }
        buttonImport.setOnClickListener { startActivity(Intent(this, ImportActivity::class.java)) }
        buttonSettings.setOnClickListener { startActivity(Intent(this, SettingsActivity::class.java)) }
    }

    override fun onResume() {
        super.onResume()
        refresh()
    }

    private fun refresh() {
        val serviceState = RuntimeState.serviceState.value
        val tunnelState = RuntimeState.tunnelState.value
        val lampColor = when {
            serviceState is ServiceState.Running && tunnelState is TunnelState.Connected -> R.color.revssh_ok
            serviceState is ServiceState.StartFailed ||
                tunnelState is TunnelState.Error ||
                tunnelState is TunnelState.HostKeyMismatch ||
                tunnelState is TunnelState.Blacklisted -> R.color.revssh_error
            else -> R.color.revssh_warn
        }
        textStatusLamp.setTextColor(ContextCompat.getColor(this, lampColor))
        textServiceStatus.text = getString(
            R.string.label_service,
            UiText.serviceLabel(this, serviceState),
        )
        textTunnelState.text = getString(
            R.string.label_tunnel,
            UiText.tunnelLabel(this, tunnelState),
        )
        lifecycleScope.launch {
            val result = withContext(Dispatchers.IO) {
                AppGraph.configRepository(applicationContext).load()
            }
            when (result) {
                is LoadResult.Loaded -> {
                    currentFingerprint = result.config.identity.fingerprint
                    currentAdbPort = result.config.bootstrap.adbPort
                    textFingerprint.text = currentFingerprint
                    textApproveCommand.text = getString(
                        R.string.approve_command_format,
                        currentFingerprint,
                        currentAdbPort,
                    )
                }
                is LoadResult.IdentityOnly -> {
                    currentFingerprint = result.identity.fingerprint
                    currentAdbPort = BootstrapParser.DEFAULT_ADB_PORT
                    textFingerprint.text = currentFingerprint
                    textApproveCommand.text = getString(R.string.identity_only_hint)
                }
                else -> {
                    currentFingerprint = ""
                    textFingerprint.text = getString(R.string.no_config)
                    textApproveCommand.text = ""
                }
            }
        }
    }

    private fun copyFingerprint() {
        if (currentFingerprint.isEmpty()) {
            Toast.makeText(this, R.string.no_config, Toast.LENGTH_SHORT).show()
            return
        }
        val manager = getSystemService(Context.CLIPBOARD_SERVICE) as? ClipboardManager ?: return
        manager.setPrimaryClip(ClipData.newPlainText("fingerprint", currentFingerprint))
        Toast.makeText(this, R.string.copied, Toast.LENGTH_SHORT).show()
    }
}
