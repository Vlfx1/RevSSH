package dev.revssh.android.ui

import android.os.Bundle
import android.view.WindowManager
import android.widget.Button
import android.widget.EditText
import android.widget.TextView
import android.widget.Toast
import androidx.activity.result.contract.ActivityResultContracts
import androidx.appcompat.app.AlertDialog
import androidx.appcompat.app.AppCompatActivity
import androidx.lifecycle.lifecycleScope
import dev.revssh.android.R
import dev.revssh.android.config.BootstrapParser
import dev.revssh.android.config.ImportResult
import dev.revssh.android.config.ParseResult
import dev.revssh.android.core.AppGraph
import dev.revssh.android.core.KeepAlivePrefs
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import java.io.ByteArrayOutputStream

class ImportActivity : AppCompatActivity() {
    private lateinit var editJson: EditText
    private lateinit var buttonSelectFile: Button
    private lateinit var buttonPasteClipboard: Button
    private lateinit var buttonSubmit: Button
    private var pastedFromClipboard = false

    private val openDocument = registerForActivityResult(ActivityResultContracts.OpenDocument()) { uri ->
        if (uri != null) loadUri(uri)
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        window.setFlags(WindowManager.LayoutParams.FLAG_SECURE, WindowManager.LayoutParams.FLAG_SECURE)
        setContentView(R.layout.activity_import)
        editJson = findViewById(R.id.editBootstrapJson)
        buttonSelectFile = findViewById(R.id.buttonSelectFile)
        buttonPasteClipboard = findViewById(R.id.buttonPasteClipboard)
        buttonSubmit = findViewById(R.id.buttonImportSubmit)
        buttonSelectFile.setOnClickListener { openDocument.launch(arrayOf("*/*")) }
        buttonPasteClipboard.setOnClickListener { pasteFromClipboard() }
        buttonSubmit.setOnClickListener { submit() }
    }

    override fun onDestroy() {
        editJson.text?.clear()
        super.onDestroy()
    }

    private fun loadUri(uri: android.net.Uri) {
        try {
            val bytes = contentResolver.openInputStream(uri)?.use { input ->
                val buffer = ByteArrayOutputStream()
                val chunk = ByteArray(8192)
                var total = 0
                while (true) {
                    val read = input.read(chunk)
                    if (read < 0) break
                    total += read
                    if (total > BootstrapParser.MAX_BYTES) {
                        showError(getString(R.string.import_too_large))
                        return
                    }
                    buffer.write(chunk, 0, read)
                }
                buffer.toByteArray()
            }
            if (bytes == null) {
                showError(getString(R.string.import_read_failed))
                return
            }
            editJson.setText(String(bytes, Charsets.UTF_8))
            pastedFromClipboard = false
        } catch (_: Exception) {
            showError(getString(R.string.import_read_failed))
        }
    }

    private fun pasteFromClipboard() {
        val manager = getSystemService(android.content.ClipboardManager::class.java)
        val clip = manager?.primaryClip
        if (clip == null || clip.itemCount == 0) {
            showError(getString(R.string.import_empty))
            return
        }
        val text = clip.getItemAt(0).coerceToText(this)?.toString().orEmpty()
        if (text.isBlank()) {
            showError(getString(R.string.import_empty))
            return
        }
        editJson.setText(text)
        pastedFromClipboard = true
    }

    private fun submit() {
        val raw = editJson.text?.toString().orEmpty()
        if (raw.isBlank()) {
            showError(getString(R.string.import_empty))
            return
        }
        when (val parsed = BootstrapParser.parse(raw)) {
            is ParseResult.Rejected -> showError(parsed.message)
            is ParseResult.Ok -> {
                lifecycleScope.launch {
                    try {
                        val result = withContext(Dispatchers.IO) {
                            AppGraph.configRepository(applicationContext).importBootstrap(parsed.config)
                        }
                        when (result) {
                            is ImportResult.Success -> onImportSuccess(result)
                            is ImportResult.IdentityReset -> showError(getString(R.string.identity_only_hint))
                            is ImportResult.Failure -> showError(result.detail)
                        }
                    } catch (e: Exception) {
                        showError(e.message ?: e.javaClass.simpleName)
                    }
                }
            }
        }
    }

    private fun onImportSuccess(result: ImportResult.Success) {
        KeepAlivePrefs(applicationContext).hasConfig = true
        editJson.text?.clear()
        clearClipboard()
        val identityText = if (result.identityPreserved) {
            getString(R.string.import_identity_preserved)
        } else {
            getString(R.string.import_identity_new)
        }
        val message = getString(
            R.string.import_success_message,
            result.config.identity.fingerprint,
            identityText,
        )
        AlertDialog.Builder(this)
            .setTitle(R.string.import_success_title)
            .setMessage(message)
            .setPositiveButton(android.R.string.ok, null)
            .show()
        if (pastedFromClipboard) {
            Toast.makeText(this, R.string.import_clipboard_cleared, Toast.LENGTH_SHORT).show()
        }
        pastedFromClipboard = false
    }

    private fun clearClipboard() {
        val manager = getSystemService(android.content.ClipboardManager::class.java) ?: return
        if (android.os.Build.VERSION.SDK_INT >= android.os.Build.VERSION_CODES.P) {
            manager.clearPrimaryClip()
        } else {
            manager.setPrimaryClip(android.content.ClipData.newPlainText("", ""))
        }
    }

    private fun showError(message: String) {
        AlertDialog.Builder(this)
            .setTitle(R.string.import_failed_title)
            .setMessage(message)
            .setPositiveButton(android.R.string.ok, null)
            .show()
    }
}
