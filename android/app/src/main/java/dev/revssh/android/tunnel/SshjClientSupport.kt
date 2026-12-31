package dev.revssh.android.tunnel

import com.hierynomus.sshj.userauth.keyprovider.OpenSSHKeyV1KeyFile
import dev.revssh.android.crypto.OpenSshEd25519
import net.schmizz.keepalive.KeepAliveProvider
import net.schmizz.keepalive.KeepAliveRunner
import net.schmizz.sshj.DefaultConfig
import net.schmizz.sshj.SSHClient
import net.schmizz.sshj.common.SecurityUtils
import net.schmizz.sshj.transport.verification.HostKeyVerifier
import net.schmizz.sshj.userauth.keyprovider.KeyProvider
import org.bouncycastle.jce.provider.BouncyCastleProvider
import java.io.StringReader
import java.security.Security

/** Explicit BouncyCastleProvider instance injection overriding Android's stripped "BC" in-process. */
object BouncyCastleSupport {
    @Volatile
    private var installed: BouncyCastleProvider? = null

    @Synchronized
    fun ensureInstalled(): BouncyCastleProvider {
        val current = installed
        if (current != null && Security.getProvider(current.name) === current &&
            SecurityUtils.getSecurityProvider() == current.name
        ) {
            return current
        }
        val bc = BouncyCastleProvider()
        if (Security.getProvider(bc.name) !== bc) {
            if (Security.getProvider(bc.name) != null) Security.removeProvider(bc.name)
            Security.insertProviderAt(bc, 1)
        }
        // Setting securityProvider name short-circuits SSHJ SecurityUtils auto-register.
        SecurityUtils.setSecurityProvider(bc.name)
        installed = bc
        return bc
    }
}

object OpenSshKeyLoader {
    /**
     * Validates OpenSSH Ed25519 private key strictly (pure-JVM validator) and also
     * loads it via SSHJ OpenSSHKeyV1KeyFile so authPublickey uses SSHJ's key provider.
     */
    fun loadOpenSshKeyProvider(openSshPrivateKey: String): KeyProvider {
        BouncyCastleSupport.ensureInstalled()
        OpenSshEd25519.validatePrivateKey(openSshPrivateKey)
        val provider = OpenSSHKeyV1KeyFile()
        provider.init(StringReader(openSshPrivateKey))
        // Eagerly force key material load so malformed keys fail before network connect.
        provider.private
        provider.public
        return provider
    }
}

object SshjClientFactory {
    const val KEEP_ALIVE_INTERVAL_SEC = 5
    const val KEEP_ALIVE_MAX_ALIVE_COUNT = 2
    const val CONNECT_TIMEOUT_MS = 12_000

    data class PreparedClient(
        val client: SSHClient,
        val verifier: PinnedEd25519HostKeyVerifier,
        val keyProvider: KeyProvider,
    )

    /**
     * Creates an SSHClient with KeepAliveProvider.KEEP_ALIVE and interval/maxAliveCount
     * configured BEFORE connect() (SSHClient.onConnect only starts keepAlive thread if
     * isEnabled() when connect runs).
     */
    fun prepareClient(
        expectedHostWire51: ByteArray,
        privateKeyOpenSsh: String,
        connectTimeoutMs: Int = CONNECT_TIMEOUT_MS,
    ): PreparedClient {
        BouncyCastleSupport.ensureInstalled()
        val verifier = PinnedEd25519HostKeyVerifier(expectedHostWire51)
        val client = createClientWithKeepAlive(verifier, connectTimeoutMs)
        val keyProvider = OpenSshKeyLoader.loadOpenSshKeyProvider(privateKeyOpenSsh)
        return PreparedClient(client, verifier, keyProvider)
    }

    fun createClientWithKeepAlive(
        verifier: HostKeyVerifier,
        connectTimeoutMs: Int = CONNECT_TIMEOUT_MS,
    ): SSHClient {
        val cfg = DefaultConfig()
        cfg.setKeepAliveProvider(KeepAliveProvider.KEEP_ALIVE)
        val client = SSHClient(cfg)
        client.connectTimeout = connectTimeoutMs
        client.addHostKeyVerifier(verifier)
        val ka = client.connection.keepAlive
        // MUST be set prior to client.connect(): interval unit is seconds.
        ka.setKeepAliveInterval(KEEP_ALIVE_INTERVAL_SEC)
        if (ka is KeepAliveRunner) {
            ka.setMaxAliveCount(KEEP_ALIVE_MAX_ALIVE_COUNT)
        }
        return client
    }
}
