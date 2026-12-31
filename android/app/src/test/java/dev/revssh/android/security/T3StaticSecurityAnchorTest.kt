package dev.revssh.android.security

import dev.revssh.android.shizuku.AdbManagerGateway
import dev.revssh.android.shizuku.RawAdbManagerGateway
import dev.revssh.android.shizuku.UserServiceProtocol
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File

/** Comment stripper that never truncates string literals containing :// or //. */
internal fun stripKotlinComments(src: String): String {
    val out = StringBuilder(src.length)
    var i = 0
    val n = src.length
    while (i < n) {
        val c = src[i]
        when {
            c == '"' && i + 2 < n && src[i + 1] == '"' && src[i + 2] == '"' -> {
                val end = src.indexOf("\"\"\"", i + 3)
                val stop = if (end < 0) n else end + 3
                out.append(src, i, stop)
                i = stop
            }
            c == '"' -> {
                var j = i + 1
                while (j < n) {
                    if (src[j] == '\\') {
                        j += 2
                        continue
                    }
                    if (src[j] == '"') {
                        j++
                        break
                    }
                    j++
                }
                val stop = j.coerceAtMost(n)
                out.append(src, i, stop)
                i = stop
            }
            c == '\'' -> {
                var j = i + 1
                while (j < n) {
                    if (src[j] == '\\') {
                        j += 2
                        continue
                    }
                    if (src[j] == '\'') {
                        j++
                        break
                    }
                    j++
                }
                val stop = j.coerceAtMost(n)
                out.append(src, i, stop)
                i = stop
            }
            c == '/' && i + 1 < n && src[i + 1] == '/' -> {
                var j = i + 2
                while (j < n && src[j] != '\n') j++
                out.append('\n')
                i = j
            }
            c == '/' && i + 1 < n && src[i + 1] == '*' -> {
                val end = src.indexOf("*/", i + 2)
                val stop = if (end < 0) n else end + 2
                out.append("\n".repeat(src.substring(i, stop).count { it == '\n' }))
                i = stop
            }
            else -> {
                out.append(c)
                i++
            }
        }
    }
    return out.toString()
}

/**
 * T3 static security red anchors for tunnel / adb / shizuku core.
 * Complements (never modifies) T2 StaticSecurityAnchorTest.
 */
class T3StaticSecurityAnchorTest {
    private fun mainRoot(): File {
        val cwd = File(System.getProperty("user.dir") ?: ".")
        val roots = generateSequence(cwd) { it.parentFile }.take(5).toList()
        val candidates = roots.flatMap { root ->
            listOf(File(root, "src/main/java"), File(root, "app/src/main/java"))
        }
        return candidates.firstOrNull { it.isDirectory } ?: error("src/main/java not found from $cwd")
    }

    private fun readMain(rel: String): String =
        File(mainRoot(), "dev/revssh/android/$rel").readText(Charsets.UTF_8)

    private fun stripComments(src: String): String = stripKotlinComments(src)

    private fun engineCoreProblems(rawText: String): List<String> {
        val code = stripComments(rawText)
        val problems = mutableListOf<String>()
        if (!code.contains("isRunning")) problems += "engine must monitor transport isRunning"
        for (forbidden in listOf("isAuthenticated", "allocateDefaultPTY", "allocatePTY", "PromiscuousVerifier", "activeForwards")) {
            if (code.contains(forbidden)) problems += "forbidden engine token: $forbidden"
        }
        return problems
    }

    private fun connectionSourceProblems(rawText: String): List<String> {
        val code = stripComments(rawText)
        val problems = mutableListOf<String>()
        if (!code.contains("TunnelProtocolWhitelist")) problems += "exec must pass TunnelProtocolWhitelist"
        for (forbidden in listOf("isAuthenticated", "allocateDefaultPTY", "allocatePTY", "PromiscuousVerifier")) {
            if (code.contains(forbidden)) problems += "forbidden connection token: $forbidden"
        }
        return problems
    }

    private fun hostPinProblems(rawText: String): List<String> {
        val code = stripComments(rawText)
        val problems = mutableListOf<String>()
        if (!code.contains("MessageDigest.isEqual")) problems += "host pin must use constant-time MessageDigest.isEqual"
        if (code.contains("TrustAll")) problems += "TrustAll verifier is forbidden"
        return problems
    }

    private fun keepAliveProblems(rawText: String): List<String> {
        val code = stripComments(rawText)
        val problems = mutableListOf<String>()
        if (!code.contains("KeepAliveProvider.KEEP_ALIVE")) problems += "must set KeepAliveProvider.KEEP_ALIVE"
        if (!code.contains("setKeepAliveInterval")) problems += "must call setKeepAliveInterval"
        if (!code.contains("setMaxAliveCount")) problems += "must call setMaxAliveCount"
        return problems
    }

    private fun loopbackLiteralProblems(rawText: String): List<String> {
        val code = stripComments(rawText)
        val problems = mutableListOf<String>()
        if (!code.contains("\"127.0.0.1\"")) problems += "missing literal 127.0.0.1"
        if (code.contains("\"0.0.0.0\"") || code.contains("getByName(\"0.0")) problems += "wildcard bind/dial address forbidden"
        return problems
    }

    private fun authCipherProblems(rawText: String): List<String> {
        val code = stripComments(rawText)
        return mutableListOf<String>().apply {
            if (code.contains("SHA1withRSA") || code.contains("SHA1WithRSA")) add("SHA1withRSA double-hashes token")
            if (!code.contains("RSA/ECB/PKCS1Padding")) add("A_AUTH signature must use RSA/ECB/PKCS1Padding Cipher")
        }
    }

    private fun userServiceDispatchProblems(dispatcherCode: String): List<String> {
        val problems = mutableListOf<String>()
        val code = stripComments(dispatcherCode)
        val enforceIdx = code.indexOf("data.enforceInterface(UserServiceProtocol.INTERFACE_TOKEN)")
        val readIdx = code.indexOf("data.readString()")
        if (enforceIdx < 0) problems += "missing data.enforceInterface(INTERFACE_TOKEN)"
        if (readIdx >= 0 && (enforceIdx < 0 || enforceIdx > readIdx)) {
            problems += "enforceInterface must run before first data.readString"
        }
        return problems
    }

    @Test
    fun stripCommentsPreservesUrlStringsAndStripsRealComments() {
        val sample = """
            // line comment setprop isAuthenticated
            val url = "https://example.invalid/a//b" // trailing comment clearDebuggingKeys
            val slash = '/'
            /* block comment ProcessBuilder */ val x = 1
            val raw = """ + "\"\"\"raw // text\"\"\"" + """
        """.trimIndent()
        val stripped = stripKotlinComments(sample)
        assertTrue(stripped.contains("\"https://example.invalid/a//b\""))
        assertTrue(stripped.contains("'/'"))
        assertTrue(stripped.contains("val x = 1"))
        assertFalse(stripped.contains("isAuthenticated"))
        assertFalse(stripped.contains("clearDebuggingKeys"))
        assertFalse(stripped.contains("ProcessBuilder"))
        assertFalse(stripped.contains("trailing comment"))
    }

    @Test
    fun realT3MainSourcesPassAllStaticRedAnchors() {
        val engine = readMain("tunnel/SshjTunnelEngine.kt")
        assertEquals(emptyList<String>(), engineCoreProblems(engine))

        val conn = readMain("tunnel/SshjTunnelConnection.kt")
        assertEquals(emptyList<String>(), connectionSourceProblems(conn))

        val pin = readMain("tunnel/PinnedEd25519HostKeyVerifier.kt")
        assertEquals(emptyList<String>(), hostPinProblems(pin))

        val keepAlive = readMain("tunnel/SshjClientSupport.kt")
        assertEquals(emptyList<String>(), keepAliveProblems(keepAlive))

        val guard = readMain("tunnel/ForwardTargetGuard.kt")
        assertEquals(emptyList<String>(), loopbackLiteralProblems(guard))

        val localClient = readMain("adb/LocalAdbClient.kt")
        assertEquals(emptyList<String>(), loopbackLiteralProblems(localClient))

        val wire = readMain("adb/AdbWireCodec.kt")
        assertEquals(emptyList<String>(), authCipherProblems(wire))

        val codec = readMain("shizuku/UserServiceCodec.kt")
        assertEquals(emptyList<String>(), userServiceDispatchProblems(codec))

        for (pkg in listOf("tunnel", "adb", "shizuku")) {
            val dir = File(mainRoot(), "dev/revssh/android/$pkg")
            for (f in dir.listFiles { _, name -> name.endsWith(".kt") }.orEmpty()) {
                val code = stripComments(f.readText(Charsets.UTF_8))
                assertFalse("setprop property write forbidden in ${f.name}", code.contains("setprop"))
                assertFalse("service.adb.tcp.port property write forbidden in ${f.name}", code.contains("service.adb.tcp.port"))
                assertFalse("ProcessBuilder forbidden in ${f.name}", code.contains("ProcessBuilder"))
                assertFalse("Runtime.getRuntime forbidden in ${f.name}", code.contains("Runtime.getRuntime"))
                assertFalse("clearDebuggingKeys forbidden in ${f.name}", code.contains("clearDebuggingKeys"))
            }
        }
    }

    @Test
    fun inMemoryMutationsOfEachRedAnchorAreAllDetected() {
        val engine = readMain("tunnel/SshjTunnelEngine.kt")
        assertTrue(engine.contains("session.isRunning"))
        assertTrue(engineCoreProblems(engine.replace("session.isRunning", "session.isAuthenticated")).isNotEmpty())
        assertTrue(engineCoreProblems(engine.replace("session.isRunning", "session.allocateDefaultPTY() != null")).isNotEmpty())

        val pin = readMain("tunnel/PinnedEd25519HostKeyVerifier.kt")
        assertTrue(pin.contains("MessageDigest.isEqual"))
        assertTrue(hostPinProblems(pin.replace("MessageDigest.isEqual", "java.util.Arrays.equals")).isNotEmpty())

        val keepAlive = readMain("tunnel/SshjClientSupport.kt")
        assertTrue(keepAlive.contains("KeepAliveProvider.KEEP_ALIVE"))
        assertTrue(keepAliveProblems(keepAlive.replace("KeepAliveProvider.KEEP_ALIVE", "KeepAliveProvider.HEARTBEAT")).isNotEmpty())

        val guard = readMain("tunnel/ForwardTargetGuard.kt")
        assertTrue(guard.contains("\"127.0.0.1\""))
        assertTrue(loopbackLiteralProblems(guard.replace("\"127.0.0.1\"", "\"0.0.0.0\"")).isNotEmpty())

        val wire = readMain("adb/AdbWireCodec.kt")
        assertTrue(wire.contains("RSA/ECB/PKCS1Padding"))
        assertTrue(authCipherProblems(wire.replace("Cipher.getInstance(\"RSA/ECB/PKCS1Padding\")", "Cipher.getInstance(\"SHA1withRSA\")")).isNotEmpty())

        val conn = readMain("tunnel/SshjTunnelConnection.kt")
        assertTrue(conn.contains("TunnelProtocolWhitelist"))
        assertTrue(connectionSourceProblems(conn.replace("TunnelProtocolWhitelist.isAllowedExec", "true ||")).isNotEmpty())

        val codec = readMain("shizuku/UserServiceCodec.kt")
        assertTrue(userServiceDispatchProblems(codec).isEmpty())
        assertTrue(userServiceDispatchProblems(
            codec.replace("data.enforceInterface(UserServiceProtocol.INTERFACE_TOKEN)", ""),
        ).isNotEmpty())
    }

    @Test
    fun iaAdbManagerTransactionCodesNeverIncludeClearAllKeysCodeThree() {
        val txFields = RawAdbManagerGateway::class.java.declaredFields
            .filter { it.name.startsWith("TX_") }
        val codes = txFields.map { it.isAccessible = true; it.getInt(null) }.toSet()
        assertEquals(setOf(1, 4, 10), codes)
        assertFalse("IAdbManager transaction code 3 (clearDebuggingKeys) must never be declared or invoked", 3 in codes)
        assertEquals("android.debug.IAdbManager", RawAdbManagerGateway.DESCRIPTOR)

        val src = stripComments(readMain("shizuku/AdbManagerGateway.kt"))
        val txConsts = Regex("""const val TX_\w+\s*=\s*(\d+)""").findAll(src).map { it.groupValues[1].toInt() }.toList()
        assertEquals(listOf(1, 4, 10), txConsts)
        assertFalse(src.contains("clearDebugging"))

        assertTrue(UserServiceProtocol.OP_PING >= 2)
        assertEquals(setOf(2, 3, 4, 5, 6), setOf(
            UserServiceProtocol.OP_PING,
            UserServiceProtocol.OP_GET_WIRELESS_PORT,
            UserServiceProtocol.OP_ALLOW_DEBUGGING,
            UserServiceProtocol.OP_IS_KEY_PAIRED,
            UserServiceProtocol.OP_ENABLE_WIFI_TLS,
        ))
    }

    @Test
    fun gatewayAndUserServiceInterfacesAreWiredAndBssidValidated() {
        assertTrue(AdbManagerGateway::class.java.methods.any { it.name == "allowDebugging" })
        assertTrue(UserServiceProtocol.INTERFACE_TOKEN.startsWith("dev.revssh.android.shizuku."))

        assertTrue(UserServiceProtocol.isValidBssid("aa:bb:cc:11:22:33"))
        assertTrue(UserServiceProtocol.isValidBssid("AA:BB:CC:11:22:33"))
        for (bad in listOf(null, "", "   ", "02:00:00:00:00:00", "aa:bb:cc:11:22", "aa:bb:cc:11:22:33:44", "gg:bb:cc:11:22:33", "a:b:c:d:e:f")) {
            assertFalse("expected invalid BSSID: $bad", UserServiceProtocol.isValidBssid(bad))
        }

        val usCode = stripComments(readMain("shizuku/RevsshAdbUserService.kt"))
        assertTrue("UserService must enforce calling UID belongs to our package", usCode.contains("enforceCaller"))
        assertTrue("UserService must check callingUid", usCode.contains("callingUid"))
        assertTrue("UserService must delegate to dispatcher.handle", usCode.contains("dispatcher.handle"))
    }
}
