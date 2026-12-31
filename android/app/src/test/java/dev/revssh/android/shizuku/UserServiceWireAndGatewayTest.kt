package dev.revssh.android.shizuku

import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.IOException
import java.security.KeyPairGenerator
import java.util.Base64
import java.lang.reflect.Proxy

class UserServiceWireAndGatewayTest {
    /** In-memory Parcel with sequential write/read cursors, identical to Parcel token layout. */
    class SimpleBinderParcel : BinderParcel {
        val items = mutableListOf<Any?>()
        var readPos = 0
        val enforcedTokens = mutableListOf<String>()
        var recycled = false

        override fun writeInterfaceToken(token: String) { items.add(token) }

        override fun enforceInterface(token: String) {
            val actual = readString()
            if (actual != token) throw SecurityException("Interface token mismatch: expected=$token actual=$actual")
            enforcedTokens.add(token)
        }

        override fun writeString(value: String?) { items.add(value) }
        override fun readString(): String? = items.getOrNull(readPos++) as? String
        override fun writeInt(value: Int) { items.add(value) }
        override fun readInt(): Int = items.getOrNull(readPos++) as? Int ?: -99999
        override fun writeNoException() { writeInt(0) }
        override fun readException() {
            val code = readInt()
            if (code != 0) throw IllegalStateException("parcel remote exception code=$code")
        }
        override fun recycle() { recycled = true }
    }

    private class RecordingBackend : UserServiceBackend {
        val allowKeys = mutableListOf<String>()
        val pairedQueries = mutableListOf<String>()
        var pairedResult = true
        var wifiPort = 37123
        var enableTlsResult = 48222
        var allowError: Throwable? = null
        var wifiError: Throwable? = null
        var pairedError: Throwable? = null
        var enableError: Throwable? = null

        override fun getWirelessPort(): Int = wifiPort.also {
            wifiError?.let { e -> throw e }
        }

        override fun allowDebugging(canonicalPubB64: String) {
            allowError?.let { throw it }
            allowKeys += canonicalPubB64
        }

        override fun isKeyPaired(canonicalPubB64: String): Boolean {
            pairedError?.let { throw it }
            pairedQueries += canonicalPubB64
            return pairedResult
        }

        override fun enableWifiTls(): Int {
            enableError?.let { throw it }
            return enableTlsResult
        }
    }

    private class LoopbackDeps(
        private val backend: RecordingBackend,
        private val allowUidCheck: () -> Unit,
    ) : ShizukuBridgeDeps {
        val dispatcher = UserServiceDispatcher(backend, allowUidCheck)
        val dataParcels = mutableListOf<SimpleBinderParcel>()
        val replyParcels = mutableListOf<SimpleBinderParcel>()
        var releaseCalls = 0
        var acquireCalls = 0
        var shizukuAlive = true
        var throwIoOnNextTransact = false
        var returnFalseOnNextTransact = false
        val fakeBinder = Any()

        override fun isShizukuBinderAlive(): Boolean = shizukuAlive
        override fun hasShizukuPermission(): Boolean = true
        override fun requestShizukuPermission() {}

        override suspend fun acquireServiceBinder(): Any {
            acquireCalls++
            return fakeBinder
        }

        override fun releaseServiceBinder() { releaseCalls++ }
        override fun isServiceBinderAlive(binder: Any): Boolean = true

        override fun newParcelPair(): Pair<BinderParcel, BinderParcel> {
            val d = SimpleBinderParcel()
            val r = SimpleBinderParcel()
            dataParcels += d
            replyParcels += r
            return d to r
        }

        override fun transactService(binder: Any, code: Int, data: BinderParcel, reply: BinderParcel): Boolean {
            if (throwIoOnNextTransact) {
                throwIoOnNextTransact = false
                throw IOException("simulated binder dead pipe")
            }
            if (returnFalseOnNextTransact) {
                returnFalseOnNextTransact = false
                return false
            }
            return dispatcher.handle(code, data, reply)
        }
    }

    private fun canonicalCloudKey(): String {
        val gen = KeyPairGenerator.getInstance("RSA")
        gen.initialize(2048)
        return AdbKeyCodec.androidPubB64FromRsaPublicKey(gen.generateKeyPair().public)
    }

    private fun assertAllParcelsEnforcedAndRecycled(deps: LoopbackDeps, expectedMinCount: Int) {
        assertTrue(deps.dataParcels.size >= expectedMinCount)
        for (d in deps.dataParcels) {
            assertEquals(listOf(UserServiceProtocol.INTERFACE_TOKEN), d.enforcedTokens)
        }
        for (r in deps.replyParcels) {
            assertTrue("reply parcel must be recycled", r.recycled)
        }
    }

    @Test
    fun allFourOpsRoundTripCanonicalKeysWithEnforceInterfaceAndZeroUnbind() = runBlocking {
        val backend = RecordingBackend()
        val deps = LoopbackDeps(backend) { /* own uid */ }
        val bridge = ShizukuUserServiceBridge(deps)
        val pubB64 = canonicalCloudKey()
        assertEquals(700, pubB64.length)

        bridge.allowDebugging("  $pubB64\n")
        val paired = bridge.isPubKeyPaired(pubB64)
        val port = bridge.getWirelessTlsPort()
        val wifiTls = bridge.enableWifiTlsPort()

        assertTrue(paired)
        assertEquals(37123, port)
        assertEquals(48222, wifiTls)
        assertEquals(listOf(pubB64), backend.allowKeys)
        assertEquals(listOf(pubB64), backend.pairedQueries)
        for (k in backend.allowKeys + backend.pairedQueries) {
            assertEquals(700, k.length)
            assertFalse(k.contains("shizuku.IRevsshAdbUserService"))
        }
        assertEquals(0, deps.releaseCalls)
        assertAllParcelsEnforcedAndRecycled(deps, expectedMinCount = 4)

        // OP_PING direct dispatcher round trip also enforces interface token.
        val pingData = SimpleBinderParcel().apply { writeInterfaceToken(UserServiceProtocol.INTERFACE_TOKEN) }
        val pingReply = SimpleBinderParcel()
        assertTrue(deps.dispatcher.handle(UserServiceProtocol.OP_PING, pingData, pingReply))
        pingReply.readException()
        assertEquals(UserServiceProtocol.STATUS_OK, pingReply.readInt())
    }

    @Test
    fun businessStatusErrorThrowsBusinessExceptionAndNeverUnbinds() = runBlocking {
        val backend = RecordingBackend()
        val deps = LoopbackDeps(backend) {}
        val bridge = ShizukuUserServiceBridge(deps)
        val pubB64 = canonicalCloudKey()

        backend.allowError = IllegalStateException("adb service temporarily unavailable")
        backend.wifiError = IllegalStateException("wifi port query failed")
        backend.pairedError = IllegalStateException("paired list unavailable")
        backend.enableError = IllegalStateException("no bssid")

        val e1 = runCatching { bridge.allowDebugging(pubB64) }.exceptionOrNull()
        assertTrue("expected UserServiceBusinessException, got $e1", e1 is UserServiceBusinessException)
        assertTrue(e1!!.message!!.contains("adb service temporarily unavailable"))

        assertTrue(runCatching { bridge.getWirelessTlsPort() }.exceptionOrNull() is UserServiceBusinessException)
        assertTrue(runCatching { bridge.isPubKeyPaired(pubB64) }.exceptionOrNull() is UserServiceBusinessException)
        assertTrue(runCatching { bridge.enableWifiTlsPort() }.exceptionOrNull() is UserServiceBusinessException)

        // Business errors must NEVER unbind UserService.
        assertEquals(0, deps.releaseCalls)

        // Recovery on the SAME binding: clear business errors and verify calls succeed without extra bind lifecycle churn.
        backend.allowError = null
        backend.wifiError = null
        backend.pairedError = null
        backend.enableError = null
        bridge.allowDebugging(pubB64)
        assertEquals(listOf(pubB64), backend.allowKeys)
        assertEquals(0, deps.releaseCalls)
        bridge.closeBinding()
        assertEquals(1, deps.releaseCalls)
    }

    @Test
    fun transportFailuresAndBinderDeathInvalidateBindingAtMostOncePerConnection() = runBlocking {
        val backend = RecordingBackend()
        val deps = LoopbackDeps(backend) {}
        val bridge = ShizukuUserServiceBridge(deps)
        val pubB64 = canonicalCloudKey()

        // Healthy initial call establishes binding.
        bridge.getWirelessTlsPort()
        assertEquals(0, deps.releaseCalls)
        val acquireBefore = deps.acquireCalls

        // 1) transact returns false -> transport exception -> exactly one release.
        deps.returnFalseOnNextTransact = true
        val ex = runCatching { bridge.getWirelessTlsPort() }.exceptionOrNull()
        assertTrue(ex is UserServiceTransportException || ex?.cause is UserServiceTransportException)
        assertEquals(1, deps.releaseCalls)
        bridge.closeBinding()
        bridge.closeBinding()
        assertEquals("repeated invalidate must not unbind twice", 1, deps.releaseCalls)

        // Next call re-acquires and works.
        assertEquals(37123, bridge.getWirelessTlsPort())
        assertTrue(deps.acquireCalls > acquireBefore)

        // 2) IOException (e.g. RemoteException cause) -> release once.
        deps.throwIoOnNextTransact = true
        assertTrue(runCatching { bridge.getWirelessTlsPort() }.isFailure)
        assertEquals(2, deps.releaseCalls)

        // 3) Business error while Shizuku binder also dead? STATUS_ERROR received means binder responded -> never unbind.
        backend.allowError = IllegalStateException("biz failure")
        assertTrue(runCatching { bridge.allowDebugging(pubB64) }.isFailure)
        assertEquals(2, deps.releaseCalls)
    }

    @Test
    fun uidAllowlistEnforcedBeforeBusinessDispatchWithZeroGatewayCalls() = runBlocking {
        val pubB64 = canonicalCloudKey()
        assertTrue(isCallerAllowedUid(10001, 2000, arrayOf("dev.revssh.android"), "dev.revssh.android"))
        assertTrue(isCallerAllowedUid(2000, 2000, null, "dev.revssh.android")) // same process uid
        assertFalse(isCallerAllowedUid(10999, 2000, arrayOf("com.other.app"), "dev.revssh.android"))
        assertFalse(isCallerAllowedUid(10999, 2000, null, "dev.revssh.android"))
        assertFalse(isCallerAllowedUid(10999, 2000, emptyArray(), "dev.revssh.android"))

        val backend = RecordingBackend()
        var callerUid = 2000
        val myUid = 2000
        val deps = LoopbackDeps(backend) {
            val pkgs = if (callerUid == myUid) arrayOf("dev.revssh.android") else arrayOf("com.evil.other")
            if (!isCallerAllowedUid(callerUid, myUid, pkgs, "dev.revssh.android")) {
                throw SecurityException("forbidden caller UID")
            }
        }
        val bridge = ShizukuUserServiceBridge(deps)

        // Allowed UID succeeds.
        bridge.allowDebugging(pubB64)
        assertEquals(1, backend.allowKeys.size)

        // Foreign UID rejected BEFORE any readString/business dispatch; no unbind for SecurityException with live binder.
        callerUid = 10999
        val err = runCatching { bridge.allowDebugging(pubB64) }.exceptionOrNull()
        assertNotNull(err)
        assertTrue(err is SecurityException)
        assertEquals(1, backend.allowKeys.size)
        assertTrue(backend.pairedQueries.isEmpty())
        assertEquals(0, deps.releaseCalls)
    }

    @Test
    fun wrongInterfaceTokenRejectedBeforeReadingKey() {
        val backend = RecordingBackend()
        val dispatcher = UserServiceDispatcher(backend) {}
        val pubB64 = canonicalCloudKey()

        val d = SimpleBinderParcel().apply {
            writeInterfaceToken("com.wrong.OtherToken")
            writeString(pubB64)
        }
        val r = SimpleBinderParcel()
        assertTrue(runCatching { dispatcher.handle(UserServiceProtocol.OP_ALLOW_DEBUGGING, d, r) }.isFailure)
        assertTrue(backend.allowKeys.isEmpty())

        // Also missing interface token entirely must fail closed.
        val d2 = SimpleBinderParcel().apply { writeString(pubB64) }
        assertTrue(runCatching { dispatcher.handle(UserServiceProtocol.OP_IS_KEY_PAIRED, d2, SimpleBinderParcel()) }.isFailure)
        assertTrue(backend.pairedQueries.isEmpty())
    }

    private fun fakeIBinder(): android.os.IBinder = Proxy.newProxyInstance(
        javaClass.classLoader,
        arrayOf(android.os.IBinder::class.java),
    ) { _, method, _ ->
        when (method.name) {
            "pingBinder", "isBinderAlive" -> true
            else -> null
        }
    } as android.os.IBinder

    @Test
    fun rawAdbManagerGatewayUsesParcelSeamExactPositionsAndCodes() {
        val binder = fakeIBinder()
        val canonical = canonicalCloudKey()
        val transactLog = mutableListOf<Pair<Int, List<Any?>>>()
        var nextWirelessPort = 39555

        val gw = RawAdbManagerGateway(
            binder = binder,
            transactor = RawAdbManagerGateway.BinderParcelCall { _, code, d, r ->
                val dp = d as SimpleBinderParcel
                val rp = r as SimpleBinderParcel
                dp.enforceInterface(RawAdbManagerGateway.DESCRIPTOR)
                transactLog += code to dp.items.drop(1).toList()
                rp.writeNoException()
                when (code) {
                    RawAdbManagerGateway.TX_GET_WIRELESS_PORT -> rp.writeInt(nextWirelessPort)
                    else -> Unit
                }
                true
            },
            parcelFactory = { SimpleBinderParcel() },
        )

        gw.allowDebugging(alwaysAllow = true, publicKeyB64 = " $canonical ")
        gw.allowWirelessDebugging(alwaysAllow = false, bssid = "aa:bb:cc:11:22:33")
        val port = gw.getAdbWirelessPort()
        assertEquals(39555, port)

        assertEquals(
            listOf(
                1 to listOf(1, canonical),
                4 to listOf(0, "aa:bb:cc:11:22:33"),
                10 to emptyList(),
            ),
            transactLog,
        )
        // None uses transaction code 3, and interface descriptor was at index 0 only (not leaked into args).
        assertTrue(transactLog.none { it.first == 3 })

        // Fail-closed validation happens before transactor for malformed keys/BSSIDs.
        val before = transactLog.size
        assertTrue(runCatching { gw.allowDebugging(true, "bad-key") }.isFailure)
        assertTrue(runCatching { gw.allowWirelessDebugging(true, "02:00:00:00:00:00") }.isFailure)
        assertEquals(before, transactLog.size)

        // transact false fails closed.
        val failingGw = RawAdbManagerGateway(
            binder = binder,
            transactor = RawAdbManagerGateway.BinderParcelCall { _, _, _, _ -> false },
            parcelFactory = { SimpleBinderParcel() },
        )
        assertTrue(runCatching { failingGw.getAdbWirelessPort() }.isFailure)
        assertTrue(Base64.getDecoder().decode(canonical).isNotEmpty())
    }
}
