package dev.revssh.android.service

import dev.revssh.android.tunnel.TunnelEngine
import dev.revssh.android.tunnel.TunnelState
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.awaitCancellation
import kotlinx.coroutines.cancel
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertSame
import org.junit.Assert.assertTrue
import org.junit.Test
import java.util.Collections
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger

class TunnelEngineSupervisorTest {
    private class FakeEngine(
        val id: Int,
        private val failRunLoop: Boolean = false,
    ) : TunnelEngine {
        private val state = MutableStateFlow<TunnelState>(TunnelState.Idle)
        override val stateFlow: StateFlow<TunnelState> = state
        val stopCalls = AtomicInteger(0)
        val runLoopStarted = AtomicBoolean(false)
        override suspend fun enroll(): TunnelState = TunnelState.Idle
        override suspend fun runLoop() {
            runLoopStarted.set(true)
            if (failRunLoop) throw IllegalStateException("run loop exploded")
            awaitCancellation()
        }
        override fun stop() {
            stopCalls.incrementAndGet()
        }
    }

    @Test
    fun concurrentEnsureStartedCreatesExactlyOneEngine() = runBlocking {
        val created = AtomicInteger(0)
        val engines = Collections.synchronizedList(mutableListOf<FakeEngine>())
        val supervisor = TunnelEngineSupervisor(
            createEngine = {
                val id = created.incrementAndGet()
                delay(40)
                FakeEngine(id).also { engines += it }
            },
            onState = {},
        )
        val scope = CoroutineScope(SupervisorJob() + Dispatchers.Default)
        try {
            val results = (1..10).map {
                async(Dispatchers.Default) { supervisor.ensureStarted(scope) }
            }.awaitAll()
            assertEquals(1, created.get())
            assertEquals(1, engines.size)
            assertTrue(results.all { it === engines[0] })
            withTimeout(2_000L) {
                while (!engines[0].runLoopStarted.get()) delay(5)
            }
            supervisor.close()
            assertTrue(engines[0].stopCalls.get() >= 1)
            assertNull(supervisor.currentEngineForTests())
        } finally {
            scope.cancel()
        }
    }

    @Test
    fun closedSupervisorNeverCreatesEngine() = runBlocking {
        val created = AtomicInteger(0)
        val supervisor = TunnelEngineSupervisor(
            createEngine = { created.incrementAndGet(); FakeEngine(1) },
            onState = {},
        )
        val scope = CoroutineScope(SupervisorJob() + Dispatchers.Default)
        supervisor.close()
        try {
            assertNull(supervisor.ensureStarted(scope))
            assertEquals(0, created.get())
        } finally {
            scope.cancel()
        }
    }

    @Test
    fun createFailureReturnsNullAndRetrySucceeds() = runBlocking {
        val calls = AtomicInteger(0)
        val engine = FakeEngine(1)
        val states = Collections.synchronizedList(mutableListOf<TunnelState>())
        var failFirst = true
        val supervisor = TunnelEngineSupervisor(
            createEngine = {
                calls.incrementAndGet()
                if (failFirst) {
                    failFirst = false
                    throw IllegalStateException("create boom")
                }
                engine
            },
            onState = { states += it },
        )
        val scope = CoroutineScope(SupervisorJob() + Dispatchers.Default)
        try {
            assertNull(supervisor.ensureStarted(scope))
            assertSame(engine, supervisor.ensureStarted(scope))
            assertEquals(2, calls.get())
            assertTrue(states.any { it is TunnelState.Error })
            supervisor.close()
            assertTrue(engine.stopCalls.get() >= 1)
        } finally {
            scope.cancel()
        }
    }

    @Test
    fun closeDuringCreateStopsTheCreatedEngine() = runBlocking {
        val started = CompletableDeferred<Unit>()
        val gate = CompletableDeferred<FakeEngine>()
        val engine = FakeEngine(1)
        val supervisor = TunnelEngineSupervisor(
            createEngine = {
                started.complete(Unit)
                gate.await()
            },
            onState = {},
        )
        val scope = CoroutineScope(SupervisorJob() + Dispatchers.Default)
        try {
            val deferred = async(Dispatchers.Default) { supervisor.ensureStarted(scope) }
            started.await()
            supervisor.close()
            gate.complete(engine)
            assertNull(deferred.await())
            assertTrue(engine.stopCalls.get() >= 1)
            assertNull(supervisor.currentEngineForTests())
        } finally {
            scope.cancel()
        }
    }

    @Test
    fun runLoopFailureStopsEngineAndClearsSupervisor() = runBlocking {
        val engine = FakeEngine(1, failRunLoop = true)
        val states = Collections.synchronizedList(mutableListOf<TunnelState>())
        val supervisor = TunnelEngineSupervisor(
            createEngine = { engine },
            onState = { states += it },
        )
        val scope = CoroutineScope(SupervisorJob() + Dispatchers.Default)
        try {
            assertSame(engine, supervisor.ensureStarted(scope))
            withTimeout(2_000L) {
                while (engine.stopCalls.get() == 0) delay(5)
            }
            assertNull(supervisor.currentEngineForTests())
            assertTrue(states.any { it is TunnelState.Error })
        } finally {
            supervisor.close()
            scope.cancel()
        }
    }
}
