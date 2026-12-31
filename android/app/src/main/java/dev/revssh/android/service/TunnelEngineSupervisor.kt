package dev.revssh.android.service

import dev.revssh.android.tunnel.TunnelEngine
import dev.revssh.android.tunnel.TunnelState
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Job
import kotlinx.coroutines.flow.collect
import kotlinx.coroutines.launch
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock

/**
 * Single-flight owner of the TunnelEngine. Concurrent ensureStarted() calls
 * create exactly one engine; every failure/close path stops any engine that
 * was created so no two engines can race for <slot>:2222.
 */
class TunnelEngineSupervisor(
    private val createEngine: suspend () -> TunnelEngine?,
    private val onState: (TunnelState) -> Unit,
) {
    private val mutex = Mutex()
    private val stateLock = Any()
    private var engine: TunnelEngine? = null
    private var stateJob: Job? = null
    private var engineJob: Job? = null

    @Volatile
    private var closed = false

    suspend fun ensureStarted(scope: CoroutineScope): TunnelEngine? = mutex.withLock {
        synchronized(stateLock) {
            if (closed) return@withLock null
            engine?.let { return@withLock it }
        }
        val created = try {
            createEngine()
        } catch (e: CancellationException) {
            throw e
        } catch (e: Exception) {
            onState(TunnelState.Error(e.message ?: e.javaClass.simpleName))
            null
        } ?: return@withLock null

        synchronized(stateLock) {
            if (closed) {
                created.stop()
                return@withLock null
            }
            engine = created
            stateJob = scope.launch {
                try {
                    created.stateFlow.collect { onState(it) }
                } catch (e: CancellationException) {
                    throw e
                } catch (e: Exception) {
                    onState(TunnelState.Error(e.message ?: e.javaClass.simpleName))
                    stopFailedEngine(created)
                }
            }
            engineJob = scope.launch {
                try {
                    created.runLoop()
                } catch (e: CancellationException) {
                    throw e
                } catch (e: Exception) {
                    onState(TunnelState.Error(e.message ?: e.javaClass.simpleName))
                    stopFailedEngine(created)
                }
            }
        }
        created
    }

    private fun stopFailedEngine(failed: TunnelEngine) {
        synchronized(stateLock) {
            if (engine !== failed) return
            engine = null
            stateJob?.cancel()
            stateJob = null
            engineJob = null
            failed.stop()
        }
    }

    fun close() {
        synchronized(stateLock) {
            closed = true
            stateJob?.cancel()
            engineJob?.cancel()
            stateJob = null
            engineJob = null
            val current = engine
            engine = null
            current?.stop()
        }
    }

    internal fun currentEngineForTests(): TunnelEngine? = synchronized(stateLock) { engine }
}
