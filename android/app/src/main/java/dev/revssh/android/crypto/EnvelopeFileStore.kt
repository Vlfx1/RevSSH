package dev.revssh.android.crypto

import java.io.File
import java.io.FileOutputStream
import java.nio.file.AtomicMoveNotSupportedException
import java.nio.file.Files
import java.nio.file.StandardCopyOption

interface EnvelopeStore {
    fun read(): ByteArray?
    fun writeAtomic(bytes: ByteArray)
    fun delete()
}

/**
 * Atomic single-file store: write to a same-directory temp file, fsync the
 * descriptor, then rename over the target. Any failure leaves the previous
 * envelope untouched and removes the temp file.
 */
class EnvelopeFileStore(
    private val directory: File,
    private val fileName: String = "config.envelope",
) : EnvelopeStore {
    private val target: File get() = File(directory, fileName)

    override fun read(): ByteArray? {
        val file = target
        if (!file.isFile) return null
        return file.readBytes()
    }

    override fun writeAtomic(bytes: ByteArray) {
        if (!directory.exists() && !directory.mkdirs()) {
            throw IllegalStateException("cannot create config directory")
        }
        val temp = File(directory, "$fileName.tmp.${System.nanoTime()}")
        try {
            FileOutputStream(temp).use { out ->
                out.write(bytes)
                out.flush()
                out.fd.sync()
            }
            try {
                Files.move(
                    temp.toPath(),
                    target.toPath(),
                    StandardCopyOption.REPLACE_EXISTING,
                    StandardCopyOption.ATOMIC_MOVE,
                )
            } catch (_: AtomicMoveNotSupportedException) {
                Files.move(temp.toPath(), target.toPath(), StandardCopyOption.REPLACE_EXISTING)
            }
        } catch (e: Exception) {
            temp.delete()
            throw e
        }
    }

    override fun delete() {
        val file = target
        if (file.exists() && !file.delete()) {
            throw IllegalStateException("cannot delete envelope")
        }
    }
}
