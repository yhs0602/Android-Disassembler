package com.kyhsgeekcode.disassembler

import android.os.Handler
import android.os.Looper
import android.system.Os
import java.io.File
import java.io.IOException
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import kotlin.concurrent.thread

private const val MAX_WAIT_SECONDS = 10L

/** Replaces [file] with one whose reader waits until [finish] is called, like for a very large file. */
class SlowFile(file: File, content: ByteArray) {
    private val finished = CountDownLatch(1)

    init {
        file.delete()
        Os.mkfifo(file.absolutePath, "600".toInt(radix = 8))
        val regularFile = File("${file.path}.finished").apply { writeBytes(content) }
        thread(isDaemon = true) {
            finished.await(MAX_WAIT_SECONDS, TimeUnit.SECONDS)
            try {
                file.outputStream().use { pipe ->
                    // Later readers get an ordinary file, because nothing writes to the pipe anymore.
                    regularFile.renameTo(file)
                    pipe.write(content)
                }
            } catch (_: IOException) {
                // The reader does not need all of the content.
            }
        }
    }

    fun finish() = finished.countDown()
}

/** Whether the main thread is free to update the screen. */
fun isMainThreadResponsive(): Boolean {
    val responded = CountDownLatch(1)
    Handler(Looper.getMainLooper()).post { responded.countDown() }
    return responded.await(2, TimeUnit.SECONDS)
}
