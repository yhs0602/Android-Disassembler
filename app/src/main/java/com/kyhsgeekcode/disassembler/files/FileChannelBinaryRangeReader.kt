package com.kyhsgeekcode.disassembler.files

import java.io.File
import java.io.RandomAccessFile
import java.nio.ByteBuffer
import kotlin.math.min

class FileChannelBinaryRangeReader(file: File) : BinaryRangeReader {
    // FileChannel.open and File.toPath need API 26.
    private val channel = RandomAccessFile(file, "r").channel

    override val size: Long
        get() = channel.size()

    override fun read(offset: Long, length: Int): ByteArray {
        require(offset >= 0) { "offset must be non-negative" }
        require(length >= 0) { "length must be non-negative" }
        if (length == 0 || offset >= size) {
            return ByteArray(0)
        }
        val readableLength = min(length.toLong(), size - offset).toInt()
        return readRepeatedly(offset, readableLength, channel::read)
    }

    override fun readFully(): ByteArray {
        if (size == 0L) {
            return ByteArray(0)
        }
        require(size <= Int.MAX_VALUE) {
            "File is too large to fit into a ByteArray: $size bytes"
        }
        return read(offset = 0, length = size.toInt())
    }

    override fun close() {
        channel.close()
    }
}

/** Calls [read] until [length] bytes are read or the file ends, because one read can return less. */
internal fun readRepeatedly(
    offset: Long,
    length: Int,
    read: (buffer: ByteBuffer, position: Long) -> Int
): ByteArray {
    val buffer = ByteBuffer.allocate(length)
    while (buffer.hasRemaining()) {
        if (read(buffer, offset + buffer.position()) < 0) {
            return buffer.array().copyOf(buffer.position())
        }
    }
    return buffer.array()
}
