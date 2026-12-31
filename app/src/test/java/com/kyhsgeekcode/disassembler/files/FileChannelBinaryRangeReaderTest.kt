package com.kyhsgeekcode.disassembler.files

import java.io.File
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertTrue

class FileChannelBinaryRangeReaderTest {
    @Test
    fun readReturnsRequestedRange() {
        val file = createTempFileWithBytes(byteArrayOf(0x10, 0x11, 0x12, 0x13, 0x14))

        FileChannelBinaryRangeReader(file).use { reader ->
            assertContentEquals(byteArrayOf(0x11, 0x12, 0x13), reader.read(offset = 1, length = 3))
        }
    }

    @Test
    fun readClampsAtEndOfFile() {
        val file = createTempFileWithBytes(byteArrayOf(0x20, 0x21, 0x22))

        FileChannelBinaryRangeReader(file).use { reader ->
            assertContentEquals(byteArrayOf(0x21, 0x22), reader.read(offset = 1, length = 10))
        }
    }

    @Test
    fun readReturnsEmptyArrayPastEndOfFile() {
        val file = createTempFileWithBytes(byteArrayOf(0x30, 0x31))

        FileChannelBinaryRangeReader(file).use { reader ->
            assertTrue(reader.read(offset = 5, length = 4).isEmpty())
        }
    }

    @Test
    fun readFullyReturnsEntireFile() {
        val bytes = byteArrayOf(0x40, 0x41, 0x42, 0x43)
        val file = createTempFileWithBytes(bytes)

        FileChannelBinaryRangeReader(file).use { reader ->
            assertEquals(bytes.size.toLong(), reader.size)
            assertContentEquals(bytes, reader.readFully())
        }
    }

    @Test
    fun readRepeatedlyContinuesAfterPartialReads() {
        val source = ByteArray(10) { it.toByte() }

        val result = readRepeatedly(offset = 2, length = 6) { buffer, position ->
            val count = minOf(buffer.remaining(), 4)
            buffer.put(source, position.toInt(), count)
            count
        }

        assertContentEquals(byteArrayOf(2, 3, 4, 5, 6, 7), result)
    }

    @Test
    fun readRepeatedlyDropsBytesThatWereNeverRead() {
        var remaining = 3

        val result = readRepeatedly(offset = 0, length = 6) { buffer, _ ->
            if (remaining-- > 0) {
                buffer.put(1)
                1
            } else {
                -1
            }
        }

        assertContentEquals(byteArrayOf(1, 1, 1), result)
    }

    private fun createTempFileWithBytes(bytes: ByteArray): File {
        return kotlin.io.path.createTempFile("range-reader", ".bin").toFile().apply {
            writeBytes(bytes)
            deleteOnExit()
        }
    }
}
