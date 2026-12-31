package com.kyhsgeekcode.disassembler.files

import com.kyhsgeekcode.disassembler.Symbol
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertNull
import kotlin.test.assertTrue

class ThumbCodeMapTest {
    @Test
    fun `the lowest bit of a function address marks Thumb code`() {
        val map = ThumbCodeMap(listOf(function(0x101), function(0x200), function(0x301)))

        assertTrue(map.isThumbAt(0x100))
        assertTrue(map.isThumbAt(0x1fe))
        assertFalse(map.isThumbAt(0x200))
        assertTrue(map.isThumbAt(0x400))
        assertEquals(0x200, map.nextChangeAfter(0x100))
        assertEquals(0x300, map.nextChangeAfter(0x200))
        assertNull(map.nextChangeAfter(0x300))
    }

    @Test
    fun `code before the first function is like the first function`() {
        assertTrue(ThumbCodeMap(listOf(function(0x101))).isThumbAt(0x80))
    }

    @Test
    fun `data symbols do not mark code`() {
        val map = ThumbCodeMap(listOf(function(0x100), symbol("text", 0x201, Symbol.Type.STT_OBJECT)))

        assertFalse(map.isThumbAt(0x200))
    }

    @Test
    fun `mapping symbols mark code that has no function symbol`() {
        val map = ThumbCodeMap(
            listOf(
                function(0x101),
                symbol("\$a", 0x180, Symbol.Type.STT_NOTYPE),
                symbol("\$d.1", 0x190, Symbol.Type.STT_NOTYPE),
                symbol("\$t.2", 0x1a0, Symbol.Type.STT_NOTYPE)
            )
        )

        assertTrue(map.isThumbAt(0x17e))
        assertFalse(map.isThumbAt(0x180))
        assertFalse(map.isThumbAt(0x190))
        assertTrue(map.isThumbAt(0x1a0))
    }

    @Test
    fun `the PLT is ARM code wherever it is`() {
        val functions = listOf(function(0x201), function(0x301))
        val before = ThumbCodeMap(functions, armRange = 0x100L until 0x140L)
        val after = ThumbCodeMap(functions, armRange = 0x400L until 0x440L)

        assertFalse(before.isThumbAt(0x100))
        assertFalse(before.isThumbAt(0x13c))
        // Code between the PLT and the first function
        assertTrue(before.isThumbAt(0x140))
        assertTrue(after.isThumbAt(0x3fe))
        assertFalse(after.isThumbAt(0x400))
        assertEquals(0x400, after.nextChangeAfter(0x200))
    }

    @Test
    fun `the entry point is used when there are no functions`() {
        assertTrue(ThumbCodeMap(emptyList(), entryPoint = 0x101).isThumbAt(0x100))
        assertFalse(ThumbCodeMap(emptyList(), entryPoint = 0x100).isThumbAt(0x100))
        assertFalse(ThumbCodeMap(emptyList()).isThumbAt(0x100))
    }

    @Test
    fun `a function at the entry point is more reliable than the entry point`() {
        assertTrue(ThumbCodeMap(listOf(function(0x101)), entryPoint = 0x100).isThumbAt(0x100))
    }

    private fun function(address: Long) = symbol("function", address, Symbol.Type.STT_FUNC)

    private fun symbol(name: String, address: Long, type: Symbol.Type) = Symbol().apply {
        this.name = name
        this.st_value = address
        this.type = type
    }
}
