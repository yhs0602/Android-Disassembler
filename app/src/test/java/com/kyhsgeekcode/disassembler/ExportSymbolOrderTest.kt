package com.kyhsgeekcode.disassembler

import com.kyhsgeekcode.disassembler.files.exportSymbolOrder
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Test
import kotlin.random.Random

class ExportSymbolOrderTest {
    @Test
    fun `functions come first and symbols without an address last`() {
        val noAddress = symbol(0, Symbol.Type.STT_FUNC)
        val data = symbol(0x10, Symbol.Type.STT_OBJECT)
        val function = symbol(0x20, Symbol.Type.STT_FUNC)

        assertEquals(
            listOf(function, data, noAddress),
            listOf(noAddress, data, function).sortedWith(exportSymbolOrder)
        )
    }

    @Test
    fun `symbols without an address compare as equal`() {
        val first = symbol(0, Symbol.Type.STT_FUNC)
        val second = symbol(0, Symbol.Type.STT_FUNC)

        assertEquals(0, exportSymbolOrder.compare(first, second))
    }

    @Test
    fun `large symbol tables with many missing addresses can be sorted`() {
        val types = listOf(Symbol.Type.STT_FUNC, Symbol.Type.STT_OBJECT, Symbol.Type.STT_TLS)
        repeat(100) { seed ->
            val random = Random(seed)
            val symbols = List(2000) { symbol(random.nextLong(0, 3), types.random(random)) }

            assertEquals(symbols.size, symbols.sortedWith(exportSymbolOrder).size)
        }
    }

    private fun symbol(address: Long, symbolType: Symbol.Type) = Symbol().apply {
        st_value = address
        type = symbolType
    }
}
