package com.kyhsgeekcode.disassembler

import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Test

class SymbolTest {
    @Test
    fun `type covers every ELF symbol type value`() {
        assertEquals(Symbol.Type.STT_FUNC, Symbol.Type.fromInfo(0x12))
        assertEquals(Symbol.Type.STT_COMMON, Symbol.Type.fromInfo(0x15))
        assertEquals(Symbol.Type.STT_TLS, Symbol.Type.fromInfo(0x16))
        assertEquals(Symbol.Type.STT_GNU_IFUNC, Symbol.Type.fromInfo(0x1a))
        assertEquals(Symbol.Type.UNKNOWN, Symbol.Type.fromInfo(0x1f))
    }

    @Test
    fun `bind covers every ELF symbol binding value`() {
        assertEquals(Symbol.Bind.STB_LOCAL, Symbol.Bind.fromInfo(0x02))
        assertEquals(Symbol.Bind.STB_WEAK, Symbol.Bind.fromInfo(0x22))
        assertEquals(Symbol.Bind.STB_GNU_UNIQUE, Symbol.Bind.fromInfo(0xa1))
        assertEquals(Symbol.Bind.UNKNOWN, Symbol.Bind.fromInfo(0xf2))
    }
}
