package com.kyhsgeekcode.disassembler.files

import com.kyhsgeekcode.disassembler.Symbol
import java.util.TreeMap

/**
 * Tells which code of a 32-bit ARM file is Thumb code.
 *
 * Code between two known addresses is assumed to be like the code before it.
 */
class ThumbCodeMap internal constructor(
    symbols: List<Symbol>,
    entryPoint: Long = 0,
    armRange: LongRange = LongRange.EMPTY
) {
    private val isThumbByAddress = TreeMap<Long, Boolean>()

    init {
        // The lowest bit of a function address is set for Thumb functions.
        val functions = symbols.filter { it.type == Symbol.Type.STT_FUNC }.map { it.st_value }
        // Some linkers write an entry point without that bit, so functions come last to replace it.
        for (address in listOf(entryPoint) + functions) {
            if (address != 0L) {
                isThumbByAddress[address.withoutThumbBit()] = address != address.withoutThumbBit()
            }
        }
        // Files that are not stripped mark each change with a symbol such as "$t" or "$t.12".
        for (symbol in symbols) {
            when (symbol.name.substringBefore('.')) {
                "\$t" -> isThumbByAddress[symbol.st_value] = true
                "\$a" -> isThumbByAddress[symbol.st_value] = false
            }
        }
        if (!armRange.isEmpty()) {
            val end = armRange.last + 1
            val isThumbAfterRange = isThumbAt(end)
            isThumbByAddress.subMap(armRange.first, end).clear()
            isThumbByAddress[armRange.first] = false
            isThumbByAddress[end] = isThumbAfterRange
        }
    }

    fun isThumbAt(address: Long): Boolean =
        (isThumbByAddress.floorEntry(address) ?: isThumbByAddress.firstEntry())?.value ?: false

    /** Returns the first address after [address] where the kind of code changes, or null if none. */
    fun nextChangeAfter(address: Long): Long? {
        val isThumb = isThumbAt(address)
        return isThumbByAddress.tailMap(address, false).entries.firstOrNull { it.value != isThumb }?.key
    }
}

internal fun Long.withoutThumbBit(): Long = this and 1L.inv()
