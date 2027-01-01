package com.kyhsgeekcode.disassembler

import android.content.Context
import androidx.test.core.app.ApplicationProvider
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import com.kyhsgeekcode.disassembler.files.PEFile
import nl.lxtreme.binutils.elf.MachineType
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import java.nio.ByteBuffer
import java.nio.ByteOrder

@RunWith(AndroidJUnit4::class)
class PEFileTest {
    @Test
    fun codeSection_startsAtItsPositionInTheFile() {
        val file = open("exports-x86_64.dll")

        assertEquals(MachineType.x86_64, file.machineType)
        assertEquals(0x400L, file.codeSectionBase)
        assertEquals(0x600L, file.codeSectionLimit)
        assertEquals(0x180001000L, file.codeVirtAddr)
        assertEquals(0x11111111, file.returnValueAt(file.codeVirtAddr))
    }

    @Test
    fun codeSection_startsAtItsPositionIn32BitFile() {
        val file = open("exports-i386.dll")

        assertEquals(MachineType.i386, file.machineType)
        assertEquals(0x400L, file.codeSectionBase)
        assertEquals(0x10001000L, file.codeVirtAddr)
        assertEquals(0x11111111, file.returnValueAt(file.codeVirtAddr))
    }

    @Test
    fun exports_haveTheAddressesOfTheirFunctions() {
        for (name in listOf("exports-x86_64.dll", "exports-i386.dll")) {
            val file = open(name)

            assertEquals(
                name,
                listOf("first", "Ordinal 7", "third", "call_imports"),
                file.exportSymbols.map { it.name }
            )
            assertEquals(
                name,
                listOf(0x11111111, 0x22222222, 0x33333333),
                file.exportSymbols.take(3).map { file.returnValueAt(it.st_value) }
            )
            assertTrue(name, file.exportSymbols.all { it.type == Symbol.Type.STT_FUNC })
        }
    }

    @Test
    fun imports_areAllListedFor64BitFile() {
        val file = open("exports-x86_64.dll")

        assertEquals(
            listOf("import_one", "Ordinal 7", "import_two"),
            file.importSymbols.map { it.name }
        )
        assertEquals(
            listOf(0x1800020f0L, 0x1800020f8L, 0x180002100L),
            file.importSymbols.map { it.address }
        )
        assertTrue(file.importSymbols.all { it.owner == "imported.dll" })
    }

    @Test
    fun imports_areAllListedFor32BitFile() {
        val file = open("exports-i386.dll")

        assertEquals(
            listOf("import_one", "Ordinal 7", "import_two"),
            file.importSymbols.map { it.name }
        )
        assertEquals(
            listOf(0x100020dcL, 0x100020e0L, 0x100020e4L),
            file.importSymbols.map { it.address }
        )
    }

    @Test
    fun fileWithoutImports_isParsed() {
        val file = open("exports-x86_64.dll") { content ->
            // The import table is the second data directory of the 64-bit optional header.
            val optionalHeader = content.getInt(0x3c) + 24
            content.putLong(optionalHeader + 112 + 8, 0)
        }

        assertTrue(file.importSymbols.isEmpty())
        assertEquals("first", file.exportSymbols.first().name)
    }

    @Test
    fun details_showWhereTheCodeAndTheEntryPointAre() {
        val file = open("exports-x86_64.dll") { content ->
            // AddressOfEntryPoint
            content.putInt(content.getInt(0x3c) + 24 + 16, 0x1020)
        }

        assertEquals(0x180001020L, file.entryPoint)
        val details = file.toString().lines()
        val context = ApplicationProvider.getApplicationContext<Context>()
        assertTrue(details.contains(context.getString(R.string.FoffsEP) + "420"))
        assertTrue(details.contains(context.getString(R.string.VAofCS) + "180001000"))
        assertTrue(details.contains(context.getString(R.string.VAofCSE) + "180001200"))
        assertTrue(details.contains(context.getString(R.string.VAofEP) + "180001020"))
    }

    private fun open(name: String, edit: (ByteBuffer) -> Unit = {}): PEFile {
        val content = InstrumentationRegistry.getInstrumentation().context.assets
            .open("pe/$name").use { it.readBytes() }
        edit(ByteBuffer.wrap(content).order(ByteOrder.LITTLE_ENDIAN))
        val cacheDir = ApplicationProvider.getApplicationContext<Context>().cacheDir
        return PEFile(cacheDir.resolve(name).apply { writeBytes(content) }, content)
    }

    /** Returns N of the `mov eax, N` instruction at the given virtual address. */
    private fun PEFile.returnValueAt(address: Long): Int {
        val offset = (address - codeVirtAddr + codeSectionBase).toInt()
        val code = ByteBuffer.wrap(getBinaryContents()).order(ByteOrder.LITTLE_ENDIAN)
        assertEquals(0xb8, code.get(offset).toInt() and 0xff)
        return code.getInt(offset + 1)
    }
}
