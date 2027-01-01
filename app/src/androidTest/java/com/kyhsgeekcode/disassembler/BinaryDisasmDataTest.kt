package com.kyhsgeekcode.disassembler

import android.content.Context
import androidx.test.core.app.ActivityScenario
import androidx.test.core.app.ApplicationProvider
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import com.kyhsgeekcode.disassembler.files.AbstractFile
import com.kyhsgeekcode.disassembler.files.RawFile
import com.kyhsgeekcode.disassembler.ui.tabs.BinaryDisasmData
import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import java.io.File

private const val CS_ARCH_ARM = 0
private const val CS_ARCH_ARM64 = 1
private const val CS_ARCH_X86 = 3
private const val CS_MODE_64 = 1 shl 3

@RunWith(AndroidJUnit4::class)
class BinaryDisasmDataTest {
    @Test
    fun jumpto_rejectsAddressesOutsideTheFile() {
        withDisassembly { data ->
            val file = data.file
            val firstAddress = file.codeVirtAddr - file.codeSectionBase
            val endAddress = firstAddress + file.getBinaryLength()

            assertFalse(data.jumpto(0))
            assertFalse(data.jumpto(firstAddress - 4))
            assertFalse(data.jumpto(endAddress))
            assertTrue(data.jumpto(endAddress - 4))
            // Code can come before .text, such as the PLT.
            assertTrue(data.jumpto(file.codeVirtAddr - 4))
        }
    }

    @Test
    fun returnJump_goesBackToTheFirstAddress() {
        withDisassembly { data ->
            val start = data.file.codeVirtAddr
            assertTrue(data.jumpto(start + 8))

            data.returnJump()

            assertEquals(start, data.currentAddress.value)
            assertEquals(start, data.getItem(0).disasmResult.address)
            assertTrue(data.backstack.isEmpty())
        }
    }

    @Test
    fun loadMore_stopsAtTheEndOfTheFile() {
        withDisassembly { data ->
            val file = data.file
            val itemCount = data.itemCount.value

            data.loadMore(itemCount, file.codeVirtAddr - file.codeSectionBase + file.getBinaryLength() + 4)

            assertEquals(itemCount, data.itemCount.value)
        }
    }

    @Test
    fun thumbAndArmFunctions_areDisassembledInTheirOwnMode() {
        withDisassembly("elf/libthumb.so", CS_ARCH_ARM) { data ->
            assertEquals(
                listOf(
                    "12e4 add.w", "12e8 adds", "12ea bx", // thumb_first
                    "12ec add", "12f0 add", "12f4 bx", // arm_function
                    "12f8 push", "12fa mov", "12fc blx", "1300 adds", "1302 pop", // thumb_calls_import
                    "1304 push", "1308 mov", "130c bl", "1310 add", "1314 pop", // arm_calls_import
                    "1318 rsb", "131c adds", "131e bx", // thumb_last
                    "1320 str" // .plt, which is always ARM
                ),
                data.instructions(20)
            )
        }
    }

    @Test
    fun loadMore_keepsTheThumbMode() {
        withDisassembly("elf/libthumb.so", CS_ARCH_ARM) { data ->
            data.loadMore(0, 0x12fa)

            assertEquals(listOf("12fa mov", "12fc blx"), data.instructions(2))
        }
    }

    @Test
    fun jumpto_acceptsTheAddressesOfThumbSymbols() {
        withDisassembly("elf/libthumb.so", CS_ARCH_ARM) { data ->
            val symbol = data.file.exportSymbols.first { it.name == "thumb_calls_import" }
            assertEquals(0x12f9L, symbol.st_value)

            assertTrue(data.jumpto(symbol.st_value))

            assertEquals(listOf("12f8 push", "12fa mov"), data.instructions(2))
            assertEquals("thumb_calls_import", data.getItem(0).comments)
        }
    }

    @Test
    fun calls_showTheImportedFunctionOnArm() {
        withDisassembly("elf/libthumb.so", CS_ARCH_ARM) { data ->
            assertEquals(
                listOf("12fc blx strlen@plt", "130c bl strlen@plt"),
                data.callsToImports()
            )
        }
    }

    @Test
    fun calls_showTheImportedFunctionOnArm64() {
        withDisassembly { data ->
            assertTrue(data.callsToImports().any { it.endsWith("bl strlen@plt") })
        }
    }

    private fun BinaryDisasmData.instructions(count: Int): List<String> =
        (0 until count).map { getItem(it) }.map { "${it.address} ${it.instruction}" }

    private fun BinaryDisasmData.callsToImports(): List<String> =
        (0 until itemCount.value).map { getItem(it) }
            .filter { it.comments.endsWith("@plt") }
            .map { "${it.address} ${it.instruction} ${it.comments}" }

    @Test
    fun disassembly_worksAfterAnotherOneIsClosed() {
        val other = MainActivity.Open(CS_ARCH_ARM64, 0)
        withDisassembly { data ->
            MainActivity.Finalize(other)

            assertTrue(data.jumpto(data.file.codeVirtAddr + 8))
            assertTrue(data.itemCount.value > 0)
        }
    }

    @Test
    fun disassembly_worksAfterTheActivityIsRecreated() {
        withDisassembly { data ->
            ActivityScenario.launch(MainActivity::class.java).use { it.recreate() }

            assertTrue(data.jumpto(data.file.codeVirtAddr + 8))
            assertTrue(data.itemCount.value > 0)
        }
    }

    @Test
    fun jumpTargets_areRightWhileAnotherArchitectureIsOpen() {
        withDisassembly { data ->
            val targets = data.jumpTargets()
            assertTrue(targets.any { it != 0L })

            MainActivity.Open(CS_ARCH_X86, CS_MODE_64)
            data.jumpto(data.file.codeVirtAddr)

            assertEquals(targets, data.jumpTargets())
        }
    }

    @Test
    fun open_reportsUnsupportedModes() {
        assertEquals(-1, MainActivity.Open(CS_ARCH_ARM64, CS_MODE_64))
    }

    private fun BinaryDisasmData.jumpTargets(): List<Long> =
        (0 until itemCount.value).map { getItem(it).disasmResult.jumpOffset }

    @Test
    fun createInstance_opensCorruptPeAsRawFile() {
        val content = "MZ".encodeToByteArray() + ByteArray(200) { 0x7F }
        val corruptPe = cacheFile("corrupt.exe").apply { writeBytes(content) }

        val parsedFile = AbstractFile.createInstance(corruptPe)

        assertTrue(parsedFile is RawFile)
        assertEquals(content.size.toLong(), parsedFile.getBinaryLength())
        assertTrue(parsedFile.toString().contains("File Size:"))
    }

    private fun withDisassembly(
        asset: String = "elf/libsymbols.so",
        architecture: Int = CS_ARCH_ARM64,
        block: (BinaryDisasmData) -> Unit
    ) {
        val library = cacheFile("disassembly.so")
        InstrumentationRegistry.getInstrumentation().context.assets.open(asset).use { input ->
            library.outputStream().use { input.copyTo(it) }
        }
        // MainActivity loads the native library.
        ActivityScenario.launch(MainActivity::class.java).use {
            AbstractFile.createInstance(library).use { file ->
                val handle = MainActivity.Open(architecture, 0)
                val data = BinaryDisasmData(file, handle)
                runBlocking { data.prepare() }
                block(data)
            }
        }
    }

    private fun cacheFile(name: String): File =
        ApplicationProvider.getApplicationContext<Context>().cacheDir.resolve(name)
}
