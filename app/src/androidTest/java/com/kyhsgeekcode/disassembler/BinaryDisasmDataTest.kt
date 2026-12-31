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

    private fun withDisassembly(block: (BinaryDisasmData) -> Unit) {
        val library = cacheFile("disassembly.so")
        InstrumentationRegistry.getInstrumentation().context.assets.open("elf/libsymbols.so").use { input ->
            library.outputStream().use { input.copyTo(it) }
        }
        // MainActivity loads the native library.
        ActivityScenario.launch(MainActivity::class.java).use {
            AbstractFile.createInstance(library).use { file ->
                val handle = MainActivity.Open(CS_ARCH_ARM64, 0)
                val data = BinaryDisasmData(file, handle)
                runBlocking { data.prepare() }
                block(data)
            }
        }
    }

    private fun cacheFile(name: String): File =
        ApplicationProvider.getApplicationContext<Context>().cacheDir.resolve(name)
}
