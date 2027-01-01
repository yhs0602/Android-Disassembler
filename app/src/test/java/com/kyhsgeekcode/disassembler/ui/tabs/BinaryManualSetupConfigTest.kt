package com.kyhsgeekcode.disassembler.ui.tabs

import com.kyhsgeekcode.disassembler.R
import nl.lxtreme.binutils.elf.MachineType
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertTrue

class BinaryManualSetupConfigTest {
    @Test
    fun `requiresDisassemblyReload is false when config is unchanged`() {
        val before = BinaryManualSetupConfig(
            codeSectionBase = 0x10,
            codeSectionLimit = 0x20,
            entryPoint = 0x12,
            codeVirtAddr = 0x1000,
            machineType = MachineType.i386
        )

        assertFalse(requiresDisassemblyReload(before, before.copy()))
    }

    @Test
    fun `requiresDisassemblyReload is true when any setup field changes`() {
        val before = BinaryManualSetupConfig(
            codeSectionBase = 0x10,
            codeSectionLimit = 0x20,
            entryPoint = 0x12,
            codeVirtAddr = 0x1000,
            machineType = MachineType.i386
        )

        assertTrue(requiresDisassemblyReload(before, before.copy(machineType = MachineType.x86_64)))
        assertTrue(requiresDisassemblyReload(before, before.copy(codeSectionBase = 0x11)))
        assertTrue(requiresDisassemblyReload(before, before.copy(codeSectionLimit = 0x21)))
        assertTrue(requiresDisassemblyReload(before, before.copy(entryPoint = 0x13)))
        assertTrue(requiresDisassemblyReload(before, before.copy(codeVirtAddr = 0x2000)))
    }

    private val input = BinaryManualSetupInput(
        codeSectionBase = "10",
        codeSectionLimit = "20",
        entryPoint = "0",
        codeVirtAddr = "1000",
        machineType = MachineType.i386
    )

    @Test
    fun `input is read as hexadecimal numbers`() {
        assertEquals(
            BinaryManualSetupResult.Valid(
                BinaryManualSetupConfig(0x10, 0x20, 0, 0x1000, MachineType.i386)
            ),
            input.toConfig(fileLength = 0x100)
        )
    }

    @Test
    fun `addresses that use all 64 bits are kept`() {
        val config = BinaryManualSetupConfig(0x10, 0x20, 0, -0x7ff8000000, MachineType.AARCH64)

        val kernelInput = BinaryManualSetupInput.from(config)

        assertEquals("ffffff8008000000", kernelInput.codeVirtAddr)
        assertEquals(BinaryManualSetupResult.Valid(config), kernelInput.toConfig(fileLength = 0x100))
    }

    @Test
    fun `an empty or too long number is reported`() {
        val invalid = BinaryManualSetupResult.Invalid(R.string.setup_invalid_address)

        assertEquals(invalid, input.copy(codeSectionBase = "").toConfig(0x100))
        assertEquals(invalid, input.copy(codeSectionLimit = "").toConfig(0x100))
        assertEquals(invalid, input.copy(entryPoint = "").toConfig(0x100))
        assertEquals(invalid, input.copy(codeVirtAddr = "12345678901234567").toConfig(0x100))
    }

    @Test
    fun `a code section outside the file is reported`() {
        val invalid = BinaryManualSetupResult.Invalid(R.string.setup_invalid_code_section)

        assertEquals(invalid, input.toConfig(fileLength = 0x10))
        assertEquals(invalid, input.copy(codeSectionLimit = "f").toConfig(0x100))
    }
}
