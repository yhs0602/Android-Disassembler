package com.kyhsgeekcode.disassembler

import androidx.compose.ui.test.assertIsDisplayed
import androidx.compose.ui.test.assertIsEnabled
import androidx.compose.ui.test.junit4.createAndroidComposeRule
import androidx.compose.ui.test.onNodeWithTag
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.performClick
import androidx.compose.ui.test.performScrollTo
import androidx.compose.ui.test.performTextInput
import androidx.compose.ui.test.performTextReplacement
import androidx.test.ext.junit.runners.AndroidJUnit4
import com.kyhsgeekcode.disassembler.files.AbstractFile
import com.kyhsgeekcode.disassembler.ui.MainTestTags
import com.kyhsgeekcode.disassembler.ui.tabs.BinaryTabData
import com.kyhsgeekcode.disassembler.ui.tabs.DataResult
import com.kyhsgeekcode.disassembler.viewmodel.MainViewModel
import nl.lxtreme.binutils.elf.MachineType
import org.junit.Assert.assertEquals
import org.junit.Rule
import org.junit.Test
import org.junit.rules.RuleChain
import org.junit.runner.RunWith

private const val CS_ARCH_X86 = 3
private const val ELF_MACHINE_OFFSET = 18
private const val EM_MICROBLAZE: Byte = 189.toByte()

@RunWith(AndroidJUnit4::class)
class MainActivitySetupOverrideFlowTest {
    private val composeRule = createAndroidComposeRule<MainActivity>()

    @get:Rule
    val rules: RuleChain = RuleChain.outerRule(ProjectStateCleanupRule())
        .around(PowerUserModePreferenceRule(powerUserModeEnabled = false))
        .around(InstrumentationIntentsRule())
        .around(composeRule)

    @Test
    fun choosingArchitecture_changesTheDisassembly() {
        stubSampleLibraryImport("setup.so")
        val data = openBinaryTab()

        overrideArchitecture(data, MachineType.x86_64)

        assertEquals(MachineType.x86_64, data.file.machineType)
        assertEquals(CS_ARCH_X86, data.disasmData!!.getItem(0).disasmResult.arch)
    }

    @Test
    fun invalidAddress_showsAMessageAndCanBeCorrected() {
        stubSampleLibraryImport("setup.so")
        val data = openBinaryTab()
        val codeBase = data.file.codeSectionBase
        composeRule.onNodeWithTag(MainTestTags.SETUP_OVERRIDE_BUTTON).performScrollTo().performClick()

        composeRule.onNodeWithTag(MainTestTags.SETUP_CODE_BASE_FIELD).performTextReplacement("")
        finishSetup()

        val message = composeRule.activity.getString(R.string.setup_invalid_address)
        composeRule.onNodeWithText(message).performScrollTo().assertIsDisplayed()
        assertEquals(codeBase, data.file.codeSectionBase)

        val newCodeBase = codeBase + 4
        composeRule.onNodeWithTag(MainTestTags.SETUP_CODE_BASE_FIELD)
            .performTextInput(newCodeBase.toString(16))
        finishSetup()

        composeRule.onNodeWithText(message).assertDoesNotExist()
        assertEquals(newCodeBase, data.file.codeSectionBase)
        composeRule.onNodeWithTag(MainTestTags.SETUP_OVERRIDE_BUTTON).assertIsEnabled()
    }

    @Test
    fun unsupportedArchitecture_canBeOverridden() {
        stubSampleLibraryImport("setup.so") { it[ELF_MACHINE_OFFSET] = EM_MICROBLAZE }
        val data = openBinaryTab()

        composeRule.onNodeWithTag(MainTestTags.BINARY_TAB_DISASSEMBLY).performScrollTo().performClick()
        composeRule.onNodeWithText(composeRule.activity.getString(R.string.disassembly_unsupported))
            .assertIsDisplayed()

        composeRule.onNodeWithTag(MainTestTags.BINARY_TAB_OVERVIEW).performScrollTo().performClick()
        overrideArchitecture(data, MachineType.AARCH64)

        assertEquals(data.file.codeVirtAddr, data.disasmData!!.getItem(0).disasmResult.address)
    }

    private val BinaryTabData.file: AbstractFile
        get() = (parsedFile.value as DataResult.Success).data

    private fun openBinaryTab(): BinaryTabData {
        val viewModel: MainViewModel = composeRule.importAndOpenSampleLibrary()
        return viewModel.getCurrentTabData() as BinaryTabData
    }

    private fun overrideArchitecture(data: BinaryTabData, machineType: MachineType) {
        composeRule.onNodeWithTag(MainTestTags.SETUP_OVERRIDE_BUTTON).performScrollTo().performClick()
        composeRule.onNodeWithTag(MainTestTags.SETUP_ARCHITECTURE_LIST).performScrollTo().performClick()
        composeRule.onNodeWithText(machineType.toString()).performScrollTo().performClick()
        finishSetup()
        composeRule.waitForDisassembly(data)
    }

    private fun finishSetup() {
        composeRule.onNodeWithTag(MainTestTags.SETUP_FINISH_BUTTON).performScrollTo().performClick()
        composeRule.waitForIdle()
    }
}
