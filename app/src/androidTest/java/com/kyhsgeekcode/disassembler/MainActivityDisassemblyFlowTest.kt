package com.kyhsgeekcode.disassembler

import androidx.compose.ui.semantics.SemanticsActions
import androidx.compose.ui.test.assertIsDisplayed
import androidx.compose.ui.test.hasScrollToIndexAction
import androidx.compose.ui.test.junit4.createAndroidComposeRule
import androidx.compose.ui.test.onAllNodesWithText
import androidx.compose.ui.test.onFirst
import androidx.compose.ui.test.onNodeWithTag
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.performClick
import androidx.compose.ui.test.performScrollTo
import androidx.compose.ui.test.performScrollToIndex
import androidx.compose.ui.test.performSemanticsAction
import androidx.test.ext.junit.runners.AndroidJUnit4
import com.kyhsgeekcode.disassembler.ui.MainTestTags
import com.kyhsgeekcode.disassembler.ui.tabs.BinaryDisasmData
import com.kyhsgeekcode.disassembler.ui.tabs.BinaryTabData
import com.kyhsgeekcode.disassembler.ui.tabs.ShowDisasmClickMenu
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.rules.RuleChain
import org.junit.runner.RunWith

@RunWith(AndroidJUnit4::class)
class MainActivityDisassemblyFlowTest {
    private val composeRule = createAndroidComposeRule<MainActivity>()

    @get:Rule
    val rules: RuleChain = RuleChain.outerRule(ProjectStateCleanupRule())
        .around(PowerUserModePreferenceRule(powerUserModeEnabled = false))
        .around(InstrumentationIntentsRule())
        .around(composeRule)

    @Test
    fun scrolling_showsEachInstructionOnce() {
        val data = openDisassembly()
        assertAddressesIncrease(data)
        val initialCount = data.itemCount.value

        composeRule.onNode(hasScrollToIndexAction()).performScrollToIndex(initialCount)
        composeRule.waitForIdle()

        assertTrue("Nothing was loaded at the end of the list", data.itemCount.value > initialCount)
        assertAddressesIncrease(data)
    }

    @Test
    fun tappingInstruction_selectsThatInstruction() {
        val data = openDisassembly()
        // The operands are what can be tapped. Pick a row whose operands are unique on the screen.
        val rows = (0 until 10).map { data.getItem(it) }
        val tapped = rows.drop(2).first { row ->
            row.operands.isNotBlank() && rows.count { it.operands == row.operands } == 1
        }

        composeRule.onAllNodesWithText(tapped.operands).onFirst()
            .performSemanticsAction(SemanticsActions.OnClick)

        assertEquals(
            ShowDisasmClickMenu.Shown(tapped.disasmResult.address),
            data.showDisasmClickMenu.value
        )
    }

    @Test
    fun goingBackAfterJump_returnsToTheFirstInstruction() {
        val data = openDisassembly()
        val firstAddress = data.getItem(0).disasmResult.address

        composeRule.runOnUiThread {
            data.jumpto(data.getItem(5).disasmResult.address)
            data.returnJump()
        }
        composeRule.waitForIdle()

        assertEquals(firstAddress, data.getItem(0).disasmResult.address)
    }

    @Test
    fun jumping_showsTheTargetInstruction() {
        val data = openDisassembly()
        val target = data.getItem(150).disasmResult.address
        composeRule.onNode(hasScrollToIndexAction()).performScrollToIndex(60)
        composeRule.waitForIdle()

        composeRule.runOnUiThread { data.jumpto(target) }
        composeRule.waitForIdle()

        composeRule.onNodeWithText(target.toString(16)).assertIsDisplayed()
    }

    @Test
    fun goingBackAfterJump_returnsToTheInstructionsThatWereShown() {
        val data = openDisassembly()
        // The first item of the list is the header.
        val shown = data.getItem(60).disasmResult.address
        composeRule.onNode(hasScrollToIndexAction()).performScrollToIndex(data.itemCount.value)
        composeRule.waitForIdle()
        composeRule.onNode(hasScrollToIndexAction()).performScrollToIndex(61)
        composeRule.waitForIdle()

        composeRule.runOnUiThread {
            data.jumpto(data.getItem(0).disasmResult.address)
            data.returnJump()
        }
        composeRule.waitForIdle()

        assertEquals(shown, data.getItem(0).disasmResult.address)
        composeRule.onNodeWithText(shown.toString(16)).assertIsDisplayed()
    }

    private fun assertAddressesIncrease(data: BinaryDisasmData) {
        val addresses = (0 until data.itemCount.value).map { data.positionToAddress[it] }
        assertEquals(addresses.distinct().sorted(), addresses)
    }

    private fun openDisassembly(): BinaryDisasmData {
        stubSampleLibraryImport("disassembly.so")
        val viewModel = composeRule.importAndOpenSampleLibrary()
        composeRule.onNodeWithTag(MainTestTags.BINARY_TAB_DISASSEMBLY).performScrollTo().performClick()
        composeRule.waitForIdle()
        return (viewModel.getCurrentTabData() as BinaryTabData).disasmData!!
    }
}
