package com.kyhsgeekcode.disassembler

import androidx.compose.ui.semantics.SemanticsActions
import androidx.compose.ui.test.junit4.createAndroidComposeRule
import androidx.compose.ui.test.onAllNodesWithText
import androidx.compose.ui.test.onFirst
import androidx.compose.ui.test.onNodeWithTag
import androidx.compose.ui.test.performClick
import androidx.compose.ui.test.performScrollTo
import androidx.compose.ui.test.performSemanticsAction
import androidx.test.ext.junit.runners.AndroidJUnit4
import com.kyhsgeekcode.disassembler.ui.MainTestTags
import com.kyhsgeekcode.disassembler.ui.tabs.BinaryDisasmData
import com.kyhsgeekcode.disassembler.ui.tabs.BinaryTabData
import com.kyhsgeekcode.disassembler.ui.tabs.ShowDisasmClickMenu
import org.junit.Assert.assertEquals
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

    private fun openDisassembly(): BinaryDisasmData {
        stubSampleLibraryImport("disassembly.so")
        val viewModel = composeRule.importAndOpenSampleLibrary()
        composeRule.onNodeWithTag(MainTestTags.BINARY_TAB_DISASSEMBLY).performScrollTo().performClick()
        composeRule.waitForIdle()
        return (viewModel.getCurrentTabData() as BinaryTabData).disasmData
    }
}
