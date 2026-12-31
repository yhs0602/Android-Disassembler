package com.kyhsgeekcode.disassembler

import androidx.compose.ui.test.junit4.createAndroidComposeRule
import androidx.compose.ui.test.onAllNodesWithText
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.performClick
import androidx.lifecycle.ViewModelProvider
import androidx.test.ext.junit.runners.AndroidJUnit4
import com.kyhsgeekcode.disassembler.ui.TabKind
import com.kyhsgeekcode.disassembler.ui.tabs.StringTabData
import com.kyhsgeekcode.disassembler.viewmodel.MainViewModel
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.rules.RuleChain
import org.junit.runner.RunWith

@OptIn(ExperimentalUnsignedTypes::class)
@RunWith(AndroidJUnit4::class)
class MainActivityStringSearchFlowTest {
    private val composeRule = createAndroidComposeRule<MainActivity>()

    @get:Rule
    val rules: RuleChain = RuleChain.outerRule(ProjectStateCleanupRule())
        .around(PowerUserModePreferenceRule(powerUserModeEnabled = false))
        .around(InstrumentationIntentsRule())
        .around(composeRule)

    @Test
    fun search_withDefaultLengths_showsStringsOfTheOpenFile() {
        stubSampleLibraryImport("search.so")
        val viewModel = composeRule.importAndOpenSampleLibrary()

        searchWithDefaults(viewModel)

        assertStringsAreShown(viewModel)
    }

    @Test
    fun search_fromHexTab_showsStringsOfTheSameFile() {
        stubSampleLibraryImport("search-hex.so")
        val viewModel = composeRule.importAndOpenSampleLibrary()
        composeRule.runOnUiThread {
            viewModel.openAsHex()
            viewModel.setCurrentTabByIndex(viewModel.openedTabs.value.lastIndex)
        }

        searchWithDefaults(viewModel)

        assertStringsAreShown(viewModel)
    }

    @Test
    fun search_withoutOpenFile_saysWhatToDo() {
        val viewModel = ViewModelProvider(composeRule.activity)[MainViewModel::class.java]

        composeRule.runOnUiThread { viewModel.searchForStrings() }

        composeRule.onNodeWithText("Open a file in a tab first, then search in it.").assertExists()
    }

    private fun searchWithDefaults(viewModel: MainViewModel) {
        composeRule.runOnUiThread { viewModel.searchForStrings() }
        composeRule.onNodeWithText("Search").performClick()
        composeRule.waitForIdle()
    }

    private fun assertStringsAreShown(viewModel: MainViewModel) {
        val currentTab = viewModel.openedTabs.value[viewModel.currentTabIndex.value]
        assertTrue("Current tab: ${currentTab.title}", currentTab.tabKind is TabKind.FoundString)
        val tabData = viewModel.getTabData<StringTabData>(currentTab)
        composeRule.waitUntil(timeoutMillis = 5_000) { tabData.isDone.value }
        val firstString = tabData.strings.value.first().string
        assertEquals(true, composeRule.onAllNodesWithText(firstString).fetchSemanticsNodes().isNotEmpty())
    }
}
