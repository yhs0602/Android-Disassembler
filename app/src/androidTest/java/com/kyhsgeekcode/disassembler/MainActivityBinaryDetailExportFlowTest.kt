package com.kyhsgeekcode.disassembler

import android.content.Intent
import androidx.compose.ui.test.junit4.createAndroidComposeRule
import androidx.compose.ui.test.onAllNodesWithTag
import androidx.compose.ui.test.onNodeWithTag
import androidx.compose.ui.test.performClick
import androidx.lifecycle.ViewModelProvider
import androidx.test.espresso.intent.Intents.intending
import androidx.test.espresso.intent.matcher.IntentMatchers.hasAction
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import com.kyhsgeekcode.disassembler.project.ProjectManager
import com.kyhsgeekcode.disassembler.ui.FileDrawerTreeItem
import com.kyhsgeekcode.disassembler.ui.MainTestTags
import com.kyhsgeekcode.disassembler.viewmodel.MainViewModel
import org.hamcrest.CoreMatchers.allOf
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.rules.RuleChain
import org.junit.runner.RunWith

@RunWith(AndroidJUnit4::class)
class MainActivityBinaryDetailExportFlowTest {
    private val projectCleanupRule = ProjectStateCleanupRule()
    private val preferenceRule = PowerUserModePreferenceRule(powerUserModeEnabled = false)
    private val intentsRule = InstrumentationIntentsRule()
    private val composeRule = createAndroidComposeRule<MainActivity>()

    @get:Rule
    val rules: RuleChain = RuleChain.outerRule(projectCleanupRule)
        .around(preferenceRule)
        .around(intentsRule)
        .around(composeRule)

    @Test
    fun saveDetailsResult_writesTextDocument() {
        stubSafImport("detail-export-source.so")
        val (outputFile, createDocumentResult) = createCreateDocumentResult("binary-details.txt")
        intending(allOf(hasAction(Intent.ACTION_CREATE_DOCUMENT))).respondWith(createDocumentResult)

        openProjectAndDetailTab()
        composeRule.onNodeWithTag(MainTestTags.SAVE_DETAILS_BUTTON).performClick()

        composeRule.waitUntil(timeoutMillis = 5_000) {
            outputFile.length() > 0L
        }

        assertTrue(outputFile.readText().startsWith("File Size:"))
    }

    @Test
    fun saveDetailsCancel_keepsProjectOpen() {
        stubSafImport("detail-export-cancel-source.so")
        intending(allOf(hasAction(Intent.ACTION_CREATE_DOCUMENT))).respondWith(createCanceledActivityResult())

        openProjectAndDetailTab()
        composeRule.onNodeWithTag(MainTestTags.SAVE_DETAILS_BUTTON).performClick()
        composeRule.waitForIdle()

        composeRule.onNodeWithTag(MainTestTags.SAVE_DETAILS_BUTTON).assertExists()
        assertNotNull(ProjectManager.currentProject)
    }

    private fun stubSafImport(displayName: String) {
        intending(
            allOf(
                hasAction(Intent.ACTION_OPEN_DOCUMENT)
            )
        ).respondWith(
            createOpenDocumentResult(
                displayName = displayName,
                content = InstrumentationRegistry.getInstrumentation().context.assets
                    .open("elf/libsymbols.so").use { it.readBytes() }
            )
        )
    }

    private fun openProjectAndDetailTab() {
        composeRule.onNodeWithTag(MainTestTags.IMPORT_SAF_BUTTON).performClick()
        composeRule.waitUntil(timeoutMillis = 5_000) {
            composeRule.onAllNodesWithTag(MainTestTags.EXPORT_PROJECT_BUTTON)
                .fetchSemanticsNodes().isNotEmpty()
        }
        // Importing only opens the project overview, so open the imported file like the drawer does.
        composeRule.runOnUiThread {
            val viewModel = ViewModelProvider(composeRule.activity)[MainViewModel::class.java]
            val importedFile = ProjectManager.currentProject!!.sourceFile
            viewModel.onOpenDrawerItem(FileDrawerTreeItem(importedFile, 0))
            viewModel.setCurrentTabByIndex(viewModel.openedTabs.value.lastIndex)
        }
        composeRule.waitUntil(timeoutMillis = 5_000) {
            composeRule.onAllNodesWithTag(MainTestTags.BINARY_TAB_DETAIL)
                .fetchSemanticsNodes().isNotEmpty()
        }
        composeRule.onNodeWithTag(MainTestTags.BINARY_TAB_DETAIL).performClick()
        composeRule.onNodeWithTag(MainTestTags.SAVE_DETAILS_BUTTON).assertExists()
    }
}
