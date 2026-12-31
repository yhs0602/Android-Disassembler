package com.kyhsgeekcode.disassembler

import android.content.Intent
import androidx.compose.ui.test.junit4.AndroidComposeTestRule
import androidx.compose.ui.test.onAllNodesWithTag
import androidx.compose.ui.test.onNodeWithTag
import androidx.compose.ui.test.performClick
import androidx.lifecycle.ViewModelProvider
import androidx.test.espresso.intent.Intents.intending
import androidx.test.espresso.intent.matcher.IntentMatchers.hasAction
import androidx.test.platform.app.InstrumentationRegistry
import com.kyhsgeekcode.disassembler.project.ProjectManager
import com.kyhsgeekcode.disassembler.ui.FileDrawerTreeItem
import com.kyhsgeekcode.disassembler.ui.MainTestTags
import com.kyhsgeekcode.disassembler.ui.tabs.BinaryTabData
import com.kyhsgeekcode.disassembler.ui.tabs.DataResult
import com.kyhsgeekcode.disassembler.viewmodel.MainViewModel

/** Makes the system file picker return a real ELF library called [displayName], changed by [edit]. */
fun stubSampleLibraryImport(displayName: String, edit: (ByteArray) -> Unit = {}) {
    intending(hasAction(Intent.ACTION_OPEN_DOCUMENT)).respondWith(
        createOpenDocumentResult(
            displayName = displayName,
            content = InstrumentationRegistry.getInstrumentation().context.assets
                .open("elf/libsymbols.so").use { it.readBytes() }.also(edit)
        )
    )
}

/** Imports the file from [stubSampleLibraryImport] and opens it in a tab. */
fun AndroidComposeTestRule<*, MainActivity>.importAndOpenSampleLibrary(): MainViewModel {
    onNodeWithTag(MainTestTags.IMPORT_SAF_BUTTON).performClick()
    waitUntil(timeoutMillis = 5_000) {
        onAllNodesWithTag(MainTestTags.EXPORT_PROJECT_BUTTON).fetchSemanticsNodes().isNotEmpty()
    }
    val viewModel = ViewModelProvider(activity)[MainViewModel::class.java]
    // Importing only opens the project overview, so open the imported file like the drawer does.
    runOnUiThread {
        val importedFile = ProjectManager.currentProject!!.sourceFile
        viewModel.onOpenDrawerItem(FileDrawerTreeItem(importedFile, 0))
        viewModel.setCurrentTabByIndex(viewModel.openedTabs.value.lastIndex)
    }
    waitForDisassembly(viewModel.getCurrentTabData() as BinaryTabData)
    return viewModel
}

/** Waits until the file in [data] is parsed and disassembled, or that has failed. */
fun AndroidComposeTestRule<*, MainActivity>.waitForDisassembly(data: BinaryTabData) {
    waitUntil(timeoutMillis = 5_000) { data.disassembly.value !is DataResult.Loading }
    waitForIdle()
}
