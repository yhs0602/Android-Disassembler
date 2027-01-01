package com.kyhsgeekcode.disassembler

import android.content.Context
import android.content.Intent
import android.os.Handler
import android.os.Looper
import androidx.activity.compose.setContent
import androidx.compose.foundation.clickable
import androidx.compose.material3.Text
import androidx.compose.ui.Modifier
import androidx.compose.ui.test.assertIsDisplayed
import androidx.compose.ui.test.junit4.createAndroidComposeRule
import androidx.compose.ui.test.onAllNodesWithTag
import androidx.compose.ui.test.onAllNodesWithText
import androidx.compose.ui.test.onNodeWithTag
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.performClick
import androidx.lifecycle.ViewModelProvider
import androidx.test.core.app.ApplicationProvider
import androidx.test.ext.junit.runners.AndroidJUnit4
import com.kyhsgeekcode.disassembler.project.ProjectManager
import com.kyhsgeekcode.disassembler.ui.FileDrawerTreeItem
import com.kyhsgeekcode.disassembler.ui.MainTestTags
import com.kyhsgeekcode.disassembler.ui.components.TreeView
import com.kyhsgeekcode.disassembler.ui.tabs.BinaryTabData
import com.kyhsgeekcode.disassembler.viewmodel.MainViewModel
import com.kyhsgeekcode.filechooser.NewFileChooserActivity
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Rule
import org.junit.Test
import org.junit.rules.RuleChain
import org.junit.runner.RunWith
import java.io.ByteArrayOutputStream
import java.io.File
import java.util.zip.ZipEntry
import java.util.zip.ZipOutputStream

@RunWith(AndroidJUnit4::class)
class MainActivityLargeFileFlowTest {
    private val composeRule = createAndroidComposeRule<MainActivity>()

    @get:Rule
    val rules: RuleChain = RuleChain.outerRule(ProjectStateCleanupRule())
        .around(PowerUserModePreferenceRule(powerUserModeEnabled = false))
        .around(InstrumentationIntentsRule())
        .around(composeRule)

    private val context = ApplicationProvider.getApplicationContext<Context>()
    private lateinit var viewModel: MainViewModel

    @Before
    fun setUp() {
        viewModel = ViewModelProvider(composeRule.activity)[MainViewModel::class.java]
    }

    @Test
    fun importingFile_showsProgressWhileItIsCopied() {
        val uri = createIncomingContentUri("large.bin", byteArrayOf())
        val slowFile = SlowFile(context.filesDir.resolve("androidTest/input/large.bin"), byteArrayOf(1, 2, 3))

        postToMainThread { viewModel.onSelectIntent(Intent().putExtra("uri", uri)) }

        assertTrue(isMainThreadResponsive())
        composeRule.onNodeWithTag(MainTestTags.OPENING_PROJECT_DIALOG).assertIsDisplayed()

        slowFile.finish()
        composeRule.waitUntil(timeoutMillis = 5_000) {
            composeRule.onAllNodesWithTag(MainTestTags.EXPORT_PROJECT_BUTTON)
                .fetchSemanticsNodes().isNotEmpty()
        }
        composeRule.onNodeWithTag(MainTestTags.OPENING_PROJECT_DIALOG).assertDoesNotExist()
        assertEquals(3, ProjectManager.currentProject!!.sourceFile.length())
    }

    @Test
    fun importingFile_showsAMessageWhenItFails() {
        val uri = createIncomingContentUri("missing.bin", byteArrayOf())
        context.filesDir.resolve("androidTest/input/missing.bin").delete()

        postToMainThread { viewModel.onSelectIntent(Intent().putExtra("uri", uri)) }

        val message = context.getString(R.string.file_open_failed)
        composeRule.waitUntil(timeoutMillis = 5_000) {
            composeRule.onAllNodesWithText(message).fetchSemanticsNodes().isNotEmpty()
        }
        composeRule.onNodeWithText(context.getString(R.string.ok)).performClick()
        composeRule.onNodeWithText(message).assertDoesNotExist()
    }

    @Test
    fun openingBinary_showsThatItIsLoading() {
        val library = openProject("large.so")
        val drawerItem = FileDrawerTreeItem(library, 0)
        val slowFile = SlowFile(library, byteArrayOf(0))

        postToMainThread {
            viewModel.onOpenDrawerItem(drawerItem)
            viewModel.setCurrentTabByIndex(1)
        }

        assertTrue(isMainThreadResponsive())
        composeRule.onNodeWithText(context.getString(R.string.loading)).assertIsDisplayed()

        slowFile.finish()
        composeRule.waitForDisassembly(viewModel.getCurrentTabData() as BinaryTabData)
        composeRule.onNodeWithText(context.getString(R.string.loading)).assertDoesNotExist()
    }

    @Test
    fun openingBinary_showsAMessageWhenItFails() {
        val library = openProject("missing.so")
        val drawerItem = FileDrawerTreeItem(library, 0)
        library.delete()

        composeRule.runOnUiThread {
            viewModel.onOpenDrawerItem(drawerItem)
            viewModel.setCurrentTabByIndex(1)
        }

        waitForText(context.getString(R.string.file_open_failed))
    }

    @Test
    fun expandingArchive_showsThatItIsLoading() {
        val archive = openProject("large.zip")
        val slowFile = SlowFile(archive, zipOf("inside.txt"))

        composeRule.runOnUiThread {
            composeRule.activity.setContent {
                TreeView(FileDrawerTreeItem(archive, 0)) { node, _, handleExpand ->
                    Text(node.caption, Modifier.clickable(onClick = handleExpand))
                }
            }
        }
        composeRule.onNodeWithText("large.zip").performClick()

        assertTrue(isMainThreadResponsive())
        composeRule.onNodeWithText(context.getString(R.string.loading)).assertIsDisplayed()

        slowFile.finish()
        waitForText("inside.txt")
    }

    /** Opens a file that stays where it is, because the project folder cannot contain a [SlowFile]. */
    private fun openProject(name: String): File {
        val file = context.filesDir.resolve("androidTest/input/$name")
        file.parentFile!!.mkdirs()
        file.writeBytes(byteArrayOf(0))
        postToMainThread {
            viewModel.onSelectIntent(
                Intent().putExtra(NewFileChooserActivity.EXTRA_FILE_PATH, file.absolutePath)
            )
            viewModel.onCopy(false)
        }
        composeRule.waitUntil(timeoutMillis = 5_000) { viewModel.currentProject.value != null }
        composeRule.waitForIdle()
        return file
    }

    private fun waitForText(text: String) {
        composeRule.waitUntil(timeoutMillis = 5_000) {
            composeRule.onAllNodesWithText(text).fetchSemanticsNodes().isNotEmpty()
        }
    }

    private fun postToMainThread(action: () -> Unit) {
        Handler(Looper.getMainLooper()).post(action)
    }

    private fun zipOf(entryName: String): ByteArray {
        val output = ByteArrayOutputStream()
        ZipOutputStream(output).use { zip ->
            zip.putNextEntry(ZipEntry(entryName))
            zip.write("content".encodeToByteArray())
            zip.closeEntry()
        }
        return output.toByteArray()
    }
}
