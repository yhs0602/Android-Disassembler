package com.kyhsgeekcode.disassembler

import androidx.test.ext.junit.runners.AndroidJUnit4
import com.kyhsgeekcode.disassembler.project.ProjectManager
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import java.io.File

@RunWith(AndroidJUnit4::class)
class ProjectImportSafetyTest {
    @get:Rule
    val projectCleanupRule = ProjectStateCleanupRule()

    @Test
    fun import_withUnsafeProjectName_keepsOtherProjects() {
        val otherProjectFile = ProjectManager.rootdir.resolve("Other/original/work.bin")
        otherProjectFile.parentFile!!.mkdirs()
        otherProjectFile.writeText("keep me")

        for (unsafeName in listOf("", " ", ".", "..", "/", "../")) {
            val project = ProjectManager.import(createProjectArchiveFixture(unsafeName))

            assertTrue("Import named '$unsafeName' deleted another project", otherProjectFile.isFile)
            assertEquals(
                "Import named '$unsafeName' must get its own folder",
                ProjectManager.rootdir.canonicalFile,
                File(project.sourceFilePath).parentFile!!.canonicalFile.parentFile
            )
            assertEquals("fixture-binary", File(project.sourceFilePath).readText())
        }
    }

    @Test
    fun import_withOrdinaryName_keepsProjectImportedWithUnsafeName() {
        val unnamedProject = ProjectManager.import(createProjectArchiveFixture(""))
        val analysisFile = File(unnamedProject.sourceFilePath).resolveSibling("analysis.txt")
        analysisFile.writeText("keep me")

        ProjectManager.import(createProjectArchiveFixture("unnamed_1"))

        assertTrue(analysisFile.isFile)
    }
}
