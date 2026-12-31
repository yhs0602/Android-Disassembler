package com.kyhsgeekcode.disassembler

import android.content.Context
import androidx.test.core.app.ApplicationProvider
import androidx.test.ext.junit.runners.AndroidJUnit4
import com.kyhsgeekcode.disassembler.project.ProjectManager
import com.kyhsgeekcode.disassembler.project.models.ProjectModel
import com.kyhsgeekcode.disassembler.project.models.ProjectType
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotEquals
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

    @Test
    fun import_withExistingName_keepsExistingProject() {
        val firstProject = ProjectManager.import(createProjectArchiveFixture())
        val analysisFile = File(firstProject.generatedFolder).resolve("analysis.txt")
        analysisFile.parentFile!!.mkdirs()
        analysisFile.writeText("keep me")

        val secondProject = ProjectManager.import(createProjectArchiveFixture())

        assertEquals("keep me", analysisFile.readText())
        assertEquals("ArchiveFixture", firstProject.name)
        assertEquals("ArchiveFixture (2)", secondProject.name)
        assertEquals("fixture-binary", File(secondProject.sourceFilePath).readText())
    }

    @Test
    fun newProject_withExistingName_keepsExistingProject() {
        val firstProject = newProjectWithContent("first")

        val secondProject = newProjectWithContent("second")

        assertEquals("first", File(firstProject.sourceFilePath).readText())
        assertEquals("second", File(secondProject.sourceFilePath).readText())
        assertEquals("app.bin (2)", secondProject.name)
    }

    @Test
    fun newProject_ofSameFile_usesExistingProject() {
        newProjectWithContent("first")
        val secondProject = newProjectWithContent("second")

        val reopenedProject = newProjectWithContent("second")

        assertEquals(secondProject.sourceFilePath, reopenedProject.sourceFilePath)
        assertEquals(2, ProjectManager.rootdir.list()!!.size)
    }

    @Test
    fun newProject_withoutCopy_keepsProjectOfAnotherFileWithTheSameName() {
        val firstProject = newProjectWithoutCopy("first")

        val secondProject = newProjectWithoutCopy("second")
        val reopenedProject = newProjectWithoutCopy("first")

        assertEquals("app.bin", firstProject.name)
        assertEquals("app.bin (2)", secondProject.name)
        assertNotEquals(firstProject.generatedFolder, secondProject.generatedFolder)
        assertEquals(firstProject.generatedFolder, reopenedProject.generatedFolder)
        assertEquals(2, ProjectManager.rootdir.list()!!.size)
    }

    private fun newProjectWithoutCopy(folder: String): ProjectModel {
        val source = ApplicationProvider.getApplicationContext<Context>()
            .cacheDir.resolve("androidTest/$folder/app.bin")
        source.parentFile!!.mkdirs()
        source.writeText("same")
        return ProjectManager.newProject(source, ProjectType.UNKNOWN, source.name, copy = false)
    }

    private fun newProjectWithContent(content: String): ProjectModel {
        val source = ApplicationProvider.getApplicationContext<Context>()
            .cacheDir.resolve("androidTest/app.bin")
        source.parentFile!!.mkdirs()
        source.writeText(content)
        return ProjectManager.newProject(source, ProjectType.UNKNOWN, source.name)
    }
}
