package com.kyhsgeekcode.disassembler

import com.kyhsgeekcode.disassembler.project.availableProjectName
import com.kyhsgeekcode.disassembler.project.computeProjectRelativePath
import com.kyhsgeekcode.disassembler.project.computeProjectRelativePathOrNull
import com.kyhsgeekcode.disassembler.project.importedProjectInfoFile
import com.kyhsgeekcode.disassembler.project.isProjectOf
import com.kyhsgeekcode.disassembler.project.relocateImportedProjectModel
import com.kyhsgeekcode.disassembler.project.resolveProjectDirectory
import com.kyhsgeekcode.disassembler.project.models.ProjectSourceDescriptor
import com.kyhsgeekcode.disassembler.project.models.ProjectSourceKind
import com.kyhsgeekcode.disassembler.project.models.ProjectModel
import kotlinx.serialization.encodeToString
import kotlinx.serialization.json.Json
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertThrows
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.io.TempDir
import java.io.File
import java.nio.file.Files

class ProjectManagerTest {
    @Test
    fun `resolveProjectDirectory keeps ordinary names`(@TempDir root: File) {
        root.resolve("libfoo.so").mkdirs()

        assertEquals(root.resolve("libfoo.so"), resolveProjectDirectory(root, "libfoo.so"))
        assertEquals(root.resolve("ab"), resolveProjectDirectory(root, "a/b"))
    }

    @Test
    fun `resolveProjectDirectory gives unsafe names a new folder inside the root`(@TempDir root: File) {
        for (unsafeName in listOf("", " ", ".", "..", "/", "../", "???")) {
            val directory = resolveProjectDirectory(root, unsafeName)

            assertEquals(root.canonicalFile, directory.canonicalFile.parentFile, "name: '$unsafeName'")
            assertEquals(false, directory.exists(), "name: '$unsafeName'")
            directory.mkdirs()
        }
    }

    @Test
    fun `availableProjectName numbers names that are taken`(@TempDir root: File) {
        assertEquals("app", availableProjectName(root, "app"))
        root.resolve("app").mkdirs()
        assertEquals("app (2)", availableProjectName(root, "app"))
        root.resolve("app (2)").mkdirs()
        assertEquals("app (3)", availableProjectName(root, "app"))
        assertEquals("app (2)", availableProjectName(root, "app") { it.name == "app (2)" })
    }

    @Test
    fun `isProjectOf compares copied folders by contents`(@TempDir root: File) {
        val source = root.resolve("source/app").apply { resolve("lib").mkdirs() }
        source.resolve("lib/a.so").writeText("same")
        val project = root.resolve("project")
        source.copyRecursively(project.resolve("original/app"))

        assertEquals(true, isProjectOf(project, source, copied = true))
        assertEquals(false, isProjectOf(project, source, copied = false))
        source.resolve("lib/a.so").writeText("diff")
        assertEquals(false, isProjectOf(project, source, copied = true))
        assertEquals(false, isProjectOf(root.resolve("missing"), source, copied = true))
    }

    @Test
    fun `isProjectOf compares projects without a copy by source path`(@TempDir root: File) {
        val project = root.resolve("project").apply { resolve("original").mkdirs() }
        val source = root.resolve("app.so")
        // Without the project info, it is unknown which file it belongs to.
        assertEquals(false, isProjectOf(project, source, copied = false))

        importedProjectInfoFile(project).writeText(Json.encodeToString(projectModelFor(source.path)))

        assertEquals(true, isProjectOf(project, source, copied = false))
        assertEquals(false, isProjectOf(project, root.resolve("other/app.so"), copied = false))
    }

    @Test
    fun `isProjectOf recognizes the same file through a linked folder`(@TempDir root: File) {
        val project = root.resolve("project").apply { resolve("original").mkdirs() }
        val source = root.resolve("storage/app.so").apply { parentFile!!.mkdirs() }
        source.writeText("same")
        Files.createSymbolicLink(root.resolve("sdcard").toPath(), source.parentFile!!.toPath())
        importedProjectInfoFile(project).writeText(Json.encodeToString(projectModelFor(source.path)))

        assertEquals(true, isProjectOf(project, root.resolve("sdcard/app.so"), copied = false))
    }

    @Test
    fun `computeProjectRelativePath returns empty string for project source root`() {
        val project = projectModelFor("sample")

        val relPath = computeProjectRelativePath(project, "sample")

        assertEquals("", relPath)
    }

    @Test
    fun `computeProjectRelativePath strips original directory prefix`() {
        val project = projectModelFor("sample")
        val originalChild = projectRoot()
            .resolve("original")
            .resolve("sample")
            .resolve("classes.dex")

        val relPath = computeProjectRelativePath(project, originalChild.path)

        assertEquals("sample/classes.dex", relPath)
    }

    @Test
    fun `computeProjectRelativePath strips generated directory prefix`() {
        val project = projectModelFor("sample")
        val generatedChild = projectRoot()
            .resolve("generated")
            .resolve("sample")
            .resolve("classes.dex.txt")

        val relPath = computeProjectRelativePath(project, generatedChild.path)

        assertEquals("sample/classes.dex.txt", relPath)
    }

    @Test
    fun `computeProjectRelativePath throws for paths outside project boundaries`() {
        val project = projectModelFor("sample")

        assertThrows(IllegalArgumentException::class.java) {
            computeProjectRelativePath(project, "outside-project/classes.dex")
        }
    }

    @Test
    fun `computeProjectRelativePathOrNull returns null for paths outside project boundaries`() {
        val project = projectModelFor("sample")

        assertEquals(null, computeProjectRelativePathOrNull(project, "outside-project/classes.dex"))
    }

    @Test
    fun `resolvedSourceDescriptor falls back to legacy file path`() {
        val project = projectModelFor("sample")

        assertEquals(ProjectSourceKind.FILE_PATH, project.resolvedSourceDescriptor.kind)
        assertEquals("sample", project.resolvedSourceDescriptor.location)
    }

    @Test
    fun `resolvedSourceDescriptor prefers explicit descriptor`() {
        val project = projectModelFor(
            sourceName = "sample",
            sourceDescriptor = ProjectSourceDescriptor(
                ProjectSourceKind.CONTENT_URI,
                "content://samples/app.apk"
            )
        )

        assertEquals(ProjectSourceKind.CONTENT_URI, project.resolvedSourceDescriptor.kind)
        assertEquals("content://samples/app.apk", project.resolvedSourceDescriptor.location)
    }

    @Test
    fun `sourceFile exposes sourceFilePath as File`() {
        val project = projectModelFor("sample.apk")

        assertEquals(File("sample.apk"), project.sourceFile)
    }

    @Test
    fun `sourceLibrariesDirectory appends libs suffix next to source file`() {
        val project = projectModelFor("sample.apk")

        assertEquals(
            File("${project.sourceFile.absolutePath}_libs"),
            project.sourceLibrariesDirectory
        )
    }

    @Test
    fun `relocateImportedProjectModel rewrites source and generated paths into project dir`() {
        val project = projectModelFor(
            sourceName = "temp/sourceFilePath",
            sourceDescriptor = ProjectSourceDescriptor(
                ProjectSourceKind.CONTENT_URI,
                "content://samples/app.apk"
            )
        ).copy(generatedFolder = "temp/baseFolder")
        val projectDir = File("imported-project")

        val relocated = relocateImportedProjectModel(project, projectDir)

        assertEquals(projectDir.resolve("sourceFilePath").path, relocated.sourceFilePath)
        assertEquals(projectDir.resolve("baseFolder").path, relocated.generatedFolder)
        assertEquals(project.sourceDescriptor, relocated.sourceDescriptor)
    }

    @Test
    fun `importedProjectInfoFile resolves inside project dir`() {
        val projectDir = File("imported-project")

        assertEquals(
            projectDir.resolve("project_info.json"),
            importedProjectInfoFile(projectDir)
        )
    }

    private fun projectModelFor(
        sourceName: String,
        sourceDescriptor: ProjectSourceDescriptor? = null
    ): ProjectModel {
        return ProjectModel(
            name = "Sample",
            generatedFolder = projectRoot().resolve("generated").path,
            projectType = "UNKNOWN",
            sourceFilePath = sourceName,
            sourceDescriptor = sourceDescriptor
        )
    }

    private fun projectRoot(): File = File("project-root")
}
