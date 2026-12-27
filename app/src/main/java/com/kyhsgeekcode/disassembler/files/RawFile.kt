package com.kyhsgeekcode.disassembler.files

import java.io.File

class RawFile(
    file: File,
    filecontent: ByteArray?,
    private val deferredContentLoader: (() -> ByteArray)? = null
) : AbstractFile() {
    private val binaryContent = DeferredFileBackedBinaryContent(
        file = file,
        initialContent = filecontent,
        loader = deferredContentLoader?.let { BinaryContentLoader { it() } },
    )

    init {
        path = file.path
    }

    override fun getBinaryContents(): ByteArray = binaryContent.contents()

    override fun getBinaryLength(): Long = binaryContent.length()
}
