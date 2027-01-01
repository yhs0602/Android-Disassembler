package com.kyhsgeekcode.disassembler

import com.kyhsgeekcode.disassembler.files.AbstractFile
import com.kyhsgeekcode.disassembler.files.ElfFile
import com.kyhsgeekcode.disassembler.models.Architecture.CS_MODE_ARM
import com.kyhsgeekcode.disassembler.models.Architecture.CS_MODE_THUMB

private const val CS_OPT_MODE = 3

class DisasmIterator(val abstractFile: AbstractFile, val handle: Int) : AssemblyProvider() {
    private val _itemList = ArrayList<DisassemblyListItem>()

    /** The first symbol of each address. */
    private val symbolsByAddress: Map<Long, Symbol> by lazy {
        abstractFile.exportSymbols.asReversed().associateBy {
            if (it.type == Symbol.Type.STT_FUNC) abstractFile.codeAddress(it.st_value) else it.st_value
        }
    }

    external fun getAll(
        handle: Int,
        bytes: ByteArray,
        offset: Long,
        size: Long,
        virtaddr: Long /*,ArrayList<ListViewItem> arr*/
    ): Long

    external fun getSome(
        handle: Int,
        bytes: ByteArray,
        offset: Long,
        size: Long,
        virtaddr: Long,
        count: Int /*,ArrayList<ListViewItem> arr*/
    ): Long

    override fun getAll(bytes: ByteArray, offset: Long, size: Long, virtaddr: Long): Long {
        TODO("Not yet implemented")
    }

    override fun getSome(
        bytes: ByteArray,
        offset: Long,
        size: Long,
        virtaddr: Long,
        count: Int /*,ArrayList<ListViewItem> arr*/
    ): List<DisassemblyListItem> {
        _itemList.clear()
        val thumbCode = abstractFile.thumbCode
        if (thumbCode == null) {
            getSome(handle, bytes, offset, size, virtaddr, count)
            return _itemList
        }
        val end = virtaddr + size - offset
        var address = virtaddr
        while (_itemList.size < count && address < end) {
            val mode = if (thumbCode.isThumbAt(address)) CS_MODE_THUMB else CS_MODE_ARM
            CSoption(handle, CS_OPT_MODE, mode)
            val nextAddress = minOf(thumbCode.nextChangeAfter(address) ?: end, end)
            getSome(
                handle,
                bytes,
                offset + address - virtaddr,
                offset + nextAddress - virtaddr,
                address,
                count - _itemList.size
            )
            address = nextAddress
        }
        return _itemList
    }

    fun isCancel(progress: Int): Int {
        return if (Thread.interrupted()) {
            -1
        } else 0
    }

    //Used by JNI
    fun AddItem(lvi: DisassemblyListItem) {
        symbolsByAddress[lvi.disasmResult.address]?.let { lvi.AddComment(it.demangled) }
        if (lvi.disasmResult.isCall) {
            if (abstractFile is ElfFile) {
                val target = lvi.disasmResult.getJumpOffset()
                abstractFile.getPltImport(target)?.let {
                    lvi.AddComment(it.demangled + "@plt")
                }
            }
        }
        _itemList.add(lvi)
    }

    external fun CSoption(handle: Int, type: Int, vslue: Int): Int
}