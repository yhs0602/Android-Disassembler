package com.kyhsgeekcode.disassembler.ui.tabs

import androidx.compose.foundation.ExperimentalFoundationApi
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.material3.ScrollableTabRow
import androidx.compose.material3.Tab
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.res.stringResource
import com.kyhsgeekcode.disassembler.MainActivity
import com.kyhsgeekcode.disassembler.R
import com.kyhsgeekcode.disassembler.UserCanceledException
import com.kyhsgeekcode.disassembler.files.AbstractFile
import com.kyhsgeekcode.disassembler.models.Architecture
import com.kyhsgeekcode.disassembler.project.ProjectDataStorage
import com.kyhsgeekcode.disassembler.ui.MainTestTags
import com.kyhsgeekcode.disassembler.ui.TabData
import com.kyhsgeekcode.disassembler.ui.TabKind
import com.kyhsgeekcode.disassembler.ui.components.AutoCompleteTextFieldDialog
import com.kyhsgeekcode.disassembler.ui.components.MultiCheckBoxDialog
import com.kyhsgeekcode.disassembler.viewmodel.MainViewModel
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.launch
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext
import nl.lxtreme.binutils.elf.MachineType
import timber.log.Timber

sealed class DataResult<T> {
    class Success<T>(val data: T) : DataResult<T>()
    class Loading<T> : DataResult<T>()
    class Failure<T>(val exception: Throwable) : DataResult<T>()
}

enum class ViewMode {
    Binary, Text
}

data class BinaryInternalTabData(val title: String, val tabKind: BinaryTabKind)

sealed class BinaryTabKind {
    class BinaryDetail : BinaryTabKind()
    class BinaryDisasm(val relPath: String, val viewMode: ViewMode) : BinaryTabKind()
    class BinaryExportSymbol : BinaryTabKind()
    class BinaryImportSymbol : BinaryTabKind()
    class BinaryOverview : BinaryTabKind()
    class BinaryString : BinaryTabKind()
}

private class UnsupportedArchitectureException(machineType: MachineType) :
    Exception("Unsupported architecture: $machineType")

class BinaryTabData(val data: TabKind.Binary, val viewModelScope: CoroutineScope) :
    PreparedTabData() {
    private val _currentTabIndex = MutableStateFlow(0)
    val currentTabIndex = _currentTabIndex as StateFlow<Int>
    private val _openedTabs = MutableStateFlow(
        listOf(
            BinaryInternalTabData("Overview", BinaryTabKind.BinaryOverview()),
            BinaryInternalTabData("Detail", BinaryTabKind.BinaryDetail()),
            BinaryInternalTabData("Import Symbol", BinaryTabKind.BinaryImportSymbol()),
            BinaryInternalTabData("Export Symbol", BinaryTabKind.BinaryExportSymbol()),
            BinaryInternalTabData(
                "Disassembly",
                BinaryTabKind.BinaryDisasm(data.relPath, ViewMode.Binary)
            ),
        )
    )
    val openedTabs = _openedTabs as StateFlow<List<BinaryInternalTabData>>

    private val _showJumpToDialog = MutableStateFlow(false)
    val showJumpToDialog = _showJumpToDialog as StateFlow<Boolean>

    private val _showChooseColumnDialog = MutableStateFlow(false)
    val showChooseColumnDialog = _showChooseColumnDialog as StateFlow<Boolean>

    var jumpTarget = CompletableDeferred<String>()

    private val _parsedFile = MutableStateFlow<DataResult<AbstractFile>>(DataResult.Loading())
    val parsedFile = _parsedFile as StateFlow<DataResult<AbstractFile>>

    private val _disassembly =
        MutableStateFlow<DataResult<BinaryDisasmData>>(DataResult.Loading())
    val disassembly = _disassembly as StateFlow<DataResult<BinaryDisasmData>>

    private val disassemblyMutex = Mutex()

    /** The disassembly, or null if it is not ready or the architecture is not supported. */
    val disasmData: BinaryDisasmData?
        get() = (disassembly.value as? DataResult.Success)?.data

    override suspend fun prepare() {
        val parsed = load {
            AbstractFile.createInstance(ProjectDataStorage.resolveToRead(data.relPath)!!)
        }
        _parsedFile.value = parsed
        if (parsed is DataResult.Success) {
            openDisassembly(parsed.data)
        }
    }

    fun applyManualSetup(config: BinaryManualSetupConfig) {
        val parsedFileValue = parsedFile.value
        val parsedFile = (parsedFileValue as? DataResult.Success)?.data ?: return
        val previousConfig = BinaryManualSetupConfig.from(parsedFile)

        parsedFile.codeSectionBase = config.codeSectionBase
        parsedFile.codeSectionLimit = config.codeSectionLimit
        parsedFile.entryPoint = config.entryPoint
        parsedFile.codeVirtAddr = config.codeVirtAddr
        parsedFile.machineType = config.machineType

        if (!requiresDisassemblyReload(previousConfig, config)) {
            return
        }

        viewModelScope.launch(Dispatchers.IO) {
            openDisassembly(parsedFile)
        }
    }

    private suspend fun openDisassembly(file: AbstractFile): Unit = disassemblyMutex.withLock {
        val previous = disasmData
        _disassembly.value = DataResult.Loading()
        _disassembly.value = load {
            // The list state is used by the screen, so it is created on the main thread.
            withContext(Dispatchers.Main) { createDisasmData(file) }.also { it.prepare() }
        }
        // The screen can still be using the previous one on the main thread.
        previous?.let { withContext(Dispatchers.Main) { MainActivity.Finalize(it.handle) } }
    }

    private fun createDisasmData(file: AbstractFile): BinaryDisasmData {
        val handle = if (Architecture.isSupported(file.machineType)) {
            val archs = Architecture.getArchitecture(file.machineType)
            MainActivity.Open(archs[0], archs.getOrElse(1) { 0 })
        } else {
            -1
        }
        if (handle < 0) throw UnsupportedArchitectureException(file.machineType)
        return BinaryDisasmData(file, handle)
    }

    private inline fun <T> load(block: () -> T): DataResult<T> =
        try {
            DataResult.Success(block())
        } catch (e: CancellationException) {
            throw e
        } catch (e: Exception) {
            Timber.e(e, "Failed to load ${data.relPath}")
            DataResult.Failure(e)
        } catch (e: OutOfMemoryError) {
            // The whole file is read into memory.
            Timber.e(e, "Failed to load ${data.relPath}")
            DataResult.Failure(e)
        }

    inline fun <reified T : BinaryTabKind> setCurrentTab() {
        val tab = openedTabs.value.indexOfFirst {
            it.tabKind is T
        }
        if (tab < 0) {
            Timber.e("Error: No such tab")
        }
        setCurrentTabByIndex(tab)
    }

    fun setCurrentTabByIndex(index: Int) {
        _currentTabIndex.value = index
    }

    suspend fun inputJumpTarget(): String {
        _showJumpToDialog.value = true
        return jumpTarget.await()
    }

    fun onJumpTargetInput(target: String) {
        _showJumpToDialog.value = false
        jumpTarget.complete(target)
    }

    fun jumpto() {
        viewModelScope.launch {
            try {
                val target = inputJumpTarget()
                jumpTarget = CompletableDeferred()
                setCurrentTab<BinaryTabKind.BinaryDisasm>()
                if (disasmData?.jumpto(addrOrFromSymbol(target)) != true) {
                    Timber.d("Invalid address $target")
                }
            } catch (e: UserCanceledException) {
                Timber.d("User canceled jump to.")
                jumpTarget = CompletableDeferred()
            }
        }
    }

    private fun addrOrFromSymbol(jumpTarget: String): Long {
        return kotlin.runCatching { jumpTarget.toLong(16) }.getOrNull()
            ?: disasmData?.file?.exportSymbols?.find {
                it.name == jumpTarget || it.demangled == jumpTarget
            }?.st_value ?: 0L
    }

    fun chooseColumns() {
        _showChooseColumnDialog.value = true
    }

    fun analyze() {
        TODO("Not yet implemented")
    }

    fun onJumpTargetCancel() {
        _showJumpToDialog.value = false
        jumpTarget.completeExceptionally(UserCanceledException())
    }

    fun isDisasmTab(): Boolean {
        return openedTabs.value[_currentTabIndex.value].tabKind is BinaryTabKind.BinaryDisasm
    }

    fun onChooseColumnDone() {
        _showChooseColumnDialog.value = false
    }
}

@ExperimentalFoundationApi
@Composable
fun BinaryTab(data: TabData, viewModel: MainViewModel) {
    val preparedTabData: BinaryTabData = viewModel.getTabData(data)
    OpenedBinaryTabs(data = preparedTabData, viewModel = viewModel)
}

@ExperimentalFoundationApi
@Composable
fun OpenedBinaryTabs(data: BinaryTabData, viewModel: MainViewModel) {
    val currentTabIndex = data.currentTabIndex.collectAsState()
    val tabs = data.openedTabs.collectAsState()
    val titles = tabs.value.map {
        it.title
    }
    Column(Modifier.fillMaxSize()) {
        ScrollableTabRow(
            selectedTabIndex = currentTabIndex.value,
        ) {
            titles.forEachIndexed { index, title ->
                Tab(
                    modifier = Modifier.testTag(binaryTabTestTag(tabs.value[index].tabKind)),
                    text = { Text(title) },
                    selected = currentTabIndex.value == index,
                    onClick = { data.setCurrentTabByIndex(index) }
                )
            }
        }
        BinaryTabContent(currentTabIndex.value, data, viewModel)
    }
}

private fun binaryTabTestTag(tabKind: BinaryTabKind): String {
    return when (tabKind) {
        is BinaryTabKind.BinaryOverview -> MainTestTags.BINARY_TAB_OVERVIEW
        is BinaryTabKind.BinaryDetail -> MainTestTags.BINARY_TAB_DETAIL
        is BinaryTabKind.BinaryImportSymbol -> MainTestTags.BINARY_TAB_IMPORT_SYMBOL
        is BinaryTabKind.BinaryExportSymbol -> MainTestTags.BINARY_TAB_EXPORT_SYMBOL
        is BinaryTabKind.BinaryDisasm -> MainTestTags.BINARY_TAB_DISASSEMBLY
        is BinaryTabKind.BinaryString -> MainTestTags.BINARY_TAB_STRING
    }
}

@ExperimentalFoundationApi
@Composable
fun BinaryTabContent(state: Int, data: BinaryTabData, viewModel: MainViewModel) {
    val theTab = data.openedTabs.value[state]
    val parsedFileValue = data.parsedFile.collectAsState().value
    val disassembly = data.disassembly.collectAsState()
    val isShowJumpToDialog = data.showJumpToDialog.collectAsState()
    val isShowChooseColumnDialog = data.showChooseColumnDialog.collectAsState()
    if (parsedFileValue is DataResult.Success) {
        when (val tabKind = theTab.tabKind) {
            is BinaryTabKind.BinaryDisasm -> when (val result = disassembly.value) {
                is DataResult.Success -> BinaryDisasmTabContent(result.data, data)
                is DataResult.Failure -> LoadFailure(result.exception)
                is DataResult.Loading -> Text(stringResource(R.string.loading))
            }
            is BinaryTabKind.BinaryDetail -> BinaryDetailTabContent(data = parsedFileValue.data)
            is BinaryTabKind.BinaryExportSymbol -> BinaryExportSymbolTabContent(
                parsedFileValue.data,
                data
            )
            is BinaryTabKind.BinaryImportSymbol -> BinaryImportSymbolTabContent(parsedFileValue.data)
            is BinaryTabKind.BinaryOverview -> BinaryOverviewTabContent(data, parsedFileValue.data)
            is BinaryTabKind.BinaryString -> TODO()
        }
        if (isShowJumpToDialog.value) {
            var jumpTargetText by remember {
                mutableStateOf("")
            }
            AutoCompleteTextFieldDialog(
                title = "Jump to where?",
                description = "Enter an address",
                text = jumpTargetText,
                onValueChange = { jumpTargetText = it },
                onOptionSelected = {
                    jumpTargetText = it
                },
                suggestions = parsedFileValue.data.exportSymbols.map { it.name }.filter {
                    it.startsWith(
                        jumpTargetText
                    )
                }.take(5),
                onConfirm = {
                    data.onJumpTargetInput(jumpTargetText)
                }, onDismissRequest = { data.onJumpTargetCancel() }, modifier = Modifier
            )
        }

        val showColumns = (disassembly.value as? DataResult.Success)?.data?.showColumns
        if (isShowChooseColumnDialog.value && showColumns != null) {
            MultiCheckBoxDialog(
                title = "Choose columns",
                description = "Choose columns to show",
                list = showColumns,
                labels = listOf(
                    stringResource(id = R.string.address),
                    stringResource(id = R.string.size),
                    "Bytes",
                    stringResource(id = R.string.instruction),
                    stringResource(id = R.string.condition),
                    stringResource(id = R.string.operands),
                    stringResource(id = R.string.comment)
                ),
                onCheckChanged = { index, value -> showColumns[index] = value },
                onConfirm = {
                    data.onChooseColumnDone()
                }, onDismissRequest = { data.onChooseColumnDone() })
        }
    } else if (parsedFileValue is DataResult.Failure) {
        LoadFailure(parsedFileValue.exception)
    } else {
        Text(stringResource(R.string.loading))
    }
}

@Composable
private fun LoadFailure(exception: Throwable) {
    val message = when (exception) {
        is UnsupportedArchitectureException -> R.string.disassembly_unsupported
        is OutOfMemoryError -> R.string.file_too_large
        else -> R.string.file_open_failed
    }
    Text(stringResource(message))
}
