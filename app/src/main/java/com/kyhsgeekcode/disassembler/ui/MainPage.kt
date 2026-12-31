package com.kyhsgeekcode.disassembler.ui

import androidx.compose.foundation.ExperimentalFoundationApi
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.material.*
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Menu
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.DrawerValue
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.Icon
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.ModalNavigationDrawer
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Text
import androidx.compose.material3.TopAppBar
import androidx.compose.material3.rememberDrawerState
import androidx.compose.runtime.Composable
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.res.stringResource
import com.kyhsgeekcode.disassembler.R
import com.kyhsgeekcode.disassembler.ui.tabs.SearchForStringsDialog
import com.kyhsgeekcode.disassembler.viewmodel.MainViewModel
import com.kyhsgeekcode.disassembler.viewmodel.ShowSearchForStringsDialog
import kotlinx.coroutines.launch


@OptIn(ExperimentalMaterial3Api::class)
@ExperimentalFoundationApi
@Composable
fun MainScreen(viewModel: MainViewModel) {
//    val navController = rememberNavController()
    val scope = rememberCoroutineScope()
    val drawerState = rememberDrawerState(initialValue = DrawerValue.Closed)
    ModalNavigationDrawer(
        drawerContent = {
            FileDrawer(viewModel)
        },
        drawerState = drawerState,
    ) {
        Scaffold(
            topBar = {
                TopAppBar(
                    title = {
                        Text(text = "Disassembler")
                    },
                    navigationIcon = {
                        Icon(
                            Icons.Default.Menu,
                            "Open menu",
                            modifier = Modifier.clickable(onClick = {
                                with(drawerState) {
                                    scope.launch {
                                        if (isOpen) {
                                            close()
                                        } else {
                                            open()
                                        }
                                    }
                                }
                            })
                        )
                    },
                    actions = {
                        ActivatedMenus(viewModel)
                    }
                )
            },
            content = { paddingValues ->
                Box(modifier = Modifier.padding(paddingValues)) {
                    val openDrawer = {
                        scope.launch {
                            drawerState.open()
                        }
                    }
                    OpenedTabs(viewModel)

                    if (viewModel.isOpeningProject.collectAsState().value) {
                        OpeningProjectDialog()
                    }
                    if (viewModel.hasFailedToOpenProject.collectAsState().value) {
                        OpenProjectFailureDialog(viewModel::dismissOpenProjectFailure)
                    }

                    val showSearchForStringsDialog =
                        viewModel.showSearchForStringsDialog.collectAsState()
                    val dialogState = showSearchForStringsDialog.value
                    if (dialogState is ShowSearchForStringsDialog.Shown) {
                        SearchForStringsDialog(
                            viewModel,
                            dialogState.notice,
                            dialogState.canSearch
                        )
                    }
                }
            }
        )
    }

}

@Composable
private fun OpeningProjectDialog() {
    AlertDialog(
        modifier = Modifier.testTag(MainTestTags.OPENING_PROJECT_DIALOG),
        onDismissRequest = { },
        confirmButton = { },
        title = { Text(stringResource(R.string.opening_file)) },
        text = { LinearProgressIndicator(Modifier.fillMaxWidth()) }
    )
}

@Composable
private fun OpenProjectFailureDialog(onDismiss: () -> Unit) {
    AlertDialog(
        onDismissRequest = onDismiss,
        confirmButton = {
            Button(onClick = onDismiss) { Text(stringResource(R.string.ok)) }
        },
        text = { Text(stringResource(R.string.file_open_failed)) }
    )
}
