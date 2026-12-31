package com.kyhsgeekcode.disassembler.ui.components

import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.wrapContentWidth
import androidx.compose.material3.DropdownMenu
import androidx.compose.material3.DropdownMenuItem
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Text
import androidx.compose.runtime.*
import androidx.compose.ui.Modifier
import androidx.compose.ui.tooling.preview.Preview


/** Shows the selected item, and lets the user pick another one while [enabled]. */
@Composable
fun <T> Spinner(
    selected: T,
    items: List<T>,
    onSelected: (T) -> Unit,
    enabled: Boolean,
    modifier: Modifier = Modifier
) {
    var isOpen by remember { mutableStateOf(false) }
    Column {
        OutlinedButton(onClick = { isOpen = true }, enabled = enabled, modifier = modifier) {
            Text(text = selected.toString())
        }
        DropDownList(
            requestToOpen = isOpen,
            list = items,
            request = { isOpen = it },
            onSelected = onSelected
        )
    }
}

// https://gist.github.com/chethu/f078658ef88d138ea92ab773c7396b5d
@Composable
fun <T> DropDownList(
    requestToOpen: Boolean = false,
    list: List<T>,
    request: (Boolean) -> Unit,
    onSelected: (T) -> Unit
) {
    DropdownMenu(
        expanded = requestToOpen,
        onDismissRequest = { request(false) },
    ) {
        list.forEach {
            DropdownMenuItem(
                modifier = Modifier.fillMaxWidth(),
                onClick = {
                    request(false)
                    onSelected(it)
                },
                text = {
                    Text(it.toString(), modifier = Modifier.wrapContentWidth())
                }
            )
        }
    }
}

@Composable
@Preview
fun TestDropDown() {

    DropDownList(
        true,
        listOf("Apple", "Pear", "Banana"),
        {},
        {}
    )
}