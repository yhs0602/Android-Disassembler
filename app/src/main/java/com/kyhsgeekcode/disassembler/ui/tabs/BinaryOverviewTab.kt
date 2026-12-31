package com.kyhsgeekcode.disassembler.ui.tabs

import androidx.annotation.StringRes
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.Button
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.unit.dp
import com.kyhsgeekcode.disassembler.R
import com.kyhsgeekcode.disassembler.files.AbstractFile
import com.kyhsgeekcode.disassembler.models.Architecture
import com.kyhsgeekcode.disassembler.ui.MainTestTags
import com.kyhsgeekcode.disassembler.ui.components.HexTextField
import com.kyhsgeekcode.disassembler.ui.components.Spinner
import nl.lxtreme.binutils.elf.MachineType

private val supportedMachineTypes = MachineType.values().filter(Architecture::isSupported)

class BinaryOverviewViewModel {
//    val parsedFile: ParsedFile
}

data class BinaryManualSetupConfig(
    val codeSectionBase: Long,
    val codeSectionLimit: Long,
    val entryPoint: Long,
    val codeVirtAddr: Long,
    val machineType: MachineType
) {
    companion object {
        fun from(parsedFile: AbstractFile): BinaryManualSetupConfig {
            return BinaryManualSetupConfig(
                codeSectionBase = parsedFile.codeSectionBase,
                codeSectionLimit = parsedFile.codeSectionLimit,
                entryPoint = parsedFile.entryPoint,
                codeVirtAddr = parsedFile.codeVirtAddr,
                machineType = parsedFile.machineType
            )
        }
    }
}

fun requiresDisassemblyReload(
    previous: BinaryManualSetupConfig,
    current: BinaryManualSetupConfig
): Boolean {
    return previous != current
}

/** What the user typed. The numbers are hexadecimal. */
data class BinaryManualSetupInput(
    val codeSectionBase: String,
    val codeSectionLimit: String,
    val entryPoint: String,
    val codeVirtAddr: String,
    val machineType: MachineType
) {
    /** @param fileLength the size of the file that is set up */
    fun toConfig(fileLength: Long): BinaryManualSetupResult {
        val config = BinaryManualSetupConfig(
            codeSectionBase = codeSectionBase.toAddressOrNull() ?: return invalidAddress,
            codeSectionLimit = codeSectionLimit.toAddressOrNull() ?: return invalidAddress,
            entryPoint = entryPoint.toAddressOrNull() ?: return invalidAddress,
            codeVirtAddr = codeVirtAddr.toAddressOrNull() ?: return invalidAddress,
            machineType = machineType
        )
        if (config.codeSectionBase !in 0 until fileLength ||
            config.codeSectionLimit < config.codeSectionBase
        ) {
            return BinaryManualSetupResult.Invalid(R.string.setup_invalid_code_section)
        }
        return BinaryManualSetupResult.Valid(config)
    }

    // Addresses can use all 64 bits, such as those of kernel modules.
    private fun String.toAddressOrNull(): Long? = toULongOrNull(16)?.toLong()

    companion object {
        private val invalidAddress =
            BinaryManualSetupResult.Invalid(R.string.setup_invalid_address)

        fun from(config: BinaryManualSetupConfig) = BinaryManualSetupInput(
            codeSectionBase = java.lang.Long.toHexString(config.codeSectionBase),
            codeSectionLimit = java.lang.Long.toHexString(config.codeSectionLimit),
            entryPoint = java.lang.Long.toHexString(config.entryPoint),
            codeVirtAddr = java.lang.Long.toHexString(config.codeVirtAddr),
            machineType = config.machineType
        )
    }
}

sealed class BinaryManualSetupResult {
    data class Valid(val config: BinaryManualSetupConfig) : BinaryManualSetupResult()
    data class Invalid(@StringRes val message: Int) : BinaryManualSetupResult()
}

@Composable
fun BinaryOverviewTabContent(data: BinaryTabData, parsedFile: AbstractFile) {
    var isEnabled by remember { mutableStateOf(false) }
    var input by remember {
        mutableStateOf(BinaryManualSetupInput.from(BinaryManualSetupConfig.from(parsedFile)))
    }
    var errorMessage by remember { mutableStateOf<Int?>(null) }
    Column(
        verticalArrangement = Arrangement.spacedBy(10.dp),
        modifier = Modifier
            .verticalScroll(rememberScrollState())
            .padding(10.dp)
    ) {
        BinaryOverviewDataRow(
            stringResource(id = R.string.FoffsCS),
            input.codeSectionBase,
            onValueChange = { input = input.copy(codeSectionBase = it) },
            isEnabled,
            Modifier.testTag(MainTestTags.SETUP_CODE_BASE_FIELD)
        )
        BinaryOverviewDataRow(
            stringResource(id = R.string.FoffsCSEd),
            input.codeSectionLimit,
            onValueChange = { input = input.copy(codeSectionLimit = it) },
            isEnabled
        )
        BinaryOverviewDataRow(
            stringResource(id = R.string.VAofEP),
            input.entryPoint,
            onValueChange = { input = input.copy(entryPoint = it) },
            isEnabled
        )
        BinaryOverviewDataRow(
            stringResource(id = R.string.VAofCS),
            input.codeVirtAddr,
            onValueChange = { input = input.copy(codeVirtAddr = it) },
            isEnabled
        )
        Row(
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(10.dp)
        ) {
            Text(stringResource(id = R.string.architecture))
            Spinner(
                selected = input.machineType,
                items = supportedMachineTypes,
                onSelected = { input = input.copy(machineType = it) },
                enabled = isEnabled,
                modifier = Modifier.testTag(MainTestTags.SETUP_ARCHITECTURE_LIST)
            )
        }
        errorMessage?.let {
            Text(stringResource(it), color = MaterialTheme.colorScheme.error)
        }
        Button(
            onClick = {
                when (val result = input.toConfig(parsedFile.getBinaryLength())) {
                    is BinaryManualSetupResult.Invalid -> errorMessage = result.message
                    is BinaryManualSetupResult.Valid -> {
                        data.applyManualSetup(result.config)
                        errorMessage = null
                        isEnabled = false
                    }
                }
            },
            enabled = isEnabled,
            modifier = Modifier.testTag(MainTestTags.SETUP_FINISH_BUTTON)
        ) {
            Text(stringResource(R.string.finish_setup))
        }
        Button(
            onClick = { isEnabled = true },
            enabled = !isEnabled,
            modifier = Modifier.testTag(MainTestTags.SETUP_OVERRIDE_BUTTON)
        ) {
            Text(stringResource(R.string.override_autosetup))
        }
    }
}

@Composable
private fun BinaryOverviewDataRow(
    caption: String,
    data: String,
    onValueChange: (String) -> Unit,
    enabled: Boolean,
    fieldModifier: Modifier = Modifier
) {
    Row(
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.spacedBy(10.dp)
    ) {
        Text(caption)
        HexTextField(
            value = data,
            onValueChange = onValueChange,
            enabled = enabled,
            modifier = fieldModifier
        )
    }
}
