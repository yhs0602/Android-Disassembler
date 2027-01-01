package com.kyhsgeekcode.disassembler.ui.tabs

open class PreparedTabData {
    /** Loads the contents of the tab. Runs on a background thread while the tab is shown already. */
    open suspend fun prepare() {}
}