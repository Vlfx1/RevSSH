package dev.revssh.android.adb

sealed class AdbControlState {
    data object Unknown : AdbControlState()
    data class Ready(val tcpPort: Int?, val listening: Boolean, val authorized: Boolean = false) : AdbControlState()
    data object Disabled : AdbControlState()
    data class ShizukuUnavailable(val detail: String) : AdbControlState()
    data class Error(val detail: String) : AdbControlState()
}

sealed class AdbControlResult {
    data object Success : AdbControlResult()
    data class Failure(val detail: String) : AdbControlResult()
}
