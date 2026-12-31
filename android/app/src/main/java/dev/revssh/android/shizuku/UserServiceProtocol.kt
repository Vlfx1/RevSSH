package dev.revssh.android.shizuku

/**
 * Private wire protocol between RevSSH App process and RevsshAdbUserService Binder.
 * These opcodes belong ONLY to our own UserService Binder and are not IAdbManager codes.
 */
object UserServiceProtocol {
    const val INTERFACE_TOKEN = "dev.revssh.android.shizuku.IRevsshAdbUserService"

    // IBinder.FIRST_CALL_TRANSACTION is 1; start our custom opcodes at 2.
    const val OP_PING = 2
    const val OP_GET_WIRELESS_PORT = 3
    const val OP_ALLOW_DEBUGGING = 4
    const val OP_IS_KEY_PAIRED = 5
    const val OP_ENABLE_WIFI_TLS = 6

    const val STATUS_OK = 0
    const val STATUS_ERROR = -1

    fun isValidBssid(value: String?): Boolean {
        if (value.isNullOrBlank()) return false
        val s = value.trim()
        if (s == "02:00:00:00:00:00") return false
        val parts = s.split(':')
        if (parts.size != 6) return false
        return parts.all { part -> part.length == 2 && part.all { it.isDigit() || it in 'a'..'f' || it in 'A'..'F' } }
    }
}
