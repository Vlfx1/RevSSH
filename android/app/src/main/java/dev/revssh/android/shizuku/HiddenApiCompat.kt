package dev.revssh.android.shizuku

/** Hidden API exemption helper used ONLY inside Shizuku's shell-domain UserService process. */
internal object HiddenApiCompat {
    @Volatile
    private var attempted = false

    fun exemptInUserServiceProcess() {
        if (attempted) return
        synchronized(this) {
            if (attempted) return
            attempted = true
            try {
                val vmClass = Class.forName("dalvik.system.VMRuntime")
                val getRuntime = vmClass.getDeclaredMethod("getRuntime")
                getRuntime.isAccessible = true
                val runtime = getRuntime.invoke(null) ?: return
                val setExemptions = vmClass.getDeclaredMethod("setHiddenApiExemptions", Array<String>::class.java)
                setExemptions.isAccessible = true
                setExemptions.invoke(runtime, arrayOf("L"))
            } catch (_: Throwable) {
                // Best effort; non-greylisted reflection still works or fails cleanly at call site.
            }
        }
    }
}
