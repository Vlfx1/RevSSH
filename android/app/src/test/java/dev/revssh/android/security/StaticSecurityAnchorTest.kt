package dev.revssh.android.security

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File

internal fun findPublicIpViolations(text: String): List<String> {
    val ipv4 = Regex("""(?<![0-9])(?:[0-9]{1,3}\.){3}[0-9]{1,3}(?![0-9])""")
    return ipv4.findAll(text)
        .map { it.value }
        .filterNot { it.startsWith("127.") || it == "0.0.0.0" }
        .toList()
}

internal fun containsPrivateKeyHeaderLiteral(text: String): Boolean {
    val dash5 = "-".repeat(5)
    val pattern = Regex(
        Regex.escape(dash5) + "BEGIN (OPENSSH |RSA |EC |DSA |ENCRYPTED )?PRIVATE KEY" + Regex.escape(dash5),
    )
    return pattern.containsMatchIn(text)
}

class StaticSecurityAnchorTest {
    private val expectedPermissions = setOf(
        "android.permission.INTERNET",
        "android.permission.ACCESS_NETWORK_STATE",
        "android.permission.FOREGROUND_SERVICE",
        "android.permission.FOREGROUND_SERVICE_SPECIAL_USE",
        "android.permission.POST_NOTIFICATIONS",
        "android.permission.RECEIVE_BOOT_COMPLETED",
        "android.permission.REQUEST_IGNORE_BATTERY_OPTIMIZATIONS",
        "moe.shizuku.manager.permission.API_V23",
    )

    private val forbiddenPermissionNames = listOf(
        "SYSTEM_ALERT_WINDOW",
        "QUERY_ALL_PACKAGES",
        "SCHEDULE_EXACT_ALARM",
        "USE_FULL_SCREEN_INTENT",
        "WRITE_SETTINGS",
        "READ_SMS",
    )

    private fun sourceRoot(): File {
        val cwd = File(System.getProperty("user.dir") ?: ".")
        val roots = generateSequence(cwd) { it.parentFile }.take(4).toList()
        val candidates = roots.flatMap { root ->
            listOf(
                File(root, "src/main"),
                File(root, "app/src/main"),
                File(root, "android/app/src/main"),
            )
        }
        return candidates.firstOrNull { it.isDirectory }
            ?: error("src/main not found from $cwd")
    }

    private fun mainFile(relative: String): File = File(sourceRoot(), relative)

    private fun readMain(relative: String): String = mainFile(relative).readText(Charsets.UTF_8)

    private fun mainFiles(): List<File> = sourceRoot().walkTopDown().filter { it.isFile }.toList()

    private fun mainSources(): String = mainFiles().joinToString("\n") { it.readText(Charsets.UTF_8) }

    private fun manifestProblems(manifest: String): List<String> {
        val problems = mutableListOf<String>()
        fun need(condition: Boolean, label: String) {
            if (!condition) problems += label
        }
        need(manifest.contains("android:allowBackup=\"false\""), "allowBackup=false")
        need(manifest.contains("android:usesCleartextTraffic=\"false\""), "usesCleartextTraffic=false")
        need(manifest.contains("android:dataExtractionRules=\"@xml/data_extraction_rules\""), "dataExtractionRules")
        need(manifest.contains("android:fullBackupContent=\"@xml/backup_rules\""), "fullBackupContent")
        need(manifest.contains("android:name=\".service.TunnelKeepAliveService\""), "service name")
        need(manifest.contains("android:foregroundServiceType=\"specialUse\""), "specialUse")
        need(manifest.contains("android:stopWithTask=\"false\""), "stopWithTask=false")
        need(manifest.contains("android.app.PROPERTY_SPECIAL_USE_FGS_SUBTYPE"), "specialUse subtype")
        need(manifest.contains("android:name=\".service.BootReceiver\""), "BootReceiver")
        need(manifest.contains("android.intent.action.BOOT_COMPLETED"), "BOOT_COMPLETED")
        need(manifest.contains("android.intent.action.MY_PACKAGE_REPLACED"), "MY_PACKAGE_REPLACED")
        need(manifest.contains("android:name=\".service.KeepAliveAccessibilityService\""), "accessibility service")
        need(manifest.contains("android:permission=\"android.permission.BIND_ACCESSIBILITY_SERVICE\""), "accessibility permission")
        need(manifest.contains("android:resource=\"@xml/accessibility_keepalive\""), "accessibility xml meta-data")
        need(manifest.contains("rikka.shizuku.ShizukuProvider"), "shizuku provider")
        val permissions = Regex("""<uses-permission\s+android:name="([^"]+)"\s*/>""")
            .findAll(manifest)
            .map { it.groupValues[1] }
            .toSet()
        if (permissions != expectedPermissions) problems += "permissions mismatch: $permissions"
        for (forbidden in forbiddenPermissionNames) {
            if (manifest.contains(forbidden)) problems += "forbidden permission $forbidden"
        }
        if (manifest.contains("com.termux")) problems += "termux reference"
        return problems
    }

    private fun accessibilityProblems(xml: String): List<String> {
        val problems = mutableListOf<String>()
        val required = listOf(
            "android:canRetrieveWindowContent=\"false\"",
            "android:canPerformGestures=\"false\"",
            "android:canTakeScreenshot=\"false\"",
            "android:isAccessibilityTool=\"false\"",
            "android:accessibilityEventTypes=\"typeWindowStateChanged\"",
            "android:packageNames=\"dev.revssh.android\"",
        )
        for (attr in required) {
            if (!xml.contains(attr)) problems += "missing $attr"
        }
        if (xml.contains("dev.mqttagent.companion")) problems += "foreign package name"
        if (xml.contains("canRetrieveWindowContent=\"true\"")) problems += "window content enabled"
        if (xml.contains("canPerformGestures=\"true\"")) problems += "gestures enabled"
        if (xml.contains("canTakeScreenshot=\"true\"")) problems += "screenshot enabled"
        if (xml.contains("isAccessibilityTool=\"true\"")) problems += "accessibility tool enabled"
        return problems
    }

    @Test
    fun manifestPassesExactSecurityPolicy() {
        val problems = manifestProblems(readMain("AndroidManifest.xml"))
        assertTrue("manifest problems: $problems", problems.isEmpty())
    }

    @Test
    fun manifestNegativeInjectionsAreDetected() {
        val manifest = readMain("AndroidManifest.xml")
        val mutations = listOf(
            "allowBackup" to manifest.replace("android:allowBackup=\"false\"", "android:allowBackup=\"true\""),
            "cleartext" to manifest.replace("android:usesCleartextTraffic=\"false\"", "android:usesCleartextTraffic=\"true\""),
            "fgsType" to manifest.replace("android:foregroundServiceType=\"specialUse\"", "android:foregroundServiceType=\"\""),
            "subtype" to manifest.replace("PROPERTY_SPECIAL_USE_FGS_SUBTYPE", "PROPERTY_OTHER"),
            "stopWithTask" to manifest.replace("android:stopWithTask=\"false\"", "android:stopWithTask=\"true\""),
            "bootAction" to manifest.replace("android.intent.action.BOOT_COMPLETED", "android.intent.action.X"),
            "bindPermission" to manifest.replace("BIND_ACCESSIBILITY_SERVICE", "X"),
            "shizuku" to manifest.replace("rikka.shizuku.ShizukuProvider", "X"),
            "extraPermission" to manifest.replace(
                "</manifest>",
                "<uses-permission android:name=\"android.permission.SYSTEM_ALERT_WINDOW\" /></manifest>",
            ),
        )
        for ((label, mutated) in mutations) {
            assertTrue("mutation '$label' was not detected", manifestProblems(mutated).isNotEmpty())
        }
    }

    @Test
    fun accessibilityXmlPassesZeroPrivacyPolicy() {
        val problems = accessibilityProblems(readMain("res/xml/accessibility_keepalive.xml"))
        assertTrue("accessibility problems: $problems", problems.isEmpty())
    }

    @Test
    fun accessibilityNegativeInjectionsAreDetected() {
        val xml = readMain("res/xml/accessibility_keepalive.xml")
        val mutations = listOf(
            "removePackageNames" to xml.replace("    android:packageNames=\"dev.revssh.android\" ", "    "),
            "foreignPackage" to xml.replace("dev.revssh.android", "dev.mqttagent.companion"),
            "windowContent" to xml.replace("canRetrieveWindowContent=\"false\"", "canRetrieveWindowContent=\"true\""),
            "gestures" to xml.replace("canPerformGestures=\"false\"", "canPerformGestures=\"true\""),
            "screenshot" to xml.replace("canTakeScreenshot=\"false\"", "canTakeScreenshot=\"true\""),
            "accessibilityTool" to xml.replace("isAccessibilityTool=\"false\"", "isAccessibilityTool=\"true\""),
            "eventTypes" to xml.replace("typeWindowStateChanged", "typeAllMask"),
        )
        for ((label, mutated) in mutations) {
            assertTrue("mutation '$label' was not detected", accessibilityProblems(mutated).isNotEmpty())
        }
    }

    @Test
    fun accessibilityServiceSourceIsEmptyAndNeverTouchesNodeTrees() {
        val source = readMain("java/dev/revssh/android/service/KeepAliveAccessibilityService.kt")
        assertTrue(source.contains("class KeepAliveAccessibilityService"))
        assertTrue(source.contains("onAccessibilityEvent"))
        for (symbol in listOf(
            "AccessibilityNodeInfo",
            "getRootInActiveWindow",
            "dispatchGesture",
            "takeScreenshot",
            "getSource(",
        )) {
            assertFalse("forbidden symbol $symbol", source.contains(symbol))
        }
    }

    @Test
    fun mainSourceContainsNoHardcodedPublicIp() {
        for (file in mainFiles()) {
            val violations = findPublicIpViolations(file.readText(Charsets.UTF_8))
            assertTrue("hardcoded public IP $violations in ${file.name}", violations.isEmpty())
        }
    }

    @Test
    fun mainSourceContainsNoPrivateKeyHeaderLiteral() {
        for (file in mainFiles()) {
            val text = file.readText(Charsets.UTF_8)
            assertFalse("private key header literal in ${file.name}", containsPrivateKeyHeaderLiteral(text))
        }
    }

    @Test
    fun publicIpPureCheckerDetectsInjectedPublicAddresses() {
        val injected = listOf("203", "0", "113", "7").joinToString(".")
        assertEquals(listOf(injected), findPublicIpViolations("endpoint=$injected"))
        assertTrue(findPublicIpViolations("loopback=127.0.0.1 unspecified=0.0.0.0").isEmpty())
        assertTrue(findPublicIpViolations("slot=127.0.1.9:2222").isEmpty())
    }

    @Test
    fun privateKeyHeaderPureCheckerDetectsInjectedHeaders() {
        val dash5 = "-".repeat(5)
        val openSsh = dash5 + "BEGIN " + "OPENSSH " + "PRIVATE KEY" + dash5
        val rsa = dash5 + "BEGIN " + "RSA " + "PRIVATE KEY" + dash5
        assertTrue(containsPrivateKeyHeaderLiteral(openSsh))
        assertTrue(containsPrivateKeyHeaderLiteral(rsa))
        assertFalse(containsPrivateKeyHeaderLiteral("BEGIN OPENSSH PRIVATE KEY"))
        assertFalse(containsPrivateKeyHeaderLiteral("public key material only"))
    }

    @Test
    fun backgroundAlertsAreOwnedByServiceNotActivity() {
        val service = readMain("java/dev/revssh/android/service/TunnelKeepAliveService.kt")
        assertTrue(service.contains("observeShizukuAlive"))
        assertTrue(service.contains("KeepAliveAlertMonitor"))
        assertTrue(service.contains("TunnelEngineSupervisor"))
        assertTrue(service.contains("AlertNotifier.createPolicy"))
        val settings = readMain("java/dev/revssh/android/ui/SettingsActivity.kt")
        assertFalse(settings.contains("observeShizukuAlive"))
        assertFalse(settings.contains("notifyFault"))
        assertTrue(settings.contains("UserStopSignals.markUserStop"))
    }

    @Test
    fun keystoreProviderUsesSharedCompanionLock() {
        val source = readMain("java/dev/revssh/android/crypto/KeystoreCrypto.kt")
        assertTrue(source.contains("companion object"))
        assertTrue(source.contains("KEY_LOCK"))
        assertTrue(source.contains("synchronized(KEY_LOCK)"))
    }

    @Test
    fun adbAuthorizeCloudKeyKdocPinsAdbKeysFormat() {
        val source = readMain("java/dev/revssh/android/adb/LocalAdbController.kt")
        assertTrue(source.contains("/data/misc/adb/adb_keys"))
        assertTrue(source.contains("base64"))
        assertTrue(source.contains("no PEM/OpenSSH armor"))
    }

    @Test
    fun mainSourceAvoidsTermuxAndExternalSshExecution() {
        val sources = mainSources()
        assertFalse(sources.contains("com.termux"))
        assertFalse(sources.contains("ProcessBuilder"))
        assertFalse(sources.contains("Runtime.getRuntime"))
        assertFalse(sources.contains("/system/bin/ssh"))
    }

    @Test
    fun sensitiveScreensSetFlagSecure() {
        for (relative in listOf(
            "java/dev/revssh/android/ui/MainActivity.kt",
            "java/dev/revssh/android/ui/SettingsActivity.kt",
            "java/dev/revssh/android/ui/ImportActivity.kt",
        )) {
            val source = readMain(relative)
            assertTrue("FLAG_SECURE missing in $relative", source.contains("FLAG_SECURE"))
            assertTrue("setFlags missing in $relative", source.contains("setFlags"))
        }
    }

    @Test
    fun applicationNeverStartsForegroundServiceOrWritesConfig() {
        val source = readMain("java/dev/revssh/android/RevsshApp.kt")
        for (required in listOf(
            "registerActivityLifecycleCallbacks",
            "onActivityResumed",
            "onActivityPaused",
            "excludeFromRecents",
            "applyExcludeFromRecents",
        )) {
            assertTrue("RevsshApp missing $required", source.contains(required))
        }
        for (forbidden in listOf(
            "startForegroundService",
            "startService",
            "BootReceiver",
            "saveConfig",
            "loadConfig",
            "setExcludeFromRecents",
        )) {
            assertFalse("RevsshApp must not contain $forbidden", source.contains(forbidden))
        }
    }

    @Test
    fun bootReceiverHandlesOnlyBootAndPackageReplaced() {
        val source = readMain("java/dev/revssh/android/service/BootReceiver.kt")
        for (required in listOf(
            "Intent.ACTION_BOOT_COMPLETED",
            "Intent.ACTION_MY_PACKAGE_REPLACED",
            "BootStartPolicy.shouldStart",
            "ContextCompat.startForegroundService",
            "catch",
        )) {
            assertTrue("BootReceiver missing $required", source.contains(required))
        }
        assertFalse(source.contains("Application"))
    }

    @Test
    fun keepAliveServiceDecouplesTunnelFromNotificationAvailability() {
        val service = readMain("java/dev/revssh/android/service/TunnelKeepAliveService.kt")
        for (required in listOf(
            "START_STICKY",
            "ServiceCompat.startForeground",
            "ServiceStartPolicy.foregroundTypeForSdk",
            "TunnelEngineProvider.create",
        )) {
            assertTrue("service missing $required", service.contains(required))
        }
        for (forbidden in listOf(
            "canDeliverAlerts",
            "AlertNotifier.canDeliver",
            "NotificationManagerCompat",
            "areNotificationsEnabled",
        )) {
            assertFalse("service must not gate tunnel on $forbidden", service.contains(forbidden))
        }
        val policies = readMain("java/dev/revssh/android/service/ServicePolicies.kt")
        assertTrue(policies.contains("FOREGROUND_SERVICE_TYPE_SPECIAL_USE"))
        assertTrue(policies.contains("shouldRunTunnel"))
    }

    @Test
    fun notificationChannelsAreRevsshSpecific() {
        val channels = readMain("java/dev/revssh/android/service/NotificationChannels.kt")
        assertTrue(channels.contains("revssh_keepalive_v1"))
        assertTrue(channels.contains("revssh_alerts_v1"))
        assertFalse(channels.contains("mqtt_"))
        val sources = mainSources()
        assertFalse(sources.contains("mqtt-agent"))
        assertFalse(sources.contains("mqtt_keepalive"))
        assertFalse(sources.contains("mqtt_alerts"))
        assertFalse(sources.contains("dev.mqttagent.companion"))
    }

    @Test
    fun gradleConfigurationPinsRequiredToolchainAndGates() {
        val appDir = sourceRoot().parentFile.parentFile
        val gradle = File(appDir, "build.gradle.kts").readText(Charsets.UTF_8)
        for (needle in listOf(
            "compileSdk = 35",
            "targetSdk = 35",
            "minSdk = 26",
            "applicationId = \"dev.revssh.android\"",
            "namespace = \"dev.revssh.android\"",
            "versionName = \"0.3.0\"",
            "com.hierynomus:sshj:0.50.0",
            "org.bouncycastle:bcprov-jdk18on",
            "dev.rikka.shizuku:api",
            "abortOnError = true",
            "checkLineBudget",
            "maxLines = 800",
            "checked == 0",
        )) {
            assertTrue("gradle missing $needle", gradle.contains(needle))
        }
        val rootBuild = File(appDir.parentFile, "build.gradle.kts").readText(Charsets.UTF_8)
        assertTrue(rootBuild.contains("8.7.3"))
        assertTrue(rootBuild.contains("2.0.21"))
    }

    @Test
    fun backupRulesExcludeAllDomains() {
        val extraction = readMain("res/xml/data_extraction_rules.xml")
        val backup = readMain("res/xml/backup_rules.xml")
        assertTrue(extraction.contains("<cloud-backup>"))
        assertTrue(extraction.contains("<device-transfer>"))
        assertTrue(Regex("<exclude\\s+domain=\"").findAll(extraction).count() >= 10)
        assertTrue(Regex("<exclude\\s+domain=\"").findAll(backup).count() >= 5)
        for (domain in listOf("root", "file", "database", "sharedpref", "external")) {
            assertTrue("missing extraction domain $domain", extraction.contains("domain=\"$domain\" path=\".\""))
            assertTrue("missing backup domain $domain", backup.contains("domain=\"$domain\" path=\".\""))
        }
    }

    @Test
    fun tunnelAndAdbContractsExposeRequiredSurface() {
        val tunnelEngine = readMain("java/dev/revssh/android/tunnel/TunnelEngine.kt")
        for (needle in listOf("stateFlow", "suspend fun enroll", "suspend fun runLoop", "fun stop", "TunnelEngineProvider")) {
            assertTrue("TunnelEngine missing $needle", tunnelEngine.contains(needle))
        }
        val tunnelState = readMain("java/dev/revssh/android/tunnel/TunnelState.kt")
        for (state in listOf("Idle", "PendingApproval", "Connecting", "Connected", "HostKeyMismatch", "Blacklisted", "Error")) {
            assertTrue("TunnelState missing $state", tunnelState.contains(state))
        }
        val adb = readMain("java/dev/revssh/android/adb/LocalAdbController.kt")
        for (needle in listOf(
            "probeState", "enableTcp", "disableTcp", "authorizeCloudKey", "observeShizukuAlive", "LocalAdbControllerProvider",
        )) {
            assertTrue("LocalAdbController missing $needle", adb.contains(needle))
        }
    }
}
