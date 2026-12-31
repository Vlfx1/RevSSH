plugins {
    id("com.android.application")
    id("org.jetbrains.kotlin.android")
}

android {
    namespace = "dev.revssh.android"
    compileSdk = 35

    defaultConfig {
        applicationId = "dev.revssh.android"
        minSdk = 26
        targetSdk = 35
        versionCode = 1
        versionName = "0.3.0"
    }

    buildTypes {
        release {
            isMinifyEnabled = false
            proguardFiles(
                getDefaultProguardFile("proguard-android-optimize.txt"),
                "proguard-rules.pro"
            )
        }
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }

    kotlinOptions {
        jvmTarget = "17"
    }

    buildFeatures {
        buildConfig = true
    }

    testOptions {
        unitTests.isReturnDefaultValues = true
    }

    lint {
        abortOnError = true
        checkReleaseBuilds = false
        disable += setOf("GradleDependency", "NewerVersionAvailable")
    }

    packaging {
        resources {
            excludes += setOf(
                "META-INF/DEPENDENCIES",
                "META-INF/LICENSE*",
                "META-INF/NOTICE*",
                "META-INF/INDEX.LIST",
                "META-INF/versions/9/OSGI-INF/MANIFEST.MF"
            )
        }
    }
}

dependencies {
    implementation("androidx.core:core-ktx:1.15.0")
    implementation("androidx.appcompat:appcompat:1.7.0")
    implementation("com.google.android.material:material:1.12.0")
    implementation("androidx.activity:activity-ktx:1.9.3")
    implementation("androidx.lifecycle:lifecycle-runtime-ktx:2.8.7")
    implementation("org.jetbrains.kotlinx:kotlinx-coroutines-android:1.9.0")

    implementation("com.hierynomus:sshj:0.50.0")
    implementation("org.bouncycastle:bcprov-jdk18on:1.87")
    implementation("dev.rikka.shizuku:api:13.1.5")
    implementation("dev.rikka.shizuku:provider:13.1.5")
    runtimeOnly("org.slf4j:slf4j-nop:2.0.17")

    testImplementation("junit:junit:4.13.2")
    testImplementation("org.json:json:20240303")
    testImplementation("org.jetbrains.kotlinx:kotlinx-coroutines-test:1.9.0")
}

tasks.register("checkLineBudget") {
    group = "verification"
    description = "Verify every .kt and .xml source file under app/src is <= 800 physical lines."
    doLast {
        val maxLines = 800
        val srcRoot = file("src")
        val violations = mutableListOf<String>()
        var checked = 0
        srcRoot.walkTopDown()
            .filter { it.isFile && (it.extension == "kt" || it.extension == "xml") }
            .sortedBy { it.path }
            .forEach { f ->
                checked += 1
                val raw = f.readBytes()
                val lines = if (raw.isEmpty()) 0 else raw.toString(Charsets.UTF_8)
                    .replace("\r\n", "\n")
                    .trimEnd('\n')
                    .split("\n").size
                if (lines > maxLines) {
                    violations += "${f.relativeTo(projectDir)}: $lines/$maxLines"
                }
            }
        if (checked == 0) {
            throw GradleException("Line budget check found no .kt/.xml source files (fail-closed)")
        }
        if (violations.isNotEmpty()) {
            throw GradleException("Line budget exceeded (> $maxLines):\n" + violations.joinToString("\n"))
        }
        println("[checkLineBudget] PASS: $checked files <= $maxLines lines")
    }
}
