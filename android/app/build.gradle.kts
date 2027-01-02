// SPDX-FileCopyrightText: 2026 UltimateOTP contributors
// SPDX-License-Identifier: GPL-3.0-or-later

plugins {
    id("uotp.android.application")
    alias(libs.plugins.ksp)
    alias(libs.plugins.hilt)
}

/**
 * The app version lives in one place, `appVersion` in gradle.properties (SemVer). The version code
 * is derived from it: (MAJOR*10000 + MINOR*100 + PATCH) * 100 + 99, as in the other apps.
 */
val appVersion = providers.gradleProperty("appVersion").get()

fun versionCodeOf(version: String): Int {
    val match =
        Regex("""(\d+)\.(\d+)\.(\d+)""").matchEntire(version)
            ?: error("appVersion must be MAJOR.MINOR.PATCH: $version")
    val (major, minor, patch) = match.destructured.toList().map { it.toInt() }
    require(minor < 100 && patch < 100)
    return (major * 10_000 + minor * 100 + patch) * 100 + 99
}

android {
    namespace = "com.alforjadigital.ultimateotp"

    defaultConfig {
        applicationId = "com.alforjadigital.ultimateotp"
        versionCode = versionCodeOf(appVersion)
        versionName = appVersion
        testInstrumentationRunner = "androidx.test.runner.AndroidJUnitRunner"
        // 64-bit only: a 32-bit process cannot always find the 1 GiB in one piece that Argon2id needs (docs/testing.md).
        ndk.abiFilters += listOf("arm64-v8a", "x86_64")
    }

    buildTypes {
        release {
            // Never signed by Gradle: the release workflow signs in a job of its own.
            // The git commit is not part of the APK: a build from a source tarball must match.
            vcsInfo.include = false
            isMinifyEnabled = true
            isShrinkResources = true
            proguardFiles(getDefaultProguardFile("proguard-android-optimize.txt"), "proguard-rules.pro")
        }

        // The release build as an emulator can run it: the same R8 configuration and resource
        // shrinking (`initWith(release)`), signed with the debug key, installed next to the real
        // app under its own package so it can never replace or wipe the owner's data. The only
        // differences are listed in src/smoke (a network security config for 10.0.2.2) and in
        // docs/testing.md. Not published, not signed with the release key.
        create("smoke") {
            initWith(getByName("release"))
            matchingFallbacks += "release"
            signingConfig = signingConfigs.getByName("debug")
            applicationIdSuffix = ".smoke"
            isDebuggable = false
            // What the test APK borrows from the app: see the file.
            proguardFile("proguard-smoke.pro")
        }
    }

    buildFeatures {
        buildConfig = true
    }

    // Brand icons are long paths by nature; see lint.xml.
    lint {
        lintConfig = file("lint.xml")
    }

    packaging {
        // The JNA AAR and the libsodium AAR both carry native libraries; keep them uncompressed
        // and page-aligned (16 KB devices).
        jniLibs.useLegacyPackaging = false
        // Reproducible builds: without this AGP strips the prebuilt libraries with the NDK it finds in
        // the SDK, so the APK depends on whether an NDK is installed and on its version (a build
        // machine without one keeps the symbols). Packaging them as they come makes the APK the
        // same everywhere (docs/reproducible-builds.md).
        jniLibs.keepDebugSymbols += "**/*.so"
    }
}

dependencies {
    implementation(project(":core:vault"))
    implementation(project(":core:sync"))
    implementation(project(":core:support"))

    implementation(libs.androidx.core.ktx)
    implementation(libs.androidx.activity.compose)
    implementation(libs.androidx.lifecycle.runtime.compose)
    implementation(libs.androidx.lifecycle.viewmodel.compose)
    implementation(libs.androidx.lifecycle.process)

    implementation(platform(libs.androidx.compose.bom))
    implementation(libs.androidx.compose.ui)
    implementation(libs.androidx.compose.ui.graphics)
    implementation(libs.androidx.compose.ui.tooling.preview)
    implementation(libs.androidx.compose.material3)
    implementation(libs.androidx.compose.material.icons.core)
    implementation(libs.androidx.compose.material.icons.extended)
    implementation(libs.androidx.core.splashscreen)
    debugImplementation(libs.androidx.compose.ui.tooling)

    implementation(libs.androidx.navigation.compose)
    implementation(libs.androidx.hilt.navigation.compose)
    implementation(libs.androidx.datastore.preferences)
    implementation(libs.androidx.biometric)

    // QR scanning: CameraX for frames, ZXing core (pure Java) for decoding. No ML Kit / Play Services.
    implementation(libs.androidx.camera.core)
    implementation(libs.androidx.camera.camera2)
    implementation(libs.androidx.camera.lifecycle)
    implementation(libs.androidx.camera.view)
    implementation(libs.zxing.core)

    // What `:core:crypto` calls: libsodium and JNA, with their libraries for Android.
    runtimeOnly(variantOf(libs.sodium.android) { artifactType("aar") })
    runtimeOnly(variantOf(libs.jna) { artifactType("aar") })

    implementation(libs.hilt.android)
    ksp(libs.hilt.compiler)

    testImplementation(libs.junit4)
    testImplementation(libs.robolectric)
    testImplementation(libs.androidx.test.core)
    // Screenshots of the screens on the JVM (Robolectric native graphics); test scope only.
    testImplementation(libs.roborazzi)
    testImplementation(libs.roborazzi.compose)
    testImplementation(platform(libs.androidx.compose.bom))
    testImplementation(libs.androidx.compose.ui.test.junit4)
    testImplementation(libs.kotlinx.coroutines.test)
    testImplementation(testFixtures(project(":core:sync")))

    // Instrumented tests (emulator, CI only): black-box UI Automator, see docs/testing.md.
    androidTestImplementation(libs.androidx.test.runner)
    androidTestImplementation(libs.androidx.test.ext.junit)
    androidTestImplementation(libs.androidx.test.uiautomator)
}

// The screen screenshots (src/test/.../screenshots) are written on every test run, to
// build/screenshots, for review; they are not compared against goldens (fonts differ per host).
tasks.withType<Test>().configureEach {
    systemProperty("roborazzi.test.record", "true")
}

// An instrumentation that dies before its first test is reported as a run of zero tests, and as a success:
// the journeys were green in CI for months without running. No test run, no green.
listOf("debug", "smoke").forEach { buildType ->
    val taskName = "connected${buildType.replaceFirstChar(Char::uppercase)}AndroidTest"
    val results = layout.buildDirectory.dir("outputs/androidTest-results/connected/$buildType")
    // Each run overwrites the reports of the one before: the log is where a failure stays readable.
    val printFailures =
        tasks.register("print${taskName.replaceFirstChar(Char::uppercase)}Failures") {
            doLast {
                results
                    .get()
                    .asFile
                    .walk()
                    .filter { it.name.startsWith("TEST-") && it.extension == "xml" }
                    .flatMap { Regex("(?s)<failure>(.*?)</failure>").findAll(it.readText()) }
                    .forEach { println("Failed on the device: ${it.groupValues[1]}") }
            }
        }
    tasks.matching { it.name == taskName }.configureEach {
        finalizedBy(printFailures)
        doLast {
            val ran =
                results
                    .get()
                    .asFile
                    .walk()
                    .filter { it.name.startsWith("TEST-") && it.extension == "xml" }
                    .sumOf { Regex("<testcase ").findAll(it.readText()).count() }
            if (ran == 0) throw GradleException("$name ran no test: the instrumentation did not start (see logcat)")
        }
    }
}

// What R8 did to the classes that are reached by name at run time (JNA's native half looks for its
// classes and fields, Room loads `*_Impl`, the manifest names the
// application and the activity) or through generated code (kotlinx.serialization). A rule that
// stops working shows up here, on any machine, long before a phone does. Runs R8 once.
val verifyMinifiedBuild =
    tasks.register("verifyMinifiedBuild") {
        group = "verification"
        description = "Checks R8's mapping for classes that must keep their name or must survive."
        val mapping = layout.buildDirectory.file("outputs/mapping/smoke/mapping.txt")
        // R8 writes mapping.prt; the Compose mapping merge turns it into the mapping.txt read here.
        dependsOn("minifySmokeWithR8", "mergeSmokeComposeMapping")
        inputs.file(mapping)
        doLast {
            val renamedTo = mutableMapOf<String, String>()
            mapping.get().asFile.useLines { lines ->
                lines.filter { it.isNotEmpty() && !it[0].isWhitespace() && it[0] != '#' }.forEach { line ->
                    val (from, to) = line.removeSuffix(":").split(" -> ")
                    renamedTo[from] = to
                }
            }
            val mustKeepName =
                listOf(
                    "com.alforjadigital.ultimateotp.UotpApplication",
                    "com.alforjadigital.ultimateotp.MainActivity",
                    "com.alforjadigital.ultimateotp.core.vault.db.VaultDatabase_Impl",
                    "com.sun.jna.Native",
                    "com.sun.jna.NativeLibrary",
                    "com.sun.jna.NativeLong",
                    "com.sun.jna.Pointer",
                    "com.sun.jna.Structure",
                    "com.sun.jna.ptr.NativeLongByReference",
                )
            val mustSurvive =
                listOf(
                    "com.alforjadigital.ultimateotp.core.crypto.PasswordKdf",
                    "com.alforjadigital.ultimateotp.core.crypto.KdfParams",
                    "com.alforjadigital.ultimateotp.core.sync.api.SignupRequest\$\$serializer",
                    "com.alforjadigital.ultimateotp.core.sync.api.SrpVerifyRequest\$\$serializer",
                    "com.alforjadigital.ultimateotp.core.sync.SyncEngine",
                    "com.alforjadigital.ultimateotp.core.vault.VaultRepository",
                    "com.alforjadigital.ultimateotp.sync.SyncController",
                )
            val problems =
                mustKeepName.filter { renamedTo[it] != it }.map { "$it was ${renamedTo[it]?.let { n -> "renamed to $n" } ?: "removed"}" } +
                    mustSurvive.filter { renamedTo[it] == null || renamedTo[it]!!.startsWith("R8\$\$REMOVED") }.map { "$it was removed" }
            if (problems.isNotEmpty()) {
                throw GradleException("R8 changed classes that are used by name:\n  " + problems.joinToString("\n  "))
            }
            logger.lifecycle("verifyMinifiedBuild: ${mustKeepName.size} names kept, ${mustSurvive.size} classes present")
        }
    }

tasks.named("check") { dependsOn(verifyMinifiedBuild) }
