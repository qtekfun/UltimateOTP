// SPDX-FileCopyrightText: 2026 UltimateOTP contributors
// SPDX-License-Identifier: GPL-3.0-or-later

package com.alforjadigital.ultimateotp.buildlogic

import com.android.build.api.dsl.CommonExtension
import org.gradle.api.JavaVersion
import org.gradle.api.Project
import org.gradle.api.tasks.testing.Test
import org.gradle.kotlin.dsl.configure
import org.gradle.kotlin.dsl.withType
import org.jetbrains.kotlin.gradle.dsl.JvmTarget
import org.jetbrains.kotlin.gradle.dsl.KotlinAndroidProjectExtension
import org.jetbrains.kotlin.gradle.dsl.KotlinVersion
import java.io.File

internal const val COMPILE_SDK = 37
internal const val COMPILE_SDK_MINOR = 1
internal const val TARGET_SDK = 37

/** Android 8.0: the Keystore features the vault needs (AES-GCM keys, user authentication). */
internal const val MIN_SDK = 26
internal val JVM_TARGET = JvmTarget.JVM_17

/** Hilt 2.61 cannot read Kotlin 2.5 metadata yet. */
internal val KOTLIN_LANGUAGE = KotlinVersion.KOTLIN_2_4
internal val JAVA_VERSION = JavaVersion.VERSION_17

/**
 * What every Android module shares: SDK levels, Java/Kotlin 17 bytecode, Kotlin and Lint
 * warnings as errors, Robolectric-friendly unit tests.
 */
internal fun Project.configureAndroid(android: CommonExtension) {
    android.apply {
        // Compose 1.13 is built against API 37.1.
        compileSdk {
            version = release(COMPILE_SDK) { minorApiLevel = COMPILE_SDK_MINOR }
        }
        defaultConfig.minSdk = MIN_SDK

        compileOptions.apply {
            sourceCompatibility = JAVA_VERSION
            targetCompatibility = JAVA_VERSION
        }

        lint.apply {
            warningsAsErrors = true
            abortOnError = true
            checkReleaseBuilds = true
            // A string without its translation must not ship.
            error += "MissingTranslation"
        }

        // Robolectric reads the merged resources and manifest.
        testOptions.unitTests.isIncludeAndroidResources = true
    }

    extensions.configure<KotlinAndroidProjectExtension> {
        compilerOptions {
            jvmTarget.set(JVM_TARGET)
            languageVersion.set(KOTLIN_LANGUAGE)
            allWarningsAsErrors.set(true)
        }
    }

    android.sourceSets
        .getByName("test")
        .kotlin.directories
        .add(testGuardDir().path)

    // Robolectric's FileDescriptor interceptor reflects into java.io, closed by default since JDK 17,
    // and SDK 36 shared memory reaches jdk.internal.access.
    tasks.withType<Test>().configureEach {
        // Robolectric downloads Android by itself: from the same mirror as settings.gradle.kts.
        systemProperty("robolectric.dependency.repo.id", "maven-central-mirror")
        systemProperty(
            "robolectric.dependency.repo.url",
            "https://maven-central.storage-download.googleapis.com/maven2",
        )
        jvmArgs(
            "--add-opens=java.base/java.io=ALL-UNNAMED",
            "--add-exports=java.base/jdk.internal.access=ALL-UNNAMED",
        )
    }
}

/**
 * Unit tests run on a computer: they need the JNA and the libsodium made for it (crypto-format.md §1.3). Every module
 * has them, because most reach `:core:crypto` in the end.
 */
internal fun Project.useNativeLibrariesInUnitTests() {
    dependencies.add("testRuntimeOnly", libs.findLibrary("jna").get())
    val sodium = libs.findLibrary("sodium-jvm").get().map { "${it.module}:${it.versionConstraint.requiredVersion}@jar" }
    dependencies.add("testRuntimeOnly", sodium)
}

/**
 * The guard test (`config/testguard`) joins every module's unit tests: JUnit skips a `@Test` that
 * returns a value without a word, and this fails the build instead.
 */
internal fun Project.testGuardDir(): File =
    isolated.rootProject.projectDirectory
        .dir("config/testguard")
        .asFile
