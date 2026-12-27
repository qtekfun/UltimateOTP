// SPDX-FileCopyrightText: 2026 UltimateOTP contributors
// SPDX-License-Identifier: GPL-3.0-or-later

// The only module that touches keys (design.md §4.1): libsodium, called through JNA, and
// every format of docs/crypto-format.md. Pure Kotlin, so the JVM unit tests run the same code as
// the app, with a libsodium for Linux of the same version.

plugins {
    id("uotp.jvm.library")
    alias(libs.plugins.kotlin.serialization)
}

/** The PyNaCl-generated vectors of docs/crypto-format.md §13, read by CryptoVectorsTest. */
val vectorsFile: RegularFile =
    isolated.rootProject.projectDirectory.file("../docs/crypto-vectors/vectors.json")

/** `1.0.23-2` is libsodium 1.0.23: SodiumLibraryTest checks that this is the one that runs. */
val sodiumVersion =
    libs.versions.sodium
        .get()
        .substringBefore('-')

tasks.withType<Test>().configureEach {
    inputs.file(vectorsFile).withPathSensitivity(PathSensitivity.RELATIVE).withPropertyName("vectors")
    systemProperty("uotp.vectors", vectorsFile.asFile.absolutePath)
    systemProperty("uotp.sodium", sodiumVersion)
}

dependencies {
    // Who runs this module brings JNA and libsodium: the app, their Android files; the tests, the ones
    // for the JVM (build-logic, useNativeLibrariesInUnitTests).
    compileOnly(libs.jna)
    implementation(libs.bouncycastle.provider)
    implementation(libs.kotlinx.serialization.json)

    testImplementation(libs.kotest.property)
}
