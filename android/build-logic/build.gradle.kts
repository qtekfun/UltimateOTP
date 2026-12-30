// SPDX-FileCopyrightText: 2026 UltimateOTP contributors
// SPDX-License-Identifier: GPL-3.0-or-later

import org.jetbrains.kotlin.gradle.dsl.JvmTarget

buildscript {
    dependencies {
        constraints {
            libs.bundles.patched
                .get()
                .forEach { add("classpath", "${it.module}:${it.versionConstraint.requiredVersion}") }
        }
    }
}

plugins {
    `kotlin-dsl`
    alias(libs.plugins.detekt)
    alias(libs.plugins.ktlint)
}

apply(from = "../gradle/patched.gradle.kts")

group = "com.alforjadigital.ultimateotp.buildlogic"

java {
    sourceCompatibility = JavaVersion.VERSION_17
    targetCompatibility = JavaVersion.VERSION_17
}

kotlin {
    compilerOptions {
        jvmTarget.set(JvmTarget.JVM_17)
        allWarningsAsErrors.set(true)
    }
}

detekt {
    buildUponDefaultConfig = true
    allRules = false
    config.setFrom(file("../config/detekt/detekt.yml"))
}

tasks.withType<io.gitlab.arturbosch.detekt.Detekt>().configureEach {
    jvmTarget = "17"
}

ktlint {
    version.set(libs.versions.ktlint)
}

dependencies {
    // compileOnly: the main build puts these plugins on its classpath (root build.gradle.kts).
    compileOnly(libs.android.gradle.plugin)
    compileOnly(libs.kotlin.gradle.plugin)
    compileOnly(libs.detekt.gradle.plugin)
    compileOnly(libs.ktlint.gradle.plugin)
    compileOnly(libs.licensee.gradle.plugin)
    compileOnly(libs.kover.gradle.plugin)

    testImplementation(platform(libs.junit.bom))
    testImplementation(libs.junit.jupiter)
    testRuntimeOnly(libs.junit.platform.launcher)
}

tasks.test {
    useJUnitPlatform()
}

val conventions = "com.alforjadigital.ultimateotp.buildlogic"

gradlePlugin {
    plugins {
        register("androidApplication") {
            id = "uotp.android.application"
            implementationClass = "$conventions.AndroidApplicationConventionPlugin"
        }
        register("androidLibrary") {
            id = "uotp.android.library"
            implementationClass = "$conventions.AndroidLibraryConventionPlugin"
        }
        register("jvmLibrary") {
            id = "uotp.jvm.library"
            implementationClass = "$conventions.JvmLibraryConventionPlugin"
        }
    }
}
