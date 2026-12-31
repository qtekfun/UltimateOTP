// SPDX-FileCopyrightText: 2026 UltimateOTP contributors
// SPDX-License-Identifier: GPL-3.0-or-later

pluginManagement {
    // Convention plugins shared by :app and the :core modules (quality gates, SDK levels).
    includeBuild("build-logic")
    repositories {
        // Google's mirror of Maven Central goes first: Maven Central limits how much one address downloads
        // and the CI starts empty every time. Every file is checked against verification-metadata.xml.
        maven("https://maven-central.storage-download.googleapis.com/maven2")
        google()
        mavenCentral()
        gradlePluginPortal()
    }
}

dependencyResolutionManagement {
    repositoriesMode.set(RepositoriesMode.FAIL_ON_PROJECT_REPOS)
    repositories {
        maven("https://maven-central.storage-download.googleapis.com/maven2")
        google()
        mavenCentral()
        // libsodium only comes from here, and nothing else does (docs/crypto-format.md §1.3).
        exclusiveContent {
            forRepository {
                ivy("https://github.com/alforjadigital/ultimate-sodium/releases/download") {
                    patternLayout { artifact("v[revision]/[artifact]-[revision].[ext]") }
                    metadataSources { artifact() }
                }
            }
            filter { includeGroup("com.qtekfun.sodium") }
        }
    }
}

rootProject.name = "UltimateOTP"
include(":app")
include(":core:otp")
include(":core:crypto")
include(":core:vault")
include(":core:sync")
include(":core:importers")
include(":core:support")
