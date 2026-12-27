// SPDX-FileCopyrightText: 2026 UltimateOTP contributors
// SPDX-License-Identifier: GPL-3.0-or-later

// Raises the libraries of the `patched` bundle (libs.versions.toml), wherever something asks for an older
// version with a known vulnerability: the app, its tests and the tools that Gradle plugins download.
// Never lowers one. tools/security/scan-deps.sh says what is left.

val patched =
    extensions
        .getByType<VersionCatalogsExtension>()
        .named("libs")
        .findBundle("patched")
        .get()
        .get()
        .associate { it.module.toString() to it.versionConstraint.requiredVersion }

/** The numbers of a version, without its qualifier: 33.7.2-jre is 33, 7, 2. */
fun numbers(version: String) = version.substringBefore('-').split('.').map { it.toIntOrNull() ?: 0 }

fun isOlder(
    version: String,
    than: String,
): Boolean {
    val pairs = numbers(version).let { a -> numbers(than).let { b -> List(maxOf(a.size, b.size)) { a.getOrElse(it) { 0 } to b.getOrElse(it) { 0 } } } }
    return pairs.firstOrNull { it.first != it.second }?.let { it.first < it.second } ?: false
}

configurations.configureEach {
    resolutionStrategy.eachDependency {
        val minimum = patched["${requested.group}:${requested.name}"]
        val asked = requested.version.orEmpty()
        if (minimum != null && asked.isNotEmpty() && isOlder(asked, minimum)) {
            // Guava has a variant for Android: keep the one that was asked for.
            useVersion(if (asked.endsWith("-android")) minimum.replace("-jre", "-android") else minimum)
            because("known vulnerabilities in $asked")
        }
    }
}
