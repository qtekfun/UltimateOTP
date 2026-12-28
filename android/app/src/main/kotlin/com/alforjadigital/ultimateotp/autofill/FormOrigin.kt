// SPDX-FileCopyrightText: 2026 UltimateOTP contributors
// SPDX-License-Identifier: GPL-3.0-or-later

package com.alforjadigital.ultimateotp.autofill

import android.annotation.SuppressLint
import android.content.Context
import android.content.pm.PackageManager
import android.os.Build
import com.alforjadigital.ultimateotp.core.support.autofill.KnownBrowsers
import java.security.MessageDigest

/** Who asks for a code: the app on the screen and, for a web form, the page it says it shows. */
class FormOrigin(
    val packageName: String?,
    val webDomain: String?,
    /** The app is a browser we know, by its signature. Any other app can claim to show any page. */
    val knownBrowser: Boolean,
) {
    companion object {
        fun of(
            context: Context,
            packageName: String?,
            webDomain: String?,
        ) = FormOrigin(packageName, webDomain, webDomain != null && packageName != null && isKnownBrowser(context, packageName))

        private fun isKnownBrowser(
            context: Context,
            packageName: String,
        ) = isKnownBrowser(packageName) { digests -> signedWithAny(context.packageManager, packageName, digests) }

        /** The name is not enough: the app must be [signedWith] one of the certificates of that browser. */
        fun isKnownBrowser(
            packageName: String,
            signedWith: (digests: Set<String>) -> Boolean,
        ): Boolean = KnownBrowsers.certificates(packageName).let { it.isNotEmpty() && signedWith(it) }

        private fun signedWithAny(
            packages: PackageManager,
            packageName: String,
            digests: Set<String>,
        ): Boolean =
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
                digests.any { digest ->
                    val bytes = digest.chunked(2).map { it.toInt(radix = 16).toByte() }.toByteArray()
                    packages.hasSigningCertificate(packageName, bytes, PackageManager.CERT_INPUT_SHA256)
                }
            } else {
                legacyDigests(packages, packageName).let { it.isNotEmpty() && digests.containsAll(it) }
            }

        @Suppress("DEPRECATION")
        @SuppressLint("PackageManagerGetSignatures") // Every signature must be a known one, so a second one gains nothing.
        private fun legacyDigests(
            packages: PackageManager,
            packageName: String,
        ): List<String> =
            try {
                packages.getPackageInfo(packageName, PackageManager.GET_SIGNATURES).signatures.orEmpty().map { signature ->
                    MessageDigest.getInstance("SHA-256").digest(signature.toByteArray()).joinToString("") { "%02x".format(it) }
                }
            } catch (_: PackageManager.NameNotFoundException) {
                emptyList()
            }
    }
}
