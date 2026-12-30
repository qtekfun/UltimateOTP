// SPDX-FileCopyrightText: 2026 UltimateOTP contributors
// SPDX-License-Identifier: GPL-3.0-or-later

package com.alforjadigital.ultimateotp.core.support.autofill

/**
 * The browsers whose word on the page they show is taken, by the SHA-256 of their signing
 * certificate. Any app can report any web address to an autofill service, so the name of the
 * package is not enough. Source: the public list of browsers that Android's password manager uses
 * (https://www.gstatic.com/gpm-passkeys-privileged-apps/apps.json, read on 2026-12-26), release builds only.
 */
object KnownBrowsers {
    /** Certificate digests (lower-case hex) that [packageName] may be signed with; empty if it is not known. */
    fun certificates(packageName: String): Set<String> = SIGNERS.filterValues { packageName in it }.keys

    internal val SIGNERS: Map<String, Set<String>> =
        mapOf(
            "f0fd6c5b410f25cb25c3b53346c8972fae30f8ee7411df910480ad6b2d60db83" to
                setOf("com.android.chrome"),
            "da633d34b69e63ae2103b49d53ce052fc5f7f3c53aab94fdc2a208bdfd14249c" to
                setOf("com.chrome.beta"),
            "3d7a1223019aa39d9ea0e3436ab7c0896bfb4fb679f4de5fe7c23f326c8f994a" to
                setOf("com.chrome.beta", "com.chrome.dev"),
            "9044ee5fee4bbc5e21dd44665431c4eb1f1f71a32716a0bc927bcbb39233cabf" to
                setOf("com.chrome.dev"),
            "2019dfa1fb23efbf70c5bcd1443c5beab04f3f2ff4366e9ac1e3457639a24cfc" to
                setOf("com.chrome.canary"),
            "c6adb8b83c6d4c17d292afde56fd488a51d316ff8f2c11c5410223bff8a7dbb3" to
                setOf("org.chromium.chrome", "app.vanadium.browser"),
            "a78b62a5165b4494b2fead9e76a280d22d937fee6251aece599446b2ea319b04" to
                setOf("org.mozilla.firefox", "org.mozilla.firefox_beta"),
            "6203a473be36d64ee37f87fa500edbc79eab930610ab9b9fa4ca7d5c1f1b4ffc" to
                setOf("org.mozilla.focus", "org.mozilla.klar"),
            "bc0488838d06f4ca6bf32386daab0dd8ebcf3e7730787459f62fb3cd14a1baaa" to
                setOf("org.mozilla.fennec_aurora"),
            "5004779088e7f988d5bc5cc5f8798febf4f8cd084a1b2a46efd4c8ee4aeaf211" to
                setOf("org.mozilla.fenix"),
            "01e1999710a82c2749b4d50c445dc85d670b6136089d0a766a73827c82a1eac9" to
                setOf("com.microsoft.emmx.canary", "com.microsoft.emmx.dev", "com.microsoft.emmx.beta", "com.microsoft.emmx"),
            "9c2db70513515fdbfbbc585b3edf3d7123d4dc67c94ffd306361c1d79bbf18ac" to
                setOf("com.brave.browser", "com.brave.browser_beta", "com.brave.browser_nightly"),
            "e8a78544655ba8c09817f732768f5689b1662ec4b2bc5a0bc0ec138d33ca3d1e" to
                setOf("com.vivaldi.browser", "com.vivaldi.browser.snapshot"),
            "34df0e7a9f1cf1892e45c056b4973cd81ccf148a4050d11aea4ac5a65f900a42" to
                setOf("com.sec.android.app.sbrowser", "com.sec.android.app.sbrowser.beta"),
            "aca405ded8b25cb2e8c6da69425d2b4307d087c1276fc06ad5942731ccc51dba" to
                setOf("com.yandex.browser"),
            "bb7bb31c573c46a1da7fc5c528a6acf432108456feec50810c7f33694eb3d2d4" to
                setOf("com.duckduckgo.mobile.android"),
            "0b8b8523bb4aeffa346e4bdd4fbf7d193450569aa14aaad4adfd94a3f7b227bb" to
                setOf("com.naver.whale"),
            "b29aa0bbdc9fd9def55dc56ea7d74576d5846cbcf5e5abd305e2d9319e4f42ae" to
                setOf("com.heytap.browser"),
            "aff8a749cf0e7d754465d0fbfa7b8d0c645e225c10c6e232ada0d9748836b8e5" to
                setOf("com.heytap.browser"),
            "a8fea4cafb9332da26b8e6810817c1da90a5030e35a60a79e06c9097aac6a442" to
                setOf("com.heytap.browser"),
            "db9540661078836e4eb166f69ef407309e8dae3334685ec8f6fa2f1381b9acf6" to
                setOf("cz.seznam.sbrowser"),
            "57acbc525f1b2ebd19196cd6f014397cc910fd18841e0ae850febc3e1e593ff2" to
                setOf("com.opera.mini.native", "com.opera.mini.native.beta"),
            "2939997a2d8f07303ceb37ad6810afef0bda710be2116476e3525a7379ec2e1a" to
                setOf("net.waterfox.android.release"),
            "5d6afbf87f652af04647ada0df634cf22370900b164b09d50bd23aa2cb5285b8" to
                setOf("com.opera.browser", "com.opera.browser.beta"),
            "095540494d53f48ca051bc86c392c46edb29725da5592bd8af3c3d027b3166bb" to
                setOf("io.github.jqssun.helium"),
        )
}
