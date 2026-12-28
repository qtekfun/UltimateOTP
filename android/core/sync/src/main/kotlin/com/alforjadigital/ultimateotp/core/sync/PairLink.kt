// SPDX-FileCopyrightText: 2026 UltimateOTP contributors
// SPDX-License-Identifier: GPL-3.0-or-later

package com.alforjadigital.ultimateotp.core.sync

import java.net.URI
import java.net.URLDecoder
import java.net.URLEncoder

/** `uotp://pair?v=1&s=<server>&p=<pairing id>&k=<secret>&a=<approver Ed25519>&m=<SHA-256 of its X-Wing key>` (crypto-format.md §5.4). */
data class PairLink(
    val server: String,
    val pairingId: String,
    val secret: String,
    val approverEd25519: String,
    /** Lets the new device confirm the approver's receiving key too; older versions do not send it. */
    val approverKemSha256: String? = null,
) {
    fun format(): String =
        "uotp://pair?v=1&s=${enc(server)}&p=${enc(pairingId)}&k=${enc(secret)}&a=${enc(approverEd25519)}" +
            approverKemSha256?.let { "&m=${enc(it)}" }.orEmpty()

    /** No secret in logs. */
    override fun toString(): String = "PairLink(server=$server, pairingId=$pairingId)"

    companion object {
        private const val PART_A = 3

        fun parse(link: String): PairLink? {
            val q = query(link, "uotp://pair")?.takeIf { it["v"] == "1" }
            val parts = listOf("s", "p", "k", "a").map { q?.get(it) }
            return if (parts.any { it == null }) {
                null
            } else {
                parts.requireNoNulls().let {
                    PairLink(
                        it[0],
                        it[1],
                        it[2],
                        it[PART_A],
                        q?.get("m"),
                    )
                }
            }
        }
    }
}

/** The server CLI's `uotp://enroll?server=…&token=…` link (an enrollment token for this device). */
data class EnrollLink(
    val server: String,
    val token: String,
) {
    override fun toString(): String = "EnrollLink(server=$server)"

    companion object {
        fun parse(link: String): EnrollLink? {
            val q = query(link, "uotp://enroll")
            val server = q?.get("server")
            val token = q?.get("token")
            return if (server == null || token == null) null else EnrollLink(server, token)
        }
    }
}

private fun enc(s: String): String = URLEncoder.encode(s, Charsets.UTF_8.name())

internal fun query(
    link: String,
    prefix: String,
): Map<String, String>? {
    val trimmed = link.trim()
    if (!trimmed.startsWith(prefix, ignoreCase = true)) return null
    val q = trimmed.substringAfter('?', "")
    return q.split('&').filter { '=' in it }.associate {
        URLDecoder.decode(it.substringBefore('='), Charsets.UTF_8.name()) to
            URLDecoder.decode(it.substringAfter('='), Charsets.UTF_8.name())
    }
}

/**
 * Where enrollment and recovery requests go (decisions.md item 4). The server keeps those routes
 * LAN-only by default; the client mirrors it so a password never travels to an address the owner
 * did not mean, unless the owner allowed remote enrollment.
 */
object EnrollmentPolicy {
    sealed interface Choice {
        data class Use(
            val url: String,
        ) : Choice

        /** Remote enrollment is off and no LAN address is configured. */
        data object Refused : Choice

        /** The address is `http://`: Android refuses cleartext traffic (and a code or password must not travel in it). */
        data object InsecureUrl : Choice
    }

    fun choose(
        serverUrl: String,
        enrollmentUrl: String,
        allowRemote: Boolean,
        allowCleartext: Boolean = false,
    ): Choice {
        val choice =
            when {
                enrollmentUrl.isNotBlank() -> Choice.Use(enrollmentUrl.trim())
                isLocal(serverUrl) || allowRemote -> Choice.Use(serverUrl.trim())
                else -> Choice.Refused
            }
        // The server always sits behind HTTPS; plain http is only for debuggable builds.
        val cleartext = choice is Choice.Use && !choice.url.startsWith("https://", ignoreCase = true)
        return if (cleartext && !allowCleartext) Choice.InsecureUrl else choice
    }

    /** RFC 1918, loopback, link-local, ULA, CGNAT (Tailscale) and `.local`/`.lan`/`.home.arpa` names. */
    fun isLocal(url: String): Boolean {
        // The parser of the platform, so that this and the HTTP client agree on what the host is.
        val host = runCatching { URI(url.trim()).host }.getOrNull()?.lowercase().orEmpty()
        val v6 = host.removeSurrounding("[", "]")
        if (v6 != host) return v6 == "::1" || PRIVATE_V6.matches(v6)
        return host == "localhost" || LOCAL_SUFFIXES.any(host::endsWith) || PRIVATE_V4.any { it.matches(host) }
    }

    private val LOCAL_SUFFIXES = listOf(".local", ".lan", ".home.arpa")

    /** `fc00::/7` (unique local) and `fe80::/10` (link-local). */
    private val PRIVATE_V6 = Regex("""^(f[cd][0-9a-f]{2}|fe[89ab][0-9a-f]):.*""")

    private val PRIVATE_V4 =
        listOf(
            Regex("""^10\.\d+\.\d+\.\d+$"""),
            Regex("""^192\.168\.\d+\.\d+$"""),
            Regex("""^172\.(1[6-9]|2\d|3[01])\.\d+\.\d+$"""),
            Regex("""^127\.\d+\.\d+\.\d+$"""),
            Regex("""^169\.254\.\d+\.\d+$"""),
            Regex("""^100\.(6[4-9]|[7-9]\d|1[01]\d|12[0-7])\.\d+\.\d+$"""),
        )
}
