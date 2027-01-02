// SPDX-FileCopyrightText: 2026 UltimateOTP contributors
// SPDX-License-Identifier: GPL-3.0-or-later

package com.alforjadigital.ultimateotp.ui.icons

import java.text.Normalizer
import java.util.Locale

/** What to draw for an account: a brand icon, or a coloured letter. */
sealed interface IssuerVisual {
    data class Brand(
        val icon: PackIcon,
    ) : IssuerVisual

    /** [argb] is a stable colour derived from the name; [brand] is true when it is the brand's own. */
    data class Letter(
        val letter: String,
        val argb: Int,
        val brand: Boolean = false,
    ) : IssuerVisual
}

/**
 * Finds the icon of an issuer. Everything is plain Kotlin on strings, so it is testable on the JVM:
 * `GitHub`, `github.com`, `GitHub Inc.` and `accounts.github.com` are the same issuer.
 */
object IssuerIcons {
    /** Keys of the icon pack a name resolves to when it differs from the slug itself (keys are squashed names). */
    private val ALIASES: Map<String, String> =
        mapOf(
            "aws" to "amazonwebservices",
            "twitter" to "x",
            "xcorp" to "x",
            "meta" to "facebook",
            "fb" to "facebook",
            "gmail" to "google",
            "googleaccount" to "google",
            "googlemail" to "google",
            "youtubemusic" to "youtube",
            "gcp" to "googlecloud",
            "googlecloudplatform" to "googlecloud",
            "chrome" to "googlechrome",
            "appleid" to "apple",
            "applecomputer" to "apple",
            "digital" to "digitalocean",
            "digitaloceanspaces" to "digitalocean",
            "npmjs" to "npm",
            "npmregistry" to "npm",
            "pythonpackageindex" to "pypi",
            "dockerhub" to "docker",
            "hetzneronline" to "hetzner",
            "hetznercloud" to "hetzner",
            "ovhcloud" to "ovh",
            "ovhtelecom" to "ovh",
            "pm" to "protonmail",
            "protonaccount" to "proton",
            "bitwardenvault" to "bitwarden",
            "blockchain" to "blockchaindotcom",
            "itch" to "itchdotio",
            "gog" to "gogdotcom",
            "battle" to "battledotnet",
            "battlenet" to "battledotnet",
            "blizzard" to "battledotnet",
            "epic" to "epicgames",
            "psn" to "playstation",
            "playstationnetwork" to "playstation",
            "humble" to "humblebundle",
            "riot" to "riotgames",
            "claude" to "anthropic",
            "transferwise" to "wise",
            "1and1" to "ionos",
            "tutanota" to "tuta",
            "pia" to "privateinternetaccess",
            "srht" to "sourcehut",
            "hubspotcrm" to "hubspot",
            "keepass" to "keepassxc",
            "arch" to "archlinux",
            "redhatenterprise" to "redhat",
            "htb" to "hackthebox",
            "hugging" to "huggingface",
            "atlassiancloud" to "atlassian",
            "bitbucketcloud" to "bitbucket",
            "firefoxaccount" to "firefox",
            "mozillafirefox" to "firefox",
            "icloudmail" to "icloud",
            "ubuntuone" to "ubuntu",
            "canonical" to "ubuntu",
            "googleauthenticator" to "google",
            "stripedashboard" to "stripe",
            "enteauth" to "ente",
            "azure" to "microsoftazure",
            "cryptocom" to "crypto",
            "booking" to "bookingdotcom",
            "nintendo" to "nintendoaccount",
            "onepassword" to "1password",
        )

    /** Brands missing from the pack: a letter on the brand's colour (0xRRGGBB) instead of the mark. */
    private val BRAND_ONLY: Map<String, Pair<String, Int>> =
        mapOf(
            "microsoft" to ("M" to 0x0078D4),
            "live" to ("L" to 0x0078D4),
            "office365" to ("O" to 0xD83B01),
            "oracle" to ("O" to 0xF80000),
            "ibm" to ("I" to 0x1F70C1),
            "ledger" to ("L" to 0x000000),
            "debian" to ("D" to 0xA81D33),
            "fedora" to ("F" to 0x51A2DA),
            "jenkins" to ("J" to 0xD24939),
            "keycloak" to ("K" to 0x4D4D4D),
            "authy" to ("A" to 0xEC1C24),
            "duo" to ("D" to 0x6BBE4B),
            "canva" to ("C" to 0x00C4CC),
            "minecraft" to ("M" to 0x62B47A),
        )

    /**
     * The services people have codes for most often. Only these match by the first word of a longer name or by a
     * subdomain: with the whole pack, `Mercury Dental Clinic` or `mail.example.org` would get somebody else's logo.
     */
    private val WELL_KNOWN: Set<String> =
        """
        1password adobe airbnb airtable aliexpress amazon anthropic apple archlinux asana atlassian auth0 authentik autodesk
        backblaze battledotnet behance binance bitbucket bitstamp bitwarden blockchaindotcom brave bybit chatgpt circleci
        cloudflare codeberg coinbase confluence cpanel dashlane datadog digitalocean discord docker docusign dribbble dropbox
        duckduckgo duolingo ebay ente epicgames etsy evernote expressvpn facebook fastmail figma firefox gandi gemini gitea
        github gitlab godaddy gogdotcom google googlechrome googlecloud googledrive gradle hackerone hackthebox heroku hetzner
        hostinger hubspot huggingface humblebundle icloud ifttt ikea instagram intercom ionos itchdotio jetbrains jira kaggle
        keepassxc keeper kraken kucoin lastpass linkedin linode mailchimp mailgun mastodon medium mega metamask miro monzo
        mozilla mullvad n26 namecheap netflix netlify nextcloud nordvpn notion npm nuget okta okx onedrive openai openvpn
        opera outlook ovh packagist pagerduty paypal pinterest playstation porkbun privateinternetaccess proton protonmail
        protonvpn proxmox pypi qnap railway reddit redhat revolut riotgames robinhood roblox rubygems salesforce scaleway
        sentry shopify signal slack snapchat snyk sourcehut spotify squarespace stackexchange stackoverflow steam stripe
        surfshark synology tailscale telegram thunderbird tiktok trello trezor truenas tryhackme tumblr tuta twilio twitch
        uber ubisoft ubuntu unity vercel vultr webflow whatsapp wikipedia wireguard wise wix wordpress x xbox yahoo yarn
        youtube zapier zendesk zerotier zoho zoom
        """.split(Regex("\\s+"))
            .filter {
                it.isNotEmpty()
            }.toSet() + ALIASES.keys + BRAND_ONLY.keys

    private val SUFFIX_WORDS =
        setOf("inc", "llc", "ltd", "limited", "corp", "corporation", "gmbh", "co", "company", "sa", "ab", "ag", "plc", "bv", "oy", "sas")
    private val SECOND_LEVEL = setOf("co", "com", "org", "net", "gov", "edu", "ac")
    private val DOMAIN = Regex("^[a-z0-9-]+(\\.[a-z0-9-]+)+$")
    private const val MIN_FIRST_WORD = 3

    /** A name reduced to lowercase letters and digits: accents, case, spaces and punctuation gone. */
    fun squash(raw: String): String {
        val decomposed = Normalizer.normalize(raw, Normalizer.Form.NFD)
        return decomposed.filter { it.isLetterOrDigit() }.lowercase(Locale.ROOT)
    }

    /** The key a name resolves to (of the icon pack or a brand-only one), or null if unknown. */
    fun keyFor(name: String): String? {
        val cleaned = name.trim().lowercase(Locale.ROOT)
        val words =
            cleaned
                .replace(Regex("\\(.*?\\)"), " ")
                .split(Regex("[^\\p{L}\\p{N}]+"))
                .filter { it.isNotEmpty() && it !in SUFFIX_WORDS }
        // Most specific first: the domain, the whole name, then its first words.
        return domainKey(cleaned)
            ?: resolve(words.joinToString(""))
            ?: (words.size - 1 downTo 2).firstNotNullOfOrNull { resolve(words.take(it).joinToString("")) }
            ?: words.firstOrNull()?.takeIf { words.size > 1 && it.length >= MIN_FIRST_WORD }?.let { wellKnown(squash(it)) }
    }

    /** `accounts.google.com`: the domain or one above it, then its own label, then the other labels. */
    private fun domainKey(cleaned: String): String? {
        if (!DOMAIN.matches(cleaned)) return null
        val parts = cleaned.split('.')
        val labels = parts.dropLast(1).toMutableList()
        while (labels.size > 1 && labels.last() in SECOND_LEVEL) labels.removeAt(labels.lastIndex)
        return (0..parts.size - 2).firstNotNullOfOrNull { IconPack.find(parts.drop(it).joinToString("."))?.key }
            ?: labels.last().takeIf { it.length > 1 }?.let { resolve(squash(it)) }
            ?: labels.dropLast(1).asReversed().firstNotNullOfOrNull { wellKnown(squash(it)) }
    }

    private fun wellKnown(squashed: String): String? = if (squashed in WELL_KNOWN) resolve(squashed) else null

    private fun resolve(squashed: String): String? =
        when {
            squashed.isEmpty() -> null
            squashed in ALIASES -> ALIASES.getValue(squashed)
            else -> IconPack.find(squashed)?.key ?: squashed.takeIf { it in BRAND_ONLY }
        }

    /**
     * The visual of an account. [iconKey] is an explicit choice stored with the item (a slug), then the issuer,
     * then the label's own issuer prefix (`GitHub:me@x.org`), else a letter on a colour that depends only on the name.
     */
    fun visualFor(
        issuer: String,
        label: String = "",
        iconKey: String? = null,
    ): IssuerVisual {
        val key =
            iconKey?.let { IconPack.find(it)?.key ?: keyFor(it) }
                ?: keyFor(issuer)
                ?: label.substringBefore(':', "").takeIf { it.isNotBlank() }?.let { keyFor(it) }
        val brand = key?.let { IconPack.find(it) }
        val brandOnly = key?.let { BRAND_ONLY[it] }
        val name = issuer.ifBlank { label }.trim()
        return when {
            brand != null -> IssuerVisual.Brand(brand)
            brandOnly != null -> IssuerVisual.Letter(brandOnly.first, 0xFF000000.toInt() or brandOnly.second, brand = true)
            else -> IssuerVisual.Letter(initial(name), letterColor(name))
        }
    }

    /**
     * The bundled logos whose name contains [query] (key and name), the ones that start with it first; for a
     * blank one, the best known.
     */
    fun search(query: String): List<Pair<String, String>> {
        val wanted = squash(query)
        val found =
            if (wanted.isEmpty()) {
                WELL_KNOWN.mapNotNull { IconPack.find(it) }.distinct().sortedBy { it.title.lowercase(Locale.ROOT) }
            } else {
                IconPack.icons
                    .filter { icon -> wanted in icon.key || wanted in squash(icon.title) }
                    .sortedBy { !it.key.startsWith(wanted) }
            }
        return found.map { it.key to it.title }
    }

    /** First letter or digit of [name], upper-cased; `?` for an empty name. */
    fun initial(name: String): String {
        val c = name.firstOrNull { it.isLetterOrDigit() } ?: return "?"
        return c.toString().uppercase(Locale.ROOT)
    }

    private val LETTER_COLORS =
        intArrayOf(
            0xFF3B6FD4.toInt(),
            0xFF0F8A7D.toInt(),
            0xFF7A4BC9.toInt(),
            0xFFC2410C.toInt(),
            0xFFB4235A.toInt(),
            0xFF2F855A.toInt(),
            0xFF8A5A00.toInt(),
            0xFF1F7A9C.toInt(),
            0xFF5B5FC7.toInt(),
            0xFFB03A2E.toInt(),
            0xFF6B7A12.toInt(),
            0xFF4F5D75.toInt(),
        )

    private const val FNV_OFFSET = -0x7ee3623b
    private const val FNV_PRIME = 16777619

    /** A colour from a fixed palette by FNV-1a of the squashed name: the same on every device and run. */
    fun letterColor(name: String): Int {
        var hash = FNV_OFFSET
        squash(name).forEach { ch ->
            hash = (hash xor ch.code) * FNV_PRIME
        }
        return LETTER_COLORS[Math.floorMod(hash, LETTER_COLORS.size)]
    }
}
