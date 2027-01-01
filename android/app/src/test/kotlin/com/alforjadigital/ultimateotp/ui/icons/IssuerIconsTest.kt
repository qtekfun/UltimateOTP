// SPDX-FileCopyrightText: 2026 UltimateOTP contributors
// SPDX-License-Identifier: GPL-3.0-or-later

package com.alforjadigital.ultimateotp.ui.icons

import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertNotEquals
import org.junit.jupiter.api.Assertions.assertNull
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test

class IssuerIconsTest {
    @Test
    fun `spellings of one issuer find the same icon`() {
        listOf("GitHub", "Github", "github", "github.com", "GitHub Inc.", "gist.github.com", "GITHUB", " GitHub ").forEach {
            assertEquals("github", IssuerIcons.keyFor(it), it)
        }
        assertEquals("google", IssuerIcons.keyFor("Google LLC"))
        assertEquals("google", IssuerIcons.keyFor("accounts.google.com"))
        assertEquals("google", IssuerIcons.keyFor("Google Account"))
    }

    @Test
    fun `aliases and renamed brands`() {
        assertEquals("x", IssuerIcons.keyFor("Twitter"))
        assertEquals("x", IssuerIcons.keyFor("X Corp."))
        assertEquals("facebook", IssuerIcons.keyFor("Meta"))
        assertEquals("digitalocean", IssuerIcons.keyFor("Digital Ocean"))
        assertEquals("npm", IssuerIcons.keyFor("npmjs.com"))
        assertEquals("protonmail", IssuerIcons.keyFor("Proton Mail"))
        assertEquals("blockchaindotcom", IssuerIcons.keyFor("Blockchain.com"))
        assertEquals("1password", IssuerIcons.keyFor("1Password"))
    }

    @Test
    fun `self hosted instances match by their service label`() {
        assertEquals("gitlab", IssuerIcons.keyFor("gitlab.mycompany.com"))
        assertEquals("nextcloud", IssuerIcons.keyFor("nextcloud.example.org"))
    }

    @Test
    fun `unknown and ambiguous names do not match`() {
        assertNull(IssuerIcons.keyFor(""))
        assertNull(IssuerIcons.keyFor("Some Tiny Startup"))
        assertNull(IssuerIcons.keyFor("fosstodon.org"))
        assertNull(IssuerIcons.keyFor("X-Ray Labs"))
    }

    @Test
    fun `first word matches a longer name`() {
        assertEquals("steam", IssuerIcons.keyFor("Steam Community"))
        assertEquals("cloudflare", IssuerIcons.keyFor("Cloudflare Dashboard"))
    }

    @Test
    fun `only the best known services match by their first word or a subdomain`() {
        // In the pack, but an account with a longer name is not theirs.
        assertEquals("target", IssuerIcons.keyFor("Target"))
        assertNull(IssuerIcons.keyFor("Target Practice Club"))
        assertNull(IssuerIcons.keyFor("target.example.org"))
        assertEquals("nextcloud", IssuerIcons.keyFor("nextcloud.example.org"))
    }

    @Test
    fun `a domain finds its logo`() {
        assertEquals("amazon", IssuerIcons.keyFor("amazon.co.uk"))
        assertEquals("amazonwebservices", IssuerIcons.keyFor("aws.amazon.com"))
        assertEquals("amazonwebservices", IssuerIcons.keyFor("AWS"))
        assertEquals("slack", IssuerIcons.keyFor("Slack"))
        assertEquals("bookingdotcom", IssuerIcons.keyFor("Booking"))
        assertEquals("nintendoaccount", IssuerIcons.keyFor("Nintendo"))
    }

    @Test
    fun `brands without a bundled logo get a letter on the brand colour`() {
        listOf("Microsoft", "Keycloak", "Debian").forEach {
            val visual = IssuerIcons.visualFor(it)
            assertTrue(visual is IssuerVisual.Letter && visual.brand, it)
        }
    }

    @Test
    fun `visual prefers the explicit key then the issuer then the label prefix`() {
        assertTrue(IssuerIcons.visualFor("Whatever", iconKey = "github") is IssuerVisual.Brand)
        assertTrue(IssuerIcons.visualFor("GitHub") is IssuerVisual.Brand)
        assertTrue(IssuerIcons.visualFor("", "GitHub:me@example.org") is IssuerVisual.Brand)
    }

    @Test
    fun `letter avatar is stable and depends only on the name`() {
        val a = IssuerIcons.visualFor("Acme Intranet") as IssuerVisual.Letter
        val b = IssuerIcons.visualFor("acme  intranet") as IssuerVisual.Letter
        assertEquals("A", a.letter)
        assertEquals(a.argb, b.argb)
        // Pinned values: they must not change between releases or devices.
        assertEquals(0xFF5B5FC7.toInt(), IssuerIcons.letterColor("Acme Intranet"))
        assertEquals("?", IssuerIcons.initial("  "))
        assertNotEquals(IssuerIcons.letterColor("alpha"), IssuerIcons.letterColor("omega") + 1)
    }

    @Test
    fun `every bundled logo is found by its key and has a drawing`() {
        assertTrue(IconPack.icons.size > 5000)
        assertEquals(IconPack.icons.size, IconPack.icons.distinctBy { it.key }.size)
        IconPack.icons.forEach { icon ->
            assertEquals(icon, IconPack.find(icon.key))
            assertTrue(icon.tile in 0..0xFFFFFF, icon.key)
            assertTrue(IconPack.drawing(icon).isNotBlank(), icon.key)
        }
    }

    @Test
    fun `every drawing becomes a vector`() {
        IconPack.icons.forEach { icon ->
            val vector = runCatching { IconVector.of(icon) }.getOrElse { throw AssertionError(icon.key, it) }
            assertTrue(vector.root.size > 0, icon.key)
        }
    }

    @Test
    fun `the licences of the logos travel with the app`() {
        val credits = IconPack.credits()
        listOf("Simple Icons", "2fa.directory", "The above copyright notice and this permission notice").forEach {
            assertTrue(it in credits, it)
        }
        // The app is sold: nothing that forbids it, and nothing that forbids changing the colour.
        assertTrue(listOf("-NC", "-ND", "AGPL").none { it in credits })
    }
}
