// SPDX-FileCopyrightText: 2026 UltimateOTP contributors
// SPDX-License-Identifier: GPL-3.0-or-later

package com.alforjadigital.ultimateotp.autofill

import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.service.autofill.Dataset
import android.service.autofill.FillResponse
import android.view.autofill.AutofillId
import android.widget.RemoteViews
import com.alforjadigital.ultimateotp.R
import com.alforjadigital.ultimateotp.core.support.autofill.AutofillCandidate
import com.alforjadigital.ultimateotp.core.support.autofill.AutofillMatcher
import com.alforjadigital.ultimateotp.core.support.autofill.MatchKind
import com.alforjadigital.ultimateotp.core.sync.model.VaultItem

/** What the unlock step and the dataset step of autofill are asked to do. */
internal object AutofillResponses {
    const val MODE_UNLOCK = "unlock"
    const val MODE_DATASET = "dataset"

    fun candidates(items: List<VaultItem>): List<AutofillCandidate> =
        items.map {
            AutofillCandidate(it.id.toString(), it.otp.issuer, it.autofill)
        }

    /** An entry to offer. A guess ([confirm]) is filled only after the user has read where it goes. */
    class Offer(
        val item: VaultItem,
        val confirm: Boolean,
    )

    /**
     * A web form is matched by its domain alone (the browser's own package says nothing), and an app
     * by its package. An app that is not a known browser may show pages too, but its word for the
     * domain is not taken: what matches by it is always confirmed.
     */
    fun matches(
        items: List<VaultItem>,
        origin: FormOrigin,
        ownPackage: String,
    ): List<Offer> {
        val byId = items.associateBy { it.id.toString() }
        val app = AutofillMatcher.match(candidates(items), origin.packageName, null, ownPackage)
        val page = AutofillMatcher.match(candidates(items), null, origin.webDomain)
        val chosen =
            when {
                origin.webDomain == null -> app.map { it to (it.kind != MatchKind.EXPLICIT) }
                origin.knownBrowser -> page.map { it to (it.kind != MatchKind.EXPLICIT) }
                else -> app.filter { it.kind == MatchKind.EXPLICIT }.map { it to false } + page.map { it to true }
            }
        return chosen
            .distinctBy { it.first.candidate.id }
            .mapNotNull { (match, confirm) -> byId[match.candidate.id]?.let { Offer(it, confirm) } }
    }

    private fun presentation(
        context: Context,
        title: String,
        subtitle: String,
    ) = RemoteViews(context.packageName, R.layout.autofill_item).apply {
        setTextViewText(R.id.title, title)
        setTextViewText(R.id.subtitle, subtitle)
    }

    private fun authIntent(
        context: Context,
        requestCode: Int,
        configure: Intent.() -> Unit,
    ) = PendingIntent
        .getActivity(
            context,
            requestCode,
            Intent(context, AutofillAuthActivity::class.java).apply(configure),
            // The framework adds its own extras to an authentication intent, so it must be mutable.
            PendingIntent.FLAG_CANCEL_CURRENT or PendingIntent.FLAG_MUTABLE,
        ).intentSender

    /** The vault is locked: one entry asking to unlock; matching happens after unlocking. */
    @Suppress("DEPRECATION") // The presentation-based overload needs API 33; this one works on all.
    fun unlockResponse(
        context: Context,
        fields: List<AutofillId>,
        origin: FormOrigin,
    ): FillResponse =
        FillResponse
            .Builder()
            .setAuthentication(
                fields.toTypedArray(),
                authIntent(context, UNLOCK_CODE) {
                    putExtra(AutofillAuthActivity.EXTRA_MODE, MODE_UNLOCK)
                    putExtra(AutofillAuthActivity.EXTRA_PACKAGE, origin.packageName)
                    putExtra(AutofillAuthActivity.EXTRA_DOMAIN, origin.webDomain)
                    putParcelableArrayListExtra(AutofillAuthActivity.EXTRA_FIELDS, ArrayList(fields))
                },
                presentation(context, context.getString(R.string.autofill_unlock), context.getString(R.string.app_name)),
            ).build()

    /**
     * One dataset per matching entry. A dataset carries no value: the code is made when the user
     * picks it, after [AutofillAuthActivity] has checked that the app is unlocked, so no code
     * ever sits in a response and each is fresh. Only issuer and account are shown.
     */
    @Suppress("DEPRECATION") // setValue is the only way below API 33, and still works above it.
    fun datasetsResponse(
        context: Context,
        matches: List<Offer>,
        fields: List<AutofillId>,
        origin: FormOrigin,
    ): FillResponse? {
        if (matches.isEmpty() || fields.isEmpty()) return null
        val builder = FillResponse.Builder()
        matches.forEachIndexed { index, offer ->
            val item = offer.item
            val dataset =
                Dataset
                    .Builder(
                        presentation(
                            context,
                            context.getString(R.string.autofill_dataset, item.otp.issuer.ifBlank { item.otp.label }),
                            context.getString(R.string.autofill_dataset_sub, item.otp.label),
                        ),
                    ).setAuthentication(
                        authIntent(context, DATASET_CODE + index) {
                            putExtra(AutofillAuthActivity.EXTRA_MODE, MODE_DATASET)
                            putExtra(AutofillAuthActivity.EXTRA_ITEM, item.id.toString())
                            putExtra(AutofillAuthActivity.EXTRA_CONFIRM, offer.confirm)
                            putExtra(AutofillAuthActivity.EXTRA_PACKAGE, origin.packageName)
                            putExtra(AutofillAuthActivity.EXTRA_DOMAIN, origin.webDomain)
                            putParcelableArrayListExtra(AutofillAuthActivity.EXTRA_FIELDS, ArrayList(fields))
                        },
                    )
            fields.forEach { dataset.setValue(it, null) }
            builder.addDataset(dataset.build())
        }
        return builder.build()
    }

    private const val UNLOCK_CODE = 7000
    private const val DATASET_CODE = 7100
}
