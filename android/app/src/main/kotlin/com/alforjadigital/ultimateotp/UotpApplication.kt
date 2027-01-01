// SPDX-FileCopyrightText: 2026 UltimateOTP contributors
// SPDX-License-Identifier: GPL-3.0-or-later

package com.alforjadigital.ultimateotp

import android.app.Application
import com.alforjadigital.ultimateotp.core.support.diag.DiagnosticsLog
import com.alforjadigital.ultimateotp.sync.SyncController
import com.alforjadigital.ultimateotp.ui.icons.IconPack
import com.alforjadigital.ultimateotp.util.AutoLock
import dagger.hilt.android.HiltAndroidApp
import javax.inject.Inject
import kotlin.concurrent.thread

@HiltAndroidApp
class UotpApplication : Application() {
    @Inject lateinit var autoLock: AutoLock

    @Inject lateinit var sync: SyncController

    @Inject lateinit var diagnostics: DiagnosticsLog

    override fun onCreate() {
        super.onCreate()
        // First, so a crash while the rest starts is recorded too.
        diagnostics.installCrashHandler()
        diagnostics.event("app", "started")
        autoLock.start()
        sync.start()
        // Read before the codes are shown, away from the main thread.
        thread(name = "icon index", priority = Thread.MIN_PRIORITY + 1) { IconPack.icons }
    }
}
