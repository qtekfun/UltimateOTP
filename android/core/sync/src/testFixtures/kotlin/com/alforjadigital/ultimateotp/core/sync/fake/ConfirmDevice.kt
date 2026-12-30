// SPDX-FileCopyrightText: 2026 UltimateOTP contributors
// SPDX-License-Identifier: GPL-3.0-or-later

package com.alforjadigital.ultimateotp.core.sync.fake

import com.alforjadigital.ultimateotp.core.sync.SyncEngine

/** What the user does on the devices screen: finds the device, compares its words and confirms it. */
suspend fun SyncEngine.confirmDevice(deviceId: String) = trustDevice(devices().single { it.deviceId == deviceId })
