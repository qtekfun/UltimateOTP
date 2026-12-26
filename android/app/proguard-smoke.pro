# SPDX-FileCopyrightText: 2026 UltimateOTP contributors
# SPDX-License-Identifier: GPL-3.0-or-later
# Only the `smoke` build type. The test APK does not carry the libraries the app has too: it uses the
# app's copy, in the app's process. R8 cannot see that use, so it removed or renamed what the test
# runner and the journeys need, and the instrumentation died before the first test. The app's own
# code is still shrunk and renamed exactly as in the release.
-keep class kotlin.** { *; }
-keep class kotlinx.coroutines.** { *; }
-keep class androidx.tracing.** { *; }
-keep class androidx.concurrent.futures.** { *; }
