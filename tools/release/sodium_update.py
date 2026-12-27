#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 UltimateOTP contributors
# SPDX-License-Identifier: GPL-3.0-or-later
"""Checks what an update of libsodium wrote: sodium_update.py VERSION DIR_OF_THE_VERIFIED_FILES

Compares verification-metadata.xml with the one committed: only the files of this version may be new, with the
hashes of the files whose origin was verified, and nothing else may have changed.
"""

import hashlib
import subprocess
import sys
import xml.etree.ElementTree as ET
from pathlib import Path

FILE = "android/gradle/verification-metadata.xml"
NS = "{https://schema.gradle.org/dependency-verification}"
GROUP = "com.qtekfun.sodium"


def hashes(xml):
    found = {}
    for component in ET.fromstring(xml).iter(NS + "component"):
        for artifact in component.iter(NS + "artifact"):
            key = (component.get("group"), component.get("name"), component.get("version"), artifact.get("name"))
            found[key] = sorted(e.get("value") for e in artifact.iter() if e.get("value"))
    return found


def main():
    version, folder = sys.argv[1], Path(sys.argv[2])
    before = hashes(subprocess.run(["git", "show", f"HEAD:{FILE}"], check=True, capture_output=True).stdout)
    after = hashes(Path(FILE).read_bytes())
    expected = dict(before)
    for name, ending in (("sodium-android", "aar"), ("sodium-android", "pom"), ("sodium-jvm", "jar")):
        file = f"{name}-{version}.{ending}"
        expected[(GROUP, name, version, file)] = [hashlib.sha256((folder / file).read_bytes()).hexdigest()]
    different = sorted(k for k in expected.keys() | after.keys() if expected.get(k) != after.get(k))
    for key in different:
        print(f"::error::{key}: expected {expected.get(key)}, found {after.get(key)}")
    return 1 if different else 0


if __name__ == "__main__":
    sys.exit(main())
