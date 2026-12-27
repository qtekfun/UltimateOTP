#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 UltimateOTP contributors
# SPDX-License-Identifier: GPL-3.0-or-later
"""Fails unless a signed APK is the unsigned one plus its signature.

Usage: same_contents.py unsigned.apk signed.apk

F-Droid compares its own build with the published APK, so signing must not move or change any entry. The only
differences allowed are the APK Signing Block and the zeros that apksigner may put in front of it.
"""

import struct
import sys

MAGIC = b"APK Sig Block 42"


def parts(path: str) -> tuple[bytes, bytes, bool]:
    """The entries, the central directory, and whether there is a signing block between them."""
    with open(path, "rb") as f:
        data = f.read()
    end = data.rfind(b"PK\5\6")
    if end < 0:
        sys.exit(f"{path}: not a zip file")
    directory = struct.unpack("<I", data[end + 16 : end + 20])[0]
    signed = data[directory - 16 : directory] == MAGIC
    entries_end = directory
    if signed:
        entries_end -= struct.unpack("<Q", data[directory - 24 : directory - 16])[0] + 8
    return data[:entries_end], data[directory:end], signed


def main() -> None:
    unsigned, signed = parts(sys.argv[1]), parts(sys.argv[2])
    if unsigned[2]:
        sys.exit("the first APK is already signed")
    if not signed[2]:
        sys.exit("the second APK is not signed")
    size = len(unsigned[0])
    if signed[0][:size] != unsigned[0] or signed[0][size:].strip(b"\0"):
        sys.exit("signing changed the entries of the APK")
    if signed[1] != unsigned[1]:
        sys.exit("signing changed the central directory of the APK")
    print("same contents, signature apart")


if __name__ == "__main__":
    main()
