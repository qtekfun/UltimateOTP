#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 UltimateOTP contributors
# SPDX-License-Identifier: GPL-3.0-or-later
"""Sends an app bundle to the internal testing track of Google Play. Never touches any other track.

    PLAY_SERVICE_ACCOUNT_JSON='<key of the service account>' tools/release/play_upload.py <bundle.aab> <versionCode>
    PLAY_SERVICE_ACCOUNT_JSON='<key of the service account>' tools/release/play_upload.py --check

--check only proves that Google lets the account in: it sends and changes nothing.

Only the standard library and openssl: no third party sees the key. The release notes are the ones of
fastlane/metadata/android/<language>/changelogs/<versionCode>.txt. See docs/google-play.md.
"""
import base64
import json
import os
import pathlib
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request

PACKAGE = "com.alforjadigital.ultimateotp"
TRACK = "internal"
HOST = "https://androidpublisher.googleapis.com"
APP = f"/androidpublisher/v3/applications/{PACKAGE}"
NOTES = pathlib.Path(__file__).resolve().parents[2] / "fastlane/metadata/android"
NOTES_LIMIT = 500


class PlayError(Exception):
    pass


def http(method, url, body=None, headers=None):
    request = urllib.request.Request(url, data=body, method=method, headers=headers or {})
    try:
        with urllib.request.urlopen(request, timeout=300) as response:
            return json.loads(response.read() or b"{}")
    except urllib.error.HTTPError as error:
        text = error.read().decode(errors="replace")
        try:
            detail = json.loads(text)["error"]
            text = detail["message"] if isinstance(detail, dict) else text
        except (ValueError, KeyError, TypeError):
            pass
        raise PlayError(f"HTTP {error.code}: {text}") from None


def b64(data):
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def access_token(account, send=http, now=None):
    now = int(now or time.time())
    claims = {"iss": account["client_email"], "scope": "https://www.googleapis.com/auth/androidpublisher",
              "aud": account["token_uri"], "iat": now, "exp": now + 3600}
    unsigned = b64(b'{"alg":"RS256","typ":"JWT"}') + "." + b64(json.dumps(claims).encode())
    with tempfile.NamedTemporaryFile("w", suffix=".pem") as key:  # created readable by its owner only
        key.write(account["private_key"])
        key.flush()
        signature = subprocess.run(["openssl", "dgst", "-sha256", "-sign", key.name], input=unsigned.encode(),
                                   capture_output=True, check=True).stdout
    form = {"grant_type": "urn:ietf:params:oauth:grant-type:jwt-bearer", "assertion": f"{unsigned}.{b64(signature)}"}
    return send("POST", account["token_uri"], urllib.parse.urlencode(form).encode(),
                {"Content-Type": "application/x-www-form-urlencoded"})["access_token"]


def release_notes(version_code, languages, root=NOTES):
    notes = []
    for language in sorted(languages):
        file = root / language / "changelogs" / f"{version_code}.txt"
        if file.is_file() and (text := file.read_text(encoding="utf-8").strip()):
            notes.append({"language": language, "text": text[:NOTES_LIMIT]})
    return notes


def publish(bundle, version_code, bearer, send=http, notes_root=NOTES):
    """Returns the status of the release: completed (testers get it) or draft (someone has to press the button)."""
    def call(method, path, body=None, content="application/json", upload=False):
        data = body if isinstance(body, bytes) else None if body is None else json.dumps(body).encode()
        return send(method, HOST + ("/upload" if upload else "") + APP + path, data,
                    {"Authorization": f"Bearer {bearer}", "Content-Type": content})

    def attempt(status):
        edit = "/edits/" + call("POST", "/edits", {})["id"]
        uploaded = call("POST", f"{edit}/bundles?uploadType=media", pathlib.Path(bundle).read_bytes(),
                        "application/octet-stream", upload=True)
        if uploaded["versionCode"] != version_code:
            raise PlayError(f"The bundle has version code {uploaded['versionCode']}, not {version_code}")
        # Only the languages of the store listing: others may be refused.
        languages = {item["language"] for item in call("GET", f"{edit}/listings").get("listings", [])}
        languages.add(call("GET", f"{edit}/details").get("defaultLanguage", "es-ES"))
        call("PUT", f"{edit}/tracks/{TRACK}", {"track": TRACK, "releases": [
            {"versionCodes": [str(version_code)], "status": status,
             "releaseNotes": release_notes(version_code, languages, notes_root)}]})
        call("POST", f"{edit}:commit")
        return status

    try:
        return attempt("completed")
    except PlayError as error:
        # Google only takes drafts through the API until the app itself has been published once.
        if "draft app" not in str(error).lower():
            raise
        return attempt("draft")


def check(bearer, send=http):
    """Opens an edit and throws it away: what is not committed never reaches the store."""
    headers = {"Authorization": f"Bearer {bearer}", "Content-Type": "application/json"}
    edit = send("POST", f"{HOST}{APP}/edits", b"{}", headers)["id"]
    send("DELETE", f"{HOST}{APP}/edits/{edit}", None, headers)


def main(argv):
    only_check = argv[1:] == ["--check"]
    if not only_check and len(argv) != 3:
        sys.exit(__doc__)
    try:
        bearer = access_token(json.loads(os.environ["PLAY_SERVICE_ACCOUNT_JSON"]))
        if only_check:
            check(bearer)
            print("Google Play lets the account in")
            return
        version_code = int(argv[2])
        status = publish(argv[1], version_code, bearer)
    except (PlayError, urllib.error.URLError) as error:
        sys.exit(f"::error::Google Play: {error}")
    if status == "draft":
        print(f"::warning::{version_code} is a draft in internal testing: open it in the Play Console and roll it out")
    else:
        print(f"{version_code} is out for the internal testers")


if __name__ == "__main__":
    main(sys.argv)
