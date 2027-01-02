# SPDX-FileCopyrightText: 2026 UltimateOTP contributors
# SPDX-License-Identifier: GPL-3.0-or-later
"""Tests of play_upload.py against a fake Google Play: nothing goes out to the network."""
import base64
import json
import pathlib
import subprocess
import tempfile
import unittest
import urllib.parse

import play_upload as play


class FakePlay:
    def __init__(self, code=7, refuse_completed=None, tracks=()):
        self.tracks, self.sent = list(tracks), {}
        self.code, self.refuse_completed, self.calls, self.status = code, refuse_completed, [], None

    def __call__(self, method, url, body=None, headers=None):
        path = urllib.parse.urlsplit(url).path.split(play.PACKAGE)[1]
        self.calls.append((method, path))
        if method == "DELETE":
            return {}
        if path == "/edits":
            return {"id": "e1"}
        if path.endswith("/bundles"):
            assert "/upload/androidpublisher/" in url and body == b"bundle"
            return {"versionCode": self.code}
        if path.endswith("/listings"):
            return {"listings": [{"language": "en-US"}, {"language": "fr-FR"}]}
        if path.endswith("/details"):
            return {"defaultLanguage": "es-ES"}
        if path.endswith("/tracks"):
            return {"tracks": self.tracks}
        if "/tracks/" in path:
            self.track = json.loads(body)
            assert path.endswith("/" + self.track["track"])
            self.sent[self.track["track"]] = self.track["releases"]
            self.status = self.track["releases"][0]["status"]
            return {}
        if path.endswith(":commit"):
            if self.refuse_completed and self.status == "completed":
                raise play.PlayError(self.refuse_completed)
            return {}
        raise AssertionError(path)


class PlayUploadTest(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.root = pathlib.Path(folder.name)
        self.bundle = self.root / "app.aab"
        self.bundle.write_bytes(b"bundle")
        for language, text in (("es-ES", "Notas\n"), ("en-US", "x" * 600), ("de-DE", "Nein")):
            file = self.root / language / "changelogs" / "7.txt"
            file.parent.mkdir(parents=True)
            file.write_text(text)

    def publish(self, fake):
        return play.publish(self.bundle, 7, "bearer", fake, self.root)

    def test_goes_only_to_internal_testing_until_closed_testing_is_in_use(self):
        draft = {"track": "alpha", "releases": [{"status": "draft", "versionCodes": ["6"]}]}
        for tracks in ([], [{"track": "alpha"}], [draft], [{"track": "alpha", "releases": [{"status": "completed"}]}]):
            fake = FakePlay(tracks=tracks)
            self.assertEqual(("completed", ["internal"]), self.publish(fake))
            self.assertEqual(["internal"], list(fake.sent))
            self.assertEqual(["7"], fake.sent["internal"][0]["versionCodes"])
            self.assertEqual(("POST", "/edits/e1:commit"), fake.calls[-1])

    def test_goes_to_closed_testing_too_once_a_person_released_there(self):
        fake = FakePlay(tracks=[{"track": "alpha", "releases": [{"status": "completed", "versionCodes": ["6"]}]}])
        self.assertEqual(("completed", ["internal", "alpha"]), self.publish(fake))
        self.assertEqual(["7"], fake.sent["alpha"][0]["versionCodes"])
        self.assertEqual(fake.sent["internal"], fake.sent["alpha"])

    def test_never_touches_open_testing_production_or_tracks_made_by_hand(self):
        live = [{"status": "completed", "versionCodes": ["6"]}]
        fake = FakePlay(tracks=[{"track": name, "releases": live} for name in ("production", "beta", "friends", "alpha")])
        self.publish(fake)
        self.assertEqual({"internal", "alpha"}, set(fake.sent))

    def test_notes_only_in_the_languages_of_the_listing_and_cut_to_the_limit(self):
        fake = FakePlay()
        self.publish(fake)
        notes = {n["language"]: n["text"] for n in fake.track["releases"][0]["releaseNotes"]}
        self.assertEqual({"es-ES": "Notas", "en-US": "x" * 500}, notes)

    def test_leaves_a_draft_while_google_takes_nothing_else(self):
        fake = FakePlay(refuse_completed="Only releases with status draft may be created on draft app.")
        self.assertEqual(("draft", ["internal"]), self.publish(fake))

    def test_any_other_refusal_is_an_error(self):
        with self.assertRaises(play.PlayError):
            self.publish(FakePlay(refuse_completed="The caller does not have permission"))

    def test_a_bundle_of_another_version_is_not_released(self):
        fake = FakePlay(code=8)
        with self.assertRaises(play.PlayError):
            self.publish(fake)
        self.assertFalse([c for c in fake.calls if "/tracks/" in c[1] or c[1].endswith(":commit")])

    def test_the_check_changes_nothing(self):
        fake = FakePlay(tracks=[{"track": "internal", "releases": [{"status": "completed", "versionCodes": ["6"]}]}])
        self.assertEqual({"internal": ["6"]}, play.check("bearer", fake))
        self.assertEqual([("POST", "/edits"), ("GET", "/edits/e1/tracks"), ("DELETE", "/edits/e1")], fake.calls)

    def test_the_signature_of_the_login_is_valid(self):
        key = self.root / "k.pem"
        subprocess.run(["openssl", "genrsa", "-out", key, "2048"], check=True, capture_output=True)
        subprocess.run(["openssl", "rsa", "-in", key, "-pubout", "-out", self.root / "p.pem"], check=True, capture_output=True)
        sent = {}

        def send(method, url, body, headers):
            sent.update(urllib.parse.parse_qsl(body.decode()))
            return {"access_token": "bearer"}

        account = {"client_email": "robot", "token_uri": "https://login.invalid", "private_key": key.read_text()}
        self.assertEqual("bearer", play.access_token(account, send, now=1000))
        unsigned, signature = sent["assertion"].rsplit(".", 1)
        (self.root / "s").write_bytes(base64.urlsafe_b64decode(signature + "=="))
        check = subprocess.run(["openssl", "dgst", "-sha256", "-verify", self.root / "p.pem", "-signature", self.root / "s"],
                               input=unsigned.encode(), capture_output=True)
        self.assertEqual(0, check.returncode)
        claims = json.loads(base64.urlsafe_b64decode(unsigned.split(".")[1] + "=="))
        self.assertEqual((1000, 4600), (claims["iat"], claims["exp"]))


if __name__ == "__main__":
    unittest.main()
