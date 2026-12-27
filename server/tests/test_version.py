# SPDX-FileCopyrightText: 2026 UltimateOTP contributors
# SPDX-License-Identifier: GPL-3.0-or-later
"""The app and the server are released under one tag: every place must say the same version."""

import re
import tomllib
from pathlib import Path

import pytest

from ultimateotp import __version__
from ultimateotp.cli import main

ROOT = Path(__file__).resolve().parents[2]


def test_the_server_has_the_version_of_the_release() -> None:
    gradle = (ROOT / "android/app/build.gradle.kts").read_text(encoding="utf-8")
    released = re.search(r'^ *versionName = "([^"]+)"', gradle, re.MULTILINE)
    assert released is not None
    assert __version__ == released[1]


def test_the_package_has_the_same_version() -> None:
    project = tomllib.loads((ROOT / "server/pyproject.toml").read_text(encoding="utf-8"))
    assert project["project"]["version"] == __version__


def test_the_command_prints_it(capsys: pytest.CaptureFixture[str]) -> None:
    with pytest.raises(SystemExit) as stop:
        main(["--version"])
    assert stop.value.code == 0
    assert capsys.readouterr().out.strip() == __version__
