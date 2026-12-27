# SPDX-FileCopyrightText: 2026 UltimateOTP contributors
# SPDX-License-Identifier: GPL-3.0-or-later
"""Reads MobSF's report and fails on what tools/security/mobsf-accepted.json does not explain.

Usage: mobsf_gate.py report.json scorecard.json accepted.json

What fails: findings of severity "high" and dangerous permissions. The rest is printed. MobSF's own list of
"possible secrets" is only counted: it holds every long constant (curve parameters, certificate digests); real
credentials are searched for by scan-apk.sh with gitleaks.
"""

import json
import sys
from pathlib import Path


def main(report_file: str, scorecard_file: str, accepted_file: str) -> int:
    report, scorecard, accepted = (
        json.loads(Path(name).read_text()) for name in (report_file, scorecard_file, accepted_file)
    )
    found = {("high", f"{f['section']}: {f['title']}") for f in scorecard["high"]}
    found |= {
        ("permission", name) for name, info in report["permissions"].items() if info["status"] == "dangerous"
    }

    # An accepted text is the start of the finding: MobSF appends details that change with each build.
    def reason(kind: str, text: str) -> str | None:
        return next((why for start, why in accepted.get(kind, {}).items() if text.startswith(start)), None)

    print(f"MobSF {scorecard['version']}: score {scorecard['security_score']}/100, "
          f"{scorecard['trackers']} trackers, {len(report['secrets'])} long constants")
    for finding in scorecard["warning"]:
        print(f"  warning   {finding['section']}: {finding['title']}")
    new = []
    for kind, text in sorted(found):
        why = reason(kind, text)
        print(f"  {'accepted' if why else 'NEW':9} {kind}: {text}" + (f"\n            {why}" if why else ""))
        if not why:
            new.append(text)
    if scorecard["trackers"]:
        new.append("trackers in the APK")
    if new:
        print(f"{len(new)} finding(s) to fix, or to accept with a reason in {accepted_file}")
    return 1 if new else 0


if __name__ == "__main__":
    sys.exit(main(*sys.argv[1:4]))
