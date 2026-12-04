"""Build web/public/demo.json from the synthetic test fixtures.

The demo fleet is illustrative only: each host is one of the fixture
filesystems under tests/fixtures, renamed to look like a small fleet.
"""

from __future__ import annotations

import copy
import json
from pathlib import Path

from qdaycheck import engine, scanner
from qdaycheck.host import Host

ROOT = Path(__file__).resolve().parent.parent
FIX = ROOT / "tests" / "fixtures"
HOSTS = [
    ("bastion-01", "debian11-old-openssh", "2026-12-01T09:12:00Z"),
    ("web-02", "ubuntu2404-hardened-classical", "2026-12-02T14:03:00Z"),
    ("db-01", "rhel-like-classical-first", "2026-12-02T14:05:00Z"),
    ("design-mac", "macos15-default", "2026-12-03T08:30:00Z"),
    ("edge-01", "ubuntu2604-tls-certs", "2026-12-03T11:20:00Z"),
]


def main() -> None:
    reports = []
    for name, fixture, ts in HOSTS:
        r = scanner.scan(Host(root=str(FIX / fixture / "root"), live=False), name_hint=name)
        r["host"].update(scanned_at=ts, mode="live", ran_as_root=True)
        r.pop("facts", None)
        reports.append(r)
    # an older scan of web-02 so the host page shows a trend
    older = copy.deepcopy(reports[1])
    older["host"]["scanned_at"] = "2026-11-18T10:00:00Z"
    sig = next(f for f in reports[0]["findings"] if f["id"] == "SSH-SIG-002")
    older["findings"].insert(1, sig)
    older["score"] = engine.score(older["findings"])
    reports.append(older)
    out = ROOT / "web" / "public" / "demo.json"
    out.write_text(json.dumps(reports, indent=1) + "\n")
    print(f"wrote {out} ({len(reports)} reports)")


if __name__ == "__main__":
    main()
