"""Measure the Mac this runs on, in the same result format as run.py.

usage: sudo python measure/macos.py -o results/
Records the static qdaycheck scan (live, as root), the oracle sections from
oracle_macos.sh, and a wire read of a one-off sshd on port 2222.
"""

import argparse
import json
import os
import platform
import re
import subprocess
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from run import now, parse_sections, summarize_oracle  # noqa: E402

from qdaycheck import __version__, scanner, sshprobe  # noqa: E402
from qdaycheck.host import Host  # noqa: E402
from qdaycheck.redact import redact  # noqa: E402

HERE = os.path.dirname(os.path.abspath(__file__))


def kex_from_trace(text: str):
    m = re.search(r"^kex=(\S+)", text or "", re.M)
    return m.group(1) if m else None


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("-o", "--outdir", default="results")
    ap.add_argument("--label", help="e.g. runner-macos-15 or my-macbook")
    a = ap.parse_args()
    t0 = time.time()
    ver = platform.mac_ver()[0]
    label = a.label or f"macos-{ver}"
    out = subprocess.run(
        ["sh", os.path.join(HERE, "oracle_macos.sh")], capture_output=True, text=True, timeout=300
    )
    sections = parse_sections(out.stdout)
    summary = summarize_oracle(sections)
    summary["apple_tls_urlsession_kex"] = kex_from_trace(sections.get("apple-tls-urlsession"))
    summary["apple_tls_curl_kex"] = kex_from_trace(sections.get("apple-tls-curl"))
    report = scanner.scan(Host(root="/", live=True), name_hint=label)
    report["facts"].pop("certs", None)
    # personal SSH keys and fingerprints can identify the owner (e.g. via GitHub's public keys)
    report["inventory"] = [e for e in report.get("inventory", []) if e.get("kind") != "ssh_user_key"]
    for e in report.get("inventory", []):
        e.pop("fingerprint", None)
    ssh = report.get("facts", {}).get("ssh", {})
    ssh["keys"] = [k for k in ssh.get("keys", []) if k.get("role") != "user_key"]
    for k in ssh["keys"]:
        k.pop("fingerprint", None)
    report = redact(report)
    res = {
        "schema": "qdaycheck-measure/1",
        "id": re.sub(r"[^a-z0-9_.-]+", "-", label.lower()),
        "variant": "live",
        "target": {
            "distro": "macos",
            "release": ver,
            "released": None,
            "family": "macos",
            "kind": "os",
            "machine": platform.machine(),
        },
        "platform": f"darwin/{platform.machine()}",
        "tool": {"qdaycheck": __version__},
        "started_at": now(),
        "status": "ok" if "QD-READY" in out.stdout else "error",
        "static": report,
        "oracle": {
            "complete": "QD-READY" in out.stdout,
            "summary": summary,
            "raw": {k: v[-6000:] for k, v in sections.items()},
        },
        "wire": {"ssh": sshprobe.probe("127.0.0.1", 2222, timeout=5).to_dict()},
        "seconds": round(time.time() - t0, 1),
    }
    subprocess.run(["pkill", "-f", "sshd -p 2222"], capture_output=True)
    raw = res["oracle"]["raw"]
    if "ssh-G" in raw:
        raw["ssh-G"] = "\n".join(
            ln for ln in raw["ssh-G"].splitlines() if not ln.startswith(("identityfile", "userknownhostsfile"))
        )
    keep = (res["id"], res["target"])
    res = scrub_identity(res)
    res["id"], res["target"] = keep  # the label is chosen by the person running the scan
    os.makedirs(a.outdir, exist_ok=True)
    path = os.path.join(a.outdir, f"{res['id']}--live.json")
    with open(path, "w") as fh:
        json.dump(res, fh, indent=1, default=str)
    s = summary
    print(
        f"{label}: OpenSSH {s['openssh']}, {s['openssl_flavor']} {s['openssl']}, sshd PQ first={s['sshd_kex'][:1] if s['sshd_kex'] else None}, "
        f"negotiated={s['ssh_negotiated_kex']}, URLSession kex={s['apple_tls_urlsession_kex']}, curl kex={s['apple_tls_curl_kex']} -> {path}"
    )


def scrub_identity(res):
    """Remove the machine's name and the user's login from everything we keep
    (ssh -G and ssh -vv print both), so the file is safe to share."""
    import getpass
    import socket

    names = set()
    for v in (os.environ.get("SUDO_USER"), getpass.getuser(), socket.gethostname()):
        if v and v != "root":
            names.update({v, v.split(".")[0]})
    out = json.dumps(res, default=str)
    out = re.sub(r"/Users/[^/\\\s\"]+", "/Users/USER", out)
    for n in sorted(names, key=len, reverse=True):
        if len(n) > 2:
            out = re.sub(re.escape(n), "REDACTED", out, flags=re.I)
    return json.loads(out)


if __name__ == "__main__":
    main()
