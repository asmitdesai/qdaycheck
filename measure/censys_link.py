"""Link per-release SSH fingerprints to the Internet using Censys.

Step 1 (needs Censys API access; three aggregate queries in total):
    CENSYS_PAT=... [CENSYS_ORG=...] python measure/censys_link.py fetch -o measure/data/censys
  For every SSH service Censys sees, it counts hosts per exact banner, then the same
  counts restricted to hosts whose KEXINIT offers mlkem768x25519-sha256, and those
  offering sntrup761x25519-sha512. Only aggregate counts are stored, no IP addresses.

Step 2 (offline):
    python measure/censys_link.py link analysis/features.csv measure/data/censys/<file>.json
  Joins Censys banners to the releases that send them in our measurement and reports,
  per banner: Internet host count, the share that offers PQ, and what the release's
  default configuration offers. A gap between the two is local configuration
  (hardening or crypto policy changes) on real hosts.

The field names follow the Censys Platform API v3 host schema; check them against
the current documentation before the first run (see FIELDS).
"""

from __future__ import annotations

import argparse
import csv
import json
import os
import sys
import time
import urllib.request
from collections import defaultdict

API = "https://api.platform.censys.io/v3/global/search/aggregate"
FIELDS = {
    "banner": "host.services.banner",
    "kex": "host.services.ssh.kex_init_message.kex_algorithms",
}
BASE_Q = 'host.services.protocol="SSH" and host.services.banner:"OpenSSH"'
QUERIES = {
    "all": BASE_Q,
    "mlkem": BASE_Q + f' and {FIELDS["kex"]}="mlkem768x25519-sha256"',
    "sntrup": BASE_Q + f' and {FIELDS["kex"]}="sntrup761x25519-sha512@openssh.com"',
}


def _post(body: dict) -> dict:
    headers = {
        "Authorization": f"Bearer {os.environ['CENSYS_PAT']}",
        "Content-Type": "application/json",
        "Accept": "application/json",
    }
    url = API
    if os.environ.get("CENSYS_ORG"):
        url += f"?organization_id={os.environ['CENSYS_ORG']}"
    req = urllib.request.Request(url, data=json.dumps(body).encode(), headers=headers, method="POST")
    with urllib.request.urlopen(req, timeout=120) as r:  # noqa: S310 (fixed https URL)
        return json.load(r)


def fetch(outdir: str) -> str:
    os.makedirs(outdir, exist_ok=True)
    out = {"fetched_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "fields": FIELDS, "queries": {}}
    for name, q in QUERIES.items():
        body = {"query": q, "field": FIELDS["banner"], "number_of_buckets": 2000, "filter_by_query": True}
        out["queries"][name] = {"query": q, "response": _post(body)}
        time.sleep(2)
    path = os.path.join(outdir, f"censys-ssh-{out['fetched_at'][:10]}.json")
    with open(path, "w") as fh:
        json.dump(out, fh, indent=1)
    print(path)
    return path


def _buckets(resp: dict) -> dict[str, int]:
    """Banner -> host count. Tolerates both {result:{buckets}} and {buckets} shapes."""
    r = resp.get("result", resp)
    bs = r.get("buckets") or []
    return {b.get("key"): int(b.get("count") or 0) for b in bs if b.get("key")}


def _norm(banner: str) -> str:
    return (banner or "").strip().removeprefix("SSH-2.0-").removeprefix("SSH-1.99-")


def link(features: str, censys_json: str, outdir: str) -> dict:
    data = json.load(open(censys_json))
    allb = {_norm(k): v for k, v in _buckets(data["queries"]["all"]["response"]).items()}
    mlk = {_norm(k): v for k, v in _buckets(data["queries"]["mlkem"]["response"]).items()}
    snt = {_norm(k): v for k, v in _buckets(data["queries"]["sntrup"]["response"]).items()}

    rel: dict[str, set] = defaultdict(set)
    pred: dict[str, set] = defaultdict(set)
    for x in csv.DictReader(open(features)):
        if x.get("kind") not in ("os", None, "") or x.get("variant") not in ("current", "ga"):
            continue
        b = _norm(x.get("w_ssh_banner") or "")
        if not b:
            continue
        rel[b].add(f"{x['distro']} {x['release']}")
        kex = x.get("w_ssh_kex") or ""
        if not kex:  # older feature files: fall back to what sshd prefers / whether it offers PQ
            kex = x.get("o_sshd_first_kex") or ""
            if x.get("w_ssh_pq") == "True" and "mlkem" not in kex and "sntrup" not in kex:
                kex += ",sntrup(offered)"
        pred[b].add("mlkem" if "mlkem" in kex else ("sntrup" if "sntrup" in kex else "classical"))

    rows = []
    for b, releases in sorted(rel.items()):
        n = allb.get(b, 0)
        rows.append({
            "banner": b,
            "releases": "; ".join(sorted(releases)),
            "unique_release": len(releases) == 1,
            "default_offers": "/".join(sorted(pred[b])),
            "internet_hosts": n,
            "internet_mlkem": mlk.get(b, 0),
            "internet_sntrup": snt.get(b, 0),
            "share_pq": round((mlk.get(b, 0) + snt.get(b, 0)) / n, 4) if n else None,
        })
    os.makedirs(outdir, exist_ok=True)
    with open(os.path.join(outdir, "censys-link.csv"), "w", newline="") as fh:
        w = csv.DictWriter(fh, fieldnames=list(rows[0]))
        w.writeheader()
        w.writerows(rows)
    total = sum(allb.values())
    matched = sum(r["internet_hosts"] for r in rows)
    print(f"{len(rows)} banners from our corpus; {matched} of {total} OpenSSH hosts in the top buckets match one")
    return {"rows": rows, "total": total, "matched": matched}


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)
    f = sub.add_parser("fetch")
    f.add_argument("-o", "--outdir", default="measure/data/censys")
    lk = sub.add_parser("link")
    lk.add_argument("features")
    lk.add_argument("censys_json")
    lk.add_argument("-o", "--outdir", default="analysis")
    a = ap.parse_args(argv)
    if a.cmd == "fetch":
        if not os.environ.get("CENSYS_PAT"):
            raise SystemExit("set CENSYS_PAT (a Censys Platform personal access token)")
        fetch(a.outdir)
    else:
        link(a.features, a.censys_json, a.outdir)
    return 0


if __name__ == "__main__":
    sys.exit(main())
