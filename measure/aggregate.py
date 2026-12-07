"""Turn a folder of measure/run.py results into one table and a summary.

usage: python measure/aggregate.py results/ -o analysis/
writes analysis/features.csv (one row per image and variant) and
analysis/summary.md (headline tables).
"""

from __future__ import annotations

import argparse
import csv
import glob
import json
import os
import re
from collections import defaultdict

from qdaycheck import facts

PQ_TLS = {g.lower() for g in facts.pq_tls_groups()}


def pq_kex(lst):
    return None if lst is None else any(facts.is_pq_kex(k) for k in lst)


def pq_first(lst):
    if not lst:
        return None
    real = [k for k in lst if not k.startswith(("ext-info-", "kex-strict-"))]
    return bool(real) and facts.is_pq_kex(real[0])


def tls_pq(group):
    return None if not group else group.lower() in PQ_TLS


def vkey(release: str):
    return tuple(int(x) if x.isdigit() else x for x in re.split(r"[.-]", str(release)))


def row(r: dict) -> dict:
    t = r.get("target", {})
    st = r.get("static") or {}
    sf = st.get("facts") or {}
    ssh = sf.get("ssh") or {}
    o = (r.get("oracle") or {}).get("summary") or {}
    w = r.get("wire") or {}
    ws, wt = w.get("ssh") or {}, w.get("tls") or {}
    s_srv = (ssh.get("server_config") or {}).get("kex")
    s_cli = (ssh.get("client_config") or {}).get("kex")
    s_tls = ((sf.get("openssl") or {}).get("tls") or {}).get("groups")
    vers = (st.get("host") or {}).get("versions") or {}
    out = {
        "id": r["id"],
        "variant": r["variant"],
        "distro": t.get("distro"),
        "release": t.get("release"),
        "released": t.get("released"),
        "family": t.get("family"),
        "status": r.get("status"),
        "seconds": r.get("seconds"),
        "fallbacks": ";".join((r.get("steps", {}).get("provision") or {}).get("fallbacks") or []),
        "digest": ((r.get("image") or {}).get("repo_digests") or [""])[0],
        # static (qdaycheck filesystem scan)
        "s_openssh": vers.get("openssh") or vers.get("openssh_server"),
        "s_openssl": vers.get("openssl"),
        "s_openssl_flavor": vers.get("openssl_flavor"),
        "s_score": (st.get("score") or {}).get("value"),
        "s_findings": " ".join(sorted({f["id"] for f in st.get("findings") or []})),
        "s_sshd_pq": pq_kex(s_srv),
        "s_sshd_pq_first": pq_first(s_srv),
        "s_client_pq": pq_kex(s_cli),
        "s_client_pq_first": pq_first(s_cli),
        "s_tls_first_group": (s_tls or [None])[0],
        "s_tls_pq_first": tls_pq((s_tls or [None])[0]),
        # oracle (installed binaries, shipped config)
        "o_openssh": o.get("openssh"),
        "o_openssl": o.get("openssl"),
        "o_crypto_policy": o.get("crypto_policy"),
        "o_ssh_pq_capable": pq_kex(o.get("ssh_supported_kex")),
        "o_sshd_pq": pq_kex(o.get("sshd_kex")),
        "o_sshd_pq_first": pq_first(o.get("sshd_kex")),
        "o_sshd_first_kex": (o.get("sshd_kex") or [None])[0],
        "o_client_pq": pq_kex(o.get("ssh_kex")),
        "o_client_pq_first": pq_first(o.get("ssh_kex")),
        "o_ssh_negotiated": o.get("ssh_negotiated_kex"),
        "o_ssh_negotiated_pq": facts.is_pq_kex(o["ssh_negotiated_kex"])
        if o.get("ssh_negotiated_kex")
        else None,
        "o_hostkeys": " ".join(o.get("hostkeys") or []),
        "o_keygen_default": o.get("ssh_keygen_default"),
        "o_tls_mlkem_capable": o.get("openssl_has_mlkem"),
        "o_tls_negotiated": o.get("tls_negotiated_group"),
        "o_tls_version": o.get("tls_negotiated_version"),
        "o_tls_negotiated_pq": tls_pq(o.get("tls_negotiated_group")),
        # wire (qdaycheck probes from outside)
        "w_ssh_ok": ws.get("ssh"),
        "w_ssh_banner": ws.get("banner"),
        "w_ssh_pq": bool(ws.get("pq_offered")) if ws.get("ssh") else None,
        "w_ssh_pq_first": ws.get("pq_first") if ws.get("ssh") else None,
        "w_tls_ok": wt.get("tls"),
        "w_tls_pq": wt.get("pq_supported") if wt.get("tls") else None,
        "w_tls_classical_pick": wt.get("classical_group"),
    }
    ts = (r.get("tls_stacks") or {}).get("summary") or {}
    stacks = (r.get("tls_stacks") or {}).get("stacks") or []
    gos = [x for x in stacks if x["kind"] == "go" and x.get("uses_tls")]
    out.update(
        {
            "kind": t.get("kind") or "os",
            "category": t.get("category"),
            "t_kinds": " ".join(ts.get("kinds") or []),
            "t_openssl_versions": " ".join(ts.get("openssl_versions") or []),
            "t_openssl_copies": ts.get("openssl_copies"),
            "t_go_binaries": ts.get("go_binaries"),
            "t_go_pq_default": ts.get("go_pq_default"),
            "t_go_godebug_off": ts.get("go_pq_disabled_by_godebug"),
            "t_go_versions": " ".join(sorted({x["version"] or "?" for x in gos})),
            "t_any_pq_default": ts.get("any_pq_default"),
            "t_all_known_pq_default": ts.get("all_known_pq_default") if stacks else None,
            "mac_urlsession_kex": o.get("apple_tls_urlsession_kex"),
            "mac_curl_kex": o.get("apple_tls_curl_kex"),
        }
    )
    # The headline derived facts
    out["go_pq_off"] = " ".join(
        f"{x['path']}(go{x['version']},{x.get('module') or '?'})"
        for x in gos
        if x.get("pq_default") is False
    )
    out["ssh_capable_but_off"] = bool(out["o_ssh_pq_capable"]) and out["o_sshd_pq"] is False
    out["tls_capable_but_off"] = (
        bool(out["o_tls_mlkem_capable"]) and out["o_tls_negotiated_pq"] is False
    )
    return out


def agree(rows, a, b):
    pairs = [(x[a], x[b]) for x in rows if x[a] is not None and x[b] is not None]
    if not pairs:
        return "n/a"
    ok = sum(1 for p, q in pairs if p == q)
    return f"{ok}/{len(pairs)} ({100 * ok / len(pairs):.0f}%)"


def yn(v):
    return {True: "yes", False: "no", None: "–"}.get(v, str(v))


def summary(rows: list[dict]) -> str:
    out = ["# qdaycheck measurement summary", ""]
    by_status = defaultdict(int)
    for x in rows:
        by_status[(x["variant"], x["status"])] += 1
    out += ["## Runs", "", "| variant | status | count |", "|---|---|---|"]
    out += [f"| {v} | {s} | {n} |" for (v, s), n in sorted(by_status.items())]

    cur = [x for x in rows if x["variant"] == "current" and x["status"] == "ok"]
    # rows from different result files can carry different keys; keep the union
    cur.sort(key=lambda x: (x["distro"], x["released"] or "", vkey(x["release"])))
    out += [
        "",
        "## Default posture with the distro's own packages (variant `current`)",
        "",
        "| distro | release | released | OpenSSH | OpenSSL | policy | sshd PQ | sshd PQ first | client↔server negotiated | TLS lib ML-KEM | TLS default negotiated | wire SSH PQ | wire TLS PQ | ssh-keygen default |",
        "|---|---|---|---|---|---|---|---|---|---|---|---|---|---|",
    ]
    for x in cur:
        out.append(
            "| "
            + " | ".join(
                str(v)
                for v in (
                    x["distro"],
                    x["release"],
                    x["released"],
                    x["o_openssh"] or x["s_openssh"] or "–",
                    x["o_openssl"] or x["s_openssl"] or "–",
                    x["o_crypto_policy"] or "–",
                    yn(x["o_sshd_pq"]),
                    yn(x["o_sshd_pq_first"]),
                    x["o_ssh_negotiated"] or "–",
                    yn(x["o_tls_mlkem_capable"]),
                    x["o_tls_negotiated"] or "–",
                    yn(x["w_ssh_pq"]),
                    yn(x["w_tls_pq"]),
                    x["o_keygen_default"] or "–",
                )
            )
            + " |"
        )
    out += [
        "",
        "## Capable but off",
        "",
        f"- SSH: the installed OpenSSH supports a PQ key exchange but sshd's shipped config does not offer it: "
        f"{sum(x['ssh_capable_but_off'] for x in cur)} of {sum(1 for x in cur if x['o_ssh_pq_capable'])} PQ-capable images",
        f"- TLS: the installed OpenSSL has ML-KEM but two default endpoints do not negotiate it: "
        f"{sum(x['tls_capable_but_off'] for x in cur)} of {sum(1 for x in cur if x['o_tls_mlkem_capable'])} ML-KEM-capable images",
        "",
        "## Static scan vs. ground truth (scanner accuracy)",
        "",
        f"- sshd offers PQ: static vs oracle {agree(cur, 's_sshd_pq', 'o_sshd_pq')}; oracle vs wire {agree(cur, 'o_sshd_pq', 'w_ssh_pq')}",
        f"- sshd prefers PQ: static vs oracle {agree(cur, 's_sshd_pq_first', 'o_sshd_pq_first')}; oracle vs wire {agree(cur, 'o_sshd_pq_first', 'w_ssh_pq_first')}",
        f"- client offers PQ: static vs oracle {agree(cur, 's_client_pq', 'o_client_pq')}",
        f"- TLS default is PQ: static (first group) vs negotiated {agree(cur, 's_tls_pq_first', 'o_tls_negotiated_pq')}; negotiated vs wire {agree(cur, 'o_tls_negotiated_pq', 'w_tls_pq')}",
        "",
    ]
    base = [x for x in rows if x["variant"] == "base" and x["status"] == "ok" and x["kind"] == "os"]
    out += [
        "## Container base images as published (variant `base`)",
        "",
        f"- {len(base)} images; ship an OpenSSH binary: {sum(1 for x in base if x['s_openssh'])}; "
        f"ship libcrypto: {sum(1 for x in base if x['s_openssl'])}",
        "",
    ]
    mac = [x for x in rows if x["variant"] == "live"]
    if mac:
        out += [
            "## macOS (live)",
            "",
            "| machine | macOS | OpenSSH | TLS lib | sshd PQ first | ssh negotiated | URLSession kex | curl kex | ssh-keygen default |",
            "|---|---|---|---|---|---|---|---|---|",
        ]
        for x in sorted(mac, key=lambda x: vkey(x["release"] or "0")):
            out.append(
                f"| {x['id']} | {x['release']} | {x['o_openssh'] or '–'} | {x['o_openssl'] or '–'} | {yn(x['o_sshd_pq_first'])} "
                f"| {x['o_ssh_negotiated'] or '–'} | {x['mac_urlsession_kex'] or '–'} | {x['mac_curl_kex'] or '–'} | {x['o_keygen_default'] or '–'} |"
            )
        out.append("")
    apps = [x for x in rows if x["kind"] == "app" and x["status"] == "ok"]
    if apps:
        n = len(apps)
        withstack = [x for x in apps if x["t_kinds"]]
        anypq = sum(1 for x in apps if x["t_any_pq_default"])
        allpq = sum(1 for x in apps if x["t_all_known_pq_default"])
        go_apps = [x for x in apps if x["t_go_binaries"]]
        gd = sum(1 for x in apps if x["t_go_godebug_off"])
        old_ossl = sum(
            1
            for x in apps
            if x["t_openssl_versions"]
            and all(vkey(v) < (3, 5) for v in x["t_openssl_versions"].split())
        )
        out += [
            "## Application images (as published)",
            "",
            f"- {n} images scanned; {len(withstack)} carry at least one TLS implementation",
            f"- at least one PQ-by-default TLS stack: {anypq}; every stack with a known default is PQ: {allpq}",
            f"- carry Go binaries: {len(go_apps)}; images with a Go binary whose PQ default is switched off by GODEBUG: {gd}",
            f"- every OpenSSL copy older than 3.5 (no ML-KEM possible): {old_ossl}",
            "",
            "| image | category | stacks | OpenSSL | Go | Go PQ / Go bins | any PQ default |",
            "|---|---|---|---|---|---|---|",
        ]
        for x in sorted(apps, key=lambda x: (x["category"] or "", x["id"])):
            out.append(
                f"| {x['id']} | {x['category']} | {x['t_kinds'] or '–'} | {x['t_openssl_versions'] or '–'} | {x['t_go_versions'] or '–'} "
                f"| {x['t_go_pq_default'] or 0}/{x['t_go_binaries'] or 0} | {yn(x['t_any_pq_default'])} |"
            )
        off = [x for x in apps if x["go_pq_off"]]
        if off:
            out += [
                "",
                "### Go TLS binaries with post-quantum off",
                "",
                "| image | binary (Go version, module) |",
                "|---|---|",
            ]
            out += [f"| {x['id']} | {x['go_pq_off']} |" for x in off]
        out.append("")
    bad = [x for x in rows if x["status"] != "ok"]
    if bad:
        out += ["## Failed runs", "", "| id | variant | status |", "|---|---|---|"]
        out += [f"| {x['id']} | {x['variant']} | {x['status']} |" for x in bad]
    return "\n".join(out) + "\n"


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("results", nargs="+")
    ap.add_argument("-o", "--outdir", default="analysis")
    a = ap.parse_args()
    files = []
    for p in a.results:
        files += (
            glob.glob(os.path.join(p, "**", "*.json"), recursive=True) if os.path.isdir(p) else [p]
        )
    rows = []
    for f in sorted(files):
        with open(f) as fh:
            r = json.load(fh)
        if r.get("schema") == "qdaycheck-measure/1":
            rows.append(row(r))
    os.makedirs(a.outdir, exist_ok=True)
    with open(os.path.join(a.outdir, "features.csv"), "w", newline="") as fh:
        w = csv.DictWriter(fh, fieldnames=list(rows[0].keys()))
        w.writeheader()
        w.writerows(rows)
    with open(os.path.join(a.outdir, "summary.md"), "w") as fh:
        fh.write(summary(rows))
    print(f"{len(rows)} rows -> {a.outdir}/features.csv, summary.md")


if __name__ == "__main__":
    main()
