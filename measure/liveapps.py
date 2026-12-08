"""Start popular servers with a minimal TLS config and probe them.

Each recipe in live/recipes.yaml gives a certificate and a port and nothing
about groups or curves, so what the server then negotiates is its
out-of-the-box post-quantum posture. The probe is qdaycheck's own TLS probe
(ML-KEM offered alone in a ClientHello, plus a classical hello).

usage: python measure/liveapps.py -o results/ [--only nginx]
"""

from __future__ import annotations

import argparse
import datetime as dt
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time

import yaml
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.serialization import pkcs12
from cryptography.x509.oid import NameOID

from qdaycheck import __version__, tlsprobe

HERE = os.path.dirname(os.path.abspath(__file__))


def make_cert(d: str) -> None:
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "qdaycheck.test")])
    now = dt.datetime.now(dt.timezone.utc)
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - dt.timedelta(days=1))
        .not_valid_after(now + dt.timedelta(days=7))
        .add_extension(x509.SubjectAlternativeName([x509.DNSName("qdaycheck.test")]), False)
        .sign(key, hashes.SHA256())
    )
    kp = key.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()
    )
    cp = cert.public_bytes(serialization.Encoding.PEM)
    for fn, data in (("key.pem", kp), ("cert.pem", cp), ("combined.pem", cp + kp)):
        with open(os.path.join(d, fn), "wb") as fh:
            fh.write(data)
    p12 = pkcs12.serialize_key_and_certificates(
        b"qd", key, cert, None, serialization.BestAvailableEncryption(b"changeit")
    )
    with open(os.path.join(d, "keystore.p12"), "wb") as fh:
        fh.write(p12)
    for fn in os.listdir(d):
        os.chmod(os.path.join(d, fn), 0o644)
    os.chmod(d, 0o755)


def sh(argv, timeout=None):
    return subprocess.run(argv, capture_output=True, text=True, timeout=timeout, errors="replace")


def run_one(r: dict, certdir: str, outdir: str) -> dict:
    name = f"qdlive-{r['id']}"
    sh(["docker", "rm", "-f", name])
    res = {
        "schema": "qdaycheck-live/1",
        "id": r["id"],
        "image": r["image"],
        "note": r.get("note"),
        "tool": {"qdaycheck": __version__},
        "started_at": dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
    }
    p = sh(["docker", "pull", "-q", r["image"]], timeout=900)
    if p.returncode != 0:
        res.update(status="error", error=p.stderr[-400:])
        return res
    insp = json.loads(sh(["docker", "image", "inspect", r["image"]]).stdout)[0]
    res["digest"] = (insp.get("RepoDigests") or [None])[0]
    argv = [
        "docker",
        "run",
        "-d",
        "--name",
        name,
        "-p",
        f"127.0.0.1::{r['port']}",
        "-v",
        f"{certdir}:/c:ro",
    ]
    for src, dst in (r.get("mounts") or {}).items():
        argv += ["-v", f"{os.path.join(HERE, 'live', 'files', src)}:{dst}:ro"]
    for k, v in (r.get("env") or {}).items():
        argv += ["-e", f"{k}={v}"]
    argv.append(r["image"])
    argv += [str(x) for x in r.get("cmd") or []]
    p = sh(argv)
    if p.returncode != 0:
        res.update(status="error", error=p.stderr[-400:])
        return res
    try:
        port = None
        deadline = time.time() + int(r.get("startup", 45))
        probe = None
        while time.time() < deadline:
            m = sh(["docker", "port", name, f"{r['port']}/tcp"]).stdout.strip()
            if m:
                port = int(m.splitlines()[0].rsplit(":", 1)[1])
                probe = tlsprobe.probe("127.0.0.1", port, server_name="qdaycheck.test", timeout=5)
                if probe.tls:
                    break
            time.sleep(2)
        res["probe"] = probe.to_dict() if probe else None
        res["status"] = "ok" if probe and probe.tls else "no_tls"
        # A second look with what OpenSSL's own client negotiates, for the record.
        res["server_log_tail"] = (
            sh(["docker", "logs", "--tail", "30", name]).stdout[-2000:]
            + sh(["docker", "logs", "--tail", "30", name]).stderr[-2000:]
        )
        if r.get("version_cmd"):
            v = sh(["docker", "exec", name] + [str(x) for x in r["version_cmd"]])
            res["server_version"] = (v.stdout + v.stderr).strip()[:400]
        lv = sh(["docker", "exec", name, "sh", "-c", "openssl version 2>/dev/null"])
        res["server_openssl_cli"] = (
            lv.stdout.strip() if lv.returncode == 0 and lv.stdout.strip() else None
        )
    finally:
        sh(["docker", "rm", "-f", name])
        sh(["docker", "rmi", "-f", r["image"]])
    return res


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("-o", "--outdir", default="results")
    ap.add_argument("--only")
    a = ap.parse_args()
    recipes = yaml.safe_load(open(os.path.join(HERE, "live", "recipes.yaml")))["servers"]
    os.makedirs(a.outdir, exist_ok=True)
    certdir = tempfile.mkdtemp(prefix="qdcert-")
    make_cert(certdir)
    try:
        for r in recipes:
            if a.only and not re.search(a.only, r["id"]):
                continue
            t0 = time.time()
            res = run_one(r, certdir, a.outdir)
            res["seconds"] = round(time.time() - t0, 1)
            pr = res.get("probe") or {}
            print(
                f"{r['id']:<28} {res['status']:<8} TLS {pr.get('version')} PQ={pr.get('pq_supported')} "
                f"pq_group={pr.get('pq_group')} classical={pr.get('classical_group')} {res.get('error', '')[:120]}",
                flush=True,
            )
            with open(os.path.join(a.outdir, f"live-{r['id']}.json"), "w") as fh:
                json.dump(res, fh, indent=1)
    finally:
        shutil.rmtree(certdir, ignore_errors=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
