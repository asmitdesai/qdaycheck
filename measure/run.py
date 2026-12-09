"""Measurement harness: provision, scan and probe every image in a corpus.

For each corpus entry and variant:

  base     the image exactly as published (what a container ships)
  current  + the distro's own openssh-server, openssh-client, openssl and
           ca-certificates from its package manager, with all updates
  ga       apt only: the same packages from the release pocket, no updates

it records three independent views of the same filesystem:

  static   qdaycheck's offline filesystem scan (no code from the image runs)
  oracle   what the installed binaries report with the shipped config
           (sshd -T, ssh -G, openssl list, a default-to-default handshake)
  wire     qdaycheck's own SSH KEXINIT and TLS probes against the running
           sshd and openssl s_server, from outside the container

and writes one JSON file per entry/variant to the output directory. Runs are
resumable: an existing result file is skipped unless --force is given.

usage:
  python measure/run.py measure/corpus/os.yaml -o results/ [-j 3] [--shard 1/8]
         [--only ubuntu] [--variants base,current] [--force]
"""

from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile
import time
import traceback
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone

import yaml

from qdaycheck import __version__, scanner, sshprobe, tlsprobe
from qdaycheck.host import Host
from qdaycheck.image import _safe_members

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import clienthello  # noqa: E402
import signkeys  # noqa: E402
import tlsstacks  # noqa: E402

HERE = os.path.dirname(os.path.abspath(__file__))
PROVISION = os.path.join(HERE, "provision.sh")
ORACLE = os.path.join(HERE, "oracle.sh")
PROVISION_TIMEOUT = 1200
ORACLE_TIMEOUT = 300
CLIENTS = ["curl", "wget", "python3", "openssl", "apt", "dnf", "yum", "tdnf", "zypper", "apk", "pacman", "git"]
RECORDER = None  # clienthello.Recorder, started in main()


def now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def sh(
    argv: list[str], timeout: float | None = None, check: bool = True
) -> subprocess.CompletedProcess:
    p = subprocess.run(argv, capture_output=True, text=True, timeout=timeout, errors="replace")
    if check and p.returncode != 0:
        raise RuntimeError(f"{' '.join(argv[:4])}… exit {p.returncode}: {p.stderr.strip()[-600:]}")
    return p


def slug(s: str) -> str:
    return re.sub(r"[^a-z0-9_.-]+", "-", s.lower()).strip("-")


def load_corpus(path: str) -> list[dict]:
    with open(path) as fh:
        doc = yaml.safe_load(fh)
    defaults = doc.get("defaults") or {}
    out = []
    for e in doc["images"]:
        entry = {**defaults, **e}
        entry.setdefault("id", slug(f"{entry['distro']}-{entry['release']}"))
        out.append(entry)
    ids = [e["id"] for e in out]
    dupes = {i for i in ids if ids.count(i) > 1}
    if dupes:
        raise SystemExit(f"duplicate ids in corpus: {sorted(dupes)}")
    return out


def variants_for(entry: dict, wanted: list[str]) -> list[str]:
    v = entry.get("variants") or (
        # ga = release-day packages: Ubuntu release pocket, Fedora GA repo (EL has no
        # separate updates repo, so ga would equal current there)
        ["base", "current", "ga"]
        if entry.get("family") == "apt" or (entry.get("distro") == "fedora" and entry.get("released") != "rolling")
        else ["base", "current"]
    )
    return [x for x in v if x in wanted]


# --- baseline scanner (head-to-head) ---------------------------------------------
def baseline_scan(pyz: str, root: str) -> dict:
    """Run aclater/pqc-readiness offline on the same root filesystem and keep the
    fields that answer the same questions as qdaycheck's static view."""
    try:
        p = subprocess.run(
            [sys.executable, pyz, "--root", root, "--json"],
            capture_output=True, text=True, timeout=300,
        )
        doc = json.loads(p.stdout)
    except Exception as ex:  # noqa: BLE001
        return {"ok": False, "error": str(ex)[-300:]}

    def get(*path):
        cur = doc
        for k in path:
            if not isinstance(cur, dict):
                return None
            cur = cur.get(k)
        return cur

    groups = get("openssl", "config", "default_groups") or []
    return {
        "ok": True,
        "tool_version": "pqc-readiness v2.4.0, schema " + str(get("schema_version")),
        "sshd_pqc_offered": get("sshd", "pqc_offered"),
        "sshd_pqc_first": get("sshd", "pqc_first"),
        "sshd_first_kex": get("sshd", "first_kex"),
        "sshd_kex_source": get("sshd", "kex_source"),
        "tls_pqc_default": get("openssl", "config", "pqc_key_exchange_by_default"),
        "tls_first_group": groups[0] if groups else None,
        "openssl_version": get("openssl", "version"),
        "openssh_version": get("ssh_pqc", "version"),
    }


# --- oracle output -------------------------------------------------------------
def parse_sections(text: str) -> dict[str, str]:
    out: dict[str, str] = {}
    cur = None
    for line in text.splitlines():
        m = re.match(r"^===QD:([\w.-]+)===$", line)
        if m:
            cur = m.group(1)
            out[cur] = ""
        elif cur:
            out[cur] += line + "\n"
    return {k: v.strip() for k, v in out.items()}


def _kv(text: str, key: str) -> str | None:
    for line in text.splitlines():
        parts = line.split(None, 1)
        if parts and parts[0].lower() == key:
            return parts[1].strip() if len(parts) > 1 else ""
    return None


def summarize_oracle(sec: dict[str, str]) -> dict:
    """Pull the comparable facts out of the raw oracle sections."""
    sshd_kex = _kv(sec.get("sshd-T", ""), "kexalgorithms")
    ssh_kex = _kv(sec.get("ssh-G", ""), "kexalgorithms")
    neg = sec.get("ssh-negotiated", "")
    m = re.search(r"kex: algorithm: (\S+)", neg)
    hk = re.search(r"kex: host key algorithm: (\S+)", neg)
    tls = sec.get("tls-negotiated", "")
    g = re.search(r"Negotiated TLS1\.3 group: (\S+)", tls) or re.search(
        r"(?:Server|Peer) Temp Key: (?:ECDH, )?([^,\s]+)", tls
    )
    proto = re.search(r"Protocol\s*:\s*(\S+)", tls) or re.search(r"New, (TLSv[\d.]+)", tls)
    kem = sec.get("openssl-kem", "")
    ov = re.search(r"(OpenSSL|LibreSSL) (\d+\.\d+\.\d+\w*)", sec.get("openssl-version", ""))
    sv = re.search(r"OpenSSH_(\d+\.\d+(?:p\d+)?)", sec.get("ssh-V", ""))
    return {
        "openssh": sv.group(1) if sv else None,
        "openssl": ov.group(2) if ov else None,
        "openssl_flavor": ov.group(1).lower() if ov else None,
        "crypto_policy": (sec.get("crypto-policy") or "").splitlines()[0]
        if sec.get("crypto-policy") and "no crypto-policies" not in sec.get("crypto-policy", "")
        else None,
        "sshd_kex": sshd_kex.split(",") if sshd_kex else None,
        "ssh_kex": ssh_kex.split(",") if ssh_kex else None,
        "ssh_supported_kex": [x for x in sec.get("ssh-Q-kex", "").split() if "@" in x or "-" in x]
        or None,
        "ssh_negotiated_kex": m.group(1) if m else None,
        "ssh_negotiated_hostkey": hk.group(1) if hk else None,
        "hostkeys": sec.get("hostkeys", "").split() or None,
        "ssh_keygen_default": (sec.get("ssh-keygen-default") or None),
        # None when there is no openssl CLI; an old CLI that rejects -kem-algorithms has no ML-KEM.
        "openssl_has_mlkem": ("ML-KEM" in kem.upper()) if ov else None,
        "tls_negotiated_group": g.group(1) if g else None,
        "tls_negotiated_version": proto.group(1) if proto else None,
    }


# --- per image -----------------------------------------------------------------
class Job:
    def __init__(self, entry: dict, variant: str, outdir: str, platform: str):
        self.e = entry
        self.variant = variant
        self.platform = entry.get("platform") or platform
        self.key = f"{entry['id']}--{variant}"
        self.out = os.path.join(outdir, f"{self.key}.json")
        self.tag = f"qdaymeasure/{slug(self.key)}:latest"
        self.cname = f"qdm-{slug(self.key)}-{os.getpid()}"
        self.result: dict = {
            "schema": "qdaycheck-measure/1",
            "id": entry["id"],
            "variant": variant,
            "target": {k: v for k, v in entry.items() if k != "id"},
            "platform": self.platform,
            "tool": {"qdaycheck": __version__},
            "started_at": now(),
            "status": "started",
            "steps": {},
        }

    def log(self, msg: str) -> None:
        print(f"[{time.strftime('%H:%M:%S')}] {self.key}: {msg}", flush=True)

    def run(self) -> dict:
        t0 = time.time()
        try:
            self._pull()
            if self.variant == "base":
                cid = sh(
                    ["docker", "create", "--platform", self.platform, self.e["image"], "/bin/true"]
                ).stdout.strip()
                self._static(cid)
                sh(["docker", "rm", "-f", cid], check=False)
                self.result["status"] = "ok"
            else:
                ok = self._provision()
                if ok:
                    self._static(self.cname)
                    sh(["docker", "commit", self.cname, self.tag])
                    sh(["docker", "rm", "-f", self.cname], check=False)
                    self._oracle_and_wire()
                    self.result["status"] = "ok"
                else:
                    self.result["status"] = "provision_failed"
        except Exception as ex:  # record and move on: one bad image must not stop a run
            self.result["status"] = "error"
            self.result["error"] = f"{type(ex).__name__}: {ex}"
            self.result["traceback"] = traceback.format_exc()[-3000:]
        finally:
            sh(["docker", "rm", "-f", self.cname], check=False)
            sh(["docker", "rmi", "-f", self.tag], check=False)
            self.result["seconds"] = round(time.time() - t0, 1)
            self.result["finished_at"] = now()
        why = self.result.get("error") or ""
        if self.result["status"] == "provision_failed":
            why = (self.result["steps"]["provision"]["log_tail"] or "").strip().splitlines()[-1:]
            why = why[0] if why else ""
        self.log(f"{self.result['status']} in {self.result['seconds']}s {why[:300]}".rstrip())
        return self.result

    def _pull(self) -> None:
        ref = self.e["image"]
        if self.e.get("local"):  # imported by measure/cloud.py, nothing to pull
            attempt, p = 0, subprocess.CompletedProcess([], 0, "", "")
        for attempt in range(0 if self.e.get("local") else 3):
            p = sh(
                ["docker", "pull", "-q", "--platform", self.platform, ref], timeout=900, check=False
            )
            if p.returncode == 0:
                break
            if "not found" in p.stderr and "manifest" in p.stderr:
                break  # the tag does not exist; retrying will not help
            time.sleep(10 * (attempt + 1))
        if p.returncode != 0:
            raise RuntimeError(f"docker pull {ref}: {p.stderr.strip()[-400:]}")
        insp = json.loads(sh(["docker", "image", "inspect", ref]).stdout)[0]
        self.result["image"] = {
            "ref": ref,
            "id": insp.get("Id"),
            "repo_digests": insp.get("RepoDigests"),
            "created": insp.get("Created"),
            "architecture": insp.get("Architecture"),
            "size": insp.get("Size"),
        }

    def _provision(self) -> bool:
        fam = self.e["family"]
        pocket = "ga" if self.variant == "ga" else "current"
        env = []
        if self.e.get("arch_archive_date"):
            env = ["-e", f"ARCH_ARCHIVE_DATE={self.e['arch_archive_date']}"]
        if self.e.get("harden_sshd_kex"):
            env += ["-e", f"QD_SSHD_KEX={self.e['harden_sshd_kex']}"]
        if self.variant == "ga" and self.e.get("snapshot_date"):
            env += ["-e", f"QD_SNAPSHOT_DATE={self.e['snapshot_date']}"]
        if self.e.get("crypto_policy"):
            env += ["-e", f"QD_CRYPTO_POLICY={self.e['crypto_policy']}"]
        argv = (
            ["docker", "run", "--name", self.cname, "--platform", self.platform]
            + env
            + ["-v", f"{PROVISION}:/qd/provision.sh:ro", "--entrypoint", "/bin/sh", self.e["image"]]
            + ["/qd/provision.sh", fam, pocket]
        )
        t0 = time.time()
        try:
            p = sh(argv, timeout=PROVISION_TIMEOUT, check=False)
            code, out = p.returncode, (p.stdout + p.stderr)
        except subprocess.TimeoutExpired as ex:
            code, out = -1, f"timeout after {PROVISION_TIMEOUT}s\n{ex.stdout or ''}"
        self.result["steps"]["provision"] = {
            "exit": code,
            "seconds": round(time.time() - t0, 1),
            "fallbacks": re.findall(r"QD-FALLBACK: (.*)", out),
            "log_tail": out[-4000:],
        }
        return code == 0

    def _static(self, container: str) -> None:
        tmp = tempfile.mkdtemp(prefix="qdm-")
        try:
            tar_path = os.path.join(tmp, "fs.tar")
            sh(["docker", "export", "-o", tar_path, container], timeout=600)
            root = os.path.join(tmp, "root")
            with tarfile.open(tar_path) as tar:
                kw = {"filter": "fully_trusted"} if hasattr(tarfile, "data_filter") else {}
                tar.extractall(root, members=_safe_members(tar), **kw)  # noqa: S202
            os.remove(tar_path)
            report = scanner.scan(
                Host(root=root, live=False), name_hint=self.key, image=self.result.get("image")
            )
            self.result["tls_stacks"] = tlsstacks.scan_root(root)
            self.result["signing_keys"] = signkeys.scan_root(root)
            report["facts"].pop("certs", None)  # large and identical across a family; keep summary
            self.result["static"] = report
            if os.environ.get("QD_BASELINE_PYZ"):
                self.result["baseline"] = baseline_scan(os.environ["QD_BASELINE_PYZ"], root)
        finally:
            shutil.rmtree(tmp, ignore_errors=True)

    def _oracle_and_wire(self) -> None:
        name = self.cname + "-o"
        token = re.sub(r"[^a-z0-9]+", "-", self.key.lower()).strip("-")[:40] + f"-{os.getpid()}"
        ch: list[str] = []
        if RECORDER is not None:
            ch = ["-e", f"QD_CH_TOKEN={token}", "-e", f"QD_CH_PORT={RECORDER.port}"]
            for c in CLIENTS:
                ch += ["--add-host", f"{c}-{token}.qd.test:host-gateway"]
        sh(
            ["docker", "run", "-d", "--name", name, "--platform", self.platform]
            + ch
            + ["-p", "127.0.0.1::22", "-p", "127.0.0.1::4433"]
            + [
                "-v",
                f"{ORACLE}:/qd/oracle.sh:ro",
                "--entrypoint",
                "/bin/sh",
                self.tag,
                "/qd/oracle.sh",
            ]
        )
        try:
            logs = ""
            deadline = time.time() + ORACLE_TIMEOUT
            while time.time() < deadline:
                logs = sh(["docker", "logs", name], check=False).stdout
                if "QD-READY" in logs:
                    break
                time.sleep(1)
            sections = parse_sections(logs)
            self.result["oracle"] = {
                "complete": "QD-READY" in logs,
                "summary": summarize_oracle(sections),
                "raw": {k: v[-6000:] for k, v in sections.items()},
            }
            wire: dict = {}
            for port, kind in (("22", "ssh"), ("4433", "tls")):
                m = sh(["docker", "port", name, f"{port}/tcp"], check=False).stdout.strip()
                hp = m.splitlines()[0].rsplit(":", 1) if m else None
                if not hp:
                    continue
                if kind == "ssh":
                    wire["ssh"] = sshprobe.probe("127.0.0.1", int(hp[1]), timeout=5).to_dict()
                else:
                    wire["tls"] = tlsprobe.probe("127.0.0.1", int(hp[1]), timeout=5).to_dict()
            self.result["wire"] = wire
            if RECORDER is not None:
                time.sleep(1)
                self.result["clients"] = {
                    "have": re.findall(r"^have (\S+)", sections.get("clients", ""), re.M),
                    "hellos": RECORDER.take(token),
                    "log": sections.get("clients", "")[-3000:],
                }
        finally:
            sh(["docker", "rm", "-f", name], check=False)


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter
    )
    ap.add_argument("corpus", nargs="+")
    ap.add_argument("-o", "--outdir", default="results")
    ap.add_argument("-j", "--jobs", type=int, default=2)
    ap.add_argument("--shard", default="1/1", help="i/n: run every n-th job starting at i")
    ap.add_argument("--only", help="regex on entry id")
    ap.add_argument("--variants", default="base,current,ga")
    ap.add_argument("--platform", default="linux/amd64")
    ap.add_argument("--force", action="store_true")
    ap.add_argument("--list", action="store_true", help="print the jobs and exit")
    ap.add_argument("--no-clients", action="store_true", help="skip the client ClientHello probe")
    ap.add_argument("--clients-port", type=int, default=4443)
    a = ap.parse_args(argv)

    if not shutil.which("docker"):
        raise SystemExit("needs docker")
    os.makedirs(a.outdir, exist_ok=True)
    wanted = a.variants.split(",")
    jobs: list[Job] = []
    for path in a.corpus:
        for e in load_corpus(path):
            if a.only and not re.search(a.only, e["id"]):
                continue
            for v in variants_for(e, wanted):
                jobs.append(Job(e, v, a.outdir, a.platform))
    i, n = (int(x) for x in a.shard.split("/"))
    jobs = [j for k, j in enumerate(jobs) if k % n == i - 1]
    if not a.force:
        jobs = [j for j in jobs if not os.path.exists(j.out)]
    if a.list:
        for j in jobs:
            print(j.key, j.e["image"])
        return 0
    print(f"{len(jobs)} jobs, {a.jobs} at a time", flush=True)
    global RECORDER
    if not a.no_clients:
        RECORDER = clienthello.Recorder(port=a.clients_port)

    import threading
    from collections import Counter

    remaining = Counter(j.e["image"] for j in jobs)
    lock = threading.Lock()

    def one(job: Job) -> str:
        res = job.run()
        with lock:
            remaining[job.e["image"]] -= 1
            last = remaining[job.e["image"]] == 0
        if last:  # free the image's layers once its last variant is done
            sh(["docker", "rmi", "-f", job.e["image"]], check=False)
        with open(job.out + ".tmp", "w") as fh:
            json.dump(res, fh, indent=1, default=str)
        os.replace(job.out + ".tmp", job.out)
        return res["status"]

    with ThreadPoolExecutor(max_workers=a.jobs) as pool:
        statuses = list(pool.map(one, jobs))
    summary = {s: statuses.count(s) for s in set(statuses)}
    print("done:", summary, flush=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
