"""Boot official cloud (VM) images under QEMU/KVM with a NoCloud seed, then take the
same oracle and wire measurements as for containers, on the booted system.

    python measure/cloudboot.py measure/corpus/cloud.yaml -o results

Needs qemu-system-x86, qemu-utils, cloud-image-utils (cloud-localds) and /dev/kvm.
The seed only creates a user with an SSH key; it changes no SSH or crypto setting,
so what we measure is what the image does on first boot (cloud-init included).
Writes <id>--boot.json in the measure/run.py schema (variant "boot").
"""

from __future__ import annotations

import argparse
import json
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import time
import traceback

import yaml

from qdaycheck import __version__, sshprobe, tlsprobe

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from cloud import download, resolve  # noqa: E402
from run import ORACLE, now, parse_sections, summarize_oracle  # noqa: E402

BOOT_TIMEOUT = 600


def sh(cmd, **kw):
    print("+", " ".join(cmd), flush=True)
    return subprocess.run(cmd, check=kw.pop("check", True), text=True, capture_output=True, **kw)


def free_port() -> int:
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    p = s.getsockname()[1]
    s.close()
    return p


def ssh_cmd(key: str, port: int, *args: str) -> list[str]:
    return [
        "ssh", "-i", key, "-p", str(port), "-o", "BatchMode=yes", "-o", "StrictHostKeyChecking=no",
        "-o", "UserKnownHostsFile=/dev/null", "-o", "ConnectTimeout=10", "-o", "LogLevel=ERROR",
        "qd@127.0.0.1", *args,
    ]


def boot_one(e: dict, outdir: str, work: str) -> dict:
    res = {
        "schema": "qdaycheck-measure/1",
        "id": e["id"],
        "variant": "boot",
        "target": {**{k: v for k, v in e.items() if k != "id"}, "kind": "cloud-boot"},
        "platform": "linux/amd64",
        "tool": {"qdaycheck": __version__},
        "started_at": now(),
        "status": "started",
        "steps": {},
    }
    t0 = time.time()
    qemu = None
    try:
        url = resolve(e.get("boot_index") or e["index"], e.get("boot_pattern") or e["pattern"])
        img = os.path.join(work, os.path.basename(url))
        res["boot_image"] = {"url": url, "sha256": download(url, img)}
        disk = os.path.join(work, e["id"] + ".qcow2")
        fmt = "raw" if img.endswith((".raw", ".img")) and not _is_qcow2(img) else "qcow2"
        sh(["qemu-img", "create", "-f", "qcow2", "-F", fmt, "-b", img, disk, "20G"])
        key = os.path.join(work, "id_qd")
        if not os.path.exists(key):
            sh(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", key])
        pub = open(key + ".pub").read().strip()
        ud = os.path.join(work, e["id"] + "-user-data")
        with open(ud, "w") as fh:
            fh.write(
                "#cloud-config\n"
                "users:\n  - name: qd\n    sudo: ALL=(ALL) NOPASSWD:ALL\n    shell: /bin/sh\n"
                f"    ssh_authorized_keys: ['{pub}']\n"
            )
        md = os.path.join(work, e["id"] + "-meta-data")
        with open(md, "w") as fh:
            fh.write(f"instance-id: {e['id']}\nlocal-hostname: qd-{e['id']}\n")
        seed = os.path.join(work, e["id"] + "-seed.iso")
        sh(["cloud-localds", seed, ud, md])
        p_ssh, p_tls = free_port(), free_port()
        log = os.path.join(outdir, f"{e['id']}--boot.console.log")
        qemu = subprocess.Popen(
            ["qemu-system-x86_64", "-enable-kvm", "-cpu", "host", "-m", "2048", "-smp", "2",
             "-drive", f"file={disk},if=virtio,format=qcow2", "-drive", f"file={seed},if=virtio,format=raw",
             "-nic", f"user,model=virtio-net-pci,hostfwd=tcp:127.0.0.1:{p_ssh}-:22,"
             f"hostfwd=tcp:127.0.0.1:{p_tls}-:4433",
             "-display", "none", "-serial", f"file:{log}"],
        )
        # first boot: wait for our key to work (cloud-init has then created the user)
        deadline, ok = time.time() + BOOT_TIMEOUT, False
        while time.time() < deadline and qemu.poll() is None:
            if sh(ssh_cmd(key, p_ssh, "true"), check=False).returncode == 0:
                ok = True
                break
            time.sleep(5)
        res["steps"]["boot"] = {"ok": ok, "seconds": round(time.time() - t0, 1)}
        if not ok:
            res["status"] = "boot_failed"
            return res
        sh(ssh_cmd(key, p_ssh, "sudo cloud-init status --wait >/dev/null 2>&1 || true"), check=False, timeout=600)
        # the booted sshd, as any client on the network sees it
        res["wire"] = {"ssh": sshprobe.probe("127.0.0.1", p_ssh, timeout=10).to_dict()}
        with open(ORACLE) as fh:
            script = fh.read()
        p = subprocess.run(ssh_cmd(key, p_ssh, "cat > /tmp/qd-oracle.sh && sudo QD_NOSLEEP=1 sh /tmp/qd-oracle.sh"),
                           input=script, text=True, capture_output=True, timeout=600)
        sections = parse_sections(p.stdout)
        res["oracle"] = {
            "complete": "QD-READY" in p.stdout,
            "summary": summarize_oracle(sections),
            "raw": {k: v[-6000:] for k, v in sections.items()},
        }
        time.sleep(2)
        res["wire"]["tls"] = tlsprobe.probe("127.0.0.1", p_tls, timeout=10).to_dict()
        res["sshd_config_d"] = sh(ssh_cmd(key, p_ssh, "sudo sh -c 'ls -1 /etc/ssh/sshd_config.d/ 2>/dev/null'"),
                                  check=False).stdout.split()
        res["status"] = "ok" if res["oracle"]["complete"] else "oracle_incomplete"
    except Exception as ex:  # noqa: BLE001
        res["status"] = "error"
        res["error"] = f"{type(ex).__name__}: {ex}"
        res["traceback"] = traceback.format_exc()[-3000:]
    finally:
        if qemu is not None:
            qemu.kill()
            qemu.wait()
        res["seconds"] = round(time.time() - t0, 1)
        res["finished_at"] = now()
    return res


def _is_qcow2(path: str) -> bool:
    with open(path, "rb") as fh:
        return fh.read(4) == b"QFI\xfb"


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("corpus")
    ap.add_argument("-o", "--outdir", default="results")
    ap.add_argument("--only", default="")
    a = ap.parse_args()
    os.makedirs(a.outdir, exist_ok=True)
    entries = [e for e in yaml.safe_load(open(a.corpus))["images"] if a.only in e["id"]]
    for e in entries:
        work = tempfile.mkdtemp(prefix="qdboot-", dir=os.environ.get("RUNNER_TEMP"))
        try:
            r = boot_one(e, a.outdir, work)
        finally:
            shutil.rmtree(work, ignore_errors=True)
        with open(os.path.join(a.outdir, f"{e['id']}--boot.json"), "w") as fh:
            json.dump(r, fh, indent=1)
        print(f"{e['id']}: {r['status']} in {r['seconds']}s", flush=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
