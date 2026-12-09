"""Import official cloud (VM) images as container root filesystems, so the
normal pipeline (measure/run.py) can measure them like any other image.

    sudo python measure/cloud.py measure/corpus/cloud.yaml   # needs root: losetup, mount

For each entry: find the newest file matching `pattern` in the `index`
listing, download it, extract the root filesystem (a rootfs tarball, or the
largest partition of a raw/qcow2 disk; Fedora's btrfs `root` subvolume), and
`docker import` it as `image`. Writes cloud-sources.json with URLs and SHA-256.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import subprocess
import sys
import tempfile
import urllib.request

import yaml

UA = {"User-Agent": "qdaycheck-measure"}


def sh(cmd, **kw):
    print("+", cmd if isinstance(cmd, str) else " ".join(cmd), flush=True)
    return subprocess.run(cmd, check=True, shell=isinstance(cmd, str), **kw)


def resolve(index: str, pattern: str) -> str:
    html = urllib.request.urlopen(urllib.request.Request(index, headers=UA), timeout=60).read().decode(
        "utf-8", "replace"
    )
    names = sorted(set(re.findall(r'href="(?:[^"]*/)?(' + pattern + ')"', html)))
    if not names:
        raise RuntimeError(f"no file matching {pattern} in {index}")
    return index + names[-1]


def download(url: str, dest: str) -> str:
    sh(["curl", "-fsSL", "--retry", "3", "-o", dest, url])
    h = hashlib.sha256()
    with open(dest, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def largest_partition(loop: str) -> str:
    out = subprocess.run(
        ["lsblk", "-bnrpo", "NAME,SIZE,FSTYPE", loop], capture_output=True, text=True, check=True
    ).stdout
    parts = []
    for line in out.splitlines():
        f = line.split()
        if len(f) >= 3 and f[0] != loop and f[2] in ("ext4", "xfs", "btrfs"):
            parts.append((int(f[1]), f[0], f[2]))
    if not parts:
        raise RuntimeError(f"no root filesystem on {loop}:\n{out}")
    return max(parts)[1:]


def import_disk(raw: str, image: str, work: str) -> None:
    loop = subprocess.run(
        ["losetup", "-fP", "--show", raw], capture_output=True, text=True, check=True
    ).stdout.strip()
    mnt = os.path.join(work, "mnt")
    os.makedirs(mnt, exist_ok=True)
    try:
        sh(["udevadm", "settle"])
        dev, fstype = largest_partition(loop)
        sh(["mount", "-o", "ro", dev, mnt])
        root = mnt
        if fstype == "btrfs" and not os.path.exists(os.path.join(mnt, "etc")):
            sh(["umount", mnt])
            sh(["mount", "-o", "ro,subvol=root", dev, mnt])
        sh(f"tar -C {root} --numeric-owner -cf - . | docker import - {image}")
    finally:
        subprocess.run(["umount", mnt])
        subprocess.run(["losetup", "-d", loop])


def main() -> int:
    corpus = yaml.safe_load(open(sys.argv[1]))
    sources = []
    for e in corpus["images"]:
        work = tempfile.mkdtemp(prefix="qdcloud-", dir=os.environ.get("RUNNER_TEMP", "/tmp"))
        try:
            url = resolve(e["index"], e["pattern"])
            dl = os.path.join(work, os.path.basename(url))
            digest = download(url, dl)
            fmt = e["format"]
            if fmt == "rootfs-tar":
                sh(f"xz -dc {dl} | docker import - {e['image']}")
            elif fmt == "raw-tar":
                sh(["tar", "-C", work, "-xf", dl])
                import_disk(os.path.join(work, "disk.raw"), e["image"], work)
            elif fmt == "qcow2":
                raw = os.path.join(work, "disk.raw")
                sh(["qemu-img", "convert", "-O", "raw", dl, raw])
                import_disk(raw, e["image"], work)
            else:
                raise RuntimeError(f"unknown format {fmt}")
            sources.append({"id": e["id"], "url": url, "sha256": digest, "ok": True})
        except Exception as ex:  # keep going: one broken mirror should not stop the rest
            print(f"!! {e['id']}: {ex}", flush=True)
            sources.append({"id": e["id"], "error": str(ex)[-400:], "ok": False})
        finally:
            sh(["rm", "-rf", work])
    os.makedirs("results", exist_ok=True)
    with open("results/cloud-sources.json", "w") as fh:
        json.dump(sources, fh, indent=1)
    print(json.dumps(sources, indent=1))
    return 0


if __name__ == "__main__":
    sys.exit(main())
