"""Which keys does an image trust to sign its packages, and are any post-quantum?

Reads the package manager's trusted keys straight from the filesystem:
apt keyrings, rpm keys named by gpgkey= in repo files, apk RSA keys, the
pacman keyring. OpenPGP packets are parsed by hand (primary keys only), so
nothing needs gpg.
"""

from __future__ import annotations

import base64
import glob
import os
import re

ALG = {
    1: "rsa",
    2: "rsa",
    3: "rsa",
    16: "elgamal",
    17: "dsa",
    18: "ecdh",
    19: "ecdsa",
    22: "eddsa-legacy",
    25: "x25519",
    26: "x448",
    27: "ed25519",
    28: "ed448",
    # draft-ietf-openpgp-pqc
    30: "mldsa65-ed25519",
    31: "mldsa87-ed448",
    32: "slhdsa-shake128s",
    33: "slhdsa-shake128f",
    34: "slhdsa-shake256s",
}
PQ_ALGS = {30, 31, 32, 33, 34}
ARMOR_RE = re.compile(
    rb"-----BEGIN PGP PUBLIC KEY BLOCK-----(.*?)-----END PGP PUBLIC KEY BLOCK-----", re.S
)


def _dearmor(data: bytes) -> list[bytes]:
    blocks = []
    for m in ARMOR_RE.finditer(data):
        body = m.group(1).replace(b"\r", b"")
        # skip armor headers (up to the first blank line), drop the CRC line
        if b"\n\n" in body:
            body = body.split(b"\n\n", 1)[1]
        lines = [ln for ln in body.split(b"\n") if ln and not ln.startswith(b"=")]
        try:
            blocks.append(base64.b64decode(b"".join(lines)))
        except ValueError:
            pass
    return blocks


def parse_keys(data: bytes) -> list[dict]:
    """Primary public keys (packet tag 6) in a binary OpenPGP stream."""
    keys = []
    i = 0
    while i < len(data):
        b = data[i]
        if not b & 0x80:
            break
        if b & 0x40:  # new format
            tag = b & 0x3F
            l0 = data[i + 1]
            if l0 < 192:
                ln, hl = l0, 2
            elif l0 < 224:
                ln, hl = ((l0 - 192) << 8) + data[i + 2] + 192, 3
            elif l0 == 255:
                ln, hl = int.from_bytes(data[i + 2 : i + 6], "big"), 6
            else:
                break  # partial lengths never appear in key packets
        else:
            tag = (b >> 2) & 0xF
            lt = b & 3
            if lt == 3:
                break
            n = (1, 2, 4)[lt]
            ln, hl = int.from_bytes(data[i + 1 : i + 1 + n], "big"), 1 + n
        body = data[i + hl : i + hl + ln]
        if tag == 6 and len(body) >= 6:
            ver, alg = body[0], body[5]
            bits = None
            if alg in (1, 2, 3, 17) and ver == 4 and len(body) >= 8:
                bits = int.from_bytes(body[6:8], "big")
            keys.append(
                {
                    "version": ver,
                    "alg": ALG.get(alg, f"alg{alg}"),
                    "bits": bits,
                    "pq": alg in PQ_ALGS,
                }
            )
        i += hl + ln
    return keys


def keys_in_file(path: str) -> list[dict]:
    try:
        data = open(path, "rb").read()
    except OSError:
        return []
    if b"-----BEGIN PUBLIC KEY-----" in data:  # apk: PEM RSA public key
        try:
            from cryptography.hazmat.primitives.serialization import load_pem_public_key

            k = load_pem_public_key(data)
            return [{"version": None, "alg": "rsa", "bits": k.key_size, "pq": False}]
        except Exception:
            return []
    blocks = _dearmor(data) or [data]
    out = []
    for blk in blocks:
        out += parse_keys(blk)
    return out


def _os_vars(root: str) -> dict:
    v = {"basearch": "x86_64", "arch": "x86_64"}
    try:
        for line in open(os.path.join(root, "etc/os-release")):
            k, _, val = line.strip().partition("=")
            if k == "VERSION_ID":
                v["releasever"] = val.strip('"')
                v["releasever_major"] = val.strip('"').split(".")[0]
    except OSError:
        pass
    return v


def candidate_files(root: str) -> list[str]:
    r = lambda p: os.path.join(root, p.lstrip("/"))  # noqa: E731
    files: set[str] = set()
    # apt
    for pat in ("/etc/apt/trusted.gpg", "/etc/apt/trusted.gpg.d/*", "/usr/share/keyrings/*"):
        files.update(f for f in glob.glob(r(pat)) if "removed" not in os.path.basename(f))
    # rpm family: keys named by enabled repos
    v = _os_vars(root)
    for repo in glob.glob(r("/etc/yum.repos.d/*.repo")) + glob.glob(r("/etc/zypp/repos.d/*.repo")):
        try:
            text = open(repo, errors="replace").read()
        except OSError:
            continue
        for m in re.finditer(r"^gpgkey\s*=\s*(.+(?:\n\s+\S.*)*)", text, re.M):
            for url in m.group(1).split():
                if not url.startswith("file://"):
                    continue
                p = url[7:]
                for k, val in v.items():
                    p = p.replace(f"${k}", val).replace(f"${{{k}}}", val)
                p = p.replace("$releasever", v.get("releasever", "*"))
                files.update(glob.glob(r(p)))
    # rpm keys shipped for zypper / tdnf when repos name none
    if not files:
        files.update(glob.glob(r("/usr/lib/rpm/gnupg/keys/*")) + glob.glob(r("/etc/pki/rpm-gpg/*")))
    files.update(glob.glob(r("/etc/apk/keys/*.pub")))
    files.update(glob.glob(r("/usr/share/pacman/keyrings/archlinux.gpg")))
    return sorted(f for f in files if os.path.isfile(f))


def scan_root(root: str) -> dict:
    per_file = []
    for f in candidate_files(root):
        ks = keys_in_file(f)
        if ks:
            per_file.append({"path": f[len(root) :], "keys": ks})
    allk = [k for pf in per_file for k in pf["keys"]]
    algs: dict[str, int] = {}
    for k in allk:
        name = k["alg"] + (f"-{k['bits']}" if k["bits"] else "")
        algs[name] = algs.get(name, 0) + 1
    return {
        "files": per_file,
        "summary": {
            "n_keys": len(allk),
            "algs": dict(sorted(algs.items())),
            "any_pq": any(k["pq"] for k in allk),
            "all_rsa": bool(allk) and all(k["alg"] == "rsa" for k in allk),
        },
    }


if __name__ == "__main__":
    import json
    import sys

    print(json.dumps(scan_root(sys.argv[1]), indent=1))
