"""Find every TLS implementation inside an unpacked image.

Containers rarely use "the system OpenSSL" alone: Go binaries carry their own
crypto/tls, Node statically links OpenSSL, Envoy carries BoringSSL, Rust
programs carry rustls, and wheels bundle their own libssl. For each one this
records what it is, its version, and whether its *default* TLS 1.3 key
exchange is post-quantum, where that follows from the version alone.

Nothing is executed; files are read as bytes.
"""

from __future__ import annotations

import os
import re

MAX_FILE = 400 * 1024 * 1024

OPENSSL_RE = re.compile(
    rb"(OpenSSL|LibreSSL) (\d+\.\d+\.\d+[a-z]{0,2})(?:\+quic|-fips|-dev)?[ \x00]+\d{1,2} [A-Z][a-z]{2} \d{4}"
)
GO_MAGIC = b"\xff Go buildinf:"
GO_VER_RE = re.compile(rb"go1\.\d+(?:\.\d+)?(?:rc\d+)?")
RUSTLS_RE = re.compile(rb"rustls-(\d+\.\d+\.\d+)[/\\]")
AWSLC_RE = re.compile(rb"aws-lc-(?:rs|sys)-(\d+\.\d+\.\d+)[/\\]")
RING_RE = re.compile(rb"[/\\]ring-(\d+\.\d+\.\d+)[/\\]")
NODE_RE = re.compile(rb"node/v(\d+\.\d+\.\d+)")
GNUTLS_RE = re.compile(rb"GnuTLS (\d+\.\d+\.\d+)")
SKIP_DIRS = ("/proc/", "/sys/", "/dev/", "/usr/share/doc/", "/usr/share/man/")


def vt(v: str) -> tuple:
    return tuple(int(x) for x in re.findall(r"\d+", v)[:3])


def _uvarint(b: bytes, i: int) -> tuple[int, int]:
    x = s = 0
    while True:
        c = b[i]
        i += 1
        x |= (c & 0x7F) << s
        if c < 0x80:
            return x, i
        s += 7


def go_buildinfo(data: bytes) -> dict | None:
    """Go version and module info from a binary's buildinfo blob (Go 1.18+ inline
    format; older binaries fall back to a version string search)."""
    at = data.find(GO_MAGIC)
    if at < 0:
        return None
    hdr = data[at : at + 32]
    if len(hdr) == 32 and hdr[15] & 2:
        try:
            n, i = _uvarint(data, at + 32)
            version = data[i : i + n].decode("utf-8", "replace")
            n2, j = _uvarint(data, i + n)
            mod = data[j : j + n2].decode("utf-8", "replace")
        except IndexError:
            return None
        if len(mod) >= 33 and mod[-17] == "\n":
            mod = mod[16:-16]
        return {"go": version, "modinfo": mod}
    m = GO_VER_RE.search(data, at, at + 4096) or GO_VER_RE.search(data)
    return {"go": m.group(0).decode() if m else None, "modinfo": ""}


def go_stack(info: dict) -> dict:
    """Go's crypto/tls defaults: 1.23 offers X25519Kyber768Draft00, 1.24+ offers
    X25519MLKEM768, unless GODEBUG (set by the main module's go.mod `go` line or
    a //go:debug directive) turns it off. A program can still override
    CurvePreferences in code, which no static check can see."""
    ver = (info.get("go") or "").removeprefix("go")
    mod = info.get("modinfo") or ""
    path = re.search(r"^path\t(\S+)", mod, re.M)
    gomod = re.search(r"^mod\t(\S+)\t(\S+)", mod, re.M)
    godebug = re.search(r"^build\tDefaultGODEBUG=(\S+)", mod, re.M)
    gd = godebug.group(1) if godebug else ""
    fips = "GOFIPS140" in mod or "boringcrypto" in mod
    v = vt(ver) if ver else ()
    if not v:
        pq, alg = None, None
    elif v >= (1, 24):
        pq, alg = "tlsmlkem=0" not in gd, "X25519MLKEM768"
    elif v >= (1, 23):
        pq, alg = "tlskyber=0" not in gd, "X25519Kyber768Draft00"
    else:
        pq, alg = False, None
    return {
        "kind": "go",
        "version": ver or None,
        "module": path.group(1) if path else None,
        "module_version": gomod.group(2) if gomod else None,
        "godebug": gd or None,
        "fips": fips,
        "pq_default": pq,
        "pq_algorithm": alg if pq else None,
    }


def openssl_pq(flavor: str, version: str) -> bool | None:
    if flavor == "openssl":
        return vt(version) >= (3, 5, 0)
    return None  # LibreSSL: none in released versions we know of; leave to the probe


def _is_elf(path: str) -> bool:
    try:
        with open(path, "rb") as fh:
            return fh.read(4) == b"\x7fELF"
    except OSError:
        return False


def scan_root(root: str) -> dict:
    stacks: list[dict] = []
    seen: set = set()
    files = 0

    def add(d: dict) -> None:
        key = (d["kind"], d.get("version"), d["path"])
        if key not in seen:
            seen.add(key)
            stacks.append(d)

    for dirpath, dirnames, filenames in os.walk(root):
        rel = dirpath[len(root) :] + "/"
        if rel.startswith(SKIP_DIRS):
            dirnames[:] = []
            continue
        for fn in filenames:
            p = os.path.join(dirpath, fn)
            relp = p[len(root) :]
            if os.path.islink(p):
                continue
            if fn == "release" and relp.count("/") >= 3:
                try:
                    txt = open(p, errors="replace").read(4096)
                except OSError:
                    continue
                m = re.search(r'^JAVA_VERSION="([^"]+)"', txt, re.M)
                if m:
                    major = vt(m.group(1))[:1] or (0,)
                    add(
                        {
                            "kind": "java",
                            "version": m.group(1),
                            "path": relp,
                            # JDK hybrid ML-KEM TLS is not on by default in released LTS JDKs
                            "pq_default": False if major[0] < 27 else None,
                        }
                    )
                continue
            try:
                size = os.path.getsize(p)
            except OSError:
                continue
            if size < 4096 or size > MAX_FILE or not _is_elf(p):
                continue
            files += 1
            try:
                with open(p, "rb") as fh:
                    data = fh.read()
            except OSError:
                continue
            gi = go_buildinfo(data) if GO_MAGIC in data else None
            if gi:
                # crypto/tls function names survive stripping (pclntab)
                add({**go_stack(gi), "uses_tls": b"crypto/tls.(*Conn)" in data, "path": relp})
            # A binary that links libssl dynamically still embeds the dated version
            # string it was built against (nginx -V, the openssl CLI). That is not
            # a second TLS stack, so only statically linked copies count.
            dynamic = b"libcrypto.so" in data or b"libssl.so" in data
            has_openssl = False
            for m in OPENSSL_RE.finditer(data):
                has_openssl = True
                flavor, ver = m.group(1).decode().lower(), m.group(2).decode()
                is_lib = fn.startswith(("libcrypto", "libssl"))
                if not is_lib and dynamic:
                    break
                add(
                    {
                        "kind": flavor if is_lib else f"{flavor}-static",
                        "version": ver,
                        "path": relp,
                        "pq_default": openssl_pq(flavor, ver),
                    }
                )
                break
            if b"BoringSSL" in data and not gi and not has_openssl:
                add({"kind": "boringssl", "version": None, "path": relp, "pq_default": None})
            r = RUSTLS_RE.search(data)
            if r:
                prov = (
                    "aws-lc-rs"
                    if AWSLC_RE.search(data)
                    else ("ring" if RING_RE.search(data) else None)
                )
                add(
                    {
                        "kind": "rustls",
                        "version": r.group(1).decode(),
                        "provider": prov,
                        "path": relp,
                        # rustls >= 0.23.27 prefers X25519MLKEM768 with the aws-lc-rs provider
                        "pq_default": (vt(r.group(1).decode()) >= (0, 23, 27))
                        if prov == "aws-lc-rs"
                        else (False if prov == "ring" else None),
                    }
                )
            if fn.startswith("libgnutls"):
                g = GNUTLS_RE.search(data)
                add(
                    {
                        "kind": "gnutls",
                        "version": g.group(1).decode() if g else None,
                        "path": relp,
                        "pq_default": None,
                    }
                )
            if fn == "node" or fn.startswith("node-"):
                nv = NODE_RE.search(data)
                if nv:
                    add(
                        {
                            "kind": "node",
                            "version": nv.group(1).decode(),
                            "path": relp,
                            "pq_default": None,
                        }
                    )
    return {"elf_files": files, "stacks": stacks, "summary": summarize(stacks)}


def summarize(stacks: list[dict]) -> dict:
    # A Go binary without crypto/tls (gosu, tini-like helpers) is not a TLS stack.
    stacks = [s for s in stacks if s["kind"] != "go" or s.get("uses_tls")]
    kinds = sorted({s["kind"] for s in stacks})
    go = [s for s in stacks if s["kind"] == "go"]
    ossl = [s for s in stacks if s["kind"] in ("openssl", "openssl-static")]
    known = [bool(s["pq_default"]) for s in stacks if s.get("pq_default") is not None]
    return {
        "kinds": kinds,
        "n": len(stacks),
        "go_binaries": len(go),  # Go binaries that contain crypto/tls
        "go_pq_default": sum(1 for s in go if s["pq_default"]),
        "go_pq_disabled_by_godebug": sum(
            1 for s in go if s["pq_default"] is False and vt(s["version"] or "0") >= (1, 23)
        ),
        "openssl_versions": sorted({s["version"] for s in ossl}, key=vt),
        "openssl_copies": len(ossl),
        "any_pq_default": any(s.get("pq_default") for s in stacks),
        "all_known_pq_default": all(known) if known else None,
    }


if __name__ == "__main__":
    import json
    import sys

    print(json.dumps(scan_root(sys.argv[1]), indent=1))
