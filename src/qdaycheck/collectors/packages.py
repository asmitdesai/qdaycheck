"""Find installed versions without running anything: package databases first,
then version strings embedded in binaries. Works on unpacked container images."""

from __future__ import annotations

import os
import re

from ..host import Host

_DEB_EPOCH = re.compile(r"^\d+:")


def _clean_version(v: str) -> str:
    v = _DEB_EPOCH.sub("", v.strip())
    v = re.sub(r"_p(\d+)", r"p\1", v)  # alpine 9.7_p1 -> 9.7p1
    return re.split(r"[-+~]", v, maxsplit=1)[0]


def dpkg_versions(host: Host) -> dict[str, str]:
    text = host.read_text("/var/lib/dpkg/status")
    out: dict[str, str] = {}
    if not text:
        return out
    for block in text.split("\n\n"):
        name = ver = None
        installed = False
        for line in block.splitlines():
            if line.startswith("Package: "):
                name = line[9:].strip()
            elif line.startswith("Version: "):
                ver = line[9:].strip()
            elif line.startswith("Status: ") and line.rstrip().endswith(" installed"):
                installed = True
        if name and ver and installed:
            out[name] = _clean_version(ver)
    return out


def apk_versions(host: Host) -> dict[str, str]:
    text = host.read_text("/lib/apk/db/installed")
    out: dict[str, str] = {}
    if not text:
        return out
    for block in text.split("\n\n"):
        fields = dict(line.split(":", 1) for line in block.splitlines() if ":" in line[:2])
        if "P" in fields and "V" in fields:
            out[fields["P"]] = _clean_version(fields["V"])
    return out


def package_versions(host: Host) -> tuple[dict[str, str], str | None]:
    for fn, name in ((dpkg_versions, "dpkg"), (apk_versions, "apk")):
        found = fn(host)
        if found:
            return found, name
    return {}, None


_OPENSSH_RE = re.compile(rb"OpenSSH_(\d+\.\d+(?:\.\d+)?(?:p\d+)?)(?![\d.*])")
# Red Hat and SUSE builds insert a tag before the date ("OpenSSL 1.1.1k  FIPS 25 Mar 2021"), and
# 1.0.2 letter releases run past z ("1.0.2zl").
_OPENSSL_RE = re.compile(
    rb"(OpenSSL|LibreSSL) (\d+\.\d+\.\d+[a-z]{0,2})(?:-[A-Za-z0-9]+)? +(?:[A-Za-z][A-Za-z0-9-]* +)?\d{1,2} [A-Z][a-z]{2} \d{4}"
)
MAX_SCAN = 64 * 1024 * 1024


def _read_bytes(host: Host, p: str) -> bytes | None:
    real = host.path(p)
    try:
        if os.path.getsize(real) > MAX_SCAN:
            return None
        with open(real, "rb") as fh:
            return fh.read()
    except OSError:
        return None


def openssh_from_binary(host: Host, p: str) -> str | None:
    data = _read_bytes(host, p)
    if not data:
        return None
    found = {m.group(1).decode() for m in _OPENSSH_RE.finditer(data)}
    if not found:
        return None
    from ..facts import vtuple

    return max(found, key=vtuple)


LIBCRYPTO_GLOBS = [
    "/usr/lib/x86_64-linux-gnu/libcrypto.so.*",
    "/usr/lib/aarch64-linux-gnu/libcrypto.so.*",
    "/lib/x86_64-linux-gnu/libcrypto.so.*",
    "/lib/aarch64-linux-gnu/libcrypto.so.*",
    "/usr/lib64/libcrypto.so.*",
    "/usr/lib/libcrypto.so.*",
    "/lib/libcrypto.so.*",
    "/usr/lib/libcrypto.*.dylib",
]


def openssl_from_library(host: Host) -> tuple[str | None, str | None, str | None]:
    """Returns (flavor, version, library path)."""
    for pattern in LIBCRYPTO_GLOBS:
        for lib in host.glob(pattern):
            data = _read_bytes(host, lib)
            if not data:
                continue
            m = _OPENSSL_RE.search(data)
            if m:
                return m.group(1).decode().lower(), m.group(2).decode(), lib
    return None, None, None
