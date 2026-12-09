"""OpenSSL / LibreSSL version and the system-wide TLS groups from openssl.cnf.

openssl.cnf chains like this:
    openssl_conf = init  ->  [init] ssl_conf = ssl_sect
    [ssl_sect] system_default = sys  ->  [sys] Groups = X25519MLKEM768:X25519
Fedora/RHEL put the [sys]-style section in a crypto-policies back-end that
openssl.cnf pulls in with ``.include``.
"""

from __future__ import annotations

import posixpath
import re

from .. import facts
from ..host import Host
from . import packages

CONFIG_CANDIDATES = [
    "/etc/ssl/openssl.cnf",
    "/usr/lib/ssl/openssl.cnf",
    "/etc/pki/tls/openssl.cnf",
    "/usr/local/ssl/openssl.cnf",
    "/usr/local/etc/openssl@3/openssl.cnf",
    "/opt/homebrew/etc/openssl@3/openssl.cnf",
]
MAX_INCLUDES = 32


def _version(host: Host) -> dict:
    out: dict = {"flavor": None, "version": None, "source": None, "openssldir": None}
    res = host.run(["openssl", "version", "-a"]) or host.run(["openssl", "version"])
    if res and res.returncode == 0:
        flavor, ver = facts.parse_openssl_version(res.output)
        m = re.search(r'OPENSSLDIR: "([^"]+)"', res.output)
        if m:
            out["openssldir"] = m.group(1)
        if ver:
            out.update(flavor=flavor, version=ver, source="openssl version")
            return out
    flavor, ver, lib = packages.openssl_from_library(host)
    if ver:
        out.update(flavor=flavor, version=ver, source=lib)
        return out
    pkgs, db = packages.package_versions(host)
    for name in ("openssl", "libssl3", "libssl3t64", "libssl1.1", "libressl"):
        if name in pkgs:
            out.update(
                flavor="libressl" if "libressl" in name else "openssl",
                version=pkgs[name],
                source=f"{db}:{name}",
            )
            break
    return out


def parse_cnf(host: Host, path: str) -> tuple[dict[str, dict[str, str]], list[str]]:
    """Parse an OpenSSL config into {section: {key: value}}, following .include."""
    sections: dict[str, dict[str, str]] = {"default": {}}
    files: list[str] = []
    _parse_into(host, path, sections, files, "default", 0)
    return sections, files


def _parse_into(host, path, sections, files, current, depth) -> str:
    if depth > MAX_INCLUDES:
        return current
    text = host.read_text(path)
    if text is None:
        # .include may name a directory: read every *.cnf / *.conf in it
        entries = host.glob(path.rstrip("/") + "/*.cnf") + host.glob(path.rstrip("/") + "/*.conf")
        for e in entries:
            current = _parse_into(host, e, sections, files, current, depth + 1)
        return current
    files.append(path)
    # a trailing backslash continues the value on the next line (OpenSSL 4.0 configs use it)
    text = re.sub(r"\\\r?\n[ \t]*", "", text)
    for raw in text.splitlines():
        line = raw.split("#", 1)[0].strip()
        if not line:
            continue
        m = re.match(r"^\.include\s*=?\s*(.+)$", line)
        if m:
            inc = m.group(1).strip().strip('"')
            if not inc.startswith("/"):
                inc = posixpath.join(posixpath.dirname(path), inc)
            current = _parse_into(host, inc, sections, files, current, depth + 1)
            continue
        m = re.match(r"^\[\s*([^\]]+?)\s*\]$", line)
        if m:
            current = m.group(1)
            sections.setdefault(current, {})
            continue
        if "=" in line:
            k, _, v = line.partition("=")
            sections.setdefault(current, {})[k.strip()] = v.strip().strip('"')
    return current


def normalize_groups(value: str, version: str | None) -> list[str]:
    """'?*X25519MLKEM768 / ?*X25519:?secp256r1' -> ['X25519MLKEM768', 'X25519', 'secp256r1'].
    'DEFAULT' expands to the version's built-in list; '-name' removes a group."""
    out: list[str] = []
    for tok in re.split(r"[:/,\s]+", value):
        tok = tok.strip().lstrip("?*").lstrip("?")
        if not tok:
            continue
        if tok.upper() == "DEFAULT":
            out += [g for g in facts.default_tls_groups(version) if g not in out]
        elif tok.startswith("-"):
            out = [g for g in out if g.lower() != tok[1:].lower()]
        elif tok not in out:
            out.append(tok)
    return out


def system_groups(host: Host, version: str | None, openssldir: str | None) -> dict:
    candidates = (
        [posixpath.join(openssldir, "openssl.cnf")] if openssldir else []
    ) + CONFIG_CANDIDATES
    path = next((p for p in candidates if host.read_text(p) is not None), None)
    result = {
        "config": path,
        "files": [],
        "groups": facts.default_tls_groups(version),
        "groups_set_in_config": None,
        "section": None,
        "min_protocol": None,
    }
    if not path:
        return result
    sections, files = parse_cnf(host, path)
    result["files"] = files
    init = sections.get("default", {}).get("openssl_conf")
    ssl_sect = sections.get(init or "", {}).get("ssl_conf")
    sys_sect = sections.get(ssl_sect or "", {}).get("system_default")
    if not sys_sect or sys_sect not in sections:
        return result
    conf = {k.lower(): v for k, v in sections[sys_sect].items()}
    result["section"] = sys_sect
    result["min_protocol"] = conf.get("minprotocol")
    value = conf.get("groups") or conf.get("curves")
    if value:
        result["groups_set_in_config"] = value
        result["groups"] = normalize_groups(value, version)
    return result


APPLE_OPENSSL = "/usr/bin/openssl"
MACOS_MARKER = "/System/Library/CoreServices/SystemVersion.plist"


def _apple_system(host: Host, path_openssl: str | None) -> dict | None:
    """On macOS the `openssl` on PATH is often Homebrew's or Anaconda's, while
    the OS's own tools (curl, ssh-keygen helpers, scripts) use Apple's
    /usr/bin/openssl (LibreSSL). Report that one separately so a PQ-capable
    Homebrew OpenSSL is not mistaken for the system TLS stack."""
    if not host.live or not host.exists(MACOS_MARKER):
        return None
    if path_openssl == APPLE_OPENSSL:
        return None
    res = host.run([APPLE_OPENSSL, "version"])
    if not res or res.returncode != 0:
        return None
    flavor, ver = facts.parse_openssl_version(res.output)
    if not ver:
        return None
    return {"flavor": flavor, "version": ver, "path": APPLE_OPENSSL,
            "source": f"{APPLE_OPENSSL} version"}


def collect(host: Host) -> dict:
    out = _version(host)
    out["path"] = host.which("openssl") if out.get("source") == "openssl version" else None
    system = _apple_system(host, out["path"])
    if system:
        out["system"] = system
    if out["flavor"] in (None, "openssl"):
        out["tls"] = system_groups(host, out["version"], out.get("openssldir"))
    else:
        out["tls"] = None  # LibreSSL/BoringSSL: no openssl.cnf groups to read
    return out
