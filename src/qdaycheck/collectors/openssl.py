"""OpenSSL / LibreSSL version. Release 0.2 adds TLS group config checks."""

from __future__ import annotations

from .. import facts
from ..host import Host
from . import packages


def collect(host: Host) -> dict:
    out: dict = {"flavor": None, "version": None, "source": None}
    res = host.run(["openssl", "version"])
    if res and res.returncode == 0:
        flavor, ver = facts.parse_openssl_version(res.output)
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
