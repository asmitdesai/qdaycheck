"""Version facts and scoring weights, loaded from the YAML files in data/."""

from __future__ import annotations

import re
from functools import cache
from importlib import resources

import yaml


@cache
def load(name: str) -> dict:
    text = resources.files("qdaycheck").joinpath("data", name).read_text(encoding="utf-8")
    return yaml.safe_load(text)


def versions() -> dict:
    return load("versions.yaml")


def scoring() -> dict:
    return load("scoring.yaml")


def vtuple(v: str | None) -> tuple[int, ...]:
    """'9.6p1' -> (9, 6); '3.0.13' -> (3, 0, 13); None/'' -> ()."""
    if not v:
        return ()
    m = re.match(r"(\d+(?:\.\d+)*)", v.strip())
    if not m:
        return ()
    return tuple(int(x) for x in m.group(1).split("."))


def at_least(v: str | None, minimum: str) -> bool:
    t = vtuple(v)
    return bool(t) and t >= vtuple(minimum)


def parse_openssh_version(text: str | None) -> str | None:
    """'OpenSSH_9.6p1 Ubuntu-3ubuntu13.5, OpenSSL 3.0.13 ...' -> '9.6p1'."""
    if not text:
        return None
    m = re.search(r"OpenSSH_([0-9][0-9A-Za-z.]*)", text)
    return m.group(1) if m else None


def parse_openssl_version(text: str | None) -> tuple[str | None, str | None]:
    """'OpenSSL 3.0.13 30 Jan 2024' -> ('openssl', '3.0.13');
    'LibreSSL 3.3.6' -> ('libressl', '3.3.6')."""
    if not text:
        return None, None
    m = re.search(r"(OpenSSL|LibreSSL|BoringSSL)[ _]([0-9][0-9A-Za-z.\-]*)", text)
    if not m:
        return None, None
    return m.group(1).lower(), m.group(2)


def default_kex(openssh_version: str | None) -> list[str]:
    t = vtuple(openssh_version)
    for entry in versions()["openssh"]["default_kex"]:
        if t >= vtuple(entry["from"]):
            return list(entry["algorithms"])
    return []


def pq_kex_names() -> dict:
    return versions()["pq_kex_algorithms"]


def is_pq_kex(name: str) -> bool:
    return name in pq_kex_names()


def default_tls_groups(openssl_version: str | None) -> list[str]:
    t = vtuple(openssl_version)
    for entry in versions()["openssl_default_groups"]:
        if t >= vtuple(entry["from"]):
            return list(entry["groups"])
    return []


def pq_tls_groups() -> dict:
    return versions()["pq_tls_groups"]


def is_pq_tls_group(name: str) -> bool:
    return name.lower() in {g.lower() for g in pq_tls_groups()}
