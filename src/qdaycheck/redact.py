"""Strip identifying details from a scan report before sharing it (for
example as research data). Algorithms, sizes, versions and findings stay."""

from __future__ import annotations

import copy
import hashlib
import re

HOME_RE = re.compile(r"(/(?:home|Users))/[^/\s;:,]+")
LE_RE = re.compile(r"(/letsencrypt/(?:live|archive|renewal)/)[^/\s;:,]+")


def _pseudo(value: str, salt: str) -> str:
    return "host-" + hashlib.sha256((salt + value).encode()).hexdigest()[:10]


def _scrub(obj, fn):
    if isinstance(obj, dict):
        return {k: _scrub(v, fn) for k, v in obj.items()}
    if isinstance(obj, list):
        return [_scrub(v, fn) for v in obj]
    if isinstance(obj, str):
        return fn(obj)
    return obj


CERT_FIELDS = ("subject", "issuer", "serial", "sans")


def redact(report: dict, salt: str = "") -> dict:
    r = copy.deepcopy(report)
    hostname = r.get("host", {}).get("hostname") or ""
    pseudo = _pseudo(hostname, salt)
    r["host"]["hostname"] = pseudo
    r["host"]["redacted"] = True
    names: set[str] = set()

    def gather(node):
        if isinstance(node, dict):
            if "subject" in node and "not_after" in node and not node.get("is_ca"):
                names.update(n for n in node.get("sans") or [] if len(n) > 3)
                cn = re.search(r"CN=([^,]+)", node.get("subject") or "")
                if cn and len(cn.group(1)) > 3:
                    names.add(cn.group(1))
            for v in node.values():
                gather(v)
        elif isinstance(node, list):
            for v in node:
                gather(v)

    gather(r)

    def visit(node):
        if isinstance(node, dict):
            if "comment" in node and "fingerprint" in node:
                node["comment"] = ""
            if node.get("kind") == "certificate" or ("subject" in node and "not_after" in node):
                if not node.get("is_ca"):
                    for f in CERT_FIELDS:
                        if f in node:
                            node[f] = [] if f == "sans" else "redacted"
            for v in node.values():
                visit(v)
        elif isinstance(node, list):
            for v in node:
                visit(v)

    visit(r)

    def fix(s: str) -> str:
        s = HOME_RE.sub(r"\1/user", s)
        s = LE_RE.sub(r"\1redacted", s)
        for n in sorted(names, key=len, reverse=True):
            s = s.replace(n, "redacted")
        return s.replace(hostname, pseudo) if hostname and len(hostname) > 2 else s

    return _scrub(r, fix)
