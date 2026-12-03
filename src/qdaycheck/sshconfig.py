"""Minimal OpenSSH config reader, used when ``sshd -T`` / ``ssh -G`` can't run
(no root, or scanning a filesystem image).

It follows ``Include``, keeps the first value seen for each keyword (OpenSSH
semantics), ignores ``Match`` blocks and non-wildcard ``Host`` blocks, and
applies the ``+``/``-``/``^`` list modifiers to the built-in defaults.
"""

from __future__ import annotations

import fnmatch
import posixpath
import shlex

from .host import Host

MAX_INCLUDE_DEPTH = 16


def _tokens(line: str) -> list[str]:
    line = line.strip()
    if not line or line.startswith("#"):
        return []
    if "=" in line.split()[0]:
        key, _, rest = line.partition("=")
        line = key + " " + rest
    try:
        return shlex.split(line, comments=True)
    except ValueError:
        return line.split()


def read_config(
    host: Host, path: str, base_dir: str, client: bool = False, _depth: int = 0
) -> tuple[dict[str, str], list[str]]:
    """Return (first-wins keyword map, files read)."""
    values: dict[str, str] = {}
    files: list[str] = []
    _read_into(host, path, base_dir, client, values, files, _depth)
    return values, files


def _read_into(host, path, base_dir, client, values, files, depth) -> None:
    if depth > MAX_INCLUDE_DEPTH:
        return
    text = host.read_text(path)
    if text is None:
        return
    files.append(path)
    active = True  # inside global section or a "Host *" block
    for raw in text.splitlines():
        toks = _tokens(raw)
        if not toks:
            continue
        key = toks[0].lower()
        args = toks[1:]
        if key == "match":
            active = False
            continue
        if key == "host":
            active = client and any(a == "*" for a in args)
            continue
        if key == "include":
            for pattern in args:
                if not pattern.startswith("/") and not pattern.startswith("~"):
                    pattern = posixpath.join(base_dir, pattern)
                for inc in host.glob(pattern) if any(c in pattern for c in "*?[") else [pattern]:
                    _read_into(host, inc, base_dir, client, values, files, depth + 1)
            continue
        if not active:
            continue
        if key not in values and args:
            values[key] = " ".join(args)
    return


def apply_list_modifier(value: str | None, defaults: list[str]) -> list[str]:
    """Resolve an OpenSSH algorithm list value against the defaults."""
    if not value:
        return list(defaults)
    if value[0] == "+":
        extra = [a for a in value[1:].split(",") if a and a not in defaults]
        return defaults + extra
    if value[0] == "-":
        patterns = [p for p in value[1:].split(",") if p]
        return [a for a in defaults if not any(fnmatch.fnmatch(a, p) for p in patterns)]
    if value[0] == "^":
        front = [a for a in value[1:].split(",") if a]
        return front + [a for a in defaults if a not in front]
    return [a for a in value.split(",") if a]


def parse_dump(text: str | None) -> dict[str, str]:
    """Parse ``sshd -T`` / ``ssh -G`` output (``keyword value`` per line).
    Repeated keywords (hostkey, identityfile) are joined with newlines."""
    out: dict[str, str] = {}
    if not text:
        return out
    for line in text.splitlines():
        parts = line.strip().split(None, 1)
        if not parts:
            continue
        key = parts[0].lower()
        val = parts[1] if len(parts) > 1 else ""
        out[key] = out[key] + "\n" + val if key in out else val
    return out
