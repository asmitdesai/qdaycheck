"""Coloured terminal summary of a scan report."""

from __future__ import annotations

import os
import sys
import textwrap

COLORS = {
    "high": "31",
    "medium": "33",
    "low": "36",
    "info": "90",
    "Ready": "32",
    "Partial": "33",
    "Exposed": "31",
}


def _c(text: str, key: str, enabled: bool) -> str:
    return f"\033[{COLORS.get(key, '0')}m{text}\033[0m" if enabled else text


def _bold(text: str, enabled: bool) -> str:
    return f"\033[1m{text}\033[0m" if enabled else text


def _exposure(n: int) -> str:
    if not n:
        return ""
    return f"   ·   {n} key{'s' if n != 1 else ''} to rotate once PQ signatures land"


def render(report: dict, color: bool | None = None, verbose: bool = False) -> str:
    if color is None:
        color = sys.stdout.isatty() and "NO_COLOR" not in os.environ
    h, s = report["host"], report["score"]
    v = h.get("versions", {})
    lines = [
        _bold(f"qdaycheck · {h.get('hostname')} · {h.get('os')}", color),
        f"OpenSSH client {v.get('openssh') or '-'} · server {v.get('openssh_server') or '-'}"
        f" · {v.get('openssl_flavor') or 'openssl'} {v.get('openssl') or '-'}"
        + (
            ""
            if h.get("ran_as_root") or h.get("mode") != "live"
            else "  (not root: sshd checks use config files)"
        ),
        "",
        "Score "
        + _bold(_c(f"{s['value']}/100 {s['band']}", s["band"], color), color)
        + _exposure(report.get("signature_exposure", 0)),
        "",
    ]
    width = 78
    for f in report["findings"]:
        if f["severity"] == "info" and not verbose:
            continue
        tag = _c(f"{f['severity'].upper():<6}", f["severity"], color)
        lines.append(f"{tag} {f['id']}  {f['title']}")
        ev = f["evidence"]
        evtext = f"{ev.get('source')}: {ev.get('value')}"
        if f["confidence"] != "exact":
            evtext += f" [{f['confidence']}]"
        for chunk in textwrap.wrap(evtext, width - 9)[: 3 if not verbose else 20]:
            lines.append("         " + _c(chunk, "info", color))
        for chunk in textwrap.wrap("Fix: " + f["fix"], width - 9):
            lines.append("         " + chunk)
        lines.append("")
    ssh = (report.get("facts") or {}).get("ssh") or {}
    if not any(ssh.get(r, {}).get("present") for r in ("client", "server")):
        lines.append(
            _c("No OpenSSH client or server found, so SSH checks were skipped.", "info", color)
        )
    if not any(f["severity"] != "info" for f in report["findings"]):
        lines.append(
            _c("No findings. This host is as quantum-ready as it can be today.", "Ready", color)
        )
    return "\n".join(lines)
