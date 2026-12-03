"""Host identity: hostname, OS name and version, platform."""

from __future__ import annotations

import os
import plistlib
import socket

from ..host import Host


def _os_release(text: str) -> dict[str, str]:
    out = {}
    for line in text.splitlines():
        if "=" in line and not line.startswith("#"):
            k, _, v = line.partition("=")
            out[k.strip()] = v.strip().strip('"').strip("'")
    return out


def collect(host: Host, name_hint: str | None = None) -> dict:
    info: dict = {"platform": "unknown", "os": "unknown", "os_id": None, "os_version": None}

    plist = host.read_text("/System/Library/CoreServices/SystemVersion.plist")
    rel = host.read_text("/etc/os-release") or host.read_text("/usr/lib/os-release")
    if plist:
        try:
            data = plistlib.loads(plist.encode())
            ver = data.get("ProductVersion")
            info.update(platform="macos", os=f"macOS {ver}", os_id="macos", os_version=ver)
        except Exception:  # noqa: BLE001 - malformed plist, fall through
            info.update(platform="macos", os="macOS", os_id="macos")
    elif rel:
        fields = _os_release(rel)
        info.update(
            platform="linux",
            os=fields.get("PRETTY_NAME") or fields.get("NAME", "Linux"),
            os_id=fields.get("ID"),
            os_version=fields.get("VERSION_ID"),
        )
    elif host.live:
        res = host.run(["sw_vers", "-productVersion"])
        if res and res.returncode == 0:
            ver = res.stdout.strip()
            info.update(platform="macos", os=f"macOS {ver}", os_id="macos", os_version=ver)

    if name_hint:
        info["hostname"] = name_hint
    elif host.live:
        info["hostname"] = socket.gethostname()
    else:
        info["hostname"] = (
            (host.read_text("/etc/hostname") or "").strip()
            or os.path.basename(host.root.rstrip("/").removesuffix("/root"))
            or "image"
        )
    return info
