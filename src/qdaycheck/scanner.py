"""Run all collectors on a host and build the scan report (schema 1)."""

from __future__ import annotations

from datetime import datetime, timezone

from . import SCHEMA_VERSION, __version__, engine
from .collectors import openssl, ssh, system
from .host import Host

KEY_KIND = {
    "host_key": "ssh_host_key",
    "user_key": "ssh_user_key",
    "authorized_key": "ssh_authorized_key",
}


def collect(host: Host) -> dict:
    return {"ssh": ssh.collect(host), "openssl": openssl.collect(host)}


def build_inventory(collected: dict) -> list[dict]:
    inv: list[dict] = []
    s = collected.get("ssh") or {}
    for role in ("client", "server"):
        comp = s.get(role) or {}
        if comp.get("present"):
            inv.append(
                {
                    "kind": "library",
                    "name": f"openssh-{role}",
                    "version": comp.get("version"),
                    "source": comp.get("version_source"),
                }
            )
    o = collected.get("openssl") or {}
    if o.get("version"):
        inv.append(
            {
                "kind": "library",
                "name": o.get("flavor") or "openssl",
                "version": o["version"],
                "source": o.get("source"),
            }
        )
    for role, cfg_key in (("server", "server_config"), ("client", "client_config")):
        cfg = s.get(cfg_key)
        if cfg and cfg.get("kex"):
            inv.append(
                {
                    "kind": "ssh_kex",
                    "role": role,
                    "algorithms": cfg["kex"],
                    "source": cfg["source"],
                    "confidence": cfg["confidence"],
                }
            )
    for k in s.get("keys") or []:
        inv.append(
            {
                "kind": KEY_KIND.get(k["role"], "ssh_key"),
                "path": k["path"],
                "line": k["line"],
                "algorithm": k["algorithm"],
                "key_type": k["key_type"],
                "bits": k["bits"],
                "fingerprint": k["fingerprint"],
                "quantum_vulnerable": k["quantum_vulnerable"],
                "is_cert": k["is_cert"],
            }
        )
    return inv


def scan(host: Host, name_hint: str | None = None, image: dict | None = None) -> dict:
    sysinfo = system.collect(host, name_hint)
    collected = collect(host)
    findings = engine.evaluate(collected)
    s = collected["ssh"]
    return {
        "schema": SCHEMA_VERSION,
        "tool": {"name": "qdaycheck", "version": __version__},
        "host": {
            **sysinfo,
            "scanned_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "mode": "live" if host.live else "filesystem",
            "image": image,
            "ran_as_root": host.is_root(),
            "versions": {
                "openssh": s["client"].get("version"),
                "openssh_server": s["server"].get("version"),
                "openssl": collected["openssl"].get("version"),
                "openssl_flavor": collected["openssl"].get("flavor"),
            },
        },
        "score": engine.score(findings),
        "signature_exposure": engine.signature_exposure(collected),
        "inventory": build_inventory(collected),
        "findings": findings,
        "facts": collected,
    }
