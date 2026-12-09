"""Run all collectors on a host and build the scan report (schema 1)."""

from __future__ import annotations

from datetime import datetime, timezone

from . import SCHEMA_VERSION, __version__, engine, tlsprobe
from .collectors import certs, openssl, ssh, system
from .host import Host

KEY_KIND = {
    "host_key": "ssh_host_key",
    "user_key": "ssh_user_key",
    "authorized_key": "ssh_authorized_key",
}


def collect(host: Host, sysinfo: dict | None = None, probe_tls: bool = False) -> dict:
    sysinfo = sysinfo or system.collect(host)
    out = {
        "platform": sysinfo.get("platform"),
        "os_version": sysinfo.get("os_version"),
        "ssh": ssh.collect(host),
        "openssl": openssl.collect(host),
        "certs": certs.collect(host, sysinfo.get("platform") or ""),
        "tls_probe": None,
    }
    if probe_tls and host.live:
        out["tls_probe"] = [
            r.to_dict()
            for r in (
                tlsprobe.probe(ip, port, timeout=2.0) for ip, port in tlsprobe.local_listeners(host)
            )
            if r.tls
        ]
    return out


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
                **({"path": o["path"]} if o.get("path") else {}),
            }
        )
    if o.get("system"):
        sysl = o["system"]
        inv.append(
            {
                "kind": "library",
                "name": sysl["flavor"] or "openssl",
                "version": sysl["version"],
                "source": sysl["source"],
                "path": sysl["path"],
                "role": "os-system",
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
    tls = o.get("tls") or {}
    if tls.get("groups"):
        inv.append(
            {
                "kind": "tls_groups",
                "groups": tls["groups"],
                "source": tls.get("config") or "built-in default",
                "confidence": "config-derived" if tls.get("groups_set_in_config") else "default",
            }
        )
    for p in collected.get("tls_probe") or []:
        inv.append({"kind": "tls_service", **p})
    c = collected.get("certs") or {}
    for cert in c.get("certificates") or []:
        inv.append({"kind": "certificate", **cert})
    if c.get("trust_store"):
        inv.append({"kind": "trust_store", **c["trust_store"]})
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


def scan(
    host: Host, name_hint: str | None = None, image: dict | None = None, probe_tls: bool = False
) -> dict:
    sysinfo = system.collect(host, name_hint)
    collected = collect(host, sysinfo, probe_tls)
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
                "openssl_path": collected["openssl"].get("path"),
                "system_tls": (collected["openssl"].get("system") or {}).get("version"),
                "system_tls_flavor": (collected["openssl"].get("system") or {}).get("flavor"),
            },
        },
        "score": engine.score(findings),
        "signature_exposure": engine.signature_exposure(collected),
        "inventory": build_inventory(collected),
        "findings": findings,
        "facts": collected,
    }
