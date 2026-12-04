"""Turn collected facts into findings, and findings into a score.

Rule text (title, why, fix, severity) lives in rules/*.yaml so it can be
reviewed and translated without touching code. The logic for each rule is a
small function registered here under the same ID.
"""

from __future__ import annotations

from collections.abc import Callable
from functools import cache
from importlib import resources

import yaml

from . import facts

Check = Callable[[dict], "list[dict]"]
CHECKS: dict[str, Check] = {}
SEVERITY_ORDER = {"high": 0, "medium": 1, "low": 2, "info": 3}


def check(rule_id: str):
    def deco(fn: Check) -> Check:
        CHECKS[rule_id] = fn
        return fn

    return deco


@cache
def load_rules() -> dict[str, dict]:
    rules = {}
    for entry in resources.files("qdaycheck").joinpath("rules").iterdir():
        if entry.name.endswith(".yaml"):
            rule = yaml.safe_load(entry.read_text(encoding="utf-8"))
            rules[rule["id"]] = rule
    return rules


# --- helpers -------------------------------------------------------------
def _pq(kex: list[str]) -> list[str]:
    return [k for k in kex if facts.is_pq_kex(k)]


def _ssh_components(f: dict) -> list[tuple[str, dict]]:
    ssh = f.get("ssh") or {}
    return [(r, ssh[r]) for r in ("server", "client") if ssh.get(r, {}).get("present")]


def _hit(evidence: dict, confidence: str = "exact") -> dict:
    return {"evidence": evidence, "confidence": confidence}


def _pq_capable(version: str | None) -> bool:
    """True if the version supports hybrid KEX, or the version is unknown
    (then we judge by the effective algorithm list alone)."""
    return not version or facts.at_least(version, facts.versions()["openssh"]["pq_kex_since"])


# --- SSH rules -----------------------------------------------------------
@check("SSH-VER-001")
def ssh_ver_001(f: dict) -> list[dict]:
    since = facts.versions()["openssh"]["pq_kex_since"]
    old = [
        (r, c)
        for r, c in _ssh_components(f)
        if c.get("version") and not facts.at_least(c["version"], since)
    ]
    if not old:
        return []
    return [
        _hit(
            {
                "source": ", ".join(c["version_source"] for _, c in old),
                "value": ", ".join(f"{r} OpenSSH {c['version']}" for r, c in old),
            }
        )
    ]


@check("SSH-VER-002")
def ssh_ver_002(f: dict) -> list[dict]:
    v = facts.versions()["openssh"]
    if ssh_ver_001(f):
        return []  # the worse version finding already covers this
    mid = [
        (r, c)
        for r, c in _ssh_components(f)
        if c.get("version")
        and facts.at_least(c["version"], v["pq_kex_since"])
        and not facts.at_least(c["version"], v["mlkem_since"])
    ]
    if not mid:
        return []
    return [
        _hit(
            {
                "source": ", ".join(c["version_source"] for _, c in mid),
                "value": ", ".join(f"{r} OpenSSH {c['version']}" for r, c in mid),
            }
        )
    ]


@check("SSH-KEX-001")
def ssh_kex_001(f: dict) -> list[dict]:
    ssh = f.get("ssh") or {}
    cfg = ssh.get("server_config")
    if not cfg or not _pq_capable(ssh["server"].get("version")) or not cfg.get("kex"):
        return []
    if _pq(cfg["kex"]):
        return []
    return [
        _hit(
            {
                "source": cfg["source"]
                + (f" ({', '.join(cfg['files'])})" if cfg.get("files") else ""),
                "value": "kexalgorithms " + ",".join(cfg["kex"]),
            },
            cfg["confidence"],
        )
    ]


@check("SSH-KEX-002")
def ssh_kex_002(f: dict) -> list[dict]:
    ssh = f.get("ssh") or {}
    cfg = ssh.get("server_config")
    if not cfg or not cfg.get("kex"):
        return []
    if _pq(cfg["kex"]) and not facts.is_pq_kex(cfg["kex"][0]):
        return [
            _hit(
                {"source": cfg["source"], "value": "kexalgorithms " + ",".join(cfg["kex"])},
                cfg["confidence"],
            )
        ]
    return []


@check("SSH-KEX-003")
def ssh_kex_003(f: dict) -> list[dict]:
    ssh = f.get("ssh") or {}
    cfg = ssh.get("client_config")
    if not cfg or not _pq_capable(ssh["client"].get("version")) or not cfg.get("kex"):
        return []
    if _pq(cfg["kex"]):
        return []
    return [
        _hit(
            {
                "source": cfg["source"]
                + (f" ({', '.join(cfg['files'])})" if cfg.get("files") else ""),
                "value": "kexalgorithms " + ",".join(cfg["kex"]),
            },
            cfg["confidence"],
        )
    ]


@check("SSH-KEX-004")
def ssh_kex_004(f: dict) -> list[dict]:
    cfg = (f.get("ssh") or {}).get("client_config") or {}
    val = (cfg.get("warnweakcrypto") or "").lower()
    if "no-pq-kex" in val or val.strip() == "no":
        return [
            _hit({"source": cfg["source"], "value": f"warnweakcrypto {val}"}, cfg["confidence"])
        ]
    return []


def _keys(f: dict) -> list[dict]:
    return (f.get("ssh") or {}).get("keys") or []


@check("SSH-SIG-002")
def ssh_sig_002(f: dict) -> list[dict]:
    weak = [
        k
        for k in _keys(f)
        if k["algorithm"] == "dsa" or (k["algorithm"] == "rsa" and (k.get("bits") or 0) < 3072)
    ]
    if not weak:
        return []
    return [
        _hit(
            {
                "source": "key files",
                "value": "; ".join(
                    f"{k['path']}:{k['line']} {k['algorithm']}-{k['bits']}" for k in weak
                ),
                "count": len(weak),
            }
        )
    ]


@check("SSH-SIG-001")
def ssh_sig_001(f: dict) -> list[dict]:
    vuln = {k["fingerprint"] for k in _keys(f) if k.get("quantum_vulnerable")}
    if not vuln:
        return []
    return [
        _hit(
            {
                "source": "key files",
                "value": f"{len(vuln)} quantum-vulnerable keys",
                "count": len(vuln),
            }
        )
    ]


@check("SSH-INV-001")
def ssh_inv_001(f: dict) -> list[dict]:
    keys = _keys(f)
    if not keys:
        return []
    return [
        _hit(
            {
                "source": "key files",
                "value": f"{len(keys)} SSH keys inventoried",
                "count": len(keys),
            }
        )
    ]


# --- TLS rules -----------------------------------------------------------
def _openssl(f: dict) -> dict:
    return f.get("openssl") or {}


def _tls_cfg_source(tls: dict) -> str:
    files = tls.get("files") or []
    return "openssl.cnf" + (f" ({', '.join(files)})" if files else "")


@check("TLS-LIB-001")
def tls_lib_001(f: dict) -> list[dict]:
    o = _openssl(f)
    if f.get("platform") == "macos" or o.get("flavor") != "openssl" or not o.get("version"):
        return []
    if facts.at_least(o["version"], facts.versions()["openssl"]["mlkem_default_since"]):
        return []
    return [_hit({"source": o.get("source"), "value": f"OpenSSL {o['version']}"})]


@check("TLS-CONF-001")
def tls_conf_001(f: dict) -> list[dict]:
    o = _openssl(f)
    tls = o.get("tls") or {}
    if not tls.get("groups_set_in_config"):
        return []
    if not facts.at_least(o.get("version"), facts.versions()["openssl"]["mlkem_default_since"]):
        return []
    if any(facts.is_pq_tls_group(g) for g in tls["groups"]):
        return []
    return [
        _hit(
            {
                "source": _tls_cfg_source(tls),
                "value": f"[{tls['section']}] Groups = {tls['groups_set_in_config']}",
            },
            "config-derived",
        )
    ]


@check("TLS-CONF-002")
def tls_conf_002(f: dict) -> list[dict]:
    tls = _openssl(f).get("tls") or {}
    groups = tls.get("groups") or []
    if not tls.get("groups_set_in_config") or not groups:
        return []
    if any(facts.is_pq_tls_group(g) for g in groups) and not facts.is_pq_tls_group(groups[0]):
        return [
            _hit(
                {
                    "source": _tls_cfg_source(tls),
                    "value": f"[{tls['section']}] Groups = {tls['groups_set_in_config']}",
                },
                "config-derived",
            )
        ]
    return []


@check("TLS-OS-001")
def tls_os_001(f: dict) -> list[dict]:
    if f.get("platform") != "macos" or not f.get("os_version"):
        return []
    if facts.at_least(f["os_version"], facts.versions()["macos"]["tls_mlkem_default_since"]):
        return []
    return [_hit({"source": "SystemVersion.plist", "value": f"macOS {f['os_version']}"})]


def _probes(f: dict) -> list[dict]:
    return f.get("tls_probe") or []


@check("TLS-SVC-001")
def tls_svc_001(f: dict) -> list[dict]:
    bad = [p for p in _probes(f) if p.get("tls") and p.get("pq_supported") is False]
    if not bad:
        return []
    return [
        _hit(
            {
                "source": "TLS handshake to localhost",
                "value": "; ".join(
                    f"port {p['port']}: TLS {p['version'] or '?'}, "
                    f"prefers {p['classical_group'] or '?'}, refused ML-KEM"
                    for p in bad
                ),
                "count": len(bad),
            }
        )
    ]


@check("TLS-SVC-002")
def tls_svc_002(f: dict) -> list[dict]:
    old = [p for p in _probes(f) if p.get("tls") and p.get("version") == "1.2"]
    if not old:
        return []
    return [
        _hit(
            {
                "source": "TLS handshake to localhost",
                "value": "; ".join(f"port {p['port']}: TLS 1.2 only" for p in old),
                "count": len(old),
            }
        )
    ]


# --- certificate rules -------------------------------------------------------
def _certs(f: dict) -> list[dict]:
    return (f.get("certs") or {}).get("certificates") or []


def _cert_label(c: dict) -> str:
    import re as _re

    cn = _re.search(r"CN=([^,]+)", c.get("subject") or "")
    return f"{c['path']} ({cn.group(1)})" if cn else c["path"]


@check("CERT-WEAK-001")
def cert_weak_001(f: dict) -> list[dict]:
    weak = [
        c
        for c in _certs(f)
        if (c["key_algorithm"] == "rsa" and (c.get("key_bits") or 0) < 2048)
        or c["key_algorithm"] == "dsa"
        or (c.get("signature_hash") or "") in ("sha1", "md5")
    ]
    if not weak:
        return []
    return [
        _hit(
            {
                "source": "certificates",
                "value": "; ".join(
                    f"{c['path']}: {c['key_algorithm']}-{c.get('key_bits')}"
                    f" signed with {c.get('signature_hash')}"
                    for c in weak
                ),
                "count": len(weak),
            }
        )
    ]


@check("CERT-EXP-001")
def cert_exp_001(f: dict) -> list[dict]:
    cutoff = facts.versions()["cert_vulnerable_after"]
    late = [
        c
        for c in _certs(f)
        if c.get("quantum_vulnerable") and not c.get("os_managed") and c["not_after"][:10] > cutoff
    ]
    if not late:
        return []
    return [
        _hit(
            {
                "source": "certificates",
                "value": "; ".join(
                    f"{_cert_label(c)}: valid until {c['not_after'][:10]}" for c in late
                ),
                "count": len(late),
            }
        )
    ]


@check("CERT-SIG-001")
def cert_sig_001(f: dict) -> list[dict]:
    vuln = [c for c in _certs(f) if c.get("quantum_vulnerable")]
    if not vuln:
        return []
    return [
        _hit({"source": "certificates", "value": f"{len(vuln)} certificates", "count": len(vuln)})
    ]


@check("TRUST-INV-001")
def trust_inv_001(f: dict) -> list[dict]:
    ts = (f.get("certs") or {}).get("trust_store")
    if not ts:
        return []
    top = ", ".join(f"{n} {k}" for k, n in list(ts["by_key"].items())[:4])
    return [
        _hit(
            {
                "source": ts["source"],
                "value": f"{ts['count']} trusted roots ({top}); "
                f"{ts['quantum_vulnerable']} quantum-vulnerable",
                "count": ts["count"],
            }
        )
    ]


# --- running and scoring -------------------------------------------------
def evaluate(collected: dict) -> list[dict]:
    rules = load_rules()
    findings = []
    for rule_id, rule in sorted(rules.items()):
        fn = CHECKS.get(rule_id)
        if not fn:
            continue
        for hit in fn(collected):
            findings.append(
                {
                    "id": rule_id,
                    "severity": rule["severity"],
                    "category": rule.get("category"),
                    "title": rule["title"],
                    "evidence": hit["evidence"],
                    "why": " ".join(rule["why"].split()),
                    "fix": " ".join(rule["fix"].split()),
                    "confidence": hit["confidence"],
                    "references": rule.get("references", []),
                }
            )
    findings.sort(key=lambda x: (SEVERITY_ORDER[x["severity"]], x["id"]))
    return findings


def score(findings: list[dict]) -> dict:
    cfg = facts.scoring()
    weights = cfg["weights"]
    unique = {(f["id"], f["severity"]) for f in findings}
    counts = {s: 0 for s in weights}
    for _, sev in unique:
        counts[sev] += 1
    value = max(0, 100 - sum(weights[s] * n for s, n in counts.items()))
    band = next(b["name"] for b in cfg["bands"] if value >= b["min"])
    return {"value": value, "band": band, "counts": counts}


def signature_exposure(collected: dict) -> int:
    """SSH keys and certificates to rotate once post-quantum signatures land."""
    fps = {k["fingerprint"] for k in _keys(collected) if k.get("quantum_vulnerable")}
    fps |= {c["fingerprint"] for c in _certs(collected) if c.get("quantum_vulnerable")}
    return len(fps)
