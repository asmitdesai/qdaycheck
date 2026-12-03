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
    return len({k["fingerprint"] for k in _keys(collected) if k.get("quantum_vulnerable")})
