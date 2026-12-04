"""Export a scan report as a CycloneDX 1.6 CBOM (cryptography bill of materials)."""

from __future__ import annotations

import uuid

from .. import __version__, facts

# SSH key algorithm -> (CycloneDX primitive, parameter set / curve)
SIG_ALGOS = {
    "rsa": ("signature", None),
    "dsa": ("signature", None),
    "ecdsa": ("signature", None),
    "ecdsa-sk": ("signature", "nistp256"),
    "ed25519": ("signature", "Ed25519"),
    "ed25519-sk": ("signature", "Ed25519"),
    "ed448": ("signature", "Ed448"),
}

CLASSICAL_KEX_PRIMITIVE = "key-agree"


def _ref(*parts: str) -> str:
    return "crypto/" + "/".join(p.replace(" ", "-") for p in parts if p)


def _algorithm_component(
    name: str,
    primitive: str,
    pq_level: int,
    parameter: str | None = None,
    classical_level: int | None = None,
) -> dict:
    props: dict = {
        "primitive": primitive,
        "executionEnvironment": "software-plain-ram",
        "implementationPlatform": "unknown",
        "cryptoFunctions": ["keygen", "sign", "verify"]
        if primitive == "signature"
        else ["keygen", "encapsulate", "decapsulate"]
        if primitive == "kem"
        else ["keygen"],
        "nistQuantumSecurityLevel": pq_level,
    }
    if parameter:
        props["parameterSetIdentifier"] = parameter
    if classical_level is not None:
        props["classicalSecurityLevel"] = classical_level
    return {
        "type": "cryptographic-asset",
        "bom-ref": _ref("algorithm", name),
        "name": name,
        "cryptoProperties": {"assetType": "algorithm", "algorithmProperties": props},
    }


def _rsa_classical_bits(bits: int | None) -> int | None:
    if not bits:
        return None
    for size, level in ((15360, 256), (7680, 192), (3072, 128), (2048, 112), (1024, 80)):
        if bits >= size:
            return level
    return 0


def to_cbom(report: dict) -> dict:
    host = report["host"]
    components: dict[str, dict] = {}

    def add(c: dict) -> str:
        components.setdefault(c["bom-ref"], c)
        return c["bom-ref"]

    pq_names = facts.pq_kex_names()
    for item in report.get("inventory", []):
        kind = item["kind"]
        if kind == "library":
            add(
                {
                    "type": "library",
                    "bom-ref": f"lib/{item['name']}@{item.get('version')}",
                    "name": item["name"],
                    "version": item.get("version") or "unknown",
                }
            )
        elif kind == "ssh_kex":
            algo_refs = []
            for name in item["algorithms"]:
                if name in pq_names:
                    meta = pq_names[name]
                    algo_refs.append(
                        add(_algorithm_component(name, "kem", meta["nist_level"], meta["family"]))
                    )
                else:
                    algo_refs.append(add(_algorithm_component(name, CLASSICAL_KEX_PRIMITIVE, 0)))
            add(
                {
                    "type": "cryptographic-asset",
                    "bom-ref": _ref("protocol", "ssh", item["role"]),
                    "name": f"SSH {item['role']} key exchange",
                    "cryptoProperties": {
                        "assetType": "protocol",
                        "protocolProperties": {"type": "ssh", "cryptoRefArray": algo_refs},
                    },
                    "properties": [
                        {"name": "qdaycheck:source", "value": item["source"]},
                        {"name": "qdaycheck:confidence", "value": item["confidence"]},
                    ],
                }
            )
        elif kind.startswith("ssh_") and "fingerprint" in item:
            algo = item["algorithm"]
            primitive, param = SIG_ALGOS.get(algo, ("signature", None))
            if algo == "rsa":
                param = f"RSA-{item.get('bits')}"
            elif algo == "ecdsa":
                param = f"nistp{item.get('bits')}"
            algo_name = param if algo in ("rsa", "ecdsa") else algo
            classical = _rsa_classical_bits(item.get("bits")) if algo in ("rsa", "dsa") else None
            algo_ref = add(_algorithm_component(algo_name, primitive, 0, param, classical))
            add(
                {
                    "type": "cryptographic-asset",
                    "bom-ref": _ref("key", item["fingerprint"], item["path"]),
                    "name": f"{item['key_type']} {item['path']}",
                    "cryptoProperties": {
                        "assetType": "related-crypto-material",
                        "relatedCryptoMaterialProperties": {
                            "type": "public-key",
                            "id": item["fingerprint"],
                            "algorithmRef": algo_ref,
                            "size": item.get("bits"),
                            "format": "openssh",
                            "state": "active",
                        },
                        "oid": None,
                    },
                    "evidence": {"occurrences": [{"location": item["path"], "line": item["line"]}]},
                    "properties": [
                        {"name": "qdaycheck:kind", "value": kind},
                        {
                            "name": "qdaycheck:quantum_vulnerable",
                            "value": str(item.get("quantum_vulnerable")).lower(),
                        },
                    ],
                }
            )
    pq_tls = facts.pq_tls_groups()
    for item in report.get("inventory", []):
        kind = item["kind"]
        if kind == "tls_groups":
            refs = []
            for g in item["groups"]:
                meta = next((m for n, m in pq_tls.items() if n.lower() == g.lower()), None)
                if meta:
                    refs.append(
                        add(_algorithm_component(g, "kem", meta["nist_level"], meta["family"]))
                    )
                else:
                    refs.append(add(_algorithm_component(g, CLASSICAL_KEX_PRIMITIVE, 0)))
            add(
                {
                    "type": "cryptographic-asset",
                    "bom-ref": _ref("protocol", "tls", "system-default"),
                    "name": "TLS system default groups (OpenSSL)",
                    "cryptoProperties": {
                        "assetType": "protocol",
                        "protocolProperties": {"type": "tls", "cryptoRefArray": refs},
                    },
                    "properties": [{"name": "qdaycheck:source", "value": item.get("source") or ""}],
                }
            )
        elif kind == "tls_service":
            refs = []
            if item.get("pq_group"):
                meta = next(m for n, m in pq_tls.items() if n == item["pq_group"])
                refs.append(
                    add(
                        _algorithm_component(
                            item["pq_group"], "kem", meta["nist_level"], meta["family"]
                        )
                    )
                )
            if item.get("classical_group"):
                refs.append(
                    add(_algorithm_component(item["classical_group"], CLASSICAL_KEX_PRIMITIVE, 0))
                )
            proto: dict = {"type": "tls", "cryptoRefArray": refs}
            if item.get("version"):
                proto["version"] = item["version"]
            add(
                {
                    "type": "cryptographic-asset",
                    "bom-ref": _ref("protocol", "tls", f"{item['host']}:{item['port']}"),
                    "name": f"TLS service {item['host']}:{item['port']}",
                    "cryptoProperties": {"assetType": "protocol", "protocolProperties": proto},
                    "properties": [
                        {
                            "name": "qdaycheck:pq_supported",
                            "value": str(item.get("pq_supported")).lower(),
                        }
                    ],
                }
            )
        elif kind == "certificate":
            algo = item["key_algorithm"]
            if algo == "rsa":
                key_name, param = f"RSA-{item.get('key_bits')}", f"RSA-{item.get('key_bits')}"
            elif algo == "ecdsa":
                key_name, param = f"ECDSA-{item.get('curve')}", item.get("curve")
            else:
                key_name, param = algo, None
            classical = _rsa_classical_bits(item.get("key_bits")) if algo == "rsa" else None
            key_ref = add(_algorithm_component(key_name, "signature", 0, param, classical))
            sig_name = f"{item.get('signature_hash') or 'unknown'}With{key_name.split('-')[0]}"
            sig_ref = add(_algorithm_component(sig_name, "signature", 0))
            comp = {
                "type": "cryptographic-asset",
                "bom-ref": _ref("cert", item["fingerprint"]),
                "name": item.get("subject") or item["path"],
                "cryptoProperties": {
                    "assetType": "certificate",
                    "certificateProperties": {
                        "subjectName": item.get("subject") or "",
                        "issuerName": item.get("issuer") or "",
                        "notValidBefore": item["not_before"],
                        "notValidAfter": item["not_after"],
                        "signatureAlgorithmRef": sig_ref,
                        "subjectPublicKeyRef": key_ref,
                        "certificateFormat": "X.509",
                        "certificateExtension": "pem",
                    },
                },
                "evidence": {"occurrences": [{"location": item["path"]}]},
                "properties": [
                    {
                        "name": "qdaycheck:quantum_vulnerable",
                        "value": str(item.get("quantum_vulnerable")).lower(),
                    },
                ],
            }
            add(comp)
        elif kind == "trust_store":
            trust_props = [
                {"name": "qdaycheck:trust_store:source", "value": item["source"]},
                {"name": "qdaycheck:trust_store:count", "value": str(item["count"])},
                {
                    "name": "qdaycheck:trust_store:quantum_vulnerable",
                    "value": str(item["quantum_vulnerable"]),
                },
            ] + [
                {"name": f"qdaycheck:trust_store:key:{k}", "value": str(n)}
                for k, n in item["by_key"].items()
            ]
            components.setdefault(
                "__trust_props", {"bom-ref": "__trust_props", "props": trust_props}
            )
    # strip null fields CycloneDX validators reject
    for c in components.values():
        cp = c.get("cryptoProperties", {})
        if "oid" in cp and cp["oid"] is None:
            del cp["oid"]
        rcm = cp.get("relatedCryptoMaterialProperties")
        if rcm and rcm.get("size") is None:
            del rcm["size"]

    trust = components.pop("__trust_props", None)
    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "serialNumber": f"urn:uuid:{uuid.uuid4()}",
        "version": 1,
        "metadata": {
            "timestamp": host["scanned_at"],
            "tools": {
                "components": [{"type": "application", "name": "qdaycheck", "version": __version__}]
            },
            "component": {
                "type": "operating-system" if host.get("mode") == "live" else "container",
                "bom-ref": "host",
                "name": host.get("hostname") or "host",
                "version": host.get("os_version") or "",
                "description": host.get("os"),
            },
            "properties": [
                {"name": "qdaycheck:score", "value": str(report["score"]["value"])},
                {"name": "qdaycheck:band", "value": report["score"]["band"]},
            ]
            + (trust["props"] if trust else []),
        },
        "components": list(components.values()),
    }
