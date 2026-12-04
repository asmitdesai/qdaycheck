"""X.509 certificates: service certificates on disk, the system trust store,
and (on macOS) keychain certificates. Only public certificates are read;
private keys are never opened."""

from __future__ import annotations

import re
import warnings
from datetime import datetime, timezone

from ..host import Host

try:  # cryptography is a hard dependency, but keep SSH scanning alive without it
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import dsa, ec, ed448, ed25519, rsa
except ImportError:  # pragma: no cover
    x509 = None

PEM_RE = re.compile(
    rb"-----BEGIN (?:TRUSTED )?CERTIFICATE-----\s+.+?-----END (?:TRUSTED )?CERTIFICATE-----",
    re.S,
)

TRUST_BUNDLES = [
    "/etc/ssl/certs/ca-certificates.crt",  # Debian, Ubuntu, Alpine, Arch
    "/etc/pki/tls/certs/ca-bundle.crt",  # RHEL, Fedora
    "/etc/pki/ca-trust/extracted/pem/tls-ca-bundle.pem",
    "/var/lib/ca-certificates/ca-bundle.pem",  # openSUSE
    "/etc/ssl/ca-bundle.pem",
    "/etc/ssl/cert.pem",  # macOS (LibreSSL), Alpine, BSD
]

# Folders where services keep their own certificates.
SERVICE_GLOBS = [
    "/etc/letsencrypt/live/*/cert.pem",
    "/etc/nginx/*.crt",
    "/etc/nginx/*.pem",
    "/etc/nginx/*/*.crt",
    "/etc/nginx/*/*.pem",
    "/etc/apache2/*.crt",
    "/etc/apache2/*/*.crt",
    "/etc/apache2/*/*.pem",
    "/etc/httpd/*/*.crt",
    "/etc/httpd/*/*.pem",
    "/etc/pki/tls/certs/*.crt",
    "/etc/pki/tls/certs/*.pem",
    "/etc/ssl/*.crt",
    "/etc/ssl/*.pem",
    "/etc/ssl/localcerts/*",
    "/etc/postfix/*.pem",
    "/etc/postfix/*.crt",
    "/etc/dovecot/*.pem",
    "/etc/haproxy/*.pem",
    "/etc/haproxy/*/*.pem",
    "/etc/cockpit/ws-certs.d/*.cert",
    "/etc/kubernetes/pki/*.crt",
    "/usr/local/etc/nginx/*.crt",
    "/usr/local/etc/nginx/*.pem",
    "/opt/homebrew/etc/nginx/*.crt",
    "/opt/homebrew/etc/nginx/*.pem",
]
CONFIG_GLOBS = [
    "/etc/nginx/nginx.conf",
    "/etc/nginx/conf.d/*.conf",
    "/etc/nginx/sites-enabled/*",
    "/etc/apache2/sites-enabled/*",
    "/etc/apache2/mods-enabled/ssl.conf",
    "/etc/httpd/conf.d/*.conf",
    "/etc/postfix/main.cf",
    "/etc/dovecot/conf.d/10-ssl.conf",
]
CERT_DIRECTIVE = re.compile(
    r"^\s*(?:ssl_certificate|SSLCertificateFile|smtpd_tls_cert_file|ssl_cert)\s*=?\s*<?\s*"
    r"([^\s;#\"']+)",
    re.M | re.I,
)
MAX_FILE = 4 * 1024 * 1024


def available() -> bool:
    return x509 is not None


def _read_bytes(host: Host, path: str) -> bytes | None:
    text = host.read_text(path)
    if text is None or len(text) > MAX_FILE:
        return None
    return text.encode("utf-8", "replace")


def load_pems(data: bytes) -> list:
    certs = []
    for m in PEM_RE.finditer(data):
        block = m.group(0).replace(b"TRUSTED CERTIFICATE", b"CERTIFICATE")
        try:
            with warnings.catch_warnings():
                # some shipped roots have non-positive serials; still worth counting
                warnings.simplefilter("ignore")
                c = x509.load_pem_x509_certificate(block)
                _ = c.serial_number, c.extensions  # force lazy parsing under the filter
            certs.append(c)
        except ValueError:
            continue
    return certs


def _key_info(cert) -> tuple[str, int | None, str | None]:
    """(algorithm, bits, curve)."""
    try:
        key = cert.public_key()
    except Exception:  # noqa: BLE001 - unsupported key types (e.g. PQ) land here
        oid = cert.public_key_algorithm_oid if hasattr(cert, "public_key_algorithm_oid") else None
        return (getattr(oid, "_name", None) or "unknown", None, None)
    if isinstance(key, rsa.RSAPublicKey):
        return "rsa", key.key_size, None
    if isinstance(key, ec.EllipticCurvePublicKey):
        return "ecdsa", key.curve.key_size, key.curve.name
    if isinstance(key, ed25519.Ed25519PublicKey):
        return "ed25519", 256, None
    if isinstance(key, ed448.Ed448PublicKey):
        return "ed448", 456, None
    if isinstance(key, dsa.DSAPublicKey):
        return "dsa", key.key_size, None
    return type(key).__name__.lower(), None, None


QUANTUM_VULNERABLE = {"rsa", "ecdsa", "ed25519", "ed448", "dsa"}


def _sig_hash(cert) -> str | None:
    try:
        h = cert.signature_hash_algorithm
        return h.name if h else None
    except Exception:  # noqa: BLE001
        return None


def _not_after(cert) -> datetime:
    na = getattr(cert, "not_valid_after_utc", None)
    return na if na is not None else cert.not_valid_after.replace(tzinfo=timezone.utc)


def _not_before(cert) -> datetime:
    nb = getattr(cert, "not_valid_before_utc", None)
    return nb if nb is not None else cert.not_valid_before.replace(tzinfo=timezone.utc)


def _is_ca(cert) -> bool:
    try:
        return bool(cert.extensions.get_extension_for_class(x509.BasicConstraints).value.ca)
    except x509.ExtensionNotFound:
        return False


def _sans(cert) -> list[str]:
    try:
        ext = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
        return [str(n) for n in ext.get_values_for_type(x509.DNSName)][:20]
    except x509.ExtensionNotFound:
        return []


def describe(cert, path: str, source: str) -> dict:
    algo, bits, curve = _key_info(cert)
    return {
        "path": path,
        "source": source,
        "subject": cert.subject.rfc4514_string(),
        "issuer": cert.issuer.rfc4514_string(),
        "serial": format(cert.serial_number, "x"),
        "sans": _sans(cert),
        "not_before": _not_before(cert).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "not_after": _not_after(cert).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "key_algorithm": algo,
        "key_bits": bits,
        "curve": curve,
        "signature_hash": _sig_hash(cert),
        "signature_oid": cert.signature_algorithm_oid.dotted_string,
        "is_ca": _is_ca(cert),
        "self_signed": cert.subject == cert.issuer,
        "fingerprint": "SHA256:" + cert.fingerprint(hashes.SHA256()).hex(),
        "quantum_vulnerable": algo in QUANTUM_VULNERABLE,
    }


def _referenced_paths(host: Host) -> set[str]:
    out: set[str] = set()
    for pattern in CONFIG_GLOBS:
        for conf in host.glob(pattern):
            text = host.read_text(conf) or ""
            for m in CERT_DIRECTIVE.finditer(text):
                p = m.group(1)
                if p.startswith("/"):
                    out.add(p)
    return out


def service_certs(host: Host) -> list[dict]:
    paths: set[str] = set(_referenced_paths(host))
    for pattern in SERVICE_GLOBS:
        paths.update(host.glob(pattern))
    found = []
    seen: set[str] = set()
    for p in sorted(paths):
        data = _read_bytes(host, p)
        if not data:
            continue
        certs = load_pems(data)
        # The leaf is the first certificate in a file (fullchain puts it first);
        # skip files that only hold CA certificates (bundles, intermediates).
        leaf = next((c for c in certs if not _is_ca(c)), None)
        if leaf is None:
            continue
        d = describe(leaf, p, "file")
        if d["fingerprint"] in seen:
            continue
        seen.add(d["fingerprint"])
        found.append(d)
    return found


def summarize(certs: list, source: str) -> dict:
    """Aggregate a trust store: counts by key algorithm/size, PQ-vulnerable share."""
    by_algo: dict[str, int] = {}
    after = 0
    from .. import facts

    cutoff = datetime.fromisoformat(facts.versions()["cert_vulnerable_after"]).replace(
        tzinfo=timezone.utc
    )
    vuln = 0
    for c in certs:
        algo, bits, curve = _key_info(c)
        label = f"{algo}-{curve or bits}" if (curve or bits) else algo
        by_algo[label] = by_algo.get(label, 0) + 1
        if algo in QUANTUM_VULNERABLE:
            vuln += 1
            if _not_after(c) > cutoff:
                after += 1
    return {
        "source": source,
        "count": len(certs),
        "by_key": dict(sorted(by_algo.items(), key=lambda kv: -kv[1])),
        "quantum_vulnerable": vuln,
        "valid_past_cutoff": after,
    }


def trust_store(host: Host) -> dict | None:
    for p in TRUST_BUNDLES:
        data = _read_bytes(host, p)
        if data:
            certs = load_pems(data)
            if certs:
                return summarize(certs, p)
    return None


# --- macOS keychains (live only) -----------------------------------------
SYSTEM_ROOTS = "/System/Library/Keychains/SystemRootCertificates.keychain"
SYSTEM_KEYCHAIN = "/Library/Keychains/System.keychain"


def _security_pems(host: Host, args: list[str]) -> list:
    res = host.run(["security", "find-certificate", "-a", "-p", *args])
    if not res or res.returncode != 0:
        return []
    return load_pems(res.stdout.encode())


def keychain(host: Host, platform: str) -> tuple[list[dict], dict | None]:
    if platform != "macos" or not host.live:
        return [], None
    roots = _security_pems(host, [SYSTEM_ROOTS])
    trust = summarize(roots, "keychain:SystemRootCertificates") if roots else None
    items: list[dict] = []
    seen: set[str] = set()
    for label, args in (("keychain:System", [SYSTEM_KEYCHAIN]), ("keychain:login", [])):
        for c in _security_pems(host, args):
            d = describe(c, label, label)
            if d["fingerprint"] in seen or d["is_ca"]:
                continue
            # macOS creates these self-signed identities itself (com.apple.systemdefault,
            # com.apple.kerberos.kdc); the user can't reissue them.
            d["os_managed"] = bool(re.search(r"CN=com\.apple\.", d["subject"]))
            seen.add(d["fingerprint"])
            items.append(d)
    return items, trust


def collect(host: Host, platform: str) -> dict:
    if not available():
        return {"available": False, "certificates": [], "trust_store": None}
    kc_items, kc_trust = keychain(host, platform)
    return {
        "available": True,
        "certificates": service_certs(host) + kc_items,
        "trust_store": kc_trust or trust_store(host),
    }
