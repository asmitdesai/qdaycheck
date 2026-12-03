"""Parse OpenSSH public keys (``*.pub`` and ``authorized_keys`` lines) with
the standard library only."""

from __future__ import annotations

import base64
import binascii
import hashlib
import struct
from dataclasses import asdict, dataclass

# key type -> (algorithm family, fixed bit size or None if read from blob)
KEY_TYPES: dict[str, tuple[str, int | None]] = {
    "ssh-rsa": ("rsa", None),
    "ssh-dss": ("dsa", None),
    "ssh-ed25519": ("ed25519", 256),
    "ssh-ed448": ("ed448", 456),
    "ecdsa-sha2-nistp256": ("ecdsa", 256),
    "ecdsa-sha2-nistp384": ("ecdsa", 384),
    "ecdsa-sha2-nistp521": ("ecdsa", 521),
    "sk-ssh-ed25519@openssh.com": ("ed25519-sk", 256),
    "sk-ecdsa-sha2-nistp256@openssh.com": ("ecdsa-sk", 256),
}
for _base in list(KEY_TYPES):
    _name = _base.replace("@openssh.com", "")
    KEY_TYPES[f"{_name}-cert-v01@openssh.com"] = KEY_TYPES[_base]

# Algorithms a large quantum computer can forge (Shor). Today that is every
# signature algorithm OpenSSH supports.
QUANTUM_VULNERABLE = {"rsa", "dsa", "ecdsa", "ed25519", "ed448", "ecdsa-sk", "ed25519-sk"}


@dataclass
class SSHKey:
    path: str
    line: int
    key_type: str
    algorithm: str
    bits: int | None
    fingerprint: str
    comment: str
    is_cert: bool

    @property
    def quantum_vulnerable(self) -> bool:
        return self.algorithm in QUANTUM_VULNERABLE

    @property
    def classically_weak(self) -> bool:
        """DSA, or RSA under 3072 bits (NIST SP 800-57 112-bit floor)."""
        if self.algorithm == "dsa":
            return True
        return self.algorithm == "rsa" and (self.bits or 0) < 3072

    def to_dict(self) -> dict:
        d = asdict(self)
        d["quantum_vulnerable"] = self.quantum_vulnerable
        return d


def _read_string(buf: bytes, off: int) -> tuple[bytes, int]:
    (n,) = struct.unpack(">I", buf[off : off + 4])
    off += 4
    return buf[off : off + n], off + n


def _mpint_bits(raw: bytes) -> int:
    return int.from_bytes(raw, "big").bit_length()


def _bits_from_blob(key_type: str, blob: bytes) -> int | None:
    try:
        _, off = _read_string(blob, 0)
        if key_type.endswith("-cert-v01@openssh.com"):
            _, off = _read_string(blob, off)  # nonce
        if key_type.startswith("ssh-rsa"):
            _, off = _read_string(blob, off)  # e
            n, _ = _read_string(blob, off)
            return _mpint_bits(n)
        if key_type.startswith("ssh-dss"):
            p, _ = _read_string(blob, off)
            return _mpint_bits(p)
    except (struct.error, IndexError):
        return None
    return None


def fingerprint(blob: bytes) -> str:
    digest = hashlib.sha256(blob).digest()
    return "SHA256:" + base64.b64encode(digest).decode().rstrip("=")


def parse_line(text: str, path: str = "", lineno: int = 0) -> SSHKey | None:
    """Parse one public key line, tolerating authorized_keys options."""
    text = text.strip()
    if not text or text.startswith("#"):
        return None
    tokens = _split_options_aware(text)
    for i, tok in enumerate(tokens):
        if tok in KEY_TYPES and i + 1 < len(tokens):
            try:
                blob = base64.b64decode(tokens[i + 1], validate=True)
            except (binascii.Error, ValueError):
                return None
            algorithm, fixed_bits = KEY_TYPES[tok]
            bits = fixed_bits if fixed_bits is not None else _bits_from_blob(tok, blob)
            return SSHKey(
                path=path,
                line=lineno,
                key_type=tok,
                algorithm=algorithm,
                bits=bits,
                fingerprint=fingerprint(blob),
                comment=" ".join(tokens[i + 2 :]),
                is_cert="-cert-v01@" in tok,
            )
    return None


def parse_file(content: str, path: str) -> list[SSHKey]:
    keys = []
    for n, line in enumerate(content.splitlines(), start=1):
        k = parse_line(line, path, n)
        if k:
            keys.append(k)
    return keys


def _split_options_aware(text: str) -> list[str]:
    """Split on whitespace, but keep quoted option values together."""
    out, cur, quoted = [], [], False
    for ch in text:
        if ch == '"':
            quoted = not quoted
            cur.append(ch)
        elif ch.isspace() and not quoted:
            if cur:
                out.append("".join(cur))
                cur = []
        else:
            cur.append(ch)
    if cur:
        out.append("".join(cur))
    # authorized_keys options come as one comma-joined token before the type
    return out
