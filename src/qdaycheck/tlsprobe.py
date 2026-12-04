"""Ask a TLS server which key exchange groups it accepts, without any crypto
library support for those groups on our side.

Probe 1 offers only post-quantum groups and sends no key share. A TLS 1.3
server that supports one of them must answer with a HelloRetryRequest naming
the group; one that doesn't answers with an alert. Probe 2 offers classical
groups with an X25519 share, to learn whether the port speaks TLS at all,
which version it picks, and which group it prefers.

No handshake is ever completed and nothing is sent after the ClientHello.
"""

from __future__ import annotations

import os
import socket
import struct
from dataclasses import asdict, dataclass

from . import facts

HRR_RANDOM = bytes.fromhex("CF21AD74E59A6111BE1D8C021E65B891C2A211167ABB8C5E079E09E2C8A8339C")
CLASSICAL_GROUPS = {"x25519": 0x001D, "secp256r1": 0x0017, "secp384r1": 0x0018}
GROUP_NAMES = {v: k for k, v in CLASSICAL_GROUPS.items()}
CIPHERS = [0x1301, 0x1302, 0x1303, 0xC02B, 0xC02F, 0xC02C, 0xC030, 0xCCA9, 0xCCA8]
SIG_ALGS = [0x0403, 0x0503, 0x0603, 0x0804, 0x0805, 0x0806, 0x0401, 0x0501, 0x0601, 0x0807]


def pq_group_codes() -> dict[str, int]:
    return {name: meta["code"] for name, meta in facts.pq_tls_groups().items()}


def group_name(code: int) -> str:
    for name, c in pq_group_codes().items():
        if c == code:
            return name
    return GROUP_NAMES.get(code, f"0x{code:04x}")


def _ext(ext_type: int, body: bytes) -> bytes:
    return struct.pack(">HH", ext_type, len(body)) + body


def client_hello(
    groups: list[int], key_shares: list[tuple[int, bytes]], server_name: str | None
) -> bytes:
    exts = b""
    if server_name:
        name = server_name.encode("idna")
        entry = b"\x00" + struct.pack(">H", len(name)) + name
        exts += _ext(0x0000, struct.pack(">H", len(entry)) + entry)
    g = b"".join(struct.pack(">H", x) for x in groups)
    exts += _ext(0x000A, struct.pack(">H", len(g)) + g)
    exts += _ext(0x000B, b"\x01\x00")  # ec_point_formats: uncompressed (TLS 1.2)
    s = b"".join(struct.pack(">H", x) for x in SIG_ALGS)
    exts += _ext(0x000D, struct.pack(">H", len(s)) + s)
    exts += _ext(0x002B, b"\x04\x03\x04\x03\x03")  # supported_versions: 1.3, 1.2
    exts += _ext(0x002D, b"\x01\x01")  # psk_key_exchange_modes: psk_dhe_ke
    ks = b"".join(struct.pack(">HH", grp, len(k)) + k for grp, k in key_shares)
    exts += _ext(0x0033, struct.pack(">H", len(ks)) + ks)
    c = b"".join(struct.pack(">H", x) for x in CIPHERS)
    body = (
        b"\x03\x03"
        + os.urandom(32)
        + b"\x20"
        + os.urandom(32)
        + struct.pack(">H", len(c))
        + c
        + b"\x01\x00"
        + struct.pack(">H", len(exts))
        + exts
    )
    hs = b"\x01" + len(body).to_bytes(3, "big") + body
    return b"\x16\x03\x01" + struct.pack(">H", len(hs)) + hs


@dataclass
class HelloResult:
    kind: str  # server_hello | hello_retry | alert | not_tls | no_response | error
    version: str | None = None  # "1.3" / "1.2"
    group: str | None = None
    alert: int | None = None
    detail: str | None = None


def _recv_exact(sock: socket.socket, n: int) -> bytes:
    buf = b""
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            break
        buf += chunk
    return buf


def _read_handshake(sock: socket.socket) -> tuple[str, bytes]:
    """Return ('handshake', first handshake message) or ('alert', bytes) or ('not_tls', b'')."""
    hs = b""
    for _ in range(8):
        header = _recv_exact(sock, 5)
        if len(header) < 5:
            return ("no_response" if not header else "not_tls"), header
        ctype, major = header[0], header[1]
        length = struct.unpack(">H", header[3:5])[0]
        if major != 3 or ctype not in (0x14, 0x15, 0x16) or length > 1 << 14:
            return "not_tls", header
        payload = _recv_exact(sock, length)
        if ctype == 0x15:
            return "alert", payload
        if ctype == 0x16:
            hs += payload
            if len(hs) >= 4:
                need = int.from_bytes(hs[1:4], "big") + 4
                if len(hs) >= need:
                    return "handshake", hs[:need]
    return "not_tls", hs


def parse_server_hello(msg: bytes) -> HelloResult:
    if not msg or msg[0] != 0x02:
        return HelloResult("error", detail=f"unexpected handshake type {msg[:1].hex()}")
    b = msg[4:]
    legacy = b[0:2]
    random = b[2:34]
    sid_len = b[34]
    off = 35 + sid_len + 3  # session id, cipher suite (2), compression (1)
    version = "1.2" if legacy == b"\x03\x03" else f"legacy {legacy.hex()}"
    group = None
    if off + 2 <= len(b):
        ext_len = struct.unpack(">H", b[off : off + 2])[0]
        exts = b[off + 2 : off + 2 + ext_len]
        i = 0
        while i + 4 <= len(exts):
            et, el = struct.unpack(">HH", exts[i : i + 4])
            ev = exts[i + 4 : i + 4 + el]
            if et == 0x002B and len(ev) >= 2 and ev[:2] == b"\x03\x04":
                version = "1.3"
            elif et == 0x0033 and len(ev) >= 2:
                group = group_name(struct.unpack(">H", ev[:2])[0])
            i += 4 + el
    kind = "hello_retry" if random == HRR_RANDOM else "server_hello"
    return HelloResult(kind, version=version, group=group)


def hello(
    host: str,
    port: int,
    groups: list[int],
    shares: list[tuple[int, bytes]],
    server_name: str | None = None,
    timeout: float = 3.0,
) -> HelloResult:
    try:
        with socket.create_connection((host, port), timeout=timeout) as sock:
            sock.settimeout(timeout)
            sock.sendall(client_hello(groups, shares, server_name))
            kind, data = _read_handshake(sock)
    except socket.timeout:
        return HelloResult("no_response", detail="timeout")
    except OSError as exc:
        return HelloResult("error", detail=str(exc))
    if kind == "alert":
        return HelloResult("alert", alert=data[1] if len(data) > 1 else None)
    if kind != "handshake":
        return HelloResult(kind)
    return parse_server_hello(data)


@dataclass
class ProbeResult:
    host: str
    port: int
    tls: bool
    version: str | None
    classical_group: str | None
    pq_supported: bool | None
    pq_group: str | None
    detail: str | None = None

    def to_dict(self) -> dict:
        return asdict(self)


def probe(
    host: str, port: int, server_name: str | None = None, timeout: float = 3.0
) -> ProbeResult:
    sni = server_name
    if sni is None:
        try:
            socket.inet_pton(socket.AF_INET6 if ":" in host else socket.AF_INET, host)
        except OSError:
            sni = host  # a name, not an address
    classical = hello(
        host,
        port,
        list(CLASSICAL_GROUPS.values()),
        [(CLASSICAL_GROUPS["x25519"], os.urandom(32))],
        sni,
        timeout,
    )
    if classical.kind not in ("server_hello", "hello_retry", "alert"):
        return ProbeResult(
            host, port, False, None, None, None, None, classical.detail or classical.kind
        )
    if classical.kind == "alert":
        # Speaks TLS but refused classical groups (or needs SNI). Still try PQ.
        version = None
    else:
        version = classical.version
    pq = hello(host, port, list(pq_group_codes().values()), [], sni, timeout)
    if pq.kind in ("hello_retry", "server_hello") and pq.group and facts.is_pq_tls_group(pq.group):
        return ProbeResult(host, port, True, version or pq.version, classical.group, True, pq.group)
    if version is None and pq.kind != "alert":
        return ProbeResult(host, port, False, None, None, None, None, pq.detail or pq.kind)
    return ProbeResult(
        host,
        port,
        True,
        version,
        classical.group,
        False if version == "1.3" or version is None else None,
        None,
        f"post-quantum offer answered with {pq.kind}"
        + (f" {pq.alert}" if pq.alert is not None else ""),
    )


# --- finding local listeners ---------------------------------------------
def _proc_listeners(text: str, v6: bool) -> set[tuple[str, int]]:
    out = set()
    for line in text.splitlines()[1:]:
        parts = line.split()
        if len(parts) < 4 or parts[3] != "0A":  # TCP_LISTEN
            continue
        addr, port_hex = parts[1].rsplit(":", 1)
        port = int(port_hex, 16)
        if v6:
            raw = bytes.fromhex(addr)
            # /proc stores each 32-bit word little-endian
            ip = socket.inet_ntop(
                socket.AF_INET6, b"".join(raw[i : i + 4][::-1] for i in range(0, 16, 4))
            )
        else:
            ip = socket.inet_ntoa(bytes.fromhex(addr)[::-1])
        out.add((ip, port))
    return out


def local_listeners(host_obj) -> list[tuple[str, int]]:
    found: set[tuple[str, int]] = set()
    for path, v6 in (("/proc/net/tcp", False), ("/proc/net/tcp6", True)):
        text = host_obj.read_text(path) if host_obj.live else None
        if text:
            found |= _proc_listeners(text, v6)
    if not found and host_obj.live:
        res = host_obj.run(["lsof", "-nP", "-iTCP", "-sTCP:LISTEN", "-Fn"])
        if res and res.returncode == 0:
            for line in res.stdout.splitlines():
                if line.startswith("n") and ":" in line:
                    ip, _, port = line[1:].rpartition(":")
                    if port.isdigit():
                        found.add((ip.strip("[]") or "*", int(port)))
    by_port: dict[int, str] = {}
    for ip, port in found:
        if ip in ("0.0.0.0", "*", "127.0.0.1", "localhost"):
            by_port[port] = "127.0.0.1"
        elif ip in ("::", "::1"):
            by_port.setdefault(port, "::1")
    return sorted(((ip, port) for port, ip in by_port.items()), key=lambda t: t[1])
