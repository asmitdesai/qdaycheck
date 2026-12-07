"""Read an SSH server's key exchange offer from the wire.

The server's KEXINIT packet is sent in the clear before any key exchange, so
reading it needs no crypto: connect, swap version banners, read one packet.
Nothing is authenticated and the connection is closed right after.
"""

from __future__ import annotations

import socket
import struct
from dataclasses import asdict, dataclass, field

from . import facts

BANNER = b"SSH-2.0-qdaycheck_probe\r\n"
SSH_MSG_KEXINIT = 20
NAME_LISTS = (
    "kex",
    "host_key",
    "enc_c2s",
    "enc_s2c",
    "mac_c2s",
    "mac_s2c",
    "comp_c2s",
    "comp_s2c",
)


@dataclass
class SSHProbeResult:
    host: str
    port: int
    ssh: bool
    banner: str | None = None
    kex: list[str] = field(default_factory=list)
    host_key: list[str] = field(default_factory=list)
    pq_offered: list[str] = field(default_factory=list)
    pq_first: bool | None = None
    detail: str | None = None

    def to_dict(self) -> dict:
        return asdict(self)


def _recv_exact(sock: socket.socket, n: int) -> bytes:
    buf = b""
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise ConnectionError("connection closed")
        buf += chunk
    return buf


def _read_banner(sock: socket.socket) -> str:
    # RFC 4253 4.2: the server may send other lines before the version line.
    data = b""
    for _ in range(64):
        line = b""
        while not line.endswith(b"\n"):
            c = sock.recv(1)
            if not c:
                raise ConnectionError("closed before banner")
            line += c
            if len(line) > 1024:
                raise ValueError("banner line too long")
        data = line
        if line.startswith(b"SSH-"):
            return line.decode("ascii", "replace").strip()
    raise ValueError(f"no SSH banner (last line {data[:40]!r})")


def parse_kexinit(payload: bytes) -> dict[str, list[str]]:
    if not payload or payload[0] != SSH_MSG_KEXINIT:
        raise ValueError("not a KEXINIT packet")
    off = 17  # message type + 16-byte cookie
    out: dict[str, list[str]] = {}
    for name in NAME_LISTS:
        (n,) = struct.unpack(">I", payload[off : off + 4])
        off += 4
        raw = payload[off : off + n].decode("ascii", "replace")
        off += n
        out[name] = [a for a in raw.split(",") if a]
    return out


def read_kexinit(sock: socket.socket) -> bytes:
    head = _recv_exact(sock, 5)
    length, pad = struct.unpack(">IB", head)
    if length > 256 * 1024 or pad >= length:
        raise ValueError("implausible packet length")
    body = _recv_exact(sock, length - 1)
    return body[: length - 1 - pad]


def probe(host: str, port: int = 22, timeout: float = 5.0) -> SSHProbeResult:
    try:
        with socket.create_connection((host, port), timeout=timeout) as sock:
            sock.settimeout(timeout)
            banner = _read_banner(sock)
            sock.sendall(BANNER)
            lists = parse_kexinit(read_kexinit(sock))
    except (OSError, ValueError, ConnectionError, struct.error) as e:
        return SSHProbeResult(host, port, False, detail=f"{type(e).__name__}: {e}")
    kex = lists["kex"]
    pq = [k for k in kex if facts.is_pq_kex(k)]
    real = [k for k in kex if not k.startswith(("ext-info-", "kex-strict-"))]
    return SSHProbeResult(
        host,
        port,
        True,
        banner=banner,
        kex=kex,
        host_key=lists["host_key"],
        pq_offered=pq,
        pq_first=bool(real) and facts.is_pq_kex(real[0]),
    )


def negotiate(client: list[str], server: list[str]) -> str | None:
    """RFC 4253 7.1: the first client algorithm the server also supports."""
    s = set(server)
    for alg in client:
        if alg in s and not alg.startswith(("ext-info-", "kex-strict-")):
            return alg
    return None
