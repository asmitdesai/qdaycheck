"""Record what TLS clients offer: a listener that reads one ClientHello per
connection, notes the key-exchange groups the client offers, and hangs up.

No handshake is completed and no certificate is needed. A client that lists a
post-quantum group in `supported_groups` will use it against a server that
prefers it (directly if it also sent a key share for it, otherwise after one
HelloRetryRequest), so the offered list is what decides whether the client's
traffic is protected against harvest-now-decrypt-later.

Clients are told apart by SNI: the harness points each client at
`<client>-<token>.qd.test`, so one listener serves every parallel job.

usage (standalone check):
  python measure/clienthello.py --port 4443   # then: curl -k https://x-y.qd.test:4443 --resolve ...
"""

from __future__ import annotations

import socket
import struct
import threading
import time

GROUPS = {
    0x0017: "secp256r1",
    0x0018: "secp384r1",
    0x0019: "secp521r1",
    0x001D: "x25519",
    0x001E: "x448",
    0x0100: "ffdhe2048",
    0x0101: "ffdhe3072",
    0x0102: "ffdhe4096",
    0x0103: "ffdhe6144",
    0x0104: "ffdhe8192",
    0x0200: "MLKEM512",
    0x0201: "MLKEM768",
    0x0202: "MLKEM1024",
    0x11EB: "SecP256r1MLKEM768",
    0x11EC: "X25519MLKEM768",
    0x11ED: "SecP384r1MLKEM1024",
    0x6399: "X25519Kyber768Draft00",
    0x639A: "SecP256r1Kyber768Draft00",
}
PQ = {0x0200, 0x0201, 0x0202, 0x11EB, 0x11EC, 0x11ED, 0x6399, 0x639A}


def _name(g: int) -> str:
    return GROUPS.get(g, f"0x{g:04x}")


def parse_client_hello(data: bytes) -> dict:
    """Parse a ClientHello from the concatenated payload of its TLS records."""
    if len(data) < 4 or data[0] != 1:
        raise ValueError("not a ClientHello")
    hlen = int.from_bytes(data[1:4], "big")
    b = data[4 : 4 + hlen]
    p = 2 + 32  # legacy_version, random
    p += 1 + b[p]  # session id
    cs_len = struct.unpack(">H", b[p : p + 2])[0]
    p += 2 + cs_len
    p += 1 + b[p]  # compression methods
    out: dict = {"sni": None, "groups": [], "key_shares": [], "versions": []}
    if p + 2 > len(b):
        return out
    end = p + 2 + struct.unpack(">H", b[p : p + 2])[0]
    p += 2
    while p + 4 <= end:
        et, el = struct.unpack(">HH", b[p : p + 4])
        ev = b[p + 4 : p + 4 + el]
        p += 4 + el
        if et == 0 and len(ev) > 5:  # server_name
            n = struct.unpack(">H", ev[3:5])[0]
            out["sni"] = ev[5 : 5 + n].decode("ascii", "replace")
        elif et == 10 and len(ev) >= 2:  # supported_groups
            n = struct.unpack(">H", ev[:2])[0]
            out["groups"] = [struct.unpack(">H", ev[2 + i : 4 + i])[0] for i in range(0, n, 2)]
        elif et == 51 and len(ev) >= 2:  # key_share
            q, stop = 2, 2 + struct.unpack(">H", ev[:2])[0]
            while q + 4 <= stop:
                g, kl = struct.unpack(">HH", ev[q : q + 4])
                out["key_shares"].append(g)
                q += 4 + kl
        elif et == 43 and ev:  # supported_versions
            out["versions"] = [
                f"0x{struct.unpack('>H', ev[1 + i : 3 + i])[0]:04x}" for i in range(0, ev[0], 2)
            ]
    return out


def summarize(ch: dict) -> dict:
    groups, shares = ch.get("groups") or [], ch.get("key_shares") or []
    return {
        "sni": ch.get("sni"),
        "groups": [_name(g) for g in groups],
        "key_shares": [_name(g) for g in shares],
        "tls13": "0x0304" in (ch.get("versions") or []),
        "pq_offered": any(g in PQ for g in groups),
        "pq_key_share": any(g in PQ for g in shares),
        "pq_first": bool(groups) and groups[0] in PQ,
    }


def _read_hello(conn: socket.socket, timeout: float = 5.0) -> bytes:
    conn.settimeout(timeout)
    buf, payload = b"", b""
    while True:
        while len(buf) < 5:
            chunk = conn.recv(65536)
            if not chunk:
                return payload
            buf += chunk
        ctype, _ver, rlen = buf[0], buf[1:3], struct.unpack(">H", buf[3:5])[0]
        if ctype != 22:
            return payload
        while len(buf) < 5 + rlen:
            chunk = conn.recv(65536)
            if not chunk:
                return payload
            buf += chunk
        payload += buf[5 : 5 + rlen]
        buf = buf[5 + rlen :]
        if len(payload) >= 4 and len(payload) >= 4 + int.from_bytes(payload[1:4], "big"):
            return payload


class Recorder:
    """Threaded listener; `take(token)` returns and forgets the hellos for one job."""

    def __init__(self, host: str = "0.0.0.0", port: int = 4443):
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sock.bind((host, port))
        self.sock.listen(128)
        self.port = self.sock.getsockname()[1]
        self.seen: dict[str, list[dict]] = {}
        self.lock = threading.Lock()
        threading.Thread(target=self._serve, daemon=True).start()

    def _serve(self) -> None:
        while True:
            try:
                conn, _ = self.sock.accept()
            except OSError:
                return
            threading.Thread(target=self._one, args=(conn,), daemon=True).start()

    def _one(self, conn: socket.socket) -> None:
        try:
            data = _read_hello(conn)
            if not data:
                return
            rec = summarize(parse_client_hello(data))
            rec["at"] = time.time()
        except Exception as ex:  # a malformed hello is recorded, not fatal
            rec = {"sni": None, "error": f"{type(ex).__name__}: {ex}", "at": time.time()}
        finally:
            try:
                # handshake_failure alert, so clients fail fast instead of retrying slowly
                conn.sendall(b"\x15\x03\x03\x00\x02\x02\x28")
                conn.close()
            except OSError:
                pass
        sni = rec.get("sni") or ""
        with self.lock:
            self.seen.setdefault(sni, []).append(rec)

    def take(self, token: str) -> dict[str, dict]:
        """First hello per client for SNI names `<client>-<token>.qd.test`."""
        out: dict[str, dict] = {}
        suffix = f"-{token}.qd.test"
        with self.lock:
            for sni in [s for s in self.seen if s.endswith(suffix)]:
                recs = self.seen.pop(sni)
                out[sni[: -len(suffix)]] = dict(recs[0], connections=len(recs))
        return out


if __name__ == "__main__":
    import argparse
    import json

    ap = argparse.ArgumentParser()
    ap.add_argument("--port", type=int, default=4443)
    a = ap.parse_args()
    r = Recorder(port=a.port)
    print(f"listening on {r.port}", flush=True)
    while True:
        time.sleep(5)
        with r.lock:
            if r.seen:
                print(json.dumps(r.seen, indent=1, default=str), flush=True)
                r.seen.clear()
