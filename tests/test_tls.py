from __future__ import annotations

import socket
import ssl
import subprocess
import sys
import threading
import time

import pytest

from qdaycheck import scanner, tlsprobe
from qdaycheck.collectors import openssl
from qdaycheck.host import Host
from qdaycheck.redact import redact


def test_normalize_groups_handles_35_syntax():
    g = openssl.normalize_groups("?*X25519MLKEM768 / ?*X25519:?secp256r1", "3.5.0")
    assert g == ["X25519MLKEM768", "X25519", "secp256r1"]
    assert openssl.normalize_groups("DEFAULT:-X25519MLKEM768", "3.5.0")[0] == "X25519"


def test_openssl_cnf_include_chain(fixture_root):
    host = Host(root=fixture_root("rhel-like-classical-first"), live=False)
    tls = openssl.collect(host)["tls"]
    assert tls["section"] == "crypto_policy"
    assert tls["groups"][0] == "X25519"
    assert "/etc/crypto-policies/back-ends/opensslcnf.config" in tls["files"]


def test_trust_store_and_leaf_selection(fixture_root):
    report = scanner.scan(Host(root=fixture_root("ubuntu2604-tls-certs"), live=False))
    certs = [i for i in report["inventory"] if i["kind"] == "certificate"]
    paths = sorted(c["path"] for c in certs)
    # fullchain and cert.pem hold the same leaf (deduplicated); intermediate.pem is CA-only
    assert len(certs) == 2 and "/etc/nginx/ssl/intermediate.pem" not in paths
    ts = next(i for i in report["inventory"] if i["kind"] == "trust_store")
    assert ts["count"] == 3 and ts["quantum_vulnerable"] == 3
    assert report["signature_exposure"] == 2


def test_redact_removes_identity(fixture_root):
    report = scanner.scan(
        Host(root=fixture_root("ubuntu2604-tls-certs"), live=False), name_hint="prod-db-7"
    )
    out = redact(report)
    text = str(out)
    assert "prod-db-7" not in text and "www.example.test" not in text
    assert out["host"]["hostname"].startswith("host-")
    assert out["score"] == report["score"]
    keys = redact(scanner.scan(Host(root=fixture_root("debian11-old-openssh"), live=False)))
    assert "/home/alice" not in str(keys) and "rsa2048" not in str(keys)


def test_proc_net_parsing():
    tcp = (
        "  sl  local_address rem_address   st\n"
        "   0: 0100007F:1F90 00000000:0000 0A\n"  # 127.0.0.1:8080 LISTEN
        "   1: 00000000:0016 00000000:0000 0A\n"  # 0.0.0.0:22 LISTEN
        "   2: 0100007F:9C40 0100007F:1F90 01\n"  # established, ignored
    )
    assert tlsprobe._proc_listeners(tcp, False) == {("127.0.0.1", 8080), ("0.0.0.0", 22)}
    tcp6 = (
        "x\n   0: 00000000000000000000000001000000:01BB 00000000000000000000000000000000:0000 0A\n"
    )
    assert tlsprobe._proc_listeners(tcp6, True) == {("::1", 443)}


def test_parse_hello_retry_request():
    exts = bytes.fromhex("002b00020304" + "00330002" + "11ec")
    body = (
        b"\x03\x03"
        + tlsprobe.HRR_RANDOM
        + b"\x00"
        + b"\x13\x01"
        + b"\x00"
        + len(exts).to_bytes(2, "big")
        + exts
    )
    msg = b"\x02" + len(body).to_bytes(3, "big") + body
    r = tlsprobe.parse_server_hello(msg)
    assert r.kind == "hello_retry" and r.version == "1.3" and r.group == "X25519MLKEM768"


@pytest.fixture
def tls_server(tmp_path):
    """A local TLS server using this Python's OpenSSL."""
    crypto = pytest.importorskip("cryptography")
    del crypto
    import datetime as dt

    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import NameOID

    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "localhost")])
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(1)
        .not_valid_before(dt.datetime(2020, 1, 1))
        .not_valid_after(dt.datetime(2040, 1, 1))
        .sign(key, hashes.SHA256())
    )
    (tmp_path / "c.pem").write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    (tmp_path / "k.pem").write_bytes(
        key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
    )
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(tmp_path / "c.pem", tmp_path / "k.pem")
    sock = socket.socket()
    sock.bind(("127.0.0.1", 0))
    sock.listen(8)
    sock.settimeout(0.2)
    stop = threading.Event()

    def serve():
        while not stop.is_set():
            try:
                conn, _ = sock.accept()
            except OSError:
                continue
            try:
                conn.settimeout(2)
                ctx.wrap_socket(conn, server_side=True).close()
            except (OSError, ssl.SSLError):
                conn.close()

    t = threading.Thread(target=serve, daemon=True)
    t.start()
    yield sock.getsockname()[1]
    stop.set()
    t.join(1)
    sock.close()


def test_probe_against_local_server(tls_server):
    r = tlsprobe.probe("127.0.0.1", tls_server)
    assert r.tls
    # The server is this Python's own ssl module, so what it accepts depends on
    # the library it links (macOS system Python uses LibreSSL without TLS 1.3).
    if r.version == "1.2":
        assert r.pq_supported is None
        return
    assert r.version == "1.3"
    expect_pq = ssl.OPENSSL_VERSION_INFO >= (3, 5) and ssl.OPENSSL_VERSION.startswith("OpenSSL")
    assert r.pq_supported is expect_pq


def test_probe_non_tls_port():
    srv = socket.socket()
    srv.bind(("127.0.0.1", 0))
    srv.listen(1)
    port = srv.getsockname()[1]

    def answer():
        c, _ = srv.accept()
        c.recv(4096)
        c.sendall(b"HTTP/1.0 400 Bad Request\r\n\r\n")
        c.close()

    threading.Thread(target=answer, daemon=True).start()
    r = tlsprobe.probe("127.0.0.1", port, timeout=2)
    srv.close()
    assert not r.tls


def test_probe_cli_runs(tls_server):
    out = subprocess.run(
        [sys.executable, "-m", "qdaycheck.cli", "probe", f"127.0.0.1:{tls_server}"],
        capture_output=True,
        text=True,
        timeout=30,
    )
    assert out.returncode == 0 and "TLS 1." in out.stdout
    time.sleep(0)


def _fake_ssh_server(kex: str):
    import struct as _s

    srv = socket.socket()
    srv.bind(("127.0.0.1", 0))
    srv.listen(1)

    def serve():
        conn, _ = srv.accept()
        with conn:
            conn.sendall(b"hello, not the banner yet\r\nSSH-2.0-OpenSSH_9.6\r\n")
            lists = [
                kex,
                "ssh-ed25519",
                "aes128-ctr",
                "aes128-ctr",
                "hmac-sha2-256",
                "hmac-sha2-256",
                "none",
                "none",
                "",
                "",
            ]
            payload = bytes([20]) + b"\0" * 16
            for item in lists:
                payload += _s.pack(">I", len(item)) + item.encode()
            payload += b"\0" + b"\0\0\0\0"
            pad = 8 - (len(payload) + 5) % 8 + 8
            conn.sendall(_s.pack(">IB", len(payload) + pad + 1, pad) + payload + b"\0" * pad)
            conn.recv(100)
        srv.close()

    threading.Thread(target=serve, daemon=True).start()
    return srv.getsockname()[1]


def test_ssh_kexinit_probe():
    from qdaycheck import sshprobe

    port = _fake_ssh_server("curve25519-sha256,sntrup761x25519-sha512@openssh.com,ext-info-s")
    r = sshprobe.probe("127.0.0.1", port, timeout=3)
    assert r.ssh and r.banner == "SSH-2.0-OpenSSH_9.6"
    assert r.pq_offered == ["sntrup761x25519-sha512@openssh.com"]
    assert r.pq_first is False
    assert (
        sshprobe.negotiate(["mlkem768x25519-sha256", "curve25519-sha256"], r.kex)
        == "curve25519-sha256"
    )


def test_openssl_cnf_line_continuation(tmp_path):
    from qdaycheck.collectors.openssl import parse_cnf
    from qdaycheck.host import Host

    etc = tmp_path / "etc" / "ssl"
    etc.mkdir(parents=True)
    (etc / "openssl.cnf").write_text("[tls]\nGroups = X25519MLKEM768:\\\n    X25519\n")
    sections, _ = parse_cnf(Host(root=str(tmp_path)), "/etc/ssl/openssl.cnf")
    assert sections["tls"]["Groups"] == "X25519MLKEM768:X25519"


def test_openssh_89_offers_sntrup_but_not_first():
    from qdaycheck import facts

    kex = facts.default_kex("8.9p1")
    assert "sntrup761x25519-sha512@openssh.com" in kex
    assert not facts.is_pq_kex(kex[0])
    assert not any(facts.is_pq_kex(k) for k in facts.default_kex("8.8p1"))


def test_macos_reports_apple_libressl_separately():
    from qdaycheck.collectors import openssl as ossl
    from qdaycheck.host import CommandResult, FakeHost

    host = FakeHost(
        files={"/System/Library/CoreServices/SystemVersion.plist": "<plist/>"},
        commands={
            "openssl version -a": CommandResult(0, "OpenSSL 3.6.0 1 Oct 2025\nOPENSSLDIR: \"/opt/homebrew/etc/openssl@3\"\n", ""),
            "/usr/bin/openssl version": CommandResult(0, "LibreSSL 3.3.6\n", ""),
        },
    )
    out = ossl.collect(host)
    assert out["flavor"] == "openssl" and out["version"].startswith("3.6")
    assert out["system"]["flavor"] == "libressl"
    assert out["system"]["version"] == "3.3.6"


def test_library_version_strings_from_vendor_builds():
    from qdaycheck.collectors.packages import _OPENSSH_RE, _OPENSSL_RE

    cases = {
        b"\0OpenSSL 1.1.1k  FIPS 25 Mar 2021\0": "1.1.1k",  # RHEL 8 family
        b"\0OpenSSL 1.1.1d FIPS  10 Sep 2019\0": "1.1.1d",  # Fedora
        b"\0OpenSSL 1.0.2zl  3 Jan 2025\0": "1.0.2zl",  # Photon 3
        b"\0OpenSSL 3.0.13 30 Jan 2024\0": "3.0.13",
        b"\0OpenSSL 1.1.1l-fips  24 Aug 2021 SUSE release 150400.7.60.2\0": "1.1.1l",  # SUSE
    }
    for blob, want in cases.items():
        m = _OPENSSL_RE.search(blob)
        assert m and m.group(2).decode() == want, blob
    assert _OPENSSH_RE.search(b"OpenSSH_6.6.1p1 ").group(1) == b"6.6.1p1"
    assert _OPENSSH_RE.search(b"OpenSSH_9.6p1, ").group(1) == b"9.6p1"
