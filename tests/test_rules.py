from __future__ import annotations

import pytest

from qdaycheck import engine, scanner
from qdaycheck.host import CommandResult, FakeHost, Host


def ids(report):
    return sorted(f["id"] for f in report["findings"] if f["severity"] != "info")


@pytest.mark.parametrize(
    "name, expected, score",
    [
        ("debian11-old-openssh", ["SSH-SIG-001", "SSH-SIG-002", "SSH-VER-001", "TLS-LIB-001"], 47),
        (
            "ubuntu2404-hardened-classical",
            ["SSH-KEX-001", "SSH-SIG-001", "SSH-VER-002", "TLS-LIB-001"],
            47,
        ),
        ("macos15-default", ["SSH-SIG-001", "TLS-OS-001"], 87),
        ("rhel-like-classical-first", ["SSH-KEX-002", "SSH-SIG-001", "TLS-CONF-001"], 57),
        (
            "ubuntu2604-tls-certs",
            ["CERT-EXP-001", "CERT-SIG-001", "CERT-WEAK-001", "TLS-CONF-002"],
            67,
        ),
    ],
)
def test_fixture_findings(fixture_root, name, expected, score):
    report = scanner.scan(Host(root=fixture_root(name), live=False))
    assert ids(report) == expected
    assert report["score"]["value"] == score
    assert report["host"]["mode"] == "filesystem"


def test_config_derived_confidence(fixture_root):
    report = scanner.scan(Host(root=fixture_root("ubuntu2404-hardened-classical"), live=False))
    kex = next(f for f in report["findings"] if f["id"] == "SSH-KEX-001")
    assert kex["confidence"] == "config-derived"
    assert "10-hardening.conf" in kex["evidence"]["source"]


def test_macos_versions_from_binary_strings(fixture_root):
    report = scanner.scan(Host(root=fixture_root("macos15-default"), live=False))
    v = report["host"]["versions"]
    assert v["openssh"] == "9.9p2" and v["openssl_flavor"] == "libressl"
    assert report["host"]["platform"] == "macos"


def _live(ssh_v: str, sshd_t: str | None, ssh_g: str, root: bool = True) -> FakeHost:
    cmds = {
        "ssh -V": CommandResult(0, "", ssh_v),
        "sshd -V": CommandResult(1, "", ssh_v),
        "ssh -G qdaycheck.invalid": CommandResult(0, ssh_g, ""),
    }
    if sshd_t is not None:
        cmds["sshd -T"] = CommandResult(0, sshd_t, "")
    return FakeHost(commands=cmds, root_user=root)


def test_live_openssh_10_2_clean_but_warning_silenced():
    host = _live(
        "OpenSSH_10.2p1, OpenSSL 3.5.4 30 Sep 2025",
        "port 22\nkexalgorithms mlkem768x25519-sha256,curve25519-sha256\n",
        "kexalgorithms mlkem768x25519-sha256,curve25519-sha256\nwarnweakcrypto no-pq-kex\n",
    )
    report = scanner.scan(host)
    assert ids(report) == ["SSH-KEX-004"]
    assert report["score"]["value"] == 97
    assert report["findings"][0]["confidence"] == "exact"


def test_live_client_config_strips_pq():
    host = _live(
        "OpenSSH_9.9p1",
        "kexalgorithms sntrup761x25519-sha512,curve25519-sha256\n",
        "kexalgorithms curve25519-sha256,ecdh-sha2-nistp256\n",
    )
    assert ids(scanner.scan(host)) == ["SSH-KEX-003"]


def test_old_server_reports_version_not_kex():
    host = _live(
        "OpenSSH_8.9p1 Ubuntu-3ubuntu0.10",
        "kexalgorithms curve25519-sha256\n",
        "kexalgorithms curve25519-sha256\n",
    )
    assert ids(scanner.scan(host)) == ["SSH-VER-001"]


def test_score_floor_and_bands():
    f = [{"id": f"X{i}", "severity": "high"} for i in range(5)]
    assert engine.score(f) == {
        "value": 0,
        "band": "Exposed",
        "counts": {"high": 5, "medium": 0, "low": 0, "info": 0},
    }
    assert engine.score([{"id": "A", "severity": "low"}])["band"] == "Ready"
    assert engine.score([{"id": "A", "severity": "medium"}] * 3)["value"] == 90


def test_every_rule_has_a_check_and_text():
    rules = engine.load_rules()
    assert len(rules) == 19
    for rid, rule in rules.items():
        assert rid in engine.CHECKS
        assert rule["severity"] in engine.SEVERITY_ORDER
        assert rule["why"] and rule["fix"] and rule["title"]


def test_mixed_case_sshd_dump_is_read_live():
    # macOS 26's sshd -T prints keywords in mixed case ("Port 22").
    host = _live(
        "OpenSSH_10.5p1, LibreSSL 3.3.6",
        "Port 22\nKexAlgorithms ecdh-sha2-nistp256,mlkem768x25519-sha256\n",
        "kexalgorithms mlkem768x25519-sha256\n",
    )
    report = scanner.scan(host)
    cfg = report["facts"]["ssh"]["server_config"]
    assert cfg["source"] == "sshd -T" and cfg["kex"][0] == "ecdh-sha2-nistp256"
    assert "SSH-KEX-002" in ids(report)


def test_apple_managed_keychain_certs_do_not_cost_points():
    f = {
        "certs": {
            "certificates": [
                {
                    "path": "keychain:System",
                    "subject": "CN=com.apple.systemdefault",
                    "key_algorithm": "rsa",
                    "key_bits": 2048,
                    "signature_hash": "sha256",
                    "not_after": "2046-11-04T00:00:00Z",
                    "quantum_vulnerable": True,
                    "os_managed": True,
                    "fingerprint": "SHA256:aa",
                }
            ]
        }
    }
    assert engine.CHECKS["CERT-EXP-001"](f) == []
    assert engine.CHECKS["CERT-SIG-001"](f)  # still counted as a signature to rotate later
