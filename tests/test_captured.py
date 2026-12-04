"""Replay real command output captured on real hosts."""

from __future__ import annotations

from pathlib import Path

from qdaycheck import facts, scanner
from qdaycheck.host import CommandResult, FakeHost, Host

CAPTURED = Path(__file__).parent / "fixtures" / "captured"


def test_ubuntu_2404_stock_client_matches_built_in_defaults():
    d = CAPTURED / "ubuntu-24.04.3"
    ssh_v = (d / "ssh-V.txt").read_text()
    ssh_g = (d / "ssh-G.txt").read_text()
    host = FakeHost(
        commands={
            "ssh -V": CommandResult(0, "", ssh_v),
            "ssh -G qdaycheck.invalid": CommandResult(0, ssh_g, ""),
        }
    )
    report = scanner.scan(host)
    assert sorted(f["id"] for f in report["findings"] if f["severity"] != "info") == ["SSH-VER-002"]
    live_kex = ssh_g.split()[1].split(",")
    # The config-only fallback must predict exactly what the real client reports.
    assert facts.default_kex("9.6p1") == live_kex


def test_ubuntu_2404_official_cloud_image():
    root = CAPTURED / "ubuntu-24.04.5-cloudimg" / "root"
    report = scanner.scan(Host(root=str(root), live=False))
    assert sorted(f["id"] for f in report["findings"] if f["severity"] != "info") == [
        "SSH-VER-002",
        "TLS-LIB-001",
    ]
    assert report["score"]["value"] == 80
    s = report["facts"]["ssh"]
    assert (
        s["server"]["version"] == "9.6p1" and s["server"]["version_source"] == "dpkg:openssh-server"
    )
    assert s["server_config"]["kex"][0] == "sntrup761x25519-sha512@openssh.com"
    assert report["host"]["versions"]["openssl"] == "3.0.13"
