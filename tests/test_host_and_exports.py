from __future__ import annotations

import json
import os

import pytest

from qdaycheck import scanner
from qdaycheck.cli import main
from qdaycheck.export.cbom import to_cbom
from qdaycheck.host import Host


def test_absolute_symlink_stays_inside_root(tmp_path):
    root = tmp_path / "root"
    (root / "etc" / "ssh").mkdir(parents=True)
    (root / "secret").write_text("inside")
    os.symlink("/secret", root / "etc" / "ssh" / "link")
    os.symlink("../../../../../../etc/passwd", root / "etc" / "ssh" / "dotdot")
    host = Host(root=str(root), live=False)
    assert host.read_text("/etc/ssh/link") == "inside"
    # ".." can't climb above root, so this resolves to <root>/etc/passwd, which doesn't exist
    assert host.read_text("/etc/ssh/dotdot") is None


def test_filesystem_mode_never_runs_commands(tmp_path):
    host = Host(root=str(tmp_path), live=True)
    assert host.live is False and host.run(["ssh", "-V"]) is None


def test_cbom_shape(fixture_root):
    report = scanner.scan(Host(root=fixture_root("ubuntu2404-hardened-classical"), live=False))
    bom = to_cbom(report)
    assert bom["bomFormat"] == "CycloneDX" and bom["specVersion"] == "1.6"
    types = {
        c["cryptoProperties"]["assetType"]
        for c in bom["components"]
        if c["type"] == "cryptographic-asset"
    }
    assert types == {"algorithm", "protocol", "related-crypto-material"}
    refs = {c["bom-ref"] for c in bom["components"]}
    for c in bom["components"]:
        cp = c.get("cryptoProperties", {})
        for r in cp.get("protocolProperties", {}).get("cryptoRefArray", []):
            assert r in refs
        rcm = cp.get("relatedCryptoMaterialProperties")
        if rcm:
            assert rcm["algorithmRef"] in refs
    assert len(refs) == len(bom["components"])


def test_cli_scan_json_and_cbom(fixture_root, tmp_path, capsys):
    out = tmp_path / "scan.json"
    rc = main(
        [
            "scan",
            "--root",
            fixture_root("debian11-old-openssh"),
            "-o",
            str(out),
            "--no-color",
            "--fail-under",
            "60",
        ]
    )
    assert rc == 1  # score 57 is under 60
    report = json.loads(out.read_text())
    assert report["schema"] == "1" and report["host"]["os_id"] == "debian"
    assert "Score 47/100 Exposed" in capsys.readouterr().out
    cbom_path = tmp_path / "scan.cbom.json"
    assert main(["cbom", str(out), "-o", str(cbom_path)]) == 0
    assert json.loads(cbom_path.read_text())["metadata"]["properties"][0]["value"] == "47"


def test_cbom_validates_against_cyclonedx_1_6(fixture_root):
    validation = pytest.importorskip("cyclonedx.validation.json")
    from cyclonedx.schema import SchemaVersion

    for name in ("debian11-old-openssh", "macos15-default", "rhel-like-classical-first"):
        report = scanner.scan(Host(root=fixture_root(name), live=False))
        errors = validation.JsonStrictValidator(SchemaVersion.V1_6).validate_str(
            json.dumps(to_cbom(report))
        )
        assert errors is None, f"{name}: {errors}"
