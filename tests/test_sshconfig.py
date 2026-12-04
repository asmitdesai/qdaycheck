from __future__ import annotations

from qdaycheck import sshconfig
from qdaycheck.host import FakeHost

DEFAULTS = ["mlkem768x25519-sha256", "sntrup761x25519-sha512", "curve25519-sha256"]


def test_list_modifiers():
    assert sshconfig.apply_list_modifier(None, DEFAULTS) == DEFAULTS
    assert sshconfig.apply_list_modifier("+foo", DEFAULTS) == DEFAULTS + ["foo"]
    assert sshconfig.apply_list_modifier("-mlkem*,sntrup*", DEFAULTS) == ["curve25519-sha256"]
    assert sshconfig.apply_list_modifier("^curve25519-sha256", DEFAULTS)[0] == "curve25519-sha256"
    assert sshconfig.apply_list_modifier("a,b", DEFAULTS) == ["a", "b"]


def test_include_first_value_wins_and_match_ignored():
    host = FakeHost(
        files={
            "/etc/ssh/sshd_config": "Include sshd_config.d/*.conf\nKexAlgorithms late\n"
            "Match User x\n  Ciphers nope\n",
            "/etc/ssh/sshd_config.d/a.conf": "kexalgorithms=early\n",
        }
    )
    vals, files = sshconfig.read_config(host, "/etc/ssh/sshd_config", "/etc/ssh")
    assert vals["kexalgorithms"] == "early"
    assert "ciphers" not in vals
    assert files == ["/etc/ssh/sshd_config", "/etc/ssh/sshd_config.d/a.conf"]


def test_client_only_honours_wildcard_host_blocks():
    host = FakeHost(
        files={
            "/etc/ssh/ssh_config": "Host github.com\n KexAlgorithms x\nHost *\n KexAlgorithms y\n",
        }
    )
    vals, _ = sshconfig.read_config(host, "/etc/ssh/ssh_config", "/etc/ssh", client=True)
    assert vals["kexalgorithms"] == "y"


def test_include_loop_is_bounded():
    host = FakeHost(files={"/etc/ssh/sshd_config": "Include /etc/ssh/sshd_config\n"})
    vals, files = sshconfig.read_config(host, "/etc/ssh/sshd_config", "/etc/ssh")
    assert len(files) <= sshconfig.MAX_INCLUDE_DEPTH + 2


def test_parse_dump_joins_repeats():
    d = sshconfig.parse_dump("hostkey /a\nhostkey /b\nkexalgorithms x,y\n")
    assert d["hostkey"] == "/a\n/b" and d["kexalgorithms"] == "x,y"
