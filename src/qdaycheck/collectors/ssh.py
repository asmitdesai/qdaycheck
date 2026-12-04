"""OpenSSH facts: versions, effective key exchange (server and client), and
public keys (host keys, user identities, authorized_keys)."""

from __future__ import annotations

from .. import facts, sshconfig, sshkeys
from ..host import Host
from . import packages

CLIENT_BINS = ["/usr/bin/ssh", "/usr/local/bin/ssh", "/opt/homebrew/bin/ssh"]
SERVER_BINS = ["/usr/sbin/sshd", "/usr/local/sbin/sshd", "/opt/homebrew/sbin/sshd"]
# A host name that matches no specific "Host" block, so ssh -G shows defaults.
PROBE_HOST = "qdaycheck.invalid"


def _version(host: Host, role: str) -> tuple[bool, str | None, str | None]:
    """Return (present, version, source) for 'client' or 'server'."""
    cmd = "ssh" if role == "client" else "sshd"
    if host.live and host.which(cmd):
        res = host.run([cmd, "-V"])
        ver = facts.parse_openssh_version(res.output if res else None)
        if ver:
            return True, ver, f"{cmd} -V"
        present = True
    else:
        bins = CLIENT_BINS if role == "client" else SERVER_BINS
        present = any(host.exists(b) for b in bins)

    pkgs, db = packages.package_versions(host)
    names = ["openssh-client", "openssh-clients"] if role == "client" else ["openssh-server"]
    names.append("openssh")
    for n in names:
        if n in pkgs:
            return True, pkgs[n], f"{db}:{n}"

    for b in CLIENT_BINS if role == "client" else SERVER_BINS:
        if host.exists(b):
            ver = packages.openssh_from_binary(host, b)
            if ver:
                return True, ver, f"binary:{b}"
    return present, None, None


def _server_config(host: Host, version: str | None) -> dict:
    res = host.run(["sshd", "-T"]) if host.live else None
    if res and res.returncode == 0 and "kexalgorithms" in res.stdout.lower():
        dump = sshconfig.parse_dump(res.stdout)
        return {
            "source": "sshd -T",
            "confidence": "exact",
            "kex": dump.get("kexalgorithms", "").split(","),
            "hostkeys": dump.get("hostkey", "").split("\n") if dump.get("hostkey") else [],
            "files": [],
            "kex_set_in_config": None,
        }
    values, files = sshconfig.read_config(host, "/etc/ssh/sshd_config", "/etc/ssh")
    kex = sshconfig.apply_list_modifier(values.get("kexalgorithms"), facts.default_kex(version))
    hostkeys = values.get("hostkey", "")
    live_error = None
    if res is not None and (res.returncode != 0 or "kexalgorithms" not in res.stdout):
        live_error = (res.stderr or res.stdout).strip()[:300] or f"exit {res.returncode}"
    return {
        "live_error": live_error,
        "source": "sshd_config",
        "confidence": "config-derived",
        "kex": kex,
        "hostkeys": [hostkeys] if hostkeys else [],
        "files": files,
        "kex_set_in_config": values.get("kexalgorithms"),
    }


def _client_config(host: Host, version: str | None) -> dict:
    res = host.run(["ssh", "-G", PROBE_HOST]) if host.live else None
    if res and res.returncode == 0 and "kexalgorithms" in res.stdout.lower():
        dump = sshconfig.parse_dump(res.stdout)
        return {
            "source": f"ssh -G {PROBE_HOST}",
            "confidence": "exact",
            "kex": dump.get("kexalgorithms", "").split(","),
            "warnweakcrypto": dump.get("warnweakcrypto"),
            "files": [],
            "kex_set_in_config": None,
        }
    merged: dict[str, str] = {}
    files: list[str] = []
    # User configs are read before the system one; first value wins.
    paths = [h + "/.ssh/config" for h in host.home_dirs()] + ["/etc/ssh/ssh_config"]
    for p in paths:
        vals, fs = sshconfig.read_config(host, p, "/etc/ssh", client=True)
        files += fs
        for k, v in vals.items():
            merged.setdefault(k, v)
    kex = sshconfig.apply_list_modifier(merged.get("kexalgorithms"), facts.default_kex(version))
    return {
        "source": "ssh_config",
        "confidence": "config-derived",
        "kex": kex,
        "warnweakcrypto": merged.get("warnweakcrypto"),
        "files": files,
        "kex_set_in_config": merged.get("kexalgorithms"),
    }


def _keys(host: Host, hostkey_paths: list[str]) -> list[dict]:
    keys: list[dict] = []
    seen: set[tuple[str, str]] = set()

    def add(path: str, role: str) -> None:
        text = host.read_text(path)
        if text is None:
            return
        for k in sshkeys.parse_file(text, path):
            if (k.fingerprint, path) in seen:
                continue
            seen.add((k.fingerprint, path))
            d = k.to_dict()
            d["role"] = role
            keys.append(d)

    pub_paths = {p if p.endswith(".pub") else p + ".pub" for p in hostkey_paths if p}
    pub_paths.update(host.glob("/etc/ssh/ssh_host_*_key.pub"))
    for p in sorted(pub_paths):
        add(p, "host_key")
    for home in host.home_dirs():
        for p in host.glob(home + "/.ssh/*.pub"):
            add(p, "user_key")
        for name in ("authorized_keys", "authorized_keys2"):
            add(f"{home}/.ssh/{name}", "authorized_key")
    return keys


def collect(host: Host) -> dict:
    c_present, c_ver, c_src = _version(host, "client")
    s_present, s_ver, s_src = _version(host, "server")
    out: dict = {
        "client": {"present": c_present, "version": c_ver, "version_source": c_src},
        "server": {"present": s_present, "version": s_ver, "version_source": s_src},
        "server_config": None,
        "client_config": None,
    }
    if s_present:
        out["server_config"] = _server_config(host, s_ver)
    if c_present:
        out["client_config"] = _client_config(host, c_ver)
    hostkeys = out["server_config"]["hostkeys"] if out["server_config"] else []
    out["keys"] = _keys(host, hostkeys)
    return out
