# qdaycheck

**How quantum-ready is this machine?** qdaycheck reads a Linux or macOS host from the inside (its OpenSSH version, the key exchange sshd and ssh actually allow, and every SSH key on disk) and tells you what a quantum computer will break, how urgent it is, and the exact fix. It runs offline, changes nothing, exports a CycloneDX 1.6 CBOM, and ships a local dashboard for a whole fleet.

![Fleet overview](docs/screenshots/overview.png)

> Status: early development (v0.1 in progress). Release 0.1 covers SSH. TLS, certificates on disk and the macOS keychain come in 0.2.

## Why

Traffic recorded today can be decrypted once a large quantum computer exists ("harvest now, decrypt later"). SSH fixed this years ago with hybrid key exchange (`sntrup761x25519` since OpenSSH 9.0, NIST-standard `mlkem768x25519` since 9.9), but old versions and copy-pasted hardening configs still switch it off. CNSA 2.0 starts requiring quantum-safe crypto for new US national security acquisitions in January 2027, and NIST IR 8547 deprecates RSA and ECC by 2030.

Most post-quantum scanners look at source code or probe endpoints over the network. qdaycheck looks at the host itself.

## Install

```sh
pipx install qdaycheck        # or: uv tool install qdaycheck
```

Until the first PyPI release, install from a clone. With [uv](https://docs.astral.sh/uv/): `uv sync && uv run qdaycheck --help`. Without uv, plain Python 3.9+ works:

```sh
python3 -m venv .venv && .venv/bin/pip install .
sudo .venv/bin/qdaycheck scan -o "$(hostname).json"
```

On Debian and Ubuntu you may need `apt install python3-venv` first. A source install only includes the dashboard if you build it first (`cd web && npm ci && npm run build`); scanning and CBOM export work either way.

## Use

```sh
qdaycheck scan                          # summary for this machine
sudo qdaycheck scan -o web01.json       # as root: exact sshd settings via `sshd -T`
qdaycheck scan --root /mnt/rootfs       # an unpacked filesystem, nothing is executed
qdaycheck scan --image debian@sha256:…  # a container image (needs podman or docker)
qdaycheck cbom web01.json -o web01.cbom.json
qdaycheck serve scans/                  # dashboard on http://127.0.0.1:8765
```

```text
qdaycheck · web-02 · Ubuntu 24.04.1 LTS
OpenSSH client 9.6p1 · server 9.6p1 · openssl 3.0.13

Score 57/100 Exposed   ·   2 keys to rotate once PQ signatures land

HIGH   SSH-KEX-001  sshd offers no hybrid post-quantum key exchange
         sshd_config (/etc/ssh/sshd_config, /etc/ssh/sshd_config.d/10-hardening.conf):
         kexalgorithms curve25519-sha256,diffie-hellman-group16-sha512 [config-derived]
         Fix: Put mlkem768x25519-sha256 at the front of KexAlgorithms in sshd_config, ...
```

Without root, `sshd -T` usually can't run, so qdaycheck parses `sshd_config` and its `Include` files and marks those findings `config-derived`. With `--root` or `--image`, versions come from the package database (dpkg, apk) or the version string inside the binaries, so any distro works.

## Checks (release 0.1)

| ID | Finding | Severity |
| --- | --- | --- |
| SSH-VER-001 | OpenSSH older than 9.0: no post-quantum key exchange at all | High |
| SSH-KEX-001 | sshd's config removes hybrid post-quantum key exchange | High |
| SSH-KEX-003 | The ssh client config removes post-quantum key exchange | High |
| SSH-VER-002 | OpenSSH 9.0 to 9.8: sntrup761 only, not NIST ML-KEM | Medium |
| SSH-KEX-002 | Hybrid offered, but a classical algorithm is preferred | Medium |
| SSH-SIG-002 | DSA key, or RSA under 3072 bits (host, user or authorized_keys) | Medium |
| SSH-KEX-004 | `WarnWeakCrypto` silences OpenSSH 10.1's non-PQ warning | Low |
| SSH-SIG-001 | Keys use signatures a quantum computer can forge (once per host) | Low |
| SSH-INV-001 | Inventory of every SSH key: type, size, path, fingerprint | Info |

Rule text lives in [`src/qdaycheck/rules/`](src/qdaycheck/rules), and the version facts the rules rely on live in [`data/versions.yaml`](src/qdaycheck/data/versions.yaml), so a new OpenSSH release is a data change, not a code change.

## Scoring

```
host score = max(0, 100 − 30·high − 10·medium − 3·low)
```

Each finding ID counts once per host, and info findings cost nothing. 90 to 100 is **Ready**, 60 to 89 **Partial**, below 60 **Exposed**. Key exchange outranks signatures because recorded sessions can be decrypted later, while forged signatures need a quantum computer at the moment of attack. OpenSSH has no post-quantum signatures yet, so that finding is Low and the best score possible today is 97. The dashboard puts the number of keys to rotate next to the score, and shows the worst host next to the fleet average. Weights live in [`data/scoring.yaml`](src/qdaycheck/data/scoring.yaml); argue with them in an issue.

## Output

One scan writes one JSON file (schema `1`): host facts, an inventory, findings, and the raw collected facts. The terminal summary, the dashboard and the CBOM exporter all read that file. The CBOM validates against the CycloneDX 1.6 schema and records algorithms (with NIST quantum security levels), the SSH protocol's key exchange list, and each public key as related crypto material.

## Dashboard

`qdaycheck serve` serves static files and your scan JSON on 127.0.0.1. There's no database, account or network call. Drop more scan files on the page to build a fleet view; scans of the same host over time draw a trend.

![Finding detail, dark mode](docs/screenshots/finding-dark.png)

## Develop

```sh
uv sync                     # Python 3.9+
uv run pytest
uv run ruff check src tests
cd web && npm ci && npm run dev   # dashboard with hot reload, proxies /api to qdaycheck serve
npm run build                     # builds into src/qdaycheck/web_dist
uv run python scripts/make_demo.py   # regenerates the demo fleet from the test fixtures
```

`tests/fixtures/*/root` are small synthetic filesystems (Debian 11, Ubuntu 24.04 with a hardening drop-in, macOS 15, a RHEL-like crypto-policies layout) that the scanner reads with `--root`. They exercise rules; they are not measurements of real distro defaults.

## Roadmap

- **0.2:** OpenSSL/LibreSSL TLS group config, certificates on disk, localhost TLS handshake, macOS keychain.
- **0.3:** fleet polish, scan-to-scan diff, Homebrew formula and single-file build.
- **Later:** GPG, WireGuard and IPsec keys, CI mode, CBOM import from other scanners.

## License

Apache 2.0
