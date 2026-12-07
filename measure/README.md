# Measurement pipeline

This folder holds the dataset and harness behind the qdaycheck paper: how
post-quantum ready Linux distributions are by default, release by release.

## What one run measures

For every image in `corpus/*.yaml` and every variant:

| variant | what it is |
| --- | --- |
| `base` | the container image exactly as published |
| `current` | + the distro's own `openssh-server`, `openssh-client`, `openssl`, `ca-certificates`, with all updates |
| `ga` | apt only: the same packages from the release pocket, no updates (release-day state) |

and three independent views of it:

| view | how | why |
| --- | --- | --- |
| static | `qdaycheck` filesystem scan of the exported image, nothing executed | what an offline scanner can know |
| oracle | inside the container: `sshd -T`, `ssh -G`, `ssh -Q kex`, `openssl list -kem-algorithms`, default `ssh` → default `sshd` and default `s_client` → default `s_server` handshakes, `ssh-keygen` default key type | ground truth from the shipped binaries and config |
| wire | `qdaycheck probe` (SSH KEXINIT read, TLS ML-KEM HelloRetryRequest probe) against the running sshd and `s_server` from outside | what a network scanner would see; joins our numbers to internet-scan studies |

End-of-life releases are retried against the distro's archive (old-releases.ubuntu.com,
archive.debian.org, archives.fedoraproject.org, vault.centos.org); Arch images are
pinned to the Arch Linux Archive on the image's own date. Each fallback is recorded.

## Run it

```sh
uv sync
uv run python measure/run.py measure/corpus/os.yaml -o results -j 3 --only '^ubuntu-2'
uv run python measure/aggregate.py results -o analysis   # features.csv + summary.md
uv run python measure/make_arch_corpus.py [--monthly]    # regenerate corpus/arch.yaml
```

Needs Docker and network access to registries and mirrors. The full corpus runs on
GitHub Actions (`.github/workflows/measure.yml`, 12 shards) on every push that touches
`measure/`, or by hand from the Actions tab; the merged results are the
`measure-results` artifact.

Results are resumable (`--force` reruns) and every result records the resolved image
digest, so a run can be repeated exactly.
