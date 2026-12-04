Real command output captured on a stock Ubuntu 24.04.3 LTS server VM
(OpenSSH 9.6p1, OpenSSL 3.0.13) on 2026-12-04, without root. Host name,
key comments and fingerprints are not stored here.

- `ssh-V.txt`: `ssh -V` (stderr)
- `ssh-G.txt`: the `kexalgorithms` line of `ssh -G qdaycheck.invalid`

Observed: root and non-root scans both scored 87 (SSH-VER-002, SSH-SIG-001).
Root found one more key (under /root/.ssh), as expected.
