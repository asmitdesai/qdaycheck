# Test fixtures

Each `*/root/` folder is a small fake filesystem scanned with `qdaycheck scan --root`.
They are **synthetic**: modeled on how each OS lays out OpenSSH, but the version
numbers and configs were chosen to exercise specific rules. They are not
measurements of real defaults. Real captured outputs (`sshd -T`, `ssh -G`,
`ssh -V`) from real hosts go in `captured/<os>-<version>/`.

| Fixture | Expected findings |
| --- | --- |
| debian11-old-openssh | SSH-VER-001, SSH-SIG-002 (DSA + RSA-2048 in authorized_keys), SSH-SIG-001 |
| ubuntu2404-hardened-classical | SSH-KEX-001 (hardening drop-in removes PQ KEX), SSH-VER-002, SSH-SIG-001 |
| macos15-default | SSH-SIG-001 only (OpenSSH 9.9p2 read from binary strings) |
| rhel-like-classical-first | SSH-KEX-002 (crypto-policies list classical first), SSH-SIG-001 |
