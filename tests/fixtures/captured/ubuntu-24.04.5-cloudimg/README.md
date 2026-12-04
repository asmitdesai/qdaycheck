Real files from Ubuntu's official cloud image, unpacked on 2026-12-04:
`ubuntu-24.04-server-cloudimg-amd64.squashfs` from
https://cloud-images.ubuntu.com/releases/noble/release/ (SHA256 checked against
the published SHA256SUMS). Only the files qdaycheck reads for SSH and TLS are
kept, and the dpkg status is cut down to the OpenSSH and OpenSSL entries.

The image has no SSH host keys yet (cloud-init creates them on first boot) and
no service certificates, so only version-based findings appear: SSH-VER-002 and
TLS-LIB-001, score 80.

The 24.04.5 live-server ISO gave the same result, except that its "Ubuntu
Server" layer has no openssh-server at all: the installer only adds it if you
tick "Install OpenSSH server".
