#!/bin/sh
# One-off provenance checks for three paper footnotes (Photon 5 KEX, Azure Linux 3 ML-KEM provider,
# SLE/Leap 15.6 crypto-policies versions). Run inside the image after the usual package install.
set +e
echo "=== $QD_ID ==="
cat /etc/os-release | grep -E '^(PRETTY_NAME|VERSION_ID)='
case "$QD_FAM" in
tdnf) tdnf -y -q install openssh-server openssh-clients openssl ca-certificates >/dev/null 2>&1 ;;
zypper) zypper -n -q --gpg-auto-import-keys in openssh openssl ca-certificates crypto-policies >/dev/null 2>&1 ;;
esac
echo "--- packages"; rpm -qa | grep -iE '^(openssh|openssl|crypto-policies|symcrypt|oqs|liboqs)' | sort
echo "--- ssh -V"; ssh -V 2>&1
echo "--- ssh -Q kex (PQ)"; ssh -Q kex 2>/dev/null | grep -iE 'mlkem|sntrup'
ssh-keygen -A >/dev/null 2>&1
echo "--- sshd -T kexalgorithms"; /usr/sbin/sshd -T 2>/dev/null | grep -i '^kexalgorithms'
echo "--- ssh -G kexalgorithms"; ssh -G localhost 2>/dev/null | grep -i '^kexalgorithms'
echo "--- ssh config files mentioning kex"; grep -rniE 'kex' /etc/ssh/ /etc/crypto-policies/back-ends/ 2>/dev/null | head -20
echo "--- openssh changelog (mlkem/kex/nistp384)"; rpm -q --changelog openssh openssh-server 2>/dev/null | grep -niE 'mlkem|ml-kem|nistp384|kex|pq' | head -30
echo "--- openssh changelog head"; rpm -q --changelog openssh-server 2>/dev/null | head -25
echo "--- crypto-policies changelog head"; rpm -q --changelog crypto-policies 2>/dev/null | head -30
echo "--- openssl version -a"; openssl version -a 2>&1 | head -8
echo "--- openssl list -providers"; openssl list -providers -verbose 2>&1 | head -30
echo "--- openssl list -kem-algorithms"; openssl list -kem-algorithms 2>&1 | head -30
echo "--- openssl list -tls-groups"; openssl list -tls-groups 2>&1 | head -5
echo "--- ossl-modules"; ls -la /usr/lib*/ossl-modules /usr/lib*/*/ossl-modules /usr/lib*/engines-3 2>/dev/null
echo "--- openssl.cnf"; for f in /etc/pki/tls/openssl.cnf /etc/ssl/openssl.cnf; do [ -f "$f" ] && { echo "## $f"; grep -vE '^\s*(#|$)' "$f" | head -80; }; done
echo "--- openssl.cnf includes"; ls -la /etc/pki/tls/openssl.d /etc/ssl/openssl.d /etc/pki/tls/*.cnf 2>/dev/null; cat /etc/pki/tls/openssl.d/* 2>/dev/null | grep -vE '^\s*(#|$)' | head -40
echo "--- openssl changelog (kem)"; rpm -q --changelog openssl openssl-libs 2>/dev/null | grep -niE 'mlkem|ml-kem|kem|symcrypt|provider' | head -20
echo "--- default s_server/s_client group"
openssl req -x509 -newkey rsa:2048 -nodes -keyout /tmp/k -out /tmp/c -subj /CN=x -days 1 >/dev/null 2>&1
(openssl s_server -quiet -accept 4433 -cert /tmp/c -key /tmp/k >/dev/null 2>&1 &) ; sleep 1
echo | openssl s_client -connect 127.0.0.1:4433 2>&1 | grep -iE 'Negotiated|Server Temp Key|group' | head -3
echo "=== end $QD_ID ==="
