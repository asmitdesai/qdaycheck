#!/bin/sh
# Ground truth from inside a running container, as root. Asks the installed
# OpenSSH and OpenSSL what they actually do with the shipped configuration,
# then leaves sshd (port 22) and `openssl s_server` (port 4433) running so the
# harness can also probe them from outside over the wire.
# Output: sections that start with "===QD:<name>===". Works with busybox sh.
SSHD=$(command -v sshd 2>/dev/null || echo /usr/sbin/sshd)
sec() { echo "===QD:$1==="; }

sec os-release; cat /etc/os-release 2>/dev/null || cat /usr/lib/os-release 2>/dev/null
sec uname-m; uname -m
sec ssh-V; ssh -V 2>&1
sec crypto-policy
cat /etc/crypto-policies/state/current 2>/dev/null || grep -v '^#' /etc/crypto-policies/config 2>/dev/null \
  || echo "no crypto-policies"
sec openssl-version; openssl version -a 2>&1
sec openssl-kem; openssl list -kem-algorithms 2>&1
sec openssl-tls-groups; openssl list -tls-groups 2>&1

mkdir -p /run/sshd /var/run/sshd /var/empty/sshd /var/empty 2>/dev/null
chmod 755 /var/empty/sshd /var/empty 2>/dev/null
# Host keys as first boot would create them (cloud-init and distro units call this).
ls /etc/ssh/ssh_host_*_key.pub >/dev/null 2>&1 || ssh-keygen -A >/dev/null 2>&1
sec hostkeys; for f in /etc/ssh/ssh_host_*_key.pub; do [ -f "$f" ] && cut -d' ' -f1 "$f"; done
sec ssh-keygen-default
rm -f /tmp/qdk /tmp/qdk.pub
ssh-keygen -q -N '' -f /tmp/qdk </dev/null >/dev/null 2>&1 && cut -d' ' -f1 /tmp/qdk.pub
sec kex-sources
# Every file that sets key exchange or TLS groups, for root-cause analysis.
grep -rHi '^[[:space:]]*kexalgorithms' /etc/ssh/ /etc/crypto-policies/back-ends/ 2>/dev/null
grep -rHi '^[[:space:]]*\(groups\|curves\)[[:space:]]*=' /etc/ssl/ /etc/pki/tls/ /etc/crypto-policies/back-ends/ /usr/lib/ssl/ 2>/dev/null
ls -l /etc/crypto-policies/back-ends/opensshserver.config /etc/crypto-policies/back-ends/opensslcnf.config 2>/dev/null
sec sshd-T; "$SSHD" -T 2>&1
sec ssh-G; ssh -G localhost 2>&1
sec ssh-Q-kex; ssh -Q kex 2>&1

# Two default endpoints of this OS talking to each other.
"$SSHD" -E /tmp/sshd.log 2>/dev/null || "$SSHD" 2>/dev/null
openssl req -x509 -newkey rsa:2048 -nodes -keyout /tmp/qdkey.pem -out /tmp/qdcert.pem \
  -subj /CN=qdaycheck -days 2 >/dev/null 2>&1
(openssl s_server -accept 4433 -cert /tmp/qdcert.pem -key /tmp/qdkey.pem -www -quiet \
  >/tmp/s_server.log 2>&1 &)
sleep 2
sec ssh-negotiated
ssh -vv -o BatchMode=yes -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null \
  -o ConnectTimeout=5 -p 22 root@127.0.0.1 true 2>&1 \
  | grep -E 'kex: algorithm|kex: host key algorithm|KEX algorithms|host key algorithms|Remote protocol|Local version|WARNING|post-quantum'
sec tls-negotiated
echo Q | openssl s_client -connect 127.0.0.1:4433 2>&1 </dev/null \
  | grep -E 'Protocol|Cipher is|group|Server Temp Key|Peer Temp Key|Peer signature type|New, ' 
sec end
echo QD-READY
exec sleep 900
