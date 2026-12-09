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
grep -RHi '^[[:space:]]*kexalgorithms' /etc/ssh/ /etc/crypto-policies/back-ends/ 2>/dev/null
grep -RHi '^[[:space:]]*\(groups\|curves\)[[:space:]]*=' /etc/ssl/ /etc/pki/tls/ /etc/crypto-policies/back-ends/ /usr/lib/ssl/ 2>/dev/null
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
# What this OS's everyday TLS clients offer to a server that supports ML-KEM.
# The harness listens on the host at $QD_CH_PORT and records each ClientHello by
# SNI (<client>-<token>.qd.test, mapped to the host with --add-host); it sends a
# handshake_failure, so every client here fails right after its hello.
if [ -n "$QD_CH_TOKEN" ]; then
  T="$QD_CH_TOKEN"; P="$QD_CH_PORT"
  h() { echo "$1-$T.qd.test"; }
  to() { if command -v timeout >/dev/null 2>&1; then timeout 30 "$@"; else "$@"; fi; }
  sec clients
  for c in curl wget python3 openssl apt-get dnf yum tdnf zypper apk pacman git; do
    command -v "$c" >/dev/null 2>&1 && echo "have $c"
  done
  command -v curl >/dev/null 2>&1 && to curl -sS -o /dev/null --max-time 10 "https://$(h curl):$P/" 2>&1 | head -2
  command -v wget >/dev/null 2>&1 && to wget -q -T 10 -t 1 -O /dev/null "https://$(h wget):$P/" 2>&1 | head -2
  command -v python3 >/dev/null 2>&1 && to python3 -c "import urllib.request;urllib.request.urlopen('https://$(h python3):$P/',timeout=10)" 2>&1 | tail -1
  command -v openssl >/dev/null 2>&1 && echo Q | to openssl s_client -connect "$(h openssl):$P" -servername "$(h openssl)" 2>&1 </dev/null | head -2
  if command -v apt-get >/dev/null 2>&1; then
    echo "deb [trusted=yes] https://$(h apt):$P/ qd main" > /tmp/qd-apt.list
    to apt-get -o Acquire::Retries=0 -o Dir::Etc::sourcelist=/tmp/qd-apt.list -o Dir::Etc::sourceparts=- \
      -o APT::Get::List-Cleanup=0 update 2>&1 | tail -2
  fi
  mkdir -p /tmp/qdrepo
  printf '[qd]\nname=qd\nbaseurl=https://%s:%s/\ngpgcheck=0\nenabled=1\nskip_if_unavailable=0\n' "$(h dnf)" "$P" > /tmp/qdrepo/qd.repo
  if command -v dnf >/dev/null 2>&1; then
    to dnf -y --setopt=reposdir=/tmp/qdrepo --setopt=qd.retries=0 makecache 2>&1 | tail -2
  elif command -v yum >/dev/null 2>&1; then
    sed -i "s/$(h dnf)/$(h yum)/" /tmp/qdrepo/qd.repo
    to yum -y --setopt=reposdir=/tmp/qdrepo --setopt=qd.retries=0 makecache 2>&1 | tail -2
  elif command -v tdnf >/dev/null 2>&1; then
    # Photon and Azure Linux
    sed -i "s/$(h dnf)/$(h tdnf)/" /tmp/qdrepo/qd.repo
    to tdnf -y --setopt=reposdir=/tmp/qdrepo --disablerepo='*' --enablerepo=qd makecache 2>&1 | tail -2
  fi
  if command -v zypper >/dev/null 2>&1; then
    mkdir -p /tmp/qdzr
    printf '[qd]\nname=qd\nbaseurl=https://%s:%s/\nenabled=1\ngpgcheck=0\nautorefresh=1\n' "$(h zypper)" "$P" > /tmp/qdzr/qd.repo
    to zypper --non-interactive --no-gpg-checks --reposd-dir /tmp/qdzr refresh 2>&1 | tail -2
  fi
  command -v apk >/dev/null 2>&1 && to apk --repositories-file /dev/null -X "https://$(h apk):$P/" update 2>&1 | tail -2
  if command -v pacman >/dev/null 2>&1; then
    printf '[options]\nArchitecture = auto\nSigLevel = Never\n[qd]\nServer = https://%s:%s/\n' "$(h pacman)" "$P" > /tmp/qdpac.conf
    to pacman -Sy --noconfirm --config /tmp/qdpac.conf --dbpath /tmp/qdpacdb 2>&1 | tail -2
  fi
  command -v git >/dev/null 2>&1 && to git ls-remote "https://$(h git):$P/x" 2>&1 | tail -1
fi
sec end
echo QD-READY
[ -n "$QD_NOSLEEP" ] && exit 0
exec sleep 900
