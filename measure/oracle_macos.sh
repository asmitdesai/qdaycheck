#!/bin/sh
# macOS ground truth, run as root on a live Mac (GitHub runner or a real one).
# Same section format as oracle.sh, plus Apple's own TLS stack: what
# URLSession (Network.framework) and the system curl negotiate with a server
# that reports the key exchange it saw (Cloudflare's PQ research endpoint).
sec() { echo "===QD:$1==="; }
# Apple's own binaries only: runners and many Macs put Homebrew's first in PATH.
PATH=/usr/bin:/bin:/usr/sbin:/sbin; export PATH
TRACE=https://pq.cloudflareresearch.com/cdn-cgi/trace

sec os-release; sw_vers
sec uname-m; uname -m
sec ssh-V; ssh -V 2>&1
sec crypto-policy; echo "no crypto-policies"
sec ssh-config-dropins; ls /etc/ssh/sshd_config.d /etc/ssh/ssh_config.d 2>&1; grep -rhi "^[[:space:]]*kexalgorithms" /etc/ssh/ 2>/dev/null
sec openssl-version; openssl version -a 2>&1
sec openssl-kem; openssl list -kem-algorithms 2>&1
ls /etc/ssh/ssh_host_*_key >/dev/null 2>&1 || ssh-keygen -A >/dev/null 2>&1
sec hostkeys; for f in /etc/ssh/ssh_host_*_key.pub; do [ -f "$f" ] && cut -d' ' -f1 "$f"; done
sec ssh-keygen-default
rm -f /tmp/qdk /tmp/qdk.pub
ssh-keygen -q -N '' -f /tmp/qdk </dev/null >/dev/null 2>&1 && cut -d' ' -f1 /tmp/qdk.pub
sec sshd-T; /usr/sbin/sshd -T 2>&1
sec ssh-G; ssh -G localhost 2>&1
sec ssh-Q-kex; ssh -Q kex 2>&1
sec ssh-negotiated
# Remote Login is usually off; start a one-off sshd on a spare port.
/usr/sbin/sshd -p 2222 -E /tmp/sshd.log 2>/dev/null; sleep 1
ssh -vv -o BatchMode=yes -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null \
  -o ConnectTimeout=5 -p 2222 root@127.0.0.1 true 2>&1 \
  | grep -E 'kex: algorithm|kex: host key algorithm|Remote protocol|Local version|WARNING|post-quantum'
sec tls-negotiated
echo "(n/a on macOS: see apple-tls)"
sec apple-tls-urlsession
cat > /tmp/qd_trace.swift <<SWIFT
import Foundation
let sem = DispatchSemaphore(value: 0)
URLSession.shared.dataTask(with: URL(string: "$TRACE")!) { d, _, e in
  if let d = d { print(String(decoding: d, as: UTF8.self)) } else { print("error: \(String(describing: e))") }
  sem.signal()
}.resume()
_ = sem.wait(timeout: .now() + 20)
SWIFT
swift /tmp/qd_trace.swift 2>&1 | grep -E '^(kex|tls|http|error)' || echo "swift unavailable"
sec apple-tls-curl
/usr/bin/curl -s --max-time 15 "$TRACE" 2>&1 | grep -E '^(kex|tls|http)'
/usr/bin/curl -V 2>&1 | head -1
sec end
echo QD-READY
