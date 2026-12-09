#!/bin/sh
# Install the distribution's own OpenSSH server/client, OpenSSL CLI and CA
# bundle with its package manager, exactly as an administrator would, and
# change nothing else. Runs as root inside a throwaway container.
#
# usage: provision.sh <family> <pocket>
#   family: apt | dnf | yum | apk | zypper | pacman | tdnf
#   pocket: current (all updates) | ga (release-day state: Ubuntu release pocket,
#           Debian snapshot.debian.org at QD_SNAPSHOT_DATE, Fedora GA repo; every
#           installed package is downgraded to that state where possible)
#
# End-of-life releases are retried against the distribution's archive mirror.
# Every fallback that was used is printed as "QD-FALLBACK: ..." so the run log
# records it.
set -u
FAMILY=$1
POCKET=${2:-current}
log() { echo "QD-FALLBACK: $*"; }

apt_fix_eol() {
  # Ubuntu EOL releases move to old-releases; Debian EOL releases to archive.debian.org.
  for f in /etc/apt/sources.list /etc/apt/sources.list.d/*.list /etc/apt/sources.list.d/*.sources; do
    [ -f "$f" ] || continue
    sed -i -e 's#https\?://\(archive\|security\|[a-z][a-z]\.archive\)\.ubuntu\.com/ubuntu#http://old-releases.ubuntu.com/ubuntu#g' \
           -e 's#https\?://\(deb\|httpredir\|ftp\)\.debian\.org/debian-security#http://archive.debian.org/debian-security#g' \
           -e 's#https\?://security\.debian\.org/debian-security#http://archive.debian.org/debian-security#g' \
           -e 's#https\?://security\.debian\.org/\?#http://archive.debian.org/debian-security/#g' \
           -e 's#https\?://\(deb\|httpredir\|ftp\)\.debian\.org/debian#http://archive.debian.org/debian#g' "$f"
    # archive.debian.org has no -updates suite for old releases
    grep -q archive.debian.org "$f" && sed -i -e '/-updates/d' "$f"
  done
  log "apt eol archive mirror"
}

apt_ga_only() {
  # Keep only the release pocket: what the image would install on release day
  # (Ubuntu) or at the image's point release (Debian).
  for f in /etc/apt/sources.list /etc/apt/sources.list.d/*.list; do
    [ -f "$f" ] || continue
    sed -i -e '/-updates/d' -e '/-security/d' -e '/security\./d' -e '/-backports/d' "$f"
  done
  for f in /etc/apt/sources.list.d/*.sources; do
    [ -f "$f" ] || continue
    # deb822: drop the security stanza and the -updates/-backports suites
    awk 'BEGIN{RS="";ORS="\n\n"} {n=split($0,L,"\n"); sec=0; for(i=1;i<=n;i++) if (L[i] ~ /^Suites:.*-security/) sec=1; if (!sec) print}' "$f" > "$f.new" && mv "$f.new" "$f"
    sed -i -e 's/ [a-z]*-updates//g' -e 's/ [a-z]*-backports//g' "$f"
  done
}

apt_pin_downgrade() {
  # Packages already in the image come from later updates; pin the release-day
  # source above everything and downgrade, so libraries match the release too.
  # Best effort: if a downgrade is impossible the run says so and goes on.
  mkdir -p /etc/apt/preferences.d
  printf 'Package: *\nPin: %s\nPin-Priority: 1001\n' "$1" > /etc/apt/preferences.d/00-qdaycheck-ga
  { apt-get $APTOPT update || { apt_fix_eol; apt-get $APTOPT update; }; } && apt-get $APTOPT -y -o APT::Get::allow-downgrades=true -o APT::Get::force-yes=true dist-upgrade \
    || log "ga downgrade failed; image packages newer than release day"
}

debian_snapshot() {
  # Debian has no separate release pocket: use the archive as it was on release day.
  CODENAME=$(sed -n 's/^VERSION_CODENAME=//p' /etc/os-release)
  [ -n "$CODENAME" ] || CODENAME=$(sed -n 's/^VERSION=.*(\(.*\)).*/\1/p' /etc/os-release)
  rm -f /etc/apt/sources.list.d/*.list /etc/apt/sources.list.d/*.sources
  echo "deb [trusted=yes] http://snapshot.debian.org/archive/debian/${QD_SNAPSHOT_DATE}T120000Z/ $CODENAME main" > /etc/apt/sources.list
  log "debian snapshot $QD_SNAPSHOT_DATE $CODENAME"
  apt_pin_downgrade "origin snapshot.debian.org"
}

apt_install() {
  export DEBIAN_FRONTEND=noninteractive
  APTOPT="-o Acquire::Check-Valid-Until=false -o Acquire::AllowInsecureRepositories=true -o APT::Get::AllowUnauthenticated=true -o Acquire::Retries=3"
  apt-get $APTOPT update && apt-get $APTOPT install -y -o APT::Get::allow-downgrades=true openssh-server openssh-client openssl ca-certificates
}

case "$FAMILY" in
apt)
  export DEBIAN_FRONTEND=noninteractive
  APTOPT="-o Acquire::Check-Valid-Until=false -o Acquire::AllowInsecureRepositories=true -o APT::Get::AllowUnauthenticated=true -o Acquire::Retries=3"
  if [ "$POCKET" = ga ] && [ -n "${QD_SNAPSHOT_DATE:-}" ]; then
    debian_snapshot
    apt_install
  else
    if [ "$POCKET" = ga ]; then
      apt_ga_only
      CODENAME=$(sed -n 's/^VERSION_CODENAME=//p' /etc/os-release)
      apt_pin_downgrade "release n=$CODENAME"
    fi
    apt_install || { apt_fix_eol; apt_install; }
  fi ;;
dnf|yum)
  PM=yum; command -v dnf >/dev/null 2>&1 && PM=dnf
  pkgs="openssh-server openssh-clients openssl ca-certificates"
  [ -d /usr/share/crypto-policies ] || [ -f /etc/fedora-release ] && pkgs="$pkgs crypto-policies"
  DNFOPT=""
  if [ "$POCKET" = ga ]; then
    # release-day state: the GA repo only, with installed packages synced down to it
    DNFOPT="--disablerepo=updates*"
    ds_out=$($PM -y $DNFOPT distro-sync 2>&1) || ds_out=$($PM -y $DNFOPT --allowerasing distro-sync 2>&1) \
      || log "ga distro-sync failed: $(echo "$ds_out" | grep -v '^ *$' | tail -3 | tr '\n' ' ' | cut -c1-300)"
  fi
  $PM -y $DNFOPT install $pkgs || {
    # Fedora EOL -> archives; CentOS EOL -> vault
    # CentOS vault keeps only full point releases (6.10, 7.9.2009, 8.5.2111)
    CVER=$(sed -n 's/^CentOS[^0-9]*\([0-9][0-9.]*\).*/\1/p' /etc/redhat-release 2>/dev/null)
    [ "$CVER" = 6.10 ] || [ "$CVER" = 8.5.2111 ] || [ "$CVER" = 7.9.2009 ] || case "$CVER" in 6*) CVER=6.10;; 7*) CVER=7.9.2009;; 8*) CVER=8.5.2111;; esac
    for f in /etc/yum.repos.d/*.repo; do
      [ -n "$CVER" ] && sed -i -e "s|^#\?baseurl=https\?://mirror\.centos\.org/\(centos\|\$contentdir\)/\$releasever|baseurl=http://vault.centos.org/$CVER|" "$f"
      sed -i -e 's/^metalink=/#metalink=/' -e 's/^mirrorlist=/#mirrorlist=/' \
        -e 's|^#\?baseurl=https\?://download\.\(example\|fedoraproject\.org\)/pub/fedora/linux|baseurl=https://archives.fedoraproject.org/pub/archive/fedora/linux|' \
        -e 's|^#\?baseurl=https\?://mirror\.centos\.org/centos/\$releasever|baseurl=https://vault.centos.org/$releasever|' \
        -e 's|^#\?baseurl=https\?://mirror\.centos\.org|baseurl=https://vault.centos.org|' "$f"
    done
    log "dnf/yum eol archive mirror"
    [ "$POCKET" = ga ] && { $PM -y $DNFOPT distro-sync || log "ga distro-sync failed"; }
    $PM -y $DNFOPT install $pkgs
  } ;;
tdnf)
  tdnf -y install openssh-server openssh-clients openssl ca-certificates ;;
apk)
  apk add --no-cache openssh openssl ca-certificates || apk add openssh openssl ca-certificates ;;
zypper)
  zypper -n --gpg-auto-import-keys in openssh openssl ca-certificates || {
    zypper -n --gpg-auto-import-keys in openssh-server openssh-clients openssl ca-certificates; } ;;
pacman)
  # Dated Arch images: pin the repos to the Arch Linux Archive for the image date.
  if [ -n "${ARCH_ARCHIVE_DATE:-}" ]; then
    echo "Server = https://archive.archlinux.org/repos/$ARCH_ARCHIVE_DATE/\$repo/os/\$arch" > /etc/pacman.d/mirrorlist
    sed -i 's/^SigLevel.*/SigLevel = Never/' /etc/pacman.conf
    log "arch archive $ARCH_ARCHIVE_DATE"
  fi
  pacman -Syy --noconfirm --needed openssh openssl ca-certificates ;;
none) true ;;
*) echo "unknown family $FAMILY" >&2; exit 2 ;;
esac

# --- optional hardening (measure/hardening/profiles.yaml) -------------------
rc=$?
if [ $rc -eq 0 ] && [ -n "${QD_SSHD_KEX:-}" ]; then
  mkdir -p /etc/ssh/sshd_config.d
  printf '# qdaycheck measurement: hardening profile\nKexAlgorithms %s\n' "$QD_SSHD_KEX" \
    > /etc/ssh/sshd_config.d/00-qdaycheck-hardening.conf
  # Distros without an Include line get it prepended, as the guides instruct.
  grep -qi '^[[:space:]]*Include[[:space:]].*sshd_config.d' /etc/ssh/sshd_config 2>/dev/null \
    || sed -i '1i Include /etc/ssh/sshd_config.d/*.conf' /etc/ssh/sshd_config
  echo "QD-FALLBACK: hardening sshd KexAlgorithms applied"
fi
if [ $rc -eq 0 ] && [ -n "${QD_CRYPTO_POLICY:-}" ]; then
  command -v update-crypto-policies >/dev/null 2>&1 || dnf -y install crypto-policies-scripts
  update-crypto-policies --set "$QD_CRYPTO_POLICY" && echo "QD-FALLBACK: crypto-policy $QD_CRYPTO_POLICY" || rc=1
fi
exit $rc

