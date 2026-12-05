#!/bin/bash
# SPDX-License-Identifier: GPL-3.0-or-later
set -euo pipefail
cd -- "$(dirname -- "$0")/.."
command -v dpkg-deb >/dev/null || { echo 'Install dpkg-dev.' >&2; exit 1; }
out=${1:-$PWD/deb-dist}; mkdir -p "$out"; out=$(realpath "$out")
stage=$(mktemp -d); trap 'rm -rf -- "$stage"' EXIT
python3 packaging/stage-native.py "$stage"
install -d -m 755 "$stage/DEBIAN"
cat > "$stage/DEBIAN/control" <<'CONTROL'
Package: openparalink
Version: 2.8.0-1
Architecture: all
Maintainer: Open ParaLink contributors
Section: net
Priority: optional
Depends: python3 (>= 3.11), python3-pyqt6, openvpn (>= 2.6), network-manager, nftables, iproute2, iputils-ping, curl, ca-certificates, sudo, util-linux, passwd, bash, coreutils, grep, sed, procps, libsecret-tools
Recommends: gnome-keyring
Suggests: wireguard-tools, firewalld, ufw, tcpdump
Conflicts: vpn-applications
Description: Open-source parallel VPN manager for Linux
 Run independent OpenVPN and WireGuard tunnels and launch applications inside
 their respective guarded network namespaces. Development beta package.
CONTROL
cp packaging/native-preflight.sh "$stage/DEBIAN/preinst"
cat > "$stage/DEBIAN/postinst" <<'POST'
#!/bin/sh
set -eu
if [ "$1" = configure ]; then /usr/lib/openparalink/native-setup.sh; fi
POST
cat > "$stage/DEBIAN/prerm" <<'PRE'
#!/bin/sh
set -eu
case "$1" in
 remove) /usr/lib/openparalink/uninstall-root.sh keep ;;
 upgrade) /usr/lib/openparalink/native-preflight.sh ;;
esac
PRE
chmod 755 "$stage/DEBIAN/"{preinst,postinst,prerm}
chmod 644 "$stage/DEBIAN/control"
# Debian policy copyright format, with the full GPL included in the docs.
cat > "$stage/usr/share/doc/openparalink/copyright" <<'COPY'
Format: https://www.debian.org/doc/packaging-manuals/copyright-format/1.0/
Upstream-Name: Open ParaLink
Files: *
Copyright: Open ParaLink contributors
License: GPL-3.0-or-later
 On Debian systems, the GNU GPL version 3 is available at
 /usr/share/common-licenses/GPL-3. The full license is also shipped as LICENSE.
COPY
# Root ownership in the archive, even when building as a normal user.
export SOURCE_DATE_EPOCH=${SOURCE_DATE_EPOCH:-1795996800}
dpkg-deb --root-owner-group --build "$stage" "$out/openparalink_2.8.0-1_all.deb"
