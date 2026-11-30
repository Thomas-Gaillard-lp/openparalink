#!/bin/bash
# SPDX-License-Identifier: GPL-3.0-or-later
# Root-owned state shared with previous releases. Never create firewall rules here.
set -euo pipefail
export PATH=/usr/sbin:/usr/bin
[[ $EUID == 0 ]] || exit 1
# Reuse Fedora's existing non-login OpenVPN account; on systems lacking it,
# create a system account with the same name to keep imported profiles compatible.
if ! getent group nm-openvpn >/dev/null; then groupadd --system nm-openvpn; fi
if ! getent passwd nm-openvpn >/dev/null; then
 shell=/usr/sbin/nologin; [[ -x $shell ]] || shell=/usr/bin/nologin
 useradd --system --gid nm-openvpn --no-create-home --home-dir /nonexistent --shell "$shell" nm-openvpn
fi
# Reject a root or login account instead of changing an existing account.
entry=$(getent passwd nm-openvpn)
IFS=: read -r name _ uid gid _ home shell <<< "$entry"
[[ $uid != 0 && $gid != 0 && ( $shell == */nologin || $shell == */false ) ]] || { echo 'Unsafe nm-openvpn account; consult administrator.' >&2; exit 1; }
install -d -o root -g root -m 700 /etc/vpn-apps /var/lib/vpn-apps
if [[ ! -e /etc/vpn-apps-locations.json && ! -L /etc/vpn-apps-locations.json ]]; then
 (umask 022; set -o noclobber; printf '{}\n' > /etc/vpn-apps-locations.json)
fi
