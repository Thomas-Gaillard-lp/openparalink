#!/bin/bash
# SPDX-License-Identifier: GPL-3.0-or-later
set -euo pipefail
export PATH=/usr/sbin:/usr/bin
[[ $EUID == 0 ]] || exit 1
cd -- "$(dirname -- "$0")"
# Take a root-owned snapshot before downloading dependencies or installing helpers.
stage=$(mktemp -d /var/tmp/vpn-apps-install.XXXXXXXX)
trap 'rm -rf -- "$stage"' EXIT
for file in vpn-apps-locations vpn-apps-monitor vpn-apps-firewall vpn-appsctl uninstall-root.sh vpn_apps_performance.py vpn_apps_instances.py vpn_apps_guard.py vpn_apps_host_guard.py vpn_apps_shutdown.py vpn_apps_security.py vpn_apps_inspect.py vpn_apps_measurements.py vpn_apps_backends.py vpn_apps_profiles.py vpn_apps_wireguard.py vpn_apps_wireguard_store.py vpn_apps_wireguard_runtime.py vpn_apps_wireguard_managed.py; do
 install -m 600 "$file" "$stage/$file"
done
cd -- "$stage"
source /etc/os-release
[[ $ID == fedora && ${VERSION_ID%%.*} -ge 44 && ! -e /run/ostree-booted ]] || { echo 'Requires conventional Fedora Linux 44 or newer (not Kinoite/Atomic).'; exit 1; }
# Do not replace a helper while it is executing or an isolated tunnel is active.
exec 9>/run/vpn-apps-manager.lock
flock -n 9 || { echo 'A VPN operation is running. Quit the manager and retry.'; exit 1; }
for i in {1..8}; do
 ns=vpn-apps; [[ $i == 1 ]] || ns=vpn-apps-$i
 if [[ -e /run/$ns-wg-state.json || -L /run/$ns-wg-state.json ]]; then echo "Disconnect connection $i before installation."; exit 1; fi
 if [[ -f /run/$ns.pid ]]; then
  read -r p < /run/$ns.pid
  if [[ $p =~ ^[0-9]+$ && -d /proc/$p ]]; then echo "Disconnect connection $i before installation."; exit 1; fi
 fi
 if [[ -e /run/netns/$ns && -n $(ip netns pids "$ns") ]]; then echo "Close applications in connection $i before installation."; exit 1; fi
done
# Refuse to mix package-managed and standalone helpers before installing dependencies.
if [[ -e /usr/lib/openparalink/vpn-appsctl ]] || rpm -q openparalink >/dev/null 2>&1 || rpm -q vpn-applications >/dev/null 2>&1; then echo 'Remove the package-managed installation first, retaining profiles.'; exit 1; fi
pkgs=(python3 python3-pyqt6 openvpn NetworkManager NetworkManager-openvpn nftables iproute iputils procps-ng ca-certificates sudo util-linux kf6-kwallet kdialog polkit)
missing=()
for pkg in "${pkgs[@]}"; do rpm -q "$pkg" >/dev/null 2>&1 || missing+=("$pkg"); done
if ! command -v curl >/dev/null; then missing+=(curl); fi
if ((${#missing[@]})); then
 echo "Installing missing dependencies: ${missing[*]}"
 dnf -y install "${missing[@]}"
else echo 'All required RPM dependencies already installed.'; fi
/usr/bin/python3 -c 'from PyQt6.QtWidgets import QApplication'
id nm-openvpn >/dev/null
# All installations use the same OpenVPN 2.6 minimum.
version=$(openvpn --version)
[[ $version =~ OpenVPN[[:space:]]+([0-9]+)\.([0-9]+) ]] || { echo 'Cannot determine OpenVPN version.'; exit 1; }
(( BASH_REMATCH[1] > 2 || (BASH_REMATCH[1] == 2 && BASH_REMATCH[2] >= 6) )) || { echo 'OpenVPN 2.6 or newer is required.'; exit 1; }
for cmd in openvpn ip ss ping nft nmcli curl runuser setsid kwallet-query sudo; do command -v "$cmd" >/dev/null || { echo "Missing command: $cmd"; exit 1; }; done
# Migrate old installations without inventing server entries on a new machine.
install -d -o root -g root -m 700 /etc/vpn-apps /var/lib/vpn-apps
if [[ ! -e /etc/vpn-apps-locations.json ]]; then
 /usr/bin/python3 - <<'PY'
import json, pathlib, os, tempfile
base=pathlib.Path('/etc/vpn-apps'); dest=pathlib.Path('/etc/vpn-apps-locations.json')
servers={'Milano':'195.86.6.249','Marseille':'178.249.212.171','Netherlands':'138.199.7.129'}
registry={n:a for n,a in servers.items() if (base/f'Proton-{n}.ovpn').is_file()}
fd,tmp=tempfile.mkstemp(dir='/etc',prefix='.vpn-apps-reg-')
with os.fdopen(fd,'w') as f: json.dump(registry,f,indent=2); os.fchmod(f.fileno(),0o644)
os.replace(tmp,dest)
PY
fi
# Retain a previous dedicated firewall policy from v0.7 if present, with ownership noted.
if [[ -f /etc/firewalld/zones/vpnapps.xml && -f /etc/firewalld/policies/vpnapps-out.xml && -f /usr/local/sbin/vpn-appsctl && ! -e /var/lib/vpn-apps/firewall-owned ]]; then
 printf '%s\n' 'legacy-policy' > /var/lib/vpn-apps/firewall-owned
fi
install -D -o root -g root -m 755 vpn-apps-locations /usr/local/libexec/vpn-apps-locations
install -D -o root -g root -m 644 vpn_apps_instances.py /usr/local/libexec/vpn_apps_instances.py
install -D -o root -g root -m 644 vpn_apps_guard.py /usr/local/libexec/vpn_apps_guard.py
install -D -o root -g root -m 644 vpn_apps_host_guard.py /usr/local/libexec/vpn_apps_host_guard.py
install -D -o root -g root -m 644 vpn_apps_shutdown.py /usr/local/libexec/vpn_apps_shutdown.py
install -D -o root -g root -m 644 vpn_apps_security.py /usr/local/libexec/vpn_apps_security.py
install -D -o root -g root -m 644 vpn_apps_inspect.py /usr/local/libexec/vpn_apps_inspect.py
install -D -o root -g root -m 644 vpn_apps_measurements.py /usr/local/libexec/vpn_apps_measurements.py
for module in vpn_apps_backends.py vpn_apps_profiles.py vpn_apps_wireguard.py vpn_apps_wireguard_store.py vpn_apps_wireguard_runtime.py vpn_apps_wireguard_managed.py; do
 install -D -o root -g root -m 644 "$module" "/usr/local/libexec/$module"
done
install -D -o root -g root -m 755 vpn-apps-monitor /usr/local/libexec/vpn-apps-monitor
install -D -o root -g root -m 755 vpn-apps-firewall /usr/local/libexec/vpn-apps-firewall
install -D -o root -g root -m 755 vpn_apps_performance.py /usr/local/libexec/vpn-apps-performance
install -D -o root -g root -m 755 vpn-appsctl /usr/local/sbin/vpn-appsctl
install -D -o root -g root -m 755 uninstall-root.sh /usr/local/sbin/vpn-apps-uninstall
if command -v restorecon >/dev/null; then restorecon /usr/local/sbin/vpn-appsctl /usr/local/sbin/vpn-apps-uninstall /usr/local/libexec/vpn-apps-{locations,monitor,firewall,performance} /usr/local/libexec/vpn_apps_instances.py /usr/local/libexec/vpn_apps_guard.py /usr/local/libexec/vpn_apps_host_guard.py /usr/local/libexec/vpn_apps_shutdown.py /usr/local/libexec/vpn_apps_security.py /usr/local/libexec/vpn_apps_inspect.py /usr/local/libexec/vpn_apps_measurements.py; fi
ln -sfnT vpn-appsctl /usr/local/sbin/openparalinkctl
echo 'System components installed. No namespace or firewall was created by the installer.'
