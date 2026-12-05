#!/bin/bash
# SPDX-License-Identifier: GPL-3.0-or-later
set -euo pipefail
export PATH=/usr/sbin:/usr/bin
[[ $EUID == 0 ]] || exit 1
[[ ${1:-keep} == keep || ${1:-} == purge ]] || exit 2
# Stop only the manager's isolated VPN; never stop a global NetworkManager VPN.
/usr/local/sbin/vpn-appsctl cleanup-all
exec 9>/run/vpn-apps-manager.lock
flock -n 9 || { echo 'Another VPN operation is running.'; exit 1; }
# Refuse to remove helpers if a new connection was started after cleanup.
for i in {1..8}; do
 ns=vpn-apps; [[ $i == 1 ]] || ns=vpn-apps-$i
 if [[ -e /run/$ns.pid || -e /run/$ns-wg-state.json || -L /run/$ns-wg-state.json || ( -e /run/netns/$ns && ( $i == 1 || -f /run/$ns-owned ) ) ]]; then echo 'A connection started during cleanup. Retry.'; exit 1; fi
done
# The peer is automatically deleted with its namespace. Do not delete arbitrary host links.
if [[ -e /var/lib/vpn-apps/firewall-owned ]]; then
 if command -v firewall-cmd >/dev/null && firewall-cmd --state >/dev/null 2>&1; then
  if firewall-cmd --permanent --info-policy=vpnapps-out >/dev/null 2>&1; then firewall-cmd --permanent --delete-policy=vpnapps-out; fi
  if firewall-cmd --permanent --info-zone=vpnapps >/dev/null 2>&1; then firewall-cmd --permanent --delete-zone=vpnapps; fi
  firewall-cmd --reload
  rm -f /var/lib/vpn-apps/firewall-owned
 elif ! systemctl is-active --quiet firewalld && command -v firewall-offline-cmd >/dev/null; then
  # Only the existing owned permanent objects; no daemon is started.
  policies=$(firewall-offline-cmd --get-policies)
  zones=$(firewall-offline-cmd --get-zones)
  if grep -Fxq vpnapps-out <<< "$(tr ' ' '\n' <<< "$policies")"; then firewall-offline-cmd --delete-policy=vpnapps-out; fi
  if grep -Fxq vpnapps <<< "$(tr ' ' '\n' <<< "$zones")"; then firewall-offline-cmd --delete-zone=vpnapps; fi
  rm -f /var/lib/vpn-apps/firewall-owned
 else
  echo 'Old firewalld configuration retained with ownership record; administrator must review/remove it separately. No firewall started.' >&2
 fi
fi
rm -f /etc/netns/vpn-apps/{resolv.conf,nsswitch.conf} /run/vpn-apps-health.json /var/log/vpn-apps.log
rmdir /etc/netns/vpn-apps 2>/dev/null || true
if [[ ${1:-keep} == purge ]]; then rm -rf -- /etc/vpn-apps; rm -f /etc/vpn-apps-locations.json /var/lib/vpn-apps/shutdown.log /var/lib/vpn-apps/shutdown.previous; fi
rm -f /usr/local/libexec/vpn_apps_backends.py /usr/local/libexec/vpn_apps_profiles.py /usr/local/libexec/vpn_apps_wireguard.py /usr/local/libexec/vpn_apps_wireguard_store.py /usr/local/libexec/vpn_apps_wireguard_runtime.py /usr/local/libexec/vpn_apps_wireguard_managed.py
rm -f /usr/local/libexec/vpn-apps-{locations,monitor,firewall,performance} /usr/local/libexec/vpn_apps_instances.py /usr/local/libexec/vpn_apps_guard.py /usr/local/libexec/vpn_apps_host_guard.py /usr/local/libexec/vpn_apps_shutdown.py /usr/local/libexec/vpn_apps_security.py /usr/local/libexec/vpn_apps_inspect.py /usr/local/libexec/vpn_apps_measurements.py /usr/local/sbin/vpn-appsctl /usr/local/sbin/vpn-apps-uninstall
rm -f /usr/local/sbin/openparalinkctl
rmdir /var/lib/vpn-apps 2>/dev/null || true
# Do not disable global forwarding, remove packages, or stop firewalld: other software may need them.
echo 'Dedicated VPN components removed. Shared dependencies and global forwarding setting retained.'
