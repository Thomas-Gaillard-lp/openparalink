#!/bin/bash
# SPDX-License-Identifier: GPL-3.0-or-later
# Read-only inspection of installed Open ParaLink resources. No traffic probes,
# firewall changes, restarts or process signals. Run with sudo on a test system.
set -euo pipefail
export PATH=/usr/sbin:/usr/bin
[[ $EUID == 0 ]] || { echo 'Run with sudo for complete inspection.'; exit 1; }
echo '=== Environment ==='
cat /etc/os-release
uname -r
for cmd in openvpn nft firewall-cmd ufw; do
  command -v "$cmd" >/dev/null || continue
  echo "--- $cmd ---"
  "$cmd" --version 2>&1 | head -n 2 || true
done
ctl=/usr/local/sbin/vpn-appsctl
[[ -x $ctl ]] || ctl=/usr/bin/openparalinkctl
[[ -x $ctl ]] || { echo 'Controller not installed'; exit 1; }
for slot in {1..8}; do
  ns=vpn-apps
  [[ $slot == 1 ]] || ns=vpn-apps-$slot
  [[ -e /run/netns/$ns ]] || continue
  echo "=== Slot $slot: $ns ==="
  # The controller checks the ownership marker and only inspects the namespace.
  if [[ -f /run/$ns-owned ]]; then
    "$ctl" --slot "$slot" diagnostics || echo 'Inspection incomplete'
  else
    echo 'Legacy or unverified namespace: skipping controller inspection to avoid adoption.'
  fi
  echo '--- Resident processes ---'
  ip netns pids "$ns" || true
  echo
done
# Output includes IP addresses and server identifiers. Review before sharing.
echo 'Inspection finished. Packet-level failure and leak tests are separate.'
