#!/bin/bash
# SPDX-License-Identifier: GPL-3.0-or-later
# Read-only check: no package operation should replace live privileged helpers.
set -euo pipefail
export PATH=/usr/sbin:/usr/bin
if [[ -e /usr/local/sbin/vpn-appsctl ]]; then
 echo 'Uninstall the standalone Open ParaLink first; retain profiles.' >&2; exit 1
fi
for i in {1..8}; do
 ns=vpn-apps; [[ $i == 1 ]] || ns=vpn-apps-$i
 if [[ -e /run/$ns.pid || -e /run/$ns-close-pending || -e /run/$ns-wg-state.json || -L /run/$ns-wg-state.json ]]; then
  echo "Disconnect or clean up $ns and quit the manager before upgrading." >&2; exit 1
 fi
 if [[ -e /run/netns/$ns ]]; then
  pids=$(ip netns pids "$ns") || exit 1
  [[ -z $pids ]] || { echo "Close applications in $ns first." >&2; exit 1; }
 fi
done
