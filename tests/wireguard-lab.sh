#!/bin/bash
# SPDX-License-Identifier: GPL-3.0-or-later
# Real WireGuard kernel lab. Run only on a disposable privileged CI runner.
# A synthetic public-looking endpoint exists solely inside the isolated lab.
set -euo pipefail
[[ $EUID == 0 ]] || { echo 'Run as root on a disposable CI runner'; exit 1; }
cd -- "$(dirname -- "$0")/.."
gw=opl-wg-gw-$$
server=opl-wg-server-$$
created=()
cleanup(){
 for n in "${created[@]}"; do ip netns del "$n" || true; done
}
trap cleanup EXIT
for n in "$gw" "$server"; do
 ip netns add "$n"; created+=("$n")
 ip -n "$n" link set lo up
 ip netns exec "$n" sysctl -qw net.ipv6.conf.all.disable_ipv6=1 net.ipv6.conf.default.disable_ipv6=1
done
ip -n "$gw" link add uplink type veth peer name uplink netns "$server"
ip -n "$gw" addr add 8.26.56.1/24 dev uplink
ip -n "$server" addr add 8.26.56.2/24 dev uplink
ip -n "$gw" link set uplink up
ip -n "$server" link set uplink up
ip netns exec "$gw" sysctl -qw net.ipv4.ip_forward=1
ip netns exec "$server" sysctl -qw net.ipv4.ip_forward=0
# No gateway default route: the fixture cannot contact the real Internet.
ip netns exec "$gw" env PYTHONPATH="$PWD" python3 tests/wireguard_kernel_lab.py "$server"
