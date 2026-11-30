#!/bin/bash
# SPDX-License-Identifier: GPL-3.0-or-later
# Disposable hosted Linux VM only. Local TLS server, temporary certificates,
# two isolated namespaces, no host interface/route/firewall mutations.
# Tests the production route helpers and OpenVPN option with actual TUN traffic.
# Not an end-to-end Proton, desktop, privileged-controller or DCO-on reproducer.
set -euo pipefail
[[ $EUID == 0 ]] || { echo 'Run as root in a disposable VM'; exit 1; }
cd -- "$(dirname -- "$0")/.."
source <(sed -n '/^# BEGIN transport route helpers/,/^# END transport route helpers/p' vpn-appsctl)
client=opl-tcp-c-$$; server=opl-tcp-s-$$
tmp=$(mktemp -d); created=(); server_pid=; client_pid=; traffic_pid=
cleanup() {
 local result=$?
 trap - EXIT
 for pid in "$traffic_pid" "$client_pid" "$server_pid"; do
  if [[ -n $pid ]]; then kill -TERM "$pid" 2>/dev/null || true; fi
 done
 for pid in "$traffic_pid" "$client_pid" "$server_pid"; do
  if [[ -n $pid ]]; then kill -KILL "$pid" 2>/dev/null || true; wait "$pid" 2>/dev/null || true; fi
 done
 if (( result != 0 )); then
  for file in "$tmp"/*.log; do [[ -f $file ]] && { echo "=== $(basename "$file") ==="; tail -n 60 "$file"; } || true; done
 fi
 for n in "${created[@]}"; do ip netns del "$n" || true; done
 rm -rf -- "$tmp"
 exit "$result"
}
trap cleanup EXIT
for n in "$client" "$server"; do ip netns add "$n"; created+=("$n"); ip -n "$n" link set lo up; done
ip -n "$client" link add vpn-peer type veth peer name physical netns "$server"
ip -n "$client" addr add 198.18.250.2/30 dev vpn-peer
ip -n "$server" addr add 198.18.250.1/30 dev physical
endpoint=198.19.250.1; gateway=198.18.250.1; port=1194
ip -n "$server" addr add "$endpoint/32" dev lo
ip -n "$server" link set physical up
ip -n "$client" link set vpn-peer up
ip -n "$client" route replace default via "$gateway"
ip netns exec "$client" sysctl -qw net.ipv6.conf.all.disable_ipv6=1 net.ipv6.conf.default.disable_ipv6=1
uid=$(id -u nobody)
ip netns exec "$client" nft -f - <<RULES
table inet vpn_guard {
 chain output {
  type filter hook output priority 0; policy drop;
  oifname "lo" accept
  oifname "tun0" accept
  oifname "vpn-peer" ip daddr $endpoint tcp dport $port meta skuid { 0, $uid } accept
 }
}
RULES
ip netns exec "$client" nft -n list chain inet vpn_guard output | python3 vpn_apps_guard.py "$endpoint" tcp "$port" "$uid"
# Generate ephemeral, independent TLS identities. No external service/secret.
umask 077
openssl req -x509 -newkey rsa:2048 -nodes -days 1 -subj /CN=OpenParaLink-CI-CA -keyout "$tmp/ca.key" -out "$tmp/ca.crt" 2>/dev/null
for side in server client; do
 openssl req -new -newkey rsa:2048 -nodes -subj "/CN=CI-$side" -keyout "$tmp/$side.key" -out "$tmp/$side.csr" 2>/dev/null
 usage=clientAuth; [[ $side != server ]] || usage=serverAuth
 printf 'basicConstraints=CA:FALSE\nkeyUsage=digitalSignature,keyEncipherment\nextendedKeyUsage=%s\n' "$usage" > "$tmp/$side.ext"
 openssl x509 -req -in "$tmp/$side.csr" -CA "$tmp/ca.crt" -CAkey "$tmp/ca.key" -CAcreateserial -days 1 -extfile "$tmp/$side.ext" -out "$tmp/$side.crt" 2>/dev/null
done
# All OpenVPN processes remain foreground children of the lab. DCO is NEVER
# enabled, even on the server; do not intentionally reproduce a kernel hang.
ip netns exec "$server" openvpn --disable-dco --dev tun0 --proto tcp-server --local "$endpoint" --port "$port" \
 --server 10.77.0.0 255.255.255.0 --topology subnet --dh none --ca "$tmp/ca.crt" --cert "$tmp/server.crt" --key "$tmp/server.key" \
 --data-ciphers AES-256-GCM --keepalive 2 10 --verb 3 --log "$tmp/server.log" &
server_pid=$!
wait_ready() {
 local pid=$1 log=$2
 for i in {1..120}; do
  kill -0 "$pid" 2>/dev/null || { echo 'OpenVPN exited during startup'; return 1; }
  if [[ -f $log ]] && grep -q 'Initialization Sequence Completed' "$log"; then return 0; fi
  sleep .25
 done
 echo 'OpenVPN initialization timed out'; return 1
}
wait_ready "$server_pid" "$tmp/server.log"
for cycle in 1 2 3; do
 ip -n "$client" link set vpn-peer up
 ip -n "$client" route replace default via "$gateway"
 pin_transport_route "$client" "$endpoint" "$gateway"
 verify_transport_route "$client" "$endpoint" "$gateway" 0
 verify_transport_route "$client" "$endpoint" "$gateway" "$uid"
 ip netns exec "$client" openvpn --client --disable-dco --dev tun0 --proto tcp-client --remote "$endpoint" "$port" \
  --nobind --remote-cert-tls server --ca "$tmp/ca.crt" --cert "$tmp/client.crt" --key "$tmp/client.key" \
  --data-ciphers AES-256-GCM --persist-tun --pull-filter ignore redirect-gateway --redirect-gateway def1 \
  --verb 3 --log "$tmp/client-$cycle.log" &
 client_pid=$!
 wait_ready "$client_pid" "$tmp/client-$cycle.log"
 userspace_tun "$client"
 verify_transport_route "$client" "$endpoint" "$gateway" 0
 # Force a conflicting main-table route; policy route must still win.
 ip -n "$client" -4 route replace "$endpoint/32" dev tun0
 verify_transport_route "$client" "$endpoint" "$gateway" 0
 ip netns exec "$client" ping -c 2 -W 2 10.77.0.1
 if ip netns exec "$client" ping -c 1 -W 1 "$gateway"; then echo 'FAIL: direct ICMP escaped guard'; exit 1; fi
 # Keep encrypted traffic flowing when the transport is removed.
 ip netns exec "$client" ping -i .1 10.77.0.1 > /dev/null 2>&1 & traffic_pid=$!
 sleep .3
 ip -n "$client" link set vpn-peer down
 # Explicitly remove the pin to exercise the terminal unreachable backup,
 # even on kernels retaining a linkdown route. Main still contains tun0 route.
 ip -n "$client" -4 route del "$endpoint/32" via "$gateway" dev vpn-peer metric 10 table 203 2>/dev/null || true
 if ip -n "$client" -4 route get "$endpoint" >/dev/null 2>&1; then echo 'FAIL: endpoint still has a route after loss of pin'; exit 1; fi
 kill -TERM "$client_pid"
 for i in {1..40}; do kill -0 "$client_pid" 2>/dev/null || break; sleep .25; done
 if kill -0 "$client_pid" 2>/dev/null; then echo 'FAIL: OpenVPN did not exit promptly'; exit 1; fi
 wait "$client_pid"; client_pid=
 kill -TERM "$traffic_pid" 2>/dev/null || true; wait "$traffic_pid" 2>/dev/null || true; traffic_pid=
 if ip -n "$client" link show dev tun0 >/dev/null 2>&1; then echo 'FAIL: TUN device survived client exit'; exit 1; fi
 echo "PASS: encrypted TCP tunnel lifecycle $cycle (DCO disabled)"
done
