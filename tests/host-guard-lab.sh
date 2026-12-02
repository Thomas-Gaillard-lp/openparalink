#!/bin/bash
# SPDX-License-Identifier: GPL-3.0-or-later
# Real packet lab. All interfaces, nft rules and routes are in disposable network
# namespaces, NOT the runner's ordinary network namespace. No external traffic.
set -euo pipefail
[[ $EUID == 0 ]] || { echo 'Run as root in a disposable VM'; exit 1; }
cd -- "$(dirname -- "$0")/.."
a=opl-hg-a-$$; b=opl-hg-b-$$; gw=opl-hg-g-$$; sink=opl-hg-s-$$
tmp=$(mktemp -d); created=(); server=''
cleanup(){
 if [[ -n $server ]]; then kill "$server" 2>/dev/null || true; wait "$server" 2>/dev/null || true; fi
 for n in "${created[@]}"; do ip netns del "$n" || true; done
 rm -rf -- "$tmp"
}
trap cleanup EXIT
for n in "$a" "$b" "$gw" "$sink"; do
 ip netns add "$n"; created+=("$n"); ip -n "$n" link set lo up
 # Avoid unrelated IPv6 DAD/router-solicitation packets perturbing the
 # deterministic IPv4 observation-counter fixture.
 ip netns exec "$n" sysctl -qw net.ipv6.conf.all.disable_ipv6=1 net.ipv6.conf.default.disable_ipv6=1
done
for i in 1 2; do
 n=$a; h=vpn-host; base=0; [[ $i == 1 ]] || { n=$b; h=vpn-host-2; base=4; }
 ip -n "$n" link add vpn-peer type veth peer name "$h" netns "$gw"
 ip -n "$n" addr add "10.203.0.$((base+2))/30" dev vpn-peer
 ip -n "$gw" addr add "10.203.0.$((base+1))/30" dev "$h"
 ip -n "$n" link set vpn-peer up; ip -n "$gw" link set "$h" up
 ip -n "$n" route add default via "10.203.0.$((base+1))"
done
ip -n "$gw" link add uplink type veth peer name sinklink netns "$sink"
ip -n "$gw" addr add 198.18.0.1/24 dev uplink
for addr in 2 3 4; do ip -n "$sink" addr add "198.18.0.$addr/24" dev sinklink; done
ip -n "$gw" link set uplink up; ip -n "$sink" link set sinklink up
ip netns exec "$gw" sysctl -qw net.ipv4.ip_forward=1
# The server echoes the observed source. No default route in the sink: NAT must work.
cat > "$tmp/server.py" <<'PY'
import selectors,socket,sys,pathlib
sel=selectors.DefaultSelector()
# Bind each address explicitly. A wildcard UDP socket can reply from the
# interface's primary address rather than the address the client contacted.
# Connected UDP sockets and conntrack correctly reject such a reply.
for address in ('198.18.0.2','198.18.0.3','198.18.0.4'):
 for kind in (socket.SOCK_STREAM,socket.SOCK_DGRAM):
  for port in (443,8443,1194):
   s=socket.socket(socket.AF_INET,kind);s.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1);s.bind((address,port))
   if kind==socket.SOCK_STREAM:s.listen(16)
   sel.register(s,selectors.EVENT_READ,kind)
pathlib.Path(sys.argv[1]).touch()
while True:
 for key,_ in sel.select():
  s=key.fileobj
  if key.data==socket.SOCK_STREAM:
   c,addr=s.accept()
   with c:c.sendall(addr[0].encode())
  else:
   data,addr=s.recvfrom(1024);s.sendto(addr[0].encode(),addr)
PY
cat > "$tmp/client.py" <<'PY'
import socket,sys
host,port,proto,expected=sys.argv[1:]; port=int(port)
try:
 with socket.socket(socket.AF_INET,socket.SOCK_STREAM if proto=='tcp' else socket.SOCK_DGRAM) as s:
  s.settimeout(1.0);s.connect((host,port))
  if proto=='udp':s.send(b'test')
  actual=s.recv(128).decode()
except OSError as exc:
 actual='blocked'
 print(f'{proto} {host}:{port}: {type(exc).__name__}: {exc}',file=sys.stderr)
assert actual==expected,(host,port,proto,expected,actual)
PY
ip netns exec "$sink" python3 "$tmp/server.py" "$tmp/ready" & server=$!
for _ in {1..50}; do [[ -f $tmp/ready ]] && break; sleep .1; done
[[ -f $tmp/ready ]]
install_host(){ ip netns exec "$gw" python3 -c 'import sys;from pathlib import Path;from vpn_apps_host_guard import install,parameters;install(parameters(int(sys.argv[1]),sys.argv[2],sys.argv[3],int(sys.argv[4])),Path(sys.argv[5]))' "$@" "$tmp"; }
check(){
 echo "CHECK $1: $2:$3/$4 expected=$5"
 ip netns exec "$1" python3 "$tmp/client.py" "${@:2}"
}
install_ns(){
 ip netns exec "$1" nft -f - <<RULES
table inet vpn_guard {
 chain output {
  type filter hook output priority 0; policy drop;
  oifname "lo" accept
  oifname "tun0" accept
  oifname "vpn-peer" ip daddr $2 $3 dport $4 meta skuid { 0, 65534 } accept
  counter drop
 }
}
RULES
}
# Prove the fixture responds from every address and port before the guards
# are installed. Host-origin probes do not require forwarding or NAT.
for address in 198.18.0.2 198.18.0.3 198.18.0.4; do
 for port in 443 8443 1194; do
  for proto in tcp udp; do check "$gw" "$address" "$port" "$proto" 198.18.0.1; done
 done
done
# Migrate a real retained v2.6.1 host table and marker without cleanup first.
ip netns exec "$gw" python3 -c 'import sys;from pathlib import Path;from vpn_apps_host_guard import rules,parameters,nft,write_marker,matches;p=parameters(1,"198.18.0.2","tcp",443);nft("-f","-",data=rules(**p,counted=False));write_marker(p,Path(sys.argv[1]));assert matches(p)' "$tmp"
install_host 1 198.18.0.2 tcp 443
# Also migrate the exact counted v2.7.0 observer without discarding ownership.
ip netns exec "$gw" python3 -c 'import sys;from pathlib import Path;from vpn_apps_host_guard import rules,parameters,nft,write_marker,matches;p=parameters(1,"198.18.0.2","tcp",443);nft("-f","-",data="delete table inet opl_host_1\n"+rules(**p,local_observation=False));write_marker(p,Path(sys.argv[1]));assert matches(p)' "$tmp"
install_host 1 198.18.0.2 tcp 443
# Retained v2.7.1 exact observation rules must remain verifiable and replaceable.
ip netns exec "$gw" python3 -c 'import sys;from pathlib import Path;from vpn_apps_host_guard import rules,parameters,nft,write_marker,matches;p=parameters(1,"198.18.0.2","tcp",443);nft("-f","-",data="delete table inet opl_host_1\n"+rules(**p,ipv6_initialization=False));write_marker(p,Path(sys.argv[1]));assert matches(p)' "$tmp"
install_host 1 198.18.0.2 tcp 443
install_host 2 198.18.0.3 udp 1194
install_ns "$a" 198.18.0.2 tcp 443
install_ns "$b" 198.18.0.3 udp 1194
check "$a" 198.18.0.2 443 tcp 198.18.0.1
check "$b" 198.18.0.3 1194 udp 198.18.0.1
# Independently remove the primary guard: host layer alone must block the wrong
# address, port, protocol and the other slot's endpoint, but allow transport.
ip netns exec "$a" nft delete table inet vpn_guard
check "$a" 198.18.0.2 443 tcp 198.18.0.1
check "$a" 198.18.0.4 443 tcp blocked
check "$a" 198.18.0.2 8443 tcp blocked
check "$a" 198.18.0.2 443 udp blocked
check "$a" 198.18.0.3 1194 udp blocked
# Real kernel counter output and no cross-slot counter pollution.
ip netns exec "$gw" python3 - <<'PY_COUNTERS'
from vpn_apps_host_guard import parameters,nft
from vpn_apps_security import host_sample
ok,a=host_sample(nft('-y','list','table','inet','opl_host_1'),parameters(1,'198.18.0.2','tcp',443))
assert ok and a and a['host_blocked_out'][0]>0 and a['transport'][0]>0 and a['unexpected_postrouting']==(0,0) and a['local_control']==(0,0),a
ok,b=host_sample(nft('-y','list','table','inet','opl_host_2'),parameters(2,'198.18.0.3','udp',1194))
assert ok and b and b['host_blocked_out']==(0,0) and b['transport'][0]>0 and b['unexpected_postrouting']==(0,0) and b['local_control']==(0,0),b
print('PASS: independent real kernel counter observations and legacy host guard migration')
PY_COUNTERS
# An administrator's later forwarding denial is not bypassed by OPL's accept.
ip netns exec "$gw" nft -f - <<'RULES'
table inet lab_admin {
 chain lab_forward { type filter hook forward priority 0; policy accept; iifname "vpn-host" drop; }
}
RULES
check "$a" 198.18.0.2 443 tcp blocked
check "$b" 198.18.0.3 1194 udp 198.18.0.1
ip netns exec "$gw" nft delete table inet lab_admin
# Host guard checks again after DNAT. Simulate an existing administrator redirect.
ip netns exec "$gw" nft -f - <<'RULES'
table ip lab_redirect {
 chain lab_pre { type nat hook prerouting priority -100; policy accept; iifname "vpn-host" ip daddr 198.18.0.2 tcp dport 443 dnat to 198.18.0.4; }
}
RULES
check "$a" 198.18.0.2 443 tcp blocked
ip netns exec "$gw" nft delete table ip lab_redirect
# Restore primary and independently remove host protection. A direct leak is
# still denied by the primary, even when the host can route to the destination.
install_ns "$a" 198.18.0.2 tcp 443
ip netns exec "$gw" nft delete table inet opl_host_1
check "$a" 198.18.0.4 443 tcp blocked
check "$b" 198.18.0.3 1194 udp 198.18.0.1
install_host 1 198.18.0.2 tcp 443
# Endpoint replacement revokes old allowances; other slot still works.
ip netns exec "$a" nft delete table inet vpn_guard
install_host 1 198.18.0.4 tcp 8443
check "$a" 198.18.0.2 443 tcp blocked
check "$a" 198.18.0.4 8443 tcp 198.18.0.1
check "$b" 198.18.0.3 1194 udp 198.18.0.1
# Host-origin traffic is outside the owned veth boundary and must be unaffected.
check "$gw" 198.18.0.4 443 tcp 198.18.0.1
echo 'PASS: host guard, independent primary failure, NAT, endpoint changes, administrator forwarding denial and slot independence'
# Exercise actual cleanup with a namespace file descriptor held open.
install_ns "$a" 198.18.0.4 tcp 8443
exec {held}<"/run/netns/$a"
ip -n "$a" link set vpn-peer down
ip netns exec "$gw" python3 -c 'import sys; from vpn_apps_host_guard import detach_pair,pair_state; assert pair_state(1,sys.argv[1])=="present"; detach_pair(1,sys.argv[1]); assert pair_state(1,sys.argv[1])=="absent"; detach_pair(1,sys.argv[1])' "$a"
ip netns exec "$gw" nft list table inet opl_host_1 >/dev/null
ip netns del "$a"
created=("$b" "$gw" "$sink")
# The still-open FD holds the underlying network namespace alive.
ip netns exec "$gw" python3 -c 'import sys; from pathlib import Path; from vpn_apps_host_guard import remove; remove(1,Path(sys.argv[1]))' "$tmp"
if ip netns exec "$gw" nft list table inet opl_host_1 >/dev/null 2>&1; then echo 'Host table unexpectedly remains'; exit 1; fi
check "$b" 198.18.0.3 1194 udp 198.18.0.1
exec {held}<&-
echo 'PASS: explicit veth cleanup with retained namespace reference and independent slot'
