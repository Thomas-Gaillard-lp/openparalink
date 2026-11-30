#!/bin/bash
# SPDX-License-Identifier: GPL-3.0-or-later
# Disposable hosted VM ONLY: three isolated namespaces, no host veth or routes.
# Tests the actual nft guard shape and packet filtering with local veth endpoints.
# The tun0 surrogate is NOT OpenVPN and does not qualify encryption or recovery.
set -euo pipefail
[[ $EUID == 0 ]] || { echo 'Run as root in a disposable VM'; exit 1; }
cd -- "$(dirname -- "$0")/.."
a=opl-lab-a-$$; b=opl-lab-b-$$; sink=opl-lab-s-$$
created=()
cleanup(){
 for n in "${created[@]}"; do ip netns del "$n" || true; done
}
trap cleanup EXIT
for n in "$a" "$b" "$sink"; do ip netns add "$n"; created+=("$n"); ip -n "$n" link set lo up; done
uid=$(id -u nobody)
for i in 1 2; do
 n=$a; [[ $i == 1 ]] || n=$b
 # Direct path and simulated VPN path each terminate in a separate sink subnet.
 ip -n "$n" link add vpn-peer type veth peer name p$i netns "$sink"
 ip -n "$n" link add tun0 type veth peer name t$i netns "$sink"
 ip -n "$n" addr add 198.18.$i.2/24 dev vpn-peer
 ip -n "$sink" addr add 198.18.$i.1/24 dev p$i
 ip -n "$n" addr add 198.19.$i.2/24 dev tun0
 ip -n "$sink" addr add 198.19.$i.1/24 dev t$i
 ip netns exec "$n" sysctl -qw net.ipv6.conf.all.disable_ipv6=1 net.ipv6.conf.default.disable_ipv6=1
 ip netns exec "$n" nft -f - <<RULES
table inet vpn_guard {
 chain output {
  type filter hook output priority 0; policy drop;
  oifname "lo" accept
  oifname "tun0" accept
  oifname "vpn-peer" ip daddr 198.18.$i.1 tcp dport 443 meta skuid { 0, $uid } accept
 }
}
RULES
 ip netns exec "$n" nft -n list chain inet vpn_guard output | python3 vpn_apps_guard.py "198.18.$i.1" tcp 443 "$uid"
 ip -n "$n" link set vpn-peer up; ip -n "$n" link set tun0 up
 ip -n "$sink" link set p$i up; ip -n "$sink" link set t$i up
 ip -n "$n" route add default via 198.18.$i.1 dev vpn-peer
 ip -n "$n" route add 198.19.$i.1/32 dev tun0
 ip netns exec "$n" ping -c1 -W1 "198.19.$i.1"
 if ip netns exec "$n" ping -c1 -W1 "198.18.$i.1"; then echo 'FAIL: direct packet escaped'; exit 1; fi
 [[ $(ip netns exec "$n" sysctl -n net.ipv6.conf.all.disable_ipv6) == 1 ]]
done
# Lose the first tunnel and deliberately add a reachable fallback route.
ip -n "$a" link set tun0 down
ip -n "$a" route replace 198.19.1.1/32 via 198.18.1.1 dev vpn-peer
if ip netns exec "$a" ping -c1 -W1 198.19.1.1; then echo 'FAIL: fallback leak'; exit 1; fi
ip netns exec "$b" ping -c1 -W1 198.19.2.1
echo 'PASS: actual kernel guard and independent simulated tunnel failure'
# Real selective close using existing disposable namespaces, not production paths.
# Map the test namespace handles into a temporary run directory for the helper.
python3 - "$a" "$b" <<'PY_LAUNCH'
import json, os, pathlib, pwd, shutil, subprocess, sys, tempfile, time
from vpn_apps_instances import tracked_launches, close_tracked_launch, LAUNCH_ENV
account=pwd.getpwnam('nobody'); uid=account.pw_uid
first,second=sys.argv[1:]
token='a'*32; other='b'*32
children=[]
with tempfile.TemporaryDirectory() as temp:
    run=pathlib.Path(temp); run.chmod(0o755); (run/'netns').mkdir()
    shutil.copyfile('vpn_apps_instances.py',run/'vpn_apps_instances.py')
    (run/'vpn_apps_instances.py').chmod(0o644)
    (run/'netns/vpn-apps').symlink_to('/run/netns/'+first)
    (run/'netns/vpn-apps-2').symlink_to('/run/netns/'+second)
    def launch(namespace, identity):
        args=['ip','netns','exec',namespace] if namespace else []
        args+=['setpriv','--reuid',str(uid),'--regid',str(account.pw_gid),'--clear-groups','env',f'{LAUNCH_ENV}={identity}','/usr/bin/sleep','60']
        p=subprocess.Popen(args,stdin=subprocess.DEVNULL,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
        children.append(p); return p
    try:
        a=launch(first,token); b=launch(second,token); direct=launch(None,token); unrelated=launch(first,other)
        deadline=time.monotonic()+10
        while time.monotonic()<deadline:
            left=tracked_launches({token:1,other:1},uid,run=run,strict=True)
            right=tracked_launches({token:2},uid,run=run,strict=True)
            if {r[0] for r in left}=={token,other} and right: break
            time.sleep(.1)
        else: raise RuntimeError('Test launch processes were not visible')
        # Verify the same read-only discovery path used by the desktop manager.
        code="import os,json,pathlib; from vpn_apps_instances import tracked_launches; print(json.dumps(tracked_launches({'a'*32:1,'b'*32:1},os.getuid(),run=pathlib.Path('.'))))"
        visible=subprocess.check_output(['runuser','-u','nobody','--','/usr/bin/python3','-E','-B','-c',code],cwd=run,text=True,timeout=10)
        assert {r[0] for r in json.loads(visible)}=={token,other}, 'Unprivileged tray discovery failed'
        close_tracked_launch('vpn-apps',token,uid,run=run)
        a.wait(timeout=5)
        assert all(p.poll() is None for p in (b,direct,unrelated)), 'Unrelated process was closed'
        assert tracked_launches({token:2},uid,run=run,strict=True)
        assert tracked_launches({other:1},uid,run=run,strict=True)
        assert not tracked_launches({token:1},uid,run=run,strict=True)
    finally:
        for p in children:
            if p.poll() is None: p.terminate()
        for p in children:
            try: p.wait(timeout=5)
            except subprocess.TimeoutExpired: p.kill(); p.wait()
print('PASS: real selective pidfd application closure; other slot, host and unrelated launch preserved')
PY_LAUNCH
