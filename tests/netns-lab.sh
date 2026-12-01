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
  counter drop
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
 ip netns exec "$n" nft -n list chain inet vpn_guard output | python3 -c 'import sys;from vpn_apps_security import namespace_sample; ok,c=namespace_sample(sys.stdin.read(),(sys.argv[1],"tcp",443),int(sys.argv[2])); assert ok and c[0]>0 and c[1]>0,c' "198.18.$i.1" "$uid"
 [[ $(ip netns exec "$n" sysctl -n net.ipv6.conf.all.disable_ipv6) == 1 ]]
done
# Lose the first tunnel and deliberately add a reachable fallback route.
ip -n "$a" link set tun0 down
ip -n "$a" route replace 198.19.1.1/32 via 198.18.1.1 dev vpn-peer
if ip netns exec "$a" ping -c1 -W1 198.19.1.1; then echo 'FAIL: fallback leak'; exit 1; fi
ip netns exec "$b" ping -c1 -W1 198.19.2.1
echo 'PASS: actual kernel guard and independent simulated tunnel failure'
# Real tracked launch, marker removal, orphan adoption and selective closure.
# Disposable namespaces only, with a temporary registry and staged root-owned helper.
python3 - "$a" "$b" <<'PY_LAUNCH'
import json, os, pathlib, pwd, shutil, subprocess, sys, tempfile, time
from vpn_apps_instances import tracked_launches, close_tracked_launch, _read_launch, _session_members, LAUNCH_ENV
account=pwd.getpwnam('nobody'); uid=account.pw_uid
first,second=sys.argv[1:]
token='a'*32; other='b'*32; second_token='c'*32
with tempfile.TemporaryDirectory() as temp:
    run=pathlib.Path(temp); run.chmod(0o755); (run/'netns').mkdir()
    shutil.copyfile('vpn_apps_instances.py',run/'vpn_apps_instances.py')
    (run/'vpn_apps_instances.py').chmod(0o644)
    (run/'netns/vpn-apps').symlink_to('/run/netns/'+first)
    (run/'netns/vpn-apps-2').symlink_to('/run/netns/'+second)
    # The original executable exits after forking; its child loses the marker.
    app=run/'markerless-app'
    app.write_text('#!/usr/bin/python3\nimport os\nif os.fork(): os._exit(0)\nos.environ.pop("OPENPARALINK_LAUNCH_ID",None)\nos.execv("/usr/bin/sleep",["sleep","60"])\n')
    app.chmod(0o755)
    code='import pathlib,sys; from vpn_apps_instances import _spawn_session; _spawn_session(int(sys.argv[1]),sys.argv[2],int(sys.argv[3]),sys.argv[4],[],run=pathlib.Path("."))'
    launched=[]
    direct=None
    def launch(namespace,slot,identity):
        # Import staged module; subprocess inherits no captured pipe.
        subprocess.run(['ip','netns','exec',namespace,'/usr/bin/python3','-E','-B','-c',code,str(slot),identity,str(uid),str(app)],cwd=run,check=True,timeout=15,stdin=subprocess.DEVNULL,stdout=subprocess.DEVNULL)
        launched.append((slot,identity))
        return _read_launch(identity,slot,uid,run)
    def members(d):
        return _session_members(d,pathlib.Path('/proc'))
    try:
        a=launch(first,1,token); b=launch(second,2,second_token); unrelated=launch(first,1,other)
        direct=subprocess.Popen(['/usr/bin/sleep','60'],user=uid,group=account.pw_gid,extra_groups=[],start_new_session=True,env={LAUNCH_ENV:token},stdin=subprocess.DEVNULL,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
        deadline=time.monotonic()+10
        while time.monotonic()<deadline:
            rows=members(a)
            if len(rows)==1 and rows[0][2] and pathlib.Path(f'/proc/{rows[0][0]}/comm').read_text().strip()=='sleep': break
            time.sleep(.1)
        else: raise RuntimeError('Orphaned markerless child was not adopted')
        assert (LAUNCH_ENV+'=').encode() not in subprocess.check_output(['/usr/bin/cat',f'/proc/{rows[0][0]}/environ'],user=uid,group=account.pw_gid,extra_groups=[])
        assert {r[0] for r in tracked_launches({token:1,other:1},uid,run=run,strict=True)}=={token,other}
        ui="import os,json,pathlib; from vpn_apps_instances import tracked_launches; print(json.dumps(tracked_launches({'a'*32:1,'b'*32:1},os.getuid(),run=pathlib.Path('.'))))"
        visible=subprocess.check_output(['runuser','-u','nobody','--','/usr/bin/python3','-E','-B','-c',ui],cwd=run,text=True,timeout=10)
        assert {r[0] for r in json.loads(visible)}=={token,other}, 'Unprivileged tray discovery failed'
        close_tracked_launch('vpn-apps',token,uid,run=run)
        assert not tracked_launches({token:1},uid,run=run,strict=True)
        assert not members(a)
        assert direct.poll() is None
        assert tracked_launches({second_token:2},uid,run=run,strict=True)
        assert tracked_launches({other:1},uid,run=run,strict=True)
        close_tracked_launch('vpn-apps-2',second_token,uid,run=run)
        close_tracked_launch('vpn-apps',other,uid,run=run)
        assert direct.poll() is None
    finally:
        if direct is not None and direct.poll() is None:
            direct.terminate(); direct.wait(timeout=5)
        # Only disposable namespaces; all children have a finite lifetime.
        for slot,identity in launched:
            try:
                if tracked_launches({identity:slot},uid,run=run,strict=True):
                    close_tracked_launch('vpn-apps' if slot==1 else 'vpn-apps-2',identity,uid,run=run,grace=2)
            except (OSError,ValueError,RuntimeError): pass
print('PASS: real markerless orphan adoption and selective closure; host and other launches preserved')
PY_LAUNCH
