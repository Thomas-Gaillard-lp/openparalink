# SPDX-License-Identifier: GPL-3.0-or-later
"""Invoked exclusively by wireguard-lab.sh inside a disposable gateway."""
import json
import os
from pathlib import Path
import subprocess
import sys
import time
import tempfile
from unittest.mock import patch
from contextlib import contextmanager

from vpn_apps_wireguard import parse
from vpn_apps_wireguard_runtime import RuntimeFailure, command, session

SERVER = None
ENDPOINT = '8.26.56.2'
PORT = 51820


def ns(name, *args, data=None):
    return command('ip', 'netns', 'exec', name, *args, data=data)


def ip(name, *args):
    return command('ip', '-n', name, *args)


def ping(name, target, ok=True):
    proc = subprocess.run(['ip', 'netns', 'exec', name, 'ping', '-4', '-c', '1', '-W', '2', target],
                          capture_output=True, timeout=5)
    assert (proc.returncode == 0) == ok, ('ping', name, target, proc.returncode)


def counter(table, chain, last=False):
    raw = json.loads(command('nft', '-j', 'list', 'chain', 'inet', table, chain))
    counts = [expr['counter']['packets'] for obj in raw['nftables']
              for expr in obj.get('rule', {}).get('expr', []) if 'counter' in expr]
    return counts[-1 if last else 0]


def clean():
    assert 'vpn-host' not in [row['ifname'] for row in json.loads(command('ip', '-j', 'link', 'show'))]
    assert 'opl_host_1' not in command('nft', 'list', 'tables')
    for n in ('opl-wg-app-1', 'opl-wg-tx-1'):
        assert not Path('/run/netns', n).exists()
        assert not Path('/etc/netns', n).exists()


def raw_probe(r):
    # AF_PACKET skips the ordinary transport output hook. Host ingress must
    # still reject an unauthorized datagram. The destination is the lab peer.
    host_mac = json.loads(command('ip', '-j', 'link', 'show', 'dev', r.instance.host))[0]['address']
    peer_mac = json.loads(ip(r.transport, '-j', 'link', 'show', 'dev', 'vpn-peer'))[0]['address']
    raw = f"""
import socket, struct
def checksum(data):
    total = sum(struct.unpack('!10H', data))
    while total >> 16:
        total = (total & 65535) + (total >> 16)
    return (~total) & 65535
header = struct.pack('!BBHHHBBH4s4s', 0x45, 0, 32, 0, 0, 64, 17, 0,
                     socket.inet_aton('{r.instance.peer_ip}'), socket.inet_aton('{ENDPOINT}'))
header = header[:10] + struct.pack('!H', checksum(header)) + header[12:]
frame = bytes.fromhex('{host_mac.replace(':','')}{peer_mac.replace(':','')}0800')
with socket.socket(socket.AF_PACKET, socket.SOCK_RAW) as s:
    s.bind(('vpn-peer', 0))
    s.send(frame + header + struct.pack('!HHHH', 45000, 45001, 12, 0) + b'test')
"""
    before = counter(r.table, 'opl_ingress', last=True)
    observed = counter(r.table, 'opl_observe', last=True)
    ns(r.transport, 'python3', '-c', raw)
    assert counter(r.table, 'opl_ingress', last=True) > before
    assert counter(r.table, 'opl_observe', last=True) == observed


@contextmanager
def mixed_openvpn():
    """Real local TLS tunnel in slot 2, independent of managed WireGuard.

    This fixture constructs the legacy veth/guards and runs foreground
    OpenVPN children. It is not a full production controller/import test.
    The enclosing disposable gateway has no Internet route.
    """
    from vpn_apps_instances import Instance
    from vpn_apps_host_guard import install, remove, parameters, matches, exists, marker
    from vpn_apps_guard import guard_matches
    import pwd
    i=Instance(2)
    port=1194
    uid=pwd.getpwnam('nobody').pw_uid
    guard=parameters(2,ENDPOINT,'tcp',port)
    assert not i.namespace().exists() and not exists('opl_host_2') and not marker(2).exists()
    children=[]
    created=False
    with tempfile.TemporaryDirectory() as tmp:
        base=Path(tmp)
        def openssl(*args):
            subprocess.run(['openssl',*args],cwd=base,check=True,capture_output=True,timeout=20)
        def start(name,args):
            log=base/(name+'.log')
            child=subprocess.Popen(args+['--verb','3','--log',str(log)],
                stdin=subprocess.DEVNULL,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
            children.append(child)
            deadline=time.monotonic()+25
            while time.monotonic()<deadline:
                if log.exists() and 'Initialization Sequence Completed' in log.read_text():
                    assert child.poll() is None
                    return child
                if child.poll() is not None:break
                time.sleep(.2)
            raise AssertionError((name,'OpenVPN startup failed',log.read_text() if log.exists() else 'no log'))
        try:
            openssl('req','-x509','-newkey','rsa:2048','-nodes','-days','1','-subj','/CN=OPL-Mixed-CA','-keyout','ca.key','-out','ca.crt')
            for side,usage in (('server','serverAuth'),('client','clientAuth')):
                openssl('req','-new','-newkey','rsa:2048','-nodes','-subj','/CN=OPL-'+side,'-keyout',side+'.key','-out',side+'.csr')
                (base/(side+'.ext')).write_text('basicConstraints=CA:FALSE\nkeyUsage=digitalSignature,keyEncipherment\nextendedKeyUsage='+usage+'\n')
                openssl('x509','-req','-in',side+'.csr','-CA','ca.crt','-CAkey','ca.key','-CAcreateserial','-days','1','-extfile',side+'.ext','-out',side+'.crt')
            command('ip','netns','add',i.name)
            created=True
            command('ip','link','add',i.host,'type','veth','peer','name','vpn-peer')
            command('ip','link','set','vpn-peer','netns',i.name)
            command('ip','addr','add',i.host_ip+'/30','dev',i.host)
            ip(i.name,'addr','add',i.peer_ip+'/30','dev','vpn-peer')
            ns(i.name,'sysctl','-qw','net.ipv6.conf.all.disable_ipv6=1','net.ipv6.conf.default.disable_ipv6=1')
            install(guard)
            spec=f"""table inet vpn_guard {{
 chain output {{
  type filter hook output priority 0; policy drop;
  oifname "lo" accept
  oifname "tun0" accept
  oifname "vpn-peer" ip daddr {ENDPOINT} tcp dport {port} meta skuid {{ 0, {uid} }} accept
  counter drop
 }}
}}
"""
            ns(i.name,'nft','-f','-',data=spec)
            assert guard_matches(ns(i.name,'nft','-n','list','chain','inet','vpn_guard','output'),ENDPOINT,'tcp',port,uid)
            command('ip','link','set',i.host,'up')
            ip(i.name,'link','set','vpn-peer','up')
            ip(i.name,'link','set','lo','up')
            ip(i.name,'route','replace','default','via',i.host_ip)
            common=['--disable-dco','--ca',str(base/'ca.crt'),'--data-ciphers','AES-256-GCM']
            def identity(side):
                return ['--cert',str(base/(side+'.crt')),'--key',str(base/(side+'.key'))]
            start('server',['ip','netns','exec',SERVER,'openvpn','--dev','tun1','--proto','tcp-server','--local',ENDPOINT,'--port',str(port),
                '--server','10.78.0.0','255.255.255.0','--topology','subnet','--dh','none',*common,*identity('server')])
            client=start('client',['ip','netns','exec',i.name,'openvpn','--client','--dev','tun0','--proto','tcp-client','--remote',ENDPOINT,str(port),
                '--nobind','--remote-cert-tls','server','--redirect-gateway','def1',*common,*identity('client')])
            ping(i.name,'10.78.0.1')
            assert matches(guard) and counter('opl_host_2','opl_observe')>0
            yield i,client,guard
        finally:
            for child in reversed(children):
                if child.poll() is None:child.terminate()
                try:child.wait(timeout=5)
                except subprocess.TimeoutExpired:child.kill();child.wait()
            if created:
                command('ip','netns','del',i.name)
                # Namespace deletion removes its veth; remove verifies absence.
                remove(2)
            assert not i.namespace().exists() and not exists('opl_host_2')



def main():
    clean()
    # Generate disposable keys at runtime. Neither private key is passed in
    # argv, written to a report or printed in CI.
    server_private = command('wg', 'genkey').strip()
    client_private = command('wg', 'genkey').strip()
    server_public = command('wg', 'pubkey', data=server_private + '\n').strip()
    client_public = command('wg', 'pubkey', data=client_private + '\n').strip()
    ip(SERVER, 'link', 'add', 'wg0', 'type', 'wireguard')
    ns(SERVER, 'wg', 'setconf', 'wg0', '/dev/stdin', data=f"""[Interface]
PrivateKey = {server_private}
ListenPort = {PORT}
[Peer]
PublicKey = {client_public}
AllowedIPs = 10.77.0.2/32
""")
    ip(SERVER, 'addr', 'add', '10.77.0.1/32', 'dev', 'wg0')
    ip(SERVER, 'link', 'set', 'wg0', 'up')
    ip(SERVER, 'route', 'add', '10.77.0.2/32', 'dev', 'wg0')
    p = parse(f"""[Interface]
PrivateKey = {client_private}
Address = 10.77.0.2/32, 2001:db8::2/128
DNS = 10.77.0.1, 2001:db8::1
[Peer]
PublicKey = {server_public}
AllowedIPs = 0.0.0.0/0, ::/0
Endpoint = {ENDPOINT}:{PORT}
""")
    # Inject failures at representative transitions using the real network
    # operations around them. The context must unwind created resources.
    failures = [
        ('ip', 'netns', 'exec', 'opl-wg-app-1', 'nft', '-f', '-'),
        ('ip', 'netns', 'exec', 'opl-wg-tx-1', 'nft', '-f', '-'),
        ('nft', '-f', '-'),
        ('ip', 'link', 'add', 'vpn-host'),
        ('ip', '-n', 'opl-wg-tx-1', 'link', 'set', 'wg0', 'netns'),
        ('ip', 'netns', 'exec', 'opl-wg-app-1', 'wg', 'setconf'),
        ('ip', '-n', 'opl-wg-app-1', 'link', 'set', 'wg0', 'up'),
    ]
    for prefix in failures:
        triggered = False
        def injecting(*args, data=None):
            nonlocal triggered
            if not triggered and args[:len(prefix)] == prefix:
                triggered = True
                raise RuntimeFailure('injected setup failure')
            return command(*args, data=data)
        with patch('vpn_apps_wireguard_runtime.command', side_effect=injecting):
            try:
                with session(1, p):
                    raise AssertionError('Expected setup failure')
            except RuntimeFailure:
                assert triggered, 'Failure occurred before injected operation'
        clean()
    print('Setup failure rollback verified', flush=True)

    with session(1, p) as r:
        assert r.structure_ok()
        assert ns(r.app, 'cat', '/etc/resolv.conf').strip() == 'nameserver 10.77.0.1'
        # Capture actual outer UDP traffic at the veth while cleartext ICMP
        # traverses the inner interface. The gateway has no external uplink.
        cap = subprocess.Popen(['tcpdump', '-n', '-Q', 'in', '-i', r.instance.host,
                                '-c', '1', 'ip and udp and dst host ' + ENDPOINT + ' and dst port ' + str(PORT)],
                               stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        try:
            time.sleep(.4)
            ping(r.app, '10.77.0.1')
            out, _ = cap.communicate(timeout=6)
            assert cap.returncode == 0 and ENDPOINT in out
        finally:
            if cap.poll() is None:
                cap.kill()
                cap.communicate()
        handshake = ns(r.app, 'wg', 'show', 'wg0', 'latest-handshakes').split()
        assert len(handshake) == 2 and int(handshake[1]) > 0
        assert counter(r.table, 'opl_observe') > 0
        assert counter(r.table, 'opl_observe', last=True) == 0
        print('Kernel handshake, inner IPv4 probe and outer UDP capture verified', flush=True)

        # A simple local DNS responder proves the configured resolver uses the
        # tunnel (valid DNS A response, no external DNS).
        dns_code = """
import socket, struct
with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
    s.bind(('10.77.0.1',53))
    s.settimeout(5)
    query, addr = s.recvfrom(512)
    response = query[:2] + bytes.fromhex('81800001000100000000') + query[12:] + bytes.fromhex('c00c000100010000003c0004c000027b')
    s.sendto(response, addr)
"""
        dns_client = """
import socket
assert 'nameserver 10.77.0.1' in open('/etc/resolv.conf').read()
with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
    s.settimeout(2)
    s.sendto(bytes.fromhex('123401000001000000000000036f706c04746573740000010001'), ('10.77.0.1',53))
    data, addr = s.recvfrom(512)
    assert data[:2] == bytes.fromhex('1234') and data[-4:] == bytes([192,0,2,123])
    assert addr == ('10.77.0.1',53)
"""
        dns = subprocess.Popen(['ip', 'netns', 'exec', SERVER, 'python3', '-c', dns_code])
        try:
            time.sleep(.3)
            ns(r.app, 'python3', '-c', dns_client)
            assert dns.wait(timeout=6) == 0
        finally:
            if dns.poll() is None:
                dns.kill()
                dns.wait()
        raw_probe(r)
        ping(r.transport, ENDPOINT, False)
        ping(r.app, r.instance.host_ip, False)
        # IPv6 is deliberately unavailable, not a fallback.
        assert subprocess.run(['ip', 'netns', 'exec', r.app, 'ping', '-6', '-c', '1', '-W', '1', '2606:4700:4700::1111'],
                              capture_output=True, timeout=5).returncode != 0
        ip(r.app, 'route', 'del', 'default')
        assert not r.structure_ok()
        ping(r.app, '10.77.0.1', False)
        ip(r.app, 'route', 'add', 'default', 'dev', 'wg0')
        ns(r.app, 'wg', 'set', 'wg0', 'peer', server_public, 'endpoint', ENDPOINT + ':51821')
        assert not r.structure_ok()
        ping(r.app, '10.77.0.1', False)
        ns(r.app, 'wg', 'set', 'wg0', 'peer', server_public, 'endpoint', ENDPOINT + ':' + str(PORT))
        assert r.structure_ok()
        ping(r.app, '10.77.0.1')
        print('DNS, host ingress, IPv6, tunnel route loss and endpoint mismatch verified', flush=True)
    clean()
    # Exercise the production managed lifecycle, standard slot names and root
    # session anchor in exactly the same isolated gateway. No desktop daemon
    # or real firewall service is contacted by this fixture.
    from vpn_apps_wireguard_managed import connect, disconnect, read_state, verified
    from vpn_apps_instances import Instance, session_report, slot_reserved
    with tempfile.TemporaryDirectory() as tmp, \
            patch('vpn_apps_wireguard_managed.PERSIST',Path(tmp)), \
            patch('vpn_apps_wireguard_managed.profile_for',return_value=p), \
            patch('vpn_apps_wireguard_managed.shutil_which',return_value=None), \
            patch('vpn_apps_wireguard_managed.finish_monitor'), \
            mixed_openvpn() as (legacy,legacy_client,legacy_guard):
        from vpn_apps_host_guard import matches
        other=legacy.name
        original=Path('/run/netns',other).stat().st_ino
        resident=None
        try:
            connect(1,'Lab',PORT,'start-new',65534)
            i=Instance(1)
            before=read_state(1)
            session_data=session_report(1)
            assert slot_reserved(1) and session_data['technology']=='wireguard'
            assert verified(1,session_data)
            ping(i.name,'10.77.0.1')
            ping(other,'10.78.0.1')
            assert matches(legacy_guard)
            # Real managed measurement paths, not only the experimental lab.
            import vpn_apps_performance as performance
            from vpn_apps_measurements import session_token, verified as measurements_verified
            from vpn_apps_inspect import capture_command, Pcap, classify
            import re, selectors, signal
            token=session_token(1)
            assert token and token.tunnel=='wg0' and measurements_verified(token)
            with patch.object(performance,'TARGET','10.77.0.1'):
                assert performance.ping(True,token.tunnel)['status']=='reply'
            counters=performance.peer_metrics(i.name)
            assert counters and counters['handshake_seen'] and counters['rx_bytes']>0 and counters['tx_bytes']>0
            assert set(counters)=={'handshake_seen','handshake_age_s','rx_bytes','tx_bytes'}
            # Capture the production fixed commands at the two actual boundaries.
            captures={}; readiness={}
            try:
                for point in ('tunnel','veth'):
                    child=subprocess.Popen(capture_command(1,point,30,token.technology),
                        stdout=subprocess.PIPE,stderr=subprocess.PIPE,start_new_session=True)
                    captures[point]=child
                    with selectors.DefaultSelector() as sel:
                        sel.register(child.stderr,selectors.EVENT_READ)
                        deadline=time.monotonic()+5
                        notes=b''
                        while b'listening on' not in notes and time.monotonic()<deadline:
                            if sel.select(.2):
                                chunk=os.read(child.stderr.fileno(),4096)
                                if not chunk:break
                                notes+=chunk
                        assert b'listening on' in notes,(point,notes)
                        readiness[point]=notes
                ping(i.name,'10.77.0.1')
                ping(i.name,'10.77.0.1')
                # Wait for actual decoded records on BOTH pipes before stopping.
                # A fixed sleep races libpcap buffering and runner scheduling.
                def match(point,packet):
                    if point=='tunnel':
                        return packet['protocol']=='ICMP' and '10.77.0.1' in (packet['src'],packet['dst'])
                    return classify(point,packet,token.endpoint,i.peer_ip)=='Endpoint match (out)'
                parsers={point:Pcap() for point in captures}
                matched=set()
                with selectors.DefaultSelector() as sel:
                    for point,child in captures.items():
                        sel.register(child.stdout,selectors.EVENT_READ,point)
                    deadline=time.monotonic()+8
                    while len(matched)<len(captures) and time.monotonic()<deadline:
                        for key,_ in sel.select(.2):
                            point=key.data
                            chunk=os.read(key.fd,8192)
                            if not chunk:
                                sel.unregister(key.fileobj)
                                continue
                            for _,_,packet in parsers[point].feed(chunk):
                                if match(point,packet):
                                    matched.add(point)
                        if not sel.get_map():break
                # Stop and collect statistics even when a boundary failed.
                for child in captures.values():
                    if child.poll() is None:child.send_signal(signal.SIGINT)
                diagnostics={}
                for point,child in captures.items():
                    _,err=child.communicate(timeout=6)
                    diagnostics[point]=readiness[point]+err
                    assert re.search(rb'[0-9]+ packets? dropped by kernel',diagnostics[point]),(point,diagnostics[point])
                assert matched==set(captures),(matched,diagnostics)
            finally:
                for child in captures.values():
                    if child.poll() is None:
                        child.terminate()
                        try:child.communicate(timeout=5)
                        except subprocess.TimeoutExpired:child.kill();child.communicate()
            print('Managed latency probe, key-free peer metrics and actual capture boundaries verified',flush=True)
            assert ns(i.name,'cat','/etc/resolv.conf').strip() == 'nameserver 10.77.0.1'
            assert 'hosts: files dns' in ns(i.name,'cat','/etc/nsswitch.conf')
            # Attempt a second new connection in an occupied slot.
            try:
                connect(1,'Lab',PORT,'start-new',65534)
                raise AssertionError('Occupied slot was accepted')
            except RuntimeFailure:
                pass
            resident=subprocess.Popen(['ip','netns','exec',i.name,'python3','-c',
                'import os; os.setgroups([]); os.setgid(65534); os.setuid(65534); os.execl("/usr/bin/sleep","sleep","120")'],
                stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
            for _ in range(50):
                if resident.poll() is not None:
                    raise AssertionError('Resident application exited')
                if Path(f'/proc/{resident.pid}').stat().st_uid==65534:
                    break
                time.sleep(.02)
            else:
                raise AssertionError('Resident application did not drop privileges')
            connect(1,'Lab',PORT,'start',65534)
            assert resident.poll() is None
            after=read_state(1)
            assert before['owned']==after['owned']
            assert before['pid']!=after['pid']
            assert session_token(1)!=token and not measurements_verified(token)
            assert verified(1,session_report(1))
            ping(i.name,'10.77.0.1')
            ip(i.name,'link','set','wg0','down')
            assert not verified(1)
            assert not measurements_verified(session_token(1))
            ping(i.name,'10.77.0.1',False)
            ping(other,'10.78.0.1')
            assert matches(legacy_guard)
            disconnect(1)
            assert resident.wait(timeout=5)!=0
            assert not slot_reserved(1)
            assert not Path('/run/netns',i.name).exists()
            assert not Path('/etc/netns',i.name).exists()
            assert not Path('/run/netns','opl-wg-tx-1').exists()
            assert not (Path(tmp)/(i.name+'-owned')).exists()
            assert Path('/run/netns',other).stat().st_ino==original
            clean()
            ping(other,'10.78.0.1')
            assert matches(legacy_guard)
            # Reverse the failure: stop the independent OpenVPN child while
            # WireGuard is active again. Its peer and guards must stay intact.
            connect(1,'Lab',PORT,'start-new',65534)
            legacy_client.terminate()
            legacy_client.wait(timeout=10)
            ping(other,'10.78.0.1',False)
            assert matches(legacy_guard)
            assert verified(1,session_report(1))
            ping(i.name,'10.77.0.1')
            disconnect(1)
            clean()
            print('Real mixed OpenVPN/WireGuard isolation in both failure directions verified',flush=True)
            print('Managed connect, same-slot reconnect, guard failure and disconnect verified',flush=True)
        finally:
            if resident is not None and resident.poll() is None:
                resident.terminate()
                resident.wait(timeout=5)
            if slot_reserved(1):
                disconnect(1,close=False)
    print('WireGuard kernel lab completed', flush=True)


if __name__ == '__main__':
    SERVER = sys.argv[1]
    main()
