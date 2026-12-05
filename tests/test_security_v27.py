# SPDX-License-Identifier: GPL-3.0-or-later
import os
import json
import pathlib
import struct
import tempfile
import unittest
from unittest.mock import patch
from vpn_apps_guard import guard_matches
import vpn_apps_host_guard as host
import vpn_apps_security as security
import vpn_apps_inspect as inspect

ENDPOINT=('198.18.0.2','tcp',443)
NS='''table inet vpn_guard {
 chain output {
  type filter hook output priority filter; policy drop;
  oifname "lo" accept
  oifname "tun0" accept
  oifname "vpn-peer" ip daddr 198.18.0.2 tcp dport 443 meta skuid { 0, 989 } accept
  counter packets 12 bytes 720 drop
 }
}'''

class Counters(unittest.TestCase):
    def setUp(self):self.p=host.parameters(1,*ENDPOINT)
    def text(self):
        text=host.rules(**self.p)
        # Mimic real nft output with distinct counters in each rule.
        values=iter(range(1,12))
        import re
        return re.sub(r'\bcounter\b',lambda _:f'counter packets {(n:=next(values))} bytes {n*60}',text)
    def test_namespace_legacy_and_counted(self):
        self.assertEqual(security.namespace_sample(NS,ENDPOINT,989),(True,(12,720)))
        self.assertEqual(security.namespace_sample(NS.replace('  counter packets 12 bytes 720 drop\n',''),ENDPOINT,989),(True,None))
    def test_namespace_verdict_not_relaxed(self):
        for change in (NS.replace('720 drop','720 accept'),NS.replace('policy drop','policy accept'),NS.replace('989','1000'),NS.replace('counter packets','counter packets 0 bytes 0 accept\n counter packets')):
            self.assertEqual(security.namespace_sample(change,ENDPOINT,989),(False,None))
    def test_host_exact_counts(self):
        ok,c=security.host_sample(self.text(),self.p)
        self.assertTrue(ok);self.assertEqual(c,dict(host_blocked_out=(6,360),host_blocked_in=(4,240),transport=(5,300),unexpected_postrouting=(11,660),local_control=(40,2400)))
    def test_host_legacy_rules_accepted_no_fake_zero(self):
        self.assertEqual(security.host_sample(host.rules(**self.p,counted=False),self.p),(True,None))
    def test_v270_counter_migration_without_false_zero(self):
        import re
        values=iter(range(1,7))
        text=re.sub(r'\bcounter\b',lambda _:f'counter packets {(n:=next(values))} bytes {n*60}',host.rules(**self.p,local_observation=False))
        ok,c=security.host_sample(text,self.p)
        self.assertTrue(ok);self.assertIsNone(c['local_control']);self.assertEqual(c['unexpected_postrouting'],(6,360))
        with patch.object(host,'nft',return_value=text):self.assertTrue(host.matches(self.p))
    def test_local_control_is_narrow_and_observation_only(self):
        new=host.rules(**self.p);old=host.rules(**self.p,local_observation=False)
        local=[line for line in new.splitlines() if 'iifname "vpn-host" oifname "vpn-host"' in line]
        self.assertEqual(len(local),5)
        self.assertTrue(all('counter return' in line and 'accept' not in line for line in local))
        self.assertIn('ip saddr 10.203.0.1 ip daddr 224.0.0.22 ip ttl 1 igmp type membership-report-v3',local[0])
        self.assertIn('ip6 saddr fe80::/10 ip6 daddr ff02::16 ip6 hoplimit 1 icmpv6 type mld2-listener-report',local[1])
        self.assertIn('ip6 saddr fe80::/10 ip6 daddr ff02::2 ip6 hoplimit 255 icmpv6 type nd-router-solicit',local[2])
        self.assertIn('ip6 saddr :: ip6 daddr ff02::16 ip6 hoplimit 1 icmpv6 type mld2-listener-report',local[3])
        self.assertIn('ip6 saddr :: ip6 daddr ff02::1:ff00:0/104 ip6 hoplimit 255 icmpv6 type nd-neighbor-solicit icmpv6 code 0',local[4])
        self.assertEqual('\n'.join(line for line in new.splitlines() if line not in local)+'\n',old)
        self.assertEqual('\n'.join(line for line in new.splitlines() if line not in local[3:])+'\n',host.rules(**self.p,ipv6_initialization=False))
        other=host.rules(**dict(self.p,slot=5));self.assertIn('iifname "vpn-host-5" oifname "vpn-host-5" ip saddr 10.203.0.17',other)
    def test_v271_counter_migration(self):
        import re
        values=iter(range(1,10))
        text=re.sub(r'\bcounter\b',lambda _:f'counter packets {(n:=next(values))} bytes {n*60}',host.rules(**self.p,ipv6_initialization=False))
        ok,c=security.host_sample(text,self.p)
        self.assertTrue(ok);self.assertEqual(c['local_control'],(21,1260));self.assertEqual(c['unexpected_postrouting'],(9,540))
        with patch.object(host,'nft',return_value=text):self.assertTrue(host.matches(self.p))
    def test_ipv6_initialization_observation_mutations_rejected(self):
        for old,new in (('ip6 saddr :: ','ip6 saddr ::/0 '),('ff02::1:ff00:0/104','ff02::/16'),('icmpv6 code 0','icmpv6 code 1'),('nd-neighbor-solicit','nd-neighbor-advert'),('oifname "vpn-host"','oifname "eth0"')):
            self.assertEqual(security.host_sample(self.text().replace(old,new),self.p),(False,None))
    def test_modified_host_observer_or_guard_rejected(self):
        for text in (self.text().replace('bytes 60 drop','bytes 60 accept'),self.text().replace('priority 98','priority 97'),self.text().replace('counter packets 11 bytes 660','accept'),self.text().replace('ip6 hoplimit 255','ip6 hoplimit 254'),self.text().replace('tcp dport 443','tcp dport 8443')):
            self.assertEqual(security.host_sample(text,self.p),(False,None))
    def test_counter_values_are_not_verdicts(self):
        with patch.object(host,'nft',return_value=self.text()):self.assertTrue(host.matches(self.p))
        with patch.object(host,'nft',return_value=self.text().replace('icmpv6 code 0','icmpv6 code no-route')):self.assertTrue(host.matches(self.p))
        with patch.object(host,'nft',return_value=host.rules(**self.p,counted=False)):self.assertTrue(host.matches(self.p))
    @unittest.skipUnless(os.geteuid()==0,'root fixture')
    def test_status_ownership_freshness_identity_and_no_addresses(self):
        with tempfile.TemporaryDirectory() as t:
            path=pathlib.Path(t);session=dict(pid=123,identity='12345',started=1,address='198.18.0.2')
            c={k:(1,60) for k in security.KEYS}
            security.publish(1,session,dict(namespace_ok=True,host_ok=True,counters=c),path)
            status=security.path_for(1,path);text=status.read_text();self.assertNotIn(session['address'],text)
            now=json.loads(text)['checked'];self.assertIsNotNone(security.read_sample(1,session,path,now))
            self.assertIsNone(security.read_sample(1,dict(session,started=2),path,now))
            self.assertIsNone(security.read_sample(1,session,path,now+66))
            status.chmod(0o666);self.assertIsNone(security.read_sample(1,session,path,now))
    def test_missing_counter_report_never_zero(self):
        self.assertEqual(security.namespace_sample(NS.replace(' packets 12 bytes 720',''),ENDPOINT,989),(True,None))


def ipv4(src=b'\x0a\xcb\x00\x02',dst=b'\xc6\x12\x00\x02',frag=0,proto=6):
    b=bytearray(24);b[0]=0x45;b[2:4]=struct.pack('!H',24);b[6:8]=struct.pack('!H',frag);b[9]=proto;b[12:16]=src;b[16:20]=dst;b[20:24]=struct.pack('!HH',40000,443);return bytes(b)

def pcap(packet,link=101,endian='<',snap=96):
    return struct.pack(endian+'IHHIIII',0xa1b2c3d4,2,4,0,0,snap,link)+struct.pack(endian+'IIII',1,250000,len(packet),len(packet))+packet

class Inspection(unittest.TestCase):
    def test_split_stream_both_endiannesses(self):
        for endian in ('<','>'):
            p=inspect.Pcap();data=pcap(ipv4(),endian=endian);rows=[]
            for i in range(0,len(data),3):rows.extend(p.feed(data[i:i+3]))
            self.assertEqual(len(rows),1);self.assertEqual(rows[0][0],1.25);self.assertEqual(rows[0][2]['dport'],443)
    def test_ethernet_vlan_arp_and_fragments(self):
        vlan=b'\x00'*12+b'\x81\x00\x00\x01\x08\x00'
        self.assertEqual(inspect.decode(1,vlan+ipv4())['src'],'10.203.0.2')
        self.assertEqual(inspect.decode(1,b'\x00'*12+b'\x08\x06')['protocol'],'ARP')
        self.assertIsNone(inspect.decode(101,ipv4(frag=1))['dport'])
    def test_ipv6_and_truncation(self):
        b=bytearray(44);b[0]=0x60;b[6]=17;b[23]=1;b[39]=2;b[40:]=struct.pack('!HH',53,5353)
        d=inspect.decode(101,bytes(b));self.assertEqual((d['src'],d['dst'],d['sport']),('::1','::2',53))
        self.assertIsNone(inspect.decode(101,bytes(b[:40]))['sport'])
    def test_malformed_pcap_rejected(self):
        for data in (b'X'*24,pcap(ipv4(),link=999),pcap(ipv4(),snap=97),pcap(ipv4(),snap=10),b'X'*131073):
            with self.assertRaises(ValueError):list(inspect.Pcap().feed(data))
    def test_no_payload_or_inferred_app(self):
        packet=ipv4()+b'secret.example';row=inspect.decode(101,packet)
        self.assertNotIn('secret',json.dumps(row));self.assertNotIn('app',row)
        self.assertEqual(inspect.classify('veth',row,ENDPOINT,'10.203.0.2'),'Endpoint match (out)')
        self.assertEqual(inspect.classify('veth',row,('198.18.0.3','tcp',443),'10.203.0.2'),'Unexpected on veth (out)')
        self.assertEqual(inspect.classify('tunnel',row,ENDPOINT,'10.203.0.2'),'Tunnel')
    def test_scope_and_duration_bounded(self):
        self.assertIn('vpn-host-8',inspect.capture_command(8,'veth'))
        self.assertIn('wg0',inspect.capture_command(8,'tunnel',30,'wireguard'))
        self.assertNotIn('tun0',inspect.capture_command(8,'tunnel',30,'wireguard'))
        self.assertIn('vpn-host-8',inspect.capture_command(8,'veth',30,'wireguard'))
        with self.assertRaises(ValueError):inspect.capture_command(1,'tunnel',30,'invalid')
        self.assertEqual(inspect.capture_command(2,'tunnel')[:4],['ip','netns','exec','vpn-apps-2'])
        for slot,point in ((9,'veth'),(1,'any')):
            with self.assertRaises(ValueError):inspect.capture_command(slot,point)
        with self.assertRaises(ValueError):inspect.inspect(1,3600)
        with patch.object(inspect,'session_token',return_value=None),self.assertRaises(ValueError):inspect.inspect(1,30)
    def test_live_capture_disables_input_and_output_batching(self):
        for technology in ('openvpn','wireguard'):
            for point in ('tunnel','veth'):
                args=inspect.capture_command(1,point,30,technology)
                self.assertIn('--immediate-mode',args)
                self.assertIn('-U',args)
                self.assertIn('-p',args)
                self.assertEqual(args[args.index('-s')+1],'96')
                self.assertEqual(args[args.index('-w')+1],'-')

    def test_invalid_guard_blocks_capture(self):
        with patch.object(inspect,'session_token',return_value=(1,2,3)),patch.object(inspect,'verified',return_value=False),patch.object(inspect.subprocess,'Popen') as launch:
            with self.assertRaises(ValueError):inspect.inspect(1,30)
            launch.assert_not_called()

# Exercise the actual streaming worker with real child processes and pipes,
# without packet-capture privileges or network changes. Kernel capture uses
# separate real-netns CI fixtures.
class WorkerIntegration(unittest.TestCase):
    @unittest.skipUnless(os.geteuid()==0,'root fixture')
    def run_worker(self, limit, cancel, technology="openvpn"):
        import subprocess,sys,selectors,time
        with tempfile.TemporaryDirectory() as t:
            tmp=pathlib.Path(t)
            fixture=tmp/'fake_capture.py'
            fixture.write_text('''import sys,signal,time,base64

def stop(*_):
 print('0 packets dropped by kernel',file=sys.stderr,flush=True);sys.exit(0)
signal.signal(signal.SIGINT,stop)
sys.stdout.buffer.write(base64.b64decode(sys.argv[1]));sys.stdout.buffer.flush()
while True:time.sleep(.1)
''')
            import base64
            payload=base64.b64encode(pcap(ipv4())).decode()
            driver='''import sys,pathlib
import vpn_apps_inspect as m
m.RUN=pathlib.Path(sys.argv[1]);m.MAX_PACKETS=int(sys.argv[2])
from vpn_apps_measurements import Token
m.session_token=lambda *a:Token(1,123,'12345',1,(1,456),(1,457),'Lab','198.18.0.2','udp' if sys.argv[5]=='wireguard' else 'tcp',443,sys.argv[5])
m.verified=lambda *a:True
m.capture_command=lambda *a:[sys.executable,sys.argv[3],sys.argv[4]]
m.inspect(1,30)
'''
            proc=subprocess.Popen([sys.executable,'-c',driver,t,str(limit),str(fixture),payload,technology],stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.PIPE)
            sel=selectors.DefaultSelector();sel.register(proc.stdout,selectors.EVENT_READ)
            records=[];buf=b'';deadline=time.monotonic()+12;sent=False
            try:
                while time.monotonic()<deadline:
                    if not sel.select(.2):continue
                    chunk=os.read(proc.stdout.fileno(),8192)
                    if not chunk:break
                    buf+=chunk
                    while b'\n' in buf:
                        line,buf=buf.split(b'\n',1);records.append(json.loads(line))
                    if cancel and not sent and sum(x['type']=='packet' for x in records)>=2:
                        proc.stdin.write(b'x');proc.stdin.flush();sent=True
                self.assertEqual(proc.wait(timeout=3),0,proc.stderr.read(8192))
                ends=[x for x in records if x['type']=='end'];self.assertEqual(len(ends),1,records)
                if cancel:self.assertEqual(ends[0]['kernel_dropped'],{'tunnel':0,'veth':0})
                return records,ends[0]
            finally:
                sel.close()
                if proc.poll() is None:proc.terminate();proc.wait(timeout=10)
                for pipe in (proc.stdin,proc.stdout,proc.stderr):pipe.close()
    def test_worker_stops_at_packet_limit(self):
        rows,end=self.run_worker(1,False)
        self.assertEqual(end['reason'],'Packet limit reached');self.assertEqual(end['count'],1);self.assertTrue(end['incomplete'])
    def test_worker_cancellation_and_kernel_statistics(self):
        rows,end=self.run_worker(20000,True)
        self.assertEqual(end['reason'],'Stopped by user');self.assertEqual(end['count'],2)
        self.assertEqual({x['point'] for x in rows if x['type']=='packet'},{'tunnel','veth'})

    def test_wireguard_worker_cancellation(self):
        rows,end=self.run_worker(20000,True,'wireguard')
        self.assertEqual(end['reason'],'Stopped by user')
        self.assertEqual({x['point'] for x in rows if x['type']=='packet'},{'tunnel','veth'})
