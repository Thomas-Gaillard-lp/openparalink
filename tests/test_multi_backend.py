# SPDX-License-Identifier: GPL-3.0-or-later
"""Run the actual Bash controller against a hermetic simulated Linux network.
No host namespace, firewall, process, or real OpenVPN is modified.
"""
import json,os,pathlib,re,subprocess,tempfile,unittest
ROOT=pathlib.Path(__file__).resolve().parents[1]
MOCK=r'''#!/usr/bin/python3
import json,os,pathlib,sys,time
root=pathlib.Path(os.environ['FAKE_ROOT']); run=root/'run'; proc=root/'proc'; statepath=root/'state.json'; s=json.loads(statepath.read_text()); a=sys.argv[1:]; cmd=pathlib.Path(sys.argv[0]).name
s['calls'].append([cmd]+a)
def save():
 tmp=statepath.with_name(f"state-{os.getpid()}.tmp");tmp.write_text(json.dumps(s));os.replace(tmp,statepath)
def done(rc=0):save();sys.exit(rc)
def arg(key):return a[a.index(key)+1]
def namespace(n):return run/'netns'/n
def processes(n):
 return [p.name for p in proc.iterdir() if (p/'ns/net').exists() and (p/'ns/net').stat().st_ino==namespace(n).stat().st_ino]
def create_process(n,pid,exe):
 p=proc/str(pid);(p/'ns').mkdir(parents=True);os.link(namespace(n),p/'ns/net');(p/'exe').symlink_to(exe);(p/'stat').write_text(str(pid)+' (openvpn) '+' '.join(['S']+['0']*18+[str(pid+8000)]))
if cmd=='ip':
 if a[:2]==['netns','add']:namespace(a[2]).touch();s['ns'][a[2]]={};done()
 if a[:2]==['netns','del']:namespace(a[2]).unlink();s['ns'].pop(a[2],None);done()
 if a[:2]==['netns','pids']:
  print('\n'.join(processes(a[2])) if namespace(a[2]).exists() else '');done()
 if a[:2]==['link','show']:done(0 if a[2] in s['host'] else 1)
 if a[:2]==['link','add']:s['host'][a[2]]='';done()
 if a[:2]==['link','del']:s['host'].pop(a[2],None);done()
 if a[:2]==['addr','add']:s['host'][a[-1]]=a[2];done()
 if a[:4]==['-4','-j','route','show']:print(json.dumps([{'dst':v} for v in s['host'].values() if v]));done()
 if a[:4]==['-4','-o','addr','show']:print('1: host inet '+s['host'][a[-1]]+' scope global');done()
 if a[0]=='-n':
  n=a[1]
  if a[2:4]==['addr','add']:s['ns'][n]['peer']=a[4]
  if a[2:5]==['link','set','vpn-peer']:s['ns'][n]['peer_up']=a[-1]=='up'
  if a[2:6]==['-4','-o','addr','show']:print('1: vpn-peer inet '+s['ns'][n]['peer']+' scope global')
  if a[2:6]==['-4','route','replace','unreachable']:
   s['ns'][n]['fallback']=a[6]
  if a[2:5]==['-4','route','flush']:s['ns'][n].pop('pin',None);s['ns'][n].pop('fallback',None)
  if a[2:5]==['-4','route','replace'] and 'via' in a:
   if s.get('fail_pin')==n:done(1)
   s['ns'][n]['pin']={'endpoint':a[5],'gateway':arg('via')}
  if a[2:5]==['-4','rule','add']:s['ns'][n]['policy']=True
  if a[2:6]==['-4','-j','route','get']:
   pin=s['ns'][n].get('pin',{});valid=s['ns'][n].get('policy') and pin.get('endpoint')==a[6]+'/32' and not s.get('bad_route')==n and not (s.get('bad_route_after_start')==n and s['ns'][n].get('vpn_pid'))
   print(json.dumps([{'dev':'vpn-peer' if valid else 'tun0','gateway':pin.get('gateway')}]))
  if a[2:6]==['-d','-j','link','show']:
   if not s['ns'][n].get('vpn_pid') or not (proc/str(s['ns'][n]['vpn_pid'])).exists():done(1)
   print(json.dumps([{'linkinfo':{'info_kind':'ovpn' if s.get('dco_interface')==n else 'tun'}}]));done()
  if a[2:4]==['link','show'] and a[-1]=='tun0':done(0 if s['ns'][n].get('vpn_pid') and (proc/str(s['ns'][n]['vpn_pid'])).exists() else 1)
  done()
 if a[:2]==['netns','exec']:
  n=a[2]; sub=a[3:]; assert namespace(n).exists()
  if sub[0]=='nft':
   if '-f' in sub:s['ns'][n]['guard']=sys.stdin.read().split('table inet vpn_guard {',1)[-1];s['ns'][n]['guard']='table inet vpn_guard {'+s['ns'][n]['guard'];done()
   if 'list' in sub:
    if 'guard' not in s['ns'][n]:done(1)
    print(s['ns'][n]['guard'].replace('priority 0;', 'priority filter;'));done()
  if sub[0]=='openvpn':
   if s.get('fail_server') and s['fail_server'] in pathlib.Path(arg('--config')).read_text():
    pathlib.Path(arg('--log')).write_text('AUTH_FAILED\n');done()
   s['nextpid']+=1;pid=s['nextpid'];create_process(n,pid,'/usr/sbin/openvpn');s['ns'][n]['vpn_pid']=pid;s['ns'][n]['config']=pathlib.Path(arg('--config')).read_text();pathlib.Path(arg('--writepid')).write_text(str(pid)+'\n');pathlib.Path(arg('--log')).write_text('Initialization Sequence Completed\n');done()
  if sub[0]=='/usr/bin/python3' and 'launch-session' in sub:
   index=sub.index('launch-session');exe=sub[index+4];s['nextpid']+=1;pid=s['nextpid'];create_process(n,pid,exe);s['launches'].append([n,exe,pid]);done()
  if sub[0]=='runuser':
   s['nextpid']+=1;pid=s['nextpid'];create_process(n,pid,sub[-1]);s['launches'].append([n,sub[-1],pid]);done()
 done()
if cmd=='firewall-cmd':
 if '--state' in a:done(1 if s.get('no_firewalld') else 0)
 if any('query-' in x for x in a):done(1)
 done()
if cmd=='nmcli':
 if 'show' in a:print('wifi')
 done()
if cmd=='ufw':
 if a==['status']:print('Status: active' if s.get('ufw_active') else 'Status: inactive');done()
 done(1)
if cmd=='sysctl':
 if '-n' in a:print('0' if s.get('forward_disabled') else '1')
 done()
if cmd=='id':print('989' if '-u' in a else 'testuser');done()
if cmd=='vpn-apps-locations':
 location=a[1]; address={'Milano':'195.86.6.249','Marseille':'149.102.245.129','UDP':'146.70.182.34'}[location];protocol='udp' if location=='UDP' else 'tcp';port=1194 if protocol=='udp' else 443
 if a[0]=='endpoint':print(address,protocol,port)
 elif a[0]=='runtime-config':pathlib.Path(a[2]).write_text(f'remote {address} {a[3]}\nproto {protocol}\n')
 done()
if cmd=='vpn-apps-monitor':
 slot=int(os.environ['VPN_APPS_SLOT']); n='vpn-apps' if slot==1 else f'vpn-apps-{slot}'
 if a[0]=='--initial':
  pid=int(a[1]);(run/(n+'-health.json')).write_text(json.dumps(dict(slot=slot,pid=pid,identity=str(pid+8000),server=a[2],checked=time.monotonic(),ok=True,ip='205.147.30.'+str(slot))))
  print('Tunnel initialized; application DNS and HTTPS verified')
 elif a[0]=='--check':print('205.147.30.'+str(slot))
 done()
if cmd=='vpn_apps_host_guard.py':
 slot=int(a[1]); guards=s.setdefault('host_guards',{}); key=str(slot)
 if a[0]=='install':
  if s.get('fail_host_guard')==slot:done(1)
  guards[key]=a[2:];done()
 if a[0]=='verify':
  data=json.loads(pathlib.Path(a[2]).read_text());done(0 if guards.get(key)==[data['address'],data['protocol'],str(data['port'])] else 1)
 if a[0]=='reclaimable':done(1 if s.get('foreign_guard')==slot else 0)
 if a[0] in ('pair-state','idle-pair-state','detach'):
  n='vpn-apps' if slot==1 else f'vpn-apps-{slot}'; h='vpn-host' if slot==1 else f'vpn-host-{slot}'
  if s.get('foreign_pair')==slot:done(1)
  host_present=h in s['host'];peer_present='peer' in s['ns'][n]
  if host_present!=peer_present:done(1)
  if a[0] in ('idle-pair-state','detach') and host_present and s['ns'][n].get('peer_up'):done(1)
  if a[0] in ('pair-state','idle-pair-state'):print('present' if host_present else 'absent');done()
  if processes(n) or s.get('fail_detach')==slot:done(1)
  s['host'].pop(h,None);s['ns'][n].pop('peer',None);done()
 if a[0]=='remove':
  h='vpn-host' if slot==1 else f'vpn-host-{slot}'
  if h in s['host'] or s.get('fail_remove')==slot:done(1)
  guards.pop(key,None);done()
 done(1)
if cmd=='vpn_apps_instances.py':
 import shutil
 if a[0]=='close-launch':
  s.setdefault('close_launches',[]).append(a[1:]);done()
 if a[0]=='stop-openvpn':
  if s.get('fail_stop')==a[1]:done(1)
  pid=(run/(a[1]+'.pid')).read_text().strip();shutil.rmtree(proc/pid,ignore_errors=True);done()
 assert a[0]=='close-apps'
 if s.get('fail_close')==a[1]:done(1)
 for pid in processes(a[1]):
  if os.readlink(proc/pid/'exe')!='/usr/sbin/openvpn':shutil.rmtree(proc/pid)
 done()
if cmd=='vpn-apps-performance':print(os.environ['VPN_APPS_SLOT']);done()
if cmd=='systemctl' and 'is-active' in a:done(0 if s.get('alternate_firewall') and a[-1]=='nftables' else 3)
if cmd=='openvpn' and '--version' in a:print(s.get('openvpn_version','OpenVPN 2.7.9'));done()
if cmd in ('vpn-apps-firewall','setsid','systemctl'):done()
done()
'''
@unittest.skipUnless(os.geteuid()==0,'root required for namespace DNS permission fixture')
class MultiBackendTests(unittest.TestCase):
 def setUp(self):
  t=tempfile.TemporaryDirectory();self.addCleanup(t.cleanup);self.root=pathlib.Path(t.name);self.r=self.root/'run';self.p=self.root/'proc';self.b=self.root/'bin';self.lib=self.root/'lib';self.state=self.root/'state.json';self.state.write_text(json.dumps(dict(calls=[],ns={},host={},nextpid=1500,launches=[])))
  for d in (self.r/'netns',self.p,self.b,self.lib,self.root/'etc/netns',self.root/'etc/vpn-apps',self.root/'var/log',self.root/'var/lib/vpn-apps'):d.mkdir(parents=True)
  for name in ('Milano','Marseille','UDP'):(self.root/'etc/vpn-apps'/f'Proton-{name}.ovpn').touch()
  for name in ('ip','firewall-cmd','ufw','nmcli','sysctl','id','setsid','systemctl','openvpn','vpn-apps-locations','vpn-apps-monitor','vpn-apps-performance','vpn-apps-firewall','vpn_apps_instances.py','vpn_apps_host_guard.py'):
   p=(self.lib if name.startswith('vpn-apps-') or name in ('vpn_apps_instances.py','vpn_apps_host_guard.py') else self.b)/name;p.write_text(MOCK);p.chmod(0o755)
  (self.lib/'vpn_apps_guard.py').write_bytes((ROOT/'vpn_apps_guard.py').read_bytes())
  (self.lib/'vpn_apps_shutdown.py').write_bytes((ROOT/'vpn_apps_shutdown.py').read_bytes())
  src=(ROOT/'vpn-appsctl').read_text().replace('export PATH=/usr/sbin:/usr/bin',f'export PATH={self.b}:/usr/sbin:/usr/bin')
  # Replace only real path prefixes; never run destructive host operations.
  for path, dest in [('/usr/local/libexec',self.lib),('/run/',str(self.r)+'/'),("dir='/run'",f"dir='{self.r}'"),('/proc/',str(self.p)+'/'),('/etc/netns/',str(self.root/'etc/netns')+'/'),('/etc/vpn-apps/',str(self.root/'etc/vpn-apps')+'/'),('/var/log/',str(self.root/'var/log')+'/'),('/var/lib/vpn-apps/',str(self.root/'var/lib/vpn-apps')+'/')]:src=src.replace(path,str(dest))
  src=src.replace('set -euo pipefail','set -euo pipefail\nkill() { rm -rf -- "$FAKE_ROOT/proc/$1"; }\nsleep() { :; }')
  self.ctl=self.root/'ctl';self.ctl.write_text(src)
 def read(self):return json.loads(self.state.read_text())
 def call(self,slot,*args,ok=True):
  r=subprocess.run(['bash',str(self.ctl),'--slot',str(slot),*args],input='testuser\ntestpassword\n',text=True,capture_output=True,env=dict(os.environ,FAKE_ROOT=str(self.root),SUDO_UID='1000'),timeout=15)
  if ok:self.assertEqual(r.returncode,0,r.stdout+r.stderr)
  else:self.assertNotEqual(r.returncode,0,r.stdout+r.stderr)
  return r
 def start_two(self):self.call(1,'start','Milano');self.call(2,'start','Marseille','8443')
 def test_shutdown_journal_and_barrier_order(self):
  self.call(1,'start-new','Milano');self.call(2,'start-new','Marseille')
  self.call(1,'stop')
  journal=(self.root/'var/lib/vpn-apps/shutdown.log').read_text().splitlines()
  stages=[line.split('slot=1 ',1)[1] for line in journal]
  self.assertEqual(stages,['requested','peer-down-begin','peer-down-done','probe-drain-begin','probe-drain-done','vpn-stop-begin','vpn-stop-done','apps-close-begin','apps-close-done','complete'])
  self.assertTrue((self.r/'vpn-apps-2.pid').exists())
  self.assertFalse((self.r/'vpn-apps-close-pending').exists())
 def test_controller_waits_for_inflight_probe(self):
  import fcntl,time
  self.call(1,'start-new','Milano');self.call(2,'start-new','Marseille')
  with (self.r/'vpn-apps-probe.lock').open('wb') as lock:
   fcntl.flock(lock,fcntl.LOCK_EX)
   proc=subprocess.Popen(['bash',str(self.ctl),'--slot','1','stop'],stdout=subprocess.PIPE,stderr=subprocess.PIPE,env=dict(os.environ,FAKE_ROOT=str(self.root),SUDO_UID='1000'))
   try:
    journal=self.root/'var/lib/vpn-apps/shutdown.log';deadline=time.monotonic()+8
    while not journal.exists() or 'probe-drain-begin' not in journal.read_text():
     self.assertIsNone(proc.poll());self.assertLess(time.monotonic(),deadline);time.sleep(.05)
    self.assertTrue((self.r/'vpn-apps.pid').exists())
    self.assertIn(['ip','-n','vpn-apps','link','set','vpn-peer','down'],self.read()['calls'])
    self.assertNotIn('vpn-stop-begin',journal.read_text())
    self.assertTrue((self.r/'vpn-apps-2.pid').exists())
    fcntl.flock(lock,fcntl.LOCK_UN)
    out,err=proc.communicate(timeout=10);self.assertEqual(proc.returncode,0,(out,err))
    self.assertFalse((self.r/'vpn-apps.pid').exists());self.assertTrue((self.r/'vpn-apps-2.pid').exists())
   finally:
    if proc.poll() is None:proc.kill();proc.communicate()
 def test_parallel_start_stop_launch(self):
  self.start_two();s=self.read();first=(self.r/'vpn-apps.pid').read_text();second=(self.r/'vpn-apps-2.pid').read_text();self.assertNotEqual(first,second);self.assertEqual(s['host'],{'vpn-host':'10.203.0.1/30','vpn-host-2':'10.203.0.5/30'});self.assertEqual(s['ns']['vpn-apps-2']['peer'],'10.203.0.6/30')
  for n,endpoint in [('vpn-apps','195.86.6.249 tcp dport 443'),('vpn-apps-2','149.102.245.129 tcp dport 8443')]:
   guard=s['ns'][n]['guard'];self.assertIn('policy drop',guard);self.assertIn(endpoint,guard);self.assertIn('meta skuid { 0, 989 }',guard);self.assertEqual((self.root/'etc/netns'/n/'resolv.conf').stat().st_mode&0o777,0o644)
  self.assertIn('remote 149.102.245.129 8443',s['ns']['vpn-apps-2']['config']);self.call(2,'launch-for','Milano','/usr/bin/true',ok=False);self.call(2,'launch-for','Marseille','/usr/bin/true');self.assertEqual(self.read()['launches'][0][:2],['vpn-apps-2','/usr/bin/true']);self.call(1,'stop');self.assertFalse((self.r/'vpn-apps.pid').exists());self.assertEqual((self.r/'vpn-apps-2.pid').read_text(),second);self.assertIn('205.147.30.2',self.call(2,'health').stdout);self.assertIn('Initialization Sequence Completed',self.call(2,'log').stdout);self.assertEqual(self.call(2,'performance').stdout.strip(),'2')
  # Stopped slot retains guard; a second slot's guard remains byte-identical.
  self.assertEqual(self.read()['ns']['vpn-apps']['guard'],s['ns']['vpn-apps']['guard']);self.assertEqual(self.read()['ns']['vpn-apps-2']['guard'],s['ns']['vpn-apps-2']['guard'])
 def test_same_profile_different_ports(self):
  self.call(1,'start','Milano');self.call(2,'start','Milano','8443');s=self.read();self.assertIn('tcp dport 443 ',s['ns']['vpn-apps']['guard']);self.assertIn('tcp dport 8443 ',s['ns']['vpn-apps-2']['guard']);self.assertEqual(json.loads((self.r/'vpn-apps-2-session.json').read_text())['port'],8443)
 def test_failed_connection_preserves_other(self):
  self.call(1,'start','Milano');s=self.read();s['fail_server']='149.102.245.129';self.state.write_text(json.dumps(s));first=(self.r/'vpn-apps.pid').read_text();self.call(2,'start','Marseille',ok=False);self.assertEqual((self.r/'vpn-apps.pid').read_text(),first);self.assertFalse((self.r/'vpn-apps-2.pid').exists());self.assertIn('205.147.30.1',self.call(1,'health').stdout)
 def test_udp_guard_and_port_validation(self):
  self.call(3,'start','UDP','51820');self.assertIn('146.70.182.34 udp dport 51820',self.read()['ns']['vpn-apps-3']['guard']);self.call(4,'start','UDP','65536',ok=False);self.call(4,'start','UDP','443;id',ok=False);self.call(9,'start','UDP',ok=False)
 def test_cannot_repurpose_resident_apps(self):
  self.start_two();self.call(2,'launch-for','Marseille','/usr/bin/true');second=(self.r/'vpn-apps-2.pid').read_text();self.assertIn('Close applications',self.call(2,'start','Milano',ok=False).stdout);self.assertEqual((self.r/'vpn-apps-2.pid').read_text(),second);import shutil;shutil.rmtree(self.p/second.strip());self.assertIn('Close applications',self.call(2,'start','Milano',ok=False).stdout);self.call(2,'start','Marseille');self.assertTrue((self.p/str(self.read()['launches'][0][2])).exists())
 def test_stop_all_and_cleanup(self):
  self.start_two();self.call(1,'stop-all');self.assertFalse((self.r/'vpn-apps.pid').exists());self.assertFalse((self.r/'vpn-apps-2.pid').exists());self.call(1,'cleanup-all');self.assertFalse((self.r/'netns/vpn-apps').exists());self.assertFalse((self.r/'netns/vpn-apps-2').exists())
 def test_cleanup_refuses_resident_apps(self):
  self.start_two();self.call(2,'launch-for','Marseille','/usr/bin/true');self.call(1,'cleanup-all',ok=False);self.assertTrue((self.r/'netns/vpn-apps-2').exists());self.assertIn('policy drop',self.read()['ns']['vpn-apps-2']['guard'])
 def test_refuse_unowned_namespace(self):
  (self.r/'netns/vpn-apps-2').touch();self.call(2,'start','Marseille',ok=False);self.call(1,'cleanup-all');self.assertTrue((self.r/'netns/vpn-apps-2').exists())
 def test_active_location_edits_blocked(self):
  self.start_two();r=self.call(1,'set-port','Marseille','443',ok=False);self.assertIn('Disconnect all connections using this location',r.stdout)

 def test_add_never_replaces_live_tunnel(self):
  self.call(1,'start-new','Milano');before=(self.r/'vpn-apps.pid').read_text()
  r=self.call(1,'start-new','Marseille',ok=False);self.assertIn('occupied',r.stdout);self.assertEqual((self.r/'vpn-apps.pid').read_text(),before)
  self.call(2,'start-new','Marseille');self.assertEqual((self.r/'vpn-apps.pid').read_text(),before)
  self.call(2,'launch-for','Marseille','/usr/bin/true');self.call(1,'stop');self.assertTrue((self.r/'vpn-apps-2.pid').exists())
 def test_manual_stop_closes_apps_and_allows_reuse(self):
  self.start_two();self.call(1,'launch-for','Milano','/usr/bin/true');self.call(2,'launch-for','Marseille','/usr/bin/true');a,b=self.read()['launches'];self.call(1,'stop');self.assertFalse((self.p/str(a[2])).exists());self.assertTrue((self.p/str(b[2])).exists());self.call(1,'start-new','Milano');self.assertTrue((self.r/'vpn-apps.pid').exists());self.assertTrue((self.r/'vpn-apps-2.pid').exists())
 def test_unexpected_failure_keeps_apps_and_refuses_add(self):
  import shutil
  self.call(1,'start-new','Milano');self.call(1,'launch-for','Milano','/usr/bin/true');pid=(self.r/'vpn-apps.pid').read_text().strip();app=self.read()['launches'][0][2];shutil.rmtree(self.p/pid)
  self.assertTrue((self.p/str(app)).exists());self.assertIn('occupied',self.call(1,'start-new','Milano',ok=False).stdout);self.call(1,'start','Milano');self.assertTrue((self.p/str(app)).exists())
 def test_stop_all_closes_apps(self):
  self.start_two();self.call(1,'launch-for','Milano','/usr/bin/true');self.call(2,'launch-for','Marseille','/usr/bin/true');self.call(1,'stop-all');self.assertFalse(any((self.p/str(row[2])).exists() for row in self.read()['launches']))
 def test_add_reuses_empty_stopped_slot(self):
  self.call(1,'start-new','Milano');self.call(1,'stop');self.call(1,'start-new','Marseille','8443');self.assertEqual(json.loads((self.r/'vpn-apps-session.json').read_text())['server'],'Marseille')

 def test_failed_close_reserves_slot_until_retry(self):
  self.call(1,'start-new','Milano');self.call(1,'launch-for','Milano','/usr/bin/true');s=self.read();s['fail_close']='vpn-apps';self.state.write_text(json.dumps(s));self.call(1,'stop',ok=False);self.assertTrue((self.r/'vpn-apps-close-pending').exists());self.call(1,'start','Milano',ok=False);s=self.read();s.pop('fail_close');self.state.write_text(json.dumps(s));self.call(1,'stop');self.assertFalse((self.r/'vpn-apps-close-pending').exists());self.call(1,'start-new','Milano')

 def test_tampered_guard_refuses_launch_without_affecting_other_slot(self):
  self.start_two();s=self.read();s['ns']['vpn-apps']['guard']=s['ns']['vpn-apps']['guard'].replace('policy drop','policy accept');self.state.write_text(json.dumps(s));r=self.call(1,'launch-for','Milano','/usr/bin/true',ok=False);self.assertIn('Kill Switch',r.stderr);self.assertFalse(self.read()['launches']);self.call(2,'launch-for','Marseille','/usr/bin/true');self.assertEqual(self.read()['launches'][0][0],'vpn-apps-2')

 def test_guard_is_installed_before_peer_comes_up(self):
  self.call(1,'start-new','Milano');calls=self.read()['calls'];guard=next(i for i,c in enumerate(calls) if c[:5]==['ip','netns','exec','vpn-apps','nft'] and '-f' in c);peer=calls.index(['ip','-n','vpn-apps','link','set','vpn-peer','up']);self.assertLess(guard,peer);self.assertTrue((self.r/'vpn-apps-owned').exists())

 def test_first_slot_foreign_namespace_refused(self):
  (self.r/'netns/vpn-apps').touch();r=self.call(1,'start-new','Milano',ok=False);self.assertIn('Namespace name already in use',r.stdout);self.assertFalse((self.r/'vpn-apps-owned').exists())

 def test_adopt_old_first_slot_with_expected_addresses(self):
  self.call(1,'start-new','Milano');self.call(1,'stop');(self.r/'vpn-apps-owned').unlink();(self.root/'var/lib/vpn-apps/firewall-owned').touch();self.call(1,'start-new','Milano');self.assertTrue((self.r/'vpn-apps-owned').exists())

 def test_manual_stop_lowers_only_its_peer(self):
  self.start_two();self.call(1,'stop');calls=self.read()['calls'];self.assertIn(['ip','-n','vpn-apps','link','set','vpn-peer','down'],calls);self.assertNotIn(['ip','-n','vpn-apps-2','link','set','vpn-peer','down'],calls)
