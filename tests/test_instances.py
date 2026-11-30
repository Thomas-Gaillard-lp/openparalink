# SPDX-License-Identifier: GPL-3.0-or-later
import ipaddress,json,os,pathlib,tempfile,unittest,sys,types,subprocess,shutil
from unittest.mock import patch
from test_import import m, PROFILE
from vpn_apps_instances import Instance,SLOTS,parse_slot,session_report,choose_targets,slot_reserved,available_slots,connection_rows,process_gone
from vpn_apps_status import health_report,inspect_processes
from vpn_apps_recovery import Recovery
import vpn_apps_performance as performance
from test_dns_health import monitor,ACCOUNT

class InstanceTests(unittest.TestCase):
 def test_resource_uniqueness(self):
  instances=[Instance(i) for i in SLOTS]
  for field in ('name','host','host_ip','peer_ip'):
   self.assertEqual(len({getattr(i,field) for i in instances}),len(SLOTS))
  nets=[ipaddress.ip_network(i.host_ip+'/30',strict=False) for i in instances]
  self.assertTrue(all(not a.overlaps(b) for j,a in enumerate(nets) for b in nets[j+1:]))
  self.assertEqual(instances[0].name,'vpn-apps');self.assertEqual(instances[0].host_ip,'10.203.0.1')
 def test_reject_unsafe_slots(self):
  for value in ('0','9','-1','01','../x','2;id','2\n',True,2.0,None):
   with self.subTest(value=value), self.assertRaises(ValueError):parse_slot(value)
 def test_target_preferences(self):
  sessions={1:{'server':'Milano'},2:{'server':'Marseille'},3:{'server':'Milano'}}
  prefs={'firefox':{'mode':'location','location':'Marseille'},'steam':{'mode':'ask'},'missing':{'mode':'location','location':'London'},'discord':{'mode':'location','location':'Milano'}}
  self.assertEqual(choose_targets(['firefox','steam','missing','discord','default'],prefs,sessions,2),{'firefox':[2],'steam':[1,2,3],'missing':[],'discord':[1,3],'default':[2,1,3]})
 def test_no_tunnel(self):self.assertEqual(choose_targets(['discord'],{}, {},1),{'discord':[]})
 def test_independent_recovery(self):
  a,b=Recovery(),Recovery();a.reset('Milano');b.reset('Marseille');a.schedule(10);b.schedule(20);self.assertEqual(a.take(),'Milano');self.assertEqual(b.attempts,0);a.reset();self.assertTrue(b.ready(True,50));self.assertFalse(a.ready(True,50))
 def test_port_override_does_not_mutate_profile(self):
  with tempfile.TemporaryDirectory() as t:
   base=pathlib.Path(t);reg=base/'registry.json';reg.write_text(json.dumps({'Milano':{'address':'195.86.6.249','protocol':'tcp','port':443,'ports':[443,8443]}}));cfg=base/'Proton-Milano.ovpn';cfg.write_text('proto tcp-client\nremote 195.86.6.249 443\n'); original=cfg.read_bytes();saved=reg.read_bytes()
   with patch.object(m,'BASE',base),patch.object(m,'REG',reg):
    m.runtime_config('Milano',base/'first',443);m.runtime_config('Milano',base/'second',8443)
    self.assertIn('remote 195.86.6.249 443', (base/'first').read_text());self.assertIn('remote 195.86.6.249 8443',(base/'second').read_text());self.assertEqual(cfg.read_bytes(),original);self.assertEqual(reg.read_bytes(),saved)
    for value in ('0','65536','-1','01','443;id','1\n2'):
     with self.assertRaises(ValueError):m.runtime_config('Milano',base/'bad',value)
 def test_probe_uses_own_namespace(self):
  with patch.object(monitor,'NS','vpn-apps-3'),patch.object(monitor.subprocess,'run',return_value=types.SimpleNamespace(returncode=0,stdout=b'ok')) as call:
   self.assertEqual(monitor.run_probe(ACCOUNT,['getent','ahostsv4','example.org'],4),'ok');self.assertEqual(call.call_args.args[0][:4],['/usr/bin/ip','netns','exec','vpn-apps-3'])
 def test_performance_uses_own_namespace(self):
  with patch.object(performance,'NS','vpn-apps-4'),patch.object(performance,'command',return_value=(0,'time=20 ms')) as call:
   performance.ping(True);self.assertEqual(call.call_args.args[0][:4],['/usr/bin/ip','netns','exec','vpn-apps-4'])
 def test_performance_effective_port(self):
  with tempfile.TemporaryDirectory() as t:
   root=pathlib.Path(t);(root/'vpn-apps-2-health.json').write_text(json.dumps({'slot':2,'pid':123,'server':'Milano','identity':'1'}));reg=json.dumps({'Milano':{'address':'195.86.6.249','protocol':'tcp','port':443,'ports':[443,8443]}});old=pathlib.Path.read_text
   def read(p,*a,**k):return reg if p==pathlib.Path('/etc/vpn-apps-locations.json') else old(p,*a,**k)
   with patch.object(performance,'RUN',root),patch.object(performance,'NS','vpn-apps-2'),patch.object(performance,'SLOT',2),patch.object(performance,'identity',return_value=('1',2,'openvpn')),patch.object(performance,'current',return_value=True),patch.object(performance,'session_report',return_value={'pid':123,'identity':'1','server':'Milano','protocol':'tcp','port':8443}),patch.object(pathlib.Path,'read_text',read):
    self.assertEqual(performance.session()[5],8443)

@unittest.skipUnless(os.geteuid()==0,'root required for root-owned status fixtures')
class SessionTests(unittest.TestCase):
 def setUp(self):
  temp=tempfile.TemporaryDirectory();self.addCleanup(temp.cleanup);self.run=pathlib.Path(temp.name);self.proc=self.run/'proc';(self.run/'netns').mkdir();self.proc.mkdir()
  self.data={}
  for slot,server in ((1,'Milano'),(2,'Marseille')):
   i=Instance(slot);pid=1200+slot;ident=str(86400+slot);ns=i.namespace(self.run);ns.touch();proc=self.proc/str(pid);(proc/'ns').mkdir(parents=True);os.link(ns,proc/'ns/net');(proc/'stat').write_text(f'{pid} (openvpn) '+' '.join(['S']+['0']*18+[ident]));i.pidfile(self.run).write_text(str(pid));d=dict(pid=pid,identity=ident,server=server,slot=slot,protocol='tcp',port=443,started=900);i.statefile(self.run).write_text(json.dumps(d));i.healthfile(self.run).write_text(json.dumps(dict(d,ok=True,ip='205.147.30.'+str(slot),checked=930)));self.data[slot]=d
 def read(self,slot):return session_report(slot,self.run,self.proc,now=931)
 def test_two_valid_sessions(self):self.assertEqual(self.read(1),self.data[1]);self.assertEqual(self.read(2),self.data[2])
 def test_stop_one_preserves_other(self):Instance(1).pidfile(self.run).unlink();self.assertIsNone(self.read(1));self.assertEqual(self.read(2),self.data[2])
 def test_reject_cross_namespace(self):
  proc=self.proc/'1202/ns/net';proc.unlink();os.link(Instance(1).namespace(self.run),proc);self.assertIsNone(self.read(2));self.assertEqual(self.read(1),self.data[1])
 def test_reject_cross_slot_metadata(self):Instance(2).statefile(self.run).write_text(json.dumps(self.data[1]));self.assertIsNone(self.read(2))
 def test_reject_writable_or_symlink_state(self):
  p=Instance(2).statefile(self.run);p.chmod(0o666);self.assertIsNone(self.read(2));p.unlink();p.symlink_to(Instance(1).statefile(self.run));self.assertIsNone(self.read(2))
 def test_pid_reuse(self):
  p=self.proc/'1202/stat';p.write_text(p.read_text().replace('86402','98765'));self.assertIsNone(self.read(2))
 def test_private_pid_and_proc(self):
  old=pathlib.Path.read_text
  def read(p,*args,**kwargs):
   if p in (Instance(2).pidfile(self.run),self.proc/'1202/stat'):raise PermissionError()
   return old(p,*args,**kwargs)
  with patch.object(pathlib.Path,'read_text',read):self.assertEqual(self.read(2),self.data[2])
 def test_health_isolation(self):
  servers={'Milano':1,'Marseille':2};a=health_report(servers,self.run,self.proc,931,slot=1);b=health_report(servers,self.run,self.proc,931,slot=2);self.assertNotEqual(a['ip'],b['ip']);Instance(2).healthfile(self.run).write_bytes(Instance(1).healthfile(self.run).read_bytes());self.assertIsNone(health_report(servers,self.run,self.proc,931,slot=2));self.assertIsNotNone(health_report(servers,self.run,self.proc,931,slot=1))
 def test_inspection_names_slots(self):
  (self.proc/'self/ns').mkdir(parents=True);(self.proc/'self/ns/net').touch()
  for slot in (1,2):
   p=self.proc/str(1200+slot);(p/'exe').symlink_to('/usr/bin/discord');(p/'comm').write_text('discord')
  out=inspect_processes(['/usr/bin/discord'],0,self.proc,Instance(1).namespace(self.run),self.data);self.assertIn('VPN #1 — Milano',out);self.assertIn('VPN #2 — Marseille',out)

 def test_restricted_namespace_fresh_attestation(self):
  old=pathlib.Path.stat
  def st(p,*a,**k):
   if p in (Instance(2).namespace(self.run),self.proc/'1202/ns/net'):raise PermissionError()
   return old(p,*a,**k)
  with patch.object(pathlib.Path,'stat',st):
   self.assertEqual(self.read(2),self.data[2]);self.assertIsNone(session_report(2,self.run,self.proc,now=1006))
   h=Instance(2).healthfile(self.run);h.write_text(json.dumps(dict(self.data[2],slot=1,ok=True,checked=930)));self.assertIsNone(self.read(2))
 def test_namespace_missing_is_not_permission_error(self):
  Instance(2).namespace(self.run).unlink();self.assertIsNone(self.read(2))
 def test_real_unprivileged_reader(self):
  if not shutil.which('runuser'):self.skipTest('runuser unavailable')
  self.run.chmod(0o755);(self.run/'netns').chmod(0o700);(self.proc/'1202/ns').chmod(0o700);Instance(2).pidfile(self.run).chmod(0o600)
  source=pathlib.Path(__file__).resolve().parents[1]
  code='import pathlib,sys,json; from vpn_apps_instances import session_report; print(json.dumps(session_report(2,pathlib.Path(sys.argv[1]),pathlib.Path(sys.argv[2]),now=931)))'
  # Stage only the module under test in a readable, root-owned directory.
  # The checkout may be inaccessible to nobody (e.g. GitHub runner home).
  with tempfile.TemporaryDirectory(dir='/tmp') as tmp:
   module_dir=pathlib.Path(tmp)
   module_dir.chmod(0o755)
   module=module_dir/'vpn_apps_instances.py'
   shutil.copyfile(source/module.name,module)
   module.chmod(0o644)
   r=subprocess.run(['runuser','-u','nobody','--',sys.executable,'-E','-B','-c',code,str(self.run),str(self.proc)],cwd=module_dir,capture_output=True,text=True,timeout=10)
  self.assertEqual(r.returncode,0,r.stderr);self.assertEqual(json.loads(r.stdout),self.data[2])
 def test_empty_and_active_overview_rows(self):
  self.assertEqual(connection_rows({}, {}, set(), {}, {1:'Milano'}),([],[]))
  rows,picker=connection_rows(self.data,{}, {1,2},{},{1:'Milano',2:'Marseille'})
  self.assertEqual([i for i,_ in rows],[1,2]);self.assertEqual([i for i,_ in picker],[1,2]);self.assertNotIn('Disconnected',str(rows))
 def test_reserved_slot_not_replaced(self):
  self.assertTrue(slot_reserved(1,self.run));self.assertEqual(available_slots({}, {1,2},run=self.run),list(range(3,9)))
  Instance(1).pidfile(self.run).unlink();self.assertFalse(slot_reserved(1,self.run));self.assertEqual(available_slots({}, {2},run=self.run),[3,4,5,6,7,8,1])
  rows,_=connection_rows({}, {}, {2}, {}, {2:'Marseille'});self.assertIn('Status unavailable',rows[0][1]);self.assertNotIn('Disconnected',rows[0][1])
 def test_process_gone(self):
  self.assertFalse(process_gone(self.data[1],self.proc));(self.proc/'1201/stat').unlink();self.assertTrue(process_gone(self.data[1],self.proc))
