# SPDX-License-Identifier: GPL-3.0-or-later
import os,pathlib,pwd,signal,subprocess,tempfile,types,unittest
from unittest.mock import patch
from vpn_apps_instances import close_namespace_apps,sidebar_statuses,slot_reserved
class DisconnectTests(unittest.TestCase):
 def setUp(self):
  t=tempfile.TemporaryDirectory();self.addCleanup(t.cleanup);self.run=pathlib.Path(t.name);self.proc=self.run/'proc';(self.run/'netns').mkdir();(self.proc/'self/ns').mkdir(parents=True);(self.proc/'self/ns/net').touch();self.ns=self.run/'netns/vpn-apps';self.ns.touch();self.foreign=self.run/'netns/vpn-apps-2';self.foreign.touch();self.signals=[];self.alive=set()
  for pid,uid,ns in [(101,1000,self.ns),(102,1000,self.foreign),(103,0,self.ns),(104,989,self.ns),(105,1000,self.ns)]:
   p=self.proc/str(pid);(p/'ns').mkdir(parents=True);os.link(ns,p/'ns/net');(p/'status').write_text('Uid:\t'+('\t'.join([str(uid)]*4))+'\n');(p/'stat').write_text(f'{pid} (app) '+' '.join(['S']+['0']*18+['100']));self.alive.add(pid)
  def fake_run(*args,**kw):return types.SimpleNamespace(stdout=' '.join(map(str,sorted(self.alive))))
  def send(fd,sig):
   self.signals.append((fd,sig))
   if fd==101 or sig==signal.SIGKILL:self.alive.remove(fd)
  for mock in (patch.object(subprocess,'run',side_effect=fake_run),patch.object(os,'pidfd_open',side_effect=lambda pid:pid),patch.object(os,'close'),patch.object(signal,'pidfd_send_signal',side_effect=send),patch.object(pwd,'getpwnam',return_value=types.SimpleNamespace(pw_uid=989))):mock.start();self.addCleanup(mock.stop)
 def close(self,name='vpn-apps'):close_namespace_apps(name,grace=0,force=0,run=self.run,proc_root=self.proc)
 def test_graceful_and_force_only_selected_namespace(self):
  self.close();self.assertEqual(self.signals,[(101,signal.SIGTERM),(105,signal.SIGTERM),(105,signal.SIGKILL)]);self.assertEqual(self.alive,{102,103,104})
 def test_host_namespace_refused(self):
  self.ns.unlink();os.link(self.proc/'self/ns/net',self.ns)
  with self.assertRaises(RuntimeError):self.close()
  self.assertEqual(self.signals,[])
 def test_invalid_namespace_refused(self):
  with self.assertRaises(ValueError):self.close('other')
  self.assertEqual(self.signals,[])
 def test_failed_close_reserves_slot(self):
  (self.run/'vpn-apps-close-pending').touch();self.assertTrue(slot_reserved(1,self.run));self.assertFalse(slot_reserved(2,self.run))
 def test_sidebar_independent_states(self):
  sessions={1:{'server':'Milano'},2:{'server':'Marseille'}};reports={1:{'ok':True,'probe_uid':1000},2:{'ok':False,'probe_uid':1000}}
  self.assertEqual(sidebar_statuses(sessions,reports,{1,2,4},{3:'Italy'},{4:'Other'},1000),[(1,'#1 · Milano','healthy'),(2,'#2 · Marseille','failed'),(3,'#3 · Italy','pending'),(4,'#4 · Other','unknown')])
  self.assertEqual(sidebar_statuses(sessions,reports,set(),{},{},999)[0][2],'unknown')

 def test_failure_and_incomplete_close_distinguished(self):
  from vpn_apps_instances import connection_rows
  loc={1:'Milano',2:'Marseille'}
  self.assertEqual(sidebar_statuses({}, {}, {1,2},{},loc,1000,{1},{2}),[(1,'#1 · Milano','failed'),(2,'#2 · Marseille','unknown')])
  rows,_=connection_rows({}, {}, {1,2},{},loc,{1},{2});self.assertIn('Tunnel stopped',rows[0][1]);self.assertIn('Disconnect incomplete',rows[1][1])
