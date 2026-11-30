# SPDX-License-Identifier: GPL-3.0-or-later
import os,pathlib,tempfile,unittest,ast
from vpn_apps_instances import sidebar_statuses,tray_entries,STATUS_COLORS,STATUS_LABELS
from vpn_apps_status import application_observations
ROOT=pathlib.Path(__file__).resolve().parents[1]
class TrayTests(unittest.TestCase):
 def test_all_sidebar_states_in_menu(self):
  rows=sidebar_statuses({1:{'server':'Milano'},2:{'server':'Marseille'}},{1:{'ok':True,'probe_uid':1000},2:{'ok':False,'probe_uid':1000}},{1,2,4},{3:'Italy'},{4:'Other'},1000)
  menu=tray_entries(rows)
  self.assertEqual([x[:3] for x in menu],rows)
  self.assertEqual([x[2] for x in menu],['healthy','failed','pending','unknown'])
  self.assertEqual(len({STATUS_COLORS[x[2]] for x in menu}),4)
 def test_foreign_uid_is_unknown(self):
  rows=sidebar_statuses({1:{'server':'Milano'}},{1:{'ok':True,'probe_uid':1001}},{1},{},{},1000)
  self.assertEqual(tray_entries(rows)[0][2],'unknown')
 def test_no_phantom_menu_rows(self):
  self.assertEqual(tray_entries(sidebar_statuses({}, {}, set(), {}, {1:'Saved'},1000)),[])
 def test_pending_failure_and_incomplete_close(self):
  rows=sidebar_statuses({}, {}, {1,2,3},{2:'Marseille'},{1:'Milano',3:'Other'},1000,{1},{3})
  self.assertEqual([x[2] for x in tray_entries(rows)],['failed','pending','unknown'])
 def test_explicit_qt_menu_icons_and_shared_rows(self):
  # Structural check only: actual rendering requires Qt/KDE.
  src=(ROOT/'manager.py').read_text(); tree=ast.parse(src)
  method=next(x for x in ast.walk(tree) if isinstance(x,ast.FunctionDef) and x.name=='update_tray')
  code=ast.get_source_segment(src,method)
  self.assertIn('tray_entries(rows)',code);self.assertIn('connection_icon(health)',code);self.assertIn('setIconVisibleInMenu(True)',code);self.assertIn('rows,self.busy',code)
class AppObservationTests(unittest.TestCase):
 def setUp(self):
  t=tempfile.TemporaryDirectory();self.addCleanup(t.cleanup);self.p=pathlib.Path(t.name);(self.p/'self/ns').mkdir(parents=True)
  self.vpn=self.p/'vpn-apps';self.vpn.touch();(self.p/'vpn-apps-2').touch();(self.p/'direct').touch();(self.p/'self/ns/net').symlink_to(self.p/'direct');self.sessions={1:{'server':'Milano'},2:{'server':'Marseille'}}
 def process(self,pid,name,namespace):
  q=self.p/str(pid);(q/'ns').mkdir(parents=True);(q/'comm').write_text(name+'\n');(q/'exe').symlink_to('/usr/bin/'+name)
  if namespace:(q/'ns/net').symlink_to(self.p/namespace)
 def observe(self):return application_observations(['/usr/bin/discord','/usr/bin/chromium'],os.getuid(),self.p,self.vpn,self.sessions,{1:'healthy',2:'healthy'})
 def test_independent_observed_slots(self):
  self.process(123,'Discord','vpn-apps');self.process(456,'chromium','vpn-apps-2');x=self.observe()
  self.assertEqual(x['/usr/bin/discord']['slots'],[1]);self.assertEqual(x['/usr/bin/chromium']['label'],'#2 Marseille')
 def test_direct_and_vpn_match_is_not_healthy(self):
  self.process(123,'Discord','vpn-apps');self.process(456,'discord','direct');x=self.observe()['/usr/bin/discord'];self.assertTrue(x['direct']);self.assertEqual(x['state'],'unknown')
 def test_restricted_namespace_unknown(self):
  self.process(123,'Discord',None);x=self.observe()['/usr/bin/discord'];self.assertTrue(x['unknown']);self.assertEqual(x['label'],'Unknown namespace')
 def test_unmatched_not_stopped_claim(self):self.assertEqual(self.observe()['/usr/bin/discord']['label'],'No visible match')
 def test_failed_or_unverified_tunnel_not_healthy(self):
  self.process(123,'Discord','vpn-apps');x=application_observations(['/usr/bin/discord'],os.getuid(),self.p,self.vpn,self.sessions,{1:'failed'})['/usr/bin/discord'];self.assertEqual(x['state'],'unknown');self.assertEqual(x['slots'],[1])
