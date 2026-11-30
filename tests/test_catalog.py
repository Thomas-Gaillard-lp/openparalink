# SPDX-License-Identifier: GPL-3.0-or-later
import pathlib, sys, unittest, tempfile
from unittest.mock import patch
sys.path.insert(0,str(pathlib.Path(__file__).resolve().parents[1]))
from vpn_apps_catalog import *
class CatalogTests(unittest.TestCase):
 def test_migration(self):
  paths=normalize_paths(['/usr/bin/discord','/usr/bin/steam','/usr/bin/discord',None,'relative','/bad\npath'])
  self.assertEqual(paths,['/usr/bin/discord','/usr/bin/steam']); self.assertEqual(normalize_preferences(None,paths),{})
 def test_preferences_roundtrip(self):
  p={'/a':{'mode':'location','location':'Milano'},'/b':{'mode':'ask'},'/c':{'mode':'direct'},'/d':{'mode':'location','location':None}}
  self.assertEqual(normalize_preferences(p,['/a','/b','/c','/d']),{'/a':p['/a'],'/b':p['/b']})
 def test_default(self):self.assertEqual(launch_requirements(['/a'],{}, {},None),([],False))
 def test_wrong_location(self):self.assertTrue(launch_requirements(['/a'],{'/a':{'mode':'location','location':'Milano'}},['Milano','Marseille'],'Marseille')[0])
 def test_unknown_location(self):self.assertTrue(launch_requirements(['/a'],{'/a':{'mode':'location','location':'Milano'}},['Milano'],None)[0])
 def test_matching(self):self.assertEqual(launch_requirements(['/a'],{'/a':{'mode':'location','location':'Milano'}},['Milano'],'Milano'),([],False))
 def test_removed_location(self):
  p={'mode':'location','location':'Milano'}; self.assertIn('missing',preference_label(p,['Marseille'])); self.assertTrue(launch_requirements(['/a'],{'/a':p},['Marseille'],'Marseille')[0])
 def test_ask(self):
  self.assertEqual(launch_requirements(['/a'],{'/a':{'mode':'ask'}},['Milano'],'Milano'),([],True)); self.assertTrue(launch_requirements(['/a'],{'/a':{'mode':'ask'}},['Milano'],None)[0])
 def test_conflicting_group(self):self.assertTrue(launch_requirements(['/a','/b'],{'/a':{'mode':'location','location':'Milano'},'/b':{'mode':'location','location':'Marseille'}},['Milano','Marseille'],'Milano')[0])
 def test_rename(self):
  p={'/a':{'mode':'location','location':'Milano'},'/b':{'mode':'ask'}}; rename_preference(p,'Milano','Italy'); self.assertEqual(p['/a']['location'],'Italy'); self.assertEqual(p['/b'],{'mode':'ask'})
 def test_catalog(self):
  with tempfile.TemporaryDirectory() as t:
   root=pathlib.Path(t); (root/'a.desktop').write_text('[Desktop Entry]\nType=Application\nName=Firefox\nIcon=firefox\nExec=firefox %u\n'); (root/'b.desktop').write_text('[Desktop Entry]\nType=Application\nName=Unsafe wrapper\nExec=env firefox\n'); (root/'c.desktop').write_text('[Desktop Entry]\nType=Application\nName=DBus\nExec=firefox\nDBusActivatable=true\n')
   with patch('vpn_apps_catalog.shutil.which',return_value='/usr/bin/firefox'):self.assertEqual(desktop_catalog([root]),{'/usr/bin/firefox':('Firefox','firefox')})
 def test_metadata(self):self.assertEqual(metadata('/usr/bin/discord',{}),('Discord','discord')); self.assertEqual(metadata('/opt/custom',{})[0],'custom')
 def test_guard_order(self):
  s=(pathlib.Path(__file__).resolve().parents[1]/'vpn-appsctl').read_text();self.assertLess(s.index('flock -n 9'),s.index('PY_CHECK'));self.assertLess(s.index('PY_CHECK'),s.index('exec ip netns exec'))
