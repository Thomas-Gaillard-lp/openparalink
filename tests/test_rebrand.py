# SPDX-License-Identifier: GPL-3.0-or-later
"""Exercise the actual unprivileged install stage in disposable homes."""
import ast, os, pathlib, subprocess, tempfile, unittest, xml.etree.ElementTree as ET
ROOT=pathlib.Path(__file__).resolve().parents[1]
class RebrandTests(unittest.TestCase):
 def setUp(self):
  self.tmp=tempfile.TemporaryDirectory(); self.addCleanup(self.tmp.cleanup); self.home=pathlib.Path(self.tmp.name)
  self.install=(ROOT/'install.sh').read_text(); self.stage=self.install.split('8>&-\n',1)[1]
  self.manager=(ROOT/'manager.py').read_text()
 def run_install(self):
  subprocess.run(['/bin/bash','-euo','pipefail','-c',self.stage],cwd=ROOT,env={**os.environ,'HOME':str(self.home)},check=True,stdout=subprocess.PIPE,stderr=subprocess.PIPE)
 def write(self,path,text):
  p=self.home/path;p.parent.mkdir(parents=True,exist_ok=True);p.write_text(text);return p
 def test_fresh_install_brand_and_no_autostart(self):
  self.run_install(); desktop=self.home/'.local/share/applications/openparalink.desktop';self.assertIn('Name=Open ParaLink',desktop.read_text());self.assertIn('Icon=openparalink',desktop.read_text());self.assertFalse((self.home/'.config/autostart/openparalink.desktop').exists());self.assertTrue((self.home/'.local/share/doc/openparalink/LICENSE').is_file());self.assertTrue((self.home/'.local/bin/openparalink').is_file())
 def test_upgrade_preferences_and_wallet_identity(self):
  pref=self.write('.config/vpn-apps/manager.json','{"apps":["/usr/bin/discord"],"remember":true}'); before=pref.read_bytes();self.run_install();self.assertEqual(pref.read_bytes(),before);self.assertIn("ENTRY='VPN Applications OpenVPN credentials v1'",self.manager);self.assertIn("DIR=HOME/'.config/vpn-apps'",self.manager)
 def test_upgrade_old_autostart_and_desktop(self):
  old=self.write('.config/autostart/vpn-apps-manager.desktop',f'[Desktop Entry]\nName=VPN Applications\nExec="{self.home}/.local/bin/vpn-apps-manager" --tray\nIcon=vpn-apps\n');oldmenu=self.write('.local/share/applications/vpn-apps-manager.desktop','old');oldexe=self.write('.local/bin/vpn-apps-manager','old');self.run_install();new=self.home/'.config/autostart/openparalink.desktop';self.assertFalse(old.exists());self.assertFalse(oldmenu.exists());self.assertEqual(oldexe.resolve(),self.home/'.local/bin/openparalink');self.assertIn('/openparalink" --tray',new.read_text());self.assertIn('Name=Open ParaLink',new.read_text());self.assertIn('Icon=openparalink',new.read_text());before=new.read_bytes();self.run_install();self.assertEqual(new.read_bytes(),before)
 def test_existing_new_autostart_not_overwritten(self):
  self.write('.config/autostart/vpn-apps-manager.desktop','legacy');new=self.write('.config/autostart/openparalink.desktop','custom');self.run_install();self.assertEqual(new.read_text(),'custom')
 def test_licence_and_icon(self):
  self.assertIn('GNU GENERAL PUBLIC LICENSE',(ROOT/'LICENSE').read_text());self.assertIn('Version 3, 29 June 2007',(ROOT/'LICENSE').read_text());self.assertIn('GPL-3.0-or-later',(ROOT/'packaging/openparalink.spec').read_text());ET.parse(ROOT/'openparalink.svg');self.assertIn("state='brand'",(ROOT/'vpn_apps_brand.py').read_text());self.assertIn("elif state=='healthy'",(ROOT/'vpn_apps_brand.py').read_text())
 def test_legacy_lock_and_controller_identity(self):
  self.assertIn('.config/vpn-apps/manager-instance.lock',self.install);self.assertIn('/run/vpn-apps-manager.lock',(ROOT/'install-root.sh').read_text());self.assertIn('ln -sfnT vpn-appsctl /usr/local/sbin/openparalinkctl',(ROOT/'install-root.sh').read_text());self.assertIn('/usr/local/sbin/openparalinkctl',(ROOT/'uninstall-root.sh').read_text())
