# SPDX-License-Identifier: GPL-3.0-or-later
import importlib.machinery,importlib.util,json,os,pathlib,pwd,stat,subprocess,tempfile,types,unittest
from unittest.mock import patch
import test_status
from vpn_apps_status import health_summary
ROOT=pathlib.Path(__file__).resolve().parents[1]
loader=importlib.machinery.SourceFileLoader('monitor',str(ROOT/'vpn-apps-monitor'))
spec=importlib.util.spec_from_loader(loader.name,loader); monitor=importlib.util.module_from_spec(spec);loader.exec_module(monitor)
ACCOUNT=types.SimpleNamespace(pw_name='testuser',pw_uid=1000)

class DNSConfigTests(unittest.TestCase):
 @unittest.skipUnless(os.geteuid()==0,'root required for actual ownership test')
 def test_fresh_and_legacy_under_umask_077(self):
  source=(ROOT/'vpn-appsctl').read_text(); fn=source[source.index('configure_dns() {'):source.index('\ncase "${1:-}"')]
  with tempfile.TemporaryDirectory() as t:
   root=pathlib.Path(t); root.chmod(0o755); d=root/'vpn-apps'
   def run():subprocess.run(['bash','-ec','umask 077\n'+fn+'\nconfigure_dns "$1"','bash',str(d)],check=True)
   run(); self.assertEqual(stat.S_IMODE(d.stat().st_mode),0o755)
   for f in (d/'resolv.conf',d/'nsswitch.conf'):
    self.assertEqual(stat.S_IMODE(f.stat().st_mode),0o644); self.assertEqual(f.stat().st_uid,0);f.chmod(0o600)
   old_inode=(d/'resolv.conf').stat().st_ino; d.chmod(0o700)
   run(); self.assertEqual(stat.S_IMODE(d.stat().st_mode),0o755);self.assertEqual((d/'resolv.conf').stat().st_ino,old_inode)
   nobody=pwd.getpwnam('nobody'); out=subprocess.check_output(['runuser','-u',nobody.pw_name,'--','cat',str(d/'resolv.conf'),str(d/'nsswitch.conf')],text=True)
   self.assertIn('nameserver 1.1.1.1',out);self.assertIn('hosts: files dns',out)
 @unittest.skipUnless(os.geteuid()==0,'root required')
 def test_symlink_refused(self):
  source=(ROOT/'vpn-appsctl').read_text();fn=source[source.index('configure_dns() {'):source.index('\ncase "${1:-}"')]
  with tempfile.TemporaryDirectory() as t:
   root=pathlib.Path(t); d=root/'vpn-apps';d.mkdir(); target=root/'private';target.write_text('keep');target.chmod(0o600);(d/'resolv.conf').symlink_to(target)
   r=subprocess.run(['bash','-ec',fn+'\nconfigure_dns "$1"','bash',str(d)],capture_output=True);self.assertNotEqual(r.returncode,0);self.assertEqual(target.read_text(),'keep');self.assertEqual(stat.S_IMODE(target.stat().st_mode),0o600)
 def test_connect_and_manual_health_use_unprivileged_monitor(self):
  source=(ROOT/'vpn-appsctl').read_text();self.assertLess(source.index('configure_dns "/etc/netns/$ns"'),source.index('openvpn --config'));self.assertIn('vpn-apps-monitor --check "${SUDO_UID:-0}"',source);self.assertIn('vpn-apps-monitor --initial "$monitor_pid" "$2" "${SUDO_UID:-0}"',source)

class ProbeTests(unittest.TestCase):
 def test_probe_success(self):
  with patch.object(monitor,'run_probe',side_effect=['1.2.3.4 STREAM api.ipify.org','205.147.30.24']) as call:
   self.assertEqual(monitor.probe(ACCOUNT),dict(ok=True,ip='205.147.30.24',dns_ok=True,https_ok=True,ip_ok=True,probe_uid=1000));self.assertEqual(call.call_count,2)
 def test_dns_failure_numeric_ip_works(self):
  with patch.object(monitor,'run_probe',side_effect=[None,'ip=205.147.30.24']):
   d=monitor.probe(ACCOUNT);self.assertFalse(d['ok']);self.assertFalse(d['dns_ok']);self.assertTrue(d['ip_ok']);self.assertIn('DNS probe failed',monitor.message(d))
 def test_https_failure(self):
  with patch.object(monitor,'run_probe',side_effect=['1.2.3.4 STREAM','garbage','ip=205.147.30.24']):
   d=monitor.probe(ACCOUNT);self.assertTrue(d['dns_ok']);self.assertFalse(d['https_ok']);self.assertTrue(d['ip_ok'])
 def test_no_ip_connectivity(self):
  with patch.object(monitor,'run_probe',side_effect=[None,None]):self.assertFalse(monitor.probe(ACCOUNT)['ip_ok'])
 def test_run_probe_drops_privileges(self):
  with patch.object(monitor.subprocess,'run',return_value=types.SimpleNamespace(returncode=0,stdout=b'hello')) as call:
   self.assertEqual(monitor.run_probe(ACCOUNT,['/usr/bin/getent','ahostsv4','example.org'],4),'hello');args=call.call_args.args[0];self.assertEqual(args[:4],['/usr/bin/ip','netns','exec','vpn-apps']);self.assertLess(args.index('/usr/sbin/runuser'),args.index('/usr/bin/getent'));self.assertIn('testuser',args);self.assertIn('-i',args)
 def test_root_caller_uses_nobody(self):self.assertNotEqual(monitor.probe_account('0').pw_uid,0)
 def test_timeout(self):
  with patch.object(monitor.subprocess,'run',side_effect=subprocess.TimeoutExpired('getent',4)):self.assertIsNone(monitor.run_probe(ACCOUNT,['getent'],4))
 def test_stale_session_not_published(self):
  with tempfile.TemporaryDirectory() as tmp, patch.object(monitor,'RUN',pathlib.Path(tmp)), patch.object(monitor,'current',side_effect=[True,False]),patch.object(monitor,'guarded_probe',return_value={'ok':True}),patch.object(monitor,'publish') as publish:
   self.assertIsNone(monitor.sample(12,'Milano',('123',456),ACCOUNT));publish.assert_not_called()
 def test_summary(self):
  d=dict(dns_ok=False,https_ok=False,ip_ok=True,ok=False,ip=None,probe_uid=1000);self.assertIn('Application DNS: failed',health_summary(d));self.assertIn('IP connectivity: OK',health_summary(d));self.assertIn('not verified',health_summary({'ok':True}))

# Extend the existing status fixture without collecting its original tests twice.
class ReportTests(unittest.TestCase):
 def setUp(self):
  self.fixture=test_status.StatusTests();self.fixture.setUp();self.addCleanup(self.fixture.doCleanups)
 def check(self,**kw):
  f=self.fixture;f.data.update(kw);f.status.write_text(json.dumps(f.data));return f.report()
 def test_new_report(self):self.assertIsNotNone(self.check(dns_ok=True,https_ok=True,ip_ok=True,probe_uid=1000))
 def test_degraded_report(self):self.assertIsNotNone(self.check(ok=False,ip=None,dns_ok=False,https_ok=False,ip_ok=True,probe_uid=1000))
 def test_root_report_rejected(self):self.assertIsNone(self.check(dns_ok=True,https_ok=True,ip_ok=True,probe_uid=0))
 def test_inconsistent_report_rejected(self):self.assertIsNone(self.check(dns_ok=False,https_ok=True,ip_ok=True,probe_uid=1000))
 def test_partial_report_rejected(self):self.assertIsNone(self.check(dns_ok=True))
# Avoid unittest collecting imported class a second time.
