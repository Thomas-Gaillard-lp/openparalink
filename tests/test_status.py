# SPDX-License-Identifier: GPL-3.0-or-later
import json, pathlib, sys, tempfile, unittest
from unittest.mock import patch
sys.path.insert(0,str(pathlib.Path(__file__).resolve().parents[1]))
from vpn_apps_status import health_report,parse_ip_output,location_result
class StatusTests(unittest.TestCase):
 def setUp(self):
  self.tmp=tempfile.TemporaryDirectory(); self.addCleanup(self.tmp.cleanup); self.run=pathlib.Path(self.tmp.name); self.proc=self.run/'proc'; (self.proc/'8737').mkdir(parents=True)
  self.pid=self.run/'vpn-apps.pid'; self.pid.write_text('8737\n'); self.stat=self.proc/'8737'/'stat'; self.stat.write_text('8737 (openvpn) '+' '.join(['S']+['0']*18+['86426']))
  self.data={'pid':8737,'identity':'86426','server':'Milano','ok':True,'ip':'205.147.30.26','checked':928.56}; self.status=self.run/'vpn-apps-health.json'; self.status.write_text(json.dumps(self.data))
 def report(self,now=930):return health_report({'Milano':'195.86.6.249'},self.run,self.proc,now)
 def test_valid(self):self.assertEqual(self.report(),self.data)
 def test_private_pid(self):
  old=pathlib.Path.read_text
  def read(p,*a,**k):
   if p==self.pid:raise PermissionError()
   return old(p,*a,**k)
  with patch.object(pathlib.Path,'read_text',read):self.assertEqual(self.report(),self.data)
 def test_private_process(self):
  old=pathlib.Path.read_text
  def read(p,*a,**k):
   if p==self.stat:raise PermissionError()
   return old(p,*a,**k)
  with patch.object(pathlib.Path,'read_text',read):self.assertEqual(self.report(),self.data)
 def test_stale(self):self.assertIsNone(self.report(1010))
 def test_pid_reuse(self):self.stat.write_text(self.stat.read_text().replace('86426','86427'));self.assertIsNone(self.report())
 def test_stopped(self):self.pid.unlink();self.assertIsNone(self.report())
 def test_unsafe(self):self.status.chmod(0o666);self.assertIsNone(self.report())
 def test_fingerprint_output(self):self.assertEqual(parse_ip_output('Place your right index finger on the fingerprint reader\n205.147.30.26'),'205.147.30.26');self.assertEqual(location_result('Place your finger\nImported Milano','Import location'),'Milano')
 def test_invalid_ip(self):
  with self.assertRaises(ValueError):parse_ip_output('Place your finger')
