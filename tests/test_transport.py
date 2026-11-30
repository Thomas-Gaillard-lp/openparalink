# SPDX-License-Identifier: GPL-3.0-or-later
import contextlib, io, json, pathlib, tempfile, unittest
from unittest.mock import patch
from test_import import m, PROFILE
class TransportTests(unittest.TestCase):
 def setUp(self):
  t=tempfile.TemporaryDirectory();self.addCleanup(t.cleanup);self.base=pathlib.Path(t.name);self.reg=self.base/'registry.json'
  for key,val in [('BASE',self.base),('REG',self.reg)]:
   p=patch.object(m,key,val);p.start();self.addCleanup(p.stop)
 def import_profile(self,profile,name='Test'):
  with patch.object(m,'require_admin'),patch.object(m.sys,'argv',['vpn-apps-locations','import']),patch.object(m.sys,'stdin',io.StringIO(json.dumps({'name':name,'profile':profile}))),contextlib.redirect_stdout(io.StringIO()):m.main()
 def test_udp_import(self):
  self.import_profile(PROFILE.replace('proto tcp','proto udp').replace(' 8443',' 1194'))
  self.assertEqual(m.endpoint('Test')['protocol'],'udp');self.assertEqual(m.endpoint('Test')['port'],1194);self.assertIn('proto udp4', (self.base/'Proton-Test.ovpn').read_text())
 def test_tcp_without_443(self):
  self.import_profile(PROFILE.replace(' 443',' 444'));self.assertEqual(m.endpoint('Test')['port'],8443)
 def test_set_port_and_runtime(self):
  self.import_profile(PROFILE);original=(self.base/'Proton-Test.ovpn').read_text()
  with contextlib.redirect_stdout(io.StringIO()):m.set_port('Test','8443')
  runtime=self.base/'runtime';m.runtime_config('Test',runtime)
  self.assertIn('remote 195.86.6.249 8443\n',runtime.read_text());self.assertNotIn('remote 195.86.6.249 443\n',runtime.read_text());self.assertEqual((self.base/'Proton-Test.ovpn').read_text(),original);self.assertEqual(runtime.stat().st_mode&0o777,0o600)
 def test_legacy_endpoint(self):
  (self.base/'Proton-Milano.ovpn').write_text("remote '195.86.6.249' 443\nproto tcp\n")
  self.assertEqual(m.endpoint('Milano')['port'],443); m.runtime_config('Milano',self.base/'runtime');self.assertIn('remote 195.86.6.249 443', (self.base/'runtime').read_text())
 def test_unsafe_port(self):
  self.import_profile(PROFILE)
  for v in ['0','65536','443;id','-1','1 2']:
   with self.subTest(v=v), self.assertRaises(ValueError):m.set_port('Test',v)
 def test_mixed_protocol(self):
  with self.assertRaises(ValueError):m.parse(PROFILE.replace(' 443',' 443 udp'))
 def test_endpoint_mismatch(self):
  self.import_profile(PROFILE);p=self.base/'Proton-Test.ovpn';p.write_text(p.read_text().replace('proto tcp-client','proto udp4'))
  with self.assertRaises(ValueError):m.runtime_config('Test',self.base/'runtime')
 def test_rename_retains_transport(self):
  self.import_profile(PROFILE.replace('proto tcp','proto udp'))
  with contextlib.redirect_stdout(io.StringIO()):m.edit_location('rename',['Test','New'])
  self.assertEqual(m.endpoint('New')['protocol'],'udp')
 def test_dynamic_firewall(self):
  text=(pathlib.Path(__file__).resolve().parents[1]/'vpn-appsctl').read_text()
  self.assertIn('port=\\"$port\\" protocol=\\"$protocol\\"',text);self.assertIn('ip daddr $remote $protocol dport $port',text);self.assertIn('--config "$runtimecfg"',text)
if __name__=='__main__':unittest.main()
