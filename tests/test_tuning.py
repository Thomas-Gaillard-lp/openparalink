# SPDX-License-Identifier: GPL-3.0-or-later
import contextlib,io,json,pathlib,tempfile,unittest
from unittest.mock import patch
from test_import import m,PROFILE
class TuningTests(unittest.TestCase):
 def setUp(self):
  t=tempfile.TemporaryDirectory();self.addCleanup(t.cleanup);self.base=pathlib.Path(t.name);self.reg=self.base/'reg.json'
  for k,v in [('BASE',self.base),('REG',self.reg)]:
   x=patch.object(m,k,v);x.start();self.addCleanup(x.stop)
 def add(self,udp=False):
  profile=PROFILE.replace('proto tcp','proto udp') if udp else PROFILE
  with patch.object(m,'require_admin'),patch.object(m.sys,'argv',['vpn-apps-locations','import']),patch.object(m.sys,'stdin',io.StringIO(json.dumps({'name':'Test','profile':profile}))),contextlib.redirect_stdout(io.StringIO()):m.main()
 def tune(self,value):
  with contextlib.redirect_stdout(io.StringIO()):m.set_tuning('Test',json.dumps(value))
 def test_defaults_unchanged(self):
  self.add();path=self.base/'runtime';m.runtime_config('Test',path);self.assertEqual(path.read_bytes(),(self.base/'Proton-Test.ovpn').read_bytes());self.assertNotIn('tuning',m.endpoint('Test'))
 def test_overrides_and_reset(self):
  self.add();original=(self.base/'Proton-Test.ovpn').read_bytes();self.tune({'mtu':1400,'sndbuf':65536,'rcvbuf':32768,'nodelay':True});path=self.base/'runtime';m.runtime_config('Test',path);text=path.read_text();self.assertIn('tun-mtu 1400\n',text);self.assertEqual(text.count('tun-mtu '),1);self.assertIn('sndbuf 65536\n',text);self.assertIn('pull-filter ignore "sndbuf "',text);self.assertIn('rcvbuf 32768\n',text);self.assertIn('socket-flags TCP_NODELAY',text);self.assertEqual((self.base/'Proton-Test.ovpn').read_bytes(),original);self.tune({});m.runtime_config('Test',path);self.assertEqual(path.read_bytes(),original)
 def test_port_and_rename_preserve_tuning(self):
  self.add();self.tune({'mtu':1400});
  with contextlib.redirect_stdout(io.StringIO()):m.set_port('Test','8443');m.edit_location('rename',['Test','New'])
  self.assertEqual(m.endpoint('New')['tuning'],{'mtu':1400});self.assertEqual(m.endpoint('New')['port'],8443)
 def test_invalid_options(self):
  self.add();original=self.reg.read_bytes()
  for data in [{'mtu':1279},{'mtu':1501},{'mtu':True},{'sndbuf':1},{'sndbuf':1048577},{'nodelay':'true'},{'script':'evil'},['mtu'],{'rcvbuf':'123\nup /bin/sh'}]:
   with self.subTest(data=data),self.assertRaises(ValueError):self.tune(data)
  self.assertEqual(self.reg.read_bytes(),original)
 def test_udp_no_tcp_flags(self):
  self.add(True)
  with self.assertRaises(ValueError):self.tune({'nodelay':True})
  self.tune({'mtu':1400,'nodelay':False});m.runtime_config('Test',self.base/'runtime');self.assertNotIn('TCP_NODELAY',(self.base/'runtime').read_text())
 def test_zero_defaults(self):
  self.add();self.tune({'mtu':0,'sndbuf':0,'rcvbuf':0,'nodelay':False});self.assertNotIn('tuning',m.endpoint('Test'))
