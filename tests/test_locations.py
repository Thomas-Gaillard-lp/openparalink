# SPDX-License-Identifier: GPL-3.0-or-later
import contextlib,io,pathlib,tempfile,unittest
from unittest.mock import patch
from test_import import m
class LocationsTests(unittest.TestCase):
 def setUp(self):
  self.tmp=tempfile.TemporaryDirectory();self.addCleanup(self.tmp.cleanup);base=pathlib.Path(self.tmp.name)
  self.p1=patch.object(m,'BASE',base);self.p2=patch.object(m,'REG',base/'registry.json');self.p1.start();self.p2.start();self.addCleanup(self.p1.stop);self.addCleanup(self.p2.stop)
  for name in m.BUILTINS:(base/f'Proton-{name}.ovpn').write_text('ca existing.pem\n')
 def call(self,op,args):
  with contextlib.redirect_stdout(io.StringIO()):m.edit_location(op,args)
 def test_rename(self):
  self.call('rename',['Milano','Italy']);self.assertNotIn('Milano',m.registry());self.assertEqual(m.registry()['Italy'],m.BUILTINS['Milano']);self.assertEqual((m.BASE/'Proton-Italy.ovpn').read_text(),'ca existing.pem\n');self.assertFalse((m.BASE/'Proton-Milano.ovpn').exists())
 def test_remove_persists(self):
  self.call('remove',['Milano']);self.assertNotIn('Milano',m.registry());self.assertEqual(len(list(m.BASE.glob('Proton-Milano.ovpn.removed-*'))),1)
 def test_remove_last(self):
  self.call('remove',['Milano']);self.call('remove',['Marseille']);self.call('remove',['Netherlands']);self.assertEqual(m.registry(),{})
 def test_empty_new_install(self):
  for p in m.BASE.glob('*.ovpn'):p.unlink()
  self.assertEqual(m.registry(),{})
 def test_legacy_partial(self):
  (m.BASE/'Proton-Marseille.ovpn').unlink();self.assertEqual(set(m.registry()),{'Milano','Netherlands'})
 def test_bad_name(self):
  for new in ('../etc','Marseille','milano'):
   with self.subTest(new=new):self.assertRaises(ValueError,self.call,'rename',['Milano',new])
 def test_rollback(self):
  with patch.object(m,'atomic',side_effect=OSError('test')):
   self.assertRaises(OSError,self.call,'rename',['Milano','Italy']);self.assertRaises(OSError,self.call,'remove',['Milano'])
  self.assertTrue((m.BASE/'Proton-Milano.ovpn').exists());self.assertFalse((m.BASE/'Proton-Italy.ovpn').exists());self.assertIn('Milano',m.registry())
