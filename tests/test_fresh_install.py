# SPDX-License-Identifier: GPL-3.0-or-later
import contextlib, io, json, pathlib, tempfile, unittest
from unittest.mock import patch
from test_import import m, PROFILE
class FreshInstallTests(unittest.TestCase):
 def test_first_import_and_delete(self):
  with tempfile.TemporaryDirectory() as tmp:
   base=pathlib.Path(tmp)/'profiles'; base.mkdir(); reg=pathlib.Path(tmp)/'registry.json'
   with patch.object(m,'BASE',base),patch.object(m,'REG',reg),patch.object(m,'require_admin'):
    self.assertEqual(m.registry(),{})
    with patch.object(m.sys,'argv',['vpn-apps-locations','import']),patch.object(m.sys,'stdin',io.StringIO(json.dumps({'name':'Laptop-Test','profile':PROFILE}))),contextlib.redirect_stdout(io.StringIO()):m.main()
    self.assertEqual(m.registry(),{'Laptop-Test':{'address':'195.86.6.249','protocol':'tcp','port':443,'ports':[8443,443,7770]}})
    for path in base.iterdir():self.assertEqual(path.stat().st_mode&0o777,0o600)
    text=(base/'Proton-Laptop-Test.ovpn').read_text();self.assertIn('remote 195.86.6.249 443',text);self.assertNotIn('8443',text);self.assertNotIn('update-resolv-conf',text)
    with contextlib.redirect_stdout(io.StringIO()):m.edit_location('remove',['Laptop-Test'])
    self.assertEqual(m.registry(),{});self.assertEqual(json.loads(reg.read_text()),{})
