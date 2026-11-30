# SPDX-License-Identifier: GPL-3.0-or-later
import pathlib,sys,unittest
sys.path.insert(0,str(pathlib.Path(__file__).resolve().parents[1]))
from vpn_apps_status import clean_helper_output,location_message
class OutputTests(unittest.TestCase):
 def test_fingerprint(self): self.assertEqual(clean_helper_output('Place your right index finger on the fingerprint reader\nImported Marseille'),'Imported Marseille')
 def test_other_auth(self): self.assertEqual(clean_helper_output('Swipe your finger across the sensor.\nRenamed Milan'),'Renamed Milan')
 def test_preserves_errors(self): self.assertEqual(clean_helper_output('Fingerprint reader unavailable\nAUTH_FAILED'),'Fingerprint reader unavailable\nAUTH_FAILED')
 def test_structured_popup(self): self.assertEqual(location_message('Place your right index finger on the fingerprint reader\nImported Marseille','Import location'),'Imported Marseille')
 def test_unknown_popup(self): self.assertEqual(location_message('unexpected output','Import location'),'Location imported.')
 def test_reject_invalid_location_message(self): self.assertEqual(location_message('Imported <html>','Import location'),'Location imported.')
 def test_no_process(self):
  import tempfile,os
  from vpn_apps_status import inspect_processes
  with tempfile.TemporaryDirectory() as t:
   p=pathlib.Path(t); self.assertIn('No matching visible process',inspect_processes(['/usr/bin/discord'],os.getuid(),p,p/'vpn'))
 def test_namespace_match(self):
  import tempfile,os
  from vpn_apps_status import inspect_processes
  with tempfile.TemporaryDirectory() as t:
   p=pathlib.Path(t); (p/'123/ns').mkdir(parents=True); (p/'self/ns').mkdir(parents=True)
   (p/'vpn').touch(); (p/'direct').touch(); (p/'123/ns/net').symlink_to(p/'vpn'); (p/'self/ns/net').symlink_to(p/'direct'); (p/'123/exe').symlink_to('/usr/bin/Discord'); (p/'123/comm').write_text('Discord\n')
   self.assertIn('123: VPN namespace',inspect_processes(['/usr/bin/discord'],os.getuid(),p,p/'vpn'))
