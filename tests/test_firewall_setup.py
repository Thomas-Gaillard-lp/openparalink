# SPDX-License-Identifier: GPL-3.0-or-later
import json, os, pathlib, subprocess, tempfile, unittest
SOURCE=(pathlib.Path(__file__).resolve().parents[1]/'vpn-apps-firewall').read_text()
MOCK='''#!/usr/bin/env python3
import json, os, pathlib,sys
p=pathlib.Path(os.environ['FAKE_STATE']); s=json.loads(p.read_text()); a=sys.argv[1:]; s['calls'].append(a)
def save():p.write_text(json.dumps(s))
if '--get-zones' in a: print('FedoraWorkstation'+(' vpnapps' if s['zone'] else ''))
elif '--get-policies' in a: print('allow-host-ipv6'+(' vpnapps-out' if s['policy'] else ''))
elif '--info-policy=vpnapps-out' in a:
 save();sys.exit(0 if s['policy'] else 1)
elif '--new-zone=vpnapps' in a:s['zone']=True
elif '--new-policy=vpnapps-out' in a:s['policy']=True
elif '--delete-zone=vpnapps' in a:s['zone']=False
elif '--delete-policy=vpnapps-out' in a:s['policy']=False
elif '--add-masquerade' in a and s.get('fail'):save();sys.exit(1)
save()
'''
class FirewallSetupTests(unittest.TestCase):
 def run_case(self,zone=False,policy=False,owned=False,fail=False):
  with tempfile.TemporaryDirectory() as tmp:
   d=pathlib.Path(tmp); mock=d/'firewall-cmd'; mock.write_text(MOCK); mock.chmod(0o755)
   state=d/'state.json';state.write_text(json.dumps(dict(zone=zone,policy=policy,fail=fail,calls=[])))
   owned_dir=d/'owned'; owned_dir.mkdir()
   if owned:(owned_dir/'firewall-owned').write_text('legacy-policy')
   script=SOURCE.replace('export PATH=/usr/sbin:/usr/bin',f'export PATH={d}:/usr/sbin:/usr/bin').replace('[[ $EUID == 0 ]] || exit 1',':').replace('/var/lib/vpn-apps',str(owned_dir))
   # install -d is used by the real root script; for the mock the directory already exists.
   f=d/'setup.sh';f.write_text(script)
   proc=subprocess.run(['bash',str(f)],env=dict(os.environ,FAKE_STATE=str(state)),capture_output=True,text=True)
   return proc.returncode,json.loads(state.read_text()),(owned_dir/'firewall-owned').exists()
 def test_create_new(self):
  code,s,owned=self.run_case();self.assertEqual(code,0);self.assertTrue(s['zone'] and s['policy'] and owned);self.assertIn(['--permanent','--policy=vpnapps-out','--add-egress-zone=ANY'],s['calls']);self.assertIn(['--reload'],s['calls'])
 def test_existing_owned_untouched(self):
  code,s,owned=self.run_case(True,True,True);self.assertEqual(code,0);self.assertTrue(owned);self.assertNotIn(['--reload'],s['calls']);self.assertFalse(any('--new-zone=vpnapps' in x for x in s['calls']))
 def test_conflict(self):
  for z,p in [(True,False),(False,True),(True,True)]:
   code,s,owned=self.run_case(z,p);self.assertNotEqual(code,0);self.assertEqual((s['zone'],s['policy']),(z,p));self.assertFalse(owned)
 def test_rollback(self):
  code,s,owned=self.run_case(fail=True);self.assertNotEqual(code,0);self.assertFalse(s['zone'] or s['policy'] or owned)
