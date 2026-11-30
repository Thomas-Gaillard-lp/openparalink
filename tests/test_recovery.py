# SPDX-License-Identifier: GPL-3.0-or-later
import pathlib,sys,unittest
sys.path.insert(0,str(pathlib.Path(__file__).resolve().parents[1]))
from vpn_apps_recovery import Recovery
class RecoveryTests(unittest.TestCase):
 def test_no_retry_without_target(self):
  r=Recovery();r.schedule(0);self.assertIsNone(r.due)
 def test_backoff_and_limit(self):
  r=Recovery();r.reset('Milano')
  now=0
  for delay in (30,60,120):
   r.schedule(now);self.assertFalse(r.ready(True,now+delay-1));self.assertFalse(r.ready(False,now+delay));self.assertTrue(r.ready(True,now+delay));self.assertEqual(r.take(),'Milano');now+=delay
  r.schedule(now);self.assertIsNone(r.due);self.assertFalse(r.ready(True,999))
 def test_deduplicate_and_reset(self):
  r=Recovery();r.reset('Milano')
  for i in (1,1,1,2):self.assertFalse(r.health({'checked':i,'ok':False}))
  self.assertTrue(r.health({'checked':3,'ok':False}));r.schedule(0);self.assertEqual(r.take(),'Milano');self.assertEqual(r.attempts,1)
  self.assertFalse(r.health({'checked':4,'ok':True}));self.assertEqual(r.attempts,0);self.assertEqual(r.failures,0)
 def test_explicit_disconnect(self):
  r=Recovery();r.reset('Milano');r.schedule(0);r.reset();self.assertFalse(r.ready(True,1000));self.assertIsNone(r.target)
if __name__=='__main__':unittest.main()
