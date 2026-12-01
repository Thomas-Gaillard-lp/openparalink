# SPDX-License-Identifier: GPL-3.0-or-later
"""Exercise the v2.7.1 idle-resource policy with the actual Bash controller.

The controller fixture does not touch the running machine's network or firewall.
"""
import fcntl
import json
import os
import shutil
import unittest
from pathlib import Path
from unittest.mock import patch
import vpn_apps_host_guard as host
import test_multi_backend


@unittest.skipUnless(os.geteuid() == 0, 'root required for isolated fixture')
class IdleLifecycle(unittest.TestCase):
    def setUp(self):
        self.f = test_multi_backend.MultiBackendTests()
        self.f.setUp()
        self.addCleanup(self.f.doCleanups)

    def setting(self, **kw):
        state = self.f.read()
        state.update(kw)
        self.f.state.write_text(json.dumps(state))

    def assert_released(self, slot):
        name = 'vpn-apps' if slot == 1 else f'vpn-apps-{slot}'
        h = 'vpn-host' if slot == 1 else f'vpn-host-{slot}'
        self.assertNotIn(name, self.f.read()['ns'])
        self.assertNotIn(h, self.f.read()['host'])
        self.assertNotIn(str(slot), self.f.read()['host_guards'])
        self.assertFalse((self.f.r / 'netns' / name).exists())
        for suffix in ('-owned','-session.json','-health.json','-security.json','-close-pending','.pid'):
            self.assertFalse((self.f.r / (name+suffix)).exists(), suffix)
        self.assertFalse((self.f.root / 'etc/netns' / name).exists())
        self.assertFalse((self.f.root / 'var/lib/vpn-apps' / (name+'-owned')).exists())

    def test_desktop_disconnect_releases_one_slot_not_other(self):
        self.f.start_two()
        other = (self.f.r/'vpn-apps-2.pid').read_text()
        self.f.call(1, 'stop', '--reclaim')
        self.assert_released(1)
        self.assertEqual((self.f.r/'vpn-apps-2.pid').read_text(), other)
        self.assertTrue(self.f.read()['ns']['vpn-apps-2']['peer_up'])
        self.assertIn('2', self.f.read()['host_guards'])
        calls = self.f.read()['calls']
        self.assertLess(calls.index(['vpn_apps_host_guard.py','detach','1']), calls.index(['ip','netns','del','vpn-apps']))
        self.assertLess(calls.index(['ip','netns','del','vpn-apps']), calls.index(['vpn_apps_host_guard.py','remove','1']))
        self.assertTrue((self.f.r/'vpn-apps-probe.lock').exists())

    def test_repeated_connect_disconnect_cycles_reuse_empty_slot(self):
        for target in ('Milano','Marseille','UDP'):
            self.f.call(1,'start-new',target)
            self.f.call(1,'stop','--reclaim')
            self.assert_released(1)
        self.assertEqual(self.f.read()['ns'],{})
        self.assertEqual(self.f.read()['host_guards'],{})

    def test_start_reconciles_old_slots_but_not_occupied_or_excluded(self):
        self.f.start_two()
        self.f.call(1,'stop')  # exact legacy idle state
        self.f.call(3,'start-new','Milano');self.f.call(3,'stop')
        other = (self.f.r/'vpn-apps-2.pid').read_text()
        self.f.call(4,'start-new','UDP','1194','--reconcile-idle=1,2,4')
        self.assert_released(1)
        self.assertEqual((self.f.r/'vpn-apps-2.pid').read_text(),other)
        self.assertTrue((self.f.r/'netns/vpn-apps-3').exists())  # caller-protected slot
        self.assertTrue((self.f.r/'vpn-apps-4.pid').exists())

    def test_start_reclaims_selected_legacy_slot(self):
        self.f.call(1,'start-new','Milano');self.f.call(1,'stop')
        self.f.call(1,'start-new','Marseille','--reconcile-idle=1')
        calls=self.f.read()['calls']
        self.assertEqual(calls.count(['ip','netns','add','vpn-apps']),2)
        self.assertEqual(calls.count(['ip','netns','del','vpn-apps']),1)
        self.assertTrue((self.f.r/'vpn-apps.pid').exists())
        self.assertEqual(json.loads((self.f.r/'vpn-apps-session.json').read_text())['server'],'Marseille')

    def test_shutdown_reclaims_all_legacy_and_active(self):
        self.f.start_two();self.f.call(1,'stop')
        self.f.call(1,'stop-all','--reclaim')
        for slot in (1,2):self.assert_released(slot)
        self.f.call(1,'stop-all','--reclaim')  # idempotent idle quit

    def test_idle_reclaim_never_closes_residents_or_raises_peer(self):
        self.f.call(1,'start-new','Milano')
        self.f.call(1,'launch-for','Milano','/usr/bin/true')
        app_pid=self.f.read()['launches'][0][2]
        # Simulate a daemon that is gone, with apps still resident and the peer down.
        pid=int((self.f.r/'vpn-apps.pid').read_text())
        shutil.rmtree(self.f.p/str(pid))
        (self.f.r/'vpn-apps.pid').unlink()
        state=self.f.read();state['ns']['vpn-apps']['peer_up']=False;self.f.state.write_text(json.dumps(state))
        self.f.call(1,'reclaim-idle')
        self.assertTrue((self.f.p/str(app_pid)).exists())
        self.assertTrue((self.f.r/'netns/vpn-apps').exists())
        self.assertIn('1',self.f.read()['host_guards'])
        self.assertFalse(any(c[:2]==['vpn_apps_instances.py','close-apps'] for c in self.f.read()['calls']))

    def test_idle_reclaim_refuses_up_peer_or_uncertain_guard(self):
        self.f.call(1,'start-new','Milano');self.f.call(1,'stop')
        state=self.f.read();state['ns']['vpn-apps']['peer_up']=True;self.f.state.write_text(json.dumps(state))
        self.f.call(1,'reclaim-idle');self.assertTrue((self.f.r/'netns/vpn-apps').exists())
        state=self.f.read();state['ns']['vpn-apps']['peer_up']=False;state['foreign_guard']=1;self.f.state.write_text(json.dumps(state))
        self.f.call(1,'reclaim-idle');self.assertTrue((self.f.r/'netns/vpn-apps').exists())
        self.assertFalse(any(c==['vpn_apps_host_guard.py','detach','1'] for c in self.f.read()['calls']))

    def test_foreign_inode_and_pending_teardown_preserved(self):
        self.f.start_two();self.f.call(1,'stop');self.f.call(2,'stop')
        (self.f.r/'vpn-apps-owned').write_text('0')
        (self.f.r/'vpn-apps-2-close-pending').touch()
        self.f.call(1,'reclaim-idle')
        for name in ('vpn-apps','vpn-apps-2'):self.assertTrue((self.f.r/'netns'/name).exists())

    def test_worker_locks_preserved_and_deferred(self):
        self.f.call(1,'start-new','Milano');self.f.call(1,'stop')
        lock=self.f.r/'vpn-apps-inspection.lock';lock.touch(mode=0o600)
        inode=lock.stat().st_ino
        with lock.open('rb') as fd:
            fcntl.flock(fd,fcntl.LOCK_EX)
            result=self.f.call(1,'reclaim-idle')
            self.assertIn('worker lock unavailable',result.stdout)
            self.assertTrue((self.f.r/'netns/vpn-apps').exists())
        self.f.call(1,'reclaim-idle');self.assert_released(1)
        self.assertEqual(lock.stat().st_ino,inode)

    def test_partial_cleanup_retries_without_weakening_guard(self):
        self.f.call(1,'start-new','Milano');self.setting(fail_detach=1)
        self.f.call(1,'stop','--reclaim',ok=False)
        self.assertTrue((self.f.r/'vpn-apps-close-pending').exists())
        self.assertIn('1',self.f.read()['host_guards'])
        self.assertFalse(self.f.read()['ns']['vpn-apps']['peer_up'])
        self.setting(fail_detach=0,fail_remove=1)
        self.f.call(1,'stop','--reclaim',ok=False)
        self.assertFalse((self.f.r/'netns/vpn-apps').exists())
        self.assertTrue((self.f.r/'vpn-apps-close-pending').exists())
        self.assertIn('1',self.f.read()['host_guards'])
        self.setting(fail_remove=0)
        self.f.call(1,'stop','--reclaim');self.assert_released(1)

    def test_persistent_configuration_after_boot_is_reclaimed_without_live_link(self):
        self.f.call(1,'start-new','Milano');self.f.call(1,'stop')
        # Simulate volatile network resources and /run metadata disappearing at reboot.
        (self.f.r/'netns/vpn-apps').unlink()
        for p in self.f.r.glob('vpn-apps-*'):
            if p.is_file():p.unlink()
        state=self.f.read();state['ns'].clear();state['host'].clear();state['host_guards'].clear();self.f.state.write_text(json.dumps(state))
        self.f.call(1,'reclaim-idle');self.assert_released(1)

    def test_invalid_reconcile_arguments_rejected(self):
        for arg in ('--reconcile-idle=0','--reconcile-idle=1,9','--reconcile-idle=1/2','--reconcile-idle='):
            self.f.call(1,'start-new','Milano',arg,ok=False)
        self.assertFalse(self.f.read()['ns'])


class GuardOwnership(unittest.TestCase):
    def test_existing_unowned_table_never_reclaimable(self):
        import tempfile
        with tempfile.TemporaryDirectory() as t,patch.object(host,'exists',return_value=True):
            self.assertFalse(host.reclaimable(1,Path(t)))

    def test_absent_table_without_marker_reclaimable(self):
        import tempfile
        with tempfile.TemporaryDirectory() as t,patch.object(host,'exists',return_value=False):
            self.assertTrue(host.reclaimable(1,Path(t)))
