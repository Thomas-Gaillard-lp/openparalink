# SPDX-License-Identifier: GPL-3.0-or-later
"""Exercise production controller invocation and safety gates with mocked networking."""
import json
import os
import unittest
import test_multi_backend

@unittest.skipUnless(os.geteuid()==0,'root required for isolated fixture')
class DCOTests(unittest.TestCase):
    def setUp(self):
        self.f = test_multi_backend.MultiBackendTests()
        self.f.setUp()
        self.addCleanup(self.f.doCleanups)

    def setting(self, key, value):
        state = self.f.read(); state[key] = value
        self.f.state.write_text(json.dumps(state))

    def invocations(self):
        return [c for c in self.f.read()['calls'] if c[:3]==['ip','netns','exec'] and len(c)>4 and c[4]=='openvpn']

    def test_tcp_udp_and_versions_force_userspace(self):
        self.setting('openvpn_version','OpenVPN 2.6.14')
        self.f.call(1,'start-new','Milano')
        self.setting('openvpn_version','OpenVPN 2.7.9')
        self.f.call(2,'start-new','UDP')
        self.assertEqual(len(self.invocations()),2)
        for args in self.invocations():
            self.assertEqual(args.count('--disable-dco'),1)
        for ns in ('vpn-apps','vpn-apps-2'):
            state=self.f.read()['ns'][ns]
            self.assertEqual(state['pin']['endpoint'],state['fallback'])
            self.assertTrue(state['policy'])

    def test_failed_pin_never_starts_daemon(self):
        self.setting('fail_pin','vpn-apps')
        self.assertIn('Cannot pin',self.f.call(1,'start-new','Milano',ok=False).stdout)
        self.assertFalse(self.invocations())

    def test_bad_preflight_route_never_starts_daemon(self):
        self.setting('bad_route','vpn-apps')
        self.assertIn('not verified',self.f.call(1,'start-new','Milano',ok=False).stdout)
        self.assertFalse(self.invocations())

    def test_bad_post_init_route_stops_daemon_without_health(self):
        self.setting('bad_route_after_start','vpn-apps')
        self.assertIn('changed during initialization',self.f.call(1,'start-new','Milano',ok=False).stdout)
        self.assertFalse((self.f.r/'vpn-apps.pid').exists())
        self.assertFalse((self.f.r/'vpn-apps-health.json').exists())

    def test_dco_device_rejected_even_if_option_passed(self):
        self.setting('dco_interface','vpn-apps')
        self.assertIn('userspace TUN required',self.f.call(1,'start-new','Milano',ok=False).stdout)
        self.assertFalse((self.f.r/'vpn-apps.pid').exists())
        self.assertFalse((self.f.r/'vpn-apps-health.json').exists())
        self.assertEqual(len(self.invocations()),1)

    def test_launch_rechecks_route(self):
        self.f.call(1,'start-new','Milano')
        self.setting('bad_route','vpn-apps')
        self.assertIn('refusing launch',self.f.call(1,'launch-for','Milano','/usr/bin/true',ok=False).stdout)
        self.assertFalse(self.f.read()['launches'])

    def test_failed_stop_aborts_other_slots(self):
        self.f.start_two(); self.setting('fail_stop','vpn-apps')
        self.assertIn('Further namespace cleanup halted',self.f.call(1,'stop-all',ok=False).stdout)
        self.assertTrue((self.f.r/'vpn-apps-close-pending').exists())
        self.assertTrue((self.f.r/'vpn-apps-2.pid').exists())
        self.assertNotIn(['ip','-n','vpn-apps-2','link','set','vpn-peer','down'],self.f.read()['calls'])
        self.assertNotIn('slot=2 requested',(self.f.root/'var/lib/vpn-apps/shutdown.log').read_text())

    def test_failed_cleanup_aborts_other_slots(self):
        self.f.start_two(); self.setting('fail_stop','vpn-apps')
        self.f.call(1,'cleanup-all',ok=False)
        self.assertTrue((self.f.r/'vpn-apps-2.pid').exists())
        self.assertTrue((self.f.r/'netns/vpn-apps').exists())

    def test_route_replaced_on_slot_reuse(self):
        self.f.call(1,'start-new','Milano');self.f.call(1,'stop');self.f.call(1,'start-new','Marseille')
        state=self.f.read()['ns']['vpn-apps']
        self.assertEqual(state['pin']['endpoint'],'149.102.245.129/32')
        self.assertEqual(state['fallback'],state['pin']['endpoint'])
