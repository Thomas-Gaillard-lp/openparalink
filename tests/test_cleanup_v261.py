# SPDX-License-Identifier: GPL-3.0-or-later
"""Validate the actual veth ownership checks and cleanup controller order."""
import json, os, subprocess, unittest
from unittest.mock import patch
import vpn_apps_host_guard as guard
import test_multi_backend

class PairTests(unittest.TestCase):
    def setUp(self):
        def link(name, index, other, addr):
            return dict(ifname=name, ifindex=index, link_index=other,
                        linkinfo={'info_kind':'veth'}, flags=['BROADCAST'],
                        addr_info=[dict(family='inet', local=addr, prefixlen=30)])
        self.host = [link('vpn-host-3', 9, 8, '10.203.0.9')]
        self.peer = [link('vpn-peer', 8, 9, '10.203.0.10')]
        self.residents = ''
        self.deletions = []
        self.fail_delete = False
        def fake_ip(*args):
            if args == ('netns','pids','vpn-apps-3'): return self.residents
            if args == ('-d','-j','addr','show'): return json.dumps(self.host)
            if args == ('-n','vpn-apps-3','-d','-j','addr','show'): return json.dumps(self.peer)
            if args == ('-n','vpn-apps-3','link','del','dev','vpn-peer'):
                self.deletions.append(args)
                if self.fail_delete: raise subprocess.CalledProcessError(1, args)
                self.host.clear(); self.peer.clear(); return ''
            raise AssertionError(args)
        mock = patch.object(guard, 'ip', side_effect=fake_ip)
        mock.start(); self.addCleanup(mock.stop)
    def detach(self): guard.detach_pair(3, 'vpn-apps-3')
    def test_explicit_delete_and_idempotent_retry(self):
        self.detach(); self.detach(); self.assertEqual(len(self.deletions), 1)
    def test_wrong_kind_or_address_or_peer_refused(self):
        for field, value in [('linkinfo',{'info_kind':'dummy'}),('addr_info',[]), ('link_index',999)]:
            with self.subTest(field=field):
                original=self.host[0][field]; self.host[0][field]=value
                with self.assertRaises(ValueError): self.detach()
                self.host[0][field]=original
        self.assertFalse(self.deletions)
    def test_one_sided_pair_refused(self):
        self.peer.clear()
        with self.assertRaises(ValueError): self.detach()
        self.assertFalse(self.deletions)
    def test_resident_process_refused(self):
        self.residents='123\n'
        with self.assertRaises(ValueError): self.detach()
        self.assertFalse(self.deletions)
    def test_peer_must_be_down(self):
        self.peer[0]['flags'].append('UP')
        with self.assertRaises(ValueError): self.detach()
        self.assertFalse(self.deletions)
    def test_delete_error_propagates(self):
        self.fail_delete=True
        with self.assertRaises(subprocess.CalledProcessError): self.detach()
        self.assertTrue(self.host and self.peer)
    def test_inventory_error_not_absence(self):
        with patch.object(guard,'ip',side_effect=subprocess.CalledProcessError(1,'ip')):
            with self.assertRaises(subprocess.CalledProcessError): self.detach()
        self.assertFalse(self.deletions)

@unittest.skipUnless(os.geteuid()==0,'root required for isolated fixture')
class CleanupTests(unittest.TestCase):
    def setUp(self):
        self.f=test_multi_backend.MultiBackendTests(); self.f.setUp(); self.addCleanup(self.f.doCleanups)
    def change(self, **kwargs):
        state=self.f.read(); state.update(kwargs); self.f.state.write_text(json.dumps(state))
    def test_detach_before_namespace_and_guard_removal(self):
        self.f.start_two(); self.f.call(1,'stop-all'); self.f.call(1,'cleanup-all')
        calls=self.f.read()['calls']
        for slot,ns in ((1,'vpn-apps'),(2,'vpn-apps-2')):
            self.assertLess(calls.index(['vpn_apps_host_guard.py','detach',str(slot)]),calls.index(['ip','netns','del',ns]))
            self.assertLess(calls.index(['ip','netns','del',ns]),calls.index(['vpn_apps_host_guard.py','remove',str(slot)]))
        self.assertEqual(self.f.read()['host'],{}); self.assertEqual(self.f.read()['host_guards'],{})
    def test_detach_error_preserves_guards_and_namespaces(self):
        self.f.start_two(); self.f.call(1,'stop-all'); self.change(fail_detach=1)
        self.f.call(1,'cleanup-all',ok=False)
        self.assertEqual(set(self.f.read()['host_guards']),{'1','2'})
        self.assertTrue((self.f.r/'netns/vpn-apps').exists()); self.assertTrue((self.f.r/'netns/vpn-apps-2').exists())
        self.change(fail_detach=0); self.f.call(1,'cleanup-all')
    def test_interrupted_after_veth_removal(self):
        self.f.start_two(); self.f.call(1,'stop-all')
        state=self.f.read();state['host'].pop('vpn-host');state['ns']['vpn-apps'].pop('peer')
        self.f.state.write_text(json.dumps(state)); (self.f.r/'vpn-apps-close-pending').touch()
        self.f.call(1,'cleanup-all'); self.assertEqual(self.f.read()['host_guards'],{})
    def test_retry_after_namespace_removal_before_guard_removal(self):
        self.f.start_two(); self.f.call(1,'stop-all'); self.change(fail_remove=1)
        self.f.call(1,'cleanup-all',ok=False)
        self.assertFalse((self.f.r/'netns/vpn-apps').exists()); self.assertTrue((self.f.r/'vpn-apps-close-pending').exists())
        self.assertEqual(set(self.f.read()['host_guards']),{'1','2'})
        self.change(fail_remove=0);self.f.call(1,'cleanup-all'); self.assertEqual(self.f.read()['host_guards'],{})
    def test_foreign_pair_refused(self):
        self.f.start_two(); self.f.call(1,'stop-all'); self.change(foreign_pair=1)
        self.f.call(1,'cleanup-all',ok=False)
        self.assertEqual(set(self.f.read()['host_guards']),{'1','2'}); self.assertTrue((self.f.r/'netns/vpn-apps').exists())
