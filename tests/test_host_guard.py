# SPDX-License-Identifier: GPL-3.0-or-later
"""Exercise the host guard transaction/ownership boundary without live firewall changes."""
import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch

import vpn_apps_host_guard as guard
from test_dns_health import monitor, ACCOUNT


@unittest.skipUnless(os.geteuid() == 0, 'root-owned fixtures required')
class HostGuardTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory(); self.addCleanup(temp.cleanup)
        self.run = Path(temp.name)
        self.tables = {}; self.transactions = []; self.fail_transaction = False
        self.p = guard.parameters(1, '195.86.6.249', 'tcp', 443)
        self.q = guard.parameters(2, '149.102.245.129', 'udp', 1194)
        def fake_nft(*args, data=None):
            if args == ('-j', 'list', 'tables'):
                return json.dumps({'nftables': [{'table': {'family':'inet','name': t}} for t in self.tables]})
            if args[:4] == ('-y','list','table','inet'):
                return self.tables[args[-1]]
            if args == ('-f','-'):
                if self.fail_transaction:
                    raise subprocess.CalledProcessError(1, 'nft')
                self.transactions.append(data)
                content = data[data.index('table inet opl_host_', data.index('\n')+1) if data.startswith('delete ') else 0:]
                name = content.split()[2]
                self.tables[name] = content
                return ''
            if args[:3] == ('delete','table','inet'):
                del self.tables[args[-1]]; return ''
            raise AssertionError(args)
        patcher = patch.object(guard, 'nft', side_effect=fake_nft)
        patcher.start(); self.addCleanup(patcher.stop)

    def install(self, p=None):
        guard.install(p or self.p, self.run)

    def test_exact_host_rules_and_slot_addresses(self):
        self.install(); self.install(self.q)
        rules = self.tables['opl_host_2']
        self.assertIn('iifname "vpn-host-2" ip saddr 10.203.0.6 ip daddr 149.102.245.129 udp dport 1194', rules)
        self.assertIn('hook prerouting priority -150', rules)
        self.assertIn('hook input priority -150', rules)
        self.assertIn('hook forward priority -150', rules)
        self.assertIn('oifname "vpn-host-2" counter drop', rules)
        self.assertIn('ct state established,related accept', rules)
        self.assertIn('hook postrouting priority 99', rules)
        self.assertEqual(rules.count('masquerade'), 1)
        self.assertTrue(guard.matches(self.p) and guard.matches(self.q))
        self.assertEqual(guard.names(8)[2], '10.203.0.30')

    def test_replacement_is_single_transaction_and_other_slot_unchanged(self):
        self.install(); self.install(self.q); other = self.tables['opl_host_2']
        changed = dict(self.p, port=8443)
        self.install(changed)
        self.assertTrue(self.transactions[-1].startswith('delete table inet opl_host_1\ntable inet opl_host_1'))
        self.assertEqual(guard.read_marker(1,self.run), changed)
        self.assertEqual(self.tables['opl_host_2'], other)
        self.assertNotIn('443 accept', self.tables['opl_host_1'].replace('8443 accept',''))

    def test_failed_atomic_replacement_keeps_old_record_and_rules(self):
        self.install(); original = self.tables.copy(); self.fail_transaction = True
        with self.assertRaises(subprocess.CalledProcessError): self.install(dict(self.p, port=8443))
        self.assertEqual(self.tables, original)
        self.assertEqual(guard.read_marker(1,self.run), self.p)

    def test_foreign_table_refused_without_mutation(self):
        self.tables['opl_host_1'] = guard.rules(**self.p)
        with self.assertRaises(FileNotFoundError): self.install()
        self.assertFalse(self.transactions)

    def test_tampered_table_refused_without_mutation(self):
        self.install(); self.tables['opl_host_1'] = self.tables['opl_host_1'].replace('drop','accept')
        with self.assertRaises(ValueError): self.install()
        self.assertEqual(len(self.transactions), 1)

    def test_missing_table_can_be_recreated_after_reload(self):
        self.install(); self.tables.clear(); self.install()
        self.assertTrue(guard.matches(self.p))

    def test_verify_requires_root_record_exact_endpoint_and_rules(self):
        self.install(); session=self.run/'session.json'
        session.write_text(json.dumps(self.p)); session.chmod(0o644)
        self.assertTrue(guard.verify(1, session,self.run))
        self.assertFalse(guard.verify(2,session,self.run))
        self.tables['opl_host_1'] += '\nchain unexpected {}\n'
        self.assertFalse(guard.verify(1,session,self.run))
        self.tables['opl_host_1']=guard.rules(**self.p)
        session.write_text(json.dumps(dict(self.p, port=8443)))
        self.assertFalse(guard.verify(1,session,self.run))

    def test_marker_symlink_and_writable_marker_rejected(self):
        self.install(); path=guard.marker(1,self.run); path.chmod(0o666)
        with self.assertRaises(ValueError): self.install()
        path.unlink(); path.symlink_to(self.run/'missing')
        with self.assertRaises(ValueError): self.install()

    def test_cleanup_refuses_live_interface_and_modified_table(self):
        self.install()
        with patch.object(guard.subprocess,'run',return_value=subprocess.CompletedProcess([],0,'[{"ifname":"vpn-host"}]','')):
            with self.assertRaises(ValueError): guard.remove(1,self.run)
        self.assertTrue(guard.matches(self.p))
        self.tables['opl_host_1']=self.tables['opl_host_1'].replace('drop','accept')
        with patch.object(guard.subprocess,'run',return_value=subprocess.CompletedProcess([],0,'[]','')):
            with self.assertRaises(ValueError): guard.remove(1,self.run)
        self.assertTrue(guard.marker(1,self.run).exists())

    def test_cleanup_owned_only_and_preserves_other_slots(self):
        self.install(); self.install(self.q)
        self.tables['opl_host_3']='unrelated'
        with patch.object(guard.subprocess,'run',return_value=subprocess.CompletedProcess([],0,'[]','')):
            guard.remove(1,self.run); guard.remove(3,self.run)
        self.assertNotIn('opl_host_1',self.tables)
        self.assertIn('opl_host_2',self.tables); self.assertIn('opl_host_3',self.tables)
        self.assertFalse(guard.marker(1,self.run).exists())

    def test_reject_malformed_parameters(self):
        for args in [(0,'1.2.3.4','tcp',443),(9,'1.2.3.4','tcp',443), (1,'::1','tcp',443),
                     (1,'1.2.3.4','tcp;drop',443),(1,'1.2.3.4','tcp',True),(1,'1.2.3.4','tcp',65536)]:
            with self.subTest(args=args), self.assertRaises(ValueError): guard.parameters(*args)

    def test_health_requires_both_guards(self):
        with patch.object(monitor,'verify_session_guard',return_value=True), patch.object(monitor,'verify_host_guard',return_value=False), patch.object(monitor,'probe') as probe:
            self.assertFalse(monitor.guarded_probe(ACCOUNT)['guard_ok']); probe.assert_not_called()
        with patch.object(monitor,'verify_session_guard',return_value=False), patch.object(monitor,'verify_host_guard',return_value=True), patch.object(monitor,'probe') as probe:
            self.assertFalse(monitor.guarded_probe(ACCOUNT)['guard_ok']); probe.assert_not_called()


class NormalizationTests(unittest.TestCase):
    def test_only_whitespace_is_ignored(self):
        original=guard.rules(1,'195.86.6.249','tcp',443)
        self.assertEqual(guard.normalize(original),guard.normalize(original.replace('established,related','established, related').replace('  ','\t')))
        self.assertNotEqual(guard.normalize(original),guard.normalize(original.replace('drop','accept')))
