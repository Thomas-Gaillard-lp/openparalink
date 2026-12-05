# SPDX-License-Identifier: GPL-3.0-or-later
import subprocess
import unittest
from unittest.mock import patch
from vpn_apps_instances import Instance
from vpn_apps_wireguard import parse
from vpn_apps_wireguard_runtime import (Runtime, RuntimeFailure, app_rules, transport_rules,
                                        kernel_config, command, session)
from test_wireguard_foundation import PROFILE, key


class RuntimeTests(unittest.TestCase):
    def setUp(self):
        self.profile = parse(PROFILE)

    def test_guards(self):
        for slot in range(1, 9):
            i = Instance(slot)
            rules = transport_rules(i, self.profile.endpoint)
            self.assertIn(f'ip saddr {i.peer_ip} ip daddr 8.8.8.8 udp dport 51820', rules)
            self.assertIn('udp sport 51820 ct state established', rules)
            self.assertEqual(rules.count('policy drop'), 3)
            self.assertNotIn('skuid', rules)
            self.assertNotIn('oifname "lo" accept', rules)
        self.assertEqual(app_rules().count('policy drop'), 3)
        self.assertIn('oifname "wg0" meta nfproto ipv4', app_rules())
        self.assertNotIn('vpn-peer', app_rules())

    def test_kernel_config(self):
        conf = kernel_config(self.profile)
        self.assertIn('AllowedIPs = 0.0.0.0/0\n', conf)
        self.assertNotIn('::/0', conf)
        for field in ('Address', 'DNS', 'MTU', 'PostUp', 'FwMark'):
            self.assertNotIn(field, conf)
        self.assertIn(key(1), conf)

    def test_secret_free_command_failure(self):
        with patch('vpn_apps_wireguard_runtime.subprocess.run',
                   side_effect=subprocess.CalledProcessError(1, ['wg'], stderr=key(1))):
            with self.assertRaises(RuntimeFailure) as ctx:
                command('wg', 'setconf', 'wg0', '/dev/stdin', data=key(1))
        self.assertNotIn(key(1), str(ctx.exception))
        self.assertTrue(ctx.exception.__suppress_context__)

    @patch('vpn_apps_wireguard_runtime.os.geteuid', return_value=1000)
    def test_no_unprivileged_session(self, _):
        with self.assertRaises(RuntimeFailure):
            with session(1, self.profile):
                self.fail('unprivileged session')

    def test_activation_order_and_secret_stdin(self):
        r = Runtime(2, self.profile)
        events = []
        def record(*args, **kwargs):
            events.append((args, kwargs))
        with patch.object(r, 'preflight'), patch.object(r, 'create_namespace', side_effect=record), \
             patch.object(r, 'host_matches', return_value=True), patch.object(r, 'structure_ok', return_value=True), \
             patch.object(r, 'create_resolver', side_effect=lambda: record('resolver')), \
             patch('vpn_apps_wireguard_runtime.command', side_effect=record):
            r.start()
        args = [a for a, _ in events]
        host_guard = args.index(('nft', '-f', '-'))
        host_up = args.index(('ip', 'link', 'set', 'vpn-host-2', 'up'))
        tx_up = args.index(('ip', '-n', r.transport, 'link', 'set', 'vpn-peer', 'up'))
        tunnel_up = args.index(('ip', '-n', r.app, 'link', 'set', 'wg0', 'up'))
        self.assertLess(1, host_guard)
        self.assertLess(host_guard, host_up)
        self.assertLess(host_up, tx_up)
        self.assertLess(tx_up, tunnel_up)
        self.assertIn(('ip', '-n', r.transport, 'link', 'add', 'wg0', 'type', 'wireguard'), args)
        self.assertIn(('ip', '-n', r.transport, 'link', 'set', 'wg0', 'netns', r.app), args)
        wg_args = ('ip', 'netns', 'exec', r.app, 'wg', 'setconf', 'wg0', '/dev/stdin')
        self.assertIn(key(1), events[args.index(wg_args)][1]['data'])
        self.assertNotIn(key(1), repr(args))
        self.assertNotIn(('ip', '-n', r.transport, 'route', 'add', 'default'), args)

    def test_failed_host_guard_never_creates_veth(self):
        r = Runtime(1, self.profile)
        with patch.object(r, 'preflight'), patch.object(r, 'create_namespace'), \
             patch('vpn_apps_wireguard_runtime.command', side_effect=RuntimeFailure('failed')) as cmd:
            with self.assertRaises(RuntimeFailure):
                r.start()
        cmd.assert_called_once_with('nft', '-f', '-', data=r.host_spec())
        self.assertTrue(r.host_uncertain)
        self.assertFalse(r.started)

    def test_residents_prevent_cleanup(self):
        r = Runtime(1, self.profile)
        r.owned = {r.app: (1, 2), r.transport: (1, 3)}
        with patch.object(r, 'identity', side_effect=lambda n: r.owned[n]), \
             patch('vpn_apps_wireguard_runtime.command', return_value='123') as cmd:
            with self.assertRaises(RuntimeFailure):
                r.stop()
        cmd.assert_called_once_with('ip', 'netns', 'pids', r.app)
        self.assertEqual(len(r.owned), 2)

    def test_changed_identity_prevents_cleanup(self):
        r = Runtime(1, self.profile)
        r.owned = {r.app: (1, 2)}
        with patch.object(r, 'identity', return_value=(1, 9)), \
             patch('vpn_apps_wireguard_runtime.command') as cmd:
            with self.assertRaises(RuntimeFailure):
                r.stop()
        cmd.assert_not_called()

    def test_veth_identity(self):
        r = Runtime(1, self.profile)
        h = {'ifindex': 4, 'link_index': 7, 'linkinfo': {'info_kind': 'veth'}}
        peer = {'ifindex': 7, 'link_index': 4, 'linkinfo': {'info_kind': 'veth'}}
        with patch.object(r, 'links', return_value={r.instance.host: h}):
            self.assertTrue(r.pair_ok({'vpn-peer': peer}))
            self.assertFalse(r.pair_ok({'vpn-peer': {**peer, 'link_index': 99}}))

    def test_missing_dependency(self):
        from vpn_apps_wireguard_runtime import require_tools
        with patch('vpn_apps_wireguard_runtime.shutil.which',
                   side_effect=lambda name, **kw: None if name == 'wg' else '/usr/bin/' + name):
            with self.assertRaisesRegex(RuntimeFailure, 'dependency: wg'):
                require_tools()

    def test_guard_retained_if_host_veth_remains(self):
        r = Runtime(1, self.profile)
        r.host_guard = True
        with patch.object(r, 'links', return_value={r.instance.host:{}}), \
             patch('vpn_apps_wireguard_runtime.command') as cmd:
            with self.assertRaises(RuntimeFailure):
                r.stop()
        cmd.assert_not_called()

    def test_guard_removed_only_after_links_absent_and_rules_match(self):
        r = Runtime(1, self.profile)
        r.host_guard = True
        with patch.object(r, 'links', return_value={}), patch.object(r, 'table_present', return_value=True), \
             patch.object(r, 'host_matches', return_value=False), patch('vpn_apps_wireguard_runtime.command') as cmd:
            with self.assertRaises(RuntimeFailure):
                r.stop()
            cmd.assert_not_called()
        with patch.object(r, 'links', return_value={}), patch.object(r, 'table_present', return_value=True), \
             patch.object(r, 'host_matches', return_value=True), patch('vpn_apps_wireguard_runtime.command') as cmd:
            r.stop()
            cmd.assert_called_once_with('nft', 'delete', 'table', 'inet', 'opl_host_1')
        self.assertFalse(r.host_guard)


if __name__ == '__main__':
    unittest.main()
