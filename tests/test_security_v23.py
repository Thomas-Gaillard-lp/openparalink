# SPDX-License-Identifier: GPL-3.0-or-later
"""Focused tests for guard verification and safe process/file operations."""

import json
import os
import pathlib
import shutil
import signal
import subprocess
import tempfile
import unittest
from unittest.mock import patch

from test_dns_health import monitor, ACCOUNT
from test_import import m
from vpn_apps_guard import guard_matches, session_endpoint
from vpn_apps_instances import stop_openvpn
from vpn_apps_catalog import save_preferences
from vpn_apps_status import health_summary

ROOT = pathlib.Path(__file__).resolve().parents[1]
ADDRESS = '195.86.6.249'
GUARD = '''table inet vpn_guard {
    chain output {
        type filter hook output priority filter; policy drop;
        oifname "lo" accept
        oifname "tun0" accept
        oifname "vpn-peer" ip daddr 195.86.6.249 tcp dport 443 meta skuid { 0, 989 } accept
    }
}
'''


class GuardTests(unittest.TestCase):
    def test_exact_fedora_listing(self):
        self.assertTrue(guard_matches(GUARD, ADDRESS, 'tcp', 443, 989))

    def test_numeric_priority_and_uid_order(self):
        text = GUARD.replace('priority filter', 'priority 0').replace('meta skuid { 0, 989 }', 'skuid {989,0}')
        self.assertTrue(guard_matches(text, ADDRESS, 'tcp', 443, 989))

    def test_udp_guard(self):
        text = GUARD.replace('tcp dport 443', 'udp dport 1194')
        self.assertTrue(guard_matches(text, ADDRESS, 'udp', 1194, 989))

    def test_reject_broader_rules(self):
        changes = [
            GUARD.replace('policy drop', 'policy accept'),
            GUARD.replace('meta skuid { 0, 989 }', 'meta skuid { 0, 1000 }'),
            GUARD.replace('meta skuid { 0, 989 }', ''),
            GUARD.replace('ip daddr 195.86.6.249', 'ip daddr 0.0.0.0/0'),
            GUARD.replace('tcp dport 443', 'tcp dport 8443'),
            GUARD.replace('oifname "lo" accept', 'accept'),
            GUARD.replace('oifname "tun0" accept', 'oifname "vpn-peer" accept'),
            GUARD.replace('oifname "lo" accept', 'oifname "lo" accept\n accept'),
            GUARD.replace('hook output', 'hook input'),
            '',
        ]
        for text in changes:
            with self.subTest(text=text):
                self.assertFalse(guard_matches(text, ADDRESS, 'tcp', 443, 989))

    def test_malformed_endpoint_rejected(self):
        for address, protocol, port, uid in [('garbage', 'tcp', 443, 989),
                                            (ADDRESS, 'tcp', True, 989),
                                            (ADDRESS, 'tcp', 443, 0),
                                            (ADDRESS, 'icmp', 443, 989)]:
            self.assertFalse(guard_matches(GUARD, address, protocol, port, uid))

    @unittest.skipUnless(os.geteuid() == 0, 'root-owned fixture required')
    def test_session_metadata_must_be_root_owned_and_immutable_to_users(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = pathlib.Path(tmp) / 'session.json'
            path.write_text(json.dumps(dict(address=ADDRESS, protocol='tcp', port=443)))
            self.assertEqual(session_endpoint(path), (ADDRESS, 'tcp', 443))
            path.chmod(0o666)
            with self.assertRaises(ValueError):
                session_endpoint(path)
            link = path.with_name('link')
            link.symlink_to(path)
            with self.assertRaises(ValueError):
                session_endpoint(link)

    def test_guard_failure_skips_probes(self):
        with patch.object(monitor, 'guard_verified', return_value=False), patch.object(monitor, 'probe') as probe:
            report = monitor.guarded_probe(ACCOUNT)
            probe.assert_not_called()
            self.assertFalse(report['ok'])
            self.assertFalse(report['guard_ok'])
            self.assertIn('Kill Switch verification failed', health_summary(report))

    def test_guard_changes_during_probe_discards_result(self):
        with patch.object(monitor, 'guard_verified', side_effect=[True, False]), patch.object(monitor, 'probe', return_value={'ok': True}):
            self.assertFalse(monitor.guarded_probe(ACCOUNT)['ok'])

    def test_guard_verified_before_and_after(self):
        with patch.object(monitor, 'guard_verified', return_value=True) as verify, patch.object(monitor, 'probe', return_value={'ok': True}):
            self.assertTrue(monitor.guarded_probe(ACCOUNT)['guard_ok'])
            self.assertEqual(verify.call_count, 2)

    def test_curl_user_configuration_disabled(self):
        with patch.object(monitor, 'run_probe', side_effect=['1.2.3.4 STREAM', '205.147.30.24']) as probe:
            self.assertTrue(monitor.probe(ACCOUNT)['ok'])
            self.assertEqual(probe.call_args_list[1].args[1][:2], ['/usr/bin/curl', '--disable'])


class FileTests(unittest.TestCase):
    def test_profile_symlink_and_writable_file_refused(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = pathlib.Path(tmp) / 'profile'
            path.write_text('safe')
            self.assertEqual(m.trusted_file(path), path)
            path.chmod(0o666)
            with self.assertRaises(ValueError):
                m.trusted_file(path)
            path.chmod(0o600)
            link = path.with_name('link')
            link.symlink_to(path)
            with self.assertRaises(ValueError):
                m.trusted_file(link)
            os.link(path, path.with_name('hardlink'))
            with self.assertRaises(ValueError):
                m.trusted_file(path)

    def test_unsafe_profile_directory(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = pathlib.Path(tmp) / 'profile'
            path.mkdir(mode=0o700)
            m.trusted_directory(path)
            path.chmod(0o777)
            with self.assertRaises(ValueError):
                m.trusted_directory(path)

    @unittest.skipUnless(os.geteuid() == 0, 'root-owned fixture required')
    def test_dns_directory_writable_refused_without_changes(self):
        source = (ROOT / 'vpn-appsctl').read_text()
        function = source[source.index('configure_dns() {'):source.index('\ncase "${1:-}"')]
        with tempfile.TemporaryDirectory() as tmp:
            path = pathlib.Path(tmp) / 'dns'
            path.mkdir()
            path.chmod(0o777)
            result = subprocess.run(['bash', '-ec', function + '\nconfigure_dns "$1"', 'bash', str(path)], capture_output=True)
            self.assertNotEqual(result.returncode, 0)
            self.assertEqual(path.stat().st_mode & 0o777, 0o777)
            self.assertFalse((path / 'resolv.conf').exists())

    def test_atomic_preferences_failure_preserves_previous_data(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = pathlib.Path(tmp) / 'manager.json'
            save_preferences(path, {'apps': ['discord']})
            original = path.read_bytes()
            self.assertEqual(path.stat().st_mode & 0o777, 0o600)
            with patch('vpn_apps_catalog.os.replace', side_effect=OSError('simulated interruption')):
                with self.assertRaises(OSError):
                    save_preferences(path, {'apps': ['firefox']})
            self.assertEqual(path.read_bytes(), original)
            self.assertEqual(list(path.parent.iterdir()), [path])


@unittest.skipUnless(hasattr(os, 'pidfd_open') and hasattr(signal, 'pidfd_send_signal'), 'pidfd support required')
class DaemonStopTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.run = pathlib.Path(temp.name)
        self.proc = self.run / 'proc'
        (self.run / 'netns').mkdir()
        (self.proc / 'self/ns').mkdir(parents=True)
        (self.proc / 'self/ns/net').touch()
        self.namespace = self.run / 'netns/vpn-apps'
        self.namespace.touch()
        # Only signal a disposable subprocess owned by this test, never a host daemon.
        self.child = subprocess.Popen(['sleep', '60'])
        self.addCleanup(self.cleanup_child)
        self.entry = self.proc / str(self.child.pid)
        (self.entry / 'ns').mkdir(parents=True)
        os.link(self.namespace, self.entry / 'ns/net')
        (self.entry / 'exe').symlink_to('/usr/sbin/openvpn')
        self.marker = self.run / 'vpn-apps.pid'
        self.marker.write_text(str(self.child.pid))

    def cleanup_child(self):
        if self.child.poll() is None:
            self.child.terminate()
        self.child.wait(timeout=5)

    def stop(self):
        stop_openvpn('vpn-apps', run=self.run, proc_root=self.proc)

    def test_actual_pidfd_signal_to_disposable_child(self):
        self.stop()
        self.assertEqual(self.child.wait(timeout=5), -signal.SIGTERM)

    def test_foreign_namespace_refused(self):
        (self.entry / 'ns/net').unlink()
        os.link(self.proc / 'self/ns/net', self.entry / 'ns/net')
        with self.assertRaises(RuntimeError):
            self.stop()
        self.assertIsNone(self.child.poll())

    def test_wrong_executable_refused(self):
        (self.entry / 'exe').unlink()
        (self.entry / 'exe').symlink_to('/usr/bin/sleep')
        with self.assertRaises(RuntimeError):
            self.stop()
        self.assertIsNone(self.child.poll())

    def test_invalid_marker_refused(self):
        self.marker.write_text('1')
        with self.assertRaises(ValueError):
            self.stop()
        self.assertIsNone(self.child.poll())
