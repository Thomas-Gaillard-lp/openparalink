# SPDX-License-Identifier: GPL-3.0-or-later
"""Shutdown breadcrumbs and cancellation barrier: no real VPN or host mutation."""
import fcntl
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
from test_dns_health import monitor, ACCOUNT
from vpn_apps_shutdown import append_event
from vpn_apps_report import save_private_report

class ShutdownJournalTests(unittest.TestCase):
    def test_private_durable_fixed_format(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp)/'shutdown.log'
            append_event(path, 2, 'requested')
            append_event(path, 2, 'term', 1234)
            self.assertEqual(path.stat().st_mode & 0o777, 0o600)
            lines = path.read_text().splitlines()
            self.assertTrue(lines[0].endswith('slot=2 requested'))
            self.assertTrue(lines[1].endswith('slot=2 term pid=1234'))
            with self.assertRaises(ValueError):
                append_event(path, 2, 'arbitrary secret')

    def test_symlink_refused(self):
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp)/'target'; target.write_text('unchanged')
            path = Path(tmp)/'shutdown.log'; path.symlink_to(target)
            with self.assertRaises(OSError):
                append_event(path, 1, 'requested')
            self.assertEqual(target.read_text(), 'unchanged')

    def test_bounded_rotation(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp)/'shutdown.log'
            with patch('vpn_apps_shutdown.LIMIT', 1):
                append_event(path, 1, 'requested'); append_event(path, 1, 'complete')
            self.assertIn('requested', path.with_suffix('.previous').read_text())
            self.assertIn('complete', path.read_text())

    def test_durable_user_marker(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp)/'shutdown-pending'
            with patch('vpn_apps_report.os.fsync') as sync:
                save_private_report(path, 'pending', durable=True)
            self.assertEqual(sync.call_count, 2)
            self.assertEqual(path.read_text(), 'pending')
            self.assertEqual(path.stat().st_mode & 0o777, 0o600)

class ProbeBarrierTests(unittest.TestCase):
    def test_closing_marker_prevents_probe(self):
        with tempfile.TemporaryDirectory() as tmp, patch.object(monitor, 'RUN', Path(tmp)):
            (Path(tmp)/'vpn-apps-close-pending').touch()
            with patch.object(monitor, 'guarded_probe') as probe:
                self.assertIsNone(monitor.sample(12, 'Milano', ('1', 2), ACCOUNT))
                probe.assert_not_called()

    def test_lock_is_held_and_released(self):
        with tempfile.TemporaryDirectory() as tmp, patch.object(monitor, 'RUN', Path(tmp)):
            with monitor.probe_barrier() as allowed:
                self.assertTrue(allowed)
                with (Path(tmp)/'vpn-apps-probe.lock').open('rb') as lock:
                    with self.assertRaises(BlockingIOError):
                        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            with (Path(tmp)/'vpn-apps-probe.lock').open('rb') as lock:
                fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)

    def test_close_during_probe_does_not_publish(self):
        with tempfile.TemporaryDirectory() as tmp, patch.object(monitor, 'RUN', Path(tmp)):
            def probe(_):
                (Path(tmp)/'vpn-apps-close-pending').touch()
                return {'ok': True}
            with patch.object(monitor, 'current', return_value=True), patch.object(monitor, 'guarded_probe', side_effect=probe), patch.object(monitor, 'publish') as publish:
                self.assertIsNone(monitor.sample(12, 'Milano', ('1', 2), ACCOUNT))
                publish.assert_not_called()
