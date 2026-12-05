# SPDX-License-Identifier: GPL-3.0-or-later
import tempfile
import unittest
from pathlib import Path
from vpn_apps_report import safe_summary, save_private_report


class ReportTests(unittest.TestCase):
    def test_only_allowlisted_values(self):
        raw = 'Expected output guard: verified\nnet.ipv6.conf.all.disable_ipv6 = 1\n/home/private/auth.txt token=secret\n=== Health ===\n{"dns_ok":true,"https_ok":false,"ip":"203.0.113.1","server":"secret","probe_uid":1000}'
        result = safe_summary('Diagnostics', raw)
        self.assertIn('Firewall guard: verified', result)
        self.assertIn('Application DNS probe: passed', result)
        self.assertIn('HTTPS probe: failed', result)
        for value in ('secret', '203.0.113.1', '/home/', '1000'):
            self.assertNotIn(value, result)

    def test_dual_namespace_summary_uses_only_fixed_phrases(self):
        raw='VPN data channel and guards: verified\nExpected output guards: verified\nHost-side Kill Switch verified\npeer public key=secret\n'
        result=safe_summary('Diagnostics',raw)
        self.assertIn('VPN data channel: verified',result)
        self.assertIn('Firewall guard: verified',result)
        self.assertIn('Host-side firewall guard: verified',result)
        self.assertNotIn('secret',result)
        self.assertIn('Firewall guard: ambiguous',safe_summary('Diagnostics',raw+'Expected output guards: not verified\n'))
    def test_unknown_values_never_copied(self):
        result = safe_summary('Diagnostics', 'Expected output guard: verified secret\n=== Health ===\n{"dns_ok":"secret","https_ok":1}')
        self.assertNotIn('secret', result)
        self.assertIn('Firewall guard: unavailable', result)
        self.assertIn('Application DNS probe: unavailable', result)

    def test_logs_omitted(self):
        self.assertNotIn('secret', safe_summary('Application log', 'secret'))
        self.assertNotIn('secret', safe_summary('VPN log', 'secret'))

    def test_conflicting_flags(self):
        self.assertIn('Firewall guard: ambiguous', safe_summary('Diagnostics', 'Expected output guard: verified\nExpected output guard: not verified (inactive, legacy or changed)'))

    def test_report_mode_and_replacement(self):
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp)/'report.txt'; p.write_text('old'); p.chmod(0o644)
            save_private_report(p, 'new')
            self.assertEqual(p.read_text(), 'new')
            self.assertEqual(p.stat().st_mode & 0o777, 0o600)
