# SPDX-License-Identifier: GPL-3.0-or-later
"""Exercise the v2.4 portability paths without installing packages or touching networking."""
import ast
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest
from unittest.mock import patch
import test_multi_backend

ROOT = Path(__file__).resolve().parents[1]


class TransportCompatibility(unittest.TestCase):
    def setUp(self):
        if os.geteuid() != 0:
            self.skipTest('root needed for the isolated ownership fixture')
        self.fixture = test_multi_backend.MultiBackendTests()
        self.fixture.setUp()
        self.addCleanup(self.fixture.doCleanups)

    def start_with_version(self, version):
        import json
        state = self.fixture.read()
        state['openvpn_version'] = version
        self.fixture.state.write_text(json.dumps(state))
        self.fixture.call(1, 'start-new', 'Milano')
        return next(c for c in self.fixture.read()['calls'] if c[:4] == ['ip', 'netns', 'exec', 'vpn-apps'] and c[4] == 'openvpn')

    def test_openvpn_26_omits_unsupported_option(self):
        args = self.start_with_version('OpenVPN 2.6.14')
        self.assertNotIn('--dns-updown', args)
        self.assertIn('dhcp-option DNS', args)
        self.assertIn('dns ', args)

    def test_openvpn_27_disables_dns_hook(self):
        args = self.start_with_version('OpenVPN 2.7.9')
        self.assertEqual(args[args.index('--dns-updown')+1], 'disable')

    def test_unsupported_version_stops_before_creating_namespace(self):
        import json
        state = self.fixture.read(); state['openvpn_version'] = 'OpenVPN 2.5.9'
        self.fixture.state.write_text(json.dumps(state))
        self.assertIn('2.6 or newer', self.fixture.call(1, 'start-new', 'Milano', ok=False).stdout)
        self.assertFalse(self.fixture.read()['ns'])

    def test_competing_firewall_refused_before_namespace_creation(self):
        import json
        state = self.fixture.read(); state['alternate_firewall'] = True
        self.fixture.state.write_text(json.dumps(state))
        self.assertIn('alternate host firewall', self.fixture.call(1, 'start-new', 'Milano', ok=False).stdout)
        self.assertFalse(self.fixture.read()['ns'])


class KeyringTests(unittest.TestCase):
    def setUp(self):
        # Extract the actual functions without importing Qt on headless builders.
        tree = ast.parse((ROOT/'manager.py').read_text())
        node = next(n for n in tree.body if isinstance(n, ast.FunctionDef) and n.name == 'credential_backend')
        scope = {'os': os, 'shutil': shutil}
        exec(compile(ast.Module(body=[node],type_ignores=[]), '<manager>', 'exec'), scope)
        self.choose = scope['credential_backend']

    def test_kde_legacy_wallet(self):
        with patch.dict(os.environ, XDG_CURRENT_DESKTOP='KDE'), patch.object(shutil,'which',return_value='/usr/bin/kwallet-query'):
            self.assertEqual(self.choose(),'kwallet')

    def test_cinnamon_secret_service(self):
        with patch.dict(os.environ, XDG_CURRENT_DESKTOP='X-Cinnamon'), patch.object(shutil,'which',return_value='/usr/bin/kwallet-query'):
            self.assertEqual(self.choose(),'secret-service')

    def test_missing_kwallet_falls_back_to_secret_service(self):
        with patch.dict(os.environ, XDG_CURRENT_DESKTOP='KDE'), patch.object(shutil,'which',return_value=None):
            self.assertEqual(self.choose(),'secret-service')


class NativeStageTests(unittest.TestCase):
    def setUp(self):
        t = tempfile.TemporaryDirectory(); self.addCleanup(t.cleanup)
        self.stage = Path(t.name)
        subprocess.run(['python3',str(ROOT/'packaging/stage-native.py'),str(self.stage)], check=True, umask=0o077)
        self.lib = self.stage/'usr/lib/openparalink'

    def test_staging_modes_with_restrictive_umask(self):
        for p in (self.stage, *self.stage.rglob('*')):
            if p.is_dir():
                self.assertEqual(p.stat().st_mode & 0o777, 0o755, p)
        self.assertEqual((self.lib/'vpn-appsctl').stat().st_mode & 0o777,0o755)
        self.assertEqual((self.lib/'vpn_apps_guard.py').stat().st_mode & 0o777,0o644)

    def test_native_paths_and_uninstaller_ownership(self):
        ctl=(self.lib/'vpn-appsctl').read_text()
        self.assertNotIn('/usr/local/libexec/',ctl)
        self.assertIn('/usr/lib/openparalink/vpn-apps-monitor',ctl)
        self.assertIn('Remove the standalone installation',ctl)
        uninstall=(self.lib/'uninstall-root.sh').read_text()
        self.assertIn('/usr/lib/openparalink/vpn-appsctl cleanup-all',uninstall)
        self.assertFalse(any(line.startswith('rm -f ') and '/usr/lib/openparalink' in line for line in uninstall.splitlines()))

    def test_native_shell_syntax(self):
        for name in ('vpn-appsctl','vpn-apps-firewall','uninstall-root.sh','native-preflight.sh','native-setup.sh'):
            subprocess.run(['bash','-n',str(self.lib/name)],check=True)

    def test_native_launcher_and_license(self):
        self.assertIn('/usr/lib/openparalink/manager.py',(self.stage/'usr/bin/openparalink').read_text())
        self.assertIn('Exec=/usr/bin/openparalink',(self.stage/'usr/share/applications/openparalink.desktop').read_text())
        self.assertEqual((self.stage/'usr/share/licenses/openparalink/LICENSE').read_bytes(),(ROOT/'LICENSE').read_bytes())
