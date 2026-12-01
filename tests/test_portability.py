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
        self.assertIn('Conflicting active host firewall managers', self.fixture.call(1, 'start-new', 'Milano', ok=False).stdout)
        self.assertFalse(self.fixture.read()['ns'])

    def configure(self, **kwargs):
        import json
        state = self.fixture.read(); state.update(kwargs)
        self.fixture.state.write_text(json.dumps(state))

    def test_ufw_preserved_and_no_firewalld_required(self):
        self.configure(no_firewalld=True, ufw_active=True)
        result = self.fixture.call(2, 'start-new', 'UDP', '51820')
        self.assertIn('sudo ufw route allow in on vpn-host-2 from 10.203.0.6 to 146.70.182.34 port 51820 proto udp', result.stdout)
        calls = self.fixture.read()['calls']
        self.assertFalse(any(c[0]=='vpn-apps-firewall' or c[0]=='ufw' and c[1:]!=['status'] for c in calls))
        self.assertEqual(self.fixture.read()['host_guards']['2'], ['146.70.182.34','udp','51820'])

    def test_custom_nftables_no_firewalld(self):
        self.configure(no_firewalld=True, alternate_firewall=True)
        self.fixture.call(1, 'start-new', 'Milano')
        self.assertFalse(any(c[0]=='vpn-apps-firewall' for c in self.fixture.read()['calls']))

    def test_no_manager_forwarding_requires_explicit_admin_configuration(self):
        self.configure(no_firewalld=True, forward_disabled=True)
        result=self.fixture.call(1,'start-new','Milano',ok=False)
        self.assertIn('IPv4 forwarding is disabled', result.stdout)
        self.assertFalse(self.fixture.read()['ns'])
        self.assertFalse(any(c[0]=='sysctl' and '-qw' in c for c in self.fixture.read()['calls']))

    def test_plan_is_read_only(self):
        result=self.fixture.call(8,'firewall-plan','Milano','8443')
        self.assertIn('vpn-host-8 from 10.203.0.30 to 195.86.6.249 port 8443 proto tcp',result.stdout)
        self.assertFalse(self.fixture.read()['ns'])

    def test_host_guard_failure_blocks_start(self):
        self.configure(fail_host_guard=1)
        self.fixture.call(1,'start-new','Milano',ok=False)
        calls=self.fixture.read()['calls']
        self.assertNotIn(['ip','-n','vpn-apps','link','set','vpn-peer','up'], calls)
        self.assertFalse(any(c[:5]==['ip','netns','exec','vpn-apps','openvpn'] for c in calls))

    def test_missing_host_guard_refuses_launch_only_affected_slot(self):
        self.fixture.start_two()
        state=self.fixture.read(); state['host_guards'].pop('1')
        import json
        self.fixture.state.write_text(json.dumps(state))
        self.fixture.call(1,'launch-for','Milano','/usr/bin/true',ok=False)
        self.fixture.call(2,'launch-for','Marseille','/usr/bin/true')
        self.assertEqual(self.fixture.read()['launches'][0][0], 'vpn-apps-2')

    def test_guard_installed_before_peer_up_and_cleaned(self):
        self.fixture.start_two()
        calls=self.fixture.read()['calls']
        self.assertLess(calls.index(['vpn_apps_host_guard.py','install','1','195.86.6.249','tcp','443']), calls.index(['ip','-n','vpn-apps','link','set','vpn-peer','up']))
        self.fixture.call(1,'stop-all');self.fixture.call(1,'cleanup-all')
        self.assertEqual(self.fixture.read()['host_guards'], {})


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
