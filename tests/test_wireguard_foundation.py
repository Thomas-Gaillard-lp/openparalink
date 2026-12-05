# SPDX-License-Identifier: GPL-3.0-or-later
import base64
import unittest
from vpn_apps_backends import Endpoint, Technology, legacy_endpoint
from vpn_apps_wireguard import parse, detect_technology, render_private_profile


def key(n):
    return base64.b64encode(bytes([n])*32).decode()


PROFILE = f'''# Synthetic fixture, not a real credential
[Interface]
PrivateKey = {key(1)}
Address = 10.2.0.2/32
DNS = 10.2.0.1
[Peer]
PublicKey = {key(2)}
AllowedIPs = 0.0.0.0/0, ::/0
Endpoint = 8.8.8.8:51820
PersistentKeepalive = 25
'''

# Provider-style dual-stack addresses and DNS with synthetic keys.
DUAL_STACK = PROFILE.replace('10.2.0.2/32', '10.2.0.2/32, 2a07:b944::2:2/128').replace(
    'DNS = 10.2.0.1', 'DNS = 10.2.0.1, 2a07:b944::2:1')


class FoundationTests(unittest.TestCase):
    def test_detect(self):
        self.assertEqual(detect_technology(PROFILE), Technology.WIREGUARD)
        self.assertEqual(detect_technology('client\nproto tcp\n'), Technology.OPENVPN)
        with self.assertRaises(ValueError):
            detect_technology('[Unknown]\n')

    def test_dispatch_existing_openvpn_parser(self):
        import importlib.machinery, importlib.util, pathlib
        from vpn_apps_profiles import parse_import
        from test_import import PROFILE as OPENVPN
        loader = importlib.machinery.SourceFileLoader('foundation_locations', str(pathlib.Path(__file__).resolve().parents[1]/'vpn-apps-locations'))
        spec = importlib.util.spec_from_loader(loader.name, loader)
        module = importlib.util.module_from_spec(spec)
        loader.exec_module(module)
        technology, metadata, private = parse_import(OPENVPN, module.parse)
        self.assertEqual(technology, Technology.OPENVPN)
        self.assertEqual(private, module.parse(OPENVPN))
        self.assertEqual(metadata, {'technology':'openvpn', **private[0]})
        def must_not_call(raw):
            self.fail('WireGuard was sent to the OpenVPN parser')
        technology, metadata, private = parse_import(PROFILE, must_not_call)
        self.assertEqual(technology, Technology.WIREGUARD)
        self.assertEqual(metadata, private.public_metadata())

    def test_parse(self):
        p = parse(PROFILE)
        self.assertEqual(p.address, '10.2.0.2/32')
        self.assertEqual(p.dns, ('10.2.0.1',))
        self.assertEqual(p.keepalive, 25)
        self.assertEqual(p.public_metadata(), {'technology':'wireguard','protocol':'udp','address':'8.8.8.8','port':51820,'ports':[51820]})

    def test_dual_stack_projects_to_ipv4(self):
        from vpn_apps_wireguard_runtime import kernel_config
        p = parse(DUAL_STACK)
        self.assertEqual(p, parse(PROFILE))
        self.assertEqual(parse(render_private_profile(p)), p)
        self.assertNotIn('2a07:', render_private_profile(p))
        self.assertNotIn('::/0', kernel_config(p))
        self.assertEqual(p.allowed_ips, ('0.0.0.0/0', '::/0'))
        reversed_lists = DUAL_STACK.replace('10.2.0.2/32, 2a07:b944::2:2/128',
            '2a07:b944::2:2/128, 10.2.0.2/32').replace('10.2.0.1, 2a07:b944::2:1',
            '2a07:b944::2:1, 10.2.0.1, 9.9.9.9')
        self.assertEqual(parse(reversed_lists).address, p.address)
        self.assertEqual(parse(reversed_lists).dns, ('10.2.0.1', '9.9.9.9'))

    def test_dual_stack_rejects_unsupported_or_malformed(self):
        for raw, message in [
            (DUAL_STACK.replace('10.2.0.2/32, ', ''), 'IPv4 client address'),
            (DUAL_STACK.replace('10.2.0.1, ', ''), 'IPv4 DNS server'),
            (DUAL_STACK.replace('2a07:b944::2:2/128', '10.2.0.3/32'), 'IPv4 client address'),
            (DUAL_STACK.replace('2a07:b944::2:2/128', 'not-an-address'), 'IPv4 client address'),
            (DUAL_STACK.replace('2a07:b944::2:2/128', '2a07:b944::2:2'), 'IPv4 client address'),
            (DUAL_STACK.replace('2a07:b944::2:2/128', '::ffff:10.2.0.2/128'), 'IPv4 client address'),
            (DUAL_STACK.replace('2a07:b944::2:1', 'not-a-resolver'), 'IPv4 DNS server'),
            (DUAL_STACK.replace('2a07:b944::2:1', 'fe80::1%eth0'), 'IPv4 DNS server'),
            (DUAL_STACK.replace('8.8.8.8:51820', '[2001:db8::1]:51820'), 'IPv4 server endpoint'),
            (DUAL_STACK.replace('0.0.0.0/0, ::/0', '::/0'), 'full-tunnel IPv4'),
        ]:
            with self.subTest(message=message):
                with self.assertRaisesRegex(ValueError, message) as ctx:
                    parse(raw)
                self.assertNotIn(key(1), str(ctx.exception))

    def test_keys_and_render(self):
        p = parse(PROFILE + f'PresharedKey = {key(3)}\n')
        for k in (key(1),key(2),key(3)):
            self.assertNotIn(k, repr(p))
            self.assertNotIn(k, repr(p.public_metadata()))
            self.assertIn(k, p.render_wg())
        for field in ('Address', 'DNS', 'MTU', 'PostUp'):
            self.assertNotIn(field, p.render_wg())

    def test_mtu_and_ipv4(self):
        p = parse(PROFILE.replace('[Peer]', 'MTU = 1420\n[Peer]').replace(', ::/0',''))
        self.assertEqual(p.mtu, 1420)
        self.assertEqual(p.allowed_ips, ('0.0.0.0/0',))

    def test_reject_unsafe(self):
        for text in [PROFILE.replace('[Peer]', 'PostUp = touch /tmp/test\n[Peer]'),
                     PROFILE.replace('[Peer]', 'PreUp = id\n[Peer]'),
                     PROFILE.replace('[Peer]', 'Table = off\n[Peer]'),
                     PROFILE.replace('[Peer]', 'SaveConfig = true\n[Peer]'),
                     PROFILE.replace('[Peer]', 'ListenPort = 9999\n[Peer]'),
                     PROFILE.replace('[Peer]', 'FwMark = 1\n[Peer]'),
                     PROFILE+'[Peer]\n', PROFILE+'PublicKey = '+key(3),
                     PROFILE.replace('8.8.8.8','localhost'), PROFILE.replace('8.8.8.8','127.0.0.1'),
                     PROFILE.replace('8.8.8.8','224.0.0.1'), PROFILE.replace('51820','65536'),
                     PROFILE.replace('0.0.0.0/0, ::/0','10.0.0.0/8'), PROFILE.replace('10.2.0.1','localhost'),
                     PROFILE.replace(key(1),'bad-secret'), PROFILE.replace(key(1),base64.b64encode(bytes(32)).decode()),
                     PROFILE.replace('Address = 10.2.0.2/32','Address = ::1/128'),
                     PROFILE.replace('DNS = 10.2.0.1',''), PROFILE+'\x00', ' '*100001,
                     PROFILE.replace('25','99999'), PROFILE.replace('10.2.0.2/32','10.2.0.2')]:
            with self.subTest(case=hash(text)):
                with self.assertRaises(ValueError) as ctx:
                    parse(text)
                self.assertNotIn('bad-secret', str(ctx.exception))
                self.assertNotIn(key(1), str(ctx.exception))

    def test_legacy_endpoint(self):
        for transport in ('tcp','udp'):
            p = legacy_endpoint({'protocol':transport,'address':'8.8.8.8','port':443})
            self.assertEqual(p.technology, Technology.OPENVPN)
            self.assertEqual(p.transport, transport)
        with self.assertRaises(ValueError):
            Endpoint(Technology.WIREGUARD,'tcp','8.8.8.8',443)


class StorageTests(unittest.TestCase):
    def test_roundtrip(self):
        import os, tempfile, pathlib
        from vpn_apps_wireguard_store import stage_profile, load_profile
        if os.geteuid() != 0:
            self.skipTest('root-only private storage fixture')
        with tempfile.TemporaryDirectory() as d:
            meta = stage_profile(d, 'Milano', DUAL_STACK)
            path = pathlib.Path(d)/'milano.conf'
            self.assertEqual(path.stat().st_mode & 0o777, 0o600)
            self.assertNotIn('2a07:', path.read_text())
            self.assertEqual(meta, load_profile(d, 'MILANO').public_metadata())
            self.assertEqual(load_profile(d, 'milano'), parse(PROFILE))
            with self.assertRaises(FileExistsError):
                stage_profile(d, 'MILANO', PROFILE)
            self.assertEqual(list(pathlib.Path(d).iterdir()), [path])
            path.chmod(0o644)
            with self.assertRaises(PermissionError):
                load_profile(d, 'milano')

    def test_reject_unsafe_paths(self):
        import os, tempfile, pathlib
        from vpn_apps_wireguard_store import stage_profile, load_profile
        if os.geteuid() != 0:
            self.skipTest('root-only private storage fixture')
        with tempfile.TemporaryDirectory() as d:
            root = pathlib.Path(d)
            (root/'link.conf').symlink_to('/etc/passwd')
            with self.assertRaises(OSError):
                load_profile(d, 'link')
            with self.assertRaises(FileExistsError):
                stage_profile(d, 'link', PROFILE)
            with self.assertRaises(ValueError):
                stage_profile(d, '../bad', PROFILE)
            with self.assertRaises(ValueError):
                stage_profile(d, 'bad', PROFILE+'PostUp = id\n')
            self.assertFalse((root/'bad.conf').exists())
            root.chmod(0o755)
            with self.assertRaises(PermissionError):
                stage_profile(d, 'other', PROFILE)
            root.chmod(0o700)
            os.mkfifo(root/'pipe.conf', 0o600)
            with self.assertRaises(PermissionError):
                load_profile(d, 'pipe')
            stage_profile(d, 'real', PROFILE)
            os.link(root/'real.conf', root/'hardlink.conf')
            with self.assertRaises(PermissionError):
                load_profile(d, 'real')


if __name__ == '__main__':
    unittest.main()
