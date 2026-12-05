# SPDX-License-Identifier: GPL-3.0-or-later
import io
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
from contextlib import redirect_stdout
from test_import import m, PROFILE as OPENVPN
from test_wireguard_foundation import PROFILE, DUAL_STACK, key
from vpn_apps_wireguard import parse
from vpn_apps_instances import Instance, slot_reserved
from vpn_apps_wireguard_runtime import app_rules, transport_rules
from vpn_apps_wireguard_managed import Managed, RuntimeFailure, profile_for
from vpn_apps_security import wireguard_namespace_sample


class ManagedTests(unittest.TestCase):
    def test_distinct_slots_and_secret_free_state(self):
        p=parse(PROFILE)
        r=Managed(2,'Example',p)
        self.assertEqual(r.app,'vpn-apps-2')
        self.assertEqual(r.transport,'opl-wg-tx-2')
        with tempfile.TemporaryDirectory() as tmp:
            path=Path(tmp)/'vpn-apps-2-wg-state.json'
            with patch('vpn_apps_wireguard_managed.state_path',return_value=path):
                r.persist(phase='creating')
            self.assertEqual(path.stat().st_mode&0o777,0o600)
            self.assertTrue(slot_reserved(2,Path(tmp)))
            self.assertFalse(slot_reserved(1,Path(tmp)))
            data=path.read_text()
            for k in (key(1),key(2)):
                self.assertNotIn(k,data)
            self.assertEqual(json.loads(data)['server'],'Example')

    def test_two_namespace_guard_counters(self):
        p=parse(PROFILE)
        i=Instance(2)
        a=app_rules().replace('counter drop','counter packets 3 bytes 120 drop')
        t=transport_rules(i,p.endpoint).replace('counter drop','counter packets 5 bytes 200 drop')
        e=(p.endpoint.address,'udp',p.endpoint.port)
        self.assertEqual(wireguard_namespace_sample(a,t,i,e),(True,(8,320)))
        self.assertEqual(wireguard_namespace_sample(a,t.replace('policy drop','policy accept'),i,e),(False,None))

    @unittest.skipUnless(os.geteuid()==0,'requires root-owned profile fixture')
    def test_mixed_registry_and_private_key_lifecycle(self):
        with tempfile.TemporaryDirectory() as tmp:
            base=Path(tmp)/'profiles'
            reg=Path(tmp)/'locations.json'
            with patch.object(m,'BASE',base),patch.object(m,'REG',reg):
                def import_file(name,profile):
                    payload=json.dumps(dict(name=name,profile=profile))
                    with patch('sys.argv',['locations','import']),patch('sys.stdin',io.StringIO(payload)),redirect_stdout(io.StringIO()):
                        m.main()
                import_file('OpenVPN',OPENVPN)
                import_file('WireGuard',DUAL_STACK)
                data=json.loads(reg.read_text())
                self.assertEqual(data['WireGuard'],parse(PROFILE).public_metadata())
                self.assertNotIn('technology',data['OpenVPN'])
                for k in (key(1),key(2)):
                    self.assertNotIn(k,reg.read_text())
                wg=base/'wireguard'/'wireguard.conf'
                self.assertEqual(wg.stat().st_mode&0o777,0o600)
                self.assertNotIn('2a07:',wg.read_text())
                self.assertEqual(wg.parent.stat().st_mode&0o777,0o700)
                self.assertEqual(m.wireguard_profile('WireGuard'),parse(PROFILE))
                with patch('vpn_apps_wireguard_managed.PRIVATE',wg.parent),patch('vpn_apps_wireguard_managed.REG',reg):
                    self.assertEqual(profile_for('WireGuard'),parse(PROFILE))
                    data['WireGuard']['port']=123
                    reg.write_text(json.dumps(data))
                    with self.assertRaises(RuntimeFailure):
                        profile_for('WireGuard')
                    data['WireGuard']=parse(PROFILE).public_metadata()
                    reg.write_text(json.dumps(data))
                with self.assertRaises(ValueError):
                    import_file('wireGUARD',OPENVPN)
                with self.assertRaises(ValueError):
                    m.set_port('WireGuard','443')
                with redirect_stdout(io.StringIO()):
                    m.edit_location('rename',['WireGuard','New'])
                    m.edit_location('remove',['New'])
                self.assertFalse(wg.exists())
                self.assertEqual(set(json.loads(reg.read_text())),{'OpenVPN'})
                backup=next(wg.parent.glob('new.conf.removed-*'))
                self.assertEqual(backup.stat().st_mode&0o777,0o600)
