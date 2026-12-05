# SPDX-License-Identifier: GPL-3.0-or-later
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
import vpn_apps_measurements as m


class MeasurementTests(unittest.TestCase):
    def test_native_session_identity_and_transport_namespace(self):
        state=dict(pid=42,identity='5',started=1,server='Lab',address='8.8.8.8',
                   protocol='udp',port=51820,technology='wireguard')
        record=dict(state,phase='active',started=True,owned={'vpn-apps-2':[1,2],'opl-wg-tx-2':[1,3]})
        def inode(path):
            return (1,3) if path.name=='opl-wg-tx-2' else (1,2)
        with tempfile.TemporaryDirectory() as tmp, \
                patch.object(m,'session_report',return_value=state), \
                patch.object(m,'inode',side_effect=inode), \
                patch('vpn_apps_wireguard_managed.read_state',return_value=record), \
                patch('vpn_apps_wireguard_managed.anchor_current',return_value=True) as anchor:
            run=Path(tmp)
            token=m.session_token(2,run)
            self.assertEqual(token.tunnel,'wg0')
            self.assertEqual(token.transport_identity,(1,3))
            self.assertEqual(token.endpoint,('8.8.8.8','udp',51820))
            anchor.assert_called_once_with(2,42,'5')
            record['owned']['opl-wg-tx-2']=[1,4]
            self.assertIsNone(m.session_token(2,run))
            record['owned']['opl-wg-tx-2']=[1,3]
            anchor.return_value=False
            self.assertIsNone(m.session_token(2,run))
            anchor.return_value=True
            (run/'vpn-apps-2-measurement-pending').touch()
            self.assertIsNone(m.session_token(2,run))

    def test_structural_verification_dispatch_no_legacy_assumptions(self):
        token=m.Token(2,42,'5',1,(1,2),(1,3),'Lab','8.8.8.8','udp',51820,'wireguard')
        with patch.object(m,'session_token',return_value=token),patch.object(m,'session_report',return_value={'technology':'wireguard'}), \
                patch('vpn_apps_wireguard_managed.verified',return_value=True) as wg, \
                patch.object(m,'verify_session_guard') as legacy:
            self.assertTrue(m.verified(token))
            wg.assert_called_once_with(2,{'technology':'wireguard'})
            legacy.assert_not_called()
            wg.return_value=False
            self.assertFalse(m.verified(token))
        with patch.object(m,'session_token',side_effect=[token,None]), \
                patch.object(m,'session_report',return_value={'technology':'wireguard'}),patch('vpn_apps_wireguard_managed.verified',return_value=True):
            self.assertFalse(m.verified(token))

    def test_legacy_verification_remains_exact(self):
        token=m.Token(1,42,'5',1,(1,2),(1,2),'Lab','8.8.8.8','tcp',443,'openvpn')
        with patch.object(m,'session_token',return_value=token),patch.object(m,'verify_session_guard',return_value=True), \
                patch.object(m,'verify_host_guard',return_value=True),patch.object(m,'pair_state',return_value='present'), \
                patch.object(m,'ip',return_value='[{"linkinfo":{"info_kind":"tun"}}]') as ip:
            self.assertTrue(m.verified(token))
            ip.assert_called_once_with('-n','vpn-apps','-d','-j','link','show','dev','tun0')
            ip.return_value='[{"linkinfo":{"info_kind":"wireguard"}}]'
            self.assertFalse(m.verified(token))

    @unittest.skipUnless(os.geteuid()==0,'root fixture')
    def test_lock_refuses_symlink_and_writable_file(self):
        with tempfile.TemporaryDirectory() as tmp:
            path=Path(tmp)/'lock'
            fd=m.worker_lock(path);os.close(fd)
            path.chmod(0o666)
            with self.assertRaises(ValueError):m.worker_lock(path)
            other=Path(tmp)/'symlink';other.symlink_to(path)
            with self.assertRaises(OSError):m.worker_lock(other)
