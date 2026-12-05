# SPDX-License-Identifier: GPL-3.0-or-later
"""Offscreen construction and navigation, not a KDE/Cinnamon rendering test."""
import os
from pathlib import Path
import sys
import tempfile
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
with tempfile.TemporaryDirectory() as home:
    os.environ['HOME'] = home
    os.environ['QT_QPA_PLATFORM'] = 'offscreen'
    (Path(home) / '.config').mkdir()
    import manager
    from PyQt6.QtWidgets import QApplication
    app = QApplication([])
    manager.apply_theme(app)
    # Never inspect real connections or invoke an administrator prompt.
    with patch.object(manager.Manager, 'sessions', return_value={}), \
         patch.object(manager.Manager, 'refresh'), \
         patch.object(manager, 'load_endpoints', return_value={}):
        window = manager.Manager()
        window.timer.stop()
        window.show()
        for index in range(window.pages.count()):
            window.pages.setCurrentIndex(index)
            app.processEvents()
        assert window.pages.count() == 7
        assert window.nav_group.button(6).text() == 'Security'
        # Locations share the same selector and saved credentials remain separate.
        mixed={'Legacy':'8.8.8.8','Native':dict(address='8.8.4.4',protocol='udp',port=51820,ports=[51820],technology='wireguard')}
        with patch.object(manager,'load_endpoints',return_value=mixed):
            window.location_picker.addItems(list(mixed))
            window.location_picker.setCurrentText('Native')
            window.update_location_summary()
            assert 'VPN type: WireGuard' in window.location_summary.text()
            window.location_picker.setCurrentText('Legacy')
            window.update_location_summary()
            assert 'VPN type: OpenVPN' in window.location_summary.text()
            assert window.remember.text()=='Remember OpenVPN credentials in system keyring'
            assert any(b.text()=='Save WireGuard configuration' for b in window.buttons)
            with patch.object(window,'work') as work, patch.object(window,'wallet_read') as wallet, patch.object(window,'start') as start:
                window.connect('Native',2,51820,new=True)
                work.call_args.args[1]()
                start.assert_called_once_with('Native',None,2,51820,new=True)
                wallet.assert_not_called()
            window.location_picker.clear()

        # Keep one Performance page with backend-appropriate transport metrics.
        page=window.performance_pages[1]
        page.handle(dict(type='session',server='Native',slot=1,protocol='udp',port=51820,peer_metrics=True))
        for elapsed in (1,2):
            page.handle(dict(type='sample',elapsed=elapsed,timestamp=elapsed,
                direct=dict(status='reply',ms=10),vpn=dict(status='reply',ms=20),
                peer=dict(handshake_seen=True,handshake_age_s=1,
                          rx_bytes=100*elapsed,tx_bytes=200*elapsed),tcp=None,wifi_pct=None))
        assert 'Encrypted transport' in page.tcp.text()
        assert 'observed received: 100.0 B' in page.tcp.text()
        assert 'observed sent: 200.0 B' in page.tcp.text()
        assert 'retrans' not in page.comparison.toPlainText()
        assert 'WireGuard' not in page.tcp.text()
        page.runs.clear()
        page.current=None
        page.graph.samples=[]
        page.update_comparison()

        # Missing samples must never be shown as zero, and actual observation
        # warnings are separate from routine blocked packets.
        import time
        import vpn_apps_security_ui as security_ui
        from vpn_apps_security import KEYS
        session={1:dict(pid=123,identity='123',started=1,server='Lab')}
        with patch.object(security_ui,'read_sample',return_value=None):
            window.security.refresh(session,{1})
            assert 'Unverified' in window.security.overview.item(0,0).text()
        sample=dict(namespace_ok=True,host_ok=True,checked=time.monotonic(),counters={k:[0,0] for k in KEYS})
        sample['counters']['namespace_blocked']=[12,720]
        with patch.object(security_ui,'read_sample',side_effect=lambda i,d:sample if d else None):
            assert not window.security.refresh(session,{1})
            assert window.security.overview.item(0,1).text()=='12'
            assert window.security.overview.columnCount()==3
            assert 'Rules verified' not in window.security.overview.item(0,0).text()
            assert window.security.detail.text().startswith('No unexpected postrouting packets observed · ')
            assert 'Namespace guard: verified' in window.security.detail.toolTip()
            sample['counters']['unexpected_postrouting']=[1,60]
            assert window.security.refresh(session,{1})
            assert 'WARNING' in window.security.detail.text()
            assert 'unexpected postrouting' in window.security.history_view.toPlainText()
        window.security.rows.append(dict(timestamp=100,length=60,src='10.203.0.2',dst='198.18.0.2',sport=40000,dport=443,point='veth',protocol='TCP',status='Endpoint match (out)'))
        window.security.render_packets()
        assert window.security.table.rowCount()==1
        window.security.table.setCurrentCell(0,3)
        assert '10.203.0.2:40000' in window.security.packet_detail.text()
        assert '198.18.0.2:443' in window.security.packet_detail.text()
        assert window.security.overview.isRowHidden(1)
        from PyQt6.QtCore import Qt
        for width in (760,1020,1450,820):
            window.resize(width,700);app.processEvents();app.processEvents()
            for table in (window.security.overview,window.security.table):
                assert table.horizontalScrollBarPolicy()==Qt.ScrollBarPolicy.ScrollBarAlwaysOff
                assert table.horizontalHeader().length()==table.viewport().width(),(width,table.horizontalHeader().length(),table.viewport().width())
                assert table.horizontalScrollBar().maximum()==0
            assert window.pages.currentWidget().horizontalScrollBar().maximum()==0

        window.security.filter.setCurrentIndex(1)
        assert window.security.table.rowCount()==0
        window.security.clear()
        assert not window.security.rows
        assert "10.203.0.2" not in window.security.packet_detail.text()
        # Actual Qt menu actions are independent of the Overview selection.
        window.tray_rows=[(3,'#3 · Milano','healthy'),(4,'#4 · Marseille','healthy')]
        window.launch_rows=(('a'*32,3,'Close Discord · #3'),('b'*32,4,'Close Deluge · #4'))
        with patch.object(window,'close_launch') as close:
            window.update_tray('verified')
            actions={a.text():a for a in window.tray_menu.actions() if not a.isSeparator()}
            assert 'Launch selected applications' not in actions
            assert 'Check selected public IP' not in actions
            assert 'Disconnect selected VPN' not in actions
            assert 'Launch Discord' not in actions
            actions['Close Deluge · #4'].trigger()
            close.assert_called_once_with('b'*32,4)
            window.launch_rows=(('a'*32,3,'Close Discord · #3'),)
            window.update_tray('verified')
            assert 'Close Deluge · #4' not in [a.text() for a in window.tray_menu.actions()]
        # Selector must remain a genuine non-editable Qt combo box, with custom
        # chevron painting under the same stylesheet as the real application.
        selector=manager.Selector()
        selector.addItems(['Milano','Marseille'])
        selector.resize(320,40)
        selector.show(); app.processEvents()
        assert not selector.isEditable()
        assert not selector.grab().isNull()
        selector.setCurrentIndex(1)
        assert selector.currentText()=='Marseille'
        selector.hide()
        assert window.sidebar_note.text()=='SPLIT TUNNELING · 0 ACTIVE'
        window.tray.hide()
        window.hide()
        window.deleteLater()
        app.processEvents()
    print('Qt construction and navigation passed (offscreen, no VPN).')
