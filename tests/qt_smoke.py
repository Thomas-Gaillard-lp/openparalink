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
        assert window.pages.count() == 6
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
