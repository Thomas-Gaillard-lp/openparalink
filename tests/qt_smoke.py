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
        window.tray.hide()
        window.hide()
        window.deleteLater()
        app.processEvents()
    print('Qt construction and navigation passed (offscreen, no VPN).')
