#!/usr/bin/python3
# SPDX-License-Identifier: GPL-3.0-or-later
import sys
from PyQt6.QtWidgets import QApplication, QInputDialog, QLineEdit
from vpn_apps_brand import vpn_icon
app=QApplication([])
app.setApplicationName('Open ParaLink')
app.setDesktopFileName('openparalink')
app.setWindowIcon(vpn_icon())
dialog=QInputDialog()
dialog.setWindowTitle('Open ParaLink — authorization')
dialog.setWindowIcon(vpn_icon())
dialog.setLabelText('Enter your Fedora login password (not Proton):')
dialog.setInputMode(QInputDialog.InputMode.TextInput)
dialog.setTextEchoMode(QLineEdit.EchoMode.Password)
if not dialog.exec() or not dialog.textValue():
    sys.exit(1)
print(dialog.textValue(),flush=True)
