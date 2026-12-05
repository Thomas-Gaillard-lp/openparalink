#!/bin/bash
# SPDX-License-Identifier: GPL-3.0-or-later
set -euo pipefail
export PATH=/usr/sbin:/usr/bin
if ! kdialog --yesno 'Quit Open ParaLink from the tray and close VPN-launched applications first. Remove Open ParaLink? The global KDE VPN profiles and shared dependencies will not be removed.' --title 'Uninstall Open ParaLink'; then exit 0; fi
exec 8>"$HOME/.config/vpn-apps/manager-instance.lock"
flock -n 8 || { kdialog --error 'Quit the Open ParaLink manager first.'; exit 1; }
mode=keep
if kdialog --yesno 'Also delete all isolated VPN profiles and certificates? Choose No to retain them for reinstallation.'; then mode=purge; fi
log=$(mktemp); trap 'rm -f "$log"' EXIT
if ! pkexec /usr/local/sbin/vpn-apps-uninstall "$mode" >"$log" 2>&1; then kdialog --error "$(cat "$log")"; exit 1; fi
rm -f "$HOME/.local/bin/"{openparalink,openparalink-askpass,openparalink-uninstall,vpn-apps-manager,vpn-apps-askpass,vpn_apps_recovery.py,vpn_apps_status.py,vpn_apps_report.py,vpn_apps_instances.py,vpn_apps_brand.py,vpn_apps_performance.py,vpn_apps_performance_ui.py,vpn_apps_security.py,vpn_apps_security_ui.py,vpn_apps_catalog.py,vpn_apps_app_list.py,vpn_apps_backends.py,vpn_apps_wireguard.py,vpn-apps-uninstall} "$HOME/.local/share/applications/"{openparalink,openparalink-uninstall,vpn-apps-manager,vpn-apps-uninstall}.desktop "$HOME/.config/autostart/vpn-apps-manager.desktop" "$HOME/.config/autostart/openparalink.desktop"
rm -f "$HOME/.local/share/icons/hicolor/scalable/apps/vpn-apps.svg" "$HOME/.local/share/icons/hicolor/scalable/apps/openparalink.svg"
for f in LICENSE README.txt USER-GUIDE.txt SECURITY.txt HISTORY.txt LIVE-VALIDATION.txt RELEASE-TESTS.txt SECURITY-REVIEW.txt DEVELOPER-GUIDE.txt DISTRIBUTIONS.txt; do rm -f "$HOME/.local/share/doc/openparalink/$f"; done
rmdir "$HOME/.local/share/doc/openparalink" 2>/dev/null || true
kdialog --msgbox 'Open ParaLink removed. Preferences and KWallet entry retained. Delete the entry in KWalletManager if desired. Shared packages and global IPv4 forwarding were not changed.'
