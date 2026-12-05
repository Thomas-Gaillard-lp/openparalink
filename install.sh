#!/bin/bash
# SPDX-License-Identifier: GPL-3.0-or-later
set -euo pipefail
export PATH=/usr/sbin:/usr/bin
cd -- "$(dirname -- "$0")"
[[ $EUID != 0 ]] || { echo 'Run installer as your normal desktop user.'; exit 1; }
mkdir -p "$HOME/.config/vpn-apps"
chmod 700 "$HOME/.config/vpn-apps"
exec 8>"$HOME/.config/vpn-apps/manager-instance.lock"
flock -n 8 || { echo 'Quit Open ParaLink from its tray first.'; exit 1; }
# One graphical authorization for dependencies and root files. Never execute GUI as root.
pkexec /bin/bash "$PWD/install-root.sh" 8>&-
install -Dm644 vpn_apps_brand.py "$HOME/.local/bin/vpn_apps_brand.py"
install -Dm644 openparalink.svg "$HOME/.local/share/icons/hicolor/scalable/apps/openparalink.svg"
install -Dm644 vpn_apps_performance.py "$HOME/.local/bin/vpn_apps_performance.py"
install -Dm644 vpn_apps_performance_ui.py "$HOME/.local/bin/vpn_apps_performance_ui.py"
install -Dm644 vpn_apps_security.py "$HOME/.local/bin/vpn_apps_security.py"
install -Dm644 vpn_apps_security_ui.py "$HOME/.local/bin/vpn_apps_security_ui.py"
install -Dm644 vpn_apps_catalog.py "$HOME/.local/bin/vpn_apps_catalog.py"
install -Dm644 vpn_apps_app_list.py "$HOME/.local/bin/vpn_apps_app_list.py"
install -Dm644 vpn_apps_instances.py "$HOME/.local/bin/vpn_apps_instances.py"
install -Dm644 vpn_apps_report.py "$HOME/.local/bin/vpn_apps_report.py"
install -Dm644 vpn_apps_status.py "$HOME/.local/bin/vpn_apps_status.py"
install -Dm644 vpn_apps_recovery.py "$HOME/.local/bin/vpn_apps_recovery.py"
for module in vpn_apps_backends.py vpn_apps_wireguard.py; do install -Dm644 "$module" "$HOME/.local/bin/$module"; done
install -Dm755 manager.py "$HOME/.local/bin/openparalink"
install -Dm755 askpass.py "$HOME/.local/bin/openparalink-askpass"
install -Dm755 uninstall.sh "$HOME/.local/bin/openparalink-uninstall"
mkdir -p "$HOME/.local/share/applications"
for name in openparalink openparalink-uninstall; do
 label='Open ParaLink'; [[ $name == openparalink-uninstall ]] && label='Uninstall Open ParaLink'
 # Desktop Exec supports quoted paths; escape backslash, dollar, backtick and double quote.
 exe="$HOME/.local/bin/$name"
 exe=${exe//\\/\\\\}; exe=${exe//\"/\\\"}; exe=${exe//\$/\\\$}; exe=${exe//\`/\\\`}
 cat > "$HOME/.local/share/applications/$name.desktop" <<DESKTOP
[Desktop Entry]
Type=Application
Name=$label
Exec="$exe"
Icon=openparalink
Terminal=false
Categories=Network;
DESKTOP
done
# Preserve pinned launchers and migrate the old autostart registration.
ln -sfnT openparalink "$HOME/.local/bin/vpn-apps-manager"
ln -sfnT openparalink-askpass "$HOME/.local/bin/vpn-apps-askpass"
ln -sfnT openparalink-uninstall "$HOME/.local/bin/vpn-apps-uninstall"
if [[ -f "$HOME/.config/autostart/vpn-apps-manager.desktop" ]]; then
 if [[ ! -e "$HOME/.config/autostart/openparalink.desktop" ]]; then
  sed 's/Name=VPN Applications/Name=Open ParaLink/;s|/vpn-apps-manager"|/openparalink"|;s/^Icon=vpn-apps$/Icon=openparalink/' "$HOME/.config/autostart/vpn-apps-manager.desktop" > "$HOME/.config/autostart/openparalink.desktop"
 fi
 rm -f "$HOME/.config/autostart/vpn-apps-manager.desktop"
fi
rm -f "$HOME/.local/share/applications/"{vpn-apps-manager,vpn-apps-uninstall}.desktop
rm -f "$HOME/.local/share/icons/hicolor/scalable/apps/vpn-apps.svg"
for f in LICENSE README.txt USER-GUIDE.txt SECURITY.txt HISTORY.txt LIVE-VALIDATION.txt RELEASE-TESTS.txt SECURITY-REVIEW.txt DEVELOPER-GUIDE.txt DISTRIBUTIONS.txt; do
 install -Dm644 "$f" "$HOME/.local/share/doc/openparalink/$f"
done
if command -v update-desktop-database >/dev/null; then update-desktop-database "$HOME/.local/share/applications" || true; fi
echo 'Open ParaLink v2.8.0 installed successfully.'
