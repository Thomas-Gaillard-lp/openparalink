#!/bin/bash
# SPDX-License-Identifier: GPL-3.0-or-later
# Open ParaLink v2.5.1 — self-contained graphical installer for Fedora KDE.
set -euo pipefail
export PATH=/usr/sbin:/usr/bin
umask 077
if [[ ${1:-} == --extract-only ]]; then
 [[ $# == 2 ]] || exit 2
 destination=$2
 mkdir -p -- "$destination"
else
 [[ $EUID != 0 ]] || { echo 'Run as your regular desktop user, not root.' >&2; exit 1; }
 destination=$(mktemp -d "${TMPDIR:-/tmp}/openparalink-v25.XXXXXXXX")
fi
# The embedded archive is fixed at build time. Do not run an installer from an untrusted source.
extract_payload(){
 base64 -d <<'VPN_APPS_PAYLOAD'
@PAYLOAD_BASE64@
VPN_APPS_PAYLOAD
}
extract_payload > "$destination/payload.tar.gz"
if [[ $(sha256sum "$destination/payload.tar.gz" | cut -d' ' -f1) != '@PAYLOAD_SHA256@' ]]; then
 echo 'Installer payload checksum mismatch.' >&2; exit 1
fi
tar -xzf "$destination/payload.tar.gz" -C "$destination"
rm -f -- "$destination/payload.tar.gz"
if [[ ${1:-} == --extract-only ]]; then exit 0; fi
progress_pid=''
cleanup(){
 if [[ -n $progress_pid ]]; then kill "$progress_pid" 2>/dev/null || true; fi
 rm -rf -- "$destination"
}
trap cleanup EXIT
state="${XDG_STATE_HOME:-$HOME/.local/state}/vpn-apps"
mkdir -p "$state"; chmod 700 "$state"
log="$state/install.log"
: > "$log"; chmod 600 "$log"
show_error(){
 if command -v kdialog >/dev/null; then kdialog --error "$1" --title 'Open ParaLink installer' || true
 elif command -v zenity >/dev/null; then zenity --error --text="$1" || true
 else printf '%s\n' "$1" >&2; command -v xdg-open >/dev/null && xdg-open "$log" >/dev/null 2>&1 || true; fi
}
if ! command -v pkexec >/dev/null; then
 echo 'A graphical Polkit agent and pkexec are required on the base desktop.' > "$log"
 show_error "Polkit is missing. See $log"; exit 1
fi
# Optional non-modal progress. No extra approval click is required.
# KDialog's --passivepopup is not modal and does not interfere with Polkit.
if command -v kdialog >/dev/null; then
 kdialog --title 'Open ParaLink' --passivepopup 'Installing Open ParaLink and missing dependencies. Please authorize the installation when prompted.' 12 >/dev/null 2>&1 || true
fi
if ! /bin/bash "$destination/install.sh" > "$log" 2>&1; then
 show_error "$(printf 'Installation did not complete.\n\n%s\n\nFull log: %s' "$(tail -n 12 "$log")" "$log")"; exit 1
fi
# Launch the manager as the regular user after the installation lock is released.
setsid -f "$HOME/.local/bin/openparalink" </dev/null >> "$state/manager-start.log" 2>&1
