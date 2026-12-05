#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Stage identical native-package files without executing install hooks.

All native packages use /usr/lib/openparalink, including the privileged helpers.
The standalone Fedora installer retains its original /usr/local paths. Neither
staging nor package creation writes to the running machine's configuration.
"""
import argparse
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PREFIX = '/usr/lib/openparalink'
SCRIPTS = ('manager.py', 'askpass.py', 'vpn-appsctl', 'vpn-apps-locations',
           'vpn-apps-monitor', 'vpn-apps-firewall', 'uninstall-root.sh')
MODULES = tuple(sorted(p.name for p in ROOT.glob('vpn_apps_*.py')))
DOCS = ('LICENSE', 'README.txt', 'USER-GUIDE.txt', 'SECURITY.txt', 'HISTORY.txt',
        'LIVE-VALIDATION.txt', 'SECURITY-REVIEW.txt', 'DEVELOPER-GUIDE.txt',
        'DISTRIBUTIONS.txt', 'RELEASE-TESTS.txt')


def stage(dest):
    def put(path, content, mode=0o644):
        target = dest / path.lstrip('/')
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(content if isinstance(content, bytes) else content.encode())
        target.chmod(mode)
        return target

    for name in SCRIPTS + MODULES:
        text = (ROOT / name).read_text()
        if name in ('vpn-appsctl', 'uninstall-root.sh'):
            text = text.replace('/usr/local/sbin/vpn-appsctl', PREFIX + '/vpn-appsctl')
            text = text.replace('/usr/local/libexec/', PREFIX + '/')
        if name == 'vpn-appsctl':
            # Never operate alongside an unmanaged controller using the same state.
            text = text.replace('umask 077', '''umask 077
if [[ -e /usr/local/sbin/vpn-appsctl ]]; then
 echo 'Remove the standalone installation before using the native package.'; exit 1
fi''', 1)
        if name == 'uninstall-root.sh':
            # Native package managers own executable files, even during removal.
            text = '\n'.join(line for line in text.splitlines() if not (
                line.startswith('rm -f ') and ('/usr/local/sbin/' in line or PREFIX in line)
            )) + '\n'
        put(f'{PREFIX}/{name}', text, 0o755 if name in SCRIPTS else 0o644)
    put(f'{PREFIX}/vpn-apps-performance', (ROOT/'vpn_apps_performance.py').read_bytes(), 0o755)
    for name in ('native-preflight.sh', 'native-setup.sh'):
        put(f'{PREFIX}/{name}', (ROOT/'packaging'/name).read_bytes(), 0o755)
    put('/usr/bin/openparalink', f'#!/bin/sh\nexec {PREFIX}/manager.py "$@"\n', 0o755)
    put('/usr/bin/openparalinkctl', f'#!/bin/sh\nexec {PREFIX}/vpn-appsctl "$@"\n', 0o755)
    put('/usr/share/applications/openparalink.desktop', '''[Desktop Entry]
Type=Application
Name=Open ParaLink
Exec=/usr/bin/openparalink
Icon=openparalink
Terminal=false
Categories=Network;
''')
    put('/usr/share/icons/hicolor/scalable/apps/openparalink.svg', (ROOT/'openparalink.svg').read_bytes())
    for name in ('FIREWALL.md','THREAT-MODEL.md','WINDOWS-PORT.md','TRAFFIC-INSPECTION.md','QUICKSTART.md','BETA-TESTING.md','WIREGUARD-DEVELOPMENT.md'):
        put(f'/usr/share/doc/openparalink/{name}', (ROOT/'docs'/name).read_bytes())
    for name in DOCS:
        put(f'/usr/share/doc/openparalink/{name}', (ROOT/name).read_bytes())
    put('/usr/share/licenses/openparalink/LICENSE', (ROOT/'LICENSE').read_bytes())
    # mktemp and a restrictive umask must not produce private package directories.
    dest.chmod(0o755)
    for directory in dest.rglob('*'):
        if directory.is_dir():
            directory.chmod(0o755)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('destination', type=Path)
    args = parser.parse_args()
    stage(args.destination.resolve())
