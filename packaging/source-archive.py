#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Build a deterministic source archive from the project's known source layout.

Exclude generated output, VCS metadata, private runtime data and arbitrary files
in the checkout. The source archive is for packaging, not a backup of a user.
"""
import argparse
import gzip
from pathlib import Path
import tarfile

ROOT = Path(__file__).resolve().parents[1]
PREFIX = 'openparalink-v2.6.1'
ROOT_FILES = {'LICENSE', '.gitignore', 'vpn-appsctl', 'vpn-apps-firewall',
              'vpn-apps-locations', 'vpn-apps-monitor', 'openparalink.svg',
              'manager.py', 'askpass.py', 'install.sh', 'install-root.sh',
              'uninstall.sh', 'uninstall-root.sh', 'README.md', 'CHANGELOG.md',
              'CONTRIBUTING.md', 'SECURITY.md', 'README.txt', 'DEVELOPER-GUIDE.txt',
              'DISTRIBUTIONS.txt', 'HISTORY.txt', 'LIVE-VALIDATION.txt',
              'MULTI-VPN-DESIGN.txt', 'RELEASE-TESTS.txt', 'SECURITY-REVIEW.txt',
              'SECURITY.txt', 'USER-GUIDE.txt'}


def included(path):
    if path.is_symlink() or not path.is_file():
        return False
    relative = path.relative_to(ROOT)
    if len(relative.parts) == 1:
        return path.name in ROOT_FILES or (
            path.name.startswith('vpn_apps_') and path.suffix == '.py')
    parent = relative.parts[0]
    if any(part in {'__pycache__', '.git'} for part in relative.parts):
        return False
    if parent == 'packaging':
        return path.name == 'PKGBUILD' or path.suffix in {'.py', '.sh', '.spec', '.install'}
    if parent == 'tests':
        return path.suffix in {'.py', '.sh'}
    if parent == 'docs':
        return path.suffix == '.md'
    if parent == '.github':
        return path.suffix in {'.yml', '.yaml', '.md'}
    return False


def build(output):
    files = sorted(path for path in ROOT.rglob('*') if included(path))
    with output.open('wb') as stream, gzip.GzipFile(filename='', fileobj=stream, mode='wb', mtime=0) as compressed, tarfile.open(fileobj=compressed, mode='w') as archive:
        for path in files:
            info = archive.gettarinfo(str(path), arcname=f'{PREFIX}/{path.relative_to(ROOT)}')
            info.uid = info.gid = info.mtime = 0
            info.uname = info.gname = 'root'
            info.mode = 0o755 if path.stat().st_mode & 0o111 else 0o644
            with path.open('rb') as source:
                archive.addfile(info, source)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('output', type=Path)
    build(parser.parse_args().output)
