# SPDX-License-Identifier: GPL-3.0-or-later
import hashlib
from pathlib import Path
import subprocess
import tarfile
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]


class ArchiveTests(unittest.TestCase):
    def test_determinism_and_contents(self):
        with tempfile.TemporaryDirectory() as tmp:
            a, b = Path(tmp)/'a.tar.gz', Path(tmp)/'b.tar.gz'
            for path in (a, b):
                subprocess.run(['python3', str(ROOT/'packaging/source-archive.py'), str(path)], check=True)
            self.assertEqual(hashlib.sha256(a.read_bytes()).digest(), hashlib.sha256(b.read_bytes()).digest())
            with tarfile.open(a) as archive:
                names = archive.getnames()
                for name in ('LICENSE', 'manager.py', 'vpn_apps_report.py', 'vpn_apps_security.py', 'vpn_apps_inspect.py', 'vpn_apps_security_ui.py', 'docs/TRAFFIC-INSPECTION.md', '.github/workflows/ci.yml', 'packaging/PKGBUILD'):
                    self.assertIn('openparalink-v2.7.0/'+name, names)
                self.assertFalse(any('__pycache__' in name or '/.git/' in name or name.endswith(('.ovpn','.deb','.rpm')) for name in names))
                self.assertEqual(archive.getmember('openparalink-v2.7.0/vpn-appsctl').mode, 0o755)
