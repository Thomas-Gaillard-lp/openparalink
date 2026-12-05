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
                for name in ('LICENSE', 'manager.py', 'vpn_apps_report.py', 'vpn_apps_security.py', 'vpn_apps_inspect.py', 'vpn_apps_security_ui.py', 'vpn_apps_measurements.py', 'vpn_apps_wireguard_managed.py', 'vpn_apps_wireguard_store.py', 'docs/TRAFFIC-INSPECTION.md', 'docs/WIREGUARD-DEVELOPMENT.md', '.github/workflows/ci.yml', 'packaging/PKGBUILD'):
                    self.assertIn('openparalink-v2.8.0/'+name, names)
                self.assertFalse(any('__pycache__' in name or '/.git/' in name or name.endswith(('.ovpn','.conf','.key','.pem','.deb','.rpm')) for name in names))
                self.assertEqual(archive.getmember('openparalink-v2.8.0/vpn-appsctl').mode, 0o755)


    def test_native_stage_contains_all_modules_and_beta_docs(self):
        with tempfile.TemporaryDirectory() as tmp:
            dest=Path(tmp)
            subprocess.run(['python3',str(ROOT/'packaging/stage-native.py'),str(dest)],check=True)
            lib=dest/'usr/lib/openparalink'
            for module in ROOT.glob('vpn_apps_*.py'):
                self.assertEqual((lib/module.name).read_bytes(),module.read_bytes())
            for document in ('QUICKSTART.md','BETA-TESTING.md','WIREGUARD-DEVELOPMENT.md'):
                self.assertTrue((dest/'usr/share/doc/openparalink'/document).is_file())
            self.assertEqual((lib/'vpn-apps-performance').read_bytes(),(ROOT/'vpn_apps_performance.py').read_bytes())

    def test_release_package_versions_and_optional_wireguard(self):
        spec=(ROOT/'packaging/openparalink.spec').read_text()
        deb=(ROOT/'packaging/build-deb.sh').read_text()
        arch=(ROOT/'packaging/PKGBUILD').read_text()
        self.assertIn('Version:        2.8.0',spec)
        self.assertIn('Version: 2.8.0-1',deb)
        self.assertIn('pkgver=2.8.0',arch)
        self.assertRegex(spec,r'(?m)^Suggests:.*wireguard-tools')
        self.assertRegex(deb,r'(?m)^Suggests:.*wireguard-tools')
        self.assertRegex(arch,r'(?m)^optdepends=.*wireguard-tools')
        for text in (spec,deb,arch):
            self.assertNotRegex(text,r'(?mi)^(?:requires|depends)[:=].*wireguard-tools')
