#!/bin/bash
# SPDX-License-Identifier: GPL-3.0-or-later
set -euo pipefail
cd -- "$(dirname -- "$0")/.."
command -v rpmbuild >/dev/null || { echo 'Install rpm-build on Fedora: sudo dnf install rpm-build'; exit 1; }
root=$PWD
out=$(mktemp -d)
trap 'rm -rf -- "$out"' EXIT
mkdir -p "$out"/{BUILD,BUILDROOT,RPMS,SOURCES,SPECS,SRPMS}
python3 packaging/source-archive.py "$out/SOURCES/openparalink-v2.6.1.tar.gz"
rpmbuild -bb --define "_topdir $out" "$root/packaging/openparalink.spec"
mkdir -p "$root/rpm-dist"
find "$out/RPMS" -name '*.rpm' -exec cp -t "$root/rpm-dist" {} +
echo "Built RPM in $root/rpm-dist (unsigned development package)."
