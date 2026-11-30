#!/bin/bash
# SPDX-License-Identifier: GPL-3.0-or-later
set -euo pipefail
cd -- "$(dirname -- "$0")/.."
command -v rpmbuild >/dev/null || { echo 'Install rpm-build on Fedora: sudo dnf install rpm-build'; exit 1; }
root=$PWD
out=$(mktemp -d)
trap 'rm -rf -- "$out"' EXIT
mkdir -p "$out"/{BUILD,BUILDROOT,RPMS,SOURCES,SPECS,SRPMS}
mkdir -p "$out/openparalink-v2.4"
tar --exclude='__pycache__' --exclude='*.pyc' --exclude='./rpm-dist' --exclude='./.git' -cf - -C "$root" . | tar -xf - -C "$out/openparalink-v2.4"
tar -czf "$out/SOURCES/openparalink-v2.4.tar.gz" -C "$out" openparalink-v2.4
rpmbuild -bb --define "_topdir $out" "$root/packaging/openparalink.spec"
mkdir -p "$root/rpm-dist"
find "$out/RPMS" -name '*.rpm' -exec cp -t "$root/rpm-dist" {} +
echo "Built RPM in $root/rpm-dist (unsigned development package)."
