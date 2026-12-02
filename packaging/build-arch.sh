#!/bin/bash
# SPDX-License-Identifier: GPL-3.0-or-later
set -euo pipefail
cd -- "$(dirname -- "$0")/.."
root=$PWD; out=${1:-$PWD/arch-dist}; mkdir -p "$out"; out=$(realpath "$out")
python3 packaging/source-archive.py "$out/openparalink-v2.7.2.tar.gz"
sum=$(sha256sum "$out/openparalink-v2.7.2.tar.gz" | cut -d' ' -f1)
sed "s/@SOURCE_SHA256@/$sum/" packaging/PKGBUILD > "$out/PKGBUILD"
cp packaging/openparalink.install "$out/"
if command -v makepkg >/dev/null && [[ $EUID != 0 ]]; then (cd "$out"; makepkg --syncdeps); else echo 'Prepared Arch build kit; run makepkg -s as an ordinary user on Arch.'; fi
