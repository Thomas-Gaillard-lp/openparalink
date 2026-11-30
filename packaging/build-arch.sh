#!/bin/bash
# SPDX-License-Identifier: GPL-3.0-or-later
set -euo pipefail
cd -- "$(dirname -- "$0")/.."
root=$PWD; out=${1:-$PWD/arch-dist}; mkdir -p "$out"; out=$(realpath "$out")
work=$(mktemp -d); trap 'rm -rf -- "$work"' EXIT
mkdir "$work/openparalink-v2.4"
tar --exclude='__pycache__' --exclude='*.pyc' --exclude='./.git' --exclude='./*-dist' -cf - . | tar -xf - -C "$work/openparalink-v2.4"
tar -czf "$out/openparalink-v2.4.tar.gz" -C "$work" openparalink-v2.4
sum=$(sha256sum "$out/openparalink-v2.4.tar.gz" | cut -d' ' -f1)
sed "s/@SOURCE_SHA256@/$sum/" packaging/PKGBUILD > "$out/PKGBUILD"
cp packaging/openparalink.install "$out/"
if command -v makepkg >/dev/null && [[ $EUID != 0 ]]; then (cd "$out"; makepkg --syncdeps); else echo 'Prepared Arch build kit; run makepkg -s as an ordinary user on Arch.'; fi
