#!/bin/sh
# SPDX-License-Identifier: BSD-3-Clause
# Build the tested liboqs-80211 version with ML-KEM only.
#
# tests/pqc/build-liboqs.sh <install prefix>

set -eu

URL=https://github.com/80211-pqc/liboqs-80211
# Update this together with the version in openwrt-pqc.
COMMIT=${LIBOQS_COMMIT:-d7044df8d99d2aa18c165226ce6b44abbc247afa}

[ $# -eq 1 ] || { echo "usage: $0 <install prefix>" >&2; exit 1; }
mkdir -p "$1"
prefix=$(cd "$1" && pwd)

if [ "$(cat "$prefix/.commit" 2>/dev/null)" = "$COMMIT" ]; then
	echo "liboqs $COMMIT is already in $prefix"
	exit 0
fi

tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
git init -q "$tmp/src"
git -C "$tmp/src" fetch -q --depth 1 "$URL" "$COMMIT"
git -C "$tmp/src" checkout -q FETCH_HEAD
cmake -S "$tmp/src" -B "$tmp/build" -GNinja -DCMAKE_BUILD_TYPE=Release \
	-DCMAKE_INSTALL_PREFIX="$prefix" -DCMAKE_INSTALL_LIBDIR=lib \
	-DOQS_BUILD_ONLY_LIB=ON -DOQS_USE_OPENSSL=ON \
	-DOQS_MINIMAL_BUILD="KEM_ml_kem_512;KEM_ml_kem_768" >/dev/null
ninja -C "$tmp/build" install >/dev/null
echo "$COMMIT" > "$prefix/.commit"
echo "Installed liboqs $COMMIT in $prefix"
