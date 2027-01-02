#!/bin/sh
# SPDX-License-Identifier: BSD-3-Clause
# Build hostapd and wpa_supplicant from their defconfig, with or without
# WPA3-PQC. CC and CFLAGS are taken from the environment.
#
# tests/pqc/build-hostap.sh <output directory> [<liboqs install prefix>]

set -eu

[ $# -ge 1 ] || { echo "usage: $0 <output directory> [<liboqs prefix>]" >&2; exit 1; }
top=$(cd "$(dirname "$0")/../.." && pwd)
mkdir -p "$1"
out=$(cd "$1" && pwd)
export CFLAGS="${CFLAGS:--MMD -O2 -Wall -g}"

[ $# -lt 2 ] || oqs=$(cd "$2" && pwd)

for prog in hostapd wpa_supplicant; do
	# The D-Bus interface is not used and would need more libraries.
	grep -v '^CONFIG_CTRL_IFACE_DBUS' "$top/$prog/defconfig" \
		> "$out/$prog.config"
	{
		echo CONFIG_SAE=y
		echo CONFIG_TESTING_OPTIONS=y
		if [ -n "${oqs:-}" ]; then
			echo CONFIG_OCV=y
			echo CONFIG_PQC=y
			echo "CFLAGS += -I$oqs/include"
			echo "LIBS += -L$oqs/lib"
		fi
	} >> "$out/$prog.config"
	rm -f "$top/$prog/$prog"
	make -C "$top/$prog" -j"$(nproc)" QUIET=1 BUILDDIR="$out/obj" \
		CONFIG_FILE="$out/$prog.config"
	for bin in "$prog" "$(echo $prog | sed 's/hostapd/hostapd_cli/; s/wpa_supplicant/wpa_cli/')"; do
		cp "$top/$prog/$bin" "$out/$bin"
	done
done
echo "Built hostapd and wpa_supplicant in $out"
