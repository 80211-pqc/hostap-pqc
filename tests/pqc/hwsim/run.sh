#!/bin/bash
# SPDX-License-Identifier: BSD-3-Clause
# Connect hostapd and wpa_supplicant over virtual radios (mac80211_hwsim) in a
# virtual machine. Root is not needed, and the host needs no hwsim module.
#
# tests/pqc/hwsim/run.sh <directory of build-hostap.sh>
#
# WORK    work directory (default: build/hwsim)
# KERNEL  Ubuntu kernel version to boot, such as 6.8.0-163-generic
#         (default: that of linux-image-generic)
#
# Ubuntu packages: qemu-system-x86 busybox-static cpio iw iproute2
# iputils-ping kmod zstd

set -euo pipefail

[ $# -eq 1 ] || { echo "usage: $0 <directory of build-hostap.sh>" >&2; exit 1; }
here=$(cd "$(dirname "$0")" && pwd)
bin=$(cd "$1" && pwd)
WORK=${WORK:-$here/../../../build/hwsim}
mkdir -p "$WORK"
cd "$WORK"
export PATH=$PATH:/usr/sbin:/sbin

KERNEL=${KERNEL:-$(apt-cache depends linux-image-generic |
	sed -n 's/.*Depends: linux-image-\([0-9].*\)/\1/p' | head -1)}
[ -n "$KERNEL" ] || { echo "No Ubuntu kernel found; set KERNEL" >&2; exit 1; }
if [ ! -e "$KERNEL/done" ]; then
	rm -rf "$KERNEL"
	mkdir "$KERNEL"
	(
		cd "$KERNEL"
		apt-get download -q "linux-image-$KERNEL" \
			"linux-modules-$KERNEL" "linux-modules-extra-$KERNEL"
		for deb in *.deb; do dpkg-deb -x "$deb" .; done
		rm ./*.deb
		depmod -b . "$KERNEL"
		touch done
	)
fi

rm -rf root
mkdir -p root/{bin,cfg,modules,proc,sys,dev,run,tmp}
for prog in "$bin"/{hostapd,hostapd_cli,wpa_supplicant,wpa_cli} \
	"$(command -v ip)" "$(command -v iw)" "$(command -v ping)"; do
	cp -L "$prog" root/bin/
	libs=$(ldd "$prog" | grep -o '/[^ ]*')
	for lib in $libs; do
		mkdir -p "root$(dirname "$lib")"
		cp -L "$lib" "root$lib"
	done
done
cp "$(command -v busybox)" root/bin/busybox
ln -s busybox root/bin/sh
cp "$here"/cfg/*.conf root/cfg/
cp "$here/tests-base" root/cfg/tests
# The earlier Kyber768 implementation uses the same AKM names but has no
# handshake tests and does not pass these either.
if [ -e "$here/../test-pqc-handshake.c" ] &&
	grep -q SAE-PQC-512 "$bin/hostapd"; then
	cat "$here/tests-pqc" >> root/cfg/tests
else
	echo "Testing SAE and WPA2-PSK only"
fi
install -m 755 "$here/init" root/init

for module in ccm gcm cmac mac80211_hwsim; do
	modprobe -d "$KERNEL" -S "$KERNEL" --show-depends "$module"
done | awk '$1 == "insmod" && !seen[$2]++ { print $2 }' | while read -r file; do
	name=$(basename "$file" | sed 's/\.ko.*//')
	case $file in
	*.zst) zstd -dqf "$file" -o "root/modules/$name.ko" ;;
	*) cp "$file" "root/modules/$name.ko" ;;
	esac
	echo "$name" >> root/modules/list
done
(cd root && find . | cpio -o -H newc --quiet | gzip -1) > initrd.img

accel=(-accel tcg)
if [ -w /dev/kvm ]; then accel=(-accel kvm); fi
echo "Booting Linux $KERNEL (${accel[1]})"
status=0
timeout "${TIMEOUT:-600}" qemu-system-x86_64 "${accel[@]}" -cpu max -m 1024 \
	-smp 2 -nographic -no-reboot -kernel "$KERNEL/boot/vmlinuz-$KERNEL" \
	-initrd initrd.img -append "console=ttyS0 panic=-1 quiet" \
	< /dev/null > serial.log 2>&1 || status=$?
tr -d '\r' < serial.log | sed -n '/RESULT\|ALLDONE/,$p'

expected=$(awk '/^t / { n += NF - 3 } END { print n }' root/cfg/tests)
passed=$(grep -c 'RESULT PASS' serial.log || true)
echo "$passed of $expected tests passed"
if [ "$passed" -ne "$expected" ] || ! grep -q ALLDONE serial.log; then
	echo "FAILED (QEMU status $status, log in $WORK/serial.log)"
	grep -q RESULT serial.log || tail -40 serial.log
	exit 1
fi
