#!/usr/bin/bash
# SPDX-License-Identifier: MIT
# Initramfs: assemble the recovery environment at /sysroot from the ESP it
# was booted from: systemd-boot names it in LoaderDevicePartUUID, or
# enzimos.recovery_env=PARTUUID=... does. The root is RAM (tmpfs):
# base.sfs (/etc, /var and the rest outside /usr) is copied into it, and
# usr.sfs is mounted read-only at /usr. Nothing of the installed system is used.
# An owner-signed entry carries both image digests on its signed command line.
# Each image is hashed through the loop device that is then mounted, and a
# mismatch stops the boot.
set -euo pipefail
export PATH=/usr/bin
base=/run/enzimos-recovery-env
word() { tr ' ' '\n' < /proc/cmdline | sed -n "s/^$1=//p" | head -1; }
spec=$(word 'enzimos\.recovery_env')
want_base=$(word 'enzimos\.recovery_env\.base_sha256')
want_usr=$(word 'enzimos\.recovery_env\.usr_sha256')
if [[ -n $want_base || -n $want_usr ]]; then
	[[ $want_base =~ ^[0-9a-f]{64}$ && $want_usr =~ ^[0-9a-f]{64}$ ]] || { echo 'enzimOS recovery: the signed image digests are malformed' >&2; exit 1; }
fi
loader=/sys/firmware/efi/efivars/LoaderDevicePartUUID-4a67b082-0a4c-41cf-b6c7-440b29bb8c4f
if [[ -z $spec && -r $loader ]]; then
	# UTF-16LE after 4 attribute bytes.
	spec="PARTUUID=$(tail -c +5 "$loader" | tr -d '\000' | tr 'A-F' 'a-f')"
fi
[[ $spec =~ ^PARTUUID=[0-9a-f-]{36}$ ]] || { echo 'enzimOS recovery: the ESP is not known' >&2; exit 1; }
mkdir -p "$base/esp" "$base/base"
for _ in $(seq 60); do
	esp=$(blkid -t "$spec" -o device 2>/dev/null | head -1 || true)
	[[ -n $esp ]] && break
	sleep 1; udevadm settle --timeout=5 || true
done
[[ -n ${esp:-} ]] || { echo "enzimOS recovery: $spec not found" >&2; exit 1; }
mount -t vfat -o ro,nodev,nosuid,noexec,umask=0222 "$esp" "$base/esp"
image="$base/esp/enzimos/recovery-env"
attach() {
	local source=$1 expected=$2 device sum
	device=$(losetup --find --show --read-only "$source")
	if [[ -n $expected ]]; then
		sum=$(sha256sum "$device")
		if [[ ${sum%% *} != "$expected" ]]; then
			losetup -d "$device"
			echo "enzimOS recovery: $source differs from the signed boot entry" >&2
			return 1
		fi
	fi
	printf '%s\n' "$device"
}
mount -t tmpfs -o mode=0755,size=60% enzimos-recovery /sysroot
device=$(attach "$image/base.sfs" "$want_base")
mount -t squashfs -o ro "$device" "$base/base"
cp -a "$base/base/." /sysroot/
umount "$base/base"
losetup -d "$device"
mkdir -p /sysroot/usr
# Keep the mounted /usr image independent of the ESP so a confirmed
# restore can reopen that ESP writable.
install -d -m0700 /sysroot/.recovery-image
cp "$image/usr.sfs" /sysroot/.recovery-image/usr.sfs
device=$(attach /sysroot/.recovery-image/usr.sfs "$want_usr")
unlink /sysroot/.recovery-image/usr.sfs
rmdir /sysroot/.recovery-image
mount -t squashfs -o ro "$device" /sysroot/usr
