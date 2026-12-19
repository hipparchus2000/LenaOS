#!/bin/sh
# LenaOS QEMU launcher (Linux/macOS).
# UI-speedup (19 Dec 2026): try hardware acceleration first
# (KVM on Linux, HVF on macOS), fall back to TCG emulation.
# Default display 1280x720 (2.25x fewer pixels than 1920x1080,
# much faster full redraws under emulation); for 1920x1080
# change xres/yres below to 1920/1080.
set -u
VGA="-vga none -device VGA,xres=1280,yres=720"
COMMON="-bios OVMF.fd -drive format=raw,file=webbos.img,if=ide -m 1024M -smp 1 $VGA -serial stdio"
case "$(uname -s)" in
  Linux)  ACCEL="kvm" ;;
  Darwin) ACCEL="hvf" ;;
  *)      ACCEL="" ;;
esac
if [ -n "$ACCEL" ]; then
  echo "Starting LenaOS with $ACCEL acceleration..."
  # shellcheck disable=SC2086
  qemu-system-x86_64 $COMMON -accel "$ACCEL" -cpu host && exit 0
  echo "$ACCEL unavailable or failed; retrying with TCG emulation (slower)..."
fi
# shellcheck disable=SC2086
exec qemu-system-x86_64 $COMMON -accel tcg -cpu qemu64
