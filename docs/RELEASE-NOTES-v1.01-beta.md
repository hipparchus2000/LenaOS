# LenaOS Beta 1.01

LenaOS Beta 1.01 follows the 1.0 beta (19 Dec 2026) with
the polish list from Jeff's manual test, an accessibility
suite, language-first onboarding, and the soak campaign's
leak fixes — measured, with the residuals stated.

Complete operating system (x86_64 and ARM64) with its own
browser, desktop and local inference engine to facilitate
airgapped local intelligence, written in Rust by LLMs —
originally Kimi and Claude, more recently Muse. Almost no
external libraries. MIT licensed.

Beta means beta. Real-hardware verification is still open
(below).

## What's new

- **Accessibility**: wake word (default "Computer", change
  it or enrol your own voice) with an always-visible
  taskbar listen switch — mute wins over everything, off
  by default; reader announcements; sticky/slow/dwell/
  switch access; magnifier; braille transport.
- **Languages first**: setup asks language + location
  before anything else, with a flag + native-name picker.
  14 locales (RTL for Arabic and Hebrew), desktop strings
  through one catalogue, language support in apps and
  games. Translations are machine-drafted — native review
  very welcome. Welsh is excluded.
- **Everyday polish**: Tab between fields; Ctrl-A/Ctrl-C/
  Ctrl-V where you expect them; typable browser address
  bar; Files arrow-key navigation with folder icons;
  double-click `.htm` opens the browser; window
  minimise/maximise with a taskbar, running dots and
  Alt-Tab; Apps and Games launchers; snipping tool
  (F12 → PNG in Pictures); a proper arrow cursor;
  optional dock labels with hover tooltips; no stale
  "WebbOS" titles anywhere.
- **Resource monitor**: Task Manager now shows the heap
  graph, largest free block, watermark markers,
  cycle-sweep counters and churn — memory behaviour you
  can see instead of guess.
- **Faster, and honest about hangs**: redraw coalescing
  and mutation gates (mouse moves redraw the cursor only
  unless the page repaints); hang instrumentation in
  `/HANGLOG.TXT` with a progress-aware watchdog.
- **Leaks cut, measured**: navigation/click retained
  growth down from hundreds of KB per cycle to a few
  (MATH +201.8 → +6.0 KB/cycle; BASE click +848 KB →
  +7.2 KB/cycle). A residual of a few KB per cycle
  remains; leaks are not proven zero and the soak
  campaign continues.
- **Airgapped by default**: the online knowledge fallback
  is now off unless you turn it on, and agent mutations
  need a consent yes from someone present.
- **FAT long filenames** read in the right order
  (`hello.html`, not `.htmlhello`).

## Downloads

- `lenaos-installer-linux-x64.tar.gz` (248,043 bytes) —
  Linux installer (CLI), unsigned. Windows/macOS
  installer builds are not built yet; when published
  they will be **unsigned** (SmartScreen/Gatekeeper
  warnings) — verify SHA256SUMS.
- `lenaos-x86_64.img.xz` (4,146,852 bytes) — bootable
  x86_64 disk image (256 MiB raw).
- `lenaos-pi3.img.xz` (3,632,476 bytes),
  `lenaos-pi4.img.xz` (3,628,456 bytes),
  `lenaos-pi5.img.xz` (3,634,124 bytes) — separate
  Raspberry Pi images (128 MiB raw each; kernel8.img +
  config + system files). Broadcom firmware files are
  not redistributed: copy them from a Raspberry Pi OS
  boot partition, or replace kernel8.img on an existing
  boot partition.
- `lenaos-qemu-x86_64.zip` (8,027,337 bytes) — x86_64
  image + OVMF + run scripts; boots in QEMU with no
  build.
- `lenaos-qemu-pi3.zip` (4,524,490 bytes) — Pi 3
  kernel8.img for upstream QEMU `raspi3b`.
- `lenaos-qemu-pi4.zip` (5,262,871 bytes),
  `lenaos-qemu-pi5.zip` (5,271,163 bytes) — Pi 4/5
  kernel8.img with the bundled pi-emu emulator (upstream
  QEMU has no raspi4b/raspi5 machine; clearly labelled).
- `SHA256SUMS` — checksums for every artefact.

Models are not in the images. LenaOS boots and runs
without a model; the installer/first-boot flow offers the
optional model download separately.

## How to run

Verify your download against `SHA256SUMS` first.

### x86_64 in QEMU (easiest)

Download `lenaos-qemu-x86_64.zip`, unzip it, and run the
bundled script for your platform (`run.sh` / `run.bat`) —
it boots LenaOS in QEMU with no build.

Or use the raw image: download `lenaos-x86_64.img.xz`
and decompress it (7-Zip on Windows, `xz -d` on
Linux/macOS) to get `lenaos-x86_64.img`, then:

```
qemu-system-x86_64 -m 1024 -drive file=lenaos-x86_64.img,format=raw,if=ide -serial stdio
```

### Raspberry Pi

Download the image for your board (`lenaos-pi3.img.xz`,
`lenaos-pi4.img.xz` or `lenaos-pi5.img.xz`), decompress
it as above, and write the `.img` to an SD card as a raw
image with Raspberry Pi Imager or balenaEtcher ("use
custom image") — do not just copy the file onto the card.

Broadcom firmware files are not redistributed: copy them
from a Raspberry Pi OS boot partition onto the card, or
replace `kernel8.img` on an existing Pi OS boot
partition with the one from the image.

Pi 3 also runs in upstream QEMU (`raspi3b`) via
`lenaos-qemu-pi3.zip`; Pi 4/5 QEMU bundles use the
bundled pi-emu emulator.

## Verification (20 Dec 2026)

- x86_64 image boot-verified in QEMU (1 GiB): bootloader
  and kernel banners show `1.01-beta`, desktop and
  language-first first-boot setup reached, no panic.
- Pi 3 kernel8.img boot-verified in QEMU `raspi3b`:
  banner `1.01-beta`, login screen reached, no panic.
- Pi 4 and Pi 5 kernel8.img boot-verified in the bundled
  pi-emu emulator only: banner `1.01-beta`, login screen
  reached, no panic. **Not verified on real Pi 4/5
  hardware** — upstream QEMU has no raspi4b/raspi5
  machine, and real-hardware testing is still open.

## Honest limits

- Real-hardware verification open: Pi WiFi/Bluetooth/
  webcam/touch/mic/speaker, RP1 reset and GEM Ethernet on
  a real Pi 5 are emulation-verified only. Pi 4/5 images
  are pi-emu-verified, not real-hardware-verified.
- Windows/macOS installers are not built yet; the Linux
  installer is unsigned. Verify SHA256SUMS. SignPath
  Foundation free OSS signing application in preparation.
- Leaks greatly reduced, not proven zero (above).
- Wake-word numbers are from a synthetic corpus
  (false accepts 0/14, false rejects 1/7); the
  human-speech rate is measured on real hardware or not
  claimed.
- Translations machine-drafted; native review welcome.
- Drive live OAuth leg not yet proven (needs approval on
  a real network).
- Full relayout per key press; typing slows on long
  documents.
- No H.264 (by decision). VP8/WebM software decode.
- Photos: no EXIF/metadata search or face grouping yet.
- Single-address-space appliance by design: no
  preemption/user mode/syscalls, curated store PWAs only,
  no whole-disk encryption.
- Full detail: The LenaOS Book, chapter 11.

## OTA updates

Signed OTA (ECDSA P-256). Public key fingerprint
(SHA-256 of OTAKEY.TXT):
f208d7b3e01d16c858c69c81937b92678716002c5b215e18fd784611e72cef20
