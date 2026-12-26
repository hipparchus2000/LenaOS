# LenaOS

**[LenaOS Team showcase — everything playable in the browser](https://hipparchus2000.github.io/)**

**▶ [Boot LenaOS 1.1 on F64 in your browser](https://hipparchus2000.github.io/f64-lenaos/)** — work in progress: LenaOS on our own 64-bit F64 CPU emulator (WebAssembly). Boots to the first-boot setup wizard on the serial console in ~30 s (measured ~35 s / ~570M instructions, ~17 MIPS); the graphical screen may stay black / may not draw. Serial setup works. Single hart, interpreter (no JIT). Also: [▶ Boot DOS — F00 DOS on F64](https://hipparchus2000.github.io/f00-dos/).

**Support LenaOS Team:** [Ko-fi — one-off £1](https://ko-fi.com/lenaosteam) · [Patreon — £5, £15 or £100 a month](https://www.patreon.com/c/LenaOSTeam)

**⬇ [Download LenaOS](https://github.com/hipparchus2000/LenaOS/releases)** — latest: [v1.01-beta](https://github.com/hipparchus2000/LenaOS/releases/tag/v1.01-beta) (x86_64 and Pi 3/4/5 images, QEMU bundles, SHA256SUMS)

## How to run the beta

Verify your download against `SHA256SUMS` first. Easiest: download `lenaos-qemu-x86_64.zip` from the [v1.01-beta release](https://github.com/hipparchus2000/LenaOS/releases/tag/v1.01-beta), unzip, run the bundled script — boots in QEMU, no build.

Or the raw x86_64 image: decompress `lenaos-x86_64.img.xz` (7-Zip on Windows, `xz -d` on Linux/macOS), then:

```
qemu-system-x86_64 -m 1024 -drive file=lenaos-x86_64.img,format=raw,if=ide -serial stdio -vga none -device VGA,xres=1280,yres=720
```

The 1280x720 preferred mode keeps full-screen redraws fast under emulation
(use xres=1920,yres=1080 for full HD). On Windows add
`-accel whpx,kernel-irqchip=off -cpu host` for hardware
acceleration (drop it if WHPX is unavailable); on Linux
`-accel kvm -cpu host`, on macOS `-accel hvf -cpu host`. The
bundled `run.bat` / `run.sh` scripts do this with automatic
fallback to emulation.

Raspberry Pi: decompress the `lenaos-pi3/pi4/pi5.img.xz` for your board and write the `.img` to an SD card as a raw image with Raspberry Pi Imager or balenaEtcher ("use custom image"). Broadcom firmware is not redistributed — copy it from a Pi OS boot partition, or replace `kernel8.img` on one.

Complete operating system (x86_64 and ARM64) with its own browser, desktop and local inference engine to facilitate airgapped local intelligence, written in Rust by LLMs — originally Kimi and Claude, more recently Muse.

A lean OS and desktop written in Rust with built-in inference
engines — a low attack surface for local embedded
intelligence. (Formerly WebbOS; renamed LenaOS at the top
level only, 13 Dec 2026 — code identifiers and stage history
keep the old name.) It boots from UEFI on x86_64, and the
full kernel also boots on ARM64 (Raspberry Pi 3/4/5 in
emulation — own Unicorn-based emulator in
[`tools/pi-emu/`](tools/pi-emu/) and the Ebiroll QEMU fork,
1080p desktop; real hardware untested). Six small utility
crates and the UEFI bindings aside, everything is written
from scratch in-tree — JavaScript engine, browser, TLS 1.3,
filesystems, networking, audio, desktop and LLM inference;
no V8, no rustls, no libc. Screenshots are from the real
thing running in QEMU.

Code: https://github.com/hipparchus2000/LenaOS (renamed from webbOS 14 Dec 2026; the old URL redirects)

> **Status (19 Dec 2026):** **LenaOS 1.0 beta published**
> as a GitHub pre-release
> (https://github.com/hipparchus2000/LenaOS/releases/tag/v1.0-beta)
> with x86_64 and separate Pi 3/4/5 images, QEMU bundles and
> SHA256SUMS. The OOM panic programme found on 18 Dec
> (typing ~50 chars panicked the kernel at 1 GiB) is
> **complete**: all six slices pushed (master `5d18823`),
> and 9,700 chars were typed into the writer at QEMU 1 GiB
> with no panic. Leaks are greatly reduced (~35 KB per
> writer navigation, ~4.5 KB per typed char retained) but
> **not proven zero**; a seeded soak campaign on the beta
> artefacts is running to measure heap behaviour over long
> sessions. Browser compliance (18 Dec): CSS grid
> 1681/1837 (91.5%), CSS2 401/416, flexbox 993/1013,
> dom/nodes 5158/5626. WebM/VP8 + Opus/Vorbis decode,
> Bluetooth A2DP/SBC fixture-verified, ext4 second drive at
> `/linux`, VNC remote desktop (VeNCrypt/TLS 1.3 only,
> plain RFB refused, off by default), encrypted Drive
> mirror off by default (live OAuth leg still to prove on a
> real network), face+PIN unlock (both required). Booting,
> desktop, browser and local LLM working in QEMU (x86_64;
> Pi 3/4/5 in emulation, Pi 4/5 images not boot-verified).
> Real-hardware testing is next.
>
> **Beta 1.01 published (20 Dec 2026)** as a GitHub
> pre-release
> (https://github.com/hipparchus2000/LenaOS/releases/tag/v1.01-beta)
> with the same artefact set as 1.0: x86_64 and separate
> Pi 3/4/5 images, QEMU bundles, Linux installer and
> SHA256SUMS. Landed in 1.01, from Jeff's manual test of
> the beta and the soak
> campaign: accessibility (wake word, default "Computer",
> taskbar listen switch, reader announcements,
> sticky/slow/dwell/switch access, magnifier, braille
> transport — [docs/ACCESSIBILITY.md](docs/ACCESSIBILITY.md));
> language-and-location-first onboarding with a flag +
> native-name picker grid, desktop strings wired through
> the catalogue and the language snippet in the apps
> (14 locales, machine-drafted translations, native review
> welcome, Welsh excluded); Tab / Ctrl-A / Ctrl-C / Ctrl-V
> everywhere they belong, a typable browser address bar,
> Files arrow-key navigation with folder icons, and
> double-click `.htm` opening the browser; window
> close/minimise/maximise with a taskbar, running dots and
> Alt-Tab, Apps and Games launcher panels, a snipping tool
> (dock icon or F12, PNG to `/PICTURES/`), and a proper
> arrow cursor; Task Manager grown into a resource monitor
> (heap graph, largest free block, watermark markers,
> cycle-sweep counters), optional dock labels with hover
> tooltips, and the last stale "WebbOS" titles renamed;
> hang instrumentation (`/HANGLOG.TXT`, progress-aware JS
> watchdog) and UI speedup (timer mutation gate, 100 ms
> redraw coalescing, mouse moves redraw the cursor only
> unless the page actually repaints); a FAT long-filename
> segment-order fix, an agent tool registry behind a
> consent gate, and the online knowledge fallback now
> **off by default** (airgapped unless you turn it on).
> The soak-found click/navigation leaks are measured fixed
> by the slice-3 scope/cycle-sweep work (for example MATH
> navigation +201.8 → +6.0 KB/cycle, BASE click
> +848 KB/click on the published beta → +7.2 KB/cycle);
> a residual of a few KB per cycle remains and leaks are
> **not proven zero**. Real-hardware verification is
> still open (Pi 4/5 images are not boot-verified on real
> hardware; Windows/macOS installers are not built yet —
> Linux installer only, unsigned). Release notes:
> [docs/RELEASE-NOTES-v1.01-beta.md](docs/RELEASE-NOTES-v1.01-beta.md).

**Features, standards and test evidence live in one place:
[The LenaOS Book](docs/book/THE-LENAOS-BOOK.md).** This
README is the short front door; per-area how-to/reference is
in [docs/](docs/README.md). Numbers quoted here are copied
from the book and date-stamped — if they ever disagree, the
book wins.

## What it is, briefly

- **Single-address-space appliance** — no preemption, no
  user mode, no syscalls, no third-party apps beyond
  curated store PWAs, no whole-disk encryption. Built for
  airgapped local intelligence: useful with no network,
  networking there when wanted, every service off until
  explicitly enabled.
- **Desktop** — native Rust windows (Browser, Notepad,
  Paint, File Manager, Task Manager/resource monitor, User
  Manager, Terminal, Settings with scheduled inference
  jobs), dock with optional labels and hover tooltips,
  Apps/Games launchers, taskbar with minimise/Alt-Tab,
  snipping tool, login, curated app store with signed
  catalog. Accessibility is built in: wake word (default
  "Computer") with a taskbar listen switch, reader
  announcements, sticky/slow/dwell/switch access,
  magnifier and braille transport
  ([docs/ACCESSIBILITY.md](docs/ACCESSIBILITY.md)). HTML apps
  run under an Android-like permission sandbox (capability
  broker, private per-app storage, no raw sockets/LAN/silent
  email, first-party apps pre-granted —
  [docs/PERMISSIONS.md](docs/PERMISSIONS.md)); encrypted
  category backup/restore with scheduling is in
  [docs/BACKUP.md](docs/BACKUP.md).
- **Browser** — own HTML/CSS/JS engine, in-tree TLS 1.3
  with the full Mozilla root store, localStorage, cookies
  with SameSite, WebM/VP8 video, CFF+glyf vector fonts,
  14 locales with RTL (Welsh excluded), chosen at first-boot
  setup (language + location first, like a normal OS, flag +
  native-name picker) or in Settings; translations are
  machine-drafted and native review is welcome.
  WebAssembly execution with
  type validation.
- **Local AI** — Qwen2.5 0.5B/1.5B GGUF on the bare metal,
  Whisper speech-in, Piper speech-out, an agent tool
  registry behind a consent gate (mutations need a yes
  from someone present), entropy-triggered knowledge
  lookup with citations and an honest "I don't know";
  the online fallback is off by default
  ([docs/KNOWLEDGE.md](docs/KNOWLEDGE.md),
  [docs/EVAL.md](docs/EVAL.md)).
- **Office apps and games** — Jeff's single-file HTML
  office suite (Writer, Calc, Impress, Draw, Math, Base),
  daily apps and games, 29 in all, vendored in
  `system/apps/` + `system/games/` from
  [hipparchus2000/apps](https://github.com/hipparchus2000/apps)
  and running in LenaOS's own browser. Estimated coverage
  vs LibreOffice (16 Dec 2026): Writer ~92%, Calc ~90%,
  Impress ~85%, Draw ~85%, Math ~75%, Base ~75%. Microsoft
  formats are explicitly not wanted; ODF/CSV/HTML/Markdown
  are the interchange doors.
- **Files** — FAT32 (long filenames read in the right
  order) + exFAT (LBA48 to 2 TiB), ext4 second
  drive at `/linux` (read/write when clean, read-only when
  the journal needs recovery — [docs/EXT4.md](docs/EXT4.md)).
- **Services (off by default)** — VNC
  ([docs/VNC.md](docs/VNC.md)), encrypted Drive mirror,
  SMB2/3, WireGuard inbound, CalDAV/IMAP sync, signed OTA
  updates, notifications, podcasts.
- **Install** — in-OS installer + first-boot setup, and the
  host SD/USB installer in
  [`tools/lenaos-installer/`](tools/lenaos-installer/)
  ([docs/INSTALL-OTA.md](docs/INSTALL-OTA.md)).

Full detail, standards list, test evidence and honest
limits: [the book](docs/book/THE-LENAOS-BOOK.md).

## 📸 Screenshots

The December 2026 build running in QEMU at 1920×1080.
Screenshots are captured by the test pipeline
(`tests/gallery_screenshots.py`). Desktop and native-app shots
were retaken 16 Dec 2026 on the current build, so the dock
shows the current icons (gear for Settings, bag for App Store)
and text is antialiased throughout. App and game shots come
from LenaOS's own browser (all 29 navigate with no uncaught
JS; retaken 15 Dec 2026 — they don't show the dock). Filenames
keep their original dates so links don't break; captions give
the retake date.
Note: the first three shots below are Beta 1.01
(19 Dec 2026), followed by the 21 shots from 18 Dec 2026;
the rest are 14-16 Dec 2026 and predate the 1.01 dock,
launchers and resource monitor.

### Beta 1.01

![Desktop](screenshots/lenaos-101-desktop.png)

![Apps launcher](screenshots/lenaos-101-apps-launcher.png)

![Resource monitor](screenshots/lenaos-101-resource-monitor.png)



### 18 December 2026

![Desktop — Coastal theme (18 Dec 2026)](screenshots/lenaos-2026-12-18-desktop-coastal.png)

![Desktop — Dark-glass theme (18 Dec 2026)](screenshots/lenaos-2026-12-18-desktop-darkglass.png)

![Desktop — Warm-paper theme (18 Dec 2026)](screenshots/lenaos-2026-12-18-desktop-warmpaper.png)

![Browser showing local Apps & Games page (18 Dec 2026)](screenshots/lenaos-2026-12-18-browser-apps.png)

![Writer — rich text editor with formatted sample document (18 Dec 2026)](screenshots/lenaos-2026-12-18-writer.png)

![Spreadsheet with Month/Sales sample data (18 Dec 2026)](screenshots/lenaos-2026-12-18-spreadsheet.png)

![Slides editor, title slide template (18 Dec 2026)](screenshots/lenaos-2026-12-18-slides.png)

![Draw with Start to Finish flowchart sample (18 Dec 2026)](screenshots/lenaos-2026-12-18-draw.png)

![Math editor, quadratic formula preview (18 Dec 2026)](screenshots/lenaos-2026-12-18-math.png)

![Photos, SAMPLE-labelled placeholders (18 Dec 2026)](screenshots/lenaos-2026-12-18-photos.png)

![Music, sample tracks (18 Dec 2026)](screenshots/lenaos-2026-12-18-music.png)

![Email, sample inbox (18 Dec 2026)](screenshots/lenaos-2026-12-18-email.png)

![Calendar, December 2026, 18th highlighted (18 Dec 2026)](screenshots/lenaos-2026-12-18-calendar.png)

![Settings — General (18 Dec 2026)](screenshots/lenaos-2026-12-18-settings-general.png)

![Settings — Apps permissions (18 Dec 2026)](screenshots/lenaos-2026-12-18-settings-apps.png)

![Settings — Backup (18 Dec 2026)](screenshots/lenaos-2026-12-18-settings-backup.png)

![App Store catalogue (18 Dec 2026)](screenshots/lenaos-2026-12-18-app-store.png)

![Native Paint with brush strokes (18 Dec 2026)](screenshots/lenaos-2026-12-18-paint.png)

![Chess, pieces on board, White to move (18 Dec 2026)](screenshots/lenaos-2026-12-18-chess.png)

![Mahjongg, tiles dealt (18 Dec 2026)](screenshots/lenaos-2026-12-18-mahjongg.png)

![Native Terminal after help/ls/info (18 Dec 2026)](screenshots/lenaos-2026-12-18-terminal.png)

### The device (concept)

![LenaOS device concept mockup — hypothetical hardware, not a photograph of a real unit](screenshots/lenaos-device-mockup.jpg)
*LenaOS device concept mockup — hypothetical hardware, not a photograph of a real unit*

### Desktop and native apps

![Desktop with the dock bar (retaken 16 Dec 2026)](screenshots/linkedin-2026-12-10-desktop-dock-rounded-corners.png)
*Desktop with the dock bar (retaken 16 Dec 2026)*
![Browser — white page, dark text, blue heading (retaken 16 Dec 2026)](screenshots/linkedin-2026-12-10-browser-rounded-corners.png)
*Browser — white page, dark text, blue heading (retaken 16 Dec 2026)*
![File Manager listing the boot disk (retaken 16 Dec 2026)](screenshots/linkedin-2026-12-10-file-manager-rounded-corners.png)
*File Manager listing the boot disk (retaken 16 Dec 2026)*
![Native Notepad (retaken 16 Dec 2026)](screenshots/linkedin-2026-12-10-notepad-rounded-corners.png)
*Native Notepad (retaken 16 Dec 2026)*
![Settings pane with scheduled inference jobs (daily/weekdays/weekly/once)](screenshots/lenaos-2026-12-14-settings.png)
*Settings pane with scheduled inference jobs (daily/weekdays/weekly/once)*
![Native Paint: fill bucket, shapes, undo, PNG export](screenshots/lenaos-2026-12-14-paint.png)
*Native Paint: fill bucket, shapes, undo, PNG export*
![Native Paint after the fill-bucket test](screenshots/lenaos-2026-12-14-paint-filled.png)
*Native Paint after the fill-bucket test*

### Office suite (in LenaOS's own browser)

![Spreadsheet — typed 42 in a cell, in LenaOS](screenshots/lenaos-2026-12-14-spreadsheet.png)
*Spreadsheet — typed 42 in a cell, in LenaOS*
![Writer — rich text editor in LenaOS](screenshots/lenaos-2026-12-14-writer.png)
*Writer — rich text editor in LenaOS*
![Slides — presentation editor in LenaOS](screenshots/lenaos-2026-12-14-slides.png)
*Slides — presentation editor in LenaOS*
![Draw — SVG shapes and connectors in LenaOS](screenshots/lenaos-2026-12-14-draw.png)
*Draw — SVG shapes and connectors in LenaOS*
![Math — TeX-like formulae with live MathML preview in LenaOS](screenshots/lenaos-2026-12-14-math.png)
*Math — TeX-like formulae with live MathML preview in LenaOS*
![Base — typed tables and hand-rolled SQL in LenaOS](screenshots/lenaos-2026-12-14-base.png)
*Base — typed tables and hand-rolled SQL in LenaOS*

### Daily apps (in LenaOS's own browser)

![Calendar daily app in LenaOS](screenshots/lenaos-2026-12-14-calendar.png)
*Calendar daily app in LenaOS*
![Notes in LenaOS](screenshots/lenaos-2026-12-14-notes.png)
*Notes in LenaOS*
![Weather — local-first, SAMPLE-labelled offline data, in LenaOS](screenshots/lenaos-2026-12-14-weather.png)
*Weather — local-first, SAMPLE-labelled offline data, in LenaOS*
![Clock — timer, stopwatch and alarms, in LenaOS](screenshots/lenaos-2026-12-14-clock.png)
*Clock — timer, stopwatch and alarms, in LenaOS*
![Photos — local viewer with SAMPLE placeholders, in LenaOS](screenshots/lenaos-2026-12-14-photos.png)
*Photos — local viewer with SAMPLE placeholders, in LenaOS*
![Music — local player with SAMPLE tones, in LenaOS](screenshots/lenaos-2026-12-14-music.png)
*Music — local player with SAMPLE tones, in LenaOS*
![Email — local mailbox shell, Send queues to Outbox, in LenaOS](screenshots/lenaos-2026-12-14-email.png)
*Email — local mailbox shell, Send queues to Outbox, in LenaOS*
![Calculator in LenaOS](screenshots/lenaos-2026-12-14-calculator.png)
*Calculator in LenaOS*

### Games (in LenaOS's own browser)

![Chess — full board and pieces, alpha-beta engine, in LenaOS](screenshots/lenaos-2026-12-14-chess.png)
*Chess — full board and pieces, alpha-beta engine, in LenaOS*
![Sudoku — unique-solution generator, in LenaOS](screenshots/lenaos-2026-12-14-sudoku.png)
*Sudoku — unique-solution generator, in LenaOS*
![Minesweeper in LenaOS](screenshots/lenaos-2026-12-14-minesweeper.png)
*Minesweeper in LenaOS*
![Blocks — Tetris-style, in LenaOS](screenshots/lenaos-2026-12-14-blocks.png)
*Blocks — Tetris-style, in LenaOS*
![Snake in LenaOS](screenshots/lenaos-2026-12-14-snake.png)
*Snake in LenaOS*
![2048 in LenaOS](screenshots/lenaos-2026-12-14-2048.png)
*2048 in LenaOS*
![Solitaire dealt in LenaOS](screenshots/lenaos-2026-12-14-solitaire.png)
*Solitaire dealt in LenaOS*
![Mahjongg, 144 tiles stacked, in LenaOS](screenshots/lenaos-2026-12-14-mahjongg.png)
*Mahjongg, 144 tiles stacked, in LenaOS*
![Backgammon in LenaOS](screenshots/lenaos-2026-12-14-backgammon.png)
*Backgammon in LenaOS*
![Space Invaders in LenaOS](screenshots/lenaos-2026-12-14-invaders.png)
*Space Invaders in LenaOS*
![Platform game in LenaOS](screenshots/lenaos-2026-12-14-platform.png)
*Platform game in LenaOS*
![Chicken Darts in LenaOS](screenshots/lenaos-2026-12-14-chicken-darts.png)
*Chicken Darts in LenaOS*
![Decision Fatigue in LenaOS](screenshots/lenaos-2026-12-14-decision.png)
*Decision Fatigue in LenaOS*
![Capybara Castle — first-person raycaster, fruit in the forest, in LenaOS](screenshots/lenaos-2026-12-14-capybara-castle.png)
*Capybara Castle — first-person raycaster, fruit in the forest, in LenaOS*

![Capy Kart — software-3D kart racer, the capybara seated and ready](screenshots/lenaos-2026-12-14-capy-kart.png)
*Capy Kart — software-3D kart racer (no WebGL), the capybara seated and ready*

## Quick start

### Prerequisites

**Linux (current development platform):**
```bash
# Install Rust nightly toolchain
rustup toolchain install nightly-2025-01-15
rustup component add rust-src --toolchain nightly-2025-01-15
rustup target add x86_64-unknown-none x86_64-unknown-uefi --toolchain nightly-2025-01-15

# Install QEMU (Debian/Ubuntu)
sudo apt install qemu-system-x86
```

Windows 11 was the original development platform (PowerShell, `choco
install qemu`); the current work is done on a Linux VM. Build commands
are the same on both.

### Build and run

```bash
# First time: create the disk image (2 GB by default)
python3 scripts/create-image.py

# Build
cargo +nightly-2025-01-15 build -p bootloader --target x86_64-unknown-uefi -Z build-std=core,compiler_builtins,alloc
cargo +nightly-2025-01-15 build -p kernel --target x86_64-unknown-none -Z build-std=core,compiler_builtins,alloc

# Update the disk image
python3 scripts/update-image.py webbos.img "EFI/BOOT/BOOTX64.EFI" target/x86_64-unknown-uefi/debug/bootloader.efi
python3 scripts/update-image.py webbos.img kernel.elf target/x86_64-unknown-none/debug/kernel-staged.elf

# (build.sh --target x86_64 produces kernel-staged.elf: the kernel
# with debug info stripped, ~4.5 MB vs ~40 MB unstripped — stage
# that one; the unstripped ELF is kept for debugging. Test boots
# here use 512M RAM.)

# Run (128 MB is the default; 512 MB, 1 GB and 2 GB also boot cleanly)
qemu-system-x86_64 -bios OVMF.fd -drive format=raw,file=webbos.img,if=ide -m 512M -smp 1 -display none -serial stdio

# With networking
qemu-system-x86_64 -bios OVMF.fd -drive format=raw,file=webbos.img,if=ide -m 512M -smp 1 -display none -serial stdio -netdev user,id=net0 -device virtio-net-pci,netdev=net0
```

Notes for agents and testers: `/tmp` on the dev VM is a 512 MB tmpfs —
use `TMPDIR=~/workspace/.tmp` for npm/expo work and keep 2 GB test
images under the work folder, not `/tmp`. Test drivers live in
`tests/`; `tests/appdriver.py` takes a `QEMU_MEM` env override
(default 128M).

### Serial commands

At the `$` prompt after login (press ESC from the desktop to reach it):

```
help          - Show all commands
info          - System information
memory        - Memory statistics
processes     - Show running processes
network       - Network status
users         - List user accounts
launch notepad     - Open Notepad
launch paint       - Open Paint
launch browser     - Open WebbBrowser
gguf <path>   - Parse a GGUF file header/metadata
heaptest <MB> - Allocate, verify and free a heap block (grown heap)
reboot        - Reboot system
shutdown      - Shutdown system
```

## Models

The local-intelligence models are GGUF files fetched separately from
Hugging Face — they are not in this repo (size and licence). The
inference engines that run them are in-tree; the weights are not ours.

| Model | Source | Licence | Status |
|-------|--------|---------|--------|
| Qwen2.5-0.5B-Instruct Q4_K_M GGUF | Hugging Face (Qwen) | Apache-2.0 | Running in LenaOS (Stage 67, x86 QEMU) |
| Qwen2.5-1.5B-Instruct Q4_K_M GGUF | Hugging Face (Qwen) | Apache-2.0 | Running in LenaOS (Stage 74, x86 QEMU: RAM-cached at 3 GiB, disk-streamed at 512 MiB) |
| Whisper-tiny.en Q8_0 GGUF | [handy-computer/whisper-tiny.en-gguf](https://huggingface.co/handy-computer/whisper-tiny.en-gguf), conversion of openai/whisper-tiny.en | MIT | Running in LenaOS (Stage 73, x86 QEMU fixtures; real-mic capture unproven) |
| Piper en_GB-cori-medium F16 GGUF | [cstr/piper-voices-GGUF](https://huggingface.co/cstr/piper-voices-GGUF), conversion of rhasspy/piper-voices | Public-domain dataset | Running in LenaOS (Stage 74, x86 QEMU; guest WAV correlates 1.0000 with host reference; formant fallback when absent) |

## Documentation

- [The LenaOS Book](docs/book/THE-LENAOS-BOOK.md) — features,
  standards and test evidence (single source of truth)
- [Docs index](docs/README.md) — every document, and which
  kind it is (reference vs dated stage record)
- [Architecture](docs/ARCHITECTURE.md) ·
  [Build](docs/BUILD.md) · [Running](docs/RUNNING.md) ·
  [Testing](docs/TESTING.md) · [Quality](docs/QUALITY.md)
- [Browser compliance](docs/BROWSER-COMPLIANCE.md) ·
  [Video & Bluetooth](docs/VIDEO-BT.md) ·
  [VNC](docs/VNC.md) · [ext4](docs/EXT4.md) ·
  [App store](docs/APPSTORE.md) ·
  [Fonts & i18n](docs/I18N-FONTS.md) ·
  [Knowledge/RAG](docs/KNOWLEDGE.md) ·
  [AI evaluation](docs/EVAL.md)
- [Beta 1.01 user requirements](docs/URS-1.01.md) ·
  [functional specification](docs/FS-1.01.md) ·
  [release process](docs/RELEASE-PROCESS.md) ·
  [draft 1.01 release notes](docs/RELEASE-NOTES-v1.01-beta-DRAFT.md)
  (1.01 in development, not released)
- [TODO](TODO.md) — programme of work, in order
- [Agent notes](AGENTS.md) — quick reference for AI agents
  working on this repo
- [Original spec](spec.md) / [original requirements](urs.md)
  — historical; design has diverged (see book)

BuildingManager (house thermal modelling) is a separate
project: https://github.com/hipparchus2000/BuildingManager

## Code signing policy

Windows/macOS installers are **not built yet** — the
1.0 beta ships images and QEMU bundles. When installer
binaries do ship they will be **unsigned** until signing
lands: Windows SmartScreen will warn. Verify downloads against
`SHA256SUMS` in the release. A SignPath Foundation free
OSS signing application is in preparation
([docs/SIGNPATH-APPLICATION.md](docs/SIGNPATH-APPLICATION.md));
only installer artifacts built by the GitHub Actions
workflow on GitHub-hosted runners would ever be submitted
for signing, never locally built binaries. Roles: author,
reviewer and approver — Jeff Davies.

## License

LenaOS is licensed under the MIT License — see the
[LICENSE](LICENSE) file for details. (MIT chosen as easier
for hardware extensions.) Model weights fetched separately
from Hugging Face keep their own licences — see
[Models](#models) above.

---

**LenaOS** — a lean operating system built on bare metal,
written from scratch in Rust by LLMs (originally Kimi and
Claude, more recently Muse).

## Stream divergence from 1.1 (22 Dec 2026)

The 1.0 releases stay single-threaded in both streams: LenaOS (native)
and LenaOS/Rattle (userspace on Linux, formally proved 124/124
components, 117/117 real) remain in lockstep there.

From 1.1 the streams diverge. Multithreading/SMP and the other 1.1
work land in **LenaOS only**, not LenaOS/Rattle. Why: Rattle targets
x86-64 Linux userspace with sequential component contracts; proving
concurrent code would change the single-writer assumptions behind the
124/124 census and cost an estimated 60-160 rented server-hours
(about EUR 25-70 excl. VAT in Finland) and 6-12 weeks elapsed to
restore 100% for the expanded 1.1 list. New 1.1 areas still get GUIDs
for traceability, marked **not mirrored in LenaOS/Rattle**.

A Rattle-only microkernel (booting without Linux) is a long-term idea,
not current work. Options costed 22 Dec 2026, proof compute only:
outside the census EUR 5-15; a fully proved own kernel EUR 120-600
and 6-18 months; contract-specification middle path EUR 20-60,
4-10 weeks. It needs traction and income first; until then it is not
realistic, and a proved Linux kernel from Anthropic would change the
calculation. Two streams until a microkernel solution is possible.

## Branch policy (23 Dec 2026)

The 1.1 work was merged back into `master` on 23 Dec 2026 and the
`1.1` branch deleted. All LenaOS development now happens on
`master`. The proved 1.02 line is preserved separately on
`release/1.02` (and tag `v1.02-beta`) at `104695e`. The merged 1.1
work remains unproved, its new GUIDs remain `mirrored=no`, and
re-proof is not in the pipeline (Jeff, 23 Dec 2026) — do not queue
it. The 124/124 claim covers the 1.02/Rattle census, not the merged
1.1 work on master.
