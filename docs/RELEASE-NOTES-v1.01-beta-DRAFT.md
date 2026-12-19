# LenaOS Beta 1.01 — DRAFT release notes

**DRAFT for Jeff's approval — 1.01 is not released.**
Prepared 19 December 2026. Do not publish, tag or announce
from this file; it becomes the release text only after
Jeff's manual test on a real Pi and his explicit go-ahead.
Bracketed items are filled in at release time.

---

LenaOS Beta 1.01 follows the 1.0 beta (19 Dec 2026) with
the polish list from Jeff's manual test, an accessibility
suite, language-first onboarding, and the soak campaign's
leak fixes — measured, with the residuals stated.

Complete operating system (x86_64 and ARM64) with its own
browser, desktop and local inference engine to facilitate
airgapped local intelligence, written in Rust by LLMs —
originally Kimi and Claude, more recently Muse.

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

## Download and run

[Fill in at release: artefact table — x86_64 image, Pi
3/4/5 images, QEMU bundles, SHA256SUMS. Verify against
SHA256SUMS first. Easiest: the QEMU bundle, unzip and run
the bundled script. Pi: write the `.img` to an SD card as
a raw image; Broadcom firmware is not redistributed —
copy it from a Pi OS boot partition or replace
`kernel8.img` on one.]

## Honest limits

- [State real-hardware verification as it stands at
  release.] Pi 4/5 images [boot-verified or not — say
  which]. Windows/macOS installers [built or not built —
  say which; unsigned until signing lands].
- Leaks greatly reduced, not proven zero (above).
- Wake-word numbers are from a synthetic corpus
  (false accepts 0/14, false rejects 1/7); the
  human-speech rate is measured on real hardware or not
  claimed.
- Translations machine-drafted; native review welcome.
- Full detail: The LenaOS Book, chapter 11.
