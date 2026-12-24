# LenaOS App Store (mockup)

Jeff, 15 Dec 2026: app store URL lives in LenaOS Settings; the
store is a searchable list of apps with icon + description +
install. This folder is that store, as a mockup that already
works: `store.html` + `catalog.json` + single-file PWA apps,
served from a zip (`python3 build-store.py` -> `store.zip`,
unzip anywhere static). Offline-first: the catalog is embedded
in `store.html` as a fallback, every app is one HTML file with
manifest + service worker, no libraries.

## Rules (curated, not open)

- Curated catalog only. Each entry declares permissions
  (most: none), size, version, and a pinned sha256 of the app
  file. Install verifies the hash before saving.
- Install target is a subfolder, never mixed with vendored
  system apps: `APPS/ADDED/` on LenaOS (kernel
  `store install <id>`), browser storage in a normal browser.
- Audit/remove: the store page lists installed apps with
  version + hash; LenaOS serial `store list` / `store remove`.
- Honest gap: hashes pin content but are not a signature.
  A real signing key (catalog signed offline, public key in
  the kernel, like OTA) is the later step before third-party
  submissions. Until then curation is the trust root.

## The 10 launch apps

Unit Converter, Tip Splitter, Password Generator, Pomodoro
Timer, Habit Tracker, Shopping List, Dice Roller, Metronome,
Colour Picker, Morse Code. All single-file, offline, no
libraries; local-storage ones say so in permissions.

## Functional-area apps (24 Dec 2026)

One app per Debian stable functional area (libraries and
programming tools discarded, similar packages joined, Lena-covered
functions removed): Retro plus Playbox, Documents, Organiser,
Learn, Audio, Video, Graphics, Electronics, Science, Maps, Comms,
Web, TextTools, Files, Backup, Print, Desktop, Shell, SysAdmin,
Monitor, Security, Network, Database, Virtualisation and Misc.
Each is a single offline HTML file with an honest Coverage tab
mapping every Debian function in its area to what the page does
and does not do. Published on the showcase App Store page
(https://hipparchus2000.github.io/appstore/, source
showcase/appstore/index.html), browsable by category and
searchable; LenaOS uses that URL as its default store URL.
