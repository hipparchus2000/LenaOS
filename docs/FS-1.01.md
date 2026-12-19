# LenaOS Functional Specification — Beta 1.01

19 December 2026. Implements [URS-1.01.md](URS-1.01.md);
evidence in The LenaOS Book chapter 11 and the QEMU tests
named below. **1.01 is in development on master, not
released**; the historical functional spec is `../spec.md`
and current design detail lives in the per-area docs.

## Functional areas (as landed)

- **FS-1 Setup wizard.** Language + location first: flag +
  native-name picker grid over `Locale::ALL` (14 locales,
  en-US falls back to en), then hostname/timezone/admin/
  password with Tab between fields; locale/layout persisted
  in `/settings.cfg`. String catalogue
  `system/i18n/catalogue.txt` is the single source
  (13 columns, machine-drafted, native review welcome,
  Welsh excluded).
- **FS-2 Desktop strings** wired through the catalogue;
  apps and games both carry the language snippet.
- **FS-3 Window manager.** Close/minimise/maximise
  (double-click title bar toggles, restore returns to the
  stored position), menu-bar taskbar buttons, dock running
  dots, dock click raises/minimises, Alt-Tab cycles open
  windows including minimised. Dock: 12 icons including
  Apps (14) and Games (15) launcher panels in each app's
  manifest colour/glyph, keyboard navigable, Esc closes;
  labels optional (Settings → General, persisted
  `dock_labels`) with a full-label hover tooltip.
  Arrow cursor with tip hotspot. Date in the menu bar.
- **FS-4 Files.** Folders-first, folder/file icons, arrows
  move selection, Enter/Right opens, Left goes up,
  type-ahead; double-click `.htm`/`.html` opens Browser,
  `.txt` opens Notepad.
- **FS-5 Browser.** Editable address bar (select-on-click,
  caret editing, Enter navigates); app/game pages hide it
  behind a title-bar button. No stale "WebbOS" titles.
- **FS-6 Clipboard.** Ctrl-A/Ctrl-C/Ctrl-X/Ctrl-V across
  setup, login, native windows and app prompt fields;
  passwords never copied.
- **FS-7 Snipping.** Dock icon or F12: drag a rectangle or
  click for full screen, PNG saved to
  `/PICTURES/SNIPnnn.PNG` with a toast; Esc cancels.
- **FS-8 Resource monitor.** Task Manager shows heap
  used/free/total with warn/refuse watermark markers, 64 s
  used-heap history graph, largest free block +
  fragmentation, sampled peak, watermark distances,
  pressure/emergency reserve, DOM element count, JS
  cycle-sweep counters, live-block histogram, churn, and
  the window's own buffer bytes with the rest labelled
  unattributed (single address space, no tagged
  allocations). Same snapshot as the `resource:` line on
  serial `memory`. Still open: tagged per-subsystem
  accounting, cache sizes, disk/network activity, CPU time
  per app. QEMU `tests/beta101_resource_monitor.py` 15/15.
- **FS-9 Leak fixes, measured.** Exact scope graph
  accounting + detached-cycle sweep (slice 3): MATH
  navigation +201.8 → +6.0 KB/cycle, CHESS +80.5 → +4.0,
  SHEET +21.7 → +1.3, synthetic repeat op +32,513 →
  +118 B/op. Soak-9 click leaks re-measured fixed
  (slice 5b): BASE +848 KB/click → +7.2 KB/cycle, SLIDES
  +58.5 → −12.6 KB/cycle, largest free block flat.
  Residual ~7 KB/cycle BASE retention remains; not proven
  zero. Hang instrumentation persists phase timing, JS
  watchdog (20 s spin / 60 s hard), heap/largest-block and
  app lifecycle to `/HANGLOG.TXT`
  ([HANGLOG.md](HANGLOG.md), QEMU 20/20); the CLOCK→SHEET
  case is 29.2 s of progressing guest DOM init, not a
  wedge. UI speedup: timer mutation gate, 100 ms redraw
  coalescing, mouse-move cursor-only unless the page
  repaints (30 → 2 frames, non-mutating handler).
- **FS-10 Accessibility.** Wake-word template spotter
  (default "Computer", enrolment, measured false accepts
  0/14 and false rejects 1/7 synthetic at threshold 0.85),
  taskbar listen switch, GGUF autoload (default off),
  reader announcements, sticky/slow/dwell/switch access,
  magnifier, braille transport
  ([ACCESSIBILITY.md](ACCESSIBILITY.md)).
- **FS-11 Filesystem and agent.** FAT long-filename
  segments assemble name1+name2+name3 (`hello.html`, not
  `.htmlhello`). Agent tool registry: `get_time`,
  `list_files`/`read_file` confined to `/HOME` and capped,
  `search_knowledge`, `system_info`, `write_note` behind a
  consent gate (nobody to ask = new mutations refused).
  Online Wikipedia fallback defaults **off**
  (`ai entropy online on/off`, persisted `ai_online`).

## Release gates

- QEMU x86 boot + setup + login smoke on the release
  artefacts; Pi 3 boot in emulation; Pi 4/5 labelled
  unverified until proven. Soak session on the 1.01
  artefacts, 0 panics, heap slope recorded.
- Jeff's manual test on a real Pi is the gate; only then
  publish, and announcement only on Jeff's go-ahead.
- README, Book, URS, FS and release notes updated in the
  same release; SHA256SUMS; screenshots refreshed
  (PNG upload via GitHub web UI — snapshot pushes are
  text-only).
