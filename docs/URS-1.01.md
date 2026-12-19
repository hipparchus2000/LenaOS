# LenaOS User Requirements Specification — Beta 1.01

19 December 2026. Source: Jeff's manual test of the 1.0 beta
("so much works and works well", with a polish list), the
designer review, and the soak campaign on the published beta
artefacts. Status: **1.01 in development on master, not
released.** The download is still v1.0-beta and the version
the OS displays stays `1.0-beta` until a 1.01 release is cut.
Each requirement below says whether it has landed, with the
commit; evidence lives in The LenaOS Book, chapter 11
([book/THE-LENAOS-BOOK.md](book/THE-LENAOS-BOOK.md)).

## User requirements

- **UR-1 Onboarding.** Tab and Enter advance fields; mouse
  works from the first screen; a language selection step
  (flag + native name) sets locale, keyboard layout and
  timezone defaults, language + location first like a normal
  OS. *Landed* (`d7170b0`..`c11a8e7`, Tab/fields in slice 1
  `2ba6151`).
- **UR-2 Text editing everywhere.** Ctrl-A select all,
  Ctrl-C/Ctrl-X/Ctrl-V clipboard, standard keys; passwords
  are never copied. *Landed* (slice 1, `2ba6151`).
- **UR-3 Browser.** Address bar typable, Enter navigates;
  double-click `.htm`/`.html` opens the browser; no address
  bar cluttering app windows. *Landed* (slices 1–2).
- **UR-4 Files.** Arrow keys move selection, Enter opens,
  folders visually distinct from files, type-ahead.
  *Landed* (slice 1).
- **UR-5 Desktop.** Dock Apps and Games launchers using each
  app's own icon colour/glyph; minimisation, taskbar and
  running indicators; optional dock text or tooltips; arrow
  mouse pointer, not a square. *Landed* (slice 2 `e4dfe18`;
  optional labels + tooltip slice 4 `8fbf8b1`).
- **UR-6 Snipping tool.** Region capture to PNG in Pictures.
  *Landed* (slice 2; dock icon or F12).
- **UR-7 No stale "WebbOS" titles.** Window title is the
  app/document name; address bar only in Browser. *Landed*
  (slices 2 and 4).
- **UR-8 Reliability.** Soak bugs fixed (CLOCK→SHEET/DRAW
  behaviour explained and instrumented, MATH/SHEET/CHESS/
  BASE/SLIDES retained growth cut to a few KB per cycle);
  a resource monitor so heap behaviour is visible, not
  guessed. *Landed* (hang instrumentation `68e9c99`, slice 3
  `979e3f5`, slice 4, slice 5b `264583e`). Residual
  retention remains — leaks are not proven zero, and the
  long soak campaign continues.
- **UR-9 Languages.** Major languages first (es de fr pt it
  nl pl ru zh ja ar he, plus en-GB/en-US); Welsh excluded;
  machine-drafted translations labelled as such, native
  review welcome. *Landed* (language slices above).
- **UR-10 Accessibility.** Wake word (default "Computer")
  with an always-visible listen switch and mute that wins
  over everything; reader announcements; sticky/slow/
  dwell/switch access; magnifier; braille transport.
  *Landed* (`288ae9f`, [ACCESSIBILITY.md](ACCESSIBILITY.md);
  human-speech wake rate unmeasured until real hardware).
- **UR-11 Airgapped by default.** Online knowledge fallback
  off unless explicitly turned on; agent mutations need a
  consent yes from someone present. *Landed* (slice 5a
  `0d492d7`).
- **UR-12 Polish over rush.** "Better to get it looking
  superb" (Jeff). The tools remove the drudgery; the
  judgement about what to build and what to admit stays
  human, and the next generation of programmers gets the
  same tools.

## Release gate (not yet met)

Jeff daily-drives it on a real Pi instead of Linux; only
then release artefacts, version bump, published release
notes and any announcement — each on Jeff's go-ahead.
See [RELEASE-PROCESS.md](RELEASE-PROCESS.md).
