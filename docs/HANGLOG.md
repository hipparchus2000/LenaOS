# Hang instrumentation (Beta 1.01)

Jeff, 19 Dec 2026: "intermittent hang not good, instrument
things and store in log."

Background: post-beta soak sessions 4–5 found CLOCK → SHEET
(and once CLOCK → DRAW) navigations stopping for >120 s after
`[browser] script done`, before load handlers finished, with
no panic. From outside that is indistinguishable between the
whole OS wedged, JS running slowly, and native layout/render
stuck. This instrumentation makes the next hang name itself.

## What is logged

Every line is `t_ms=<guest ms> <kind> <detail> hb_age_ms=<…>
phase=<…> heap_used_kb=<…> heap_free_kb=<…>
largest_free_kb=<…>`, printed to serial as `[hang] …`, kept
in a 300-line in-RAM ring, and persisted to **`/HANGLOG.TXT`**
on every event — so the last completed phase before a hang
survives a power cycle. Read it with the serial `hanglog`
command or `cat /HANGLOG.TXT`. Events are lifecycle-scale
(a handful per navigation), never per-keystroke.

- `boot` — instrumentation armed.
- `nav-start` / `nav-phase stage=fetch|parse|css|scripts+load|layout|render ms=…` /
  `nav-done total_ms=…` / `nav-error` — navigation timing.
- `js-script-done bytes=… ms=…`, `js-load-start`,
  `js-load-done ms=…` — script and load-handler stages
  (the soak hang stopped between script-done and load-done).
- `js-long steps=… run_ms=…` every 5 s while a script /
  handler runs; `js-abort reason=time-budget|step-budget …`
  when it is stopped.
- `app-open` / `app-close` — desktop app lifecycle.

## JS execution watchdog

The old bound was steps only (10M), and the interpreter
kicked the 120 s system watchdog as it ran — so a
slow-but-stepping script could freeze the desktop for
minutes under QEMU and never trip anything. Now a script
block / event handler / timer / load handler also has a
**progress-aware guest-time budget** (`MAX_JS_SPIN_MS` /
`MAX_JS_HARD_MS` in `kernel/src/common/browser/js.rs`):
abort at 20 s if the step count shows spinning (≥2M
steps), otherwise a 60 s hard cap. A hang becomes a
recoverable abort with a persisted `js-abort` line
instead of an indefinite freeze.

## What the CLOCK → SHEET repro actually showed

19 Dec 2026, instrumented kernel, QEMU (host under heavy
parallel-build load, so wall time ≈5× guest time): CLOCK
nav 2.5 s guest, all phases small. SHEET: fetch 0.5 s,
parse 9 ms, css 18 ms, script 1.0 s — then
`js-window-load` ran past 20 s guest at only ~10k
steps/s with heap growing 44→52 MB, i.e. SHEET's `init()`
building its 50×26 cell DOM (1,300 td+div pairs) in
native DOM calls, **progressing, not wedged**: `js-long`
lines every 5 s and IRQ `STUCK phase=js-window-load`
lines prove the timer IRQ and the JS both alive; the
desktop heartbeat is frozen because the main thread is
inside the load handler. That is the soak hang: app/JS
slow, OS underneath alive. A first flat 20 s budget
aborted that init half-built (nav still completed,
layout 5.9 s, render 0.8 s, total 30.3 s guest), which is
why the budget is progress-aware: a spinning
`while(true){}` measures ~430k steps/s guest, ~40× the
SHEET init rate, so the two are easy to tell apart.
With the progress-aware budget the same repro completes
cleanly (20/20 QEMU test on master c11a8e7 + this change):
SHEET load handlers 29.2 s guest, nav total 37.4 s guest
(fetch 0.2 s, script 1.2 s, layout 4.2 s, render 0.8 s),
no js-abort; CLOCK 5.2 s wall, DRAW 4.8 s guest total,
load handlers 6 ms; deterministic while(true){} aborted
(spin budget) with STUCK lines, shell responsive after,
/HANGLOG.TXT readable via hanglog and cat.
The remaining root-cause work is DOM-build speed
(appendChild/dataset/style on thousands of nodes), not a
wedge; the log now names it when it happens.

## Whole OS or app?

The desktop and serial loops stamp a heartbeat. The timer
IRQ checks the named in-flight phase (`nav-fetch`,
`js-window-load`, `layout`, `render`, `js-timer`, …): a
phase running >10 s with a stale heartbeat prints

```
[hang] STUCK phase=js-window-load phase_age_ms=… hb_age_ms=… (timer IRQ alive, main thread not looping)
```

That line appearing at all proves interrupts still fire —
the OS underneath lives and the main thread is stuck in the
named phase. Its absence during a freeze points below the
main thread. Native phases (layout/render) have no abort;
the STUCK line plus the persisted last phase are the
evidence, and the existing 120 s watchdog reboot still
applies outside JS.

## Test

`tests/hang_instrumentation_qemu.py` — seeded CLOCK → SHEET
→ DRAW navigation, log-content assertions, a deterministic
`while(true){}` JS hang (must abort, shell responsive
after), and persisted-log readability.
