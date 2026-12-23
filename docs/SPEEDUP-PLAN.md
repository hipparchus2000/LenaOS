<!-- LENAOS-LINK: dad1dfb9-109e-46d5-aa46-754deb106f47 component=speedup-plan area=performance mirrored=no -->
# LenaOS speedup plan (22 Dec 2026)

Jeff's direction: F64 shoots for 8 cores, fallback 6 or 4, better
acceleration ideas welcome; also do a lot of other things to speed
up the OS. Making LenaOS significantly multithreaded is probably
1.1 work, like live per-driver DMA windows, backup restore on a
real disk image, system webapps, penetration testing and
screenlock — that list stays parked about a month. This plan is
therefore instrumentation first, single-thread hot spots second,
parallelism designed but not rushed.

Rule: no unmeasured claims. Every slice below states its basis
(host bench, QEMU guest-ms, or F64 counters) or is labelled a
proposal awaiting numbers.

## Where time plausibly goes (evidence, not vibes)

- Browser: layout is a 35k-line component; timer-driven
  layout+render is already coalesced to one flush per 100 ms and
  instrumented (`[timers] ... layout_render_avg_ms` every 5 s).
  Text measurement allocates: `measure_text_width` calls
  `shape_arabic`, which returns a fresh `String` even for pure
  ASCII, and `is_monospace_family` lowercases into a fresh
  `String` on every `text_width` call. Host proxy bench of the
  alloc-avoidance alone was *slower* (0.62–0.80x, the extra scan
  costs more than the allocation on this host), so that slice is
  **not** taken until guest numbers say allocation dominates.
  The real fix is caching measured widths per (text, size,
  family) or measuring once per word — design below.
- Desktop/compositing: frame phases already instrumented
  (`[frame] avg_ms bg/windows/overlay/present`). VESA backbuffer
  fills and blits are row operations; `hline`/`vline` were not
  (per-pixel `set_pixel` + colour conversion) — fixed slice 1.
  `GraphicsContext::fill_rect`/`blit` were per-pixel — fixed
  slice 1.
- Inference: `gemv`/`gemv_batch` stream rows, fused dequant-dot,
  SSE2/NEON dot, per-32-block x-sums computed once per matrix.
  `ai dotbench` already measures scalar vs SIMD and batched
  prefill. Threading GEMV by output rows is the natural parallel
  slice, but the kernel is single-core today (no SMP bring-up;
  allocator comment: "the kernel is single-core"), so threading
  waits for the 1.1 SMP work. On F64, the inference accelerator
  (32-MAC) vs wider SIMD vs more cores is a counters question.
- Allocator: slab-table best-fit is O(count) scan per alloc,
  O(count) search per free, O(tail) shifts on split/coalesce,
  all under one spin lock. Best-fit semantics are load-bearing
  (roving first-fit / class-hint cache measured fragmenting
  largest-free ~49 MiB → ~1 MiB in keystroke churn — do not
  re-propose without preserving best-fit). Until 22 Dec the live
  table `count` was not exposed anywhere, so scan cost in
  practice was unmeasured. Slice 1 instruments it.
- IPC/process: isolation is process-based; no measured IPC hot
  path identified yet. Instrument before optimising.

## Slice 1 (landed with this doc)

1. `GraphicsContext::fill_rect` row slice fills and `blit`
   clipped row copies (bit-exact, regression-tested vs per-pixel
   reference, seeded random + clipping boundaries). Host bench
   (extracted kernels, -O, this VM, 200 iters, two runs):
   full-screen 1280x800 fill 840–859 ms → 98–113 ms
   (**7.5–8.8x**); 1000x700 window 450–588 ms → 85–104 ms
   (**4.3–6.9x**); 200x20 1.67–1.83 ms → 0.22–0.24 ms
   (**6.9–8.3x**). Basis: host, not guest; QEMU TCG ratios will
   differ, direction should hold (fewer bounds checks/calls).
   Mirrored in LenaOS/Rattle `graphics`; **re-prove owed** for
   that component before the proved claim covers the new code.
2. VESA `hline` via `fill_rect` row fill; `vline` direct
   backbuffer column write in-frame (colour converted once).
   Same pixels; desktop draw path.
3. Allocator instrumentation: cumulative alloc-scan,
   dealloc-scan and shift table entries (once per op,
   saturating), live `table=count/cap` exposed in the resource
   snapshot line. Exact-value host test added
   (`test_scan_stats`); full allocator host test passes.
   Mirrored in LenaOS/Rattle `tlsf-allocator`; re-prove owed.
   No algorithm change — this bounds the O(count) paths on real
   boots so the next slice is chosen by numbers:
   dealloc-scan dominant → binary search on sorted `bases[]`
   (semantics-preserving); alloc-scan dominant → best-fit-
   preserving index (proof-costly, only if justified); shift
   dominant → table-structure rethink; none dominant → allocator
   is not the bottleneck.

Rejected after measurement (host bench, same basis): SWAR
shadow-blend halving (0.92–1.35x, noise), div255 multiply trick
in `blend_pixel` (0.90–1.25x; formula `((x+1)*257)>>16` verified
exact for x ≤ 65025, keep in pocket if guest profile shows
blend), text-measure alloc avoidance (0.62–0.80x), family-check
alloc avoidance (0.99–1.12x). Not landed; revisit with guest
numbers.

## Next slices, in order, each gated on numbers

1. **Guest profile run**: boot QEMU, capture `[frame]`,
   `[timers]`, resource snapshot (now with table/scan) and
   `ai dotbench` on representative pages/workloads; publish the
   table here. Pi 5 hardware numbers when Jeff tests Beta 1.02.
2. **Layout width cache**: cache `measure_text_width` results
   keyed by (text hash, font size bits, family class), bounded,
   invalidated never (pure function of inputs — verify Arabic
   shaping and vector-font paths are pure first). Measure with
   `[timers]` layout_render_avg_ms before/after on same pages.
3. **Dirty-rect compositing** (landed on 1.1, 22 Dec 2026,
   damage slice): desktop redraws whole frame into the
   backbuffer, so write-tracking would report full-screen
   damage every frame; instead `present()` diffs the
   backbuffer against a shadow of the last presented frame
   (RAM compare) and copies only changed rects (row runs,
   gap-split, vertically merged, capped with bounding-box
   collapse) union noted direct-write damage (cursor
   restore, login fields). Full-present fallback: no shadow
   (alloc failure), first present/mode change, external
   full damage, or damage >= 3/4 of screen (diff scan stops
   early there). Counters in the `[frame]` log
   (`present_px_avg`, `present_full`) and `vesa` print_info
   (copied vs baseline px). Host differential test
   `tests/damage_host_test.rs` bit-exact vs full present,
   seeded random + boundaries; desktop steady-state model
   (clock + cursor) copies 0.19% of frame px. Basis: host
   test/model, guest `[frame]` numbers still owed. New
   component `vesa-damage` unproved; `desktop-ui` touched
   (log fields) — re-prove owed for both before 124/124
   covers this.
4. **Allocator algorithm** only per slice-1 decision table.
5. **Inference**: prefill batching already; next is KV/weight
   cache locality and, on F64, accelerator dispatch. Measure
   tok/s via `ai dotbench`/ask timings, same model, same prompt.
6. **SMP + threading (1.1)**: AP bring-up x86 (INIT/SIPI) and
   aarch64 PSCI, per-CPU run queues, allocator lock splitting
   or per-CPU caches (the single spin lock is the prime Amdahl
   suspect), then parallel GEMV rows, browser workers/tabs as
   processes (isolation already process-shaped), parallel
   layout subtrees only if profile shows layout dominating.
   Gate replication decisions on runnable-queue depth, lock
   hold/wait and parallel fraction — not core count hope.

## F64 coordination (8 core, fallback 6/4)

F64 performance counters (other stream, DECISIONS #38):
`perf_rob_full/iq_full/lsq_full` dispatch-stall cycles (first
blocker only), `perf_icache_miss/dcache_miss/mispredict` events,
`perf_fetch_bubble/slow_busy` cycles, CSR 0xC03–0xC0A, beside
cycle/instret. Caveats: not additive (only
(rob+iq+lsq)/cycle is a clean dispatch-stall fraction; IPC =
instret/cycle); uncounted serialising stalls exist; no access
denominators (miss rate unknowable, misses/kinstr only); snapshot
not atomic, CFREEZE does not freeze them; golden/emulator read
zero (artefact, not result). No LenaOS consumer yet — BSP
perf-snapshot reader is the missing link.

Decision mapping once per-workload deltas exist (boot, desktop
idle, browser page, keystroke churn, inference token, scroll):
ROB-full dominant → commit rate/head latency, not dispatch
width. IQ-full → issue window or dependency chains; with
slow-busy high, the shared multi-cycle unit. LSQ-full + high
dcache misses/kinstr → cache/MSHR/prefetch/locality; LSQ-full +
low misses → LSQ entries/load ports. Fetch-bubble + icache
misses → I-cache/prefetch/BTB. Mispredicts/kinstr high →
predictor/code layout. Slow-busy high → op mix in software
first; accelerator widening needs kernel time-share + DMA bytes,
counters alone cannot justify it.

Core count: single-core counters cannot prove parallelism.
Sequence stays counters → single-core improvements → 2-core
coherence → replicate, measuring scaling at 2 then 4 before
committing to 6 or 8, with LUT/Fmax from place-and-route
(Jeff's step, unmeasured) and DDR headroom in the decision.
The older F64 masterplan quad shape (1xOOO + 3x little) predates
the 8/6/4 direction and should be reconciled explicitly.

## Honest limits

Host benches are not guest numbers. Touched proved components
(graphics, tlsf-allocator) need re-proving before 124/124 covers
the new code; preflight is a static contract lint, not proof.
Nothing here touches the parked 1.1 list.

## Layout investigation (22 Dec 2026, apps emulation retest)

Retest basis: LenaWord/Draw/Weather/Composer/Showcase stuck
in guest layout >110 s under QEMU TCG on a contended host
(load >16); even a 1.3 KB page took 6.8-9.0 s guest layout.
Host harness (real layout.rs, release, font path stubbed,
800x600, phase timing via LENAOS_PHASE_TIMING=1) splits it:

| page | parse | scripts | layout | render | build boxes | calc calls |
|---|---|---|---|---|---|---|
| Clock | 9 ms | 75 ms | 3 ms | 3 ms | 46 | 87 |
| Weather | 12 ms | 41 ms | 12 ms | 5 ms | 115 | 661 |
| Draw | 5 ms | 64 ms | 15 ms | 5 ms | 99 | 1170 |
| Sheet | 8 ms | 833 ms | 131 ms | 16 ms | 2866 | 2992 |
| LenaWord | 13 ms | 47 ms | 55 ms | 92 ms | 111 | 4960 |

So layout is not intrinsically minutes: guest scaling is
TCG + host contention + the real font path the harness
stubs out. Two structural costs stand out: repeated
subtree layout (LenaWord 4960 calculate_layout calls for
111 boxes — flex/grid intrinsic passes) and per-element
cascade/style work (Sheet 2866 elements). Counters for
both now ride the [timers] serial log (layout_build,
layout_calc, measure_miss, measure_bytes).

Fixes landed with this note (allocation removal, which is
what the guest allocator's O(count) best-fit scan makes
expensive; host-neutral within noise, guest numbers owed):

1. Parsed-face cache thrash: cap was 8 with clear-all
   eviction against a 25-face fallback chain, so any glyph
   covered late (or not at all) re-parsed every face per
   lookup. Cap 64 (whole chain), evict oldest.
2. Font fallback walk no longer allocates a 25-entry Vec
   or locks all 25 slots per glyph; early-exits at the
   first covering face.
3. Text-width cache (slice 2 above): keyed by double
   FNV of text + length + size bits + font generation.
4. Declaration cache: hits return Arc (no deep clone of
   every property/value String per element), and the key
   only includes sibling position / element path when the
   sheet's selectors actually read them (positional
   pseudos, or hover/active/focus with state set), so
   identical repeated elements share entries. :focus-within
   now disables the cache like :has (descendant scan the
   key cannot hash — correctness fix).
5. Compliance harness builds again (hanglog/mm/locale
   stubs) with env-gated phase timing; fonts/RTL host
   test stub updated for 25 faces, ALL PASS.

Still owed: guest before/after on the same image/host
load, repeated-subtree-layout reduction for flex/grid
intrinsic passes, Sheet script time (833 ms host — JS
engine, not layout), LenaWord render (92 ms host).

## Parse->css gap isolated: allocator quadratic (22 Dec 2026)

Guest before/after (REPORT-after.md) showed 0/5 pages pass
and a page-independent ~75-86 s guest gap between
parse-complete and css-complete, with css stage ms small.
Instrumenting that gap (stage=jsctx in nav-phase, with
allocator churn/scan deltas) isolates it: it is
JsContext creation (install_builtins + wrappers), not
CSS and not layout. Weather, fresh boot, QEMU TCG:

| kernel | jsctx guest | allocs/frees | table | alloc scan | dealloc scan | shifts |
|---|---|---|---|---|---|---|
| HEAD fcc4444 (layout fixes) | 74.7 s | 84265/59477 | 657->26491 | 2.07e9 | 1.38e9 | 410M |
| HEAD minus fcc4444 (A/B) | 78.2 s | 84265/59477 | 673->26508 | 2.07e9 | 1.36e9 | 407M |

Identical alloc/free counts: the layout commit is not
the cause (its js.rs hunk is decl cloning at layout
time). Cause is the slab-table allocator: best-fit
alloc and dealloc both scanned the whole table per op,
so 84k allocs against a table growing to 26k entries
is quadratic in scan entries. Script execution pays
the same tax per interpreter allocation (Weather script
aborted at the 60 s hard budget after 8192 steps).

Fix (1.1 only, not mirrored in LenaOS/Rattle, unproved;
re-proof not in the pipeline): sorted free-block index in
the table prefix (two extra u32 arrays, cap divisor
384->512, prefix 3.1%->3.9%) binary-searched for the
exact best-fit choice, maintained on split/coalesce;
dealloc binary-searches the base-sorted table.
validate() checks the index. Allocator host test:
350540 checks PASS, incl. new free-index churn bound
(20k live table, 8k churn ops, scan/op bounded) and
keystroke-churn fragmentation unchanged (largest free
49.2 MB of 63.0 MB after 1000 keys).
Guest before/after numbers below once measured.

Guest after fix (Weather, same image/base, fresh boot):
jsctx 74.7 s -> 3.0 s guest (alloc scan 2.07e9 ->
2.1M entries, dealloc scan 1.38e9 -> 6.3M; main-table
shifts unchanged at 410M entries and evidently not
the bottleneck), css stage 1060 -> 39 ms, scripts+load
136.1 s (with 60 s hard-budget abort) -> 9.7 s, no
abort. Host nav probe to scripts+load: 223 s -> 20.5 s.

Full nav+shot retest with the fix (600 s host budget):
Weather PASS 42.0 s, Showcase PASS 68.7 s, Draw PASS
41.1 s (fresh boot; scripts 24.8 s guest, layout
11.1 s). Composer still FAILs fresh-boot: jsctx
2.8 s and scripts 0.3 s, then layout alone exceeds
600 s host (its JS is still permission-blocked, so
this is HTML/CSS layout only). LenaWord likewise
reaches layout fast (jsctx 2.8 s, scripts 12.2 s
guest) and is layout-bound. Next bottleneck is
layout allocation churn / repeated subtree layout
against a ~27k-entry table, not the parse->css gap.
