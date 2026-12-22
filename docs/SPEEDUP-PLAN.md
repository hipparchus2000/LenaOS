<!-- LENAOS-LINK: dad1dfb9-109e-46d5-aa46-754deb106f47 component=speedup-plan area=performance -->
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
3. **Dirty-rect compositing**: desktop redraws whole frame;
   track dirty rects per window, present only union. Gate on
   `[frame]` present_avg_ms share.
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
