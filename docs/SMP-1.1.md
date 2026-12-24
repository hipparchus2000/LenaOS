<!-- LENAOS-LINK: 6ef69b37-3554-4281-ac17-d6ae65e11422 component=smp-design area=smp mirrored=no -->
# SMP for LenaOS 1.1 — slice 1 (enumeration, per-CPU, GEMV partition)

Jeff authorised the 1.1 suggestions 22 Dec 2026, including
making LenaOS significantly multithreaded. This slice is the
safe first step: **know how many CPUs there are, give each a
per-CPU slot, prove the inference work partition, and compile
the AP bring-up path behind a flag that is off by default.**
Single-core boot behaviour is unchanged: in a default build
nothing is started, no IPI is sent, and the whole kernel still
runs on the boot CPU.

## What landed

- `kernel/src/common/smp.rs` — enumeration, per-CPU table,
  MADT parser, trampoline image builder, gated bring-up,
  in-guest `smptest`, shell `smp` / `smp bringup` / `smptest`.
- `kernel/src/common/ai/partition.rs` — `gemv_row_partition`
  (re-exported from `ai::matmul`), the pure row-range split
  for parallel GEMV.
- `tests/smp_host_test.rs` — standalone host test (2,810
  checks at landing): partition exact cover/balance/bit-exact
  GEMV equivalence for 1/2/4/6/8 workers, MADT
  valid/disabled/duplicate/x2APIC/GICC/override/malformed/
  hostile tables, trampoline patch fields.
- `smp-ap` cargo feature (kernel), **off by default**.

## Enumeration

- **x86_64:** RSDP (already passed by the bootloader) →
  XSDT/RSDT → MADT (`APIC`). The parser is pure and bounded:
  signature, declared length and ACPI checksum are verified;
  Processor Local APIC (type 0), I/O APIC (1), Local APIC
  Address Override (5), Local x2APIC (9) and GICC (11)
  entries are read; disabled-and-not-online-capable CPUs are
  counted but not stored, duplicate APIC ids ignored, storage
  capped at `MAX_CPUS = 16` with truncation counted, and a
  bogus entry length stops the walk (counted malformed)
  instead of looping or reading out of bounds. Boot CPU is
  identified by CPUID APIC id (leaf 0xB, else leaf 1) and
  matched against the table — not assumed to be entry 0.
  Any failure falls back to recording a single CPU; boot
  never depends on enumeration succeeding.
- **aarch64 (Pi 3/4/5):** no ACPI MADT reaches us and all
  three SoCs (BCM2837/2711/2712) are quad-core with
  secondaries held by firmware / the `secondary_spin` wfi
  loop in `boot.S`. Four cores are recorded, boot core
  Online, the rest **Parked**. Their `hw_id` is the core
  index, explicitly not a claimed MPIDR — the release slice
  must read real affinities from the device tree / spin
  table before releasing them.
- **Other arches (F64 interim):** single CPU recorded.

Boot log example (QEMU `-smp 4`, expected shape):

```
[smp] MADT: 4 usable CPU(s), 0 disabled, 0 duplicate(s), 0 truncated, 0 malformed, lapic=0xfee00000, ioapic=1, x2apic=false, pcat_compat=true
[smp] 4 CPU(s) enumerated via ACPI MADT; 1 online; ...
[smp] cpu0 hw_id=0 uid=0 state=online ...
[smp] cpu1 hw_id=1 uid=1 state=enumerated ...
[smp] APs not started (slice 1: enumeration only; ...)
```

## Per-CPU state

`PerCpu` is cache-line aligned (64 B), one slot per CPU, all
atomics, no locks: state (empty/enumerated/parked/starting/
online/failed), hardware id, ACPI uid, flags, stack top,
heartbeat, job generation, jobs done, GEMV rows done. The
boot CPU writes enumeration fields once at init; an AP writes
only its own slot. Installation is idempotent-refused: a
second init cannot reset AP state under a running system.

## AP bring-up (gated, manual, x86 only so far)

With `--features smp-ap` **and** a manual `smp bringup` at
the shell (never at boot), each enumerated AP is started
serially: allocate a 64 KiB stack, copy the trampoline image
to a firmware-usable low page (0x8000 when the boot memory
map marks it Available; refused if no page below 0xA000),
enable the boot CPU's LAPIC, then INIT IPI → 10 ms → SIPI →
1 ms → second SIPI if needed, polling up to 200 ms for the
AP to mark itself Online. xAPIC MMIO ICR and x2APIC MSR ICR
(0x830) paths are both implemented; an APIC id above 255 in
xAPIC mode is skipped and marked failed rather than truncated.

The trampoline (`build_trampoline`, pure byte construction,
host-tested) is a 16-bit stub → protected mode (flat GDT in
the page) → PAE + EFER.LME/NXE → paging on with the boot
CPU's CR3 (the bootloader's identity+offset map covers the
page and the kernel) → 64-bit stub (SSE enabled to match
`cpu::init`) → `ap_entry(cpu_index)` on the AP's own stack.

`ap_entry` marks the CPU Online and polls its job-generation
counter, bumping a heartbeat. **It touches nothing else** —
no allocator, no console, no scheduler, no filesystem. That
is deliberate: those subsystems were written single-core
(comments in `mm/allocator.rs` and `fs/fat32` say so), and
letting APs into them before the audit below would trade a
working OS for a racy one.

Honest status: the bring-up path is code-complete but, at
landing, **not yet verified in QEMU** (no QEMU in the build
VM at slice time; enumeration + `smptest` under `-smp 4` is
the first check owed, then an `smp-ap` build + `smp bringup`
expecting `cpu1..3 online` with advancing heartbeats). Until
that run exists, treat AP execution as unproven. The default
build cannot be affected either way.

## GEMV row partition

`gemv` computes each output row independently
(`y[r] = dequant_dot(W[r], x)`, shared read-only `x` and
per-32-block x-sums), so rows partition cleanly:
`gemv_row_partition(rows, workers, worker)` returns one
contiguous, balanced (lengths differ by ≤ 1) range per
worker; ranges are disjoint, ordered, and cover `0..rows`
exactly. No partial sums are combined and per-row summation
order is untouched, so **`y` is bit-identical for every
worker count** — verified in the host test against a toy
GEMV for 1/2/4/6/8 workers (6/8 are the F64 core-count
candidates), boundary row counts (0, 1, workers−1, workers,
workers+1, …) and seeded-random row counts, plus an
independent seen-bit coverage model. Contiguous beats
strided here: weight rows stream sequentially, and false
sharing is only `y` at the `workers − 1` boundaries.
`gemv_worker_count` caps workers at `min(rows, online)`.

Not wired yet: `gemv`/`gemv_batch` still run all rows on the
boot CPU. Slice 2 wiring needs per-worker scratch (`row_buf`
and the x-sums `deq` buffer are `&mut` today — x-sums become
shared read-only, `row_buf` becomes per-CPU) and a shareable
weight source: the RAM-cached `cached_range` path is already
read-only shareable, but disk-streamed `read_tensor` is
`&mut self` over a single-core FAT32 stack, so parallel
GEMV is RAM-cached-models-first.

## Slice 2 prerequisites (before APs run shared code)

1. Per-CPU GDT/TSS (own kernel stack in TSS) and IDT load on
   APs; LAPIC timer + IPI handler (job wake, TLB shootdown).
   Until then an NMI/IPI to a parked AP has no valid IDT —
   another reason bring-up stays manual and gated.
2. Locking audit of everything APs will touch: allocator
   (spin lock — check IRQ-context rules per CPU), console/
   println, scheduler run queues, timer/watchdog (who kicks
   it), FAT32 (single-core by comment), network/desktop
   (stay on boot CPU initially).
3. Job descriptor + completion barrier in per-CPU slots;
   first customer GEMV row ranges on a RAM-cached model,
   measured against the single-core `ai dotbench` baseline —
   no speedup claim without guest numbers (QEMU TCG `-smp`
   ratios will not match real hardware; label the basis).
4. aarch64 release: PSCI `CPU_ON` where firmware offers it,
   else Pi spin-table release addresses; verify in the Pi
   emulator before claiming Pi SMP. The pure planning half
   landed in master slice C (`plan_aarch64_release` in
   `smp.rs`, GUID component `smp-aarch64-release`,
   mirrored=no): descriptor validation (MPIDR affinity /
   reserved bits, duplicates, boot present, entry/stack/
   release-address alignment and uniqueness, unknown
   enable-method refused), the ordered PSCI/spin-table
   step list, PSCI return-code outcomes, and the AP state-
   transition guard, host-tested in
   `tests/smp_backup_slice_c_host_test.rs` and re-checked
   by in-guest `smptest`. Still owed before any AP is
   released on aarch64: device-tree descriptor parsing, an
   AP entry stub, executing the plan, and Pi-emulator /
   real-Pi verification. `smp bringup` on aarch64 still
   returns UnsupportedArch; no Pi SMP is claimed.
5. Rattle mirror + re-prove: `smp` and `ai-partition` are
   new components with GUIDs; the proved claim does not cover
   them until mirrored and re-proved. `matmul` gained only a
   re-export line, no logic change.

## Limits, plainly

- Default build: enumeration and reporting only. One CPU
  runs everything, exactly as 1.02.
- `smp-ap` build: APs can be started manually and park in a
  polling loop; they run no useful work yet, and the path is
  QEMU-unverified at landing (see above).
- Enumeration caps at 16 CPUs; x86 ids > 255 need x2APIC
  mode active to start (parser records them regardless).
- No CPU hotplug, no suspend/resume interaction (S3 resume
  would need AP re-bring-up), no NUMA, no SMT topology
  distinction (MADT entries are treated as equal workers).

## F64 dispatch slice (23 Dec 2026)

See docs/F64-SMP-DISPATCH.md: F64 shaped-hart enumeration,
dispatch backend + affinity, IPI inbox, LenaOS-owned
mailbox parking, shootdown hooks, PLIC/WFI planners,
release gated at wired=1. Host-thread simulated
secondaries; no hardware/QEMU-F64 claim.
