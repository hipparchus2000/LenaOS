<!-- LENAOS-LINK: 9a47210f-b2f0-497e-9fa3-6f2780a79d73 component=dma-windows area=dma mirrored=no -->
# Slice C (1.1): DMA windows/fault test + SMP pool

Jeff, 22 Dec 2026: clear the 1.1 list before physical
testing. This slice is DMA per-mapping second-level leaves
with a live fault test, and SMP AP work scheduling with an
inference GEMV pool. All new components are `mirrored=no`
(1.1-only, unproved; the 124/124 claim does not cover them).

## DMA: what changed

- **Per-driver second-level trees.** Every inventoried DMA
  device now gets its own VT-d top table (was: one shared
  identity tree for all DIDs). Legacy drivers keep identity
  entries (0–16 GiB, 2 MiB leaves, shared PDs) because their
  drivers still program hardware with physical addresses.
- **Per-mapping leaf programming** (`SlBuilder` in
  `kernel/src/common/process/isolation.rs`, slice 13): pure,
  pool-of-frames builder that programs real 4 KiB leaves for
  a `DmaMappingTable` mapping into that driver's tree.
  Mapping over a 2 MiB identity leaf splits it, preserving
  identity + permissions for the other 511 pages, so a
  window mapping cannot break a legacy driver's DMA.
  Pool-exhaustion is preflighted (atomic: no partial leaf).
  At boot the slice-12 proof mapping is programmed this way
  and software-walked (`[iommu] slice13 leaves ... walk_ok`).
- **Restricted tree + live fault test.** QEMU's `edu` DMA
  test device (1234:11e8), when present, gets a tree with
  *no* identity leaves — only its one mapped window page.
  After translation is enabled the kernel drives edu DMA:
  inside-window read and write succeed with the pattern
  verified; a write to a sentinel page via its identity
  address faults in VT-d, the fault record's SID/reason/
  IOVA are checked, the sentinel is verified untouched,
  faults are cleared (`vtd_clear_faults`), and only then is
  the permanent-enable decision taken. A failed test rolls
  translation back. Log line:
  `[iommu] slice13 dma_fault_test PASS ...`.
  On real hardware there is no edu device: the test logs
  SKIP and the leaves are still programmed. The fault test
  is QEMU-only evidence, labelled as such.
  Harness note: edu's default DMA mask is 28 bits, so the
  test machine widens it (`-device edu,dma_mask=...`) to
  reach the 4 GiB+ IOVA window.
- **Bug fixed:** `decode_vtd_fault_record` had the FRCD
  qwords swapped and the write flag inverted (spec: low =
  faulting IOVA page, high = F/T/FR/SID, T=1 is read). A
  real fault decoded as `present=false`. Reproduced on host
  before the fix; the unit test that encoded the swapped
  layout was corrected to the spec, not weakened.
  `vtd_fault_pending` now tests FSTS PPF (bit 1; PFO is
  bit 0), not any low byte bit. (First cut said bit 7; the
  live QEMU fault test caught it — fault recorded and
  sentinel untouched, but pending read false and translation
  rolled back. Reproduced in guest, fixed, retested.)

### DMA limits, plainly

- Legacy drivers are still identity-mapped inside their own
  trees: per-driver trees + programmed window leaves are
  the mechanism, but a legacy driver can still DMA to any
  identity address until it is migrated to allocate buffers
  in its window and program hardware with IOVAs. The edu
  tree proves the restricted end state; migrating
  storage/network/USB drivers one by one is the follow-up,
  each with its own fault test.
- Aw39 only (3-level). Aw48/57 machines keep the previous
  behaviour path (complete=false, rollback) — the builder
  is Aw39-shaped and says so (`SL_IOVA_LIMIT`).
- Single bus (bus 0), single DRHD, as before. No IOTLB
  invalidation on runtime map/unmap yet because mappings
  are programmed before translation is enabled; runtime
  driver mapping needs context/IOTLB invalidation first.
- No interrupt remapping, no PASID, no ATS.
- Update: pure planners for the three limits above
  (runtime invalidation, Aw48, multi-bus/multi-DRHD)
  now exist in `kernel/src/common/process/vtd_runtime.rs`;
  see `docs/DMA-VTD-RUNTIME.md`. They are host-tested
  logic only — the boot path above is unchanged and
  hardware submission is still gated.

## SMP: what changed

- **Work pool** (`dispatch` in `kernel/src/common/smp.rs`):
  boot CPU publishes a row-range job (descriptor + per-CPU
  ranges + generation release-store), runs range 0 itself,
  polls per-CPU acks with a bounded spin. APs execute the
  job fn over their range and ack. Job contract: disjoint
  ranges, shared read-only data, no locks/alloc/console,
  idempotent per range (timeout → caller recomputes).
- **Inference GEMV pool** (`ai::matmul::gemv`): when APs
  are online and the tensor is RAM-cached, rows dispatch
  across workers; bit-identical to single-core (same
  per-row dequant-dot, exact-cover partition). Worker count
  is bandwidth/work-capped (`gemv_worker_cap`: at most one
  worker per 256K elements, labelled heuristic, tune on
  hardware). Disk-streamed tensors, small matrices and
  single-CPU boots run the original loop unchanged.
  Timeout/dequant-error falls back to single-core recompute
  (context leaked so a slow AP never reads freed memory).
- **`smp gemvtest`** shell command: synthetic 4096×256 f32
  GEMV, 20 iterations single vs pooled, bit-exact check,
  worker/AP-row counts and timings. In a default build
  (APs never started) it reports workers=1 — not pool
  evidence, and the log says `online=1`.

### SMP limits, plainly

- AP bring-up is still feature-gated (`smp-ap`) and manual
  (`smp bringup`, never at boot). Default boot is
  single-core exactly as 1.02.
- APs poll for jobs (no LAPIC timer/IPI wake, no halt
  idle): an online AP burns its core spinning. That is why
  bring-up stays manual until IPI wake lands.
- No per-CPU GDT/TSS/IDT on APs yet: an NMI/exception on an
  AP has no valid IDT. APs run only the bounded job fn.
- No scheduler/desktop/filesystem work on APs; locking
  audit still owed before that. aarch64 (Pi) secondaries
  remain parked; PSCI/spin-table release is future work.
- QEMU TCG timings do not transfer to hardware; no speedup
  claim is made from guest numbers.

## Tests

- `tests/dma_smp_slice_c_host_test.rs` — standalone host
  test (boundary method): fault decode, SlBuilder
  restricted/split/pool-exhaustion/random-vs-model,
  worker cap, dispatch plan. 2,323 checks.
- `tests/dma_smp_qemu.py` — DMA legs on q35 + intel-iommu
  + edu + `-smp 4` (boot log: leaves, fault test PASS,
  permanent enable, 4 enumerated/1 online); shell legs on
  the default piix machine + `-smp 4` in an `smp-ap` build
  (`smp bringup`, `smp gemvtest`, `smptest`). Two machines
  because on q35 the IDE boot disk sits behind ich9-ahci,
  whose ports the kernel AHCI driver does not bring up
  (verified with no intel-iommu: pre-existing, not slice C),
  so setup/login cannot complete there.
- Existing `tests/smp_host_test.rs` (2,810 checks) and
  `tests/rattle_round36_app_isolation_host_test.rs` (72/72)
  still pass.
