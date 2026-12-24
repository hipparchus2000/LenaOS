<!-- LENAOS-LINK: 2541743d-897e-4364-813d-6bafb95838df component=vtd-runtime area=dma mirrored=no -->
# VT-d runtime slice (1.1): invalidation, Aw48, multi-DRHD

Follow-up to slice C (`docs/DMA-SMP-SLICE-C.md`), whose
"DMA limits, plainly" listed: Aw39 only, single bus /
single DRHD, and no IOTLB invalidation on runtime
map/unmap. This slice adds the **pure planners** for all
three in `kernel/src/common/process/vtd_runtime.rs`
(GUID above, `mirrored=no`, unproved; the 124/124 claim
does not cover it). No MMIO is touched, translation is
not enabled by anything here, and the existing Aw39
`SlBuilder` / boot path in `isolation.rs` is unchanged.
Wiring is minimal: `pub mod vtd_runtime` in
`process/mod.rs` plus its pure `selftest()` run and
logged from `process::init`.

**Hardware-gated:** descriptor/register encodings are
the VT-d spec layouts (cross-checked against the Linux
intel-iommu definitions) and are host-tested, but no
descriptor has been submitted to QEMU `intel-iommu` or
real hardware yet, no Aw48 tree has been walked by
hardware, and no multi-DRHD machine has been booted.
The mechanism work that remains is listed at the end.

## 1. Runtime map/unmap invalidation planner

`InvalidationPlanner` (one per remapping unit; DIDs and
generations are per-unit namespaces) turns a runtime
change into an ordered plan: leaf/context write,
invalidation, wait, and only then reuse/publish.

- **Queued invalidation** when ECAP.QIS is set and a
  wait-status word is supplied: context-cache descriptor
  (type 1), IOTLB descriptor (type 2) and a fenced wait
  descriptor (type 5, status data = plan generation) in
  that order. Context before IOTLB, always. Without QI
  (or without a status word — no completion proof, so
  no queued plans, fail-closed) the same plan is emitted
  as register steps: CCMD writes and IVA+IOTLB pairs,
  each polled clear by the mechanism.
- **Page-selective** IOTLB descriptors when CAP.PSI
  allows and the range decomposes into at most 8
  naturally aligned power-of-two chunks within CAP.MAMV;
  otherwise one domain-selective descriptor (a superset
  invalidation, still correct). The IH hint is set only
  when the caller says leaf entries alone changed;
  split/merge of intermediate tables must clear it.
  Drain bits (DR/DW) are set only when CAP.RD/WD say the
  unit implements them. Map is invalidated too:
  paging-structure caches may hold the non-present entry,
  so "nothing to flush" is never assumed.
- **Generations:** domains register with a generation;
  plans against a stale/unknown generation refuse.
  Teardown unregisters, and re-registering the same DID
  requires a strictly newer generation, so a stale plan
  from a previous occupant cannot validate against the
  new one. Plan generations are monotonic and refuse on
  exhaustion rather than wrapping.
- **Bounded queue:** `InvalidationQueue` is
  descriptor-counted and atomic per plan; full refuses
  (never drops — a dropped unmap invalidation is a stale
  translation to a reused page). Completion is in-order
  only. `ring_reserve`/`iqa_value`/`iqt_value` model the
  hardware ring (one slot always empty, head == tail
  means empty) for the mechanism to submit into.
- Context-entry changes invalidate context (device-
  selective by SID/function-mask) then IOTLB for the old
  DID and, when it differs, the new DID too. Teardown
  and global (root-swap) plans follow the same
  context → IOTLB → wait order.
- DID validation honours CAP.ND (domains = 2^(4+2·ND));
  DID 0 stays reserved by LenaOS policy.

## 2. Aw48 address-width planner + generic builder

- `aw_plan` / `aw_index` / `aw_indices` /
  `aw_validate_range`: levels, top shift, per-level
  indices and range limits for Aw30/39/48/57. Indices
  for an IOVA at/above the width limit refuse rather
  than truncate-alias. Note the spec levels are
  30→2, 39→3, 48→4, 57→5; `VtdAddressWidth::levels()`
  in isolation.rs says Aw30 = 3 and is **not** used
  here (flagged, not silently fixed in the proved
  file's neighbourhood).
- `plan_aw_for_cap` picks the narrowest CAP.SAGAW width
  covering the needed IOVA end (Aw39 first, matching
  existing trees, then Aw48, Aw57), requiring
  CAP.MGAW to cover the width. Aw30 is never selected
  (SAGAW bit 0 is reserved in current spec revisions);
  no covering width returns None — the caller must not
  enable translation for that domain, not fall back to
  a narrower tree.
- `SlBuilderAw` generalises `SlBuilder` to any width
  with the same pool contract: frame 0 is the top
  table, preloaded live tables supported, exact
  pool-exhaustion preflight (atomic map), 2 MiB and
  1 GiB identity-leaf splitting that preserves identity
  + permissions for every other page, external-table
  and bad-entry refusal. At Aw39 it is host-tested
  behaviour-equivalent to `SlBuilder` (same frames used,
  same translations on seeded random mappings); the
  Aw39 builder and its callers are untouched, so the
  slice-C boot path cannot regress from this slice.

## 3. Multi-bus / multi-DRHD assignment planner

- `parse_dmar_units` parses the whole DMAR table:
  every DRHD unit (segment, register base,
  INCLUDE_PCI_ALL) with its device scopes (endpoint /
  bridge / IOAPIC / HPET / namespace, start bus,
  device/function path). Malformed structures, duplicate
  unit bases, a second INCLUDE_PCI_ALL unit on one
  segment, or capacity overflow (8 units, 16 scopes per
  unit) refuse the whole table; output is written only
  on success. (`parse_dmar` in isolation.rs keeps only
  the first unit; it is unchanged.)
- `assign_devices` assigns each enumerated PCI DMA
  device (segment, bus/devfn, and the root-to-device
  path enumeration knows) to exactly one unit: scope
  matches win (endpoint = exact path, bridge = prefix,
  IOAPIC/HPET/namespace scopes never assign PCI
  devices), INCLUDE_PCI_ALL is the per-segment fallback,
  two scope claims from different units are a conflict,
  and an unassigned device refuses the whole plan —
  never guess a unit. The summary counts scope vs
  include_all assignments, units used, devices per
  unit, and distinct (unit, bus) context tables needed.
- `plan_dids` allocates DIDs per unit (same DID on two
  units is fine; twice on one unit is not), refusing
  overflow past each unit's CAP.ND limit, including the
  0xFFFF boundary. `plan_context_tables` emits the
  sorted (unit, segment, bus) root/context-table plan.

## Tests

- `tests/vtd_runtime_host_test.rs` — standalone host
  test, boundary method: Aw30/39/48/57 limit±1,
  index/level edges, CAP SAGAW/MGAW selection, Aw48
  pool exhaustion at needed−1/needed/needed+1, 1 GiB
  split preservation, Aw39-vs-`SlBuilder` equivalence,
  seeded random Aw48 mappings vs a model, descriptor
  and register encodings bit-exact, AM/MAMV and ND/DID
  edges, queue capacity/order, generation staleness,
  DMAR parse + assignment conflicts, and 500 seeded
  malformed DMAR tables (refuse, never panic).
  2,287 checks at time of writing; run:
  `rustc -O -C overflow-checks=on --edition 2021
  tests/vtd_runtime_host_test.rs`.
- Existing `tests/dma_smp_slice_c_host_test.rs` still
  passes unchanged (isolation.rs untouched).

## Still mechanism / hardware work (not in this slice)

- Submitting plans to a real QI ring (IQA/IQT
  programming, GCMD.QIE, wait-status polling with
  timeout, IQE/ITE fault handling) and the register
  fallback polling loops; then a QEMU `intel-iommu`
  runtime map/unmap fault test like slice C's edu test.
- Building Aw48 trees at boot when `plan_aw_for_cap`
  selects Aw48 (context-entry AW, per-driver trees via
  `SlBuilderAw`) and proving one on QEMU with
  `aw-bits=48`, then real hardware.
- Enumerating PCI paths across bridges, feeding
  `assign_devices`, and programming one root table per
  unit / context table per (unit, bus) at boot;
  multi-DRHD evidence needs a machine (or QEMU
  topology) that actually has two units.
- ATS device-TLB invalidation, PASID/scalable mode,
  interrupt remapping: still out of scope, as before.
