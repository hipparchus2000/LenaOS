<!-- LENAOS-LINK: 4e935f0d-606d-4b1f-bbe9-7760f845983a component=smp-dispatch-doc area=smp mirrored=no -->
# F64 LenaOS SMP dispatch slice (23 Dec 2026)

Master-only, GUIDs mirrored=no (1.1 divergence stands).
No hardware claim, no Gowin, no QEMU F64 run: evidence is
host-thread simulation of the exact secondary service
step plus kernel builds. Shaped != wired throughout.

## What landed (kernel/src/common/smp.rs)

- **Enumeration**: riscv64/F64 records 4 shaped harts
  (boot hart from BSP hartid CSR, Online; 1..3 Parked)
  instead of single-CPU. Nothing released at boot.
- **Per-CPU blocks**: extended with job_seen, IPI inbox,
  shootdown ack, affinity mask, runq_len + current_task
  scheduler stubs, idle_waits. Cache-line aligned, atomics.
- **Dispatch interface**: `DispatchBackend` (wake /
  flush_tlb_local / idle), `dispatch_affinity` (mask
  0=any; AP assignment honours mask + per-CPU affinity;
  publish-then-wake IPI_JOB_WAKE; wake failure is latency,
  never correctness — polling still sees the generation).
  Existing `dispatch` delegates with NullBackend, so GEMV
  behaviour is unchanged.
- **IPI inbox**: kinds bit-identical to F64 BSP
  `ipi_kind` (RESCHEDULE/TLB/ACCEL/CALL/JOB_WAKE=1<<4,
  JOB_WAKE added BSP-side this slice). post/peek/drain,
  coalescing, bad-CPU refused.
- **Secondary parking/mailbox**: LenaOS-owned 64 B slots
  in BSS, field order mirroring BSP MailboxSlot
  (state/entry/arg/stack/generation/ack/magic). Garbage
  parks, double-release refused, stale ack cannot satisfy
  a later generation. **Not** the BSP fixed arena:
  0x30_0000/0x36_0000 sit inside LenaOS's ~77 MiB image
  (load 0x10_0000, heap 0x600_0000) — using them would
  corrupt the kernel. Stacks are LenaOS-allocated.
- **Secondary entry/service**: `service_cpu_once` (drain
  inbox, shootdown flush+ack, run published range) +
  `secondary_loop` (Online, idle only through gate).
  x86 AP entry now uses the same loop; F64 entry claims
  mailbox, sets sie SS|ST (PLIC SE off until context
  wired+plan applied), then loops. Claim failure parks WFI.
- **TLB shootdown hooks**: `tlb_shootdown(mask, caller,
  backend, spins)` generation-tagged acks, bounded wait,
  missing_mask on timeout (pages must not be reused until
  retry completes). Single-online = local flush only, so
  unmap callers can call unconditionally when paging lands;
  F64 identity/no-paging today makes it vacuous-but-correct
  (F64Backend flush is an atomic fence only: vendored BSP
  has no SFENCE.VMA shim yet — wiring it is a re-sync gate
  that must land before paging/unmap relies on shootdown).
- **Scheduler affinity stubs**: affinity_sanitise/allows,
  sched_pick_cpu (least runq_len in mask), note_runnable
  (saturating), legacy u8 affinity -> mask. Thread
  scheduler does not migrate yet; dispatch honours masks.
- **PLIC affinity**: pure planner, device src 1..8 pinned
  boot hart, accel 9/10 to submitter, exactly one context,
  source 0/duplicates/bad hart dropped+counted.
  `plic_gated_mask(wired)` reports contexts not to write.
- **WFI gate**: idle only with empty inbox, no unserviced
  job, wake line present. No power claim; clock gating
  is FPGA work.
- **Bring-up gate**: `smp bringup` in smp-ap F64 builds
  prepares mailboxes then returns `Gated{parked}` while
  wired=1 — no msip rung into shaped MMIO. Wired path
  (publish entry/stack, ring msip, bounded ack wait) is
  compiled behind the same gate for quad RTL.

## Gates remaining (honest)

1. Quad RTL/golden wired harts 1..3 (msip/mtimecmp/PLIC
   contexts actually pin-connected), hartid real.
2. Boot shim convergence: secondary sp/tp/sscratch from
   LenaOS carve, stvec per hart, BSS-zero only hart 0.
   Vendored BSP is stale vs F64 bsp/ (no smp module,
   gate layout); re-sync is its own slice, not fork-edit.
3. PLIC context apply for 1..3 + trap dispatcher IPI
   handling on secondaries; per-hart timer tick.
4. Locking audit before secondaries touch allocator/
   console/FS/scheduler queues (still job-ranges only).
5. QEMU x86 -smp regression + F64 golden multi-hart diff.

## Verification

- tests/smp_host_test.rs: 2,845 checks, incl. 3 host
  threads as secondaries running service_cpu_once:
  dispatch exact-cover + affinity-restricted cpus_mask,
  shootdown ack/flush, mailbox claim, IPI/idle gates.
- F64 bsp cargo test: 17 passed (dispatch planners).
