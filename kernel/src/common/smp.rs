// LENAOS-LINK: 7bbf81f9-f272-4e10-8c76-9ac9756e98de component=smp area=smp mirrored=no
//! SMP slice 1 (1.1): CPU enumeration, per-CPU state, and the
//! AP bring-up path — designed so single-core boot cannot break.
//!
//! What runs today, on every boot, with no feature flags:
//! enumeration only. On x86_64 the ACPI MADT ("APIC" table) is
//! parsed from the RSDP the bootloader already passes; on
//! aarch64 (Pi 3/4/5, all quad-core, no ACPI) the four cores are
//! recorded as known-but-parked; elsewhere a single CPU is
//! recorded. The boot CPU is marked Online, every other CPU
//! Enumerated/Parked, and **nothing is started**: the kernel
//! still executes entirely on the boot CPU exactly as before.
//! `smp` at the shell reports the table; `smptest` re-checks the
//! pure parsers/partition in-guest.
//!
//! What is behind the off-by-default `smp-ap` cargo feature and
//! a manual `smp bringup` shell command (never run at boot):
//! the x86 INIT/SIPI/SIPI sequence, a real-mode trampoline
//! copied to a firmware-usable low page, per-AP stacks, and an
//! AP entry that marks itself Online and polls its per-CPU job
//! generation.
//!
//! Slice 2 (this file, work pool below): online APs execute
//! published row-range jobs (`dispatch`), first customer the
//! inference GEMV pool over RAM-cached tensors, bandwidth-
//! capped by `ai::partition::gemv_worker_cap`. APs still run
//! no scheduler/desktop/filesystem code and touch no shared
//! locks — see `docs/SMP-1.1.md` for what remains (per-CPU
//! GDT/TSS/IDT, LAPIC timer + IPI wake instead of polling,
//! TLB shootdown, locking audit) before APs may touch
//! general shared state.
//!
//! This file is dependency-free (core only, fixed arrays, no
//! alloc on the default path) so `tests/smp_host_test.rs` can
//! include it standalone on the host, like the allocator test.

use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, AtomicUsize, Ordering};

/// Logging: kernel println in-guest, std println in the host
/// test that includes this file. The host branch is cfg'd out
/// of every kernel target (`target_os = "none"`).
macro_rules! log {
    ($($arg:tt)*) => {{
        #[cfg(target_os = "none")]
        crate::println!($($arg)*);
        #[cfg(not(target_os = "none"))]
        std::println!($($arg)*);
    }};
}

/// CPUs tracked. F64 shoots for 8 cores (fallback 6/4); x86
/// QEMU `-smp 4` is the first test target. 16 leaves headroom
/// without a heap allocation at enumeration time; a MADT with
/// more usable CPUs is truncated and reported, never overflowed.
pub const MAX_CPUS: usize = 16;

/// Per-AP stack size when bring-up is enabled. The boot CPU
/// stack is 128 KiB; APs will run bounded worker code (GEMV
/// rows) first, not the desktop, so 64 KiB is the slice-1 size.
pub const AP_STACK_SIZE: usize = 64 * 1024;

pub const STATE_EMPTY: u32 = 0;
pub const STATE_ENUMERATED: u32 = 1;
/// Known to exist but held by firmware/boot stub (aarch64
/// secondary spin), not yet released to us.
pub const STATE_PARKED: u32 = 2;
pub const STATE_STARTING: u32 = 3;
pub const STATE_ONLINE: u32 = 4;
pub const STATE_FAILED: u32 = 5;

pub fn state_name(state: u32) -> &'static str {
    match state {
        STATE_ENUMERATED => "enumerated",
        STATE_PARKED => "parked",
        STATE_STARTING => "starting",
        STATE_ONLINE => "online",
        STATE_FAILED => "failed",
        _ => "empty",
    }
}

pub const FLAG_ENABLED: u32 = 1 << 0;
pub const FLAG_ONLINE_CAPABLE: u32 = 1 << 1;
pub const FLAG_BOOT_CPU: u32 = 1 << 2;

/// Per-CPU state, one cache line per CPU so AP heartbeat/job
/// counters never false-share with a neighbour. All fields are
/// atomics: the boot CPU writes enumeration fields once, an AP
/// writes its own state/heartbeat, and either side may read —
/// no lock is taken on any per-CPU path.
#[repr(align(64))]
pub struct PerCpu {
    pub state: AtomicU32,
    /// Hardware id: x86 local-APIC id, aarch64 MPIDR affinity.
    pub hw_id: AtomicU32,
    /// ACPI processor UID (x86/aarch64 MADT); = index elsewhere.
    pub uid: AtomicU32,
    pub flags: AtomicU32,
    /// Top of this CPU's kernel stack (0 until bring-up).
    pub stack_top: AtomicU64,
    /// Incremented by the AP worker loop; proof of life that
    /// needs no interrupt delivery to observe.
    pub heartbeat: AtomicU64,
    /// Job generation the boot CPU publishes work under; the AP
    /// polls it. Slice 1 carries no job payload yet.
    pub job_generation: AtomicU64,
    pub jobs_done: AtomicU64,
    /// GEMV rows this CPU has computed (slice 2 inference
    /// pool; boot CPU counts its own ranges too).
    pub gemv_rows_done: AtomicU64,
    /// Slice 2 job descriptor for this CPU: the half-open
    /// row range [job_start, job_end) of the job published
    /// under `job_generation`, and the last generation this
    /// CPU has completed (`job_ack`). Boot CPU writes the
    /// range, then release-stores job_generation last; the
    /// AP acquire-loads the generation, runs the range, and
    /// release-stores job_ack. No lock on this path.
    pub job_start: AtomicUsize,
    pub job_end: AtomicUsize,
    pub job_ack: AtomicU64,
    /// Dispatch slice: last job generation this CPU serviced
    /// (its own write only; job_ack is the published copy).
    pub job_seen: AtomicU64,
    /// IPI inbox kinds pending for this CPU (bits = IPI_*,
    /// same numbering as F64 BSP ipi_kind). Senders fetch_or
    /// (Release) then wake via the backend; owner drains.
    pub ipi_inbox: AtomicU64,
    pub ipi_received: AtomicU64,
    /// Last shootdown generation this CPU flushed+acked.
    pub shootdown_ack: AtomicU64,
    /// Scheduler affinity this CPU accepts (bitmask; all-ones
    /// = any). Stub policy field: dispatch honours it,
    /// the thread scheduler does not migrate yet.
    pub affinity_mask: AtomicU32,
    /// Runnable-queue length stub counter (scheduler bumps
    /// via note_runnable; pick uses it as load proxy).
    pub runq_len: AtomicU32,
    /// Current task id stub (0 = none/idle).
    pub current_task: AtomicU32,
    pub idle_waits: AtomicU64,
}

impl PerCpu {
    const fn new() -> Self {
        Self {
            state: AtomicU32::new(STATE_EMPTY),
            hw_id: AtomicU32::new(0),
            uid: AtomicU32::new(0),
            flags: AtomicU32::new(0),
            stack_top: AtomicU64::new(0),
            heartbeat: AtomicU64::new(0),
            job_generation: AtomicU64::new(0),
            jobs_done: AtomicU64::new(0),
            gemv_rows_done: AtomicU64::new(0),
            job_start: AtomicUsize::new(0),
            job_end: AtomicUsize::new(0),
            job_ack: AtomicU64::new(0),
            job_seen: AtomicU64::new(0),
            ipi_inbox: AtomicU64::new(0),
            ipi_received: AtomicU64::new(0),
            shootdown_ack: AtomicU64::new(0),
            affinity_mask: AtomicU32::new(u32::MAX),
            runq_len: AtomicU32::new(0),
            current_task: AtomicU32::new(0),
            idle_waits: AtomicU64::new(0),
        }
    }
}

static PER_CPU: [PerCpu; MAX_CPUS] = [const { PerCpu::new() }; MAX_CPUS];
static CPU_COUNT: AtomicUsize = AtomicUsize::new(0);
static INSTALLED: AtomicBool = AtomicBool::new(false);
static LAPIC_BASE: AtomicU64 = AtomicU64::new(0);
static IOAPIC_COUNT: AtomicUsize = AtomicUsize::new(0);
/// Firmware-usable low page (< 1 MiB) reserved for the AP
/// trampoline, 0 = none found. Set at init from the boot
/// memory map; only used by the gated bring-up path.
static TRAMPOLINE_PAGE: AtomicU64 = AtomicU64::new(0);

pub const SOURCE_NONE: u32 = 0;
pub const SOURCE_MADT: u32 = 1;
pub const SOURCE_AARCH64_KNOWN: u32 = 2;
pub const SOURCE_SINGLE: u32 = 3;
pub const SOURCE_F64_KNOWN: u32 = 4;
/// F64 SoC map shapes 4 harts; only hart 0 is wired to a
/// core in golden/emulator/RTL today (F64 docs/LENAOS-SMP.md).
/// Shaped != wired: enumeration records 4, release is gated.
pub const F64_SHAPED_HARTS: usize = 4;
pub const F64_WIRED_HARTS: usize = 1;
static SOURCE: AtomicU32 = AtomicU32::new(SOURCE_NONE);

pub fn cpu_count() -> usize {
    CPU_COUNT.load(Ordering::Relaxed)
}

pub fn online_count() -> usize {
    PER_CPU[..cpu_count()]
        .iter()
        .filter(|c| c.state.load(Ordering::Relaxed) == STATE_ONLINE)
        .count()
}

pub fn per_cpu(index: usize) -> Option<&'static PerCpu> {
    if index < cpu_count() {
        Some(&PER_CPU[index])
    } else {
        None
    }
}

pub fn lapic_base() -> u64 {
    LAPIC_BASE.load(Ordering::Relaxed)
}

pub fn source_name() -> &'static str {
    match SOURCE.load(Ordering::Relaxed) {
        SOURCE_MADT => "ACPI MADT",
        SOURCE_AARCH64_KNOWN => "aarch64 known cores (Pi, no ACPI)",
        SOURCE_SINGLE => "single CPU (no enumeration source)",
        SOURCE_F64_KNOWN => "F64 shaped harts (4 shaped, 1 wired, rest parked)",
        _ => "not initialised",
    }
}

/// Index of the boot CPU, if enumeration has run.
pub fn boot_cpu_index() -> Option<usize> {
    (0..cpu_count()).find(|&i| {
        PER_CPU[i].flags.load(Ordering::Relaxed) & FLAG_BOOT_CPU != 0
    })
}

// ============================ MADT parsing ============================

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MadtCpu {
    pub uid: u32,
    pub hw_id: u32,
    pub enabled: bool,
    pub online_capable: bool,
}

#[derive(Clone, Copy, Debug)]
pub struct MadtInfo {
    pub cpus: [MadtCpu; MAX_CPUS],
    /// Usable CPUs stored in `cpus` (enabled or online-capable).
    pub cpu_count: usize,
    /// Usable CPUs beyond MAX_CPUS (counted, not stored).
    pub truncated: usize,
    /// Entries neither enabled nor online-capable (not stored).
    pub disabled: usize,
    /// Duplicate hw_id entries ignored.
    pub duplicates: usize,
    /// Entries with a bogus length that stopped the walk.
    pub malformed: usize,
    pub lapic_base: u64,
    pub ioapic_count: usize,
    pub x2apic: bool,
    /// MADT flags bit 0: legacy 8259 PICs installed (PCAT_COMPAT).
    pub pcat_compat: bool,
}

impl MadtInfo {
    const fn empty() -> Self {
        Self {
            cpus: [MadtCpu { uid: 0, hw_id: 0, enabled: false, online_capable: false };
                MAX_CPUS],
            cpu_count: 0,
            truncated: 0,
            disabled: 0,
            duplicates: 0,
            malformed: 0,
            lapic_base: 0,
            ioapic_count: 0,
            x2apic: false,
            pcat_compat: false,
        }
    }

    fn add_cpu(&mut self, cpu: MadtCpu) {
        if !cpu.enabled && !cpu.online_capable {
            self.disabled += 1;
            return;
        }
        if self.cpus[..self.cpu_count].iter().any(|c| c.hw_id == cpu.hw_id) {
            self.duplicates += 1;
            return;
        }
        if self.cpu_count >= MAX_CPUS {
            self.truncated += 1;
            return;
        }
        self.cpus[self.cpu_count] = cpu;
        self.cpu_count += 1;
    }
}

fn rd_u32(b: &[u8], off: usize) -> u32 {
    if b.len() >= 4 && off <= b.len() - 4 {
        u32::from_le_bytes([b[off], b[off + 1], b[off + 2], b[off + 3]])
    } else {
        0
    }
}

fn rd_u64(b: &[u8], off: usize) -> u64 {
    if b.len() >= 8 && off <= b.len() - 8 {
        u64::from_le_bytes(b[off..off + 8].try_into().unwrap())
    } else {
        0
    }
}

/// Parse an ACPI MADT ("APIC" signature). Pure: bytes in, info
/// out, no hardware access — host-tested with synthetic tables
/// including malformed/truncated/hostile ones.
///
/// Rejects (returns None): wrong signature, declared length
/// under the 44-byte fixed part or beyond the supplied bytes,
/// or a bad ACPI checksum (all table bytes sum to 0 mod 256).
/// Individual entries with length < 2 or running past the table
/// stop the walk and are counted in `malformed`; entries parsed
/// before them are kept (firmware tables in the wild have had
/// trailing junk; losing every CPU over it would be worse).
pub fn parse_madt(bytes: &[u8]) -> Option<MadtInfo> {
    if bytes.len() < 44 || &bytes[0..4] != b"APIC" {
        return None;
    }
    let table_len = rd_u32(bytes, 4) as usize;
    if table_len < 44 || table_len > bytes.len() {
        return None;
    }
    let table = &bytes[..table_len];
    if table.iter().fold(0u8, |s, &b| s.wrapping_add(b)) != 0 {
        return None;
    }
    let mut info = MadtInfo::empty();
    info.lapic_base = rd_u32(table, 36) as u64;
    info.pcat_compat = rd_u32(table, 40) & 1 != 0;

    let mut off = 44usize;
    while off + 2 <= table_len {
        let entry_type = table[off];
        let entry_len = table[off + 1] as usize;
        if entry_len < 2 || off + entry_len > table_len {
            info.malformed += 1;
            break;
        }
        let e = &table[off..off + entry_len];
        match entry_type {
            // Processor Local APIC: uid u8 @2, apic id u8 @3,
            // flags u32 @4 (bit0 enabled, bit1 online-capable).
            0 if entry_len >= 8 => {
                let flags = rd_u32(e, 4);
                info.add_cpu(MadtCpu {
                    uid: e[2] as u32,
                    hw_id: e[3] as u32,
                    enabled: flags & 1 != 0,
                    online_capable: flags & 2 != 0,
                });
            }
            // I/O APIC: id u8 @2, addr u32 @4, GSI base u32 @8.
            1 if entry_len >= 12 => info.ioapic_count += 1,
            // Local APIC Address Override: addr u64 @4.
            5 if entry_len >= 12 => info.lapic_base = rd_u64(e, 4),
            // Processor Local x2APIC: x2apic id u32 @4,
            // flags u32 @8, uid u32 @12.
            9 if entry_len >= 16 => {
                info.x2apic = true;
                let flags = rd_u32(e, 8);
                info.add_cpu(MadtCpu {
                    uid: rd_u32(e, 12),
                    hw_id: rd_u32(e, 4),
                    enabled: flags & 1 != 0,
                    online_capable: flags & 2 != 0,
                });
            }
            // GICC (aarch64): uid u32 @8, flags u32 @12,
            // MPIDR u64 @68. Present when aarch64 firmware
            // provides ACPI; the Pi path does not use it.
            11 if entry_len >= 76 => {
                let flags = rd_u32(e, 12);
                info.add_cpu(MadtCpu {
                    uid: rd_u32(e, 8),
                    hw_id: (rd_u64(e, 68) & 0xFF_FFFF) as u32,
                    enabled: flags & 1 != 0,
                    online_capable: flags & 2 != 0,
                });
            }
            _ => {}
        }
        off += entry_len;
    }
    Some(info)
}

// ============================ installation ============================

/// Install an enumeration result into the per-CPU table. The
/// entry whose hw_id matches `boot_hw_id` (or the first entry
/// when unknown) becomes the Online boot CPU; the rest are
/// Enumerated (x86) or Parked (aarch64 firmware-held).
/// Idempotent: a second call is refused, so a stray re-init
/// can never reset AP state under a running system.
fn install(cpus: &[MadtCpu], boot_hw_id: Option<u32>, ap_state: u32, source: u32) -> bool {
    if INSTALLED.swap(true, Ordering::SeqCst) {
        return false;
    }
    let n = cpus.len().min(MAX_CPUS);
    let boot = boot_hw_id
        .and_then(|id| cpus[..n].iter().position(|c| c.hw_id == id))
        .unwrap_or(0);
    for (i, cpu) in cpus[..n].iter().enumerate() {
        let slot = &PER_CPU[i];
        slot.hw_id.store(cpu.hw_id, Ordering::Relaxed);
        slot.uid.store(cpu.uid, Ordering::Relaxed);
        let mut flags = 0;
        if cpu.enabled {
            flags |= FLAG_ENABLED;
        }
        if cpu.online_capable {
            flags |= FLAG_ONLINE_CAPABLE;
        }
        if i == boot {
            flags |= FLAG_BOOT_CPU;
        }
        slot.flags.store(flags, Ordering::Relaxed);
        slot.state.store(
            if i == boot { STATE_ONLINE } else { ap_state },
            Ordering::Relaxed,
        );
    }
    CPU_COUNT.store(n, Ordering::SeqCst);
    SOURCE.store(source, Ordering::Relaxed);
    true
}

/// Install `n` shaped CPUs (hw_id = index), boot Online,
/// rest Parked. Used by F64/aarch64 enumeration shape and
/// by the host test's simulated secondaries. Refused if
/// enumeration already installed.
pub fn install_shaped(n: usize, boot: usize) -> bool {
    let n = n.min(MAX_CPUS);
    if n == 0 || boot >= n { return false; }
    let mut cpus = [MadtCpu { uid: 0, hw_id: 0, enabled: true,
                              online_capable: false }; MAX_CPUS];
    for (i, c) in cpus[..n].iter_mut().enumerate() {
        c.uid = i as u32;
        c.hw_id = i as u32;
    }
    install(&cpus[..n], Some(boot as u32), STATE_PARKED,
            SOURCE_F64_KNOWN)
}

fn install_single(boot_hw_id: u32) {
    install(
        &[MadtCpu { uid: 0, hw_id: boot_hw_id, enabled: true, online_capable: false }],
        Some(boot_hw_id),
        STATE_ENUMERATED,
        SOURCE_SINGLE,
    );
}

/// Record the enumeration and log it. Called once at boot from
/// `kernel_main` after `platform::init_acpi`. `rsdp_addr` is
/// the bootloader-supplied RSDP (0 = none); `low_page` is a
/// firmware-usable page below 1 MiB for the future trampoline
/// (0 = none), computed by the caller from the boot memory map.
pub fn init(rsdp_addr: u64, low_page: u64) {
    if low_page != 0 && low_page < 0x10_0000 && low_page & 0xFFF == 0 {
        TRAMPOLINE_PAGE.store(low_page, Ordering::Relaxed);
    }
    #[cfg(target_arch = "x86_64")]
    init_x86(rsdp_addr);
    #[cfg(target_arch = "aarch64")]
    {
        let _ = rsdp_addr;
        init_aarch64();
    }
    #[cfg(target_arch = "riscv64")]
    {
        let _ = rsdp_addr;
        init_f64();
    }
    #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64",
                  target_arch = "riscv64")))]
    {
        let _ = rsdp_addr;
        install_single(0);
    }
    report();
}

// ---- x86_64: RSDP -> XSDT/RSDT -> MADT ----

#[cfg(target_arch = "x86_64")]
fn phys_read(addr: u64, len: usize, buf: &mut [u8]) -> bool {
    // Same offset-map convention as platform::phys_read:
    // 0-4 GiB identity+offset mapped by the bootloader.
    if addr == 0 || len == 0 || len > buf.len() || addr >= 0x1_0000_0000 {
        return false;
    }
    let virt = addr.wrapping_add(0xFFFF_8000_0000_0000);
    unsafe {
        core::ptr::copy_nonoverlapping(virt as *const u8, buf.as_mut_ptr(), len);
    }
    true
}

/// Boot CPU local-APIC id from CPUID: leaf 0xB EDX (x2APIC id)
/// when available, else leaf 1 EBX[31:24] (initial APIC id).
#[cfg(target_arch = "x86_64")]
fn boot_apic_id() -> u32 {
    unsafe {
        let max_leaf = core::arch::x86_64::__cpuid(0).eax;
        if max_leaf >= 0xB {
            let leaf_b = core::arch::x86_64::__cpuid_count(0xB, 0);
            if leaf_b.ebx & 0xFFFF != 0 {
                return leaf_b.edx;
            }
        }
        core::arch::x86_64::__cpuid(1).ebx >> 24
    }
}

#[cfg(target_arch = "x86_64")]
fn init_x86(rsdp_addr: u64) {
    let bsp = boot_apic_id();
    if rsdp_addr == 0 {
        log!("[smp] no RSDP; recording single CPU (apic id {})", bsp);
        install_single(bsp);
        return;
    }
    // Bounded stack buffers: XSDT/RSDT header+entries and one
    // MADT. 8 KiB covers -smp 64 MADTs with room to spare; a
    // larger table is read truncated to the buffer and the
    // parser's length check then rejects it rather than
    // walking off the end — enumeration falls back to single.
    let mut rsdp = [0u8; 36];
    if !phys_read(rsdp_addr, 36, &mut rsdp) || &rsdp[0..8] != b"RSD PTR " {
        log!("[smp] RSDP unreadable/bad signature; single CPU");
        install_single(bsp);
        return;
    }
    let revision = rsdp[15];
    let (sdt_addr, entry_size) = if revision >= 2 {
        (rd_u64(&rsdp, 24), 8usize)
    } else {
        (rd_u32(&rsdp, 16) as u64, 4usize)
    };
    let mut sdt = [0u8; 4096];
    if !phys_read(sdt_addr, 36, &mut sdt) {
        install_single(bsp);
        return;
    }
    let sdt_len = (rd_u32(&sdt, 4) as usize).min(sdt.len());
    if sdt_len < 36 || !phys_read(sdt_addr, sdt_len, &mut sdt) {
        install_single(bsp);
        return;
    }
    let entries = (sdt_len - 36) / entry_size;
    for e in 0..entries {
        let off = 36 + e * entry_size;
        let addr = if entry_size == 8 {
            rd_u64(&sdt, off)
        } else {
            rd_u32(&sdt, off) as u64
        };
        let mut hdr = [0u8; 36];
        if !phys_read(addr, 36, &mut hdr) || &hdr[0..4] != b"APIC" {
            continue;
        }
        let madt_len = rd_u32(&hdr, 4) as usize;
        let mut madt = [0u8; 8192];
        if madt_len > madt.len() || !phys_read(addr, madt_len, &mut madt) {
            log!("[smp] MADT length {} exceeds buffer; single CPU", madt_len);
            install_single(bsp);
            return;
        }
        match parse_madt(&madt[..madt_len]) {
            Some(info) if info.cpu_count > 0 => {
                LAPIC_BASE.store(info.lapic_base, Ordering::Relaxed);
                IOAPIC_COUNT.store(info.ioapic_count, Ordering::Relaxed);
                log!(
                    "[smp] MADT: {} usable CPU(s), {} disabled, {} duplicate(s), {} truncated, {} malformed, lapic={:#x}, ioapic={}, x2apic={}, pcat_compat={}",
                    info.cpu_count, info.disabled, info.duplicates,
                    info.truncated, info.malformed, info.lapic_base,
                    info.ioapic_count, info.x2apic, info.pcat_compat
                );
                install(&info.cpus[..info.cpu_count], Some(bsp),
                        STATE_ENUMERATED, SOURCE_MADT);
                return;
            }
            _ => {
                log!("[smp] MADT present but unusable; single CPU");
                install_single(bsp);
                return;
            }
        }
    }
    log!("[smp] no MADT in ACPI tables; single CPU");
    install_single(bsp);
}

// ---- aarch64: Pi known cores ----

/// Pi 3 (BCM2837), Pi 4 (BCM2711) and Pi 5 (BCM2712) are all
/// quad-core and ship no ACPI MADT to us; secondaries are held
/// by the firmware/boot stub (`secondary_spin` wfi loop in
/// boot.S). Record all four, boot core Online, rest Parked.
/// hw_id is the core index until the release slice reads real
/// MPIDR affinities from the device tree / spin table — it is
/// labelled as such in the report, not passed off as MPIDR.
#[cfg(target_arch = "aarch64")]
fn init_aarch64() {
    let mpidr: u64;
    unsafe {
        core::arch::asm!("mrs {}, mpidr_el1", out(reg) mpidr,
                        options(nomem, nostack));
    }
    let boot_aff = (mpidr & 0xFF) as u32;
    let cpus: [MadtCpu; 4] = core::array::from_fn(|i| MadtCpu {
        uid: i as u32,
        hw_id: i as u32,
        enabled: true,
        online_capable: false,
    });
    log!("[smp] aarch64: boot MPIDR={:#x} aff0={}; recording 4 known Pi cores, secondaries parked in firmware", mpidr, boot_aff);
    install(&cpus, Some(boot_aff.min(3)), STATE_PARKED, SOURCE_AARCH64_KNOWN);
}

/// F64 (riscv64-shaped interim target): record the 4 shaped
/// harts, boot hart Online, secondaries Parked. hw_id is the
/// hartid (identity map, hart index == hartid by the SoC
/// map). Nothing is released here: release needs wired
/// harts + LenaOS-owned stacks/mailboxes (dispatch slice,
/// docs/F64-SMP-DISPATCH.md) and stays manual/gated.
#[cfg(target_arch = "riscv64")]
fn init_f64() {
    #[cfg(target_os = "none")]
    let boot = f64_bsp::csr::hartid() as u32;
    #[cfg(not(target_os = "none"))]
    let boot = 0u32;
    if boot as usize >= F64_SHAPED_HARTS {
        log!("[smp] f64 hartid {} out of shaped map; single CPU", boot);
        install_single(boot);
        return;
    }
    let cpus: [MadtCpu; F64_SHAPED_HARTS] =
        core::array::from_fn(|i| MadtCpu {
            uid: i as u32, hw_id: i as u32,
            enabled: true, online_capable: false,
        });
    log!("[smp] f64: boot hart {}, {} shaped / {} wired; secondaries parked, release gated",
         boot, F64_SHAPED_HARTS, F64_WIRED_HARTS);
    install(&cpus, Some(boot), STATE_PARKED, SOURCE_F64_KNOWN);
}

// ============================ report ============================

pub fn report() {
    log!(
        "[smp] {} CPU(s) enumerated via {}; {} online; lapic={:#x} ioapic={} trampoline_page={:#x}",
        cpu_count(), source_name(), online_count(), lapic_base(),
        IOAPIC_COUNT.load(Ordering::Relaxed),
        TRAMPOLINE_PAGE.load(Ordering::Relaxed)
    );
    for i in 0..cpu_count() {
        let c = &PER_CPU[i];
        log!(
            "[smp] cpu{} hw_id={} uid={} state={} flags={:#x} heartbeat={} jobs_done={} gemv_rows={}",
            i,
            c.hw_id.load(Ordering::Relaxed),
            c.uid.load(Ordering::Relaxed),
            state_name(c.state.load(Ordering::Relaxed)),
            c.flags.load(Ordering::Relaxed),
            c.heartbeat.load(Ordering::Relaxed),
            c.jobs_done.load(Ordering::Relaxed),
            c.gemv_rows_done.load(Ordering::Relaxed),
        );
    }
    log!("[smp] dispatch: online_mask={:#x} ipi_kinds={:#x} shootdown_gen={} plic_plan_ctx0={:#x} gated_ctx_mask={:#x}",
         online_mask(), IPI_ALL, shootdown_generation(),
         plic_affinity_plan(PLIC_DEVICE_SOURCES, boot_cpu_index().unwrap_or(0),
                            PLIC_ACCEL_SOURCES, boot_cpu_index().unwrap_or(0)).enable[0],
         plic_gated_mask(F64_WIRED_HARTS));
    if online_count() <= 1 && cpu_count() > 1 {
        log!("[smp] APs not started (bring-up is feature-gated off, manual `smp bringup`; online APs run GEMV pool jobs, `smp gemvtest`)");
    }
}

// ============================ AP bring-up ============================
//
// Everything below is inert in a default build: `bring_up_aps`
// returns DisabledByBuild and no IPI is ever sent. With
// `--features smp-ap` it still never runs at boot — only the
// manual `smp bringup` shell command calls it, one AP at a
// time, and each AP parks in the polling worker loop below
// without touching scheduler/desktop/filesystem state.

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BringUpOutcome {
    DisabledByBuild,
    NoAps,
    NoTrampolinePage,
    UnsupportedArch,
    /// Shaped harts exist but are not wired / release gate
    /// refused; mailbox slots prepared, no msip rung.
    Gated { parked: usize },
    /// (started, failed) counts for this call.
    Attempted { started: usize, failed: usize },
}

pub fn bring_up_aps() -> BringUpOutcome {
    #[cfg(not(feature = "smp-ap"))]
    {
        log!("[smp] AP bring-up disabled in this build (feature smp-ap off); APs stay parked, boot CPU unaffected");
        BringUpOutcome::DisabledByBuild
    }
    #[cfg(feature = "smp-ap")]
    {
        bring_up_aps_enabled()
    }
}

/// AP entry, called by the trampoline in 64-bit mode with this
/// CPU's own stack, interrupts off, identity+offset page tables
/// (the boot CPU's CR3). Slice-1 worker loop: mark Online,
/// then poll the job generation. It deliberately touches
/// nothing but its own per-CPU slot — no allocator, no locks,
/// no console — until slice 2 gives APs GDT/TSS/IDT and a
/// locking audit. Never returns.
#[cfg(target_os = "none")]
extern "C" fn ap_entry(cpu_index: u32) -> ! {
    secondary_loop(cpu_index as usize, &NullBackend)
}

// Trampoline layout inside its 4 KiB low page. The 16-bit stub
// addresses data with absolute 16-bit offsets, so the page must
// sit below 0xA000 (page + data < 0x10000); init() records any
// low page, bring-up refuses one that is too high.
pub const TRAMP_GDT_OFF: usize = 0xE00;
pub const TRAMP_GDT_PTR16_OFF: usize = 0xE28;
pub const TRAMP_GDT_PTR64_OFF: usize = 0xE30;
pub const TRAMP_CR3_OFF: usize = 0xE40;
pub const TRAMP_STACK_OFF: usize = 0xE48;
pub const TRAMP_ENTRY_OFF: usize = 0xE50;
pub const TRAMP_CPU_OFF: usize = 0xE58;
pub const TRAMP_MAGIC_OFF: usize = 0xE5C;
pub const TRAMP_MAGIC: u32 = 0x4C45_4E41; // "LENA"

/// Build the AP trampoline image for `page_phys`: 16-bit real
/// mode stub -> protected mode -> PAE + EFER.LME/NXE -> paging
/// on with the boot CPU's CR3 (identity map covers the page)
/// -> 64-bit stub -> `entry(cpu_index)` on `stack_top`.
/// Pure byte construction, host-tested for patch fields/GDT;
/// the caller copies it to the low page and sends INIT/SIPI.
pub fn build_trampoline(
    page_phys: u64,
    cr3: u64,
    stack_top: u64,
    entry: u64,
    cpu_index: u32,
) -> [u8; 4096] {
    let mut img = [0u8; 4096];
    let p = page_phys as u32;
    fn w(img: &mut [u8; 4096], off: usize, bytes: &[u8]) {
        img[off..off + bytes.len()].copy_from_slice(bytes);
    }
    // ---- 16-bit stub at offset 0 ----
    // cli; xor ax,ax; mov ds/es/ss,ax; mov sp,page+0xC00;
    // lgdt [page+GDT_PTR16]; mov eax,cr0; or eax,1; mov cr0,eax;
    // jmp far 0x08:(page+code32)
    let code32_off = 0x40usize;
    let code64_off = 0x90usize;
    w(&mut img, 0x00, &[0xFC, 0x31, 0xC0, 0x8E, 0xD8, 0x8E, 0xC0, 0x8E, 0xD0]);
    w(&mut img, 0x09, &[0xBC]); // mov sp, imm16
    w(&mut img, 0x0A, &((p + 0xC00) as u16).to_le_bytes());
    w(&mut img, 0x0C, &[0x0F, 0x01, 0x16]); // lgdt [imm16]
    w(&mut img, 0x0F, &((p as usize + TRAMP_GDT_PTR16_OFF) as u16).to_le_bytes());
    w(&mut img, 0x11, &[0x0F, 0x20, 0xC0, 0x66, 0x83, 0xC8, 0x01, 0x0F, 0x22, 0xC0]);
    w(&mut img, 0x1B, &[0x66, 0xEA]); // jmp far ptr16:32
    w(&mut img, 0x1D, &(p + code32_off as u32).to_le_bytes());
    w(&mut img, 0x21, &0x08u16.to_le_bytes());
    // ---- 32-bit stub ----
    // mov ax,0x10; mov ds/es/ss/fs/gs,ax; mov esp,page+0xC00;
    // mov eax,cr4; or eax,0x20 (PAE); mov cr4,eax;
    // mov eax,[page+CR3]; mov cr3,eax;
    // mov ecx,0xC0000080; rdmsr; or eax,0x900 (LME|NXE); wrmsr;
    // mov eax,cr0; or eax,0x80000000 (PG); mov cr0,eax;
    // lgdt [page+GDT_PTR64]; jmp far 0x18:(page+code64)
    let mut o = code32_off;
    let emit = |img: &mut [u8; 4096], o: &mut usize, bytes: &[u8]| {
        img[*o..*o + bytes.len()].copy_from_slice(bytes);
        *o += bytes.len();
    };
    emit(&mut img, &mut o, &[0x66, 0xB8, 0x10, 0x00, 0x8E, 0xD8, 0x8E, 0xC0,
                             0x8E, 0xD0, 0x8E, 0xE0, 0x8E, 0xE8]);
    emit(&mut img, &mut o, &[0xBC]);
    emit(&mut img, &mut o, &(p + 0xC00).to_le_bytes());
    emit(&mut img, &mut o, &[0x0F, 0x20, 0xE0, 0x83, 0xC8, 0x20, 0x0F, 0x22, 0xE0]);
    emit(&mut img, &mut o, &[0xA1]);
    emit(&mut img, &mut o, &(p + TRAMP_CR3_OFF as u32).to_le_bytes());
    emit(&mut img, &mut o, &[0x0F, 0x22, 0xD8]);
    emit(&mut img, &mut o, &[0xB9, 0x80, 0x00, 0x00, 0xC0, 0x0F, 0x32,
                             0x0D, 0x00, 0x09, 0x00, 0x00, 0x0F, 0x30]);
    emit(&mut img, &mut o, &[0x0F, 0x20, 0xC0, 0x0D, 0x00, 0x00, 0x00, 0x80,
                             0x0F, 0x22, 0xC0]);
    emit(&mut img, &mut o, &[0x0F, 0x01, 0x15]);
    emit(&mut img, &mut o, &(p + TRAMP_GDT_PTR64_OFF as u32).to_le_bytes());
    emit(&mut img, &mut o, &[0xEA]);
    emit(&mut img, &mut o, &(p + code64_off as u32).to_le_bytes());
    emit(&mut img, &mut o, &0x18u16.to_le_bytes());
    debug_assert!(o <= code64_off);
    // ---- 64-bit stub ----
    // mov ax,0x20; mov ds/es/ss,ax;
    // CR0: clear EM, set MP; CR4: set OSFXSR|OSXMMEXCPT (SSE,
    // matching cpu::init on the boot CPU);
    // mov rsp,[page+STACK]; mov edi,[page+CPU];
    // mov rax,[page+ENTRY]; call rax; cli; hlt; jmp $-3
    let mut o = code64_off;
    emit(&mut img, &mut o, &[0x66, 0xB8, 0x20, 0x00, 0x8E, 0xD8, 0x8E, 0xC0,
                             0x8E, 0xD0]);
    emit(&mut img, &mut o, &[0x48, 0x0F, 0x20, 0xC0, 0x48, 0x83, 0xE0, 0xFB,
                             0x48, 0x83, 0xC8, 0x02, 0x48, 0x0F, 0x22, 0xC0]);
    emit(&mut img, &mut o, &[0x48, 0x0F, 0x20, 0xE0, 0x48, 0x0D, 0x00, 0x06,
                             0x00, 0x00, 0x48, 0x0F, 0x22, 0xE0]);
    emit(&mut img, &mut o, &[0x48, 0x8B, 0x24, 0x25]);
    emit(&mut img, &mut o, &(p + TRAMP_STACK_OFF as u32).to_le_bytes());
    emit(&mut img, &mut o, &[0x8B, 0x3C, 0x25]);
    emit(&mut img, &mut o, &(p + TRAMP_CPU_OFF as u32).to_le_bytes());
    emit(&mut img, &mut o, &[0x48, 0x8B, 0x04, 0x25]);
    emit(&mut img, &mut o, &(p + TRAMP_ENTRY_OFF as u32).to_le_bytes());
    emit(&mut img, &mut o, &[0xFF, 0xD0, 0xFA, 0xF4, 0xEB, 0xFD]);
    // ---- GDT + data ----
    // null, code32 (0x9A/0xCF), data32 (0x92/0xCF),
    // code64 (0x9A/0xAF, L=1), data64 (0x92/0xCF); flat base 0.
    let gdt: [[u8; 8]; 5] = [
        [0; 8],
        [0xFF, 0xFF, 0, 0, 0, 0x9A, 0xCF, 0],
        [0xFF, 0xFF, 0, 0, 0, 0x92, 0xCF, 0],
        [0xFF, 0xFF, 0, 0, 0, 0x9A, 0xAF, 0],
        [0xFF, 0xFF, 0, 0, 0, 0x92, 0xCF, 0],
    ];
    for (i, entry_bytes) in gdt.iter().enumerate() {
        w(&mut img, TRAMP_GDT_OFF + i * 8, entry_bytes);
    }
    let gdt_limit = (5 * 8 - 1) as u16;
    w(&mut img, TRAMP_GDT_PTR16_OFF, &gdt_limit.to_le_bytes());
    w(&mut img, TRAMP_GDT_PTR16_OFF + 2, &(p + TRAMP_GDT_OFF as u32).to_le_bytes());
    w(&mut img, TRAMP_GDT_PTR64_OFF, &gdt_limit.to_le_bytes());
    w(&mut img, TRAMP_GDT_PTR64_OFF + 2, &(page_phys + TRAMP_GDT_OFF as u64).to_le_bytes());
    w(&mut img, TRAMP_CR3_OFF, &cr3.to_le_bytes());
    w(&mut img, TRAMP_STACK_OFF, &stack_top.to_le_bytes());
    w(&mut img, TRAMP_ENTRY_OFF, &entry.to_le_bytes());
    w(&mut img, TRAMP_CPU_OFF, &cpu_index.to_le_bytes());
    w(&mut img, TRAMP_MAGIC_OFF, &TRAMP_MAGIC.to_le_bytes());
    img
}

#[cfg(feature = "smp-ap")]
fn bring_up_aps_enabled() -> BringUpOutcome {
    #[cfg(target_arch = "riscv64")]
    {
        bring_up_f64()
    }
    #[cfg(not(any(target_arch = "x86_64", target_arch = "riscv64")))]
    {
        log!("[smp] AP bring-up not implemented for this arch yet (aarch64: release planner is host/self-test verified; device-tree descriptors + AP entry stub + Pi verification still owed)");
        BringUpOutcome::UnsupportedArch
    }
    #[cfg(target_arch = "x86_64")]
    {
        bring_up_x86()
    }
}

/// x86 INIT/SIPI/SIPI, one AP at a time (the trampoline data
/// area is shared, so bring-up is serialised by construction).
/// Only reachable with `smp-ap` + manual `smp bringup`.
#[cfg(all(feature = "smp-ap", target_arch = "x86_64", target_os = "none"))]
fn bring_up_x86() -> BringUpOutcome {
    let page = TRAMPOLINE_PAGE.load(Ordering::Relaxed);
    if page == 0 || page + 0x1000 > 0xA000 {
        log!("[smp] no usable trampoline page below 0xA000 (page={:#x}); APs not started", page);
        return BringUpOutcome::NoTrampolinePage;
    }
    let lapic = lapic_base();
    if lapic == 0 {
        log!("[smp] no local APIC base from MADT; APs not started");
        return BringUpOutcome::NoTrampolinePage;
    }
    let aps: alloc::vec::Vec<usize> = (0..cpu_count())
        .filter(|&i| PER_CPU[i].state.load(Ordering::Relaxed) == STATE_ENUMERATED)
        .collect();
    if aps.is_empty() {
        log!("[smp] no enumerated APs to start");
        return BringUpOutcome::NoAps;
    }
    // Enable our own LAPIC (SVR enable + spurious vector 0xFF)
    // before sending IPIs; x2APIC mode uses MSRs, xAPIC MMIO
    // through the offset map.
    let x2apic = unsafe { rdmsr(0x1B) } & (1 << 10) != 0;
    unsafe { lapic_enable(lapic, x2apic) };
    let cr3 = crate::process::isolation::read_cr3();
    let mut started = 0usize;
    let mut failed = 0usize;
    for i in aps {
        let slot = &PER_CPU[i];
        let hw_id = slot.hw_id.load(Ordering::Relaxed);
        if !x2apic && hw_id > 0xFF {
            log!("[smp] cpu{} apic id {} needs x2APIC ICR; skipped", i, hw_id);
            slot.state.store(STATE_FAILED, Ordering::Relaxed);
            failed += 1;
            continue;
        }
        // Per-AP stack, leaked for the life of the boot (APs
        // never exit in slice 1).
        let layout = core::alloc::Layout::from_size_align(AP_STACK_SIZE, 16).unwrap();
        let stack_base = unsafe { alloc::alloc::alloc_zeroed(layout) };
        if stack_base.is_null() {
            log!("[smp] cpu{} stack allocation failed", i);
            slot.state.store(STATE_FAILED, Ordering::Relaxed);
            failed += 1;
            continue;
        }
        let stack_top = stack_base as u64 + AP_STACK_SIZE as u64;
        slot.stack_top.store(stack_top, Ordering::Relaxed);
        slot.state.store(STATE_STARTING, Ordering::SeqCst);
        let img = build_trampoline(page, cr3, stack_top, ap_entry as u64, i as u32);
        unsafe {
            let dst = page.wrapping_add(0xFFFF_8000_0000_0000) as *mut u8;
            core::ptr::copy_nonoverlapping(img.as_ptr(), dst, 4096);
            core::sync::atomic::fence(Ordering::SeqCst);
        }
        // Intel MP sequence: INIT IPI, 10 ms, SIPI, 200 us,
        // second SIPI if the AP has not checked in.
        unsafe { send_ipi(lapic, x2apic, hw_id, 0x4500) }; // INIT, assert
        crate::drivers::timer::sleep_ms(10);
        let sipi = 0x4600 | ((page >> 12) as u32 & 0xFF);
        unsafe { send_ipi(lapic, x2apic, hw_id, sipi) };
        crate::drivers::timer::sleep_ms(1);
        if slot.state.load(Ordering::Relaxed) != STATE_ONLINE {
            unsafe { send_ipi(lapic, x2apic, hw_id, sipi) };
        }
        let mut waited_ms = 0;
        while slot.state.load(Ordering::Relaxed) != STATE_ONLINE && waited_ms < 200 {
            crate::drivers::timer::sleep_ms(5);
            waited_ms += 5;
        }
        if slot.state.load(Ordering::Relaxed) == STATE_ONLINE {
            log!("[smp] cpu{} (apic {}) online, heartbeat={}", i, hw_id,
                 slot.heartbeat.load(Ordering::Relaxed));
            started += 1;
        } else {
            log!("[smp] cpu{} (apic {}) did not check in within 200 ms; marked failed, boot CPU continues", i, hw_id);
            slot.state.store(STATE_FAILED, Ordering::Relaxed);
            failed += 1;
        }
    }
    log!("[smp] bring-up attempted: {} started, {} failed, {} online total",
         started, failed, online_count());
    BringUpOutcome::Attempted { started, failed }
}

#[cfg(all(feature = "smp-ap", target_arch = "x86_64", target_os = "none"))]
unsafe fn rdmsr(msr: u32) -> u64 {
    let lo: u32;
    let hi: u32;
    core::arch::asm!("rdmsr", in("ecx") msr, out("eax") lo, out("edx") hi,
                     options(nomem, nostack));
    ((hi as u64) << 32) | lo as u64
}

#[cfg(all(feature = "smp-ap", target_arch = "x86_64", target_os = "none"))]
unsafe fn wrmsr(msr: u32, value: u64) {
    core::arch::asm!("wrmsr", in("ecx") msr, in("eax") value as u32,
                     in("edx") (value >> 32) as u32, options(nomem, nostack));
}

#[cfg(all(feature = "smp-ap", target_arch = "x86_64", target_os = "none"))]
unsafe fn lapic_mmio(lapic_base: u64, reg: u64) -> *mut u32 {
    lapic_base.wrapping_add(0xFFFF_8000_0000_0000).wrapping_add(reg) as *mut u32
}

#[cfg(all(feature = "smp-ap", target_arch = "x86_64", target_os = "none"))]
unsafe fn lapic_enable(lapic: u64, x2apic: bool) {
    if x2apic {
        // IA32_X2APIC_SIVR (0x80F): enable bit 8, vector 0xFF.
        wrmsr(0x80F, rdmsr(0x80F) | 0x100 | 0xFF);
    } else {
        let svr = lapic_mmio(lapic, 0xF0);
        core::ptr::write_volatile(svr, core::ptr::read_volatile(svr) | 0x100 | 0xFF);
    }
}

/// Send one IPI (`icr_low` = delivery/level/vector bits).
/// xAPIC: ICR high (dest) then low, poll delivery-status bit.
/// x2APIC: single MSR 0x830 write, dest in bits 63:32.
#[cfg(all(feature = "smp-ap", target_arch = "x86_64", target_os = "none"))]
unsafe fn send_ipi(lapic: u64, x2apic: bool, dest: u32, icr_low: u32) {
    if x2apic {
        wrmsr(0x830, ((dest as u64) << 32) | icr_low as u64);
        return;
    }
    let icr_hi = lapic_mmio(lapic, 0x310);
    let icr_lo = lapic_mmio(lapic, 0x300);
    core::ptr::write_volatile(icr_hi, dest << 24);
    core::ptr::write_volatile(icr_lo, icr_low);
    let mut spins = 0;
    while core::ptr::read_volatile(icr_lo) & (1 << 12) != 0 && spins < 1_000_000 {
        core::hint::spin_loop();
        spins += 1;
    }
}

// ============================ work pool (slice 2) ============================
//
// LENAOS-LINK: 69b56a5a-fcc2-46b0-bf05-5f054ccb21cf component=smp-pool area=smp mirrored=no
// APs that are Online (only ever via the gated manual
// bring-up) run published row-range jobs. One job at a time,
// published by the boot CPU: descriptor + per-CPU ranges,
// release-store of each AP's job_generation, boot CPU runs
// range 0 itself, then polls job_ack with a bounded spin.
// There is no IPI wake yet (APs poll; a parked AP burns its
// core spinning — acceptable for inference bursts, and the
// reason bring-up stays manual until LAPIC timer/IPI and a
// halt-based idle land).
//
// Job contract (the caller guarantees, dispatch cannot):
// `f(ctx, start, end)` runs concurrently on several CPUs
// over disjoint ranges, touches only ctx-described memory
// inside its range plus shared read-only data, takes no
// locks, allocates nothing, prints nothing, and is
// idempotent per range (on timeout the caller recomputes
// single-core while a slow AP may still write the same
// values). GEMV row ranges over a RAM-cached tensor are the
// first customer (`ai::matmul::gemv`).

pub const JOB_NONE: u32 = 0;
pub const JOB_GEMV: u32 = 1;
pub const JOB_GENERIC: u32 = 2;

pub fn job_kind_name(kind: u32) -> &'static str {
    match kind {
        JOB_GEMV => "gemv",
        JOB_GENERIC => "generic",
        _ => "none",
    }
}

/// One range job. `ctx` is an opaque caller pointer cast to
/// u64; it must stay valid until dispatch returns (and, on
/// timeout, until the caller has recomputed — see contract).
pub type JobFn = extern "C" fn(ctx: u64, start: usize, end: usize);

static JOB_KIND: AtomicU32 = AtomicU32::new(JOB_NONE);
static JOB_FN: AtomicU64 = AtomicU64::new(0);
static JOB_CTX: AtomicU64 = AtomicU64::new(0);
static JOB_GENERATION: AtomicU64 = AtomicU64::new(0);
static JOB_LOCK: AtomicBool = AtomicBool::new(false);

/// Balanced exact-cover ranges for a dispatch: worker i of
/// `workers` owns ranges[i], lengths differ by at most one,
/// first `rows % workers` workers take the extra row. This
/// is the same partition as `ai::partition::gemv_row_partition`
/// (kept formula-identical; the host test cross-checks), so
/// a pooled GEMV is bit-identical to the single-core one.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DispatchPlan {
    pub workers: usize,
    pub ranges: [(usize, usize); MAX_CPUS],
}

/// Plan a dispatch of `rows` over at most `max_workers`
/// workers. None when there is no work or no worker;
/// workers are capped at rows (no empty ranges) and at
/// MAX_CPUS.
pub fn plan_dispatch(rows: usize, max_workers: usize)
    -> Option<DispatchPlan>
{
    if rows == 0 || max_workers == 0 { return None; }
    let workers = max_workers.min(rows).min(MAX_CPUS);
    let mut plan = DispatchPlan {
        workers,
        ranges: [(0, 0); MAX_CPUS],
    };
    let base = rows / workers;
    let extra = rows % workers;
    for w in 0..workers {
        let start = w * base + w.min(extra);
        let len = base + usize::from(w < extra);
        plan.ranges[w] = (start, start + len);
    }
    Some(plan)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DispatchOutcome {
    pub workers: usize,
    pub boot_rows: usize,
    pub ap_rows: usize,
    /// Every AP acked within the spin bound. False means
    /// the caller must recompute (idempotent jobs only).
    pub completed: bool,
    pub generation: u64,
    /// CPUs that took a range (bit i = cpu i).
    pub cpus_mask: u32,
}

/// Run `f` over `rows` split across the boot CPU and up to
/// `max_workers - 1` online APs. With one CPU online this
/// is exactly the single-core call. Returns None only when
/// there is no work or no CPU online (caller error, never a
/// silent skip). `timeout_spins` bounds the ack poll; 0
/// selects a large default. Not reentrant: a second
/// concurrent dispatch spins on the job lock, so callers
/// must serialise (inference already does).
pub fn dispatch(kind: u32, rows: usize, max_workers: usize,
                ctx: u64, f: JobFn, timeout_spins: u64)
    -> Option<DispatchOutcome>
{
    dispatch_affinity(kind, rows, max_workers, 0, ctx, f,
                      timeout_spins, &NullBackend)
}

/// Affinity-aware dispatch: only online CPUs in
/// `affinity_mask` (0 = any) take ranges; the boot CPU
/// takes range 0 when eligible, else the lowest eligible
/// CPU runs range 0 on the caller's thread (caller is
/// assumed able to run any range; affinity restricts AP
/// assignment, it cannot move the caller). Each AP range
/// is published then woken via `backend` (IPI_JOB_WAKE);
/// a backend that cannot wake (x86 polling today) returns
/// false and the AP's poll/service loop still sees the
/// generation — wake is latency, never correctness.
pub fn dispatch_affinity(kind: u32, rows: usize, max_workers: usize,
                affinity_mask: u32, ctx: u64, f: JobFn,
                timeout_spins: u64, backend: &dyn DispatchBackend)
    -> Option<DispatchOutcome>
{
    let boot = boot_cpu_index()?;
    let eligible = affinity_sanitise(affinity_mask);
    // Caller CPU first (range 0), then eligible online APs
    // whose per-CPU affinity accepts this dispatch.
    let mut cpus = [0usize; MAX_CPUS];
    let mut online = 0usize;
    cpus[online] = boot;
    online += 1;
    for i in 0..cpu_count() {
        if i != boot && eligible & (1u32 << i) != 0
            && PER_CPU[i].affinity_mask.load(Ordering::Relaxed)
                   & (1u32 << i) != 0
            && PER_CPU[i].state.load(Ordering::Relaxed) == STATE_ONLINE
        {
            cpus[online] = i;
            online += 1;
        }
    }
    let plan = plan_dispatch(rows, max_workers.min(online))?;
    while JOB_LOCK
        .compare_exchange_weak(false, true,
                               Ordering::Acquire, Ordering::Relaxed)
        .is_err()
    {
        core::hint::spin_loop();
    }
    let generation = JOB_GENERATION.fetch_add(1, Ordering::SeqCst) + 1;
    JOB_KIND.store(kind, Ordering::Relaxed);
    JOB_CTX.store(ctx, Ordering::Relaxed);
    JOB_FN.store(f as u64, Ordering::Release);
    let mut ap_rows = 0usize;
    for w in 1..plan.workers {
        let slot = &PER_CPU[cpus[w]];
        let (start, end) = plan.ranges[w];
        ap_rows += end - start;
        slot.job_start.store(start, Ordering::Relaxed);
        slot.job_end.store(end, Ordering::Relaxed);
        // Release-store last: publishes descriptor + range.
        slot.job_generation.store(generation, Ordering::Release);
        post_ipi(cpus[w], IPI_JOB_WAKE);
        let _ = backend.wake(cpus[w], IPI_JOB_WAKE);
    }
    // Boot CPU runs range 0 itself.
    let (bstart, bend) = plan.ranges[0];
    f(ctx, bstart, bend);
    let boot_slot = &PER_CPU[boot];
    boot_slot.jobs_done.fetch_add(1, Ordering::Relaxed);
    if kind == JOB_GEMV {
        boot_slot.gemv_rows_done.fetch_add(
            (bend - bstart) as u64, Ordering::Relaxed);
    }
    // Bounded ack barrier.
    let limit = if timeout_spins == 0 { 2_000_000_000 } else { timeout_spins };
    let mut spins = 0u64;
    let mut completed = true;
    for w in 1..plan.workers {
        let slot = &PER_CPU[cpus[w]];
        while slot.job_ack.load(Ordering::Acquire) != generation {
            spins += 1;
            if spins > limit {
                completed = false;
                break;
            }
            core::hint::spin_loop();
        }
        if !completed { break; }
    }
    JOB_KIND.store(JOB_NONE, Ordering::Relaxed);
    JOB_LOCK.store(false, Ordering::Release);
    let mut cpus_mask = 0u32;
    for w in 0..plan.workers { cpus_mask |= 1u32 << cpus[w]; }
    Some(DispatchOutcome {
        workers: plan.workers,
        boot_rows: bend - bstart,
        ap_rows,
        completed,
        generation,
        cpus_mask,
    })
}

// ==================== aarch64 release planning ====================
//
// LENAOS-LINK: ced6c25c-1ec0-436b-973c-66cb11319387 component=smp-aarch64-release area=smp mirrored=no
// Pure planner for releasing parked aarch64 secondaries,
// either by PSCI CPU_ON (firmware conduit SMC/HVC) or by
// the spin-table protocol (write the entry address to the
// CPU's cpu-release-addr, barrier, SEV). This is the logic
// half of docs/SMP-1.1.md slice-2 item 4: it validates CPU
// descriptors as a device-tree parser will one day supply
// them (reg = MPIDR affinity, enable-method, release
// address) and produces the exact ordered step list a
// future hardware slice executes. It touches no hardware,
// claims no Pi result, and `bring_up_aps` on aarch64 still
// returns UnsupportedArch until descriptors + an AP entry
// stub exist and are verified in the Pi emulator / on a Pi.
// Host-tested in tests/smp_backup_slice_c_host_test.rs;
// the in-guest selftest re-checks the core cases.

/// MPIDR_EL1 affinity fields: Aff0 [7:0], Aff1 [15:8],
/// Aff2 [23:16], Aff3 [39:32]. MT (24) and U (30) are not
/// affinity and must not reach a PSCI target_cpu or a
/// duplicate check.
pub const MPIDR_AFFINITY_MASK: u64 = 0x0000_00FF_00FF_FFFF;

/// Affinity value from a raw MPIDR_EL1 read (what a device
/// tree `reg` property carries, and what PSCI CPU_ON wants
/// as target_cpu).
pub fn mpidr_affinity(raw_mpidr: u64) -> u64 {
    raw_mpidr & MPIDR_AFFINITY_MASK
}

/// PSCI CPU_ON function id, 64-bit calling convention
/// (SMC64/HVC64). The 32-bit id 0x8400_0003 is never used:
/// LenaOS aarch64 is EL1 AArch64 throughout.
pub const PSCI_CPU_ON_64: u32 = 0xC400_0003;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PsciConduit {
    Smc,
    Hvc,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EnableMethod {
    /// Firmware PSCI; conduit from the DT psci node.
    Psci(PsciConduit),
    /// Spin-table: `release_addr` is this CPU's
    /// cpu-release-addr, polled by the firmware stub.
    SpinTable,
    /// No enable-method / unknown string: never released.
    Unknown,
}

/// One CPU as enumeration will describe it. `mpidr` is the
/// affinity value (already masked; reserved bits are an
/// error, not silently stripped, so a raw-MPIDR bug in the
/// caller is caught here). `stack_top` is the AP stack the
/// entry stub will use (0 for the boot CPU, which already
/// has one).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Aarch64CpuDesc {
    pub mpidr: u64,
    pub method: EnableMethod,
    pub release_addr: u64,
    pub stack_top: u64,
}

/// One executable step of a release plan, in order. The
/// hardware slice performs these verbatim: a PSCI call, or
/// for spin-table a release-address write followed by the
/// barrier+SEV pair that makes the parked CPU observe it.
/// Steps are serial per CPU (release one, wait for Online
/// or timeout, then the next) exactly like x86 bring-up.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReleaseStep {
    PsciCpuOn {
        cpu_index: usize,
        conduit: PsciConduit,
        function_id: u32,
        target_mpidr: u64,
        entry: u64,
        /// Passed through to the AP entry; the CPU index,
        /// so the AP knows its per-CPU slot without reading
        /// MPIDR and searching the table.
        context_id: u64,
    },
    SpinTableWrite {
        cpu_index: usize,
        release_addr: u64,
        entry: u64,
    },
    /// DSB SY + SEV after a spin-table write.
    BarrierSev { cpu_index: usize },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Aarch64ReleasePlan {
    /// CPUs in the descriptor list (including boot).
    pub cpu_count: usize,
    /// Index of the boot CPU (never released).
    pub boot_index: usize,
    /// APs the plan releases (cpu_count - 1).
    pub ap_count: usize,
    /// Ordered steps; spin-table CPUs take two slots.
    pub steps: [Option<ReleaseStep>; 2 * MAX_CPUS],
    pub step_count: usize,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReleasePlanError {
    /// No descriptors at all.
    Empty,
    /// More than MAX_CPUS descriptors.
    TooMany,
    /// Entry address zero or not 4-byte aligned (AArch64
    /// instructions are 4 bytes; a misaligned entry is a
    /// caller bug, and PSCI would refuse it anyway).
    BadEntry,
    /// Boot MPIDR not in the descriptor list.
    BootNotFound,
    /// Two descriptors with the same MPIDR affinity.
    DuplicateMpidr,
    /// Reserved (non-affinity) bits set in a descriptor
    /// MPIDR: the caller passed a raw MPIDR_EL1.
    ReservedMpidrBits,
    /// An AP with EnableMethod::Unknown.
    UnknownMethod,
    /// Spin-table AP with a zero, misaligned (not 8-byte)
    /// or duplicated release address, or one equal to the
    /// entry address (writing the entry over itself).
    BadReleaseAddr,
    /// AP stack top zero, not 16-byte aligned (AAPCS), or
    /// shared with another AP.
    BadStack,
}

/// Validate descriptors and build the release plan. Fails
/// closed on the first defect: a half-valid plan that
/// releases some APs into a bad stack/entry is worse than
/// staying single-core, which is the current behaviour.
pub fn plan_aarch64_release(
    descs: &[Aarch64CpuDesc],
    boot_mpidr: u64,
    entry: u64,
) -> Result<Aarch64ReleasePlan, ReleasePlanError> {
    if descs.is_empty() {
        return Err(ReleasePlanError::Empty);
    }
    if descs.len() > MAX_CPUS {
        return Err(ReleasePlanError::TooMany);
    }
    if entry == 0 || entry % 4 != 0 {
        return Err(ReleasePlanError::BadEntry);
    }
    let boot_aff = mpidr_affinity(boot_mpidr);
    let mut boot_index = None;
    for (i, d) in descs.iter().enumerate() {
        if d.mpidr & !MPIDR_AFFINITY_MASK != 0 {
            return Err(ReleasePlanError::ReservedMpidrBits);
        }
        if descs[..i].iter().any(|o| o.mpidr == d.mpidr) {
            return Err(ReleasePlanError::DuplicateMpidr);
        }
        if d.mpidr == boot_aff {
            boot_index = Some(i);
        }
    }
    let boot_index = boot_index.ok_or(ReleasePlanError::BootNotFound)?;

    let mut plan = Aarch64ReleasePlan {
        cpu_count: descs.len(),
        boot_index,
        ap_count: descs.len() - 1,
        steps: [None; 2 * MAX_CPUS],
        step_count: 0,
    };
    for (i, d) in descs.iter().enumerate() {
        if i == boot_index {
            continue;
        }
        if d.stack_top == 0
            || d.stack_top % 16 != 0
            || descs[..i].iter().enumerate().any(|(j, o)| {
                j != boot_index && o.stack_top == d.stack_top
            })
        {
            return Err(ReleasePlanError::BadStack);
        }
        match d.method {
            EnableMethod::Unknown => {
                return Err(ReleasePlanError::UnknownMethod)
            }
            EnableMethod::Psci(conduit) => {
                plan.steps[plan.step_count] = Some(ReleaseStep::PsciCpuOn {
                    cpu_index: i,
                    conduit,
                    function_id: PSCI_CPU_ON_64,
                    target_mpidr: d.mpidr,
                    entry,
                    context_id: i as u64,
                });
                plan.step_count += 1;
            }
            EnableMethod::SpinTable => {
                if d.release_addr == 0
                    || d.release_addr % 8 != 0
                    || d.release_addr == entry
                    || descs[..i].iter().any(|o| {
                        o.method == EnableMethod::SpinTable
                            && o.release_addr == d.release_addr
                    })
                {
                    return Err(ReleasePlanError::BadReleaseAddr);
                }
                plan.steps[plan.step_count] =
                    Some(ReleaseStep::SpinTableWrite {
                        cpu_index: i,
                        release_addr: d.release_addr,
                        entry,
                    });
                plan.steps[plan.step_count + 1] =
                    Some(ReleaseStep::BarrierSev { cpu_index: i });
                plan.step_count += 2;
            }
        }
    }
    Ok(plan)
}

/// What a PSCI CPU_ON return code means for the release
/// state machine. Codes per the PSCI specification:
/// 0 SUCCESS, -1 NOT_SUPPORTED, -2 INVALID_PARAMETERS,
/// -3 DENIED, -4 ALREADY_ON, -5 ON_PENDING,
/// -6 INTERNAL_FAILURE, -7 NOT_PRESENT, -8 DISABLED,
/// -9 INVALID_ADDRESS. Anything else is a firmware bug
/// and is treated as failure, never as success.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PsciOutcome {
    /// CPU is starting; wait for it to mark Online.
    Starting,
    /// Already on (released earlier, or firmware kept it
    /// running): wait for Online like Starting, but a
    /// timeout means it is running something else, not
    /// that the release failed to happen.
    AlreadyOn,
    /// A previous CPU_ON is still in flight; wait.
    OnPending,
    /// Permanent refusal for this CPU; mark Failed.
    Failed,
}

pub fn psci_cpu_on_outcome(rc: i64) -> PsciOutcome {
    match rc {
        0 => PsciOutcome::Starting,
        -4 => PsciOutcome::AlreadyOn,
        -5 => PsciOutcome::OnPending,
        _ => PsciOutcome::Failed,
    }
}

/// Legal per-CPU state transitions for AP release. The
/// boot CPU is installed Online and never transitions;
/// an AP goes Parked/Enumerated -> Starting -> Online or
/// Failed, and a Failed AP may be retried (Starting again)
/// because a timeout can be a slow firmware stub, while
/// an Online AP must never be re-released (a second
/// CPU_ON / spin-table write to a running core is how
/// memory corruption starts).
pub fn can_transition(from: u32, to: u32) -> bool {
    matches!(
        (from, to),
        (STATE_PARKED, STATE_STARTING)
            | (STATE_ENUMERATED, STATE_STARTING)
            | (STATE_FAILED, STATE_STARTING)
            | (STATE_STARTING, STATE_ONLINE)
            | (STATE_STARTING, STATE_FAILED)
    )
}

/// State to record when the Online wait times out, given
/// how the release was answered. AlreadyOn is the one
/// case that is not Failed: the core is running, just not
/// running our entry. It stays Starting — never Online
/// (dispatch must not send it jobs it will never ack) and
/// never Failed (that would invite a retry release into
/// a live core; can_transition has no Starting->Starting).
pub fn state_on_release_timeout(outcome: PsciOutcome) -> u32 {
    match outcome {
        PsciOutcome::AlreadyOn => STATE_STARTING,
        _ => STATE_FAILED,
    }
}

// ============================ dispatch interface ============================
//
// LENAOS-LINK: 4e935f0d-606d-4b1f-bbe9-7760f845983a component=smp-dispatch area=smp mirrored=no
// Arch-neutral dispatch layer over the per-CPU blocks:
// IPI inbox, mailbox parking/release protocol, TLB
// shootdown hooks, scheduler affinity stubs, PLIC
// affinity + WFI gate planners, and the secondary
// service loop. Backends supply only wake/flush/idle;
// every policy decision above them is pure or atomic-only
// and host-tested with real threads as secondaries.
// Honest gates: F64 shaped=4/wired=1, so F64 release and
// PLIC contexts 1..3 are refused/reported, never rung;
// x86 APs poll (NullBackend wake=false) until LAPIC IPI.

/// IPI kinds: bit numbering identical to F64 BSP
/// `smp::ipi_kind` so a kind means the same on both sides.
pub const IPI_RESCHEDULE: u64 = 1 << 0;
pub const IPI_TLB_SHOOTDOWN: u64 = 1 << 1;
pub const IPI_ACCEL_COMPLETE: u64 = 1 << 2;
pub const IPI_CALL: u64 = 1 << 3;
pub const IPI_JOB_WAKE: u64 = 1 << 4;
pub const IPI_ALL: u64 = IPI_RESCHEDULE | IPI_TLB_SHOOTDOWN
    | IPI_ACCEL_COMPLETE | IPI_CALL | IPI_JOB_WAKE;

pub fn online_mask() -> u32 {
    let mut m = 0u32;
    for i in 0..cpu_count().min(32) {
        if PER_CPU[i].state.load(Ordering::Relaxed) == STATE_ONLINE {
            m |= 1u32 << i;
        }
    }
    m
}

/// Sanitise an affinity mask: 0 = any (all online);
/// otherwise intersect with online. Empty result means
/// no eligible AP (caller still runs range 0 itself).
pub fn affinity_sanitise(mask: u32) -> u32 {
    if mask == 0 { online_mask() } else { mask & online_mask() }
}

pub fn affinity_allows(cpu: usize, mask: u32) -> bool {
    cpu < 32 && affinity_sanitise(mask) & (1u32 << cpu) != 0
}

/// Scheduler affinity stub: least-loaded eligible online
/// CPU (runq_len, ties lowest id). The thread scheduler
/// does not migrate yet; this is the pick it will call,
/// and dispatch/GEMV already honour the same masks.
pub fn sched_pick_cpu(mask: u32) -> Option<usize> {
    let eligible = affinity_sanitise(mask);
    (0..cpu_count().min(32))
        .filter(|&i| eligible & (1u32 << i) != 0)
        .min_by_key(|&i| (PER_CPU[i].runq_len.load(Ordering::Relaxed), i))
}

pub fn note_runnable(cpu: usize, delta: i32) {
    if let Some(slot) = per_cpu(cpu) {
        if delta >= 0 {
            slot.runq_len.fetch_add(delta as u32, Ordering::Relaxed);
        } else {
            // Saturating decrement: a stub counter must
            // never wrap to a huge load and starve a CPU.
            let _ = slot.runq_len.fetch_update(
                Ordering::Relaxed, Ordering::Relaxed,
                |v| Some(v.saturating_sub(delta.unsigned_abs())));
        }
    }
}

/// Legacy process affinity (u8, 0 = any, else cpu+1 in
/// process::Thread) as a mask, for the scheduler stub.
pub fn legacy_affinity_mask(cpu_affinity: u8) -> u32 {
    if cpu_affinity == 0 { 0 } else { 1u32 << (cpu_affinity as u32 - 1).min(31) }
}

/// Post IPI kinds to a CPU's inbox (publish half; waking
/// is the backend's job). False for an unknown CPU.
pub fn post_ipi(cpu: usize, kinds: u64) -> bool {
    match per_cpu(cpu) {
        Some(slot) => {
            slot.ipi_inbox.fetch_or(kinds & IPI_ALL, Ordering::Release);
            true
        }
        None => false,
    }
}

pub fn ipi_peek(cpu: usize) -> u64 {
    per_cpu(cpu).map(|s| s.ipi_inbox.load(Ordering::Acquire)).unwrap_or(0)
}

/// What one service step did (host tests + diagnostics).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Serviced {
    pub kinds: u64,
    pub ran_job: bool,
    pub flushed_tlb: bool,
}

/// Backend: the only arch-specific dispatch operations.
/// wake=false is legal (polling AP); flush must be a real
/// local TLB flush where paging exists, a no-op only
/// where identity/no-paging makes it vacuous (F64 today:
/// SFENCE.VMA is still executed, it is cheap and correct
/// when paging lands); idle is WFI/HLT/spin per arch.
pub trait DispatchBackend {
    fn wake(&self, cpu: usize, kinds: u64) -> bool;
    fn flush_tlb_local(&self);
    fn idle(&self, cpu: usize);
}

/// Polling backend (x86 APs today, host tests): no wake
/// mechanism, AP service loop polls; idle spins.
pub struct NullBackend;
impl DispatchBackend for NullBackend {
    fn wake(&self, _cpu: usize, _kinds: u64) -> bool { false }
    fn flush_tlb_local(&self) {}
    fn idle(&self, _cpu: usize) { core::hint::spin_loop(); }
}

/// One secondary service step: drain inbox, ack any
/// shootdown (flush first, ack after), run a published
/// job range if the generation moved. Touches only this
/// CPU's slot + the published job descriptor. This is
/// the exact step `secondary_loop` repeats and the host
/// test runs on real threads.
pub fn service_cpu_once(cpu: usize, backend: &dyn DispatchBackend) -> Serviced {
    let mut out = Serviced::default();
    let slot = match per_cpu(cpu) { Some(s) => s, None => return out };
    out.kinds = slot.ipi_inbox.swap(0, Ordering::AcqRel);
    if out.kinds != 0 {
        slot.ipi_received.fetch_add(1, Ordering::Relaxed);
    }
    if out.kinds & IPI_TLB_SHOOTDOWN != 0 {
        let generation = SHOOTDOWN_GENERATION.load(Ordering::Acquire);
        backend.flush_tlb_local();
        slot.shootdown_ack.store(generation, Ordering::Release);
        out.flushed_tlb = true;
    }
    let generation = slot.job_generation.load(Ordering::Acquire);
    if generation != slot.job_seen.load(Ordering::Relaxed) {
        slot.job_seen.store(generation, Ordering::Relaxed);
        let f = JOB_FN.load(Ordering::Acquire);
        let ctx = JOB_CTX.load(Ordering::Relaxed);
        let kind = JOB_KIND.load(Ordering::Relaxed);
        let start = slot.job_start.load(Ordering::Relaxed);
        let end = slot.job_end.load(Ordering::Relaxed);
        if f != 0 && end > start {
            let job: JobFn = unsafe { core::mem::transmute::<u64, JobFn>(f) };
            job(ctx, start, end);
            if kind == JOB_GEMV {
                slot.gemv_rows_done.fetch_add((end - start) as u64,
                                              Ordering::Relaxed);
            }
            out.ran_job = true;
        }
        slot.jobs_done.fetch_add(1, Ordering::Relaxed);
        slot.job_ack.store(generation, Ordering::Release);
    }
    out
}

/// WFI/idle gate decision (pure): idle only when no inbox
/// kinds, no unserviced job, and a wake line exists.
/// Holds-no-lock is the caller's assertion (secondary
/// loop holds none by construction).
pub fn idle_allowed(cpu: usize, wake_line: bool) -> bool {
    match per_cpu(cpu) {
        Some(slot) => wake_line
            && slot.ipi_inbox.load(Ordering::Acquire) == 0
            && slot.job_generation.load(Ordering::Acquire)
                   == slot.job_seen.load(Ordering::Relaxed),
        None => false,
    }
}

/// Secondary main loop (x86 AP entry + F64 released hart):
/// mark Online, service, idle only through the gate.
/// Never returns; touches no allocator/console/scheduler.
pub fn secondary_loop(cpu: usize, backend: &dyn DispatchBackend) -> ! {
    let cpu = cpu.min(MAX_CPUS - 1);
    let slot = &PER_CPU[cpu];
    slot.state.store(STATE_ONLINE, Ordering::SeqCst);
    let mut spins: u64 = 0;
    loop {
        let serviced = service_cpu_once(cpu, backend);
        if serviced.kinds == 0 && !serviced.ran_job {
            if idle_allowed(cpu, true) {
                slot.idle_waits.fetch_add(1, Ordering::Relaxed);
                backend.idle(cpu);
            } else {
                core::hint::spin_loop();
            }
        }
        spins += 1;
        if spins % 1_000_000 == 0 {
            slot.heartbeat.fetch_add(1, Ordering::Relaxed);
        }
    }
}

// ---- TLB shootdown hooks ----
// Generation-tagged acks (same design as F64 BSP
// ShootdownState): completion is every target's
// shootdown_ack == current generation, so a late ack
// cannot satisfy a retry. One initiator at a time.
static SHOOTDOWN_GENERATION: AtomicU64 = AtomicU64::new(0);
static SHOOTDOWN_LOCK: AtomicBool = AtomicBool::new(false);

pub fn shootdown_generation() -> u64 {
    SHOOTDOWN_GENERATION.load(Ordering::Acquire)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ShootdownOutcome {
    pub generation: u64,
    pub target_mask: u32,
    pub missing_mask: u32,
    pub completed: bool,
}

/// Request a shootdown of `mask` (0 = all online except
/// caller). Local flush via backend first, publish
/// generation, post+ wake targets, bounded ack wait.
/// On timeout missing_mask harts still hold stale
/// translations: caller must not reuse those pages until
/// a retry completes. With one CPU online this is just
/// the local flush and completes at once — the hook
/// paging/unmap code calls unconditionally.
pub fn tlb_shootdown(mask: u32, caller: usize,
                     backend: &dyn DispatchBackend,
                     timeout_spins: u64) -> ShootdownOutcome {
    while SHOOTDOWN_LOCK.compare_exchange_weak(
        false, true, Ordering::Acquire, Ordering::Relaxed).is_err() {
        core::hint::spin_loop();
    }
    backend.flush_tlb_local();
    let mut targets = affinity_sanitise(mask);
    if caller < 32 { targets &= !(1u32 << caller); }
    let generation = SHOOTDOWN_GENERATION.fetch_add(1, Ordering::SeqCst) + 1;
    for cpu in 0..cpu_count().min(32) {
        if targets & (1u32 << cpu) != 0 {
            post_ipi(cpu, IPI_TLB_SHOOTDOWN);
            let _ = backend.wake(cpu, IPI_TLB_SHOOTDOWN);
        }
    }
    let limit = if timeout_spins == 0 { 2_000_000_000 } else { timeout_spins };
    let mut spins = 0u64;
    let missing = loop {
        let mut m = 0u32;
        for cpu in 0..cpu_count().min(32) {
            if targets & (1u32 << cpu) != 0
                && PER_CPU[cpu].shootdown_ack.load(Ordering::Acquire) != generation {
                m |= 1u32 << cpu;
            }
        }
        if m == 0 || spins > limit { break m; }
        spins += 1;
        core::hint::spin_loop();
    };
    SHOOTDOWN_LOCK.store(false, Ordering::Release);
    ShootdownOutcome { generation, target_mask: targets,
                       missing_mask: missing, completed: missing == 0 }
}

// ---- Mailbox parking / release (LenaOS-owned slots) ----
// Field order mirrors F64 BSP MailboxSlot (state, entry,
// arg, stack_top, generation, ack_generation, magic,
// reserved; 64 B) so the boot shim and this protocol can
// converge, but the slots live in LenaOS BSS: the BSP
// fixed arena (0x30_0000) is inside LenaOS's image and
// must never be used by LenaOS (docs/F64-SMP-DISPATCH.md).
pub const MAILBOX_MAGIC: u64 = 0x0031_504d_5334_3646; // "F64SMP1\0"
pub const MB_EMPTY: u64 = 0;
pub const MB_PARKED: u64 = 1;
pub const MB_RELEASED: u64 = 2;
pub const MB_RUNNING: u64 = 3;
pub const MB_STOPPED: u64 = 4;

#[repr(align(64))]
pub struct MailboxSlot {
    pub state: AtomicU64,
    pub entry: AtomicU64,
    pub arg: AtomicU64,
    pub stack_top: AtomicU64,
    pub generation: AtomicU64,
    pub ack_generation: AtomicU64,
    pub magic: AtomicU64,
    pub reserved: AtomicU64,
}
impl MailboxSlot {
    const fn new() -> Self {
        Self { state: AtomicU64::new(MB_EMPTY), entry: AtomicU64::new(0),
               arg: AtomicU64::new(0), stack_top: AtomicU64::new(0),
               generation: AtomicU64::new(0),
               ack_generation: AtomicU64::new(0),
               magic: AtomicU64::new(0), reserved: AtomicU64::new(0) }
    }
    pub fn init_parked(&self) {
        self.entry.store(0, Ordering::Relaxed);
        self.arg.store(0, Ordering::Relaxed);
        self.stack_top.store(0, Ordering::Relaxed);
        self.magic.store(MAILBOX_MAGIC, Ordering::Relaxed);
        self.state.store(MB_PARKED, Ordering::Release);
    }
    /// Publish a release; Err(state) unless PARKED/STOPPED.
    /// Entry must be non-zero 4-aligned, stack 0 or
    /// 16-aligned (same validation as BSP prepare_release).
    pub fn prepare_release(&self, entry: u64, arg: u64,
                           stack_top: u64) -> Result<u64, u64> {
        let state = self.state.load(Ordering::Acquire);
        if state != MB_PARKED && state != MB_STOPPED {
            return Err(state);
        }
        if entry == 0 || entry & 3 != 0
            || (stack_top != 0 && stack_top & 15 != 0) {
            return Err(state);
        }
        let generation = self.generation.load(Ordering::Relaxed) + 1;
        self.entry.store(entry, Ordering::Relaxed);
        self.arg.store(arg, Ordering::Relaxed);
        self.stack_top.store(stack_top, Ordering::Relaxed);
        self.generation.store(generation, Ordering::Relaxed);
        self.magic.store(MAILBOX_MAGIC, Ordering::Relaxed);
        self.state.store(MB_RELEASED, Ordering::Release);
        Ok(generation)
    }
    /// Secondary claim: Some((entry, arg, stack, gen)) iff
    /// magic+RELEASED+valid entry; acks generation and
    /// marks RUNNING. Garbage RAM parks (None), never jumps.
    pub fn try_claim(&self) -> Option<(u64, u64, u64, u64)> {
        if self.magic.load(Ordering::Acquire) != MAILBOX_MAGIC
            || self.state.load(Ordering::Acquire) != MB_RELEASED {
            return None;
        }
        let entry = self.entry.load(Ordering::Relaxed);
        if entry == 0 || entry & 3 != 0 { return None; }
        let generation = self.generation.load(Ordering::Relaxed);
        let arg = self.arg.load(Ordering::Relaxed);
        let stack_top = self.stack_top.load(Ordering::Relaxed);
        self.ack_generation.store(generation, Ordering::Release);
        self.state.store(MB_RUNNING, Ordering::Release);
        Some((entry, arg, stack_top, generation))
    }
    pub fn acked(&self, generation: u64) -> bool {
        generation != 0
            && self.ack_generation.load(Ordering::Acquire) == generation
    }
    pub fn mark_stopped(&self) {
        self.state.store(MB_STOPPED, Ordering::Release);
    }
}

static MAILBOXES: [MailboxSlot; MAX_CPUS] =
    [const { MailboxSlot::new() }; MAX_CPUS];

pub fn mailbox(cpu: usize) -> Option<&'static MailboxSlot> {
    if cpu < MAX_CPUS { Some(&MAILBOXES[cpu]) } else { None }
}

/// Park every enumerated secondary's mailbox (boot CPU,
/// before any release attempt). Idempotent for PARKED.
pub fn init_mailboxes() {
    for i in 0..cpu_count() {
        if PER_CPU[i].state.load(Ordering::Relaxed) == STATE_PARKED {
            MAILBOXES[i].init_parked();
        }
    }
}

/// Release gate (pure): shaped is not wired.
pub const fn release_allowed(cpu: usize, wired: usize) -> bool {
    cpu != 0 && cpu < F64_SHAPED_HARTS && cpu < wired
}

// ---- PLIC affinity planner (pure; apply is gated) ----
// Device sources pin to the boot hart first; accel
// completion (9/10 in the current F64 map) to the
// submitter. Timer/IPI are per-hart lines, not PLIC.
pub const PLIC_DEVICE_SOURCES: u32 = 0b1_1111_1110; // src 1..=8
pub const PLIC_ACCEL_SOURCES: u32 = (1 << 9) | (1 << 10);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PlicPlan {
    pub enable: [u32; F64_SHAPED_HARTS],
    pub dropped: u32,
}

pub fn plic_affinity_plan(device_sources: u32, device_hart: usize,
                          accel_sources: u32, submitter_hart: usize)
    -> PlicPlan
{
    let mut plan = PlicPlan { enable: [0; F64_SHAPED_HARTS], dropped: 0 };
    for (sources, hart) in [(device_sources, device_hart),
                            (accel_sources, submitter_hart)] {
        if sources & 1 != 0 { plan.dropped += 1; }
        let sources = sources & !1;
        if hart >= F64_SHAPED_HARTS {
            plan.dropped += sources.count_ones();
        } else {
            let placed: u32 = plan.enable.iter().fold(0, |a, m| a | m);
            plan.dropped += (sources & placed).count_ones();
            plan.enable[hart] |= sources & !placed;
        }
    }
    plan
}

/// Contexts in the plan that may NOT be written yet
/// (shaped but unwired): reported, MMIO untouched.
pub fn plic_gated_mask(wired: usize) -> u32 {
    let boot = boot_cpu_index().unwrap_or(0);
    let plan = plic_affinity_plan(PLIC_DEVICE_SOURCES, boot,
                                  PLIC_ACCEL_SOURCES, boot);
    let mut m = 0u32;
    for (ctx, &enable) in plan.enable.iter().enumerate() {
        if enable != 0 && ctx >= wired { m |= 1u32 << ctx; }
    }
    m
}

// ---- F64 backend + bring-up (gated) ----
/// F64 backend over the vendored BSP primitives. wake
/// rings msip[hart] (bounded: hart < shaped) after the
/// inbox publish; flush is SFENCE.VMA; idle is WFI.
/// Only ever invoked for wired harts by bring-up/dispatch
/// gating — with wired=1 no secondary msip is rung.
#[cfg(all(target_arch = "riscv64", target_os = "none"))]
pub struct F64Backend;
#[cfg(all(target_arch = "riscv64", target_os = "none"))]
impl DispatchBackend for F64Backend {
    fn wake(&self, cpu: usize, _kinds: u64) -> bool {
        if cpu >= F64_SHAPED_HARTS { return false; }
        // Vendored BSP has no fence/sfence shim yet (stale
        // vs F64 bsp/); atomic SeqCst fence orders the
        // publish, hardware FENCE shim is re-sync gate.
        core::sync::atomic::fence(Ordering::SeqCst);
        f64_bsp::timer::set_msip(cpu, true);
        true
    }
    fn flush_tlb_local(&self) {
        // No SFENCE.VMA shim in vendored BSP and paging is
        // off/identity today, so this is vacuous; wiring
        // f64_sfence_vma is part of the BSP re-sync gate
        // and must land before paging/unmap relies on it.
        core::sync::atomic::fence(Ordering::SeqCst);
    }
    fn idle(&self, _cpu: usize) { f64_bsp::wfi(); }
}

/// F64 secondary entry: the released hart lands here
/// (boot shim set sp/tp/sscratch from LenaOS's carve —
/// that shim convergence is gated work, see doc). Claims
/// its mailbox, then services dispatch forever. If the
/// claim fails it parks in WFI rather than running on a
/// garbage release.
#[cfg(all(target_arch = "riscv64", target_os = "none"))]
extern "C" fn f64_secondary_entry(hartid: u64, _arg: u64) -> ! {
    let cpu = hartid as usize;
    if cpu >= MAX_CPUS || mailbox(cpu).and_then(|m| m.try_claim()).is_none() {
        loop { f64_bsp::wfi(); }
    }
    // Per-hart interrupt lines: SS (IPI) + ST (timer);
    // PLIC SE stays off until its context is wired and
    // the affinity plan is applied for this hart.
    f64_bsp::csr::set_sie(f64_bsp::csr::IRQ_SS | f64_bsp::csr::IRQ_ST);
    secondary_loop(cpu, &F64Backend)
}

/// Manual F64 bring-up (`smp bringup`, smp-ap builds):
/// prepare LenaOS mailbox slots, then release only
/// wired secondaries. Today wired=1, so this honestly
/// returns Gated with slots PARKED and no msip rung —
/// shaped MMIO is not evidence of a started hart.
#[cfg(all(feature = "smp-ap", target_arch = "riscv64"))]
fn bring_up_f64() -> BringUpOutcome {
    init_mailboxes();
    let parked: alloc::vec::Vec<usize> = (0..cpu_count())
        .filter(|&i| PER_CPU[i].state.load(Ordering::Relaxed) == STATE_PARKED)
        .collect();
    let releasable: alloc::vec::Vec<usize> = parked.iter().copied()
        .filter(|&i| release_allowed(i, F64_WIRED_HARTS)).collect();
    if releasable.is_empty() {
        log!("[smp] f64 bring-up gated: {} shaped / {} wired, {} secondary mailbox(es) parked, none released (no msip rung)",
             F64_SHAPED_HARTS, F64_WIRED_HARTS, parked.len());
        return BringUpOutcome::Gated { parked: parked.len() };
    }
    // Wired path (quad RTL): publish entry+stack, ring
    // msip, bounded ack wait. Stacks are LenaOS-allocated
    // (never the BSP gate arena inside our image).
    let mut started = 0usize;
    let mut failed = 0usize;
    for i in releasable {
        let layout = core::alloc::Layout::from_size_align(AP_STACK_SIZE, 16).unwrap();
        let stack_base = unsafe { alloc::alloc::alloc_zeroed(layout) };
        if stack_base.is_null() { failed += 1; continue; }
        let stack_top = stack_base as u64 + AP_STACK_SIZE as u64;
        PER_CPU[i].stack_top.store(stack_top, Ordering::Relaxed);
        PER_CPU[i].state.store(STATE_STARTING, Ordering::SeqCst);
        #[cfg(target_os = "none")]
        let entry = f64_secondary_entry as u64;
        #[cfg(not(target_os = "none"))]
        let entry = 0x1000u64;
        match MAILBOXES[i].prepare_release(entry, i as u64, stack_top) {
            Ok(generation) => {
                #[cfg(target_os = "none")]
                let _ = F64Backend.wake(i, 0);
                let mut spins = 0u64;
                while !MAILBOXES[i].acked(generation) && spins < 10_000_000 {
                    core::hint::spin_loop();
                    spins += 1;
                }
                if MAILBOXES[i].acked(generation) { started += 1; }
                else {
                    PER_CPU[i].state.store(STATE_FAILED, Ordering::Relaxed);
                    failed += 1;
                }
            }
            Err(_) => { failed += 1; }
        }
    }
    BringUpOutcome::Attempted { started, failed }
}

// ============================ self-test ============================

/// Build a synthetic MADT for tests: `n` enabled LAPIC entries
/// (ids 0..n), one IOAPIC, LAPIC base 0xFEE00000, valid
/// checksum. Shared by the in-guest self-test; the host test
/// builds its own variants (disabled/duplicate/x2APIC/hostile).
pub fn synthetic_madt(n: usize, buf: &mut [u8]) -> usize {
    let len = 44 + n * 8 + 12;
    for b in buf[..len].iter_mut() {
        *b = 0;
    }
    buf[0..4].copy_from_slice(b"APIC");
    buf[4..8].copy_from_slice(&(len as u32).to_le_bytes());
    buf[36..40].copy_from_slice(&0xFEE0_0000u32.to_le_bytes());
    buf[40..44].copy_from_slice(&1u32.to_le_bytes()); // PCAT_COMPAT
    let mut off = 44;
    for i in 0..n {
        buf[off] = 0; // LAPIC
        buf[off + 1] = 8;
        buf[off + 2] = i as u8; // uid
        buf[off + 3] = i as u8; // apic id
        buf[off + 4..off + 8].copy_from_slice(&1u32.to_le_bytes()); // enabled
        off += 8;
    }
    buf[off] = 1; // IOAPIC
    buf[off + 1] = 12;
    buf[off + 4..off + 8].copy_from_slice(&0xFEC0_0000u32.to_le_bytes());
    // Checksum: whole table sums to 0 mod 256.
    let sum = buf[..len].iter().fold(0u8, |s, &b| s.wrapping_add(b));
    buf[9] = buf[9].wrapping_sub(sum);
    len
}

/// In-guest self-test (shell `smptest`): MADT parser and
/// trampoline image on synthetic inputs, plus — in the kernel
/// build — the GEMV row partition exact-cover property for
/// worker counts 1/2/4/6/8. Each line PASS/FAIL for the QEMU
/// harness. Does not start any AP.
pub fn selftest() {
    let mut pass = 0u32;
    let mut fail = 0u32;
    let mut check = |name: &str, ok: bool| {
        if ok {
            pass += 1;
            log!("[smptest] PASS {}", name);
        } else {
            fail += 1;
            log!("[smptest] FAIL {}", name);
        }
    };

    let mut buf = [0u8; 512];
    let len = synthetic_madt(4, &mut buf);
    let info = parse_madt(&buf[..len]);
    check("madt synthetic 4 cpu", matches!(info, Some(i)
        if i.cpu_count == 4 && i.ioapic_count == 1
        && i.lapic_base == 0xFEE0_0000 && i.pcat_compat
        && i.cpus[3].hw_id == 3));
    let mut bad = buf;
    bad[9] ^= 0xFF;
    check("madt bad checksum rejected", parse_madt(&bad[..len]).is_none());
    check("madt truncated rejected", parse_madt(&buf[..40]).is_none());
    check("madt bad signature rejected", {
        let mut b = buf;
        b[0] = b'X';
        parse_madt(&b[..len]).is_none()
    });

    let img = build_trampoline(0x8000, 0x1234_5000, 0xFFFF_8001_0000_0000,
                               0xFFFF_8000_0010_0000, 2);
    check("trampoline magic+fields",
        rd_u32(&img, TRAMP_MAGIC_OFF) == TRAMP_MAGIC
        && rd_u64(&img, TRAMP_CR3_OFF) == 0x1234_5000
        && rd_u32(&img, TRAMP_CPU_OFF) == 2
        && img[0] == 0xFC // cli
        && img[TRAMP_GDT_OFF + 8 + 5] == 0x9A // code32 access
        && img[TRAMP_GDT_OFF + 24 + 6] == 0xAF); // code64 gran (L=1)

    check("enumeration installed", cpu_count() >= 1 && online_count() >= 1);
    // Slice 2 dispatch plan: exact cover, no empty ranges,
    // workers capped at rows and MAX_CPUS.
    check("dispatch plan exact cover", {
        let mut ok = plan_dispatch(0, 4).is_none()
            && plan_dispatch(100, 0).is_none()
            && plan_dispatch(3, 8).map(|p| p.workers) == Some(3);
        for rows in [1usize, 2, 3, 7, 8, 9, 63, 64, 65, 896, 151936] {
            for workers in [1usize, 2, 4, 6, 8, 16] {
                match plan_dispatch(rows, workers) {
                    Some(p) => {
                        let mut end = 0usize;
                        for i in 0..p.workers {
                            if p.ranges[i].0 != end
                                || p.ranges[i].1 <= p.ranges[i].0
                            {
                                ok = false;
                            }
                            end = p.ranges[i].1;
                        }
                        if end != rows { ok = false; }
                    }
                    None => ok = false,
                }
            }
        }
        ok
    });
    check("per-cpu cache-line aligned",
        core::mem::align_of::<PerCpu>() >= 64);

    // aarch64 release planner: quad-core spin-table plan,
    // PSCI plan, and the fail-closed cases. Pure logic;
    // no AP is released by this test.
    check("aarch64 spin-table release plan", {
        let descs = [
            Aarch64CpuDesc { mpidr: 0, method: EnableMethod::SpinTable,
                             release_addr: 0xD8, stack_top: 0 },
            Aarch64CpuDesc { mpidr: 1, method: EnableMethod::SpinTable,
                             release_addr: 0xE0, stack_top: 0x10_0000 },
            Aarch64CpuDesc { mpidr: 2, method: EnableMethod::SpinTable,
                             release_addr: 0xE8, stack_top: 0x11_0000 },
            Aarch64CpuDesc { mpidr: 3, method: EnableMethod::SpinTable,
                             release_addr: 0xF0, stack_top: 0x12_0000 },
        ];
        match plan_aarch64_release(&descs, 0, 0x80_0000) {
            Ok(p) => p.boot_index == 0 && p.ap_count == 3
                && p.step_count == 6
                && p.steps[0] == Some(ReleaseStep::SpinTableWrite {
                    cpu_index: 1, release_addr: 0xE0, entry: 0x80_0000 })
                && p.steps[1] == Some(ReleaseStep::BarrierSev { cpu_index: 1 }),
            Err(_) => false,
        }
    });
    check("aarch64 psci release plan + return codes", {
        let descs = [
            Aarch64CpuDesc { mpidr: 0x100,
                             method: EnableMethod::Psci(PsciConduit::Smc),
                             release_addr: 0, stack_top: 0 },
            Aarch64CpuDesc { mpidr: 0x101,
                             method: EnableMethod::Psci(PsciConduit::Smc),
                             release_addr: 0, stack_top: 0x10_0000 },
        ];
        // Raw boot MPIDR with U/MT bits set still matches.
        let ok = match plan_aarch64_release(
            &descs, 0x100 | (1 << 30) | (1 << 24), 0x80_0000)
        {
            Ok(p) => p.step_count == 1 && p.steps[0]
                == Some(ReleaseStep::PsciCpuOn {
                    cpu_index: 1, conduit: PsciConduit::Smc,
                    function_id: PSCI_CPU_ON_64, target_mpidr: 0x101,
                    entry: 0x80_0000, context_id: 1 }),
            Err(_) => false,
        };
        ok && psci_cpu_on_outcome(0) == PsciOutcome::Starting
            && psci_cpu_on_outcome(-4) == PsciOutcome::AlreadyOn
            && psci_cpu_on_outcome(-9) == PsciOutcome::Failed
            && state_on_release_timeout(PsciOutcome::AlreadyOn)
                == STATE_STARTING
    });
    check("aarch64 release plan fails closed", {
        let base = [
            Aarch64CpuDesc { mpidr: 0, method: EnableMethod::SpinTable,
                             release_addr: 0xD8, stack_top: 0 },
            Aarch64CpuDesc { mpidr: 1, method: EnableMethod::SpinTable,
                             release_addr: 0xE0, stack_top: 0x10_0000 },
        ];
        let mut dup = base;
        dup[1].mpidr = 0;
        let mut bad_rel = base;
        bad_rel[1].release_addr = 0xE1;
        let mut unknown = base;
        unknown[1].method = EnableMethod::Unknown;
        plan_aarch64_release(&[], 0, 0x80_0000)
            == Err(ReleasePlanError::Empty)
            && plan_aarch64_release(&base, 7, 0x80_0000)
                == Err(ReleasePlanError::BootNotFound)
            && plan_aarch64_release(&base, 0, 0x80_0002)
                == Err(ReleasePlanError::BadEntry)
            && plan_aarch64_release(&dup, 0, 0x80_0000)
                == Err(ReleasePlanError::DuplicateMpidr)
            && plan_aarch64_release(&bad_rel, 0, 0x80_0000)
                == Err(ReleasePlanError::BadReleaseAddr)
            && plan_aarch64_release(&unknown, 0, 0x80_0000)
                == Err(ReleasePlanError::UnknownMethod)
            && can_transition(STATE_PARKED, STATE_STARTING)
            && !can_transition(STATE_ONLINE, STATE_STARTING)
    });

    #[cfg(target_os = "none")]
    {
        // GEMV partition exact cover, workers 1/2/4/6/8 (the
        // F64 core-count candidates), boundary row counts.
        use crate::ai::partition::gemv_row_partition;
        let mut ok = true;
        for rows in [0usize, 1, 2, 7, 8, 9, 63, 64, 65, 896, 1536, 151936] {
            for workers in [1usize, 2, 4, 6, 8] {
                let mut expect_start = 0usize;
                let mut min_len = usize::MAX;
                let mut max_len = 0usize;
                for w in 0..workers {
                    let r = gemv_row_partition(rows, workers, w);
                    if r.start != expect_start || r.end < r.start || r.end > rows {
                        ok = false;
                    }
                    expect_start = r.end;
                    min_len = min_len.min(r.end - r.start);
                    max_len = max_len.max(r.end - r.start);
                }
                if expect_start != rows || (rows > 0 && max_len - min_len > 1) {
                    ok = false;
                }
            }
        }
        check("gemv partition exact cover 1/2/4/6/8 workers", ok);
    }

    check("dispatch affinity/plic/wfi/mailbox gates", {
        let plan = plic_affinity_plan(PLIC_DEVICE_SOURCES, 0,
                                      PLIC_ACCEL_SOURCES, 0);
        plan.enable[0] == PLIC_DEVICE_SOURCES | PLIC_ACCEL_SOURCES
            && plan.dropped == 0
            && !release_allowed(1, F64_WIRED_HARTS)
            && release_allowed(1, 2)
            && legacy_affinity_mask(0) == 0
            && legacy_affinity_mask(3) == 0b100
            && IPI_JOB_WAKE == 1 << 4
    });
    check("mailbox claim validation", {
        let slot = MailboxSlot::new();
        let garbage_parks = slot.try_claim().is_none();
        slot.init_parked();
        let bad_entry = slot.prepare_release(0, 0, 0).is_err();
        let gen = slot.prepare_release(0x1000, 7, 0x2_0000).unwrap_or(0);
        let claim = slot.try_claim();
        garbage_parks && bad_entry && gen == 1
            && claim == Some((0x1000, 7, 0x2_0000, 1))
            && slot.acked(1) && slot.try_claim().is_none()
    });

    log!("[smptest] {}/{} passed", pass, pass + fail);
}
