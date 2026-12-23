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
    #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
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
    let slot = &PER_CPU[(cpu_index as usize).min(MAX_CPUS - 1)];
    slot.state.store(STATE_ONLINE, Ordering::SeqCst);
    let mut seen_generation = slot.job_generation.load(Ordering::Relaxed);
    let mut spins: u64 = 0;
    loop {
        let generation = slot.job_generation.load(Ordering::Acquire);
        if generation != seen_generation {
            seen_generation = generation;
            // Slice 2: execute the published job range. The
            // descriptor (fn/ctx/kind + this slot's range)
            // was written before the release-store of
            // job_generation, so the acquire-load above makes
            // it visible. The job fn must be AP-safe: no
            // allocator, no console, no locks, bounded stack
            // (GEMV row ranges qualify; see dispatch()).
            let f = JOB_FN.load(Ordering::Acquire);
            let ctx = JOB_CTX.load(Ordering::Relaxed);
            let kind = JOB_KIND.load(Ordering::Relaxed);
            let start = slot.job_start.load(Ordering::Relaxed);
            let end = slot.job_end.load(Ordering::Relaxed);
            if f != 0 && end > start {
                let job: JobFn = unsafe {
                    core::mem::transmute::<u64, JobFn>(f)
                };
                job(ctx, start, end);
                if kind == JOB_GEMV {
                    slot.gemv_rows_done.fetch_add(
                        (end - start) as u64, Ordering::Relaxed);
                }
            }
            slot.jobs_done.fetch_add(1, Ordering::Relaxed);
            slot.job_ack.store(generation, Ordering::Release);
        }
        spins += 1;
        if spins % 1_000_000 == 0 {
            slot.heartbeat.fetch_add(1, Ordering::Relaxed);
        }
        core::hint::spin_loop();
    }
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
    #[cfg(not(target_arch = "x86_64"))]
    {
        log!("[smp] AP bring-up not implemented for this arch yet (aarch64: PSCI CPU_ON / Pi spin-table release is slice 2)");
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
    // Online CPUs, boot CPU first (it takes range 0).
    let boot = boot_cpu_index()?;
    let mut cpus = [0usize; MAX_CPUS];
    let mut online = 0usize;
    cpus[online] = boot;
    online += 1;
    for i in 0..cpu_count() {
        if i != boot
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
    Some(DispatchOutcome {
        workers: plan.workers,
        boot_rows: bend - bstart,
        ap_rows,
        completed,
        generation,
    })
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

    log!("[smptest] {}/{} passed", pass, pass + fail);
}
