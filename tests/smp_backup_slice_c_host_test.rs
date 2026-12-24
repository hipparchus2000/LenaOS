//! Host test, LenaOS master slice C: aarch64 SMP release
//! planning (`kernel/src/common/smp.rs`) and backup
//! second-drive / destination / restore planning
//! (`kernel/src/common/platform/backup_plan.rs`). Both
//! modules are dependency-free, so this compiles standalone:
//!   ~/.cargo/bin/rustc -O -C overflow-checks=on \
//!     --edition 2021 tests/smp_backup_slice_c_host_test.rs \
//!     -o /tmp/smp_backup_c && /tmp/smp_backup_c
//!
//! Boundary method (Jeff): limit-1/limit/limit+1 on every
//! cap and alignment, value bounds either side, seeded
//! random sets checked against an independent model.
//! No hardware is touched and no Pi/second-drive result is
//! claimed: this proves the decision logic the hardware
//! and mount glue will execute.
// LENAOS-LINK: 95588d62-eec7-43e8-ae90-7a59ba935a7e component=smp-backup-slice-c-test area=smp-backup mirrored=no

#[path = "../kernel/src/common/smp.rs"]
mod smp;
#[path = "../kernel/src/common/platform/backup_plan.rs"]
mod backup_plan;

use backup_plan::*;
use smp::*;

static mut CHECKS: usize = 0;
macro_rules! check {
    ($cond:expr, $msg:expr) => {{
        unsafe { CHECKS += 1 }
        if !$cond {
            panic!("CHECK FAILED ({}): {}", unsafe { CHECKS }, $msg);
        }
    }};
}

fn desc(mpidr: u64, method: EnableMethod, rel: u64, stack: u64) -> Aarch64CpuDesc {
    Aarch64CpuDesc { mpidr, method, release_addr: rel, stack_top: stack }
}

fn spin_set(n: usize) -> Vec<Aarch64CpuDesc> {
    (0..n)
        .map(|i| {
            desc(
                i as u64,
                EnableMethod::SpinTable,
                0xD8 + 8 * i as u64,
                if i == 0 { 0 } else { 0x10_0000 + 0x1_0000 * i as u64 },
            )
        })
        .collect()
}

fn main() {
    // ================= aarch64 release planner =================
    // CPU-count bounds: 0 / 1 / MAX-1 / MAX / MAX+1.
    check!(plan_aarch64_release(&[], 0, 0x80_0000) == Err(ReleasePlanError::Empty),
           "0 cpus empty");
    let one = spin_set(1);
    let p = plan_aarch64_release(&one, 0, 0x80_0000).unwrap();
    check!(p.ap_count == 0 && p.step_count == 0 && p.boot_index == 0,
           "1 cpu: nothing to release");
    for n in [2usize, 4, MAX_CPUS - 1, MAX_CPUS] {
        let set = spin_set(n);
        let p = plan_aarch64_release(&set, 0, 0x80_0000).unwrap();
        check!(p.cpu_count == n && p.ap_count == n - 1
               && p.step_count == 2 * (n - 1),
               format!("spin plan n={n}"));
        // Steps are serial per AP: write then barrier, in index order.
        for ap in 1..n {
            check!(p.steps[2 * (ap - 1)] == Some(ReleaseStep::SpinTableWrite {
                       cpu_index: ap,
                       release_addr: 0xD8 + 8 * ap as u64,
                       entry: 0x80_0000 }),
                   format!("spin write n={n} ap={ap}"));
            check!(p.steps[2 * (ap - 1) + 1]
                   == Some(ReleaseStep::BarrierSev { cpu_index: ap }),
                   format!("spin sev n={n} ap={ap}"));
        }
    }
    check!(plan_aarch64_release(&spin_set(MAX_CPUS + 1), 0, 0x80_0000)
           == Err(ReleasePlanError::TooMany), "MAX+1 cpus refused");

    // Entry alignment bounds: 0, 2 (limit-2), 4 (limit), 6.
    let quad = spin_set(4);
    for bad in [0u64, 1, 2, 3, 6, u64::MAX] {
        check!(plan_aarch64_release(&quad, 0, bad)
               == Err(ReleasePlanError::BadEntry),
               format!("entry {bad:#x} refused"));
    }
    check!(plan_aarch64_release(&quad, 0, 4).is_ok(), "entry 4 accepted");

    // Boot identification: raw MPIDR U/MT bits masked; absent
    // boot refused; boot not first in list.
    let mut reordered = spin_set(4);
    reordered.swap(0, 2);
    reordered[0].stack_top = 0x20_0000; // cpu2 now an AP: needs a stack
    reordered[2].stack_top = 0;
    let p = plan_aarch64_release(&reordered, (1 << 30) | (1 << 24), 0x80_0000)
        .unwrap();
    check!(p.boot_index == 2 && p.ap_count == 3, "boot found by affinity");
    check!(plan_aarch64_release(&quad, 9, 0x80_0000)
           == Err(ReleasePlanError::BootNotFound), "boot absent refused");
    check!(mpidr_affinity(0xFFFF_FFFF_FFFF_FFFF) == MPIDR_AFFINITY_MASK,
           "affinity mask strips MT/U/reserved");
    check!(mpidr_affinity(0x12_0000_0000 | 0x34_5678) == 0x12_0000_0000 | 0x34_5678,
           "affinity fields preserved");

    // Descriptor defects, one at a time.
    let mut d = quad.clone();
    d[2].mpidr = 1;
    check!(plan_aarch64_release(&d, 0, 0x80_0000)
           == Err(ReleasePlanError::DuplicateMpidr), "duplicate mpidr");
    for bit in [24u32, 25, 30, 31, 40, 63] {
        let mut d = quad.clone();
        d[1].mpidr |= 1u64 << bit;
        check!(plan_aarch64_release(&d, 0, 0x80_0000)
               == Err(ReleasePlanError::ReservedMpidrBits),
               format!("reserved mpidr bit {bit}"));
    }
    let mut d = quad.clone();
    d[1].method = EnableMethod::Unknown;
    check!(plan_aarch64_release(&d, 0, 0x80_0000)
           == Err(ReleasePlanError::UnknownMethod), "unknown AP method");
    let mut d = quad.clone();
    d[0].method = EnableMethod::Unknown; // boot already runs: fine
    check!(plan_aarch64_release(&d, 0, 0x80_0000).is_ok(),
           "unknown boot method tolerated");
    // Release-address bounds: 0, 7, 8 (limit), 9, duplicate, =entry.
    for bad in [0u64, 7, 9, 0x80_0000] {
        let mut d = quad.clone();
        d[1].release_addr = bad;
        check!(plan_aarch64_release(&d, 0, 0x80_0000)
               == Err(ReleasePlanError::BadReleaseAddr),
               format!("release addr {bad:#x}"));
    }
    let mut d = quad.clone();
    d[1].release_addr = 8;
    check!(plan_aarch64_release(&d, 0, 0x80_0000).is_ok(),
           "release addr 8 accepted");
    let mut d = quad.clone();
    d[2].release_addr = d[1].release_addr;
    check!(plan_aarch64_release(&d, 0, 0x80_0000)
           == Err(ReleasePlanError::BadReleaseAddr), "duplicate release addr");
    // Stack bounds: 0, 15, 16 (limit), 17, duplicate.
    for bad in [0u64, 15, 17] {
        let mut d = quad.clone();
        d[1].stack_top = bad;
        check!(plan_aarch64_release(&d, 0, 0x80_0000)
               == Err(ReleasePlanError::BadStack),
               format!("stack {bad:#x}"));
    }
    let mut d = quad.clone();
    d[1].stack_top = 16;
    check!(plan_aarch64_release(&d, 0, 0x80_0000).is_ok(), "stack 16 accepted");
    let mut d = quad.clone();
    d[2].stack_top = d[1].stack_top;
    check!(plan_aarch64_release(&d, 0, 0x80_0000)
           == Err(ReleasePlanError::BadStack), "shared AP stack");

    // PSCI plan fields, both conduits, mixed methods.
    let mixed = vec![
        desc(0x100, EnableMethod::Psci(PsciConduit::Hvc), 0, 0),
        desc(0x101, EnableMethod::Psci(PsciConduit::Hvc), 0, 0x10_0000),
        desc(0x102, EnableMethod::SpinTable, 0xE8, 0x11_0000),
        desc(0x103, EnableMethod::Psci(PsciConduit::Smc), 0, 0x12_0000),
    ];
    let p = plan_aarch64_release(&mixed, 0x100, 0x80_0000).unwrap();
    check!(p.step_count == 4, "mixed step count");
    check!(p.steps[0] == Some(ReleaseStep::PsciCpuOn {
               cpu_index: 1, conduit: PsciConduit::Hvc,
               function_id: 0xC400_0003, target_mpidr: 0x101,
               entry: 0x80_0000, context_id: 1 }), "psci hvc step");
    check!(matches!(p.steps[1], Some(ReleaseStep::SpinTableWrite { cpu_index: 2, .. })),
           "mixed spin step");
    check!(matches!(p.steps[3], Some(ReleaseStep::PsciCpuOn {
               cpu_index: 3, conduit: PsciConduit::Smc, context_id: 3, .. })),
           "psci smc step");
    check!(PSCI_CPU_ON_64 == 0xC400_0003, "CPU_ON SMC64 id");

    // PSCI return-code table, bounds either side.
    let table = [
        (1i64, PsciOutcome::Failed), (0, PsciOutcome::Starting),
        (-1, PsciOutcome::Failed), (-2, PsciOutcome::Failed),
        (-3, PsciOutcome::Failed), (-4, PsciOutcome::AlreadyOn),
        (-5, PsciOutcome::OnPending), (-6, PsciOutcome::Failed),
        (-7, PsciOutcome::Failed), (-8, PsciOutcome::Failed),
        (-9, PsciOutcome::Failed), (-10, PsciOutcome::Failed),
        (i64::MIN, PsciOutcome::Failed),
    ];
    for (rc, want) in table {
        check!(psci_cpu_on_outcome(rc) == want, format!("psci rc {rc}"));
    }
    check!(state_on_release_timeout(PsciOutcome::AlreadyOn) == STATE_STARTING,
           "already-on timeout stays starting");
    for o in [PsciOutcome::Starting, PsciOutcome::OnPending, PsciOutcome::Failed] {
        check!(state_on_release_timeout(o) == STATE_FAILED,
               "other timeouts fail");
    }

    // State-transition matrix: exactly the five legal moves.
    let legal = [
        (STATE_PARKED, STATE_STARTING), (STATE_ENUMERATED, STATE_STARTING),
        (STATE_FAILED, STATE_STARTING), (STATE_STARTING, STATE_ONLINE),
        (STATE_STARTING, STATE_FAILED),
    ];
    for from in 0..=6u32 {
        for to in 0..=6u32 {
            check!(can_transition(from, to) == legal.contains(&(from, to)),
                   format!("transition {from}->{to}"));
        }
    }

    // Seeded random valid sets vs an independent step model.
    let mut seed = 0xC0FF_EE11u32;
    let mut rnd = move || {
        seed ^= seed << 13;
        seed ^= seed >> 17;
        seed ^= seed << 5;
        seed
    };
    for _ in 0..300 {
        let n = 1 + (rnd() % MAX_CPUS as u32) as usize;
        let boot = (rnd() as usize) % n;
        let cluster = (rnd() % 4) as u64;
        let mut set = Vec::new();
        let mut expect_steps = 0usize;
        for i in 0..n {
            let method = if rnd() % 2 == 0 {
                EnableMethod::Psci(if rnd() % 2 == 0 {
                    PsciConduit::Smc
                } else {
                    PsciConduit::Hvc
                })
            } else {
                EnableMethod::SpinTable
            };
            if i != boot {
                expect_steps += if method == EnableMethod::SpinTable { 2 } else { 1 };
            }
            set.push(desc(
                (cluster << 8) | i as u64,
                method,
                0x1000 + 8 * i as u64,
                if i == boot { 0 } else { 0x20_0000 + 0x1_0000 * i as u64 },
            ));
        }
        let entry = 0x80_0000 + 4 * (rnd() % 1024) as u64;
        let p = plan_aarch64_release(&set, (cluster << 8) | boot as u64, entry)
            .unwrap();
        check!(p.boot_index == boot && p.ap_count == n - 1
               && p.step_count == expect_steps,
               format!("random plan n={n} boot={boot}"));
        // No step ever targets the boot CPU; contexts are indices.
        for s in p.steps[..p.step_count].iter().flatten() {
            let idx = match *s {
                ReleaseStep::PsciCpuOn { cpu_index, context_id, .. } => {
                    check!(context_id == cpu_index as u64, "context = index");
                    cpu_index
                }
                ReleaseStep::SpinTableWrite { cpu_index, .. } => cpu_index,
                ReleaseStep::BarrierSev { cpu_index } => cpu_index,
            };
            check!(idx != boot && idx < n, "step never releases boot");
        }
    }

    // ================= backup destination planning =================
    use DataOrigin::*;
    // The headline fix: unmounted /data is refused, not
    // silently written to the boot disk.
    check!(plan_destination("/data/BACKUP.BIN", NotMounted)
           == Err(DestError::DataNotMounted), "unmounted /data refused");
    check!(plan_destination("/DATA/BACKUP.BIN", NotMounted)
           == Err(DestError::DataNotMounted), "unmounted /DATA refused (FAT case)");
    let p = plan_destination("/data/BACKUP.BIN", SecondDrive).unwrap();
    check!(p.mount == DestMount::Data && p.off_boot_disk && !p.warn_same_disk,
           "second drive: off-disk, no warning");
    let p = plan_destination("/data/BACKUP.BIN", SameDiskPartition).unwrap();
    check!(p.mount == DestMount::Data && !p.off_boot_disk && p.warn_same_disk,
           "same-disk partition: warns");
    for path in ["/BACKUP.BIN", "/database/BACKUP.BIN", "/data2/BACKUP.BIN",
                 "/backups/BACKUP1.BIN"] {
        let p = plan_destination(path, SecondDrive).unwrap();
        check!(p.mount == DestMount::BootDisk && p.warn_same_disk,
               format!("{path} is boot disk"));
    }
    check!(plan_destination("/data", SecondDrive) == Err(DestError::BadComponent),
           "/data itself is a directory");
    for origin in [NotMounted, SameDiskPartition, SecondDrive] {
        check!(plan_destination("/linux/BACKUP.BIN", origin)
               == Err(DestError::LinuxMount), "/linux refused any origin");
        check!(plan_destination("/LINUX/home/jeff/BACKUP.BIN", origin)
               == Err(DestError::LinuxMount), "/LINUX refused (case)");
    }
    // Reserved: system/settings/secrets and backed-up trees.
    for path in ["/settings.cfg", "/SETTINGS.CFG", "/USERS.TXT", "/APPKEY.TXT",
                 "/BACKUP.TMP", "/BACKUP.TXT", "/WG.TXT", "/KERNEL.ELF",
                 "/HOME/BACKUP.BIN", "/home/jeff/BACKUP.BIN",
                 "/APPDATA/x/BACKUP.BIN", "/APPS/ADDED/BACKUP.BIN",
                 "/SYNC/BACKUP.BIN", "/EFI/BOOT/BACKUP.BIN",
                 "/BACKUP/MANIFEST.TXT"] {
        check!(plan_destination(path, SecondDrive) == Err(DestError::Reserved),
               format!("reserved {path}"));
    }
    // Shape: relative, root, traversal, empty/dot components,
    // trailing slash, backslash, FAT-illegal characters.
    for (path, err) in [
        ("BACKUP.BIN", DestError::NotAbsolute),
        ("", DestError::NotAbsolute),
        ("/", DestError::NotAbsolute),
        ("//BACKUP.BIN", DestError::BadComponent),
        ("/data/../settings.cfg", DestError::BadComponent),
        ("/./BACKUP.BIN", DestError::BadComponent),
        ("/BACKUP.BIN/", DestError::BadComponent),
        ("/BACK\\UP.BIN", DestError::BadComponent),
        ("/.hidden/BACKUP.BIN", DestError::BadComponent),
        ("/BACKUP~1.BIN", DestError::BadComponent),
        ("/BACK:UP.BIN", DestError::BadComponent),
        ("/BACK*UP.BIN", DestError::BadComponent),
        ("/BACK?UP.BIN", DestError::BadComponent),
        ("/BACK|UP.BIN", DestError::BadComponent),
    ] {
        check!(plan_destination(path, SecondDrive) == Err(err),
               format!("shape {path:?}"));
    }
    // Length bounds: component 127/128/129, total 191/192/193.
    for (len, ok) in [(127usize, true), (128, true), (129, false)] {
        let path = format!("/{}.BIN", "A".repeat(len - 4));
        check!(plan_destination(&path, SecondDrive).is_ok() == ok,
               format!("component len {len}"));
    }
    for (total, ok) in [(191usize, true), (192, true), (193, false)] {
        // /<100>/<rest>.BIN with each component within bounds.
        let rest = total - 1 - 100 - 1 - 4;
        let path = format!("/{}/{}.BIN", "A".repeat(100), "B".repeat(rest));
        check!(path.len() == total, "constructed total length");
        let r = plan_destination(&path, SecondDrive);
        check!(r.is_ok() == ok, format!("total len {total}: {r:?}"));
        if !ok {
            check!(r == Err(DestError::TooLong), "193 is TooLong");
        }
    }
    // Read-side warning classification.
    check!(archive_path_warns_unmounted_data("/data/BACKUP.BIN", NotMounted),
           "read unmounted /data warns");
    check!(!archive_path_warns_unmounted_data("/data/BACKUP.BIN", SecondDrive),
           "read second-drive /data quiet");
    check!(!archive_path_warns_unmounted_data("/BACKUP.BIN", NotMounted),
           "read boot path quiet");
    check!(!archive_path_warns_unmounted_data("/database/B.BIN", NotMounted),
           "read /database quiet");

    // ================= second-drive selection =================
    let vol = |device, sectors, is_esp, is_ext4| VolumeCandidate {
        device, first_lba: 2048, sectors, is_esp, is_ext4,
    };
    // Sector bounds either side of the minimum.
    check!(!volume_eligible(&vol(1, SECOND_DRIVE_MIN_SECTORS - 1, false, false)),
           "4095 sectors ineligible");
    check!(volume_eligible(&vol(1, SECOND_DRIVE_MIN_SECTORS, false, false)),
           "4096 sectors eligible");
    check!(volume_eligible(&vol(1, SECOND_DRIVE_MIN_SECTORS + 1, false, false)),
           "4097 sectors eligible");
    check!(!volume_eligible(&vol(0, 1_000_000, false, false)),
           "boot device never eligible");
    check!(!volume_eligible(&vol(1, 1_000_000, true, false)), "ESP ineligible");
    check!(!volume_eligible(&vol(1, 1_000_000, false, true)),
           "ext4 belongs to /linux");
    // Order preserved, ineligible skipped, output capped.
    let cands = [
        vol(0, 1_000_000, false, false),
        vol(1, 1_000_000, true, false),
        vol(1, 500_000, false, false),
        vol(2, 1_000_000, false, true),
        vol(2, 600_000, false, false),
        vol(3, 100, false, false),
    ];
    let mut out = [usize::MAX; 6];
    let n = plan_second_drive_attempts(&cands, &mut out);
    check!(n == 2 && out[..2] == [2, 4], "attempt order device/partition");
    let mut out1 = [usize::MAX; 1];
    check!(plan_second_drive_attempts(&cands, &mut out1) == 1 && out1[0] == 2,
           "attempt list capped at out len");
    let mut out0: [usize; 0] = [];
    check!(plan_second_drive_attempts(&cands, &mut out0) == 0, "empty out");
    check!(plan_second_drive_attempts(&[], &mut out) == 0, "no candidates");

    // Seeded random volumes vs independent eligibility model.
    for _ in 0..300 {
        let n = (rnd() % 12) as usize;
        let cands: Vec<VolumeCandidate> = (0..n)
            .map(|_| vol(
                (rnd() % 4) as usize,
                (rnd() % 9000) as u64,
                rnd() % 4 == 0,
                rnd() % 4 == 0,
            ))
            .collect();
        let expect: Vec<usize> = cands
            .iter()
            .enumerate()
            .filter(|(_, c)| {
                c.device != 0 && !c.is_esp && !c.is_ext4 && c.sectors >= 4096
            })
            .map(|(i, _)| i)
            .collect();
        let mut out = vec![usize::MAX; n];
        let got = plan_second_drive_attempts(&cands, &mut out);
        check!(got == expect.len() && out[..got] == expect[..],
               "random volume selection matches model");
    }

    // ================= restore planning =================
    fn entry<'a>(
        path: &'a str,
        size: u64,
        category: Option<&'a str>,
        exists: bool,
        unchanged: bool,
    ) -> RestoreEntry<'a> {
        RestoreEntry { path, size, category, exists, unchanged }
    }
    let opts = RestoreOpts {
        category: None, include_secrets: false,
        max_files: 1024, max_total_bytes: 64 * 1024 * 1024,
    };
    let files = vec![
        entry("/BACKUP/MANIFEST.TXT", 100, Some("manifest"), false, false),
        entry("/settings.cfg", 10, Some("settings"), true, false),
        entry("/TODO.TXT", 20, Some("userfiles"), false, false),
        entry("/note.txt", 30, Some("userfiles"), true, true),
        entry("/WG.TXT", 40, Some("secrets"), true, false),
        entry("/BACKUP/GRANTS.TXT", 50, Some("grants"), false, false),
        entry("/KERNEL.ELF", 60, None, true, false),
    ];
    let p = plan_restore(&files, &opts).unwrap();
    check!(p.entries == 7 && p.write_files == 2 && p.new_files == 1
           && p.overwrite_files == 1 && p.unchanged_files == 1
           && p.write_bytes == 30 && p.overwrite_bytes == 10
           && p.manifest_present && p.grants_selected
           && p.skipped_secret == 1 && p.refused_uncategorised == 1
           && p.skipped_category == 0,
           format!("restore plan counts {p:?}"));
    // Selective category: manifest still verified, grants skipped.
    let sel = RestoreOpts { category: Some("userfiles"), ..opts };
    let p = plan_restore(&files, &sel).unwrap();
    check!(p.write_files == 1 && p.unchanged_files == 1
           && p.manifest_present && !p.grants_selected
           && p.skipped_category == 3,
           format!("selective restore plan {p:?}"));
    // Secrets opt-in.
    let sec = RestoreOpts { include_secrets: true, ..opts };
    let p = plan_restore(&files, &sec).unwrap();
    check!(p.write_files == 3 && p.skipped_secret == 0, "secrets included");
    check!(plan_restore(&[], &opts).unwrap() == RestorePlan::default(),
           "empty archive plans empty");
    // Duplicate path, case-insensitive.
    let dup = vec![
        entry("/TODO.TXT", 1, Some("userfiles"), false, false),
        entry("/todo.txt", 1, Some("userfiles"), false, false),
    ];
    check!(plan_restore(&dup, &opts) == Err(RestorePlanError::DuplicatePath),
           "duplicate path refused");
    // File-count cap limit-1/limit/limit+1.
    for (n, ok) in [(3usize, true), (4, true), (5, false)] {
        let names: Vec<String> = (0..n).map(|i| format!("/HOME/F{i}.TXT")).collect();
        let entries: Vec<RestoreEntry> = names
            .iter()
            .map(|p| entry(p, 1, Some("userfiles"), false, false))
            .collect();
        let o = RestoreOpts { max_files: 4, ..opts };
        check!(plan_restore(&entries, &o).is_ok() == ok,
               format!("restore file cap n={n}"));
    }
    // Total-bytes cap limit-1/limit/limit+1, and overflow.
    for (size, ok) in [(99u64, true), (100, true), (101, false)] {
        let entries = vec![entry("/TODO.TXT", size, Some("userfiles"), false, false)];
        let o = RestoreOpts { max_total_bytes: 100, ..opts };
        check!(plan_restore(&entries, &o).is_ok() == ok,
               format!("restore byte cap size={size}"));
    }
    let huge = vec![
        entry("/TODO.TXT", u64::MAX, Some("userfiles"), false, false),
        entry("/note.txt", 1, Some("userfiles"), false, false),
    ];
    check!(plan_restore(&huge, &opts) == Err(RestorePlanError::TooLarge),
           "size sum overflow is TooLarge, not a wrap");

    // Seeded random restore sets vs independent counting model.
    let cats = [Some("settings"), Some("userfiles"), Some("secrets"),
                Some("manifest"), Some("grants"), None];
    for _ in 0..300 {
        let n = (rnd() % 20) as usize;
        let names: Vec<String> = (0..n).map(|i| format!("/HOME/R{i}.TXT")).collect();
        let entries: Vec<RestoreEntry> = names
            .iter()
            .map(|p| {
                let exists = rnd() % 2 == 0;
                entry(p, (rnd() % 1000) as u64,
                      cats[(rnd() as usize) % cats.len()],
                      exists, exists && rnd() % 2 == 0)
            })
            .collect();
        let o = RestoreOpts {
            category: if rnd() % 2 == 0 { None } else { Some("userfiles") },
            include_secrets: rnd() % 2 == 0,
            ..opts
        };
        let p = plan_restore(&entries, &o).unwrap();
        // Independent model, written from the documented rules.
        let (mut write, mut new, mut over, mut unch, mut bytes) =
            (0usize, 0usize, 0usize, 0usize, 0u64);
        for e in &entries {
            let Some(cat) = e.category else { continue };
            if cat == "manifest" || cat == "grants" { continue; }
            if o.category.is_some_and(|w| w != cat) { continue; }
            if cat == "secrets" && !o.include_secrets { continue; }
            if e.unchanged {
                unch += 1;
            } else {
                write += 1;
                bytes += e.size;
                if e.exists { over += 1 } else { new += 1 }
            }
        }
        check!(p.write_files == write && p.new_files == new
               && p.overwrite_files == over && p.unchanged_files == unch
               && p.write_bytes == bytes,
               "random restore plan matches model");
    }

    println!("smp_backup_slice_c: {} checks passed", unsafe { CHECKS });
}
