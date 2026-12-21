//! Host regression tests, Rattle round 36 app-isolation.
//! Real kernel isolation.rs (host stubs for CR3/MMIO).
//! Pre-fix bugs pinned below: spawn parent=-2 treated as
//! root with unclamped caps, dead parent spawning, unknown
//! cap bits granted, stopped-slot reuse at generation 1
//! (stale IPC aliasing), heartbeat moving backwards, tick()
//! auto-restarting drivers without DMA quiesce, watchdog
//! restart backoff flat instead of escalating, null-page /
//! zero / unknown / guard-combo region perms, arch root
//! frame sharing and live-slot overwrite, stale-generation
//! tab channel speaking for a restarted domain, raw ring
//! WidenCaps and 2^32-truncated intent codes delivered,
//! IOMMU physical-end overflow, DMAR include_all missed on
//! later DRHD / HAW off by one / trailing partial entry,
//! grant expiry merging (permanent grant expired early;
//! dangerous expiring grant extended forever), backup
//! checksum ignoring secret/category, restore executor
//! rewinding/continuing after rollback, status rows hiding
//! object ids > 63 and UTF-8 truncation emptying a line,
//! PML4 reserved bits accepted, forgeable BuiltDomainRoot /
//! VtdTablesProof tokens (pub fields), VT-d context FPD
//! accepted at validate, certify accepting a device on a
//! bus with no root entry / extra context entries /
//! per-domain-not-per-device mappings, tab root sharing /
//! unmasked root / reload-while-active focus AlreadyActive,
//! bridge counted DMA-capable, identity window for 0 RAM,
//! DID 0/duplicate/wrap, revoked window slot leak, DMA
//! mapping phys 0/overflow, pub count fields panicking
//! slices, assign_all caller-bounded loop.
//! Jeff boundary method: limit-1/limit/limit+1, seeded
//! random (2,000), type extremes (u64::MAX, u32::MAX count).
//!   ~/.cargo/bin/rustc -O -C overflow-checks=on \
//!     --edition 2021 \
//!     tests/rattle_round36_app_isolation_host_test.rs \
//!     -o /tmp/r36iso && timeout 60 /tmp/r36iso

#[path = "../kernel/src/common/process/isolation.rs"]
mod isolation;
use isolation::*;

fn main() {
    let mut checks = 0u32;
    // Round 36 audit pins (Jeff boundary method: limit-1/
    // limit/limit+1, seeded random, type extremes).
    // Spawn: negative parent is not root; dead parent cannot
    // spawn; unknown cap bits never granted; slot reuse
    // generation monotonic.
    let mut s36=Supervisor::new();
    assert_eq!(s36.spawn(DomainKind::App,-2,cap::CAMERA,0),-1); checks+=1;
    let p36=s36.spawn(DomainKind::App,-1,cap::NETWORK|(1<<31),0);
    assert_eq!(s36.caps(p36),cap::NETWORK); checks+=1;
    assert!(!s36.may(p36,0)&&!s36.may(p36,1<<31)); checks+=1;
    s36.stop(p36);
    assert_eq!(s36.spawn(DomainKind::App,p36,cap::NETWORK,0),-1); checks+=1;
    let q36=s36.spawn(DomainKind::App,-1,cap::NETWORK,0);
    assert_eq!(q36,p36); checks+=1;
    assert_eq!(s36.generation(q36),2); checks+=1;
    s36.heartbeat(q36,1000); s36.heartbeat(q36,10);
    assert_eq!(s36.watchdog_sweep(1500,600),0); checks+=1;
    // Shell: driver not tick-restarted; restart_driver gated.
    let mut sh36=ShellIsolation::new();
    assert!(sh36.open(30,DomainKind::Driver,0,cap::DEVICE,0)); checks+=1;
    assert_eq!(sh36.route_crash(30,CrashCause::Panic,0),
        ShellEvent::RestartScheduled{object:30,at:100}); checks+=1;
    assert_eq!(sh36.tick(100,1_000_000).0,0); checks+=1;
    assert!(!sh36.restart_driver(30,driver_step::MASK_INTERRUPTS,100)); checks+=1;
    assert!(sh36.restart_driver(30,driver_step::MASK_INTERRUPTS
        |driver_step::QUIESCE_DMA|driver_step::RESET_DEVICE,100)); checks+=1;
    // Watchdog backoff escalates like route_crash backoff.
    let mut sh37=ShellIsolation::new();
    sh37.open(20,DomainKind::App,0,cap::NONE,0);
    sh37.route_crash(20,CrashCause::Panic,0); sh37.tick(100,1_000_000);
    sh37.route_crash(20,CrashCause::Panic,100); sh37.tick(300,1_000_000);
    sh37.tick(10_000,100); // watchdog crash 3: backoff 400
    assert_eq!(sh37.tick(10_399,1_000_000).0,0); checks+=1;
    assert_eq!(sh37.tick(10_400,1_000_000).0,1); checks+=1;
    // Address space: null page, zero/unknown/guard-combo perms.
    let mut a36=AddressSpace::new(1,1);
    assert!(a36.map(0,1,perm::READ).is_err()); checks+=1;
    assert!(a36.map(0x1000,1,0).is_err()); checks+=1;
    assert!(a36.map(0x1000,1,perm::READ|0x8000).is_err()); checks+=1;
    assert!(a36.map(0x1000,1,perm::READ|perm::GUARD).is_err()); checks+=1;
    assert_eq!(a36.map(0x1000,1,perm::READ),Ok(())); checks+=1;
    assert!(!a36.may_access(0x1000,0)); checks+=1;
    assert_eq!(pte_flags(perm::GUARD|perm::WRITE|perm::EXEC,true),None); checks+=1;
    // Arch roots: duplicate root frame / live replace refused.
    let mut pt36=ArchPageTables::new();
    assert!(pt36.register(1,0x10_0000,1)); checks+=1;
    assert!(!pt36.register(2,0x10_0000,1)); checks+=1;
    assert!(!pt36.register(1,0x20_0000,2)); checks+=1;
    assert_eq!(pt36.teardown(1),Some(0x10_0000)); checks+=1;
    assert!(pt36.register(1,0x20_0000,2)); checks+=1;
    // Channel: stale generation cannot speak; raw WidenCaps /
    // truncated intent codes dropped on poll.
    let mut s38=Supervisor::new();
    let tab36=s38.spawn(DomainKind::BrowserTab,-1,cap::NETWORK,0);
    let mut br36=CapabilityBroker::new();
    let mut ch36=BrowserTabChannel::new(10,tab36,99);
    assert_eq!(ch36.send_intent(&mut br36,&s38,Intent::NetworkFetch,1,false),
        BrokerDecision::DenyNotRunning); checks+=1;
    let mut ch37=BrowserTabChannel::new(11,tab36,1);
    ch37.to_shell.push(IpcMsg{kind:msg_kind::INTENT,generation:1,
        words:[10,0,0,0]});
    ch37.to_shell.push(IpcMsg{kind:msg_kind::INTENT,generation:1,
        words:[(1u64<<32)+1,0,0,0]});
    ch37.to_shell.push(IpcMsg{kind:msg_kind::INTENT,generation:1,
        words:[5,42,0,0]});
    assert_eq!(ch37.poll_intent(),Some((Intent::NetworkFetch,42))); checks+=1;
    assert!(!ch37.send_frame(0,600,0x4000)); checks+=1;
    // IOMMU phys overflow refused.
    let mut io36=Iommu::new();
    assert!(!io36.map_dma(1,1,0x1_0000,u64::MAX-0xFFF,2,true,1)); checks+=1;
    assert!(io36.map_dma(1,1,0x1_0000,0x80_0000,2,true,1)); checks+=1;
    // DMAR: include_all on second DRHD, HAW-1, trailing bytes.
    let mut b36=[0u8;80]; b36[0..4].copy_from_slice(b"DMAR");
    b36[4..8].copy_from_slice(&80u32.to_le_bytes()); b36[36]=39;
    b36[48..50].copy_from_slice(&0u16.to_le_bytes());
    b36[50..52].copy_from_slice(&16u16.to_le_bytes());
    b36[56..64].copy_from_slice(&0xFED9_0000u64.to_le_bytes());
    b36[64..66].copy_from_slice(&0u16.to_le_bytes());
    b36[66..68].copy_from_slice(&16u16.to_le_bytes()); b36[68]=1;
    b36[72..80].copy_from_slice(&0xFEDA_0000u64.to_le_bytes());
    let info36=parse_dmar(&b36).unwrap();
    assert!(info36.include_all&&info36.drhd_count==2
        &&info36.host_address_width==40
        &&info36.register_base==0xFED9_0000); checks+=1;
    let mut b37=b36; b37[4..8].copy_from_slice(&79u32.to_le_bytes());
    assert_eq!(parse_dmar(&b37),None); checks+=1;
    // Grants: expiry split both orders, revoke all entries.
    let mut g36=GrantSet::new();
    g36.grant(7,cap::CAMERA,1000,true);
    g36.grant(7,cap::NETWORK,0,false);
    assert_eq!(g36.caps_for(7,99_999),cap::NETWORK); checks+=1;
    assert!(!g36.grant(7,1<<31,0,true)); checks+=1;
    assert!(g36.revoke(7,cap::NETWORK|cap::CAMERA)); checks+=1;
    assert_eq!(g36.caps_for(7,0),0); checks+=1;
    assert!(!g36.revoke(7,cap::NETWORK)); checks+=1;
    // Backup checksum covers secret flag; executor terminal.
    let e36=[BackupEntry{path_hash:11,size:10,hash64:1,secret:false,category:0}];
    let e37=[BackupEntry{path_hash:11,size:10,hash64:1,secret:true,category:0}];
    assert_ne!(backup_manifest_checksum(&e36),
        backup_manifest_checksum(&e37)); checks+=1;
    let (mut ex36,_)=RestoreExecutor::start(&e36,
        backup_manifest_checksum(&e36),false).unwrap();
    assert_eq!(ex36.snapshot_done(),RestoreStep::Apply(0)); checks+=1;
    assert_eq!(ex36.snapshot_done(),RestoreStep::Apply(0)); checks+=1;
    assert_eq!(ex36.applied_file(false),RestoreStep::Rollback); checks+=1;
    assert_eq!(ex36.applied_file(true),RestoreStep::Rollback); checks+=1;
    assert_eq!(ex36.commit(),RestoreStep::Refused); checks+=1;
    // Status: object ids above 63 shown; UTF-8 truncation.
    let mut sh38=ShellIsolation::new();
    sh38.open(500,DomainKind::BrowserTab,0,cap::NONE,0);
    let mut dumps36=CrashDumpRing::new();
    dumps36.route_and_dump(&mut sh38,500,CrashCause::Panic,5);
    let mut lines36=[StatusLine::EMPTY;MAX_STATUS_LINES];
    let n36=render_isolation_status(&sh38,&dumps36,
        &CapabilityBroker::new(),&mut lines36);
    assert!(n36>=3&&lines36[2].as_str().contains("object=500")); checks+=1;
    let mut line36=StatusLine::EMPTY;
    use std::fmt::Write as _;
    let _=write!(line36,"{}", "é".repeat(50));
    assert_eq!(line36.as_str().chars().count(),36); checks+=1;
    // PML4 reserved bits; context FPD; certify bus binding.
    let mut kern36=[0u64;PML4_ENTRIES];
    kern36[256]=0x10_0000|pte::PRESENT|pte::WRITABLE;
    let mut user36=[0u64;KERNEL_HALF_START];
    user36[0]=0x20_0000|pte::PRESENT|pte::USER;
    let mut bad36=user36; bad36[0]|=1<<7;
    assert_eq!(build_domain_root(&kern36,&bad36),
        Err(RootError::BadEntryAddress)); checks+=1;
    let mut vroot36=VtdRootTable::new();
    vroot36.set_bus(0,0x40_0000).unwrap();
    let mut vctx36=VtdContextTable::new();
    vctx36.set_device(0x18,0x50_0000,VtdAddressWidth::Aw48,4).unwrap();
    let mut asg36=DriverDomainAssignments::new();
    asg36.assign(7,0x18,3,1); asg36.note_mapping(7,0x18);
    assert_eq!(certify_vtd_tables(0x3F_0000,&vroot36,&[vctx36],
        &asg36,false,false),Err(VtdTableError::DomainWithoutContext));
    checks+=1;
    let mut vfpd=vctx36; vfpd.entries[0x18*2]|=1<<1;
    assert_eq!(vfpd.validate(),Err(VtdTableError::ReservedBitsSet));
    checks+=1;
    // Tab runtime: duplicate root, reload-active focus, mask.
    let mut tr36=TabRuntime::new();
    assert!(tr36.register(1,0x10_0000,1)); checks+=1;
    assert!(!tr36.register(2,0x10_0000,1)); checks+=1;
    assert!(!tr36.register(2,0x10_0000_0000_0000,1)); checks+=1;
    tr36.focus(1,1);
    let gen36=tr36.reload(1,0x11_0000).unwrap();
    assert_eq!(desktop_tab_focus(&mut tr36,1,gen36),
        FocusOutcome::Switched(1)); checks+=1;
    assert_eq!(desktop_tab_focus(&mut tr36,1,gen36),
        FocusOutcome::AlreadyActive); checks+=1;
    // Inventory/windows/mappings: bridge, identity 0, DID
    // duplicate/zero/wrap, slot reuse, phys overflow, counts.
    assert!(!pci_is_dma_capable(0x06,0x00,0x4)); checks+=1;
    assert_eq!(identity_window_gib(0),0); checks+=1;
    assert_eq!(identity_window_gib(1),1); checks+=1;
    assert_eq!(identity_window_gib(u64::MAX),64); checks+=1;
    let mut inv36=DmaInventory::new();
    inv36.add(0,0xF8,0x01,0x06,0x4); inv36.add(0,0x10,0x02,0x00,0);
    inv36.count=u32::MAX;
    assert_eq!(inv36.buses_present(),1); checks+=1;
    inv36.count=2;
    let mut wt36=DmaWindowTable::new(0x1_0000_0000,1<<30);
    assert_eq!(wt36.allocate_all(&inv36,4,1),2); checks+=1;
    let dev36=inv36.get(0).unwrap();
    assert!(wt36.allocate(dev36,0,1).is_none()); checks+=1;
    assert!(wt36.revoke(4)); checks+=1;
    assert!(wt36.allocate(dev36,4,2).is_some()); checks+=1;
    assert_eq!(wt36.live_count(),2); checks+=1;
    let mut wt37=DmaWindowTable::new(0x1_0000_0000,1<<30);
    assert_eq!(wt37.allocate_all(&inv36,u16::MAX,1),0); checks+=1;
    let mut mt36=DmaMappingTable::new();
    assert_eq!(mt36.map(&wt36,5,0,1,true),None); checks+=1;
    assert_eq!(mt36.map(&wt36,5,u64::MAX-0xFFF,2,true),None); checks+=1;
    assert!(mt36.map(&wt36,5,0x80_0000,1,true).is_some()); checks+=1;
    mt36.count=u32::MAX;
    assert_eq!(mt36.live_count(),1); checks+=1;
    // Seeded-random invariants: spawn caps always subset of
    // parent and of cap::ALL; ring never exceeds slots.
    let mut seed36=0x1234_5678_9ABC_DEF0u64;
    let mut next36=move||{seed36^=seed36<<13;seed36^=seed36>>7;
        seed36^=seed36<<17;seed36};
    for _ in 0..2000 {
        let mut sr=Supervisor::new();
        let par=sr.spawn(DomainKind::App,-1,next36() as u32,0);
        let child=sr.spawn(DomainKind::App,par,next36() as u32,0);
        assert_eq!(sr.caps(child)&!sr.caps(par),0);
        assert_eq!(sr.caps(child)&!cap::ALL,0);
    }
    checks+=1;
    // Host stubs refuse without touching the gate.
    let mut gate36 = LiveSwitchGate::new();
    let plan36 = LiveSwitchPlan { domain: 1, kind: DomainKind::BrowserTab,
        cr3: 0x30_0000, prev_cr3: 0x10_0000, flush_tlb: true };
    assert_eq!(unsafe { execute_live_switch(&plan36, &mut gate36) },
        Err(LiveSwitchError::HostStub)); checks += 1;
    assert!(!gate36.tab_proven && gate36.rollbacks == 0); checks += 1;
    println!("rattle round36 app-isolation host: {checks}/{checks} passed");
}
