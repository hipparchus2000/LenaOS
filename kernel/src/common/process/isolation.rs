// LENAOS-LINK: 542ee481-9099-59c5-a5d3-7f77efb7e9e0 component=app-isolation area=app-isolation
//! App isolation supervisor core (Jeff, 20 Dec 2026 pipeline).
//!
//! First slice: the pure policy core that decides what happens when
//! an isolated domain crashes, hangs, or asks for a capability.
//! Domains are the unit of panic containment: each browser tab, each
//! app, each system webapp and (later) each driver server runs in
//! its own domain, so a panic kills that domain only — never the
//! desktop, never a sibling tab.
//!
//! This module is deliberately mechanism-free: no allocation, no
//! arch code, no IPC. The mechanism (separate address spaces /
//! userspace servers, shared-memory rings, capability broker) calls
//! into this policy; the policy is what the differential tests pin,
//! mirrored in LenaOS-Rattle `components/app-isolation`.
//!
//! Rules:
//! - A crashed browser tab is never auto-restarted into a crash
//!   loop: the shell shows a crash page, user reloads.
//! - Apps/system webapps/drivers restart with exponential backoff,
//!   at most MAX_RESTARTS inside RESTART_WINDOW_TICKS, then the
//!   domain is quarantined until the user/supervisor resets it.
//! - A domain that stops heartbeating past the watchdog timeout is
//!   treated as crashed (hang containment).
//! - Capabilities are a mask granted at spawn; a domain can never
//!   widen its own mask, and children inherit a subset only.

pub const MAX_DOMAINS: usize = 64;
pub const MAX_RESTARTS: u32 = 3;
/// Ticks are scheduler ticks; window is nominal (policy only).
pub const RESTART_WINDOW_TICKS: u64 = 60_000;
pub const BACKOFF_BASE_TICKS: u64 = 100;

pub mod cap {
    pub const NONE: u32 = 0;
    pub const NETWORK: u32 = 1 << 0;
    pub const FILES_OWN: u32 = 1 << 1;
    pub const FILES_GRANTED: u32 = 1 << 2;
    pub const CAMERA: u32 = 1 << 3;
    pub const MICROPHONE: u32 = 1 << 4;
    pub const NOTIFY: u32 = 1 << 5;
    pub const DEVICE: u32 = 1 << 6;
    pub const SETTINGS: u32 = 1 << 7;
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DomainKind {
    BrowserTab,
    App,
    SystemWebApp,
    Driver,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DomainState {
    Empty,
    Running,
    RestartWait,
    Quarantined,
    Stopped,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CrashCause {
    Panic,
    Fault,
    WatchdogHang,
    CleanExit,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Action {
    None,
    /// Shell shows a crash page for this tab; user reloads.
    ShowCrashPage,
    /// Restart the domain no earlier than this tick.
    RestartAt(u64),
    /// Restart budget exhausted; stays down until reset.
    Quarantine,
}

#[derive(Debug, Clone, Copy)]
pub struct Domain {
    pub kind: DomainKind,
    pub state: DomainState,
    pub parent: i32,
    pub caps: u32,
    pub generation: u32,
    pub restarts_in_window: u32,
    pub window_start: u64,
    pub last_heartbeat: u64,
    pub last_crash: Option<CrashCause>,
}

impl Domain {
    const EMPTY: Self = Self {
        kind: DomainKind::App,
        state: DomainState::Empty,
        parent: -1,
        caps: cap::NONE,
        generation: 0,
        restarts_in_window: 0,
        window_start: 0,
        last_heartbeat: 0,
        last_crash: None,
    };
}

pub struct Supervisor {
    domains: [Domain; MAX_DOMAINS],
}

impl Supervisor {
    pub const fn new() -> Self {
        Self { domains: [Domain::EMPTY; MAX_DOMAINS] }
    }

    /// Spawn a domain. `parent` is a domain id or -1. A child's
    /// capability mask is clamped to the parent's (subset only);
    /// a root domain gets exactly what the shell grants.
    /// Returns the domain id, or -1 when the table is full or the
    /// parent does not exist.
    pub fn spawn(&mut self, kind: DomainKind, parent: i32, caps: u32, now: u64) -> i32 {
        let granted = if parent >= 0 {
            match self.domains.get(parent as usize) {
                Some(p) if p.state != DomainState::Empty => caps & p.caps,
                _ => return -1,
            }
        } else {
            caps
        };
        for (i, d) in self.domains.iter_mut().enumerate() {
            if d.state == DomainState::Empty || d.state == DomainState::Stopped {
                *d = Domain {
                    kind,
                    state: DomainState::Running,
                    parent,
                    caps: granted,
                    generation: 1,
                    restarts_in_window: 0,
                    window_start: now,
                    last_heartbeat: now,
                    last_crash: None,
                };
                return i as i32;
            }
        }
        -1
    }

    pub fn state(&self, id: i32) -> Option<DomainState> {
        self.domains.get(id as usize).map(|d| d.state)
    }

    pub fn caps(&self, id: i32) -> u32 {
        self.domains.get(id as usize).map(|d| d.caps).unwrap_or(0)
    }

    pub fn generation(&self, id: i32) -> u32 {
        self.domains.get(id as usize).map(|d| d.generation).unwrap_or(0)
    }

    pub fn may(&self, id: i32, capability: u32) -> bool {
        match self.domains.get(id as usize) {
            Some(d) => d.state == DomainState::Running && (d.caps & capability) == capability,
            None => false,
        }
    }

    pub fn heartbeat(&mut self, id: i32, now: u64) {
        if let Some(d) = self.domains.get_mut(id as usize) {
            if d.state == DomainState::Running {
                d.last_heartbeat = now;
            }
        }
    }

    /// The containment decision. Only this domain changes state;
    /// siblings, parent and shell are untouched by construction.
    pub fn on_crash(&mut self, id: i32, cause: CrashCause, now: u64) -> Action {
        let d = match self.domains.get_mut(id as usize) {
            Some(d) if d.state == DomainState::Running => d,
            _ => return Action::None,
        };
        d.last_crash = Some(cause);
        if cause == CrashCause::CleanExit {
            d.state = DomainState::Stopped;
            return Action::None;
        }
        if d.kind == DomainKind::BrowserTab {
            d.state = DomainState::Stopped;
            return Action::ShowCrashPage;
        }
        if now.saturating_sub(d.window_start) >= RESTART_WINDOW_TICKS {
            d.window_start = now;
            d.restarts_in_window = 0;
        }
        if d.restarts_in_window >= MAX_RESTARTS {
            d.state = DomainState::Quarantined;
            return Action::Quarantine;
        }
        let backoff = BACKOFF_BASE_TICKS << d.restarts_in_window.min(10);
        d.restarts_in_window += 1;
        d.state = DomainState::RestartWait;
        Action::RestartAt(now.saturating_add(backoff))
    }

    /// Mechanism calls this when a RestartAt tick arrives.
    pub fn restart(&mut self, id: i32, now: u64) -> bool {
        match self.domains.get_mut(id as usize) {
            Some(d) if d.state == DomainState::RestartWait => {
                d.state = DomainState::Running;
                d.generation = d.generation.saturating_add(1);
                d.last_heartbeat = now;
                true
            }
            _ => false,
        }
    }

    /// User/supervisor reset of a quarantined domain.
    pub fn reset_quarantine(&mut self, id: i32, now: u64) -> bool {
        match self.domains.get_mut(id as usize) {
            Some(d) if d.state == DomainState::Quarantined => {
                d.state = DomainState::Running;
                d.restarts_in_window = 0;
                d.window_start = now;
                d.generation = d.generation.saturating_add(1);
                d.last_heartbeat = now;
                true
            }
            _ => false,
        }
    }

    pub fn stop(&mut self, id: i32) {
        if let Some(d) = self.domains.get_mut(id as usize) {
            if d.state != DomainState::Empty {
                d.state = DomainState::Stopped;
            }
        }
    }

    /// Watchdog sweep: running domains silent past `timeout` ticks
    /// are crashed with WatchdogHang. Returns how many were hit;
    /// each hit goes through the same containment decision.
    pub fn watchdog_sweep(&mut self, now: u64, timeout: u64) -> u32 {
        let mut hit = 0;
        for i in 0..MAX_DOMAINS {
            let d = &self.domains[i];
            if d.state == DomainState::Running
                && now.saturating_sub(d.last_heartbeat) > timeout
            {
                self.on_crash(i as i32, CrashCause::WatchdogHang, now);
                hit += 1;
            }
        }
        hit
    }

    pub fn running_count(&self) -> u32 {
        self.domains.iter().filter(|d| d.state == DomainState::Running).count() as u32
    }
}


// ---- Slice 2: shell integration (20 Dec 2026 pipeline) ----
// The shell owns windows/tabs; each shell object is bound to one
// isolation domain. Panics route by shell object id, never by
// guessing: a tab panic becomes that tab's crash page, an app panic
// schedules that app's restart timer, a driver panic additionally
// requires device reset + DMA quiesce before restart. tick() is
// the restart timer the shell/scheduler calls every frame/tick.

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ShellEvent {
    None,
    CrashPage { object: u32 },
    RestartScheduled { object: u32, at: u64 },
    Quarantined { object: u32 },
    Restarted { object: u32 },
}

#[derive(Debug, Clone, Copy)]
pub struct CrashPage {
    pub object: u32,
    pub cause: CrashCause,
    pub can_reload: bool,
}

#[derive(Debug, Clone, Copy)]
struct Binding {
    used: bool,
    object: u32,
    domain: i32,
    kind: DomainKind,
    crash_page: bool,
    restart_at: Option<u64>,
    quarantined: bool,
    last_cause: Option<CrashCause>,
}

impl Binding {
    const EMPTY: Self = Self {
        used: false, object: 0, domain: -1, kind: DomainKind::App,
        crash_page: false, restart_at: None, quarantined: false,
        last_cause: None,
    };
}

pub struct ShellIsolation {
    pub supervisor: Supervisor,
    bindings: [Binding; MAX_DOMAINS],
}

impl ShellIsolation {
    pub const fn new() -> Self {
        Self { supervisor: Supervisor::new(), bindings: [Binding::EMPTY; MAX_DOMAINS] }
    }

    fn binding(&self, object: u32) -> Option<&Binding> {
        self.bindings.iter().find(|b| b.used && b.object == object)
    }
    fn binding_mut(&mut self, object: u32) -> Option<&mut Binding> {
        self.bindings.iter_mut().find(|b| b.used && b.object == object)
    }
    pub fn domain_of(&self, object: u32) -> i32 {
        self.binding(object).map(|b| b.domain).unwrap_or(-1)
    }

    /// Open a tab/app/system-webapp/driver in its own domain.
    /// parent_object 0 = shell root. Duplicate object ids refused.
    pub fn open(&mut self, object: u32, kind: DomainKind, parent_object: u32, caps: u32, now: u64) -> bool {
        if object == 0 || self.binding(object).is_some() { return false; }
        let parent = if parent_object == 0 { -1 } else { self.domain_of(parent_object) };
        if parent_object != 0 && parent < 0 { return false; }
        let domain = self.supervisor.spawn(kind, parent, caps, now);
        if domain < 0 { return false; }
        for b in self.bindings.iter_mut() {
            if !b.used {
                *b = Binding { used: true, object, domain, kind,
                    crash_page: false, restart_at: None,
                    quarantined: false, last_cause: None };
                return true;
            }
        }
        self.supervisor.stop(domain);
        false
    }

    pub fn close(&mut self, object: u32) {
        if let Some(b) = self.binding_mut(object) {
            let d = b.domain;
            *b = Binding::EMPTY;
            self.supervisor.stop(d);
        }
    }

    pub fn heartbeat(&mut self, object: u32, now: u64) {
        let d = self.domain_of(object);
        if d >= 0 { self.supervisor.heartbeat(d, now); }
    }

    /// Panic/fault routing entry point: mechanism reports the shell
    /// object that died; only that object's state changes.
    pub fn route_crash(&mut self, object: u32, cause: CrashCause, now: u64) -> ShellEvent {
        let domain = self.domain_of(object);
        if domain < 0 { return ShellEvent::None; }
        match self.supervisor.on_crash(domain, cause, now) {
            Action::ShowCrashPage => {
                if let Some(b) = self.binding_mut(object) {
                    b.crash_page = true; b.last_cause = Some(cause);
                }
                ShellEvent::CrashPage { object }
            }
            Action::RestartAt(at) => {
                if let Some(b) = self.binding_mut(object) {
                    b.restart_at = Some(at); b.last_cause = Some(cause);
                }
                ShellEvent::RestartScheduled { object, at }
            }
            Action::Quarantine => {
                if let Some(b) = self.binding_mut(object) {
                    b.quarantined = true; b.restart_at = None;
                    b.last_cause = Some(cause);
                }
                ShellEvent::Quarantined { object }
            }
            Action::None => ShellEvent::None,
        }
    }

    pub fn crash_page(&self, object: u32) -> Option<CrashPage> {
        self.binding(object).filter(|b| b.crash_page).map(|b| CrashPage {
            object, cause: b.last_cause.unwrap_or(CrashCause::Panic),
            can_reload: true,
        })
    }

    /// User pressed Reload on a crash page: fresh domain generation
    /// for the same tab object, crash page cleared.
    pub fn reload_tab(&mut self, object: u32, now: u64) -> bool {
        let (kind, caps) = match self.binding(object) {
            Some(b) if b.crash_page => (b.kind, self.supervisor.caps(b.domain)),
            _ => return false,
        };
        let old = self.domain_of(object);
        self.supervisor.stop(old);
        let domain = self.supervisor.spawn(kind, -1, caps, now);
        if domain < 0 { return false; }
        if let Some(b) = self.binding_mut(object) {
            b.domain = domain; b.crash_page = false; b.last_cause = None;
        }
        true
    }

    pub fn reset_quarantined(&mut self, object: u32, now: u64) -> bool {
        let d = self.domain_of(object);
        if d >= 0 && self.supervisor.reset_quarantine(d, now) {
            if let Some(b) = self.binding_mut(object) { b.quarantined = false; }
            true
        } else { false }
    }

    /// Restart timer + watchdog, called by shell each tick/frame.
    /// Returns objects restarted this tick (due timers fired).
    pub fn tick(&mut self, now: u64, watchdog_timeout: u64) -> (u32, [u32; MAX_DOMAINS]) {
        // Watchdog hits route through same containment; collect first.
        let mut hung = [0u32; MAX_DOMAINS];
        let mut hung_n = 0;
        for b in self.bindings.iter() {
            if b.used && self.supervisor.state(b.domain) == Some(DomainState::Running) {
                hung[hung_n] = b.object; hung_n += 1;
            }
        }
        let before: [Option<DomainState>; MAX_DOMAINS] =
            core::array::from_fn(|i| self.supervisor.state(i as i32));
        self.supervisor.watchdog_sweep(now, watchdog_timeout);
        for &object in hung.iter().take(hung_n) {
            let d = self.domain_of(object);
            if d >= 0 && before[d as usize] == Some(DomainState::Running)
                && self.supervisor.state(d) != Some(DomainState::Running) {
                // Re-derive shell event from new state.
                match self.supervisor.state(d) {
                    Some(DomainState::Stopped) => {
                        if let Some(b) = self.binding_mut(object) {
                            if b.kind == DomainKind::BrowserTab {
                                b.crash_page = true;
                                b.last_cause = Some(CrashCause::WatchdogHang);
                            }
                        }
                    }
                    Some(DomainState::RestartWait) => {
                        if let Some(b) = self.binding_mut(object) {
                            if b.restart_at.is_none() {
                                b.restart_at = Some(now + BACKOFF_BASE_TICKS);
                            }
                            b.last_cause = Some(CrashCause::WatchdogHang);
                        }
                    }
                    Some(DomainState::Quarantined) => {
                        if let Some(b) = self.binding_mut(object) {
                            b.quarantined = true;
                            b.last_cause = Some(CrashCause::WatchdogHang);
                        }
                    }
                    _ => {}
                }
            }
        }
        let mut restarted = [0u32; MAX_DOMAINS];
        let mut n = 0;
        for i in 0..MAX_DOMAINS {
            let b = self.bindings[i];
            if b.used {
                if let Some(at) = b.restart_at {
                    if now >= at && self.supervisor.restart(b.domain, now) {
                        self.bindings[i].restart_at = None;
                        restarted[n] = b.object; n += 1;
                    }
                }
            }
        }
        (n as u32, restarted)
    }
}

// ---- Driver isolation design slice ----
// Restartable userspace driver servers, riskiest first. Recovery
// order is fixed: mask interrupts, quiesce DMA (IOMMU revoke),
// reset device, then restart domain, then re-grant DMA windows.
// A driver may never restart with live DMA from its old generation.

pub mod driver_step {
    pub const MASK_INTERRUPTS: u32 = 1 << 0;
    pub const QUIESCE_DMA: u32 = 1 << 1;
    pub const RESET_DEVICE: u32 = 1 << 2;
    pub const RESTART_DOMAIN: u32 = 1 << 3;
    pub const REGRANT_DMA: u32 = 1 << 4;
    pub const UNMASK_INTERRUPTS: u32 = 1 << 5;
    pub const ALL: u32 = MASK_INTERRUPTS | QUIESCE_DMA | RESET_DEVICE
        | RESTART_DOMAIN | REGRANT_DMA | UNMASK_INTERRUPTS;
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DriverRecovery {
    pub steps: u32,
    pub generation: u32,
}

pub fn plan_driver_recovery(cause: CrashCause, generation: u32) -> DriverRecovery {
    let steps = match cause {
        CrashCause::CleanExit => driver_step::MASK_INTERRUPTS | driver_step::QUIESCE_DMA,
        _ => driver_step::ALL,
    };
    DriverRecovery { steps, generation: generation.saturating_add(1) }
}

/// True only when every pre-restart step is done; mechanism must
/// not restart a driver domain while old DMA may still write.
pub fn driver_may_restart(done_steps: u32) -> bool {
    let pre = driver_step::MASK_INTERRUPTS | driver_step::QUIESCE_DMA
        | driver_step::RESET_DEVICE;
    (done_steps & pre) == pre
}

// ---- Slice 3: address spaces, IPC rings, capability broker ----
// Mechanism core (20 Dec 2026 pipeline). Still pure/no-alloc so
// Rust and Rattle stay identical and differential-testable; arch
// page-table/IPC code calls in. Invariants pinned:
// - W^X: a region is never writable+executable; overlaps and
//   unaligned/zero regions refused; access checked per region.
// - IPC rings are bounded, generation-tagged: after a peer crash/
//   restart, stale-generation messages are dropped, never delivered
//   to the new generation. Full ring refuses (backpressure), the
//   sender batches/retries; no unbounded queue anywhere.
// - Capability broker: privileged intents only with the matching
//   cap; dangerous intents also need user confirmation; a domain
//   can never widen its own mask through the broker.

pub mod perm {
    pub const READ: u32 = 1 << 0;
    pub const WRITE: u32 = 1 << 1;
    pub const EXEC: u32 = 1 << 2;
    pub const GUARD: u32 = 1 << 3;
}

pub const PAGE: u64 = 4096;
pub const MAX_REGIONS: usize = 32;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Region {
    pub base: u64,
    pub pages: u64,
    pub perms: u32,
}

impl Region {
    const EMPTY: Self = Self { base: 0, pages: 0, perms: 0 };
    pub fn end(&self) -> u64 { self.base.saturating_add(self.pages.saturating_mul(PAGE)) }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MapError { Unaligned, ZeroPages, WriteExec, Overlap, Full, Overflow }

pub struct AddressSpace {
    pub domain: i32,
    pub generation: u32,
    regions: [Region; MAX_REGIONS],
    count: usize,
}

impl AddressSpace {
    pub const fn new(domain: i32, generation: u32) -> Self {
        Self { domain, generation, regions: [Region::EMPTY; MAX_REGIONS], count: 0 }
    }
    pub fn region_count(&self) -> usize { self.count }

    pub fn map(&mut self, base: u64, pages: u64, perms: u32) -> Result<(), MapError> {
        if base % PAGE != 0 { return Err(MapError::Unaligned); }
        if pages == 0 { return Err(MapError::ZeroPages); }
        if perms & perm::WRITE != 0 && perms & perm::EXEC != 0 {
            return Err(MapError::WriteExec);
        }
        let end = base.checked_add(pages.checked_mul(PAGE).ok_or(MapError::Overflow)?)
            .ok_or(MapError::Overflow)?;
        for r in self.regions.iter().take(self.count) {
            if base < r.end() && r.base < end { return Err(MapError::Overlap); }
        }
        if self.count >= MAX_REGIONS { return Err(MapError::Full); }
        self.regions[self.count] = Region { base, pages, perms };
        self.count += 1;
        Ok(())
    }

    /// Guard page: mapped, no access; touching it faults to the
    /// supervisor as that domain's crash, nobody else's.
    pub fn map_guard(&mut self, base: u64) -> Result<(), MapError> {
        self.map(base, 1, perm::GUARD)
    }

    pub fn unmap(&mut self, base: u64) -> bool {
        for i in 0..self.count {
            if self.regions[i].base == base {
                self.count -= 1;
                self.regions[i] = self.regions[self.count];
                self.regions[self.count] = Region::EMPTY;
                return true;
            }
        }
        false
    }

    /// Access check the fault handler uses: true only inside a
    /// region granting every requested perm; guard never grants.
    pub fn may_access(&self, addr: u64, want: u32) -> bool {
        if want & perm::GUARD != 0 { return false; }
        self.regions.iter().take(self.count).any(|r| {
            r.perms & perm::GUARD == 0 && addr >= r.base && addr < r.end()
                && (r.perms & want) == want
        })
    }

    /// New generation after restart: old mappings are gone, the
    /// mechanism rebuilds from the domain image. Nothing leaks
    /// across generations.
    pub fn reset_for_generation(&mut self, generation: u32) {
        self.generation = generation;
        self.count = 0;
        self.regions = [Region::EMPTY; MAX_REGIONS];
    }
}

pub const RING_SLOTS: usize = 16;
pub const MSG_WORDS: usize = 4;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IpcMsg {
    pub kind: u32,
    pub generation: u32,
    pub words: [u64; MSG_WORDS],
}

impl IpcMsg {
    pub const EMPTY: Self = Self { kind: 0, generation: 0, words: [0; MSG_WORDS] };
}

/// Bounded single-producer/single-consumer ring between two domains
/// (frame/input/intent batching). Generation is the peer domain's;
/// bump it on peer restart and stale messages drop on pop.
pub struct IpcRing {
    slots: [IpcMsg; RING_SLOTS],
    head: usize,
    tail: usize,
    len: usize,
    pub generation: u32,
    pub dropped_stale: u32,
}

impl IpcRing {
    pub const fn new(generation: u32) -> Self {
        Self { slots: [IpcMsg::EMPTY; RING_SLOTS], head: 0, tail: 0,
               len: 0, generation, dropped_stale: 0 }
    }
    pub fn len(&self) -> usize { self.len }
    pub fn is_full(&self) -> bool { self.len >= RING_SLOTS }

    /// False = full (backpressure) or wrong generation. Never blocks,
    /// never grows.
    pub fn push(&mut self, msg: IpcMsg) -> bool {
        if msg.generation != self.generation || self.is_full() { return false; }
        self.slots[self.tail] = msg;
        self.tail = (self.tail + 1) % RING_SLOTS;
        self.len += 1;
        true
    }

    pub fn pop(&mut self) -> Option<IpcMsg> {
        while self.len > 0 {
            let msg = self.slots[self.head];
            self.head = (self.head + 1) % RING_SLOTS;
            self.len -= 1;
            if msg.generation != self.generation {
                self.dropped_stale = self.dropped_stale.saturating_add(1);
                continue;
            }
            return Some(msg);
        }
        None
    }

    /// Peer restarted: adopt its new generation. Queued old messages
    /// stay queued only to be counted/dropped on pop.
    pub fn peer_restarted(&mut self, generation: u32) {
        self.generation = generation;
    }

    /// Drain up to `max` messages into `out` (batching); returns count.
    pub fn drain(&mut self, out: &mut [IpcMsg], max: usize) -> usize {
        let mut n = 0;
        while n < max && n < out.len() {
            match self.pop() {
                Some(m) => { out[n] = m; n += 1; }
                None => break,
            }
        }
        n
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Intent {
    SettingsGet,
    SettingsSet,
    FilesOpenOwn,
    FilesOpenGranted,
    NetworkFetch,
    CameraUse,
    MicrophoneUse,
    Notify,
    DeviceControl,
    /// Asking the broker to widen own caps: always refused.
    WidenCaps,
}

impl Intent {
    pub fn required_cap(&self) -> u32 {
        match self {
            Intent::SettingsGet | Intent::SettingsSet => cap::SETTINGS,
            Intent::FilesOpenOwn => cap::FILES_OWN,
            Intent::FilesOpenGranted => cap::FILES_GRANTED,
            Intent::NetworkFetch => cap::NETWORK,
            Intent::CameraUse => cap::CAMERA,
            Intent::MicrophoneUse => cap::MICROPHONE,
            Intent::Notify => cap::NOTIFY,
            Intent::DeviceControl => cap::DEVICE,
            Intent::WidenCaps => u32::MAX,
        }
    }
    /// Dangerous intents need explicit user confirmation (PIN/prompt)
    /// on top of the capability.
    pub fn dangerous(&self) -> bool {
        matches!(self, Intent::SettingsSet | Intent::DeviceControl
                 | Intent::CameraUse | Intent::MicrophoneUse)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BrokerDecision {
    Allow,
    DenyNoCap,
    DenyNeedsConfirm,
    DenySelfWiden,
    DenyNotRunning,
}

pub struct CapabilityBroker {
    pub allowed: u32,
    pub denied: u32,
}

impl CapabilityBroker {
    pub const fn new() -> Self { Self { allowed: 0, denied: 0 } }

    /// The only door to privileged operations. `confirmed` is the
    /// shell's user-confirmation result for dangerous intents.
    pub fn decide(&mut self, sup: &Supervisor, domain: i32,
                  intent: Intent, confirmed: bool) -> BrokerDecision {
        let d = if intent == Intent::WidenCaps {
            BrokerDecision::DenySelfWiden
        } else if sup.state(domain) != Some(DomainState::Running) {
            BrokerDecision::DenyNotRunning
        } else if !sup.may(domain, intent.required_cap()) {
            BrokerDecision::DenyNoCap
        } else if intent.dangerous() && !confirmed {
            BrokerDecision::DenyNeedsConfirm
        } else {
            BrokerDecision::Allow
        };
        if d == BrokerDecision::Allow {
            self.allowed = self.allowed.saturating_add(1);
        } else {
            self.denied = self.denied.saturating_add(1);
        }
        d
    }
}

// ---- Slice 4: supervisor crash dumps ----
// Bounded dump ring the supervisor fills on every non-clean crash:
// enough to diagnose (domain/kind/cause/generation/tick/restarts)
// with GUID linkage, never unbounded, oldest overwritten and the
// overwrite counted. Dumps are data for the shell/Tasks UI and the
// folder-model crash-dump folders; collecting one never restarts
// or otherwise touches the crashed domain.

pub const MAX_DUMPS: usize = 32;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CrashDump {
    pub seq: u64,
    pub domain: i32,
    pub object: u32,
    pub kind: DomainKind,
    pub cause: CrashCause,
    pub generation: u32,
    pub tick: u64,
    pub restarts_in_window: u32,
    pub action: Action,
}

impl CrashDump {
    const EMPTY: Self = Self {
        seq: 0, domain: -1, object: 0, kind: DomainKind::App,
        cause: CrashCause::CleanExit, generation: 0, tick: 0,
        restarts_in_window: 0, action: Action::None,
    };
}

pub struct CrashDumpRing {
    dumps: [CrashDump; MAX_DUMPS],
    next: usize,
    total: u64,
    pub overwritten: u64,
}

impl CrashDumpRing {
    pub const fn new() -> Self {
        Self { dumps: [CrashDump::EMPTY; MAX_DUMPS], next: 0,
               total: 0, overwritten: 0 }
    }
    pub fn total(&self) -> u64 { self.total }
    pub fn stored(&self) -> usize {
        if self.total >= MAX_DUMPS as u64 { MAX_DUMPS } else { self.total as usize }
    }

    /// Record a crash. Clean exits are not dumps. Returns seq, or
    /// 0 when not recorded.
    pub fn record(&mut self, domain: i32, object: u32, kind: DomainKind,
                  cause: CrashCause, generation: u32, tick: u64,
                  restarts_in_window: u32, action: Action) -> u64 {
        if cause == CrashCause::CleanExit { return 0; }
        self.total = self.total.saturating_add(1);
        if self.total > MAX_DUMPS as u64 {
            self.overwritten = self.overwritten.saturating_add(1);
        }
        let seq = self.total;
        self.dumps[self.next] = CrashDump {
            seq, domain, object, kind, cause, generation, tick,
            restarts_in_window, action,
        };
        self.next = (self.next + 1) % MAX_DUMPS;
        seq
    }

    /// Newest dump for a shell object, if any.
    pub fn latest_for_object(&self, object: u32) -> Option<CrashDump> {
        self.dumps.iter().take(self.stored())
            .filter(|d| d.object == object && d.seq > 0)
            .max_by_key(|d| d.seq).copied()
    }

    pub fn count_for_object(&self, object: u32) -> u32 {
        self.dumps.iter().take(self.stored())
            .filter(|d| d.object == object && d.seq > 0).count() as u32
    }

    /// Supervisor hook: route a shell crash and dump it in one step,
    /// so no crash path can skip the dump.
    pub fn route_and_dump(&mut self, shell: &mut ShellIsolation,
                          object: u32, cause: CrashCause, now: u64) -> ShellEvent {
        let domain = shell.domain_of(object);
        let (kind, generation, restarts) = if domain >= 0 {
            let d = shell.supervisor.domains[domain as usize];
            (d.kind, d.generation, d.restarts_in_window)
        } else {
            (DomainKind::App, 0, 0)
        };
        let event = shell.route_crash(object, cause, now);
        let action = match event {
            ShellEvent::CrashPage { .. } => Action::ShowCrashPage,
            ShellEvent::RestartScheduled { at, .. } => Action::RestartAt(at),
            ShellEvent::Quarantined { .. } => Action::Quarantine,
            _ => Action::None,
        };
        if domain >= 0 && event != ShellEvent::None {
            self.record(domain, object, kind, cause, generation, now,
                        restarts, action);
        }
        event
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tab_crash_shows_crash_page_sibling_untouched() {
        let mut s = Supervisor::new();
        let a = s.spawn(DomainKind::BrowserTab, -1, cap::NETWORK, 0);
        let b = s.spawn(DomainKind::BrowserTab, -1, cap::NETWORK, 0);
        assert_eq!(s.on_crash(a, CrashCause::Panic, 10), Action::ShowCrashPage);
        assert_eq!(s.state(a), Some(DomainState::Stopped));
        assert_eq!(s.state(b), Some(DomainState::Running));
    }

    #[test]
    fn app_restarts_with_backoff_then_quarantines() {
        let mut s = Supervisor::new();
        let app = s.spawn(DomainKind::App, -1, cap::FILES_OWN, 0);
        assert_eq!(s.on_crash(app, CrashCause::Panic, 0), Action::RestartAt(100));
        assert!(s.restart(app, 100));
        assert_eq!(s.on_crash(app, CrashCause::Fault, 100), Action::RestartAt(300));
        assert!(s.restart(app, 300));
        assert_eq!(s.on_crash(app, CrashCause::Panic, 300), Action::RestartAt(700));
        assert!(s.restart(app, 700));
        assert_eq!(s.on_crash(app, CrashCause::Panic, 700), Action::Quarantine);
        assert_eq!(s.state(app), Some(DomainState::Quarantined));
        assert!(s.reset_quarantine(app, 800));
        assert_eq!(s.state(app), Some(DomainState::Running));
        assert_eq!(s.generation(app), 5);
    }

    #[test]
    fn restart_window_resets_budget() {
        let mut s = Supervisor::new();
        let app = s.spawn(DomainKind::Driver, -1, cap::DEVICE, 0);
        for t in [0u64, 100, 300] {
            s.on_crash(app, CrashCause::Panic, t);
            assert!(s.restart(app, t + 100));
        }
        // Long healthy run: next crash is outside the window.
        assert_eq!(
            s.on_crash(app, CrashCause::Panic, RESTART_WINDOW_TICKS + 1),
            Action::RestartAt(RESTART_WINDOW_TICKS + 101)
        );
    }

    #[test]
    fn child_caps_are_subset_of_parent() {
        let mut s = Supervisor::new();
        let parent = s.spawn(DomainKind::App, -1, cap::NETWORK | cap::FILES_OWN, 0);
        let child = s.spawn(
            DomainKind::BrowserTab,
            parent,
            cap::NETWORK | cap::CAMERA | cap::SETTINGS,
            0,
        );
        assert_eq!(s.caps(child), cap::NETWORK);
        assert!(s.may(child, cap::NETWORK));
        assert!(!s.may(child, cap::CAMERA));
        assert_eq!(s.spawn(DomainKind::App, 999, cap::NONE, 0), -1);
    }

    #[test]
    fn watchdog_hang_is_contained() {
        let mut s = Supervisor::new();
        let app = s.spawn(DomainKind::App, -1, cap::NONE, 0);
        let tab = s.spawn(DomainKind::BrowserTab, -1, cap::NONE, 0);
        s.heartbeat(tab, 9_000);
        assert_eq!(s.watchdog_sweep(10_000, 5_000), 1);
        assert_eq!(s.state(app), Some(DomainState::RestartWait));
        assert_eq!(s.state(tab), Some(DomainState::Running));
    }

    #[test]
    fn clean_exit_and_double_crash_are_noops() {
        let mut s = Supervisor::new();
        let app = s.spawn(DomainKind::App, -1, cap::NONE, 0);
        assert_eq!(s.on_crash(app, CrashCause::CleanExit, 5), Action::None);
        assert_eq!(s.on_crash(app, CrashCause::Panic, 6), Action::None);
        assert_eq!(s.running_count(), 0);
    }

    #[test]
    fn shell_tab_panic_crash_page_reload() {
        let mut sh = ShellIsolation::new();
        assert!(sh.open(10, DomainKind::BrowserTab, 0, cap::NETWORK, 0));
        assert!(sh.open(11, DomainKind::BrowserTab, 0, cap::NETWORK, 0));
        assert!(!sh.open(10, DomainKind::App, 0, cap::NONE, 0));
        assert_eq!(sh.route_crash(10, CrashCause::Panic, 5), ShellEvent::CrashPage { object: 10 });
        let page = sh.crash_page(10).unwrap();
        assert!(page.can_reload && page.cause == CrashCause::Panic);
        assert!(sh.crash_page(11).is_none());
        assert!(sh.reload_tab(10, 6));
        assert!(sh.crash_page(10).is_none());
    }

    #[test]
    fn shell_app_restart_timer_and_quarantine() {
        let mut sh = ShellIsolation::new();
        assert!(sh.open(20, DomainKind::App, 0, cap::FILES_OWN, 0));
        assert_eq!(sh.route_crash(20, CrashCause::Panic, 0),
                   ShellEvent::RestartScheduled { object: 20, at: 100 });
        assert_eq!(sh.tick(99, 1_000_000).0, 0);
        let (n, restarted) = sh.tick(100, 1_000_000);
        assert_eq!(n, 1); assert_eq!(restarted[0], 20);
        for t in [100u64, 300] {
            sh.route_crash(20, CrashCause::Panic, t);
            sh.tick(t + 400, 1_000_000);
        }
        assert_eq!(sh.route_crash(20, CrashCause::Panic, 700),
                   ShellEvent::Quarantined { object: 20 });
        assert!(sh.reset_quarantined(20, 800));
    }

    #[test]
    fn shell_watchdog_routes_hung_tab_to_crash_page() {
        let mut sh = ShellIsolation::new();
        assert!(sh.open(30, DomainKind::BrowserTab, 0, cap::NONE, 0));
        assert!(sh.open(31, DomainKind::BrowserTab, 0, cap::NONE, 0));
        sh.heartbeat(31, 9_000);
        sh.tick(10_000, 5_000);
        assert!(sh.crash_page(30).is_some());
        assert!(sh.crash_page(31).is_none());
    }

    #[test]
    fn driver_recovery_order_and_dma_gate() {
        let plan = plan_driver_recovery(CrashCause::Fault, 3);
        assert_eq!(plan.steps, driver_step::ALL);
        assert_eq!(plan.generation, 4);
        assert!(!driver_may_restart(driver_step::MASK_INTERRUPTS));
        assert!(driver_may_restart(driver_step::MASK_INTERRUPTS
            | driver_step::QUIESCE_DMA | driver_step::RESET_DEVICE));
        assert_eq!(plan_driver_recovery(CrashCause::CleanExit, 1).steps,
                   driver_step::MASK_INTERRUPTS | driver_step::QUIESCE_DMA);
    }
    #[test]
    fn address_space_wx_overlap_guard_generation() {
        let mut a = AddressSpace::new(1, 1);
        assert_eq!(a.map(0x1000, 4, perm::READ|perm::EXEC), Ok(()));
        assert_eq!(a.map(0x5000, 4, perm::READ|perm::WRITE), Ok(()));
        assert_eq!(a.map(0x9000, 1, perm::WRITE|perm::EXEC), Err(MapError::WriteExec));
        assert_eq!(a.map(0x2000, 1, perm::READ), Err(MapError::Overlap));
        assert_eq!(a.map(0x1234, 1, perm::READ), Err(MapError::Unaligned));
        assert_eq!(a.map(0x9000, 0, perm::READ), Err(MapError::ZeroPages));
        assert!(a.may_access(0x1000, perm::EXEC));
        assert!(!a.may_access(0x1000, perm::WRITE));
        assert!(a.map_guard(0x9000).is_ok());
        assert!(!a.may_access(0x9000, perm::READ));
        assert!(a.unmap(0x5000));
        assert!(!a.may_access(0x5000, perm::READ));
        a.reset_for_generation(2);
        assert_eq!(a.region_count(), 0);
        assert!(!a.may_access(0x1000, perm::READ));
    }

    #[test]
    fn ipc_ring_bounds_batch_stale_generation() {
        let mut r = IpcRing::new(1);
        for i in 0..RING_SLOTS as u64 {
            assert!(r.push(IpcMsg{kind:1,generation:1,words:[i,0,0,0]}));
        }
        assert!(r.is_full());
        assert!(!r.push(IpcMsg{kind:1,generation:1,words:[99,0,0,0]}));
        assert!(!r.push(IpcMsg{kind:1,generation:2,words:[0,0,0,0]}));
        let mut out=[IpcMsg::EMPTY;4];
        assert_eq!(r.drain(&mut out,4),4);
        assert_eq!(out[3].words[0],3);
        r.peer_restarted(2);
        assert!(r.push(IpcMsg{kind:2,generation:2,words:[7,0,0,0]}));
        // stale gen-1 messages drop, gen-2 delivered
        assert_eq!(r.pop().unwrap().words[0],7);
        assert_eq!(r.dropped_stale,12);
        assert!(r.pop().is_none());
    }

    #[test]
    fn broker_caps_confirm_never_widen() {
        let mut s=Supervisor::new();
        let app=s.spawn(DomainKind::App,-1,cap::SETTINGS|cap::FILES_OWN,0);
        let mut b=CapabilityBroker::new();
        assert_eq!(b.decide(&s,app,Intent::SettingsGet,false),BrokerDecision::Allow);
        assert_eq!(b.decide(&s,app,Intent::SettingsSet,false),BrokerDecision::DenyNeedsConfirm);
        assert_eq!(b.decide(&s,app,Intent::SettingsSet,true),BrokerDecision::Allow);
        assert_eq!(b.decide(&s,app,Intent::CameraUse,true),BrokerDecision::DenyNoCap);
        assert_eq!(b.decide(&s,app,Intent::WidenCaps,true),BrokerDecision::DenySelfWiden);
        s.stop(app);
        assert_eq!(b.decide(&s,app,Intent::SettingsGet,true),BrokerDecision::DenyNotRunning);
        assert_eq!((b.allowed,b.denied),(2,4));
    }

    #[test]
    fn crash_dumps_bounded_and_routed() {
        let mut sh=ShellIsolation::new();
        assert!(sh.open(10,DomainKind::BrowserTab,0,cap::NETWORK,0));
        assert!(sh.open(20,DomainKind::App,0,cap::FILES_OWN,0));
        let mut dumps=CrashDumpRing::new();
        assert_eq!(dumps.route_and_dump(&mut sh,10,CrashCause::Panic,5),
                   ShellEvent::CrashPage{object:10});
        assert_eq!(dumps.route_and_dump(&mut sh,20,CrashCause::Fault,6),
                   ShellEvent::RestartScheduled{object:20,at:106});
        assert_eq!(dumps.total(),2);
        let d=dumps.latest_for_object(10).unwrap();
        assert_eq!(d.cause,CrashCause::Panic);
        assert_eq!(d.action,Action::ShowCrashPage);
        assert_eq!(dumps.record(0,99,DomainKind::App,CrashCause::CleanExit,1,7,0,Action::None),0);
        for i in 0..40u64 {
            dumps.record(1,20,DomainKind::App,CrashCause::Panic,1,100+i,0,Action::None);
        }
        assert_eq!(dumps.stored(),MAX_DUMPS);
        assert!(dumps.overwritten>0);
        assert!(dumps.count_for_object(20)>0);
    }

}
