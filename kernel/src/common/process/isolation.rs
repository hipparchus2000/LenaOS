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
    /// Every defined capability bit. Unknown bits are never
    /// granted: a future cap must not be pre-granted by a mask
    /// written before it existed.
    pub const ALL: u32 = NETWORK | FILES_OWN | FILES_GRANTED
        | CAMERA | MICROPHONE | NOTIFY | DEVICE | SETTINGS;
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
        // Parent is -1 (shell root) or a live running domain.
        // Any other negative id is not a root: treating -2 as
        // root would grant unclamped caps. A stopped/quarantined
        // parent cannot spawn children either.
        let granted = if parent >= 0 {
            match self.domains.get(parent as usize) {
                Some(p) if p.state == DomainState::Running => caps & p.caps,
                _ => return -1,
            }
        } else if parent == -1 {
            caps
        } else {
            return -1;
        } & cap::ALL;
        // Counted loop (round 36 attempt 3): i < MAX_DOMAINS
        // in the body, so the i32 return cast below is in
        // range by construction, not by iterator spec.
        for i in 0..MAX_DOMAINS {
            let Some(d) = self.domains.get_mut(i) else { break };
            if d.state == DomainState::Empty || d.state == DomainState::Stopped {
                // Generation is monotonic per slot: reusing a
                // stopped slot at generation 1 would let stale
                // IPC from the previous occupant (same slot,
                // same generation) reach the new domain.
                let generation = d.generation.saturating_add(1).max(1);
                *d = Domain {
                    kind,
                    state: DomainState::Running,
                    parent,
                    caps: granted,
                    generation,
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
        // Guard before the cast: a negative id cast to usize
        // wraps, and the proof obligation for the cast is
        // false without the guard (attempt-2 log).
        if id < 0 { return None; }
        self.domains.get(id as usize).map(|d| d.state)
    }

    pub fn caps(&self, id: i32) -> u32 {
        if id < 0 { return 0; }
        self.domains.get(id as usize).map(|d| d.caps).unwrap_or(0)
    }

    pub fn generation(&self, id: i32) -> u32 {
        if id < 0 { return 0; }
        self.domains.get(id as usize).map(|d| d.generation).unwrap_or(0)
    }

    pub fn may(&self, id: i32, capability: u32) -> bool {
        if capability == 0 || capability & !cap::ALL != 0 {
            return false;
        }
        if id < 0 { return false; }
        match self.domains.get(id as usize) {
            Some(d) => d.state == DomainState::Running && (d.caps & capability) == capability,
            None => false,
        }
    }

    pub fn heartbeat(&mut self, id: i32, now: u64) {
        if id < 0 { return; }
        if let Some(d) = self.domains.get_mut(id as usize) {
            if d.state == DomainState::Running && now > d.last_heartbeat {
                // Monotonic: a stale/out-of-order heartbeat must
                // not move the watchdog deadline backwards.
                d.last_heartbeat = now;
            }
        }
    }

    /// The containment decision. Only this domain changes state;
    /// siblings, parent and shell are untouched by construction.
    pub fn on_crash(&mut self, id: i32, cause: CrashCause, now: u64) -> Action {
        if id < 0 { return Action::None; }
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
        if id < 0 { return false; }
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
        if id < 0 { return false; }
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
        if id < 0 { return; }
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
        let mut hit = 0u32;
        for i in 0..MAX_DOMAINS {
            let d = &self.domains[i];
            if d.state == DomainState::Running
                && now.saturating_sub(d.last_heartbeat) > timeout
            {
                self.on_crash(i as i32, CrashCause::WatchdogHang, now);
                hit = hit.saturating_add(1);
            }
        }
        hit
    }

    pub fn running_count(&self) -> u32 {
        // Counted loop with the n <= 64 invariant in
        // proofs/Invariants.antt: filter/count/as-u32 left
        // both the cast and the ensures bound unprovable.
        let mut n = 0u32;
        for i in 0..MAX_DOMAINS {
            if let Some(d) = self.domains.get(i) {
                if d.state == DomainState::Running && n < 64 {
                    n += 1;
                }
            }
        }
        n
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
    parent_object: u32,
    domain: i32,
    kind: DomainKind,
    crash_page: bool,
    restart_at: Option<u64>,
    quarantined: bool,
    last_cause: Option<CrashCause>,
}

impl Binding {
    const EMPTY: Self = Self {
        used: false, object: 0, parent_object: 0, domain: -1,
        kind: DomainKind::App,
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
                *b = Binding { used: true, object, parent_object,
                    domain, kind,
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
            Action::None => {
                if cause == CrashCause::CleanExit {
                    if let Some(b) = self.binding_mut(object) {
                        b.crash_page = false;
                        b.restart_at = None;
                        b.quarantined = false;
                        b.last_cause = Some(cause);
                    }
                }
                ShellEvent::None
            }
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
        let (kind, caps, parent_object) = match self.binding(object) {
            Some(b) if b.crash_page => {
                (b.kind, self.supervisor.caps(b.domain), b.parent_object)
            }
            _ => return false,
        };
        let old = self.domain_of(object);
        self.supervisor.stop(old);
        // Reload under the same parent when it is still running,
        // so the subset-of-parent rule keeps applying; caps are
        // the old domain's either way, never widened.
        let parent = if parent_object == 0 {
            -1
        } else {
            self.domain_of(parent_object)
        };
        let domain = if parent >= 0
            && self.supervisor.state(parent) == Some(DomainState::Running)
        {
            self.supervisor.spawn(kind, parent, caps, now)
        } else {
            self.supervisor.spawn(kind, -1, caps, now)
        };
        if domain < 0 { return false; }
        if let Some(b) = self.binding_mut(object) {
            b.domain = domain; b.crash_page = false; b.last_cause = None;
        }
        true
    }

    pub fn reset_quarantined(&mut self, object: u32, now: u64) -> bool {
        let d = self.domain_of(object);
        if d >= 0 && self.supervisor.reset_quarantine(d, now) {
            if let Some(b) = self.binding_mut(object) {
                b.quarantined = false;
                b.restart_at = None;
                b.crash_page = false;
            }
            true
        } else { false }
    }

    /// Restart a crashed driver domain once its recovery steps
    /// are done (mask interrupts, quiesce DMA, reset device)
    /// and the backoff tick has arrived. tick() never restarts
    /// drivers itself: a driver may never restart with live DMA
    /// from its old generation.
    pub fn restart_driver(&mut self, object: u32, done_steps: u32,
                          now: u64) -> bool {
        if !driver_may_restart(done_steps) { return false; }
        let (domain, kind, at) = match self.binding(object) {
            Some(b) => (b.domain, b.kind, b.restart_at),
            None => return false,
        };
        if kind != DomainKind::Driver { return false; }
        match at {
            Some(at) if now >= at => {}
            _ => return false,
        }
        if self.supervisor.restart(domain, now) {
            if let Some(b) = self.binding_mut(object) {
                b.restart_at = None;
            }
            true
        } else {
            false
        }
    }

    /// Restart timer + watchdog, called by shell each tick/frame.
    /// Returns objects restarted this tick (due timers fired).
    pub fn tick(&mut self, now: u64, watchdog_timeout: u64) -> (u32, [u32; MAX_DOMAINS]) {
        // Watchdog hits route through same containment; collect first.
        let mut hung = [0u32; MAX_DOMAINS];
        let mut hung_n = 0;
        for b in self.bindings.iter() {
            if b.used && self.supervisor.state(b.domain) == Some(DomainState::Running) {
                if let Some(slot) = hung.get_mut(hung_n) {
                    *slot = b.object;
                    hung_n = hung_n.saturating_add(1);
                }
            }
        }
        let before: [Option<DomainState>; MAX_DOMAINS] =
            core::array::from_fn(|i| self.supervisor.state(i as i32));
        self.supervisor.watchdog_sweep(now, watchdog_timeout);
        for &object in hung.iter().take(hung_n) {
            let d = self.domain_of(object);
            if d >= 0 && before.get(d as usize).copied().flatten() == Some(DomainState::Running)
                && self.supervisor.state(d) != Some(DomainState::Running) {
                // Re-derive shell event from new state.
                match self.supervisor.state(d) {
                    Some(DomainState::Stopped) => {
                        if let Some(b) = self.binding_mut(object) {
                            b.restart_at = None;
                            if b.kind == DomainKind::BrowserTab {
                                b.crash_page = true;
                                b.last_cause = Some(CrashCause::WatchdogHang);
                            }
                        }
                    }
                    Some(DomainState::RestartWait) => {
                        // Same escalating backoff on_crash would
                        // have returned: restarts_in_window was
                        // already incremented for this crash, so
                        // the exponent is one less. A flat base
                        // backoff here would defeat escalation
                        // for watchdog crashes.
                        let restarts = self.supervisor.domains
                            .get(d as usize)
                            .map(|dom| dom.restarts_in_window)
                            .unwrap_or(0);
                        let backoff = BACKOFF_BASE_TICKS
                            << restarts.saturating_sub(1).min(10);
                        if let Some(b) = self.binding_mut(object) {
                            b.restart_at =
                                Some(now.saturating_add(backoff));
                            b.last_cause = Some(CrashCause::WatchdogHang);
                        }
                    }
                    Some(DomainState::Quarantined) => {
                        if let Some(b) = self.binding_mut(object) {
                            b.quarantined = true;
                            b.restart_at = None;
                            b.last_cause = Some(CrashCause::WatchdogHang);
                        }
                    }
                    _ => {}
                }
            }
        }
        let mut restarted = [0u32; MAX_DOMAINS];
        let mut n = 0u32;
        for i in 0..MAX_DOMAINS {
            let b = self.bindings[i];
            // Drivers are restarted only via restart_driver,
            // after DMA quiesce; never by the timer alone.
            if b.used && b.kind != DomainKind::Driver {
                if let Some(at) = b.restart_at {
                    if now >= at && self.supervisor.restart(b.domain, now) {
                        self.bindings[i].restart_at = None;
                        if let Some(slot) = restarted.get_mut(n as usize) {
                            *slot = b.object;
                            n = n.saturating_add(1);
                        }
                    }
                }
            }
        }
        (n, restarted)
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
        if base == 0 { return Err(MapError::Unaligned); }
        if pages == 0 { return Err(MapError::ZeroPages); }
        // No zero/unknown perms, and GUARD stands alone: a
        // READ|GUARD region is ambiguous (guard never grants,
        // but the READ bit invites a caller to think it does).
        if perms == 0
            || perms & !(perm::READ | perm::WRITE | perm::EXEC | perm::GUARD) != 0
            || (perms & perm::GUARD != 0 && perms != perm::GUARD)
        {
            return Err(MapError::WriteExec);
        }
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
        // Clamp like the live_len() tables: count is private
        // and reachable values are <= MAX_REGIONS, so this
        // is identity there and total on corrupt state.
        let live = self.count.min(MAX_REGIONS);
        for i in 0..live {
            if self.regions[i].base == base {
                let last = self.regions.get(live - 1).copied()
                    .unwrap_or(Region::EMPTY);
                self.count = live - 1;
                if let Some(slot) = self.regions.get_mut(i) {
                    *slot = last;
                }
                if let Some(slot) = self.regions.get_mut(live - 1) {
                    *slot = Region::EMPTY;
                }
                return true;
            }
        }
        false
    }

    /// Access check the fault handler uses: true only inside a
    /// region granting every requested perm; guard never grants.
    pub fn may_access(&self, addr: u64, want: u32) -> bool {
        if want == 0
            || want & !(perm::READ | perm::WRITE | perm::EXEC) != 0
        {
            return false;
        }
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
        match self.slots.get_mut(self.tail) {
            Some(slot) => *slot = msg,
            None => return false,
        }
        self.tail = self.tail.saturating_add(1) % RING_SLOTS;
        self.len = self.len.saturating_add(1);
        true
    }

    pub fn pop(&mut self) -> Option<IpcMsg> {
        // Counted loop (invariant in proofs/Invariants.antt):
        // at most RING_SLOTS queued messages can be examined.
        for _step_pop in 0..RING_SLOTS {
            if self.len == 0 { break; }
            let msg = match self.slots.get(self.head) {
                Some(m) => *m,
                None => break,
            };
            self.head = self.head.saturating_add(1) % RING_SLOTS;
            self.len = self.len.saturating_sub(1);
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
        // Counted loop: never more messages than ring slots.
        let bound = max.min(out.len()).min(RING_SLOTS);
        for _step_drain in 0..bound {
            match self.pop() {
                Some(m) => match out.get_mut(n) {
                    Some(slot) => {
                        *slot = m;
                        n = n.saturating_add(1);
                    }
                    None => break,
                },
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
        if let Some(slot) = self.dumps.get_mut(self.next) {
            *slot = CrashDump {
                seq, domain, object, kind, cause, generation, tick,
                restarts_in_window, action,
            };
        }
        self.next = self.next.saturating_add(1) % MAX_DUMPS;
        seq
    }

    /// Newest dump for a shell object, if any.
    pub fn latest_for_object(&self, object: u32) -> Option<CrashDump> {
        self.dumps.iter().take(self.stored())
            .filter(|d| d.object == object && d.seq > 0)
            .max_by_key(|d| d.seq).copied()
    }

    pub fn count_for_object(&self, object: u32) -> u32 {
        let mut n = 0u32;
        for d in self.dumps.iter().take(self.stored()) {
            if d.object == object && d.seq > 0 {
                n = n.saturating_add(1);
            }
        }
        n
    }

    /// Supervisor hook: route a shell crash and dump it in one step,
    /// so no crash path can skip the dump.
    pub fn route_and_dump(&mut self, shell: &mut ShellIsolation,
                          object: u32, cause: CrashCause, now: u64) -> ShellEvent {
        let domain = shell.domain_of(object);
        let (kind, generation, restarts) = if domain >= 0 {
            match shell.supervisor.domains.get(domain as usize) {
                Some(d) => (d.kind, d.generation, d.restarts_in_window),
                None => (DomainKind::App, 0, 0),
            }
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

// ---- Slice 5: arch wiring, tab channel, IOMMU, telemetry, fuzz ----
// Pure mechanism models the arch code drives (20 Dec 2026 pipeline):
// per-domain page-table roots/ASIDs + PTE flag translation, browser
// tab shared-memory rings carrying broker intents and frames, driver
// IOMMU DMA windows revoked by generation, crash-dump UI/telemetry
// rows, and a deterministic seeded fuzzer for the untrusted intent
// frame parser. No allocation; identical Rust/Rattle.

pub mod pte {
    pub const PRESENT: u64 = 1 << 0;
    pub const WRITABLE: u64 = 1 << 1;
    pub const USER: u64 = 1 << 2;
    pub const NO_EXECUTE: u64 = 1 << 63;
}

/// Translate region perms to x86-64 PTE flags. Guard -> not present.
/// W^X violations and unknown perm bits are refused (None), so arch
/// code can never install a writable+executable user page from here.
pub fn pte_flags(perms: u32, user: bool) -> Option<u64> {
    if perms & !(perm::READ | perm::WRITE | perm::EXEC | perm::GUARD) != 0 {
        return None;
    }
    if perms & perm::GUARD != 0 {
        // Guard stands alone; GUARD|WRITE|EXEC is not a guard.
        return if perms == perm::GUARD { Some(0) } else { None };
    }
    if perms & perm::WRITE != 0 && perms & perm::EXEC != 0 { return None; }
    if perms & perm::READ == 0 && perms & perm::EXEC == 0 { return None; }
    let mut f = pte::PRESENT;
    if perms & perm::WRITE != 0 { f |= pte::WRITABLE; }
    if user { f |= pte::USER; }
    if perms & perm::EXEC == 0 { f |= pte::NO_EXECUTE; }
    Some(f)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SwitchPlan {
    pub cr3: u64,
    pub asid: u32,
    pub flush_tlb: bool,
}

#[derive(Debug, Clone, Copy)]
struct DomainRoot {
    used: bool,
    domain: i32,
    root_phys: u64,
    asid: u32,
    generation: u32,
}
impl DomainRoot {
    const EMPTY: Self = Self { used: false, domain: -1, root_phys: 0, asid: 0, generation: 0 };
}

/// Per-domain page tables: one root + ASID per live domain. Arch
/// code allocates the root frame, registers it here, maps regions
/// with pte_flags, and on switch loads CR3 (ASID in low bits where
/// PCID exists); generation change forces a TLB flush.
pub struct ArchPageTables {
    roots: [DomainRoot; MAX_DOMAINS],
    pub switches: u64,
    pub flushes: u64,
}
impl ArchPageTables {
    pub const fn new() -> Self {
        Self { roots: [DomainRoot::EMPTY; MAX_DOMAINS], switches: 0, flushes: 0 }
    }
    pub fn register(&mut self, domain: i32, root_phys: u64, generation: u32) -> bool {
        if domain < 0 || domain as usize >= MAX_DOMAINS { return false; }
        if root_phys == 0 || root_phys & !CR3_ADDR_MASK != 0 { return false; }
        if root_phys & !CR3_ADDR_MASK != 0 { return false; }
        // One live root frame per domain, and one domain per
        // root frame: sharing a root shares an address space.
        // A live slot must be torn down (returning its frame)
        // before reuse, never silently overwritten.
        if self.roots.iter().any(|r| r.used && r.root_phys == root_phys) {
            return false;
        }
        let slot = &mut self.roots[domain as usize];
        if slot.used { return false; }
        *slot = DomainRoot { used: true, domain, root_phys,
                             asid: domain as u32 + 1, generation };
        true
    }
    pub fn root_of(&self, domain: i32) -> Option<(u64, u32, u32)> {
        if domain < 0 { return None; }
        self.roots.get(domain as usize).filter(|r| r.used)
            .map(|r| (r.root_phys, r.asid, r.generation))
    }
    /// Plan a domain switch; flush when ASID/generation differs from
    /// the outgoing domain (stale translations never survive).
    pub fn switch_plan(&mut self, from: i32, to: i32) -> Option<SwitchPlan> {
        let (root, asid, gen) = self.root_of(to)?;
        let flush = match self.root_of(from) {
            Some((_, f_asid, f_gen)) => f_asid != asid || f_gen != gen,
            None => true,
        };
        self.switches = self.switches.saturating_add(1);
        if flush { self.flushes = self.flushes.saturating_add(1); }
        Some(SwitchPlan { cr3: root | (asid as u64 & 0xFFF), asid, flush_tlb: flush })
    }
    /// Teardown on crash/stop: returns root frame for arch to free
    /// after TLB shootdown; domain can no longer be switched to.
    pub fn teardown(&mut self, domain: i32) -> Option<u64> {
        if domain < 0 { return None; }
        let slot = self.roots.get_mut(domain as usize)?;
        if !slot.used { return None; }
        let root = slot.root_phys;
        *slot = DomainRoot::EMPTY;
        Some(root)
    }
    pub fn live_roots(&self) -> u32 {
        let mut n = 0u32;
        for r in self.roots.iter() {
            if r.used { n = n.saturating_add(1); }
        }
        n
    }
}

pub mod msg_kind {
    pub const INTENT: u32 = 1;
    pub const FRAME: u32 = 2;
    pub const INPUT: u32 = 3;
    pub const HEARTBEAT: u32 = 4;
}

pub fn intent_code(intent: Intent) -> u32 {
    match intent {
        Intent::SettingsGet => 1, Intent::SettingsSet => 2,
        Intent::FilesOpenOwn => 3, Intent::FilesOpenGranted => 4,
        Intent::NetworkFetch => 5, Intent::CameraUse => 6,
        Intent::MicrophoneUse => 7, Intent::Notify => 8,
        Intent::DeviceControl => 9, Intent::WidenCaps => 10,
    }
}
pub fn intent_from_code(code: u32) -> Option<Intent> {
    Some(match code {
        1 => Intent::SettingsGet, 2 => Intent::SettingsSet,
        3 => Intent::FilesOpenOwn, 4 => Intent::FilesOpenGranted,
        5 => Intent::NetworkFetch, 6 => Intent::CameraUse,
        7 => Intent::MicrophoneUse, 8 => Intent::Notify,
        9 => Intent::DeviceControl, 10 => Intent::WidenCaps,
        _ => return None,
    })
}

/// Browser tab shared-memory channel: tab->shell ring carries broker
/// intents + frames, shell->tab ring carries input. Intents are
/// broker-decided before queueing; a crashed tab's generation bump
/// drops every stale queued message on both rings.
pub struct BrowserTabChannel {
    pub object: u32,
    pub domain: i32,
    pub generation: u32,
    pub to_shell: IpcRing,
    pub to_tab: IpcRing,
    pub frame_seq: u64,
    pub last_frame: Option<(u32, u32, u64)>,
}
impl BrowserTabChannel {
    pub fn new(object: u32, domain: i32, generation: u32) -> Self {
        Self { object, domain, generation,
               to_shell: IpcRing::new(generation),
               to_tab: IpcRing::new(generation),
               frame_seq: 0, last_frame: None }
    }
    pub fn send_intent(&mut self, broker: &mut CapabilityBroker,
                       sup: &Supervisor, intent: Intent, arg: u64,
                       confirmed: bool) -> BrokerDecision {
        // A channel from a previous generation must not speak
        // for the restarted domain that reused its slot.
        if sup.generation(self.domain) != self.generation
            || self.generation == 0
        {
            return BrokerDecision::DenyNotRunning;
        }
        let d = broker.decide(sup, self.domain, intent, confirmed);
        if d == BrokerDecision::Allow {
            let ok = self.to_shell.push(IpcMsg {
                kind: msg_kind::INTENT, generation: self.generation,
                words: [intent_code(intent) as u64, arg, 0, 0] });
            if !ok { return BrokerDecision::DenyNotRunning; }
        }
        d
    }
    pub fn poll_intent(&mut self) -> Option<(Intent, u64)> {
        // Counted loop: at most RING_SLOTS queued messages.
        // Raw ring words are untrusted: an intent code above
        // the defined range (or WidenCaps, which the broker
        // would deny) is dropped, never truncated into a
        // valid intent (2^32+1 must not become SettingsGet).
        for _step_poll in 0..RING_SLOTS {
            let m = self.to_shell.pop()?;
            if m.kind == msg_kind::INTENT {
                if m.words[0] > 9 { continue; }
                return intent_from_code(m.words[0] as u32)
                    .map(|i| (i, m.words[1]));
            }
            if m.kind == msg_kind::FRAME
                && m.words[0] <= u32::MAX as u64
                && m.words[1] <= u32::MAX as u64
            {
                self.last_frame = Some((m.words[0] as u32, m.words[1] as u32, m.words[2]));
                self.frame_seq = self.frame_seq.saturating_add(1);
            }
        }
        None
    }
    pub fn send_frame(&mut self, width: u32, height: u32, addr: u64) -> bool {
        if width == 0 || height == 0 || addr == 0 { return false; }
        self.to_shell.push(IpcMsg { kind: msg_kind::FRAME,
            generation: self.generation,
            words: [width as u64, height as u64, addr, 0] })
    }
    pub fn send_input(&mut self, code: u64, a: u64, b: u64) -> bool {
        self.to_tab.push(IpcMsg { kind: msg_kind::INPUT,
            generation: self.generation, words: [code, a, b, 0] })
    }
    /// Tab crashed/reloaded: new generation, stale messages drop,
    /// last frame cleared so shell never composites a dead tab.
    pub fn tab_restarted(&mut self, generation: u32) {
        self.generation = generation;
        self.to_shell.peer_restarted(generation);
        self.to_tab.peer_restarted(generation);
        self.last_frame = None;
    }
}

pub const MAX_DMA_WINDOWS: usize = 16;

#[derive(Debug, Clone, Copy)]
struct DmaWindow {
    used: bool, device: u32, domain: i32, iova: u64, phys: u64,
    pages: u64, write: bool, generation: u32,
}
impl DmaWindow {
    const EMPTY: Self = Self { used: false, device: 0, domain: -1,
        iova: 0, phys: 0, pages: 0, write: false, generation: 0 };
}

/// Driver IOMMU mechanism model: DMA windows per device/domain/
/// generation. Revoke-by-domain is the quiesce step; translate
/// faults (None, counted) outside windows or on write to read-only.
pub struct Iommu {
    windows: [DmaWindow; MAX_DMA_WINDOWS],
    pub faults: u64,
    pub revocations: u64,
}
impl Iommu {
    pub const fn new() -> Self {
        Self { windows: [DmaWindow::EMPTY; MAX_DMA_WINDOWS], faults: 0, revocations: 0 }
    }
    pub fn map_dma(&mut self, device: u32, domain: i32, iova: u64,
                   phys: u64, pages: u64, write: bool, generation: u32) -> bool {
        if domain < 0 || pages == 0 || iova % PAGE != 0 || phys % PAGE != 0 {
            return false;
        }
        let size = match pages.checked_mul(PAGE) {
            Some(s) => s, None => return false,
        };
        let end = match iova.checked_add(size) {
            Some(e) => e, None => return false,
        };
        // Physical end too: translate() adds the in-window
        // offset to phys, which must not wrap.
        if phys.checked_add(size).is_none() { return false; }
        for w in self.windows.iter().filter(|w| w.used && w.device == device) {
            let w_end = w.iova.saturating_add(w.pages.saturating_mul(PAGE));
            if iova < w_end && w.iova < end { return false; }
        }
        for w in self.windows.iter_mut() {
            if !w.used {
                *w = DmaWindow { used: true, device, domain, iova, phys,
                                 pages, write, generation };
                return true;
            }
        }
        false
    }
    pub fn translate(&mut self, device: u32, iova: u64, write: bool) -> Option<u64> {
        for w in self.windows.iter() {
            if !(w.used && w.device == device) { continue; }
            let end = w.iova.saturating_add(w.pages.saturating_mul(PAGE));
            if iova >= w.iova && iova < end {
                if write && !w.write { break; }
                // map_dma checked phys + size, so saturating
                // is identity on every reachable window.
                return Some(w.phys.saturating_add(iova - w.iova));
            }
        }
        self.faults = self.faults.saturating_add(1);
        None
    }
    /// Quiesce: revoke every window of a domain (all generations).
    /// Returns windows revoked; driver restart is gated on this.
    pub fn revoke_domain(&mut self, domain: i32) -> u32 {
        let mut n = 0u32;
        for w in self.windows.iter_mut() {
            if w.used && w.domain == domain {
                *w = DmaWindow::EMPTY;
                n = n.saturating_add(1);
            }
        }
        self.revocations = self.revocations.saturating_add(n as u64);
        n
    }
    pub fn windows_for(&self, domain: i32) -> u32 {
        let mut n = 0u32;
        for w in self.windows.iter() {
            if w.used && w.domain == domain {
                n = n.saturating_add(1);
            }
        }
        n
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CrashUiRow {
    pub seq: u64,
    pub object: u32,
    pub kind: DomainKind,
    pub cause: CrashCause,
    pub generation: u32,
    pub can_reload: bool,
    pub can_restart: bool,
    pub quarantined: bool,
}

pub fn crash_ui_row(dump: &CrashDump) -> CrashUiRow {
    CrashUiRow {
        seq: dump.seq, object: dump.object, kind: dump.kind,
        cause: dump.cause, generation: dump.generation,
        can_reload: dump.action == Action::ShowCrashPage,
        can_restart: matches!(dump.action, Action::RestartAt(_)),
        quarantined: dump.action == Action::Quarantine,
    }
}

/// Telemetry counters for Tasks/crash UI: by cause and kind, plus
/// broker and dump-ring totals. Bounded, saturating, no allocation.
#[derive(Debug, Clone, Copy, Default)]
pub struct CrashTelemetry {
    pub by_cause: [u64; 4],
    pub by_kind: [u64; 4],
    pub broker_allowed: u64,
    pub broker_denied: u64,
    pub dumps_total: u64,
    pub dumps_overwritten: u64,
}
impl CrashTelemetry {
    pub const fn new() -> Self {
        Self { by_cause: [0; 4], by_kind: [0; 4], broker_allowed: 0,
               broker_denied: 0, dumps_total: 0, dumps_overwritten: 0 }
    }
    pub fn observe(&mut self, dump: &CrashDump) {
        let c = match dump.cause {
            CrashCause::Panic => 0, CrashCause::Fault => 1,
            CrashCause::WatchdogHang => 2, CrashCause::CleanExit => 3,
        };
        let k = match dump.kind {
            DomainKind::BrowserTab => 0, DomainKind::App => 1,
            DomainKind::SystemWebApp => 2, DomainKind::Driver => 3,
        };
        self.by_cause[c] = self.by_cause[c].saturating_add(1);
        self.by_kind[k] = self.by_kind[k].saturating_add(1);
    }
    pub fn sync(&mut self, broker: &CapabilityBroker, dumps: &CrashDumpRing) {
        self.broker_allowed = broker.allowed as u64;
        self.broker_denied = broker.denied as u64;
        self.dumps_total = dumps.total();
        self.dumps_overwritten = dumps.overwritten;
    }
    pub fn total_crashes(&self) -> u64 {
        self.by_cause.iter().fold(0u64, |a, b| a.saturating_add(*b))
    }
}

/// Untrusted intent frame: magic "LI", version, intent code,
/// confirmed flag, arg (LE u64), checksum. Parser is total: any
/// malformed input is None, never a panic, never a widened cap.
pub const INTENT_FRAME_LEN: usize = 16;
pub fn encode_intent_frame(intent: Intent, arg: u64, confirmed: bool,
                           out: &mut [u8; INTENT_FRAME_LEN]) {
    *out = [0; INTENT_FRAME_LEN];
    out[0] = b'L'; out[1] = b'I'; out[2] = 1;
    out[3] = intent_code(intent) as u8;
    out[4] = if confirmed { 1 } else { 0 };
    out[5..13].copy_from_slice(&arg.to_le_bytes());
    out[15] = out[..15].iter().fold(0u8, |a, b| a.wrapping_add(*b));
}
pub fn decode_intent_frame(bytes: &[u8]) -> Option<(Intent, u64, bool)> {
    if bytes.len() != INTENT_FRAME_LEN { return None; }
    if bytes[0] != b'L' || bytes[1] != b'I' || bytes[2] != 1 { return None; }
    if bytes[4] > 1 || bytes[13] != 0 || bytes[14] != 0 { return None; }
    let sum = bytes[..15].iter().fold(0u8, |a, b| a.wrapping_add(*b));
    if sum != bytes[15] { return None; }
    let intent = intent_from_code(bytes[3] as u32)?;
    if intent == Intent::WidenCaps { return None; }
    let mut arg = [0u8; 8];
    arg.copy_from_slice(&bytes[5..13]);
    Some((intent, u64::from_le_bytes(arg), bytes[4] == 1))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FuzzReport {
    pub iterations: u32,
    pub accepted: u32,
    pub rejected: u32,
}

/// Deterministic seeded mutation fuzz of the intent-frame parser:
/// same seed, same report, on Rust and Rattle. Accepted frames must
/// re-encode/decode identically (round-trip invariant).
pub fn fuzz_intent_frames(seed: u64, iterations: u32) -> FuzzReport {
    let mut state = if seed == 0 { 0x9E37_79B9_7F4A_7C15 } else { seed };
    let mut next = move || {
        state ^= state << 13; state ^= state >> 7; state ^= state << 17;
        state
    };
    let mut report = FuzzReport { iterations, accepted: 0, rejected: 0 };
    let mut frame = [0u8; INTENT_FRAME_LEN];
    encode_intent_frame(Intent::NetworkFetch, 42, false, &mut frame);
    for _ in 0..iterations {
        let mut mutated = frame;
        let mutations = (next() % 4) + 1;
        for _ in 0..mutations {
            let idx = (next() % INTENT_FRAME_LEN as u64) as usize;
            mutated[idx] = (next() & 0xFF) as u8;
        }
        match decode_intent_frame(&mutated) {
            Some((intent, arg, confirmed)) => {
                let mut re = [0u8; INTENT_FRAME_LEN];
                encode_intent_frame(intent, arg, confirmed, &mut re);
                if re == mutated { report.accepted = report.accepted.saturating_add(1); }
                else { report.rejected = report.rejected.saturating_add(1); }
            }
            None => report.rejected = report.rejected.saturating_add(1),
        }
    }
    report
}

// ---- Slice 6: actual register wiring + rollback/grants/backup ----
// Same app-isolation GUID area as the file header.
//
// CR3: SwitchPlan (slice 5) becomes a real register load on
// x86_64 bare metal. Validation is pure and differential-tested;
// the asm is cfg(target_os="none") only, so host/Rattle builds
// see the same API as a refused stub (host shim boundary).
pub const CR3_ADDR_MASK: u64 = 0x000F_FFFF_FFFF_F000;
pub const CR3_NO_FLUSH: u64 = 1 << 63;

pub fn cr3_value(root_phys: u64, asid: u32, pcid_enabled: bool) -> Option<u64> {
    if root_phys == 0 || root_phys & !CR3_ADDR_MASK != 0 { return None; }
    if pcid_enabled {
        if asid >= 4096 { return None; }
        Some(root_phys | asid as u64)
    } else {
        if asid != 0 { return None; }
        Some(root_phys)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SwitchError { BadRoot, BadAsid, RootChanged }

pub fn validate_switch(plan: &SwitchPlan, pcid_enabled: bool) -> Result<u64, SwitchError> {
    let root = plan.cr3 & CR3_ADDR_MASK;
    if root == 0 || plan.cr3 & !CR3_ADDR_MASK & !0xFFF != 0 {
        return Err(SwitchError::BadRoot);
    }
    cr3_value(root, if pcid_enabled { plan.asid } else { 0 }, pcid_enabled)
        .ok_or(SwitchError::BadAsid)
}

#[cfg(all(target_arch = "x86_64", target_os = "none"))]
pub fn read_cr3() -> u64 {
    let v: u64;
    unsafe { core::arch::asm!("mov {}, cr3", out(reg) v, options(nomem, nostack)); }
    v
}
#[cfg(not(all(target_arch = "x86_64", target_os = "none")))]
pub fn read_cr3() -> u64 { 0 }

/// Load CR3 (full TLB flush unless NO_FLUSH/PCID). Caller must
/// guarantee the new root maps the kernel + current stack, i.e.
/// it came from ArchPageTables with kernel half shared.
///
/// # Safety
/// `value` must be a validated cr3_value for a live root.
#[cfg(all(target_arch = "x86_64", target_os = "none"))]
pub unsafe fn load_cr3(value: u64) {
    core::arch::asm!("mov cr3, {}", in(reg) value, options(nostack));
}
#[cfg(not(all(target_arch = "x86_64", target_os = "none")))]
pub unsafe fn load_cr3(_value: u64) {}

#[cfg(all(target_arch = "x86_64", target_os = "none"))]
pub fn invlpg(addr: u64) {
    unsafe { core::arch::asm!("invlpg [{}]", in(reg) addr, options(nostack, preserves_flags)); }
}
#[cfg(not(all(target_arch = "x86_64", target_os = "none")))]
pub fn invlpg(_addr: u64) {}

/// Apply a switch plan to the real register and read it back.
/// Host stub: validates, then refuses (no register to load).
pub fn apply_switch_plan(plan: &SwitchPlan, pcid_enabled: bool) -> Result<u64, SwitchError> {
    let value = validate_switch(plan, pcid_enabled)?;
    #[cfg(all(target_arch = "x86_64", target_os = "none"))]
    {
        unsafe { load_cr3(value) };
        let back = read_cr3();
        if back & CR3_ADDR_MASK != value & CR3_ADDR_MASK {
            return Err(SwitchError::RootChanged);
        }
        Ok(back)
    }
    #[cfg(not(all(target_arch = "x86_64", target_os = "none")))]
    { let _ = value; Err(SwitchError::RootChanged) }
}

// VT-d (Intel IOMMU) register wiring. Offsets per VT-d spec:
// VER 0x00, CAP 0x08, ECAP 0x10, GCMD 0x18, GSTS 0x1C,
// RTADDR 0x20, CCMD 0x28, FSTS 0x34, FECTL 0x38, FEDATA 0x3C,
// FEADDR 0x40, IQH 0x80, IQT 0x88, IQA 0x90.
pub mod vtd {
    pub const VER: u64 = 0x00;
    pub const CAP: u64 = 0x08;
    pub const ECAP: u64 = 0x10;
    pub const GCMD: u64 = 0x18;
    pub const GSTS: u64 = 0x1C;
    pub const RTADDR: u64 = 0x20;
    pub const CCMD: u64 = 0x28;
    pub const FSTS: u64 = 0x34;
    pub const GCMD_TE: u32 = 1 << 31;
    pub const GCMD_SRTP: u32 = 1 << 30;
    pub const GCMD_QIE: u32 = 1 << 26;
    pub const GSTS_TES: u32 = 1 << 31;
    pub const GSTS_RTPS: u32 = 1 << 30;
    pub const GSTS_QIES: u32 = 1 << 26;
    pub const CCMD_ICC: u64 = 1 << 63;
    pub const CCMD_GLOBAL: u64 = 1 << 61;
}

pub fn vtd_gcmd(enable_translation: bool, set_root_table: bool, queue_inval: bool) -> u32 {
    let mut v = 0u32;
    if enable_translation { v |= vtd::GCMD_TE; }
    if set_root_table { v |= vtd::GCMD_SRTP; }
    if queue_inval { v |= vtd::GCMD_QIE; }
    v
}
pub fn vtd_translation_enabled(gsts: u32) -> bool { gsts & vtd::GSTS_TES != 0 }
pub fn vtd_root_table_set(gsts: u32) -> bool { gsts & vtd::GSTS_RTPS != 0 }
pub fn vtd_rtaddr(root_phys: u64) -> Option<u64> {
    if root_phys == 0 || root_phys & !CR3_ADDR_MASK != 0 { None } else { Some(root_phys) }
}
pub fn vtd_ccmd_global_invalidate() -> u64 { vtd::CCMD_ICC | vtd::CCMD_GLOBAL }
/// FSTS primary-fault pending is PPF (bit 1; PFO overflow is
/// bit 0, APF 2, PRO 3, IQE 4, ICE 5, ITE 6, FRI bits 15:8).
/// Slice C first wrote bit 7 here and the live QEMU fault
/// test caught it: fault recorded, PPF set, pending read
/// false, translation rolled back. Spec layout above.
pub fn vtd_fault_pending(fsts: u32) -> bool { fsts & (1 << 1) != 0 }

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct DmarInfo {
    pub host_address_width: u8,
    pub flags: u8,
    pub drhd_count: u32,
    pub register_base: u64,
    pub segment: u16,
    pub include_all: bool,
}

/// Parse an ACPI DMAR table (pure; bytes from firmware).
/// DRHD = type 0: len u16@2, flags@4, segment u16@6, base u64@8.
pub fn parse_dmar(bytes: &[u8]) -> Option<DmarInfo> {
    if bytes.len() < 48 || &bytes[0..4] != b"DMAR" { return None; }
    let len = u32::from_le_bytes(bytes[4..8].try_into().ok()?) as usize;
    if len < 48 || len > bytes.len() { return None; }
    let mut info = DmarInfo {
        // ACPI stores host address width minus one.
        host_address_width: bytes[36].saturating_add(1),
        flags: bytes[37],
        ..Default::default()
    };
    let mut off = 48usize;
    // Counted loop: each entry is at least 4 bytes, so the
    // break below fires within len/4 + 1 iterations; the
    // exclusive bound is the invariant's shape (an inclusive
    // range has no counter field in the proof record).
    for _step_dmar in 0usize..len.saturating_add(1) {
        // Subtraction form: the loop invariant does not
        // carry off <= len, so off + 4 is not provably
        // overflow-free; len - off under the off <= len
        // branch is, and gives off + 4 <= len in the body.
        if off > len || len - off < 4 { break; }
        let ty = u16::from_le_bytes(bytes[off..off + 2].try_into().ok()?);
        let elen = u16::from_le_bytes(bytes[off + 2..off + 4].try_into().ok()?) as usize;
        if elen < 4 || elen > len - off { return None; }
        if ty == 0 {
            // DRHD is at least 16 bytes; a shorter one is
            // malformed, not skippable.
            if elen < 16 { return None; }
            info.drhd_count = info.drhd_count.saturating_add(1);
            // INCLUDE_PCI_ALL on any unit counts: missing it
            // on a later DRHD would certify translation while
            // unassigned devices fault.
            if bytes[off + 4] & 1 != 0 { info.include_all = true; }
            let base =
                u64::from_le_bytes(bytes[off + 8..off + 16].try_into().ok()?);
            if base == 0 || base & 0xFFF != 0 { return None; }
            if info.register_base == 0 {
                info.segment = u16::from_le_bytes(bytes[off + 6..off + 8].try_into().ok()?);
                info.register_base = base;
            }
        }
        off = off.saturating_add(elen);
    }
    // No trailing partial entry.
    if off != len { return None; }
    if info.drhd_count == 0 || info.register_base == 0 { None } else { Some(info) }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct VtdProbe {
    pub version: u32,
    pub cap: u64,
    pub ecap: u64,
    pub gsts: u32,
    pub fsts: u32,
}

/// Read the real VT-d registers at a mapped MMIO base.
/// Host stub returns None (no MMIO in the differential harness).
pub fn probe_vtd_mmio(base_virt: u64) -> Option<VtdProbe> {
    #[cfg(all(target_arch = "x86_64", target_os = "none"))]
    {
        if base_virt == 0 { return None; }
        unsafe {
            let r32 = |off: u64| core::ptr::read_volatile((base_virt + off) as *const u32);
            let r64 = |off: u64| core::ptr::read_volatile((base_virt + off) as *const u64);
            Some(VtdProbe {
                version: r32(vtd::VER), cap: r64(vtd::CAP),
                ecap: r64(vtd::ECAP), gsts: r32(vtd::GSTS),
                fsts: r32(vtd::FSTS),
            })
        }
    }
    #[cfg(not(all(target_arch = "x86_64", target_os = "none")))]
    { let _ = base_virt; None }
}

/// Set root table + enable translation, polling GSTS. Only call
/// once root/context tables exist — enabling with no tables
/// faults all DMA. Bounded polls, never spins forever.
///
/// # Safety
/// base_virt must be the mapped VT-d register block and
/// root_phys a live, aligned root table.
pub unsafe fn vtd_enable_translation(base_virt: u64, root_phys: u64, max_polls: u32) -> bool {
    #[cfg(all(target_arch = "x86_64", target_os = "none"))]
    {
        let Some(rt) = vtd_rtaddr(root_phys) else { return false };
        if base_virt == 0 { return false; }
        let w32 = |off: u64, v: u32| core::ptr::write_volatile((base_virt + off) as *mut u32, v);
        let r32 = |off: u64| core::ptr::read_volatile((base_virt + off) as *const u32);
        core::ptr::write_volatile((base_virt + vtd::RTADDR) as *mut u64, rt);
        w32(vtd::GCMD, vtd_gcmd(false, true, false));
        let mut ok = false;
        for _ in 0..max_polls {
            if vtd_root_table_set(r32(vtd::GSTS)) { ok = true; break; }
            core::hint::spin_loop();
        }
        if !ok { return false; }
        core::ptr::write_volatile((base_virt + vtd::CCMD) as *mut u64,
                                  vtd_ccmd_global_invalidate());
        w32(vtd::GCMD, vtd_gcmd(true, false, false));
        for _ in 0..max_polls {
            if vtd_translation_enabled(r32(vtd::GSTS)) { return true; }
            core::hint::spin_loop();
        }
        false
    }
    #[cfg(not(all(target_arch = "x86_64", target_os = "none")))]
    { let _ = (base_virt, root_phys, max_polls); false }
}

// Update rollback: A/B slots, pending-boot verification.
// Mirrors ota/mod.rs state (pending -> mark_boot_good /
// bootloader attempt count -> rollback) as a pure core.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Slot { A, B }
impl Slot {
    pub fn other(self) -> Slot { match self { Slot::A => Slot::B, Slot::B => Slot::A } }
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BootDecision { BootGood, BootPending { attempt: u32 }, Rollback }
pub const MAX_BOOT_ATTEMPTS: u32 = 3;

#[derive(Debug, Clone, Copy)]
pub struct UpdateRollback {
    pub active: Slot,
    pub pending: Option<Slot>,
    pub attempts: u32,
    pub rollbacks: u32,
    pub updates_good: u32,
}
impl UpdateRollback {
    pub const fn new() -> Self {
        Self { active: Slot::A, pending: None, attempts: 0,
               rollbacks: 0, updates_good: 0 }
    }
    pub fn begin_update(&mut self) -> Option<Slot> {
        if self.pending.is_some() { return None; }
        let target = self.active.other();
        self.pending = Some(target);
        self.attempts = 0;
        Some(target)
    }
    /// Bootloader side: decide what to boot next.
    pub fn boot_decision(&mut self) -> BootDecision {
        match self.pending {
            None => BootDecision::BootGood,
            Some(_) => {
                self.attempts = self.attempts.saturating_add(1);
                if self.attempts > MAX_BOOT_ATTEMPTS {
                    self.pending = None;
                    self.attempts = 0;
                    self.rollbacks = self.rollbacks.saturating_add(1);
                    BootDecision::Rollback
                } else {
                    BootDecision::BootPending { attempt: self.attempts }
                }
            }
        }
    }
    /// Kernel reached main loop: pending slot becomes active.
    pub fn mark_boot_good(&mut self) -> bool {
        match self.pending.take() {
            Some(slot) => {
                self.active = slot;
                self.attempts = 0;
                self.updates_good = self.updates_good.saturating_add(1);
                true
            }
            None => false,
        }
    }
    pub fn manual_rollback(&mut self) -> bool {
        if self.pending.take().is_some() {
            self.attempts = 0;
            self.rollbacks = self.rollbacks.saturating_add(1);
            true
        } else { false }
    }
}

// Capability permissions: grant set feeding domain spawn caps.
// Dangerous caps need explicit user confirmation to grant;
// grants expire; spawn caps are always requested ∩ granted.
pub const MAX_GRANTS: usize = 32;
#[derive(Debug, Clone, Copy)]
struct Grant { used: bool, principal: u32, caps: u32, expires_tick: u64 }
impl Grant {
    const EMPTY: Self = Self { used: false, principal: 0, caps: 0, expires_tick: 0 };
}
pub fn cap_is_dangerous(caps: u32) -> bool {
    caps & (cap::CAMERA | cap::MICROPHONE | cap::DEVICE | cap::SETTINGS) != 0
}
#[derive(Debug, Clone, Copy)]
pub struct GrantSet {
    grants: [Grant; MAX_GRANTS],
    pub granted: u32,
    pub denied: u32,
    pub revoked: u32,
}
impl GrantSet {
    pub const fn new() -> Self {
        Self { grants: [Grant::EMPTY; MAX_GRANTS], granted: 0, denied: 0, revoked: 0 }
    }
    pub fn grant(&mut self, principal: u32, caps: u32, expires_tick: u64,
                 user_confirmed: bool) -> bool {
        if caps == 0 || caps & !cap::ALL != 0
            || (cap_is_dangerous(caps) && !user_confirmed)
        {
            self.denied = self.denied.saturating_add(1);
            return false;
        }
        // Merge only into an entry with the same expiry.
        // Merging across expiries would either expire a
        // permanent grant early or, worse, extend a dangerous
        // expiring grant forever when a later permanent grant
        // for the same principal overwrote the expiry.
        for g in self.grants.iter_mut() {
            if g.used && g.principal == principal
                && g.expires_tick == expires_tick
            {
                g.caps |= caps;
                self.granted = self.granted.saturating_add(1);
                return true;
            }
        }
        for g in self.grants.iter_mut() {
            if !g.used {
                *g = Grant { used: true, principal, caps, expires_tick };
                self.granted = self.granted.saturating_add(1);
                return true;
            }
        }
        self.denied = self.denied.saturating_add(1);
        false
    }
    pub fn revoke(&mut self, principal: u32, caps: u32) -> bool {
        // Every entry for the principal (grants are split by
        // expiry); only count a revoke that removed something.
        let mut changed = false;
        for g in self.grants.iter_mut() {
            if g.used && g.principal == principal && g.caps & caps != 0 {
                g.caps &= !caps;
                if g.caps == 0 { g.used = false; }
                changed = true;
            }
        }
        if changed {
            self.revoked = self.revoked.saturating_add(1);
        }
        changed
    }
    pub fn caps_for(&self, principal: u32, now: u64) -> u32 {
        let mut out = 0u32;
        for g in self.grants.iter() {
            if g.used && g.principal == principal
                && (g.expires_tick == 0 || now < g.expires_tick) {
                out |= g.caps;
            }
        }
        out
    }
    pub fn spawn_caps(&self, principal: u32, requested: u32, now: u64) -> u32 {
        requested & self.caps_for(principal, now)
    }
}

// Backup restore plan: verify-first manifest planning, mirroring
// platform/backup.rs (per-file hash, secrets excluded unless
// asked, dry-run, pre-restore rollback snapshot required).
pub const MAX_BACKUP_ENTRIES: usize = 64;
#[derive(Debug, Clone, Copy)]
pub struct BackupEntry {
    pub path_hash: u64,
    pub size: u64,
    pub hash64: u64,
    pub secret: bool,
    pub category: u8,
}
impl BackupEntry {
    pub const EMPTY: Self = Self { path_hash: 0, size: 0, hash64: 0,
                                   secret: false, category: 0 };
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RestoreError { BadManifest, DuplicatePath, Empty }
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RestorePlan {
    pub files: u32,
    pub bytes: u64,
    pub skipped_secrets: u32,
    pub dry_run: bool,
    pub needs_rollback_snapshot: bool,
}
pub fn backup_manifest_checksum(entries: &[BackupEntry]) -> u64 {
    let mut acc = 0xCBF2_9CE4_8422_2325u64;
    for e in entries {
        // Secret/category are part of the manifest: flipping
        // secret to false must not keep the same checksum, or
        // a tampered manifest could restore secrets unasked.
        let flags = (e.category as u64) << 1 | e.secret as u64;
        acc ^= e.path_hash.wrapping_add(e.size).rotate_left(13)
            ^ e.hash64 ^ flags.rotate_left(29);
        acc = acc.wrapping_mul(0x0000_0100_0000_01B3);
    }
    acc
}
pub fn plan_restore(entries: &[BackupEntry], checksum: u64,
                    include_secrets: bool, dry_run: bool)
                    -> Result<RestorePlan, RestoreError> {
    if entries.is_empty() { return Err(RestoreError::Empty); }
    if entries.len() > MAX_BACKUP_ENTRIES
        || backup_manifest_checksum(entries) != checksum {
        return Err(RestoreError::BadManifest);
    }
    let mut plan = RestorePlan { files: 0, bytes: 0, skipped_secrets: 0,
                                 dry_run, needs_rollback_snapshot: !dry_run };
    for (i, e) in entries.iter().enumerate() {
        if e.path_hash == 0 { return Err(RestoreError::BadManifest); }
        for j in 0..i {
            if entries.get(j).map(|p| p.path_hash) == Some(e.path_hash) {
                return Err(RestoreError::DuplicatePath);
            }
        }
        if e.secret && !include_secrets {
            plan.skipped_secrets = plan.skipped_secrets.saturating_add(1);
            continue;
        }
        plan.files = plan.files.saturating_add(1);
        plan.bytes = plan.bytes.saturating_add(e.size);
    }
    Ok(plan)
}

// Shell UI status rendering: fixed lines, no allocation, the
// terminal `isolation` command and Tasks crash UI share this.
pub const STATUS_LINE_LEN: usize = 72;
pub const MAX_STATUS_LINES: usize = 16;
#[derive(Debug, Clone, Copy)]
pub struct StatusLine { pub buf: [u8; STATUS_LINE_LEN], pub len: usize }
impl StatusLine {
    pub const EMPTY: Self = Self { buf: [0; STATUS_LINE_LEN], len: 0 };
    pub fn as_str(&self) -> &str {
        let len = self.len.min(STATUS_LINE_LEN);
        core::str::from_utf8(&self.buf[..len]).unwrap_or("")
    }
}
impl core::fmt::Write for StatusLine {
    fn write_str(&mut self, s: &str) -> core::fmt::Result {
        if self.len > STATUS_LINE_LEN { self.len = STATUS_LINE_LEN; }
        // Truncate on a char boundary: splitting a multi-byte
        // char would make as_str() fail for the whole line.
        for ch in s.chars() {
            let mut enc = [0u8; 4];
            let bytes = ch.encode_utf8(&mut enc).as_bytes();
            if self.len.saturating_add(bytes.len()) > STATUS_LINE_LEN { break; }
            for &b in bytes {
                match self.buf.get_mut(self.len) {
                    Some(slot) => *slot = b,
                    None => break,
                }
                self.len = self.len.saturating_add(1);
            }
        }
        Ok(())
    }
}
pub fn render_isolation_status(
    shell: &ShellIsolation, dumps: &CrashDumpRing, broker: &CapabilityBroker,
    out: &mut [StatusLine; MAX_STATUS_LINES],
) -> usize {
    use core::fmt::Write as _;
    // Counted clear loop: loop-idx_clear invariant, no
    // iterator loop record to state.
    for idx_clear in 0..MAX_STATUS_LINES {
        if let Some(l) = out.get_mut(idx_clear) {
            *l = StatusLine::EMPTY;
        }
    }
    let mut n = 0usize;
    if let Some(line) = out.get_mut(n) {
        let _ = write!(line, "isolation: {} domain(s) running, broker allow={} deny={}",
                       shell.supervisor.running_count(), broker.allowed, broker.denied);
    }
    n = n.saturating_add(1);
    if let Some(line) = out.get_mut(n) {
        let _ = write!(line, "crash dumps: {} total, {} overwritten, {} stored",
                       dumps.total(), dumps.overwritten, dumps.stored());
    }
    n = n.saturating_add(1);
    // Rows: one per object that has a latest dump, whatever
    // its shell id (ids above 63 used to be invisible here).
    // Counted loop over the bounded dump ring; a row is
    // emitted only for the newest dump of its object.
    for idx_status in 0..MAX_DUMPS {
        if n >= MAX_STATUS_LINES { break; }
        let dump = match dumps.dumps.get(idx_status) {
            Some(d) => *d,
            None => continue,
        };
        if dump.seq == 0 { continue; }
        if dumps.latest_for_object(dump.object)
            .map(|d| d.seq) != Some(dump.seq)
        {
            continue;
        }
        if let Some(d) = dumps.latest_for_object(dump.object) {
            let row = crash_ui_row(&d);
            if let Some(line) = out.get_mut(n) {
                let _ = write!(line,
                    "  #{} object={} kind={:?} cause={:?} gen={} reload={} restart={} quarantined={}",
                    row.seq, row.object, row.kind, row.cause, row.generation,
                    row.can_reload, row.can_restart, row.quarantined);
            }
            n = n.saturating_add(1);
        }
    }
    n
}

// Boot self-test: pure core exercised with the real CR3 value;
// kernel additionally reloads CR3 (TLB flush) and probes VT-d.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BootReport {
    pub checks: u32,
    pub passed: u32,
    pub cr3_root: u64,
    pub switch_valid: bool,
}
pub fn boot_selftest(current_cr3: u64) -> BootReport {
    let mut checks = 0u32;
    let mut passed = 0u32;
    let mut check = |ok: bool| { checks += 1; if ok { passed += 1; } };
    let root = current_cr3 & CR3_ADDR_MASK;
    let mut pt = ArchPageTables::new();
    check(pt.register(0, if root == 0 { 0x10_0000 } else { root }, 1));
    let plan = pt.switch_plan(0, 0);
    check(plan.is_some());
    let switch_valid = plan.map(|p| validate_switch(&p, false).is_ok()).unwrap_or(false);
    check(switch_valid);
    check(cr3_value(0x1234, 0, false).is_none());
    let mut io = Iommu::new();
    check(io.map_dma(1, 0, 0x1_0000, 0x80_0000, 1, false, 1));
    check(io.translate(1, 0x1_0000, false) == Some(0x80_0000));
    check(io.revoke_domain(0) == 1);
    check(parse_dmar(b"DMAR").is_none());
    let mut rb = UpdateRollback::new();
    check(rb.begin_update() == Some(Slot::B));
    check(rb.boot_decision() == BootDecision::BootPending { attempt: 1 });
    check(rb.mark_boot_good() && rb.active == Slot::B);
    let mut grants = GrantSet::new();
    check(grants.grant(7, cap::NETWORK, 0, false));
    check(!grants.grant(7, cap::CAMERA, 0, false));
    check(grants.spawn_caps(7, cap::NETWORK | cap::CAMERA, 0) == cap::NETWORK);
    let entries = [BackupEntry { path_hash: 11, size: 100, hash64: 22,
                                 secret: false, category: 1 },
                   BackupEntry { path_hash: 12, size: 50, hash64: 23,
                                 secret: true, category: 2 }];
    let sum = backup_manifest_checksum(&entries);
    let plan_r = plan_restore(&entries, sum, false, true);
    check(plan_r.map(|p| p.files == 1 && p.skipped_secrets == 1).unwrap_or(false));
    // Slice 7 builders/gates (small values only; full tables are
    // unit/differential tested, not built on the boot stack).
    check(pml4_index(0xFFFF_8000_0010_0000) == KERNEL_HALF_START);
    check(va_is_low_canonical(0x7FFF_FFFF_F000) && !va_is_low_canonical(0xFFFF_8000_0000_0000));
    check(vtd_root_entry(0x40_0000) == Some((0x40_0001, 0)));
    check(vtd_context_entry(0x50_0000, VtdAddressWidth::Aw48, 4, false)
          .map(|(lo, hi)| lo & 1 == 1 && (hi >> 8) == 4).unwrap_or(false));
    check(vtd_context_entry(0x50_0000, VtdAddressWidth::Aw48, 0, false).is_none());
    check(vtd_sl_pte(0x80_0000, true, false) == Some(0x80_0001));
    check(vtd_sl_pte(0x80_0000, false, true).is_none());
    let gate = LiveSwitchGate::new();
    check(gate.may_go_live(DomainKind::BrowserTab)
          && !gate.may_go_live(DomainKind::Driver));
    BootReport { checks, passed, cr3_root: root, switch_valid }
}


// ---- Slice 7: live domain roots + VT-d root/context tables ----
// Same app-isolation GUID area as the file header.
//
// Per-domain CR3: a domain root is a fresh PML4 whose kernel half
// (entries 256..512) is copied verbatim from the live kernel root
// and whose user half (0..256) belongs to the domain alone. The
// kernel half being identical is what makes a live switch safe:
// kernel text/stack/heap stay mapped at the same addresses, so the
// switch (and the switch back) can always execute. Browser tab is
// the first kind allowed to go live; other kinds are refused by
// LiveSwitchGate until a tab switch has been proven (loaded, read
// back, returned). Builders/validators are pure and identical in
// Rust/Rattle; only execute_live_switch touches CR3, bare-metal
// only, with readback and rollback to the previous CR3 on mismatch.
//
// VT-d: root table (256 bus entries) -> context table (256 devfn
// entries per bus) -> second-level page tables. Translation is
// only enabled through vtd_enable_translation_proven, which takes
// a VtdTablesProof that certify_vtd_tables mints only when root +
// context tables validate, every assigned driver domain has a
// context entry, and at least one second-level DMA mapping exists
// per assigned domain. No tables / no mappings = no enable, ever:
// enabling translation with empty tables faults all DMA.

pub const PML4_ENTRIES: usize = 512;
pub const KERNEL_HALF_START: usize = 256;

pub fn pml4_index(va: u64) -> usize { ((va >> 39) & 0x1FF) as usize }
/// Low canonical half: bits 47..64 all zero (user space).
pub fn va_is_low_canonical(va: u64) -> bool { va < (1u64 << 47) }
/// High canonical half: bits 47..64 all one (kernel space).
pub fn va_is_high_canonical(va: u64) -> bool { va >= (!0u64 << 47) }

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RootError {
    KernelHalfEmpty,
    KernelEntryUserAccessible,
    UserEntryNotUser,
    BadEntryAddress,
    StaleNonPresentEntry,
    KernelHalfDiffers,
    UserHalfEmpty,
    UserIndexOutOfRange,
    EntryOccupied,
    BadDomain,
}

fn check_pml4_entry(entry: u64, kernel_half: bool) -> Result<bool, RootError> {
    if entry & pte::PRESENT == 0 {
        // Non-present must be exactly zero: a stale address with
        // PRESENT cleared is a landmine if anything sets the bit.
        if entry != 0 { return Err(RootError::StaleNonPresentEntry); }
        return Ok(false);
    }
    let addr = entry & CR3_ADDR_MASK;
    // Bits 6-7 are reserved in a PML4 entry (PS must be 0);
    // 0xFFF would wave them through to a #GP on CR3 load.
    if addr == 0
        || entry & !(CR3_ADDR_MASK | 0x3F | 0x700 | pte::NO_EXECUTE) != 0
    {
        return Err(RootError::BadEntryAddress);
    }
    if kernel_half && entry & pte::USER != 0 {
        return Err(RootError::KernelEntryUserAccessible);
    }
    if !kernel_half && entry & pte::USER == 0 {
        return Err(RootError::UserEntryNotUser);
    }
    Ok(true)
}

/// Build a domain PML4: kernel half copied verbatim from the live
/// kernel root, user half supplied by the domain builder. Refuses
/// a kernel half with nothing mapped (switch would fault on the
/// next instruction) or any user-accessible kernel entry.
pub fn build_domain_root(
    kernel_root: &[u64; PML4_ENTRIES],
    user_half: &[u64; KERNEL_HALF_START],
) -> Result<[u64; PML4_ENTRIES], RootError> {
    let mut kernel_present = 0u32;
    for &e in &kernel_root[KERNEL_HALF_START..] {
        if check_pml4_entry(e, true)? { kernel_present = kernel_present.saturating_add(1); }
    }
    if kernel_present == 0 { return Err(RootError::KernelHalfEmpty); }
    // Kernel root's own user half is not inherited: domains never
    // see the shell's user mappings.
    let mut out = [0u64; PML4_ENTRIES];
    out[KERNEL_HALF_START..].copy_from_slice(&kernel_root[KERNEL_HALF_START..]);
    for i in 0..KERNEL_HALF_START {
        let e = match user_half.get(i) {
            Some(v) => *v,
            None => break,
        };
        check_pml4_entry(e, false)?;
        if let Some(slot) = out.get_mut(i) { *slot = e; }
    }
    Ok(out)
}

/// Re-validate a built root against the kernel root it claims to
/// share: kernel half bit-identical, user half well-formed and
/// non-empty (a tab with no user mappings cannot run).
pub fn validate_domain_root(
    root: &[u64; PML4_ENTRIES],
    kernel_root: &[u64; PML4_ENTRIES],
) -> Result<u32, RootError> {
    if root[KERNEL_HALF_START..] != kernel_root[KERNEL_HALF_START..] {
        return Err(RootError::KernelHalfDiffers);
    }
    let mut kernel_present = 0u32;
    for &e in &root[KERNEL_HALF_START..] {
        if check_pml4_entry(e, true)? { kernel_present = kernel_present.saturating_add(1); }
    }
    if kernel_present == 0 { return Err(RootError::KernelHalfEmpty); }
    let mut user_present = 0u32;
    for &e in &root[..KERNEL_HALF_START] {
        if check_pml4_entry(e, false)? { user_present = user_present.saturating_add(1); }
    }
    if user_present == 0 { return Err(RootError::UserHalfEmpty); }
    Ok(user_present)
}

/// Install one user-half PML4 entry (points at the domain's PDPT
/// for that 512 GiB slot). Kernel-half indices are refused here:
/// the shared half is only ever written by build_domain_root.
pub fn install_user_pml4(
    root: &mut [u64; PML4_ENTRIES],
    va: u64,
    pdpt_phys: u64,
    writable: bool,
    executable: bool,
) -> Result<usize, RootError> {
    if !va_is_low_canonical(va) { return Err(RootError::UserIndexOutOfRange); }
    let idx = pml4_index(va);
    if idx >= KERNEL_HALF_START { return Err(RootError::UserIndexOutOfRange); }
    if pdpt_phys == 0 || pdpt_phys & !CR3_ADDR_MASK != 0 {
        return Err(RootError::BadEntryAddress);
    }
    match root.get(idx) {
        Some(&cur) if cur != 0 => return Err(RootError::EntryOccupied),
        Some(_) => {}
        None => return Err(RootError::UserIndexOutOfRange),
    }
    let mut e = pdpt_phys | pte::PRESENT | pte::USER;
    if writable { e |= pte::WRITABLE; }
    if !executable { e |= pte::NO_EXECUTE; }
    if let Some(slot) = root.get_mut(idx) { *slot = e; }
    Ok(idx)
}

/// A domain root that has passed validation: the only thing the
/// live switch accepts. Minted by certify_domain_root, so a root
/// whose kernel half differs can never reach CR3 through here.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BuiltDomainRoot {
    // Private fields: this is a capability token. With pub
    // fields any caller could forge one for an uncertified
    // root and live_switch_plan would accept it.
    domain: i32,
    kind: DomainKind,
    generation: u32,
    root_phys: u64,
    asid: u32,
    user_entries: u32,
}
impl BuiltDomainRoot {
    pub fn domain(&self) -> i32 { self.domain }
    pub fn kind(&self) -> DomainKind { self.kind }
    pub fn generation(&self) -> u32 { self.generation }
    pub fn root_phys(&self) -> u64 { self.root_phys }
    pub fn asid(&self) -> u32 { self.asid }
    pub fn user_entries(&self) -> u32 { self.user_entries }
}

pub fn certify_domain_root(
    domain: i32,
    kind: DomainKind,
    generation: u32,
    root_phys: u64,
    root: &[u64; PML4_ENTRIES],
    kernel_root: &[u64; PML4_ENTRIES],
) -> Result<BuiltDomainRoot, RootError> {
    if domain < 0 || domain as usize >= MAX_DOMAINS {
        return Err(RootError::BadDomain);
    }
    if root_phys == 0 || root_phys & !CR3_ADDR_MASK != 0 {
        return Err(RootError::BadEntryAddress);
    }
    let user_entries = validate_domain_root(root, kernel_root)?;
    Ok(BuiltDomainRoot {
        domain, kind, generation, root_phys,
        asid: domain as u32 + 1, user_entries,
    })
}

/// Browser-tab-first gate for live CR3 switches. Until one tab
/// switch has completed (load + readback + return to kernel root),
/// every other domain kind is refused. Counters are the evidence.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LiveSwitchGate {
    pub tab_proven: bool,
    pub live_switches: u64,
    pub rollbacks: u64,
    pub refused: u64,
    pub current_domain: i32,
}
impl LiveSwitchGate {
    pub const fn new() -> Self {
        Self { tab_proven: false, live_switches: 0, rollbacks: 0,
               refused: 0, current_domain: -1 }
    }
    pub fn may_go_live(&self, kind: DomainKind) -> bool {
        kind == DomainKind::BrowserTab || self.tab_proven
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LiveSwitchError {
    NotYetAllowed,
    BadRoot,
    ReadbackMismatch,
    HostStub,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LiveSwitchPlan {
    pub domain: i32,
    pub kind: DomainKind,
    pub cr3: u64,
    pub prev_cr3: u64,
    pub flush_tlb: bool,
}

/// Plan a live switch to a certified domain root. `prev_cr3` is
/// the CR3 to return to (kernel/shell root); it must itself be a
/// valid root so rollback always has somewhere safe to land.
pub fn live_switch_plan(
    built: &BuiltDomainRoot,
    prev_cr3: u64,
    pcid_enabled: bool,
    gate: &mut LiveSwitchGate,
) -> Result<LiveSwitchPlan, LiveSwitchError> {
    if !gate.may_go_live(built.kind) {
        gate.refused = gate.refused.saturating_add(1);
        return Err(LiveSwitchError::NotYetAllowed);
    }
    if prev_cr3 & CR3_ADDR_MASK == 0
        || prev_cr3 & !(CR3_ADDR_MASK | 0xFFF | CR3_NO_FLUSH) != 0 {
        return Err(LiveSwitchError::BadRoot);
    }
    let cr3 = cr3_value(built.root_phys,
                        if pcid_enabled { built.asid } else { 0 },
                        pcid_enabled)
        .ok_or(LiveSwitchError::BadRoot)?;
    Ok(LiveSwitchPlan {
        domain: built.domain, kind: built.kind, cr3,
        prev_cr3: prev_cr3 & !CR3_NO_FLUSH,
        // Without PCID a CR3 load flushes anyway; with PCID the
        // ASID differs per domain, so no manual flush is needed.
        flush_tlb: !pcid_enabled,
    })
}

/// Execute a live switch: load CR3, read it back, and on any
/// mismatch immediately reload the previous CR3 (kernel half is
/// shared, so both roots execute this code identically). A proven
/// tab switch unlocks the gate for other kinds. Host/Rattle stub
/// refuses without touching the gate counters that matter.
///
/// # Safety
/// The plan must come from live_switch_plan over a root frame that
/// stays allocated and unmodified while it is loaded, and the
/// caller must be running on a kernel stack (shared half).
pub unsafe fn execute_live_switch(
    plan: &LiveSwitchPlan,
    gate: &mut LiveSwitchGate,
) -> Result<u64, LiveSwitchError> {
    #[cfg(all(target_arch = "x86_64", target_os = "none"))]
    {
        load_cr3(plan.cr3);
        let back = read_cr3();
        if back & CR3_ADDR_MASK != plan.cr3 & CR3_ADDR_MASK {
            load_cr3(plan.prev_cr3);
            gate.rollbacks = gate.rollbacks.saturating_add(1);
            gate.current_domain = -1;
            return Err(LiveSwitchError::ReadbackMismatch);
        }
        gate.live_switches = gate.live_switches.saturating_add(1);
        gate.current_domain = plan.domain;
        if plan.kind == DomainKind::BrowserTab { gate.tab_proven = true; }
        Ok(back)
    }
    #[cfg(not(all(target_arch = "x86_64", target_os = "none")))]
    { let _ = (plan, gate); Err(LiveSwitchError::HostStub) }
}

/// Return to the previous (kernel/shell) root after a domain run.
/// Same readback discipline; failure here is reported, and the
/// caller must treat the domain root as still loaded.
///
/// # Safety
/// Same contract as execute_live_switch.
pub unsafe fn return_from_domain(
    plan: &LiveSwitchPlan,
    gate: &mut LiveSwitchGate,
) -> Result<u64, LiveSwitchError> {
    #[cfg(all(target_arch = "x86_64", target_os = "none"))]
    {
        load_cr3(plan.prev_cr3);
        let back = read_cr3();
        if back & CR3_ADDR_MASK != plan.prev_cr3 & CR3_ADDR_MASK {
            gate.rollbacks = gate.rollbacks.saturating_add(1);
            return Err(LiveSwitchError::ReadbackMismatch);
        }
        gate.current_domain = -1;
        Ok(back)
    }
    #[cfg(not(all(target_arch = "x86_64", target_os = "none")))]
    { let _ = (plan, gate); Err(LiveSwitchError::HostStub) }
}

// VT-d root/context/second-level table builders (legacy mode).
// Root entry (16 B): P bit0, context-table pointer bits 12..;
// high qword reserved zero. Context entry (16 B): low P bit0,
// FPD bit1, TT bits 2..4 (0 = multi-level translation), SLPTPTR
// bits 12..; high AW bits 0..3, DID bits 8..24. Second-level PTE:
// R bit0, W bit1, address bits 12...

pub const VTD_ROOT_ENTRIES: usize = 256;
pub const VTD_CONTEXT_ENTRIES: usize = 256;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VtdAddressWidth { Aw30, Aw39, Aw48, Aw57 }
impl VtdAddressWidth {
    pub fn encoding(self) -> u64 {
        match self { Self::Aw30 => 0, Self::Aw39 => 1,
                     Self::Aw48 => 2, Self::Aw57 => 3 }
    }
    pub fn levels(self) -> u32 {
        match self { Self::Aw30 => 3, Self::Aw39 => 3,
                     Self::Aw48 => 4, Self::Aw57 => 5 }
    }
    pub fn bits(self) -> u32 {
        match self { Self::Aw30 => 30, Self::Aw39 => 39,
                     Self::Aw48 => 48, Self::Aw57 => 57 }
    }
}

pub fn vtd_root_entry(context_table_phys: u64) -> Option<(u64, u64)> {
    if context_table_phys == 0 || context_table_phys & !CR3_ADDR_MASK != 0 {
        return None;
    }
    Some((context_table_phys | 1, 0))
}

pub fn vtd_context_entry(
    slpt_phys: u64,
    aw: VtdAddressWidth,
    domain_id: u16,
    fault_processing_disable: bool,
) -> Option<(u64, u64)> {
    if slpt_phys == 0 || slpt_phys & !CR3_ADDR_MASK != 0 { return None; }
    // DID 0 is reserved in this design so an uninitialised entry
    // can never alias a real driver domain.
    if domain_id == 0 { return None; }
    let mut lo = slpt_phys | 1; // P, TT=0 multi-level
    if fault_processing_disable { lo |= 1 << 1; }
    let hi = aw.encoding() | ((domain_id as u64) << 8);
    Some((lo, hi))
}

/// Second-level PTE. Write without read is refused: DMA windows
/// are read or read+write, never write-only.
pub fn vtd_sl_pte(phys: u64, read: bool, write: bool) -> Option<u64> {
    if phys == 0 || phys & !CR3_ADDR_MASK != 0 { return None; }
    if !read && !write { return None; }
    if write && !read { return None; }
    let mut e = phys;
    if read { e |= 1; }
    if write { e |= 1 << 1; }
    Some(e)
}

/// Index into a second-level table at `level` (1 = leaf 4 KiB,
/// 4 = top for Aw48) for an IOVA.
pub fn vtd_sl_index(iova: u64, level: u32) -> Option<usize> {
    if level == 0 || level > 5 { return None; }
    let shift = 12 + 9 * (level - 1);
    Some(((iova >> shift) & 0x1FF) as usize)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VtdTableError {
    BadAddress,
    EntryOccupied,
    StaleNonPresentEntry,
    ReservedBitsSet,
    EmptyRootTable,
    EmptyContextTable,
    ContextTableCountMismatch,
    DomainWithoutContext,
    DomainWithoutMapping,
    UnassignedDevicesNotIsolated,
    BadDomain,
}

/// Root table image: 256 entries x 16 B, exactly the frame the
/// hardware walks. Arch code copies this into an allocated frame
/// (and flushes caches where the platform requires it).
#[derive(Debug, Clone, Copy)]
pub struct VtdRootTable { pub entries: [u64; VTD_ROOT_ENTRIES * 2] }
impl VtdRootTable {
    pub const fn new() -> Self { Self { entries: [0; VTD_ROOT_ENTRIES * 2] } }
    pub fn set_bus(&mut self, bus: u8, context_table_phys: u64)
        -> Result<(), VtdTableError> {
        let (lo, hi) = vtd_root_entry(context_table_phys)
            .ok_or(VtdTableError::BadAddress)?;
        let i = bus as usize * 2;
        if self.entries[i] != 0 || self.entries[i + 1] != 0 {
            return Err(VtdTableError::EntryOccupied);
        }
        self.entries[i] = lo;
        self.entries[i + 1] = hi;
        Ok(())
    }
    pub fn present_buses(&self) -> u32 {
        let mut n = 0u32;
        for b in 0..VTD_ROOT_ENTRIES {
            if self.entries.get(b.saturating_mul(2))
                .map(|e| e & 1 != 0).unwrap_or(false)
            {
                n = n.saturating_add(1);
            }
        }
        n
    }
    pub fn validate(&self) -> Result<u32, VtdTableError> {
        let mut present = 0u32;
        for b in 0..VTD_ROOT_ENTRIES {
            let (lo, hi) = (self.entries[b * 2], self.entries[b * 2 + 1]);
            if lo & 1 == 0 {
                if lo != 0 || hi != 0 {
                    return Err(VtdTableError::StaleNonPresentEntry);
                }
                continue;
            }
            if hi != 0 || lo & !(CR3_ADDR_MASK | 1) != 0 {
                return Err(VtdTableError::ReservedBitsSet);
            }
            if lo & CR3_ADDR_MASK == 0 {
                return Err(VtdTableError::BadAddress);
            }
            present = present.saturating_add(1);
        }
        if present == 0 { return Err(VtdTableError::EmptyRootTable); }
        Ok(present)
    }
}

/// Context table image for one bus: 256 devfn entries x 16 B.
#[derive(Debug, Clone, Copy)]
pub struct VtdContextTable { pub entries: [u64; VTD_CONTEXT_ENTRIES * 2] }
impl VtdContextTable {
    pub const fn new() -> Self { Self { entries: [0; VTD_CONTEXT_ENTRIES * 2] } }
    pub fn set_device(&mut self, devfn: u8, slpt_phys: u64,
                      aw: VtdAddressWidth, domain_id: u16)
        -> Result<(), VtdTableError> {
        // FPD stays 0: faults are reported, never silently dropped.
        let (lo, hi) = vtd_context_entry(slpt_phys, aw, domain_id, false)
            .ok_or(VtdTableError::BadAddress)?;
        let i = devfn as usize * 2;
        if self.entries[i] != 0 || self.entries[i + 1] != 0 {
            return Err(VtdTableError::EntryOccupied);
        }
        self.entries[i] = lo;
        self.entries[i + 1] = hi;
        Ok(())
    }
    pub fn present_count(&self) -> u32 {
        let mut n = 0u32;
        for d in 0..VTD_CONTEXT_ENTRIES {
            if self.entries.get(d.saturating_mul(2))
                .map(|e| e & 1 != 0).unwrap_or(false)
            {
                n = n.saturating_add(1);
            }
        }
        n
    }
    /// Domain id installed for one devfn, if present.
    pub fn did_at(&self, devfn: u8) -> Option<u16> {
        let d = devfn as usize;
        if self.entries[d * 2] & 1 == 0 { return None; }
        Some(((self.entries[d * 2 + 1] >> 8) & 0xFFFF) as u16)
    }
    pub fn has_domain(&self, domain_id: u16) -> bool {
        for d in 0..VTD_CONTEXT_ENTRIES {
            let lo = self.entries.get(d.saturating_mul(2)).copied()
                .unwrap_or(0);
            let hi = self.entries
                .get(d.saturating_mul(2).saturating_add(1)).copied()
                .unwrap_or(0);
            if lo & 1 != 0 && ((hi >> 8) & 0xFFFF) as u16 == domain_id {
                return true;
            }
        }
        false
    }
    pub fn validate(&self) -> Result<u32, VtdTableError> {
        let mut present = 0u32;
        for d in 0..VTD_CONTEXT_ENTRIES {
            let (lo, hi) = (self.entries[d * 2], self.entries[d * 2 + 1]);
            if lo & 1 == 0 {
                if lo != 0 || hi != 0 {
                    return Err(VtdTableError::StaleNonPresentEntry);
                }
                continue;
            }
            // TT must be 0 (multi-level); pass-through (TT=1) would
            // give the device the whole physical address space.
            // FPD (bit 1) must also be 0: fault processing
            // disabled would silently drop DMA faults, which
            // set_device deliberately never does — a hand-built
            // table must not reintroduce it at certify time.
            if lo & 0b1110 != 0 || lo & !(CR3_ADDR_MASK | 0b1111) != 0 {
                return Err(VtdTableError::ReservedBitsSet);
            }
            if lo & CR3_ADDR_MASK == 0 {
                return Err(VtdTableError::BadAddress);
            }
            let aw = hi & 0b111;
            let did = (hi >> 8) & 0xFFFF;
            if aw > 3 || did == 0 || hi & !(0b111 | (0xFFFF << 8)) != 0 {
                return Err(VtdTableError::ReservedBitsSet);
            }
            present = present.saturating_add(1);
        }
        if present == 0 { return Err(VtdTableError::EmptyContextTable); }
        Ok(present)
    }
}

/// Install one second-level entry. Intermediate levels get R|W so
/// they never narrow the leaf's permissions; the leaf carries the
/// DMA window's actual read/write grant.
pub fn install_sl_entry(
    table: &mut [u64; PML4_ENTRIES],
    iova: u64,
    level: u32,
    phys: u64,
    read: bool,
    write: bool,
    leaf: bool,
) -> Result<usize, VtdTableError> {
    let idx = vtd_sl_index(iova, level).ok_or(VtdTableError::BadAddress)?;
    let entry = if leaf {
        vtd_sl_pte(phys, read, write)
    } else {
        vtd_sl_pte(phys, true, true)
    }.ok_or(VtdTableError::BadAddress)?;
    match table.get(idx) {
        Some(&cur) if cur != 0 => return Err(VtdTableError::EntryOccupied),
        Some(_) => {}
        None => return Err(VtdTableError::BadAddress),
    }
    if let Some(slot) = table.get_mut(idx) { *slot = entry; }
    Ok(idx)
}

pub const MAX_DRIVER_DEVICES: usize = 32;

#[derive(Debug, Clone, Copy)]
struct DriverDevice {
    used: bool, bus: u8, devfn: u8, domain: i32,
    domain_id: u16, generation: u32, mappings: u32,
}
impl DriverDevice {
    const EMPTY: Self = Self { used: false, bus: 0, devfn: 0, domain: -1,
                               domain_id: 0, generation: 0, mappings: 0 };
}

/// Which PCI device belongs to which driver domain (DID = domain
/// + 1). A device has exactly one owner; revoking a domain (crash
/// quiesce) frees its devices and their mapping counts together.
#[derive(Debug, Clone, Copy)]
pub struct DriverDomainAssignments {
    devices: [DriverDevice; MAX_DRIVER_DEVICES],
}
impl DriverDomainAssignments {
    pub const fn new() -> Self {
        Self { devices: [DriverDevice::EMPTY; MAX_DRIVER_DEVICES] }
    }
    pub fn assign(&mut self, bus: u8, devfn: u8, domain: i32,
                  generation: u32) -> Option<u16> {
        if domain < 0 || domain as usize >= MAX_DOMAINS { return None; }
        if self.devices.iter().any(|d| d.used && d.bus == bus && d.devfn == devfn) {
            return None;
        }
        let did = domain as u16 + 1;
        for d in self.devices.iter_mut() {
            if !d.used {
                *d = DriverDevice { used: true, bus, devfn, domain,
                                    domain_id: did, generation,
                                    mappings: 0 };
                return Some(did);
            }
        }
        None
    }
    /// Assign with an explicit per-driver DID (slice 11/13:
    /// each device has its own window/DID, so the assignment
    /// must carry that DID or certify rightly refuses the
    /// context entry). DID 0 and a DID already owned by
    /// another device are refused: two devices sharing a DID
    /// would share IOTLB entries and window identity.
    pub fn assign_with_did(&mut self, bus: u8, devfn: u8,
                           domain: i32, did: u16,
                           generation: u32) -> Option<u16> {
        if domain < 0 || domain as usize >= MAX_DOMAINS || did == 0 {
            return None;
        }
        if self.devices.iter().any(|d| d.used
            && ((d.bus == bus && d.devfn == devfn)
                || d.domain_id == did))
        {
            return None;
        }
        for d in self.devices.iter_mut() {
            if !d.used {
                *d = DriverDevice { used: true, bus, devfn, domain,
                                    domain_id: did, generation,
                                    mappings: 0 };
                return Some(did);
            }
        }
        None
    }
    /// Record `count` second-level mappings at once (identity
    /// windows install thousands of leaves; a per-leaf loop
    /// in the caller would be caller-bounded work).
    pub fn note_mappings(&mut self, bus: u8, devfn: u8,
                         count: u32) -> bool {
        for d in self.devices.iter_mut() {
            if d.used && d.bus == bus && d.devfn == devfn {
                d.mappings = d.mappings.saturating_add(count);
                return true;
            }
        }
        false
    }
    /// Record a second-level mapping installed for this device.
    pub fn note_mapping(&mut self, bus: u8, devfn: u8) -> bool {
        for d in self.devices.iter_mut() {
            if d.used && d.bus == bus && d.devfn == devfn {
                d.mappings = d.mappings.saturating_add(1);
                return true;
            }
        }
        false
    }
    pub fn generation_of(&self, bus: u8, devfn: u8) -> Option<u32> {
        self.devices.iter().find(|d| d.used && d.bus == bus && d.devfn == devfn)
            .map(|d| d.generation)
    }
    pub fn did_of(&self, bus: u8, devfn: u8) -> Option<u16> {
        self.devices.iter().find(|d| d.used && d.bus == bus && d.devfn == devfn)
            .map(|d| d.domain_id)
    }
    pub fn device_count(&self) -> u32 {
        let mut n = 0u32;
        for d in self.devices.iter() {
            if d.used { n = n.saturating_add(1); }
        }
        n
    }
    pub fn mappings_for_domain(&self, domain: i32) -> u32 {
        self.devices.iter().filter(|d| d.used && d.domain == domain)
            .fold(0u32, |a, d| a.saturating_add(d.mappings))
    }
    pub fn revoke_domain(&mut self, domain: i32) -> u32 {
        let mut n = 0u32;
        for d in self.devices.iter_mut() {
            if d.used && d.domain == domain {
                *d = DriverDevice::EMPTY;
                n = n.saturating_add(1);
            }
        }
        n
    }
}

/// Proof that real tables exist. Only certify_vtd_tables mints it;
/// vtd_enable_translation_proven accepts nothing else.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VtdTablesProof {
    // Private fields, same token discipline as
    // BuiltDomainRoot: only certify_vtd_tables mints one.
    root_phys: u64,
    buses_with_context: u32,
    context_entries: u32,
    driver_devices: u32,
    sl_mappings: u32,
}
impl VtdTablesProof {
    pub fn root_phys(&self) -> u64 { self.root_phys }
    pub fn buses_with_context(&self) -> u32 { self.buses_with_context }
    pub fn context_entries(&self) -> u32 { self.context_entries }
    pub fn driver_devices(&self) -> u32 { self.driver_devices }
    pub fn sl_mappings(&self) -> u32 { self.sl_mappings }
}

/// Certify root + context tables for enable. Every assigned driver
/// domain must appear in a context table and own at least one
/// second-level mapping; the context tables supplied must match
/// the buses present in the root table. When the DMAR says
/// INCLUDE_PCI_ALL, unassigned devices will fault once translation
/// is on, so the caller must explicitly accept that isolation
/// (fault_isolate_unassigned) or assign every device first.
pub fn certify_vtd_tables(
    root_phys: u64,
    root: &VtdRootTable,
    contexts: &[VtdContextTable],
    assignments: &DriverDomainAssignments,
    include_all: bool,
    fault_isolate_unassigned: bool,
) -> Result<VtdTablesProof, VtdTableError> {
    if root_phys == 0 || root_phys & !CR3_ADDR_MASK != 0 {
        return Err(VtdTableError::BadAddress);
    }
    let buses = root.validate()?;
    if contexts.len() != buses as usize {
        return Err(VtdTableError::ContextTableCountMismatch);
    }
    if assignments.device_count() == 0 {
        return Err(VtdTableError::DomainWithoutContext);
    }
    if include_all && !fault_isolate_unassigned {
        return Err(VtdTableError::UnassignedDevicesNotIsolated);
    }
    let mut context_entries = 0u32;
    for c in contexts {
        context_entries = context_entries.saturating_add(c.validate()?);
    }
    // No extra context entries: an entry for an unassigned
    // device would give it DMA the assignments never granted,
    // defeating fault-isolation of unassigned devices.
    if context_entries != assignments.device_count() {
        return Err(VtdTableError::DomainWithoutContext);
    }
    let mut sl_mappings = 0u32;
    for d in assignments.devices.iter().filter(|d| d.used) {
        // The device's bus must be present in the root table,
        // and contexts are supplied in present-bus order, so
        // the context table for this bus is known exactly.
        // (Previously any context table containing the DID
        // anywhere certified a device on a bus with no root
        // entry at all.)
        if root.entries.get((d.bus as usize).saturating_mul(2))
            .map(|e| e & 1 == 0).unwrap_or(true)
        {
            return Err(VtdTableError::DomainWithoutContext);
        }
        let mut ordinal = 0usize;
        for b in 0..d.bus as usize {
            if root.entries.get(b.saturating_mul(2))
                .map(|e| e & 1 != 0).unwrap_or(false)
            {
                ordinal = ordinal.saturating_add(1);
            }
        }
        match contexts.get(ordinal) {
            Some(c) if c.did_at(d.devfn) == Some(d.domain_id) => {}
            _ => return Err(VtdTableError::DomainWithoutContext),
        }
        // Per device, not just per domain: a second device in
        // the domain with no mapping would fault on first DMA.
        if d.mappings == 0 {
            return Err(VtdTableError::DomainWithoutMapping);
        }
        sl_mappings = sl_mappings.saturating_add(d.mappings);
    }
    Ok(VtdTablesProof {
        root_phys, buses_with_context: buses, context_entries,
        driver_devices: assignments.device_count(), sl_mappings,
    })
}

/// Context-cache invalidate for one domain (CCMD CIRG=10b, DID in
/// bits 0..16). Used when a driver domain is revoked/reassigned.
pub fn vtd_ccmd_domain_invalidate(domain_id: u16) -> u64 {
    vtd::CCMD_ICC | (0b10u64 << 61) | domain_id as u64
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VtdEnableStep {
    WriteRtaddr,
    SetRootTable,
    PollRootTableSet,
    InvalidateContextGlobal,
    EnableTranslation,
    PollTranslationEnabled,
    CheckFaults,
}
pub const VTD_ENABLE_SEQUENCE: [VtdEnableStep; 7] = [
    VtdEnableStep::WriteRtaddr,
    VtdEnableStep::SetRootTable,
    VtdEnableStep::PollRootTableSet,
    VtdEnableStep::InvalidateContextGlobal,
    VtdEnableStep::EnableTranslation,
    VtdEnableStep::PollTranslationEnabled,
    VtdEnableStep::CheckFaults,
];

/// Enable VT-d translation from certified tables only. Bounded
/// polls throughout; if translation does not come up or faults are
/// pending immediately after, TE is cleared again (rollback) so a
/// bad table cannot leave the machine faulting all DMA. Host stub
/// refuses.
///
/// # Safety
/// base_virt must be the mapped VT-d register block; the proof's
/// root frame and every table it points at must be live, copied to
/// the frames the entries name, and stay so while TE is set.
pub unsafe fn vtd_enable_translation_proven(
    base_virt: u64,
    proof: &VtdTablesProof,
    max_polls: u32,
) -> bool {
    #[cfg(all(target_arch = "x86_64", target_os = "none"))]
    {
        if base_virt == 0 || max_polls == 0 { return false; }
        let Some(rt) = vtd_rtaddr(proof.root_phys) else { return false };
        let w32 = |off: u64, v: u32| core::ptr::write_volatile((base_virt + off) as *mut u32, v);
        let r32 = |off: u64| core::ptr::read_volatile((base_virt + off) as *const u32);
        // Already on with some other root: refuse to swap live.
        if vtd_translation_enabled(r32(vtd::GSTS)) { return false; }
        core::ptr::write_volatile((base_virt + vtd::RTADDR) as *mut u64, rt);
        w32(vtd::GCMD, vtd_gcmd(false, true, false));
        let mut ok = false;
        for _ in 0..max_polls {
            if vtd_root_table_set(r32(vtd::GSTS)) { ok = true; break; }
            core::hint::spin_loop();
        }
        if !ok { return false; }
        core::ptr::write_volatile((base_virt + vtd::CCMD) as *mut u64,
                                  vtd_ccmd_global_invalidate());
        w32(vtd::GCMD, vtd_gcmd(true, false, false));
        let mut enabled = false;
        for _ in 0..max_polls {
            if vtd_translation_enabled(r32(vtd::GSTS)) { enabled = true; break; }
            core::hint::spin_loop();
        }
        if !enabled || vtd_fault_pending(r32(vtd::FSTS)) {
            // Rollback: clear TE and wait (bounded) for TES to drop.
            w32(vtd::GCMD, vtd_gcmd(false, false, false));
            for _ in 0..max_polls {
                if !vtd_translation_enabled(r32(vtd::GSTS)) { break; }
                core::hint::spin_loop();
            }
            return false;
        }
        true
    }
    #[cfg(not(all(target_arch = "x86_64", target_os = "none")))]
    { let _ = (base_virt, proof, max_polls); false }
}


// Slice 8 runtime helpers: pick second-level width from CAP.SAGAW,
// decode fault records, and disable translation (rollback /
// pre-driver boot proof). FRCD records start at CAP.FRO << 4;
// each is 16 B (VT-d spec, Fault Recording Register): low =
// FI, the page-aligned faulting IOVA; high = F bit63, T bit62
// (1 = read, 0 = write), AT bits 61..60, PASID bits 59..40,
// fault reason FR bits 39..32, SID bits 15..0. FSTS PPF bit1
// = primary fault pending, FRI bits 15..8 = first record.
// (Slice C fixed this decode: the qwords were swapped and
// the write flag inverted, so a real fault decoded as
// present=false with iova = the high qword.)
pub fn vtd_aw_from_cap(cap: u64) -> Option<VtdAddressWidth> {
    let sagaw = (cap >> 8) & 0x1F;
    // Prefer 39-bit (3 levels, QEMU intel-iommu), then 48/30/57.
    if sagaw & 0b00010 != 0 { return Some(VtdAddressWidth::Aw39); }
    if sagaw & 0b00100 != 0 { return Some(VtdAddressWidth::Aw48); }
    if sagaw & 0b00001 != 0 { return Some(VtdAddressWidth::Aw30); }
    if sagaw & 0b01000 != 0 { return Some(VtdAddressWidth::Aw57); }
    None
}
pub fn vtd_fault_record_offset(cap: u64) -> u64 { ((cap >> 24) & 0x3FF) << 4 }
pub fn vtd_num_fault_records(cap: u64) -> u32 { (((cap >> 40) & 0xFF) as u32) + 1 }

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct VtdFaultRecord {
    pub present: bool,
    pub write: bool,
    pub reason: u8,
    pub source_id: u16,
    pub iova: u64,
}
pub fn decode_vtd_fault_record(lo: u64, hi: u64) -> VtdFaultRecord {
    VtdFaultRecord {
        present: hi >> 63 != 0,
        // T: 1 = read request, 0 = write request.
        write: (hi >> 62) & 1 == 0,
        reason: ((hi >> 32) & 0xFF) as u8,
        source_id: (hi & 0xFFFF) as u16,
        iova: lo & !0xFFF,
    }
}
/// FSTS: PFO bit0, PPF bit1, APF bit2, PRO bit3, IQE bit4,
/// ICE bit5, ITE bit6, FRI bits 15..8 (first pending record).
pub fn vtd_fault_record_index(fsts: u32) -> u32 { (fsts >> 8) & 0xFF }

/// Clear TE and poll TES low (bounded). Used to roll back the
/// boot proof before drivers start DMA, and on driver-domain
/// teardown. Host stub refuses.
///
/// # Safety
/// base_virt must be the mapped VT-d register block.
pub unsafe fn vtd_disable_translation(base_virt: u64, max_polls: u32) -> bool {
    #[cfg(all(target_arch = "x86_64", target_os = "none"))]
    {
        if base_virt == 0 || max_polls == 0 { return false; }
        let w32 = |off: u64, v: u32| core::ptr::write_volatile((base_virt + off) as *mut u32, v);
        let r32 = |off: u64| core::ptr::read_volatile((base_virt + off) as *const u32);
        w32(vtd::GCMD, vtd_gcmd(false, false, false));
        for _ in 0..max_polls {
            if !vtd_translation_enabled(r32(vtd::GSTS)) { return true; }
            core::hint::spin_loop();
        }
        false
    }
    #[cfg(not(all(target_arch = "x86_64", target_os = "none")))]
    { let _ = (base_virt, max_polls); false }
}

/// Read pending fault record (if any) from hardware. Returns the
/// decoded record; present=false when FSTS shows none pending.
///
/// # Safety
/// base_virt must be the mapped VT-d register block.
pub unsafe fn vtd_read_fault(base_virt: u64, cap: u64) -> VtdFaultRecord {
    #[cfg(all(target_arch = "x86_64", target_os = "none"))]
    {
        if base_virt == 0 { return VtdFaultRecord::default(); }
        let fsts = core::ptr::read_volatile((base_virt + vtd::FSTS) as *const u32);
        if !vtd_fault_pending(fsts) { return VtdFaultRecord::default(); }
        let idx = vtd_fault_record_index(fsts) % vtd_num_fault_records(cap).max(1);
        let off = base_virt + vtd_fault_record_offset(cap) + idx as u64 * 16;
        let lo = core::ptr::read_volatile(off as *const u64);
        let hi = core::ptr::read_volatile((off + 8) as *const u64);
        decode_vtd_fault_record(lo, hi)
    }
    #[cfg(not(all(target_arch = "x86_64", target_os = "none")))]
    { let _ = (base_virt, cap); VtdFaultRecord::default() }
}

/// Clear every fault record (write 1 to each FRCD F bit, the
/// RW1C field in the high qword) and the FSTS fault bits
/// (PPF/PFO/APF/IQE/ICE/ITE/PRO are RW1C), then report
/// whether FSTS shows no primary fault pending. Used after
/// the slice-13 deliberate-fault test so the expected fault
/// does not poison the permanent-enable decision, and by
/// fault handling after a domain is isolated. Bounded by
/// CAP.NFR. Host stub refuses.
///
/// # Safety
/// base_virt must be the mapped VT-d register block.
pub unsafe fn vtd_clear_faults(base_virt: u64, cap: u64) -> bool {
    #[cfg(all(target_arch = "x86_64", target_os = "none"))]
    {
        if base_virt == 0 { return false; }
        let n = vtd_num_fault_records(cap).min(256);
        for i in 0..n {
            let off = base_virt + vtd_fault_record_offset(cap)
                + i as u64 * 16 + 8;
            let hi = core::ptr::read_volatile(off as *const u64);
            if hi >> 63 != 0 {
                core::ptr::write_volatile(off as *mut u64, 1u64 << 63);
            }
        }
        // RW1C fault bits 6..0 (PFO..ITE); FRI (15:8) is
        // read-only. PPF clears with the FRCD F bits above.
        core::ptr::write_volatile(
            (base_virt + vtd::FSTS) as *mut u32, 0x7F);
        let fsts = core::ptr::read_volatile(
            (base_virt + vtd::FSTS) as *const u32);
        !vtd_fault_pending(fsts)
    }
    #[cfg(not(all(target_arch = "x86_64", target_os = "none")))]
    { let _ = (base_virt, cap); false }
}

// ---- Slice 9: per-tab runtime switching + permanent VT-d ----
// Runtime tab switching: each browser tab owns a certified domain
// root; focusing a tab is a CR3 switch decision (flush on root or
// generation change), closing/crashing the active tab returns to
// the kernel root. Stale generations never switch.
pub const MAX_RUNTIME_TABS: usize = 16;
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TabSwitch { pub from_tab: u32, pub to_tab: u32, pub root_phys: u64, pub generation: u32, pub flush_tlb: bool }
#[derive(Debug, Clone, Copy)]
struct RuntimeTab { tab: u32, root_phys: u64, generation: u32, live: bool }
pub struct TabRuntime {
    tabs: [RuntimeTab; MAX_RUNTIME_TABS], pub active_tab: u32,
    pub active_generation: u32,
    pub switches: u32, pub refused_stale: u32, pub kernel_returns: u32,
}
impl TabRuntime {
    pub const fn new() -> Self { Self { tabs: [RuntimeTab{tab:0,root_phys:0,generation:0,live:false}; MAX_RUNTIME_TABS], active_tab: 0, active_generation: 0, switches: 0, refused_stale: 0, kernel_returns: 0 } }
    pub fn register(&mut self, tab: u32, root_phys: u64, generation: u32) -> bool {
        if tab == 0 || root_phys == 0 || root_phys & !CR3_ADDR_MASK != 0 || generation == 0 { return false; }
        if self.tabs.iter().any(|t| t.live && t.tab == tab) { return false; }
        // Two live tabs must never share a root frame.
        if self.tabs.iter().any(|t| t.live && t.root_phys == root_phys) { return false; }
        match self.tabs.iter_mut().find(|t| !t.live) {
            Some(slot) => { *slot = RuntimeTab{tab, root_phys, generation, live:true}; true }
            None => false,
        }
    }
    pub fn focus(&mut self, tab: u32, generation: u32) -> Option<TabSwitch> {
        let entry = self.tabs.iter().find(|t| t.live && t.tab == tab).copied()?;
        if entry.generation != generation {
            self.refused_stale = self.refused_stale.saturating_add(1);
            return None;
        }
        let from = self.active_tab;
        // Same tab, new generation (reloaded while active) is
        // a real root change and needs a flush too.
        let flush = from != tab || self.active_generation != generation;
        self.active_tab = tab;
        self.active_generation = generation;
        self.switches = self.switches.saturating_add(1);
        Some(TabSwitch{from_tab:from, to_tab:tab, root_phys:entry.root_phys, generation, flush_tlb: flush})
    }
    pub fn reload(&mut self, tab: u32, root_phys: u64) -> Option<u32> {
        if root_phys == 0 || root_phys & !CR3_ADDR_MASK != 0 { return None; }
        if self.tabs.iter().any(|t| t.live && t.tab != tab
            && t.root_phys == root_phys)
        {
            return None;
        }
        let slot = self.tabs.iter_mut().find(|t| t.live && t.tab == tab)?;
        // Generation exhaustion: refuse rather than wrap to a
        // generation a stale focus event might still carry.
        let generation = slot.generation.checked_add(1)?;
        slot.root_phys = root_phys;
        slot.generation = generation;
        Some(slot.generation)
    }
    /// Close/crash: if it was active the caller must load kernel CR3.
    pub fn close(&mut self, tab: u32) -> bool {
        let mut was_active = false;
        for slot in self.tabs.iter_mut() {
            if slot.live && slot.tab == tab { slot.live = false; was_active = self.active_tab == tab; }
        }
        if was_active {
            self.active_tab = 0;
            self.active_generation = 0;
            self.kernel_returns = self.kernel_returns.saturating_add(1);
        }
        was_active
    }
    pub fn live_tabs(&self) -> u32 {
        let mut n = 0u32;
        for t in self.tabs.iter() {
            if t.live { n = n.saturating_add(1); }
        }
        n
    }
}

// Permanent VT-d enable gate: translation may stay on past driver
// start only when every present DMA-capable device is assigned to
// a driver domain with mappings. Otherwise enabling permanently
// would fault unassigned drivers, so roll back after the proof.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VtdPermanent { KeepEnabled, RollbackUnassigned, RollbackNoMappings, RollbackFaultStorm }
pub fn vtd_permanent_decision(present_dma: u32, assigned_dma: u32, mappings: u32, faults: u32, fault_limit: u32) -> VtdPermanent {
    if fault_limit > 0 && faults >= fault_limit { return VtdPermanent::RollbackFaultStorm; }
    if assigned_dma < present_dma { return VtdPermanent::RollbackUnassigned; }
    if present_dma > 0 && mappings == 0 { return VtdPermanent::RollbackNoMappings; }
    VtdPermanent::KeepEnabled
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DmaFaultAction { Ignore, ClearAndIsolate, ClearAndQuarantineDomain, DisableTranslation }
pub struct DmaFaultLog { pub total: u32, pub isolated: u32, pub quarantined: u32, pub last_source: u16, pub last_reason: u8 }
impl DmaFaultLog {
    pub const fn new() -> Self { Self{total:0,isolated:0,quarantined:0,last_source:0,last_reason:0} }
    pub fn on_fault(&mut self, present: bool, source_id: u16, reason: u8, assigned_domain: Option<u32>, fault_limit: u32) -> DmaFaultAction {
        if !present { return DmaFaultAction::Ignore; }
        self.total = self.total.saturating_add(1);
        self.last_source = source_id; self.last_reason = reason;
        if fault_limit > 0 && self.total >= fault_limit { return DmaFaultAction::DisableTranslation; }
        match assigned_domain {
            Some(_) => { self.quarantined = self.quarantined.saturating_add(1); DmaFaultAction::ClearAndQuarantineDomain }
            None => { self.isolated = self.isolated.saturating_add(1); DmaFaultAction::ClearAndIsolate }
        }
    }
}


// ---- Slice 10: DMA enumeration/assignment, backup executor ----
// DMA inventory from PCI enumeration: a function is DMA-capable if
// bus-mastering is enabled in COMMAND or its class is a known DMA
// class (storage/network/display/multimedia/serial-bus). Bridges
// and host/ISA functions are not DMA masters themselves.
pub const MAX_DMA_DEVICES: usize = 32;
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DmaDevice { pub bus: u8, pub devfn: u8, pub class: u8,
    pub subclass: u8, pub bus_master: bool }
pub fn pci_is_dma_capable(class: u8, subclass: u8, command: u16) -> bool {
    // Host bridges and bridges are not DMA masters themselves,
    // whatever their COMMAND bus-master bit says.
    if class == 0x00 || class == 0x06 { return false; }
    if command & 0x4 != 0 { return true; }
    match class {
        0x01 | 0x02 | 0x03 | 0x04 | 0x0C => true,
        0x0B => subclass == 0x40,
        _ => false,
    }
}
#[derive(Debug, Clone, Copy)]
pub struct DmaInventory { devices: [DmaDevice; MAX_DMA_DEVICES],
    pub count: u32, pub overflow: u32 }
impl DmaInventory {
    pub const fn new() -> Self { Self { devices: [DmaDevice{bus:0,devfn:0,
        class:0,subclass:0,bus_master:false}; MAX_DMA_DEVICES],
        count: 0, overflow: 0 } }
    /// count is a pub field; never let a corrupt value slice
    /// past the fixed table (that would panic, not fault).
    fn live_len(&self) -> usize {
        (self.count as usize).min(MAX_DMA_DEVICES)
    }
    pub fn add(&mut self, bus: u8, devfn: u8, class: u8, subclass: u8,
               command: u16) -> bool {
        if !pci_is_dma_capable(class, subclass, command) { return false; }
        let i = self.live_len();
        if self.devices[..i].iter()
            .any(|d| d.bus == bus && d.devfn == devfn) { return false; }
        if i >= MAX_DMA_DEVICES {
            self.overflow = self.overflow.saturating_add(1);
            return false;
        }
        self.devices[i] = DmaDevice { bus, devfn, class, subclass,
            bus_master: command & 0x4 != 0 };
        // i < MAX here, so count == i (live_len clamp) and
        // this is exactly i + 1 with no cast.
        self.count = self.count.saturating_add(1); true
    }
    /// Add a device the caller has positively identified as a
    /// DMA master by vendor/device id, bypassing the class
    /// heuristic (QEMU's edu test device is class 0x00, which
    /// `pci_is_dma_capable` rightly refuses in general).
    /// Duplicate/capacity rules are identical to `add`.
    pub fn add_known_dma(&mut self, bus: u8, devfn: u8,
                         class: u8, subclass: u8) -> bool {
        let i = self.live_len();
        if self.devices[..i].iter()
            .any(|d| d.bus == bus && d.devfn == devfn) { return false; }
        if i >= MAX_DMA_DEVICES {
            self.overflow = self.overflow.saturating_add(1);
            return false;
        }
        self.devices[i] = DmaDevice { bus, devfn, class, subclass,
            bus_master: true };
        self.count = self.count.saturating_add(1); true
    }
    pub fn get(&self, i: u32) -> Option<DmaDevice> {
        self.devices.get(i as usize).copied()
            .filter(|_| (i as usize) < self.live_len())
    }
    pub fn buses_present(&self) -> u32 {
        let mut seen = [false; 256]; let mut n = 0u32;
        for d in &self.devices[..self.live_len()] {
            if !seen[d.bus as usize] {
                seen[d.bus as usize] = true;
                n = n.saturating_add(1);
            }
        } n
    }
    /// Assign every inventoried device to one kernel driver domain
    /// (identity-window mappings noted per device). Returns
    /// (assigned, mappings); permanent VT-d requires assigned ==
    /// count and overflow == 0.
    pub fn assign_all(&self, domain: i32, generation: u32,
                      mappings_each: u32,
                      out: &mut DriverDomainAssignments) -> (u32, u32) {
        let mut assigned = 0u32; let mut mappings = 0u32;
        for d in &self.devices[..self.live_len()] {
            if out.assign(d.bus, d.devfn, domain, generation).is_some() {
                assigned = assigned.saturating_add(1);
                // Bulk-note in O(1): mappings_each is caller
                // input and must not become a loop bound.
                for dev in out.devices.iter_mut() {
                    if dev.used && dev.bus == d.bus && dev.devfn == d.devfn {
                        dev.mappings =
                            dev.mappings.saturating_add(mappings_each);
                        mappings = mappings.saturating_add(mappings_each);
                    }
                }
            }
        } (assigned, mappings)
    }
}
/// 2 MiB second-level leaf (PS bit 7) for identity windows.
pub fn vtd_sl_pte_2m(phys: u64, read: bool, write: bool) -> Option<u64> {
    if phys & 0x1F_FFFF != 0 || phys & !CR3_ADDR_MASK != 0 { return None; }
    if !read || (write && !read) { return None; }
    let mut e = phys | (1 << 7) | 1;
    if write { e |= 1 << 1; }
    Some(e)
}
/// Identity-window plan: GiB covered by 2 MiB leaves from IOVA 0.
pub fn identity_window_gib(ram_bytes: u64) -> u32 {
    if ram_bytes == 0 { return 0; }
    let gib = ram_bytes.div_ceil(1 << 30);
    gib.clamp(1, 64) as u32
}

// Backup restore executor: verify -> snapshot -> apply -> commit,
// rollback on any hash mismatch. Pure state machine; the shell
// performs the file copies the steps name.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RestoreStep { VerifyManifest, TakeSnapshot, Apply(u32),
    Commit, Rollback, Done, Refused }
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RestoreExecutor { pub plan: RestorePlan, pub applied: u32,
    pub snapshot_taken: bool, pub rolled_back: bool }
impl RestoreExecutor {
    pub fn start(entries: &[BackupEntry], checksum: u64,
                 include_secrets: bool)
                 -> Result<(Self, RestoreStep), RestoreError> {
        let plan = plan_restore(entries, checksum, include_secrets, false)?;
        Ok((Self { plan, applied: 0, snapshot_taken: false,
                   rolled_back: false }, RestoreStep::TakeSnapshot))
    }
    pub fn snapshot_done(&mut self) -> RestoreStep {
        if self.rolled_back { return RestoreStep::Rollback; }
        // Idempotent: a second call reports the current step,
        // it does not rewind the executor to Apply(0).
        self.snapshot_taken = true;
        if self.applied >= self.plan.files { RestoreStep::Commit }
        else { RestoreStep::Apply(self.applied) }
    }
    /// Report one applied file; hash_ok=false rolls everything back.
    pub fn applied_file(&mut self, hash_ok: bool) -> RestoreStep {
        if !self.snapshot_taken { return RestoreStep::Refused; }
        if self.rolled_back { return RestoreStep::Rollback; }
        if self.applied >= self.plan.files {
            return RestoreStep::Refused;
        }
        if !hash_ok { self.rolled_back = true; return RestoreStep::Rollback; }
        self.applied += 1;
        if self.applied >= self.plan.files { RestoreStep::Commit }
        else { RestoreStep::Apply(self.applied) }
    }
    pub fn commit(&mut self) -> RestoreStep {
        if self.snapshot_taken && !self.rolled_back
            && self.applied >= self.plan.files {
            RestoreStep::Done
        } else { RestoreStep::Refused }
    }
}

// Live tab focus event from the desktop: focus carries the tab's
// current generation; a stale event (tab reloaded since the click
// was queued) is refused by TabRuntime and counted here.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FocusOutcome { Switched(u32), AlreadyActive, StaleRefused,
    UnknownTab }
pub fn desktop_tab_focus(rt: &mut TabRuntime, tab: u32,
                         generation: u32) -> FocusOutcome {
    if rt.active_tab == tab && rt.active_generation == generation {
        return FocusOutcome::AlreadyActive;
    }
    let before = rt.refused_stale;
    match rt.focus(tab, generation) {
        Some(sw) => FocusOutcome::Switched(sw.to_tab),
        None if rt.refused_stale > before => FocusOutcome::StaleRefused,
        None => FocusOutcome::UnknownTab,
    }
}


// ---- Slice 11: per-driver DMA windows ----
// Each DMA device gets its own domain id and a bounded window
// (IOVA range + permissions) instead of one shared identity
// domain. Windows are allocated from a pool, never overlap,
// translate only inside their range, and revoke on quarantine.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PerDriverWindow { pub did: u16, pub bus: u8, pub devfn: u8,
    pub iova_base: u64, pub size: u64, pub read: bool, pub write: bool,
    pub generation: u32, pub live: bool }
pub struct DmaWindowTable { windows: [PerDriverWindow; MAX_DMA_DEVICES],
    pub count: u32, next_iova: u64, pool_end: u64 }
impl DmaWindowTable {
    pub fn new(pool_base: u64, pool_size: u64) -> Self {
        Self { windows: [PerDriverWindow{did:0,bus:0,devfn:0,iova_base:0,
            size:0,read:false,write:false,generation:0,live:false};
            MAX_DMA_DEVICES], count: 0,
            next_iova: pool_base, pool_end: pool_base.saturating_add(pool_size) }
    }
    /// Window size by class: storage/network get 256 MiB,
    /// display/multimedia 64 MiB, serial-bus/other 16 MiB.
    pub fn window_size(class: u8) -> u64 {
        match class { 0x01 | 0x02 => 256 << 20,
                      0x03 | 0x04 => 64 << 20, _ => 16 << 20 }
    }
    fn live_len(&self) -> usize {
        (self.count as usize).min(MAX_DMA_DEVICES)
    }
    pub fn allocate(&mut self, d: DmaDevice, did: u16,
                    generation: u32) -> Option<PerDriverWindow> {
        // DID 0 is reserved, and a DID names one live window:
        // a duplicate would shadow the second window in
        // translate/revoke (first match wins).
        if did == 0 { return None; }
        if self.windows[..self.live_len()].iter()
            .any(|w| w.live && ((w.bus == d.bus && w.devfn == d.devfn)
                || w.did == did)) {
            return None;
        }
        let size = Self::window_size(d.class);
        let base = self.next_iova;
        if base.checked_add(size).map_or(true, |e| e > self.pool_end) {
            return None;
        }
        // Reuse a revoked slot; only the IOVA pool is monotonic.
        let idx = match self.windows[..self.live_len()].iter()
            .position(|w| !w.live)
        {
            Some(i) => i,
            None if self.live_len() < MAX_DMA_DEVICES => self.live_len(),
            None => return None,
        };
        let w = PerDriverWindow { did, bus: d.bus, devfn: d.devfn,
            iova_base: base, size, read: true, write: true,
            generation, live: true };
        match self.windows.get_mut(idx) {
            Some(slot) => *slot = w,
            None => return None,
        }
        self.next_iova = self.next_iova.saturating_add(size);
        if idx >= self.live_len() {
            self.count = self.count.saturating_add(1).min(32);
        }
        Some(w)
    }
    pub fn get(&self, i: u32) -> Option<PerDriverWindow> {
        self.windows.get(i as usize).copied()
            .filter(|_| (i as usize) < self.live_len())
    }
    /// Translate an IOVA inside a live window; None outside it,
    /// after revoke, or for a write to a read-only window.
    pub fn translate(&self, did: u16, iova: u64, write: bool)
                     -> Option<u64> {
        let w = self.windows[..self.live_len()].iter()
            .find(|w| w.live && w.did == did)?;
        if write && !w.write { return None; }
        if iova < w.iova_base
            || iova >= w.iova_base.saturating_add(w.size) {
            return None;
        }
        Some(iova - w.iova_base)
    }
    pub fn revoke(&mut self, did: u16) -> bool {
        let len = self.live_len();
        for w in &mut self.windows[..len] {
            if w.live && w.did == did { w.live = false; return true; }
        } false
    }
    pub fn live_count(&self) -> u32 {
        let mut n = 0u32;
        for w in self.windows[..self.live_len()].iter() {
            if w.live { n = n.saturating_add(1); }
        }
        n
    }
    /// Allocate a window + unique DID (first_did + index) for
    /// every inventoried device. Returns windows allocated.
    pub fn allocate_all(&mut self, inv: &DmaInventory,
                        first_did: u16, generation: u32) -> u32 {
        // All-or-nothing: a partial set of windows leaves some
        // devices windowless while callers may still install
        // context entries for them. Preflight pool, slots and
        // DID range (no wrap into 0 or a duplicate) first.
        let count = inv.live_len();
        if count == 0 { return 0; }
        if first_did == 0
            || first_did.checked_add(count as u16 - 1).is_none()
        {
            return 0;
        }
        if self.live_count() as usize + count > MAX_DMA_DEVICES {
            return 0;
        }
        let mut total = 0u64;
        for i in 0..count as u32 {
            let Some(d) = inv.get(i) else { return 0 };
            if self.windows[..self.live_len()].iter().any(|w| w.live
                && ((w.bus == d.bus && w.devfn == d.devfn)
                    || w.did == first_did.saturating_add(i.min(31) as u16)))
            {
                return 0;
            }
            total = match total.checked_add(Self::window_size(d.class)) {
                Some(t) => t,
                None => return 0,
            };
        }
        if self.next_iova.checked_add(total)
            .map_or(true, |e| e > self.pool_end)
        {
            return 0;
        }
        let mut n = 0u32;
        for i in 0..count as u32 {
            if let Some(d) = inv.get(i) {
                if self.allocate(
                    d,
                    first_did.saturating_add(i.min(31) as u16),
                    generation,
                ).is_some() {
                    n = n.saturating_add(1);
                }
            }
        }
        n
    }
}

// ---- Slice 12: driver DMA-mapping API (true IOVA) ----
// Drivers map physical pages into their own window; the IOVA
// handed to hardware is window_base+offset, translating to a
// non-identity physical address. Unmap/revoke kill translation.
pub const MAX_DMA_MAPPINGS: usize = 64;
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DmaMapping { pub did: u16, pub iova: u64, pub phys: u64,
    pub pages: u64, pub write: bool, pub live: bool }
pub struct DmaMappingTable { maps: [DmaMapping; MAX_DMA_MAPPINGS],
    pub count: u32 }
impl DmaMappingTable {
    pub fn new() -> Self { Self { maps: [DmaMapping{did:0,iova:0,
        phys:0,pages:0,write:false,live:false}; MAX_DMA_MAPPINGS],
        count: 0 } }
    fn live_len(&self) -> usize {
        (self.count as usize).min(MAX_DMA_MAPPINGS)
    }
    /// Map `pages` at `phys` into driver `did`'s window.
    /// Returns the IOVA for hardware, None if window dead,
    /// phys unaligned, or no room without overlap.
    pub fn map(&mut self, wt: &DmaWindowTable, did: u16,
               phys: u64, pages: u64, write: bool) -> Option<u64> {
        if pages == 0 || phys == 0 || phys % 4096 != 0 { return None; }
        let w = (0..wt.live_len() as u32).filter_map(|i| wt.get(i))
            .find(|w| w.live && w.did == did)?;
        if write && !w.write { return None; }
        let size = pages.checked_mul(4096)?;
        if size > w.size { return None; }
        // Physical end must not wrap (translate adds offsets).
        if phys.checked_add(size).is_none() { return None; }
        // First-fit inside the window, skipping live mappings.
        // Counted loop: each clash jumps past one live mapping,
        // so at most MAX_DMA_MAPPINGS jumps plus the fit.
        let mut base = w.iova_base;
        let mut found = false;
        for _step_map in 0usize..MAX_DMA_MAPPINGS.saturating_add(1) {
            if base.saturating_add(size)
                > w.iova_base.saturating_add(w.size) { return None; }
            let clash = self.maps[..self.live_len()].iter()
                .find(|m| m.live && m.did == did
                    && base < m.iova.saturating_add(
                        m.pages.saturating_mul(4096))
                    && m.iova < base.saturating_add(size));
            match clash { None => { found = true; break; }
                Some(m) => base = m.iova.saturating_add(
                    m.pages.saturating_mul(4096)) }
        }
        if !found { return None; }
        let slot = self.maps[..self.live_len()].iter()
            .position(|m| !m.live);
        let idx = match slot { Some(i) => i,
            None if self.live_len() < MAX_DMA_MAPPINGS => {
                let i = self.live_len();
                self.count = self.count.saturating_add(1); i }
            None => return None };
        // Unreachable (position is within live_len() <= 64
        // and the append branch checked live_len() < 64),
        // but the proof record drops that connection, so
        // state the bound where the index is used.
        if idx >= MAX_DMA_MAPPINGS { return None; }
        self.maps[idx] = DmaMapping { did, iova: base, phys,
            pages, write, live: true };
        Some(base)
    }
    pub fn unmap(&mut self, did: u16, iova: u64) -> bool {
        let len = self.live_len();
        for m in &mut self.maps[..len] {
            if m.live && m.did == did && m.iova == iova {
                m.live = false; return true; }
        } false
    }
    /// True IOVA translation: only via a live mapping of this
    /// driver; write needs a writable mapping.
    pub fn translate(&self, did: u16, iova: u64, write: bool)
                     -> Option<u64> {
        for m in self.maps[..self.live_len()].iter() {
            let end = m.iova.saturating_add(m.pages.saturating_mul(4096));
            if m.live && m.did == did && iova >= m.iova && iova < end {
                if write && !m.write { return None; }
                // map() checked phys + size: saturating is
                // identity on every reachable mapping.
                return Some(m.phys.saturating_add(iova - m.iova));
            }
        }
        None
    }
    pub fn revoke_driver(&mut self, did: u16) -> u32 {
        let mut n = 0u32;
        let len = self.live_len();
        for m in &mut self.maps[..len] {
            if m.live && m.did == did {
                m.live = false;
                n = n.saturating_add(1);
            }
        } n
    }
    pub fn live_count(&self) -> u32 {
        let mut n = 0u32;
        for m in self.maps[..self.live_len()].iter() {
            if m.live { n = n.saturating_add(1); }
        }
        n
    }
}

// ---- Slice 13: per-mapping second-level leaf programming ----
// LENAOS-LINK: 9a47210f-b2f0-497e-9fa3-6f2780a79d73 component=dma-windows area=dma mirrored=no
// Slices 11/12 gave each driver a DID, an IOVA window and a
// mapping table, but the hardware second-level tables were
// still one shared identity tree: a device could DMA to any
// identity address regardless of its window. This slice is
// the missing mechanism: a pure builder that programs real
// 4 KiB second-level leaves for a driver's mappings into
// that driver's own table tree (Aw39, 3 levels: top -> PD ->
// PT, the QEMU intel-iommu / common PC shape).
//
// The builder works on a caller-owned pool of frames. Frame
// 0 is the top table (contents caller-supplied: zeroed for a
// restricted driver, identity entries for a legacy driver).
// Frames `1..used` may be preloaded live tables (e.g. a copy
// of the shared identity PD for the GiB being overridden);
// allocation claims frames from `used` upward and zeroes
// them. The caller copies pool entries into the real frames
// the phys addresses name (kernel) or inspects them directly
// (host tests). Software `translate` walks pool-resident
// tables only: an entry pointing outside the pool (a shared
// identity PD) is real for hardware but not walkable here,
// and translate says so by returning None.
//
// Mapping over a 2 MiB identity leaf splits it: the new PT
// is filled with identity 4 KiB leaves carrying the old
// leaf's permissions, then the mapped pages override. Every
// other page of that 2 MiB keeps translating exactly as
// before, so programming a window mapping into a legacy
// identity tree cannot break the driver's existing DMA.
// Overlap policy lives in DmaMappingTable; map_range here
// replaces leaves (programming semantics) and is atomic
// with respect to pool exhaustion: it preflights the frames
// needed and mutates nothing if the pool is short.
pub const SL_MAX_MAP_PAGES: u64 = 1 << 16; // 256 MiB, max window
pub const SL_IOVA_LIMIT: u64 = 1 << 39; // Aw39

#[derive(Debug, Clone, Copy)]
pub struct SlFrame {
    pub phys: u64,
    pub entries: [u64; 512],
}
impl SlFrame {
    pub const fn new(phys: u64) -> Self {
        Self { phys, entries: [0; 512] }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SlError {
    BadAddress,
    PoolExhausted,
    /// A table entry points at a frame outside the pool, so
    /// the builder cannot safely modify/walk through it.
    ExternalTable,
}

fn sl_phys_ok(phys: u64) -> bool {
    phys != 0 && phys & 0xFFF == 0 && phys & !CR3_ADDR_MASK == 0
}

pub struct SlBuilder<'a> {
    frames: &'a mut [SlFrame],
    used: usize,
}

impl<'a> SlBuilder<'a> {
    /// Builder over `frames` with only frame 0 (top) live.
    pub fn new(frames: &'a mut [SlFrame]) -> Option<Self> {
        Self::with_used(frames, 1)
    }
    /// Builder with `frames[..used]` already live tables
    /// (top first). Refuses an empty/oversized `used`, a bad
    /// top phys, or duplicate frame phys addresses (a walk
    /// finding the wrong frame would corrupt another table).
    pub fn with_used(frames: &'a mut [SlFrame], used: usize)
        -> Option<Self>
    {
        if used == 0 || used > frames.len() { return None; }
        if !sl_phys_ok(frames[0].phys) { return None; }
        for i in 0..frames.len() {
            if !sl_phys_ok(frames[i].phys) { return None; }
            for j in i + 1..frames.len() {
                if frames[i].phys == frames[j].phys { return None; }
            }
        }
        Some(Self { frames, used })
    }
    pub fn top_phys(&self) -> u64 { self.frames[0].phys }
    pub fn frames_used(&self) -> usize { self.used }

    fn find(&self, phys: u64) -> Option<usize> {
        self.frames[..self.used].iter().position(|f| f.phys == phys)
    }
    fn alloc(&mut self) -> Option<usize> {
        if self.used >= self.frames.len() { return None; }
        let i = self.used;
        self.used += 1;
        self.frames[i].entries = [0; 512];
        Some(i)
    }
    /// Install a PD frame pointer in the top table (identity
    /// GiB entries). `gib` is the top index (IOVA >> 30).
    pub fn set_top_entry(&mut self, gib: usize, pd_phys: u64)
        -> Result<(), SlError>
    {
        if gib >= 512 || !sl_phys_ok(pd_phys) {
            return Err(SlError::BadAddress);
        }
        self.frames[0].entries[gib] =
            vtd_sl_pte(pd_phys, true, true).ok_or(SlError::BadAddress)?;
        Ok(())
    }

    /// Frames a map_range would need, without mutating.
    /// Walks 2 MiB spans (distinct PD/PT per span), so the
    /// count is exact for sequential ranges.
    fn frames_needed(&self, iova: u64, pages: u64)
        -> Result<usize, SlError>
    {
        let mut needed = 0usize;
        let mut pos = iova;
        let end = iova + pages * 4096;
        // GiB whose missing PD is already counted: spans are
        // sequential, so one PD serves every span in its GiB
        // (counting it per span overstates the need and
        // refuses maps the pool could actually hold).
        let mut pd_counted_gib: Option<u64> = None;
        while pos < end {
            let top_e = self.frames[0].entries[(pos >> 30) as usize];
            if top_e & 1 == 0 {
                if pd_counted_gib != Some(pos >> 30) {
                    needed += 1; // PD, once per GiB
                    pd_counted_gib = Some(pos >> 30);
                }
                needed += 1; // PT, once per 2 MiB span
            } else {
                let pd = self.find(top_e & CR3_ADDR_MASK)
                    .ok_or(SlError::ExternalTable)?;
                let pd_e = self.frames[pd].entries
                    [((pos >> 21) & 0x1FF) as usize];
                if pd_e & 1 == 0 || pd_e & (1 << 7) != 0 {
                    needed += 1; // PT (fresh or split)
                } else if self.find(pd_e & CR3_ADDR_MASK).is_none() {
                    return Err(SlError::ExternalTable);
                }
            }
            // Advance to the next 2 MiB boundary (or end).
            pos = ((pos >> 21) + 1) << 21;
            if pos > end && end % (1 << 21) != 0 {
                // Last partial span already counted.
                break;
            }
        }
        Ok(needed)
    }

    /// Program 4 KiB leaves mapping `iova..iova+pages*4K` to
    /// `phys..`, read always, write iff `write`. Atomic on
    /// pool exhaustion (preflighted); replaces existing
    /// leaves. Refuses unaligned/zero/oversized ranges and
    /// IOVAs at or beyond the Aw39 limit.
    pub fn map_range(&mut self, iova: u64, phys: u64,
                     pages: u64, write: bool) -> Result<(), SlError>
    {
        if pages == 0 || pages > SL_MAX_MAP_PAGES
            || iova & 0xFFF != 0 || phys & 0xFFF != 0 || phys == 0
        {
            return Err(SlError::BadAddress);
        }
        let size = pages * 4096;
        let iova_end = iova.checked_add(size).ok_or(SlError::BadAddress)?;
        if iova_end > SL_IOVA_LIMIT { return Err(SlError::BadAddress); }
        let phys_end = phys.checked_add(size).ok_or(SlError::BadAddress)?;
        if phys_end - 1 & !CR3_ADDR_MASK & !0xFFF != 0 {
            return Err(SlError::BadAddress);
        }
        let needed = self.frames_needed(iova, pages)?;
        if self.used + needed > self.frames.len() {
            return Err(SlError::PoolExhausted);
        }
        for p in 0..pages {
            let va = iova + p * 4096;
            let pa = phys + p * 4096;
            // Top -> PD (allocate if absent).
            let top_i = (va >> 30) as usize;
            let top_e = self.frames[0].entries[top_i];
            let pd = if top_e & 1 == 0 {
                let i = self.alloc().ok_or(SlError::PoolExhausted)?;
                let e = vtd_sl_pte(self.frames[i].phys, true, true)
                    .ok_or(SlError::BadAddress)?;
                self.frames[0].entries[top_i] = e;
                i
            } else {
                self.find(top_e & CR3_ADDR_MASK)
                    .ok_or(SlError::ExternalTable)?
            };
            // PD -> PT (allocate; split a 2 MiB leaf by
            // filling identity sub-leaves first).
            let pd_i = ((va >> 21) & 0x1FF) as usize;
            let pd_e = self.frames[pd].entries[pd_i];
            let pt = if pd_e & 1 != 0 && pd_e & (1 << 7) == 0 {
                self.find(pd_e & CR3_ADDR_MASK)
                    .ok_or(SlError::ExternalTable)?
            } else {
                let i = self.alloc().ok_or(SlError::PoolExhausted)?;
                if pd_e & 1 != 0 {
                    // Split: preserve identity + permissions
                    // for every sub-page of the 2 MiB leaf.
                    let base = pd_e & CR3_ADDR_MASK & !0x1F_FFFF;
                    let (r, w) = (pd_e & 1 != 0, pd_e & 2 != 0);
                    for s in 0..512u64 {
                        self.frames[i].entries[s as usize] =
                            vtd_sl_pte(base + s * 4096, r, w)
                                .unwrap_or(0);
                    }
                }
                let e = vtd_sl_pte(self.frames[i].phys, true, true)
                    .ok_or(SlError::BadAddress)?;
                self.frames[pd].entries[pd_i] = e;
                i
            };
            let pt_i = ((va >> 12) & 0x1FF) as usize;
            self.frames[pt].entries[pt_i] =
                vtd_sl_pte(pa, true, write).ok_or(SlError::BadAddress)?;
        }
        Ok(())
    }

    /// Clear 4 KiB leaves in `iova..iova+pages*4K`; returns
    /// how many present leaves were cleared. A 2 MiB leaf is
    /// never cleared by this call (split it via map_range
    /// first) and pool-external tables are left alone.
    pub fn unmap_range(&mut self, iova: u64, pages: u64) -> u32 {
        if pages == 0 || pages > SL_MAX_MAP_PAGES || iova & 0xFFF != 0 {
            return 0;
        }
        let mut cleared = 0u32;
        for p in 0..pages {
            let va = match iova.checked_add(p * 4096) {
                Some(v) if v < SL_IOVA_LIMIT => v,
                _ => break,
            };
            let top_e = self.frames[0].entries[(va >> 30) as usize];
            if top_e & 1 == 0 { continue; }
            let Some(pd) = self.find(top_e & CR3_ADDR_MASK) else {
                continue;
            };
            let pd_e = self.frames[pd].entries
                [((va >> 21) & 0x1FF) as usize];
            if pd_e & 1 == 0 || pd_e & (1 << 7) != 0 { continue; }
            let Some(pt) = self.find(pd_e & CR3_ADDR_MASK) else {
                continue;
            };
            let pt_i = ((va >> 12) & 0x1FF) as usize;
            if self.frames[pt].entries[pt_i] & 1 != 0 {
                self.frames[pt].entries[pt_i] = 0;
                cleared += 1;
            }
        }
        cleared
    }

    /// Software walk of pool-resident tables: the phys a DMA
    /// to `iova` would reach, or None if it would fault
    /// (absent entry, permission, or pool-external table).
    pub fn translate(&self, iova: u64, write: bool) -> Option<u64> {
        if iova >= SL_IOVA_LIMIT { return None; }
        let top_e = self.frames[0].entries[(iova >> 30) as usize];
        if top_e & 1 == 0 { return None; }
        let pd = self.find(top_e & CR3_ADDR_MASK)?;
        let pd_e = self.frames[pd].entries
            [((iova >> 21) & 0x1FF) as usize];
        if pd_e & 1 == 0 { return None; }
        if write && pd_e & 2 == 0 { return None; }
        if pd_e & (1 << 7) != 0 {
            // 2 MiB leaf.
            let base = pd_e & CR3_ADDR_MASK & !0x1F_FFFF;
            return Some(base + (iova & 0x1F_FFFF));
        }
        let pt = self.find(pd_e & CR3_ADDR_MASK)?;
        let pt_e = self.frames[pt].entries
            [((iova >> 12) & 0x1FF) as usize];
        if pt_e & 1 == 0 { return None; }
        if write && pt_e & 2 == 0 { return None; }
        Some((pt_e & CR3_ADDR_MASK) + (iova & 0xFFF))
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

    #[test]
    fn arch_page_tables_pte_switch_teardown() {
        assert_eq!(pte_flags(perm::READ|perm::EXEC, true),
                   Some(pte::PRESENT|pte::USER));
        assert_eq!(pte_flags(perm::READ|perm::WRITE, true),
                   Some(pte::PRESENT|pte::WRITABLE|pte::USER|pte::NO_EXECUTE));
        assert_eq!(pte_flags(perm::WRITE|perm::EXEC, true), None);
        assert_eq!(pte_flags(perm::GUARD, true), Some(0));
        assert_eq!(pte_flags(0x8000, true), None);
        let mut pt = ArchPageTables::new();
        assert!(pt.register(1, 0x10_0000, 1));
        assert!(pt.register(2, 0x20_0000, 1));
        assert!(!pt.register(1, 0x30_0000, 1));
        assert!(!pt.register(3, 0x1234, 1));
        let plan = pt.switch_plan(1, 2).unwrap();
        assert_eq!(plan.asid, 3);
        assert!(plan.flush_tlb);
        assert_eq!(plan.cr3 & !0xFFF, 0x20_0000);
        assert_eq!(pt.teardown(2), Some(0x20_0000));
        assert!(pt.switch_plan(1, 2).is_none());
        assert_eq!(pt.live_roots(), 1);
    }

    #[test]
    fn browser_tab_channel_intents_frames_stale() {
        let mut s = Supervisor::new();
        let tab = s.spawn(DomainKind::BrowserTab, -1, cap::NETWORK, 0);
        let mut broker = CapabilityBroker::new();
        let mut ch = BrowserTabChannel::new(10, tab, 1);
        assert_eq!(ch.send_intent(&mut broker, &s, Intent::NetworkFetch, 7, false),
                   BrokerDecision::Allow);
        assert_eq!(ch.send_intent(&mut broker, &s, Intent::CameraUse, 0, true),
                   BrokerDecision::DenyNoCap);
        assert!(ch.send_frame(800, 600, 0x4000));
        assert_eq!(ch.poll_intent(), Some((Intent::NetworkFetch, 7)));
        assert_eq!(ch.poll_intent(), None);
        assert_eq!(ch.last_frame, Some((800, 600, 0x4000)));
        assert!(ch.send_input(1, 2, 3));
        ch.tab_restarted(2);
        assert_eq!(ch.last_frame, None);
        assert_eq!(ch.to_tab.pop(), None);
        assert_eq!(ch.to_tab.dropped_stale, 1);
    }

    #[test]
    fn iommu_windows_translate_revoke_fault() {
        let mut io = Iommu::new();
        assert!(io.map_dma(5, 3, 0x1_0000, 0x80_0000, 4, true, 1));
        assert!(!io.map_dma(5, 3, 0x1_2000, 0x90_0000, 1, true, 1));
        assert!(io.map_dma(5, 3, 0x2_0000, 0xA0_0000, 1, false, 1));
        assert_eq!(io.translate(5, 0x1_1234, true), Some(0x80_1234));
        assert_eq!(io.translate(5, 0x2_0000, true), None);
        assert_eq!(io.translate(5, 0x9_0000, false), None);
        assert_eq!(io.faults, 2);
        assert_eq!(io.revoke_domain(3), 2);
        assert_eq!(io.windows_for(3), 0);
        assert_eq!(io.translate(5, 0x1_0000, false), None);
    }

    #[test]
    fn crash_telemetry_ui_rows() {
        let mut dumps = CrashDumpRing::new();
        dumps.record(1, 10, DomainKind::BrowserTab, CrashCause::Panic, 1, 5, 0,
                     Action::ShowCrashPage);
        dumps.record(2, 20, DomainKind::Driver, CrashCause::Fault, 2, 6, 3,
                     Action::Quarantine);
        let mut t = CrashTelemetry::new();
        t.observe(&dumps.latest_for_object(10).unwrap());
        t.observe(&dumps.latest_for_object(20).unwrap());
        let broker = CapabilityBroker::new();
        t.sync(&broker, &dumps);
        assert_eq!(t.total_crashes(), 2);
        assert_eq!(t.by_kind[0], 1);
        assert_eq!(t.by_kind[3], 1);
        assert_eq!(t.dumps_total, 2);
        let row = crash_ui_row(&dumps.latest_for_object(10).unwrap());
        assert!(row.can_reload && !row.quarantined);
        assert!(crash_ui_row(&dumps.latest_for_object(20).unwrap()).quarantined);
    }

    #[test]
    fn intent_frame_fuzz_deterministic_total() {
        let mut f = [0u8; INTENT_FRAME_LEN];
        encode_intent_frame(Intent::SettingsSet, 99, true, &mut f);
        assert_eq!(decode_intent_frame(&f), Some((Intent::SettingsSet, 99, true)));
        assert_eq!(decode_intent_frame(&f[..8]), None);
        let mut bad = f; bad[3] = 10;
        bad[15] = bad[..15].iter().fold(0u8, |a, b| a.wrapping_add(*b));
        assert_eq!(decode_intent_frame(&bad), None);
        let r1 = fuzz_intent_frames(0xC0FFEE, 2000);
        let r2 = fuzz_intent_frames(0xC0FFEE, 2000);
        assert_eq!(r1, r2);
        assert_eq!(r1.accepted + r1.rejected, 2000);
    }

    #[test]
    fn cr3_value_and_switch_validation() {
        assert_eq!(cr3_value(0x10_0000, 0, false), Some(0x10_0000));
        assert_eq!(cr3_value(0x10_0000, 3, true), Some(0x10_0003));
        assert_eq!(cr3_value(0x10_0000, 3, false), None);
        assert_eq!(cr3_value(0x1234, 0, false), None);
        assert_eq!(cr3_value(0, 0, false), None);
        assert_eq!(cr3_value(0x10_0000, 4096, true), None);
        let plan = SwitchPlan { cr3: 0x20_0000, asid: 0, flush_tlb: true };
        assert_eq!(validate_switch(&plan, false), Ok(0x20_0000));
        let bad = SwitchPlan { cr3: 0x20_0123, asid: 0, flush_tlb: true };
        // low bits are PCID space; root extraction still valid
        assert_eq!(validate_switch(&bad, false), Ok(0x20_0000));
        let zero = SwitchPlan { cr3: 0, asid: 0, flush_tlb: true };
        assert_eq!(validate_switch(&zero, false), Err(SwitchError::BadRoot));
    }

    #[test]
    fn vtd_registers_and_dmar_parse() {
        assert_eq!(vtd_gcmd(true, true, false), vtd::GCMD_TE | vtd::GCMD_SRTP);
        assert!(vtd_translation_enabled(vtd::GSTS_TES));
        assert!(!vtd_translation_enabled(0));
        assert_eq!(vtd_rtaddr(0x30_0000), Some(0x30_0000));
        assert_eq!(vtd_rtaddr(0x1234), None);
        assert_eq!(vtd_ccmd_global_invalidate() >> 61, 0b101);
        assert!(vtd_fault_pending(1 << 1));
        assert!(!vtd_fault_pending(1));
        assert!(!vtd_fault_pending(0));
        // Synthetic DMAR: 48-byte header + one DRHD.
        let mut b = [0u8; 48 + 16];
        b[0..4].copy_from_slice(b"DMAR");
        b[4..8].copy_from_slice(&64u32.to_le_bytes());
        b[36] = 39; // host address width - 1
        b[48..50].copy_from_slice(&0u16.to_le_bytes());
        b[50..52].copy_from_slice(&16u16.to_le_bytes());
        b[52] = 1; // INCLUDE_PCI_ALL
        b[56..64].copy_from_slice(&0xFED9_0000u64.to_le_bytes());
        let info = parse_dmar(&b).unwrap();
        assert_eq!(info.register_base, 0xFED9_0000);
        assert_eq!(info.drhd_count, 1);
        assert!(info.include_all);
        assert_eq!(parse_dmar(&b[..40]), None);
        let mut bad = b; bad[0] = b'X';
        assert_eq!(parse_dmar(&bad), None);
    }

    #[test]
    fn update_rollback_attempts_then_rollback() {
        let mut rb = UpdateRollback::new();
        assert_eq!(rb.boot_decision(), BootDecision::BootGood);
        assert_eq!(rb.begin_update(), Some(Slot::B));
        assert_eq!(rb.begin_update(), None);
        for a in 1..=MAX_BOOT_ATTEMPTS {
            assert_eq!(rb.boot_decision(), BootDecision::BootPending { attempt: a });
        }
        assert_eq!(rb.boot_decision(), BootDecision::Rollback);
        assert_eq!(rb.active, Slot::A);
        assert_eq!(rb.rollbacks, 1);
        assert_eq!(rb.begin_update(), Some(Slot::B));
        assert_eq!(rb.boot_decision(), BootDecision::BootPending { attempt: 1 });
        assert!(rb.mark_boot_good());
        assert_eq!(rb.active, Slot::B);
        assert_eq!(rb.boot_decision(), BootDecision::BootGood);
        assert!(!rb.manual_rollback());
    }

    #[test]
    fn grants_dangerous_confirm_expiry_revoke() {
        let mut g = GrantSet::new();
        assert!(g.grant(7, cap::NETWORK | cap::FILES_OWN, 0, false));
        assert!(!g.grant(7, cap::CAMERA, 0, false));
        assert!(g.grant(7, cap::CAMERA, 1000, true));
        assert_eq!(g.caps_for(7, 500), cap::NETWORK | cap::FILES_OWN | cap::CAMERA);
        // Expiry is per-grant-entry: merged entry expires at 1000.
        // Round 36: camera expiry no longer expires the
        // permanent network grant merged before it.
        assert_eq!(g.caps_for(7, 1000), cap::NETWORK | cap::FILES_OWN);
        assert!(g.grant(8, cap::NETWORK, 0, false));
        assert_eq!(g.spawn_caps(8, cap::NETWORK | cap::DEVICE, 0), cap::NETWORK);
        assert!(g.revoke(8, cap::NETWORK));
        assert_eq!(g.caps_for(8, 0), 0);
        assert!(!g.grant(9, 0, 0, true));
    }

    #[test]
    fn backup_restore_plan_verify_secrets_duplicates() {
        let entries = [
            BackupEntry { path_hash: 11, size: 100, hash64: 22, secret: false, category: 1 },
            BackupEntry { path_hash: 12, size: 50, hash64: 23, secret: true, category: 2 },
            BackupEntry { path_hash: 13, size: 25, hash64: 24, secret: false, category: 1 },
        ];
        let sum = backup_manifest_checksum(&entries);
        let p = plan_restore(&entries, sum, false, false).unwrap();
        assert_eq!((p.files, p.bytes, p.skipped_secrets), (2, 125, 1));
        assert!(p.needs_rollback_snapshot && !p.dry_run);
        let p2 = plan_restore(&entries, sum, true, true).unwrap();
        assert_eq!((p2.files, p2.skipped_secrets), (3, 0));
        assert!(!p2.needs_rollback_snapshot);
        assert_eq!(plan_restore(&entries, sum ^ 1, false, false),
                   Err(RestoreError::BadManifest));
        let dup = [entries[0], entries[0]];
        let dsum = backup_manifest_checksum(&dup);
        assert_eq!(plan_restore(&dup, dsum, false, false),
                   Err(RestoreError::DuplicatePath));
        assert_eq!(plan_restore(&[], 0, false, false), Err(RestoreError::Empty));
    }

    #[test]
    fn shell_status_render_and_boot_selftest() {
        let mut sh = ShellIsolation::new();
        assert!(sh.open(1, DomainKind::BrowserTab, 0, cap::NETWORK, 0));
        assert!(sh.open(2, DomainKind::App, 0, cap::FILES_OWN, 0));
        let mut dumps = CrashDumpRing::new();
        dumps.route_and_dump(&mut sh, 1, CrashCause::Panic, 5);
        let broker = CapabilityBroker::new();
        let mut lines = [StatusLine::EMPTY; MAX_STATUS_LINES];
        let n = render_isolation_status(&sh, &dumps, &broker, &mut lines);
        assert!(n >= 3);
        assert!(lines[0].as_str().starts_with("isolation: 1 domain"));
        assert!(lines[2].as_str().contains("object=1"));
        assert!(lines[2].as_str().contains("reload=true"));
        let report = boot_selftest(0x10_0000);
        assert_eq!(report.passed, report.checks);
        assert!(report.switch_valid);
        assert_eq!(report.cr3_root, 0x10_0000);
    }

    #[test]
    fn domain_root_kernel_half_shared_user_half_own() {
        let mut kernel = [0u64; PML4_ENTRIES];
        kernel[256] = 0x10_0000 | pte::PRESENT | pte::WRITABLE;
        kernel[511] = 0x11_0000 | pte::PRESENT;
        kernel[0] = 0x12_0000 | pte::PRESENT | pte::USER; // shell user half
        let mut user = [0u64; KERNEL_HALF_START];
        user[0] = 0x20_0000 | pte::PRESENT | pte::USER | pte::WRITABLE;
        let root = build_domain_root(&kernel, &user).unwrap();
        assert_eq!(root[256], kernel[256]);
        assert_eq!(root[511], kernel[511]);
        assert_eq!(root[0], user[0]); // domain's, not shell's 0x12_0000
        assert_eq!(validate_domain_root(&root, &kernel), Ok(1));
        // Tampered kernel half / user-accessible kernel entry refused.
        let mut bad = root;
        bad[256] |= pte::USER;
        assert_eq!(validate_domain_root(&bad, &kernel),
                   Err(RootError::KernelHalfDiffers));
        let mut bad_kernel = kernel;
        bad_kernel[300] = 0x13_0000 | pte::PRESENT | pte::USER;
        assert_eq!(build_domain_root(&bad_kernel, &user),
                   Err(RootError::KernelEntryUserAccessible));
        // Empty kernel half and stale non-present entries refused.
        assert_eq!(build_domain_root(&[0; PML4_ENTRIES], &user),
                   Err(RootError::KernelHalfEmpty));
        let mut stale = user;
        stale[3] = 0x20_0000; // address, PRESENT cleared
        assert_eq!(build_domain_root(&kernel, &stale),
                   Err(RootError::StaleNonPresentEntry));
        let mut nouser = user;
        nouser[0] &= !pte::USER;
        assert_eq!(build_domain_root(&kernel, &nouser),
                   Err(RootError::UserEntryNotUser));
    }

    #[test]
    fn install_user_pml4_bounds_and_occupancy() {
        let mut root = [0u64; PML4_ENTRIES];
        assert_eq!(install_user_pml4(&mut root, 0x4000_0000, 0x20_0000, true, false),
                   Ok(0));
        assert_eq!(root[0] & pte::USER, pte::USER);
        assert_eq!(root[0] & pte::NO_EXECUTE, pte::NO_EXECUTE);
        assert_eq!(install_user_pml4(&mut root, 0x4000_0000, 0x21_0000, true, false),
                   Err(RootError::EntryOccupied));
        // Kernel-half VA can never be installed through this door.
        assert_eq!(install_user_pml4(&mut root, 0xFFFF_8000_0000_0000, 0x20_0000, true, true),
                   Err(RootError::UserIndexOutOfRange));
        assert_eq!(install_user_pml4(&mut root, 0x80_0000_0000, 0x1234, true, true),
                   Err(RootError::BadEntryAddress));
        assert!(va_is_high_canonical(0xFFFF_8000_0000_0000));
        assert!(!va_is_high_canonical(0x0000_8000_0000_0000));
    }

    #[test]
    fn live_switch_gate_browser_tab_first() {
        let mut kernel = [0u64; PML4_ENTRIES];
        kernel[256] = 0x10_0000 | pte::PRESENT | pte::WRITABLE;
        let mut user = [0u64; KERNEL_HALF_START];
        user[0] = 0x20_0000 | pte::PRESENT | pte::USER;
        let root = build_domain_root(&kernel, &user).unwrap();
        let tab = certify_domain_root(1, DomainKind::BrowserTab, 1, 0x30_0000,
                                      &root, &kernel).unwrap();
        let driver = certify_domain_root(2, DomainKind::Driver, 1, 0x31_0000,
                                         &root, &kernel).unwrap();
        let mut gate = LiveSwitchGate::new();
        // Driver refused until a tab switch is proven.
        assert_eq!(live_switch_plan(&driver, 0x10_0000, false, &mut gate),
                   Err(LiveSwitchError::NotYetAllowed));
        assert_eq!(gate.refused, 1);
        let plan = live_switch_plan(&tab, 0x10_0000, false, &mut gate).unwrap();
        assert_eq!(plan.cr3, 0x30_0000);
        assert_eq!(plan.prev_cr3, 0x10_0000);
        assert!(plan.flush_tlb);
        // Host stub refuses and does not prove the gate.
        assert_eq!(unsafe { execute_live_switch(&plan, &mut gate) },
                   Err(LiveSwitchError::HostStub));
        assert!(!gate.tab_proven);
        // Simulated proven tab switch (bare metal sets this) unlocks.
        gate.tab_proven = true;
        assert!(live_switch_plan(&driver, 0x10_0000, true, &mut gate).is_ok());
        // Bad previous root refused: rollback needs a safe landing.
        assert_eq!(live_switch_plan(&tab, 0, false, &mut gate),
                   Err(LiveSwitchError::BadRoot));
        assert_eq!(certify_domain_root(-1, DomainKind::App, 1, 0x30_0000,
                                       &root, &kernel),
                   Err(RootError::BadDomain));
    }

    #[test]
    fn vtd_root_context_table_builders_validate() {
        let mut root = VtdRootTable::new();
        assert_eq!(root.validate(), Err(VtdTableError::EmptyRootTable));
        assert!(root.set_bus(0, 0x40_0000).is_ok());
        assert_eq!(root.set_bus(0, 0x41_0000), Err(VtdTableError::EntryOccupied));
        assert_eq!(root.set_bus(1, 0x1234), Err(VtdTableError::BadAddress));
        assert_eq!(root.validate(), Ok(1));
        assert_eq!(root.present_buses(), 1);
        let mut ctx = VtdContextTable::new();
        assert_eq!(ctx.validate(), Err(VtdTableError::EmptyContextTable));
        assert!(ctx.set_device(0x18, 0x50_0000, VtdAddressWidth::Aw48, 4).is_ok());
        assert_eq!(ctx.set_device(0x18, 0x51_0000, VtdAddressWidth::Aw48, 4),
                   Err(VtdTableError::EntryOccupied));
        assert_eq!(ctx.validate(), Ok(1));
        assert!(ctx.has_domain(4) && !ctx.has_domain(5));
        // Pass-through TT and DID 0 are refused at validation/build.
        let mut pt = ctx;
        pt.entries[0x18 * 2] |= 0b01 << 2;
        assert_eq!(pt.validate(), Err(VtdTableError::ReservedBitsSet));
        assert!(vtd_context_entry(0x50_0000, VtdAddressWidth::Aw48, 0, false).is_none());
        let (lo, hi) = vtd_context_entry(0x50_0000, VtdAddressWidth::Aw39, 7, false).unwrap();
        assert_eq!((lo >> 2) & 0b11, 0);
        assert_eq!(hi & 0b111, 1);
        assert_eq!((hi >> 8) & 0xFFFF, 7);
        assert_eq!(VtdAddressWidth::Aw48.levels(), 4);
    }

    #[test]
    fn vtd_sl_entries_and_driver_assignments() {
        assert_eq!(vtd_sl_index(0x1_0000, 1), Some(0x10));
        assert_eq!(vtd_sl_index(0x1_0000, 4), Some(0));
        assert_eq!(vtd_sl_index(0, 0), None);
        let mut table = [0u64; PML4_ENTRIES];
        assert_eq!(install_sl_entry(&mut table, 0x1_0000, 1, 0x80_0000, true, true, true),
                   Ok(0x10));
        assert_eq!(table[0x10], 0x80_0000 | 0b11);
        assert_eq!(install_sl_entry(&mut table, 0x1_0000, 1, 0x81_0000, true, false, true),
                   Err(VtdTableError::EntryOccupied));
        assert_eq!(install_sl_entry(&mut table, 0x2_0000, 1, 0x82_0000, false, true, true),
                   Err(VtdTableError::BadAddress));
        let mut a = DriverDomainAssignments::new();
        assert_eq!(a.assign(0, 0x18, 3, 1), Some(4));
        assert_eq!(a.assign(0, 0x18, 5, 1), None); // one owner only
        assert_eq!(a.did_of(0, 0x18), Some(4));
        assert!(a.note_mapping(0, 0x18));
        assert_eq!(a.mappings_for_domain(3), 1);
        assert_eq!(a.revoke_domain(3), 1);
        assert_eq!(a.did_of(0, 0x18), None);
        assert_eq!(a.mappings_for_domain(3), 0);
    }

    #[test]
    fn vtd_enable_requires_tables_context_and_mappings() {
        let mut root = VtdRootTable::new();
        root.set_bus(0, 0x40_0000).unwrap();
        let mut ctx = VtdContextTable::new();
        ctx.set_device(0x18, 0x50_0000, VtdAddressWidth::Aw48, 4).unwrap();
        let mut a = DriverDomainAssignments::new();
        a.assign(0, 0x18, 3, 1).unwrap();
        // No second-level mapping yet: enable must be refused.
        assert_eq!(certify_vtd_tables(0x3F_0000, &root, &[ctx], &a, false, false),
                   Err(VtdTableError::DomainWithoutMapping));
        a.note_mapping(0, 0x18);
        // Context count must match buses in the root table.
        assert_eq!(certify_vtd_tables(0x3F_0000, &root, &[], &a, false, false),
                   Err(VtdTableError::ContextTableCountMismatch));
        // INCLUDE_PCI_ALL needs explicit fault-isolation acceptance.
        assert_eq!(certify_vtd_tables(0x3F_0000, &root, &[ctx], &a, true, false),
                   Err(VtdTableError::UnassignedDevicesNotIsolated));
        let proof = certify_vtd_tables(0x3F_0000, &root, &[ctx], &a, true, true)
            .unwrap();
        assert_eq!(proof.root_phys(), 0x3F_0000);
        assert_eq!((proof.buses_with_context(), proof.context_entries(),
                    proof.driver_devices(), proof.sl_mappings()), (1, 1, 1, 1));
        // Host stub never enables, even with a valid proof.
        assert!(!unsafe { vtd_enable_translation_proven(0xFED9_0000, &proof, 100) });
        assert_eq!(VTD_ENABLE_SEQUENCE[0], VtdEnableStep::WriteRtaddr);
        assert_eq!(VTD_ENABLE_SEQUENCE[6], VtdEnableStep::CheckFaults);
        assert_eq!(vtd_ccmd_domain_invalidate(4) >> 61, 0b110);
        assert_eq!(vtd_ccmd_domain_invalidate(4) & 0xFFFF, 4);
    }

    #[test]
    fn vtd_aw_fault_decode_and_disable_stub() {
        // QEMU intel-iommu CAP from slice 6 probe.
        let cap = 0xd200_8c22_2602_06u64;
        assert_eq!(vtd_aw_from_cap(cap), Some(VtdAddressWidth::Aw39));
        assert_eq!(vtd_aw_from_cap(0), None);
        // Spec layout: lo = FI (faulting IOVA page), hi =
        // F|T|FR|SID; T=0 is a write fault. (Slice C: this
        // test previously encoded the swapped layout.)
        let hi = (1u64<<63)|(5u64<<32)|0x0018;
        let r = decode_vtd_fault_record(0xDEAD_0000, hi);
        assert!(r.present && r.write && r.reason==5 && r.source_id==0x18 && r.iova==0xDEAD_0000);
        let hi = (1u64<<63)|(1u64<<62)|(6u64<<32)|0x00F8;
        let r = decode_vtd_fault_record(0x1_0000_0000, hi);
        assert!(r.present && !r.write && r.reason==6 && r.source_id==0xF8);
        assert!(vtd_fault_pending(1 << 1) && !vtd_fault_pending(1) && !vtd_fault_pending(3 << 8));
        assert!(!unsafe { vtd_clear_faults(0xFED9_0000, cap) });
        assert_eq!(vtd_fault_record_index(0x300), 3);
        assert!(!unsafe { vtd_disable_translation(0xFED9_0000, 10) });
        assert!(!unsafe { vtd_read_fault(0xFED9_0000, cap) }.present);
    }
    #[test]
    fn slice9_tab_runtime_and_vtd_permanent() {
        let mut tr = TabRuntime::new();
        assert!(tr.register(1, 0x10_0000, 1)); assert!(tr.register(2, 0x11_0000, 1));
        assert!(!tr.register(1, 0x12_0000, 1)); assert!(!tr.register(3, 0x1234, 1));
        assert_eq!(tr.focus(1, 1).unwrap().root_phys, 0x10_0000);
        assert!(tr.focus(2, 1).unwrap().flush_tlb);
        assert!(tr.focus(1, 99).is_none()); assert_eq!(tr.refused_stale, 1);
        assert_eq!(tr.reload(1, 0x13_0000), Some(2));
        assert!(tr.focus(1, 1).is_none()); assert!(tr.focus(1, 2).is_some());
        assert!(tr.close(1)); assert_eq!(tr.active_tab, 0); assert_eq!(tr.kernel_returns, 1);
        assert_eq!(vtd_permanent_decision(2,2,3,0,16), VtdPermanent::KeepEnabled);
        assert_eq!(vtd_permanent_decision(3,2,3,0,16), VtdPermanent::RollbackUnassigned);
        assert_eq!(vtd_permanent_decision(2,2,0,0,16), VtdPermanent::RollbackNoMappings);
        assert_eq!(vtd_permanent_decision(2,2,3,16,16), VtdPermanent::RollbackFaultStorm);
        let mut log = DmaFaultLog::new();
        assert_eq!(log.on_fault(false,0,0,None,16), DmaFaultAction::Ignore);
        assert_eq!(log.on_fault(true,0x18,5,None,16), DmaFaultAction::ClearAndIsolate);
        assert_eq!(log.on_fault(true,0xF8,6,Some(3),16), DmaFaultAction::ClearAndQuarantineDomain);
        assert_eq!((log.total,log.isolated,log.quarantined), (2,1,1));
    }

    #[test]
    fn slice10_dma_inventory_assignment_backup_executor() {
        assert!(pci_is_dma_capable(0x01,0x06,0));
        // Round 36: bridges are not DMA masters even with
        // the COMMAND bus-master bit set.
        assert!(!pci_is_dma_capable(0x06,0x01,0x4));
        assert!(!pci_is_dma_capable(0x06,0x01,0));
        let mut inv = DmaInventory::new();
        assert!(inv.add(0,0xF8,0x01,0x06,0x4)); // SATA 00:1f.2
        assert!(inv.add(0,0x10,0x02,0x00,0));
        assert!(!inv.add(0,0xF8,0x01,0x06,0x4)); // duplicate
        assert!(!inv.add(0,0x00,0x06,0x00,0)); // host bridge
        assert_eq!((inv.count, inv.buses_present()), (2,1));
        let mut assign = DriverDomainAssignments::new();
        let (assigned, mappings) = inv.assign_all(3,1,4,&mut assign);
        assert_eq!((assigned,mappings),(2,8));
        assert_eq!(vtd_permanent_decision(inv.count,assigned,mappings,0,16),
                   VtdPermanent::KeepEnabled);
        assert_eq!(vtd_sl_pte_2m(0x20_0000,true,true),
                   Some(0x20_0000|(1<<7)|0b11));
        assert_eq!(vtd_sl_pte_2m(0x10_0000,true,true),None);
        assert_eq!(identity_window_gib(3<<30),3);
        // Round 36: no RAM, no identity window.
        assert_eq!(identity_window_gib(0),0);
        let entries = [BackupEntry{path_hash:11,size:10,hash64:1,
            secret:false,category:0},
            BackupEntry{path_hash:12,size:20,hash64:2,secret:true,
            category:0}];
        let sum = backup_manifest_checksum(&entries);
        let (mut ex, step) = RestoreExecutor::start(&entries,sum,false)
            .unwrap();
        assert_eq!(step, RestoreStep::TakeSnapshot);
        assert_eq!(ex.applied_file(true), RestoreStep::Refused);
        assert_eq!(ex.snapshot_done(), RestoreStep::Apply(0));
        assert_eq!(ex.applied_file(true), RestoreStep::Commit);
        assert_eq!(ex.commit(), RestoreStep::Done);
        let (mut ex2, _) = RestoreExecutor::start(&entries,sum,true)
            .unwrap();
        ex2.snapshot_done();
        assert_eq!(ex2.applied_file(false), RestoreStep::Rollback);
        assert_eq!(ex2.commit(), RestoreStep::Refused);
        let mut rt = TabRuntime::new();
        rt.register(1,0x10_0000,1); rt.register(2,0x11_0000,1);
        assert_eq!(desktop_tab_focus(&mut rt,1,1),FocusOutcome::Switched(1));
        assert_eq!(desktop_tab_focus(&mut rt,1,1),FocusOutcome::AlreadyActive);
        assert_eq!(desktop_tab_focus(&mut rt,2,9),FocusOutcome::StaleRefused);
        assert_eq!(desktop_tab_focus(&mut rt,7,1),FocusOutcome::UnknownTab);
    }

    #[test]
    fn slice11_per_driver_dma_windows() {
        let mut inv = DmaInventory::new();
        assert!(inv.add(0, 0xF8, 0x01, 0x06, 0x4));
        assert!(inv.add(0, 0x10, 0x02, 0x00, 0));
        assert!(inv.add(0, 0x18, 0x0C, 0x03, 0));
        let mut wt = DmaWindowTable::new(0x1_0000_0000, 1 << 30);
        assert_eq!(wt.allocate_all(&inv, 4, 1), 3);
        assert_eq!(wt.live_count(), 3);
        let w0 = wt.get(0).unwrap(); let w1 = wt.get(1).unwrap();
        assert_ne!(w0.did, w1.did);
        assert!(w1.iova_base >= w0.iova_base + w0.size); // no overlap
        assert_eq!(wt.translate(w0.did, w0.iova_base + 0x1000, true),
                   Some(0x1000));
        assert_eq!(wt.translate(w0.did, w0.iova_base + w0.size, false),
                   None); // outside window
        assert_eq!(wt.translate(99, w0.iova_base, false), None);
        assert!(wt.revoke(w0.did));
        assert_eq!(wt.translate(w0.did, w0.iova_base, false), None);
        assert_eq!(wt.live_count(), 2);
        // Pool exhaustion refused, not wrapped.
        let mut small = DmaWindowTable::new(0, 32 << 20);
        assert_eq!(small.allocate_all(&inv, 4, 1), 0);
    }
    #[test]
    fn slice12_dma_mapping_true_iova() {
        let mut inv = DmaInventory::new();
        assert!(inv.add(0, 0xF8, 0x01, 0x06, 0x4));
        assert!(inv.add(0, 0x10, 0x02, 0x00, 0));
        let mut wt = DmaWindowTable::new(0x1_0000_0000, 1 << 30);
        assert_eq!(wt.allocate_all(&inv, 4, 1), 2);
        let mut mt = DmaMappingTable::new();
        // Non-identity: IOVA in window, phys elsewhere.
        let iova = mt.map(&wt, 4, 0x80_0000, 4, true).unwrap();
        assert!(iova >= 0x1_0000_0000);
        assert_eq!(mt.translate(4, iova + 0x1234, true),
                   Some(0x80_1234));
        // Other driver cannot use it; unmapped IOVA faults.
        assert_eq!(mt.translate(5, iova, false), None);
        assert_eq!(mt.translate(4, iova + 0x4000, false), None);
        // Second mapping does not overlap the first.
        let i2 = mt.map(&wt, 4, 0x90_0000, 1, false).unwrap();
        assert!(i2 >= iova + 0x4000);
        assert_eq!(mt.translate(4, i2, true), None); // read-only
        // Unaligned / dead window refused.
        assert_eq!(mt.map(&wt, 4, 0x123, 1, true), None);
        assert_eq!(mt.map(&wt, 99, 0x80_0000, 1, true), None);
        assert!(mt.unmap(4, iova));
        assert_eq!(mt.translate(4, iova, false), None);
        assert_eq!(mt.revoke_driver(4), 1);
        assert_eq!(mt.live_count(), 0);
    }
    #[test]
    fn slice13_sl_leaf_programming() {
        // Restricted tree: only the mapped window translates.
        let mut pool: [SlFrame; 8] = core::array::from_fn(
            |i| SlFrame::new(0x10_0000 + (i as u64) * 0x1000));
        let mut b = SlBuilder::new(&mut pool).unwrap();
        b.map_range(0x1_0000_0000, 0x80_0000, 1, true).unwrap();
        assert_eq!(b.translate(0x1_0000_0000, true), Some(0x80_0000));
        assert_eq!(b.translate(0x80_0000, true), None); // identity faults
        assert_eq!(b.translate(0x1_0000_1000, false), None);
        assert_eq!(b.frames_used(), 3);
        assert_eq!(b.unmap_range(0x1_0000_0000, 1), 1);
        assert_eq!(b.translate(0x1_0000_0000, false), None);
        // Pool exhaustion is atomic.
        let mut small: [SlFrame; 2] = core::array::from_fn(
            |i| SlFrame::new(0x20_0000 + (i as u64) * 0x1000));
        let mut b = SlBuilder::new(&mut small).unwrap();
        assert_eq!(b.map_range(0x1_0000_0000, 0x80_0000, 1, true),
                   Err(SlError::PoolExhausted));
        assert_eq!(b.frames_used(), 1);
        assert_eq!(b.translate(0x1_0000_0000, false), None);
        // Boundaries.
        assert!(b.map_range(1 << 39, 0x80_0000, 1, true).is_err());
        assert!(b.map_range(0x1000, 0, 1, true).is_err());
        assert!(b.map_range(0x1000, 0x80_0000, 0, true).is_err());
    }
}
