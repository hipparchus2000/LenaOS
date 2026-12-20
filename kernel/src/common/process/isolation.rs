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
}
