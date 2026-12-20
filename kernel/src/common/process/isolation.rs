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
}
