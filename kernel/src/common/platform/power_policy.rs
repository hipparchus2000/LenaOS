// LENAOS-LINK: cab77cec-9af2-4d7c-8de1-73283e11e32d component=power-policy area=power mirrored=no
//! LenaOS 1.1 power-management policy (pure logic,
//! host-tested in `tests/services11_host_test.rs`).
//!
//! Before 1.1 power was readout + explicit commands only:
//! ACPI tables parsed, `power suspend` (S3) and shutdown
//! (S5) on demand, thermal advice printed. Nothing decided
//! anything. This module is the decision layer: idle
//! timeouts (dim -> display-off -> sleep), separate AC /
//! battery profiles, battery low/critical thresholds with
//! hysteresis, and an inhibit switch (backup/printing/
//! inference must not be slept under). It emits edge-triggered
//! actions; actuation lives in `platform::mod` (overlay
//! dim/blank, announcements, and — only when the user has
//! explicitly enabled auto-sleep — an S3 request surfaced to
//! the shell, because S3 resume re-init is main-loop work).
//!
//! Honest limits: there is no ACPI battery driver (that is
//! AML `_BST` evaluation), so battery percentage is an input
//! (`power battery <pct>`) until a fuel-gauge/AML slice
//! lands; on mains-only machines the battery legs simply
//! never fire. Display dim/off is a framebuffer overlay, not
//! DPMS/backlight control — the panel stays powered.

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum PowerSource {
    Ac,
    Battery,
    /// No battery information (desktop/QEMU): AC profile.
    Unknown,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum PowerState {
    Active,
    Dimmed,
    DisplayOff,
    /// Sleep has been requested/due; waiting on actuation or
    /// a wake event.
    SleepDue,
}

impl PowerState {
    pub fn name(self) -> &'static str {
        match self {
            PowerState::Active => "active",
            PowerState::Dimmed => "dimmed",
            PowerState::DisplayOff => "display-off",
            PowerState::SleepDue => "sleep-due",
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum CriticalAction {
    WarnOnly,
    Sleep,
    Shutdown,
}

impl CriticalAction {
    pub fn name(self) -> &'static str {
        match self {
            CriticalAction::WarnOnly => "warn",
            CriticalAction::Sleep => "sleep",
            CriticalAction::Shutdown => "shutdown",
        }
    }
    pub fn from_name(s: &str) -> Option<Self> {
        match s {
            "warn" => Some(CriticalAction::WarnOnly),
            "sleep" => Some(CriticalAction::Sleep),
            "shutdown" => Some(CriticalAction::Shutdown),
            _ => None,
        }
    }
}

/// Idle timeouts in seconds; 0 = never.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Timeouts {
    pub dim_s: u32,
    pub display_off_s: u32,
    pub sleep_s: u32,
}

impl Timeouts {
    /// Enforce dim <= display-off <= sleep among the enabled
    /// legs (a later stage sooner than an earlier one is a
    /// configuration error, corrected by clamping up, and
    /// reported by `validate`).
    pub fn normalised(mut self) -> Self {
        if self.dim_s != 0 && self.display_off_s != 0 && self.display_off_s < self.dim_s {
            self.display_off_s = self.dim_s;
        }
        let floor = self.display_off_s.max(self.dim_s);
        if self.sleep_s != 0 && floor != 0 && self.sleep_s < floor {
            self.sleep_s = floor;
        }
        self
    }
    pub fn describe(&self) -> String {
        let f = |s: u32| {
            if s == 0 {
                String::from("never")
            } else if s % 60 == 0 {
                format!("{}m", s / 60)
            } else {
                format!("{}s", s)
            }
        };
        format!(
            "dim {} / display-off {} / sleep {}",
            f(self.dim_s),
            f(self.display_off_s),
            f(self.sleep_s)
        )
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Policy {
    pub ac: Timeouts,
    pub battery: Timeouts,
    pub battery_low_pct: u8,
    pub battery_critical_pct: u8,
    pub critical_action: CriticalAction,
    /// Auto-sleep is opt-in: default policy dims/blanks but
    /// never suspends the machine under the user.
    pub auto_sleep: bool,
}

impl Default for Policy {
    fn default() -> Self {
        Policy {
            ac: Timeouts { dim_s: 300, display_off_s: 600, sleep_s: 0 },
            battery: Timeouts { dim_s: 120, display_off_s: 300, sleep_s: 900 },
            battery_low_pct: 20,
            battery_critical_pct: 7,
            critical_action: CriticalAction::WarnOnly,
            auto_sleep: false,
        }
    }
}

impl Policy {
    pub fn timeouts(&self, source: PowerSource) -> Timeouts {
        match source {
            PowerSource::Battery => self.battery,
            _ => self.ac,
        }
    }
    pub fn normalised(mut self) -> Self {
        self.ac = self.ac.normalised();
        self.battery = self.battery.normalised();
        self.battery_low_pct = self.battery_low_pct.clamp(2, 90);
        self.battery_critical_pct = self
            .battery_critical_pct
            .clamp(1, self.battery_low_pct.saturating_sub(1).max(1));
        self
    }
    pub fn describe(&self) -> String {
        format!(
            "AC [{}]; battery [{}]; low {}% critical {}% -> {}; auto-sleep {}",
            self.ac.describe(),
            self.battery.describe(),
            self.battery_low_pct,
            self.battery_critical_pct,
            self.critical_action.name(),
            if self.auto_sleep { "on" } else { "off" }
        )
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Action {
    DimDisplay,
    UndimDisplay,
    DisplayOff,
    DisplayOn,
    /// Sleep timeout reached. `auto` mirrors the policy
    /// opt-in; when false this is advisory (announce only).
    SleepDue { auto: bool },
    WarnLowBattery { pct: u8 },
    CriticalBattery { pct: u8, action: CriticalAction },
    /// Battery recovered / charging: warnings re-armed.
    BatteryRecovered { pct: u8 },
}

impl Action {
    pub fn describe(&self) -> String {
        match self {
            Action::DimDisplay => "dim display".into(),
            Action::UndimDisplay => "undim display".into(),
            Action::DisplayOff => "display off".into(),
            Action::DisplayOn => "display on".into(),
            Action::SleepDue { auto } => {
                if *auto {
                    "sleep due (auto-sleep on)".into()
                } else {
                    "sleep due (advisory: auto-sleep off, run 'power suspend')".into()
                }
            }
            Action::WarnLowBattery { pct } => format!("battery low: {}%", pct),
            Action::CriticalBattery { pct, action } => {
                format!("battery critical: {}% -> {}", pct, action.name())
            }
            Action::BatteryRecovered { pct } => format!("battery recovered: {}%", pct),
        }
    }
}

/// The state machine. Feed it idle time + power inputs on a
/// tick; call `activity()` on input. Actions are
/// edge-triggered: each fires once per crossing.
#[derive(Clone, Debug)]
pub struct PowerManager {
    pub policy: Policy,
    pub state: PowerState,
    pub inhibited: bool,
    warned_low: bool,
    warned_critical: bool,
}

impl Default for PowerManager {
    fn default() -> Self {
        PowerManager {
            policy: Policy::default(),
            state: PowerState::Active,
            inhibited: false,
            warned_low: false,
            warned_critical: false,
        }
    }
}

impl PowerManager {
    /// Const default for statics (kernel global manager).
    pub const fn default_const() -> Self {
        PowerManager {
            policy: Policy {
                ac: Timeouts { dim_s: 300, display_off_s: 600, sleep_s: 0 },
                battery: Timeouts { dim_s: 120, display_off_s: 300, sleep_s: 900 },
                battery_low_pct: 20,
                battery_critical_pct: 7,
                critical_action: CriticalAction::WarnOnly,
                auto_sleep: false,
            },
            state: PowerState::Active,
            inhibited: false,
            warned_low: false,
            warned_critical: false,
        }
    }
    pub fn new(policy: Policy) -> Self {
        PowerManager {
            policy: policy.normalised(),
            ..Default::default()
        }
    }

    /// User input (key/mouse/touch): wake to Active.
    pub fn activity(&mut self) -> Vec<Action> {
        let mut out = Vec::new();
        match self.state {
            PowerState::Active => {}
            PowerState::Dimmed => out.push(Action::UndimDisplay),
            PowerState::DisplayOff | PowerState::SleepDue => {
                out.push(Action::DisplayOn);
            }
        }
        self.state = PowerState::Active;
        out
    }

    /// One policy tick. `idle_s` is seconds since last input,
    /// `battery_pct` is None when unknown / on AC with no
    /// gauge. Inhibit (backup, print, inference job) holds
    /// the machine Active regardless of idle time, but
    /// battery warnings still fire — a dying battery does not
    /// care that a backup is running; it cares more.
    pub fn tick(
        &mut self,
        idle_s: u64,
        source: PowerSource,
        battery_pct: Option<u8>,
    ) -> Vec<Action> {
        let mut out = Vec::new();
        // Battery thresholds, with +3% hysteresis on recovery
        // so a gauge jittering around the line warns once.
        if let Some(pct) = battery_pct {
            let pct = pct.min(100);
            if source == PowerSource::Battery {
                if pct <= self.policy.battery_critical_pct && !self.warned_critical {
                    self.warned_critical = true;
                    self.warned_low = true;
                    out.push(Action::CriticalBattery {
                        pct,
                        action: self.policy.critical_action,
                    });
                } else if pct <= self.policy.battery_low_pct && !self.warned_low {
                    self.warned_low = true;
                    out.push(Action::WarnLowBattery { pct });
                }
            }
            if pct > self.policy.battery_low_pct.saturating_add(3)
                && (self.warned_low || self.warned_critical)
            {
                self.warned_low = false;
                self.warned_critical = false;
                out.push(Action::BatteryRecovered { pct });
            }
        }

        if self.inhibited {
            if self.state != PowerState::Active {
                out.extend(self.activity());
            }
            return out;
        }

        let t = self.policy.timeouts(source);
        let target = if t.sleep_s != 0 && idle_s >= t.sleep_s as u64 {
            PowerState::SleepDue
        } else if t.display_off_s != 0 && idle_s >= t.display_off_s as u64 {
            PowerState::DisplayOff
        } else if t.dim_s != 0 && idle_s >= t.dim_s as u64 {
            PowerState::Dimmed
        } else {
            PowerState::Active
        };
        if target != self.state {
            // Emit the visible transition(s). Jumping straight
            // Active -> SleepDue (long tick gap) still blanks
            // the display first so the user sees why.
            match (self.state, target) {
                (_, PowerState::Active) => out.extend(self.activity()),
                (PowerState::Active, PowerState::Dimmed) => out.push(Action::DimDisplay),
                (_, PowerState::DisplayOff) => out.push(Action::DisplayOff),
                (_, PowerState::SleepDue) => {
                    if self.state != PowerState::DisplayOff {
                        out.push(Action::DisplayOff);
                    }
                    out.push(Action::SleepDue {
                        auto: self.policy.auto_sleep,
                    });
                }
                (PowerState::DisplayOff, PowerState::Dimmed)
                | (PowerState::SleepDue, PowerState::Dimmed) => {
                    out.push(Action::DisplayOn);
                    out.push(Action::DimDisplay);
                }
                _ => {}
            }
            self.state = target;
        }
        out
    }
}

pub fn selftest() -> (u32, u32) {
    let mut pass = 0;
    let mut fail = 0;
    let mut check = |ok: bool| {
        if ok {
            pass += 1;
        } else {
            fail += 1;
        }
    };
    let mut pm = PowerManager::default();
    check(pm.tick(299, PowerSource::Ac, None).is_empty());
    check(pm.tick(300, PowerSource::Ac, None) == alloc::vec![Action::DimDisplay]);
    check(pm.tick(301, PowerSource::Ac, None).is_empty()); // edge only
    check(pm.tick(600, PowerSource::Ac, None) == alloc::vec![Action::DisplayOff]);
    check(pm.activity() == alloc::vec![Action::DisplayOn]);
    // Battery profile is faster; low warning fires once.
    let a = pm.tick(120, PowerSource::Battery, Some(20));
    check(a.contains(&Action::DimDisplay)
        && a.iter().any(|x| matches!(x, Action::WarnLowBattery { .. })));
    check(!pm
        .tick(121, PowerSource::Battery, Some(19))
        .iter()
        .any(|x| matches!(x, Action::WarnLowBattery { .. })));
    check(pm
        .tick(122, PowerSource::Battery, Some(50))
        .iter()
        .any(|x| matches!(x, Action::BatteryRecovered { .. })));
    pm.inhibited = true;
    check(pm.tick(99999, PowerSource::Battery, Some(50))
        .iter()
        .all(|x| !matches!(x, Action::SleepDue { .. })));
    (pass, fail)
}
