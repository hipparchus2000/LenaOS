//! Host test for the LenaOS 1.1 screenlock decision layer
//! (`platform/screenlock.rs`).
//!
//! Compiles standalone, no cargo / no kernel build:
//!   rustc -O --edition 2021 tests/screenlock_host_test.rs -o /tmp/screenlock_host_test
//!   /tmp/screenlock_host_test
//!
//! Boundary discipline (Jeff's testing recipe): every
//! limit probed at limit-1 / limit / limit+1, seeded
//! random values in range, and values above and below
//! each range. The security invariants under test: a
//! lock for nobody is refused, the first lock's owner
//! cannot be replaced, auto-lock never fires without a
//! session or with the timeout off, and a refused unlock
//! never clears the lock.

extern crate alloc;

#[path = "../kernel/src/common/platform/screenlock.rs"]
mod screenlock;

use screenlock::*;

static mut CHECKS: usize = 0;
macro_rules! check {
    ($cond:expr, $msg:expr) => {{
        unsafe { CHECKS += 1 };
        if !$cond {
            panic!("CHECK FAILED ({}): {}", unsafe { CHECKS }, $msg);
        }
    }};
}

/// Deterministic xorshift64* so the "random" probes are
/// reproducible run to run.
struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.0 = x;
        x.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }
    fn below(&mut self, n: u64) -> u64 {
        self.next() % n
    }
}

fn main() {
    // ---------- defaults: unlocked, timeout off ----------
    let mut sl = ScreenLock::new();
    check!(!sl.is_locked() && sl.locked_user().is_none(), "starts unlocked");
    check!(sl.timeout_s() == 0, "idle timeout defaults off");
    check!(!sl.due(u64::MAX, true), "off never due, even at max idle");
    check!(
        sl.attempt_unlock(true) == UnlockOutcome::NotLocked,
        "unlock with no lock is NotLocked, not Unlocked"
    );
    check!(
        sl.attempt_unlock(false) == UnlockOutcome::NotLocked,
        "refused unlock with no lock is NotLocked"
    );

    // ---------- timeout range boundaries ----------
    // Below range (non-zero): refused, previous stands.
    for bad in [1, MIN_TIMEOUT_S - 1] {
        check!(!sl.set_timeout_s(bad), "below-min timeout refused");
        check!(sl.timeout_s() == 0, "refused timeout leaves previous");
    }
    // limit / limit+1 at the low end.
    check!(sl.set_timeout_s(MIN_TIMEOUT_S), "min timeout accepted");
    check!(sl.set_timeout_s(MIN_TIMEOUT_S + 1), "min+1 accepted");
    // High end: limit-1 / limit accepted, limit+1 and
    // far above refused.
    check!(sl.set_timeout_s(MAX_TIMEOUT_S - 1), "max-1 accepted");
    check!(sl.set_timeout_s(MAX_TIMEOUT_S), "max accepted");
    check!(!sl.set_timeout_s(MAX_TIMEOUT_S + 1), "max+1 refused");
    check!(!sl.set_timeout_s(u32::MAX), "u32::MAX refused");
    check!(sl.timeout_s() == MAX_TIMEOUT_S, "refusals leave max standing");
    // Seeded random in range accepted; random above
    // range refused; random in 1..MIN refused.
    let mut rng = Rng(0x1eaf_2026_1222);
    for _ in 0..3 {
        let v = MIN_TIMEOUT_S + (rng.below((MAX_TIMEOUT_S - MIN_TIMEOUT_S) as u64) as u32);
        check!(sl.set_timeout_s(v) && sl.timeout_s() == v, "random in-range accepted");
    }
    for _ in 0..2 {
        let v = MAX_TIMEOUT_S + 1 + (rng.below(1_000_000) as u32);
        check!(!sl.set_timeout_s(v), "random above-range refused");
    }
    for _ in 0..2 {
        let v = 1 + (rng.below((MIN_TIMEOUT_S - 1) as u64) as u32);
        check!(!sl.set_timeout_s(v), "random below-range refused");
    }
    check!(sl.set_timeout_s(0) && sl.timeout_s() == 0, "0 turns timeout off");

    // ---------- due(): idle boundary ----------
    check!(sl.set_timeout_s(60), "set 60s for due probes");
    check!(!sl.due(59_999, true), "due at limit-1ms: no");
    check!(sl.due(60_000, true), "due at limit: yes");
    check!(sl.due(60_001, true), "due at limit+1ms: yes");
    check!(!sl.due(0, true), "due at zero idle: no");
    check!(!sl.due(u64::MAX, false), "no session: never due");
    // Seeded random idle either side of the limit.
    for _ in 0..3 {
        let idle = rng.below(60_000);
        check!(!sl.due(idle, true), "random idle below limit not due");
    }
    for _ in 0..3 {
        let idle = 60_000 + rng.below(3_600_000);
        check!(sl.due(idle, true), "random idle above limit due");
    }

    // ---------- lock engagement ----------
    check!(!sl.lock("", 1_000), "lock for empty user refused");
    check!(!sl.is_locked(), "refused empty lock leaves unlocked");
    check!(sl.lock("jeff", 1_000), "lock engages");
    check!(sl.is_locked() && sl.locked_user() == Some("jeff"), "owner recorded");
    check!(!sl.due(u64::MAX, true), "already locked: not due again");
    // First lock wins: a second account cannot take over.
    check!(!sl.lock("mallory", 2_000), "re-lock while locked refused");
    check!(sl.locked_user() == Some("jeff"), "owner unchanged by re-lock");

    // ---------- unlock attempts ----------
    check!(sl.attempt_unlock(false) == UnlockOutcome::Refused, "bad password refused");
    check!(sl.is_locked() && sl.failed_unlocks() == 1, "refusal keeps lock, counts");
    check!(sl.attempt_unlock(false) == UnlockOutcome::Refused, "second refusal");
    check!(sl.failed_unlocks() == 2, "failures accumulate");
    check!(sl.attempt_unlock(true) == UnlockOutcome::Unlocked, "good password unlocks");
    check!(!sl.is_locked() && sl.failed_unlocks() == 0, "unlock clears state");
    check!(sl.timeout_s() == 60, "unlock does not clear timeout setting");

    // Re-lock after unlock works and resets the counter.
    check!(sl.lock("jeff", 5_000), "re-lock after unlock");
    check!(sl.failed_unlocks() == 0, "counter reset on new lock");
    check!(sl.attempt_unlock(true) == UnlockOutcome::Unlocked, "unlock again");

    // ---------- status line ----------
    let line = sl.status_line(10_000, 42_000);
    check!(line.contains("unlocked") && line.contains("42s"), "unlocked status");
    check!(sl.lock("jeff", 10_000), "lock for status");
    sl.attempt_unlock(false);
    let line = sl.status_line(25_000, 0);
    check!(
        line.contains("locked for jeff") && line.contains("15s")
            && line.contains("1 failed unlock"),
        "locked status"
    );
    // Clock going backwards (should not happen with a
    // monotonic clock) must not underflow/panic.
    let line = sl.status_line(0, 0);
    check!(line.contains("locked for jeff"), "backwards clock saturates");

    println!("screenlock host test: {} checks passed", unsafe { CHECKS });
}
