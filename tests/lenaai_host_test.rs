//! Host test for the LenaAI JS bridge policy (1.1, mirrored=no).
//!
//! The policy module is dependency-free by design, so this
//! compiles standalone, no cargo / no kernel build:
//!   ~/.cargo/bin/rustc -O -C overflow-checks=on --edition 2021 \
//!     tests/lenaai_host_test.rs -o /tmp/lenaai_host_test
//!   /tmp/lenaai_host_test
//!
//! Jeff boundary method: limit-1/limit/limit+1 around every cap
//! (prompt/system/result chars, rate window and count, tracked
//! apps, context tokens), ~3 seeded random cases in range plus
//! 2 above / 2 below per cap checked against an independent
//! model, type extremes (usize::MAX, u64 clock extremes,
//! multibyte chars), and the honest-error contract: every
//! failure is a plain reason string, never a fabricated answer.
//!
//! Pre-fix state pinned by this file existing first: there was
//! no JS inference bridge at all (`LenaAI` undefined in every
//! app), and the only programmatic backend (`ask_once`) runs
//! the tool loop with todo mutations allowed — exactly what
//! the bridge must NOT expose to apps.

extern crate alloc;

#[path = "../kernel/src/common/ai/lenaai.rs"]
mod lenaai;

use lenaai::*;

static mut CHECKS: usize = 0;
macro_rules! check {
    ($cond:expr, $msg:expr) => {{
        unsafe { CHECKS += 1 }
        if !$cond {
            panic!("CHECK FAILED ({}): {}", unsafe { CHECKS }, $msg);
        }
    }};
}

/// Deterministic xorshift64* for the seeded-random legs.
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
    // ---------- caps are the documented numbers ----------
    check!(MAX_PROMPT_CHARS == 4000, "prompt cap 4000");
    check!(MAX_RESULT_CHARS == 2000, "result cap 2000");
    check!(MAX_SYSTEM_CHARS == 500, "system cap 500");
    check!(DEFAULT_MAX_CHARS == 2000, "default maxChars = result cap");
    check!(RATE_MAX_CALLS == 10 && RATE_WINDOW_MS == 60_000, "rate 10/min");
    check!(MODEL_PATH == "/QWEN.GGUF" && TABLE_PATH == "/TOKENS.BIN",
           "Jobs default model/table");
    check!(CAPABILITY == "ai.local", "capability name");

    // ---------- validate: prompt boundaries ----------
    let p = |n: usize| "a".repeat(n);
    check!(validate("", None, None) == Err(LenaAiError::BadRequest),
           "empty prompt bad-request");
    check!(validate("   \n\t ", None, None) == Err(LenaAiError::BadRequest),
           "whitespace-only prompt bad-request");
    check!(validate("x", None, None).is_ok(), "1-char prompt ok");
    check!(validate(&p(MAX_PROMPT_CHARS - 1), None, None).is_ok(),
           "prompt limit-1 ok");
    check!(validate(&p(MAX_PROMPT_CHARS), None, None).is_ok(),
           "prompt limit ok");
    check!(validate(&p(MAX_PROMPT_CHARS + 1), None, None)
           == Err(LenaAiError::TooLong), "prompt limit+1 too-long");
    // Chars, not bytes: 4000 two-byte chars fit, 4001 do not.
    check!(validate(&"é".repeat(MAX_PROMPT_CHARS), None, None).is_ok(),
           "multibyte prompt counted in chars");
    check!(validate(&"é".repeat(MAX_PROMPT_CHARS + 1), None, None)
           == Err(LenaAiError::TooLong), "multibyte prompt limit+1");
    // Prompt is returned untrimmed (app's text is app's text),
    // but a whitespace-only prompt never reaches the model.
    let v = validate("  hi  ", None, None).unwrap();
    check!(v.prompt == "  hi  ", "prompt preserved verbatim");
    check!(v.system == DEFAULT_SYSTEM, "default system");
    check!(v.max_chars == DEFAULT_MAX_CHARS, "default max_chars");

    // ---------- validate: system boundaries ----------
    check!(validate("x", Some(&p(MAX_SYSTEM_CHARS - 1)), None).is_ok(),
           "system limit-1 ok");
    check!(validate("x", Some(&p(MAX_SYSTEM_CHARS)), None).is_ok(),
           "system limit ok");
    check!(validate("x", Some(&p(MAX_SYSTEM_CHARS + 1)), None)
           == Err(LenaAiError::TooLong), "system limit+1 too-long");
    check!(validate("x", Some(""), None).unwrap().system == DEFAULT_SYSTEM,
           "empty system falls back to default");
    check!(validate("x", Some("  "), None).unwrap().system == DEFAULT_SYSTEM,
           "blank system falls back to default");
    check!(validate("x", Some("Answer in Welsh."), None).unwrap().system
           == "Answer in Welsh.", "caller system preserved");

    // ---------- validate: maxChars boundaries ----------
    check!(validate("x", None, Some(0)) == Err(LenaAiError::BadRequest),
           "maxChars 0 bad-request");
    check!(validate("x", None, Some(1)).unwrap().max_chars == 1,
           "maxChars 1 ok");
    check!(validate("x", None, Some(MAX_RESULT_CHARS - 1)).unwrap().max_chars
           == MAX_RESULT_CHARS - 1, "maxChars limit-1");
    check!(validate("x", None, Some(MAX_RESULT_CHARS)).unwrap().max_chars
           == MAX_RESULT_CHARS, "maxChars limit");
    check!(validate("x", None, Some(MAX_RESULT_CHARS + 1)).unwrap().max_chars
           == MAX_RESULT_CHARS, "maxChars limit+1 clamped, not honoured");
    check!(validate("x", None, Some(usize::MAX)).unwrap().max_chars
           == MAX_RESULT_CHARS, "maxChars usize::MAX clamped");

    // Seeded random validate vs independent model: in-range,
    // above and below each cap.
    let mut rng = Rng(0x1eaa_2026_1223);
    for _ in 0..300 {
        let plen = rng.below(9000) as usize;
        let slen = rng.below(1200) as usize;
        let prompt = "b".repeat(plen);
        let system = "s".repeat(slen);
        let got = validate(&prompt, Some(&system), None);
        let want_ok = plen >= 1 && plen <= MAX_PROMPT_CHARS
            && slen <= MAX_SYSTEM_CHARS;
        check!(got.is_ok() == want_ok,
               format!("random validate plen={plen} slen={slen}"));
        if !want_ok && plen > MAX_PROMPT_CHARS {
            check!(got == Err(LenaAiError::TooLong),
                   "random over-long prompt is too-long");
        }
    }

    // ---------- truncate_result boundaries ----------
    check!(truncate_result("", 10) == "", "truncate empty");
    check!(truncate_result("abc", 0) == "", "truncate to 0");
    check!(truncate_result("abc", 2) == "ab", "truncate limit-1 of 3");
    check!(truncate_result("abc", 3) == "abc", "truncate exact");
    check!(truncate_result("abc", 4) == "abc", "truncate over length");
    check!(truncate_result("ééé", 2) == "éé",
           "truncate multibyte on char boundary");
    check!(truncate_result(&p(MAX_RESULT_CHARS + 1), MAX_RESULT_CHARS)
           .chars().count() == MAX_RESULT_CHARS, "result cap enforced");
    for _ in 0..200 {
        let n = rng.below(3000) as usize;
        let cap = rng.below(3000) as usize;
        let s = "é".repeat(n);
        let t = truncate_result(&s, cap);
        check!(t.chars().count() == n.min(cap),
               format!("random truncate n={n} cap={cap}"));
    }

    // ---------- clean_result: trim + empty is honest error ----
    check!(clean_result("  Paris. \n", 2000) == Ok("Paris.".to_string()),
           "result trimmed");
    check!(clean_result("", 2000) == Err(LenaAiError::EmptyResult),
           "empty model output is empty-result, not a fake answer");
    check!(clean_result("  \n ", 2000) == Err(LenaAiError::EmptyResult),
           "blank model output is empty-result");
    check!(clean_result("abcdef", 3) == Ok("abc".to_string()),
           "clean truncates to maxChars");

    // ---------- generation token budget ----------
    check!(gen_token_budget(0) == MIN_GEN_TOKENS, "budget floor at 0");
    check!(gen_token_budget(1) == MIN_GEN_TOKENS, "budget floor at 1");
    check!(gen_token_budget(MAX_RESULT_CHARS) == MAX_GEN_TOKENS,
           "budget ceiling at result cap");
    check!(gen_token_budget(usize::MAX) == MAX_GEN_TOKENS,
           "budget ceiling at type extreme");
    let mut prev = 0;
    for mc in [0usize, 1, 15, 16, 17, 100, 800, 1999, 2000, 2001] {
        let b = gen_token_budget(mc);
        check!(b >= prev && (MIN_GEN_TOKENS..=MAX_GEN_TOKENS).contains(&b),
               format!("budget monotone/bounded mc={mc} b={b}"));
        prev = b;
    }

    // ---------- context fit boundaries ----------
    // prefix + prompt + generation must fit max_pos exactly.
    check!(context_fits(10, 100, 50, 160), "context exact fit");
    check!(!context_fits(10, 100, 50, 159), "context one over");
    check!(context_fits(0, 0, 0, 0), "context all zero");
    check!(!context_fits(usize::MAX, 1, 0, usize::MAX),
           "context overflow fails closed");
    check!(!context_fits(usize::MAX, usize::MAX, usize::MAX, usize::MAX),
           "context triple extreme fails closed");
    for _ in 0..200 {
        let a = rng.below(3000) as usize;
        let b = rng.below(3000) as usize;
        let c = rng.below(3000) as usize;
        let m = rng.below(6000) as usize;
        check!(context_fits(a, b, c, m) == (a + b + c <= m),
               format!("random context {a}+{b}+{c}<={m}"));
    }

    // ---------- availability decision (all combinations) -----
    // Permission is reported before model presence: an
    // unpermitted app learns nothing about the model.
    check!(availability(true, true, true).is_ok(), "avail ok");
    check!(availability(true, false, true) == Err(LenaAiError::NoModel),
           "avail no model file");
    check!(availability(true, true, false) == Err(LenaAiError::NoModel),
           "avail no token table");
    check!(availability(true, false, false) == Err(LenaAiError::NoModel),
           "avail neither file");
    for (m, t) in [(true, true), (true, false), (false, true), (false, false)] {
        check!(availability(false, m, t) == Err(LenaAiError::NotPermitted),
               "avail unpermitted wins over model state");
    }

    // ---------- error reasons are exact plain strings --------
    let reasons = [
        (LenaAiError::NoModel, "no-model"),
        (LenaAiError::Busy, "busy"),
        (LenaAiError::TooLong, "too-long"),
        (LenaAiError::NotPermitted, "not-permitted"),
        (LenaAiError::Cancelled, "cancelled"),
        (LenaAiError::RateLimited, "rate-limited"),
        (LenaAiError::BadRequest, "bad-request"),
        (LenaAiError::EmptyResult, "empty-result"),
        (LenaAiError::InferenceFailed, "inference-failed"),
    ];
    for (e, s) in reasons {
        check!(e.reason() == s, format!("reason string {s}"));
    }

    // ---------- one-at-a-time gate ----------------------------
    let gate = InferenceGate::new();
    check!(!gate.is_busy(), "gate starts free");
    {
        let tok = gate.try_enter().expect("first enter");
        check!(gate.is_busy(), "gate busy while held");
        check!(gate.try_enter().is_none(), "second enter refused (busy)");
        drop(tok);
    }
    check!(!gate.is_busy(), "gate freed on drop");
    check!(gate.try_enter().is_some(), "gate re-enter after release");

    // ---------- rate limiter boundaries -----------------------
    let mut rl = RateLimiter::new();
    // 9, 10 allowed; 11th in the window refused.
    for i in 0..RATE_MAX_CALLS {
        check!(rl.check_and_record("app-a", 1_000 + i as u64).is_ok(),
               format!("rate call {} allowed", i + 1));
    }
    check!(rl.check_and_record("app-a", 2_000)
           == Err(LenaAiError::RateLimited), "11th call rate-limited");
    // Refused calls do not consume quota / extend the window:
    // at first-call + window exactly, the first call has expired.
    check!(rl.check_and_record("app-a", 1_000 + RATE_WINDOW_MS - 1)
           == Err(LenaAiError::RateLimited), "still limited at window-1");
    check!(rl.check_and_record("app-a", 1_000 + RATE_WINDOW_MS).is_ok(),
           "allowed again at window boundary");
    // Per-app isolation.
    check!(rl.check_and_record("app-b", 2_000).is_ok(),
           "other app unaffected");
    // Clock going backwards: future stamps still count (fail
    // closed), never panic / underflow.
    let mut rl2 = RateLimiter::new();
    for _ in 0..RATE_MAX_CALLS {
        check!(rl2.check_and_record("app", 500_000).is_ok(), "fill window");
    }
    check!(rl2.check_and_record("app", 0) == Err(LenaAiError::RateLimited),
           "backwards clock still limited");
    check!(rl2.check_and_record("app", u64::MAX).is_ok(),
           "far-future clock expires window");
    // Tracked-app table is bounded: flooding distinct app ids
    // evicts the stalest entry, never grows without limit, and
    // a flooding app cannot evict a currently-limited app's
    // record to reset its own quota... (its own record is the
    // newest, so it survives; the stalest go first).
    let mut rl3 = RateLimiter::new();
    for i in 0..(MAX_TRACKED_APPS + 50) {
        let app = format!("flood-{i}");
        check!(rl3.check_and_record(&app, 10_000 + i as u64).is_ok(),
               "flood app first call allowed");
    }
    check!(rl3.tracked_apps() <= MAX_TRACKED_APPS,
           "tracked apps bounded under flood");
    // Seeded random rate model: one app, random times in a
    // 3-window span, compare against a naive Vec model.
    let mut rl4 = RateLimiter::new();
    let mut model: Vec<u64> = Vec::new();
    let mut now = 0u64;
    for _ in 0..500 {
        now += rng.below(20_000);
        model.retain(|&ts| now.saturating_sub(ts) < RATE_WINDOW_MS);
        let want_ok = model.len() < RATE_MAX_CALLS;
        let got = rl4.check_and_record("rand-app", now);
        check!(got.is_ok() == want_ok,
               format!("random rate now={now} model={}", model.len()));
        if want_ok {
            model.push(now);
        }
    }

    // In-guest selftest legs agree on the host.
    let (pass, fail) = selftest();
    check!(fail.is_empty() && pass >= 16,
           format!("selftest legs pass={pass} fail={fail:?}"));

    println!("lenaai host test: {} checks passed", unsafe { CHECKS });
}
