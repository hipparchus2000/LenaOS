// LENAOS-LINK: 9805a85e-b9ac-585d-a467-a4b3573a2878 component=lenaai-bridge area=lenaai mirrored=no
//! LenaAI bridge policy (1.1, LenaOS-only, mirrored=no).
//!
//! The JS surface (`LenaAI.available()` / `await
//! LenaAI.chat(prompt[, opts])`, wired in `browser::js`) is
//! string-in/string-out local inference for apps: no model in
//! the app, nothing leaves the machine, works airgapped. This
//! module is the deterministic policy half — caps, validation,
//! error reasons, the one-at-a-time gate and the per-app rate
//! limiter — as pure functions with no kernel dependencies, so
//! it host-tests standalone (`tests/lenaai_host_test.rs`) and
//! the in-guest `ai lenaai test` re-checks the same contract.
//!
//! Guardrails (Jobs-style, spec 23 Dec 2026):
//! - Capability permission per app: `ai.local` through the
//!   existing broker (`platform::permissions`). First-party
//!   Writer/Spreadsheet are pre-granted by declaration; store
//!   apps must declare `ai`/`ai.local` and be granted by the
//!   user (just-in-time prompt, revocable). Web and sideloaded
//!   pages never get it in v1 — no prompt, `not-permitted`.
//! - Caps: prompt/result/system length in chars, one inference
//!   at a time (`busy`), per-app rate limit (`rate-limited`).
//! - No tools in v1: the backend is a plain chat turn
//!   (`ask::chat_once`), never the `ai ask` tool loop, so an
//!   app prompt cannot reach todo mutations, the todo snapshot
//!   or the knowledge lookup. Text only; the LLM actuates
//!   nothing.
//! - Honest errors, never a fabricated answer: every failure
//!   rejects with one plain reason string (see `LenaAiError`).
//!   Absent model/table is `no-model`, exactly as Jobs log an
//!   error instead of inventing a result.
//!
//! Caps basis: Jobs use 500-char prompts / 800-char results for
//! unattended timed runs. Interactive summarising needs more,
//! so 4,000 / 2,000 here (spec proposal). The chat session
//! context is 2,048 tokens (see `ask::CHAT_MAX_POS`); a prompt
//! whose token count plus the generation budget does not fit
//! is `too-long` even inside the char cap — char caps alone
//! would lie for dense scripts (CJK/code tokenise far above
//! the ~4 chars/token of English prose).

use alloc::string::{String, ToString};
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, Ordering};

/// Capability an app must hold (broker name; manifests may
/// declare the short form `ai`, normalised to this).
pub const CAPABILITY: &str = "ai.local";
/// Model + token table: the Jobs defaults. No per-app model
/// choice in v1.
pub const MODEL_PATH: &str = "/QWEN.GGUF";
pub const TABLE_PATH: &str = "/TOKENS.BIN";

pub const MAX_PROMPT_CHARS: usize = 4_000;
pub const MAX_RESULT_CHARS: usize = 2_000;
pub const MAX_SYSTEM_CHARS: usize = 500;
pub const DEFAULT_MAX_CHARS: usize = MAX_RESULT_CHARS;
pub const DEFAULT_SYSTEM: &str =
    "You are a helpful assistant. Answer briefly and plainly.";

/// Generation token budget bounds. 384 tokens is ~1,500 chars
/// of English prose — under the 2,000-char result cap, so the
/// char cap is a backstop, not the usual terminator.
pub const MIN_GEN_TOKENS: usize = 8;
pub const MAX_GEN_TOKENS: usize = 384;

/// Per-app rate limit: at most this many inferences started
/// in any sliding window. Inference is the expensive thing on
/// the box; 10/min is far above interactive summarise/explain
/// use and far below a CPU-burning loop.
pub const RATE_MAX_CALLS: usize = 10;
pub const RATE_WINDOW_MS: u64 = 60_000;
/// Bound on distinct app ids the limiter tracks; flooding
/// fresh ids evicts the stalest record instead of growing.
pub const MAX_TRACKED_APPS: usize = 64;

/// Every way a LenaAI call can fail, as the plain reason
/// string the JS promise rejects with. The first five are the
/// spec's list; the rest are honest extensions for cases the
/// spec list does not cover (a rate limit is not `busy`, a
/// non-string prompt is not `too-long`, an empty model output
/// must not resolve as a fake empty answer).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LenaAiError {
    NoModel,
    Busy,
    TooLong,
    NotPermitted,
    /// Reserved: v1 inference is synchronous, so there is no
    /// in-flight call to cancel yet. Kept so the reason set
    /// is stable when async inference lands.
    Cancelled,
    RateLimited,
    BadRequest,
    EmptyResult,
    InferenceFailed,
}

impl LenaAiError {
    pub fn reason(self) -> &'static str {
        match self {
            LenaAiError::NoModel => "no-model",
            LenaAiError::Busy => "busy",
            LenaAiError::TooLong => "too-long",
            LenaAiError::NotPermitted => "not-permitted",
            LenaAiError::Cancelled => "cancelled",
            LenaAiError::RateLimited => "rate-limited",
            LenaAiError::BadRequest => "bad-request",
            LenaAiError::EmptyResult => "empty-result",
            LenaAiError::InferenceFailed => "inference-failed",
        }
    }
}

/// A validated chat request: caps applied, defaults filled.
/// Borrows the caller's strings; nothing is copied or trimmed
/// (the app's prompt reaches the model verbatim).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Validated<'a> {
    pub prompt: &'a str,
    pub system: &'a str,
    pub max_chars: usize,
}

/// Validate one chat request against the caps. Lengths are
/// Unicode scalar counts (chars), not bytes and not JS
/// UTF-16 units — the kernel side is the authority.
/// `max_chars` above the result cap is clamped to the cap
/// (asking for more never gets more); zero is a bad request.
pub fn validate<'a>(
    prompt: &'a str,
    system: Option<&'a str>,
    max_chars: Option<usize>,
) -> Result<Validated<'a>, LenaAiError> {
    if prompt.trim().is_empty() {
        return Err(LenaAiError::BadRequest);
    }
    if prompt.chars().count() > MAX_PROMPT_CHARS {
        return Err(LenaAiError::TooLong);
    }
    let system = match system {
        Some(s) if !s.trim().is_empty() => {
            if s.chars().count() > MAX_SYSTEM_CHARS {
                return Err(LenaAiError::TooLong);
            }
            s
        }
        _ => DEFAULT_SYSTEM,
    };
    let max_chars = match max_chars {
        None => DEFAULT_MAX_CHARS,
        Some(0) => return Err(LenaAiError::BadRequest),
        Some(n) => n.min(MAX_RESULT_CHARS),
    };
    Ok(Validated { prompt, system, max_chars })
}

/// Truncate to at most `max_chars` chars, on a char boundary.
pub fn truncate_result(text: &str, max_chars: usize) -> String {
    if text.chars().count() <= max_chars {
        return text.to_string();
    }
    text.chars().take(max_chars).collect()
}

/// Clean raw model output for return to the app: trim, cap,
/// and refuse to present an empty output as an answer.
pub fn clean_result(text: &str, max_chars: usize) -> Result<String, LenaAiError> {
    let trimmed = text.trim();
    if trimmed.is_empty() {
        return Err(LenaAiError::EmptyResult);
    }
    Ok(truncate_result(trimmed, max_chars))
}

/// Tokens to generate for a result capped at `max_chars`:
/// roughly two chars per token of headroom over English
/// prose, floored so tiny caps still produce a word or two,
/// ceilinged so no call runs away. Monotone in `max_chars`.
pub fn gen_token_budget(max_chars: usize) -> usize {
    (max_chars / 2).clamp(MIN_GEN_TOKENS, MAX_GEN_TOKENS)
}

/// Does prefix + prompt + generation fit the session context?
/// Checked arithmetic: overflow fails closed (`too-long`).
pub fn context_fits(
    prefix_tokens: usize,
    prompt_tokens: usize,
    gen_tokens: usize,
    max_pos: usize,
) -> bool {
    match prefix_tokens
        .checked_add(prompt_tokens)
        .and_then(|n| n.checked_add(gen_tokens))
    {
        Some(total) => total <= max_pos,
        None => false,
    }
}

/// Availability decision for `LenaAI.available()`: permission
/// first (an unpermitted app learns nothing about the model),
/// then model + table presence. Busy/rate state is not part
/// of availability — those reject individual `chat` calls.
pub fn availability(
    permitted: bool,
    model_present: bool,
    table_present: bool,
) -> Result<(), LenaAiError> {
    if !permitted {
        return Err(LenaAiError::NotPermitted);
    }
    if !model_present || !table_present {
        return Err(LenaAiError::NoModel);
    }
    Ok(())
}

/// One inference at a time. `try_enter` is the whole API:
/// a second caller gets `None` and rejects `busy` instead of
/// queueing behind a multi-second generation. The token
/// releases on drop, including error paths.
pub struct InferenceGate {
    busy: AtomicBool,
}

pub struct GateToken<'a> {
    gate: &'a InferenceGate,
}

impl InferenceGate {
    pub const fn new() -> Self {
        InferenceGate { busy: AtomicBool::new(false) }
    }

    pub fn try_enter(&self) -> Option<GateToken<'_>> {
        match self.busy.compare_exchange(
            false,
            true,
            Ordering::SeqCst,
            Ordering::SeqCst,
        ) {
            Ok(_) => Some(GateToken { gate: self }),
            Err(_) => None,
        }
    }

    pub fn is_busy(&self) -> bool {
        self.busy.load(Ordering::SeqCst)
    }
}

impl Drop for GateToken<'_> {
    fn drop(&mut self) {
        self.gate.busy.store(false, Ordering::SeqCst);
    }
}

/// Per-app sliding-window rate limiter. Timestamps are
/// caller-supplied milliseconds (kernel: PIT elapsed; host
/// test: synthetic), so the policy is deterministic and the
/// clock source is not baked in. A stamp counts while
/// `now - stamp < RATE_WINDOW_MS`; a stamp exactly one window
/// old has expired. A backwards clock fails closed: future
/// stamps still count. Only allowed calls are recorded, so
/// refused calls neither consume quota nor extend the window.
pub struct RateLimiter {
    entries: Vec<(String, Vec<u64>)>,
}

impl RateLimiter {
    pub const fn new() -> Self {
        RateLimiter { entries: Vec::new() }
    }

    pub fn tracked_apps(&self) -> usize {
        self.entries.len()
    }

    pub fn check_and_record(
        &mut self,
        app_id: &str,
        now_ms: u64,
    ) -> Result<(), LenaAiError> {
        let idx = match self.entries.iter().position(|(a, _)| a == app_id) {
            Some(i) => i,
            None => {
                if self.entries.len() >= MAX_TRACKED_APPS {
                    self.evict_stalest();
                }
                self.entries.push((app_id.to_string(), Vec::new()));
                self.entries.len() - 1
            }
        };
        let stamps = &mut self.entries[idx].1;
        stamps.retain(|&ts| now_ms.saturating_sub(ts) < RATE_WINDOW_MS);
        if stamps.len() >= RATE_MAX_CALLS {
            return Err(LenaAiError::RateLimited);
        }
        stamps.push(now_ms);
        Ok(())
    }

    /// Drop the record whose newest stamp is oldest (ties:
    /// first found). A currently-limited app has recent
    /// stamps, so flooding fresh ids cannot evict it and
    /// reset its quota; the flooder's own record is newest
    /// and likewise survives.
    fn evict_stalest(&mut self) {
        let mut stalest = 0usize;
        let mut stalest_newest = u64::MAX;
        for (i, (_, stamps)) in self.entries.iter().enumerate() {
            let newest = stamps.iter().copied().max().unwrap_or(0);
            if newest < stalest_newest {
                stalest_newest = newest;
                stalest = i;
            }
        }
        if !self.entries.is_empty() {
            self.entries.remove(stalest);
        }
    }
}

/// In-guest contract legs for `ai lenaai test`: the same
/// boundaries the host test checks, at guest scale, so a
/// QEMU boot proves the shipped binary carries the policy.
/// Returns (passed count, failed leg names).
pub fn selftest() -> (usize, Vec<&'static str>) {
    let mut pass = 0usize;
    let mut fail: Vec<&'static str> = Vec::new();
    let mut leg = |name: &'static str, ok: bool| {
        if ok {
            pass += 1;
        } else {
            fail.push(name);
        }
    };
    let p = |n: usize| "a".repeat(n);
    leg("empty-prompt", validate("", None, None) == Err(LenaAiError::BadRequest));
    leg("prompt-limit", validate(&p(MAX_PROMPT_CHARS), None, None).is_ok());
    leg("prompt-limit+1",
        validate(&p(MAX_PROMPT_CHARS + 1), None, None) == Err(LenaAiError::TooLong));
    leg("system-limit+1",
        validate("x", Some(&p(MAX_SYSTEM_CHARS + 1)), None)
            == Err(LenaAiError::TooLong));
    leg("maxchars-0", validate("x", None, Some(0)) == Err(LenaAiError::BadRequest));
    leg("maxchars-clamp",
        validate("x", None, Some(usize::MAX)).map(|v| v.max_chars)
            == Ok(MAX_RESULT_CHARS));
    leg("empty-result", clean_result("  ", 10) == Err(LenaAiError::EmptyResult));
    leg("truncate", truncate_result("abcdef", 3) == "abc");
    leg("context-exact", context_fits(10, 100, 50, 160));
    leg("context-over", !context_fits(10, 100, 50, 159));
    leg("avail-permission-first",
        availability(false, false, false) == Err(LenaAiError::NotPermitted));
    leg("avail-no-model",
        availability(true, false, true) == Err(LenaAiError::NoModel));
    let gate = InferenceGate::new();
    let held = gate.try_enter();
    leg("gate-busy", held.is_some() && gate.try_enter().is_none());
    drop(held);
    leg("gate-release", gate.try_enter().is_some());
    let mut rl = RateLimiter::new();
    let mut allowed = 0usize;
    for i in 0..RATE_MAX_CALLS + 1 {
        if rl.check_and_record("selftest", 1_000 + i as u64).is_ok() {
            allowed += 1;
        }
    }
    leg("rate-cap", allowed == RATE_MAX_CALLS);
    leg("rate-window-expiry",
        rl.check_and_record("selftest", 1_000 + RATE_WINDOW_MS).is_ok());
    (pass, fail)
}
