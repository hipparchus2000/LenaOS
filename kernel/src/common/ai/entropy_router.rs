// LENAOS-LINK: 21edd640-498c-5101-8467-4190ec1e0145 component=entropy-router area=entropy-router mirrored=no
//! Entropy + RAG router policy (1.1 test feature, mirrored=no).
//!
//! Jeff, 23 Dec 2026: "just add it to 1.1". Idea: local
//! inference that is visibly guessing (high token entropy,
//! small top1-top2 margin, low confidence) and/or weakly
//! grounded (local RAG score gap / coverage / citation
//! support low, documents missing or stale) may ask a
//! datacentre the user configured. This module is the pure
//! policy half — config validation, uncertainty scoring,
//! gates, payload building, response parsing — with no
//! kernel dependencies, so it host-tests standalone
//! (`tests/entropy_router_host_test.rs`) and the in-guest
//! `ai router test` re-checks the same contract. The glue
//! (global state, settings persistence, real HTTPS transport,
//! console consent, serial commands) is `ai::router`.
//!
//! Guardrails, in gate order (any closed gate = local):
//! - **Disabled by default.** No escalation without the
//!   explicit test toggle AND a user-entered datacentre URL
//!   AND a user-entered API key. The key is RAM-only (glue
//!   never persists it — the Drive pre-unlock pattern), is
//!   never logged, and `Debug`/`display` redact it.
//! - Privacy: `local-only` never escalates; `ask` (default
//!   when enabled) needs an explicit yes per escalation;
//!   `redacted` sends a crudely redacted payload without
//!   asking; `auto` sends as-is without asking. Only the
//!   user can pick `redacted`/`auto`.
//! - Per-app capability: caller must hold `ai.escalate`
//!   (broker capability, dangerous, pre-granted to nobody;
//!   LenaAI apps are not wired to the router in v1, so an
//!   app prompt cannot leave the machine — see
//!   docs/ENTROPY-ROUTER.md). The serial `ai ask` caller is
//!   the user themselves, gated by the toggle + ask consent.
//! - Budget + rate caps: flat estimated cost per escalation
//!   against a millipence budget, and a hard escalation
//!   count cap. Both fail closed to the local answer.
//! - Offline / failed / empty datacentre reply: honest
//!   local fallback with `local-fallback` provenance, never
//!   a fabricated datacentre answer.
//! - Provenance on every outcome: `local`, `datacentre` or
//!   `local-fallback`, with the uncertainty score and the
//!   reasons that fired, so the UI/log can say which.
//! - User-viewable discussion on every outcome: plain
//!   User / Local model / Local documents / Router /
//!   Remote model turns. Internal endpoint JSON is parsed
//!   and rendered as dialogue; raw payloads, raw replies
//!   and raw errors are never shown to the user.
//!
//! Thresholds are the standalone prototype's
//! (`entropy_router.py`, 24 tests) except entropy: 1.0 nats
//! mean, matching the existing local-lookup trigger
//! (`knowledge::DEFAULT_THRESHOLD_NATS`) so calibration data
//! from `ai ask` applies to both. Money is integer
//! millipence (10,000 = 10p budget, 200 = 0.2p estimated
//! cost per escalation) — no float money in the kernel.

use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec::Vec;
use core::fmt;

/// Broker capability an app would need to escalate. No app
/// is pre-granted it and the LenaAI bridge does not call
/// the router in v1; the name exists so the permission
/// prompt text and future wiring have a stable target.
pub const CAPABILITY: &str = "ai.escalate";

pub const MAX_URL_CHARS: usize = 512;
pub const MAX_KEY_CHARS: usize = 256;
pub const MAX_PROMPT_CHARS: usize = 4_000;
pub const MAX_CONTEXT_CHARS: usize = 1_200;
pub const MAX_DRAFT_CHARS: usize = 2_000;
pub const MAX_RESULT_CHARS: usize = 2_000;
/// Reply bodies are untrusted: only this prefix is
/// scanned for the answer field.
pub const MAX_RESPONSE_SCAN_BYTES: usize = 64 * 1024;
/// Budget ceiling: 100,000 millipence = 100p = £1. A test
/// feature must not be able to authorise real money.
pub const MAX_BUDGET_MILLIPENCE: u32 = 100_000;
pub const DEFAULT_BUDGET_MILLIPENCE: u32 = 10_000;
pub const DEFAULT_COST_MILLIPENCE: u32 = 200;
pub const MAX_ESCALATIONS_CAP: u32 = 1_000;
pub const DEFAULT_MAX_ESCALATIONS: u32 = 20;
/// Combined uncertainty at/above this escalates (subject
/// to every gate). Prototype value.
pub const SCORE_THRESHOLD_MILLI: u32 = 350;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Privacy {
    LocalOnly,
    Ask,
    Redacted,
    Auto,
}

impl Privacy {
    pub fn name(self) -> &'static str {
        match self {
            Privacy::LocalOnly => "local-only",
            Privacy::Ask => "ask",
            Privacy::Redacted => "redacted",
            Privacy::Auto => "auto",
        }
    }
    pub fn parse(s: &str) -> Option<Privacy> {
        match s {
            "local-only" => Some(Privacy::LocalOnly),
            "ask" => Some(Privacy::Ask),
            "redacted" => Some(Privacy::Redacted),
            "auto" => Some(Privacy::Auto),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EscalationMode {
    /// Send prompt + RAG context; datacentre answers whole.
    Whole,
    /// Send prompt + local draft + context; continue/fix it.
    Continuation,
    /// Send prompt + local answer + context; verify/correct.
    Verifier,
}

impl EscalationMode {
    pub fn name(self) -> &'static str {
        match self {
            EscalationMode::Whole => "whole",
            EscalationMode::Continuation => "continuation",
            EscalationMode::Verifier => "verifier",
        }
    }
    pub fn parse(s: &str) -> Option<EscalationMode> {
        match s {
            "whole" => Some(EscalationMode::Whole),
            "continuation" => Some(EscalationMode::Continuation),
            "verifier" => Some(EscalationMode::Verifier),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum QueryType {
    Chat,
    Creative,
    Factual,
    Coding,
    Math,
    Personal,
}

impl QueryType {
    /// Factual/coding/math escalate readily; creative/chat
    /// less (a poem has no fact to check). Prototype weights.
    fn weight_milli(self) -> u32 {
        match self {
            QueryType::Factual | QueryType::Coding | QueryType::Math => 1000,
            QueryType::Personal => 700,
            QueryType::Chat => 600,
            QueryType::Creative => 400,
        }
    }
}

/// Where an answer came from. Printed on every `ai ask`
/// outcome so local vs datacentre is never ambiguous.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Provenance {
    Local,
    Datacentre,
    LocalFallback,
}

impl Provenance {
    pub fn name(self) -> &'static str {
        match self {
            Provenance::Local => "local",
            Provenance::Datacentre => "datacentre",
            Provenance::LocalFallback => "local-fallback",
        }
    }
}

/// User-entered test-feature config. Disabled by default;
/// `api_key` is RAM-only in the glue and redacted here.
#[derive(Clone)]
pub struct Config {
    pub enabled: bool,
    pub datacentre_url: String,
    pub api_key: String,
    pub privacy: Privacy,
    pub mode: EscalationMode,
    pub budget_millipence: u32,
    pub cost_millipence: u32,
    pub max_escalations: u32,
    // Routing thresholds (boundary-tested).
    pub entropy_threshold: f32,
    pub margin_threshold: f32,
    pub confidence_threshold: f32,
    pub rag_gap_threshold: f32,
    pub rag_coverage_threshold: f32,
    pub citation_threshold: f32,
}

impl Config {
    pub const fn new() -> Self {
        Config {
            enabled: false,
            datacentre_url: String::new(),
            api_key: String::new(),
            privacy: Privacy::Ask,
            mode: EscalationMode::Whole,
            budget_millipence: DEFAULT_BUDGET_MILLIPENCE,
            cost_millipence: DEFAULT_COST_MILLIPENCE,
            max_escalations: DEFAULT_MAX_ESCALATIONS,
            entropy_threshold: 1.0,
            margin_threshold: 0.15,
            confidence_threshold: 0.55,
            rag_gap_threshold: 0.08,
            rag_coverage_threshold: 0.5,
            citation_threshold: 0.5,
        }
    }

    /// Every reason this config may not escalate, as plain
    /// strings for the settings/serial surface. Empty = the
    /// config itself is complete (gates may still decline).
    pub fn validate(&self) -> Vec<&'static str> {
        let mut errs = Vec::new();
        if self.budget_millipence > MAX_BUDGET_MILLIPENCE {
            errs.push("budget above the 100p test-feature ceiling");
        }
        if self.max_escalations > MAX_ESCALATIONS_CAP {
            errs.push("max escalations above the test-feature ceiling");
        }
        if self.cost_millipence == 0 {
            // A zero estimate would make the budget cap
            // meaningless (rate cap alone would bind).
            errs.push("estimated cost per escalation must be positive");
        }
        for (v, lo, hi) in [
            (self.entropy_threshold, 0.0f32, 20.0f32),
            (self.margin_threshold, 0.0, 1.0),
            (self.confidence_threshold, 0.0, 1.0),
            (self.rag_gap_threshold, 0.0, 1.0),
            (self.rag_coverage_threshold, 0.0, 1.0),
            (self.citation_threshold, 0.0, 1.0),
        ] {
            if !v.is_finite() || v < lo || v > hi {
                errs.push("a routing threshold is out of range");
                break;
            }
        }
        if self.enabled {
            if self.datacentre_url.is_empty() {
                errs.push("datacentre URL required when enabled");
            } else if validate_url(&self.datacentre_url).is_err() {
                errs.push("datacentre URL must be https (http only for localhost, or mock://datacentre)");
            }
            if self.api_key.is_empty() {
                errs.push("API key required when enabled");
            } else if validate_key(&self.api_key).is_err() {
                errs.push("API key is malformed (length or whitespace/control)");
            }
        }
        errs
    }

    pub fn key_set(&self) -> bool {
        !self.api_key.is_empty()
    }

    /// Settings/serial-safe one-line view. The key is never
    /// shown, only its presence; the URL is shown as host
    /// only (a path could carry a token).
    pub fn display(&self) -> String {
        format!(
            "enabled={} host={} api_key={} privacy={} mode={} budget={}mp cost={}mp max_escalations={}",
            if self.enabled { "on" } else { "off" },
            host_of(&self.datacentre_url),
            if self.key_set() { "(set, redacted)" } else { "(not set)" },
            self.privacy.name(),
            self.mode.name(),
            self.budget_millipence,
            self.cost_millipence,
            self.max_escalations,
        )
    }
}

impl Default for Config {
    fn default() -> Self {
        Config::new()
    }
}

/// Manual Debug: the key must not leak through `{:?}`.
impl fmt::Debug for Config {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Config")
            .field("enabled", &self.enabled)
            .field("host", &host_of(&self.datacentre_url))
            .field("api_key", &if self.key_set() { "(set, redacted)" } else { "(not set)" })
            .field("privacy", &self.privacy)
            .field("mode", &self.mode)
            .field("budget_millipence", &self.budget_millipence)
            .field("max_escalations", &self.max_escalations)
            .finish()
    }
}

/// URL rules: https anywhere; http only for a localhost
/// mock; `mock://datacentre` is the built-in no-network
/// test endpoint. No userinfo (credentials in a URL end up
/// in logs), no whitespace/controls, bounded length, host
/// required. Returns the host on success.
pub fn validate_url(url: &str) -> Result<String, &'static str> {
    if url.is_empty() || url.chars().count() > MAX_URL_CHARS {
        return Err("url length");
    }
    if url.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return Err("url whitespace/control");
    }
    if url == "mock://datacentre" {
        return Ok("datacentre (mock)".to_string());
    }
    // A fragment is never sent to a server; in a configured
    // endpoint it only hides part of the address from the
    // user, so refuse it outright.
    if url.contains('#') {
        return Err("url fragment");
    }
    let (scheme, rest) = url.split_once("://").ok_or("url scheme")?;
    let authority = rest.split(['/', '?']).next().unwrap_or("");
    if authority.is_empty() || authority.contains('@') {
        return Err("url authority");
    }
    // Authority shape: host[:port] or [ipv6][:port]. The
    // port, when present, must be a real TCP port — a
    // garbage port would otherwise pass validation and
    // fail obscurely (or worse, parse differently) in the
    // transport.
    let (host_part, port_part) = if let Some(stripped) =
        authority.strip_prefix('[')
    {
        let (inside, after) = stripped.split_once(']').ok_or("url host")?;
        if inside.is_empty()
            || !inside.chars().all(|c| {
                c.is_ascii_hexdigit() || matches!(c, ':' | '.')
            })
            || !inside.contains(':')
        {
            return Err("url host");
        }
        let port = match after {
            "" => None,
            _ => Some(after.strip_prefix(':').ok_or("url authority")?),
        };
        (inside, port)
    } else {
        if authority.contains(['[', ']']) {
            return Err("url host");
        }
        match authority.rsplit_once(':') {
            Some((h, p)) => (h, Some(p)),
            None => (authority, None),
        }
    };
    if let Some(port) = port_part {
        match port.parse::<u32>() {
            Ok(n) if (1..=65535).contains(&n) => {}
            _ => return Err("url port"),
        }
    }
    // Host labels: letters/digits/hyphens/dots, no empty
    // label, no leading/trailing dot or hyphen label.
    // (IPv6 literal already checked above.)
    let is_ipv6 = authority.starts_with('[');
    if !is_ipv6 {
        if host_part.is_empty()
            || host_part.starts_with(['.', '-'])
            || host_part.ends_with(['.', '-'])
            || host_part.contains("..")
            || !host_part
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '.'))
        {
            return Err("url host");
        }
    }
    let host = host_of(url);
    if host.is_empty() {
        return Err("url host");
    }
    // Scheme and the localhost name are case-insensitive
    // in URLs; the path is not touched.
    let local = matches!(
        host.to_ascii_lowercase().as_str(),
        "localhost" | "127.0.0.1" | "::1"
    );
    match scheme.to_ascii_lowercase().as_str() {
        "https" => Ok(host),
        "http" if local => Ok(host),
        _ => Err("url scheme not allowed"),
    }
}

/// Host part of a URL for display/logging (never the path,
/// query or userinfo). Empty when unparseable.
pub fn host_of(url: &str) -> String {
    if url == "mock://datacentre" {
        return "datacentre (mock)".to_string();
    }
    let Some((_, rest)) = url.split_once("://") else {
        return String::new();
    };
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    let authority = authority.rsplit('@').next().unwrap_or("");
    // Strip :port, keeping [::1] intact.
    if let Some(stripped) = authority.strip_prefix('[') {
        return stripped.split(']').next().unwrap_or("").to_string();
    }
    authority.split(':').next().unwrap_or("").to_string()
}

/// API key shape: bounded, no whitespace/controls (it goes
/// in an Authorization header; a newline would inject).
pub fn validate_key(key: &str) -> Result<(), &'static str> {
    let n = key.chars().count();
    if n == 0 || n > MAX_KEY_CHARS {
        return Err("key length");
    }
    if key.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return Err("key whitespace/control");
    }
    Ok(())
}

/// Local generation + RAG signals for one query. Fractions
/// are 0..1; non-finite generation values fail closed
/// (treated as maximally uncertain, the knowledge.rs rule).
#[derive(Debug, Clone, Copy)]
pub struct Signals {
    pub entropy: f32,
    pub max_entropy: f32,
    /// Mean top1-top2 probability margin.
    pub margin: f32,
    /// Mean top-token probability (confidence proxy; not
    /// calibrated — documented, thresholds are starting
    /// points to tune from `ai ask` logs).
    pub confidence: f32,
    /// Normalised top retrieval score, display/diagnostics.
    pub rag_top_score: f32,
    /// Relative top1-top2 retrieval gap, 0..1.
    pub rag_gap: f32,
    pub rag_coverage: f32,
    pub citation_support: f32,
    pub docs_missing: bool,
    pub docs_stale: bool,
    pub query_type: QueryType,
}

impl Default for Signals {
    fn default() -> Self {
        // Confident local answer, strong RAG: the no-escalate
        // baseline the boundary tests perturb from.
        Signals {
            entropy: 0.5,
            max_entropy: 1.0,
            margin: 0.6,
            confidence: 0.9,
            rag_top_score: 0.9,
            rag_gap: 0.3,
            rag_coverage: 0.9,
            citation_support: 0.9,
            docs_missing: false,
            docs_stale: false,
            query_type: QueryType::Factual,
        }
    }
}

fn frac(v: f32) -> f32 {
    if v.is_finite() {
        v.clamp(0.0, 1.0)
    } else {
        0.0
    }
}

/// Combined uncertainty 0..1000 milli + reasons that fired.
/// Generation 60% / RAG 40%, query-type weighted (prototype
/// weights, integer milliunits so boundaries are exact).
pub fn uncertainty_milli(s: &Signals, cfg: &Config) -> (u32, Vec<&'static str>) {
    let mut reasons = Vec::new();
    let mut gen = 0u32;
    // Non-finite entropy is a broken generation: maximally
    // uncertain, never read as confident.
    if !s.entropy.is_finite() || s.entropy >= cfg.entropy_threshold {
        gen += 400;
        reasons.push("entropy-high");
    }
    if frac(s.margin) <= cfg.margin_threshold {
        gen += 300;
        reasons.push("margin-low");
    }
    if frac(s.confidence) <= cfg.confidence_threshold {
        gen += 300;
        reasons.push("confidence-low");
    }
    let mut rag = 0u32;
    if s.docs_missing {
        rag += 400;
        reasons.push("rag-missing");
    }
    if frac(s.rag_gap) <= cfg.rag_gap_threshold {
        rag += 200;
        reasons.push("rag-gap-low");
    }
    if frac(s.rag_coverage) <= cfg.rag_coverage_threshold {
        rag += 200;
        reasons.push("rag-coverage-low");
    }
    if frac(s.citation_support) <= cfg.citation_threshold {
        rag += 200;
        reasons.push("citation-low");
    }
    if s.docs_stale {
        rag += 100;
        reasons.push("rag-stale");
    }
    let gen = gen.min(1000);
    let rag = rag.min(1000);
    // (0.6*gen + 0.4*rag) * weight / 0.8, in milliunits.
    let base = (600 * gen + 400 * rag) / 1000;
    let score = (base * s.query_type.weight_milli() / 800).min(1000);
    (score, reasons)
}

pub fn should_escalate(s: &Signals, cfg: &Config) -> (bool, u32, Vec<&'static str>) {
    let (score, reasons) = uncertainty_milli(s, cfg);
    (score >= SCORE_THRESHOLD_MILLI, score, reasons)
}

/// One routing request: local answer already produced,
/// RAG already consulted locally first (always).
#[derive(Debug, Clone)]
pub struct Request {
    pub prompt: String,
    pub local_text: String,
    pub rag_context: String,
    pub signals: Signals,
    /// Caller holds `ai.escalate` (or is the user at the
    /// serial console). False = never escalate.
    pub capability_granted: bool,
}

/// Routing outcome. `text` is Some only when the
/// datacentre actually answered; every other path returns
/// None so the caller keeps its existing local flow
/// (grounded regeneration / honest don't-know) unchanged.
#[derive(Debug, Clone)]
pub struct Outcome {
    pub text: Option<String>,
    pub provenance: Provenance,
    pub uncertainty_milli: u32,
    pub reasons: Vec<&'static str>,
    pub note: &'static str,
    pub escalated: bool,
    pub cost_millipence: u32,
    /// Human-readable local/remote discussion for the user.
    /// Plain dialogue only: no raw endpoint JSON, no API
    /// key, redacted-mode text shown as redacted.
    pub discussion: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TransportError {
    Offline,
    Failed,
}


fn plain_reason(reason: &str) -> &'static str {
    match reason {
        "entropy-high" => "the local model sounded unsure",
        "margin-low" => "its top two choices were close",
        "confidence-low" => "its confidence was low",
        "rag-missing" => "no matching local document was found",
        "rag-gap-low" => "local documents did not clearly favour one source",
        "rag-coverage-low" => "local documents covered little of the question",
        "citation-low" => "there was little local evidence to cite",
        "rag-stale" => "local documents may be out of date",
        _ => "local evidence was weak",
    }
}

fn display_text(cfg: &Config, text: &str, cap: usize) -> String {
    let capped = truncate_chars(&strip_controls(text.trim()), cap);
    let shown = if cfg.privacy == Privacy::Redacted {
        redact_text(&capped)
    } else {
        capped
    };
    if shown.is_empty() {
        "(nothing)".to_string()
    } else {
        shown
    }
}

fn percent(v: f32) -> u32 {
    (frac(v) * 100.0 + 0.5) as u32
}

/// Render the local/remote discussion as plain dialogue.
/// This is the user view: transport JSON stays internal,
/// the API key is never included, only the datacentre host
/// is named, and redacted privacy mode shows the redacted
/// text that would be sent.
pub fn render_discussion(
    cfg: &Config,
    req: &Request,
    score: u32,
    reasons: &[&str],
    consent: &str,
    remote_text: Option<&str>,
    result: &str,
    spent_millipence: u32,
    escalations: u32,
) -> String {
    let s = &req.signals;
    let entropy = if s.entropy.is_finite() {
        format!("{:.2}", s.entropy)
    } else {
        "not measurable".to_string()
    };
    let reasons_text = if reasons.is_empty() {
        "no uncertainty signals fired".to_string()
    } else {
        reasons
            .iter()
            .map(|r| plain_reason(r))
            .collect::<Vec<_>>()
            .join("; ")
    };
    let rag_summary = if s.docs_missing || req.rag_context.trim().is_empty() {
        "No matching local document was found.".to_string()
    } else {
        format!(
            "A local document excerpt was available. It covered about {} percent of the question, with {} percent citation support. Excerpt: {}",
            percent(s.rag_coverage),
            percent(s.citation_support),
            display_text(cfg, &req.rag_context, 600)
        )
    };
    let mode_text = match cfg.mode {
        EscalationMode::Whole => "ask the remote model for a whole answer",
        EscalationMode::Continuation => {
            "ask the remote model to continue or fix the local draft"
        }
        EscalationMode::Verifier => {
            "ask the remote model to check or correct the local answer"
        }
    };
    let privacy_text = match cfg.privacy {
        Privacy::LocalOnly => "local only, so nothing may be sent",
        Privacy::Ask => "ask you first before sending anything",
        Privacy::Redacted => "send a redacted version without asking",
        Privacy::Auto => "send without asking",
    };
    let remote = match remote_text {
        Some(text) => display_text(cfg, text, MAX_RESULT_CHARS),
        None => "No remote answer was received.".to_string(),
    };
    format!(
        "Discussion between local and remote AI\n\
         User: {}\n\
         Local model: {}\n\
         Local documents: {}\n\
         Router: Uncertainty score {} out of 1000; the asking threshold is {}. Reasons: {}. Local entropy was {}; top-choice margin was {} percent; confidence was {} percent. Local document gap was {} percent.\n\
         Router: Plan: {}. Privacy setting: {}. Consent: {}. Datacentre host: {}. API key: {}. Estimated cost so far: {} millipence from {} remote answer or answers; budget cap is {} millipence and the remote-answer cap is {}.\n\
         Remote model: {}\n\
         Result: {}",
        display_text(cfg, &req.prompt, MAX_PROMPT_CHARS),
        display_text(cfg, &req.local_text, MAX_DRAFT_CHARS),
        rag_summary,
        score,
        SCORE_THRESHOLD_MILLI,
        reasons_text,
        entropy,
        percent(s.margin),
        percent(s.confidence),
        percent(s.rag_gap),
        mode_text,
        privacy_text,
        consent,
        {
            let host = host_of(&cfg.datacentre_url);
            if host.is_empty() { "not set".to_string() } else { host }
        },
        if cfg.key_set() { "set and redacted" } else { "not set" },
        spent_millipence,
        escalations,
        cfg.budget_millipence,
        cfg.max_escalations,
        remote,
        result,
    )
}

/// Router state: config + session counters. Counters only
/// move on a successful escalation (a failed/offline call
/// is not billed against the estimate).
#[derive(Debug, Clone)]
pub struct Router {
    pub config: Config,
    pub spent_millipence: u32,
    pub escalations: u32,
}

impl Router {
    pub const fn new(config: Config) -> Self {
        Router { config, spent_millipence: 0, escalations: 0 }
    }

    pub fn reset_counters(&mut self) {
        self.spent_millipence = 0;
        self.escalations = 0;
    }

    /// Route one request. `ask_user` is consulted only in
    /// `ask` privacy mode; `transport` only after every
    /// gate passes. Neither closure sees the API key except
    /// transport, which needs it for the Authorization
    /// header and must not log or store it.
    pub fn route<A, T>(&mut self, req: &Request, ask_user: A, transport: T) -> Outcome
    where
        A: FnMut(&str) -> bool,
        T: FnMut(&str, &str, &str) -> Result<String, TransportError>,
    {
        let mut ask_user = ask_user;
        let mut transport = transport;
        let (wants, score, reasons) = should_escalate(&req.signals, &self.config);
        let spent_before = self.spent_millipence;
        let escalations_before = self.escalations;
        let local = |note: &'static str, consent: &'static str| Outcome {
            text: None,
            provenance: Provenance::Local,
            uncertainty_milli: score,
            reasons: reasons.clone(),
            note,
            escalated: false,
            cost_millipence: 0,
            discussion: render_discussion(
                &self.config,
                req,
                score,
                &reasons,
                consent,
                None,
                "The local answer was kept. Nothing was sent to the remote model.",
                spent_before,
                escalations_before,
            ),
        };
        // Gates, in order. Any gate closed -> local.
        if !self.config.enabled {
            return local("test feature disabled (default)", "not asked, because the test feature is off");
        }
        if !self.config.validate().is_empty() {
            return local("router config incomplete (URL/key)", "not asked, because the datacentre address or key is missing");
        }
        if self.config.privacy == Privacy::LocalOnly {
            return local("privacy=local-only", "not asked, because privacy is local only");
        }
        if !req.capability_granted {
            return local("caller has no ai.escalate capability", "not asked, because this caller may not escalate");
        }
        if !wants {
            return local("uncertainty below threshold", "not needed, because the local answer was confident enough");
        }
        if self.spent_millipence.saturating_add(self.config.cost_millipence)
            > self.config.budget_millipence
        {
            return local("budget cap reached", "not asked, because the estimated-cost budget cap was reached");
        }
        if self.escalations >= self.config.max_escalations {
            return local("escalation rate cap reached", "not asked, because the remote-answer cap was reached");
        }
        let mut consent = match self.config.privacy {
            Privacy::Ask => "waiting for your permission",
            Privacy::Redacted => "not asked, because you chose redacted sending",
            Privacy::Auto => "not asked, because you chose automatic sending",
            Privacy::LocalOnly => "not asked, because privacy is local only",
        };
        if self.config.privacy == Privacy::Ask {
            let preview = render_discussion(
                &self.config,
                req,
                score,
                &reasons,
                consent,
                None,
                "Nothing has been sent yet.",
                spent_before,
                escalations_before,
            );
            let question = format!(
                "{}\nRouter: May I ask the remote model now? Answer yes or no.",
                preview
            );
            if !ask_user(&question) {
                return local(
                    "user declined escalation",
                    "you said no, or did not answer in time",
                );
            }
            consent = "you said yes";
        }
        let payload = build_payload(&self.config, req);
        match transport(&self.config.datacentre_url, &self.config.api_key, &payload) {
            Ok(text) => {
                let cleaned = clean_result(&text);
                if cleaned.is_empty() {
                    return Outcome {
                        text: None,
                        provenance: Provenance::LocalFallback,
                        uncertainty_milli: score,
                        reasons: reasons.clone(),
                        note: "datacentre returned no text; local answer",
                        escalated: false,
                        cost_millipence: 0,
                        discussion: render_discussion(
                            &self.config,
                            req,
                            score,
                            &reasons,
                            consent,
                            None,
                            "The remote model returned no readable answer, so the local answer was kept.",
                            spent_before,
                            escalations_before,
                        ),
                    };
                }
                self.spent_millipence =
                    self.spent_millipence.saturating_add(self.config.cost_millipence);
                self.escalations = self.escalations.saturating_add(1);
                let discussion = render_discussion(
                    &self.config,
                    req,
                    score,
                    &reasons,
                    consent,
                    Some(&cleaned),
                    "The remote answer was used. It came from the datacentre you configured for this test feature.",
                    self.spent_millipence,
                    self.escalations,
                );
                Outcome {
                    text: Some(cleaned),
                    provenance: Provenance::Datacentre,
                    uncertainty_milli: score,
                    reasons,
                    note: "answered by datacentre (test feature)",
                    escalated: true,
                    cost_millipence: self.config.cost_millipence,
                    discussion,
                }
            }
            Err(_) => Outcome {
                text: None,
                provenance: Provenance::LocalFallback,
                uncertainty_milli: score,
                reasons: reasons.clone(),
                note: "datacentre unreachable; local answer, low confidence",
                escalated: false,
                cost_millipence: 0,
                discussion: render_discussion(
                    &self.config,
                    req,
                    score,
                    &reasons,
                    consent,
                    None,
                    "The remote model could not be reached, so the local answer was kept.",
                    spent_before,
                    escalations_before,
                ),
            },
        }
    }
}

fn truncate_chars(text: &str, max_chars: usize) -> String {
    if text.chars().count() <= max_chars {
        text.to_string()
    } else {
        text.chars().take(max_chars).collect()
    }
}

/// Strip terminal control characters (ESC/ANSI sequences,
/// BEL, backspace, DEL, C1 controls) from text that will
/// be printed to the serial console or shown as the
/// answer. A datacentre reply — or a prompt — must not be
/// able to drive the user's terminal. Newline and tab
/// survive; other controls become a space.
pub fn strip_controls(text: &str) -> String {
    text.chars()
        .map(|c| {
            if c == '\n' || c == '\t' {
                c
            } else if (c as u32) < 0x20 || (0x7f..0xa0).contains(&(c as u32)) {
                ' '
            } else {
                c
            }
        })
        .collect()
}

fn clean_result(text: &str) -> String {
    truncate_chars(strip_controls(text.trim()).trim(), MAX_RESULT_CHARS)
}

pub fn json_escape(text: &str) -> String {
    let mut out = String::new();
    for c in text.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out
}

/// Crude redaction for `redacted` privacy mode: email-like
/// tokens, long digit runs (phone/card-like) and UK
/// postcode-like tokens. Prototype-grade, labelled as such
/// in the docs — it is not a privacy guarantee.
pub fn redact_text(text: &str) -> String {
    // Token-window pass first: a UK phone number or
    // postcode written with spaces ("07123 456789",
    // "SY23 1BH") must not slip through token-by-token.
    // Phone shape is deliberately narrow — starts 0 or
    // +44, digit groups separated by single spaces, 10-13
    // digits total — so ordinary number sequences in a
    // question ("in 2026 there were 12345") survive.
    let tokens: Vec<&str> = text.split(' ').collect();
    let mut out: Vec<String> = Vec::new();
    let mut i = 0usize;
    while i < tokens.len() {
        // Spaced postcode: outward + inward ("SY23 1BH").
        if i + 1 < tokens.len()
            && is_postcode_outward(tokens[i])
            && is_postcode_inward(tokens[i + 1])
        {
            out.push("[postcode]".to_string());
            i += 2;
            continue;
        }
        // Spaced phone: consume digit groups while the
        // running total stays phone-shaped.
        if let Some(n) = spaced_phone_len(&tokens[i..]) {
            out.push("[number]".to_string());
            i += n;
            continue;
        }
        out.push(redact_token(tokens[i]));
        i += 1;
    }
    out.join(" ")
}

fn redact_token(trimmed: &str) -> String {
    if trimmed.contains('@') && trimmed.contains('.') {
        "[email]".to_string()
    } else if is_long_number(trimmed) {
        "[number]".to_string()
    } else if is_postcode_like(trimmed) {
        "[postcode]".to_string()
    } else {
        trimmed.to_string()
    }
}

fn is_postcode_outward(token: &str) -> bool {
    // 2-4 chars: letters then digit(s), optional letter
    // (SY23, SW1A, M1). All-caps as written in addresses;
    // a lowercase word+digit is too weak a signal.
    let b = token.as_bytes();
    (2..=4).contains(&b.len())
        && b[0].is_ascii_uppercase()
        && b.iter().any(|c| c.is_ascii_digit())
        && b.iter().all(|c| c.is_ascii_uppercase() || c.is_ascii_digit())
        && b[b.len() - 1] != b'0'
        && token
            .chars()
            .take_while(|c| c.is_ascii_uppercase())
            .count()
            <= 2
}

fn is_postcode_inward(token: &str) -> bool {
    // Digit + two uppercase letters (1BH), allowing
    // trailing punctuation on the last token.
    let t = token.trim_end_matches(|c: char| !c.is_alphanumeric());
    let b = t.as_bytes();
    b.len() == 3
        && b[0].is_ascii_digit()
        && b[1].is_ascii_uppercase()
        && b[2].is_ascii_uppercase()
}

/// Token count of a spaced UK phone number at the head
/// of `tokens`, or None. First group starts with 0 or
/// +44; groups are digits (first may carry the +);
/// total digits 10..=13; at least two groups (a single
/// group is is_long_number's job).
fn spaced_phone_len(tokens: &[&str]) -> Option<usize> {
    let first = tokens.first()?;
    let first_digits = first.trim_start_matches('+');
    if !(first.starts_with('0') || first.starts_with("+44"))
        || first_digits.is_empty()
        || !first_digits.chars().all(|c| c.is_ascii_digit())
    {
        return None;
    }
    let mut digits = first_digits.len();
    let mut n = 1usize;
    while n < tokens.len() && n < 5 {
        let t = tokens[n].trim_end_matches(|c: char| !c.is_alphanumeric());
        if t.is_empty() || !t.chars().all(|c| c.is_ascii_digit()) {
            break;
        }
        digits += t.len();
        n += 1;
        if digits >= 10 {
            break;
        }
    }
    if n >= 2 && (10..=13).contains(&digits) {
        Some(n)
    } else {
        None
    }
}

fn is_long_number(token: &str) -> bool {
    let digits = token.chars().filter(|c| c.is_ascii_digit()).count();
    digits >= 9
        && token
            .chars()
            .all(|c| c.is_ascii_digit() || matches!(c, '+' | '-' | '(' | ')'))
}

fn is_postcode_like(token: &str) -> bool {
    // Joined form only here (SY231BH); the spaced form
    // (SY23 1BH) is the token-window pass above.
    let t: String = token.chars().filter(|c| c.is_alphanumeric()).collect();
    let b = t.as_bytes();
    (5..=7).contains(&b.len())
        && b[0].is_ascii_alphabetic()
        && b.iter().any(|c| c.is_ascii_digit())
        && b[b.len() - 1].is_ascii_alphabetic()
        && b[b.len() - 2].is_ascii_alphabetic()
        && b[b.len() - 3].is_ascii_digit()
        && t == token
}

/// JSON payload for the datacentre endpoint. Shape is the
/// test-feature contract (docs/ENTROPY-ROUTER.md): mode,
/// prompt, rag_context, plus local_draft/local_answer per
/// mode. Fields are char-capped and redacted in redacted
/// privacy mode. The API key is never in the payload.
pub fn build_payload(cfg: &Config, req: &Request) -> String {
    let prep = |text: &str, cap: usize| -> String {
        let capped = truncate_chars(text, cap);
        if cfg.privacy == Privacy::Redacted {
            redact_text(&capped)
        } else {
            capped
        }
    };
    let prompt = prep(&req.prompt, MAX_PROMPT_CHARS);
    let context = prep(&req.rag_context, MAX_CONTEXT_CHARS);
    let mut out = format!(
        "{{\"mode\":\"{}\",\"prompt\":\"{}\",\"rag_context\":\"{}\"",
        cfg.mode.name(),
        json_escape(&prompt),
        json_escape(&context),
    );
    match cfg.mode {
        EscalationMode::Whole => {}
        EscalationMode::Continuation => {
            let draft = prep(&req.local_text, MAX_DRAFT_CHARS);
            out.push_str(&format!(",\"local_draft\":\"{}\"", json_escape(&draft)));
        }
        EscalationMode::Verifier => {
            let draft = prep(&req.local_text, MAX_DRAFT_CHARS);
            out.push_str(&format!(",\"local_answer\":\"{}\"", json_escape(&draft)));
        }
    }
    out.push('}');
    out
}

/// Extract a JSON string field (first occurrence), with
/// the usual escapes. Lenient by design: the endpoint is
/// user-configured, shapes vary.
pub fn json_string_field(text: &str, key: &str) -> Option<String> {
    // Bounded scan: a reply body is untrusted input; the
    // answer field of a sane endpoint is near the front.
    let mut end = text.len().min(MAX_RESPONSE_SCAN_BYTES);
    while end > 0 && !text.is_char_boundary(end) {
        end -= 1;
    }
    let text = &text[..end];
    let pat = format!("\"{}\"", key);
    let mut from = 0usize;
    let i = loop {
        let at = text[from..].find(&pat)? + from + pat.len();
        let after = text[at..].trim_start();
        if let Some(rest) = after.strip_prefix(':') {
            break text.len() - rest.len();
        }
        from = at;
        if from >= text.len() {
            return None;
        }
    };
    let rest = text.get(i..)?.trim_start();
    let rest = rest.strip_prefix('"')?;
    let chars: Vec<char> = rest.chars().collect();
    let mut out = String::new();
    let mut i = 0usize;
    while i < chars.len() {
        let c = chars[i];
        i = i.saturating_add(1);
        match c {
            '"' => return Some(out),
            '\\' => {
                if i >= chars.len() {
                    break;
                }
                let e = chars[i];
                i = i.saturating_add(1);
                match e {
                    'n' => out.push('\n'),
                    'r' => out.push('\r'),
                    't' => out.push('\t'),
                    'b' | 'f' => out.push(' '),
                    'u' => {
                        let hex: String = chars.iter().skip(i).take(4).collect();
                        i = i.saturating_add(4).min(chars.len());
                        if let Ok(n) = u32::from_str_radix(&hex, 16) {
                            if (0xD800..0xDC00).contains(&n) {
                                let pair: String =
                                    chars.iter().skip(i).take(6).collect();
                                let low = pair
                                    .strip_prefix("\\u")
                                    .and_then(|h| u32::from_str_radix(h, 16).ok())
                                    .filter(|m| (0xDC00..0xE000).contains(m));
                                if let Some(m) = low {
                                    i = i.saturating_add(6).min(chars.len());
                                    let cp = 0x10000 + ((n - 0xD800) << 10) + (m - 0xDC00);
                                    if let Some(ch) = char::from_u32(cp) {
                                        out.push(ch);
                                    }
                                }
                            } else if let Some(ch) = char::from_u32(n) {
                                out.push(ch);
                            }
                        }
                    }
                    other => out.push(other),
                }
            }
            c => out.push(c),
        }
        if out.chars().count() > MAX_RESULT_CHARS * 2 {
            return Some(out);
        }
    }
    None
}

/// Datacentre reply text from a response body: OpenAI-style
/// `choices[0].message.content` (string, or the first text
/// part of a content array), or a plain `answer` / `text`
/// / `response` field. None = no usable text. An error
/// body is never mined for an answer: `{"error": {...}}`
/// with no choices is a failure, however answer-shaped
/// its fields look — presenting an error message as the
/// datacentre's answer would be fabrication.
pub fn parse_response(body: &str) -> Option<String> {
    if let Some(choices_at) = body.find("\"choices\"") {
        let tail = &body[choices_at..];
        if let Some(v) = json_string_field(tail, "content") {
            if !v.trim().is_empty() {
                return Some(v);
            }
        }
        // Content-array form: [{"type":"text","text":"..."}]
        if let Some(v) = json_string_field(tail, "text") {
            if !v.trim().is_empty() {
                return Some(v);
            }
        }
        return None;
    }
    if body.contains("\"error\"") {
        return None;
    }
    for key in ["answer", "text", "response"] {
        if let Some(v) = json_string_field(body, key) {
            if !v.trim().is_empty() {
                return Some(v);
            }
        }
    }
    None
}

/// Mock datacentre for tests and the in-guest selftest: no
/// network, records payloads and key *presence* only —
/// the key itself is never stored.
#[derive(Debug, Default)]
pub struct MockDatacentre {
    pub answer: String,
    pub offline: bool,
    pub calls: Vec<(String, String, bool)>, // url, payload, key_present
}

impl MockDatacentre {
    pub fn new(answer: &str) -> Self {
        MockDatacentre {
            answer: answer.to_string(),
            offline: false,
            calls: Vec::new(),
        }
    }
    pub fn call(
        &mut self,
        url: &str,
        api_key: &str,
        payload: &str,
    ) -> Result<String, TransportError> {
        if self.offline {
            return Err(TransportError::Offline);
        }
        self.calls
            .push((url.to_string(), payload.to_string(), !api_key.is_empty()));
        Ok(self.answer.clone())
    }
}

/// In-guest contract legs for `ai router test`: the same
/// gates the host test checks, at guest scale, with the
/// mock datacentre (no network, mock key only).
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
    let weak = Signals {
        entropy: 3.0,
        margin: 0.05,
        confidence: 0.3,
        rag_gap: 0.01,
        rag_coverage: 0.1,
        citation_support: 0.0,
        docs_missing: true,
        ..Signals::default()
    };
    let req = |signals: Signals| Request {
        prompt: "What is the blorple coefficient?".to_string(),
        local_text: "It is 42.".to_string(),
        rag_context: String::new(),
        signals,
        capability_granted: true,
    };
    let enabled_cfg = || {
        let mut cfg = Config::new();
        cfg.enabled = true;
        cfg.datacentre_url = "mock://datacentre".to_string();
        cfg.api_key = "mock-key-for-selftest".to_string();
        cfg
    };

    // Disabled by default: no escalation, transport untouched.
    let mut router = Router::new(Config::new());
    let mut mock = MockDatacentre::new("Datacentre answer.");
    let out = router.route(&req(weak), |_| true, |u, k, p| mock.call(u, k, p));
    leg("disabled-default",
        out.text.is_none() && out.provenance == Provenance::Local && mock.calls.is_empty());

    // Enabled but no URL/key: still local.
    let mut cfg = Config::new();
    cfg.enabled = true;
    let mut router = Router::new(cfg);
    let out = router.route(&req(weak), |_| true, |u, k, p| mock.call(u, k, p));
    leg("no-url-key", out.text.is_none() && mock.calls.is_empty());

    // Low entropy + strong RAG: local even when enabled.
    let mut router = Router::new(enabled_cfg());
    let out = router.route(&req(Signals::default()), |_| true, |u, k, p| mock.call(u, k, p));
    leg("confident-local", out.text.is_none() && mock.calls.is_empty());

    // Ask gate: declined = local; accepted = datacentre.
    let out = router.route(&req(weak), |_| false, |u, k, p| mock.call(u, k, p));
    leg("ask-declined", out.text.is_none() && mock.calls.is_empty());
    let out = router.route(&req(weak), |_| true, |u, k, p| mock.call(u, k, p));
    leg("ask-accepted",
        out.provenance == Provenance::Datacentre
            && out.text.as_deref() == Some("Datacentre answer.")
            && mock.calls.len() == 1
            && mock.calls[0].2);
    leg("counters", router.escalations == 1
        && router.spent_millipence == DEFAULT_COST_MILLIPENCE);
    leg("discussion-readable-no-json",
        out.discussion.contains("User: What is the blorple coefficient?")
            && out.discussion.contains("Local model: It is 42.")
            && out.discussion.contains("Local documents: No matching local document")
            && out.discussion.contains("Remote model: Datacentre answer.")
            && out.discussion.contains("Consent: you said yes")
            && !out.discussion.contains('{')
            && !out.discussion.contains('}')
            && !out.discussion.contains("rag_context")
            && !out.discussion.contains("local_draft")
            && !out.discussion.contains("mock-key"));

    // Offline: honest fallback, counters unmoved.
    let mut offline = MockDatacentre::new("x");
    offline.offline = true;
    let out = router.route(&req(weak), |_| true, |u, k, p| offline.call(u, k, p));
    leg("offline-fallback",
        out.text.is_none() && out.provenance == Provenance::LocalFallback
            && router.escalations == 1);
    leg("discussion-offline-plain",
        out.discussion.contains("Remote model: No remote answer was received.")
            && out.discussion.contains("could not be reached")
            && !out.discussion.contains('{'));

    // Key redaction in display + Debug.
    let cfg = enabled_cfg();
    leg("key-redacted",
        !cfg.display().contains("mock-key")
            && !format!("{:?}", cfg).contains("mock-key")
            && cfg.display().contains("(set, redacted)"));

    // URL rules.
    leg("url-https", validate_url("https://example.com/v1/chat").is_ok());
    leg("url-http-remote-refused", validate_url("http://example.com/").is_err());
    leg("url-http-localhost", validate_url("http://localhost:8080/mock").is_ok());
    leg("url-userinfo-refused",
        validate_url("https://user:pass@example.com/").is_err());

    // Budget cap boundary: exactly enough escalates, one
    // millipence short does not.
    let mut cfg = enabled_cfg();
    cfg.privacy = Privacy::Auto;
    cfg.budget_millipence = DEFAULT_COST_MILLIPENCE;
    let mut router = Router::new(cfg.clone());
    let out = router.route(&req(weak), |_| true, |u, k, p| mock.call(u, k, p));
    leg("budget-exact", out.escalated);
    cfg.budget_millipence = DEFAULT_COST_MILLIPENCE - 1;
    let mut router = Router::new(cfg);
    let out = router.route(&req(weak), |_| true, |u, k, p| mock.call(u, k, p));
    leg("budget-short", !out.escalated && out.note == "budget cap reached");

    // Response parsing: OpenAI-style and plain.
    leg("parse-openai",
        parse_response("{\"choices\":[{\"message\":{\"content\":\"Hi.\"}}]}")
            .as_deref() == Some("Hi."));
    leg("parse-answer",
        parse_response("{\"answer\":\"Yo.\"}").as_deref() == Some("Yo."));
    // Contract hardening: an error body is never an answer,
    // garbage ports/fragments are refused, spaced phone /
    // postcode redact, terminal controls are stripped.
    leg("parse-error-not-answer",
        parse_response("{\"error\":{\"message\":\"x\",\"content\":\"fake\"}}")
            .is_none()
            && parse_response("{\"error\":{\"text\":\"fake\"}}").is_none());
    leg("url-port-fragment",
        validate_url("https://example.com:abc/").is_err()
            && validate_url("https://example.com:99999/").is_err()
            && validate_url("https://example.com:8443/").is_ok()
            && validate_url("https://example.com/v1#frag").is_err()
            && validate_url("http://LOCALHOST:8080/mock").is_ok());
    leg("redact-spaced",
        redact_text("ring 07123 456789 or write SY23 1BH")
            == "ring [number] or write [postcode]");
    leg("strip-controls",
        strip_controls("a\u{1b}[31mred\u{7}b") == "a [31mred b");

    (pass, fail)
}
