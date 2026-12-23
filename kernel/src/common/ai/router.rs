// LENAOS-LINK: 21edd640-498c-5101-8467-4190ec1e0145 component=entropy-router area=entropy-router mirrored=no
//! Entropy-router glue (1.1 test feature, mirrored=no):
//! global state, settings persistence, console consent,
//! real HTTPS transport and the `ai router` serial surface.
//! Policy is the pure `entropy_router` module; this file is
//! the only place that touches the network, the console or
//! the settings file for the router.
//!
//! Key handling (Drive pre-unlock pattern): the API key is
//! RAM-only. It is never written to /settings.cfg (only
//! enabled/url/privacy/mode/budget/max persist there, a
//! secret-protected path), never logged, and status shows
//! presence only. After a reboot the toggle and URL are
//! remembered but escalation is impossible until the key
//! is re-entered — fail closed by construction. There is
//! deliberately no Settings-webapp field in v1: that page
//! is signed-bundle verified and cannot be re-signed
//! on-device; serial `ai router` is the surface, like
//! `drive setup` and `ai entropy online on`.
//!
//! Transport contract (docs/ENTROPY-ROUTER.md): the
//! endpoint exchange is JSON internally, parsed before
//! display. The user sees only the plain discussion:
//! User / Local model / Local documents / Router / Remote
//! model turns, at consent time and afterwards with
//! `ai router discussion`. Raw payloads, raw replies and
//! raw errors are never printed. `mock://datacentre` is
//! the built-in no-network endpoint for testing the whole
//! path. No cookies, not top-level, redirects strip
//! Authorization cross-origin (http client rule). Any
//! failure = local fallback, counters unmoved.

use alloc::format;
use alloc::string::{String, ToString};
use spin::Mutex;

use super::entropy_router::{
    self, Config, EscalationMode, Outcome, Privacy, Provenance, QueryType, Request,
    Router, Signals, TransportError,
};
use super::knowledge::{self, EntropyStats, Passage};

static ROUTER: Mutex<Router> = Mutex::new(Router::new(Config::new()));
/// Last plain-language discussion, RAM only. Never
/// persisted; cleared when the feature is switched off or
/// the key is cleared.
static LAST_DISCUSSION: Mutex<String> = Mutex::new(String::new());

pub fn record_discussion(discussion: &str) {
    *LAST_DISCUSSION.lock() = discussion.to_string();
}

pub fn last_discussion() -> String {
    LAST_DISCUSSION.lock().clone()
}

fn clear_discussion() {
    LAST_DISCUSSION.lock().clear();
}

pub fn is_enabled() -> bool {
    ROUTER.lock().config.enabled
}

/// Non-secret settings lines for /settings.cfg. The API
/// key is NEVER in here.
pub fn settings_lines() -> String {
    let r = ROUTER.lock();
    let c = &r.config;
    format!(
        "router_enabled={}\nrouter_url={}\nrouter_privacy={}\nrouter_mode={}\nrouter_budget_millipence={}\nrouter_max_escalations={}\n",
        if c.enabled { "on" } else { "off" },
        c.datacentre_url,
        c.privacy.name(),
        c.mode.name(),
        c.budget_millipence,
        c.max_escalations,
    )
}

/// Load one settings key without saving (boot path).
/// Returns true if the key was ours. An invalid persisted
/// URL is refused, not honoured; the key is not a settings
/// key at all, so a tampered file cannot plant one.
pub fn load_setting(key: &str, value: &str) -> bool {
    let mut r = ROUTER.lock();
    match key {
        // Absent key = default off; only explicit "on".
        "router_enabled" => r.config.enabled = value == "on",
        "router_url" => {
            if value.is_empty() || entropy_router::validate_url(value).is_ok() {
                r.config.datacentre_url = value.to_string();
            } else {
                crate::println!("[router] refusing invalid persisted datacentre URL");
            }
        }
        "router_privacy" => {
            if let Some(p) = Privacy::parse(value) {
                r.config.privacy = p;
            }
        }
        "router_mode" => {
            if let Some(m) = EscalationMode::parse(value) {
                r.config.mode = m;
            }
        }
        "router_budget_millipence" => {
            if let Ok(v) = value.parse::<u32>() {
                r.config.budget_millipence =
                    v.min(entropy_router::MAX_BUDGET_MILLIPENCE);
            }
        }
        "router_max_escalations" => {
            if let Ok(v) = value.parse::<u32>() {
                r.config.max_escalations =
                    v.min(entropy_router::MAX_ESCALATIONS_CAP);
            }
        }
        _ => return false,
    }
    true
}

fn persist() {
    crate::platform::save_settings_pub();
}

/// RAG signals from a passage (or its absence). Coverage
/// and gap are measured (knowledge.rs); citation support
/// is 1.0 when a passage exists because the grounded
/// answer will cite it, else 0. Stale is always false in
/// v1: the store carries no document dates, so staleness
/// is unknown, not invented (docs/ENTROPY-ROUTER.md).
fn rag_signals(passage: Option<&Passage>, base: &mut Signals) {
    match passage {
        Some(p) => {
            base.rag_top_score = (p.score.min(10_000) as f32) / 10_000.0;
            base.rag_gap = if p.score > 0 {
                (p.score.saturating_sub(p.runner_up_score) as f32) / (p.score as f32)
            } else {
                0.0
            };
            base.rag_coverage = (p.coverage_milli.min(1000) as f32) / 1000.0;
            base.citation_support = 1.0;
            base.docs_missing = false;
        }
        None => {
            base.rag_top_score = 0.0;
            base.rag_gap = 0.0;
            base.rag_coverage = 0.0;
            base.citation_support = 0.0;
            base.docs_missing = true;
        }
    }
    base.docs_stale = false;
}

/// What the ask loop hands the router at the plain-answer
/// decision point.
pub struct RouterAsk<'a> {
    pub prompt: &'a str,
    pub local_text: &'a str,
    pub entropy: EntropyStats,
    /// Passage from the loop's own lookup, if it ran.
    pub passage: Option<&'a Passage>,
    /// True when the loop already looked up (passage None
    /// then means genuinely missing, not "not checked").
    pub lookup_done: bool,
}

/// Evaluate one plain answer for escalation. Returns Some
/// only when the datacentre answered; None keeps the
/// caller's existing local flow byte-for-byte (grounded
/// regeneration / honest don't-know). When the feature is
/// disabled or unconfigured this returns before any RAG
/// lookup or network touch — default behaviour unchanged.
pub fn try_escalate(ask: &RouterAsk, interactive: bool) -> Option<Outcome> {
    {
        let r = ROUTER.lock();
        if !r.config.enabled || !r.config.validate().is_empty() {
            return None;
        }
        if r.config.privacy == Privacy::LocalOnly {
            return None;
        }
    }
    // Local RAG first, always: reuse the loop's passage,
    // or look up now for signals + context (only reachable
    // when enabled+configured, so default cost is zero).
    let owned;
    let passage: Option<&Passage> = match ask.passage {
        Some(p) => Some(p),
        None if ask.lookup_done => None,
        None => {
            owned = knowledge::lookup_chain(ask.prompt).map(|(p, _)| p);
            owned.as_ref()
        }
    };
    let mut signals = Signals {
        entropy: ask.entropy.mean_entropy,
        max_entropy: ask.entropy.max_entropy,
        margin: ask.entropy.mean_margin,
        confidence: ask.entropy.mean_top_prob,
        query_type: QueryType::Factual,
        ..Signals::default()
    };
    rag_signals(passage, &mut signals);
    let req = Request {
        prompt: ask.prompt.to_string(),
        local_text: ask.local_text.to_string(),
        rag_context: passage.map(|p| p.text.clone()).unwrap_or_default(),
        signals,
        // Serial `ai ask` is the user themselves; toggle +
        // ask-consent are the gates. Apps get no path here
        // in v1 (ai.escalate pre-granted to nobody).
        capability_granted: true,
    };
    let host = entropy_router::host_of(&ROUTER.lock().config.datacentre_url);
    let mut router = ROUTER.lock();
    let outcome = router.route(
        &req,
        |msg| {
            if interactive {
                console_ask(msg, &host)
            } else {
                // Jobs / programmatic ask: nobody to ask, so
                // ask-mode never escalates unattended.
                false
            }
        },
        |url, key, payload| transport(url, key, payload),
    );
    record_discussion(&outcome.discussion);
    // Provenance log: host, score, reasons, counters only.
    // Never prompt, context, answer or key.
    crate::println!(
        "[router] provenance={} uncertainty={} reasons={} note={} escalations={} spent={}mp host={}",
        outcome.provenance.name(),
        outcome.uncertainty_milli,
        outcome.reasons.join(","),
        outcome.note,
        router.escalations,
        router.spent_millipence,
        host,
    );
    if interactive
        && matches!(
            outcome.provenance,
            Provenance::Datacentre | Provenance::LocalFallback
        )
    {
        // Plain dialogue only; endpoint JSON stays internal.
        crate::println!("{}", outcome.discussion);
    } else if interactive {
        crate::println!(
            "[router] discussion available with: ai router discussion"
        );
    }
    if outcome.provenance == Provenance::Datacentre {
        Some(outcome)
    } else {
        None
    }
}

/// Per-escalation consent on the console (ask privacy
/// mode). Only an explicit y/yes within 60 s allows it;
/// timeout, EOF keys and everything else deny. Same shape
/// as the tool-mutation consent in ask.rs.
fn console_ask(msg: &str, host: &str) -> bool {
    crate::println!("{}", msg);
    crate::println!("[router] Answer yes or no. (host: {})", host);
    let deadline = crate::drivers::timer::elapsed_ms().saturating_add(60_000);
    let mut line = String::new();
    loop {
        crate::drivers::timer::watchdog_kick();
        if crate::drivers::timer::elapsed_ms() >= deadline {
            crate::println!("[router] consent: timed out, staying local");
            return false;
        }
        match crate::console::getchar() {
            None => core::hint::spin_loop(),
            Some(b'\n') | Some(b'\r') => {
                crate::println!();
                let yes = matches!(line.trim().to_lowercase().as_str(), "y" | "yes");
                crate::println!(
                    "[router] consent: {}",
                    if yes { "allowed" } else { "denied, staying local" }
                );
                return yes;
            }
            Some(3) | Some(4) => {
                crate::println!("[router] consent: denied, staying local");
                return false;
            }
            Some(8) | Some(127) => {
                line.pop();
            }
            Some(c) if c.is_ascii_graphic() || c == b' ' => {
                if line.len() < 16 {
                    line.push(c as char);
                    crate::print!("{}", c as char);
                }
            }
            Some(_) => {}
        }
    }
}

/// Real transport: mock endpoint (no network) or HTTPS
/// POST. The key goes only in the Authorization header.
fn transport(url: &str, api_key: &str, payload: &str) -> Result<String, TransportError> {
    if url == "mock://datacentre" {
        // Deterministic test answer; echoes no prompt.
        return Ok(String::from(
            "[mock datacentre] This answer came from the built-in mock endpoint, not a real datacentre.",
        ));
    }
    if !crate::net::get_config().is_configured() {
        return Err(TransportError::Offline);
    }
    let mut req = crate::net::http::Request::post(url, payload.as_bytes().to_vec())
        .map_err(|_| TransportError::Failed)?;
    req.top_level = false;
    req.no_cookies = true;
    req.header("Content-Type", "application/json");
    req.header("Authorization", &format!("Bearer {}", api_key));
    let resp = crate::net::http::request(&req).map_err(|_| TransportError::Offline)?;
    if resp.status != 200 {
        crate::println!(
            "[router] The remote model did not answer successfully. Keeping the local answer."
        );
        return Err(TransportError::Failed);
    }
    let body = core::str::from_utf8(&resp.body).map_err(|_| TransportError::Failed)?;
    entropy_router::parse_response(body).ok_or(TransportError::Failed)
}

fn status_line() -> String {
    let r = ROUTER.lock();
    format!(
        "[router] test feature {} | escalations={} spent={}mp (estimate)",
        r.config.display(),
        r.escalations,
        r.spent_millipence,
    )
}

/// `ai router [status|discussion|test|on|off|url <url>|key
/// <key>|key clear|privacy <mode>|mode <mode>|budget
/// <pence>|max <n>|reset]` — the test-feature surface. The key command
/// never echoes the key back; note the serial terminal
/// itself may echo typed input, so enter it somewhere
/// private (docs/ENTROPY-ROUTER.md).
pub fn cmd_router(rest: &str) {
    let arg = rest.trim().strip_prefix("router").unwrap_or("").trim();
    let (cmd, value) = match arg.split_once(|c: char| c.is_whitespace()) {
        Some((c, v)) => (c, v.trim()),
        None => (arg, ""),
    };
    match cmd {
        "" | "status" => {
            crate::println!("{}", status_line());
            crate::println!(
                "[router] disabled by default; enable with: ai router url <https://...> ; ai router key <key> ; ai router on"
            );
            crate::println!(
                "[router] key is RAM-only (re-enter after reboot), never logged or persisted; mock test: ai router url mock://datacentre"
            );
            crate::println!(
                "[router] view the last local/remote discussion with: ai router discussion"
            );
        }
        "discussion" | "transcript" => {
            if value == "clear" {
                clear_discussion();
                crate::println!("[router] discussion cleared");
            } else {
                let discussion = last_discussion();
                if discussion.is_empty() {
                    crate::println!(
                        "[router] No local/remote discussion yet. Enable the test feature and ask a question the local model is unsure about."
                    );
                } else {
                    crate::println!("{}", discussion);
                }
            }
        }
        "test" => {
            let (pass, fail) = entropy_router::selftest();
            for name in &fail {
                crate::println!("[routertest] FAIL {}", name);
            }
            crate::println!("[routertest] {}/{} passed", pass, pass + fail.len());
        }
        "on" => {
            let mut r = ROUTER.lock();
            // Validate as-if enabled before flipping the
            // toggle, so `on` alone can never arm a
            // half-configured router.
            let mut probe = r.config.clone();
            probe.enabled = true;
            let errs = probe.validate();
            if errs.is_empty() {
                r.config.enabled = true;
                drop(r);
                persist();
                crate::println!("{}", status_line());
            } else {
                crate::println!(
                    "[router] not enabled: {} (set url + key first)",
                    errs.join("; ")
                );
            }
        }
        "off" => {
            ROUTER.lock().config.enabled = false;
            clear_discussion();
            persist();
            crate::println!("{}", status_line());
        }
        "url" => {
            if value.is_empty() {
                crate::println!("[ai] Usage: ai router url <https://host/path|mock://datacentre>");
            } else {
                match entropy_router::validate_url(value) {
                    Ok(host) => {
                        ROUTER.lock().config.datacentre_url = value.to_string();
                        persist();
                        crate::println!("[router] datacentre host set: {}", host);
                    }
                    Err(_) => crate::println!(
                        "[router] URL refused: must be https (http only for localhost, or mock://datacentre), no userinfo"
                    ),
                }
            }
        }
        "key" => {
            if value == "clear" {
                ROUTER.lock().config.api_key.clear();
                clear_discussion();
                crate::println!("[router] API key cleared (was RAM-only)");
            } else if value.is_empty() {
                crate::println!("[ai] Usage: ai router key <key> | ai router key clear");
            } else {
                match entropy_router::validate_key(value) {
                    Ok(()) => {
                        ROUTER.lock().config.api_key = value.to_string();
                        crate::println!(
                            "[router] API key set (redacted, RAM-only, not persisted, never logged)"
                        );
                    }
                    Err(_) => crate::println!(
                        "[router] key refused: 1-{} chars, no whitespace/control",
                        entropy_router::MAX_KEY_CHARS
                    ),
                }
            }
        }
        "privacy" => match Privacy::parse(value) {
            Some(p) => {
                ROUTER.lock().config.privacy = p;
                persist();
                crate::println!("{}", status_line());
            }
            None => crate::println!(
                "[ai] Usage: ai router privacy local-only|ask|redacted|auto (default ask)"
            ),
        },
        "mode" => match EscalationMode::parse(value) {
            Some(m) => {
                ROUTER.lock().config.mode = m;
                persist();
                crate::println!("{}", status_line());
            }
            None => crate::println!(
                "[ai] Usage: ai router mode whole|continuation|verifier"
            ),
        },
        "budget" => match value.parse::<u32>() {
            // Pence on the surface, millipence inside.
            Ok(pence) if pence.saturating_mul(1000) <= entropy_router::MAX_BUDGET_MILLIPENCE => {
                ROUTER.lock().config.budget_millipence = pence * 1000;
                persist();
                crate::println!("{}", status_line());
            }
            _ => crate::println!(
                "[ai] Usage: ai router budget <pence 0-100> (estimated-cost cap)"
            ),
        },
        "max" => match value.parse::<u32>() {
            Ok(n) if n <= entropy_router::MAX_ESCALATIONS_CAP => {
                ROUTER.lock().config.max_escalations = n;
                persist();
                crate::println!("{}", status_line());
            }
            _ => crate::println!(
                "[ai] Usage: ai router max <0-{}> (escalation count cap)",
                entropy_router::MAX_ESCALATIONS_CAP
            ),
        },
        "reset" => {
            ROUTER.lock().reset_counters();
            crate::println!("{}", status_line());
        }
        _ => crate::println!(
            "[ai] Usage: ai router [status|discussion|test|on|off|url <url>|key <key>|key clear|privacy <mode>|mode <mode>|budget <pence>|max <n>|reset]"
        ),
    }
}
