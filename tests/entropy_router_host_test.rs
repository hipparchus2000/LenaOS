//! Host test for the entropy-router policy (1.1 test
//! feature, mirrored=no). The policy module is
//! dependency-free by design, so this compiles standalone:
//!   ~/.cargo/bin/rustc -O -C overflow-checks=on \
//!     --edition 2021 tests/entropy_router_host_test.rs \
//!     -o /tmp/entropy_router_host_test
//!   /tmp/entropy_router_host_test
//!
//! Jeff boundary method: limit-1/limit/limit+1 around every
//! threshold and cap (entropy/margin/confidence/RAG gap/
//! coverage/citation, budget, rate, URL/key lengths),
//! seeded-random signals checked against an independent
//! scoring model, type extremes (NaN/inf entropy, u32 caps),
//! and the gate contract: disabled by default, no URL/key/
//! toggle/capability/consent = no escalation, transport
//! untouched; offline = honest local fallback; the API key
//! never appears in display/Debug/payload/discussion. The
//! user discussion is plain User/Local/Remote dialogue with
//! no JSON braces or payload keys. Mock datacentre
//! only — no network anywhere in this file.

extern crate alloc;

#[path = "../kernel/src/common/ai/entropy_router.rs"]
mod entropy_router;

use entropy_router::*;

static mut CHECKS: usize = 0;
macro_rules! check {
    ($cond:expr, $msg:expr) => {{
        unsafe { CHECKS += 1 }
        if !$cond {
            panic!("CHECK FAILED ({}): {}", unsafe { CHECKS }, $msg);
        }
    }};
}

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
    fn frac(&mut self) -> f32 {
        (self.next() % 10_001) as f32 / 10_000.0
    }
}

fn weak() -> Signals {
    Signals {
        entropy: 3.0,
        max_entropy: 4.0,
        margin: 0.05,
        confidence: 0.3,
        rag_top_score: 0.1,
        rag_gap: 0.01,
        rag_coverage: 0.1,
        citation_support: 0.0,
        docs_missing: true,
        docs_stale: false,
        query_type: QueryType::Factual,
    }
}

fn req(signals: Signals) -> Request {
    Request {
        prompt: "What is the blorple coefficient?".to_string(),
        local_text: "It is 42.".to_string(),
        rag_context: "[doc] excerpt".to_string(),
        signals,
        capability_granted: true,
    }
}

fn enabled_cfg() -> Config {
    let mut cfg = Config::new();
    cfg.enabled = true;
    cfg.datacentre_url = "https://dc.example.com/v1/chat".to_string();
    cfg.api_key = "mock-key-host-test".to_string();
    cfg
}

fn main() {
    // ---------- defaults: disabled, ask-first, caps ----------
    let cfg = Config::new();
    check!(!cfg.enabled, "disabled by default");
    check!(cfg.datacentre_url.is_empty() && cfg.api_key.is_empty(),
           "no URL/key by default");
    check!(cfg.privacy == Privacy::Ask, "ask-first default");
    check!(cfg.mode == EscalationMode::Whole, "whole mode default");
    check!(cfg.budget_millipence == 10_000, "budget 10p default");
    check!(cfg.cost_millipence == 200, "cost estimate 0.2p");
    check!(cfg.max_escalations == 20, "rate cap 20 default");
    check!(CAPABILITY == "ai.escalate", "capability name");
    check!(cfg.validate().is_empty(),
           "disabled incomplete config is valid (it just cannot escalate)");

    // ---------- gate: disabled / no toggle / no URL / no key ----------
    let mut mock = MockDatacentre::new("Datacentre answer.");
    let mut router = Router::new(Config::new());
    let out = router.route(&req(weak()), |_| true, |u, k, p| mock.call(u, k, p));
    check!(out.text.is_none() && out.provenance == Provenance::Local
           && !out.escalated && mock.calls.is_empty(),
           "disabled default: local, transport untouched");
    check!(out.note.contains("disabled"), "disabled note honest");

    for (name, c) in [
        ("enabled, no url, no key", { let mut c = Config::new(); c.enabled = true; c }),
        ("enabled, url, no key", { let mut c = enabled_cfg(); c.api_key.clear(); c }),
        ("enabled, key, no url", { let mut c = enabled_cfg(); c.datacentre_url.clear(); c }),
        ("url+key, toggle off", { let mut c = enabled_cfg(); c.enabled = false; c }),
        ("enabled, http remote url", {
            let mut c = enabled_cfg();
            c.datacentre_url = "http://dc.example.com/".to_string(); c
        }),
    ] {
        let mut r = Router::new(c);
        let out = r.route(&req(weak()), |_| true, |u, k, p| mock.call(u, k, p));
        check!(out.text.is_none() && !out.escalated && mock.calls.is_empty(), name);
    }

    // ---------- gate: privacy local-only, capability ----------
    let mut c = enabled_cfg();
    c.privacy = Privacy::LocalOnly;
    let mut r = Router::new(c);
    let out = r.route(&req(weak()), |_| true, |u, k, p| mock.call(u, k, p));
    check!(out.text.is_none() && mock.calls.is_empty(), "local-only never escalates");

    let mut no_cap = req(weak());
    no_cap.capability_granted = false;
    let mut r = Router::new(enabled_cfg());
    let out = r.route(&no_cap, |_| true, |u, k, p| mock.call(u, k, p));
    check!(out.text.is_none() && mock.calls.is_empty()
           && out.note.contains("ai.escalate"), "no capability, no escalation");

    // ---------- confident local: low entropy + strong RAG ----------
    let mut r = Router::new(enabled_cfg());
    let out = r.route(&req(Signals::default()), |_| true, |u, k, p| mock.call(u, k, p));
    check!(out.text.is_none() && out.provenance == Provenance::Local
           && mock.calls.is_empty(), "low entropy + strong RAG stays local");
    check!(out.uncertainty_milli < SCORE_THRESHOLD_MILLI, "confident score low");

    // ---------- high entropy / weak RAG escalates (ask yes) ----------
    let out = r.route(&req(weak()), |_| true, |u, k, p| mock.call(u, k, p));
    check!(out.escalated && out.provenance == Provenance::Datacentre
           && out.text.as_deref() == Some("Datacentre answer."),
           "high entropy + weak RAG escalates");
    check!(mock.calls.len() == 1 && mock.calls[0].2, "mock saw key presence");
    check!(!mock.calls[0].1.contains("mock-key"), "key never in payload");
    check!(r.escalations == 1 && r.spent_millipence == 200, "counters move once");
    check!(out.reasons.contains(&"entropy-high")
           && out.reasons.contains(&"rag-missing"), "reasons recorded");
    check!(out.discussion.contains("Discussion between local and remote AI")
           && out.discussion.contains("User: What is the blorple coefficient?")
           && out.discussion.contains("Local model: It is 42.")
           && out.discussion.contains("Local documents: No matching local document")
           && out.discussion.contains("Remote model: Datacentre answer.")
           && out.discussion.contains("Consent: you said yes")
           && out.discussion.contains("API key: set and redacted"),
           "discussion readable dialogue");
    check!(!out.discussion.contains('{') && !out.discussion.contains('}')
           && !out.discussion.contains("rag_context")
           && !out.discussion.contains("local_draft")
           && !out.discussion.contains("local_answer")
           && !out.discussion.contains("\"mode\"")
           && !out.discussion.contains("mock-key"),
           "discussion no JSON or key");

    // Ask gate declined: local, no call, counters unmoved.
    let mut preview = String::new();
    let out = r.route(&req(weak()), |msg| { preview = msg.to_string(); false },
                      |u, k, p| mock.call(u, k, p));
    check!(out.text.is_none() && mock.calls.len() == 1 && r.escalations == 1,
           "ask declined stays local");
    check!(preview.contains("User: What is the blorple coefficient?")
           && preview.contains("Nothing has been sent yet.")
           && preview.contains("May I ask the remote model now?")
           && !preview.contains('{') && !preview.contains("mock-key"),
           "consent preview readable, no JSON/key");
    check!(out.discussion.contains("Consent: you said no")
           && out.discussion.contains("Nothing was sent"),
           "declined discussion plain");

    // Weak RAG alone (confident generation) can escalate:
    // missing docs + no coverage/citation/gap.
    let mut s = Signals::default();
    s.docs_missing = true;
    s.rag_gap = 0.0;
    s.rag_coverage = 0.0;
    s.citation_support = 0.0;
    let (wants, score, _) = should_escalate(&s, &enabled_cfg());
    check!(wants && score >= SCORE_THRESHOLD_MILLI, "weak RAG alone escalates");
    // High entropy alone (strong RAG) can escalate.
    let mut s = Signals::default();
    s.entropy = 3.0;
    s.margin = 0.05;
    s.confidence = 0.3;
    let (wants, _, _) = should_escalate(&s, &enabled_cfg());
    check!(wants, "high entropy alone escalates");

    // ---------- threshold boundaries (limit-1/limit/limit+1) ----------
    // Each signal in isolation against a baseline that
    // contributes nothing else; reason presence is the pin.
    let base = Signals::default();
    let cfg = enabled_cfg();
    let has = |s: Signals, reason: &str| {
        uncertainty_milli(&s, &cfg).1.contains(&reason)
    };
    for (v, want) in [(0.99f32, false), (1.0, true), (1.01, true)] {
        let mut s = base; s.entropy = v;
        check!(has(s, "entropy-high") == want, "entropy threshold boundary");
    }
    for (v, want) in [(0.16f32, false), (0.15, true), (0.14, true)] {
        let mut s = base; s.margin = v;
        check!(has(s, "margin-low") == want, "margin threshold boundary");
    }
    for (v, want) in [(0.56f32, false), (0.55, true), (0.54, true)] {
        let mut s = base; s.confidence = v;
        check!(has(s, "confidence-low") == want, "confidence threshold boundary");
    }
    for (v, want) in [(0.09f32, false), (0.08, true), (0.07, true)] {
        let mut s = base; s.rag_gap = v;
        check!(has(s, "rag-gap-low") == want, "rag gap threshold boundary");
    }
    for (v, want) in [(0.51f32, false), (0.5, true), (0.49, true)] {
        let mut s = base; s.rag_coverage = v;
        check!(has(s, "rag-coverage-low") == want, "coverage threshold boundary");
        let mut s = base; s.citation_support = v;
        check!(has(s, "citation-low") == want, "citation threshold boundary");
    }
    // Score threshold boundary: craft scores either side.
    // gen-only entropy (400) factual: base 240, score 300 <350.
    let mut s = base; s.entropy = 2.0;
    check!(uncertainty_milli(&s, &cfg).0 == 300, "entropy-only score 300");
    check!(!should_escalate(&s, &cfg).0, "score 300 below threshold");
    // + stale rag (100): base (240000+40000)/1000=280, score 350 = limit.
    s.docs_stale = true;
    check!(uncertainty_milli(&s, &cfg).0 == SCORE_THRESHOLD_MILLI,
           "score exactly at threshold");
    check!(should_escalate(&s, &cfg).0, "at threshold escalates");
    // Creative weight pulls the same signals below.
    s.query_type = QueryType::Creative;
    check!(!should_escalate(&s, &cfg).0, "creative escalates less readily");

    // Non-finite generation signals fail closed.
    for v in [f32::NAN, f32::INFINITY, f32::NEG_INFINITY] {
        let mut s = base; s.entropy = v;
        check!(has(s, "entropy-high"), "non-finite entropy is high");
    }
    let mut s = base; s.margin = f32::NAN;
    check!(has(s, "margin-low"), "NaN margin is low");
    let mut s = base; s.confidence = f32::NAN;
    check!(has(s, "confidence-low"), "NaN confidence is low");

    // ---------- budget / rate caps (boundaries) ----------
    let mut c = enabled_cfg();
    c.privacy = Privacy::Auto;
    c.budget_millipence = 199; // cost 200: one short
    let mut r = Router::new(c.clone());
    let out = r.route(&req(weak()), |_| true, |u, k, p| mock.call(u, k, p));
    check!(!out.escalated && out.note == "budget cap reached", "budget limit-1");
    c.budget_millipence = 200; // exactly one escalation
    let mut r = Router::new(c.clone());
    let out = r.route(&req(weak()), |_| true, |u, k, p| mock.call(u, k, p));
    check!(out.escalated, "budget exactly at limit escalates");
    let out = r.route(&req(weak()), |_| true, |u, k, p| mock.call(u, k, p));
    check!(!out.escalated && out.note == "budget cap reached",
           "budget exhausted after one");
    c.budget_millipence = 201;
    let mut r = Router::new(c);
    check!(r.route(&req(weak()), |_| true, |u, k, p| mock.call(u, k, p)).escalated,
           "budget limit+1 escalates");

    let mut c = enabled_cfg();
    c.privacy = Privacy::Auto;
    c.max_escalations = 0;
    let mut r = Router::new(c.clone());
    let out = r.route(&req(weak()), |_| true, |u, k, p| mock.call(u, k, p));
    check!(!out.escalated && out.note.contains("rate cap"), "rate cap 0");
    c.max_escalations = 1;
    let mut r = Router::new(c.clone());
    check!(r.route(&req(weak()), |_| true, |u, k, p| mock.call(u, k, p)).escalated,
           "rate cap 1: first escalates");
    let out = r.route(&req(weak()), |_| true, |u, k, p| mock.call(u, k, p));
    check!(!out.escalated && out.note.contains("rate cap"), "rate cap 1: second refused");
    c.max_escalations = 2;
    let mut r = Router::new(c);
    check!(r.route(&req(weak()), |_| true, |u, k, p| mock.call(u, k, p)).escalated
           && r.route(&req(weak()), |_| true, |u, k, p| mock.call(u, k, p)).escalated,
           "rate cap 2: both escalate");
    r.reset_counters();
    check!(r.escalations == 0 && r.spent_millipence == 0, "reset counters");

    // Config ceilings.
    let mut c = enabled_cfg();
    c.budget_millipence = MAX_BUDGET_MILLIPENCE;
    check!(c.validate().is_empty(), "budget ceiling at limit ok");
    c.budget_millipence = MAX_BUDGET_MILLIPENCE + 1;
    check!(!c.validate().is_empty(), "budget ceiling limit+1 refused");
    c.budget_millipence = u32::MAX;
    check!(!c.validate().is_empty(), "budget u32::MAX refused");
    let mut c = enabled_cfg();
    c.max_escalations = MAX_ESCALATIONS_CAP + 1;
    check!(!c.validate().is_empty(), "rate ceiling limit+1 refused");

    // ---------- offline / empty fallback ----------
    let mut offline = MockDatacentre::new("x");
    offline.offline = true;
    let mut c = enabled_cfg();
    c.privacy = Privacy::Auto;
    let mut r = Router::new(c);
    let out = r.route(&req(weak()), |_| true, |u, k, p| offline.call(u, k, p));
    check!(out.text.is_none() && out.provenance == Provenance::LocalFallback
           && r.escalations == 0 && r.spent_millipence == 0,
           "offline: local fallback, counters unmoved");
    check!(out.discussion.contains("Remote model: No remote answer was received.")
           && out.discussion.contains("could not be reached")
           && !out.discussion.contains('{')
           && !out.discussion.contains("mock-key"),
           "offline discussion plain, no JSON/key");
    let mut empty = MockDatacentre::new("   ");
    let out = r.route(&req(weak()), |_| true, |u, k, p| empty.call(u, k, p));
    check!(out.text.is_none() && out.provenance == Provenance::LocalFallback,
           "empty datacentre text is fallback, not an answer");

    // ---------- privacy modes: redacted / auto payloads ----------
    let mut c = enabled_cfg();
    c.privacy = Privacy::Redacted;
    let mut r = Router::new(c);
    let mut sensitive = req(weak());
    sensitive.prompt =
        "Email jeff@example.com or ring 07123456789 about SY231BH".to_string();
    let before = mock.calls.len();
    let out = r.route(&sensitive, |_| panic!("redacted must not ask"),
                      |u, k, p| mock.call(u, k, p));
    check!(out.escalated && mock.calls.len() == before + 1, "redacted escalates");
    let payload = &mock.calls[before].1;
    check!(!payload.contains("jeff@example.com")
           && !payload.contains("07123456789")
           && !payload.contains("SY231BH")
           && payload.contains("[email]"), "redacted payload scrubbed");
    check!(!out.discussion.contains("jeff@example.com")
           && !out.discussion.contains("07123456789")
           && !out.discussion.contains("SY231BH")
           && out.discussion.contains("[email]")
           && !out.discussion.contains('{'),
           "redacted discussion scrubbed, no JSON");

    // Escalation modes shape the payload.
    for (mode, needle, absent) in [
        (EscalationMode::Whole, "\"mode\":\"whole\"", "local_draft"),
        (EscalationMode::Continuation, "\"local_draft\":\"It is 42.\"", "local_answer"),
        (EscalationMode::Verifier, "\"local_answer\":\"It is 42.\"", "local_draft"),
    ] {
        let mut c = enabled_cfg();
        c.mode = mode;
        let payload = build_payload(&c, &req(weak()));
        check!(payload.contains(needle) && !payload.contains(absent),
               "payload mode shape");
        check!(payload.contains("\"rag_context\":\"[doc] excerpt\""),
               "payload carries RAG context");
    }
    // Payload caps + JSON escaping.
    let mut big = req(weak());
    big.prompt = "\"\\\n".repeat(3000);
    let payload = build_payload(&enabled_cfg(), &big);
    check!(payload.contains("\\\"") && payload.contains("\\n"),
           "payload JSON-escaped");
    check!(payload.chars().count() < 20_000, "payload bounded");

    // ---------- URL / key validation boundaries ----------
    check!(validate_url("https://dc.example.com/v1").is_ok(), "https ok");
    check!(validate_url("http://localhost:8080/mock").is_ok(), "http localhost ok");
    check!(validate_url("http://127.0.0.1/mock").is_ok(), "http 127.0.0.1 ok");
    check!(validate_url("mock://datacentre").is_ok(), "mock endpoint ok");
    check!(validate_url("http://dc.example.com/").is_err(), "http remote refused");
    check!(validate_url("ftp://dc.example.com/").is_err(), "ftp refused");
    check!(validate_url("https://user:pass@dc.example.com/").is_err(),
           "userinfo refused");
    check!(validate_url("https://").is_err(), "no host refused");
    check!(validate_url("dc.example.com").is_err(), "no scheme refused");
    check!(validate_url("https://dc.example.com/a b").is_err(),
           "whitespace refused");
    let long_url = format!("https://dc.example.com/{}", "a".repeat(600));
    check!(validate_url(&long_url).is_err(), "overlong URL refused");
    check!(host_of("https://dc.example.com:8443/v1?token=x") == "dc.example.com",
           "host_of strips port/path/query");
    check!(validate_key("k").is_ok(), "1-char key ok");
    check!(validate_key(&"k".repeat(MAX_KEY_CHARS)).is_ok(), "key at limit ok");
    check!(validate_key(&"k".repeat(MAX_KEY_CHARS + 1)).is_err(), "key limit+1");
    check!(validate_key("has space").is_err(), "key whitespace refused");
    check!(validate_key("inject\nHeader: x").is_err(), "key newline refused");
    check!(validate_key("").is_err(), "empty key refused");

    // ---------- key redaction everywhere ----------
    let c = enabled_cfg();
    check!(!c.display().contains("mock-key"), "display redacts key");
    check!(c.display().contains("(set, redacted)"), "display shows presence");
    check!(!format!("{:?}", c).contains("mock-key"), "Debug redacts key");
    check!(!c.display().contains("/v1/chat"), "display host only, no path");

    // ---------- response parsing ----------
    check!(parse_response(
        "{\"choices\":[{\"message\":{\"role\":\"assistant\",\"content\":\"Hi there.\"}}]}")
        .as_deref() == Some("Hi there."), "OpenAI-style content");
    check!(parse_response("{\"answer\":\"Yo.\"}").as_deref() == Some("Yo."),
           "plain answer field");
    check!(parse_response("{\"text\":\"T.\"}").as_deref() == Some("T."), "text field");
    check!(parse_response("{\"answer\":\"line1\\nline2 \\u00e9\"}")
        .as_deref() == Some("line1\nline2 é"), "escapes decoded");
    check!(parse_response("not json").is_none(), "garbage body none");
    check!(parse_response("{\"answer\":\"\"}").is_none(), "empty answer none");

    // Result cap: overlong datacentre text truncated.
    let mut big_mock = MockDatacentre::new(&"x".repeat(5000));
    let mut c = enabled_cfg();
    c.privacy = Privacy::Auto;
    let mut r = Router::new(c);
    let out = r.route(&req(weak()), |_| true, |u, k, p| big_mock.call(u, k, p));
    check!(out.text.map(|t| t.chars().count()) == Some(MAX_RESULT_CHARS),
           "result capped at 2000 chars");

    // ---------- seeded random vs independent model ----------
    let mut rng = Rng(0x5eed);
    let cfg = enabled_cfg();
    for _ in 0..500 {
        let s = Signals {
            entropy: rng.frac() * 4.0,
            max_entropy: 4.0,
            margin: rng.frac(),
            confidence: rng.frac(),
            rag_top_score: rng.frac(),
            rag_gap: rng.frac(),
            rag_coverage: rng.frac(),
            citation_support: rng.frac(),
            docs_missing: rng.next() % 3 == 0,
            docs_stale: rng.next() % 4 == 0,
            query_type: QueryType::Factual,
        };
        // Independent float model of the same weights.
        let mut gen = 0.0f32;
        if s.entropy >= 1.0 { gen += 0.4; }
        if s.margin <= 0.15 { gen += 0.3; }
        if s.confidence <= 0.55 { gen += 0.3; }
        let mut rag = 0.0f32;
        if s.docs_missing { rag += 0.4; }
        if s.rag_gap <= 0.08 { rag += 0.2; }
        if s.rag_coverage <= 0.5 { rag += 0.2; }
        if s.citation_support <= 0.5 { rag += 0.2; }
        if s.docs_stale { rag += 0.1; }
        let want = ((0.6 * gen.min(1.0) + 0.4 * rag.min(1.0)) / 0.8).min(1.0);
        let (score, _) = uncertainty_milli(&s, &cfg);
        check!((score as f32 / 1000.0 - want).abs() < 0.002,
               "seeded random score matches model");
        check!(score <= 1000, "score bounded");
    }

    // ---------- slice D contract hardening ----------
    // URL authority shape: ports, fragments, host labels,
    // case-insensitive scheme/localhost.
    for (url, ok) in [
        ("https://dc.example.com:8443/v1", true),
        ("https://dc.example.com:1/", true),
        ("https://dc.example.com:65535/", true),
        ("https://dc.example.com:65536/", false),
        ("https://dc.example.com:0/", false),
        ("https://dc.example.com:abc/", false),
        ("https://dc.example.com:/", false),
        ("https://dc.example.com/v1#frag", false),
        ("https://-bad.example.com/", false),
        ("https://bad..example.com/", false),
        ("https://bad_host.example.com/", false),
        ("https://[::1]:8443/v1", true),
        ("https://[::1/v1", false),
        ("https://[notipv6]/", false),
        ("http://LOCALHOST:8080/mock", true),
        ("http://localhost.evil.com/", false),
        ("http://127.0.0.1.evil.com/", false),
        ("HTTPS://dc.example.com/v1", true),
    ] {
        check!(validate_url(url).is_ok() == ok, "url authority shape");
    }
    // Zero cost estimate would void the budget cap.
    let mut c = enabled_cfg();
    c.cost_millipence = 0;
    check!(!c.validate().is_empty(), "zero cost refused");

    // Response parsing: error bodies never mined, choices
    // content wins over later fields, content-array text,
    // whitespace before colon, bounded scan.
    check!(parse_response(
        "{\"error\":{\"message\":\"x\",\"content\":\"fake\"}}").is_none(),
        "error content not an answer");
    check!(parse_response("{\"error\":{\"text\":\"fake\"}}").is_none(),
           "error text not an answer");
    check!(parse_response(
        "{\"choices\":[{\"message\":{\"content\":\"real\"}}],\"answer\":\"decoy\"}")
        .as_deref() == Some("real"), "choices content wins");
    check!(parse_response(
        "{\"choices\":[{\"message\":{\"content\":[{\"type\":\"text\",\"text\":\"part\"}]}}]}")
        .as_deref() == Some("part"), "content-array text part");
    check!(parse_response("{\"answer\" : \"spaced\"}").as_deref()
        == Some("spaced"), "space before colon");
    check!(parse_response("{\"choices\":[]}").is_none(),
           "empty choices none, no fallback mining");
    let huge = format!("{{\"pad\":\"{}\",\"answer\":\"late\"}}",
                       "x".repeat(MAX_RESPONSE_SCAN_BYTES));
    check!(parse_response(&huge).is_none(), "scan bounded at 64KiB");

    // Redaction: spaced phone/postcode, ordinary numbers kept.
    check!(redact_text("ring 07123 456789 today")
        == "ring [number] today", "spaced mobile redacted");
    check!(redact_text("ring 020 7946 0958 today")
        == "ring [number] today", "spaced landline redacted");
    check!(redact_text("write to SY23 1BH please")
        == "write to [postcode] please", "spaced postcode redacted");
    check!(redact_text("in 2026 there were 12345 items")
        == "in 2026 there were 12345 items", "ordinary numbers kept");
    check!(redact_text("the answer is 42 or 43")
        == "the answer is 42 or 43", "short numbers kept");

    // Terminal controls stripped from answers/discussion.
    check!(strip_controls("a\u{1b}[31mred\u{7}b\u{7f}c\nd")
        == "a [31mred b c\nd", "ANSI/control stripped, newline kept");
    let mut ansi_mock = MockDatacentre::new("\u{1b}[2Jcleared");
    let mut c = enabled_cfg();
    c.privacy = Privacy::Auto;
    let mut r = Router::new(c);
    let out = r.route(&req(weak()), |_| true, |u, k, p| ansi_mock.call(u, k, p));
    check!(out.text.as_deref() == Some("[2Jcleared")
           && !out.discussion.contains('\u{1b}'),
           "remote ANSI cannot drive the terminal");

    // In-guest selftest legs all pass on host too.
    let (pass, fail) = selftest();
    check!(fail.is_empty() && pass >= 15, "selftest legs pass");

    println!("entropy_router host test: {} checks passed", unsafe { CHECKS });
}
