// LENAOS-LINK: 0628fe7f-014e-44e2-8af1-0fccd11c3c3c component=entropy-router-calibration area=entropy-router mirrored=no
//! Threshold-calibration harness for the entropy router
//! (1.1 test feature, mirrored=no).
//!
//! Compiles standalone against the real policy module:
//!   ~/.cargo/bin/rustc -O -C overflow-checks=on \
//!     --edition 2021 \
//!     tests/entropy_router_calibration_host_test.rs \
//!     -o /tmp/entropy_router_calibration
//!   /tmp/entropy_router_calibration            # synthetic
//!   /tmp/entropy_router_calibration logged.csv # real logs
//!
//! Basis, stated plainly: with no argument the dataset is
//! SYNTHETIC and seeded — labelled cases where the local
//! answer is right or wrong and the signals are drawn from
//! overlapping distributions (wrong answers tend to higher
//! entropy / lower margin / weaker RAG, with noise, so no
//! threshold separates them cleanly). It calibrates the
//! *shape* of the cost/quality trade-off and pins the
//! sweep maths; it does NOT prove 350 is right for any
//! real model. For that, feed logged signals from real
//! `ai ask` runs as CSV with header:
//!   entropy,margin,confidence,rag_gap,rag_coverage,\
//!   citation,docs_missing,docs_stale,query_type,correct
//! query_type: factual|coding|math|chat|creative|personal;
//! booleans/correct: 0|1. Malformed rows are counted and
//! skipped, never silently treated as data.
//!
//! Quality model, also stated: an escalated wrong local
//! answer is assumed fixed by the remote model, an
//! escalated right one stays right, a non-escalated wrong
//! one stays wrong. That is an upper bound on remote
//! quality, so final-accuracy figures are optimistic;
//! escalation rate and estimated cost do not depend on it.
//! Cost is the router's flat estimate (0.2p/escalation),
//! not a price.
//!
//! The router stays disabled by default and test-only:
//! this harness only calls the pure scoring functions, no
//! transport, no key, no network.

extern crate alloc;

#[path = "../kernel/src/common/ai/entropy_router.rs"]
mod entropy_router;

use entropy_router::*;

static mut CHECKS: usize = 0;
macro_rules! check {
    ($cond:expr, $msg:expr) => {{
        unsafe { CHECKS += 1 };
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
    /// Uniform in [0,1).
    fn unit(&mut self) -> f32 {
        (self.next() % 1_000_000) as f32 / 1_000_000.0
    }
    /// Roughly normal in [-1,1] (mean of 3 uniforms).
    fn bell(&mut self) -> f32 {
        (self.unit() + self.unit() + self.unit()) / 1.5 - 1.0
    }
}

#[derive(Clone, Copy)]
struct Case {
    signals: Signals,
    correct: bool,
}

fn clamp01(v: f32) -> f32 {
    v.clamp(0.0, 1.0)
}

/// Synthetic labelled cases. 65% local-correct base rate.
/// Signal means differ by label with wide overlap; RAG is
/// missing more often when wrong. Query types cycle so the
/// type weighting is exercised, factual-heavy like `ai ask`.
fn synthetic(n: usize, seed: u64) -> Vec<Case> {
    let mut rng = Rng(seed);
    let types = [
        QueryType::Factual,
        QueryType::Factual,
        QueryType::Factual,
        QueryType::Coding,
        QueryType::Math,
        QueryType::Chat,
        QueryType::Creative,
        QueryType::Personal,
    ];
    let mut out = Vec::with_capacity(n);
    for i in 0..n {
        let correct = rng.unit() < 0.65;
        let (ent_mu, margin_mu, conf_mu, cov_mu, miss_p) = if correct {
            (0.55f32, 0.55f32, 0.82f32, 0.78f32, 0.08f32)
        } else {
            (1.45, 0.18, 0.48, 0.38, 0.45)
        };
        let docs_missing = rng.unit() < miss_p;
        let entropy = (ent_mu + rng.bell() * 0.75).max(0.0);
        out.push(Case {
            correct,
            signals: Signals {
                entropy,
                max_entropy: entropy + rng.unit() * 1.5,
                margin: clamp01(margin_mu + rng.bell() * 0.32),
                confidence: clamp01(conf_mu + rng.bell() * 0.28),
                rag_top_score: clamp01(cov_mu + rng.bell() * 0.3),
                rag_gap: clamp01(if docs_missing {
                    rng.unit() * 0.05
                } else {
                    0.22 + rng.bell() * 0.2
                }),
                rag_coverage: if docs_missing {
                    0.0
                } else {
                    clamp01(cov_mu + rng.bell() * 0.3)
                },
                citation_support: if docs_missing {
                    0.0
                } else {
                    clamp01(cov_mu + rng.bell() * 0.3)
                },
                docs_missing,
                docs_stale: rng.unit() < 0.05,
                query_type: types[i % types.len()],
            },
        });
    }
    out
}

fn parse_csv(text: &str) -> (Vec<Case>, usize) {
    let mut out = Vec::new();
    let mut bad = 0usize;
    for (i, line) in text.lines().enumerate() {
        let line = line.trim();
        if line.is_empty() || (i == 0 && line.starts_with("entropy")) {
            continue;
        }
        let f: Vec<&str> = line.split(',').map(|s| s.trim()).collect();
        if f.len() != 10 {
            bad += 1;
            continue;
        }
        let num = |j: usize| f[j].parse::<f32>().ok().filter(|v| v.is_finite());
        let boolean = |j: usize| match f[j] {
            "0" | "false" => Some(false),
            "1" | "true" => Some(true),
            _ => None,
        };
        let query_type = match f[8] {
            "factual" => Some(QueryType::Factual),
            "coding" => Some(QueryType::Coding),
            "math" => Some(QueryType::Math),
            "chat" => Some(QueryType::Chat),
            "creative" => Some(QueryType::Creative),
            "personal" => Some(QueryType::Personal),
            _ => None,
        };
        match (
            num(0), num(1), num(2), num(3), num(4), num(5),
            boolean(6), boolean(7), query_type, boolean(9),
        ) {
            (
                Some(entropy), Some(margin), Some(confidence),
                Some(rag_gap), Some(rag_coverage), Some(citation),
                Some(docs_missing), Some(docs_stale),
                Some(query_type), Some(correct),
            ) => out.push(Case {
                correct,
                signals: Signals {
                    entropy,
                    max_entropy: entropy,
                    margin,
                    confidence,
                    rag_top_score: rag_coverage,
                    rag_gap,
                    rag_coverage,
                    citation_support: citation,
                    docs_missing,
                    docs_stale,
                    query_type,
                },
            }),
            _ => bad += 1,
        }
    }
    (out, bad)
}

struct Metrics {
    escalations: usize,
    caught_wrong: usize,
    false_escalations: usize,
    wrong_total: usize,
    correct_total: usize,
}

fn metrics_at(cases: &[Case], cfg: &Config, score_threshold: u32) -> Metrics {
    let mut m = Metrics {
        escalations: 0,
        caught_wrong: 0,
        false_escalations: 0,
        wrong_total: 0,
        correct_total: 0,
    };
    for c in cases {
        let (score, _) = uncertainty_milli(&c.signals, cfg);
        let esc = score >= score_threshold;
        if c.correct {
            m.correct_total += 1;
            if esc {
                m.false_escalations += 1;
            }
        } else {
            m.wrong_total += 1;
            if esc {
                m.caught_wrong += 1;
            }
        }
        if esc {
            m.escalations += 1;
        }
    }
    m
}

fn pct(num: usize, den: usize) -> f64 {
    if den == 0 {
        0.0
    } else {
        100.0 * num as f64 / den as f64
    }
}

fn print_row(label: &str, cases: &[Case], cfg: &Config, threshold: u32) {
    let m = metrics_at(cases, cfg, threshold);
    let n = cases.len();
    // Upper-bound final accuracy: escalated wrong fixed.
    let final_correct = m.correct_total + m.caught_wrong;
    // Flat estimate: 0.2p per escalation, per 1000 queries.
    let cost_p_per_1000 = if n == 0 {
        0.0
    } else {
        m.escalations as f64 / n as f64 * 1000.0 * 0.2
    };
    println!(
        "{label:<28} thr={threshold:>4} esc={:>5.1}% catch-wrong={:>5.1}% \
         false-esc={:>5.1}% local-acc={:>5.1}% final-acc<={:>5.1}% \
         est-cost={:>6.1}p/1000q",
        pct(m.escalations, n),
        pct(m.caught_wrong, m.wrong_total),
        pct(m.false_escalations, m.correct_total),
        pct(m.correct_total, n),
        pct(final_correct, n),
        cost_p_per_1000,
    );
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let (cases, basis) = if let Some(path) = args.get(1) {
        let text = std::fs::read_to_string(path)
            .unwrap_or_else(|e| panic!("cannot read {path}: {e}"));
        let (cases, bad) = parse_csv(&text);
        println!(
            "basis: logged signals from {path} ({} usable rows, \
             {bad} malformed skipped)",
            cases.len()
        );
        check!(!cases.is_empty(), "logged CSV has usable rows");
        (cases, "logged")
    } else {
        println!(
            "basis: SYNTHETIC seeded cases (not real-model \
             evidence); feed a logged-signals CSV to calibrate \
             for real"
        );
        (synthetic(4000, 0x5EED_2026_1223), "synthetic")
    };
    let cfg = Config::new();
    check!(!cfg.enabled, "router disabled by default");
    check!(
        SCORE_THRESHOLD_MILLI == 350,
        "shipped score threshold is the sweep centre"
    );
    let wrong = cases.iter().filter(|c| !c.correct).count();
    println!(
        "cases={} local-correct={} ({:.1}%) local-wrong={}",
        cases.len(),
        cases.len() - wrong,
        pct(cases.len() - wrong, cases.len()),
        wrong
    );

    // ---- combined-score threshold sweep ----
    println!("-- combined uncertainty threshold sweep ({basis}) --");
    let mut prev_esc = usize::MAX;
    let mut prev_catch = usize::MAX;
    for threshold in [0u32, 100, 200, 250, 300, 350, 400, 450, 500, 600, 800, 1001] {
        print_row("score", &cases, &cfg, threshold);
        let m = metrics_at(&cases, &cfg, threshold);
        check!(
            m.escalations <= prev_esc,
            "escalations non-increasing as threshold rises"
        );
        check!(
            m.caught_wrong <= prev_catch,
            "caught-wrong non-increasing as threshold rises"
        );
        prev_esc = m.escalations;
        prev_catch = m.caught_wrong;
    }
    // Boundary sanity: threshold 0 escalates everything,
    // above the 0..1000 score range escalates nothing.
    check!(
        metrics_at(&cases, &cfg, 0).escalations == cases.len(),
        "threshold 0 escalates all"
    );
    check!(
        metrics_at(&cases, &cfg, 1001).escalations == 0,
        "threshold above score range escalates none"
    );
    // The shipped decision agrees with the sweep at 350.
    let shipped = cases
        .iter()
        .filter(|c| should_escalate(&c.signals, &cfg).0)
        .count();
    check!(
        shipped == metrics_at(&cases, &cfg, SCORE_THRESHOLD_MILLI).escalations,
        "should_escalate matches sweep at shipped threshold"
    );

    // ---- per-signal threshold sweeps (score thr fixed) ----
    // Each row moves one Config threshold; the rest stay at
    // shipped defaults. Direction: a stricter signal
    // threshold must never increase escalations.
    println!("-- per-signal sweeps, score threshold 350 ({basis}) --");
    for (label, values) in [
        ("entropy>=", [0.5f32, 0.75, 1.0, 1.25, 1.5, 2.0].as_slice()),
        ("margin<=", [0.05f32, 0.10, 0.15, 0.25, 0.40].as_slice()),
        ("confidence<=", [0.35f32, 0.45, 0.55, 0.65, 0.75].as_slice()),
        ("rag-gap<=", [0.02f32, 0.08, 0.15, 0.25].as_slice()),
        ("rag-coverage<=", [0.25f32, 0.5, 0.75].as_slice()),
        ("citation<=", [0.25f32, 0.5, 0.75].as_slice()),
    ] {
        for &v in values {
            let mut c = cfg.clone();
            match label {
                "entropy>=" => c.entropy_threshold = v,
                "margin<=" => c.margin_threshold = v,
                "confidence<=" => c.confidence_threshold = v,
                "rag-gap<=" => c.rag_gap_threshold = v,
                "rag-coverage<=" => c.rag_coverage_threshold = v,
                _ => c.citation_threshold = v,
            }
            print_row(&format!("{label}{v:.2}"), &cases, &c, SCORE_THRESHOLD_MILLI);
        }
    }
    // Entropy stricter (higher bar) => fewer escalations.
    let mut lo = cfg.clone();
    lo.entropy_threshold = 0.5;
    let mut hi = cfg.clone();
    hi.entropy_threshold = 2.0;
    check!(
        metrics_at(&cases, &hi, 350).escalations
            <= metrics_at(&cases, &lo, 350).escalations,
        "higher entropy bar never escalates more"
    );

    // ---- CSV parser boundaries ----
    let (parsed, bad) = parse_csv(
        "entropy,margin,confidence,rag_gap,rag_coverage,citation,\
         docs_missing,docs_stale,query_type,correct\n\
         2.0,0.05,0.3,0.01,0.0,0.0,1,0,factual,0\n\
         0.2,0.8,0.95,0.4,0.9,0.9,0,0,chat,1\n\
         nonsense,row\n\
         NaN,0.1,0.1,0.1,0.1,0.1,0,0,factual,0\n",
    );
    check!(parsed.len() == 2, "csv: two usable rows");
    check!(bad == 2, "csv: malformed + NaN rows counted, skipped");
    check!(
        should_escalate(&parsed[0].signals, &cfg).0,
        "csv: weak factual row escalates at shipped threshold"
    );
    check!(
        !should_escalate(&parsed[1].signals, &cfg).0,
        "csv: confident chat row stays local"
    );

    // ---- readable discussion at the shipped threshold ----
    // One escalated synthetic case rendered as the user sees
    // it: plain dialogue, no JSON, no key. Test key only.
    let mut demo_cfg = Config::new();
    demo_cfg.enabled = true;
    demo_cfg.datacentre_url = "mock://datacentre".to_string();
    demo_cfg.api_key = "mock-key-calibration".to_string();
    let mut router = Router::new(demo_cfg);
    let weak_case = cases
        .iter()
        .find(|c| should_escalate(&c.signals, &cfg).0)
        .expect("at least one escalating case");
    let outcome = router.route(
        &Request {
            prompt: "What is the blorple coefficient?".to_string(),
            local_text: "It is probably 42.".to_string(),
            rag_context: String::new(),
            signals: weak_case.signals,
            capability_granted: true,
        },
        |_question| true,
        // Transport returns already-parsed text; endpoint
        // JSON never reaches the discussion.
        |_url, _key, _payload| Ok("Mock remote answer.".to_string()),
    );
    check!(outcome.escalated, "mock escalation succeeds");
    check!(
        !outcome.discussion.contains('{')
            && !outcome.discussion.contains('}')
            && !outcome.discussion.contains("mock-key-calibration"),
        "discussion is plain dialogue: no JSON, no key"
    );
    println!("-- readable discussion (mock remote, test key) --");
    println!("{}", outcome.discussion);

    println!(
        "entropy_router_calibration: {} checks passed ({basis} basis)",
        unsafe { CHECKS }
    );
}
