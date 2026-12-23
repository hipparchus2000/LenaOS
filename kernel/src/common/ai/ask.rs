// LENAOS-LINK: 1c2cbe4d-bec1-5750-a583-14eae65de31f component=ai-ask area=ai-ask
//! `ai ask` — the LLM tool loop end-to-end (Stage 72), plus the
//! scripted `ai asktoy` legs and the `ai dotbench` speed/correctness
//! bench for the SIMD dot + batched prefill.
//!
//! Loop shape (VOICE_TOOLS_DESIGN.md §7): tools system prompt
//! (terse schemas), generate, extract `<tool_call>` blocks,
//! dispatch against the allowlist in `tools.rs`, append the result
//! as a `<tool_response>` user turn, regenerate. Max 3 tool
//! iterations. A successful mutation (add/remove todo) ends the
//! turn with a confirmation templated from the tool result — the
//! model's paraphrase is never trusted for state changes, and no
//! regeneration is paid. A malformed call is fed back once as an
//! error tool-response; a second malformed call ends the turn
//! with a templated apology. Unknown tools / dispatch errors are
//! fed back the same way, bounded by the iteration cap.
//!
//! KV-prefix session (§7c): the system+tools prefix is prefilled
//! ONCE and kept resident in a static session (model RAM cache,
//! tokenizer, KV cache); each `ai ask` resets position to the
//! prefix length and prefills only the user turn. The todo
//! snapshot is injected in the user turn rather than the system
//! prompt — same information to the model, but the prefix then
//! never changes when the list does, so it is never re-prefilled.
//! Within a turn, tool-response appends also continue from the
//! live KV position; nothing is ever re-prefilled. `ai askreset`
//! drops the session (frees the model RAM cache). Asking with a
//! different model/table path rebuilds the session.
//!
//! Prefill uses batched forward in chunks of 4 (weight rows
//! dequantised once per chunk, see transformer::forward_batch).

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

use super::entropy_router::{Outcome as RouterOutcome, Provenance};
use super::knowledge::{self, EntropyAcc, EntropyStats};
use super::router::RouterAsk;
use super::lenaai::{self, LenaAiError};
use super::stream::GgufStream;
use super::tokenizer::Tokenizer;
use super::tools;
use super::transformer::{argmax, forward_batch, forward_logits, Model, RunState};

const MAX_TOOL_ITERS: usize = 3;
const MAX_GEN_TOKENS: usize = 96;
const SESSION_MAX_POS: usize = 1024;
/// LenaAI plain-chat session context (1.1). Larger than the
/// tool-loop session because summarising a 4,000-char
/// selection is ~1,000 tokens before generation starts; the
/// KV cache doubles (1.5B: ~116 MiB), which the build budget
/// already reserves for, streaming uncached if RAM is short.
pub const CHAT_MAX_POS: usize = 2048;
/// Prefill batch size. 16 was measured slower than single-token
/// on the RAM-cached 0.5B (activation working set thrashes cache:
/// 16 x-vectors reread per weight row); 4 keeps the disk-streamed
/// row-read sharing win without the thrash.
/// Model/tool text printed to the console, made safe to
/// display (round 33): control characters (including ESC,
/// so a crafted tool argument or file content cannot clear
/// the screen or forge a consent prompt/answer line) become
/// '.', and the text is capped. The real text is untouched
/// everywhere else; this is display only.
fn display_safe(text: &str) -> String {
    let mut out = String::new();
    for c in text.chars().take(500) {
        out.push(if c.is_control() { '.' } else { c });
    }
    if text.chars().count() > 500 {
        out.push_str("...");
    }
    out
}


/// NaN-catching clamp to [lo, hi] (round 33 fix, ai-cmd/
/// ai-knowledge bound_f32 pattern): float arithmetic sites
/// feed bounded operands so NotNan/cast goals see literal
/// bounds; identity on reachable values, NaN goes to lo.
fn bound_f32(v: f32, lo: f32, hi: f32) -> f32
{
    if v > hi {
        hi
    } else if !(v >= lo) {
        lo
    } else {
        v
    }
}

/// usize/u64 -> f32 exact below 2^24, capped above
/// (ai-cmd pattern): the uncapped cast's exact-conversion
/// goal is false past 2^24; printed rates saturate there.
fn usize_to_f32_bounded(n: usize) -> f32
{
    if n <= 16777216 {
        bound_f32(n as f32, 0.0, 16777216.0)
    } else {
        16777216.0
    }
}

fn u64_to_f32_bounded(n: u64) -> f32
{
    if n <= 16777216 {
        bound_f32(n as f32, 0.0, 16777216.0)
    } else {
        16777216.0
    }
}

/// Tokens/sec (or Melem/sec scaled by caller) for the
/// diagnostics: bounded casts + range guard before the
/// multiply/divide (ai-cmd rate_per_sec). Identity for
/// n/ms below 2^24, ms at least 1.
fn rate_per_sec(n: usize, ms: u64) -> f32
{
    let n_f = usize_to_f32_bounded(n);
    let ms_f = u64_to_f32_bounded(ms.max(1));
    if n_f >= 0.0 && n_f <= 16777216.0
        && ms_f >= 1.0 && ms_f <= 16777216.0
    {
        bound_f32(n_f * 1000.0 / ms_f, 0.0, 16777216000.0)
    } else {
        0.0
    }
}

/// Ratio of two ms timings (speedup), bounded/guarded
/// like rate_per_sec.
fn ratio_ms(a: u64, b: u64) -> f32
{
    let a_f = u64_to_f32_bounded(a);
    let b_f = u64_to_f32_bounded(b.max(1));
    if a_f >= 0.0 && a_f <= 16777216.0
        && b_f >= 1.0 && b_f <= 16777216.0
    {
        bound_f32(a_f / b_f, 0.0, 16777216.0)
    } else {
        0.0
    }
}

/// Melem/sec for dotbench: rate_per_sec / 1000.
fn melem_per_sec(elems: usize, ms: u64) -> f32
{
    bound_f32(rate_per_sec(elems, ms) / 1000.0, 0.0, 16777216.0)
}

/// |a-b|/iters for dotbench diffs, operands bounded.
fn diff_per_iter(a: f32, b: f32, iters: usize) -> f32
{
    let d = bound_f32(a, -4294967296.0, 4294967296.0)
        - bound_f32(b, -4294967296.0, 4294967296.0);
    let d = bound_f32(d, -8589934592.0, 8589934592.0).abs();
    let n = usize_to_f32_bounded(iters.max(1));
    if d >= 0.0 && d <= 8589934592.0 && n >= 1.0 && n <= 16777216.0 {
        bound_f32(d / n, 0.0, 4294967296.0)
    } else {
        0.0
    }
}

/// Bounded dotbench accumulator step.
fn acc_add(acc: f32, v: f32) -> f32
{
    bound_f32(
        bound_f32(acc, -4294967296.0, 4294967296.0)
            + bound_f32(v, -4294967296.0, 4294967296.0),
        -4294967296.0,
        4294967296.0,
    )
}

const PREFILL_CHUNK: usize = 4;

fn ticks() -> u64 {
    crate::drivers::timer::ticks()
}

/// Outcome + counters of one tool-loop turn.
pub struct LoopOutcome {
    pub answer: String,
    pub generations: usize,
    pub tool_calls: usize,
    pub malformed: usize,
    /// Entropy of the first plain answer (the one judged).
    pub entropy: EntropyStats,
    /// True when high entropy triggered a local knowledge lookup.
    pub lookup_triggered: bool,
    /// Citation title when the answer was grounded in a passage.
    pub citation: Option<String>,
    /// Answered locally, by the datacentre (1.1 entropy
    /// router test feature), or local after a failed
    /// escalation. Local unless the router actually
    /// escalated and the datacentre answered.
    pub provenance: Provenance,
}

/// One generation: text plus its token-entropy statistics.
pub struct GenOutput {
    pub text: String,
    pub entropy: EntropyStats,
}

impl GenOutput {
    pub fn scripted(text: String, mean_entropy: f32) -> Self {
        GenOutput {
            text,
            entropy: EntropyStats {
                tokens: 1,
                mean_entropy,
                max_entropy: mean_entropy,
                mean_top_prob: 0.0,
                mean_margin: 0.0,
            },
        }
    }

    /// Scripted generation with full router signals
    /// (entropy / margin / confidence) for asktoy legs.
    pub fn scripted_full(
        text: String,
        mean_entropy: f32,
        mean_margin: f32,
        mean_top_prob: f32,
    ) -> Self {
        GenOutput {
            text,
            entropy: EntropyStats {
                tokens: 1,
                mean_entropy,
                max_entropy: mean_entropy,
                mean_top_prob,
                mean_margin,
            },
        }
    }
}

/// The tool loop, generic over the generator so the scripted
/// `ai asktoy` legs exercise exactly the code the real model
/// drives. `generate(None)` produces the first assistant text;
/// `generate(Some(feedback))` appends `feedback` as a
/// tool-response turn and produces the next assistant text.
pub fn run_tool_loop<F>(prompt: &str, generate: F) -> Result<LoopOutcome, String>
where
    F: FnMut(Option<&str>) -> Result<GenOutput, String>,
{
    run_tool_loop_with(prompt, generate, |q| knowledge::lookup_chain(q))
}

/// Consent policy for callers with no user to ask (scheduled
/// jobs, programmatic ask_once): legacy todo mutations proceed
/// as before, new mutations (write_note) are denied.
fn default_consent(name: &str, _args: &str) -> bool {
    matches!(name, "add_todo" | "remove_todo")
}

/// Interactive consent for user-initiated `ai ask`: legacy todo
/// mutations proceed; anything else prompts on the console and
/// only an explicit y/yes within 60 s allows it. Timeout, EOF
/// keys and every other answer deny.
fn console_consent(name: &str, args: &str) -> bool {
    if default_consent(name, args) {
        return true;
    }
    crate::println!(
        "[ai] consent: the model wants to run {} {}. Allow? [y/N]",
        display_safe(name),
        display_safe(args.trim())
    );
    let deadline = crate::drivers::timer::elapsed_ms()
        .saturating_add(60_000);
    let mut line = String::new();
    loop {
        crate::drivers::timer::watchdog_kick();
        if crate::drivers::timer::elapsed_ms() >= deadline {
            crate::println!("[ai] consent: timed out, denied {}", name);
            return false;
        }
        match crate::console::getchar() {
            None => core::hint::spin_loop(),
            Some(b'\n') | Some(b'\r') => {
                crate::println!();
                let yes = matches!(line.trim().to_lowercase().as_str(), "y" | "yes");
                crate::println!(
                    "[ai] consent: {} {}",
                    if yes { "allowed" } else { "denied" },
                    name
                );
                return yes;
            }
            Some(3) | Some(4) => {
                crate::println!("[ai] consent: denied {}", name);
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

/// Tool loop with an injectable lookup (scripted legs exercise
/// the local / online / don't-know branches deterministically;
/// production passes `knowledge::lookup_chain`).
pub fn run_tool_loop_with<F, L>(
    prompt: &str,
    generate: F,
    lookup: L,
) -> Result<LoopOutcome, String>
where
    F: FnMut(Option<&str>) -> Result<GenOutput, String>,
    L: FnMut(&str) -> Option<(knowledge::Passage, knowledge::LookupSource)>,
{
    run_tool_loop_with_consent(prompt, generate, lookup, default_consent)
}

/// Tool loop with an injectable lookup and consent policy.
/// Interactive `ai ask` passes console_consent; scripted legs
/// pass grant/deny closures to prove the gate. No router:
/// escalation is impossible through this entry point.
pub fn run_tool_loop_with_consent<F, L, C>(
    prompt: &str,
    generate: F,
    lookup: L,
    consent: C,
) -> Result<LoopOutcome, String>
where
    F: FnMut(Option<&str>) -> Result<GenOutput, String>,
    L: FnMut(&str) -> Option<(knowledge::Passage, knowledge::LookupSource)>,
    C: FnMut(&str, &str) -> bool,
{
    run_tool_loop_full(prompt, generate, lookup, consent, |_| None)
}

/// Full tool loop with the 1.1 entropy-router decision
/// point. At the first plain (non-tool) answer, before
/// grounded regeneration / don't-know, `router` may return
/// a datacentre outcome; None (disabled, declined, caps,
/// offline, confident local) keeps the existing local flow
/// exactly. Production passes `router::try_escalate`;
/// scripted legs pass a mock-router closure.
pub fn run_tool_loop_full<F, L, C, R>(
    prompt: &str,
    mut generate: F,
    mut lookup: L,
    mut consent: C,
    mut router: R,
) -> Result<LoopOutcome, String>
where
    F: FnMut(Option<&str>) -> Result<GenOutput, String>,
    L: FnMut(&str) -> Option<(knowledge::Passage, knowledge::LookupSource)>,
    C: FnMut(&str, &str) -> bool,
    R: FnMut(&RouterAsk) -> Option<RouterOutcome>,
{
    let mut outcome = LoopOutcome {
        answer: String::new(),
        generations: 0,
        tool_calls: 0,
        malformed: 0,
        entropy: EntropyStats::default(),
        lookup_triggered: false,
        citation: None,
        provenance: Provenance::Local,
    };
    let mut feedback: Option<String> = None;
    let mut grounded = false;
    // Consecutive malformed generations (round 33: the
    // apology used to trigger on the second malformed call
    // overall, even after a successful call in between).
    let mut malformed_streak = 0usize;
    loop {
        let gen = generate(feedback.as_deref())?;
        let text = gen.text;
        outcome.generations = outcome.generations.saturating_add(1);
        if outcome.generations == 1 {
            outcome.entropy = gen.entropy;
        }
        let calls = tools::parse_tool_calls(&text);
        if calls.is_empty() {
            if tools::has_tool_call_marker(&text) {
                outcome.malformed = outcome.malformed.saturating_add(1);
                malformed_streak = malformed_streak.saturating_add(1);
                if malformed_streak >= 2 {
                    outcome.answer = String::from("Sorry, I could not form a valid tool call.");
                    return Ok(outcome);
                }
                feedback = Some(String::from(
                    "error: bad tool call. Reply with a valid <tool_call> JSON object or a plain answer.",
                ));
                continue;
            }
            // Entropy gate: a plain answer whose mean token
            // entropy exceeds the threshold is the model
            // guessing. Consult the local knowledge store once
            // and regenerate grounded in the passage; if no
            // local source exists, say so rather than present
            // the guess as fact. Tool calls above take
            // precedence — state changes are not factual recall.
            // Round 33: non-finite entropy (NaN logits) used
            // to read as low entropy and present the guess;
            // it is treated as high, fail-closed.
            if !grounded {
                let high = gen.entropy.is_high()
                    || (gen.entropy.tokens > 0
                        && !gen.entropy.mean_entropy.is_finite());
                let mut passage = None;
                if high {
                    outcome.lookup_triggered = true;
                    crate::println!(
                        "[ai] ask entropy {:.2} nats > {:.2} threshold: local lookup",
                        gen.entropy.mean_entropy,
                        knowledge::threshold()
                    );
                    passage = lookup(prompt).map(|(p, _src)| p);
                }
                // 1.1 entropy router (test feature, disabled
                // by default): local RAG has had first go;
                // a weak/confidence-poor answer may ask the
                // user-configured datacentre. None = every
                // gate declined, local flow below unchanged.
                if let Some(ro) = router(&RouterAsk {
                    prompt,
                    local_text: &text,
                    entropy: gen.entropy,
                    passage: passage.as_ref(),
                    lookup_done: high,
                }) {
                    if let Some(answer) = ro.text {
                        outcome.answer = answer;
                        outcome.provenance = ro.provenance;
                        return Ok(outcome);
                    }
                }
                if high {
                    match passage {
                        Some(passage) => {
                            grounded = true;
                            outcome.citation = Some(passage.title.clone());
                            feedback = Some(knowledge::grounding_feedback(&passage));
                            continue;
                        }
                        None => {
                            // No local source and no connection:
                            // discard the guess, say so plainly.
                            outcome.answer = String::from(
                                "I don't know, and I can't look it up right now (no local source and no connection).",
                            );
                            return Ok(outcome);
                        }
                    }
                }
            }
            outcome.answer = text.trim().into();
            if let Some(title) = &outcome.citation {
                // Round 33: append unless the answer already
                // ends with the bracketed citation (a title
                // merely mentioned in the text used to
                // suppress the citation).
                let bracketed = format!("[{}]", title);
                if !outcome.answer.ends_with(&bracketed) {
                    outcome.answer =
                        format!("{} {}", outcome.answer, bracketed);
                }
            }
            return Ok(outcome);
        }
        if outcome.tool_calls >= MAX_TOOL_ITERS {
            // Iteration cap: do not execute further calls; answer
            // templated from the last feedback we already have.
            outcome.answer = format!(
                "Tool iteration limit reached. Last tool result: {}",
                feedback.as_deref().unwrap_or("(none)").trim()
            );
            return Ok(outcome);
        }
        malformed_streak = 0;
        let mut results: Vec<String> = Vec::new();
        let mut mutation_confirmations: Vec<String> = Vec::new();
        let mut all_mutations_ok = true;
        // Round 33: the iteration cap binds per call, not per
        // batch. One generation emitting many calls used to
        // execute all of them (a 4-call batch at tool_calls=2
        // ran 6 calls against MAX_TOOL_ITERS=3; the parser
        // caps a batch at 4, so 6 was the worst case).
        let allowed = MAX_TOOL_ITERS - outcome.tool_calls;
        let skipped = calls.len().saturating_sub(allowed);
        for call in calls.iter().take(allowed) {
            outcome.tool_calls = outcome.tool_calls.saturating_add(1);
            let result = tools::dispatch_with_consent(call, &mut consent);
            crate::println!(
                "[ai] ask tool {} -> {}",
                display_safe(&call.name),
                display_safe(result.trim())
            );
            if tools::is_mutation(&call.name) && !result.starts_with("error:") {
                mutation_confirmations.push(result.clone());
            } else {
                all_mutations_ok = false;
            }
            results.push(result);
        }
        if skipped > 0 {
            // Cap reached inside this batch: report what ran
            // and that the rest did not, never a bare
            // confirmation implying all of it happened.
            let ran = if mutation_confirmations.is_empty() {
                results.join("\n")
            } else {
                mutation_confirmations.join(" ")
            };
            outcome.answer = format!(
                "Tool iteration limit reached. {} ({} call(s) not executed)",
                ran.trim(),
                skipped
            );
            return Ok(outcome);
        }
        if all_mutations_ok && !mutation_confirmations.is_empty() {
            // Templated confirmation, no regeneration (§7b).
            outcome.answer = mutation_confirmations.join(" ");
            return Ok(outcome);
        }
        feedback = Some(results.join("\n"));
    }
}

/// Prefill `ids` at `pos0`; logits of the last token are left in
/// `st.logits`. Returns the end position. Batched chunks are
/// used only when the model is disk-streamed (row-read sharing
/// measured 2.2-5x there); for a RAM-cached model single-token
/// forward measured faster (batched activation rereads thrash
/// cache and the fused dot shares no unpack work), so cached
/// models prefill one token at a time.
pub fn prefill_ids(
    stream: &mut GgufStream,
    model: &Model,
    st: &mut RunState,
    ids: &[u32],
    pos0: usize,
) -> Result<usize, String> {
    // Round 33: refuse a prefill that runs past the KV cache
    // up front (feedback turns were not in the ask budget,
    // so a long tool result failed mid-turn after tools had
    // already run; pos arithmetic could also overflow).
    match pos0.checked_add(ids.len()) {
        Some(end) if end <= model.max_pos => {}
        _ => {
            return Err(String::from(
                "prefill past session context",
            ))
        }
    }
    let mut pos = pos0;
    let mut i = 0usize;
    while i < ids.len() {
        let n = if stream.is_cached() {
            1
        } else {
            (ids.len() - i).min(PREFILL_CHUNK)
        };
        let chunk: Vec<usize> = ids[i..i + n].iter().map(|&id| id as usize).collect();
        let last = i + n == ids.len();
        if n == 1 {
            // chunk holds n >= 1 ids; get() states that
            // for the in-bounds goal (round 33 fix).
            let first = chunk.first().copied().unwrap_or(0);
            forward_logits(stream, model, st, first, pos, last)
                .map_err(|e| format!("forward failed: {}", e))?;
        } else {
            forward_batch(stream, model, st, &chunk, pos, last)
                .map_err(|e| format!("batched forward failed: {}", e))?;
        }
        pos = pos.saturating_add(n);
        i = i.saturating_add(n);
        if ids.len() > PREFILL_CHUNK && i % 16 == 0 {
            crate::println!("[ai] prefill {}/{} tokens", i, ids.len());
        }
    }
    Ok(pos)
}

struct Session {
    model_path: String,
    table_path: String,
    /// True for a LenaAI plain-chat session (no tools system
    /// prompt, no tool loop); false for the `ai ask` session.
    /// The two never share a resident session: switching kind
    /// (or plain system text) rebuilds, so an app prompt can
    /// never ride the tools prefix and vice versa.
    plain: bool,
    /// System text the prefix was built from (plain sessions
    /// only; empty for the tool-loop session, whose system
    /// text is fixed). Part of the session identity.
    system_key: String,
    tok: Tokenizer,
    stream: GgufStream,
    model: Model,
    st: RunState,
    prefix_len: usize,
    im_start: u32,
    im_end: u32,
    tool_response: Option<u32>,
    tool_call: Option<u32>,
}

/// Does the resident session match what a caller needs?
/// Model, table, kind and (for plain chat) system text must
/// all match, or the session is rebuilt from scratch.
fn session_matches(
    s: &Session,
    model_path: &str,
    table_path: &str,
    plain: bool,
    system_key: &str,
) -> bool {
    s.model_path == model_path
        && s.table_path == table_path
        && s.plain == plain
        && s.system_key == system_key
}

lazy_static::lazy_static! {
    static ref SESSION: spin::Mutex<Option<Session>> = spin::Mutex::new(None);
}

impl Session {
    /// Tool-loop session for `ai ask` / Jobs (`ask_once`).
    fn build(model_path: &str, table_path: &str) -> Result<Session, String> {
        // Prefix: system turn with the terse tools schemas.
        // This is the ~150-token block prefilled once per
        // session, not once per turn.
        let system = format!(
            "You are a helpful assistant.\n\n{}",
            tools::TOOLS_SYSTEM_TERSE
        );
        Self::build_inner(model_path, table_path, &system, SESSION_MAX_POS, false)
    }

    /// Plain-chat session for LenaAI (`chat_once`): caller
    /// system text, no tools schemas anywhere in the prefix.
    fn build_plain(
        model_path: &str,
        table_path: &str,
        system: &str,
    ) -> Result<Session, String> {
        Self::build_inner(model_path, table_path, system, CHAT_MAX_POS, true)
    }

    fn build_inner(
        model_path: &str,
        table_path: &str,
        system: &str,
        max_pos: usize,
        plain: bool,
    ) -> Result<Session, String> {
        let data = crate::fs::boot_disk::read_file(table_path)
            .ok_or_else(|| format!("cannot read token table {}", table_path))?;
        let tok = Tokenizer::load(&data).map_err(|e| format!("bad token table: {}", e))?;
        drop(data);
        let (Some(im_start), Some(im_end)) = (tok.id_of(b"<|im_start|>"), tok.id_of(b"<|im_end|>"))
        else {
            return Err(String::from("table has no <|im_start|>/<|im_end|>"));
        };
        let tool_response = tok.id_of(b"<tool_response>");
        let tool_call = tok.id_of(b"<tool_call>");
        let mut stream = GgufStream::open(model_path).map_err(|e| format!("open failed: {}", e))?;
        // Model dims first (Stage 74): the RAM-cache budget must
        // reserve the KV cache as well as working space. The old
        // flat 32 MiB reserve was smaller than the 1.5B model's
        // 58 MiB KV cache at SESSION_MAX_POS, so caching the model
        // would have left RunState allocation to panic. If the
        // model does not fit the budget it streams from disk.
        let model = Model::from_parsed(&stream.parsed, max_pos)
            .map_err(|e| format!("model setup failed: {}", e))?;
        let free = super::stream::heap_free();
        let budget = free.saturating_sub(
            (model.kv_bytes() as u64).saturating_add(48 * 1024 * 1024),
        );
        let t0 = ticks();
        let cached = stream.load_cache(budget);
        crate::println!(
            "[ai] ask session: model {} bytes, ram_cache={} ({} ms), heap free {} (budget {})",
            stream.file_size,
            cached,
            ticks().saturating_sub(t0),
            free,
            budget
        );
        crate::println!(
            "[ai] ask model: embd={} layers={} heads={} kv={} ff={} vocab={} kv_cache={} bytes max_pos={}",
            model.n_embd,
            model.n_layer,
            model.n_head,
            model.n_kv,
            model.n_ff,
            model.vocab,
            model.kv_bytes(),
            max_pos
        );
        // Prefix: the system turn, prefilled once per session,
        // not once per turn. Plain (LenaAI) sessions encode it
        // as ordinary text: no special-token splitting, so a
        // system string containing "<tool_call>" stays inert
        // words. The tool-loop session's system text is ours
        // and contains no markers either; same encoder.
        let mut ids: Vec<u32> = Vec::new();
        ids.push(im_start);
        ids.extend(tok.encode(b"system\n").map_err(String::from)?);
        ids.extend(tok.encode(system.as_bytes()).map_err(String::from)?);
        ids.push(im_end);
        ids.extend(tok.encode(b"\n").map_err(String::from)?);
        let prefix_len = ids.len();
        let mut st = RunState::new(&model);
        let t0 = ticks();
        prefill_ids(&mut stream, &model, &mut st, &ids, 0)?;
        let ms = ticks().saturating_sub(t0).max(1);
        crate::println!(
            "[ai] ask prefix: {} tokens prefilled in {} ms ({:.2} tok/s) [once per session]",
            prefix_len,
            ms,
            rate_per_sec(prefix_len, ms)
        );
        Ok(Session {
            model_path: String::from(model_path),
            table_path: String::from(table_path),
            plain,
            system_key: if plain {
                String::from(system)
            } else {
                String::new()
            },
            tok,
            stream,
            model,
            st,
            prefix_len,
            im_start,
            im_end,
            tool_response,
            tool_call,
        })
    }

    /// Encode a ChatML turn: im_start, "role\n"+body, im_end, "\n".
    /// `<tool_response>`/`</tool_response>` markers in the body are
    /// emitted as their special token when the table has one.
    fn turn_ids(&self, role: &str, body: &str) -> Result<Vec<u32>, String> {
        let mut ids = Vec::new();
        ids.push(self.im_start);
        ids.extend(
            self.tok
                .encode(format!("{}\n", role).as_bytes())
                .map_err(String::from)?,
        );
        ids.extend(self.encode_with_specials(body)?);
        ids.push(self.im_end);
        ids.extend(self.tok.encode(b"\n").map_err(String::from)?);
        Ok(ids)
    }

    /// Encode a ChatML turn as ordinary text (LenaAI plain
    /// chat): no special-token splitting, so markers in an
    /// app's prompt (`<tool_call>`, `<tool_response>`) are
    /// inert words, never protocol. The turn framing tokens
    /// are added by the kernel, not the app.
    fn turn_ids_plain(&self, role: &str, body: &str) -> Result<Vec<u32>, String> {
        let mut ids = Vec::new();
        ids.push(self.im_start);
        ids.extend(
            self.tok
                .encode(format!("{}\n", role).as_bytes())
                .map_err(String::from)?,
        );
        ids.extend(self.tok.encode(body.as_bytes()).map_err(String::from)?);
        ids.push(self.im_end);
        ids.extend(self.tok.encode(b"\n").map_err(String::from)?);
        Ok(ids)
    }

    fn encode_with_specials(&self, text: &str) -> Result<Vec<u32>, String> {
        // Split out <tool_response> / </tool_response> /
        // <tool_call> / </tool_call> so they use special ids.
        let specials: [(&str, Option<u32>); 4] = [
            ("<tool_response>", self.tool_response),
            ("</tool_response>", self.tok.id_of(b"</tool_response>")),
            ("<tool_call>", self.tool_call),
            ("</tool_call>", self.tok.id_of(b"</tool_call>")),
        ];
        let mut ids = Vec::new();
        let mut rest = text;
        loop {
            let mut best: Option<(usize, &str, u32)> = None;
            for (marker, id) in specials.iter() {
                if let (Some(pos), Some(id)) = (rest.find(marker), id) {
                    if best.map_or(true, |(bp, _, _)| pos < bp) {
                        best = Some((pos, marker, *id));
                    }
                }
            }
            match best {
                None => {
                    ids.extend(self.tok.encode(rest.as_bytes()).map_err(String::from)?);
                    return Ok(ids);
                }
                Some((pos, marker, id)) => {
                    // Guarded slices (round 33 fix): pos is
                    // a find() hit, so both gets succeed;
                    // the raw indexing left fits/overflow
                    // goals the tactic cannot discharge.
                    let before = rest.get(..pos).unwrap_or("");
                    ids.extend(
                        self.tok
                            .encode(before.as_bytes())
                            .map_err(String::from)?,
                    );
                    ids.push(id);
                    rest = rest
                        .get(pos.saturating_add(marker.len())..)
                        .unwrap_or("");
                }
            }
        }
    }

    /// Greedy-generate from the current logits at `pos` (the next
    /// free KV position). Returns (text, new_pos, n_tokens, ms,
    /// entropy stats). Stops at <|im_end|> (not written to KV)
    /// or the token cap. Entropy is measured on the distribution
    /// each token was chosen from, before the forward pass.
    fn generate(
        &mut self,
        mut pos: usize,
        max_tokens: usize,
    ) -> Result<(String, usize, usize, u64, EntropyStats), String> {
        let t0 = ticks();
        let mut generated: Vec<u32> = Vec::new();
        let mut acc = EntropyAcc::new();
        loop {
            // Saturating cast (round 33 fix): a vocab
            // past u32::MAX used to wrap onto a real id.
            let next = u32::try_from(argmax(&self.st.logits))
                .unwrap_or(u32::MAX);
            if next == self.im_end || generated.len() >= max_tokens {
                break;
            }
            if pos >= self.model.max_pos {
                break;
            }
            // Round 33: entropy is measured on tokens actually
            // generated; the terminator/cap distribution used
            // to be counted too, skewing the gate.
            acc.push_logits(&self.st.logits);
            generated.push(next);
            forward_logits(
                &mut self.stream,
                &self.model,
                &mut self.st,
                next as usize,
                pos,
                true,
            )
            .map_err(|e| format!("generate forward failed: {}", e))?;
            pos = pos.saturating_add(1);
        }
        let ms = ticks().saturating_sub(t0);
        Ok((
            self.tok.decode(&generated),
            pos,
            generated.len(),
            ms,
            acc.finish(),
        ))
    }

    /// One turn. `interactive` (user-initiated `ai ask`) prompts
    /// on the console before new mutations; programmatic callers
    /// (scheduled jobs via ask_once) pass false and those
    /// mutations are denied instead of hanging on a prompt.
    fn ask(&mut self, prompt: &str, interactive: bool) -> Result<LoopOutcome, String> {
        let snapshot = tools::todo_snapshot_for_prompt();
        let user_body = format!("{}\n{}", snapshot.trim_end(), prompt);
        let mut ids = self.turn_ids("user", &user_body)?;
        ids.push(self.im_start);
        ids.extend(self.tok.encode(b"assistant\n").map_err(String::from)?);
        if self
            .prefix_len
            .saturating_add(ids.len())
            .saturating_add(MAX_GEN_TOKENS * (MAX_TOOL_ITERS + 1))
            > self.model.max_pos
        {
            return Err(String::from("prompt too long for session context"));
        }
        let t0 = ticks();
        let mut pos = prefill_ids(
            &mut self.stream,
            &self.model,
            &mut self.st,
            &ids,
            self.prefix_len,
        )?;
        let prefill_ms = ticks().saturating_sub(t0).max(1);
        crate::println!(
            "[ai] ask user prefill: {} tokens in {} ms ({:.2} tok/s) [prefix {} tokens reused from KV]",
            ids.len(),
            prefill_ms,
            rate_per_sec(ids.len(), prefill_ms),
            self.prefix_len
        );
        let mut gen_count = 0usize;
        let outcome = {
            // KV position shared with the generator closure.
            let pos_cell = core::cell::RefCell::new(pos);
            let session = &mut *self;
            run_tool_loop_full(
                prompt,
                |feedback| {
                if let Some(fb) = feedback {
                    let body = format!("<tool_response>\n{}\n</tool_response>", fb.trim());
                    let mut fids = session.turn_ids("user", &body)?;
                    fids.push(session.im_start);
                    fids.extend(session.tok.encode(b"assistant\n").map_err(String::from)?);
                    let cur = *pos_cell.borrow();
                    // Close the assistant turn that emitted the
                    // tool call before the tool-response turn.
                    let mut close = alloc::vec![session.im_end];
                    close.extend(session.tok.encode(b"\n").map_err(String::from)?);
                    let cur = prefill_ids(
                        &mut session.stream,
                        &session.model,
                        &mut session.st,
                        &close,
                        cur,
                    )?;
                    let t0 = ticks();
                    let new_pos = prefill_ids(
                        &mut session.stream,
                        &session.model,
                        &mut session.st,
                        &fids,
                        cur,
                    )?;
                    crate::println!(
                        "[ai] ask tool-response prefill: {} tokens in {} ms",
                        fids.len() + close.len(),
                        ticks().saturating_sub(t0)
                    );
                    *pos_cell.borrow_mut() = new_pos;
                }
                let cur = *pos_cell.borrow();
                let (text, new_pos, n, ms, entropy) =
                    session.generate(cur, MAX_GEN_TOKENS)?;
                *pos_cell.borrow_mut() = new_pos;
                gen_count = gen_count.saturating_add(1);
                crate::println!(
                    "[ai] ask gen{}: {} tokens in {} ms ({:.2} tok/s) entropy {:.2} nats top {:.2}: {}",
                    gen_count,
                    n,
                    ms,
                    rate_per_sec(n, ms),
                    entropy.mean_entropy,
                    entropy.mean_top_prob,
                    display_safe(text.trim())
                );
                Ok(GenOutput { text, entropy })
                },
                |q| knowledge::lookup_chain(q),
                |name, args| {
                    if interactive {
                        console_consent(name, args)
                    } else {
                        default_consent(name, args)
                    }
                },
                |ask| super::router::try_escalate(ask, interactive),
            )?
        };
        pos = self.prefix_len; // next ask reuses prefix, drops turn
        let _ = pos;
        Ok(outcome)
    }

    /// One plain chat turn (LenaAI): user text in, model text
    /// out. Deliberately NOT the tool loop — no tools system
    /// prompt (plain session), no todo snapshot injection, no
    /// tool dispatch, no knowledge lookup. Whatever the model
    /// emits is inert text returned to the calling app; it
    /// cannot actuate anything. Caps/permission/rate are the
    /// caller's policy (`lenaai::validate` + the JS bridge);
    /// the token-context fit is checked here, where the real
    /// token counts are known, and fails as `too-long`.
    fn chat(
        &mut self,
        prompt: &str,
        max_chars: usize,
    ) -> Result<String, LenaAiError> {
        if !self.plain {
            // Plain chat must never run on the tools prefix.
            return Err(LenaAiError::InferenceFailed);
        }
        let mut ids = self
            .turn_ids_plain("user", prompt)
            .map_err(|_| LenaAiError::InferenceFailed)?;
        ids.push(self.im_start);
        ids.extend(
            self.tok
                .encode(b"assistant\n")
                .map_err(|_| LenaAiError::InferenceFailed)?,
        );
        let gen_tokens = lenaai::gen_token_budget(max_chars);
        if !lenaai::context_fits(
            self.prefix_len,
            ids.len(),
            gen_tokens,
            self.model.max_pos,
        ) {
            return Err(LenaAiError::TooLong);
        }
        let t0 = ticks();
        let pos = prefill_ids(
            &mut self.stream,
            &self.model,
            &mut self.st,
            &ids,
            self.prefix_len,
        )
        .map_err(|_| LenaAiError::InferenceFailed)?;
        let prefill_ms = ticks().saturating_sub(t0).max(1);
        let (text, _new_pos, n, ms, _entropy) = self
            .generate(pos, gen_tokens)
            .map_err(|_| LenaAiError::InferenceFailed)?;
        // Counts only, never prompt/result content: app text
        // is the app's, and the serial log is shared.
        crate::println!(
            "[lenaai] chat: prompt {} tokens prefilled in {} ms, {} tokens generated in {} ms",
            ids.len(),
            prefill_ms,
            n,
            ms
        );
        lenaai::clean_result(&text, max_chars)
    }
}

/// One tool-loop turn for programmatic callers (scheduled jobs in
/// `crate::scheduler`). Same resident session, same allowlisted
/// tools as `ai ask`; returns the answer text instead of printing.
pub fn ask_once(model_path: &str, table_path: &str, prompt: &str) -> Result<String, String> {
    let mut guard = SESSION.lock();
    let need_build = match guard.as_ref() {
        Some(s) => !session_matches(s, model_path, table_path, false, ""),
        None => true,
    };
    if need_build {
        *guard = None; // free old RAM cache before loading new
        *guard = Some(Session::build(model_path, table_path)?);
    }
    let session = guard.as_mut().unwrap();
    let outcome = session.ask(prompt, false)?;
    crate::println!(
        "[ai] ask_once done: {} generation(s), {} tool call(s), provenance {}",
        outcome.generations,
        outcome.tool_calls,
        outcome.provenance.name()
    );
    Ok(outcome.answer)
}

/// One plain chat turn for the LenaAI JS bridge. String in,
/// string out, no tools (see `Session::chat`). The resident
/// session is shared with `ai ask`/Jobs — one model cache in
/// RAM at a time — so alternating plain chat with the tool
/// loop rebuilds the session (model reload + prefix prefill)
/// on each switch. Keeping the system text constant across
/// calls reuses the plain session. Errors are the bridge's
/// plain reasons: absent/unreadable model or table is
/// `no-model`, never a fabricated answer.
pub fn chat_once(
    model_path: &str,
    table_path: &str,
    system: &str,
    prompt: &str,
    max_chars: usize,
) -> Result<String, LenaAiError> {
    if !crate::fs::boot_disk::is_file(model_path)
        || !crate::fs::boot_disk::is_file(table_path)
    {
        return Err(LenaAiError::NoModel);
    }
    let mut guard = SESSION.lock();
    let need_build = match guard.as_ref() {
        Some(s) => !session_matches(s, model_path, table_path, true, system),
        None => true,
    };
    if need_build {
        *guard = None; // free old RAM cache before loading new
        *guard = Some(
            Session::build_plain(model_path, table_path, system)
                .map_err(|_| LenaAiError::NoModel)?,
        );
    }
    let session = guard.as_mut().unwrap();
    session.chat(prompt, max_chars)
}

/// `ai ask <model> <table> <prompt...>`: one tool-loop turn.
pub fn cmd_ask(rest: &str) {
    // Round 33: word-boundary "ask" and whitespace-tolerant
    // fields (double spaces used to yield an empty table
    // path; "askfoo ..." was parsed as model "foo").
    let after = match rest.trim().strip_prefix("ask") {
        Some(a) if a.is_empty() || a.starts_with(|c: char| c.is_whitespace()) => {
            a.trim_start()
        }
        _ => "",
    };
    let fields: Vec<&str> = after.split_whitespace().collect();
    let (Some(&model_path), Some(&table_path)) =
        (fields.first(), fields.get(1))
    else {
        crate::println!("[ai] Usage: ai ask <model> <table> <prompt...>");
        return;
    };
    let prompt_owned = fields[2..].join(" ");
    let prompt = prompt_owned.as_str();
    if prompt.is_empty() || model_path.is_empty() || table_path.is_empty() {
        crate::println!("[ai] Usage: ai ask <model> <table> <prompt...>");
        return;
    }
    let t_start = ticks();
    let mut guard = SESSION.lock();
    let need_build = match guard.as_ref() {
        Some(s) => !session_matches(s, model_path, table_path, false, ""),
        None => true,
    };
    if need_build {
        *guard = None; // free old RAM cache before loading new
        match Session::build(model_path, table_path) {
            Ok(s) => *guard = Some(s),
            Err(e) => {
                crate::println!("[ai] ask session failed: {}", e);
                return;
            }
        }
    } else {
        crate::println!("[ai] ask session reused (prefix KV resident)");
    }
    let session = guard.as_mut().unwrap();
    match session.ask(prompt, true) {
        Ok(outcome) => {
            crate::println!("[ai] ask answer: {}", display_safe(&outcome.answer));
            crate::println!(
                "[ai] ask done: {} generation(s), {} tool call(s), {} malformed, entropy {:.2} nats, lookup {}, provenance {}, total {} ms",
                outcome.generations,
                outcome.tool_calls,
                outcome.malformed,
                outcome.entropy.mean_entropy,
                outcome.lookup_triggered,
                outcome.provenance.name(),
                ticks().saturating_sub(t_start)
            );
            // Stage 74: optional Piper voice reply (ai pipervoice).
            super::piper::speak_reply_if_enabled(&outcome.answer);
        }
        Err(e) => crate::println!("[ai] ask failed: {}", e),
    }
}

/// `ai askreset`: drop the resident session (frees model cache).
pub fn cmd_askreset() {
    let mut guard = SESSION.lock();
    let had = guard.take().is_some();
    crate::println!("[ai] ask session dropped: {}", had);
}

/// GGUF autoload (Beta 1.01): build the resident session now
/// so the first ask/listen is instant. Same build path as a
/// first `ai ask`; errors are plain, never a panic.
pub fn preload(model_path: &str, table_path: &str) -> Result<(), String> {
    let mut guard = SESSION.lock();
    let need_build = match guard.as_ref() {
        Some(s) => !session_matches(s, model_path, table_path, false, ""),
        None => true,
    };
    if need_build {
        *guard = None;
        *guard = Some(Session::build(model_path, table_path)?);
    }
    Ok(())
}

/// Drop the resident session (idle unload).
pub fn evict_session() {
    if SESSION.lock().take().is_some() {
        crate::println!("[ai] ask session evicted (idle unload)");
    }
}

/// RAM-cache bytes resident in the ask session (0 = unloaded).
pub fn resident_bytes() -> u64 {
    SESSION
        .lock()
        .as_ref()
        .map(|s| s.stream.cache_bytes())
        .unwrap_or(0)
}

/// `ai asktoy`: scripted-generator legs for the tool loop. The
/// dispatch + todo file are real; only the model's text is
/// canned, so parser/dispatch/templating/recovery/cap are proven
/// without paying real-model prefill. The add leg's item is
/// removed again by the remove leg.
pub fn cmd_asktoy() {
    let mut pass = 0usize;
    let mut total = 0usize;
    let mut leg = |name: &str, ok: bool, detail: &str| {
        total = total.saturating_add(1);
        if ok {
            pass = pass.saturating_add(1);
        }
        crate::println!(
            "[ai] asktoy {}: {} ({})",
            name,
            if ok { "PASS" } else { "FAIL" },
            detail
        );
    };

    // 1. Plain answer, no tool call.
    let out = run_tool_loop("test prompt", |_| Ok(GenOutput::scripted(String::from("Paris."), 0.2))).unwrap();
    leg(
        "plain",
        out.answer == "Paris." && out.generations == 1,
        &out.answer,
    );

    // 2. Mutation: templated confirmation, exactly one generation.
    let out = run_tool_loop("test prompt", |_| {
        Ok(GenOutput::scripted(String::from("<tool_call>\n{\"name\": \"add_todo\", \"arguments\": {\"item\": \"buy milk stage72\"}}\n</tool_call>"), 0.2))
    })
    .unwrap();
    leg(
        "add-templated",
        out.answer == "Added: buy milk stage72" && out.generations == 1 && out.tool_calls == 1,
        &out.answer,
    );

    // 3. List: tool result fed back, model answers.
    let mut step = 0usize;
    let out = run_tool_loop("test prompt", |fb| {
        step = step.saturating_add(1);
        if step == 1 {
            Ok(GenOutput::scripted(String::from("<tool_call>{\"name\": \"list_todo\", \"arguments\": {}}</tool_call>"), 0.2))
        } else {
            let fb = fb.unwrap_or("");
            Ok(GenOutput::scripted(format!("Your list: {}", fb.trim().replace('\n', "; ")), 0.2))
        }
    })
    .unwrap();
    leg(
        "list-regen",
        out.generations == 2 && out.answer.contains("buy milk stage72"),
        &out.answer,
    );

    // 4. Remove by substring: templated, restores the file.
    let out = run_tool_loop("test prompt", |_| {
        Ok(GenOutput::scripted(String::from("Sure. <tool_call>{\"name\": \"remove_todo\", \"arguments\": {\"item\": \"milk stage72\"}}</tool_call>"), 0.2))
    })
    .unwrap();
    leg(
        "remove-templated",
        out.answer == "Removed: buy milk stage72" && out.generations == 1,
        &out.answer,
    );

    // 5. Malformed call, then recovery.
    let mut step = 0usize;
    let out = run_tool_loop("test prompt", |fb| {
        step = step.saturating_add(1);
        if step == 1 {
            Ok(GenOutput::scripted(String::from("<tool_call>{not json</tool_call>"), 0.2))
        } else {
            assert!(fb.unwrap_or("").contains("bad tool call"));
            Ok(GenOutput::scripted(String::from("Recovered."), 0.2))
        }
    })
    .unwrap();
    leg(
        "malformed-recovery",
        out.answer == "Recovered." && out.malformed == 1 && out.generations == 2,
        &out.answer,
    );

    // 6. Malformed twice: templated apology, no third generation.
    let out = run_tool_loop("test prompt", |_| Ok(GenOutput::scripted(String::from("<tool_call>{\"name\": 42}</tool_call>"), 0.2))).unwrap();
    leg(
        "malformed-twice",
        out.malformed == 2 && out.generations == 2 && out.answer.starts_with("Sorry"),
        &out.answer,
    );

    // 7. Unknown tool: error fed back, model answers.
    let mut step = 0usize;
    let out = run_tool_loop("test prompt", |fb| {
        step = step.saturating_add(1);
        if step == 1 {
            Ok(GenOutput::scripted(String::from("<tool_call>{\"name\": \"delete_everything\", \"arguments\": {}}</tool_call>"), 0.2))
        } else {
            Ok(GenOutput::scripted(format!("Tool said: {}", fb.unwrap_or("").trim()), 0.2))
        }
    })
    .unwrap();
    leg(
        "unknown-tool",
        out.generations == 2 && out.answer.contains("unknown tool"),
        &out.answer,
    );

    // 8. Iteration cap: model calls list_todo forever; exactly
    // MAX_TOOL_ITERS dispatches, then templated limit answer.
    let out = run_tool_loop("test prompt", |_| {
        Ok(GenOutput::scripted(String::from("<tool_call>{\"name\": \"list_todo\", \"arguments\": {}}</tool_call>"), 0.2))
    })
    .unwrap();
    leg(
        "iteration-cap",
        out.tool_calls == MAX_TOOL_ITERS && out.answer.contains("iteration limit"),
        &out.answer,
    );

    // 9. Bare JSON call with no <tool_call> tags (what the real
    // 0.5B actually emitted, Stage 72): parsed + dispatched.
    let out = run_tool_loop("test prompt", |_| {
        Ok(GenOutput::scripted(String::from("{\"name\": \"add_todo\", \"arguments\": {\"item\": \"bare json stage72\"}}"), 0.2))
    })
    .unwrap();
    leg(
        "bare-json",
        out.answer == "Added: bare json stage72" && out.tool_calls == 1,
        &out.answer,
    );
    let out = run_tool_loop("test prompt", |_| {
        Ok(GenOutput::scripted(String::from("{\"name\": \"remove_todo\", \"arguments\": {\"item\": \"bare json stage72\"}}"), 0.2))
    })
    .unwrap();
    leg(
        "bare-json-remove",
        out.answer == "Removed: bare json stage72",
        &out.answer,
    );


    // 10. Low entropy: answered directly, no lookup.
    let out = run_tool_loop("What is the capital of Wales?", |_| {
        Ok(GenOutput::scripted(String::from("Cardiff."), 0.2))
    })
    .unwrap();
    leg(
        "entropy-low-direct",
        out.answer == "Cardiff." && !out.lookup_triggered && out.generations == 1,
        &out.answer,
    );

    // 11. High entropy: lookup triggers, grounded regeneration
    // with citation appended.
    let mut step = 0usize;
    let out = run_tool_loop("Tell me about the Aberystwyth cliff railway", |fb| {
        step = step.saturating_add(1);
        if step == 1 {
            Ok(GenOutput::scripted(
                String::from("It is a railway, probably."),
                3.5,
            ))
        } else {
            let fb = fb.unwrap_or("");
            assert!(fb.contains("Local knowledge lookup"), "fb: {}", fb);
            Ok(GenOutput::scripted(
                String::from("Grounded answer from the passage."),
                0.3,
            ))
        }
    })
    .unwrap();
    leg(
        "entropy-high-lookup",
        out.lookup_triggered
            && out.generations == 2
            && out.citation.is_some()
            && out.answer.contains("Grounded answer"),
        &out.answer,
    );

    // 12. High entropy, no local source: uncertainty disclosed.
    let out = run_tool_loop("What is the zqxjkvb blorple coefficient?", |_| {
        Ok(GenOutput::scripted(String::from("It is 42."), 3.5))
    })
    .unwrap();
    leg(
        "entropy-high-no-source",
        out.lookup_triggered && out.answer.contains("I don't know"),
        &out.answer,
    );

    // 13. Entropy maths: peaked distribution ~0, flat = ln(n).
    let (h_peaked, top) = knowledge::entropy_of_logits(&[10.0, 0.0, 0.0, 0.0]);
    let (h_flat, _) = knowledge::entropy_of_logits(&[0.0, 0.0, 0.0, 0.0]);
    leg(
        "entropy-maths",
        h_peaked < 0.01 && top > 0.99
            && (bound_f32(h_flat, 0.0, 100.0) - 1.386).abs() < 0.01,
        &format!("peaked {:.4} flat {:.4}", h_peaked, h_flat),
    );


    // 14. High entropy, local miss, online hit (injected):
    // grounded regeneration with citation.
    let mut step = 0usize;
    let out = run_tool_loop_with(
        "What is the zqxjkvb blorple coefficient?",
        |fb| {
            step = step.saturating_add(1);
            if step == 1 {
                Ok(GenOutput::scripted(String::from("It is 42."), 3.5))
            } else {
                assert!(fb.unwrap_or("").contains("Blorple"));
                Ok(GenOutput::scripted(
                    String::from("The blorple coefficient is 7."),
                    0.3,
                ))
            }
        },
        |_| {
            Some((
                knowledge::Passage {
                    title: String::from("Blorple coefficient"),
                    source: String::from("Wikipedia (online)"),
                    text: String::from("The blorple coefficient is 7."),
                    score: 1,
                    coverage_milli: 1000,
                    runner_up_score: 0,
                },
                knowledge::LookupSource::Online,
            ))
        },
    )
    .unwrap();
    leg(
        "entropy-high-online",
        out.lookup_triggered
            && out.generations == 2
            && out.answer.contains("blorple coefficient is 7")
            && out.answer.contains("[Blorple coefficient]"),
        &out.answer,
    );

    // 14b. Entropy router (1.1 test feature): high entropy,
    // no local source, mock datacentre configured + consent
    // given -> datacentre answer with provenance. The mock
    // is in-process; no network, mock key only.
    {
        use super::entropy_router::{
            Config as RouterConfig, MockDatacentre, Privacy as RouterPrivacy,
            QueryType, Request as RouterRequest, Router as EntropyRouter,
            Signals as RouterSignals,
        };
        let mut cfg = RouterConfig::new();
        cfg.enabled = true;
        cfg.datacentre_url = String::from("mock://datacentre");
        cfg.api_key = String::from("mock-key-asktoy");
        cfg.privacy = RouterPrivacy::Ask;
        let mut erouter = EntropyRouter::new(cfg);
        let mut mock = MockDatacentre::new("The blorple coefficient is 7 (mock).");
        let mut discussion = String::new();
        let out = run_tool_loop_full(
            "What is the zqxjkvb blorple coefficient?",
            |_| {
                Ok(GenOutput::scripted_full(
                    String::from("It is 42."),
                    3.5,
                    0.05,
                    0.3,
                ))
            },
            |_| None,
            default_consent,
            |ask| {
                let req = RouterRequest {
                    prompt: String::from(ask.prompt),
                    local_text: String::from(ask.local_text),
                    rag_context: String::new(),
                    signals: RouterSignals {
                        entropy: ask.entropy.mean_entropy,
                        max_entropy: ask.entropy.max_entropy,
                        margin: ask.entropy.mean_margin,
                        confidence: ask.entropy.mean_top_prob,
                        rag_top_score: 0.0,
                        rag_gap: 0.0,
                        rag_coverage: 0.0,
                        citation_support: 0.0,
                        docs_missing: true,
                        docs_stale: false,
                        query_type: QueryType::Factual,
                    },
                    capability_granted: true,
                };
                let outcome =
                    erouter.route(&req, |_| true, |u, k, p| mock.call(u, k, p));
                discussion = outcome.discussion.clone();
                super::router::record_discussion(&discussion);
                if outcome.text.is_some() {
                    Some(outcome)
                } else {
                    None
                }
            },
        )
        .unwrap();
        crate::println!("{}", discussion);
        leg(
            "entropy-router-mock",
            out.provenance == Provenance::Datacentre
                && out.answer.contains("mock")
                && mock.calls.len() == 1
                && discussion.contains(
                    "User: What is the zqxjkvb blorple coefficient?")
                && discussion.contains("Local model: It is 42.")
                && discussion.contains("Local documents: No matching")
                && discussion.contains(
                    "Remote model: The blorple coefficient is 7 (mock).")
                && discussion.contains("Consent: you said yes")
                && !discussion.contains('{')
                && !discussion.contains('}')
                && !discussion.contains("rag_context")
                && !discussion.contains("local_draft")
                && !discussion.contains("mock-key-asktoy"),
            &out.answer,
        );
    }

    // 15-22. Agent-framework completion (Beta 1.01 slice 5a):
    // registry tools through the real dispatch. Fixture file
    // under /HOME for the confined read/list legs.
    let _ = crate::fs::boot_disk::create_dir("/HOME");
    let fixture_ok = crate::fs::boot_disk::write_file(
        "/HOME/README.TXT",
        b"asktoy readme contents\n",
    );
    let call = |name: &str, args: &str| tools::ToolCall {
        name: String::from(name),
        arguments: String::from(args),
    };

    // 15. get_time through the loop: result fed back, answer
    // uses it.
    let mut step = 0usize;
    let out = run_tool_loop("what time is it?", |fb| {
        step = step.saturating_add(1);
        if step == 1 {
            Ok(GenOutput::scripted(
                String::from("<tool_call>{\"name\": \"get_time\", \"arguments\": {}}</tool_call>"),
                0.2,
            ))
        } else {
            Ok(GenOutput::scripted(
                format!("It is {}.", fb.unwrap_or("").trim()),
                0.2,
            ))
        }
    })
    .unwrap();
    leg(
        "tool-get-time",
        out.generations == 2
            && out.answer.contains('-')
            && out.answer.contains(':')
            && !out.answer.contains("error"),
        &out.answer,
    );

    // 16. list_files confined: /HOME lists the fixture, an
    // escape attempt errors with no listing.
    let listed = tools::dispatch(&call("list_files", "{\"path\": \"/HOME\"}"));
    let escaped = tools::dispatch(&call("list_files", "{\"path\": \"../\"}"));
    leg(
        "tool-list-files",
        fixture_ok
            && listed.to_lowercase().contains("readme.txt")
            && escaped.starts_with("error:")
            && escaped.contains("confined to /HOME"),
        &listed.replace('\n', "; "),
    );

    // 17. read_file confined + capped: fixture reads back,
    // absolute escape and .. escape both error.
    let read = tools::dispatch(&call(
        "read_file",
        "{\"path\": \"/HOME/README.TXT\"}",
    ));
    let read_escape = tools::dispatch(&call(
        "read_file",
        "{\"path\": \"/etc/passwd\"}",
    ));
    let read_dotdot = tools::dispatch(&call(
        "read_file",
        "{\"path\": \"../TODO.TXT\"}",
    ));
    leg(
        "tool-read-confined",
        read.contains("asktoy readme contents")
            && read_escape.contains("confined to /HOME")
            && read_dotdot.contains("confined to /HOME"),
        &read,
    );

    // 18. search_knowledge hit and miss against the local store.
    let hit = tools::dispatch(&call(
        "search_knowledge",
        "{\"query\": \"Aberystwyth cliff railway\"}",
    ));
    let miss = tools::dispatch(&call(
        "search_knowledge",
        "{\"query\": \"zqxjkvb blorple\"}",
    ));
    leg(
        "tool-search-knowledge",
        hit.contains("Cliff") && miss.contains("No local knowledge"),
        &hit.chars().take(80).collect::<String>(),
    );

    // 19. system_info.
    let info = tools::dispatch(&call("system_info", "{}"));
    leg(
        "tool-system-info",
        info.contains("LenaOS") && info.contains("heap pressure"),
        &info,
    );

    // 20. write_note consent denied (default loop policy):
    // error fed back, model answers, and nothing was written.
    let _ = crate::fs::boot_disk::delete_file("/HOME/NOTES/DENIED.TXT");
    let mut step = 0usize;
    let out = run_tool_loop("save a note", |fb| {
        step = step.saturating_add(1);
        if step == 1 {
            Ok(GenOutput::scripted(
                String::from("<tool_call>{\"name\": \"write_note\", \"arguments\": {\"name\": \"denied\", \"text\": \"must not land\"}}</tool_call>"),
                0.2,
            ))
        } else {
            Ok(GenOutput::scripted(
                format!("Tool said: {}", fb.unwrap_or("").trim()),
                0.2,
            ))
        }
    })
    .unwrap();
    leg(
        "tool-write-note-denied",
        out.answer.contains("user declined write_note")
            && crate::fs::boot_disk::read_file("/HOME/NOTES/DENIED.TXT").is_none(),
        &out.answer,
    );

    // 21. write_note consent granted: templated confirmation,
    // note saved with its text.
    let out = run_tool_loop_with_consent(
        "save a note",
        |_| {
            Ok(GenOutput::scripted(
                String::from("<tool_call>{\"name\": \"write_note\", \"arguments\": {\"name\": \"asktoy\", \"text\": \"granted note text\"}}</tool_call>"),
                0.2,
            ))
        },
        |q| knowledge::lookup_chain(q),
        |_, _| true,
    )
    .unwrap();
    let saved = crate::fs::boot_disk::read_file("/HOME/NOTES/ASKTOY.TXT")
        .map(|d| String::from(core::str::from_utf8(&d).unwrap_or("")))
        .unwrap_or_default();
    leg(
        "tool-write-note-granted",
        out.generations == 1
            && out.answer.contains("Saved note ASKTOY.TXT")
            && saved.contains("granted note text"),
        &out.answer,
    );

    // 22. Registry consistency: every registered tool is
    // advertised in the terse prompt, mutation flags agree with
    // is_mutation, and the mutation set is exactly the three
    // state-changing tools.
    let registry_ok = tools::TOOLS.len() == 9
        && tools::TOOLS.iter().all(|t| {
            tools::TOOLS_SYSTEM_TERSE.contains(t.name)
                && tools::is_mutation(t.name) == t.mutation
                && tools::tool_spec(t.name).is_some()
        })
        && tools::TOOLS.iter().filter(|t| t.mutation).count() == 3
        && !tools::is_mutation("get_time")
        && tools::is_mutation("write_note");
    leg(
        "tool-registry",
        registry_ok,
        &format!("{} tools registered", tools::TOOLS.len()),
    );

    crate::println!("[ai] asktoy done: {}/{} PASS", pass, total);
}

/// `ai dotbench [model.gguf]`: scalar-vs-SIMD dot and
/// dequant-dot correctness + speed on synthetic rows, and (with a
/// model) batched-vs-single prefill correctness + speed.
pub fn cmd_dotbench(rest: &str) {
    use super::dequant::{dequant_dot_multiacc, dequant_dot_scalar, dequant_dot_xsums};
    use super::matmul::{dot, dot_scalar};
    use super::transformer::xorshift64;

    let mut rng: u64 = 0x123456789ABCDEF;
    let mut rand_f32 = move || {
        let v = xorshift64(&mut rng);
        ((v >> 40) as f32 / 16777216.0) * 2.0 - 1.0
    };

    // Plain dot, n=896 (0.5B hidden size).
    let n = 896usize;
    let a: Vec<f32> = (0..n).map(|_| rand_f32()).collect();
    let b: Vec<f32> = (0..n).map(|_| rand_f32()).collect();
    let iters = 20000usize;
    let t0 = ticks();
    let mut acc_s = 0.0f32;
    for _ in 0..iters {
        acc_s = acc_add(acc_s, dot_scalar(core::hint::black_box(&a), core::hint::black_box(&b)));
    }
    let ms_s = ticks().saturating_sub(t0).max(1);
    let t0 = ticks();
    let mut acc_v = 0.0f32;
    for _ in 0..iters {
        acc_v = acc_add(acc_v, dot(core::hint::black_box(&a), core::hint::black_box(&b)));
    }
    let ms_v = ticks().saturating_sub(t0).max(1);
    crate::println!(
        "[ai] dotbench dot n={} iters={}: scalar {} ms ({:.1} Melem/s), simd {} ms ({:.1} Melem/s), speedup {:.2}x, diff {:.9}",
        n,
        iters,
        ms_s,
        melem_per_sec(n.saturating_mul(iters), ms_s),
        ms_v,
        melem_per_sec(n.saturating_mul(iters), ms_v),
        ratio_ms(ms_s, ms_v),
        diff_per_iter(acc_s, acc_v, iters)
    );

    // Dequant-dot per type. Scale bytes set to f16(0.01)=0x211F
    // (little-endian 1F 21) so values stay sane; other bytes
    // pseudo-random.
    for (ty, name, cols, bb) in [
        (6u32, "Q5_0", 896usize, 22usize),
        (8, "Q8_0", 896, 34),
        (2, "Q4_0", 896, 18),
        (12, "Q4_K", 1024, 144),
        (14, "Q6_K", 1024, 210),
    ] {
        let be = if cols == 1024 { 256 } else { 32 };
        let row_bytes = (cols / be).saturating_mul(bb);
        let mut data: Vec<u8> = (0..row_bytes)
            .map(|_| u8::try_from(xorshift64(&mut rng) >> 56).unwrap_or(0))
            .collect();
        for blk in 0..cols / be {
            // Guarded writes (round 33 fix): off+209 is
            // inside the row on reachable shapes; get_mut
            // states it without an in-bounds goal.
            let off = blk.saturating_mul(bb);
            let mut set = |idx: usize, val: u8| {
                if let Some(slot) = data.get_mut(off.saturating_add(idx)) {
                    *slot = val;
                }
            };
            match ty {
                14 => {
                    // scales (i8) at 192..208, d last.
                    for i in 0..16 {
                        set(192usize.saturating_add(i), 4);
                    }
                    set(208, 0x1F);
                    set(209, 0x21);
                }
                12 => {
                    set(0, 0x1F);
                    set(1, 0x21);
                    set(2, 0x1F);
                    set(3, 0x21);
                }
                _ => {
                    set(0, 0x1F);
                    set(1, 0x21);
                }
            }
        }
        let x: Vec<f32> = (0..cols).map(|_| rand_f32()).collect();
        let xsums: Vec<f32> = x
            .chunks_exact(32)
            .map(|c| super::matmul::sum_f32(c))
            .collect();
        let iters = 10000usize;
        let t0 = ticks();
        let mut acc_s = 0.0f32;
        for _ in 0..iters {
            acc_s = acc_add(acc_s, dequant_dot_scalar(ty, core::hint::black_box(&data), &x).unwrap_or(0.0));
        }
        let ms_s = ticks().saturating_sub(t0).max(1);
        let t0 = ticks();
        let mut acc_v = 0.0f32;
        for _ in 0..iters {
            acc_v = acc_add(acc_v, dequant_dot_xsums(ty, core::hint::black_box(&data), &x, &xsums)
                .unwrap_or(0.0));
        }
        let ms_v = ticks().saturating_sub(t0).max(1);
        let t0 = ticks();
        let mut acc_m = 0.0f32;
        for _ in 0..iters {
            acc_m = acc_add(acc_m, dequant_dot_multiacc(ty, core::hint::black_box(&data), &x, &xsums)
                .unwrap_or(0.0));
        }
        let ms_m = ticks().saturating_sub(t0).max(1);
        crate::println!(
            "[ai] dotbench {} cols={} iters={}: scalar {} ms ({:.1} Melem/s), dispatch {} ms ({:.1} Melem/s, {:.2}x), multiacc {} ms ({:.1} Melem/s, {:.2}x), diff {:.9}/{:.6}",
            name,
            cols,
            iters,
            ms_s,
            melem_per_sec(cols.saturating_mul(iters), ms_s),
            ms_v,
            melem_per_sec(cols.saturating_mul(iters), ms_v),
            ratio_ms(ms_s, ms_v),
            ms_m,
            melem_per_sec(cols.saturating_mul(iters), ms_m),
            ratio_ms(ms_s, ms_m),
            diff_per_iter(acc_s, acc_v, iters),
            diff_per_iter(acc_s, acc_m, iters)
        );
    }

    // Optional: batched vs single prefill on a real (toy/mid) model.
    let model_path = match rest.trim().strip_prefix("dotbench") {
        Some(a) if a.is_empty() || a.starts_with(|c: char| c.is_whitespace()) => {
            a.trim()
        }
        _ => "",
    };
    if !model_path.is_empty() {
        dotbench_batch(model_path);
    }
    crate::println!("[ai] dotbench done");
}

fn dotbench_batch(model_path: &str) {
    let mut stream = match GgufStream::open(model_path) {
        Ok(s) => s,
        Err(e) => {
            crate::println!("[ai] dotbench batch: open failed: {}", e);
            return;
        }
    };
    let model = match Model::from_parsed(&stream.parsed, 64) {
        Ok(m) => m,
        Err(e) => {
            crate::println!("[ai] dotbench batch: model failed: {}", e);
            return;
        }
    };
    let tokens: Vec<u32> = (0..16)
        .map(|i| u32::try_from(i % model.vocab.max(1)).unwrap_or(u32::MAX))
        .collect();
    let mut st = RunState::new(&model);
    // Single-token prefill.
    let t0 = ticks();
    for (pos, &id) in tokens.iter().enumerate() {
        let last = pos.saturating_add(1) == tokens.len();
        if let Err(e) = forward_logits(&mut stream, &model, &mut st, id as usize, pos, last) {
            crate::println!("[ai] dotbench batch: single forward failed: {}", e);
            return;
        }
    }
    let ms_single = ticks().saturating_sub(t0).max(1);
    let logits_single = st.logits.clone();
    // Batched prefill, same tokens/positions (KV overwritten).
    let t0 = ticks();
    if let Err(e) = prefill_ids(&mut stream, &model, &mut st, &tokens, 0) {
        crate::println!("[ai] dotbench batch: {}", e);
        return;
    }
    let ms_batch = ticks().saturating_sub(t0).max(1);
    let worst = logits_single
        .iter()
        .zip(st.logits.iter())
        .map(|(a, b)| {
            (bound_f32(*a, -4294967296.0, 4294967296.0)
                - bound_f32(*b, -4294967296.0, 4294967296.0))
            .abs()
        })
        .fold(0.0f32, f32::max);
    crate::println!(
        "[ai] dotbench prefill16 {}: single {} ms ({:.2} tok/s), batched {} ms ({:.2} tok/s), speedup {:.2}x, logits worst diff {:.9}, argmax {} vs {}",
        model_path,
        ms_single,
        rate_per_sec(16, ms_single),
        ms_batch,
        rate_per_sec(16, ms_batch),
        ratio_ms(ms_single, ms_batch),
        worst,
        argmax(&logits_single),
        argmax(&st.logits)
    );
}
