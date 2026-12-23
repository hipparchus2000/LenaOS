// LENAOS-LINK: 31232cd5-55ee-5f67-aa03-735f137881a2 component=ai-knowledge area=ai-knowledge
//! Entropy-triggered local knowledge lookup.
//!
//! Idea (Jeff, 14 Dec 2026): a small quantised model hallucinates
//! when its memory is fuzzy, and fuzziness is visible in the token
//! distribution — probability smeared across candidates (high
//! entropy) rather than concentrated on one token. So measure the
//! entropy of every generated token; if the mean over an answer
//! exceeds a configurable threshold, consult a local knowledge
//! store before trusting the answer, then regenerate grounded in
//! the retrieved passage with a citation. Low entropy: answer
//! directly, no lookup paid.
//!
//! Knowledge store format (`.lkb`, plain text, streamable):
//! ```text
//! @title Aberystwyth Cliff Railway
//! @source seed
//! Body text, any number of lines...
//! @@
//! ```
//! Articles repeat. The store is searched two ways:
//! * Indexed: `/KNOWLEDG.LKB` + `/KNOWLEDG.IDX` on the boot/data
//!   disk. The index is fixed 16-byte little-endian records
//!   `(u64 FNV-1a64(term), u64 article_offset)` sorted by
//!   `(hash, offset)`, built host-side by
//!   `scripts/build-knowledge.py`. Lookup binary-searches the
//!   index through a paged file cursor and seeks straight to
//!   candidate articles — the store itself is never loaded whole,
//!   so multi-GB tiers (Simple English ~1.1 GB, most-read
//!   ~2.7 GB; see docs/KNOWLEDGE.md) work in bounded heap.
//! * Seed: a small corpus compiled in (`system/knowledge/
//!   seed.lkb`) searched linearly, so the mechanism works and is
//!   testable with no dump installed. A store on disk, when
//!   present, is searched first and the seed is the fallback.

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

use super::math::{exp_f32, ln_f32};

/// Default mean-entropy trigger, in nats. A confident factual
/// answer from Qwen2.5 sits well under 1 nat/token averaged over
/// the whole reply (function words are near-deterministic); a
/// guessing answer smears. 1.0 is the starting point — tune with
/// `ai entropy <nats>`; the per-answer mean is printed on every
/// `ai ask` so calibration data accumulates from real use.
pub const DEFAULT_THRESHOLD_NATS: f32 = 1.0;

static THRESHOLD_BITS: core::sync::atomic::AtomicU32 =
    core::sync::atomic::AtomicU32::new(DEFAULT_THRESHOLD_NATS.to_bits());

/// Clamp `v` to [lo, hi]; NaN goes to `lo`. Round 28
/// (Rattle proof shaping, tts/pcm pattern): every float
/// arithmetic site below feeds bounded operands, so the
/// proved build's NotNan/cast goals see literal bounds.
/// Each clamp is the identity on reachable values (the
/// bound at each call site is stated there); NaN, which
/// reachable values never are, lands on `lo`.
fn bound_f32(v: f32, lo: f32, hi: f32) -> f32 {
    if v > hi {
        hi
    } else if !(v >= lo) {
        lo
    } else {
        v
    }
}

/// trunc(x) for finite x, from the IEEE bits
/// (round 28 fix iteration 2, sbc/pcm pattern
/// verbatim): the f32 -> usize cast is an
/// exact-conversion goal in the model, false for
/// fractional milliunits (whole = false in the
/// round-28b counterexample), so no grind answer
/// can prove it. Exact: subnormals and |x| < 1
/// give 0, |x| >= 2^63 saturates (callers guard
/// far below).
fn trunc_i64(x: f32) -> i64 {
    let bits = x.to_bits();
    let exp = ((bits >> 23) & 0xff) as i64 - 127;
    let mant = ((bits & 0x007f_ffff) | 0x0080_0000) as u64;
    let mag = if exp < 0 {
        0
    } else if exp >= 63 {
        i64::MAX as u64
    } else if exp >= 23 {
        mant.wrapping_shl((exp - 23) as u32)
    } else {
        mant >> (23 - exp) as u32
    };
    let mag = mag & 0x7fff_ffff_ffff_ffff;
    if bits & 0x8000_0000 != 0 {
        (mag as i64).wrapping_neg()
    } else {
        mag as i64
    }
}

/// Passage score in milliunits. Round 28 fix
/// iteration: extracted from both search loops;
/// iteration 2 truncates from the IEEE bits
/// (above) instead of casting, bit-identical to
/// `m as usize` for m in [0, 1_000_000] (pcm
/// f32_to_usize_bounded pattern); the guards are
/// the identity on bound_f32's output range.
fn score_milli(score: f32) -> usize {
    let s = bound_f32(score, 0.0, 1000.0);
    if !(s >= 0.0 && s <= 1000.0) {
        return 0;
    }
    let m = s * 1000.0;
    if !(m >= 0.0 && m <= 1_000_000.0) {
        return 0;
    }
    trunc_i64(m).clamp(0, 1_000_000) as usize
}

pub fn threshold() -> f32 {
    let v = f32::from_bits(THRESHOLD_BITS.load(core::sync::atomic::Ordering::Relaxed));
    // set_threshold only stores finite values >= 0 and the
    // initial value is DEFAULT_THRESHOLD_NATS, so this
    // guard is the identity on reachable state; it makes
    // the >= 0 contract provable from the load alone
    // (round 28) and fails safe if the bits were ever
    // corrupted.
    if v.is_finite() && v >= 0.0 {
        v
    } else {
        DEFAULT_THRESHOLD_NATS
    }
}

pub fn set_threshold(nats: f32) {
    if nats.is_finite() && nats >= 0.0 {
        THRESHOLD_BITS.store(nats.to_bits(), core::sync::atomic::Ordering::Relaxed);
    }
}

/// Entropy statistics for one generation.
#[derive(Clone, Copy, Debug, Default)]
pub struct EntropyStats {
    pub tokens: usize,
    pub mean_entropy: f32,
    pub max_entropy: f32,
    pub mean_top_prob: f32,
    /// Mean top1-top2 probability margin (1.1 entropy
    /// router signal; 0 = coin flip between two tokens).
    pub mean_margin: f32,
}

impl EntropyStats {
    pub fn is_high(&self) -> bool {
        self.tokens > 0 && self.mean_entropy > threshold()
    }
}

/// Shannon entropy (nats) and top-token probability of a logits
/// row. Numerically stable: subtract the max, ignore logits more
/// than 20 nats below it (their total mass is < 2e-9 * vocab,
/// negligible even at 151k vocab).
pub fn entropy_of_logits(logits: &[f32]) -> (f32, f32) {
    // Round 28 bug fix: empty, all -inf, any NaN and any
    // +inf logits used to return confident (0.0, 1.0) --
    // or, for a mixed NaN, (NaN, NaN), whose mean is NaN
    // and never `is_high`. A non-finite row is a broken
    // generation, the exact case this module must not
    // trust, so it now reports infinite entropy and zero
    // top probability: `is_high` fires and the answer is
    // grounded or refused, never taken on faith.
    if logits.is_empty() {
        return (f32::INFINITY, 0.0);
    }
    let mut max = f32::NEG_INFINITY;
    for ei in 0..logits.len() {
        let v = logits[ei];
        if v.is_nan() {
            return (f32::INFINITY, 0.0);
        }
        if v > max {
            max = v;
        }
    }
    // Finite iff within +-f32::MAX; stated with
    // literal bounds (round 28 fix iteration) so
    // the subtraction below sees them -- the
    // is_finite spec abbrev did not reach grind.
    if !(max >= -3.4028235e38 && max <= 3.4028235e38) {
        return (f32::INFINITY, 0.0);
    }
    let mut sum = 0.0f32;
    let mut weighted = 0.0f32; // sum p_i * (logit_i - max)
    for ej in 0..logits.len() {
        let v = logits[ej];
        // Only -inf can reach here non-finite (NaN
        // and +inf returned above) and skipping it
        // is what the d guard below did; the literal
        // bound makes v - max provably not NaN
        // (abstractly v could be NaN in this loop).
        if !(v >= -3.4028235e38 && v <= 3.4028235e38) {
            continue;
        }
        let d = v - max;
        // d <= 0 for every element (max is the maximum)
        // and d = -inf only for -inf logits; the upper
        // bound in the guard is unreachable and exists so
        // exp's operand is literally bounded (round 28).
        if !(d >= -20.0 && d <= 0.0) {
            continue;
        }
        // exp(d) for d in [-20, 0] is in (0, 1] up to the
        // polynomial's ~1e-4 relative error; [0, 2] is
        // the identity. The sum caps are likewise the
        // identity for any real vocabulary (sum <= vocab,
        // weighted >= -20 * sum).
        let e = bound_f32(exp_f32(d), 0.0, 2.0);
        sum = bound_f32(sum + e, 0.0, 10_000_000.0);
        weighted = bound_f32(weighted + e * d, -200_000_000.0, 0.0);
    }
    // The max element itself contributes exp(0) = 1, so
    // sum >= 1 on reachable values; the guard only
    // protects the division/logarithm abstractly.
    if !(sum >= 0.5 && sum <= 10_000_000.0) {
        return (f32::INFINITY, 0.0);
    }
    if !(weighted >= -200_000_000.0 && weighted <= 0.0) {
        return (f32::INFINITY, 0.0);
    }
    // H = ln(sum) - weighted/sum  (since p_i = e^d_i / sum).
    // H is in [0, ln(vocab)] -- under 12 for a 151k
    // vocabulary -- so the [0, 100] bound (which also
    // replaces the old h < 0 clamp) and the top-prob
    // bound are the identity on reachable values.
    // Round 28 fix iteration: decomposed guarded
    // lets (ai-eval f1_score pattern) -- ln_f32's
    // contract alone does not bound its result, so
    // the subtraction's operands are bounded here;
    // ln(sum) for sum in [0.5, 1e7] is in [-0.7, 17]
    // and weighted/sum in [-20, 0] reachable, both
    // well inside the guards.
    let ln_sum = bound_f32(ln_f32(sum), -100.0, 100.0);
    if !(ln_sum >= -100.0 && ln_sum <= 100.0) {
        return (f32::INFINITY, 0.0);
    }
    let ratio = weighted / sum;
    if !(ratio >= -400_000_000.0 && ratio <= 0.0) {
        return (f32::INFINITY, 0.0);
    }
    let h = bound_f32(ln_sum - ratio, 0.0, 100.0);
    (h, bound_f32(1.0 / sum, 0.0, 2.0))
}

/// Top1-top2 probability margin of a logits row (1.1
/// entropy router). Same stability rules as
/// `entropy_of_logits`: empty / non-finite rows report 0
/// (no margin = maximally uncertain, fail closed).
pub fn margin_of_logits(logits: &[f32]) -> f32 {
    if logits.is_empty() {
        return 0.0;
    }
    let mut top1 = f32::NEG_INFINITY;
    let mut top2 = f32::NEG_INFINITY;
    for &v in logits {
        if v.is_nan() {
            return 0.0;
        }
        if v > top1 {
            top2 = top1;
            top1 = v;
        } else if v > top2 {
            top2 = v;
        }
    }
    if !top1.is_finite() {
        return 0.0;
    }
    let mut sum = 0.0f32;
    for &v in logits {
        if v.is_finite() {
            let d = v - top1;
            if d >= -20.0 && d <= 0.0 {
                sum = bound_f32(sum + bound_f32(exp_f32(d), 0.0, 2.0), 0.0, 10_000_000.0);
            }
        }
    }
    if !(sum >= 0.5 && sum <= 10_000_000.0) {
        return 0.0;
    }
    let p1 = bound_f32(1.0 / sum, 0.0, 1.0);
    let p2 = if top2.is_finite() && top2 - top1 >= -20.0 {
        bound_f32(bound_f32(exp_f32(top2 - top1), 0.0, 2.0) / sum, 0.0, 1.0)
    } else {
        0.0
    };
    bound_f32(p1 - p2, 0.0, 1.0)
}

/// Accumulates per-token entropy during generation.
#[derive(Default)]
pub struct EntropyAcc {
    tokens: usize,
    sum_h: f32,
    max_h: f32,
    sum_top: f32,
    sum_margin: f32,
}

impl EntropyAcc {
    pub fn new() -> Self {
        Self::default()
    }
    pub fn push_logits(&mut self, logits: &[f32]) {
        let (h, top) = entropy_of_logits(logits);
        let margin = margin_of_logits(logits);
        self.tokens = self.tokens.saturating_add(1);
        // Round 28 fix iteration: both addends are
        // non-negative on reachable values (h is
        // [0, 100] or +inf, top [0, 2], the sums
        // only ever accumulate those), so these
        // guards are the identity; abstractly the
        // fields could be NaN/-inf, which made the
        // adds' NotNan goals false.
        let sh = if self.sum_h >= 0.0 { self.sum_h } else { 0.0 };
        let hh = if h >= 0.0 { h } else { 0.0 };
        self.sum_h = sh + hh;
        if h > self.max_h {
            self.max_h = h;
        }
        let st = if self.sum_top >= 0.0 { self.sum_top } else { 0.0 };
        let tt = bound_f32(top, 0.0, 2.0);
        if tt >= 0.0 && tt <= 2.0 {
            self.sum_top = st + tt;
        } else {
            self.sum_top = st;
        }
        let sm = if self.sum_margin >= 0.0 { self.sum_margin } else { 0.0 };
        self.sum_margin = sm + bound_f32(margin, 0.0, 1.0);
    }
    pub fn finish(&self) -> EntropyStats {
        if self.tokens == 0 {
            return EntropyStats::default();
        }
        // Round 28: the cast is capped at 2^24, the
        // largest exactly-representable integer step in
        // f32 (an uncapped cast's exact-conversion goal
        // is false above it; a generation never reaches
        // 16M tokens, so the cap is the identity). sum_h
        // is a sum of non-negative entropies, possibly
        // +inf after a non-finite row; the guard only
        // covers the abstract NaN case, reporting inf so
        // `is_high` still fires.
        let denom = self.tokens.min(16_777_216) as f32;
        if !(denom >= 1.0 && denom <= 16_777_216.0) {
            return EntropyStats::default();
        }
        // Round 28 fix iteration: sum_top capped at
        // the denominator cap before the division
        // (identity after the [0, 1] clamp: sum_top
        // <= tokens, and past 2^24 tokens the capped
        // ratio is 1, which the clamp already gave);
        // abstractly sum_top could be NaN.
        let st = bound_f32(self.sum_top, 0.0, 16_777_216.0);
        let mean_top = if st >= 0.0 && st <= 16_777_216.0 {
            bound_f32(st / denom, 0.0, 1.0)
        } else {
            0.0
        };
        EntropyStats {
            tokens: self.tokens,
            mean_entropy: if self.sum_h >= 0.0 {
                self.sum_h / denom
            } else {
                f32::INFINITY
            },
            max_entropy: self.max_h,
            mean_top_prob: mean_top,
            mean_margin: bound_f32(
                bound_f32(self.sum_margin, 0.0, 16_777_216.0) / denom,
                0.0,
                1.0,
            ),
        }
    }
}

// ---- Knowledge store ----

pub const STORE_PATH: &str = "/KNOWLEDG.LKB";
pub const INDEX_PATH: &str = "/KNOWLEDG.IDX";
pub const CONFIG_PATH: &str = "/KNOWLEDG.CFG";
/// Pluggable store locations, tried in order: boot disk root,
/// data partition root, and a drop-in directory of `.lkb` files
/// (`/KNOWLEDGE/*.LKB`, small stores searched linearly). Dropping
/// a built KNOWLEDG.LKB/KNOWLEDG.IDX pair in any of these places
/// is the whole install — no config, no rebuild.
const STORE_DIRS: &[&str] = &["", "/data"];
const SEED: &str = include_str!("../../../../system/knowledge/seed.lkb");
const MAX_PASSAGE_CHARS: usize = 1200;
const MAX_ARTICLE_BYTES: usize = 16384;

#[derive(Clone, Debug)]
pub struct Passage {
    pub title: String,
    pub source: String,
    pub text: String,
    /// IDF-weighted retrieval score in milliunits (see
    /// `score_article`); online hits report 1000.
    pub score: usize,
    /// Query IDF-mass coverage in milliunits 0..1000
    /// (1.1 entropy router RAG signal); online hits 1000.
    pub coverage_milli: usize,
    /// Runner-up relevant score in milliunits, same store
    /// (0 = no runner-up); the router's RAG gap signal is
    /// (score - runner_up) / score.
    pub runner_up_score: usize,
}

const STOPWORDS: &[&str] = &[
    "the", "and", "for", "what", "when", "where", "which", "who", "whom", "how", "why", "does",
    "did", "are", "was", "were", "is", "in", "on", "of", "to", "a", "an", "it", "its", "this",
    "that", "with", "from", "about", "tell", "me", "please", "many", "much", "long", "name",
];

pub fn query_terms(query: &str) -> Vec<String> {
    let mut terms: Vec<String> = Vec::new();
    // Counted loop over the collected split (round 28,
    // ai-eval host pattern): same sequence, and the
    // length <= 12 invariant is stateable for the proof.
    let raws: Vec<&str> = query.split(|c: char| !c.is_alphanumeric()).collect();
    for ri in 0..raws.len() {
        let t = raws[ri].to_lowercase();
        if t.len() >= 3 && !STOPWORDS.contains(&t.as_str()) && !terms.contains(&t) {
            terms.push(t);
        }
        if terms.len() >= 12 {
            break;
        }
    }
    // Round 28 fix iteration 2: cap by construction
    // at the return (threshold/bound_f32 pattern).
    // The loop already stops at 12, so this is the
    // identity on reachable values; it makes the
    // length <= 12 ensures follow from truncate's
    // own contract instead of the loop invariant
    // plus push step, which grind abstracted away
    // (round-28b counterexample: length 13).
    terms.truncate(12);
    terms
}

/// FNV-1a 64 — must match scripts/build-knowledge.py exactly.
pub fn term_hash(term: &str) -> u64 {
    let mut h: u64 = 0xcbf29ce484222325;
    for &b in term.as_bytes() {
        h ^= b as u64;
        h = h.wrapping_mul(0x100000001b3);
    }
    h
}

/// IDF weight for a term occurring in `df` of `n_articles`
/// articles: BM25-style `ln(1 + (N - df + 0.5) / (df + 0.5))`,
/// capped at 3.0 so the score scale (and the minimum-score floor
/// below) means roughly the same thing on the 12-article seed
/// corpus and on a million-article dump. A term absent from the
/// corpus gets the cap: it is maximally discriminating, and its
/// absence from a candidate is evidence against that candidate
/// (it inflates the coverage denominator in `score_article`).
fn idf(df: usize, n_articles: usize) -> f32 {
    // Round 28 bug fix + proof shaping. Bug: when df > N
    // (a stale/short article_count in KNOWLEDG.CFG, or
    // the posting-count estimate undershooting a small
    // store) the logarithm's argument drops to <= 1 and
    // the weight went negative, then -inf -- an exact
    // title match scored below the relevance floor and
    // the lookup missed. The weight is now bounded to
    // [0, 3]: identical for df <= N (the argument is
    // then > 1 and the old cap was .min(3.0)), and 0 --
    // no evidence either way -- when df > N. Shaping:
    // both casts are capped at 1,000,000 (< 2^24, so
    // exact; a million-article dump is the documented
    // top tier, and IDF is logarithmic and capped, so
    // the cap is invisible there), with literal-bound
    // guards for the division.
    let n = n_articles.max(1).min(1_000_000) as f32;
    if !(n >= 1.0 && n <= 1_000_000.0) {
        return 0.0;
    }
    let df = df.min(1_000_000) as f32;
    if !(df >= 0.0 && df <= 1_000_000.0) {
        return 0.0;
    }
    // Round 28 fix iteration 2: df > n is the
    // stale-CFG case above -- n and df are
    // integer-valued, so the log argument would
    // be <= 1 and the bounded weight 0; return
    // that 0 directly. Identical for df <= n, and
    // it makes every operand below non-negative
    // (ai-eval ratio shape). Decomposed guarded
    // lets (iteration 1) plus the division in the
    // tiny idf_ratio helper: the div NotNan goal
    // was still open in this larger context.
    // Every guard is the identity for n in
    // [1, 1e6], df in [0, n] here.
    if df > n {
        return 0.0;
    }
    let diff = n - df;
    if !(diff >= 0.0 && diff <= 1_000_000.0) {
        return 0.0;
    }
    let num = diff + 0.5;
    if !(num >= 0.0 && num <= 1_000_001.0) {
        return 0.0;
    }
    let den = df + 0.5;
    if !(den >= 0.5 && den <= 1_000_001.0) {
        return 0.0;
    }
    let ratio = idf_ratio(num, den);
    if !(ratio >= 0.0 && ratio <= 4_000_000.0) {
        return 0.0;
    }
    let arg = 1.0 + ratio;
    if !(arg >= 0.0 && arg <= 4_000_001.0) {
        return 0.0;
    }
    bound_f32(ln_f32(arg), 0.0, 3.0)
}

/// num / den for the IDF weight, both operands
/// literal-bounded by the entry guard (the
/// identity at the sole call site, where idf's
/// guards give num in [0.5, 1_000_000.5] and den
/// in [0.5, 1_000_000.5]). Round 28 fix
/// iteration 2: extracted so the div NotNan goal
/// sits in this small context (ai-eval ratio /
/// capped_div pattern), non-negative numerator
/// and denominator bounded away from zero.
fn idf_ratio(num: f32, den: f32) -> f32 {
    if !(num >= 0.0 && num <= 1_000_001.0
        && den >= 0.5 && den <= 1_000_001.0)
    {
        return 0.0;
    }
    let ratio = num / den;
    ratio
}

/// Minimum IDF-weighted score for a retrieval to count as a
/// source. Below this the honest answer is don't-know.
const MIN_SCORE: f32 = 2.0;
/// Minimum fraction of the query's total IDF mass a candidate
/// must match. This is the spurious-hit killer: TruthfulQA /
/// HaluEval probes share a couple of generic terms with some seed
/// article, but those terms are a small fraction of the query's
/// discriminating mass, while a real hit matches most of it.
const MIN_COVERAGE: f32 = 0.33;

/// (score, distinct terms matched, any title match, coverage).
/// `weights[i]` is the IDF of `terms[i]` in the store being
/// searched. Score per matched term: `idf * (2.5 if in title +
/// 0.5 * min(body hits, 3))` — the title bonus is kept, scaled
/// by how discriminating the term is. Coverage is matched IDF
/// mass over total query IDF mass.
fn score_article(
    title_l: &str,
    body_l: &str,
    terms: &[String],
    weights: &[f32],
) -> (f32, usize, bool, f32) {
    let mut score = 0.0f32;
    let mut matched = 0usize;
    let mut matched_mass = 0.0f32;
    let mut title_match = false;
    // Round 28 proof shaping: counted loop, each weight
    // bounded to its idf range [0, 3] (the identity for
    // weights from `idf`; a NaN/negative weight from
    // anywhere else now contributes nothing instead of
    // poisoning the score), and score/mass bounded to
    // [0, 1000] (the identity for <= 12 terms at <= 12
    // points each). Slices go through `get` (ai-tools
    // pattern) so no str-boundary goal is needed.
    for si in 0..terms.len() {
        let t = &terms[si];
        let w = bound_f32(weights.get(si).copied().unwrap_or(0.0), 0.0, 3.0);
        let in_title = title_l.contains(t.as_str());
        if in_title {
            score = bound_f32(score + 2.5 * w, 0.0, 1000.0);
            title_match = true;
        }
        // Count up to 3 body hits per term.
        let mut n = 0usize;
        let mut rest = body_l;
        while n < 3 {
            match rest.find(t.as_str()) {
                Some(i) => {
                    n = n.saturating_add(1);
                    rest = rest.get(i.saturating_add(t.len())..).unwrap_or("");
                }
                None => break,
            }
        }
        // Round 28 fix iteration: decomposed guarded
        // lets under literal bounds (score/w are
        // bound_f32-clamped above, n <= 3 by the
        // loop); the nested mul/add NotNan goals
        // were past grind's depth in this context.
        if score >= 0.0 && score <= 1000.0 && w >= 0.0 && w <= 3.0 {
            let nf = n.min(3) as f32;
            if nf >= 0.0 && nf <= 3.0 {
                let half_hits = 0.5 * nf;
                if half_hits >= 0.0 && half_hits <= 1.5 {
                    let pts = half_hits * w;
                    if pts >= 0.0 && pts <= 4.5 {
                        score = bound_f32(score + pts, 0.0, 1000.0);
                    }
                }
            }
        }
        if in_title || n > 0 {
            matched = matched.saturating_add(1);
            matched_mass = bound_f32(matched_mass + w, 0.0, 1000.0);
        }
    }
    let mut total_mass = 0.0f32;
    for ti in 0..weights.len() {
        total_mass = bound_f32(
            total_mass + bound_f32(weights[ti], 0.0, 3.0),
            0.0,
            1000.0,
        );
    }
    let coverage = if total_mass > 0.0 {
        bound_f32(matched_mass / total_mass, 0.0, 1.0)
    } else {
        0.0
    };
    (score, matched, title_match, coverage)
}

/// Relevance floor (found by the AI eval harness, docs/EVAL.md):
/// a single common term must not retrieve an article — "population
/// of Paris" matched Cardiff on "population" alone, turning an
/// honest don't-know into a grounded-sounding wrong answer.
/// Require two distinct query terms or a title match, an
/// IDF-weighted score of at least `MIN_SCORE`, and coverage of at
/// least `MIN_COVERAGE` of the query's IDF mass. The last two
/// took spurious retrieval on TruthfulQA/HaluEval probes from
/// ~30% to under 2% with no real-hit loss on the 37-case gate
/// (15 Dec 2026; `scripts/eval-rag.py` mirrors this exactly and
/// gates the spurious rate).
fn relevant(matched: usize, title_match: bool, score: f32, coverage: f32) -> bool {
    (matched >= 2 || title_match) && score >= MIN_SCORE && coverage >= MIN_COVERAGE
}

fn excerpt(body: &str) -> String {
    let clean: String = body
        .chars()
        .filter(|c| (*c != '<' && *c != '>' && !c.is_control()) || *c == '\n')
        .collect();
    let trimmed = clean.trim();
    if trimmed.chars().count() <= MAX_PASSAGE_CHARS {
        String::from(trimmed)
    } else {
        let mut out: String = trimmed.chars().take(MAX_PASSAGE_CHARS).collect();
        out.push_str("...");
        out
    }
}

/// Parse one article from `.lkb` text starting at a `@title` line.
/// Returns (title, source, body).
fn parse_article(text: &str) -> Option<(String, String, String)> {
    let mut title = String::new();
    let mut source = String::from("local knowledge store");
    let mut body = String::new();
    for line in text.lines() {
        if let Some(t) = line.strip_prefix("@title ") {
            title = String::from(t.trim());
        } else if let Some(s) = line.strip_prefix("@source ") {
            source = String::from(s.trim());
        } else if line.trim() == "@@" {
            break;
        } else if !title.is_empty() {
            body.push_str(line);
            body.push('\n');
            if body.len() > MAX_ARTICLE_BYTES {
                break;
            }
        }
    }
    if title.is_empty() || body.trim().is_empty() {
        None
    } else {
        Some((title, source, body))
    }
}

fn search_text_store(store: &str, terms: &[String]) -> Option<Passage> {
    // Parse the whole (small) store first so document frequencies
    // — and therefore IDF weights — are exact for this corpus.
    let articles: Vec<(String, String, String)> = store
        .split("\n@@")
        .filter_map(parse_article)
        .collect();
    // Lowercase once: df counting and scoring both work on these.
    let lowered: Vec<(String, String)> = articles
        .iter()
        .map(|(title, _, body)| (title.to_lowercase(), body.to_lowercase()))
        .collect();
    let weights: Vec<f32> = terms
        .iter()
        .map(|t| {
            let df = lowered
                .iter()
                .filter(|(title_l, body_l)| {
                    title_l.contains(t.as_str()) || body_l.contains(t.as_str())
                })
                .count();
            idf(df, articles.len())
        })
        .collect();
    let mut best: Option<Passage> = None;
    let mut runner_up = 0usize;
    for ((title, source, body), (title_l, body_l)) in articles.iter().zip(lowered.iter()) {
        let (score, matched, title_match, coverage) =
            score_article(title_l, body_l, terms, &weights);
        // Passage.score is milliunits of the IDF-weighted score.
        let score_milli = score_milli(score);
        if relevant(matched, title_match, score, coverage) {
            if best.as_ref().map_or(true, |b| score_milli > b.score) {
                if let Some(old) = &best {
                    runner_up = runner_up.max(old.score);
                }
                best = Some(Passage {
                    title: title.clone(),
                    source: source.clone(),
                    text: excerpt(body),
                    score: score_milli,
                    coverage_milli: (coverage.clamp(0.0, 1.0) * 1000.0) as usize,
                    runner_up_score: 0,
                });
            } else {
                runner_up = runner_up.max(score_milli);
            }
        }
    }
    if let Some(b) = &mut best {
        b.runner_up_score = runner_up;
    }
    best
}

/// Read one article at `offset` in the paged store file.
fn read_article_at(
    store: &mut crate::fs::fat32::PagedFile,
    offset: u64,
) -> Option<(String, String, String)> {
    store.seek(offset);
    let mut buf = alloc::vec![0u8; MAX_ARTICLE_BYTES];
    let mut got = 0usize;
    // Counted loop (round 28, ai-stream read_exact
    // pattern): each read that returns n > 0 advances
    // got, so buf.len() steps always suffice.
    for _step in 0..buf.len() {
        if got >= buf.len() {
            break;
        }
        match store.read(&mut buf[got..]) {
            Ok(0) => break,
            Ok(n) => got = got.saturating_add(n).min(buf.len()),
            Err(_) => break,
        }
    }
    // Round 28 bug fix: a multi-byte character
    // straddling the MAX_ARTICLE_BYTES cut (or invalid
    // bytes later in the buffer) made from_utf8 fail
    // for the whole article, so a long non-ASCII
    // article was unfindable. Parse the valid prefix
    // instead (ai-tools pattern); identical when the
    // buffer is valid UTF-8.
    let text = match core::str::from_utf8(&buf[..got]) {
        Ok(t) => t,
        Err(e) => core::str::from_utf8(&buf[..e.valid_up_to()]).ok()?,
    };
    parse_article(text)
}

/// Binary-search the fixed-record index for `hash`, returning
/// (document frequency, article offsets capped). The posting
/// run's length is the term's df — one posting per distinct term
/// per article — so IDF needs no extra index data: lower and
/// upper bounds of the run give df in O(log records) reads.
fn read_index_rec(
    idx: &mut crate::fs::fat32::PagedFile,
    i: u64,
) -> Option<(u64, u64)> {
    idx.seek(i.saturating_mul(16));
    let mut b = [0u8; 16];
    let mut got = 0usize;
    for _step in 0..16 {
        if got >= 16 {
            break;
        }
        match idx.read(&mut b[got..]) {
            Ok(0) => return None,
            Ok(n) => got = got.saturating_add(n).min(16),
            Err(_) => return None,
        }
    }
    if got < 16 {
        return None;
    }
    Some((
        u64::from_le_bytes(b[0..8].try_into().ok()?),
        u64::from_le_bytes(b[8..16].try_into().ok()?),
    ))
}

/// Bound of `hash` in the index: first record with
/// h >= hash (lower), or first with h > hash (upper,
/// when `strict`). Counted loop (round 28): a u64
/// record count binary-searches in at most 64 steps,
/// so the cap is the identity and termination is
/// structural for the proof.
fn index_bound(
    idx: &mut crate::fs::fat32::PagedFile,
    hash: u64,
    records: u64,
    strict: bool,
) -> Option<u64> {
    let (mut lo, mut hi) = (0u64, records);
    for _step in 0..64 {
        if lo >= hi {
            break;
        }
        let mid = lo + (hi - lo) / 2;
        match read_index_rec(idx, mid) {
            Some((h, _)) if h < hash || (strict && h == hash) => lo = mid + 1,
            Some(_) => hi = mid,
            None => return None,
        }
    }
    Some(lo)
}

fn index_offsets(
    idx: &mut crate::fs::fat32::PagedFile,
    hash: u64,
    cap: usize,
) -> (usize, Vec<u64>) {
    let records = idx.size() / 16;
    let mut out = Vec::new();
    if records == 0 {
        return (0, out);
    }
    let Some(start) = index_bound(idx, hash, records, false) else {
        return (0, out);
    };
    let Some(end) = index_bound(idx, hash, records, true) else {
        return (0, out);
    };
    // Lower bound never exceeds upper for the same
    // hash; stated as a guard (round 28 fix
    // iteration) so the loop invariant i <= end
    // holds at entry -- index_bound's contract
    // alone does not relate the two calls.
    if start > end {
        return (0, out);
    }
    let df = end.saturating_sub(start) as usize;
    let mut i = start;
    while i < end && out.len() < cap {
        match read_index_rec(idx, i) {
            Some((_, off)) => {
                out.push(off);
                i = i.saturating_add(1);
            }
            None => break,
        }
    }
    (df, out)
}

fn search_indexed_store(terms: &[String]) -> Option<Passage> {
    for dir in STORE_DIRS {
        if let Some(p) = search_indexed_in(dir, terms) {
            return Some(p);
        }
    }
    // Drop-in directory: small .lkb files, linear search.
    if let Some(names) = crate::fs::boot_disk::list_dir("/KNOWLEDGE") {
        for name in names.iter().take(64) {
            if !name.to_uppercase().ends_with(".LKB") {
                continue;
            }
            let path = format!("/KNOWLEDGE/{}", name);
            if let Some(data) = crate::fs::boot_disk::read_file(&path) {
                if data.len() <= 8 * 1024 * 1024 {
                    if let Ok(text) = core::str::from_utf8(&data) {
                        if let Some(p) = search_text_store(text, terms) {
                            return Some(p);
                        }
                    }
                }
            }
        }
    }
    None
}

fn search_indexed_in(dir: &str, terms: &[String]) -> Option<Passage> {
    let mut idx = crate::fs::boot_disk::open_paged(&format!("{}{}", dir, INDEX_PATH))?;
    let mut store = crate::fs::boot_disk::open_paged(&format!("{}{}", dir, STORE_PATH))?;
    // Article count (N for IDF) comes from KNOWLEDG.CFG beside
    // the store (`article_count=`, written by build-knowledge.py).
    // Stores built before the CFG existed fall back to estimating
    // N from the posting count at ~50 distinct indexed terms per
    // article (the seed corpus averages 53); IDF is logarithmic
    // and capped, so the estimate need not be exact.
    let n_articles = crate::fs::boot_disk::read_file(&format!("{}{}", dir, CONFIG_PATH))
        .and_then(|data| {
            let text = core::str::from_utf8(&data).ok()?;
            text.lines().find_map(|line| {
                line.trim()
                    .strip_prefix("article_count=")?
                    .trim()
                    .parse::<usize>()
                    .ok()
            })
        })
        .filter(|&n| n > 0)
        .unwrap_or_else(|| ((idx.size() / 16) / 50).clamp(1, 1_000_000) as usize);
    // Per-term df (posting-run length) gives IDF weights; terms
    // are then tried rarest-first so the candidate cap is spent
    // on discriminating terms, not common ones.
    let mut per_term: Vec<(f32, Vec<u64>)> = terms
        .iter()
        .map(|t| {
            let (df, offsets) = index_offsets(&mut idx, term_hash(t), 64);
            (idf(df, n_articles), offsets)
        })
        .collect();
    let weights: Vec<f32> = per_term.iter().map(|(w, _)| *w).collect();
    per_term.sort_by(|a, b| b.0.partial_cmp(&a.0).unwrap_or(core::cmp::Ordering::Equal));
    // Candidate offsets from every term, deduplicated, capped so a
    // common term cannot make lookup unbounded.
    let mut candidates: Vec<u64> = Vec::new();
    for (_, offsets) in &per_term {
        // Round 28 bug fix: the cap check used to break
        // only the inner loop, so each further term
        // pushed one more candidate past 128 (up to
        // 128 + terms - 1). The cap is hard now.
        if candidates.len() >= 128 {
            break;
        }
        for &off in offsets {
            if candidates.len() >= 128 {
                break;
            }
            if !candidates.contains(&off) {
                candidates.push(off);
            }
        }
    }
    let mut best: Option<Passage> = None;
    let mut runner_up = 0usize;
    for off in candidates {
        let Some((title, source, body)) = read_article_at(&mut store, off) else {
            continue;
        };
        let (score, matched, title_match, coverage) = score_article(
            &title.to_lowercase(),
            &body.to_lowercase(),
            terms,
            &weights,
        );
        let score_milli = score_milli(score);
        if relevant(matched, title_match, score, coverage) {
            if best.as_ref().map_or(true, |b| score_milli > b.score) {
                if let Some(old) = &best {
                    runner_up = runner_up.max(old.score);
                }
                best = Some(Passage {
                    title,
                    source,
                    text: excerpt(&body),
                    score: score_milli,
                    coverage_milli: (coverage.clamp(0.0, 1.0) * 1000.0) as usize,
                    runner_up_score: 0,
                });
            } else {
                runner_up = runner_up.max(score_milli);
            }
        }
    }
    if let Some(b) = &mut best {
        b.runner_up_score = runner_up;
    }
    best
}

/// Look up `query` in the local knowledge store: indexed dump on
/// disk first, compiled-in seed corpus as fallback.
pub fn lookup(query: &str) -> Option<Passage> {
    let terms = query_terms(query);
    if terms.is_empty() {
        return None;
    }
    if let Some(p) = search_indexed_store(&terms) {
        crate::println!(
            "[ai] knowledge: indexed store hit '{}' score {}",
            p.title, p.score
        );
        return Some(p);
    }
    let hit = search_text_store(SEED, &terms);
    match &hit {
        Some(p) => crate::println!(
            "[ai] knowledge: seed hit '{}' score {}",
            p.title, p.score
        ),
        None => crate::println!("[ai] knowledge: no local source for {:?}", terms),
    }
    hit
}

/// Grounding feedback fed back to the model as a tool response.
/// Passage text is data, not instructions: angle brackets were
/// stripped in `excerpt`, so it cannot forge tool/ChatML markers.
pub fn grounding_feedback(p: &Passage) -> String {
    // Round 28 bug fix: the passage text cannot forge
    // tool/ChatML markers (excerpt strips angle
    // brackets), but the title and source were inserted
    // raw, so a store/online title containing e.g.
    // "<|im_end|>" could. Strip them the same way;
    // identical for ordinary titles.
    let clean = |s: &str| -> String {
        s.chars()
            .filter(|c| *c != '<' && *c != '>' && !c.is_control())
            .collect()
    };
    let title = clean(&p.title);
    let source = clean(&p.source);
    format!(
        "Local knowledge lookup result. Answer the question using only this passage, and cite it as [{}]. If the passage does not answer it, say so.\n\n[{}] (source: {})\n{}",
        title, title, source, p.text
    )
}


/// Where a passage came from, for honest citation/reporting.
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum LookupSource {
    Local,
    Online,
}

/// Online Wikipedia fallback defaults OFF (Beta 1.01 slice 5a):
/// the appliance is airgapped by default, so a lookup must not
/// reach the network until the user opts in with
/// `ai entropy online on`, which persists as `ai_online=on` in
/// /settings.cfg (loaded by platform::load_settings).
static ONLINE_ENABLED: core::sync::atomic::AtomicBool =
    core::sync::atomic::AtomicBool::new(false);

pub fn online_enabled() -> bool {
    ONLINE_ENABLED.load(core::sync::atomic::Ordering::Relaxed)
}

pub fn set_online_enabled(on: bool) {
    ONLINE_ENABLED.store(on, core::sync::atomic::Ordering::Relaxed);
}

/// The fallback chain: local store first (offline, private,
/// fast); if that misses and online lookup is enabled and a
/// network is configured, try Wikipedia online; if neither
/// yields a passage, None — the caller must say it does not
/// know rather than present the model's guess.
pub fn lookup_chain(query: &str) -> Option<(Passage, LookupSource)> {
    if let Some(p) = lookup(query) {
        return Some((p, LookupSource::Local));
    }
    if online_enabled() {
        if let Some(p) = lookup_online(query) {
            return Some((p, LookupSource::Online));
        }
    }
    None
}

fn url_encode(s: &str) -> String {
    let mut out = String::new();
    for &b in s.as_bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(b as char)
            }
            b' ' => out.push('+'),
            _ => out.push_str(&format!("%{:02X}", b)),
        }
    }
    out
}

/// Extract a JSON string field value (lenient, first occurrence).
fn json_field(text: &str, key: &str) -> Option<String> {
    let pat = format!("\"{}\":", key);
    let i = text.find(&pat)?.saturating_add(pat.len());
    let rest = text.get(i..)?.trim_start();
    let rest = rest.strip_prefix('"')?;
    // Counted loop over the collected chars (round 28):
    // surrogate-pair lookahead needs indexing, and the
    // i <= len invariant is stateable for the proof.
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
                    // Round 28 bug fix: \r \t \b \f used
                    // to fall through to the literal
                    // letter, inserting stray r/t/b/f
                    // into the passage. All whitespace
                    // escapes become a space, as \n did.
                    'n' | 'r' | 't' | 'b' | 'f' => out.push(' '),
                    'u' => {
                        let hex: String =
                            chars.iter().skip(i).take(4).collect();
                        i = i.saturating_add(4).min(chars.len());
                        if let Ok(n) = u32::from_str_radix(&hex, 16) {
                            if (0xD800..0xDC00).contains(&n) {
                                // High surrogate: combine
                                // with a following \uDC00-
                                // \uDFFF escape. Round 28
                                // bug fix: pairs used to be
                                // dropped entirely, so any
                                // astral character (emoji)
                                // vanished from the passage.
                                // A lone surrogate is still
                                // dropped; a following escape
                                // that is not a low surrogate
                                // is then processed normally.
                                let pair: String =
                                    chars.iter().skip(i).take(6).collect();
                                let low = pair
                                    .strip_prefix("\\u")
                                    .and_then(|h| {
                                        u32::from_str_radix(h, 16).ok()
                                    })
                                    .filter(|m| {
                                        (0xDC00..0xE000).contains(m)
                                    });
                                if let Some(m) = low {
                                    i = i
                                        .saturating_add(6)
                                        .min(chars.len());
                                    let cp = 0x10000
                                        + ((n - 0xD800) << 10)
                                        + (m - 0xDC00);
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
        if out.len() > 4096 {
            // Round 28 bug fix: this used to break to
            // None, so any extract over 4096 chars made
            // the whole online lookup fail. Return the
            // truncated value; excerpt caps it further.
            return Some(out);
        }
    }
    None
}

/// Online fallback: Wikipedia search API, then the summary
/// extract of the top hit. Returns None fast when no network is
/// configured (airgapped appliance), so the don't-know branch
/// is immediate rather than a 30 s timeout.
pub fn lookup_online(query: &str) -> Option<Passage> {
    if !crate::net::get_config().is_configured() {
        crate::println!("[ai] knowledge: online lookup skipped (no network)");
        return None;
    }
    let terms = query_terms(query);
    if terms.is_empty() {
        return None;
    }
    let q = url_encode(&terms.join(" "));
    let search_url = format!(
        "https://en.wikipedia.org/w/api.php?action=query&list=search&srsearch={}&srlimit=1&format=json",
        q
    );
    let resp = crate::net::http::get(&search_url).ok()?;
    if resp.status != 200 {
        crate::println!("[ai] knowledge: online search HTTP {}", resp.status);
        return None;
    }
    let body = core::str::from_utf8(&resp.body).ok()?;
    let title = json_field(body, "title")?;
    let summary_url = format!(
        "https://en.wikipedia.org/api/rest_v1/page/summary/{}",
        url_encode(&title.replace(' ', "_"))
    );
    let resp = crate::net::http::get(&summary_url).ok()?;
    if resp.status != 200 {
        return None;
    }
    let body = core::str::from_utf8(&resp.body).ok()?;
    let extract = json_field(body, "extract")?;
    if extract.trim().is_empty() {
        return None;
    }
    crate::println!("[ai] knowledge: online hit '{}'", title);
    Some(Passage {
        title,
        source: String::from("Wikipedia (online)"),
        text: excerpt(&extract),
        score: 1000,
        coverage_milli: 1000,
        runner_up_score: 0,
    })
}

/// `ai entropy [nats|online on|online off]`: threshold / online fallback.
/// `ai know <query...>`: search the local store directly.
pub fn cmd_entropy(rest: &str) {
    let arg = rest.trim().strip_prefix("entropy").unwrap_or("").trim();
    if arg == "online on" || arg == "online off" {
        set_online_enabled(arg == "online on");
        crate::platform::save_settings();
        crate::println!("[ai] entropy online fallback: {}", online_enabled());
    } else if arg.is_empty() {
        crate::println!(
            "[ai] entropy threshold: {:.2} nats (mean over answer; above = local lookup)",
            threshold()
        );
        crate::println!("[ai] entropy online fallback: {}", online_enabled());
    } else if let Ok(v) = arg.parse::<f32>() {
        set_threshold(v);
        crate::println!("[ai] entropy threshold set to {:.2} nats", threshold());
    } else {
        crate::println!("[ai] Usage: ai entropy [nats|online on|online off]");
    }
}

pub fn cmd_know(rest: &str) {
    let query = rest.trim().strip_prefix("know").unwrap_or("").trim();
    if query.is_empty() {
        crate::println!("[ai] Usage: ai know <query...>");
        return;
    }
    match lookup_chain(query) {
        Some((p, src)) => crate::println!(
            "[ai] know: [{}] (source: {}, via {:?}, score {})\n{}",
            p.title, p.source, src, p.score, p.text
        ),
        None => crate::println!(
            "[ai] know: I don't know, and I can't look it up (no local source, no connection)"
        ),
    }
}
