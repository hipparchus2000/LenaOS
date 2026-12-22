// LENAOS-LINK: b6989a62-7acb-53af-9c55-bde6e08d1ddb component=transformer area=transformer
//! Qwen2 transformer forward pass, scalar f32 (LenaOS M3/M4).
//!
//! Written for the toy model first (hidden 256, 2 layers, vocab 16)
//! but parameterised by the GGUF metadata, so the same code runs the
//! real Qwen2.5-1.5B (hidden 1536, 28 layers, vocab 151,936) once
//! the file is here — only the dims, the KV-cache size and the speed
//! change. Weights stream one row at a time through `matmul::gemv`;
//! the only whole tensors ever held are the norm weights / biases
//! (a few KB) and the KV cache.
//!
//! Architecture notes (Qwen2, as stored in GGUF):
//! * RMSNorm, eps 1e-6, per-layer `attn_norm` / `ffn_norm` +
//!   `output_norm`; Qwen2.5 has q/k/v biases (`attn_q.bias` etc.),
//!   no output bias.
//! * GQA: `n_head` Q heads share `n_kv` KV heads; KV head of Q head
//!   `h` is `h * n_kv / n_head`.
//! * RoPE on q and k. Pair layout is NEOX (rotate-half), as
//!   llama.cpp uses for Qwen2: pair `i` is `(x[i], x[i+head_dim/2])`
//!   rotated by `pos * rope_base^(-2i/head_dim)`, for `i` in
//!   `0..head_dim/2`. (M4, issue #87: the M3 toy used the interleaved
//!   adjacent-pair layout, llama2.c style; that is WRONG for Qwen2
//!   and would have silently corrupted real-model attention — the
//!   toy still proves the loop end-to-end, but only with the NEOX
//!   layout does the toy share the real model's RoPE. The host
//!   reference in tests/make_toy_gguf.py uses the same NEOX layout,
//!   so kernel/host agreement still checks the math. Qwen2.5 also
//!   uses rope.freq_base 1,000,000, read from GGUF metadata, not
//!   the toy's 10,000.)
//! * SwiGLU FFN: `silu(gate) * up`, then `down`.
//! * `output.weight` may be absent (tied embeddings): the logits
//!   then use `token_embd.weight`. (M4, issue #87: the real
//!   Qwen2.5-1.5B file is NOT tied — it has a separate
//!   `output.weight`, Q6_K. The tied path stays for models that
//!   need it.)

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

use super::gguf::{GgufFile, MetaValue};
use super::matmul::{dot, gemv, read_dequant_row, read_f32_tensor};
use super::math::{exp_f32, ln_f32, silu, sin_cos_f32, sqrt_f32};
use super::stream::{GgufStream, StreamError};

/// Hyper-parameters + resolved tensor indices for one model.
pub struct Model {
    pub n_embd: usize,
    pub n_layer: usize,
    pub n_head: usize,
    pub n_kv: usize,
    pub head_dim: usize,
    pub kv_dim: usize,
    pub n_ff: usize,
    pub vocab: usize,
    pub rope_base: f32,
    /// ln(rope_base), precomputed (freqs derive from it).
    pub rope_ln_base: f32,
    pub max_pos: usize,
    pub tok_embd: usize,
    /// None => tied embeddings: logits use `tok_embd`.
    pub output: Option<usize>,
    pub output_norm: usize,
    pub attn_norm: Vec<usize>,
    pub attn_q: Vec<usize>,
    pub attn_k: Vec<usize>,
    pub attn_v: Vec<usize>,
    pub attn_q_bias: Vec<Option<usize>>,
    pub attn_k_bias: Vec<Option<usize>>,
    pub attn_v_bias: Vec<Option<usize>>,
    pub attn_out: Vec<usize>,
    pub ffn_norm: Vec<usize>,
    pub ffn_gate: Vec<usize>,
    pub ffn_up: Vec<usize>,
    pub ffn_down: Vec<usize>,
}

fn find(parsed: &GgufFile, name: &str) -> Option<usize> {
    parsed.tensors.iter().position(|t| t.name == name)
}

fn meta_u32(parsed: &GgufFile, key: &str) -> Option<u32> {
    parsed.get_u32(key)
}

fn meta_f32(parsed: &GgufFile, key: &str) -> Option<f32> {
    match parsed.get(key)? {
        MetaValue::Float(v) => Some(*v as f32),
        MetaValue::Uint(v) => Some(*v as f32),
        MetaValue::Int(v) => Some(*v as f32),
        _ => None,
    }
}

impl Model {
    /// Resolve hyper-parameters and tensor indices from a parsed
    /// header. `max_pos` sizes the KV cache (positions 0..max_pos).
    pub fn from_parsed(parsed: &GgufFile, max_pos: usize) -> Result<Model, String> {
        let arch = parsed
            .get_string("general.architecture")
            .ok_or_else(|| String::from("no general.architecture metadata"))?;
        if arch != "qwen2" {
            return Err(format!("unsupported architecture: {}", arch));
        }
        let p = "qwen2.";
        let n_embd = meta_u32(parsed, &format!("{}embedding_length", p))
            .ok_or("missing qwen2.embedding_length")? as usize;
        let n_layer = meta_u32(parsed, &format!("{}block_count", p))
            .ok_or("missing qwen2.block_count")? as usize;
        let n_head = meta_u32(parsed, &format!("{}attention.head_count", p))
            .ok_or("missing qwen2.attention.head_count")? as usize;
        let n_kv = meta_u32(parsed, &format!("{}attention.head_count_kv", p))
            .ok_or("missing qwen2.attention.head_count_kv")? as usize;
        let n_ff = meta_u32(parsed, &format!("{}feed_forward_length", p))
            .ok_or("missing qwen2.feed_forward_length")? as usize;
        if n_embd == 0 || n_layer == 0 || n_head == 0 || n_kv == 0 || n_ff == 0 {
            return Err(String::from("zero hyper-parameter in metadata"));
        }
        // Round 37 caps: crafted metadata sized the KV
        // cache / RunState allocations (real Qwen2.5:
        // embd 1536, 28 layers, ff 8960, vocab 151936).
        if n_embd > 16384
            || n_layer > 256
            || n_head > 256
            || n_kv > 256
            || n_ff > 65536
            || max_pos > 1048576
        {
            return Err(String::from("hyper-parameter past cap in metadata"));
        }
        if n_embd % n_head != 0 {
            return Err(String::from("embedding_length not divisible by head_count"));
        }
        let head_dim = n_embd / n_head;
        if head_dim % 2 != 0 {
            // RoPE rotate-half pairs need an even head_dim;
            // odd would silently leave the last element of
            // each head unrotated.
            return Err(String::from("odd head_dim (embedding_length / head_count)"));
        }
        let kv_dim = n_kv.saturating_mul(head_dim);
        let rope_base = meta_f32(parsed, &format!("{}rope.freq_base", p)).unwrap_or(10000.0);
        if !(rope_base > 0.0 && rope_base <= 1_000_000_000.0) {
            // ln(rope_base) would be NaN/-inf and poison
            // every RoPE rotation silently.
            return Err(String::from("invalid qwen2.rope.freq_base"));
        }

        let tok_embd = find(parsed, "token_embd.weight").ok_or("missing token_embd.weight")?;
        let output = find(parsed, "output.weight");
        let output_norm =
            find(parsed, "output_norm.weight").ok_or("missing output_norm.weight")?;
        let vocab_idx = output.unwrap_or(tok_embd);
        let vocab = parsed
            .tensors
            .get(vocab_idx)
            .and_then(|t| t.dims.get(1).copied())
            .unwrap_or(0) as usize;
        if vocab == 0 || vocab > 1048576 {
            return Err(String::from("cannot determine vocab size"));
        }
        // Cross-check tensor dims against the hyper-parameters:
        // a mismatch otherwise surfaces mid-forward as a panic
        // (bias/norm indexing) or a bare BadTensorIndex.
        let dims2 = |idx: usize, cols: usize, rows: usize| -> bool {
            parsed
                .tensors
                .get(idx)
                .map(|t| {
                    t.dims.len() == 2
                        && t.dims.get(0).copied() == Some(cols as u64)
                        && t.dims.get(1).copied() == Some(rows as u64)
                })
                .unwrap_or(false)
        };
        let dims1 = |idx: usize, len: usize| -> bool {
            parsed
                .tensors
                .get(idx)
                .map(|t| t.dims.len() == 1 && t.dims.get(0).copied() == Some(len as u64))
                .unwrap_or(false)
        };
        if !dims2(tok_embd, n_embd, vocab)
            || output.map(|idx| !dims2(idx, n_embd, vocab)).unwrap_or(false)
            || !dims1(output_norm, n_embd)
        {
            return Err(String::from("embedding/output tensor dims mismatch"));
        }

        let mut m = Model {
            n_embd,
            n_layer,
            n_head,
            n_kv,
            head_dim,
            kv_dim,
            n_ff,
            vocab,
            rope_base,
            rope_ln_base: ln_f32(rope_base),
            max_pos,
            tok_embd,
            output,
            output_norm,
            attn_norm: Vec::new(),
            attn_q: Vec::new(),
            attn_k: Vec::new(),
            attn_v: Vec::new(),
            attn_q_bias: Vec::new(),
            attn_k_bias: Vec::new(),
            attn_v_bias: Vec::new(),
            attn_out: Vec::new(),
            ffn_norm: Vec::new(),
            ffn_gate: Vec::new(),
            ffn_up: Vec::new(),
            ffn_down: Vec::new(),
        };
        for l in 0..n_layer {
            let b = format!("blk.{}.", l);
            let need = |name: &str| -> Result<usize, String> {
                find(parsed, name).ok_or_else(|| format!("missing tensor {}", name))
            };
            m.attn_norm.push(need(&format!("{}attn_norm.weight", b))?);
            m.attn_q.push(need(&format!("{}attn_q.weight", b))?);
            m.attn_k.push(need(&format!("{}attn_k.weight", b))?);
            m.attn_v.push(need(&format!("{}attn_v.weight", b))?);
            m.attn_q_bias
                .push(find(parsed, &format!("{}attn_q.bias", b)));
            m.attn_k_bias
                .push(find(parsed, &format!("{}attn_k.bias", b)));
            m.attn_v_bias
                .push(find(parsed, &format!("{}attn_v.bias", b)));
            m.attn_out.push(need(&format!("{}attn_output.weight", b))?);
            m.ffn_norm.push(need(&format!("{}ffn_norm.weight", b))?);
            m.ffn_gate.push(need(&format!("{}ffn_gate.weight", b))?);
            m.ffn_up.push(need(&format!("{}ffn_up.weight", b))?);
            m.ffn_down.push(need(&format!("{}ffn_down.weight", b))?);
            let l = m.attn_norm.len() - 1;
            let bias_ok = |idx: Option<usize>, len: usize| {
                idx.map(|i| dims1(i, len)).unwrap_or(true)
            };
            let at = |v: &Vec<usize>| v.get(l).copied().unwrap_or(usize::MAX);
            let at_opt = |v: &Vec<Option<usize>>| v.get(l).copied().unwrap_or(None);
            if !dims1(at(&m.attn_norm), n_embd)
                || !dims2(at(&m.attn_q), n_embd, n_embd)
                || !dims2(at(&m.attn_k), n_embd, kv_dim)
                || !dims2(at(&m.attn_v), n_embd, kv_dim)
                || !bias_ok(at_opt(&m.attn_q_bias), n_embd)
                || !bias_ok(at_opt(&m.attn_k_bias), kv_dim)
                || !bias_ok(at_opt(&m.attn_v_bias), kv_dim)
                || !dims2(at(&m.attn_out), n_embd, n_embd)
                || !dims1(at(&m.ffn_norm), n_embd)
                || !dims2(at(&m.ffn_gate), n_embd, n_ff)
                || !dims2(at(&m.ffn_up), n_embd, n_ff)
                || !dims2(at(&m.ffn_down), n_ff, n_embd)
            {
                return Err(format!("blk.{} tensor dims mismatch", l));
            }
        }
        Ok(m)
    }

    /// KV-cache bytes (f32 k + v, all layers, `max_pos` positions).
    pub fn kv_bytes(&self) -> usize {
        // Saturating: huge (crafted/manual) dims must not
        // overflow-panic or wrap to a small byte count.
        // saturating_mul chain, not checked_mul matches
        // (round 37): checked_mul returned MAX when an
        // intermediate product overflowed even if a later
        // factor is 0 (n_layer = max_pos = 2^32,
        // kv_dim = 0 gives MAX, but the product is 0).
        // The saturating chain is the exact product
        // capped at MAX in all cases.
        self.n_layer
            .saturating_mul(self.max_pos)
            .saturating_mul(self.kv_dim)
            .saturating_mul(8)
    }
}

/// Per-run scratch: activations, KV cache, reusable row buffers.
pub struct RunState {
    pub x: Vec<f32>,
    pub h: Vec<f32>,
    pub q: Vec<f32>,
    pub k: Vec<f32>,
    pub v: Vec<f32>,
    pub attn: Vec<f32>,
    pub gate: Vec<f32>,
    pub up: Vec<f32>,
    pub tmp: Vec<f32>,
    pub w: Vec<f32>,
    pub logits: Vec<f32>,
    pub scores: Vec<f32>,
    pub kv_k: Vec<f32>,
    pub kv_v: Vec<f32>,
    pub row_buf: Vec<u8>,
    pub deq: Vec<f32>,
    /// Reusable batched-prefill activation scratch (forward_batch).
    pub batch_buf: Vec<f32>,
}

impl RunState {
    pub fn new(model: &Model) -> RunState {
        RunState {
            x: alloc::vec![0.0; model.n_embd],
            h: alloc::vec![0.0; model.n_embd],
            q: alloc::vec![0.0; model.n_embd],
            k: alloc::vec![0.0; model.kv_dim],
            v: alloc::vec![0.0; model.kv_dim],
            attn: alloc::vec![0.0; model.n_embd],
            gate: alloc::vec![0.0; model.n_ff],
            up: alloc::vec![0.0; model.n_ff],
            tmp: alloc::vec![0.0; model.n_embd.max(model.n_ff)],
            w: alloc::vec![0.0; model.n_embd],
            logits: alloc::vec![0.0; model.vocab],
            scores: alloc::vec![0.0; model.max_pos],
            kv_k: alloc::vec![0.0; model.n_layer.saturating_mul(model.max_pos).saturating_mul(model.kv_dim)],
            kv_v: alloc::vec![0.0; model.n_layer.saturating_mul(model.max_pos).saturating_mul(model.kv_dim)],
            row_buf: Vec::new(),
            deq: Vec::new(),
            batch_buf: Vec::new(),
        }
    }
}

/// RMSNorm: `out[i] = x[i] / sqrt(mean(x^2) + eps) * w[i]`, eps 1e-6.
pub fn rmsnorm(x: &[f32], w: &[f32], out: &mut [f32]) {
    // Only the common prefix is normalised: short w/out
    // used to panic by indexing, empty x computed a NaN
    // inv for an empty loop. Valid (equal-length) inputs
    // are unchanged.
    let n = x.len().min(w.len()).min(out.len());
    if n == 0 {
        return;
    }
    let mut ss = 0.0f32;
    for v in &x[..n] {
        ss += v * v;
    }
    let inv = 1.0 / sqrt_f32(ss / n as f32 + 1e-6);
    for i in 0..n {
        out[i] = x[i] * inv * w[i];
    }
}

/// RoPE on one q or k vector, NEOX (rotate-half) pairs (see module
/// docs): pair `i` is `(v[i], v[i + head_dim/2])`. `v` holds whole
/// heads back to back, `head_dim` per head.
fn apply_rope(v: &mut [f32], head_dim: usize, pos: usize, rope_ln_base: f32) {
    if head_dim == 0 {
        return; // manual Model with head_dim 0: was div-by-zero
    }
    let n_heads = v.len() / head_dim;
    let half = head_dim / 2;
    for h in 0..n_heads {
        let base = h * head_dim;
        for i in 0..half {
            // freq = rope_base^(-2i/head_dim)
            let freq = exp_f32(-rope_ln_base * (2 * i) as f32 / head_dim as f32);
            let (sin, cos) = sin_cos_f32(pos as f32 * freq);
            let x0 = v[base + i];
            let x1 = v[base + half + i];
            v[base + i] = x0 * cos - x1 * sin;
            v[base + half + i] = x0 * sin + x1 * cos;
        }
    }
}

/// Index of the largest logit (greedy sampling).
pub fn argmax(logits: &[f32]) -> usize {
    // Tracked best value + guarded get: identical incl.
    // NaN (comparisons false, leading NaN sticks) and
    // empty (returns 0), with no index to bound.
    let mut best = 0usize;
    let mut best_val = logits.first().copied().unwrap_or(0.0);
    for i in 1..logits.len() {
        let cur = logits.get(i).copied().unwrap_or(0.0);
        if cur > best_val {
            best = i;
            best_val = cur;
        }
    }
    if best < logits.len() {
        best
    } else {
        0
    }
}

/// xorshift64 RNG step (deterministic; the seed is the whole state).
/// Used for sampling so a generation run is reproducible from its
/// seed — the host reference implements the same generator.
pub fn xorshift64(state: &mut u64) -> u64 {
    let mut x = *state;
    if x == 0 {
        x = 0x9E3779B97F4A7C15;
    }
    x ^= x << 13;
    x ^= x >> 7;
    x ^= x << 17;
    if x == 0 {
        // Unreachable (xorshift is a bijection on nonzero
        // states and zero was reseeded above); keeps the
        // nonzero guarantee explicit.
        x = 0x9E3779B97F4A7C15;
    }
    *state = x;
    x
}

/// Uniform f32 in [0, 1) from the RNG (top 24 bits).
pub fn rand_f32(state: &mut u64) -> f32 {
    let r = ((xorshift64(state) >> 40) as f32) / 16777216.0;
    // Identity on reachable values (top 24 bits / 2^24 is
    // in [0, 1)); states the bound explicitly.
    r.min(0.99999994).max(0.0)
}

/// Sample one token from `logits` (M4 sampling).
///
/// * `temp <= 0.0`: greedy (argmax), `rng` untouched.
/// * Otherwise: softmax with temperature, keep the smallest set of
///   highest-probability tokens whose cumulative probability reaches
///   `top_p` (top-p <= 0 or >= 1 keeps everything), renormalise,
///   and draw with `rng`. `top_p` is clamped to (0, 1].
/// Returns the sampled token id.
pub fn sample(logits: &[f32], temp: f32, top_p: f32, rng: &mut u64) -> usize {
    if logits.is_empty() {
        return 0; // was probs[keep - 1] panic at temp > 0
    }
    // Round 37: non-finite temp is greedy (NaN temp
    // poisoned the softmax sum and the draw fell
    // through to the last index); NaN logits are
    // excluded below, a +inf logit wins outright
    // (first such), all-NaN/-inf is greedy. Finite
    // behaviour unchanged.
    if !(temp > 0.0 && temp.is_finite()) {
        return argmax(logits);
    }
    let mut max = f32::NEG_INFINITY;
    for (i, v) in logits.iter().enumerate() {
        if *v == f32::INFINITY {
            return i;
        }
        if *v > max {
            max = *v;
        }
    }
    if !max.is_finite() {
        return argmax(logits);
    }
    // Probabilities (temperature softmax), with their token ids.
    let mut probs: Vec<(usize, f32)> = Vec::with_capacity(logits.len());
    let mut sum = 0.0f32;
    for (i, v) in logits.iter().enumerate() {
        let p = if v.is_finite() {
            let e = exp_f32((*v - max) / temp);
            if e >= 0.0 && e <= 1.0 {
                e
            } else {
                0.0
            }
        } else {
            0.0
        };
        probs.push((i, p));
        sum += p;
    }
    if !(sum > 0.0 && sum.is_finite()) {
        return argmax(logits);
    }
    let inv = 1.0 / sum;
    for (_, p) in probs.iter_mut() {
        *p *= inv;
    }
    // Highest probability first.
    probs.sort_unstable_by(|a, b| b.1.partial_cmp(&a.1).unwrap_or(core::cmp::Ordering::Equal));
    // Top-p cutoff.
    let top_p = top_p.clamp(0.0, 1.0);
    let mut cum = 0.0f32;
    let mut keep = probs.len();
    if top_p > 0.0 && top_p < 1.0 {
        for (i, (_, p)) in probs.iter().enumerate() {
            cum += *p;
            if cum >= top_p {
                keep = i.saturating_add(1);
                break;
            }
        }
    }
    let mut total = 0.0f32;
    for (_, p) in probs.iter().take(keep) {
        total += *p;
    }
    let mut draw = rand_f32(rng) * total;
    for (id, p) in probs.iter().take(keep) {
        draw -= *p;
        if draw <= 0.0 && *id < logits.len() {
            return *id;
        }
    }
    // keep >= 1 here (non-empty logits); id guard is
    // unreachable (ids are enumerate indices) and states
    // the result bound explicitly.
    let last = probs
        .get(keep.saturating_sub(1))
        .map(|(id, _)| *id)
        .unwrap_or(0);
    if last < logits.len() {
        last
    } else {
        0
    }
}

/// Buffer/dimension sanity for a (model, RunState) pair.
/// Model and RunState fields are pub, so a mismatched pair
/// (RunState built for another model, manual Model) used
/// to panic by indexing mid-forward; now it is a clean
/// BadTensorIndex. Pairs from from_parsed + RunState::new
/// always pass.
fn state_ok(model: &Model, st: &RunState, want_logits: bool) -> bool {
    let kv_total = model
        .n_layer
        .checked_mul(model.max_pos)
        .and_then(|n| n.checked_mul(model.kv_dim));
    model.n_embd > 0
        && model.n_head > 0
        && model.head_dim > 0
        && model.kv_dim >= model.n_kv.saturating_mul(model.head_dim)
        && model.n_ff > 0
        && model.vocab > 0
        && st.x.len() >= model.n_embd
        && st.h.len() >= model.n_embd
        && st.q.len() >= model.n_head.saturating_mul(model.head_dim)
        && st.k.len() >= model.kv_dim
        && st.v.len() >= model.kv_dim
        && st.attn.len() >= model.n_head.saturating_mul(model.head_dim)
        && st.gate.len() >= model.n_ff
        && st.up.len() >= model.n_ff
        && st.tmp.len() >= model.n_embd.max(model.n_ff)
        && (!want_logits || st.logits.len() == model.vocab)
        && st.scores.len() >= model.max_pos
        && kv_total.map(|n| st.kv_k.len() >= n && st.kv_v.len() >= n).unwrap_or(false)
        && model.attn_norm.len() >= model.n_layer
        && model.attn_q.len() >= model.n_layer
        && model.attn_k.len() >= model.n_layer
        && model.attn_v.len() >= model.n_layer
        && model.attn_q_bias.len() >= model.n_layer
        && model.attn_k_bias.len() >= model.n_layer
        && model.attn_v_bias.len() >= model.n_layer
        && model.attn_out.len() >= model.n_layer
        && model.ffn_norm.len() >= model.n_layer
        && model.ffn_gate.len() >= model.n_layer
        && model.ffn_up.len() >= model.n_layer
        && model.ffn_down.len() >= model.n_layer
}

/// Activation bound 2^60 (round 37, as Rattle
/// dequant/transformer): past it or non-finite is
/// loud Err(NonFiniteWeight), never silent NaN
/// logits. Identity on real activations.
const ACT_B: f32 = 1152921504606846976.0;

fn check_act(a: &[f32]) -> Result<(), StreamError> {
    for v in a {
        if !(*v >= -ACT_B && *v <= ACT_B) {
            return Err(StreamError::NonFiniteWeight);
        }
    }
    Ok(())
}

/// One forward pass: embed `token` at position `pos`, run all
/// layers, leave the logits in `st.logits`. KV cache is written at
/// `pos` (caller advances `pos`; repeats at the same `pos` are
/// idempotent, which the timing loop relies on).
pub fn forward(
    stream: &mut GgufStream,
    model: &Model,
    st: &mut RunState,
    token: usize,
    pos: usize,
) -> Result<(), StreamError> {
    if token >= model.vocab || pos >= model.max_pos {
        return Err(StreamError::BadTensorIndex);
    }
    forward_logits(stream, model, st, token, pos, true)
}

/// Forward pass; `want_logits=false` skips the output projection
/// (vocab x embd, ~27% of a 0.5B model's MACs) during prompt
/// prefill, where only the KV cache matters (Stage 67).
pub fn forward_logits(
    stream: &mut GgufStream,
    model: &Model,
    st: &mut RunState,
    token: usize,
    pos: usize,
    want_logits: bool,
) -> Result<(), StreamError> {
    if token >= model.vocab || pos >= model.max_pos {
        return Err(StreamError::BadTensorIndex);
    }
    if !state_ok(model, st, want_logits) {
        return Err(StreamError::BadTensorIndex);
    }
    // One forward is ~10 s under TCG for a 0.5B model and a
    // whole prompt/generation is minutes: stamp watchdog
    // progress per token or the Stage 71 watchdog (120 s)
    // reboot-loops any real inference.
    crate::drivers::timer::watchdog_kick();
    // Embedding lookup: one dequantised row of token_embd.
    read_dequant_row(
        stream,
        model.tok_embd,
        token,
        &mut st.x,
        &mut st.row_buf,
    )?;
    check_act(&st.x)?;
    let scale = 1.0 / sqrt_f32(model.head_dim as f32);
    for l in 0..model.n_layer {
        // --- attention ---
        read_f32_tensor(stream, model.attn_norm[l], &mut st.w)?;
        rmsnorm(&st.x, &st.w, &mut st.h);
        check_act(&st.h)?;
        gemv(
            stream,
            model.attn_q[l],
            &st.h,
            &mut st.q,
            &mut st.row_buf,
            &mut st.deq,
        )?;
        gemv(
            stream,
            model.attn_k[l],
            &st.h,
            &mut st.k,
            &mut st.row_buf,
            &mut st.deq,
        )?;
        gemv(
            stream,
            model.attn_v[l],
            &st.h,
            &mut st.v,
            &mut st.row_buf,
            &mut st.deq,
        )?;
        for (bias, dst) in [
            (model.attn_q_bias[l], &mut st.q),
            (model.attn_k_bias[l], &mut st.k),
            (model.attn_v_bias[l], &mut st.v),
        ] {
            if let Some(b) = bias {
                read_f32_tensor(stream, b, &mut st.w)?;
                let n = dst.len().min(st.w.len());
                for i in 0..n {
                    dst[i] += st.w[i];
                }
            }
        }
        check_act(&st.q)?;
        check_act(&st.k)?;
        check_act(&st.v)?;
        apply_rope(&mut st.q, model.head_dim, pos, model.rope_ln_base);
        apply_rope(&mut st.k, model.head_dim, pos, model.rope_ln_base);
        check_act(&st.q)?;
        check_act(&st.k)?;

        // KV cache write at pos.
        let kv_off = l
            .saturating_mul(model.max_pos)
            .saturating_add(pos)
            .saturating_mul(model.kv_dim);
        let kv_end = kv_off.saturating_add(model.kv_dim);
        match st.kv_k.get_mut(kv_off..kv_end) {
            Some(dst) => dst.copy_from_slice(&st.k[..model.kv_dim.min(st.k.len())]),
            None => return Err(StreamError::BadTensorIndex),
        }
        match st.kv_v.get_mut(kv_off..kv_end) {
            Some(dst) => dst.copy_from_slice(&st.v[..model.kv_dim.min(st.v.len())]),
            None => return Err(StreamError::BadTensorIndex),
        }

        // GQA attention, one Q head at a time.
        for hq in 0..model.n_head {
            let hkv = hq.saturating_mul(model.n_kv) / model.n_head;
            let q_off = hq.saturating_mul(model.head_dim);
            let mut max = f32::NEG_INFINITY;
            for p in 0..=pos {
                let k_off = l.saturating_mul(model.max_pos).saturating_add(p).saturating_mul(model.kv_dim).saturating_add(hkv.saturating_mul(model.head_dim));
                let s = dot(
                    &st.q[q_off..q_off + model.head_dim],
                    &st.kv_k[k_off..k_off + model.head_dim],
                ) * scale;
                st.scores[p] = s;
                if s > max {
                    max = s;
                }
            }
            let mut sum = 0.0f32;
            for p in 0..=pos {
                let e = exp_f32(st.scores[p] - max);
                st.scores[p] = e;
                sum += e;
            }
            let inv = 1.0 / sum;
            for i in 0..model.head_dim {
                let mut acc = 0.0f32;
                for p in 0..=pos {
                    let v_off = l.saturating_mul(model.max_pos).saturating_add(p).saturating_mul(model.kv_dim).saturating_add(hkv.saturating_mul(model.head_dim)).saturating_add(i);
                    acc += st.scores[p] * inv * st.kv_v[v_off];
                }
                st.attn[q_off + i] = acc;
            }
        }
        gemv(
            stream,
            model.attn_out[l],
             &st.attn,
            &mut st.tmp[..model.n_embd],
            &mut st.row_buf,
            &mut st.deq,
        )?;
        check_act(&st.attn)?;
        for i in 0..model.n_embd {
            st.x[i] += st.tmp[i];
        }
        check_act(&st.x)?;

        // --- feed-forward (SwiGLU) ---
        read_f32_tensor(stream, model.ffn_norm[l], &mut st.w)?;
        rmsnorm(&st.x, &st.w, &mut st.h);
        check_act(&st.h)?;
        gemv(
            stream,
            model.ffn_gate[l],
            &st.h,
            &mut st.gate,
            &mut st.row_buf,
            &mut st.deq,
        )?;
        gemv(
            stream,
            model.ffn_up[l],
            &st.h,
            &mut st.up,
            &mut st.row_buf,
            &mut st.deq,
        )?;
        check_act(&st.gate)?;
        check_act(&st.up)?;
        for i in 0..model.n_ff {
            st.gate[i] = silu(st.gate[i]) * st.up[i];
        }
        check_act(&st.gate)?;
        gemv(
            stream,
            model.ffn_down[l],
             &st.gate,
            &mut st.tmp[..model.n_embd],
            &mut st.row_buf,
            &mut st.deq,
        )?;
        for i in 0..model.n_embd {
            st.x[i] += st.tmp[i];
        }
        check_act(&st.x)?;
    }

    // --- output ---
    if !want_logits {
        return Ok(());
    }
    read_f32_tensor(stream, model.output_norm, &mut st.w)?;
    check_act(&st.x)?;
    rmsnorm(&st.x, &st.w, &mut st.h);
    check_act(&st.h)?;
    let out_idx = model.output.unwrap_or(model.tok_embd);
    gemv(
        stream,
        out_idx,
         &st.h,
        &mut st.logits,
        &mut st.row_buf,
        &mut st.deq,
    )?;
    check_act(&st.logits)?;
    Ok(())
}

/// Batched prefill forward (Stage 72): run `tokens` at positions
/// `pos0..pos0+tokens.len()` layer by layer, sharing each weight
/// row across the whole batch via `gemv_batch` (dequantise once,
/// dot per token). Attention stays per-token causal against the
/// KV cache (earlier positions, including this batch's, are
/// already written when a token attends). Logits for the LAST
/// token are left in `st.logits` if `want_logits`; intermediate
/// logits are never computed (prefill only needs KV + last).
/// Numerically this is the same maths as repeated
/// `forward_logits`; only summation order inside dots differs.
pub fn forward_batch(
    stream: &mut GgufStream,
    model: &Model,
    st: &mut RunState,
    tokens: &[usize],
    pos0: usize,
    want_logits: bool,
) -> Result<(), StreamError> {
    use super::matmul::gemv_batch;
    crate::drivers::timer::watchdog_kick();
    let batch = tokens.len();
    // Checked: pos0 near usize::MAX used to overflow
    // (panic in debug, wrap past this check in release).
    let end_ok = pos0
        .checked_add(batch)
        .map(|end| end <= model.max_pos)
        .unwrap_or(false);
    if batch == 0 || !end_ok {
        return Err(StreamError::BadTensorIndex);
    }
    if !state_ok(model, st, want_logits) {
        return Err(StreamError::BadTensorIndex);
    }
    for &t in tokens {
        if t >= model.vocab {
            return Err(StreamError::BadTensorIndex);
        }
    }
    let (embd, kv_dim, ff) = (model.n_embd, model.kv_dim, model.n_ff);
    // One reusable scratch allocation, split into activation
    // buffers (allocating nine Vecs per chunk measurably cost).
    let sizes = [
        batch.saturating_mul(embd),        // x
        batch.saturating_mul(embd),        // h
        batch.saturating_mul(embd),        // q
        batch.saturating_mul(kv_dim),      // k
        batch.saturating_mul(kv_dim),      // v
        batch.saturating_mul(embd),        // attn
        batch.saturating_mul(ff),          // gate
        batch.saturating_mul(ff),          // up
        batch.saturating_mul(embd.max(ff)), // tmp
    ];
    let mut total = 0usize;
    for s in sizes {
        total = match total.checked_add(s) {
            Some(n) => n,
            None => return Err(StreamError::BadTensorIndex),
        };
    }
    let mut buf = core::mem::take(&mut st.batch_buf);
    if buf.len() < total {
        buf.resize(total, 0.0);
    }
    let (x, rest) = buf.split_at_mut(sizes[0]);
    let (h, rest) = rest.split_at_mut(sizes[1]);
    let (q, rest) = rest.split_at_mut(sizes[2]);
    let (k, rest) = rest.split_at_mut(sizes[3]);
    let (v, rest) = rest.split_at_mut(sizes[4]);
    let (attn, rest) = rest.split_at_mut(sizes[5]);
    let (gate, rest) = rest.split_at_mut(sizes[6]);
    let (up, rest) = rest.split_at_mut(sizes[7]);
    let (tmp, _rest) = rest.split_at_mut(sizes[8]);

    for (b, &t) in tokens.iter().enumerate() {
        read_dequant_row(
            stream,
            model.tok_embd,
            t,
            &mut x[b * embd..(b + 1) * embd],
            &mut st.row_buf,
        )?;
    }

    check_act(&*x)?;
    let scale = 1.0 / sqrt_f32(model.head_dim as f32);
    for l in 0..model.n_layer {
        // --- attention ---
        read_f32_tensor(stream, model.attn_norm[l], &mut st.w)?;
        for b in 0..batch {
            let (xs, hs) = (
                &x[b * embd..(b + 1) * embd],
                &mut h[b * embd..(b + 1) * embd],
            );
            check_act(xs)?;
            rmsnorm(xs, &st.w, hs);
            check_act(hs)?;
        }
        gemv_batch(stream, model.attn_q[l], &*h, &mut *q, batch, &mut st.row_buf, &mut st.deq)?;
        gemv_batch(stream, model.attn_k[l], &*h, &mut *k, batch, &mut st.row_buf, &mut st.deq)?;
        gemv_batch(stream, model.attn_v[l], &*h, &mut *v, batch, &mut st.row_buf, &mut st.deq)?;
        for (bias, dst, stride) in [
            (model.attn_q_bias[l], &mut *q, embd),
            (model.attn_k_bias[l], &mut *k, kv_dim),
            (model.attn_v_bias[l], &mut *v, kv_dim),
        ] {
            if let Some(bi) = bias {
                read_f32_tensor(stream, bi, &mut st.w)?;
                let n = stride.min(st.w.len());
                for b in 0..batch {
                    for i in 0..n {
                        let idx = b.saturating_mul(stride).saturating_add(i);
                        if let Some(slot) = dst.get_mut(idx) {
                            *slot += st.w[i];
                        }
                    }
                }
            }
        }
        check_act(&*q)?;
        check_act(&*k)?;
        check_act(&*v)?;
        for b in 0..batch {
            let pos = pos0.saturating_add(b);
            apply_rope(&mut q[b * embd..(b + 1) * embd], model.head_dim, pos, model.rope_ln_base);
            apply_rope(&mut k[b * kv_dim..(b + 1) * kv_dim], model.head_dim, pos, model.rope_ln_base);
            let kv_off = l
                .saturating_mul(model.max_pos)
                .saturating_add(pos)
                .saturating_mul(kv_dim);
            let kv_end = kv_off.saturating_add(kv_dim);
            let src = b.saturating_mul(kv_dim)..b.saturating_add(1).saturating_mul(kv_dim);
            match (st.kv_k.get_mut(kv_off..kv_end), k.get(src.clone())) {
                (Some(dst), Some(src)) => dst.copy_from_slice(src),
                _ => return Err(StreamError::BadTensorIndex),
            }
            match (st.kv_v.get_mut(kv_off..kv_end), v.get(src)) {
                (Some(dst), Some(src)) => dst.copy_from_slice(src),
                _ => return Err(StreamError::BadTensorIndex),
            }
        }
        check_act(&*q)?;
        check_act(&*k)?;
        // GQA attention per token (causal: p <= its own pos).
        for b in 0..batch {
            let pos = pos0.saturating_add(b);
            for hq in 0..model.n_head {
                let hkv = hq.saturating_mul(model.n_kv) / model.n_head;
                let q_off = b.saturating_mul(embd).saturating_add(hq.saturating_mul(model.head_dim));
                let mut max = f32::NEG_INFINITY;
                for p in 0..=pos {
                    let k_off = l.saturating_mul(model.max_pos).saturating_add(p).saturating_mul(kv_dim).saturating_add(hkv.saturating_mul(model.head_dim));
                    let s = dot(
                        &q[q_off..q_off + model.head_dim],
                        &st.kv_k[k_off..k_off + model.head_dim],
                    ) * scale;
                    st.scores[p] = s;
                    if s > max {
                        max = s;
                    }
                }
                let mut sum = 0.0f32;
                for p in 0..=pos {
                    let e = exp_f32(st.scores[p] - max);
                    st.scores[p] = e;
                    sum += e;
                }
                let inv = 1.0 / sum;
                for i in 0..model.head_dim {
                    let mut acc = 0.0f32;
                    for p in 0..=pos {
                        let v_off = l.saturating_mul(model.max_pos).saturating_add(p).saturating_mul(kv_dim).saturating_add(hkv.saturating_mul(model.head_dim)).saturating_add(i);
                        acc += st.scores[p] * inv * st.kv_v[v_off];
                    }
                    attn[b.saturating_mul(embd).saturating_add(hq.saturating_mul(model.head_dim)).saturating_add(i)] = acc;
                }
            }
        }
        gemv_batch(
            stream,
            model.attn_out[l],
            &*attn,
            &mut tmp[..batch.saturating_mul(embd)],
            batch,
            &mut st.row_buf,
            &mut st.deq,
        )?;
        check_act(&*attn)?;
        for i in 0..batch.saturating_mul(embd) {
            x[i] += tmp[i];
        }
        check_act(&*x)?;

        // --- feed-forward (SwiGLU) ---
        read_f32_tensor(stream, model.ffn_norm[l], &mut st.w)?;
        for b in 0..batch {
            let (xs, hs) = (
                &x[b * embd..(b + 1) * embd],
                &mut h[b * embd..(b + 1) * embd],
            );
            check_act(xs)?;
            rmsnorm(xs, &st.w, hs);
            check_act(hs)?;
        }
        gemv_batch(stream, model.ffn_gate[l], &*h, &mut *gate, batch, &mut st.row_buf, &mut st.deq)?;
        gemv_batch(stream, model.ffn_up[l], &*h, &mut *up, batch, &mut st.row_buf, &mut st.deq)?;
        check_act(&*gate)?;
        check_act(&*up)?;
        for i in 0..batch.saturating_mul(ff) {
            gate[i] = silu(gate[i]) * up[i];
        }
        check_act(&*gate)?;
        gemv_batch(
            stream,
            model.ffn_down[l],
            &*gate,
            &mut tmp[..batch.saturating_mul(embd)],
            batch,
            &mut st.row_buf,
            &mut st.deq,
        )?;
        for i in 0..batch.saturating_mul(embd) {
            x[i] += tmp[i];
        }
        check_act(&*x)?;
    }

    if !want_logits {
        st.batch_buf = buf;
        return Ok(());
    }
    read_f32_tensor(stream, model.output_norm, &mut st.w)?;
    let last = batch - 1;
    rmsnorm(&x[last * embd..(last + 1) * embd], &st.w, &mut st.h);
    check_act(&st.h)?;
    let out_idx = model.output.unwrap_or(model.tok_embd);
    gemv(
        stream,
        out_idx,
        &st.h,
        &mut st.logits,
        &mut st.row_buf,
        &mut st.deq,
    )?;
    check_act(&st.logits)?;
    st.batch_buf = buf;
    Ok(())
}
