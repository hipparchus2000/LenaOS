//! Host regression tests for Rattle round 37 float-tail transformer/matmul
//! bug merge-back. Real kernel transformer.rs included with
//! host stubs for gguf/matmul/math/stream (signatures and
//! error surface as in kernel; math via std libm, matmul
//! over in-memory f32 rows). Bugs reproduced pre-fix with
//! overflow-checks on:
//!   sample(&[], temp>0) panicked (probs[keep-1], keep=0);
//!   forward_batch pos0=usize::MAX overflowed pos0+batch
//!     (panic debug / wrap past the max_pos check release);
//!   rmsnorm short w/out panicked by indexing;
//!   kv_bytes overflowed on huge dims;
//!   from_parsed accepted odd head_dim (RoPE last pair
//!     silently unrotated), NaN/inf/<=0 rope_base (ln
//!     poison), and tensor dims mismatching the
//!     hyper-parameters (panic/BadTensorIndex mid-forward
//!     instead of a parse-time Err);
//!   forward with a RunState built for another model
//!     panicked by indexing instead of Err.
//!   rustc -O -C overflow-checks=on --edition 2021 \
//!     tests/rattle_round31_transformer_host_test.rs \
//!     -o /tmp/r31_test && timeout 60 /tmp/r31_test
//! Boundary method (Jeff): limit-1/limit/limit+1, seeded
//! random 3 in-range / 2 above / 2 below, type extremes
//! and halfway points; NaN/inf for floats.

extern crate alloc;

pub mod drivers {
    pub mod timer {
        pub fn watchdog_kick() {}
    }
}

pub mod gguf {
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum GgufError {
        Truncated, BadMagic, UnsupportedVersion,
        BadValueType, BadUtf8, CountTooLarge,
    }
    #[derive(Debug, Clone)]
    pub enum MetaValue {
        Uint(u64), Int(i64), Float(f64), Bool(bool),
        Str(String), Array { elem_type: u32, len: u64 },
        StrArray(Vec<String>), IntArray(Vec<i64>),
    }
    #[derive(Debug, Clone)]
    pub struct TensorInfo {
        pub name: String, pub dims: Vec<u64>,
        pub ty: u32, pub offset: u64,
    }
    impl TensorInfo {
        pub fn n_elements(&self) -> u64 {
            self.dims.iter().fold(1u64, |a, &d| a.saturating_mul(d))
        }
    }
    #[derive(Debug, Clone)]
    pub struct GgufFile {
        pub version: u32,
        pub metadata: Vec<(String, MetaValue)>,
        pub tensors: Vec<TensorInfo>,
        pub alignment: u64, pub data_offset: u64,
    }
    impl GgufFile {
        pub fn get(&self, key: &str) -> Option<&MetaValue> {
            self.metadata.iter().find(|(k, _)| k == key).map(|(_, v)| v)
        }
        pub fn get_u32(&self, key: &str) -> Option<u32> {
            match self.get(key)? {
                MetaValue::Uint(v) => Some(*v as u32),
                _ => None,
            }
        }
        pub fn get_string(&self, key: &str) -> Option<&str> {
            match self.get(key)? {
                MetaValue::Str(s) => Some(s.as_str()),
                _ => None,
            }
        }
    }
}
pub mod stream {
    use crate::gguf::{GgufError, GgufFile};
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum StreamError {
        NotFound, Io, Parse(GgufError), BadTensorIndex,
        UnknownTensorType, TensorTruncated, NonFiniteWeight,
    }
    pub struct GgufStream {
        pub parsed: GgufFile,
        pub data: Vec<Vec<f32>>,
    }
}
pub mod math {
    pub fn sqrt_f32(x: f32) -> f32 { if x <= 0.0 { 0.0 } else { x.sqrt() } }
    pub fn exp_f32(x: f32) -> f32 {
        if x < -80.0 { 0.0 } else if x > 80.0 { f32::INFINITY } else { x.exp() }
    }
    pub fn sin_cos_f32(x: f32) -> (f32, f32) { x.sin_cos() }
    pub fn ln_f32(x: f32) -> f32 { if x <= 0.0 { f32::NEG_INFINITY } else { x.ln() } }
    pub fn silu(x: f32) -> f32 { x / (1.0 + exp_f32(-x)) }
}
pub mod matmul {
    use crate::stream::{GgufStream, StreamError};
    pub fn dot(a: &[f32], b: &[f32]) -> f32 {
        a.iter().zip(b).map(|(x, y)| x * y).sum()
    }
    pub fn read_dequant_row(
        stream: &mut GgufStream, idx: usize, row: usize,
        out: &mut [f32], _row_buf: &mut Vec<u8>,
    ) -> Result<(), StreamError> {
        let t = stream.parsed.tensors.get(idx)
            .ok_or(StreamError::BadTensorIndex)?;
        if t.dims.len() < 2 { return Err(StreamError::BadTensorIndex); }
        let (cols, rows) = (t.dims[0] as usize, t.dims[1] as usize);
        if out.len() != cols { return Err(StreamError::BadTensorIndex); }
        if row >= rows { return Err(StreamError::TensorTruncated); }
        let data = stream.data.get(idx).ok_or(StreamError::BadTensorIndex)?;
        let slice = data.get(row * cols..(row + 1) * cols)
            .ok_or(StreamError::TensorTruncated)?;
        out.copy_from_slice(slice);
        Ok(())
    }
    pub fn read_f32_tensor(
        stream: &mut GgufStream, idx: usize, out: &mut Vec<f32>,
    ) -> Result<(), StreamError> {
        let t = stream.parsed.tensors.get(idx)
            .ok_or(StreamError::BadTensorIndex)?;
        let (n, ty) = (t.n_elements() as usize, t.ty);
        if ty != 0 && ty != 1 { return Err(StreamError::UnknownTensorType); }
        let data = stream.data.get(idx).ok_or(StreamError::BadTensorIndex)?;
        if data.len() < n { return Err(StreamError::TensorTruncated); }
        if data[..n].iter().any(|v| !v.is_finite()) {
            out.clear();
            return Err(StreamError::NonFiniteWeight);
        }
        out.clear();
        out.extend_from_slice(&data[..n]);
        Ok(())
    }
    pub fn gemv(
        stream: &mut GgufStream, idx: usize, x: &[f32],
        y: &mut [f32], _r: &mut Vec<u8>, _d: &mut Vec<f32>,
    ) -> Result<(), StreamError> {
        let t = stream.parsed.tensors.get(idx)
            .ok_or(StreamError::BadTensorIndex)?;
        if t.dims.len() < 2 { return Err(StreamError::BadTensorIndex); }
        let (cols, rows) = (t.dims[0] as usize, t.dims[1] as usize);
        if x.len() != cols || y.len() != rows {
            return Err(StreamError::BadTensorIndex);
        }
        let data = stream.data.get(idx).ok_or(StreamError::BadTensorIndex)?;
        if data.len() < rows * cols { return Err(StreamError::TensorTruncated); }
        for r in 0..rows {
            y[r] = dot(&data[r * cols..(r + 1) * cols], x);
        }
        Ok(())
    }
    pub fn gemv_batch(
        stream: &mut GgufStream, idx: usize, xs: &[f32],
        ys: &mut [f32], batch: usize,
        _r: &mut Vec<u8>, _d: &mut Vec<f32>,
    ) -> Result<(), StreamError> {
        let t = stream.parsed.tensors.get(idx)
            .ok_or(StreamError::BadTensorIndex)?;
        if t.dims.len() < 2 { return Err(StreamError::BadTensorIndex); }
        let (cols, rows) = (t.dims[0] as usize, t.dims[1] as usize);
        if batch == 0 || xs.len() != batch * cols || ys.len() != batch * rows {
            return Err(StreamError::BadTensorIndex);
        }
        let data = stream.data.get(idx).ok_or(StreamError::BadTensorIndex)?;
        if data.len() < rows * cols { return Err(StreamError::TensorTruncated); }
        for r in 0..rows {
            for b in 0..batch {
                ys[b * rows + r] = dot(
                    &data[r * cols..(r + 1) * cols],
                    &xs[b * cols..(b + 1) * cols]);
            }
        }
        Ok(())
    }
}
#[path = "../kernel/src/common/ai/transformer.rs"]
pub mod transformer;
use gguf::{GgufFile, MetaValue, TensorInfo};
use stream::{GgufStream, StreamError};
use transformer::*;

const EMBD: usize = 8;
const FF: usize = 8;
const VOCAB: usize = 5;
const LAYERS: usize = 2;

fn tensor(name: &str, dims: &[u64]) -> TensorInfo {
    TensorInfo { name: name.to_string(), dims: dims.to_vec(), ty: 0, offset: 0 }
}

fn make_stream() -> GgufStream {
    let mut tensors = Vec::new();
    let mut data: Vec<Vec<f32>> = Vec::new();
    let push = |t: TensorInfo, tensors: &mut Vec<TensorInfo>,
                    data: &mut Vec<Vec<f32>>| {
        let n: u64 = t.dims.iter().product();
        data.push((0..n).map(|i| ((i % 13) as f32 - 6.0) * 0.03).collect());
        tensors.push(t);
    };
    push(tensor("token_embd.weight", &[EMBD as u64, VOCAB as u64]), &mut tensors, &mut data);
    push(tensor("output.weight", &[EMBD as u64, VOCAB as u64]), &mut tensors, &mut data);
    push(tensor("output_norm.weight", &[EMBD as u64]), &mut tensors, &mut data);
    for l in 0..LAYERS {
        let b = format!("blk.{l}.");
        push(tensor(&format!("{b}attn_norm.weight"), &[EMBD as u64]), &mut tensors, &mut data);
        push(tensor(&format!("{b}attn_q.weight"), &[EMBD as u64, EMBD as u64]), &mut tensors, &mut data);
        push(tensor(&format!("{b}attn_k.weight"), &[EMBD as u64, 4]), &mut tensors, &mut data);
        push(tensor(&format!("{b}attn_v.weight"), &[EMBD as u64, 4]), &mut tensors, &mut data);
        if l == 0 {
            push(tensor(&format!("{b}attn_q.bias"), &[EMBD as u64]), &mut tensors, &mut data);
            push(tensor(&format!("{b}attn_k.bias"), &[4]), &mut tensors, &mut data);
            push(tensor(&format!("{b}attn_v.bias"), &[4]), &mut tensors, &mut data);
        }
        push(tensor(&format!("{b}attn_output.weight"), &[EMBD as u64, EMBD as u64]), &mut tensors, &mut data);
        push(tensor(&format!("{b}ffn_norm.weight"), &[EMBD as u64]), &mut tensors, &mut data);
        push(tensor(&format!("{b}ffn_gate.weight"), &[EMBD as u64, FF as u64]), &mut tensors, &mut data);
        push(tensor(&format!("{b}ffn_up.weight"), &[EMBD as u64, FF as u64]), &mut tensors, &mut data);
        push(tensor(&format!("{b}ffn_down.weight"), &[FF as u64, EMBD as u64]), &mut tensors, &mut data);
    }
    let metadata = vec![
        ("general.architecture".to_string(), MetaValue::Str("qwen2".to_string())),
        ("qwen2.embedding_length".to_string(), MetaValue::Uint(EMBD as u64)),
        ("qwen2.block_count".to_string(), MetaValue::Uint(LAYERS as u64)),
        ("qwen2.attention.head_count".to_string(), MetaValue::Uint(2)),
        ("qwen2.attention.head_count_kv".to_string(), MetaValue::Uint(1)),
        ("qwen2.feed_forward_length".to_string(), MetaValue::Uint(FF as u64)),
        ("qwen2.rope.freq_base".to_string(), MetaValue::Float(10000.0)),
    ];
    GgufStream {
        parsed: GgufFile { version: 3, metadata, tensors, alignment: 32, data_offset: 0 },
        data,
    }
}

// Seeded xorshift for Jeff random picks (deterministic).
fn rnd(state: &mut u64) -> u64 {
    let mut x = *state;
    x ^= x << 13; x ^= x >> 7; x ^= x << 17;
    *state = x;
    x
}

fn main() {
    std::panic::set_hook(Box::new(|_| {}));
    let mut pass = 0;
    let mut check = |name: &str, ok: bool| {
        assert!(ok, "FAIL {name}");
        pass += 1;
        println!("PASS {name}");
    };

    // sample: empty (limit-1 of len>=1), single, NaN/inf pins
    check("sample-empty-temp-pos-no-panic",
          std::panic::catch_unwind(|| sample(&[], 1.0, 1.0, &mut 1u64)).ok() == Some(0));
    check("sample-empty-temp0", sample(&[], 0.0, 1.0, &mut 7u64) == 0);
    check("sample-single", sample(&[5.0], 1.0, 1.0, &mut 3u64) == 0);
    // Round 37: NaN sample fixed (was pin == 2):
    check("sample-nan-greedy",
          sample(&[f32::NAN, f32::NAN, f32::NAN], 1.0, 1.0, &mut 42u64) == 0);
    check("argmax-nan-pin-unchanged",
          argmax(&[f32::NAN, 1.0]) == 0 && argmax(&[]) == 0
          && argmax(&[1.0, f32::INFINITY]) == 1);
    // argmax/sample result bound: boundary + seeded random
    {
        let mut seed = 0x1234_5678_9abc_def1u64;
        let mut ok = true;
        for len in [1usize, 2, 3, 17, 256] {
            for _ in 0..40 {
                let logits: Vec<f32> = (0..len)
                    .map(|_| (rnd(&mut seed) % 2000) as f32 * 0.01 - 10.0).collect();
                ok &= argmax(&logits) < len;
                ok &= sample(&logits, 0.7, 0.9, &mut seed) < len;
                ok &= sample(&logits, f32::NAN, f32::NAN, &mut seed) < len;
            }
        }
        check("argmax-sample-bound-seeded", ok);
    }
    // xorshift64 nonzero: extremes + seeded random
    {
        let mut ok = true;
        for s0 in [0u64, 1, u64::MAX, u64::MAX / 2, 0x9E3779B97F4A7C15] {
            let mut s = s0;
            for _ in 0..100 { ok &= xorshift64(&mut s) != 0; }
        }
        let mut seed = 99u64;
        for _ in 0..1000 {
            let mut s = rnd(&mut seed);
            ok &= xorshift64(&mut s) != 0;
        }
        check("xorshift-nonzero-extremes", ok);
    }
    // rand_f32 in [0,1): extremes + seeded
    {
        let mut ok = true;
        for s0 in [0u64, 1, u64::MAX, u64::MAX / 2] {
            let mut s = s0;
            for _ in 0..1000 {
                let r = rand_f32(&mut s);
                ok &= (0.0..1.0).contains(&r);
            }
        }
        check("rand-f32-range-extremes", ok);
    }
    // rmsnorm: short w/out no panic, valid case unchanged,
    // empty no-op, NaN/inf propagate (pin)
    {
        let x = [1.0f32, 2.0, 3.0, 4.0];
        let mut out = [9.0f32; 4];
        let r = std::panic::catch_unwind(|| {
            let mut o = [9.0f32; 4];
            rmsnorm(&x, &[1.0], &mut o);
            o
        });
        check("rmsnorm-short-w-no-panic", r.is_ok());
        let r2 = std::panic::catch_unwind(|| {
            let mut o = [9.0f32; 1];
            rmsnorm(&x, &[1.0; 4], &mut o);
            o
        });
        check("rmsnorm-short-out-no-panic", r2.is_ok());
        rmsnorm(&x, &[1.0, 0.5, 2.0, -1.0], &mut out);
        let ms = (1.0f64 + 4.0 + 9.0 + 16.0) / 4.0;
        let inv = 1.0 / (ms + 1e-6).sqrt();
        check("rmsnorm-valid-unchanged",
              (0..4).all(|i| (out[i] as f64
                  - x[i] as f64 * inv * [1.0, 0.5, 2.0, -1.0][i]).abs() < 1e-6));
        let mut sentinel = [7.0f32; 2];
        rmsnorm(&[], &[], &mut sentinel[..0]);
        check("rmsnorm-empty-noop", sentinel == [7.0, 7.0]);
        let mut o = [0.0f32; 2];
        rmsnorm(&[f32::NAN, 1.0], &[1.0, 1.0], &mut o);
        check("rmsnorm-nan-propagates-pin", o[0].is_nan());
    }
    // from_parsed validation
    {
        let s = make_stream();
        let m = Model::from_parsed(&s.parsed, 6).unwrap();
        check("model-valid", m.n_embd == 8 && m.head_dim == 4 && m.vocab == VOCAB);
        check("kv-bytes-valid", m.kv_bytes() == 2 * 6 * 4 * 8);
        // odd head_dim: embd 6, heads 2 -> head_dim 3
        let mut s = make_stream();
        s.parsed.metadata[1].1 = MetaValue::Uint(6);
        check("model-odd-head-dim-err", Model::from_parsed(&s.parsed, 6).is_err());
        // rope_base NaN / inf / 0 / negative / tiny-positive
        for (val, ok) in [(f64::NAN, false), (f64::INFINITY, false),
                          (0.0, false), (-10000.0, false),
                          (1.0, true), (10000.0, true), (1e9, true), (1e30, false)] {
            let mut s = make_stream();
            let i = s.parsed.metadata.iter()
                .position(|(k, _)| k == "qwen2.rope.freq_base").unwrap();
            s.parsed.metadata[i].1 = MetaValue::Float(val);
            check(&format!("model-rope-base-{val}"),
                  Model::from_parsed(&s.parsed, 6).is_ok() == ok);
        }
        // tensor dim mismatch: attn_q rows 3 != n_embd
        let mut s = make_stream();
        let i = s.parsed.tensors.iter()
            .position(|t| t.name == "blk.0.attn_q.weight").unwrap();
        s.parsed.tensors[i].dims = vec![8, 3];
        check("model-dim-mismatch-err", Model::from_parsed(&s.parsed, 6).is_err());
        // bias length mismatch
        let mut s = make_stream();
        let i = s.parsed.tensors.iter()
            .position(|t| t.name == "blk.0.attn_k.bias").unwrap();
        s.parsed.tensors[i].dims = vec![3];
        check("model-bias-dim-mismatch-err", Model::from_parsed(&s.parsed, 6).is_err());
        // token_embd cols mismatch
        let mut s = make_stream();
        s.parsed.tensors[0].dims = vec![7, VOCAB as u64];
        check("model-embd-dim-mismatch-err", Model::from_parsed(&s.parsed, 6).is_err());
    }
    // kv_bytes saturation at type extremes (no panic/wrap)
    {
        let s = make_stream();
        let mut m = Model::from_parsed(&s.parsed, 6).unwrap();
        m.n_layer = usize::MAX;
        let r = std::panic::catch_unwind(|| m.kv_bytes());
        check("kv-bytes-saturates", r.ok() == Some(usize::MAX));
        m.n_layer = usize::MAX / 2;
        m.max_pos = 1; m.kv_dim = 1;
        check("kv-bytes-half-max-saturates", m.kv_bytes() == usize::MAX);
        m.n_layer = usize::MAX / 16;
        check("kv-bytes-exact-below-max", m.kv_bytes() == (usize::MAX / 16) * 8);
        // Intermediate overflow then zero factor: exact
        // product 0, not MAX (round-37 attempt-8
        // counterexample to the checked_mul chain).
        m.n_layer = 1usize << 32;
        m.max_pos = 1usize << 32;
        m.kv_dim = 0;
        check("r37-kv-bytes-overflow-then-zero", m.kv_bytes() == 0);
    }
    // forward / forward_batch edges
    {
        let mut s = make_stream();
        let m = Model::from_parsed(&s.parsed, 6).unwrap();
        let mut st = RunState::new(&m);
        check("forward-valid", forward(&mut s, &m, &mut st, 1, 0).is_ok());
        check("forward-token-boundary",
              forward(&mut s, &m, &mut st, VOCAB - 1, 1).is_ok()
              && forward(&mut s, &m, &mut st, VOCAB, 1)
                  == Err(StreamError::BadTensorIndex)
              && forward(&mut s, &m, &mut st, VOCAB + 1, 1)
                  == Err(StreamError::BadTensorIndex));
        check("forward-pos-boundary",
              forward(&mut s, &m, &mut st, 1, 5).is_ok()
              && forward(&mut s, &m, &mut st, 1, 6)
                  == Err(StreamError::BadTensorIndex));
        // mismatched RunState: logits/scores/kv too small
        let mut st_bad = RunState::new(&m);
        st_bad.logits.truncate(2);
        st_bad.scores.truncate(1);
        st_bad.kv_k.truncate(3);
        let r = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            forward(&mut s, &m, &mut st_bad, 1, 0)
        }));
        check("forward-mismatched-runstate-err-not-panic",
              matches!(r, Ok(Err(StreamError::BadTensorIndex))));
        // batch pos0 overflow extremes
        let mut st = RunState::new(&m);
        for pos0 in [usize::MAX, usize::MAX - 1, usize::MAX / 2] {
            let r = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                forward_batch(&mut s, &m, &mut st, &[1], pos0, true)
            }));
            check(&format!("batch-pos0-{pos0}-err"),
                  matches!(r, Ok(Err(StreamError::BadTensorIndex))));
        }
        check("batch-boundary",
              forward_batch(&mut s, &m, &mut st, &[1, 3], 4, true).is_ok()
              && forward_batch(&mut s, &m, &mut st, &[1, 3], 5, true)
                  == Err(StreamError::BadTensorIndex)
              && forward_batch(&mut s, &m, &mut st, &[], 0, true)
                  == Err(StreamError::BadTensorIndex));
        // batch vs sequential still agree
        let mut st_seq = RunState::new(&m);
        for (pos, tok) in [1usize, 3, 0, 4].iter().enumerate() {
            forward(&mut s, &m, &mut st_seq, *tok, pos).unwrap();
        }
        let mut st_batch = RunState::new(&m);
        forward_batch(&mut s, &m, &mut st_batch, &[1, 3, 0, 4], 0, true).unwrap();
        check("batch-vs-sequential",
              st_batch.logits.iter().zip(&st_seq.logits)
                  .all(|(a, b)| (a - b).abs() < 1e-5));
    }


    // ---- round 37 ----
    {
        check("r37-sample-all-nan-greedy",
              sample(&[f32::NAN, f32::NAN], 1.0, 1.0, &mut 42u64) == 0);
        check("r37-sample-one-nan-excluded",
              sample(&[f32::NAN, 1.0, 0.0], 1.0, 1.0, &mut 42u64) != 0);
        check("r37-sample-nan-temp-greedy",
              sample(&[1.0, 2.0, 0.0], f32::NAN, 1.0, &mut 42u64) == 1);
        check("r37-sample-inf-wins",
              sample(&[f32::INFINITY, 1.0], 1.0, 1.0, &mut 42u64) == 0
              && sample(&[f32::NEG_INFINITY, f32::NEG_INFINITY], 1.0, 1.0, &mut 42u64) == 0);
        let mut s = make_stream();
        let m = Model::from_parsed(&s.parsed, 6).unwrap();
        s.data[m.attn_norm[0]][0] = f32::NAN;
        let mut st = RunState::new(&m);
        check("r37-nan-norm-forward-err",
              forward(&mut s, &m, &mut st, 1, 0)
              == Err(StreamError::NonFiniteWeight));
        let mut s = make_stream();
        let m = Model::from_parsed(&s.parsed, 6).unwrap();
        s.data[m.attn_q[0]][0] = 1e30;
        let mut st = RunState::new(&m);
        check("r37-huge-weight-forward-err",
              forward(&mut s, &m, &mut st, 1, 0)
              == Err(StreamError::NonFiniteWeight));
        let s = make_stream();
        check("r37-maxpos-cap-err",
              Model::from_parsed(&s.parsed, 1048577).is_err());
    }

    println!("{pass} passed");
}
