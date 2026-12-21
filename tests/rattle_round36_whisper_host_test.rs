//! Host regression tests for the Rattle round 36
//! whisper bug merge-backs (kernel/src/common/ai/
//! whisper.rs, GUID ebb0aebd-9ea9-5eae-9c49-
//! 711c5b0490d6).
//!
//! Bugs fixed both sides (full differential in
//! LenaOS-Rattle components/whisper/tests/
//! differential.rs, 110 checks):
//!   - mel_bins=0 panic (mel.len() / mel_bins) and
//!     unbounded/truncating metadata: dims capped,
//!     Uint above u32::MAX rejected, token ids
//!     checked against vocab, token list length
//!     validated before decode;
//!   - NaN logits partial_cmp().unwrap() panic in
//!     beam top-8: non-finite weights rejected at
//!     load (round 31), non-finite logits a loud
//!     error, beam selection total_cmp + finite
//!     filter;
//!   - beam eos poisoning: log-sum-exp was over
//!     the full vocab, so a huge logit on a token
//!     that can never be emitted (id > eos,
//!     suppressed, trigram-banned) made every
//!     allowed log-prob ~-100 and length
//!     normalisation favoured long hypotheses --
//!     LSE is over allowed candidates only now;
//!   - WAV permissiveness: RIFF size ignored,
//!     chunk sizes clamped, duplicate fmt/data
//!     last-wins, data before fmt, fmt < 16
//!     silently ignored -- strict RIFF walk now
//!     (exact size, chunks fit, fmt first/once,
//!     consistent byte_rate/block_align, whole
//!     frames, no trailing bytes);
//!   - tanh/gelu NaN, reflect_idx i64::MIN,
//!     log_mel/layernorm/attn/conv shape panics,
//!     record ms uncapped (49 days).
//!
//! This test includes the real kernel whisper.rs
//! with real ai/math.rs, ai/dequant.rs,
//! ai/matmul.rs, ai/gguf.rs and
//! drivers/audio/pcm.rs, over stubbed
//! stream/timer/fs/capture/ask edges (absolute
//! #[path]s) serving a hand-built tiny synthetic
//! model (same as the differential builder).
//! Boundary method (Jeff): limit-1/limit/limit+1,
//! seeded random in range, above, below, type
//! extremes. spin/lazy_static stub rlibs first
//! (as round 35 piper):
//!   printf '%s' 'pub struct Mutex<T>(std::sync::Mutex<T>);
//!     impl<T> Mutex<T> { pub const fn new(v:T)->Self{Mutex(std::sync::Mutex::new(v))}
//!     pub fn lock(&self)->std::sync::MutexGuard<'\''_,T>{self.0.lock().unwrap()} }' \
//!     | ~/.cargo/bin/rustc --edition 2021 --crate-name spin \
//!       --crate-type rlib - -o /tmp/libspin.rlib
//!   printf '%s' 'pub struct Lazy<T>{cell:std::sync::OnceLock<T>,init:fn()->T}
//!     impl<T> Lazy<T>{pub const fn new(init:fn()->T)->Self{Lazy{cell:std::sync::OnceLock::new(),init}}}
//!     impl<T> std::ops::Deref for Lazy<T>{type Target=T;fn deref(&self)->&T{self.cell.get_or_init(self.init)}}
//!     #[macro_export] macro_rules! lazy_static {
//!       ($(#[$a:meta])* static ref $n:ident: $t:ty = $e:expr;) => {
//!         static $n: $crate::Lazy<$t> = $crate::Lazy::new(|| $e); }; }' \
//!     | ~/.cargo/bin/rustc --edition 2021 --crate-name lazy_static \
//!       --crate-type rlib - -o /tmp/liblazy_static.rlib
//!   ~/.cargo/bin/rustc -O -C overflow-checks=on \
//!     --edition 2021 --extern spin=/tmp/libspin.rlib \
//!     --extern lazy_static=/tmp/liblazy_static.rlib \
//!     tests/rattle_round36_whisper_host_test.rs \
//!     -o /tmp/r36whisper && timeout 60 /tmp/r36whisper
extern crate alloc;

pub static LOG: std::sync::Mutex<Vec<String>> =
    std::sync::Mutex::new(Vec::new());
pub static FILES: std::sync::Mutex<Vec<(String, Vec<u8>)>> =
    std::sync::Mutex::new(Vec::new());
pub static CAPTURE: std::sync::Mutex<Vec<u32>> =
    std::sync::Mutex::new(Vec::new());
pub static ASKS: std::sync::Mutex<Vec<String>> =
    std::sync::Mutex::new(Vec::new());

#[macro_export]
macro_rules! println {
    ($($t:tt)*) => {{
        let line = std::format!($($t)*);
        $crate::LOG.lock().unwrap().push(line);
    }};
}

// --- drivers / fs stubs, real pcm ---
pub mod drivers {
    pub mod timer {
        static TICKS: std::sync::atomic::AtomicU64 =
            std::sync::atomic::AtomicU64::new(0);
        pub fn ticks() -> u64 {
            TICKS.fetch_add(7, std::sync::atomic::Ordering::SeqCst) + 7
        }
        pub fn watchdog_kick() {}
    }
    pub mod audio {
        pub const SAMPLE_RATE: u32 = 48000;
        #[path = "/home/hatch/workspace/lenaos-bugfix/kernel/src/common/drivers/audio/pcm.rs"]
        pub mod pcm;
        pub fn capture_utterance_ms(ms: u32) -> Result<Vec<i16>, &'static str> {
            crate::CAPTURE.lock().unwrap().push(ms);
            Ok(vec![10000; 1600])
        }
    }
}
pub mod fs {
    pub mod boot_disk {
        pub fn read_file(path: &str) -> Option<Vec<u8>> {
            crate::FILES
                .lock()
                .unwrap()
                .iter()
                .find(|(p, _)| p == path)
                .map(|(_, d)| d.clone())
        }
    }
}

// --- ai: real math/gguf/dequant/matmul/whisper,
// stub stream (slice-backed, registry) + ask ---
pub mod ai {
    #[path = "/home/hatch/workspace/lenaos-bugfix/kernel/src/common/ai/math.rs"]
    pub mod math;
    #[path = "/home/hatch/workspace/lenaos-bugfix/kernel/src/common/ai/gguf.rs"]
    pub mod gguf;

    pub mod stream {
        use super::gguf::GgufFile;
        use std::collections::HashMap;
        #[derive(Debug, Clone, Copy, PartialEq, Eq)]
        pub enum StreamError {
            NotFound,
            BadTensorIndex,
            UnknownTensorType,
            TensorTruncated,
            NonFiniteWeight,
        }
        impl std::fmt::Display for StreamError {
            fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str(match self {
                    StreamError::NotFound => "cannot open file",
                    StreamError::BadTensorIndex => "no such tensor",
                    StreamError::UnknownTensorType => {
                        "tensor has an unknown ggml type"
                    }
                    StreamError::TensorTruncated => {
                        "tensor data ends before the tensor does"
                    }
                    StreamError::NonFiniteWeight => {
                        "tensor contains a non-finite weight"
                    }
                })
            }
        }
        pub struct HostModel {
            pub parsed: GgufFile,
            pub data: Vec<u8>,
        }
        pub static MODELS: std::sync::Mutex<Option<HashMap<String, HostModel>>> =
            std::sync::Mutex::new(None);
        pub fn register(path: &str, model: HostModel) {
            MODELS
                .lock()
                .unwrap()
                .get_or_insert_with(HashMap::new)
                .insert(path.to_string(), model);
        }
        pub struct GgufStream {
            pub parsed: GgufFile,
            pub file_size: u64,
            data: Vec<u8>,
            cache_loaded: bool,
        }
        impl GgufStream {
            pub fn open_with_arrays(path: &str) -> Result<Self, StreamError> {
                let guard = MODELS.lock().unwrap();
                let m = guard
                    .as_ref()
                    .and_then(|map| map.get(path))
                    .ok_or(StreamError::NotFound)?;
                Ok(GgufStream {
                    parsed: GgufFile {
                        version: m.parsed.version,
                        metadata: m.parsed.metadata.clone(),
                        tensors: m.parsed.tensors.clone(),
                        alignment: m.parsed.alignment,
                        data_offset: m.parsed.data_offset,
                    },
                    file_size: m.data.len() as u64,
                    data: m.data.clone(),
                    cache_loaded: false,
                })
            }
            pub fn read_tensor(
                &mut self,
                index: usize,
                offset: u64,
                buf: &mut [u8],
            ) -> Result<usize, StreamError> {
                let t = self
                    .parsed
                    .tensors
                    .get(index)
                    .ok_or(StreamError::BadTensorIndex)?;
                let size = t
                    .size_bytes()
                    .ok_or(StreamError::UnknownTensorType)?;
                if offset >= size || buf.is_empty() {
                    return Ok(0);
                }
                let file_off = self
                    .parsed
                    .data_offset
                    .checked_add(t.offset)
                    .and_then(|o| o.checked_add(offset))
                    .ok_or(StreamError::TensorTruncated)?;
                if file_off > self.data.len() as u64 {
                    return Err(StreamError::TensorTruncated);
                }
                let start = file_off as usize;
                let want = (buf.len() as u64).min(size - offset) as usize;
                let n = want.min(self.data.len() - start);
                if n == 0 {
                    return Err(StreamError::TensorTruncated);
                }
                buf[..n].copy_from_slice(&self.data[start..start + n]);
                Ok(n)
            }
            pub fn load_cache(&mut self, budget: u64) -> bool {
                if self.cache_loaded {
                    return true;
                }
                if self.file_size > budget {
                    return false;
                }
                self.cache_loaded = true;
                true
            }
            pub fn cache_bytes(&self) -> u64 {
                if self.cache_loaded {
                    self.file_size
                } else {
                    0
                }
            }
            pub fn cached_range(
                &self,
                index: usize,
                offset: u64,
                len: usize,
            ) -> Option<&[u8]> {
                if !self.cache_loaded {
                    return None;
                }
                let t = self.parsed.tensors.get(index)?;
                let size = t.size_bytes()?;
                if offset.checked_add(len as u64)? > size {
                    return None;
                }
                let start = self
                    .parsed
                    .data_offset
                    .checked_add(t.offset)?
                    .checked_add(offset)? as usize;
                self.data.get(start..start.checked_add(len)?)
            }
        }
        pub fn heap_free() -> u64 {
            1 << 30
        }
    }

    #[path = "/home/hatch/workspace/lenaos-bugfix/kernel/src/common/ai/dequant.rs"]
    pub mod dequant;
    #[path = "/home/hatch/workspace/lenaos-bugfix/kernel/src/common/ai/matmul.rs"]
    pub mod matmul;

    pub mod ask {
        pub fn cmd_ask(arg: &str) {
            crate::ASKS.lock().unwrap().push(arg.to_string());
        }
    }

    #[path = "/home/hatch/workspace/lenaos-bugfix/kernel/src/common/ai/whisper.rs"]
    pub mod whisper;
}

use ai::gguf::{GgufFile, MetaValue, TensorInfo};
use ai::stream::{register, GgufStream, HostModel};
use ai::whisper::*;

// ---------- tiny synthetic model (as differential) ----------
// d=4, heads=2, 1+1 layers, ffn=8, mel_bins=2, vocab=8,
// sot=5 transcribe=6 no_timestamps=7 eos=4; expected
// ids=[1], text=" one" (hand-derived in differential).
type Meta = Vec<(String, MetaValue)>;
type Tensors = Vec<(String, Vec<u64>, Vec<f32>)>;
fn zeros(n: usize) -> Vec<f32> {
    vec![0.0; n]
}
fn set_tensor(t: &mut Tensors, name: &str, dims: Vec<u64>, data: Vec<f32>) {
    if let Some(e) = t.iter_mut().find(|e| e.0 == name) {
        e.1 = dims;
        e.2 = data;
    } else {
        t.push((name.to_string(), dims, data));
    }
}
fn set_meta(m: &mut Meta, key: &str, v: MetaValue) {
    if let Some(e) = m.iter_mut().find(|e| e.0 == key) {
        e.1 = v;
    } else {
        m.push((key.to_string(), v));
    }
}
fn base_meta() -> Meta {
    let u = |k: &str, v: u64| (k.to_string(), MetaValue::Uint(v));
    vec![
        ("general.architecture".into(), MetaValue::Str("whisper".into())),
        u("stt.whisper.encoder.d_model", 4),
        u("stt.whisper.encoder.n_heads", 2),
        u("stt.whisper.encoder.n_layers", 1),
        u("stt.whisper.decoder.n_layers", 1),
        u("stt.whisper.encoder.ffn_dim", 8),
        u("stt.whisper.encoder.num_mel_bins", 2),
        u("stt.whisper.decoder.vocab_size", 8),
        u("stt.whisper.encoder.max_source_positions", 64),
        u("stt.whisper.decoder.max_target_positions", 16),
        u("stt.whisper.sot_token_id", 5),
        u("stt.whisper.transcribe_token_id", 6),
        u("stt.whisper.no_timestamps_token_id", 7),
        u("tokenizer.ggml.eos_token_id", 4),
        ("stt.whisper.suppress_tokens".into(), MetaValue::IntArray(vec![])),
        ("stt.whisper.begin_suppress_tokens".into(), MetaValue::IntArray(vec![])),
        ("tokenizer.ggml.tokens".into(), MetaValue::StrArray(vec![
            "\u{120}zero".into(), "\u{120}one".into(), "\u{120}two".into(),
            "\u{120}three".into(), "<|endoftext|>".into(),
            "<|startoftranscript|>".into(), "<|transcribe|>".into(),
            "<|notimestamps|>".into(),
        ])),
    ]
}
fn add_norm(t: &mut Tensors, prefix: &str) {
    set_tensor(t, &format!("{prefix}.weight"), vec![4], vec![1.0; 4]);
    set_tensor(t, &format!("{prefix}.bias"), vec![4], zeros(4));
}
fn add_linear(t: &mut Tensors, prefix: &str, in_d: u64, out_d: u64, bias: bool) {
    set_tensor(t, &format!("{prefix}.weight"), vec![in_d, out_d],
               zeros((in_d * out_d) as usize));
    if bias {
        set_tensor(t, &format!("{prefix}.bias"), vec![out_d], zeros(out_d as usize));
    }
}
fn add_ffn(t: &mut Tensors, prefix: &str) {
    add_linear(t, &format!("{prefix}.fc1"), 4, 8, true);
    add_linear(t, &format!("{prefix}.fc2"), 8, 4, true);
}
fn base_tensors() -> Tensors {
    let mut t: Tensors = Vec::new();
    set_tensor(&mut t, "frontend.mel_filterbank", vec![201, 2], zeros(402));
    set_tensor(&mut t, "frontend.window", vec![400], zeros(400));
    set_tensor(&mut t, "enc.conv.0.weight", vec![3, 2, 4], zeros(24));
    set_tensor(&mut t, "enc.conv.0.bias", vec![4], zeros(4));
    set_tensor(&mut t, "enc.conv.1.weight", vec![3, 4, 4], zeros(48));
    set_tensor(&mut t, "enc.conv.1.bias", vec![4], zeros(4));
    set_tensor(&mut t, "enc.pos_emb.weight", vec![4, 64], zeros(256));
    add_norm(&mut t, "enc.blocks.0.norm_attn");
    add_linear(&mut t, "enc.blocks.0.attn.q", 4, 4, true);
    add_linear(&mut t, "enc.blocks.0.attn.k", 4, 4, false);
    add_linear(&mut t, "enc.blocks.0.attn.v", 4, 4, true);
    add_linear(&mut t, "enc.blocks.0.attn.out", 4, 4, true);
    add_norm(&mut t, "enc.blocks.0.norm_ffn");
    add_ffn(&mut t, "enc.blocks.0.ffn");
    add_norm(&mut t, "enc.final_norm");
    let mut emb = zeros(32);
    emb[4] = 10.0;
    emb[16] = -1.0;
    emb[20] = 1.0;
    emb[28] = 1.0;
    set_tensor(&mut t, "dec.token_embd.weight", vec![4, 8], emb);
    let mut pos = zeros(64);
    pos[12] = -20.0;
    set_tensor(&mut t, "dec.pos_emb.weight", vec![4, 16], pos);
    add_norm(&mut t, "dec.blocks.0.norm_self");
    add_linear(&mut t, "dec.blocks.0.self_attn.q", 4, 4, true);
    add_linear(&mut t, "dec.blocks.0.self_attn.k", 4, 4, false);
    add_linear(&mut t, "dec.blocks.0.self_attn.v", 4, 4, true);
    add_linear(&mut t, "dec.blocks.0.self_attn.out", 4, 4, true);
    add_norm(&mut t, "dec.blocks.0.norm_cross");
    add_linear(&mut t, "dec.blocks.0.cross_attn.q", 4, 4, true);
    add_linear(&mut t, "dec.blocks.0.cross_attn.k", 4, 4, false);
    add_linear(&mut t, "dec.blocks.0.cross_attn.v", 4, 4, true);
    add_linear(&mut t, "dec.blocks.0.cross_attn.out", 4, 4, true);
    add_norm(&mut t, "dec.blocks.0.norm_ffn");
    add_ffn(&mut t, "dec.blocks.0.ffn");
    add_norm(&mut t, "dec.final_norm");
    t
}
fn assemble(meta: Meta, tensors: Tensors) -> HostModel {
    let mut data: Vec<u8> = Vec::new();
    let mut infos = Vec::new();
    for (name, dims, vals) in &tensors {
        infos.push(TensorInfo {
            name: name.clone(),
            dims: dims.clone(),
            ty: 0,
            offset: data.len() as u64,
        });
        for v in vals {
            data.extend_from_slice(&v.to_le_bytes());
        }
    }
    HostModel {
        parsed: GgufFile {
            version: 3,
            metadata: meta,
            tensors: infos,
            alignment: 32,
            data_offset: 0,
        },
        data,
    }
}
fn model() -> HostModel {
    assemble(base_meta(), base_tensors())
}
fn model_with(f: impl FnOnce(&mut Meta, &mut Tensors)) -> HostModel {
    let (mut m, mut t) = (base_meta(), base_tensors());
    f(&mut m, &mut t);
    assemble(m, t)
}
static SEQ: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
fn transcribe(m: HostModel, samples: &[i16]) -> Result<Transcript, String> {
    let n = SEQ.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
    let path = format!("m{n}.gguf");
    register(&path, m);
    let mut stream = GgufStream::open_with_arrays(&path).unwrap();
    transcribe_pcm(&mut stream, samples)
}
fn err_of(r: Result<Transcript, String>) -> String {
    match r {
        Ok(_) => String::new(),
        Err(e) => e,
    }
}
fn loud(n: usize) -> Vec<i16> {
    vec![10000; n]
}

// ---------- WAV builder (strict-valid) ----------
fn chunk(id: &[u8; 4], payload: &[u8]) -> Vec<u8> {
    let mut v = Vec::new();
    v.extend_from_slice(id);
    v.extend_from_slice(&(payload.len() as u32).to_le_bytes());
    v.extend_from_slice(payload);
    if payload.len() % 2 == 1 {
        v.push(0);
    }
    v
}
fn riff(chunks: &[Vec<u8>]) -> Vec<u8> {
    let mut v = b"RIFF".to_vec();
    v.extend_from_slice(&0u32.to_le_bytes());
    v.extend_from_slice(b"WAVE");
    for c in chunks {
        v.extend_from_slice(c);
    }
    let size = (v.len() - 8) as u32;
    v[4..8].copy_from_slice(&size.to_le_bytes());
    v
}
fn fmt_payload(format: u16, channels: u16, rate: u32, bits: u16) -> Vec<u8> {
    let mut p = Vec::new();
    p.extend_from_slice(&format.to_le_bytes());
    p.extend_from_slice(&channels.to_le_bytes());
    p.extend_from_slice(&rate.to_le_bytes());
    p.extend_from_slice(&(rate * channels as u32 * 2).to_le_bytes());
    p.extend_from_slice(&(channels * 2).to_le_bytes());
    p.extend_from_slice(&bits.to_le_bytes());
    p
}
fn pcm_bytes(samples: &[i16]) -> Vec<u8> {
    samples.iter().flat_map(|s| s.to_le_bytes()).collect()
}
fn wav(format: u16, channels: u16, rate: u32, bits: u16, samples: &[i16]) -> Vec<u8> {
    riff(&[
        chunk(b"fmt ", &fmt_payload(format, channels, rate, bits)),
        chunk(b"data", &pcm_bytes(samples)),
    ])
}

fn main() {
    let mut pass = 0;
    let mut check = |name: &str, ok: bool| {
        assert!(ok, "FAIL {name}");
        pass += 1;
        std::println!("PASS {name}");
    };

    let tr = transcribe(model(), &loud(1600)).unwrap();
    check("synthetic-transcribe", tr.ids == vec![1] && tr.text == " one"
        && tr.mel_frames == 110 && tr.enc_frames == 55 && !tr.truncated);

    check("mel-bins-zero-rejected",
        err_of(transcribe(model_with(|m, t| {
            set_meta(m, "stt.whisper.encoder.num_mel_bins", MetaValue::Uint(0));
            set_tensor(t, "frontend.mel_filterbank", vec![201, 0], zeros(0));
        }), &loud(1600))).contains("bad whisper dims"));
    check("config-caps-boundary", {
        let bad = |key: &str, v: u64| {
            transcribe(model_with(|m, _| {
                set_meta(m, key, MetaValue::Uint(v))
            }), &loud(1600)).is_err()
        };
        bad("stt.whisper.encoder.num_mel_bins", 513)
            && bad("stt.whisper.encoder.num_mel_bins", (1u64 << 32) + 2)
            && bad("stt.whisper.encoder.d_model", 4097)
            && bad("stt.whisper.encoder.n_heads", 65)
            && bad("stt.whisper.encoder.n_layers", 65)
            && bad("stt.whisper.encoder.ffn_dim", 0)
            && bad("stt.whisper.decoder.vocab_size", 262145)
            && bad("stt.whisper.sot_token_id", 8)
            && bad("tokenizer.ggml.eos_token_id", u64::MAX)
    });
    check("nan-weight-rejected",
        err_of(transcribe(model_with(|m, t| {
            set_meta(m, "stt.whisper.decoder.vocab_size", MetaValue::Uint(16));
            set_meta(m, "tokenizer.ggml.eos_token_id", MetaValue::Uint(15));
            if let Some((_, MetaValue::StrArray(toks))) =
                m.iter_mut().find(|e| e.0 == "tokenizer.ggml.tokens")
            {
                while toks.len() < 16 {
                    toks.push("x".into());
                }
            }
            let mut emb = zeros(64);
            emb[28] = f32::NAN;
            set_tensor(t, "dec.token_embd.weight", vec![4, 16], emb);
        }), &loud(1600))).contains("non-finite"));
    check("beam-above-eos-no-poison",
        transcribe(model_with(|_, t| {
            let e = t.iter_mut()
                .find(|e| e.0 == "dec.token_embd.weight").unwrap();
            e.2[24] = 100.0; // token 6 (> eos) row
        }), &loud(1600)).unwrap().ids == vec![1]);
    check("beam-suppressed-no-poison",
        transcribe(model_with(|m, t| {
            set_meta(m, "stt.whisper.suppress_tokens",
                     MetaValue::IntArray(vec![2]));
            let e = t.iter_mut()
                .find(|e| e.0 == "dec.token_embd.weight").unwrap();
            e.2[8] = 100.0; // token 2 row
        }), &loud(1600)).unwrap().ids == vec![1]);
    check("tokens-short-rejected",
        err_of(transcribe(model_with(|m, _| {
            set_meta(m, "tokenizer.ggml.tokens",
                     MetaValue::StrArray(vec!["x".into()]))
        }), &loud(1600))).contains("fewer than vocab"));

    check("wav-valid-and-rates",
        parse_wav_16k_mono(&wav(1, 1, 16000, 16, &[-32768, 0, 32767])).unwrap()
            == vec![-32768, 0, 32767]
        && parse_wav_16k_mono(&wav(1, 1, 8000, 16, &[0, 1600])).is_ok()
        && parse_wav_16k_mono(&wav(1, 1, 7999, 16, &[0])).is_err()
        && parse_wav_16k_mono(&wav(1, 1, 48001, 16, &[0])).is_err());
    check("wav-strict-walk", {
        let good = wav(1, 1, 16000, 16, &[1, 2, 3]);
        let mut minus = good.clone();
        let sz = u32::from_le_bytes(minus[4..8].try_into().unwrap());
        minus[4..8].copy_from_slice(&(sz - 1).to_le_bytes());
        let mut plus = good.clone();
        plus[4..8].copy_from_slice(&(sz + 1).to_le_bytes());
        let dup_data = riff(&[
            chunk(b"fmt ", &fmt_payload(1, 1, 16000, 16)),
            chunk(b"data", &pcm_bytes(&[1])),
            chunk(b"data", &pcm_bytes(&[2])),
        ]);
        let data_first = riff(&[
            chunk(b"data", &pcm_bytes(&[1])),
            chunk(b"fmt ", &fmt_payload(1, 1, 16000, 16)),
        ]);
        let mut trunc = b"data".to_vec();
        trunc.extend_from_slice(&100u32.to_le_bytes());
        trunc.extend_from_slice(&pcm_bytes(&[11, 22]));
        let trunc = riff(&[
            chunk(b"fmt ", &fmt_payload(1, 1, 16000, 16)),
            trunc,
        ]);
        let small_fmt = riff(&[
            chunk(b"fmt ", &[1, 0, 1, 0]),
            chunk(b"data", &pcm_bytes(&[5])),
        ]);
        parse_wav_16k_mono(&minus).is_err()
            && parse_wav_16k_mono(&plus).is_err()
            && parse_wav_16k_mono(&dup_data).is_err()
            && parse_wav_16k_mono(&data_first).is_err()
            && parse_wav_16k_mono(&trunc).is_err()
            && parse_wav_16k_mono(&small_fmt).is_err()
    });
    check("wav-seeded-mutations-no-panic", {
        let mut st: u64 = 0x243f6a8885a308d3;
        let mut rnd = move || {
            st = st.wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            (st >> 33) as u32
        };
        let mut ok = true;
        for _ in 0..500 {
            let samples: Vec<i16> = (0..(rnd() % 200))
                .map(|_| (rnd() % 65536) as u16 as i16)
                .collect();
            let bytes = drivers::audio::pcm::wav_encode_mono(&samples, 16000);
            if parse_wav_16k_mono(&bytes).unwrap() != samples {
                ok = false;
            }
            let mut m = bytes.clone();
            for _ in 0..4 {
                if !m.is_empty() {
                    let idx = (rnd() as usize) % m.len();
                    m[idx] = rnd() as u8;
                }
            }
            let _ = parse_wav_16k_mono(&m);
            let junk: Vec<u8> =
                (0..(rnd() % 200)).map(|_| rnd() as u8).collect();
            let _ = parse_wav_16k_mono(&junk);
        }
        ok
    });

    // Shell surface: preload/cache/voiceask/record cap.
    register("shell.gguf", model());
    evict_cache();
    check("shell-preload-resident",
        preload("shell.gguf").is_ok() && resident_bytes() > 0);
    FILES.lock().unwrap()
        .push(("a.wav".into(), wav(1, 1, 16000, 16, &loud(1600))));
    check("shell-transcribe-source",
        transcribe_source("shell.gguf", "a.wav") == Some("one".to_string()));
    cmd_voiceask("voiceask shell.gguf a.wav llm.gguf table");
    check("shell-voiceask-evicts",
        ASKS.lock().unwrap().clone()
            == vec!["ask llm.gguf table one".to_string()]
            && resident_bytes() == 0);
    cmd_listen("listen shell.gguf 4294967295");
    check("shell-record-cap",
        CAPTURE.lock().unwrap().last() == Some(&300000));
    cmd_whispertest();
    check("shell-whispertest",
        LOG.lock().unwrap().last().map(|l| l.as_str())
            == Some("[whispertest] 9/9 passed"));

    std::println!("{pass} passed");
}
