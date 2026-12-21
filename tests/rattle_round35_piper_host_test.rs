//! Host regression tests for the Rattle round 35 piper
//! bug merge-backs (kernel/src/common/ai/piper.rs, GUID
//! bee63ae2-9e14-52a8-b0fc-7fb9a6a92388).
//!
//! Bugs fixed both sides (full differential in
//! LenaOS-Rattle components/piper/tests/differential.rs,
//! 93 checks):
//!   - phoneme-map substring search: a string value or
//!     nested object containing `"h": [` injected a bogus
//!     id, exact JSON spacing was required, and symbols
//!     missing from a permuted voice map silently mixed in
//!     standard fallback ids -- now a real JSON-object
//!     parse, authoritative when parseable;
//!   - stale duplicates in the Rattle copy synced with
//!     canonical tts (cafe mid-char panic) and ai-math
//!     sqrt/ln/exp (inf/NaN/subnormal);
//!   - sigmoid/tanh NaN (their Rattle fin_le clauses were
//!     false for NaN), gelu(-inf) = NaN;
//!   - metadata zero/huge/wrong-type/truncating values:
//!     inter 0, sample_rate 0 (divide panic) / huge,
//!     unbounded layers/upsample stages/total;
//!   - tensor-shape trust: conv empty dims / k=0 div0 /
//!     surplus weights, conv_transpose stride>kernel pad
//!     underflow, short/unreadable bias/norm/affine-m,
//!     embedding OOV clamp + empty-embedding panic, exact
//!     stage channel counts;
//!   - read_f32_tensor element-count overflow (capped in
//!     Piper::weight here; the Rattle duplicate also
//!     checked + non-finite rejection synced);
//!   - spline filter=0 / non-finite conditioning -> NaN;
//!   - duration/gain NaN; cmd piperx prefix stripping;
//!   - unbounded text / phoneme-map input.
//!
//! This test includes the real kernel piper.rs with real
//! ai/math.rs, drivers/audio/tts.rs and pcm.rs, over
//! stubbed stream/matmul/timer/fs/play edges (absolute
//! #[path]s: nested inline modules cannot use ../ through
//! nonexistent intermediate dirs) serving a
//! hand-built tiny synthetic model. Boundary method
//! (Jeff): limit-1/limit/limit+1, seeded random in range,
//! 2 above, 2 below, type extremes.
//! spin/lazy_static are extern crates in the kernel, so
//! stub rlibs are built from stdin first:
//!   printf '%s' 'pub struct Mutex<T>(std::sync::Mutex<T>);
//!     impl<T> Mutex<T> { pub const fn new(v:T)->Self{Mutex(std::sync::Mutex::new(v))}
//!     pub fn lock(&self)->std::sync::MutexGuard<'"'"'_,T>{self.0.lock().unwrap()} }' \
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
//!     tests/rattle_round35_piper_host_test.rs \
//!     -o /tmp/r35piper && timeout 60 /tmp/r35piper

extern crate alloc;

pub static LOG: std::sync::Mutex<Vec<String>> =
    std::sync::Mutex::new(Vec::new());
pub static PLAYS: std::sync::Mutex<Vec<(usize, u32)>> =
    std::sync::Mutex::new(Vec::new());
pub static WRITES: std::sync::Mutex<Vec<String>> =
    std::sync::Mutex::new(Vec::new());

#[macro_export]
macro_rules! println {
    ($($t:tt)*) => {{
        let line = std::format!($($t)*);
        $crate::LOG.lock().unwrap().push(line);
    }};
}

// --- drivers / fs stubs, real tts + pcm ---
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
        #[path = "/home/hatch/workspace/lenaos-bugfix/kernel/src/common/drivers/audio/tts.rs"]
        pub mod tts;
        #[path = "/home/hatch/workspace/lenaos-bugfix/kernel/src/common/drivers/audio/pcm.rs"]
        pub mod pcm;
        pub fn play_pcm(samples: &[i16], rate: u32) -> Result<String, String> {
            crate::PLAYS.lock().unwrap().push((samples.len(), rate));
            Ok("testdev".to_string())
        }
    }
}
pub mod fs {
    pub mod boot_disk {
        pub fn write_file(path: &str, _data: &[u8]) -> bool {
            crate::WRITES.lock().unwrap().push(path.to_string());
            true
        }
    }
}

// --- ai: real math + piper, stub gguf/stream/matmul ---
pub mod ai {
    #[path = "/home/hatch/workspace/lenaos-bugfix/kernel/src/common/ai/math.rs"]
    pub mod math;

    pub mod gguf {
        #[derive(Clone, Debug)]
        pub enum MetaValue {
            Uint(u64),
            Int(i64),
            Float(f64),
            Bool(bool),
            Str(String),
            Array { elem_type: u32, len: u64 },
            StrArray(Vec<String>),
            IntArray(Vec<i64>),
        }
        #[derive(Clone, Debug)]
        pub struct TensorInfo {
            pub name: String,
            pub dims: Vec<u64>,
            pub ty: u32,
            pub offset: u64,
        }
        impl TensorInfo {
            pub fn n_elements(&self) -> u64 {
                self.dims.iter().fold(1u64, |a, &d| a.saturating_mul(d))
            }
        }
        #[derive(Clone, Default)]
        pub struct GgufFile {
            pub metadata: Vec<(String, MetaValue)>,
            pub tensors: Vec<TensorInfo>,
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
        use super::gguf::GgufFile;
        use std::collections::HashMap;
        #[derive(Debug, Clone, Copy, PartialEq, Eq)]
        pub enum StreamError {
            BadTensorIndex,
            UnknownTensorType,
            TensorTruncated,
            NonFiniteWeight,
        }
        impl std::fmt::Display for StreamError {
            fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str(match self {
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
        #[derive(Clone, Default)]
        pub struct HostModel {
            pub parsed: GgufFile,
            pub data: Vec<Vec<u8>>,
            pub file_size: u64,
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
            pub data: Vec<Vec<u8>>,
            cache: u64,
        }
        impl GgufStream {
            pub fn open(path: &str) -> Result<Self, StreamError> {
                let guard = MODELS.lock().unwrap();
                let m = guard
                    .as_ref()
                    .and_then(|map| map.get(path))
                    .ok_or(StreamError::BadTensorIndex)?;
                Ok(GgufStream {
                    parsed: m.parsed.clone(),
                    file_size: m.file_size,
                    data: m.data.clone(),
                    cache: 0,
                })
            }
            pub fn load_cache(&mut self, budget: u64) -> bool {
                if self.file_size <= budget {
                    self.cache = self.file_size;
                    true
                } else {
                    false
                }
            }
            pub fn cache_bytes(&self) -> u64 {
                self.cache
            }
        }
        pub fn heap_free() -> u64 {
            1 << 30
        }
    }

    pub mod matmul {
        use super::math::f16_to_f32;
        use super::stream::{GgufStream, StreamError};
        pub fn axpy(dst: &mut [f32], a: f32, src: &[f32]) {
            for (d, s) in dst.iter_mut().zip(src.iter()) {
                *d += a * s;
            }
        }
        /// Mirrors canonical matmul::read_f32_tensor
        /// (checked size, non-finite rejection round 31).
        pub fn read_f32_tensor(
            stream: &mut GgufStream,
            idx: usize,
            out: &mut Vec<f32>,
        ) -> Result<(), StreamError> {
            let (n, ty) = {
                let t = stream
                    .parsed
                    .tensors
                    .get(idx)
                    .ok_or(StreamError::BadTensorIndex)?;
                (t.n_elements(), t.ty)
            };
            if ty != 0 && ty != 1 {
                return Err(StreamError::UnknownTensorType);
            }
            let elem = if ty == 0 { 4u64 } else { 2 };
            let size = n.checked_mul(elem).ok_or(StreamError::TensorTruncated)?;
            let buf = stream.data.get(idx).ok_or(StreamError::BadTensorIndex)?;
            if (buf.len() as u64) < size {
                return Err(StreamError::TensorTruncated);
            }
            out.clear();
            for i in 0..n as usize {
                let v = if ty == 0 {
                    f32::from_le_bytes(buf[i * 4..i * 4 + 4].try_into().unwrap())
                } else {
                    f16_to_f32(u16::from_le_bytes(
                        buf[i * 2..i * 2 + 2].try_into().unwrap(),
                    ))
                };
                if !v.is_finite() {
                    out.clear();
                    return Err(StreamError::NonFiniteWeight);
                }
                out.push(v);
            }
            Ok(())
        }
    }

    #[path = "/home/hatch/workspace/lenaos-bugfix/kernel/src/common/ai/piper.rs"]
    pub mod piper;
}

use ai::gguf::{GgufFile, MetaValue, TensorInfo};
use ai::piper::*;
use ai::stream::{register, HostModel};
use std::collections::HashMap;

// ---------- tiny synthetic model (as differential) ----------
fn shapes() -> Vec<(String, Vec<u64>)> {
    let mut s: Vec<(String, Vec<u64>)> = Vec::new();
    fn add(s: &mut Vec<(String, Vec<u64>)>, n: &str, d: &[u64]) {
        s.push((n.to_string(), d.to_vec()));
    }
    add(&mut s, "enc_p.emb.weight", &[2, 128]);
    let a = "enc_p.encoder.attn_layers.0";
    for c in ["conv_q", "conv_k", "conv_v", "conv_o"] {
        add(&mut s, &format!("{a}.{c}.weight"), &[1, 2, 2]);
        add(&mut s, &format!("{a}.{c}.bias"), &[2]);
    }
    add(&mut s, &format!("{a}.emb_rel_k"), &[2, 3]);
    add(&mut s, &format!("{a}.emb_rel_v"), &[2, 3]);
    for n in ["norm_layers_1.0", "norm_layers_2.0"] {
        add(&mut s, &format!("enc_p.encoder.{n}.gamma"), &[2]);
        add(&mut s, &format!("enc_p.encoder.{n}.beta"), &[2]);
    }
    for c in ["conv_1", "conv_2"] {
        add(&mut s, &format!("enc_p.encoder.ffn_layers.0.{c}.weight"), &[1, 2, 2]);
        add(&mut s, &format!("enc_p.encoder.ffn_layers.0.{c}.bias"), &[2]);
    }
    add(&mut s, "enc_p.proj.weight", &[1, 2, 4]);
    add(&mut s, "enc_p.proj.bias", &[4]);
    add(&mut s, "dp.pre.weight", &[1, 2, 2]);
    add(&mut s, "dp.pre.bias", &[2]);
    let dds = |s: &mut Vec<(String, Vec<u64>)>, prefix: &str| {
        for l in 0..3 {
            s.push((format!("{prefix}.convs_sep.{l}.weight"), vec![3, 1, 2]));
            s.push((format!("{prefix}.convs_sep.{l}.bias"), vec![2]));
            s.push((format!("{prefix}.norms_1.{l}.gamma"), vec![2]));
            s.push((format!("{prefix}.norms_1.{l}.beta"), vec![2]));
            s.push((format!("{prefix}.convs_1x1.{l}.weight"), vec![1, 2, 2]));
            s.push((format!("{prefix}.convs_1x1.{l}.bias"), vec![2]));
            s.push((format!("{prefix}.norms_2.{l}.gamma"), vec![2]));
            s.push((format!("{prefix}.norms_2.{l}.beta"), vec![2]));
        }
    };
    dds(&mut s, "dp.convs");
    add(&mut s, "dp.proj.weight", &[1, 2, 2]);
    add(&mut s, "dp.proj.bias", &[2]);
    add(&mut s, "dp.flows.3.pre.weight", &[1, 1, 2]);
    add(&mut s, "dp.flows.3.pre.bias", &[2]);
    dds(&mut s, "dp.flows.3.convs");
    add(&mut s, "dp.flows.3.proj.weight", &[1, 2, 29]);
    add(&mut s, "dp.flows.3.proj.bias", &[29]);
    add(&mut s, "dp.flows.0.m", &[2]);
    add(&mut s, "flow.flows.0.pre.weight", &[1, 1, 2]);
    add(&mut s, "flow.flows.0.pre.bias", &[2]);
    add(&mut s, "flow.flows.0.enc.in_layers.0.weight", &[1, 2, 4]);
    add(&mut s, "flow.flows.0.enc.in_layers.0.bias", &[4]);
    add(&mut s, "flow.flows.0.enc.res_skip_layers.0.weight", &[1, 2, 2]);
    add(&mut s, "flow.flows.0.enc.res_skip_layers.0.bias", &[2]);
    add(&mut s, "flow.flows.0.post.weight", &[1, 2, 1]);
    add(&mut s, "flow.flows.0.post.bias", &[1]);
    add(&mut s, "dec.conv_pre.weight", &[1, 2, 2]);
    add(&mut s, "dec.conv_pre.bias", &[2]);
    add(&mut s, "dec.ups.0.weight", &[4, 2, 2]);
    add(&mut s, "dec.ups.0.bias", &[2]);
    for rb in 0..3 {
        for c in 0..2 {
            add(&mut s, &format!("dec.resblocks.{rb}.convs.{c}.weight"), &[3, 2, 2]);
            add(&mut s, &format!("dec.resblocks.{rb}.convs.{c}.bias"), &[2]);
        }
    }
    add(&mut s, "dec.conv_post.weight", &[1, 2, 1]);
    add(&mut s, "dec.conv_post.bias", &[1]);
    s
}

fn tiny_model(fill: &dyn Fn(&str, usize) -> f32) -> HostModel {
    let mut tensors = Vec::new();
    let mut data = Vec::new();
    for (name, dims) in shapes() {
        let n: u64 = dims.iter().product();
        let mut bytes = Vec::new();
        for i in 0..n as usize {
            bytes.extend_from_slice(&fill(&name, i).to_le_bytes());
        }
        tensors.push(TensorInfo { name, dims, ty: 0, offset: 0 });
        data.push(bytes);
    }
    let meta = [
        ("general.architecture", MetaValue::Str("piper".into())),
        ("piper.hidden_channels", MetaValue::Uint(2)),
        ("piper.inter_channels", MetaValue::Uint(2)),
        ("piper.n_heads", MetaValue::Uint(1)),
        ("piper.n_layers_enc", MetaValue::Uint(1)),
        ("piper.n_flow_blocks", MetaValue::Uint(1)),
        ("piper.n_wn_layers", MetaValue::Uint(1)),
        ("piper.n_upsample_stages", MetaValue::Uint(1)),
        ("piper.upsample_rate.0", MetaValue::Uint(2)),
        ("piper.sample_rate", MetaValue::Uint(22050)),
    ];
    HostModel {
        parsed: GgufFile {
            metadata: meta.iter().map(|(k, v)| (k.to_string(), v.clone())).collect(),
            tensors,
        },
        file_size: data.iter().map(|d| d.len() as u64).sum::<u64>() + 1000,
        data,
    }
}
fn zero_model() -> HostModel {
    tiny_model(&|_, _| 0.0)
}
fn set_meta(m: &mut HostModel, key: &str, v: MetaValue) {
    m.parsed.metadata.retain(|(k, _)| k != key);
    m.parsed.metadata.push((key.to_string(), v));
}
fn set_tensor(m: &mut HostModel, name: &str, dims: &[u64], vals: &[f32]) {
    let idx = m.parsed.tensors.iter().position(|t| t.name == name).unwrap();
    m.parsed.tensors[idx].dims = dims.to_vec();
    m.parsed.tensors[idx].ty = 0;
    m.data[idx] = vals.iter().flat_map(|v| v.to_le_bytes()).collect();
}
static SEQ: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
fn synth(m: HostModel, text: &str) -> Result<SynthOut, String> {
    let n = SEQ.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
    let path = format!("m{n}.gguf");
    register(&path, m);
    evict_cache();
    synthesise(&path, text)
}

fn main() {
    let mut pass = 0;
    let mut check = |name: &str, ok: bool| {
        assert!(ok, "FAIL {name}");
        pass += 1;
        std::println!("PASS {name}");
    };

    check("ids-hello-world", text_to_ids("hello world.", None).unwrap().0 == vec![
        1,0,20,0,120,0,102,0,24,0,59,0,100,0,3,0,35,0,120,0,62,0,122,0,24,0,17,0,10,0,2]);
    check("cafe-no-panic", text_to_ids("café", None).is_ok()
        && text_to_ids("naïve résumé", None).is_ok());
    check("map-injection-and-mixing", {
        map_id(Some("{\"note\": \"\\\"h\\\": [99]\", \"h\": [20]}"), "h") == Some(20)
            && map_id(Some("{\"x\": {\"h\": [99]}, \"h\": [20]}"), "h") == Some(20)
            && map_id(Some("{\"h\":[99]}"), "h") == Some(99)
            && map_id(Some("{\"x\": [1]}"), "h").is_none()
            && map_id(Some("{\"h\": [1.5]}"), "h").is_none()
            && map_id(Some("{\"h\": [-1]}"), "h").is_none()
            && text_to_ids("hello", Some("{\"^\":[7],\"_\":[8],\"$\":[9],\"h\":[99]}"))
                .unwrap().0 == vec![7, 8, 99, 8, 9]
    });
    check("unbounded-text-map", {
        text_to_ids(&"a ".repeat(2049), None).is_err()
            && text_to_ids("hello", Some(&"x".repeat(65537))).is_err()
    });
    check("maths-extremes", {
        sigmoid(f32::NAN) == 0.5 && sigmoid(f32::INFINITY) == 1.0
            && tanh_f32(f32::NAN) == 0.0 && tanh_f32(f32::NEG_INFINITY) == -1.0
            && gelu(f32::NEG_INFINITY) == 0.0 && gelu(f32::NAN) == 0.0
            && gelu(f32::INFINITY) == f32::INFINITY
            && leaky(f32::NAN) == 0.0 && softplus(f32::NAN) == 0.0
            && spline_inverse(1.0, &[0.0; 29], 0) == 1.0
            && spline_inverse(1.0, &[f32::NAN; 29], 192) == 1.0
            && duration_for_logw(f32::NAN).is_none()
            && duration_for_logw(4.0) == Some(55)
            && gain_for_peak(f32::NAN).is_none() && gain_for_peak(0.0) == Some(0.0)
    });
    check("synth-zero-exact", {
        let out = synth(zero_model(), "a").unwrap();
        out.ids == vec![1, 0, 59, 0, 2] && out.durations == vec![1; 5]
            && out.pcm.len() == 10 && out.pcm.iter().all(|v| *v == 0)
            && out.gain == 0.0 && out.sample_rate == 22050
    });
    check("synth-pattern-deterministic", {
        let m = tiny_model(&|name, i| {
            if name.ends_with(".gamma") { 1.0 }
            else { ((i * 7 + name.len()) % 11) as f32 * 0.02 - 0.1 }
        });
        let a = synth(m.clone(), "hello world.").unwrap();
        let b = synth(m, "hello world.").unwrap();
        a.pcm == b.pcm && a.raw_peak.is_finite() && a.raw_peak > 1e-6
    });
    check("metadata-caps", {
        let bad = |key: &str, v: MetaValue| {
            let mut m = zero_model();
            set_meta(&mut m, key, v);
            synth(m, "a").is_err()
        };
        bad("piper.sample_rate", MetaValue::Uint(0))
            && bad("piper.sample_rate", MetaValue::Uint(3999))
            && bad("piper.sample_rate", MetaValue::Uint(192001))
            && bad("piper.sample_rate", MetaValue::Uint((1u64 << 32) + 22050))
            && bad("piper.inter_channels", MetaValue::Uint(0))
            && bad("piper.hidden_channels", MetaValue::Str("2".into()))
            && bad("piper.n_upsample_stages", MetaValue::Uint(9))
            && bad("piper.upsample_rate.0", MetaValue::Uint(0))
            && bad("piper.n_layers_enc", MetaValue::Uint(33))
    });
    check("tensor-shape-trust", {
        let mut m = zero_model();
        set_tensor(&mut m, "dec.conv_pre.bias", &[1], &[0.0]); // short bias
        let short_bias = synth(m, "a").is_err();
        let mut m = zero_model();
        set_tensor(&mut m, "dec.conv_pre.weight", &[0, 2, 2], &[]); // k=0
        let k0 = synth(m, "a").is_err();
        let mut m = zero_model();
        set_tensor(&mut m, "dec.conv_pre.weight", &[], &[1.0]); // empty dims
        let empty_dims = synth(m, "a").is_err();
        let mut m = zero_model();
        set_meta(&mut m, "piper.upsample_rate.0", MetaValue::Uint(8)); // stride>k=4
        let stride = synth(m, "a").is_err();
        let mut m = zero_model();
        set_tensor(&mut m, "enc_p.emb.weight", &[2, 0], &[]); // empty emb
        let empty_emb = synth(m, "a").is_err();
        let mut m = zero_model();
        m.parsed.metadata.push((
            "piper.phoneme_id_map".into(),
            MetaValue::Str("{\"h\": [9999]}".into()),
        ));
        let oov = synth(m, "hello").is_err();
        let mut m = zero_model();
        set_tensor(&mut m, "dec.conv_post.bias", &[1], &[f32::NAN]);
        let nan_bias = synth(m, "a").is_err();
        let mut m = zero_model();
        set_tensor(&mut m, "dp.flows.0.m", &[1], &[-0.5]); // short m
        let short_m = synth(m, "a").is_err();
        let mut m = zero_model();
        // Huge dims product: capped in weight() before read.
        let idx = m.parsed.tensors.iter()
            .position(|t| t.name == "dec.conv_post.weight").unwrap();
        m.parsed.tensors[idx].dims = vec![u64::MAX, 4];
        let huge = synth(m, "a").is_err();
        short_bias && k0 && empty_dims && stride && empty_emb && oov
            && nan_bias && short_m && huge
    });
    check("cmd-prefix-boundary", {
        register("cmd.gguf", zero_model());
        evict_cache();
        set_voice_model(None);
        let plays_before = PLAYS.lock().unwrap().len();
        cmd_piper("piperx cmd.gguf a");
        cmd_pipervoice("pipervoicex cmd.gguf");
        let rejected = PLAYS.lock().unwrap().len() == plays_before
            && voice_model().is_none();
        cmd_piper("piper cmd.gguf a");
        rejected && PLAYS.lock().unwrap().len() == plays_before + 1
            && WRITES.lock().unwrap().iter().any(|p| p == "/PIPER.WAV")
    });
    check("speak-formant-fallback", {
        evict_cache();
        speak("no-such-model.gguf", "hello") == "formant"
    });
    check("seeded-random-no-panic", {
        let mut seed: u64 = 0x0fed_cba9_8765_4321;
        let mut next = move || {
            seed = seed.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
            (seed >> 33) as u32
        };
        let mut ok = true;
        for _ in 0..2000 {
            let x = (next() % 20001) as f32 / 100.0 - 100.0;
            ok &= (0.0..=1.0).contains(&sigmoid(x))
                && (-1.0..=1.0).contains(&tanh_f32(x))
                && gelu(x).is_finite();
        }
        let alphabet: Vec<char> =
            "{}[]\",:0123456789truefalsn\\u h^_$é☃".chars().collect();
        for _ in 0..500 {
            let len = (next() % 60) as usize;
            let s: String = (0..len)
                .map(|_| alphabet[(next() as usize) % alphabet.len()])
                .collect();
            let _ = map_id(Some(&s), "h");
            let _ = text_to_ids(&s, Some(&s));
        }
        ok
    });

    let _ = HashMap::<String, String>::new();
    std::println!("{pass} passed");
}
