//! Host regression tests for the Rattle round 29
//! ai-cmd + regex bug merge-back. Each bug was
//! reproduced pre-fix in stripped Rust with
//! overflow-checks on:
//!   regex: groups[0] always None; budget-poisoned
//!     completion (sticky a* None at 199,998 a's);
//!     (a?)+/()+/^+ never matching; unbounded parser/
//!     matcher recursion (600 nested groups compiled,
//!     200k-char literal stack-overflowed in a probe);
//!     group_count=usize::MAX overflow panic.
//!   ai-cmd: `run` double-space field shift; `run
//!     ... raw:` empty prompt becoming a 97-token
//!     ChatML prefill; unbounded dequant/bench
//!     allocation from unvalidated GGUF dims.
//! The real kernel modules are included with host
//! stubs for the ai siblings, timer and boot disk.
//!   rustc -O -C overflow-checks=on --edition 2021 \
//!     tests/rattle_round29_aicmd_regex_host_test.rs \
//!     -o /tmp/r29_test && /tmp/r29_test
//! Boundary method (Jeff): limit-1/limit/limit+1,
//! ~3 seeded-random in range, 2 above, 2 below,
//! storage-type boundaries and halfway points.

extern crate alloc;

#[macro_export]
macro_rules! println {
    ($($t:tt)*) => { std::println!($($t)*) };
}
#[macro_export]
macro_rules! print {
    ($($t:tt)*) => { std::print!($($t)*) };
}

#[path = "../kernel/src/common/browser/regex.rs"]
pub mod regex;

#[path = "../kernel/src/common/ai/cmd.rs"]
pub mod cmd;
pub mod gguf {
    pub fn ggml_type_name(ty: u32) -> String {
        match ty {
            0 => "F32".into(), 1 => "F16".into(), 2 => "Q4_0".into(),
            8 => "Q8_0".into(), 12 => "Q4_K".into(), 14 => "Q6_K".into(),
            _ => format!("UNKNOWN({})", ty),
        }
    }
    #[derive(Debug, Clone)]
    pub struct TensorInfo { pub name: String, pub dims: Vec<u64>, pub ty: u32, pub offset: u64 }
    #[derive(Debug, Clone)]
    pub struct GgufFile { pub version: u32, pub metadata: Vec<(String, String)>,
        pub tensors: Vec<TensorInfo>, pub alignment: u64, pub data_offset: u64 }
    impl Default for GgufFile {
        fn default() -> Self {
            Self { version: 3, metadata: vec![("general.name".into(), "toy".into())],
                alignment: 32, data_offset: 0,
                tensors: vec![
                    TensorInfo { name: "w".into(), dims: vec![4, 2], ty: 0, offset: 0 },
                    TensorInfo { name: "norm".into(), dims: vec![4], ty: 0, offset: 32 },
                    TensorInfo { name: "big".into(), dims: vec![256, 3], ty: 12, offset: 48 },
                ] }
        }
    }
}
pub mod stream {
    use std::sync::Mutex;
    
    pub struct GgufStream { pub parsed: super::gguf::GgufFile, pub file_size: u64, cached: bool }
    static OPEN_OK: Mutex<bool> = Mutex::new(true);
    static OPENS: Mutex<Vec<String>> = Mutex::new(Vec::new());
    static READS: Mutex<Vec<(usize, u64, usize)>> = Mutex::new(Vec::new());
    static HEAP_FREE: Mutex<u64> = Mutex::new(256 * 1024 * 1024);
    static BIG_DIMS: Mutex<Option<(u64, u64)>> = Mutex::new(None);
    impl GgufStream {
        pub fn open(path: &str) -> Result<Self, String> {
            OPENS.lock().unwrap().push(path.to_string());
            if !*OPEN_OK.lock().unwrap() { return Err("cannot open file".into()); }
            let mut parsed = super::gguf::GgufFile::default();
            if let Some((cols, rows)) = *BIG_DIMS.lock().unwrap() {
                parsed.tensors[0].dims = vec![cols, 2];
                parsed.tensors[2].dims = vec![cols, rows];
            }
            Ok(Self { parsed, file_size: 2_000_000, cached: false })
        }
        pub fn read_tensor(&mut self, index: usize, offset: u64, buf: &mut [u8])
            -> Result<usize, String> {
            READS.lock().unwrap().push((index, offset, buf.len()));
            for (i, b) in buf.iter_mut().enumerate() { *b = (i % 251) as u8; }
            Ok(buf.len())
        }
        pub fn load_cache(&mut self, budget: u64) -> bool {
            if self.file_size > budget { return false; }
            self.cached = true; true
        }
        pub fn is_cached(&self) -> bool { self.cached }
        pub fn cache_bytes(&self) -> u64 { if self.cached { self.file_size } else { 0 } }
    }
    pub fn heap_free() -> u64 { *HEAP_FREE.lock().unwrap() }
    pub fn set_open_ok(v: bool) { *OPEN_OK.lock().unwrap() = v; }
    pub fn set_big_dims(cols: u64, rows: u64) { *BIG_DIMS.lock().unwrap() = Some((cols, rows)); }
    pub fn set_heap_free(v: u64) { *HEAP_FREE.lock().unwrap() = v; }
    pub fn opens() -> Vec<String> { OPENS.lock().unwrap().clone() }
    pub fn reads() -> Vec<(usize, u64, usize)> { READS.lock().unwrap().clone() }
    pub fn reset() { set_open_ok(true); set_heap_free(256 * 1024 * 1024);
        *BIG_DIMS.lock().unwrap() = None;
        OPENS.lock().unwrap().clear(); READS.lock().unwrap().clear(); }
}
pub mod tokenizer {
    
    pub struct Tokenizer { pub tokens: Vec<Vec<u8>> }
    impl Tokenizer {
        pub fn load(data: &[u8]) -> Result<Tokenizer, &'static str> {
            if data.is_empty() || data == b"BAD" { return Err("bad token table"); }
            Ok(Tokenizer { tokens: Vec::new() })
        }
        pub fn id_of(&self, bytes: &[u8]) -> Option<u32> {
            match bytes {
                b"<|im_start|>" => Some(151644),
                b"<|im_end|>" => Some(151645),
                _ => None,
            }
        }
        pub fn encode(&self, text: &[u8]) -> Result<Vec<u32>, &'static str> {
            Ok(text.iter().map(|&b| b as u32).collect())
        }
        pub fn decode(&self, ids: &[u32]) -> String {
            let bytes: Vec<u8> = ids.iter().filter(|&&i| i < 256).map(|&i| i as u8).collect();
            String::from_utf8_lossy(&bytes).into_owned()
        }
    }
}
pub mod transformer {
    use std::sync::Mutex;
    
    pub struct Model { pub n_embd: usize, pub n_layer: usize, pub n_head: usize,
        pub n_kv: usize, pub n_ff: usize, pub vocab: usize, pub rope_base: f32,
        pub output: Option<usize>, pub max_pos: usize }
    static MODEL_OK: Mutex<bool> = Mutex::new(true);
    impl Model {
        pub fn from_parsed(_p: &super::gguf::GgufFile, max_pos: usize) -> Result<Model, String> {
            if !*MODEL_OK.lock().unwrap() { return Err("bad model".into()); }
            Ok(Model { n_embd: 64, n_layer: 2, n_head: 4, n_kv: 2, n_ff: 128,
                vocab: 256, rope_base: 10000.0, output: None, max_pos })
        }
        pub fn kv_bytes(&self) -> usize { self.max_pos * 1024 }
    }
    
    pub struct RunState { pub logits: Vec<f32> }
    impl RunState {
        pub fn new(model: &Model) -> Self { Self { logits: vec![0.0; model.vocab] } }
    }
    pub fn argmax(v: &[f32]) -> usize {
        let mut best = 0usize;
        for i in 1..v.len() { if v[i] > v[best] { best = i; } }
        best
    }
    static NEXT: Mutex<Vec<u32>> = Mutex::new(Vec::new());
    static FORWARDS: Mutex<Vec<(usize, usize)>> = Mutex::new(Vec::new());
    static FAIL: Mutex<bool> = Mutex::new(false);
    pub fn forward(_s: &mut super::stream::GgufStream, _m: &Model,
        st: &mut RunState, token: usize, pos: usize) -> Result<(), String> {
        FORWARDS.lock().unwrap().push((token, pos));
        if *FAIL.lock().unwrap() { return Err("forward boom".into()); }
        for v in st.logits.iter_mut() { *v = 0.0; }
        let mut q = NEXT.lock().unwrap();
        if !q.is_empty() {
            let tok = q.remove(0) as usize;
            if tok >= st.logits.len() { st.logits.resize(tok + 1, 0.0); }
            st.logits[tok] = 10.0;
        }
        Ok(())
    }
    pub fn sample(logits: &[f32], temp: f32, _top_p: f32, rng: &mut u64) -> usize {
        *rng = rng.wrapping_mul(6364136223846793005).wrapping_add(1);
        if temp <= 0.0 { return argmax(logits); }
        argmax(logits)
    }
    pub fn queue_next(tokens: &[u32]) { *NEXT.lock().unwrap() = tokens.to_vec(); }
    pub fn forwards() -> Vec<(usize, usize)> { FORWARDS.lock().unwrap().clone() }
    pub fn set_model_ok(v: bool) { *MODEL_OK.lock().unwrap() = v; }
    pub fn set_fail(v: bool) { *FAIL.lock().unwrap() = v; }
    pub fn reset() { NEXT.lock().unwrap().clear(); FORWARDS.lock().unwrap().clear();
        set_model_ok(true); set_fail(false); }
}
pub mod dequant {
    use std::sync::Mutex;
    static CALLS: Mutex<Vec<u32>> = Mutex::new(Vec::new());
    pub fn dequant_row(ty: u32, _buf: &[u8], out: &mut [f32]) -> Result<(), String> {
        CALLS.lock().unwrap().push(ty);
        for v in out.iter_mut() { *v = 0.5; }
        Ok(())
    }
    pub fn calls() -> Vec<u32> { CALLS.lock().unwrap().clone() }
    pub fn reset() { CALLS.lock().unwrap().clear(); }
}
pub mod matmul {
    use std::sync::Mutex;
    static ROW_CALLS: Mutex<Vec<(usize, usize)>> = Mutex::new(Vec::new());
    static TENSOR_CALLS: Mutex<Vec<usize>> = Mutex::new(Vec::new());
    pub fn dot(a: &[f32], b: &[f32]) -> f32 { a.iter().zip(b).map(|(x, y)| x * y).sum() }
    pub fn read_dequant_row(_s: &mut super::stream::GgufStream, idx: usize, row: usize,
        out: &mut [f32], _buf: &mut Vec<u8>) -> Result<(), String> {
        ROW_CALLS.lock().unwrap().push((idx, row));
        for (i, v) in out.iter_mut().enumerate() { *v = i as f32; }
        Ok(())
    }
    pub fn read_f32_tensor(_s: &mut super::stream::GgufStream, idx: usize,
        out: &mut [f32]) -> Result<(), String> {
        TENSOR_CALLS.lock().unwrap().push(idx);
        for v in out.iter_mut() { *v = 2.0; }
        Ok(())
    }
    pub fn row_calls() -> Vec<(usize, usize)> { ROW_CALLS.lock().unwrap().clone() }
    pub fn tensor_calls() -> Vec<usize> { TENSOR_CALLS.lock().unwrap().clone() }
    pub fn reset() { ROW_CALLS.lock().unwrap().clear(); TENSOR_CALLS.lock().unwrap().clear(); }
}
pub mod tools {
    use std::sync::Mutex;
    #[derive(Debug, Clone)]
    pub struct ToolCall { pub name: String, pub arguments: String }
    static DISPATCHED: Mutex<Vec<String>> = Mutex::new(Vec::new());
    pub fn parse_tool_call(text: &str) -> Option<ToolCall> {
        let start = text.find("<tool_call>")? + 11;
        let rest = &text[start..];
        let end = rest.find("</tool_call>").unwrap_or(rest.len());
        let body = &rest[..end];
        let i = body.find("\"name\"")?;
        let rest = &body[i + 6..];
        let q1 = rest.find('"')? + 1;
        let q2 = rest[q1..].find('"')? + q1;
        Some(ToolCall { name: rest[q1..q2].to_string(), arguments: "{}".into() })
    }
    pub fn dispatch(call: &ToolCall) -> String {
        DISPATCHED.lock().unwrap().push(call.name.clone());
        format!("did {}", call.name)
    }
    pub fn dispatched() -> Vec<String> { DISPATCHED.lock().unwrap().clone() }
    pub fn reset() { DISPATCHED.lock().unwrap().clear(); }
}
// Recording dispatch targets.
pub mod ask {
    use std::sync::Mutex;
    static CALLS: Mutex<Vec<String>> = Mutex::new(Vec::new());
    static PREFILL_FAIL: Mutex<bool> = Mutex::new(false);
    fn rec(s: String) { CALLS.lock().unwrap().push(s); }
    pub fn cmd_ask(rest: &str) { rec(format!("ask:{}", rest)); }
    pub fn cmd_asktoy() { rec("asktoy".into()); }
    pub fn cmd_askreset() { rec("askreset".into()); }
    pub fn cmd_dotbench(rest: &str) { rec(format!("dotbench:{}", rest)); }
    pub fn prefill_ids(_s: &mut super::stream::GgufStream, _m: &super::transformer::Model,
        st: &mut super::transformer::RunState, ids: &[u32], pos0: usize)
        -> Result<usize, String> {
        rec(format!("prefill:{}@{}", ids.len(), pos0));
        if *PREFILL_FAIL.lock().unwrap() { return Err("prefill boom".into()); }
        // Leave argmax at the scripted next token via forward queue:
        // cmd_run reads st.logits first, so seed from queue by a
        // zero-token forward is not available; use NEXT through
        // transformer::forward on a dummy is wrong — instead set
        // logits peak at 'A' unless queue set (tests queue via
        // transformer and expect first generated from prefill).
        for v in st.logits.iter_mut() { *v = 0.0; }
        if st.logits.len() > 65 { st.logits[65] = 10.0; }
        Ok(pos0 + ids.len())
    }
    pub fn set_prefill_fail(v: bool) { *PREFILL_FAIL.lock().unwrap() = v; }
    pub fn calls() -> Vec<String> { CALLS.lock().unwrap().clone() }
    pub fn reset() { CALLS.lock().unwrap().clear(); set_prefill_fail(false); }
}
pub mod knowledge {
    use std::sync::Mutex;
    static CALLS: Mutex<Vec<String>> = Mutex::new(Vec::new());
    pub fn cmd_entropy(rest: &str) { CALLS.lock().unwrap().push(format!("entropy:{}", rest)); }
    pub fn cmd_know(rest: &str) { CALLS.lock().unwrap().push(format!("know:{}", rest)); }
    pub fn calls() -> Vec<String> { CALLS.lock().unwrap().clone() }
    pub fn reset() { CALLS.lock().unwrap().clear(); }
}
pub mod eval {
    use std::sync::Mutex;
    static CALLS: Mutex<usize> = Mutex::new(0);
    pub fn cmd_eval() { *CALLS.lock().unwrap() += 1; }
    pub fn calls() -> usize { *CALLS.lock().unwrap() }
    pub fn reset() { *CALLS.lock().unwrap() = 0; }
}
pub mod whisper {
    use std::sync::Mutex;
    static CALLS: Mutex<Vec<String>> = Mutex::new(Vec::new());
    fn rec(s: String) { CALLS.lock().unwrap().push(s); }
    pub fn cmd_transcribe(rest: &str) { rec(format!("transcribe:{}", rest)); }
    pub fn cmd_listen(rest: &str) { rec(format!("listen:{}", rest)); }
    pub fn cmd_voiceask(rest: &str) { rec(format!("voiceask:{}", rest)); }
    pub fn cmd_whispertest() { rec("whispertest".into()); }
    pub fn calls() -> Vec<String> { CALLS.lock().unwrap().clone() }
    pub fn reset() { CALLS.lock().unwrap().clear(); }
}
pub mod piper {
    use std::sync::Mutex;
    static CALLS: Mutex<Vec<String>> = Mutex::new(Vec::new());
    fn rec(s: String) { CALLS.lock().unwrap().push(s); }
    pub fn cmd_piper(rest: &str) { rec(format!("piper:{}", rest)); }
    pub fn cmd_pipervoice(rest: &str) { rec(format!("pipervoice:{}", rest)); }
    pub fn cmd_pipertest() { rec("pipertest".into()); }
    pub fn calls() -> Vec<String> { CALLS.lock().unwrap().clone() }
    pub fn reset() { CALLS.lock().unwrap().clear(); }
}
pub mod fs {
    pub mod boot_disk {
        use std::collections::BTreeMap;
        use std::sync::Mutex;
        static FILES: Mutex<BTreeMap<String, Vec<u8>>> = Mutex::new(BTreeMap::new());
        pub fn read_file(path: &str) -> Option<Vec<u8>> { FILES.lock().unwrap().get(path).cloned() }
        pub fn seed(path: &str, data: &[u8]) { FILES.lock().unwrap().insert(path.into(), data.to_vec()); }
        pub fn reset() { FILES.lock().unwrap().clear(); }
    }
}
pub mod drivers {
    pub mod timer {
        use std::sync::Mutex;
        static MS: Mutex<u64> = Mutex::new(0);
        pub fn ticks() -> u64 { let mut t = MS.lock().unwrap(); *t += 1; *t }
        pub fn reset() { *MS.lock().unwrap() = 0; }
    }
}

use cmd::handle_command;
use regex::Regex;
static mut PASS: u32 = 0;
static mut FAIL: u32 = 0;
macro_rules! check { ($n:expr,$c:expr) => { if $c { unsafe{PASS+=1} } else { unsafe{FAIL+=1} std::println!("FAIL {}",$n); } }; }
fn reset() {
    stream::reset(); transformer::reset(); dequant::reset();
    matmul::reset(); tools::reset(); ask::reset();
    knowledge::reset(); eval::reset(); whisper::reset();
    piper::reset(); fs::boot_disk::reset(); drivers::timer::reset();
    fs::boot_disk::seed("/TABLE", b"table-bytes");
}
fn main() {
    // regex: groups[0], empty iteration, budget, depth, caps
    check!("groups0 whole match",
        Regex::compile("(a)(b)", "").unwrap().exec_from("ab", 0).unwrap().groups
            == vec![Some((0, 2)), Some((0, 1)), Some((1, 2))]);
    for p in ["(a?)+", "()+", "(?:)+", "^+"] {
        check!(&format!("empty-repeat {p}"),
            Regex::compile(p, "").unwrap().exec_from("", 0).map(|x| (x.start, x.end)) == Some((0, 0)));
    }
    check!("empty-lookahead-repeat",
        Regex::compile("(?=a)+", "").unwrap().exec_from("a", 0).map(|x| (x.start, x.end)) == Some((0, 0)));
    for (n, want) in [(199_997usize, 199_997usize), (199_998, 199_998),
                      (199_999, 199_999), (200_000, 199_999)] {
        let t = "a".repeat(n);
        check!(&format!("budget-astar-{n}"),
            Regex::compile("a*", "y").unwrap().exec_from(&t, 0).map(|x| x.end) == Some(want));
    }
    let mut seed = 0x2545F491u64;
    let mut rnd = move || { seed = seed.wrapping_mul(6364136223846793005).wrapping_add(1); (seed >> 33) as usize };
    let mut depths = vec![510usize, 511, 512, 513];
    for _ in 0..3 { depths.push(1 + rnd() % 511); }
    for _ in 0..2 { depths.push(512 + rnd() % 500); }
    for d in depths {
        let pat = "(".repeat(d) + "a" + &")".repeat(d);
        check!(&format!("depth-{d}"), Regex::compile(&pat, "").is_ok() == (d <= 511));
    }
    let pat = "a".repeat(5000); let t = "a".repeat(5000);
    check!("long-literal-5000",
        Regex::compile(&pat, "y").unwrap().exec_from(&t, 0).map(|x| x.end) == Some(5000));
    for gc in [0usize, 99_999, 100_000, usize::MAX / 2, usize::MAX] {
        let mut rx = Regex::compile("(a)", "").unwrap();
        rx.group_count = gc;
        check!(&format!("caps-{gc}"),
            rx.exec_from("a", 0).map(|x| x.groups.len()) == Some(gc.min(99_999) + 1));
    }
    // ai-cmd: field parsing, raw empty, width cap, steps
    reset(); transformer::queue_next(&[151645]);
    handle_command("run /MODEL  /TABLE 4 hello");
    check!("run double-space", stream::opens() == vec!["/MODEL".to_string()]);
    reset();
    handle_command("run /MODEL /TABLE 4 raw:");
    check!("raw empty no open/prefill", stream::opens().is_empty()
        && !ask::calls().iter().any(|c| c.starts_with("prefill:")));
    for (cols, runs) in [(1_048_576u64, true), (1_048_577, false), (u64::MAX, false)] {
        reset(); stream::set_big_dims(cols, 3);
        handle_command("dequant /MODEL w 0");
        check!(&format!("dequant cols {cols}"), (matmul::row_calls().len() == 1) == runs);
    }
    for (arg, want) in [("0", 1usize), ("1", 1), ("31", 31), ("32", 31),
                        ("abc", 4)] {
        reset(); transformer::queue_next(&[5; 40]);
        handle_command(&format!("toy /MODEL {arg} 7"));
        check!(&format!("toy steps {arg}"), transformer::forwards().len() == want);
    }
    reset(); transformer::queue_next(&[20, 21]);
    handle_command("gen /MODEL 2 nan nan 123 2");
    check!("gen nan temp/top_p", transformer::forwards().len() == 2);
    std::println!("PASS {} FAIL {}", unsafe { PASS }, unsafe { FAIL });
    if unsafe { FAIL } > 0 { std::process::exit(1); }
}
