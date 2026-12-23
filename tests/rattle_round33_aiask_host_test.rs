//! Host regression tests for the Rattle round 33 ai-ask
//! bug merge-backs (kernel/src/common/ai/ask.rs, GUID
//! 1c2cbe4d-bec1-5750-a583-14eae65de31f). Sibling modules
//! are scripted stubs (same shapes as the Rattle host
//! boundary block); the ask.rs under test is the real
//! kernel file via #[path].
//! Bugs reproduced pre-fix (differential pins in
//! components/ai-ask), fixed both sides:
//!   - tool iteration cap was per batch, not per call
//!     (4-call batch at tool_calls=2 executed 6 calls);
//!   - malformed-call apology triggered on the second
//!     malformed call overall, even after a success;
//!   - non-finite (NaN) entropy read as low entropy and
//!     presented the guess; a citation title merely
//!     mentioned in the answer suppressed the citation;
//!   - model/tool text printed raw to the console (ESC
//!     sequences in a tool argument could forge the
//!     consent prompt) — display_safe now sanitises
//!     consent/tool/answer/gen prints;
//!   - cmd_ask double spaces yielded an empty table
//!     path and "askfoo" parsed as model "foo";
//!   - entropy counted the terminator token's
//!     distribution; prefill past the KV context failed
//!     mid-turn instead of up front.
//!   ~/.cargo/bin/rustc -O -C overflow-checks=on \
//!     --edition 2021 \
//!     tests/rattle_round33_aiask_host_test.rs \
//!     -o /tmp/r33_ask && /tmp/r33_ask
//!
//! Boundary method (Jeff): batch sizes 2/3/4/10 against
//! MAX_TOOL_ITERS=3, malformed streaks, prefill end at
//! max_pos-1/max_pos/max_pos+1/usize::MAX, seeded-random
//! generator scripts.

extern crate alloc;
extern crate self as spin;
pub use spin_stub::Mutex;
pub mod spin_stub {
    pub struct Mutex<T>(std::sync::Mutex<T>);
    impl<T> Mutex<T> {
        pub const fn new(v: T) -> Self {
            Mutex(std::sync::Mutex::new(v))
        }
        pub fn lock(&self) -> std::sync::MutexGuard<'_, T> {
            self.0.lock().unwrap()
        }
    }
}
pub struct Lazy<T> {
    init: fn() -> T,
    cell: std::sync::OnceLock<T>,
}
impl<T> std::ops::Deref for Lazy<T> {
    type Target = T;
    fn deref(&self) -> &T {
        self.cell.get_or_init(self.init)
    }
}
#[macro_export]
macro_rules! lazy_static {
    (static ref $name:ident: $ty:ty = $init:expr;) => {
        static $name: $crate::Lazy<$ty> = $crate::Lazy {
            init: || $init,
            cell: std::sync::OnceLock::new(),
        };
    };
}
extern crate self as lazy_static;
#[macro_export]
macro_rules! println {
    () => { std::println!() };
    ($($a:tt)*) => { std::println!($($a)*) };
}
#[macro_export]
macro_rules! print {
    ($($a:tt)*) => { std::print!($($a)*) };
}
pub mod scheduler {}
pub mod console {
    use std::sync::Mutex;
    static KEYS: Mutex<Vec<Option<u8>>> = Mutex::new(Vec::new());
    pub fn getchar() -> Option<u8> {
        let mut k = KEYS.lock().unwrap();
        if k.is_empty() { None } else { k.remove(0) }
    }
    pub fn queue_keys(keys: &[Option<u8>]) { *KEYS.lock().unwrap() = keys.to_vec(); }
    pub fn reset() { KEYS.lock().unwrap().clear(); }
}
pub mod drivers {
    pub mod timer {
        use std::sync::Mutex;
        static MS: Mutex<u64> = Mutex::new(0);
        static KICKS: Mutex<usize> = Mutex::new(0);
        pub fn ticks() -> u64 { let mut t = MS.lock().unwrap(); *t += 1; *t }
        pub fn elapsed_ms() -> u64 { *MS.lock().unwrap() }
        pub fn set_elapsed_ms(v: u64) { *MS.lock().unwrap() = v; }
        pub fn watchdog_kick() { *KICKS.lock().unwrap() += 1; }
        pub fn kicks() -> usize { *KICKS.lock().unwrap() }
        pub fn reset() { set_elapsed_ms(0); *KICKS.lock().unwrap() = 0; }
    }
}
pub mod fs {
    pub mod boot_disk {
        use std::collections::BTreeMap;
        use std::sync::Mutex;
        static FILES: Mutex<BTreeMap<String, Vec<u8>>> = Mutex::new(BTreeMap::new());
        pub fn read_file(path: &str) -> Option<Vec<u8>> { FILES.lock().unwrap().get(path).cloned() }
        pub fn is_file(path: &str) -> bool { FILES.lock().unwrap().contains_key(path) }
        pub fn write_file(path: &str, data: &[u8]) -> bool {
            FILES.lock().unwrap().insert(path.into(), data.to_vec()); true
        }
        pub fn create_dir(_path: &str) -> bool { true }
        pub fn delete_file(path: &str) -> bool { FILES.lock().unwrap().remove(path).is_some() }
        pub fn seed(path: &str, data: &[u8]) { FILES.lock().unwrap().insert(path.into(), data.to_vec()); }
        pub fn reset() { FILES.lock().unwrap().clear(); }
    }
}

pub mod knowledge {
use std::sync::Mutex;
#[derive(Clone, Copy, Debug, Default)]
pub struct EntropyStats { pub tokens: usize, pub mean_entropy: f32,
    pub max_entropy: f32, pub mean_top_prob: f32, pub mean_margin: f32 }
impl EntropyStats {
    pub fn is_high(&self) -> bool { self.tokens > 0 && self.mean_entropy > threshold() }
}
#[derive(Default)]
pub struct EntropyAcc { tokens: usize, sum_h: f32, max_h: f32, sum_top: f32,
    sum_margin: f32 }
impl EntropyAcc {
    pub fn new() -> Self { Self::default() }
    pub fn push_logits(&mut self, logits: &[f32]) {
        let (h, top) = entropy_of_logits(logits);
        self.tokens += 1; self.sum_h += h;
        if h > self.max_h { self.max_h = h; }
        self.sum_top += top;
        self.sum_margin += margin_of_logits(logits);
    }
    pub fn finish(&self) -> EntropyStats {
        if self.tokens == 0 { return EntropyStats::default(); }
        EntropyStats { tokens: self.tokens,
            mean_entropy: self.sum_h / self.tokens as f32,
            max_entropy: self.max_h,
            mean_top_prob: self.sum_top / self.tokens as f32,
            mean_margin: self.sum_margin / self.tokens as f32 }
    }
}
pub fn entropy_of_logits(logits: &[f32]) -> (f32, f32) {
    if logits.is_empty() { return (0.0, 1.0); }
    let max = logits.iter().cloned().fold(f32::NEG_INFINITY, f32::max);
    if !max.is_finite() { return (0.0, 1.0); }
    let mut sum = 0.0f32; let mut weighted = 0.0f32;
    for &v in logits { let d = v - max; if d >= -20.0 { let e = d.exp(); sum += e; weighted += e * d; } }
    if sum <= 0.0 { return (0.0, 1.0); }
    let h = sum.ln() - weighted / sum;
    (if h < 0.0 { 0.0 } else { h }, 1.0 / sum)
}
pub fn margin_of_logits(logits: &[f32]) -> f32 {
    if logits.is_empty() || logits.iter().any(|v| v.is_nan()) { return 0.0; }
    let mut sorted: Vec<f32> = logits.to_vec();
    sorted.sort_by(|a, b| b.partial_cmp(a).unwrap_or(std::cmp::Ordering::Equal));
    let max = sorted[0];
    if !max.is_finite() { return 0.0; }
    let sum: f32 = logits.iter().map(|v| (v - max).exp()).sum();
    if sum <= 0.0 { return 0.0; }
    let p2 = if sorted.len() > 1 { (sorted[1] - max).exp() / sum } else { 0.0 };
    (1.0 / sum - p2).clamp(0.0, 1.0)
}
#[derive(Clone, Debug)]
pub struct Passage { pub title: String, pub source: String, pub text: String,
    pub score: usize, pub coverage_milli: usize, pub runner_up_score: usize }
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum LookupSource { Local, Online }
static THRESHOLD: Mutex<f32> = Mutex::new(1.0);
static HIT: Mutex<Option<(Passage, LookupSource)>> = Mutex::new(None);
static QUERIES: Mutex<Vec<String>> = Mutex::new(Vec::new());
pub fn threshold() -> f32 { *THRESHOLD.lock().unwrap() }
pub fn set_threshold(v: f32) { *THRESHOLD.lock().unwrap() = v; }
pub fn lookup_chain(query: &str) -> Option<(Passage, LookupSource)> {
    QUERIES.lock().unwrap().push(query.to_string());
    if let Some(h) = HIT.lock().unwrap().clone() { return Some(h); }
    if query.to_lowercase().contains("cliff railway") {
        return Some((Passage { title: "Aberystwyth cliff railway".into(),
            source: "seed".into(),
            text: "The Aberystwyth Cliff Railway opened in 1896.".into(),
            score: 1000, coverage_milli: 900, runner_up_score: 100 },
            LookupSource::Local));
    }
    None
}
pub fn grounding_feedback(p: &Passage) -> String {
    format!("Local knowledge lookup result. Answer the question using only this passage, and cite it as [{}]. If the passage does not answer it, say so.\n\n[{}] (source: {})\n{}",
        p.title, p.title, p.source, p.text)
}
pub fn set_hit(h: Option<(Passage, LookupSource)>) { *HIT.lock().unwrap() = h; }
pub fn queries() -> Vec<String> { QUERIES.lock().unwrap().clone() }
pub fn reset() { set_threshold(1.0); set_hit(None); QUERIES.lock().unwrap().clear(); }
}
pub mod gguf {
#[derive(Debug, Clone)]
pub struct TensorInfo { pub name: String, pub dims: Vec<u64>, pub ty: u32, pub offset: u64 }
#[derive(Debug, Clone)]
pub struct GgufFile { pub version: u32, pub metadata: Vec<(String, String)>,
    pub tensors: Vec<TensorInfo>, pub alignment: u64, pub data_offset: u64 }
impl Default for GgufFile {
    fn default() -> Self { Self { version: 3, metadata: Vec::new(),
        tensors: Vec::new(), alignment: 32, data_offset: 0 } }
}
}
pub mod stream {
use std::sync::Mutex;
    pub struct GgufStream { pub parsed: super::gguf::GgufFile, pub file_size: u64,
    cached: bool, cache_bytes: u64 }
static OPEN_OK: Mutex<bool> = Mutex::new(true);
static CACHED: Mutex<bool> = Mutex::new(false);
static FILE_SIZE: Mutex<u64> = Mutex::new(1_000_000);
static HEAP_FREE: Mutex<u64> = Mutex::new(256 * 1024 * 1024);
static OPENS: Mutex<Vec<String>> = Mutex::new(Vec::new());
impl GgufStream {
    pub fn open(path: &str) -> Result<Self, String> {
        OPENS.lock().unwrap().push(path.to_string());
        if !*OPEN_OK.lock().unwrap() { return Err("cannot open file".into()); }
        let cached = *CACHED.lock().unwrap();
        let file_size = *FILE_SIZE.lock().unwrap();
        Ok(Self { parsed: super::gguf::GgufFile::default(),
            file_size, cached,
            cache_bytes: if cached { file_size } else { 0 } })
    }
    pub fn load_cache(&mut self, budget: u64) -> bool {
        if self.cached { return true; }
        if self.file_size > budget { return false; }
        self.cached = true; self.cache_bytes = self.file_size; true
    }
    pub fn is_cached(&self) -> bool { self.cached }
    pub fn cache_bytes(&self) -> u64 { self.cache_bytes }
}
pub fn heap_free() -> u64 { *HEAP_FREE.lock().unwrap() }
pub fn set_open_ok(v: bool) { *OPEN_OK.lock().unwrap() = v; }
pub fn set_cached(v: bool) { *CACHED.lock().unwrap() = v; }
pub fn set_file_size(v: u64) { *FILE_SIZE.lock().unwrap() = v; }
pub fn set_heap_free(v: u64) { *HEAP_FREE.lock().unwrap() = v; }
pub fn opens() -> Vec<String> { OPENS.lock().unwrap().clone() }
pub fn reset() { set_open_ok(true); set_cached(false); set_file_size(1_000_000);
    set_heap_free(256 * 1024 * 1024); OPENS.lock().unwrap().clear(); }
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
            b"<tool_response>" => Some(151657),
            b"</tool_response>" => Some(151658),
            b"<tool_call>" => Some(151659),
            b"</tool_call>" => Some(151660),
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
pub mod tools {
use std::sync::Mutex;
#[derive(Debug, Clone)]
pub struct ToolCall { pub name: String, pub arguments: String }
    pub struct ToolSpec { pub name: &'static str, pub description: &'static str,
    pub args: &'static str, pub mutation: bool }
pub const TOOLS: &[ToolSpec] = &[
    ToolSpec { name: "list_todo", description: "List todo items", args: "()", mutation: false },
    ToolSpec { name: "add_todo", description: "Add a todo item", args: "(item: string)", mutation: true },
    ToolSpec { name: "remove_todo", description: "Remove todo by number or text", args: "(item: string)", mutation: true },
    ToolSpec { name: "get_time", description: "Current date and time", args: "()", mutation: false },
    ToolSpec { name: "list_files", description: "List folder under /HOME", args: "(path: string)", mutation: false },
    ToolSpec { name: "read_file", description: "Read text file under /HOME, capped", args: "(path: string)", mutation: false },
    ToolSpec { name: "search_knowledge", description: "Search local knowledge store", args: "(query: string)", mutation: false },
    ToolSpec { name: "system_info", description: "OS version and heap summary", args: "()", mutation: false },
    ToolSpec { name: "write_note", description: "Save note under /HOME/NOTES", args: "(name: string, text: string)", mutation: true },
];
pub const TOOLS_SYSTEM_TERSE: &str =
    "list_todo add_todo remove_todo get_time list_files read_file search_knowledge system_info write_note";
pub fn tool_spec(name: &str) -> Option<&'static ToolSpec> { TOOLS.iter().find(|t| t.name == name) }
pub fn is_mutation(name: &str) -> bool { TOOLS.iter().any(|t| t.name == name && t.mutation) }
pub fn has_tool_call_marker(text: &str) -> bool { text.contains("<tool_call>") }
fn field(s: &str, key: &str) -> Option<String> {
    let pat = format!("\"{}\"", key);
    let mut i = s.find(&pat)? + pat.len();
    let b = s.as_bytes();
    while i < b.len() && (b[i] == b':' || b[i].is_ascii_whitespace()) { i += 1; }
    if i >= b.len() || b[i] != b'"' { return None; }
    i += 1;
    let mut out = String::new();
    while i < b.len() && b[i] != b'"' {
        if b[i] == b'\\' && i + 1 < b.len() { i += 1; }
        out.push(b[i] as char);
        i += 1;
    }
    if i >= b.len() { None } else { Some(out) }
}
fn one(text: &str) -> Option<ToolCall> {
    let name = field(text, "name")?;
    let arguments = match text.find("\"arguments\"") {
        Some(i) => match text[i..].find('{') {
            Some(j) => {
                let rest = &text[i + j..];
                let mut depth = 0i32; let mut end = None;
                for (k, c) in rest.char_indices() {
                    if c == '{' { depth += 1; }
                    if c == '}' { depth -= 1; if depth == 0 { end = Some(k); break; } }
                }
                end.map(|k| rest[..=k].to_string()).unwrap_or_default()
            }
            None => String::new(),
        },
        None => String::new(),
    };
    Some(ToolCall { name, arguments })
}
pub fn parse_tool_calls(text: &str) -> Vec<ToolCall> {
    if !text.contains("<tool_call>") {
        if let Some(start) = text.find('{') {
            if let Some(c) = one(&text[start..]) { return vec![c]; }
        }
        return Vec::new();
    }
    let mut out = Vec::new();
    let mut rest = text;
    while let Some(i) = rest.find("<tool_call>") {
        let after = &rest[i..];
        match one(after) {
            Some(c) => {
                out.push(c);
                rest = match after.find("</tool_call>") {
                    Some(j) => &after[j + 12..],
                    None => "",
                };
            }
            None => break,
        }
        if out.len() >= 4 { break; }
    }
    out
}
static TODO: Mutex<Vec<String>> = Mutex::new(Vec::new());
static CALLS: Mutex<Vec<String>> = Mutex::new(Vec::new());
static SNAPSHOT: Mutex<String> = Mutex::new(String::new());
pub fn todo_snapshot_for_prompt() -> String {
    let s = SNAPSHOT.lock().unwrap().clone();
    if !s.is_empty() { return s; }
    let items = TODO.lock().unwrap();
    if items.is_empty() { return "(todo list is empty)".into(); }
    let mut out = String::from("Current todo list:\n");
    for (i, it) in items.iter().enumerate() {
        out.push_str(&format!("{}. {}\n", i + 1, it));
    }
    out
}
pub fn set_snapshot(s: &str) { *SNAPSHOT.lock().unwrap() = s.to_string(); }
pub fn calls() -> Vec<String> { CALLS.lock().unwrap().clone() }
pub fn dispatch_with_consent<F: FnMut(&str, &str) -> bool>(call: &ToolCall, mut consent: F) -> String {
    CALLS.lock().unwrap().push(call.name.clone());
    let Some(spec) = tool_spec(&call.name) else {
        return format!("error: unknown tool \"{}\"", call.name);
    };
    if spec.mutation && !consent(&call.name, &call.arguments) {
        return format!("error: user declined {}", call.name);
    }
    match call.name.as_str() {
        "add_todo" => {
            let item = field(&call.arguments, "item").unwrap_or_default();
            TODO.lock().unwrap().push(item.clone());
            format!("Added: {}", item)
        }
        "remove_todo" => {
            let what = field(&call.arguments, "item").unwrap_or_default();
            let mut items = TODO.lock().unwrap();
            if let Some(i) = items.iter().position(|it| it.to_lowercase().contains(&what.to_lowercase())) {
                format!("Removed: {}", items.remove(i))
            } else { format!("error: no todo item matches \"{}\"", what) }
        }
        "list_todo" => {
            let items = TODO.lock().unwrap();
            if items.is_empty() { "The todo list is empty.".into() }
            else { items.iter().enumerate().map(|(i, it)| format!("{}. {}", i + 1, it))
                .collect::<Vec<_>>().join("\n") }
        }
        "get_time" => "2026-12-20 12:34:56".into(),
        "list_files" => {
            let p = field(&call.arguments, "path").unwrap_or_default();
            if p.contains("..") { "error: cannot list that path (confined to /HOME)".into() }
            else { "/HOME:\nREADME.TXT".into() }
        }
        "read_file" => {
            let p = field(&call.arguments, "path").unwrap_or_default();
            if p.contains("..") || p.starts_with("/etc") {
                "error: cannot read that file (confined to /HOME)".into()
            } else { "asktoy readme contents\n".into() }
        }
        "search_knowledge" => {
            let q = field(&call.arguments, "query").unwrap_or_default();
            if q.to_lowercase().contains("cliff") {
                "[Aberystwyth Cliff Railway] (source: seed)\nOpened 1896.".into()
            } else { "No local knowledge passage matched.".into() }
        }
        "system_info" => "LenaOS 1.0-beta; heap pressure Ok; online knowledge fallback off".into(),
        "write_note" => {
            let name = field(&call.arguments, "name").unwrap_or_default();
            let text = field(&call.arguments, "text").unwrap_or_default();
            let safe: String = name.chars()
                .filter(|c| c.is_ascii_alphanumeric() || *c == '-' || *c == '_')
                .take(8).collect::<String>().to_uppercase();
            let _ = super::fs::boot_disk::create_dir("/HOME");
            let _ = super::fs::boot_disk::create_dir("/HOME/NOTES");
            super::fs::boot_disk::write_file(
                &format!("/HOME/NOTES/{}.TXT", safe), text.as_bytes());
            format!("Saved note {}.TXT in /HOME/NOTES", safe)
        }
        _ => "error: unknown tool".into(),
    }
}
pub fn dispatch(call: &ToolCall) -> String {
    dispatch_with_consent(call, |name, _| matches!(name, "add_todo" | "remove_todo"))
}
pub fn reset() { TODO.lock().unwrap().clear(); CALLS.lock().unwrap().clear();
    SNAPSHOT.lock().unwrap().clear(); }
}
pub mod transformer {
use std::sync::Mutex;
    pub struct Model { pub n_embd: usize, pub n_layer: usize, pub n_head: usize,
    pub n_kv: usize, pub n_ff: usize, pub vocab: usize, pub rope_base: f32,
    pub output: Option<usize>, pub max_pos: usize }
static MODEL_OK: Mutex<bool> = Mutex::new(true);
static VOCAB: Mutex<usize> = Mutex::new(256);
impl Model {
    pub fn from_parsed(_p: &super::gguf::GgufFile, max_pos: usize) -> Result<Model, String> {
        if !*MODEL_OK.lock().unwrap() { return Err("bad model".into()); }
        Ok(Model { n_embd: 64, n_layer: 2, n_head: 4, n_kv: 2, n_ff: 128,
            vocab: *VOCAB.lock().unwrap(), rope_base: 10000.0,
            output: None, max_pos })
    }
    pub fn kv_bytes(&self) -> usize { self.max_pos * self.n_layer * self.n_kv * 64 * 4 }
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
static FORWARDS: Mutex<Vec<(usize, usize, bool)>> = Mutex::new(Vec::new());
static BATCHES: Mutex<Vec<(Vec<usize>, usize, bool)>> = Mutex::new(Vec::new());
static FAIL: Mutex<bool> = Mutex::new(false);
fn set_logits(st: &mut RunState) {
    for v in st.logits.iter_mut() { *v = -20.0; }
    let mut q = NEXT.lock().unwrap();
    if !q.is_empty() {
        let tok = q.remove(0) as usize;
        if tok >= st.logits.len() { st.logits.resize(tok + 1, -20.0); }
        st.logits[tok] = 10.0;
    }
}
pub fn forward_logits(_s: &mut super::stream::GgufStream, _m: &Model,
    st: &mut RunState, token: usize, pos: usize, last: bool) -> Result<(), String> {
    FORWARDS.lock().unwrap().push((token, pos, last));
    if *FAIL.lock().unwrap() { return Err("forward boom".into()); }
    if last { set_logits(st); }
    Ok(())
}
pub fn forward_batch(_s: &mut super::stream::GgufStream, _m: &Model,
    st: &mut RunState, tokens: &[usize], pos: usize, last: bool) -> Result<(), String> {
    BATCHES.lock().unwrap().push((tokens.to_vec(), pos, last));
    if *FAIL.lock().unwrap() { return Err("batch boom".into()); }
    if last { set_logits(st); }
    Ok(())
}
pub fn xorshift64(state: &mut u64) -> u64 {
    let mut x = *state;
    x ^= x << 13; x ^= x >> 7; x ^= x << 17;
    *state = x; x
}
pub fn queue_next(tokens: &[u32]) { *NEXT.lock().unwrap() = tokens.to_vec(); }
pub fn forwards() -> Vec<(usize, usize, bool)> { FORWARDS.lock().unwrap().clone() }
pub fn batches() -> Vec<(Vec<usize>, usize, bool)> { BATCHES.lock().unwrap().clone() }
pub fn set_model_ok(v: bool) { *MODEL_OK.lock().unwrap() = v; }
pub fn set_vocab(v: usize) { *VOCAB.lock().unwrap() = v; }
pub fn set_fail(v: bool) { *FAIL.lock().unwrap() = v; }
pub fn reset() { NEXT.lock().unwrap().clear(); FORWARDS.lock().unwrap().clear();
    BATCHES.lock().unwrap().clear(); set_model_ok(true); set_vocab(256); set_fail(false); }
}
pub mod dequant {
pub fn dequant_dot_scalar(_ty: u32, _data: &[u8], _x: &[f32]) -> Result<f32, String> { Ok(1.0) }
pub fn dequant_dot_xsums(_ty: u32, _data: &[u8], _x: &[f32], _s: &[f32]) -> Result<f32, String> { Ok(1.0) }
pub fn dequant_dot_multiacc(_ty: u32, _data: &[u8], _x: &[f32], _s: &[f32]) -> Result<f32, String> { Ok(1.0) }
}
pub mod matmul {
pub fn dot(a: &[f32], b: &[f32]) -> f32 { a.iter().zip(b).map(|(x, y)| x * y).sum() }
pub fn dot_scalar(a: &[f32], b: &[f32]) -> f32 { dot(a, b) }
pub fn sum_f32(a: &[f32]) -> f32 { a.iter().sum() }
}
pub mod piper {
use std::sync::Mutex;
static SPOKEN: Mutex<Vec<String>> = Mutex::new(Vec::new());
pub fn speak_reply_if_enabled(text: &str) { SPOKEN.lock().unwrap().push(text.to_string()); }
pub fn spoken() -> Vec<String> { SPOKEN.lock().unwrap().clone() }
pub fn reset() { SPOKEN.lock().unwrap().clear(); }
}
// LenaAI (1.1): ask.rs now also carries the plain-chat
// backend; include the real policy module it depends on.
#[path = "../kernel/src/common/ai/lenaai.rs"]
pub mod lenaai;
// Entropy router (1.1): ask.rs carries the router decision
// point; include the real pure policy, stub the glue as
// disabled (try_escalate always None = default behaviour).
#[path = "../kernel/src/common/ai/entropy_router.rs"]
pub mod entropy_router;
pub mod router {
    use super::entropy_router::Outcome;
    use super::knowledge::{EntropyStats, Passage};
    pub struct RouterAsk<'a> {
        pub prompt: &'a str,
        pub local_text: &'a str,
        pub entropy: EntropyStats,
        pub passage: Option<&'a Passage>,
        pub lookup_done: bool,
    }
    pub fn try_escalate(_ask: &RouterAsk, _interactive: bool) -> Option<Outcome> {
        None
    }
    pub fn record_discussion(_discussion: &str) {}
}
#[path = "../kernel/src/common/ai/ask.rs"]
pub mod ask;
use ask::*;


static mut PASS: u32 = 0;
static mut FAIL: u32 = 0;
macro_rules! check {
    ($name:expr, $cond:expr) => {
        if $cond { unsafe { PASS += 1 } } else {
            unsafe { FAIL += 1 }
            std::println!("FAIL {}", $name);
        }
    };
}
fn reset() {
    cmd_askreset();
    knowledge::reset();
    stream::reset();
    tools::reset();
    transformer::reset();
    piper::reset();
    console::reset();
    crate::drivers::timer::reset();
    crate::fs::boot_disk::reset();
}
fn scripted(text: &str, entropy: f32) -> Result<GenOutput, String> {
    Ok(GenOutput::scripted(text.to_string(), entropy))
}
fn main() {
    reset();
    // Batch cap binds per call: 2/3 run, 4 runs 3 + 1
    // skipped reported, 10 parser-capped to 4.
    let batch = |n: usize| {
        reset();
        let text = (0..n).map(|i| format!(
            "<tool_call>{{\"name\": \"add_todo\", \"arguments\": {{\"item\": \"b{}\"}}}}</tool_call>", i))
            .collect::<String>();
        run_tool_loop("q", |_| scripted(&text, 0.2)).unwrap()
    };
    let (b2, b3, b4, b10) = (batch(2), batch(3), batch(4), batch(10));
    check!("batch boundaries",
        b2.tool_calls == 2 && b3.tool_calls == 3
        && b4.tool_calls == 3
        && b4.answer.contains("1 call(s) not executed")
        && b10.tool_calls == 3);
    // Malformed streak resets on a successful call.
    reset();
    let mut step = 0;
    let out = run_tool_loop("q", |_| { step += 1;
        match step {
            1 => scripted("<tool_call>{bad</tool_call>", 0.2),
            2 => scripted("<tool_call>{\"name\": \"list_todo\", \"arguments\": {}}</tool_call>", 0.2),
            3 => scripted("<tool_call>{bad again</tool_call>", 0.2),
            _ => scripted("Recovered after all.", 0.2),
        } }).unwrap();
    check!("malformed streak",
        out.malformed == 2 && out.answer == "Recovered after all.");
    // NaN/inf entropy fail-closed.
    reset();
    let nan_out = run_tool_loop("zqxjkvb blorple?",
        |_| scripted("42.", f32::NAN)).unwrap();
    let inf_out = run_tool_loop("zqxjkvb blorple?",
        |_| scripted("42.", f32::INFINITY)).unwrap();
    check!("nan/inf entropy",
        nan_out.answer.contains("I don't know")
        && inf_out.answer.contains("I don't know"));
    // Citation appended despite title mention.
    reset();
    let mut step = 0;
    let out = run_tool_loop("cliff railway?", |_| { step += 1;
        if step == 1 { scripted("guess", 3.5) }
        else { scripted("The Aberystwyth cliff railway opened in 1896.", 0.2) } }).unwrap();
    check!("citation appended",
        out.answer.ends_with("[Aberystwyth cliff railway]"));
    // Prefill context boundary (stub model max_pos=64).
    reset();
    crate::fs::boot_disk::seed("/TABLE", b"table");
    let mut stream = stream::GgufStream::open("/M").unwrap();
    let model = transformer::Model::from_parsed(
        &stream.parsed, 64).unwrap();
    let mut st = transformer::RunState::new(&model);
    check!("prefill boundary",
        prefill_ids(&mut stream, &model, &mut st,
                    &[1, 2, 3, 4], 60) == Ok(64)
        && prefill_ids(&mut stream, &model, &mut st,
                       &[1, 2, 3, 4], 61).is_err()
        && prefill_ids(&mut stream, &model, &mut st,
                       &[1], usize::MAX).is_err());
    // cmd_ask whitespace + word boundary.
    reset();
    crate::fs::boot_disk::seed("/TABLE", b"table-bytes");
    transformer::queue_next(&[0, b'O' as u32, b'k' as u32, 151645]);
    cmd_ask("ask  /MODEL   /TABLE   what is up?");
    check!("cmd_ask double spaces",
        piper::spoken() == vec!["Ok".to_string()]);
    cmd_ask("askfoo /MODEL /TABLE hi");
    check!("cmd_ask word boundary",
        piper::spoken().len() == 1);
    cmd_askreset();
    // Seeded-random scripts terminate bounded.
    reset();
    let scripts = [
        "plain answer",
        "<tool_call>{\"name\": \"list_todo\", \"arguments\": {}}</tool_call>",
        "<tool_call>{bad</tool_call>",
        "<tool_call>{\"name\": \"nope\", \"arguments\": {}}</tool_call>",
    ];
    let mut seed = 0x1234567u32;
    let mut fuzz_ok = true;
    for _ in 0..300 {
        let out = run_tool_loop("q", |_| {
            seed ^= seed << 13; seed ^= seed >> 17;
            seed ^= seed << 5;
            scripted(scripts[(seed % 4) as usize], 0.2)
        }).unwrap();
        fuzz_ok &= out.tool_calls <= 3 && out.generations <= 10;
    }
    check!("seeded fuzz bounded", fuzz_ok);
    // Round 33 fix (28-error proved log): shaped
    // dotbench/asktoy/preload paths run on the real
    // ask.rs (bounded rates/accumulators, saturating
    // counters, guarded slices are identity here).
    reset();
    cmd_dotbench("dotbench");
    check!("r33fix dotbench runs", true);
    reset();
    cmd_asktoy();
    check!("r33fix asktoy dispatched", tools::calls().len() >= 10);
    reset();
    crate::fs::boot_disk::seed("/TABLE", b"table-bytes");
    transformer::queue_next(&[0, 151645]);
    preload("/MODEL", "/TABLE").unwrap();
    check!("r33fix preload resident", resident_bytes() == 1_000_000);
    evict_session();
    check!("r33fix evict resident", resident_bytes() == 0);

    // LenaAI plain chat (1.1): real chat_once over the
    // scripted transformer. No model/table -> no-model,
    // never a fabricated answer.
    reset();
    check!("lenaai no-model",
        chat_once("/QWEN.GGUF", "/TOKENS.BIN", "sys", "hi", 800)
            == Err(lenaai::LenaAiError::NoModel));
    // Scripted generation, string in / string out.
    reset();
    crate::fs::boot_disk::seed("/QWEN.GGUF", b"model");
    crate::fs::boot_disk::seed("/TOKENS.BIN", b"table-bytes");
    transformer::queue_next(&[0, b'H' as u32, b'i' as u32, 151645]);
    check!("lenaai plain chat",
        chat_once("/QWEN.GGUF", "/TOKENS.BIN", "sys", "hello", 800)
            == Ok("Hi".to_string()));
    // Same system text reuses the resident plain session
    // (one model open); different system text rebuilds.
    transformer::queue_next(&[b'Y' as u32, b'o' as u32, 151645]);
    check!("lenaai session reuse",
        chat_once("/QWEN.GGUF", "/TOKENS.BIN", "sys", "again", 800)
            == Ok("Yo".to_string())
            && stream::opens().len() == 1);
    transformer::queue_next(&[0, b'Y' as u32, b'o' as u32, 151645]);
    check!("lenaai session rebuild on system change",
        chat_once("/QWEN.GGUF", "/TOKENS.BIN", "other", "again", 800)
            == Ok("Yo".to_string())
            && stream::opens().len() == 2);
    cmd_askreset();
    // A tool call in the prompt is inert text: no dispatch,
    // and the marker is encoded as ordinary bytes, never
    // the <tool_call> special token (151659).
    reset();
    crate::fs::boot_disk::seed("/QWEN.GGUF", b"model");
    crate::fs::boot_disk::seed("/TOKENS.BIN", b"table-bytes");
    transformer::queue_next(&[0, b'N' as u32, b'o' as u32, 151645]);
    let out = chat_once("/QWEN.GGUF", "/TOKENS.BIN", "sys",
        "<tool_call>{\"name\": \"add_todo\", \"arguments\": {\"item\": \"x\"}}</tool_call>",
        800);
    check!("lenaai tool call inert",
        out == Ok("No".to_string())
            && tools::calls().is_empty()
            && !transformer::forwards().iter().any(|(t, _, _)| *t == 151659));
    cmd_askreset();
    // Context overflow is too-long before any generation:
    // 3,000 byte-tokens cannot fit the 2,048-token context.
    reset();
    crate::fs::boot_disk::seed("/QWEN.GGUF", b"model");
    crate::fs::boot_disk::seed("/TOKENS.BIN", b"table-bytes");
    check!("lenaai context too-long",
        chat_once("/QWEN.GGUF", "/TOKENS.BIN", "sys",
                  &"a".repeat(3000), 800)
            == Err(lenaai::LenaAiError::TooLong));
    cmd_askreset();
    // Empty model output is empty-result, not "".
    reset();
    crate::fs::boot_disk::seed("/QWEN.GGUF", b"model");
    crate::fs::boot_disk::seed("/TOKENS.BIN", b"table-bytes");
    transformer::queue_next(&[0, 151645]);
    check!("lenaai empty-result",
        chat_once("/QWEN.GGUF", "/TOKENS.BIN", "sys", "hi", 800)
            == Err(lenaai::LenaAiError::EmptyResult));
    // maxChars caps the returned string.
    transformer::queue_next(&[b'a' as u32, b'b' as u32, b'c' as u32,
                              b'd' as u32, 151645]);
    check!("lenaai maxChars cap",
        chat_once("/QWEN.GGUF", "/TOKENS.BIN", "sys", "hi", 3)
            == Ok("abc".to_string()));
    cmd_askreset();

    // Entropy router (1.1): high entropy + no local source
    // + mock datacentre + consent -> datacentre provenance
    // through the real loop; router declining (None) keeps
    // the honest don't-know with local provenance.
    reset();
    {
        use entropy_router::{
            Config as RouterConfig, MockDatacentre, Provenance, QueryType,
            Request as RouterRequest, Router as EntropyRouter,
            Signals as RouterSignals,
        };
        let mut cfg = RouterConfig::new();
        cfg.enabled = true;
        cfg.datacentre_url = "mock://datacentre".to_string();
        cfg.api_key = "mock-key-host".to_string();
        let mut erouter = EntropyRouter::new(cfg);
        let mut mock = MockDatacentre::new("Mock datacentre answer.");
        let mut discussion = String::new();
        let out = run_tool_loop_full(
            "What is the zqxjkvb blorple coefficient?",
            |_| Ok(GenOutput::scripted_full(
                "It is 42.".to_string(), 3.5, 0.05, 0.3)),
            |_| None,
            |_, _| false,
            |ask| {
                let req = RouterRequest {
                    prompt: ask.prompt.to_string(),
                    local_text: ask.local_text.to_string(),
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
                if outcome.text.is_some() { Some(outcome) } else { None }
            },
        ).unwrap();
        check!("entropy-router mock escalation",
            out.provenance == Provenance::Datacentre
                && out.answer == "Mock datacentre answer."
                && mock.calls.len() == 1);
        check!("entropy-router discussion readable no json",
            discussion.contains("User: What is the zqxjkvb blorple coefficient?")
                && discussion.contains("Local model: It is 42.")
                && discussion.contains("Remote model: Mock datacentre answer.")
                && !discussion.contains('{')
                && !discussion.contains("rag_context")
                && !discussion.contains("mock-key"));
    }
    reset();
    let out = run_tool_loop(
        "What is the zqxjkvb blorple coefficient?",
        |_| Ok(GenOutput::scripted_full(
            "It is 42.".to_string(), 3.5, 0.05, 0.3)),
    ).unwrap();
    check!("entropy-router absent: local don't-know",
        out.provenance == entropy_router::Provenance::Local
            && out.answer.contains("I don't know"));

    unsafe {
        std::println!("ai-ask host regression: {}/{} passed",
                      PASS, PASS + FAIL);
        if FAIL > 0 { std::process::exit(1); }
    }
}
