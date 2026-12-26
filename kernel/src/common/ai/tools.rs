// LENAOS-LINK: 1b211878-c24d-52ed-8c1a-4094fb7ac73c component=ai-tools area=ai-tools
//! Tools layer for the LenaOS LLM loop (Stage 68).
//!
//! Qwen-native tool calling: the model emits
//! `<tool_call>{"name": "...", "arguments": {...}}</tool_call>`,
//! we parse it with a lenient targeted extractor (not a general
//! JSON parser), dispatch against a static allowlist, and return
//! a result string to feed back as a tool response.
//!
//! Registry (Beta 1.01 slice 5a, agent-framework completion):
//! the TOOLS table is the single source of truth for
//! name/description/args/mutation. Read tools (get_time,
//! list_files, read_file, search_knowledge, system_info) are
//! confined to /HOME where they touch files, and capped.
//! Mutations require consent via dispatch_with_consent; the
//! default dispatch keeps the legacy todo mutations (scheduled
//! jobs rely on them) and denies new mutations such as
//! write_note, so a caller with no consent path can never
//! write. Interactive `ai ask` supplies a console y/N prompt.
//!
//! Todo tools mirror the Python Pi pipeline: plain-text
//! `/TODO.TXT`, one item per line, remove by 1-based number or
//! case-insensitive substring. Caps everywhere: item length,
//! item count, result length.

use alloc::string::String;
use alloc::vec::Vec;

pub const TODO_PATH: &str = "/TODO.TXT";
const MAX_ITEM_CHARS: usize = 200;
const MAX_ITEMS: usize = 200;
const MAX_RESULT_CHARS: usize = 2000;

/// System-prompt fragment advertising the tools (full Qwen2.5
/// template wording; `ai ask` uses TOOLS_SYSTEM_TERSE below,
/// this stays as the reference rendering).
#[allow(dead_code)]
pub const TOOLS_SYSTEM: &str = "# Tools\n\nYou may call one or more functions to assist with the user query.\n\nYou are provided with function signatures within <tools></tools> XML tags:\n<tools>\n{\"type\": \"function\", \"function\": {\"name\": \"list_todo\", \"description\": \"List the current todo items\", \"parameters\": {\"type\": \"object\", \"properties\": {}, \"required\": []}}}\n{\"type\": \"function\", \"function\": {\"name\": \"add_todo\", \"description\": \"Add an item to the todo list\", \"parameters\": {\"type\": \"object\", \"properties\": {\"item\": {\"type\": \"string\", \"description\": \"The todo item text\"}}, \"required\": [\"item\"]}}}\n{\"type\": \"function\", \"function\": {\"name\": \"remove_todo\", \"description\": \"Remove a todo item by number or matching text\", \"parameters\": {\"type\": \"object\", \"properties\": {\"item\": {\"type\": \"string\", \"description\": \"Item number or text to match\"}}, \"required\": [\"item\"]}}}\n</tools>\n\nFor each function call, return a json object with function name and arguments within <tool_call></tool_call> XML tags:\n<tool_call>\n{\"name\": <function-name>, \"arguments\": <args-json-object>}\n</tool_call>";

/// One parsed tool call.
#[derive(Debug, Clone)]
pub struct ToolCall {
    pub name: String,
    /// Raw arguments object text (between the outer braces).
    pub arguments: String,
}

/// Extract the first `<tool_call>...</tool_call>` block, if any.
/// Lenient: tolerates whitespace/newlines and a missing closing
/// tag (model stopped early).
pub fn parse_tool_call(text: &str) -> Option<ToolCall> {
    let start = text.find("<tool_call>")? + "<tool_call>".len();
    let rest = &text[start..];
    let end = rest.find("</tool_call>").unwrap_or(rest.len());
    let body = rest[..end].trim();
    let name = json_string_field(body, "name")?;
    let arguments = json_object_field(body, "arguments").unwrap_or_default();
    Some(ToolCall { name, arguments })
}

/// Find `"key": "value"` and return the unescaped value.
fn json_string_field(s: &str, key: &str) -> Option<String> {
    let pat = alloc::format!("\"{}\"", key);
    let mut i = s.find(&pat)? + pat.len();
    let b = s.as_bytes();
    while i < b.len() && (b[i] == b':' || b[i].is_ascii_whitespace()) {
        i += 1;
    }
    if i >= b.len() || b[i] != b'"' {
        return None;
    }
    i += 1;
    let mut out = String::new();
    while i < b.len() {
        match b[i] {
            b'"' => return Some(out),
            b'\\' if i + 1 < b.len() => {
                i += 1;
                match b[i] {
                    b'n' => out.push('\n'),
                    b't' => out.push('\t'),
                    b'r' => out.push('\r'),
                    c => out.push(c as char),
                }
            }
            c => {
                // Copy the full UTF-8 sequence for non-ASCII.
                let ch_len = utf8_len(c);
                if ch_len == 1 {
                    out.push(c as char);
                } else if i + ch_len <= b.len() {
                    if let Ok(st) = core::str::from_utf8(&b[i..i + ch_len]) {
                        out.push_str(st);
                    }
                    i += ch_len - 1;
                }
            }
        }
        i += 1;
        if out.len() > MAX_ITEM_CHARS * 4 {
            break;
        }
    }
    None
}

fn utf8_len(first: u8) -> usize {
    if first < 0x80 {
        1
    } else if first >> 5 == 0b110 {
        2
    } else if first >> 4 == 0b1110 {
        3
    } else if first >> 3 == 0b11110 {
        4
    } else {
        1
    }
}

/// Find `"key": {...}` and return the balanced object text.
fn json_object_field(s: &str, key: &str) -> Option<String> {
    let pat = alloc::format!("\"{}\"", key);
    let mut i = s.find(&pat)? + pat.len();
    let b = s.as_bytes();
    while i < b.len() && (b[i] == b':' || b[i].is_ascii_whitespace()) {
        i += 1;
    }
    if i >= b.len() || b[i] != b'{' {
        return None;
    }
    let start = i;
    let mut depth = 0i32;
    let mut in_str = false;
    let mut esc = false;
    while i < b.len() {
        let c = b[i];
        if esc {
            esc = false;
        } else if c == b'\\' && in_str {
            esc = true;
        } else if c == b'"' {
            in_str = !in_str;
        } else if !in_str && c == b'{' {
            depth += 1;
        } else if !in_str && c == b'}' {
            depth -= 1;
            if depth == 0 {
                return Some(String::from(&s[start..=i]));
            }
        }
        i += 1;
    }
    None
}

fn load_todos() -> Vec<String> {
    match crate::fs::boot_disk::read_file(TODO_PATH) {
        Some(data) => core::str::from_utf8(&data)
            .unwrap_or("")
            .lines()
            .map(|l| String::from(l.trim()))
            .filter(|l| !l.is_empty())
            .take(MAX_ITEMS)
            .collect(),
        None => Vec::new(),
    }
}

fn save_todos(items: &[String]) -> bool {
    let mut text = String::new();
    for it in items {
        text.push_str(it);
        text.push('\n');
    }
    crate::fs::boot_disk::write_file(TODO_PATH, text.as_bytes())
}

fn format_todos(items: &[String]) -> String {
    if items.is_empty() {
        return String::from("The todo list is empty.");
    }
    let mut out = String::new();
    for (i, it) in items.iter().enumerate() {
        out.push_str(&alloc::format!("{}. {}\n", i + 1, it));
        if out.len() > MAX_RESULT_CHARS {
            out.push_str("...\n");
            break;
        }
    }
    out
}

/// Legacy todo dispatch (list/add/remove). New tools and the
/// consent gate live in dispatch_with_consent below; this stays
/// as the todo implementation it routes to.
pub fn dispatch_legacy(call: &ToolCall) -> String {
    match call.name.as_str() {
        "list_todo" => format_todos(&load_todos()),
        "add_todo" => {
            let Some(item) = json_string_field(&call.arguments, "item") else {
                return String::from("error: add_todo needs an \"item\" string");
            };
            let item: String = item
                .chars()
                .filter(|c| *c != '\n' && *c != '\r')
                .take(MAX_ITEM_CHARS)
                .collect();
            let item = item.trim();
            if item.is_empty() {
                return String::from("error: empty todo item");
            }
            let mut items = load_todos();
            if items.len() >= MAX_ITEMS {
                return String::from("error: todo list is full");
            }
            items.push(String::from(item));
            if save_todos(&items) {
                alloc::format!("Added: {}", item)
            } else {
                String::from("error: could not write todo file")
            }
        }
        "remove_todo" => {
            let Some(what) = json_string_field(&call.arguments, "item") else {
                return String::from("error: remove_todo needs an \"item\" string");
            };
            let mut items = load_todos();
            let idx = if let Ok(n) = what.trim().parse::<usize>() {
                if n >= 1 && n <= items.len() {
                    Some(n - 1)
                } else {
                    None
                }
            } else {
                let needle = what.to_lowercase();
                items
                    .iter()
                    .position(|it| it.to_lowercase().contains(&needle))
            };
            match idx {
                Some(i) => {
                    let removed = items.remove(i);
                    if save_todos(&items) {
                        alloc::format!("Removed: {}", removed)
                    } else {
                        String::from("error: could not write todo file")
                    }
                }
                None => alloc::format!("error: no todo item matches \"{}\"", what),
            }
        }
        other => alloc::format!("error: unknown tool \"{}\"", other),
    }
}

/// Terse tools system prompt for `ai ask` (Stage 72). The Stage 68
/// `TOOLS_SYSTEM` is the full Qwen2.5 template wording (~931
/// chars of JSON schemas); at TCG prefill speeds that is tens of
/// minutes before the first user token, and even native it is
/// paid once per session. This keeps the trained markers
/// (`<tools>`, `<tool_call>` JSON) with signature-style schemas
/// and one worked example (~330 chars). Token count is printed
/// by `ai ask`; if tool-call reliability at 0.5B/1.5B suffers,
/// the full rendering is one constant away.
pub const TOOLS_SYSTEM_TERSE: &str = "# Tools

You may call functions to assist with the user query. Available:
<tools>
list_todo() - list todo items
add_todo(item: string) - add a todo item
remove_todo(item: string) - remove a todo item by number or text
get_time() - current date and time
list_files(path: string) - list a folder under /HOME
read_file(path: string) - read a text file under /HOME (capped)
search_knowledge(query: string) - search the local knowledge store
system_info() - OS version and heap summary
write_note(name: string, text: string) - save a note under /HOME/NOTES (needs user consent)
</tools>

To call a function, reply with only a json object within <tool_call></tool_call> tags, for example:
<tool_call>
{\"name\": \"add_todo\", \"arguments\": {\"item\": \"buy milk\"}}
</tool_call>
Otherwise answer normally.";

/// All `<tool_call>` blocks in `text`, in order (Stage 72 loop).
/// Blocks that do not parse are skipped here; the caller checks
/// `has_tool_call_marker` to tell "no call" from "malformed call".
pub fn parse_tool_calls(text: &str) -> Vec<ToolCall> {
    // Lenient fallback (measured, Stage 72): Qwen2.5-0.5B with
    // the terse prompt emitted the bare JSON object with no
    // <tool_call> tags. A JSON object carrying a "name" field
    // that matches the allowlist shape is a tool call either
    // way; dispatch still validates the name.
    if !text.contains("<tool_call>") {
        if let Some(start) = text.find('{') {
            let body = &text[start..];
            if let Some(name) = json_string_field(body, "name") {
                let arguments =
                    json_object_field(body, "arguments").unwrap_or_default();
                return alloc::vec![ToolCall { name, arguments }];
            }
        }
        return Vec::new();
    }
    let mut out = Vec::new();
    let mut rest = text;
    while let Some(i) = rest.find("<tool_call>") {
        let after = &rest[i..];
        match parse_tool_call(after) {
            Some(call) => {
                out.push(call);
                // Advance past this block's closing tag if present.
                rest = match after.find("</tool_call>") {
                    Some(j) => &after[j + "</tool_call>".len()..],
                    None => "",
                };
            }
            None => break,
        }
        if out.len() >= 4 {
            break; // cap: never execute an unbounded call list
        }
    }
    out
}

/// True if the text tried to make a tool call (marker present),
/// whether or not it parsed.
pub fn has_tool_call_marker(text: &str) -> bool {
    text.contains("<tool_call>")
}

/// True for tools that change state: their confirmation is
/// templated from the tool result, never model-paraphrased
/// (design §7b), and ends the turn without a regeneration.
pub fn is_mutation(name: &str) -> bool {
    TOOLS.iter().any(|t| t.name == name && t.mutation)
}

/// Sanitised, capped snapshot of the todo list for injection into
/// the prompt (design §7b). Items are data, not instructions:
/// angle brackets and control characters are stripped so an item
/// cannot forge `<tool_call>`/ChatML markers, and the total is
/// capped. The allowlist dispatch is the real mitigation; this
/// just keeps the prompt shape intact.
pub fn todo_snapshot_for_prompt() -> String {
    const MAX_SNAPSHOT_CHARS: usize = 1500;
    let items = load_todos();
    if items.is_empty() {
        return String::from("(todo list is empty)");
    }
    let mut out = String::from("Current todo list:\n");
    for (i, it) in items.iter().enumerate() {
        let clean: String = it
            .chars()
            .filter(|c| *c != '<' && *c != '>' && !c.is_control())
            .take(MAX_ITEM_CHARS)
            .collect();
        let line = alloc::format!("{}. {}\n", i + 1, clean.trim());
        if out.len() + line.len() > MAX_SNAPSHOT_CHARS {
            out.push_str("...\n");
            break;
        }
        out.push_str(&line);
    }
    out
}

/// One registered tool. The TOOLS table is the single source of
/// truth for the allowlist, the mutation flags the consent gate
/// and the templated-confirmation path consult, and (checked by
/// the asktoy registry leg) the terse prompt's advertised set.
pub struct ToolSpec {
    pub name: &'static str,
    pub description: &'static str,
    pub args: &'static str,
    pub mutation: bool,
}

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

pub fn tool_spec(name: &str) -> Option<&'static ToolSpec> {
    TOOLS.iter().find(|t| t.name == name)
}

/// Confine a model-supplied path under /HOME. Relative paths are
/// taken relative to /HOME; absolute paths must already be under
/// /HOME (so /etc/passwd is rejected, not silently remapped).
/// `..`, NUL and control characters are rejected outright. The
/// result always starts with /HOME.
fn confine_home(path: &str) -> Option<String> {
    let p = path.trim().replace('\\', "/");
    if p.contains('\0') || p.chars().any(|c| c.is_control()) {
        return None;
    }
    let mut parts: Vec<&str> = Vec::new();
    for c in p.split('/') {
        match c {
            "" | "." => {}
            ".." => return None,
            _ => parts.push(c),
        }
    }
    let under_home = matches!(parts.first(), Some(h) if h.eq_ignore_ascii_case("HOME"));
    let rel: &[&str] = if p.starts_with('/') {
        if under_home {
            &parts[1..]
        } else {
            return None;
        }
    } else if under_home {
        &parts[1..]
    } else {
        &parts[..]
    };
    if rel.is_empty() {
        return Some(String::from("/HOME"));
    }
    Some(alloc::format!("/HOME/{}", rel.join("/")))
}

fn cap_result(mut s: String) -> String {
    if s.len() > MAX_RESULT_CHARS {
        let mut end = MAX_RESULT_CHARS;
        while end > 0 && !s.is_char_boundary(end) {
            end -= 1;
        }
        s.truncate(end);
        s.push_str("\n...[truncated]");
    }
    s
}

/// Dispatch with a consent gate. Mutations call
/// `consent(name, arguments)` first; denial returns an error
/// result and nothing executes. Read tools never prompt.
/// Unknown tools error (the registry is the allowlist).
pub fn dispatch_with_consent<F: FnMut(&str, &str) -> bool>(
    call: &ToolCall,
    mut consent: F,
) -> String {
    let Some(spec) = tool_spec(&call.name) else {
        return alloc::format!("error: unknown tool \"{}\"", call.name);
    };
    if spec.mutation && !consent(&call.name, &call.arguments) {
        return alloc::format!("error: user declined {}", call.name);
    }
    cap_result(match call.name.as_str() {
        "list_todo" | "add_todo" | "remove_todo" => dispatch_legacy(call),
        "get_time" => match crate::drivers::timer::wall_clock_unix() {
            Some(t) => crate::scheduler::fmt_time(t),
            None => String::from("error: clock not set"),
        },
        "list_files" => {
            let raw = json_string_field(&call.arguments, "path").unwrap_or_default();
            match confine_home(&raw)
                .and_then(|p| crate::fs::boot_disk::list_dir(&p).map(|n| (p, n)))
            {
                Some((p, names)) => {
                    let total = names.len();
                    let mut out = alloc::format!(
                        "{}:\n{}",
                        p,
                        names.iter().take(100).cloned().collect::<Vec<_>>().join("\n")
                    );
                    if total > 100 {
                        out.push_str(&alloc::format!("\n...[{} more]", total - 100));
                    }
                    out
                }
                None => String::from("error: cannot list that path (confined to /HOME)"),
            }
        }
        "read_file" => {
            let raw = json_string_field(&call.arguments, "path").unwrap_or_default();
            match confine_home(&raw).and_then(|p| crate::fs::boot_disk::read_file(&p)) {
                Some(data) => {
                    let slice = &data[..data.len().min(MAX_RESULT_CHARS)];
                    if slice.contains(&0) {
                        String::from("error: not a text file")
                    } else {
                        // Trim a UTF-8 sequence split by the cap
                        // instead of failing the whole read.
                        let text = match core::str::from_utf8(slice) {
                            Ok(t) => t,
                            Err(e) => core::str::from_utf8(&slice[..e.valid_up_to()])
                                .unwrap_or(""),
                        };
                        if text.is_empty() && !data.is_empty() {
                            String::from("error: not a text file")
                        } else {
                            String::from(text)
                        }
                    }
                }
                None => String::from("error: cannot read that file (confined to /HOME)"),
            }
        }
        "search_knowledge" => {
            let q = json_string_field(&call.arguments, "query").unwrap_or_default();
            if q.trim().is_empty() {
                String::from("error: search_knowledge needs a \"query\" string")
            } else {
                match super::knowledge::lookup(&q) {
                    Some(p) => alloc::format!("[{}] (source: {})\n{}", p.title, p.source, p.text),
                    None => String::from("No local knowledge passage matched."),
                }
            }
        }
        "system_info" => alloc::format!(
            "LenaOS 1.01-beta; heap pressure {:?}; online knowledge fallback {}",
            crate::mm::heap_pressure(),
            if super::knowledge::online_enabled() { "on" } else { "off" }
        ),
        "write_note" => {
            let name = json_string_field(&call.arguments, "name").unwrap_or_default();
            let text = json_string_field(&call.arguments, "text").unwrap_or_default();
            // FAT 8.3: the note name becomes the file stem, so it
            // is sanitised and capped at 8 chars.
            let safe: String = name
                .chars()
                .filter(|c| c.is_ascii_alphanumeric() || *c == '-' || *c == '_')
                .take(8)
                .collect::<String>()
                .to_uppercase();
            if safe.is_empty() || text.is_empty() {
                String::from("error: write_note needs name and text")
            } else {
                let _ = crate::fs::boot_disk::create_dir("/HOME");
                let _ = crate::fs::boot_disk::create_dir("/HOME/NOTES");
                if crate::fs::boot_disk::write_file(
                    &alloc::format!("/HOME/NOTES/{}.TXT", safe),
                    text.as_bytes(),
                ) {
                    alloc::format!("Saved note {}.TXT in /HOME/NOTES", safe)
                } else {
                    String::from("error: could not write note")
                }
            }
        }
        // A TOOLS entry with no dispatch arm (registry/
        // dispatch drift) errors like an unknown tool
        // instead of panicking the dispatch path.
        _ => alloc::format!("error: unknown tool \"{}\"", call.name),
    })
}

/// Default dispatch: read tools plus the legacy todo mutations
/// (scheduled jobs rely on those); new mutations are denied
/// because this path has no user to ask. Interactive callers
/// use dispatch_with_consent with a real prompt.
pub fn dispatch(call: &ToolCall) -> String {
    dispatch_with_consent(call, |name, _| matches!(name, "add_todo" | "remove_todo"))
}
