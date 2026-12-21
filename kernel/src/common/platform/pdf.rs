// LENAOS-LINK: 6dced34e-f96b-51ba-804f-9b34842e7043 component=pdf area=pdf
//! PDF viewer core (Stage 75 text, Stage 76 vector rendering):
//! parse the cross-reference table (with an object-scan fallback
//! for broken/absent xrefs), decode FlateDecode streams with the
//! browser's inflate, extract text (Tj / TJ / ' / "), and —
//! Stage 76 — rasterise pages: paths/fills/strokes/clipping,
//! gray/RGB/CMYK colour, text with Base-14 classification +
//! WinAnsi/ToUnicode + widths, image XObjects (raw/Flate with
//! PNG predictors, DCTDecode JPEG, 1-bit masks, inline images)
//! and form XObjects. Limits are stated at the renderer.
//!
//! Bounds: file <= 16 MiB, objects <= 4096, one stream inflated
//! <= 4 MiB, all retained decoded streams <= 32 MiB in total,
//! page content <= 8 MiB, extracted text <= 256 KiB, raster
//! <= 8192 per side and <= 8,388,608 pixels, plus operator /
//! interpreted-byte / painting-work budgets in the renderer
//! (round 35). Malformed input errors, never panics.

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

use crate::println;

pub const PDF_MAX_BYTES: usize = 16 * 1024 * 1024;
const MAX_OBJECTS: usize = 4096;
const MAX_STREAM_OUT: usize = 4 * 1024 * 1024;
// Round 35 caps. Aggregate decoded-stream retention was
// 4096 objects x 4 MiB inflated each; contents arrays could
// repeat one stream without limit; form XObjects could
// branch exponentially within the depth cap; q cloned the
// whole clip mask per push without limit; render_page took
// caller dimensions unchecked (u32::MAX x u32::MAX).
const MAX_TOTAL_STREAM_OUT: usize = 32 * 1024 * 1024;
const MAX_CONTENT_BYTES: usize = 8 * 1024 * 1024;
const MAX_TEXT: usize = 256 * 1024;
const MAX_RASTER_DIM: u32 = 8192;
const MAX_RASTER_PIXELS: usize = 8_388_608;
const MAX_GSTATE_STACK: usize = 64;
const MAX_PATH_POINTS: usize = 32_768;
const MAX_ARRAY_DEPTH: usize = 16;
const MAX_OPERATORS: usize = 200_000;
const MAX_INTERPRET_BYTES: usize = 16 * 1024 * 1024;
const MAX_WORK: u64 = 64_000_000;
const MAX_CMAP_ENTRIES: usize = 65_536;
const MAX_TEXT_RUN_BYTES: usize = 8192;
const MAX_OPERAND_STRING: usize = 65_536;
const MAX_DICT_NUMBERS: usize = 65_536;
const MAX_RESOURCE_ENTRIES: usize = 1024;
const MAX_CONTENTS_REFS: usize = 1024;

/// PDF delimiter bytes (whitespace handled separately):
/// a name/key token ends at one of these, so `/PageX` is
/// not `/Page` and `/Filter-foo` is not `/Filter`.
fn is_delimiter(b: u8) -> bool {
    b.is_ascii_whitespace()
        || matches!(b, b'/' | b'<' | b'>' | b'[' | b']' | b'(' | b')' | b'%' | b'{' | b'}')
}

/// Clamp a float to a finite range; NaN maps to `lo`
/// (round 35: NaN/inf operands are rejected at the
/// tokeniser/dict layer, this guards arithmetic overflow
/// to inf inside matrix/colour/text computation).
fn clamp_finite(v: f32, lo: f32, hi: f32) -> f32 {
    if v.is_nan() || v < lo {
        lo
    } else if v > hi {
        hi
    } else {
        v
    }
}

#[derive(Debug)]
pub struct PdfDoc {
    pub version: String,
    pub page_count: usize,
    pub object_count: usize,
    pub text: String,
    pub lines: Vec<String>,
}

fn find(haystack: &[u8], needle: &[u8], from: usize) -> Option<usize> {
    if needle.is_empty() || haystack.len() < needle.len() || from > haystack.len() - needle.len() {
        return None;
    }
    (from..=haystack.len() - needle.len()).find(|&i| &haystack[i..i + needle.len()] == needle)
}

/// Count `/Type /Page` (not `/Pages`, not `/PageX`)
/// occurrences — the page count for simple PDFs; falls
/// back to 1 when text exists. Round 35: both names must
/// end at a delimiter, so `/PageX` no longer counts (it
/// disagreed with render_page, which finds no page).
fn count_pages(data: &[u8]) -> usize {
    let mut count = 0usize;
    let mut pos = 0usize;
    while let Some(i) = find(data, b"/Type", pos) {
        let mut j = i + 5;
        if j < data.len() && is_delimiter(data[j]) {
            while j < data.len() && data[j].is_ascii_whitespace() {
                j += 1;
            }
            if data[j..].starts_with(b"/Page")
                && data.get(j + 5).map(|&b| is_delimiter(b)).unwrap_or(true)
            {
                count += 1;
            }
        }
        pos = i + 5;
    }
    count
}

/// Validate the xref table if present: `startxref` must point at
/// `xref` or an object (xref stream). Returns true when a sane
/// xref was found; false means "fall back to object scan" (the
/// scan is the real parser either way — xref offsets from
/// untrusted files are never trusted for slicing).
fn xref_sane(data: &[u8]) -> bool {
    let tail_start = data.len().saturating_sub(2048);
    let Some(sx) = find(data, b"startxref", tail_start) else {
        return false;
    };
    let rest = &data[sx + 9..];
    let mut num = String::new();
    for &b in rest {
        if b.is_ascii_digit() {
            num.push(b as char);
        } else if !num.is_empty() {
            break;
        }
    }
    let Ok(off) = num.parse::<usize>() else {
        return false;
    };
    off < data.len() && (data[off..].starts_with(b"xref") || data[off].is_ascii_digit())
}

/// The `/Filter` value as exact filter names: `None` when
/// the key is absent, `Some(names)` when present (empty or
/// multi-entry means unsupported). Round 35: this replaces
/// substring checks, under which `/FilterX /FlateDecode`
/// and `/Info (FlateDecode)` both counted as FlateDecode
/// and any dict merely containing "Filter" dropped its
/// stream.
fn filter_names(dict: &[u8]) -> Option<Vec<String>> {
    let pos = skip_ws(dict, dict_key_pos(dict, "Filter")?);
    if dict.get(pos) == Some(&b'/') {
        return dict_get_name(dict, "Filter").map(|n| alloc::vec![n]);
    }
    if dict.get(pos) == Some(&b'[') {
        let text = dict_get_array_text(dict, "Filter")?;
        let mut names = Vec::new();
        for tok in text.split(|c: char| is_delimiter(c as u8)) {
            if !tok.is_empty() && names.len() < 8 {
                names.push(String::from(tok));
            }
        }
        return Some(names);
    }
    // Indirect or malformed filter value: present but
    // unsupported, never guess raw.
    Some(Vec::new())
}

/// Single supported filter name for a stream dict, or
/// `Some("UnsupportedFilter")` when a filter is present
/// but not exactly one known name.
fn stream_filter(dict: &[u8]) -> Option<String> {
    match filter_names(dict) {
        None => None,
        Some(names) if names.len() == 1 => Some(names.into_iter().next().unwrap()),
        Some(_) => Some(String::from("UnsupportedFilter")),
    }
}

/// `/Length N` as an exact non-negative integer, when the
/// value is a direct integer (not an indirect `N G R`
/// reference, not a float, not overflowing the file cap).
fn dict_length(dict: &[u8]) -> Option<usize> {
    let pos = skip_ws(dict, dict_key_pos(dict, "Length")?);
    let mut end = pos;
    let mut value: usize = 0;
    while end < dict.len() && dict[end].is_ascii_digit() {
        value = value.checked_mul(10)?.checked_add((dict[end] - b'0') as usize)?;
        if value > PDF_MAX_BYTES {
            return None;
        }
        end += 1;
    }
    if end == pos {
        return None;
    }
    // A following '.' or name char means this was not a
    // plain integer token.
    if end < dict.len() && !is_delimiter(dict[end]) {
        return None;
    }
    // `N G R` is an indirect reference, not a length.
    let rest = core::str::from_utf8(&dict[end..]).unwrap_or("");
    let mut toks = rest
        .split(|c: char| is_delimiter(c as u8))
        .filter(|t| !t.is_empty());
    if let (Some(gen), Some(r)) = (toks.next(), toks.next()) {
        if gen.bytes().all(|b| b.is_ascii_digit()) && r == "R" {
            return None;
        }
    }
    Some(value)
}

/// Byte offset where stream data starts (past the keyword
/// and its single EOL), or `None` when the keyword runs
/// to/past EOF (round 35: `stream` at EOF sliced past the
/// end and panicked).
fn stream_data_start(data: &[u8], stream_start: usize) -> Option<usize> {
    let mut start = stream_start.checked_add(6)?; // past "stream"
    if start > data.len() {
        return None;
    }
    if data[start..].starts_with(b"\r\n") {
        start += 2;
    } else if start < data.len() && (data[start] == b'\n' || data[start] == b'\r') {
        start += 1;
    }
    Some(start)
}

/// Raw stream bytes. A valid direct `/Length` is
/// authoritative (round 35: it was ignored, so data
/// containing the word `endstream` truncated the stream
/// and trailing CR/LF data bytes were stripped); without
/// one, fall back to the `endstream` search stripping
/// exactly one trailing EOL.
fn stream_bytes<'a>(data: &'a [u8], dict: &[u8], stream_start: usize) -> Option<&'a [u8]> {
    let start = stream_data_start(data, stream_start)?;
    if let Some(len) = dict_length(dict) {
        if let Some(end) = start.checked_add(len) {
            if end <= data.len() {
                return Some(&data[start..end]);
            }
        }
        // Length runs past EOF: crafted or stale; fall
        // through to the endstream search.
    }
    let end = find(data, b"endstream", start)?;
    let mut raw = &data[start..end];
    if raw.ends_with(b"\r\n") {
        raw = &raw[..raw.len() - 2];
    } else if raw.last() == Some(&b'\n') || raw.last() == Some(&b'\r') {
        raw = &raw[..raw.len() - 1];
    }
    Some(raw)
}

/// Find a real `stream` keyword in `data[from..to]`: not
/// the tail of `endstream`, preceded by a delimiter and
/// followed by an EOL (round 35: a dict string containing
/// "stream" was taken as the keyword).
fn find_stream_keyword(data: &[u8], from: usize, to: usize) -> Option<usize> {
    let to = to.min(data.len());
    let mut pos = from;
    while let Some(i) = find(data, b"stream", pos) {
        if i >= to {
            return None;
        }
        let before_ok = i == 0 || is_delimiter(data[i - 1]);
        let after_ok = data
            .get(i + 6)
            .map(|&b| b == b'\n' || b == b'\r')
            .unwrap_or(true);
        if before_ok && after_ok {
            return Some(i);
        }
        pos = i + 1;
    }
    None
}

/// Locate an object's `endobj` and stream keyword. When a
/// valid `/Length` says the stream data runs past the
/// first `endobj` (the word occurs inside the data), the
/// real endobj is searched for after the data.
fn object_span(data: &[u8], body_start: usize) -> Option<(usize, Option<usize>)> {
    let endobj = find(data, b"endobj", body_start)?;
    let stream_kw = find_stream_keyword(data, body_start, endobj);
    if let Some(sk) = stream_kw {
        let dict = &data[body_start..sk];
        if let (Some(len), Some(start)) =
            (dict_length(dict), stream_data_start(data, sk))
        {
            if let Some(data_end) = start.checked_add(len) {
                if data_end > endobj && data_end <= data.len() {
                    let real_end = find(data, b"endobj", data_end).unwrap_or(data.len());
                    return Some((real_end, Some(sk)));
                }
            }
        }
    }
    Some((endobj, stream_kw))
}

/// Extract one stream's decoded bytes, charging the
/// caller's aggregate budget: FlateDecode inflates to at
/// most min(4 MiB, budget), a raw stream longer than the
/// budget is dropped rather than retained (round 35
/// aggregate cap), an unsupported filter drops the
/// stream rather than guessing.
fn decode_stream(
    data: &[u8],
    dict: &[u8],
    stream_start: usize,
    budget: usize,
) -> Option<Vec<u8>> {
    let raw = stream_bytes(data, dict, stream_start)?;
    match filter_names(dict) {
        None => {
            if raw.len() > budget {
                None
            } else {
                Some(raw.to_vec())
            }
        }
        Some(names) if names.len() == 1 && names[0] == "FlateDecode" => {
            let cap = MAX_STREAM_OUT.min(budget);
            if cap == 0 {
                return None;
            }
            crate::browser::image::unzlib(raw, cap)
                .ok()
                .or_else(|| crate::browser::image::inflate(raw, cap).ok())
        }
        Some(_) => None,
    }
}

/// Decode a PDF literal string body (between parens, escapes
/// already delimited by the caller scan): handles \n \r \t \( \)
/// \\ and octal \ddd. Bytes map through Latin-1-ish to chars;
/// non-printables become spaces.
fn decode_literal(body: &[u8], out: &mut String) {
    let mut i = 0usize;
    // Round 35: a single string could push the output
    // far past MAX_TEXT; the cap is enforced here, in
    // push_byte, and at every push_str into the result.
    while i < body.len() && out.len() < MAX_TEXT {
        match body[i] {
            b'\\' if i + 1 < body.len() => {
                i += 1;
                match body[i] {
                    b'n' => out.push('\n'),
                    b'r' => {}
                    b't' => out.push('\t'),
                    b'(' => out.push('('),
                    b')' => out.push(')'),
                    b'\\' => out.push('\\'),
                    b'0'..=b'7' => {
                        let mut v = (body[i] - b'0') as u32;
                        for _ in 0..2 {
                            if i + 1 < body.len() && (b'0'..=b'7').contains(&body[i + 1]) {
                                i += 1;
                                v = v * 8 + (body[i] - b'0') as u32;
                            } else {
                                break;
                            }
                        }
                        push_byte(out, v as u8);
                    }
                    b'\n' | b'\r' => {} // line continuation
                    other => push_byte(out, other),
                }
            }
            b => push_byte(out, b),
        }
        i += 1;
    }
}

fn push_byte(out: &mut String, b: u8) {
    if out.len() >= MAX_TEXT {
        return;
    }
    if (0x20..0x7F).contains(&b) || b == b'\n' || b == b'\t' {
        out.push(b as char);
    } else if b >= 0xA0 {
        // Latin-1 supplement: keep as the same code point.
        if let Some(ch) = char::from_u32(b as u32) {
            out.push(ch);
        }
    } else {
        out.push(' ');
    }
}

/// Scan a content stream for text-showing operators. Operand
/// strings immediately precede Tj / ' / "; TJ takes an array of
/// strings + kerning numbers (large negative kern = word gap).
/// Append at most up to MAX_TEXT bytes, on a char
/// boundary (round 35: one huge string used to blow
/// straight through the extracted-text cap).
fn push_str_capped(out: &mut String, s: &str) {
    let room = MAX_TEXT.saturating_sub(out.len());
    if s.len() <= room {
        out.push_str(s);
        return;
    }
    let mut end = room;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    out.push_str(&s[..end]);
}

fn extract_text(content: &[u8], out: &mut String) {
    let mut i = 0usize;
    let mut last_string = String::new();
    let mut have_string = false;
    while i < content.len() && out.len() < MAX_TEXT {
        match content[i] {
            b'(' => {
                // Literal string with nesting + escapes.
                let start = i + 1;
                let mut depth = 1i32;
                let mut j = start;
                while j < content.len() && depth > 0 {
                    match content[j] {
                        b'\\' => j += 1,
                        b'(' => depth += 1,
                        b')' => depth -= 1,
                        _ => {}
                    }
                    j += 1;
                }
                let end = if depth == 0 { j - 1 } else { j };
                last_string.clear();
                decode_literal(&content[start..end], &mut last_string);
                have_string = true;
                i = j;
            }
            b'<' if i + 1 < content.len() && content[i + 1] != b'<' => {
                // Hex string.
                let mut j = i + 1;
                let mut hex = String::new();
                while j < content.len() && content[j] != b'>' {
                    if content[j].is_ascii_hexdigit() && hex.len() < MAX_TEXT * 2 {
                        hex.push(content[j] as char);
                    }
                    j += 1;
                }
                if hex.len() % 2 == 1 {
                    hex.push('0');
                }
                last_string.clear();
                let bytes = hex.as_bytes();
                let mut k = 0;
                while k + 1 < bytes.len() {
                    let v = u8::from_str_radix(
                        core::str::from_utf8(&bytes[k..k + 2]).unwrap_or("20"),
                        16,
                    )
                    .unwrap_or(b' ');
                    push_byte(&mut last_string, v);
                    k += 2;
                }
                have_string = true;
                i = j + 1;
            }
            b'[' => {
                // TJ array: strings and kern numbers until ']'.
                let mut j = i + 1;
                let mut array_text = String::new();
                while j < content.len() && content[j] != b']' {
                    if content[j] == b'(' {
                        let start = j + 1;
                        let mut depth = 1i32;
                        let mut k = start;
                        while k < content.len() && depth > 0 {
                            match content[k] {
                                b'\\' => k += 1,
                                b'(' => depth += 1,
                                b')' => depth -= 1,
                                _ => {}
                            }
                            k += 1;
                        }
                        let end = if depth == 0 { k - 1 } else { k };
                        decode_literal(&content[start..end], &mut array_text);
                        j = k;
                    } else if content[j] == b'-' || content[j].is_ascii_digit() {
                        // Kern number: <= -250 (thousandths of em)
                        // is a word gap in practice.
                        let start = j;
                        while j < content.len()
                            && (content[j].is_ascii_digit()
                                || content[j] == b'-'
                                || content[j] == b'.')
                        {
                            j += 1;
                        }
                        if let Ok(n) =
                            core::str::from_utf8(&content[start..j]).unwrap_or("0").parse::<f32>()
                        {
                            if n.is_finite()
                                && n <= -250.0
                                && array_text.len() < MAX_TEXT
                                && !array_text.ends_with(' ')
                            {
                                array_text.push(' ');
                            }
                        }
                    } else {
                        j += 1;
                    }
                }
                last_string = array_text;
                have_string = true;
                i = j + 1;
            }
            b'T' if i + 1 < content.len() && content[i + 1] == b'j' => {
                if have_string {
                    push_str_capped(out, &last_string);
                    have_string = false;
                }
                i += 2;
            }
            b'T' if i + 1 < content.len() && content[i + 1] == b'J' => {
                if have_string {
                    push_str_capped(out, &last_string);
                    have_string = false;
                }
                i += 2;
            }
            b'T' if i + 1 < content.len() && (content[i + 1] == b'd' || content[i + 1] == b'D') => {
                // Text positioning: new line (approximation — the
                // y operand decides, but a break per Td is the
                // readable choice for extraction).
                if !out.is_empty() && !out.ends_with('\n') {
                    out.push('\n');
                }
                i += 2;
            }
            b'\'' | b'"' => {
                if have_string {
                    if !out.is_empty() && !out.ends_with('\n') {
                        out.push('\n');
                    }
                    push_str_capped(out, &last_string);
                    have_string = false;
                }
                i += 1;
            }
            _ => i += 1,
        }
    }
}

/// Parse a PDF: header, xref sanity, object scan, stream decode,
/// text extraction.
pub fn parse(data: &[u8]) -> Result<PdfDoc, &'static str> {
    if data.len() > PDF_MAX_BYTES {
        return Err("pdf: file too large");
    }
    if !data.starts_with(b"%PDF-") {
        return Err("pdf: missing %PDF- header");
    }
    let version = String::from_utf8_lossy(&data[5..data.len().min(8)]).into_owned();
    let xref_ok = xref_sane(data);
    println!(
        "[pdf] version {} xref {}",
        version,
        if xref_ok { "sane" } else { "absent/broken — object scan" }
    );

    // Object scan: "N G obj ... endobj", streams decoded
    // inline against an aggregate budget (round 35: 4096
    // streams inflating to 4 MiB each was unbounded work
    // and retention; decoding also stops once the text
    // cap is full).
    let mut object_count = 0usize;
    let mut text = String::new();
    let mut stream_budget = MAX_TOTAL_STREAM_OUT;
    let mut pos = 0usize;
    while object_count < MAX_OBJECTS {
        let Some(obj_kw) = find(data, b" obj", pos) else { break };
        // Confirm digits before the keyword (object header).
        let header_ok = obj_kw > 0 && data[obj_kw - 1].is_ascii_digit();
        let body_start = obj_kw + 4;
        let Some((endobj, stream_kw)) = object_span(data, body_start) else { break };
        if header_ok {
            object_count += 1;
            if let Some(stream_kw) = stream_kw {
                let dict = &data[body_start..stream_kw];
                // Only content streams carry text operators;
                // font/image streams are skipped by exact
                // dict keys (round 35: substring checks
                // matched /Subtype /ImageX and friends).
                let is_font_or_image = dict_get_name(dict, "Subtype").as_deref()
                    == Some("Image")
                    || dict_key_pos(dict, "FontFile").is_some()
                    || dict_key_pos(dict, "FontFile2").is_some()
                    || dict_key_pos(dict, "FontFile3").is_some();
                if !is_font_or_image && text.len() < MAX_TEXT && stream_budget > 0 {
                    if let Some(content) =
                        decode_stream(data, dict, stream_kw, stream_budget)
                    {
                        stream_budget =
                            stream_budget.saturating_sub(content.len());
                        if find(&content, b"BT", 0).is_some()
                            || find(&content, b"Tj", 0).is_some()
                            || find(&content, b"TJ", 0).is_some()
                        {
                            extract_text(&content, &mut text);
                            if !text.is_empty()
                                && !text.ends_with('\n')
                                && text.len() < MAX_TEXT
                            {
                                text.push('\n');
                            }
                        }
                    }
                }
            }
        }
        pos = endobj.saturating_add(6);
    }
    if object_count == 0 {
        return Err("pdf: no objects found");
    }
    let mut page_count = count_pages(data);
    if page_count == 0 && !text.trim().is_empty() {
        page_count = 1;
    }
    let lines: Vec<String> = text.lines().map(|l| l.trim_end().into()).collect();
    Ok(PdfDoc {
        version,
        page_count,
        object_count,
        text,
        lines,
    })
}

/// Render extracted text lines into the framebuffer (the viewer's
/// simple rendering: white page, black text, scale from the
/// accessibility text-scale setting). Returns lines drawn.
pub fn render_text_page(lines: &[String], first_line: usize) -> usize {
    let mut driver = crate::drivers::vesa::driver().lock();
    if !driver.is_initialized() {
        return 0;
    }
    let info = *driver.info();
    // Round 35: clamp settings/framebuffer geometry
    // before i32 arithmetic (a huge scale or dimension
    // overflowed the layout maths).
    let scale = super::text_scale().clamp(1, 8);
    let fb_w = info.width.min(MAX_RASTER_DIM) as i32;
    let fb_h = info.height.min(MAX_RASTER_DIM) as i32;
    let line_h = 12 * scale as i32;
    driver.begin_frame();
    driver.clear(if super::high_contrast() {
        0xFF000000
    } else {
        0xFFFFFFFF
    });
    let color = if super::high_contrast() {
        0xFFFFFF00
    } else {
        0xFF000000
    };
    let mut drawn = 0usize;
    let mut y = 16i32;
    for line in lines.iter().skip(first_line) {
        if y + line_h > fb_h - 16 {
            break;
        }
        // Clip long lines to the page width (approx 7px/char).
        let max_chars = ((fb_w - 32) / (7 * scale as i32)).max(10) as usize;
        let shown: String = line.chars().take(max_chars).collect();
        driver.draw_text_prop(&shown, 16, y, color, scale);
        y += line_h;
        drawn += 1;
    }
    driver.present();
    drawn
}

pub fn selftest() -> (u32, u32) {
    let mut pass = 0;
    let mut fail = 0;
    let mut check = |name: &str, ok: bool| {
        if ok {
            pass += 1;
            println!("[platformtest] PASS {}", name);
        } else {
            fail += 1;
            println!("[platformtest] FAIL {}", name);
        }
    };
    // Fixture: one page, uncompressed content stream, Tj + TJ.
    let content = b"BT /F1 24 Tf 72 720 Td (Hello LenaOS) Tj 0 -30 Td [(PDF) -300 (viewer)] TJ ET";
    let mut pdf = Vec::new();
    pdf.extend_from_slice(b"%PDF-1.4\n");
    pdf.extend_from_slice(b"1 0 obj << /Type /Catalog /Pages 2 0 R >> endobj\n");
    pdf.extend_from_slice(b"2 0 obj << /Type /Pages /Kids [3 0 R] /Count 1 >> endobj\n");
    pdf.extend_from_slice(b"3 0 obj << /Type /Page /Parent 2 0 R /Contents 4 0 R >> endobj\n");
    pdf.extend_from_slice(format!("4 0 obj << /Length {} >> stream\n", content.len()).as_bytes());
    pdf.extend_from_slice(content);
    pdf.extend_from_slice(b"\nendstream endobj\ntrailer << /Root 1 0 R >>\n%%EOF\n");
    match parse(&pdf) {
        Ok(doc) => {
            check("pdf parse version/pages", doc.version.starts_with("1.4") && doc.page_count == 1);
            check(
                "pdf text extraction Tj/TJ",
                doc.text.contains("Hello LenaOS") && doc.text.contains("PDF viewer"),
            );
        }
        Err(e) => {
            println!("[platformtest] pdf fixture error: {}", e);
            check("pdf parse version/pages", false);
            check("pdf text extraction Tj/TJ", false);
        }
    }
    check("pdf rejects non-pdf", parse(b"not a pdf at all").is_err());

    // ---- Stage 76 vector rendering fixture ----
    // 200x200 page: red filled rect, blue stroked line, green
    // filled triangle, bold text, 2x2 RGB image XObject.
    let content2 = b"1 0 0 rg 10 10 50 50 re f \
        0 0 1 RG 2 w 10 100 m 190 100 l S \
        0 1 0 rg 120 120 m 190 120 l 190 190 l h f \
        BT /F1 24 Tf 0 0 0 rg 20 160 Td (Hi) Tj ET \
        q 40 0 0 40 100 20 cm /Im1 Do Q";
    let img_data: [u8; 12] = [
        255, 0, 0, 0, 255, 0, // top row: red, green
        0, 0, 255, 255, 255, 255, // bottom row: blue, white
    ];
    let mut pdf2 = Vec::new();
    pdf2.extend_from_slice(b"%PDF-1.4\n");
    pdf2.extend_from_slice(b"1 0 obj << /Type /Catalog /Pages 2 0 R >> endobj\n");
    pdf2.extend_from_slice(b"2 0 obj << /Type /Pages /Kids [3 0 R] /Count 1 >> endobj\n");
    pdf2.extend_from_slice(b"3 0 obj << /Type /Page /Parent 2 0 R /MediaBox [0 0 200 200] /Contents 4 0 R /Resources << /Font << /F1 5 0 R >> /XObject << /Im1 6 0 R >> >> >> endobj\n");
    pdf2.extend_from_slice(format!("4 0 obj << /Length {} >> stream\n", content2.len()).as_bytes());
    pdf2.extend_from_slice(content2);
    pdf2.extend_from_slice(b"\nendstream endobj\n");
    pdf2.extend_from_slice(b"5 0 obj << /Type /Font /Subtype /Type1 /BaseFont /Helvetica-Bold /Encoding /WinAnsiEncoding >> endobj\n");
    pdf2.extend_from_slice(format!(
        "6 0 obj << /Type /XObject /Subtype /Image /Width 2 /Height 2 /BitsPerComponent 8 /ColorSpace /DeviceRGB /Length {} >> stream\n",
        img_data.len()
    ).as_bytes());
    pdf2.extend_from_slice(&img_data);
    pdf2.extend_from_slice(b"\nendstream endobj\n%%EOF\n");
    match render_page(&pdf2, 0, 200, 200) {
        Ok(raster) => {
            let px = |x: u32, y: u32| raster.pixels[(y * raster.width + x) as usize];
            // PDF rect (10,10)-(60,60) -> device y 140..190.
            check("pdf vector fill rect", px(35, 165) == 0xFFFF0000);
            // Blue line at PDF y=100 -> device y=100.
            check("pdf vector stroke line", px(100, 100) == 0xFF0000FF);
            // Green triangle interior near (180, PDF 180) -> dev (180,20).
            check("pdf vector fill path", px(180, 20) == 0xFF00FF00);
            // Image at PDF (100,20)-(140,60): top-left quadrant
            // is red; device (110, 200-50=150).
            check("pdf image xobject", px(110, 150) == 0xFFFF0000);
            check(
                "pdf vector stats",
                raster.stats.paths_filled >= 2
                    && raster.stats.paths_stroked >= 1
                    && raster.stats.text_runs >= 1
                    && raster.stats.images == 1
                    && raster.stats.fonts.iter().any(|f| f.contains("Helvetica-Bold")),
            );
            // Text ink: some black pixel in the text region
            // (x 15..80, device y 15..45).
            let mut ink = false;
            for y in 15..45u32 {
                for x in 15..80u32 {
                    if px(x, y) == 0xFF000000 {
                        ink = true;
                    }
                }
            }
            check("pdf text rendered", ink);
        }
        Err(e) => {
            println!("[platformtest] pdf vector error: {}", e);
            check("pdf vector fill rect", false);
            check("pdf vector stroke line", false);
            check("pdf vector fill path", false);
            check("pdf image xobject", false);
            check("pdf vector stats", false);
            check("pdf text rendered", false);
        }
    }
    // ToUnicode CMap + WinAnsi basics.
    let cmap = parse_cmap(
        b"beginbfchar\n<0001> <0041>\nendbfchar\nbeginbfrange\n<0010> <0012> <0061>\nendbfrange\n",
    );
    check(
        "pdf tounicode cmap",
        cmap.iter().any(|(c, s)| *c == 1 && s == "A")
            && cmap.iter().any(|(c, s)| *c == 0x11 && s == "b"),
    );
    check(
        "pdf winansi",
        winansi_char(0x93) == '\u{201C}' && winansi_char(b'A') == 'A',
    );
    (pass, fail)
}

// ================= Stage 76: vector rendering =================
// A simple PDF rasteriser: content-stream interpreter with
// paths/fills/strokes/clipping, colour (gray/RGB/CMYK), text
// (Base-14 font classification, WinAnsi + ToUnicode CMap,
// widths), image XObjects (raw/Flate with PNG predictors,
// DCTDecode via the JPEG decoder, 1-bit masks, inline images)
// and form XObjects. Rendered into an owned pixel buffer first
// (so the self-test can assert on pixels), then blitted.
//
// Honest limits: no Type3/embedded-font glyph rendering (text
// uses the desktop bitmap font, bold = double-strike, oblique =
// shear), no transparency groups/soft masks (alpha ignored),
// no shadings/patterns, no encryption, page order is file
// order (Kids tree not walked), text rotation beyond Tm
// translation/scale is approximated.

#[derive(Debug, Default, Clone)]
pub struct PdfRenderStats {
    pub paths_filled: u32,
    pub paths_stroked: u32,
    pub text_runs: u32,
    pub images: u32,
    pub unsupported_ops: u32,
    pub fonts: Vec<String>,
}

pub struct PdfRaster {
    pub width: u32,
    pub height: u32,
    pub pixels: Vec<u32>,
    pub stats: PdfRenderStats,
}

#[derive(Clone)]
struct PdfObject {
    id: u32,
    dict: Vec<u8>,
    /// Decoded stream (Flate) or raw bytes (DCTDecode / no filter).
    stream: Option<Vec<u8>>,
    filter: Option<String>,
}

fn parse_objects(data: &[u8]) -> Vec<PdfObject> {
    let mut objects = Vec::new();
    let mut pos = 0usize;
    // Round 35 aggregate cap: retained decoded streams
    // total at most 32 MiB however many objects inflate
    // to the 4 MiB per-stream cap.
    let mut stream_budget = MAX_TOTAL_STREAM_OUT;
    while objects.len() < MAX_OBJECTS {
        let Some(obj_kw) = find(data, b" obj", pos) else { break };
        // Object number: digits immediately before " G obj".
        let mut start = obj_kw;
        while start > 0 && (data[start - 1].is_ascii_digit() || data[start - 1] == b' ') {
            start -= 1;
        }
        let header = core::str::from_utf8(&data[start..obj_kw]).unwrap_or("");
        let mut parts = header.split_whitespace();
        let id: u32 = parts.next().and_then(|p| p.parse().ok()).unwrap_or(0);
        let body_start = obj_kw + 4;
        let Some((endobj, stream_kw)) = object_span(data, body_start) else { break };
        if id != 0 {
            let (dict, stream, filter) = match stream_kw {
                Some(sk) => {
                    let dict = data[body_start..sk].to_vec();
                    let filter = stream_filter(&dict);
                    let stream = match filter.as_deref() {
                        Some("DCTDecode") => {
                            raw_stream(data, &dict, sk, stream_budget)
                        }
                        Some("FlateDecode") | None => {
                            decode_stream(data, &dict, sk, stream_budget)
                        }
                        Some(_) => None, // unsupported filter
                    };
                    if let Some(bytes) = &stream {
                        stream_budget =
                            stream_budget.saturating_sub(bytes.len());
                    }
                    (dict, stream, filter)
                }
                None => (data[body_start..endobj].to_vec(), None, None),
            };
            objects.push(PdfObject { id, dict, stream, filter });
        }
        pos = endobj.saturating_add(6);
    }
    objects
}

/// Raw (undecoded) stream bytes, for DCTDecode JPEG
/// data, charged against the aggregate budget.
fn raw_stream(
    data: &[u8],
    dict: &[u8],
    stream_start: usize,
    budget: usize,
) -> Option<Vec<u8>> {
    let raw = stream_bytes(data, dict, stream_start)?;
    if raw.len() > budget {
        None
    } else {
        Some(raw.to_vec())
    }
}

fn obj_by_id<'a>(objects: &'a [PdfObject], id: u32) -> Option<&'a PdfObject> {
    objects.iter().find(|o| o.id == id)
}

/// Find `/Key` in a dict (the key must end at a PDF
/// delimiter, so /Page does not match /Pages or /PageX
/// and /Filter does not match /Filter-foo; round 35).
/// Returns offset just past the key.
fn dict_key_pos(dict: &[u8], key: &str) -> Option<usize> {
    let needle = format!("/{}", key);
    let mut from = 0usize;
    while let Some(i) = find(dict, needle.as_bytes(), from) {
        let after = i + needle.len();
        if dict.get(after).map(|&b| is_delimiter(b)).unwrap_or(true) {
            return Some(after);
        }
        from = i + 1;
    }
    None
}

fn skip_ws(dict: &[u8], mut pos: usize) -> usize {
    while pos < dict.len() && dict[pos].is_ascii_whitespace() {
        pos += 1;
    }
    pos
}

/// `/Key /Name` -> Some("Name").
fn dict_get_name(dict: &[u8], key: &str) -> Option<String> {
    let pos = skip_ws(dict, dict_key_pos(dict, key)?);
    if dict.get(pos) != Some(&b'/') {
        return None;
    }
    let start = pos + 1;
    let mut end = start;
    while end < dict.len() && !is_delimiter(dict[end]) {
        end += 1;
    }
    let end = end.min(start.saturating_add(1024));
    Some(String::from_utf8_lossy(&dict[start..end]).into_owned())
}

/// `/Key N G R` -> Some(N).
fn dict_get_ref(dict: &[u8], key: &str) -> Option<u32> {
    let pos = skip_ws(dict, dict_key_pos(dict, key)?);
    parse_ref_at(dict, pos)
}

fn parse_ref_at(dict: &[u8], pos: usize) -> Option<u32> {
    // The value must start with a digit: `[2 0 R ...]`
    // is an array of refs, not a single reference.
    if pos >= dict.len() || !dict[pos].is_ascii_digit() {
        return None;
    }
    let text = core::str::from_utf8(&dict[pos..dict.len().min(pos + 32)]).ok()?;
    // Tokens end at any PDF delimiter, so `2 0 R>>` and
    // `2 0 R]` parse as references too.
    let mut parts = text
        .split(|c: char| is_delimiter(c as u8))
        .filter(|t| !t.is_empty());
    let id: u32 = parts.next()?.parse().ok()?;
    let _gen: u32 = parts.next()?.parse().ok()?;
    if parts.next()? == "R" {
        Some(id)
    } else {
        None
    }
}

/// `/Key [ ... ]` -> inner text (balanced nesting,
/// brackets inside literal strings ignored).
fn dict_get_array_text(dict: &[u8], key: &str) -> Option<String> {
    let pos = skip_ws(dict, dict_key_pos(dict, key)?);
    if dict.get(pos) != Some(&b'[') {
        return None;
    }
    let mut depth = 0usize;
    let mut i = pos;
    while i < dict.len() {
        match dict[i] {
            b'(' => {
                let (_, next) = read_literal_string(dict, i);
                i = next.max(i + 1);
                continue;
            }
            b'[' => depth += 1,
            b']' => {
                depth -= 1;
                if depth == 0 {
                    return Some(
                        String::from_utf8_lossy(&dict[pos + 1..i]).into_owned(),
                    );
                }
            }
            _ => {}
        }
        i += 1;
    }
    None
}

fn dict_get_numbers(dict: &[u8], key: &str) -> Vec<f32> {
    // Round 35: a non-finite entry (NaN, inf, 1e999)
    // rejects the whole array instead of silently
    // shifting indices or collapsing a MediaBox axis;
    // entry count is capped (a Widths array in a 16 MiB
    // dict was millions of floats).
    match dict_get_array_text(dict, key) {
        Some(text) => {
            let mut out = Vec::new();
            for tok in text.split(|c: char| is_delimiter(c as u8)) {
                if tok.is_empty() {
                    continue;
                }
                if let Ok(n) = tok.parse::<f32>() {
                    if !n.is_finite() {
                        return Vec::new();
                    }
                    out.push(n);
                    if out.len() >= MAX_DICT_NUMBERS {
                        break;
                    }
                }
            }
            out
        }
        None => Vec::new(),
    }
}

fn dict_get_number(dict: &[u8], key: &str) -> Option<f32> {
    let pos = skip_ws(dict, dict_key_pos(dict, key)?);
    let mut end = pos;
    while end < dict.len() && !is_delimiter(dict[end]) {
        end += 1;
    }
    let n: f32 = core::str::from_utf8(&dict[pos..end]).ok()?.parse().ok()?;
    // Round 35: NaN/inf dict numbers are rejected, not
    // cast (inf as u32 saturated, NaN became 0).
    if n.is_finite() {
        Some(n)
    } else {
        None
    }
}

/// A dict number that must be an integer in `lo..=hi`
/// (dimensions, predictors, predictor geometry).
fn dict_get_int(dict: &[u8], key: &str, lo: i64, hi: i64) -> Option<i64> {
    let n = dict_get_number(dict, key)?;
    if !n.is_finite() || n < lo as f32 || n > hi as f32 || (n as i64) as f32 != n {
        return None;
    }
    Some(n as i64)
}

fn dict_get_bool(dict: &[u8], key: &str) -> bool {
    let Some(pos) = dict_key_pos(dict, key) else {
        return false;
    };
    let pos = skip_ws(dict, pos);
    dict[pos..].starts_with(b"true")
        && dict.get(pos + 4).map(|&b| is_delimiter(b)).unwrap_or(true)
}

/// `/Key << ... >>` -> the sub-dict bytes (balanced), or if the
/// value is a reference, the referenced object's dict.
fn dict_get_subdict(dict: &[u8], key: &str, objects: &[PdfObject]) -> Option<Vec<u8>> {
    let pos = skip_ws(dict, dict_key_pos(dict, key)?);
    if dict[pos..].starts_with(b"<<") {
        let mut depth = 0i32;
        let mut i = pos;
        while i + 1 < dict.len() {
            if &dict[i..i + 2] == b"<<" {
                depth += 1;
                i += 2;
            } else if &dict[i..i + 2] == b">>" {
                depth -= 1;
                i += 2;
                if depth == 0 {
                    return Some(dict[pos..i].to_vec());
                }
            } else {
                i += 1;
            }
        }
        None
    } else {
        let id = parse_ref_at(dict, pos)?;
        obj_by_id(objects, id).map(|o| o.dict.clone())
    }
}

/// All `/Name N G R` pairs in a resource sub-dict (Font/XObject).
fn dict_name_refs(dict: &[u8]) -> Vec<(String, u32)> {
    let mut out = Vec::new();
    let mut pos = 0usize;
    while pos < dict.len() && out.len() < MAX_RESOURCE_ENTRIES {
        if dict[pos] == b'/' {
            let start = pos + 1;
            let mut end = start;
            while end < dict.len() && !is_delimiter(dict[end]) {
                end += 1;
            }
            let name_end = end.min(start.saturating_add(1024));
            let name =
                String::from_utf8_lossy(&dict[start..name_end]).into_owned();
            let after = skip_ws(dict, end);
            if let Some(id) = parse_ref_at(dict, after) {
                if !name.is_empty() {
                    out.push((name, id));
                }
            }
            pos = end.max(pos + 1);
        } else {
            pos += 1;
        }
    }
    out
}

// ---- fonts ----

#[derive(Clone, Default)]
struct PdfFont {
    base_font: String,
    subtype: String,
    bold: bool,
    oblique: bool,
    monospace: bool,
    first_char: u32,
    widths: Vec<f32>,
    /// ToUnicode map: code -> unicode string.
    to_unicode: Vec<(u32, String)>,
    /// Two-byte codes (Type0/CID fonts).
    two_byte: bool,
}

fn parse_font(obj: &PdfObject, objects: &[PdfObject]) -> PdfFont {
    let mut font = PdfFont::default();
    font.base_font = dict_get_name(&obj.dict, "BaseFont").unwrap_or_default();
    font.subtype = dict_get_name(&obj.dict, "Subtype").unwrap_or_default();
    let lower = font.base_font.to_ascii_lowercase();
    font.bold = lower.contains("bold");
    font.oblique = lower.contains("italic") || lower.contains("oblique");
    font.monospace = lower.contains("courier");
    font.two_byte = font.subtype == "Type0" || lower.contains("cid");
    font.first_char = dict_get_int(&obj.dict, "FirstChar", 0, 65_536)
        .unwrap_or(0) as u32;
    font.widths = dict_get_numbers(&obj.dict, "Widths");
    // Descendant font (Type0): widths live there.
    if font.widths.is_empty() {
        if let Some(text) = dict_get_array_text(&obj.dict, "DescendantFonts") {
            if let Some(id) = text
                .split_whitespace()
                .next()
                .and_then(|p| p.parse::<u32>().ok())
            {
                if let Some(desc) = obj_by_id(objects, id) {
                    font.first_char =
                        dict_get_int(&desc.dict, "FirstChar", 0, 65_536)
                            .unwrap_or(0) as u32;
                    font.widths = dict_get_numbers(&desc.dict, "Widths");
                }
            }
        }
    }
    if let Some(tu_id) = dict_get_ref(&obj.dict, "ToUnicode") {
        if let Some(tu) = obj_by_id(objects, tu_id) {
            if let Some(stream) = &tu.stream {
                font.to_unicode = parse_cmap(stream);
                // Sorted for binary search in draw_pdf_string
                // (round 35: a linear scan per code over a
                // 65k-entry map was quadratic); first entry
                // wins on duplicate codes.
                font.to_unicode.sort_by_key(|(c, _)| *c);
                let mut deduped: Vec<(u32, String)> = Vec::new();
                for entry in font.to_unicode.drain(..) {
                    if deduped.last().map(|(c, _)| *c) != Some(entry.0) {
                        deduped.push(entry);
                    }
                }
                font.to_unicode = deduped;
            }
        }
    }
    font
}

/// Parse a ToUnicode CMap: bfchar pairs and bfrange
/// triples, both the `<lo> <hi> <dst>` form (destination
/// increments in its last UTF-16 code unit, checked) and
/// the array form `<lo> <hi> [<d0> <d1> ...]` (each entry
/// maps its own code). Round 35 rewrite: the array form
/// was read as a contiguous range (`[<0041> <005A>
/// <0043>]` mapped A, B, C), a destination near u32::MAX
/// overflowed `dst + (c - lo)`, invalid/oversized hex
/// silently became code 0, and odd-length destinations
/// shifted alignment in the UTF-16 decode. Invalid
/// entries are now skipped, ranges are capped at 4096
/// codes and the map at 65536 entries.
fn parse_cmap(data: &[u8]) -> Vec<(u32, String)> {
    #[derive(Clone, PartialEq)]
    enum Tok {
        Hex(String),
        LBracket,
        RBracket,
        Word(String),
    }
    // Tokenise, capping token count and token length so a
    // 4 MiB CMap stream cannot allocate without limit.
    let mut toks: Vec<Tok> = Vec::new();
    let mut i = 0usize;
    while i < data.len() && toks.len() < 300_000 {
        let b = data[i];
        if b.is_ascii_whitespace() || b == b'%' {
            if b == b'%' {
                while i < data.len() && data[i] != b'\n' {
                    i += 1;
                }
            } else {
                i += 1;
            }
        } else if b == b'<' && data.get(i + 1) == Some(&b'<') {
            i += 2;
        } else if b == b'>' && data.get(i + 1) == Some(&b'>') {
            i += 2;
        } else if b == b'<' {
            let start = i + 1;
            let mut j = start;
            while j < data.len() && data[j] != b'>' && j - start <= 64 {
                j += 1;
            }
            if j < data.len() && data[j] == b'>' {
                toks.push(Tok::Hex(
                    String::from_utf8_lossy(&data[start..j]).into_owned(),
                ));
                i = j + 1;
            } else {
                // Unterminated or oversized hex: skip it.
                i = j.max(i + 1);
            }
        } else if b == b'[' {
            toks.push(Tok::LBracket);
            i += 1;
        } else if b == b']' {
            toks.push(Tok::RBracket);
            i += 1;
        } else {
            let start = i;
            while i < data.len() && !is_delimiter(data[i]) {
                i += 1;
            }
            if i == start {
                i += 1;
            } else {
                toks.push(Tok::Word(
                    String::from_utf8_lossy(&data[start..i]).into_owned(),
                ));
            }
        }
    }
    // Source code: 1..=8 hex digits.
    let code = |t: &Tok| -> Option<u32> {
        if let Tok::Hex(h) = t {
            let h = h.trim();
            if !h.is_empty()
                && h.len() <= 8
                && h.bytes().all(|b| b.is_ascii_hexdigit())
            {
                return u32::from_str_radix(h, 16).ok();
            }
        }
        None
    };
    // Destination: UTF-16BE hex, even length, valid
    // surrogate pairing.
    let dst_units = |t: &Tok| -> Option<Vec<u16>> {
        if let Tok::Hex(h) = t {
            let h = h.trim();
            if h.is_empty()
                || h.len() % 2 != 0
                || h.len() > 64
                || !h.bytes().all(|b| b.is_ascii_hexdigit())
            {
                return None;
            }
            let bytes: Vec<u8> = (0..h.len() / 2)
                .filter_map(|k| u8::from_str_radix(&h[k * 2..k * 2 + 2], 16).ok())
                .collect();
            if bytes.len() * 2 != h.len() {
                return None;
            }
            let units: Vec<u16> = bytes
                .chunks_exact(2)
                .map(|c| ((c[0] as u16) << 8) | c[1] as u16)
                .collect();
            // Reject lone surrogates rather than emitting
            // replacement characters.
            let mut k = 0;
            while k < units.len() {
                if (0xD800..0xDC00).contains(&units[k]) {
                    if k + 1 >= units.len()
                        || !(0xDC00..0xE000).contains(&units[k + 1])
                    {
                        return None;
                    }
                    k += 2;
                } else if (0xDC00..0xE000).contains(&units[k]) {
                    return None;
                } else {
                    k += 1;
                }
            }
            return Some(units);
        }
        None
    };
    let mut out: Vec<(u32, String)> = Vec::new();
    let mut mode = "";
    let mut idx = 0usize;
    while idx < toks.len() && out.len() < MAX_CMAP_ENTRIES {
        match &toks[idx] {
            Tok::Word(w) if w == "beginbfchar" => {
                mode = "char";
                idx += 1;
            }
            Tok::Word(w) if w == "beginbfrange" => {
                mode = "range";
                idx += 1;
            }
            Tok::Word(w) if w == "endbfchar" || w == "endbfrange" => {
                mode = "";
                idx += 1;
            }
            Tok::Hex(_) if mode == "char" => {
                if idx + 1 < toks.len() {
                    if let (Some(c), Some(units)) =
                        (code(&toks[idx]), dst_units(&toks[idx + 1]))
                    {
                        out.push((c, String::from_utf16_lossy(&units)));
                    }
                    idx += 2;
                } else {
                    idx += 1;
                }
            }
            Tok::Hex(_) if mode == "range" => {
                let lo = code(&toks[idx]);
                let hi = toks.get(idx + 1).and_then(|t| code(t));
                match (lo, hi, toks.get(idx + 2)) {
                    (Some(lo), Some(hi), Some(Tok::LBracket))
                        if hi >= lo && hi - lo < 4096 =>
                    {
                        // Array destination: entry k maps
                        // code lo + k to its own string.
                        let mut j = idx + 3;
                        let mut k = 0u32;
                        while j < toks.len()
                            && toks[j] != Tok::RBracket
                            && out.len() < MAX_CMAP_ENTRIES
                        {
                            if k <= hi - lo {
                                if let Some(units) = dst_units(&toks[j]) {
                                    out.push((
                                        lo + k,
                                        String::from_utf16_lossy(&units),
                                    ));
                                }
                            }
                            k = k.saturating_add(1);
                            j += 1;
                        }
                        idx = if j < toks.len() { j + 1 } else { j };
                    }
                    (Some(lo), Some(hi), Some(dst_tok))
                        if hi >= lo && hi - lo < 4096 =>
                    {
                        if let Some(units) = dst_units(dst_tok) {
                            for offset in 0..=(hi - lo) {
                                if out.len() >= MAX_CMAP_ENTRIES {
                                    break;
                                }
                                // Increment the last code
                                // unit, checked: overflow
                                // past 0xFFFF skips the
                                // entry instead of wrapping.
                                let mut u = units.clone();
                                let last = u.len() - 1;
                                match u[last].checked_add(offset as u16) {
                                    Some(v) => {
                                        u[last] = v;
                                        // A step into/out of
                                        // the surrogate range
                                        // is not a character.
                                        if (0xD800..0xE000).contains(&v)
                                            && u.len() == 1
                                        {
                                            continue;
                                        }
                                        out.push((
                                            lo + offset,
                                            String::from_utf16_lossy(&u),
                                        ));
                                    }
                                    None => break,
                                }
                            }
                        }
                        idx += 3;
                    }
                    _ => idx += 1,
                }
            }
            _ => idx += 1,
        }
    }
    out
}

/// WinAnsiEncoding byte -> char (the printable differences from
/// Latin-1 in 0x80..0x9F; undefined slots become space).
fn winansi_char(b: u8) -> char {
    match b {
        0x80 => '\u{20AC}',
        0x82 => '\u{201A}',
        0x83 => '\u{0192}',
        0x84 => '\u{201E}',
        0x85 => '\u{2026}',
        0x86 => '\u{2020}',
        0x87 => '\u{2021}',
        0x88 => '\u{02C6}',
        0x89 => '\u{2030}',
        0x8A => '\u{0160}',
        0x8B => '\u{2039}',
        0x8C => '\u{0152}',
        0x8E => '\u{017D}',
        0x91 => '\u{2018}',
        0x92 => '\u{2019}',
        0x93 => '\u{201C}',
        0x94 => '\u{201D}',
        0x95 => '\u{2022}',
        0x96 => '\u{2013}',
        0x97 => '\u{2014}',
        0x98 => '\u{02DC}',
        0x99 => '\u{2122}',
        0x9A => '\u{0161}',
        0x9B => '\u{203A}',
        0x9C => '\u{0153}',
        0x9E => '\u{017E}',
        0x9F => '\u{0178}',
        0x20..=0x7E | 0xA0..=0xFF => b as char,
        _ => ' ',
    }
}

// ---- content interpreter ----

#[derive(Clone, Debug)]
enum Operand {
    Num(f32),
    Name(String),
    Str(Vec<u8>),
    Array(Vec<Operand>),
    Dict,
    InlineImage(Vec<(String, Operand)>, Vec<u8>),
}

fn tokenize_content(content: &[u8]) -> Vec<Operand> {
    // One shared token budget across nesting levels
    // (round 35: each nested array used to get its own
    // 200k cap, so sibling arrays multiplied it).
    let mut budget = MAX_OPERATORS;
    tokenize_content_budget(content, 0, &mut budget)
}

fn tokenize_content_budget(
    content: &[u8],
    depth: usize,
    budget: &mut usize,
) -> Vec<Operand> {
    // Tokens and operators share one stream; operators are
    // returned as Name with a leading marker we distinguish by
    // wrapping in Str? No: use a parallel approach — operators
    // come back as Operand::Name with '/' NOT stripped... PDF
    // names in operands start with '/', operators do not. We
    // encode operators as Name("op:<word>").
    let mut out: Vec<Operand> = Vec::new();
    let mut i = 0usize;
    while i < content.len() && *budget > 0 {
        let b = content[i];
        if b.is_ascii_whitespace() {
            i += 1;
            continue;
        }
        if b == b'%' {
            while i < content.len() && content[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        // Every pushed operand charges the shared budget.
        let push = |out: &mut Vec<Operand>, budget: &mut usize, op: Operand| {
            if *budget > 0 {
                *budget -= 1;
                out.push(op);
            }
        };
        match b {
            b'(' => {
                let (bytes, next) = read_literal_string(content, i);
                push(&mut out, budget, Operand::Str(bytes));
                i = next;
            }
            b'<' if content.get(i + 1) == Some(&b'<') => {
                // Dict operand: skip balanced << >>.
                let mut dict_depth = 0usize;
                while i + 1 < content.len() {
                    if &content[i..i + 2] == b"<<" {
                        dict_depth = dict_depth.saturating_add(1);
                        i += 2;
                    } else if &content[i..i + 2] == b">>" {
                        dict_depth = dict_depth.saturating_sub(1);
                        i += 2;
                        if dict_depth == 0 {
                            break;
                        }
                    } else {
                        i += 1;
                    }
                }
                push(&mut out, budget, Operand::Dict);
            }
            b'<' => {
                let mut j = i + 1;
                let mut hex = String::new();
                while j < content.len() && content[j] != b'>' {
                    if content[j].is_ascii_hexdigit()
                        && hex.len() < MAX_OPERAND_STRING * 2
                    {
                        hex.push(content[j] as char);
                    }
                    j += 1;
                }
                if hex.len() % 2 == 1 {
                    hex.push('0');
                }
                let bytes: Vec<u8> = (0..hex.len() / 2)
                    .filter_map(|k| {
                        u8::from_str_radix(&hex[k * 2..k * 2 + 2], 16).ok()
                    })
                    .collect();
                push(&mut out, budget, Operand::Str(bytes));
                i = j.saturating_add(1);
            }
            b'[' => {
                // Array: collect operands until matching ']'.
                // Round 35: a lone '[' sliced [1..0] and
                // panicked, and nesting recursed without a
                // depth cap (50,000 deep aborted the
                // process). Unterminated arrays take the
                // rest of the content; past the depth cap
                // the array is skipped as empty.
                let mut nest = 1usize;
                let mut j = i + 1;
                while j < content.len() && nest > 0 {
                    match content[j] {
                        b'[' => nest = nest.saturating_add(1),
                        b']' => nest -= 1,
                        b'(' => {
                            let (_, next) = read_literal_string(content, j);
                            j = next;
                            continue;
                        }
                        _ => {}
                    }
                    j += 1;
                }
                let inner_end = if nest == 0 { j - 1 } else { j };
                let inner = if depth < MAX_ARRAY_DEPTH {
                    tokenize_content_budget(
                        &content[i + 1..inner_end],
                        depth + 1,
                        budget,
                    )
                } else {
                    Vec::new()
                };
                push(&mut out, budget, Operand::Array(inner));
                i = j;
            }
            b'/' => {
                let start = i + 1;
                let mut end = start;
                while end < content.len() && !is_delimiter(content[end]) {
                    end += 1;
                }
                let name_end = end.min(start.saturating_add(1024));
                push(
                    &mut out,
                    budget,
                    Operand::Name(
                        String::from_utf8_lossy(&content[start..name_end])
                            .into_owned(),
                    ),
                );
                i = end;
            }
            _ => {
                // Number or operator word.
                let start = i;
                while i < content.len() && !is_delimiter(content[i]) {
                    i += 1;
                }
                if start == i {
                    i += 1;
                    continue;
                }
                let word = &content[start..i];
                if word == b"BI" {
                    // Inline image: name/value pairs until ID,
                    // one whitespace byte, data, ws + EI.
                    let (pairs, data, next) =
                        read_inline_image(content, i, budget);
                    push(&mut out, budget, Operand::InlineImage(pairs, data));
                    push(
                        &mut out,
                        budget,
                        Operand::Name(String::from("op:EI")),
                    );
                    i = next;
                } else if let Ok(n) = core::str::from_utf8(word)
                    .unwrap_or("")
                    .parse::<f32>()
                {
                    // Round 35: NaN/inf/1e999 are not PDF
                    // numbers; they become (unsupported)
                    // operators instead of poisoning colour,
                    // geometry and length arithmetic.
                    if n.is_finite() {
                        push(&mut out, budget, Operand::Num(n));
                    } else {
                        push(
                            &mut out,
                            budget,
                            Operand::Name(String::from("op:nonfinite")),
                        );
                    }
                } else {
                    let word_end = word.len().min(64);
                    push(
                        &mut out,
                        budget,
                        Operand::Name(format!(
                            "op:{}",
                            String::from_utf8_lossy(&word[..word_end])
                        )),
                    );
                }
            }
        }
    }
    out
}

fn read_literal_string(content: &[u8], start: usize) -> (Vec<u8>, usize) {
    // start at '('; returns raw decoded bytes (escapes
    // resolved), capped at MAX_OPERAND_STRING bytes while
    // still scanning to the closing paren (round 35).
    fn push_capped(out: &mut Vec<u8>, b: u8) {
        if out.len() < MAX_OPERAND_STRING {
            out.push(b);
        }
    }
    let mut out = Vec::new();
    let mut depth = 1i32;
    let mut i = start + 1;
    while i < content.len() && depth > 0 {
        match content[i] {
            b'\\' if i + 1 < content.len() => {
                i += 1;
                match content[i] {
                    b'n' => push_capped(&mut out, b'\n'),
                    b'r' => push_capped(&mut out, b'\r'),
                    b't' => push_capped(&mut out, b'\t'),
                    b'(' => push_capped(&mut out, b'('),
                    b')' => push_capped(&mut out, b')'),
                    b'\\' => push_capped(&mut out, b'\\'),
                    b'0'..=b'7' => {
                        let mut v = (content[i] - b'0') as u32;
                        for _ in 0..2 {
                            if i + 1 < content.len()
                                && (b'0'..=b'7').contains(&content[i + 1])
                            {
                                i += 1;
                                v = v * 8 + (content[i] - b'0') as u32;
                            } else {
                                break;
                            }
                        }
                        push_capped(&mut out, v as u8);
                    }
                    b'\n' | b'\r' => {}
                    other => push_capped(&mut out, other),
                }
            }
            b'(' => {
                depth += 1;
                push_capped(&mut out, b'(');
            }
            b')' => {
                depth -= 1;
                if depth > 0 {
                    push_capped(&mut out, b')');
                }
            }
            b => push_capped(&mut out, b),
        }
        i += 1;
    }
    (out, i)
}

fn read_inline_image(
    content: &[u8],
    mut i: usize,
    budget: &mut usize,
) -> (Vec<(String, Operand)>, Vec<u8>, usize) {
    // Parse /Key value pairs until the ID operator.
    // Round 35: EOF anywhere here used to panic — the ID
    // check sliced content[i..] before the bounds check,
    // an unterminated array value set i = len + 1, and ID
    // at EOF advanced past the end before the data slice.
    let mut pairs: Vec<(String, Operand)> = Vec::new();
    loop {
        while i < content.len() && content[i].is_ascii_whitespace() {
            i += 1;
        }
        if i >= content.len() {
            return (pairs, Vec::new(), i);
        }
        if content[i..].starts_with(b"ID")
            && content
                .get(i + 2)
                .map(|c| c.is_ascii_whitespace())
                .unwrap_or(true)
        {
            i += 2;
            // Single whitespace delimiter before the data.
            if i < content.len() && content[i].is_ascii_whitespace() {
                i += 1;
            }
            break;
        }
        if content[i] == b'/' {
            let start = i + 1;
            let mut end = start;
            while end < content.len() && !is_delimiter(content[end]) {
                end += 1;
            }
            let key_end = end.min(start.saturating_add(64));
            let key =
                String::from_utf8_lossy(&content[start..key_end]).into_owned();
            i = end;
            while i < content.len() && content[i].is_ascii_whitespace() {
                i += 1;
            }
            if i >= content.len() {
                return (pairs, Vec::new(), i);
            }
            // Value: name, number, or [array] (filters).
            let value = if content[i] == b'/' {
                let s = i + 1;
                let mut e = s;
                while e < content.len() && !is_delimiter(content[e]) {
                    e += 1;
                }
                let name_end = e.min(s.saturating_add(1024));
                let v = Operand::Name(
                    String::from_utf8_lossy(&content[s..name_end]).into_owned(),
                );
                i = e;
                Some(v)
            } else if content[i] == b'[' {
                let mut e = i + 1;
                while e < content.len() && content[e] != b']' {
                    e += 1;
                }
                let inner =
                    tokenize_content_budget(&content[i + 1..e], 1, budget);
                i = if e < content.len() { e + 1 } else { e };
                Some(Operand::Array(inner))
            } else {
                let s = i;
                while i < content.len() && !is_delimiter(content[i]) {
                    i += 1;
                }
                if s == i {
                    i += 1;
                    None
                } else {
                    // Non-finite values are omitted, so
                    // defaults apply (round 35: /L 1e999
                    // became usize::MAX and i + len
                    // overflowed).
                    core::str::from_utf8(&content[s..i])
                        .unwrap_or("")
                        .parse::<f32>()
                        .ok()
                        .filter(|n| n.is_finite())
                        .map(Operand::Num)
                }
            };
            if let Some(v) = value {
                if pairs.len() < 64 {
                    pairs.push((key, v));
                }
            }
        } else {
            i += 1;
        }
    }
    // Data runs until whitespace + "EI" + delimiter. (Binary data
    // containing that sequence would end early — the classic
    // inline-image ambiguity; Length key, when present and
    // sane, wins.)
    let length = pairs.iter().find_map(|(k, v)| {
        if k == "L" || k == "Length" {
            if let Operand::Num(n) = v {
                // Checked conversion: finite (tokeniser),
                // non-negative, integral, and within the
                // bytes actually remaining.
                if *n >= 0.0
                    && *n <= (content.len() - i) as f32
                    && (*n as usize) as f32 == *n
                {
                    return Some(*n as usize);
                }
            }
        }
        None
    });
    if let Some(len) = length {
        let end = i + len; // len <= remaining, checked above
        let data = content[i..end].to_vec();
        // Skip to after EI.
        let mut j = end;
        while j + 1 < content.len() && &content[j..j + 2] != b"EI" {
            j += 1;
        }
        return (pairs, data, (j + 2).min(content.len()));
    }
    let mut j = i;
    while j + 2 < content.len() {
        if content[j].is_ascii_whitespace()
            && &content[j + 1..j + 3] == b"EI"
            && content
                .get(j + 3)
                .map(|c| c.is_ascii_whitespace() || matches!(c, b'/' | b'%' | b'['))
                .unwrap_or(true)
        {
            return (pairs, content[i..j].to_vec(), j + 3);
        }
        j += 1;
    }
    (pairs, content[i..].to_vec(), content.len())
}

#[derive(Clone, Copy)]
struct Matrix {
    a: f32,
    b: f32,
    c: f32,
    d: f32,
    e: f32,
    f: f32,
}

impl Matrix {
    fn identity() -> Self {
        Self { a: 1.0, b: 0.0, c: 0.0, d: 1.0, e: 0.0, f: 0.0 }
    }
    fn point(&self, x: f32, y: f32) -> (f32, f32) {
        (
            self.a * x + self.c * y + self.e,
            self.b * x + self.d * y + self.f,
        )
    }
    /// self ∘ other (other applied first, PDF cm order:
    /// new CTM = matrix × old CTM).
    fn concat(&self, other: &Matrix) -> Matrix {
        Matrix {
            a: other.a * self.a + other.b * self.c,
            b: other.a * self.b + other.b * self.d,
            c: other.c * self.a + other.d * self.c,
            d: other.c * self.b + other.d * self.d,
            e: other.e * self.a + other.f * self.c + self.e,
            f: other.e * self.b + other.f * self.d + self.f,
        }
    }
    fn scale_factor(&self) -> f32 {
        // Average axis scale, for line widths / font size.
        // Clamped finite (round 35: huge matrix entries
        // squared to inf and poisoned widths/font sizes).
        let sx = crate::ai::math::sqrt_f32(self.a * self.a + self.b * self.b);
        let sy = crate::ai::math::sqrt_f32(self.c * self.c + self.d * self.d);
        clamp_finite((sx + sy) / 2.0, 0.0, 1_000_000.0)
    }
    fn is_finite(&self) -> bool {
        [self.a, self.b, self.c, self.d, self.e, self.f]
            .iter()
            .all(|v| v.is_finite())
    }
}

#[derive(Clone)]
struct GState {
    ctm: Matrix,
    fill: u32,
    stroke: u32,
    line_width: f32,
    clip: Vec<bool>,
}

struct Renderer {
    width: u32,
    height: u32,
    pixels: Vec<u32>,
    stats: PdfRenderStats,
    fonts: Vec<(String, PdfFont)>,
    xobjects: Vec<(String, u32)>,
    // Round 35 budgets, shared across form-XObject
    // recursion so branching cannot multiply work:
    // painting/decode work units, interpreted content
    // bytes, and operators.
    work_remaining: u64,
    interpret_bytes_remaining: usize,
    operators_remaining: usize,
}

impl Renderer {
    /// Charge painting/decode work; false when the
    /// budget is exhausted (caller skips the work and
    /// counts it unsupported).
    fn charge_work(&mut self, units: u64) -> bool {
        if units > self.work_remaining {
            self.work_remaining = 0;
            false
        } else {
            self.work_remaining -= units;
            true
        }
    }
}

fn ceil_i32(v: f32) -> i32 {
    // Clamped first (round 35: ceil of a huge/infinite
    // coordinate saturated to i32::MAX and the +1
    // overflowed; fill spans then looped over billions
    // of x positions).
    let v = clamp_finite(v, -1_000_000.0, 1_000_000.0);
    let t = v as i32;
    if v > t as f32 {
        t + 1
    } else {
        t
    }
}

fn round_i32(v: f32) -> i32 {
    let v = clamp_finite(v, -1_000_000.0, 1_000_000.0);
    if v >= 0.0 {
        (v + 0.5) as i32
    } else {
        (v - 0.5) as i32
    }
}

impl Renderer {
    fn set_pixel(&mut self, x: i32, y: i32, color: u32, clip: &[bool]) {
        if x < 0 || y < 0 || x >= self.width as i32 || y >= self.height as i32 {
            return;
        }
        let idx = y as usize * self.width as usize + x as usize;
        if clip.get(idx).copied().unwrap_or(true) {
            self.pixels[idx] = color;
        }
    }

    /// Fill polygons (device coords) scanline by scanline.
    /// Returns the filled spans per row for clipping reuse.
    /// Round 35: non-finite edges are dropped, spans are
    /// clamped to the raster (an infinite/huge rect used
    /// to loop over billions of x positions), only rows
    /// the path touches are scanned, edge-row work is
    /// charged to the budget, and span storage is capped.
    fn fill_path(
        &mut self,
        subpaths: &[Vec<(f32, f32)>],
        color: u32,
        even_odd: bool,
        clip: &[bool],
        paint: bool,
    ) -> Vec<(i32, i32, i32)> {
        // Edges: (x1, y1, x2, y2, winding direction)
        let mut edges: Vec<(f32, f32, f32, f32, i32)> = Vec::new();
        for sub in subpaths {
            if sub.len() < 2 {
                continue;
            }
            for w in sub.windows(2) {
                if w[0].0.is_finite()
                    && w[0].1.is_finite()
                    && w[1].0.is_finite()
                    && w[1].1.is_finite()
                {
                    edges.push((w[0].0, w[0].1, w[1].0, w[1].1, 1));
                }
            }
            let first = sub[0];
            let last = sub[sub.len() - 1];
            if first != last
                && first.0.is_finite()
                && first.1.is_finite()
                && last.0.is_finite()
                && last.1.is_finite()
            {
                edges.push((last.0, last.1, first.0, first.1, 1));
            }
        }
        let mut spans = Vec::new();
        if edges.is_empty() {
            return spans;
        }
        let min_y = edges
            .iter()
            .map(|e| e.1.min(e.3))
            .fold(f32::MAX, f32::min);
        let max_y = edges
            .iter()
            .map(|e| e.1.max(e.3))
            .fold(f32::MIN, f32::max);
        let row_lo = ceil_i32(min_y - 0.5).clamp(0, self.height as i32);
        let row_hi = ceil_i32(max_y - 0.5).clamp(0, self.height as i32);
        if row_hi <= row_lo {
            return spans;
        }
        let edge_rows = (edges.len() as u64)
            .saturating_mul((row_hi - row_lo) as u64);
        if !self.charge_work(edge_rows) {
            self.stats.unsupported_ops += 1;
            return spans;
        }
        for row in row_lo..row_hi {
            let yc = row as f32 + 0.5;
            let mut hits: Vec<(f32, i32)> = Vec::new();
            for &(x1, y1, x2, y2, _) in &edges {
                if (y1 <= yc && y2 > yc) || (y2 <= yc && y1 > yc) {
                    let t = (yc - y1) / (y2 - y1);
                    let x = x1 + t * (x2 - x1);
                    if x.is_finite() {
                        let dir = if y2 > y1 { 1 } else { -1 };
                        hits.push((x, dir));
                    }
                }
            }
            if hits.len() < 2 {
                continue;
            }
            hits.sort_by(|a, b| {
                a.0.partial_cmp(&b.0).unwrap_or(core::cmp::Ordering::Equal)
            });
            let mut winding = 0i32;
            let mut parity = false;
            for w in hits.windows(2) {
                winding += w[0].1;
                parity = !parity;
                let inside = if even_odd { parity } else { winding != 0 };
                if inside {
                    let x0 = ceil_i32(w[0].0).clamp(0, self.width as i32);
                    let x1 = ceil_i32(w[1].0).clamp(0, self.width as i32);
                    if x1 > x0 {
                        if spans.len() < 262_144 {
                            spans.push((row, x0, x1));
                        }
                        if paint {
                            if !self.charge_work((x1 - x0) as u64) {
                                self.stats.unsupported_ops += 1;
                                return spans;
                            }
                            for x in x0..x1 {
                                self.set_pixel(x, row, color, clip);
                            }
                        }
                    }
                }
            }
        }
        spans
    }

    fn stroke_path(
        &mut self,
        subpaths: &[Vec<(f32, f32)>],
        color: u32,
        width_px: f32,
        clip: &[bool],
    ) {
        // Round 35: segments are clipped to the raster
        // (expanded by the brush) before stepping; the
        // step count used to be the raw coordinate delta,
        // so a segment to 1e30/inf looped billions of
        // times. Work is charged per stamped pixel.
        let brush = (round_i32(width_px)).clamp(1, 15);
        let half = brush / 2;
        let (vx0, vy0) = (-(brush as f32), -(brush as f32));
        let (vx1, vy1) = (
            self.width as f32 + brush as f32,
            self.height as f32 + brush as f32,
        );
        for sub in subpaths {
            for w in sub.windows(2) {
                let (mut x0, mut y0) = w[0];
                let (mut x1, mut y1) = w[1];
                if !x0.is_finite()
                    || !y0.is_finite()
                    || !x1.is_finite()
                    || !y1.is_finite()
                {
                    continue;
                }
                // Clamp absurd endpoints to a box a few
                // rasters wide first: Liang-Barsky in f32
                // loses the viewport span entirely when
                // endpoints are ~1e30 (t rounds to 0.5 and
                // both clipped ends land at x=0). Geometry
                // at that magnitude is approximate anyway;
                // bounded work is the point.
                let clamp_x = self.width as f32 * 4.0 + brush as f32;
                let clamp_y = self.height as f32 * 4.0 + brush as f32;
                x0 = clamp_finite(x0, -clamp_x, self.width as f32 + clamp_x);
                x1 = clamp_finite(x1, -clamp_x, self.width as f32 + clamp_x);
                y0 = clamp_finite(y0, -clamp_y, self.height as f32 + clamp_y);
                y1 = clamp_finite(y1, -clamp_y, self.height as f32 + clamp_y);
                // Liang-Barsky clip to the viewport rect.
                let (dx, dy) = (x1 - x0, y1 - y0);
                let mut t0 = 0.0f32;
                let mut t1 = 1.0f32;
                let mut visible = true;
                for (p, q) in [
                    (-dx, x0 - vx0),
                    (dx, vx1 - x0),
                    (-dy, y0 - vy0),
                    (dy, vy1 - y0),
                ] {
                    if p == 0.0 {
                        if q < 0.0 {
                            visible = false;
                        }
                    } else {
                        let t = q / p;
                        if p < 0.0 {
                            if t > t1 {
                                visible = false;
                            } else if t > t0 {
                                t0 = t;
                            }
                        } else if t < t0 {
                            visible = false;
                        } else if t < t1 {
                            t1 = t;
                        }
                    }
                }
                if !visible || t0 > t1 {
                    continue;
                }
                let (cx0, cy0) = (x0 + dx * t0, y0 + dy * t0);
                let (cx1, cy1) = (x0 + dx * t1, y0 + dy * t1);
                x0 = cx0;
                y0 = cy0;
                x1 = cx1;
                y1 = cy1;
                let steps = ((x1 - x0).abs().max((y1 - y0).abs()) as i32)
                    .clamp(1, 16_384);
                let units = (steps as u64 + 1)
                    .saturating_mul((brush as u64).saturating_mul(brush as u64));
                if !self.charge_work(units) {
                    self.stats.unsupported_ops += 1;
                    return;
                }
                for s in 0..=steps {
                    let t = s as f32 / steps as f32;
                    let cx = (x0 + (x1 - x0) * t) as i32;
                    let cy = (y0 + (y1 - y0) * t) as i32;
                    for ddy in -half..=(brush - 1 - half) {
                        for ddx in -half..=(brush - 1 - half) {
                            self.set_pixel(cx + ddx, cy + ddy, color, clip);
                        }
                    }
                }
            }
        }
    }

    fn draw_text_run(
        &mut self,
        text: &str,
        x: f32,
        y_baseline: f32,
        font_px: f32,
        color: u32,
        font: &PdfFont,
        clip: &[bool],
    ) -> f32 {
        // Returns advance in device px. Glyphs are the desktop
        // 8x8 bitmaps scaled to the font size; bold double-
        // strikes, oblique shears. Advance is measured with the
        // proportional metrics so runs land where PDF expects
        // (approximately — embedded metrics differ).
        // Round 35: non-finite geometry paints nothing;
        // glyph work is charged and off-raster glyphs are
        // skipped (advance still measured, clamped).
        if !x.is_finite() || !y_baseline.is_finite() || !font_px.is_finite() {
            return 0.0;
        }
        let scale = round_i32(font_px / 10.0).clamp(1, 8);
        let glyph_h = 8 * scale;
        let top = (clamp_finite(y_baseline, -1_000_000.0, 1_000_000.0)
            as i32)
            .saturating_sub(glyph_h)
            .saturating_add(scale);
        let mut cx = x;
        for ch in text.chars() {
            if !cx.is_finite() {
                break;
            }
            let on_raster = cx > -64.0 && cx < self.width as f32 + 64.0;
            if on_raster
                && !self.charge_work(64u64 * (scale as u64) * (scale as u64))
            {
                self.stats.unsupported_ops += 1;
                break;
            }
            let bitmap = if on_raster {
                crate::drivers::vesa::get_char_bitmap(ch)
            } else {
                [0; 8]
            };
            let strikes = if font.bold && on_raster { 2 } else { 1 };
            for strike in 0..strikes {
                for row in 0..8i32 {
                    let bits = bitmap[row as usize];
                    if bits == 0 {
                        continue;
                    }
                    let shear = if font.oblique { (7 - row) * scale / 4 } else { 0 };
                    for col in 0..8i32 {
                        if bits & (1 << (7 - col)) != 0 {
                            for dy in 0..scale {
                                for dx in 0..scale {
                                    self.set_pixel(
                                        (clamp_finite(cx, -1_000_000.0, 1_000_000.0) as i32)
                    .saturating_add(strike + shear + col * scale + dx),
                                        top + row * scale + dy,
                                        color,
                                        clip,
                                    );
                                }
                            }
                        }
                    }
                }
            }
            let advance = if font.monospace {
                clamp_finite(font_px * 0.6, 0.0, 10_000.0)
            } else {
                crate::drivers::vesa::prop_advance(ch) as f32 * scale as f32
            };
            cx += advance;
        }
        cx - x
    }
}

fn color_rgb(r: f32, g: f32, b: f32) -> u32 {
    // NaN maps to 0, inf clamps (round 35).
    let c = |v: f32| (clamp_finite(v, 0.0, 1.0) * 255.0) as u32;
    0xFF000000 | (c(r) << 16) | (c(g) << 8) | c(b)
}

fn color_cmyk(c: f32, m: f32, y: f32, k: f32) -> u32 {
    let c = clamp_finite(c, 0.0, 1.0);
    let m = clamp_finite(m, 0.0, 1.0);
    let y = clamp_finite(y, 0.0, 1.0);
    let k = clamp_finite(k, 0.0, 1.0);
    color_rgb(
        (1.0 - c) * (1.0 - k),
        (1.0 - m) * (1.0 - k),
        (1.0 - y) * (1.0 - k),
    )
}

/// Decode an image XObject / inline image into RGBA pixels.
fn decode_pdf_image(
    dict: &[u8],
    stream: &[u8],
    filter: Option<&str>,
) -> Option<(u32, u32, Vec<u32>, bool)> {
    // (width, height, pixels, is_mask)
    // Round 35: dimensions/geometry must be finite
    // integers in range (inf/NaN/fractional values used
    // to saturate or truncate through `as` casts).
    let width = dict_get_int(dict, "Width", 1, 4096)
        .or_else(|| dict_get_int(dict, "W", 1, 4096))? as u32;
    let height = dict_get_int(dict, "Height", 1, 4096)
        .or_else(|| dict_get_int(dict, "H", 1, 4096))? as u32;
    let npix = (width as usize).checked_mul(height as usize)?;
    if npix > 1_048_576 {
        return None;
    }
    if filter == Some("DCTDecode") {
        let mut img = crate::browser::image::decode_jpeg(stream).ok()?;
        // Validate the decoder's geometry before trusting
        // it for indexing (round 35).
        let jpeg_npix =
            (img.width as usize).checked_mul(img.height as usize)?;
        if img.width == 0
            || img.height == 0
            || img.width > 4096
            || img.height > 4096
            || jpeg_npix > 1_048_576
            || img.pixels.len() < jpeg_npix
        {
            return None;
        }
        img.pixels.truncate(jpeg_npix);
        return Some((img.width, img.height, img.pixels, false));
    }
    let bpc = dict_get_int(dict, "BitsPerComponent", 1, 16)
        .or_else(|| dict_get_int(dict, "BPC", 1, 16))
        .unwrap_or(8) as u32;
    let is_mask = dict_get_bool(dict, "ImageMask") || dict_get_bool(dict, "IM");
    let cs_name = dict_get_name(dict, "ColorSpace")
        .or_else(|| dict_get_name(dict, "CS"))
        .unwrap_or_default();
    let components: usize = if is_mask {
        1
    } else {
        match cs_name.as_str() {
            "DeviceGray" | "G" => 1,
            "DeviceCMYK" => 4,
            _ => 3, // DeviceRGB / ICCBased(3) / default
        }
    };
    // Undo PNG predictors (DecodeParms / DP).
    let parms = dict_get_subdict(dict, "DecodeParms", &[])
        .or_else(|| dict_get_subdict(dict, "DP", &[]));
    let data: Vec<u8> = match &parms {
        Some(p) => {
            // A present-but-invalid predictor value
            // rejects the image rather than defaulting.
            let predictor = match dict_get_int(p, "Predictor", 1, 15) {
                Some(v) => v,
                None if dict_key_pos(p, "Predictor").is_some() => {
                    return None;
                }
                None => 1,
            };
            if predictor >= 10 {
                // Checked, bounded predictor geometry
                // (round 35: Columns/Colors/BPC from the
                // dict overflowed the row_bytes product).
                let columns = match dict_get_int(p, "Columns", 1, 1_048_576)
                {
                    Some(v) => v as usize,
                    None if dict_key_pos(p, "Columns").is_some() => {
                        return None;
                    }
                    None => width as usize,
                };
                let colors = match dict_get_int(p, "Colors", 1, 4) {
                    Some(v) => v as usize,
                    None if dict_key_pos(p, "Colors").is_some() => {
                        return None;
                    }
                    None => components,
                };
                let pbpc =
                    match dict_get_int(p, "BitsPerComponent", 1, 16) {
                        Some(v) => v as usize,
                        None if dict_key_pos(p, "BitsPerComponent")
                            .is_some() =>
                        {
                            return None;
                        }
                        None => bpc as usize,
                    };
                if !matches!(pbpc, 1 | 2 | 4 | 8 | 16) {
                    return None;
                }
                unpng_predictor(stream, columns, colors, pbpc)?
            } else {
                stream.to_vec()
            }
        }
        None => stream.to_vec(),
    };
    let mut pixels = Vec::with_capacity(npix);
    if bpc == 8 {
        let needed = npix.checked_mul(components)?;
        if data.len() < needed {
            return None;
        }
        for i in 0..npix {
            let px = &data[i * components..(i + 1) * components];
            pixels.push(match components {
                1 => color_rgb(px[0] as f32 / 255.0, px[0] as f32 / 255.0, px[0] as f32 / 255.0),
                4 => color_cmyk(
                    px[0] as f32 / 255.0,
                    px[1] as f32 / 255.0,
                    px[2] as f32 / 255.0,
                    px[3] as f32 / 255.0,
                ),
                _ => color_rgb(px[0] as f32 / 255.0, px[1] as f32 / 255.0, px[2] as f32 / 255.0),
            });
        }
    } else if bpc == 1 {
        // 1-bit: image mask or bilevel gray. Rows are byte-aligned.
        let row_bytes = (width as usize).div_ceil(8);
        let needed = row_bytes.checked_mul(height as usize)?;
        if data.len() < needed {
            return None;
        }
        // Decode array [0 1] default: sample 0 paints (mask) /
        // black (gray); [1 0] inverts.
        let decode = dict_get_numbers(dict, "Decode");
        let invert = decode.first().copied().unwrap_or(0.0) == 1.0;
        for row in 0..height as usize {
            for col in 0..width as usize {
                let byte = data[row * row_bytes + col / 8];
                let bit = (byte >> (7 - (col % 8))) & 1;
                let on = (bit == 1) != invert;
                // For masks, pixel alpha encodes paint/no-paint;
                // for gray, black/white.
                pixels.push(if is_mask {
                    if on { 0xFF000000 } else { 0x00000000 }
                } else if on {
                    0xFFFFFFFF
                } else {
                    0xFF000000
                });
            }
        }
        return Some((width, height, pixels, is_mask));
    } else {
        return None; // 2/4/16 bpc: unsupported, counted by caller
    }
    Some((width, height, pixels, is_mask))
}

fn unpng_predictor(data: &[u8], columns: usize, colors: usize, bpc: usize) -> Option<Vec<u8>> {
    // Checked arithmetic throughout (round 35: the
    // columns*colors*bpc product overflowed usize for
    // crafted dict values, and row_bytes alone could
    // demand a huge allocation from a tiny stream).
    let row_bits = columns.checked_mul(colors)?.checked_mul(bpc)?;
    let row_bytes = row_bits.div_ceil(8);
    let bpp = colors.checked_mul(bpc)?.div_ceil(8).max(1);
    if row_bytes == 0 || row_bytes > data.len() || row_bytes > MAX_STREAM_OUT {
        return None;
    }
    let stride = row_bytes.checked_add(1)?;
    // Tolerate a truncated final row by flooring.
    let rows = data.len() / stride;
    if rows == 0 {
        return None;
    }
    let out_len = rows.checked_mul(row_bytes)?;
    let mut out = Vec::with_capacity(out_len);
    let mut prev = alloc::vec![0u8; row_bytes];
    for r in 0..rows {
        let filter = data[r * stride];
        let row = &data[r * stride + 1..(r + 1) * stride];
        let mut cur = alloc::vec![0u8; row_bytes];
        for i in 0..row_bytes {
            let left = if i >= bpp { cur[i - bpp] } else { 0 };
            let up = prev[i];
            let up_left = if i >= bpp { prev[i - bpp] } else { 0 };
            cur[i] = match filter {
                0 => row[i],
                1 => row[i].wrapping_add(left),
                2 => row[i].wrapping_add(up),
                3 => row[i].wrapping_add(((left as u16 + up as u16) / 2) as u8),
                4 => {
                    let p = left as i32 + up as i32 - up_left as i32;
                    let pa = (p - left as i32).abs();
                    let pb = (p - up as i32).abs();
                    let pc = (p - up_left as i32).abs();
                    let pred = if pa <= pb && pa <= pc {
                        left
                    } else if pb <= pc {
                        up
                    } else {
                        up_left
                    };
                    row[i].wrapping_add(pred)
                }
                _ => return None,
            };
        }
        out.extend_from_slice(&cur);
        prev = cur;
    }
    Some(out)
}

/// Interpret one content stream into the renderer.
#[allow(clippy::too_many_arguments)]
fn interpret(
    r: &mut Renderer,
    objects: &[PdfObject],
    content: &[u8],
    page_ctm: Matrix,
    depth: u32,
) {
    // Round 35: interpreted bytes are budgeted across
    // form-XObject recursion; a form that Do's itself
    // many times branched exponentially within the
    // depth cap, re-tokenising its stream each time.
    if content.len() > r.interpret_bytes_remaining {
        r.stats.unsupported_ops += 1;
        return;
    }
    r.interpret_bytes_remaining -= content.len();
    let tokens = tokenize_content(content);
    let mut operands: Vec<Operand> = Vec::new();
    let mut gs = GState {
        ctm: page_ctm,
        fill: 0xFF000000,
        stroke: 0xFF000000,
        line_width: 1.0,
        clip: alloc::vec![
            true;
            (r.width as usize).saturating_mul(r.height as usize)
        ],
    };
    let mut stack: Vec<GState> = Vec::new();
    let mut ignored_q = 0usize;
    let mut path: Vec<Vec<(f32, f32)>> = Vec::new();
    let mut path_points = 0usize;
    let mut path_cap_reported = false;
    let mut current: Option<(f32, f32)> = None; // user space
    let mut subpath_start: Option<(f32, f32)> = None;
    // Text state.
    let mut font_name = String::new();
    let mut font_size = 12.0f32;
    let mut text_pos = (0.0f32, 0.0f32); // user space baseline origin
    let mut line_pos = (0.0f32, 0.0f32);
    let mut leading = 0.0f32;
    let mut char_space = 0.0f32;
    let mut word_space = 0.0f32;

    let nums = |ops: &[Operand]| -> Vec<f32> {
        ops.iter()
            .filter_map(|o| match o {
                Operand::Num(n) => Some(*n),
                _ => None,
            })
            .collect()
    };

    for token in tokens {
        let Operand::Name(name) = &token else {
            if operands.len() < 4096 {
                operands.push(token);
            }
            continue;
        };
        let Some(op) = name.strip_prefix("op:") else {
            if operands.len() < 4096 {
                operands.push(token);
            }
            continue;
        };
        // Round 35 operator budget, shared across form
        // recursion (see interpret_bytes budget above).
        if r.operators_remaining == 0 {
            r.stats.unsupported_ops += 1;
            return;
        }
        r.operators_remaining -= 1;
        let op = String::from(op);
        let ns = nums(&operands);
        match op.as_str() {
            // Round 35: q cloned the whole clip mask per
            // push with no depth cap (200k q's on a large
            // raster was gigabytes of clones). Excess
            // pushes are counted and matched by Q so the
            // real stack stays balanced.
            "q" => {
                if stack.len() < MAX_GSTATE_STACK {
                    stack.push(gs.clone());
                } else {
                    ignored_q += 1;
                    r.stats.unsupported_ops += 1;
                }
            }
            "Q" => {
                if ignored_q > 0 {
                    ignored_q -= 1;
                } else if let Some(prev) = stack.pop() {
                    gs = prev;
                }
            }
            "cm" if ns.len() >= 6 => {
                let m = Matrix {
                    a: ns[0], b: ns[1], c: ns[2], d: ns[3], e: ns[4], f: ns[5],
                };
                // Finite operands can still overflow to
                // inf when concatenated; keep the old CTM
                // rather than poisoning every later point.
                let new_ctm = gs.ctm.concat(&m);
                if new_ctm.is_finite() {
                    gs.ctm = new_ctm;
                } else {
                    r.stats.unsupported_ops += 1;
                }
            }
            "w" if !ns.is_empty() => {
                gs.line_width = clamp_finite(ns[0], 0.0, 10_000.0)
            }
            "rg" if ns.len() >= 3 => gs.fill = color_rgb(ns[0], ns[1], ns[2]),
            "RG" if ns.len() >= 3 => gs.stroke = color_rgb(ns[0], ns[1], ns[2]),
            "g" if !ns.is_empty() => gs.fill = color_rgb(ns[0], ns[0], ns[0]),
            "G" if !ns.is_empty() => gs.stroke = color_rgb(ns[0], ns[0], ns[0]),
            "k" if ns.len() >= 4 => gs.fill = color_cmyk(ns[0], ns[1], ns[2], ns[3]),
            "K" if ns.len() >= 4 => gs.stroke = color_cmyk(ns[0], ns[1], ns[2], ns[3]),
            "sc" | "scn" => {
                gs.fill = match ns.len() {
                    1 => color_rgb(ns[0], ns[0], ns[0]),
                    3 => color_rgb(ns[0], ns[1], ns[2]),
                    4 => color_cmyk(ns[0], ns[1], ns[2], ns[3]),
                    _ => gs.fill,
                };
            }
            "SC" | "SCN" => {
                gs.stroke = match ns.len() {
                    1 => color_rgb(ns[0], ns[0], ns[0]),
                    3 => color_rgb(ns[0], ns[1], ns[2]),
                    4 => color_cmyk(ns[0], ns[1], ns[2], ns[3]),
                    _ => gs.stroke,
                };
            }
            "cs" | "CS" | "gs" | "ri" | "i" | "J" | "j" | "M" | "d" => {}
            "m" if ns.len() >= 2 => {
                current = Some((ns[0], ns[1]));
                subpath_start = current;
                if path_points < MAX_PATH_POINTS {
                    path.push(alloc::vec![gs.ctm.point(ns[0], ns[1])]);
                    path_points += 1;
                } else if !path_cap_reported {
                    path_cap_reported = true;
                    r.stats.unsupported_ops += 1;
                }
            }
            "l" if ns.len() >= 2 => {
                if path_points < MAX_PATH_POINTS {
                    if path.is_empty() {
                        path.push(alloc::vec![gs.ctm.point(ns[0], ns[1])]);
                        subpath_start = Some((ns[0], ns[1]));
                    } else if let Some(sub) = path.last_mut() {
                        sub.push(gs.ctm.point(ns[0], ns[1]));
                    }
                    path_points += 1;
                } else if !path_cap_reported {
                    path_cap_reported = true;
                    r.stats.unsupported_ops += 1;
                }
                current = Some((ns[0], ns[1]));
            }
            "c" if ns.len() >= 6 => {
                if let Some((x0, y0)) = current {
                    let mut prev = (x0, y0);
                    for step in 1..=16 {
                        let t = step as f32 / 16.0;
                        let mt = 1.0 - t;
                        let x = mt * mt * mt * x0
                            + 3.0 * mt * mt * t * ns[0]
                            + 3.0 * mt * t * t * ns[2]
                            + t * t * t * ns[4];
                        let y = mt * mt * mt * y0
                            + 3.0 * mt * mt * t * ns[1]
                            + 3.0 * mt * t * t * ns[3]
                            + t * t * t * ns[5];
                        if path_points < MAX_PATH_POINTS {
                            if let Some(sub) = path.last_mut() {
                                sub.push(gs.ctm.point(x, y));
                            }
                            path_points += 1;
                        } else if !path_cap_reported {
                            path_cap_reported = true;
                            r.stats.unsupported_ops += 1;
                        }
                        prev = (x, y);
                    }
                    current = Some(prev);
                }
            }
            "v" if ns.len() >= 4 => {
                if let Some((x0, y0)) = current {
                    let full = [x0, y0, ns[0], ns[1], ns[2], ns[3]];
                    // Reuse cubic path by recursion through operands:
                    let mut prev = (x0, y0);
                    for step in 1..=16 {
                        let t = step as f32 / 16.0;
                        let mt = 1.0 - t;
                        let x = mt * mt * mt * full[0]
                            + 3.0 * mt * mt * t * full[0]
                            + 3.0 * mt * t * t * full[2]
                            + t * t * t * full[4];
                        let y = mt * mt * mt * full[1]
                            + 3.0 * mt * mt * t * full[1]
                            + 3.0 * mt * t * t * full[3]
                            + t * t * t * full[5];
                        if path_points < MAX_PATH_POINTS {
                            if let Some(sub) = path.last_mut() {
                                sub.push(gs.ctm.point(x, y));
                            }
                            path_points += 1;
                        } else if !path_cap_reported {
                            path_cap_reported = true;
                            r.stats.unsupported_ops += 1;
                        }
                        prev = (x, y);
                    }
                    current = Some(prev);
                }
            }
            "y" if ns.len() >= 4 => {
                if let Some((x0, y0)) = current {
                    let mut prev = (x0, y0);
                    for step in 1..=16 {
                        let t = step as f32 / 16.0;
                        let mt = 1.0 - t;
                        let x = mt * mt * mt * x0
                            + 3.0 * mt * mt * t * ns[0]
                            + 3.0 * mt * t * t * ns[2]
                            + t * t * t * ns[2];
                        let y = mt * mt * mt * y0
                            + 3.0 * mt * mt * t * ns[1]
                            + 3.0 * mt * t * t * ns[3]
                            + t * t * t * ns[3];
                        if path_points < MAX_PATH_POINTS {
                            if let Some(sub) = path.last_mut() {
                                sub.push(gs.ctm.point(x, y));
                            }
                            path_points += 1;
                        } else if !path_cap_reported {
                            path_cap_reported = true;
                            r.stats.unsupported_ops += 1;
                        }
                        prev = (x, y);
                    }
                    current = Some(prev);
                }
            }
            "h" => {
                if let (Some(start), Some(sub)) =
                    (subpath_start, path.last_mut())
                {
                    if path_points < MAX_PATH_POINTS {
                        sub.push(gs.ctm.point(start.0, start.1));
                        path_points += 1;
                    }
                    current = Some(start);
                }
            }
            "re" if ns.len() >= 4 => {
                let (x, y, w, h) = (ns[0], ns[1], ns[2], ns[3]);
                if path_points + 5 <= MAX_PATH_POINTS {
                    path.push(alloc::vec![
                        gs.ctm.point(x, y),
                        gs.ctm.point(x + w, y),
                        gs.ctm.point(x + w, y + h),
                        gs.ctm.point(x, y + h),
                        gs.ctm.point(x, y),
                    ]);
                    path_points += 5;
                } else if !path_cap_reported {
                    path_cap_reported = true;
                    r.stats.unsupported_ops += 1;
                }
                current = Some((x, y));
                subpath_start = Some((x, y));
            }
            "S" | "s" => {
                if op == "s" {
                    if let (Some(start), Some(sub)) =
                        (subpath_start, path.last_mut())
                    {
                        if path_points < MAX_PATH_POINTS {
                            sub.push(gs.ctm.point(start.0, start.1));
                        }
                    }
                }
                let width_px = gs.line_width * gs.ctm.scale_factor();
                r.stroke_path(&path, gs.stroke, width_px, &gs.clip);
                r.stats.paths_stroked += 1;
                path.clear();
                path_points = 0;
                path_cap_reported = false;
            }
            "f" | "F" | "f*" => {
                r.fill_path(&path, gs.fill, op == "f*", &gs.clip, true);
                r.stats.paths_filled += 1;
                path.clear();
                path_points = 0;
                path_cap_reported = false;
            }
            "B" | "B*" | "b" | "b*" => {
                if op.starts_with('b') {
                    if let (Some(start), Some(sub)) =
                        (subpath_start, path.last_mut())
                    {
                        if path_points < MAX_PATH_POINTS {
                            sub.push(gs.ctm.point(start.0, start.1));
                        }
                    }
                }
                r.fill_path(&path, gs.fill, op.ends_with('*'), &gs.clip, true);
                let width_px = gs.line_width * gs.ctm.scale_factor();
                r.stroke_path(&path, gs.stroke, width_px, &gs.clip);
                r.stats.paths_filled += 1;
                r.stats.paths_stroked += 1;
                path.clear();
                path_points = 0;
                path_cap_reported = false;
            }
            "n" => {
                path.clear();
                path_points = 0;
                path_cap_reported = false;
            }
            "W" | "W*" => {
                // Clip: intersect current clip with path interior.
                // The path stays for the following painting op.
                let spans = r.fill_path(&path, 0, op == "W*", &gs.clip, false);
                let mut new_clip = alloc::vec![false; gs.clip.len()];
                for (row, x0, x1) in spans {
                    for x in x0.max(0)..x1.min(r.width as i32) {
                        let idx = row as usize * r.width as usize + x as usize;
                        if gs.clip.get(idx).copied().unwrap_or(false) {
                            new_clip[idx] = true;
                        }
                    }
                }
                gs.clip = new_clip;
            }
            "BT" => {
                text_pos = (0.0, 0.0);
                line_pos = (0.0, 0.0);
            }
            "ET" => {}
            "Tf" => {
                if let Some(Operand::Name(n)) = operands.first() {
                    font_name = n.clone();
                }
                if let Some(sz) = ns.last() {
                    // Round 35: font size bounded positive
                    // (0/negative/huge poisoned advances).
                    if *sz > 0.0 {
                        font_size = clamp_finite(*sz, 0.01, 10_000.0);
                    }
                }
            }
            "Td" | "TD" if ns.len() >= 2 => {
                line_pos = (
                    clamp_finite(line_pos.0 + ns[0], -1_000_000.0, 1_000_000.0),
                    clamp_finite(line_pos.1 + ns[1], -1_000_000.0, 1_000_000.0),
                );
                text_pos = line_pos;
                if op == "TD" {
                    leading = clamp_finite(-ns[1], -10_000.0, 10_000.0);
                }
            }
            "Tm" if ns.len() >= 6 => {
                text_pos = (
                    clamp_finite(ns[4], -1_000_000.0, 1_000_000.0),
                    clamp_finite(ns[5], -1_000_000.0, 1_000_000.0),
                );
                line_pos = text_pos;
            }
            "T*" => {
                line_pos.1 = clamp_finite(
                    line_pos.1 - leading,
                    -1_000_000.0,
                    1_000_000.0,
                );
                text_pos = line_pos;
            }
            "TL" if !ns.is_empty() => {
                leading = clamp_finite(ns[0], -10_000.0, 10_000.0)
            }
            "Tc" if !ns.is_empty() => {
                char_space = clamp_finite(ns[0], -10_000.0, 10_000.0)
            }
            "Tw" if !ns.is_empty() => {
                word_space = clamp_finite(ns[0], -10_000.0, 10_000.0)
            }
            "Tz" | "Tr" | "Ts" => {}
            "Tj" | "'" | "\"" => {
                if op != "Tj" {
                    line_pos.1 = clamp_finite(
                        line_pos.1 - leading,
                        -1_000_000.0,
                        1_000_000.0,
                    );
                    text_pos = line_pos;
                }
                if let Some(Operand::Str(bytes)) =
                    operands.iter().rev().find(|o| matches!(o, Operand::Str(_)))
                {
                    let bytes = bytes.clone();
                    text_pos.0 = clamp_finite(
                        text_pos.0
                            + draw_pdf_string(
                                r, &bytes, &font_name, font_size, text_pos,
                                &gs, char_space, word_space,
                            ),
                        -1_000_000.0,
                        1_000_000.0,
                    );
                }
            }
            "TJ" => {
                if let Some(Operand::Array(items)) = operands.first() {
                    let items = items.clone();
                    for item in items {
                        match item {
                            Operand::Str(bytes) => {
                                text_pos.0 = clamp_finite(
                                    text_pos.0
                                        + draw_pdf_string(
                                            r, &bytes, &font_name, font_size,
                                            text_pos, &gs, char_space,
                                            word_space,
                                        ),
                                    -1_000_000.0,
                                    1_000_000.0,
                                );
                            }
                            Operand::Num(kern) => {
                                text_pos.0 = clamp_finite(
                                    text_pos.0 - kern / 1000.0 * font_size,
                                    -1_000_000.0,
                                    1_000_000.0,
                                );
                            }
                            _ => {}
                        }
                    }
                }
            }
            "Do" => {
                if let Some(Operand::Name(n)) = operands.first() {
                    let name = n.clone();
                    do_xobject(r, objects, &name, &gs, depth);
                }
            }
            "EI" => {
                if let Some(Operand::InlineImage(pairs, data)) = operands
                    .iter()
                    .find(|o| matches!(o, Operand::InlineImage(_, _)))
                {
                    let (pairs, data) = (pairs.clone(), data.clone());
                    draw_inline_image(r, &pairs, &data, &gs);
                }
            }
            "BMC" | "BDC" | "EMC" | "BX" | "EX" | "MP" | "DP" => {}
            _ => {
                r.stats.unsupported_ops += 1;
            }
        }
        operands.clear();
    }
}

/// Draw one PDF string at user-space `pos`; returns x advance in
/// user-space units.
#[allow(clippy::too_many_arguments)]
fn draw_pdf_string(
    r: &mut Renderer,
    bytes: &[u8],
    font_name: &str,
    font_size: f32,
    pos: (f32, f32),
    gs: &GState,
    char_space: f32,
    word_space: f32,
) -> f32 {
    // Round 35: the whole font (including a 65k-entry
    // ToUnicode map) was cloned per string and the map
    // linear-scanned per code; bytes per run are capped
    // and the map is binary-searched (sorted in
    // parse_font).
    let bytes = &bytes[..bytes.len().min(MAX_TEXT_RUN_BYTES)];
    let font_idx = r.fonts.iter().position(|(n, _)| n == font_name);
    let (base_font, bold, oblique, monospace) = match font_idx {
        Some(i) => {
            let f = &r.fonts[i].1;
            (f.base_font.clone(), f.bold, f.oblique, f.monospace)
        }
        None => (String::new(), false, false, false),
    };
    if !base_font.is_empty()
        && r.stats.fonts.len() < MAX_RESOURCE_ENTRIES
        && !r.stats.fonts.contains(&base_font)
    {
        r.stats.fonts.push(base_font);
    }
    // Decode codes -> text + per-code advance (glyph space).
    let mut text = String::new();
    let mut advance_glyph = 0.0f32;
    let mut i = 0usize;
    while i < bytes.len() {
        let font = font_idx.map(|idx| &r.fonts[idx].1);
        let two_byte = font.map(|f| f.two_byte).unwrap_or(false);
        let (code, step) = if two_byte && i + 1 < bytes.len() {
            (((bytes[i] as u32) << 8) | bytes[i + 1] as u32, 2)
        } else {
            (bytes[i] as u32, 1)
        };
        i += step;
        let mapped = font.and_then(|f| {
            f.to_unicode
                .binary_search_by_key(&code, |(c, _)| *c)
                .ok()
                .map(|idx| f.to_unicode[idx].1.clone())
        });
        if text.len() < 32_768 {
            match mapped {
                Some(s) => text.push_str(&s),
                None if !two_byte => text.push(winansi_char(code as u8)),
                None => text.push(' '),
            }
        }
        let w = match font {
            Some(f)
                if code >= f.first_char
                    && ((code - f.first_char) as usize) < f.widths.len() =>
            {
                f.widths[(code - f.first_char) as usize]
            }
            _ if monospace => 600.0,
            _ => 500.0,
        };
        advance_glyph += clamp_finite(w, -10_000.0, 10_000.0);
        advance_glyph += char_space * 1000.0 / font_size.max(1.0);
        if code == 32 {
            advance_glyph += word_space * 1000.0 / font_size.max(1.0);
        }
        advance_glyph = clamp_finite(advance_glyph, -1_000_000_000.0, 1_000_000_000.0);
    }
    let (dx, dy) = gs.ctm.point(pos.0, pos.1);
    let font_px = font_size * gs.ctm.scale_factor();
    let glyph_font = PdfFont {
        bold,
        oblique,
        monospace,
        ..PdfFont::default()
    };
    r.draw_text_run(&text, dx, dy, font_px, gs.fill, &glyph_font, &gs.clip);
    r.stats.text_runs += 1;
    clamp_finite(advance_glyph / 1000.0 * font_size, -1_000_000.0, 1_000_000.0)
}

fn draw_image_pixels(
    r: &mut Renderer,
    img: (u32, u32, Vec<u32>, bool),
    gs: &GState,
) {
    let (iw, ih, pixels, is_mask) = img;
    // Round 35 geometry validation + work charge: a
    // zero-size or short pixel buffer indexed out of
    // bounds, and repeated full-raster image draws were
    // unbounded work.
    if iw == 0
        || ih == 0
        || (pixels.len() as u64) < (iw as u64).saturating_mul(ih as u64)
    {
        r.stats.unsupported_ops += 1;
        return;
    }
    // Unit square transformed by CTM; inverse-map each dest
    // pixel in the bounding box (handles rotation/skew).
    let corners = [
        gs.ctm.point(0.0, 0.0),
        gs.ctm.point(1.0, 0.0),
        gs.ctm.point(0.0, 1.0),
        gs.ctm.point(1.0, 1.0),
    ];
    if corners.iter().any(|c| !c.0.is_finite() || !c.1.is_finite()) {
        r.stats.unsupported_ops += 1;
        return;
    }
    let min_x = (corners.iter().map(|c| c.0).fold(f32::MAX, f32::min) as i32)
        .saturating_sub(1)
        .max(0);
    let max_x = (corners.iter().map(|c| c.0).fold(f32::MIN, f32::max) as i32)
        .saturating_add(1)
        .min(r.width as i32);
    let min_y = (corners.iter().map(|c| c.1).fold(f32::MAX, f32::min) as i32)
        .saturating_sub(1)
        .max(0);
    let max_y = (corners.iter().map(|c| c.1).fold(f32::MIN, f32::max) as i32)
        .saturating_add(1)
        .min(r.height as i32);
    let det = gs.ctm.a * gs.ctm.d - gs.ctm.b * gs.ctm.c;
    if !det.is_finite() || det.abs() < 1e-9 {
        return;
    }
    if max_x <= min_x || max_y <= min_y {
        r.stats.images += 1;
        return;
    }
    let area = ((max_x - min_x) as u64).saturating_mul((max_y - min_y) as u64);
    if !r.charge_work(area.saturating_add(pixels.len() as u64)) {
        r.stats.unsupported_ops += 1;
        return;
    }
    for py in min_y..max_y {
        for px in min_x..max_x {
            let x = px as f32 + 0.5 - gs.ctm.e;
            let y = py as f32 + 0.5 - gs.ctm.f;
            let u = (gs.ctm.d * x - gs.ctm.c * y) / det;
            let v = (-gs.ctm.b * x + gs.ctm.a * y) / det;
            if !(0.0..1.0).contains(&u) || !(0.0..1.0).contains(&v) {
                continue;
            }
            // Image data row 0 is the TOP; PDF image space v=1
            // is the top.
            let sx = ((u * iw as f32) as u32).min(iw - 1);
            let sy = (((1.0 - v) * ih as f32) as u32).min(ih - 1);
            let src = pixels[(sy * iw + sx) as usize];
            if is_mask {
                if src >> 24 != 0 {
                    r.set_pixel(px, py, gs.fill, &gs.clip);
                }
            } else {
                r.set_pixel(px, py, src, &gs.clip);
            }
        }
    }
    r.stats.images += 1;
}

/// Estimated decode cost of an image (stream bytes plus
/// output pixels), charged before decoding so repeated
/// Do/EI of a large image cannot bypass the work budget
/// by failing after allocation (round 35).
fn image_decode_cost(dict: &[u8], stream_len: usize) -> u64 {
    let w = dict_get_int(dict, "Width", 0, 4096)
        .or_else(|| dict_get_int(dict, "W", 0, 4096))
        .unwrap_or(0) as u64;
    let h = dict_get_int(dict, "Height", 0, 4096)
        .or_else(|| dict_get_int(dict, "H", 0, 4096))
        .unwrap_or(0) as u64;
    (stream_len as u64).saturating_add(w.saturating_mul(h).saturating_mul(4))
}

fn do_xobject(
    r: &mut Renderer,
    objects: &[PdfObject],
    name: &str,
    gs: &GState,
    depth: u32,
) {
    let Some((_, id)) = r.xobjects.iter().find(|(n, _)| n == name) else {
        r.stats.unsupported_ops += 1;
        return;
    };
    let Some(obj) = obj_by_id(objects, *id) else {
        r.stats.unsupported_ops += 1;
        return;
    };
    let subtype = dict_get_name(&obj.dict, "Subtype").unwrap_or_default();
    match subtype.as_str() {
        "Image" => {
            let stream_len = obj.stream.as_ref().map(|s| s.len()).unwrap_or(0);
            if obj.stream.is_none()
                || !r.charge_work(image_decode_cost(&obj.dict, stream_len))
            {
                r.stats.unsupported_ops += 1;
                return;
            }
            match decode_pdf_image(
                &obj.dict,
                obj.stream.as_deref().unwrap_or(&[]),
                obj.filter.as_deref(),
            ) {
                Some(img) => draw_image_pixels(r, img, gs),
                None => r.stats.unsupported_ops += 1,
            }
        }
        "Form" => {
            if depth >= 4 {
                r.stats.unsupported_ops += 1;
                return;
            }
            if let Some(stream) = &obj.stream {
                let m = dict_get_numbers(&obj.dict, "Matrix");
                let form_matrix = if m.len() >= 6 {
                    Matrix { a: m[0], b: m[1], c: m[2], d: m[3], e: m[4], f: m[5] }
                } else {
                    Matrix::identity()
                };
                let new_ctm = gs.ctm.concat(&form_matrix);
                if !new_ctm.is_finite() {
                    r.stats.unsupported_ops += 1;
                    return;
                }
                // No stream clone (round 35): interpret
                // borrows the retained decoded stream.
                interpret(r, objects, stream, new_ctm, depth + 1);
            }
        }
        _ => r.stats.unsupported_ops += 1,
    }
}

fn draw_inline_image(
    r: &mut Renderer,
    pairs: &[(String, Operand)],
    data: &[u8],
    gs: &GState,
) {
    // Rebuild a dict from the abbreviated pairs for the shared
    // image decoder.
    let mut dict = Vec::new();
    let mut filter: Option<String> = None;
    for (k, v) in pairs {
        match v {
            Operand::Num(n) => dict.extend_from_slice(format!("/{} {} ", k, n).as_bytes()),
            Operand::Name(n) => {
                if k == "F" || k == "Filter" {
                    filter = Some(match n.as_str() {
                        "Fl" => String::from("FlateDecode"),
                        "DCT" => String::from("DCTDecode"),
                        other => String::from(other),
                    });
                }
                dict.extend_from_slice(format!("/{} /{} ", k, n).as_bytes());
            }
            Operand::Array(items) => {
                dict.extend_from_slice(format!("/{} [", k).as_bytes());
                for item in items {
                    if let Operand::Name(n) = item {
                        if k == "F" || k == "Filter" {
                            filter = Some(match n.as_str() {
                                "Fl" => String::from("FlateDecode"),
                                "DCT" => String::from("DCTDecode"),
                                other => String::from(other),
                            });
                        }
                        dict.extend_from_slice(format!("/{} ", n).as_bytes());
                    }
                }
                dict.extend_from_slice(b"] ");
            }
            _ => {}
        }
    }
    // Round 35: decode work is charged up front (a
    // repeated inline image inflated 4 MiB per EI), and
    // an unsupported filter drops the image instead of
    // decoding it raw.
    if !r.charge_work(image_decode_cost(&dict, data.len())) {
        r.stats.unsupported_ops += 1;
        return;
    }
    let decoded: Option<Vec<u8>> = match filter.as_deref() {
        Some("FlateDecode") => crate::browser::image::unzlib(data, MAX_STREAM_OUT)
            .ok()
            .or_else(|| crate::browser::image::inflate(data, MAX_STREAM_OUT).ok()),
        Some("DCTDecode") | None => Some(data.to_vec()),
        Some(_) => None,
    };
    match decoded.and_then(|d| decode_pdf_image(&dict, &d, filter.as_deref())) {
        Some(img) => draw_image_pixels(r, img, gs),
        None => r.stats.unsupported_ops += 1,
    }
}

/// Render one page (0-based, file order) into a pixel buffer
/// fitting max_w x max_h, preserving aspect.
pub fn render_page(
    data: &[u8],
    page_index: usize,
    max_w: u32,
    max_h: u32,
) -> Result<PdfRaster, &'static str> {
    if data.len() > PDF_MAX_BYTES {
        return Err("pdf: file too large");
    }
    if !data.starts_with(b"%PDF-") {
        return Err("pdf: missing %PDF- header");
    }
    let objects = parse_objects(data);
    let pages: Vec<&PdfObject> = objects
        .iter()
        .filter(|o| {
            dict_get_name(&o.dict, "Type").as_deref() == Some("Page")
        })
        .collect();
    let page = pages
        .get(page_index)
        .ok_or("pdf: no such page (no /Type /Page objects?)")?;
    let mediabox = {
        let crop = dict_get_numbers(&page.dict, "CropBox");
        if crop.len() >= 4 {
            crop
        } else {
            let media = dict_get_numbers(&page.dict, "MediaBox");
            if media.len() >= 4 {
                media
            } else {
                alloc::vec![0.0, 0.0, 612.0, 792.0]
            }
        }
    };
    // Round 35: MediaBox coordinates are bounded (finite
    // is enforced by dict_get_numbers; extremes overflowed
    // the page-size subtraction to inf and collapsed the
    // CTM to NaN), and the requested raster is capped per
    // side and in total pixels (u32::MAX x u32::MAX used
    // to overflow width*height and demand a huge alloc).
    let (x0, y0, x1, y1) = (mediabox[0], mediabox[1], mediabox[2], mediabox[3]);
    let (x0, y0, x1, y1) =
        if [x0, y0, x1, y1].iter().all(|v| v.abs() <= 1_000_000.0) {
            (x0, y0, x1, y1)
        } else {
            (0.0, 0.0, 612.0, 792.0)
        };
    let page_w = (x1 - x0).abs().max(1.0);
    let page_h = (y1 - y0).abs().max(1.0);
    let mut eff_w = max_w.clamp(1, MAX_RASTER_DIM);
    let mut eff_h = max_h.clamp(1, MAX_RASTER_DIM);
    let requested = (eff_w as u64).saturating_mul(eff_h as u64);
    if requested > MAX_RASTER_PIXELS as u64 {
        let shrink = crate::ai::math::sqrt_f32(
            MAX_RASTER_PIXELS as f32 / requested as f32,
        );
        eff_w = ((eff_w as f32 * shrink) as u32).clamp(1, MAX_RASTER_DIM);
        eff_h = ((eff_h as f32 * shrink) as u32).clamp(1, MAX_RASTER_DIM);
    }
    let scale = (eff_w as f32 / page_w).min(eff_h as f32 / page_h);
    let width = ((page_w * scale) as u32).clamp(1, eff_w);
    let mut height = ((page_h * scale) as u32).clamp(1, eff_h);
    // Belt and braces on the pixel cap after rounding.
    if (width as u64).saturating_mul(height as u64)
        > MAX_RASTER_PIXELS as u64
    {
        height = (MAX_RASTER_PIXELS / width as usize).max(1) as u32;
    }

    // Resources: page, else parent Pages node.
    let resources = dict_get_subdict(&page.dict, "Resources", &objects).or_else(|| {
        let parent_id = dict_get_ref(&page.dict, "Parent")?;
        let parent = obj_by_id(&objects, parent_id)?;
        dict_get_subdict(&parent.dict, "Resources", &objects)
    });
    let mut fonts: Vec<(String, PdfFont)> = Vec::new();
    let mut xobjects: Vec<(String, u32)> = Vec::new();
    if let Some(res) = &resources {
        if let Some(font_dict) = dict_get_subdict(res, "Font", &objects) {
            for (name, id) in dict_name_refs(&font_dict) {
                if let Some(obj) = obj_by_id(&objects, id) {
                    fonts.push((name, parse_font(obj, &objects)));
                }
            }
        }
        if let Some(xo_dict) = dict_get_subdict(res, "XObject", &objects) {
            xobjects = dict_name_refs(&xo_dict);
        }
    }

    // Contents: single ref or array of refs. Round 35:
    // the array path filtered the R tokens out and then
    // chunked numbers in threes, so only the first
    // stream ever rendered; refs are now parsed as
    // `id gen R` triples. Total content is capped, so
    // repeating one stream ref cannot grow it without
    // limit (contents repetition).
    let mut content: Vec<u8> = Vec::new();
    let append_stream = |content: &mut Vec<u8>, stream: &[u8]| {
        let room = MAX_CONTENT_BYTES.saturating_sub(content.len());
        let take = stream.len().min(room);
        content.extend_from_slice(&stream[..take]);
        if take > 0 && content.len() < MAX_CONTENT_BYTES {
            content.push(b'\n');
        }
    };
    if let Some(id) = dict_get_ref(&page.dict, "Contents") {
        if let Some(obj) = obj_by_id(&objects, id) {
            if let Some(stream) = &obj.stream {
                append_stream(&mut content, stream);
            }
        }
    } else if let Some(text) = dict_get_array_text(&page.dict, "Contents") {
        let toks: Vec<&str> = text
            .split(|c: char| is_delimiter(c as u8))
            .filter(|t| !t.is_empty())
            .collect();
        let mut refs = 0usize;
        let mut i = 0usize;
        while i + 2 < toks.len() && refs < MAX_CONTENTS_REFS {
            let parsed = (
                toks[i].parse::<u32>(),
                toks[i + 1].parse::<u32>(),
                toks[i + 2],
            );
            if let (Ok(id), Ok(_gen), "R") = parsed {
                refs += 1;
                if let Some(obj) = obj_by_id(&objects, id) {
                    if let Some(stream) = &obj.stream {
                        append_stream(&mut content, stream);
                    }
                }
                i += 3;
            } else {
                i += 1;
            }
            if content.len() >= MAX_CONTENT_BYTES {
                break;
            }
        }
    }
    if content.is_empty() {
        return Err("pdf: page has no decodable content stream");
    }

    let mut renderer = Renderer {
        width,
        height,
        pixels: alloc::vec![
            0xFFFFFFFF;
            (width as usize).saturating_mul(height as usize)
        ],
        stats: PdfRenderStats::default(),
        fonts,
        xobjects,
        work_remaining: MAX_WORK,
        interpret_bytes_remaining: MAX_INTERPRET_BYTES,
        operators_remaining: MAX_OPERATORS,
    };
    // PDF user space: origin bottom-left, y up. Device: y down.
    let page_ctm = Matrix {
        a: scale,
        b: 0.0,
        c: 0.0,
        d: -scale,
        e: -x0 * scale,
        f: height as f32 + y0 * scale,
    };
    interpret(&mut renderer, &objects, &content, page_ctm, 0);
    Ok(PdfRaster {
        width,
        height,
        pixels: renderer.pixels,
        stats: renderer.stats,
    })
}

/// Render page 0 to the framebuffer (vector rendering; the
/// caller falls back to text layout on Err).
pub fn render_page_to_framebuffer(data: &[u8]) -> Result<PdfRenderStats, &'static str> {
    let (fb_w, fb_h) = {
        let driver = crate::drivers::vesa::driver().lock();
        if !driver.is_initialized() {
            return Err("pdf: framebuffer not initialized");
        }
        let info = *driver.info();
        (info.width, info.height)
    };
    let raster = render_page(data, 0, fb_w, fb_h)?;
    let mut driver = crate::drivers::vesa::driver().lock();
    driver.begin_frame();
    driver.clear(if super::high_contrast() {
        0xFF000000
    } else {
        0xFF404040
    });
    // Saturating: a 0-size framebuffer renders a 1x1
    // raster, and fb - raster underflowed (round 35).
    let dx = (fb_w.saturating_sub(raster.width) / 2) as i32;
    let dy = (fb_h.saturating_sub(raster.height) / 2) as i32;
    driver.blit(&raster.pixels, dx.max(0) as u32, dy.max(0) as u32, raster.width, raster.height);
    driver.present();
    Ok(raster.stats)
}
