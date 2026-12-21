//! Regression audit harness, part 2 (round 27): lower-risk
//! real bugs merged to LenaOS from Rattle session-2 rounds
//! 9-25 (SESSION2-RESULTS.md) that had NO coverage in
//! tests/*.rs (incl. rattle_regression_audit_host_test.rs,
//! rattle_round24/26_host_test.rs, fonts_rtl/opus*/sbc/video
//! host tests) or kernel #[cfg(test)] modules at audit time
//! (21 Dec 2026). 38 groups; see numbered list in run_all.
//!
//! Extracted-logic harness: each fn mirrors the current
//! (fixed) kernel logic cited; it does not import kernel
//! modules (most need kernel shims). Basis for "would fail
//! pre-fix": pre-fix code used plain +/-/* (panic under
//! overflow-checks / wrap in release), truncating `as`
//! casts, unchecked slicing/indexing, or unbounded loops —
//! each check pins the fixed value/behaviour at the exact
//! boundary where pre-fix diverged.
//!
//! Jeff method: limit-1/limit/limit+1, ~3 seeded-random
//! in-range, 2 above, 2 below, storage-type extremes and
//! halfway points. Seed fixed (xorshift64*, 0x9E3779B9...).
//!
//! Run: rustc -O -C overflow-checks=on --edition 2021 \
//!   tests/rattle_regression_audit2_host_test.rs -o /tmp/audit2 && /tmp/audit2
//! Also: rustc --test -C overflow-checks=on --edition 2021 ...

use std::sync::atomic::{AtomicUsize, Ordering};
static N: AtomicUsize = AtomicUsize::new(0);
macro_rules! check {
    ($name:expr, $cond:expr) => {{
        N.fetch_add(1, Ordering::Relaxed);
        assert!($cond, "FAIL: {}", $name);
    }};
}
struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x >> 12; x ^= x << 25; x ^= x >> 27; self.0 = x;
        x.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }
    fn below(&mut self, n: u64) -> u64 { if n == 0 { 0 } else { self.next() % n } }
}
fn rng() -> Rng { Rng(0x9E37_79B9_7F4A_7C15) }

// 1. R9 platform/mod.rs:44-67 clipboard cap 64KiB, char-boundary
// truncation; clipboard_len min(cap) (was unbounded report).
fn clipboard_stored(text: &str) -> usize {
    let mut end = text.len().min(64 * 1024);
    while end > 0 && !text.is_char_boundary(end) { end -= 1; }
    end
}
fn clipboard_len(slot: usize) -> usize { slot.min(64 * 1024) }
// 2. R9 platform/mod.rs:95-97,195-197 Locale/KeyboardLayout
// next() modulo-first: (i % n + 1) % n (was (i+1)%n, overflow
// at type max / wrong for corrupt index >= n).
fn next_idx(i: u32, n: u32) -> u32 { (i % n + 1) % n }
// 3. R9 platform/mod.rs:689-704,779,797,858 ACPI u32_at/u64_at
// checked offsets (off+4 wrapped near usize::MAX) + table
// length caps DMAR 64KiB / FADT 1024 / DSDT 512KiB.
fn u32_at(b: &[u8], off: usize) -> u32 {
    if b.len() >= 4 && off <= b.len() - 4 {
        u32::from_le_bytes([b[off], b[off + 1], b[off + 2], b[off + 3]])
    } else { 0 }
}
fn u64_at(b: &[u8], off: usize) -> u64 {
    if b.len() >= 8 && off <= b.len() - 8 {
        u64::from_le_bytes(b[off..off + 8].try_into().unwrap())
    } else { 0 }
}
fn acpi_cap(len: u32, cap: usize) -> usize { (len as usize).min(cap) }
// 4. R11 hid_report.rs:193 hex entry wrapping_mul/add, <=6 digits
// (plain *16+ overflowed on 6-digit entry near u32 max path).
fn hid_hex(value: u32, d: u32, digits: u32) -> Option<(u32, u32)> {
    if digits < 6 { Some((value.wrapping_mul(16).wrapping_add(d), digits + 1)) } else { None }
}
// 5. R11 hid_report.rs:536-548 mouse i8 dx/dy via from_ne_bytes,
// saturating_add then clamp 0..=screen-1 (screen 0/1 safe).
fn mouse_axis(pos: i32, delta: u8, screen: i32) -> i32 {
    let d = i8::from_ne_bytes([delta]) as i32;
    pos.saturating_add(d).max(0).min(screen.saturating_sub(1))
}
// 6. R13 bidi.rs:297-320,491-496 saturating embedding levels
// (u8 level plain +1/+2 overflowed at 255; fonts_rtl covers
// visual order only, not level saturation).
fn bidi_even(cur: u8) -> u8 { cur.saturating_add(2) & !1 }
fn bidi_odd(cur: u8) -> u8 { cur.saturating_add(1) | 1 }
fn bidi_implicit(cur: u8, add: u8) -> u8 { cur.saturating_add(add) }
// 7. R13 tokenizer.rs:56-105 rd_u32 bounds, count caps 1M,
// token len <=1024 + pos+len, merge ids < n_tokens.
fn rd_u32(data: &[u8], pos: &mut usize) -> Option<u32> {
    if *pos + 4 > data.len() { return None; }
    let v = u32::from_le_bytes(data[*pos..*pos + 4].try_into().unwrap());
    *pos += 4; Some(v)
}
fn tok_counts_ok(n_tokens: u32, n_merges: u32) -> bool {
    n_tokens <= 1_000_000 && n_merges <= 1_000_000
}
fn tok_token_ok(len: usize, pos: usize, data_len: usize) -> bool {
    len <= 1024 && pos + len <= data_len
}
fn tok_merge_ok(a: u32, b: u32, out: u32, n: u32) -> bool { a < n && b < n && out < n }
// 8. R14 ntp.rs:24-26 nonce masked to 48 bits on the wire
// ((nonce>>16) as u32, (nonce as u32)<<16; audit covered waits).
fn ntp_nonce(nonce: u64) -> (u32, u32) { ((nonce >> 16) as u32, (nonce as u32) << 16) }
// 9. R14 opus_range.rs:302-343 bits(32) clears window instead
// of >>=32 (panic/wrap + stale bits); bits(0)=0, bits(>32) err.
fn bits_window(window: u32, n: u32) -> Option<(u32, u32)> {
    if n > 32 { return None; }
    if n == 0 { return Some((0, window)); }
    if n == 32 { return Some((window, 0)); }
    Some((window & ((1u32 << n) - 1), window >> n))
}
// 10. R16 opus.rs:161-208 config_info clamp config>31 to last
// CELT entry (was CELT_MS index panic); samples table pinned.
fn config_samples(config: u8) -> u32 {
    const SILK: [u32; 4] = [480, 960, 1920, 2880];
    const HYB: [u32; 2] = [480, 960];
    const CELT: [u32; 4] = [120, 240, 480, 960];
    match config {
        0..=3 => SILK[config as usize],
        4..=7 => SILK[(config - 4) as usize],
        8..=11 => SILK[(config - 8) as usize],
        12..=13 => HYB[(config - 12) as usize],
        14..=15 => HYB[(config - 14) as usize],
        16..=19 => CELT[(config - 16) as usize],
        20..=23 => CELT[(config - 20) as usize],
        24..=27 => CELT[(config - 24) as usize],
        28..=31 => CELT[(config - 28) as usize],
        _ => CELT[3],
    }
}
// 11. R16 opus.rs:146-153 frame_bytes saturating start+len,
// out-of-range index/frame -> empty (was slice panic).
fn frame_bytes<'a>(packet: &'a [u8], frames: &[(usize, usize)], count: usize, i: usize) -> &'a [u8] {
    if i >= count || i >= frames.len() { return &[]; }
    let (start, len) = frames[i];
    packet.get(start..start.saturating_add(len)).unwrap_or(&[])
}
// 12. R16 fs/mod.rs:360-367 strip_prefix mount match only on
// prefix; NEXT_FD wrapping_add (audit modelled checked inc;
// kernel wraps MAX->0, plain +1 panicked under overflow-checks).
fn fs_rel<'a>(path: &'a str, mount: &str) -> Option<&'a str> { path.strip_prefix(mount) }
fn next_fd_wrap(cur: u32) -> u32 { cur.wrapping_add(1) }
// 13. R17 ai/math.rs:91-99 exp NaN guard + +-80 bounds
// (audit covered sqrt/ln inf; exp(NaN) was garbage finite).
fn exp_guard(x: f32) -> f32 {
    if x != x { return x; }
    if x < -80.0 { return 0.0; }
    if x > 80.0 { return f32::INFINITY; }
    x.exp()
}
// 14. R17 ai/math.rs:162-189 ln(<=0)=-inf, subnormal scaled
// (audit covered inf/NaN only).
fn ln_guard2(x: f32) -> f32 {
    if x <= 0.0 { return f32::NEG_INFINITY; }
    if x != x { return x; }
    if x == f32::INFINITY { return f32::INFINITY; }
    x.ln()
}
// 15. R17 pcm.rs:144-152 decimate centre i64 (o*3 as i32
// wrapped negative past 2^31 frames, zeroing tail).
fn pcm_centre(o: usize) -> i64 { (o as i64) * 3 }
// 16. R17 pcm.rs:163-180 deinterleave channels.max(1),
// saturating channels*2 (0 frames on absurd count), i64 acc
// (i32 overflowed past ~65538 full-scale channels).
fn deinterleave_frames(bytes: usize, channels: usize) -> usize {
    bytes / channels.max(1).saturating_mul(2)
}
fn deinterleave_avg(acc: i64, channels: usize) -> i16 { (acc / channels.max(1) as i64) as i16 }
// 17. R17 sbc.rs:281-310 encode blocks/subbands=0 -> no frames
// (unbounded drain), short frame zero-padded via get().unwrap_or(0)
// (sbc_host_test covers normal 16-block encode only).
fn sbc_frame_samples(blocks: u8, subbands: u8, ch: usize) -> usize {
    blocks as usize * subbands as usize * ch
}
fn sbc_pad(pcm: &[i16], i: usize, ch: usize, c: usize) -> i16 {
    pcm.get(i * ch + c).copied().unwrap_or(0)
}
// 18. R18 ai/eval.rs:92-100,121-246 saturating counters/latency,
// grounding in 0..=1 (empty terms/passage -> 0).
fn sat_inc(v: usize) -> usize { v.saturating_add(1) }
fn latency(now: u64, t0: u64) -> u64 { now.saturating_sub(t0) }
fn grounding(hit: usize, terms: usize) -> f32 {
    if terms == 0 { 0.0 } else { hit as f32 / terms as f32 }
}
// 19. R18 bundle2/mod.rs:40-103 hex capacity saturating_mul(2);
// b64 encode len%4==0, decode chunk<2 rejected, '=' stops.
fn hex_cap(len: usize) -> usize { len.saturating_mul(2) }
fn b64_enc_len(len: usize) -> usize { len.div_ceil(3) * 4 }
fn b64_chunk_ok(chunk_len: usize) -> bool { chunk_len >= 2 }
// 20. R18 graphics/mod.rs:118-149 fill_rect/draw_rect i64 clip
// (w=u32::MAX cast negative i32, drew nothing / huge loop).
fn fill_clip(x: i32, w: u32, width: u32) -> (i64, i64) {
    ((x as i64).max(0), (x as i64 + w as i64).min(width as i64))
}
fn draw_rect_dx(x: i32, w: u32, width: u32) -> (i64, i64) {
    let (x, w) = (x as i64, w as i64);
    ((-x).max(0), w.min(width as i64 - x))
}
// 21. R18 graphics/mod.rs:155-213 line/circle i64, counted
// steps max(dx,dy)/radius, negative radius rejected
// ((x1-x0).abs() panicked at i32::MIN endpoints).
fn line_steps(x0: i32, y0: i32, x1: i32, y1: i32) -> i64 {
    let dx = (x1 as i64 - x0 as i64).abs();
    let dy = (y1 as i64 - y0 as i64).abs();
    dx.max(dy)
}
fn circle_ok(radius: i32) -> bool { radius >= 0 }
// 22. R18 graphics/mod.rs:215-230,458-477 fill_circle i64 r*r
// (i32 overflow >46340, -radius panic at i32::MIN), counted
// integer_sqrt_i64 (n<=0 -> 0).
fn integer_sqrt_i64(n: i64) -> i64 {
    if n <= 0 { return 0; }
    let n = n as u64;
    let mut x = n;
    let mut y = (x + 1) / 2;
    for _ in 0..64 {
        if y >= x { break; }
        x = y; y = (x + n / x) / 2;
    }
    x as i64
}
fn fill_circle_dx(radius: i32, dy: i64) -> i64 {
    let r = radius as i64;
    integer_sqrt_i64(r * r - dy * dy)
}
// 23. R18 graphics/mod.rs:232-241 blit i64 offsets clipped by
// set_pixel_i64 bounds (x+sx overflowed i32 at edge origins).
fn blit_pixel_ok(x: i32, sx: u32, y: i32, sy: u32, w: u32, h: u32) -> bool {
    let (px, py) = (x as i64 + sx as i64, y as i64 + sy as i64);
    px >= 0 && py >= 0 && px < w as i64 && py < h as i64
}
// 24. R19 testing/mod.rs:589-609 hex_eq odd-length / length
// mismatch / invalid nibble rejected (audit: hex_bytes only).
fn hex_eq(bytes: &[u8], hex: &str) -> bool {
    if hex.len() % 2 != 0 || bytes.len() != hex.len() / 2 { return false; }
    let hb = hex.as_bytes();
    let nib = |c: u8| -> u8 {
        match c { b'0'..=b'9' => c - b'0', b'a'..=b'f' => c - b'a' + 10, _ => 0xff }
    };
    bytes.iter().enumerate().all(|(i, &byte)| {
        nib(hb[i * 2]) == (byte >> 4) && nib(hb[i * 2 + 1]) == (byte & 0x0f)
    })
}
// 25. R20 gguf.rs:114-124,246-253 n_elements/size_bytes/total
// saturating (plain mul/add wrapped crafted dims to small).
fn n_elements(dims: &[u64]) -> u64 { dims.iter().fold(1u64, |a, &d| a.saturating_mul(d)) }
fn tensor_bytes(elems: u64, block_elems: u64, block_bytes: u64) -> u64 {
    elems.div_ceil(block_elems).saturating_mul(block_bytes)
}
fn total_bytes(sizes: &[u64]) -> u64 { sizes.iter().fold(0u64, |a, &s| a.saturating_add(s)) }
// 26. R20 gguf.rs:539-613 stored_bytes saturating + cap,
// alignment 0->32, checked div_ceil*alignment.
fn stored_ok(stored: u64, add: u64, cap: u64) -> bool { stored.saturating_add(add) <= cap }
fn data_offset(pos: u64, alignment: u64) -> Option<u64> {
    let a = if alignment == 0 { 32 } else { alignment };
    pos.div_ceil(a).checked_mul(a)
}
// 27. R20 ota/mod.rs:322-413 saturating total/trailing/next_log,
// checked hr.pos+size vs signed_len (audit: chunk min only).
fn ota_total(total: u64, size: u64) -> u64 { total.saturating_add(size) }
fn ota_truncated(pos: u64, size: u64, signed_len: u64) -> bool {
    pos.checked_add(size).map_or(true, |end| end > signed_len)
}
fn ota_trailing(signed_len: u64, pos: u64) -> u64 { signed_len.saturating_sub(pos) }
fn ota_next_log(v: u64) -> u64 { v.saturating_add(16 * 1024 * 1024) }
// 28. R18 ai/stream.rs:260,321-322 saturating off/pages
// (audit: checked cache end only).
fn stream_off(off: usize, n: usize, len: usize) -> usize { off.saturating_add(n).min(len) }
fn stream_pages(pages: u64) -> u64 { pages.saturating_add(1) }
// 29. R20 webm.rs:460-560 Xiph lace saturating sum, n_laces
// cap 256, used>remaining rejected (EBML prev: round24 test).
fn xiph_size(bytes: &[u8]) -> usize { bytes.iter().fold(0usize, |a, &b| a.saturating_add(b as usize)) }
fn lace_ok(n_laces: usize, used: usize, remaining: usize) -> bool {
    n_laces <= 256 && used <= remaining
}
fn lace_used(sizes: &[usize]) -> usize { sizes.iter().fold(0usize, |a, &s| a.saturating_add(s)) }
// 30. R20 webm.rs:401-452 width/height/channels clamp u32::MAX
// (was wrapping cast), cluster/scale clamp i64::MAX +
// saturating mul (audit: saturating add only).
fn dim_clamp(v: u64) -> u32 { v.min(u32::MAX as u64) as u32 }
fn ts_ms(cluster: u64, rel: i64, scale: u64) -> i64 {
    let units = (cluster.min(i64::MAX as u64) as i64).saturating_add(rel);
    units.saturating_mul(scale.min(i64::MAX as u64) as i64) / 1_000_000
}
// 31. R20 webm.rs:273-318,588 uint/float/text range clamps
// (start/end min len, end>=start, uint <=8 bytes),
// audio_frames saturating_add.
fn range_clamp(start: usize, end: usize, len: usize) -> (usize, usize) {
    let s = start.min(len);
    (s, end.min(len).max(s))
}
fn uint_bytes(start: usize, end: usize, len: usize) -> usize {
    let (s, e) = range_clamp(start, end, len);
    e.min(s.saturating_add(8)) - s
}
fn audio_frames(v: u64) -> u64 { v.saturating_add(1) }
// 32. R20 appstore.rs:77-116 valid_entry id<=32/file<=12/sha==64
// hex, parse_catalog cap 256 entries (audit: digest min only).
fn valid_entry(id: &str, file: &str, sha: &str) -> bool {
    !id.is_empty() && id.len() <= 32
        && id.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        && file.len() <= 12 && file.to_ascii_uppercase().ends_with(".HTM")
        && file.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'_' || b == b'-')
        && !file.contains("..")
        && sha.len() == 64 && sha.bytes().all(|b| b.is_ascii_hexdigit())
}
fn catalog_accept(current: usize) -> bool { current < 256 }
// 33. R25 websocket.rs:255-298 handshake accept/upgrade/
// connection all required, duplicate accept rejected
// (audit: 101 line/CRLF/subprotocol only).
fn ws_handshake_ok(accept: bool, upgrade: bool, connection: bool, dup_accept: bool) -> bool {
    accept && upgrade && connection && !dup_accept
}
fn ws_upgrade_ok(v: &str) -> bool { v.eq_ignore_ascii_case("websocket") }
fn ws_connection_ok(v: &str) -> bool { v.to_ascii_lowercase().contains("upgrade") }
// 34. R25 websocket.rs:478-640 poll partial-frame returns None
// (was hang), <=1024 frames/poll, frag cap 16MiB, parse_frame
// masked/RSV/len>16MiB/control-fragmented-or->125 rejected.
fn ws_poll_progress(before: usize, after: usize) -> bool { after > before }
fn ws_frame_ok(masked: bool, rsv: u8, len: u64, opcode: u8, fin: bool) -> bool {
    if masked || rsv != 0 || len > 16 * 1024 * 1024 { return false; }
    if opcode >= 8 && (!fin || len > 125) { return false; }
    true
}
fn ws_frag_ok(len: usize) -> bool { len <= 16 * 1024 * 1024 }
// 35. R25 websocket.rs:432-476 close/send state: send after
// close/done errors, close once, reason truncated 123,
// code 1005 sends no payload.
fn ws_send_ok(close_sent: bool, done: bool) -> bool { !close_sent && !done }
fn ws_close_payload_len(code: u16, reason_len: usize) -> usize {
    if code == 1005 { 0 } else { 2 + reason_len.min(123) }
}
// 36. R25 websocket.rs:303-365 read_head cap 64KiB + saturating
// deadline, write_raw lying n clamped to remaining
// (audit: generic poll/drain caps only).
fn ws_head_ok(rx_len: usize) -> bool { rx_len <= 64 * 1024 }
fn ws_sent(sent: usize, n: usize, total: usize) -> usize {
    sent.saturating_add(n.min(total - sent.min(total)))
}
// 37. R25 wallpaper.rs:296-303,410-420 scale_cover guards
// (dims 1..=16384, area cap, src len) + fallback step
// saturating_add(8) (audit: canvas area generic only).
fn scale_cover_ok(sw: u32, sh: u32, dw: u32, dh: u32, src_len: u64) -> bool {
    sw != 0 && sh != 0 && dw != 0 && dh != 0
        && sw <= 16384 && sh <= 16384 && dw <= 16384 && dh <= 16384
        && (sw as u64) * (sh as u64) <= 8192 * 8192
        && (dw as u64) * (dh as u64) <= 8192 * 8192
        && src_len >= (sw as u64) * (sh as u64)
}
fn wall_step(x: u32) -> u32 { x.saturating_add(8) }
// 38. R18 knowledge.rs:180-192 query_terms cap 12, term len>=3,
// dedup (cap-12 boundary 11/12/13; ai-eval grounding input).
fn query_terms(query: &str) -> Vec<String> {
    let mut terms: Vec<String> = Vec::new();
    for raw in query.split(|c: char| !c.is_alphanumeric()) {
        let t = raw.to_lowercase();
        if t.len() >= 3 && !terms.contains(&t) { terms.push(t); }
        if terms.len() >= 12 { break; }
    }
    terms
}

fn run_all() {
    let mut r = rng();
    // 1 clipboard
    check!("clipboard cap", clipboard_len(65537) == 65536 && clipboard_len(65536) == 65536 && clipboard_len(usize::MAX) == 65536);
    check!("clipboard stored ascii", clipboard_stored("hello") == 5 && clipboard_stored("") == 0);
    let big = "a".repeat(65537);
    check!("clipboard stored trunc", clipboard_stored(&big) == 65536);
    let mut uni = "a".repeat(65535); uni.push('é'); // 2 bytes straddling cap
    check!("clipboard char boundary", clipboard_stored(&uni) == 65535);
    for _ in 0..3 { let n = r.below(70000) as usize; check!("clipboard seeded", clipboard_len(n) == n.min(65536)); }
    // 2 next modulo-first
    check!("locale next wrap", next_idx(13, 14) == 0 && next_idx(12, 14) == 13 && next_idx(0, 14) == 1);
    check!("locale next corrupt", next_idx(14, 14) == 1 && next_idx(u32::MAX, 14) == (u32::MAX % 14 + 1) % 14);
    check!("layout next wrap", next_idx(4, 5) == 0 && next_idx(5, 5) == 1 && next_idx(u32::MAX, 5) == (u32::MAX % 5 + 1) % 5);
    for _ in 0..3 { let i = r.below(14) as u32; check!("next seeded", next_idx(i, 14) == (i + 1) % 14); }
    // 3 ACPI
    let buf = [1u8, 0, 0, 0, 2, 0, 0, 0];
    check!("acpi u32_at", u32_at(&buf, 0) == 1 && u32_at(&buf, 4) == 2 && u32_at(&buf, 5) == 0);
    check!("acpi u32_at MAX off", u32_at(&buf, usize::MAX) == 0 && u32_at(&buf, usize::MAX - 3) == 0);
    check!("acpi u64_at", u64_at(&buf, 0) == 0x0000_0002_0000_0001 && u64_at(&buf, 1) == 0 && u64_at(&buf, usize::MAX) == 0);
    check!("acpi caps", acpi_cap(u32::MAX, 64 * 1024) == 65536 && acpi_cap(u32::MAX, 1024) == 1024 && acpi_cap(36, 512 * 1024) == 36);
    for _ in 0..3 { let o = r.below(12) as usize; check!("acpi seeded", (o <= 4) == (u32_at(&buf, o) != 0 || o == 1)); }
    // 4 hid hex
    check!("hid hex digits", hid_hex(0xABCDE, 0xF, 5) == Some((0xABCDEF, 6)) && hid_hex(0xABCDEF, 1, 6).is_none());
    check!("hid hex wrap", hid_hex(u32::MAX, 15, 0) == Some((u32::MAX.wrapping_mul(16).wrapping_add(15), 1)));
    check!("hid hex zero", hid_hex(0, 0, 0) == Some((0, 1)));
    // 5 hid mouse
    check!("mouse clamp hi", mouse_axis(1279, 127, 1280) == 1279 && mouse_axis(0, 10, 1280) == 10);
    check!("mouse clamp lo", mouse_axis(0, (-128i8) as u8, 1280) == 0 && mouse_axis(5, (-10i8) as u8, 1280) == 0);
    // Degenerate screen=0 (unreachable via set_screen_dimensions
    // >0 guard): saturating_sub gives -1 ceiling, pinned as-is.
    check!("mouse screen 0/1", mouse_axis(100, 127, 0) == -1 && mouse_axis(100, 127, 1) == 0);
    check!("mouse saturate", mouse_axis(i32::MAX, 127, i32::MAX) == i32::MAX - 1);
    for _ in 0..3 { let p = r.below(1280) as i32; check!("mouse seeded", mouse_axis(p, 0, 1280) == p); }
    // 6 bidi levels
    check!("bidi even sat", bidi_even(254) == 254 && bidi_even(255) == 254 && bidi_even(0) == 2);
    check!("bidi odd sat", bidi_odd(254) == 255 && bidi_odd(255) == 255 && bidi_odd(0) == 1);
    check!("bidi implicit sat", bidi_implicit(255, 2) == 255 && bidi_implicit(253, 2) == 255 && bidi_implicit(0, 1) == 1);
    for _ in 0..3 { let l = r.below(250) as u8; check!("bidi seeded", bidi_implicit(l, 2) == l + 2); }
    // 7 tokenizer
    let data = [0x54u8, 0x4F, 0x4B, 0x54, 1, 0, 0]; // "TOKT" LE
    let mut pos = 0usize;
    check!("tok rd_u32", rd_u32(&data, &mut pos) == Some(0x544B4F54) && pos == 4);
    check!("tok rd_u32 trunc", rd_u32(&data, &mut pos).is_none());
    check!("tok counts", tok_counts_ok(1_000_000, 1_000_000) && !tok_counts_ok(1_000_001, 0) && !tok_counts_ok(0, u32::MAX));
    check!("tok token len", tok_token_ok(1024, 0, 1024) && !tok_token_ok(1025, 0, 4096) && !tok_token_ok(10, 95, 100));
    check!("tok merge ids", tok_merge_ok(0, 1, 2, 3) && !tok_merge_ok(3, 0, 0, 3) && !tok_merge_ok(0, 0, u32::MAX, 3));
    // 8 ntp nonce
    check!("ntp nonce 48", ntp_nonce(u64::MAX) == (0xFFFF_FFFF, 0xFFFF_0000));
    check!("ntp nonce zero", ntp_nonce(0) == (0, 0));
    check!("ntp nonce halfway", ntp_nonce(1u64 << 47) == (0x8000_0000, 0));
    for _ in 0..3 { let v = r.next(); let (hi, lo) = ntp_nonce(v);
        check!("ntp seeded", ((hi as u64) << 16) | ((lo >> 16) as u64) == v & ((1u64 << 48) - 1)); }
    // 9 opus bits window
    check!("bits32 clear", bits_window(0xDEAD_BEEF, 32) == Some((0xDEAD_BEEF, 0)));
    check!("bits0/33", bits_window(0xFF, 0) == Some((0, 0xFF)) && bits_window(0xFF, 33).is_none());
    check!("bits partial", bits_window(0xFF, 4) == Some((0xF, 0xF)) && bits_window(u32::MAX, 31) == Some((0x7FFF_FFFF, 1)));
    for _ in 0..3 { let w = r.next() as u32; let n = 1 + r.below(31) as u32;
        check!("bits seeded", bits_window(w, n) == Some((w & ((1u32 << n) - 1), w >> n))); }
    // 10/11 opus config/frame_bytes
    check!("opus config bounds", config_samples(0) == 480 && config_samples(31) == 960 && config_samples(3) == 2880);
    check!("opus config clamp", config_samples(32) == 960 && config_samples(255) == 960 && config_samples(128) == 960);
    for _ in 0..3 { let c = r.below(32) as u8; check!("opus config seeded", config_samples(c) > 0); }
    let pkt = [9u8, 8, 7, 6];
    check!("opus frame_bytes", frame_bytes(&pkt, &[(1, 2)], 1, 0) == &[8, 7]);
    check!("opus frame_bytes oor", frame_bytes(&pkt, &[(1, 2)], 1, 1).is_empty() && frame_bytes(&pkt, &[(usize::MAX - 1, 10)], 1, 0).is_empty());
    check!("opus frame_bytes trunc", frame_bytes(&pkt, &[(2, 99)], 1, 0).is_empty());
    // 12 fs
    check!("fs strip_prefix", fs_rel("/mnt/file", "/mnt") == Some("/file") && fs_rel("/other", "/mnt").is_none());
    check!("fs next_fd wrap", next_fd_wrap(u32::MAX) == 0 && next_fd_wrap(u32::MAX - 1) == u32::MAX && next_fd_wrap(3) == 4);
    // 13/14 ai-math exp/ln
    check!("exp nan/inf", exp_guard(f32::NAN).is_nan() && exp_guard(f32::INFINITY) == f32::INFINITY);
    check!("exp bounds", exp_guard(-81.0) == 0.0 && exp_guard(81.0) == f32::INFINITY && (exp_guard(0.0) - 1.0).abs() < 1e-6);
    check!("exp halfway", exp_guard(-40.0) > 0.0 && exp_guard(40.0).is_finite());
    check!("ln zero/neg", ln_guard2(0.0) == f32::NEG_INFINITY && ln_guard2(-1.0) == f32::NEG_INFINITY);
    check!("ln subnormal", ln_guard2(1e-42).is_finite() && ln_guard2(f32::MIN_POSITIVE).is_finite());
    for _ in 0..3 { let x = 0.5 + r.below(100) as f32 / 10.0; check!("ln seeded", (ln_guard2(x) - x.ln()).abs() < 1e-5); }
    // 15/16 pcm
    check!("pcm centre i64", pcm_centre(1usize << 31) == 3i64 << 31 && pcm_centre(0) == 0);
    check!("pcm centre halfway", pcm_centre(1usize << 40) == 3i64 << 40 && pcm_centre(715827883) > i32::MAX as i64);
    check!("deinterleave frames", deinterleave_frames(100, 2) == 25 && deinterleave_frames(100, 0) == 50);
    check!("deinterleave absurd ch", deinterleave_frames(100, usize::MAX) == 0 && deinterleave_frames(100, usize::MAX / 2 + 1) == 0);
    check!("deinterleave i64 acc", deinterleave_avg(32767i64 * 70000, 70000) == 32767 && deinterleave_avg(-32768i64 * 70000, 70000) == -32768);
    for _ in 0..3 { let ch = 1 + r.below(8) as usize; check!("deinterleave seeded", deinterleave_frames(ch * 20, ch) == 10); }
    // 17 sbc encode guards
    check!("sbc zero blocks", sbc_frame_samples(0, 8, 2) == 0 && sbc_frame_samples(16, 0, 2) == 0 && sbc_frame_samples(16, 8, 2) == 256);
    check!("sbc short pad", sbc_pad(&[1, 2, 3], 0, 2, 1) == 2 && sbc_pad(&[1, 2, 3], 127, 2, 1) == 0 && sbc_pad(&[], 0, 1, 0) == 0);
    // 18 ai-eval
    check!("eval sat counters", sat_inc(usize::MAX) == usize::MAX && sat_inc(0) == 1);
    check!("eval latency", latency(10, 20) == 0 && latency(u64::MAX, 0) == u64::MAX);
    check!("eval grounding", grounding(0, 0) == 0.0 && grounding(3, 4) == 0.75 && grounding(4, 4) == 1.0);
    // 19 bundle2 hex/b64
    check!("hex cap sat", hex_cap(usize::MAX) == usize::MAX && hex_cap(10) == 20 && hex_cap(usize::MAX / 2 + 1) == usize::MAX);
    check!("b64 len mod4", b64_enc_len(0) == 0 && b64_enc_len(1) == 4 && b64_enc_len(3) == 4 && b64_enc_len(4) == 8);
    check!("b64 chunk", !b64_chunk_ok(0) && !b64_chunk_ok(1) && b64_chunk_ok(2) && b64_chunk_ok(4));
    for _ in 0..3 { let n = r.below(1000) as usize; check!("b64 seeded", b64_enc_len(n) % 4 == 0); }
    // 20 graphics rect clip
    check!("fill_rect huge w", fill_clip(0, u32::MAX, 1280) == (0, 1280) && fill_clip(-10, 20, 1280) == (0, 10));
    check!("fill_rect offscreen", fill_clip(2000, 100, 1280) == (2000, 1280) && fill_clip(i32::MIN, u32::MAX, 1280).0 == 0);
    check!("draw_rect clip", draw_rect_dx(-5, u32::MAX, 1280) == (5, 1285) && draw_rect_dx(0, 100, 1280) == (0, 100));
    // 21 line/circle
    check!("line steps MIN", line_steps(i32::MIN, 0, i32::MAX, 0) == 4294967295 && line_steps(0, 0, 3, 4) == 4);
    check!("circle radius", !circle_ok(-1) && !circle_ok(i32::MIN) && circle_ok(0) && circle_ok(i32::MAX));
    // 22 fill_circle/isqrt
    check!("isqrt bounds", integer_sqrt_i64(0) == 0 && integer_sqrt_i64(-5) == 0 && integer_sqrt_i64(1) == 1 && integer_sqrt_i64(15) == 3 && integer_sqrt_i64(16) == 4);
    check!("isqrt large", integer_sqrt_i64(i64::MAX) == 3037000499);
    check!("fill_circle r>46340", fill_circle_dx(100000, 0) == 100000 && fill_circle_dx(46341, 0) == 46341);
    for _ in 0..3 { let v = r.below(1 << 40); let s = integer_sqrt_i64(v as i64);
        check!("isqrt seeded", s * s <= v as i64 && (s + 1) * (s + 1) > v as i64); }
    // 23 blit
    check!("blit clip", blit_pixel_ok(0, 0, 0, 0, 1280, 800) && !blit_pixel_ok(i32::MAX, u32::MAX, 0, 0, 1280, 800));
    check!("blit negative", !blit_pixel_ok(-1, 0, 0, 0, 1280, 800) && blit_pixel_ok(-1, 1, -1, 1, 1280, 800));
    // 24 hex_eq
    check!("hex_eq ok", hex_eq(&[0xAB, 0x01], "ab01") && hex_eq(&[], ""));
    check!("hex_eq odd/len", !hex_eq(&[0xAB], "ab0") && !hex_eq(&[0xAB], "ab01") && !hex_eq(&[0xAB, 0x01], "ab"));
    check!("hex_eq invalid", !hex_eq(&[0xAB], "zz") && !hex_eq(&[0xAB], "AB"));
    // 25/26 gguf
    check!("gguf n_elements sat", n_elements(&[u64::MAX, 2]) == u64::MAX && n_elements(&[3, 4]) == 12 && n_elements(&[]) == 1);
    check!("gguf tensor bytes sat", tensor_bytes(u64::MAX, 1, 2) == u64::MAX && tensor_bytes(100, 32, 18) == 72);
    check!("gguf total sat", total_bytes(&[u64::MAX, 1]) == u64::MAX && total_bytes(&[1, 2, 3]) == 6);
    check!("gguf stored cap", stored_ok(90, 10, 100) && !stored_ok(90, 11, 100) && !stored_ok(u64::MAX, 1, 100));
    check!("gguf alignment", data_offset(100, 0) == Some(128) && data_offset(128, 32) == Some(128) && data_offset(129, 32) == Some(160));
    check!("gguf alignment overflow", data_offset(u64::MAX, 1u64 << 63).is_none() && data_offset(0, u64::MAX) == Some(0) && data_offset(u64::MAX, u64::MAX) == Some(u64::MAX));
    // 27 ota
    check!("ota total sat", ota_total(u64::MAX, 1) == u64::MAX && ota_total(10, 5) == 15);
    check!("ota truncated", ota_truncated(90, 11, 100) && !ota_truncated(90, 10, 100) && ota_truncated(u64::MAX - 1, 10, u64::MAX));
    check!("ota trailing/next_log", ota_trailing(100, 110) == 0 && ota_next_log(u64::MAX) == u64::MAX);
    // 28 ai-stream
    check!("stream off sat", stream_off(usize::MAX, 10, 100) == 100 && stream_off(90, 20, 100) == 100 && stream_off(10, 5, 100) == 15);
    check!("stream pages sat", stream_pages(u64::MAX) == u64::MAX && stream_pages(0) == 1);
    // 29 webm lace
    check!("xiph sum", xiph_size(&[255, 255, 10]) == 520 && xiph_size(&[]) == 0);
    check!("lace cap/used", lace_ok(256, 10, 10) && !lace_ok(257, 0, 10) && !lace_ok(2, 11, 10));
    check!("lace used sat", lace_used(&[usize::MAX, 1]) == usize::MAX && lace_used(&[3, 4]) == 7);
    // 30 webm dims/ts
    check!("webm dim clamp", dim_clamp(u64::MAX) == u32::MAX && dim_clamp(1920) == 1920 && dim_clamp(u32::MAX as u64 + 1) == u32::MAX);
    check!("webm ts scale sat", ts_ms(u64::MAX, 0, u64::MAX) == i64::MAX / 1_000_000);
    check!("webm ts normal", ts_ms(1000, 500, 1_000_000) == 1500 && ts_ms(0, -500, 1_000_000) == -500);
    // 31 webm ranges/audio
    check!("webm range clamp", range_clamp(5, 3, 10) == (5, 5) && range_clamp(usize::MAX, usize::MAX, 10) == (10, 10));
    check!("webm uint bytes", uint_bytes(0, 100, 100) == 8 && uint_bytes(0, 4, 100) == 4 && uint_bytes(usize::MAX, usize::MAX, 10) == 0);
    check!("webm audio_frames sat", audio_frames(u64::MAX) == u64::MAX && audio_frames(0) == 1);
    // 32 appstore
    let sha = "a".repeat(64);
    check!("appstore valid", valid_entry("my-app1", "APP.HTM", &sha));
    check!("appstore id bounds", !valid_entry("", "APP.HTM", &sha) && !valid_entry(&"a".repeat(33), "APP.HTM", &sha) && valid_entry(&"a".repeat(32), "APP.HTM", &sha));
    check!("appstore file/sha", !valid_entry("app", "..HTM", &sha) && !valid_entry("app", "APP.HTM", &"a".repeat(63)) && !valid_entry("app", "APP.HTM", &"z".repeat(64)));
    check!("appstore catalog cap", catalog_accept(255) && !catalog_accept(256) && !catalog_accept(usize::MAX));
    // 33 ws handshake
    check!("ws handshake all", ws_handshake_ok(true, true, true, false));
    check!("ws handshake missing", !ws_handshake_ok(false, true, true, false) && !ws_handshake_ok(true, false, true, false) && !ws_handshake_ok(true, true, false, false));
    check!("ws dup accept", !ws_handshake_ok(true, true, true, true));
    check!("ws upgrade/connection", ws_upgrade_ok("WebSocket") && !ws_upgrade_ok("h2c") && ws_connection_ok("keep-alive, Upgrade") && !ws_connection_ok("close"));
    // 34 ws poll/frame
    check!("ws partial no hang", !ws_poll_progress(10, 10) && ws_poll_progress(10, 11) && !ws_poll_progress(10, 9));
    check!("ws frame ok", ws_frame_ok(false, 0, 125, 9, true) && ws_frame_ok(false, 0, 16 * 1024 * 1024, 2, true));
    check!("ws frame reject", !ws_frame_ok(true, 0, 1, 1, true) && !ws_frame_ok(false, 0x40, 1, 1, true)
        && !ws_frame_ok(false, 0, 16 * 1024 * 1024 + 1, 2, true) && !ws_frame_ok(false, 0, 126, 9, true)
        && !ws_frame_ok(false, 0, 1, 8, false));
    check!("ws frag cap", ws_frag_ok(16 * 1024 * 1024) && !ws_frag_ok(16 * 1024 * 1024 + 1));
    // 35 ws close/send
    check!("ws send state", ws_send_ok(false, false) && !ws_send_ok(true, false) && !ws_send_ok(false, true));
    check!("ws close payload", ws_close_payload_len(1005, 200) == 0 && ws_close_payload_len(1000, 200) == 125 && ws_close_payload_len(1000, 0) == 2);
    // 36 ws head/write
    check!("ws head cap", ws_head_ok(64 * 1024) && !ws_head_ok(64 * 1024 + 1) && !ws_head_ok(usize::MAX));
    check!("ws lying send clamp", ws_sent(90, 1000, 100) == 100 && ws_sent(0, usize::MAX, 100) == 100 && ws_sent(50, 10, 100) == 60);
    // 37 wallpaper
    check!("scale_cover ok", scale_cover_ok(1920, 1080, 1280, 800, 1920 * 1080));
    check!("scale_cover reject", !scale_cover_ok(0, 10, 10, 10, 0) && !scale_cover_ok(16385, 10, 10, 10, u64::MAX)
        && !scale_cover_ok(65536, 65536, 10, 10, u64::MAX) && !scale_cover_ok(100, 100, 10, 10, 9999));
    check!("wallpaper step sat", wall_step(u32::MAX) == u32::MAX && wall_step(u32::MAX - 8) == u32::MAX && wall_step(0) == 8);
    // 38 query_terms
    check!("query_terms cap12", query_terms("aaa bbb ccc ddd eee fff ggg hhh iii jjj kkk lll mmm").len() == 12);
    check!("query_terms 11", query_terms("aaa bbb ccc ddd eee fff ggg hhh iii jjj kkk").len() == 11);
    check!("query_terms dedup/short", query_terms("the cat cat a bb cccc") == vec!["the", "cat", "cccc"]);
    for _ in 0..3 { let n = 1 + r.below(20) as usize;
        let q = (0..n).map(|i| format!("term{:02}", i)).collect::<Vec<_>>().join(" ");
        check!("query_terms seeded", query_terms(&q).len() == n.min(12)); }
    println!("rattle_regression_audit2: {} checks PASS (38 groups)", N.load(Ordering::Relaxed));
}
fn main() { run_all(); }
#[cfg(test)]
mod tests { #[test] fn audit2() { super::run_all(); } }
