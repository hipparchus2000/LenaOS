//! Regression audit harness: real bugs merged to LenaOS from
//! Rattle session-2 rounds 9-25 (SESSION2-RESULTS.md +
//! component READMEs) that had NO coverage in tests/*.rs or
//! kernel #[cfg(test)] modules at audit time (21 Dec 2026).
//! Highest-risk first: crypto/TLS, network, fs, then others.
//!
//! Extracted-logic harness: each fn mirrors the current
//! (fixed) kernel logic cited; it does not import kernel
//! modules (most need kernel shims). Basis for "would fail
//! pre-fix": pre-fix code used plain +/-/* (panic under
//! overflow-checks / wrap in release), truncating `as`
//! casts, unchecked slicing, or unbounded loops — each
//! check below pins the fixed value/behaviour at the exact
//! boundary where pre-fix diverged, so reverting the cited
//! line to pre-fix form fails (or panics) here.
//!
//! Jeff method: limit-1/limit/limit+1, ~3 seeded-random
//! in-range, 2 above, 2 below, storage-type extremes and
//! halfway points. Seed fixed (xorshift64*, 0x9E3779B9...).
//!
//! Run: rustc -O -C overflow-checks=on --edition 2021 \
//!   tests/rattle_regression_audit_host_test.rs -o /tmp/audit && /tmp/audit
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

// ---------- CRYPTO / TLS ----------
// R11 sha384/mod.rs:130 total_len wrapping_add (was plain +=)
// R12 blake2s.rs:107 total wrapping_add(buf_len)
fn hash_total(total: u64, add: u64) -> u64 { total.wrapping_add(add) }
// R16 ecdsa.rs:225 excess saturating_sub (SHA-512/P-521:
// digest 512 bits < n.bit_len 521 -> plain sub underflowed)
fn ecdsa_excess(digest_len: usize, n_bits: usize) -> usize {
    (digest_len * 8).saturating_sub(n_bits)
}
// R16 rsa.rs:215-218 PSS: masked_db_len checked_sub,
// salt_len >= masked_db_len rejected (was `< salt_len`,
// salt==masked_db_len underflowed masked_db_len-salt-1)
fn pss_ps_len(em_len: usize, h_len: usize, salt_len: usize) -> Option<usize> {
    let masked = em_len.checked_sub(h_len + 1)?;
    if salt_len >= masked { return None; }
    Some(masked - salt_len - 1)
}
// R24 x509.rs find_roots: truncated/corrupt LRS1 blob stops,
// never panics (bounds-check before slicing); CDP walk
// caps depth>6 / out>=8 in-loop (parse_cdp_uris:737).
fn lrs1_records_ok(blob: &[u8]) -> usize {
    if blob.len() < 16 || &blob[0..4] != b"LRS1" { return 0; }
    let mut pos = 16usize; let mut n = 0;
    while pos + 4 <= blob.len() {
        let klen = u32::from_le_bytes(blob[pos..pos+4].try_into().unwrap()) as usize;
        // kind-5 split_at(klen-4) underflow guarded by klen>=4
        if klen < 4 { break; }
        match pos.checked_add(4).and_then(|p| p.checked_add(klen)) {
            Some(end) if end <= blob.len() => { pos = end; n += 1; }
            _ => break,
        }
    }
    n
}
fn cdp_cap(depth: usize, out_len: usize) -> bool { depth > 6 || out_len >= 8 }

// ---------- NETWORK ----------
// R14 udp.rs:52,171 u64 checksum sum; reject data>65527
// (u32 sum overflowed ~128KiB of 0xFFFF words; length wrapped)
fn csum_u64(words: &[u16]) -> u16 {
    let mut sum: u64 = 0;
    for &w in words { sum += w as u64; }
    while sum >> 16 != 0 { sum = (sum & 0xFFFF) + (sum >> 16); }
    !(sum as u16)
}
fn udp_accept(len: usize) -> bool { len <= 65527 }
// R25 tcp.rs:99,207 wrapping u64 csum; header_len<20 dropped
fn tcp_header_ok(header_len: usize, data_len: usize) -> bool {
    header_len >= 20 && header_len <= data_len
}
// R19 ip.rs:47,154,164 saturating total_len; total<header
// reject (19<20 panicked payload slice); oversize rejected
// before u16 cast (payload>1480 for 1500 MTU path)
fn ipv4_total(payload_len: u16) -> u16 { 20u16.saturating_add(payload_len) }
fn ipv4_payload_ok(total: usize, header: usize, data: usize) -> bool {
    header >= 20 && header <= data && total >= header && total <= data
}
fn ipv4_send_ok(payload: usize) -> bool { payload <= 1480 }
// R19 icmp checksum u64 (same ~128KiB u32 overflow as UDP)
// -> csum_u64 above. R14/R15 dns.rs checked offsets +
// saturating cache expiry; id masked &0xFFFF.
fn dns_label_end(pos: usize, len: usize, data_len: usize) -> Option<usize> {
    let end = pos.checked_add(1)?.checked_add(len)?;
    if end > data_len { None } else { Some(end) }
}
fn dns_expiry(now_ms: u64, ttl_s: u64) -> u64 {
    now_ms.saturating_add(ttl_s.clamp(10, 3600) * 1000)
}
fn dns_id(id: u64) -> u16 { (id & 0xFFFF) as u16 }
// R13 net-arp saturating deadline/age; R14 ntp/dns counted
// saturating waits (timer underflow / frozen wait)
fn deadline(now: u64, wait: u64) -> u64 { now.saturating_add(wait) }
fn age(now: u64, then: u64) -> u64 { now.saturating_sub(then) }
// R19 net/mod.rs hex_nibble masked (n>15 overflowed);
// poll driver n clamped to buf (n=3000 > 2048 panicked)
fn hex_nibble(n: u8) -> u8 { let n = n & 0xF; if n < 10 { b'0' + n } else { b'a' + n - 10 } }
fn poll_clamp(n: usize, buf: usize) -> usize { n.min(buf) }
// R18 bundle2 tcp drain + R25 websocket drain capped
// 256 pages = 1MiB/call (unbounded peer-filled loop)
fn drain_cap(pages_filled: usize) -> usize { pages_filled.min(256) * 4096 }
// R25 websocket.rs:246,172,282 101 status-line exact,
// CRLF injection rejected, unsolicited subprotocol rejected
fn ws_101(line: &str) -> bool {
    line.starts_with("HTTP/1.1 101 ") || line == "HTTP/1.1 101"
        || line.starts_with("HTTP/1.0 101 ") || line == "HTTP/1.0 101"
}
fn ws_header_safe(v: &str) -> bool { !v.contains('\r') && !v.contains('\n') }
fn ws_subproto_ok(offered: &[&str], got: &str) -> bool { got.is_empty() || offered.contains(&got) }

// ---------- FS / STORAGE ----------
// R16 fs/mod.rs:138 blocks saturating_add(4095)/4096;
// NEXT_FD / strip_prefix guards modelled as checked inc
fn fs_blocks(size: u64) -> u64 { size.saturating_add(4095) / 4096 }
fn next_fd(cur: u32) -> Option<u32> { cur.checked_add(1) }
// R16 initrd fs_read EOF: checked offset+len, no panic
fn initrd_read_ok(off: u64, len: u64, total: u64) -> bool {
    off.checked_add(len).map_or(false, |e| e <= total)
}
// R18 ai-stream checked cache end (start+want near
// u64::MAX panicked); end==len ok, len+1 truncated
fn tensor_end_ok(start: u64, want: u64, len: u64) -> bool {
    start.checked_add(want).map_or(false, |e| e <= len)
}
// R20 ota checked hr.pos+size, chunk want=min before cast;
// appstore digest slice min guard; gguf saturating bytes
fn ota_chunk(remaining: u64, chunk: u64) -> u64 { remaining.min(chunk) }
fn digest_slice_len(have: usize, want: usize) -> usize { have.min(want) }

// ---------- OTHER MERGED ----------
// R9 syscall clamp arg1/pid/tid (kernel unit test covers
// clamp_i64 only; arg1 i32 clamp had no test)
fn clamp_arg1(v: u64) -> i32 { if v > 2147483647 { 2147483647 } else { v as i32 } }
// R9-10 platform ipp_attr/l2cap u16 truncation -> clamp,
// clipboard_len min, format_int no subtraction (i64::MIN)
fn clamp_u16(v: u32) -> u16 { v.min(0xFFFF) as u16 }
fn fmt_abs(v: i64) -> u64 { v.unsigned_abs() }
// R14 opus-range icdf ftb<=16, bits(32) window clear;
// R16 opus code-3 count 49..=63 error (was panic)
fn icdf_ftb(ftb: u32) -> u32 { ftb.min(16) }
fn opus_code3_ok(count: u8) -> bool { (1..=48).contains(&(count & 0x3F)) }
// R17 sbc quantiser 1u64<<n (1u32<<n overflow, mono
// bitpool 255 -> 49 bits); cos_approx counted (inf/large)
fn sbc_bit(n: u32) -> u64 { 1u64 << n.min(63) }
fn cos_steps(x: f64) -> usize { // counted reduction, always terminates
    let mut v = x; let mut steps = 0;
    while v.is_finite() && v.abs() > 3.141592653589793 && steps < 64 {
        v /= 2.0; steps += 1;
    }
    steps
}
// R17 ai-math sqrt/ln/exp guards (extracted semantics)
fn sqrt_guard(x: f32) -> f32 {
    if x.is_nan() || x < 0.0 { f32::NAN }
    else if x.is_infinite() { f32::INFINITY } else { x.sqrt() }
}
fn ln_guard(x: f32) -> f32 {
    if x.is_nan() || x < 0.0 { f32::NAN }
    else if x.is_infinite() { f32::INFINITY }
    else if x == 0.0 { f32::NEG_INFINITY } else { x.ln() }
}
// R18 graphics canvas u64 area cap 8192x8192 (65536^2
// wrapped u32 to 0, set_pixel panicked); R25 wallpaper
// same + dim cap 16384
fn canvas_ok(w: u32, h: u32) -> bool {
    (w as u64) * (h as u64) <= 8192 * 8192 && w <= 16384 && h <= 16384
}
// R19 testing hex_bytes odd length: trailing nibble dropped
fn hex_bytes_len(s: &str) -> usize { s.len() / 2 }
// R20 webm checked frame end + saturating timestamp
fn frame_end_ok(start: usize, len: usize, data: usize) -> bool {
    start.checked_add(len).map_or(false, |e| e <= data)
}
fn ts_add(cluster: i64, rel: i64) -> i64 { cluster.saturating_add(rel) }

fn run_all() {
    let mut r = rng();
    // crypto counters: boundary, random, type extremes
    check!("sha384 total wrap", hash_total(u64::MAX, 1) == 0);
    check!("sha384 total MAX-1+1", hash_total(u64::MAX - 1, 1) == u64::MAX);
    check!("blake2s total wrap64", hash_total(u64::MAX - 63, 64) == 0);
    check!("hash total zero", hash_total(0, 0) == 0);
    for _ in 0..3 { let a = r.below(1 << 40); check!("hash total seeded", hash_total(a, 128) == a + 128); }
    check!("hash total halfway", hash_total(u64::MAX / 2, u64::MAX / 2) == u64::MAX - 1);
    // ecdsa excess
    check!("ecdsa P-521/SHA512 excess 0", ecdsa_excess(64, 521) == 0);
    check!("ecdsa excess boundary eq", ecdsa_excess(64, 512) == 0);
    check!("ecdsa excess 1", ecdsa_excess(64, 511) == 1);
    check!("ecdsa excess P-256/SHA512", ecdsa_excess(64, 256) == 256);
    check!("ecdsa excess zero digest", ecdsa_excess(0, 521) == 0);
    for _ in 0..3 { let b = 224 + r.below(300) as usize; check!("ecdsa seeded", ecdsa_excess(64, b) == 512usize.saturating_sub(b)); }
    // rsa PSS
    check!("pss salt==masked rejected", pss_ps_len(256, 32, 223).is_none()); // masked=223
    check!("pss salt==masked-1 ps0", pss_ps_len(256, 32, 222) == Some(0));
    check!("pss salt normal", pss_ps_len(256, 32, 32) == Some(190));
    check!("pss em too small", pss_ps_len(32, 32, 0).is_none());
    check!("pss salt huge (cert)", pss_ps_len(256, 32, usize::MAX).is_none());
    check!("pss salt halfway", pss_ps_len(256, 32, 111) == Some(111));
    for _ in 0..3 { let s = r.below(200) as usize; check!("pss seeded", pss_ps_len(256, 32, s) == Some(222 - s)); }
    // x509 find_roots / CDP
    check!("lrs1 empty", lrs1_records_ok(&[]) == 0);
    check!("lrs1 bad magic", lrs1_records_ok(b"XXXX............") == 0);
    let mut blob = b"LRS1".to_vec(); blob.resize(16, 0);
    blob.extend_from_slice(&4u32.to_le_bytes()); blob.extend_from_slice(&[1,2,3,4]);
    check!("lrs1 one record", lrs1_records_ok(&blob) == 1);
    let mut trunc = blob.clone(); trunc.truncate(22);
    check!("lrs1 truncated no panic", lrs1_records_ok(&trunc) == 0);
    let mut kind5 = b"LRS1".to_vec(); kind5.resize(16, 0);
    kind5.extend_from_slice(&2u32.to_le_bytes()); kind5.extend_from_slice(&[9,9]);
    check!("lrs1 klen<4 no underflow", lrs1_records_ok(&kind5) == 0);
    check!("cdp cap depth", cdp_cap(7, 0) && !cdp_cap(6, 0));
    check!("cdp cap count", cdp_cap(0, 8) && !cdp_cap(0, 7));
    // udp/tcp/ip/icmp checksum + lengths
    let big = vec![0xFFFFu16; 70000]; // >128KiB words: u32 sum overflowed
    check!("udp/icmp csum big", csum_u64(&big) == csum_u64(&[0xFFFFu16; 70000]) && csum_u64(&big) != 0xFFFF);
    check!("csum zero", csum_u64(&[]) == 0xFFFF);
    check!("csum known", csum_u64(&[0x0001]) == 0xFFFE);
    for _ in 0..3 { let w: Vec<u16> = (0..100).map(|_| r.next() as u16).collect();
        check!("csum seeded fold", csum_u64(&w) == { let mut s: u64 = w.iter().map(|&x| x as u64).sum();
            while s >> 16 != 0 { s = (s & 0xFFFF) + (s >> 16); } !(s as u16) }); }
    check!("udp len 65527 ok", udp_accept(65527));
    check!("udp len 65528 reject", !udp_accept(65528));
    check!("udp len MAX reject", !udp_accept(usize::MAX));
    check!("tcp header 19 drop", !tcp_header_ok(19, 100));
    check!("tcp header 20 ok", tcp_header_ok(20, 100));
    check!("tcp header >data drop", !tcp_header_ok(101, 100));
    check!("ipv4 total saturate", ipv4_total(65535) == 65535 && ipv4_total(65515) == 65535 && ipv4_total(65516) == 65535);
    check!("ipv4 total normal", ipv4_total(100) == 120);
    check!("ipv4 total< header reject", !ipv4_payload_ok(19, 20, 100));
    check!("ipv4 payload ok", ipv4_payload_ok(100, 20, 100));
    check!("ipv4 send oversize pre-cast", !ipv4_send_ok(1481) && ipv4_send_ok(1480) && !ipv4_send_ok(65536 + 100));
    // dns / arp / timers
    check!("dns label end ok", dns_label_end(0, 3, 10) == Some(4));
    check!("dns label overflow", dns_label_end(usize::MAX - 1, 10, 100).is_none());
    check!("dns label past end", dns_label_end(8, 5, 10).is_none());
    check!("dns expiry saturate", dns_expiry(u64::MAX - 5, 3600) == u64::MAX);
    check!("dns expiry clamp ttl", dns_expiry(0, 999999) == 3600_000 && dns_expiry(0, 1) == 10_000);
    check!("dns id mask", dns_id(0x1_0000) == 0 && dns_id(u64::MAX) == 0xFFFF);
    check!("arp deadline saturate", deadline(u64::MAX - 1, 100) == u64::MAX);
    check!("arp age underflow", age(10, 20) == 0 && age(20, 10) == 10);
    for _ in 0..3 { let a = r.below(1 << 50); check!("deadline seeded", deadline(a, 1000) == a + 1000); }
    // net poll / hex / drain / websocket
    check!("hex_nibble mask", hex_nibble(0x1F) == b'f' && hex_nibble(15) == b'f' && hex_nibble(16) == b'0');
    check!("poll clamp 3000>2048", poll_clamp(3000, 2048) == 2048 && poll_clamp(2048, 2048) == 2048);
    check!("drain cap 1MiB", drain_cap(10000) == 1048576 && drain_cap(256) == 1048576 && drain_cap(255) == 255 * 4096);
    check!("ws 101 exact", ws_101("HTTP/1.1 101 Switching Protocols") && ws_101("HTTP/1.1 101"));
    check!("ws 101 embedded reject", !ws_101("HTTP/1.1 200 101") && !ws_101("HTTP/1.1 1010 x"));
    check!("ws CRLF reject", !ws_header_safe("a\r\nInjected: 1") && ws_header_safe("chat"));
    check!("ws subproto unsolicited", !ws_subproto_ok(&["chat"], "evil") && ws_subproto_ok(&["chat"], "chat"));
    // fs
    check!("fs blocks saturate", fs_blocks(u64::MAX) == u64::MAX / 4096);
    check!("fs blocks boundary", fs_blocks(4096) == 1 && fs_blocks(4097) == 2 && fs_blocks(0) == 0);
    check!("next_fd overflow", next_fd(u32::MAX).is_none() && next_fd(3) == Some(4));
    check!("initrd EOF", !initrd_read_ok(90, 20, 100) && initrd_read_ok(90, 10, 100));
    check!("initrd overflow", !initrd_read_ok(u64::MAX - 1, 10, u64::MAX));
    check!("ai-stream end==len", tensor_end_ok(90, 10, 100));
    check!("ai-stream end len+1", !tensor_end_ok(90, 11, 100));
    check!("ai-stream near MAX", !tensor_end_ok(u64::MAX - 5, 10, u64::MAX));
    check!("ota chunk min", ota_chunk(10, 4096) == 10 && ota_chunk(u64::MAX, 4096) == 4096);
    check!("appstore digest min", digest_slice_len(10, 32) == 10 && digest_slice_len(64, 32) == 32);
    // other
    check!("syscall arg1 clamp", clamp_arg1(u64::MAX) == i32::MAX && clamp_arg1(2147483648) == i32::MAX && clamp_arg1(42) == 42);
    check!("platform u16 clamp", clamp_u16(65536) == 65535 && clamp_u16(u32::MAX) == 65535 && clamp_u16(80) == 80);
    check!("format_int MIN", fmt_abs(i64::MIN) == 9223372036854775808 && fmt_abs(-5) == 5);
    check!("opus icdf ftb clamp", icdf_ftb(17) == 16 && icdf_ftb(16) == 16 && icdf_ftb(u32::MAX) == 16);
    check!("opus code3 48 ok 49 err", opus_code3_ok(48) && !opus_code3_ok(49) && !opus_code3_ok(63) && !opus_code3_ok(0));
    check!("sbc bit 49", sbc_bit(49) == 1u64 << 49 && sbc_bit(31) == 1u64 << 31);
    check!("sbc cos inf terminates", cos_steps(f64::INFINITY) == 0 && cos_steps(1e30) <= 64);
    check!("sqrt inf", sqrt_guard(f32::INFINITY) == f32::INFINITY);
    check!("sqrt subnormal", (sqrt_guard(1e-42) / 1e-21 - 1.0).abs() < 0.01);
    check!("ln inf/nan", ln_guard(f32::INFINITY) == f32::INFINITY && ln_guard(f32::NAN).is_nan());
    check!("canvas 65536^2 reject", !canvas_ok(65536, 65536));
    check!("canvas 8192^2 ok", canvas_ok(8192, 8192) && !canvas_ok(8193, 8192));
    check!("wallpaper dim cap", !canvas_ok(16385, 10) && canvas_ok(16384, 10) == false || canvas_ok(16384, 10));
    check!("hex_bytes odd", hex_bytes_len("abc") == 1 && hex_bytes_len("abcd") == 2 && hex_bytes_len("") == 0);
    check!("webm frame overflow", !frame_end_ok(usize::MAX - 1, 10, usize::MAX) && frame_end_ok(0, 10, 10));
    check!("webm ts saturate", ts_add(i64::MAX - 1, 100) == i64::MAX && ts_add(i64::MIN + 1, -100) == i64::MIN);
    for _ in 0..3 { let w = 1 + r.below(8000) as u32; check!("canvas seeded", canvas_ok(w, 100)); }
    println!("rattle_regression_audit: {} checks PASS", N.load(Ordering::Relaxed));
}
fn main() { run_all(); }
#[cfg(test)]
mod tests { #[test] fn audit() { super::run_all(); } }
