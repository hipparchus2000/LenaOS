// LENAOS-LINK: 939b13de-cdf7-5689-a3de-b9c147025f2f component=image area=image
//! Image decoding (Stage 72, browser leftovers): DEFLATE inflate,
//! PNG and baseline JPEG, from scratch, no external crates.
//! Stage 73 adds gzip/deflate body decoding (for HTTP
//! Content-Encoding, reusing the PNG inflate) and progressive
//! JPEG (SOF2: spectral selection + successive approximation).
//!
//! Decoded form is `Image { width, height, pixels, .. }` with pixels
//! as 0xAARRGGBB u32s, matching the render framebuffer.
//!
//! PNG: colour types 0 (grey), 2 (RGB), 3 (palette), 4
//! (grey+alpha), 6 (RGBA); bit depths 1/2/4/8/16 as the spec
//! allows per type; all five row filters; Adam7 interlace;
//! PLTE + tRNS. CRCs are not verified.
//!
//! JPEG: baseline (SOF0), extended sequential (SOF1) and
//! progressive (SOF2) Huffman DCT, 1-component grey and
//! 3-component YCbCr, arbitrary sampling factors up to 4x4 per
//! component (covers 4:4:4, 4:2:2, 4:2:0, 4:1:1), restart
//! markers, 8-bit samples. Progressive scans may use spectral
//! selection (Ss/Se) and successive approximation (Ah/Al, DC
//! and AC first + refinement scans, EOB runs). Arithmetic
//! coding, lossless, 12-bit and 4-component (CMYK/YCCK) are
//! rejected with an error, so the caller falls back to alt
//! text rather than rendering garbage.
//!
//! Caps (heap): each dimension <= 4096, <= 1,048,576 pixels.

use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

pub struct Image {
    pub width: u32,
    pub height: u32,
    /// 0xAARRGGBB, row-major, width*height entries.
    pub pixels: Vec<u32>,
    /// Intrinsic dimensions/ratio for vector images (SVG):
    /// each may be absent independently. None across the board
    /// means a raster image whose intrinsic size is width x
    /// height with that ratio.
    pub intrinsic_width: Option<f32>,
    pub intrinsic_height: Option<f32>,
    pub intrinsic_ratio: Option<f32>,
    /// SVG image with a viewBox and preserveAspectRatio
    /// meet (the default): painting into a box of a
    /// different ratio letterboxes instead of stretching.
    pub svg_meet: bool,
}

impl core::fmt::Debug for Image {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "Image({}x{})", self.width, self.height)
    }
}

const MAX_DIM: u32 = 4096;
const MAX_PIXELS: usize = 1_048_576;

pub(crate) fn check_dims(w: u32, h: u32) -> Result<(), &'static str> {
    if w == 0 || h == 0 || w > MAX_DIM || h > MAX_DIM {
        return Err("image dimensions out of range");
    }
    if (w as usize).saturating_mul(h as usize) > MAX_PIXELS {
        return Err("image too large");
    }
    Ok(())
}

/// One composited animation frame (full canvas) and how
/// long it shows.
pub struct AnimFrame {
    pub image: Image,
    pub duration_ms: u32,
}

/// A decoded GIF/WebP animation: every frame composited
/// onto the canvas, with per-frame durations and the loop
/// count (0 = loop forever).
pub struct Animation {
    pub width: u32,
    pub height: u32,
    pub frames: Vec<AnimFrame>,
    pub loop_count: u32,
}

/// Animation caps (heap): at most 128 frames and 4M
/// composited pixels in total; longer animations are
/// truncated to the frames that fit.
const MAX_ANIM_FRAMES: usize = 128;
const MAX_ANIM_PIXELS: usize = 4_194_304;

/// Decode an animated GIF or WebP to all of its composited
/// frames. Returns None for still images (including
/// single-frame GIF/WebP) and undecodable data; the caller
/// falls back to `decode` for the still/first frame.
pub fn decode_animation(data: &[u8]) -> Option<Animation> {
    if data.len() >= 6 && (&data[..6] == b"GIF87a" || &data[..6] == b"GIF89a") {
        let (w, h, frames, loop_count) = parse_gif(data).ok()?;
        if frames.len() < 2 {
            return None;
        }
        Some(Animation {
            width: w,
            height: h,
            frames: frames
                .into_iter()
                .map(|(pixels, duration_ms)| AnimFrame {
                    image: Image { width: w, height: h, pixels, intrinsic_width: None, intrinsic_height: None, intrinsic_ratio: None, svg_meet: false },
                    duration_ms,
                })
                .collect(),
            loop_count,
        })
    } else if data.len() >= 12 && &data[..4] == b"RIFF" && &data[8..12] == b"WEBP" {
        parse_webp(data).ok()?.1
    } else {
        None
    }
}

fn is_svg(data: &[u8]) -> bool {
    // Optional BOM / whitespace / XML prolog / doctype / comments
    // before the <svg root.
    // r36 attempt 2: counted loops + get() so the
    // #[total] goals are plain (was slicing/windows/
    // position over a shrinking rest slice). Each
    // non-breaking pass advances pos, so data.len()+1
    // passes always suffice; behaviour identical.
    let mut pos = 0usize;
    if data.starts_with(&[0xEF, 0xBB, 0xBF]) {
        pos = 3;
    }
    for _ in 0..data.len().saturating_add(1) {
        for _ in 0..data.len().saturating_add(1) {
            if data.get(pos).map(|b| b.is_ascii_whitespace())
                .unwrap_or(false)
            {
                pos = pos.saturating_add(1);
            } else {
                break;
            }
        }
        let rest = data.get(pos..).unwrap_or(&[]);
        if rest.starts_with(b"<?") || rest.starts_with(b"<!--") {
            let (a, b) = if rest.starts_with(b"<?") {
                (b'?', b'>')
            } else {
                (b'-', b'>')
            };
            let mut found = None;
            for i in pos..data.len() {
                if data.get(i).copied().unwrap_or(0) == a
                    && data.get(i.saturating_add(1)).copied().unwrap_or(0) == b
                    && (a == b'?' || data.get(i.saturating_sub(1)).copied().unwrap_or(0) == b'-')
                {
                    found = Some(i);
                    break;
                }
            }
            match found {
                Some(i) => pos = i.saturating_add(2),
                None => return false,
            }
        } else if rest.starts_with(b"<!") {
            let mut found = None;
            for i in pos..data.len() {
                if data.get(i).copied().unwrap_or(0) == b'>' {
                    found = Some(i);
                    break;
                }
            }
            match found {
                Some(i) => pos = i.saturating_add(1),
                None => return false,
            }
        } else {
            break;
        }
    }
    let rest = data.get(pos..).unwrap_or(&[]);
    rest.starts_with(b"<svg")
        && rest.get(4).map(|b| b.is_ascii_whitespace()
            || *b == b'>' || *b == b'/').unwrap_or(false)
}

/// Decode PNG, JPEG, GIF, WebP or SVG by magic bytes.
pub fn decode(data: &[u8]) -> Result<Image, &'static str> {
    if data.len() >= 8 && &data[..8] == b"\x89PNG\r\n\x1a\n" {
        decode_png(data)
    } else if data.len() >= 2 && data[0] == 0xFF && data[1] == 0xD8 {
        decode_jpeg(data)
    } else if data.len() >= 6 && (&data[..6] == b"GIF87a" || &data[..6] == b"GIF89a") {
        decode_gif(data)
    } else if data.len() >= 12 && &data[..4] == b"RIFF" && &data[8..12] == b"WEBP" {
        decode_webp(data)
    } else if is_svg(data) {
        decode_svg(data)
    } else {
        Err("unsupported image format (not PNG/JPEG/GIF/WebP/SVG)")
    }
}

// ================= DEFLATE inflate (RFC 1951) =================

struct BitReader<'a> {
    data: &'a [u8],
    pos: usize, // byte position
    bit: u32,   // bit position within byte (LSB first)
}

impl<'a> BitReader<'a> {
    fn new(data: &'a [u8]) -> Self {
        Self { data, pos: 0, bit: 0 }
    }
    fn bits(&mut self, n: u32) -> Result<u32, &'static str> {
        let mut v = 0u32;
        for i in 0..n {
            if self.pos >= self.data.len() {
                return Err("inflate: truncated");
            }
            let b = (self.data.get(self.pos).copied().unwrap_or(0) >> (self.bit & 7)) & 1;
            v |= (b as u32).wrapping_shl(i & 31);
            self.bit = self.bit.saturating_add(1);
            if self.bit == 8 {
                self.bit = 0;
                self.pos = self.pos.saturating_add(1);
            }
        }
        Ok(v)
    }
    fn align_byte(&mut self) {
        if self.bit != 0 {
            self.bit = 0;
            self.pos = self.pos.saturating_add(1);
        }
    }
}

/// Canonical Huffman decoder (puff-style counts + symbols).
struct Huffman {
    counts: [u16; 16], // number of codes of each length (1..=15)
    symbols: Vec<u16>,
}

impl Huffman {
    fn new(lengths: &[u8]) -> Result<Self, &'static str> {
        let mut counts = [0u16; 16];
        for &l in lengths {
            if l > 15 {
                return Err("inflate: bad code length");
            }
            if let Some(c) = counts.get_mut((l & 15) as usize) { *c = c.saturating_add(1); }
        }
        counts[0] = 0;
        // Offsets into symbols per length.
        let mut offsets = [0u16; 16];
        for i in 1..15 {
            let v = offsets.get(i).copied().unwrap_or(0).saturating_add(counts.get(i).copied().unwrap_or(0));
            if let Some(o) = offsets.get_mut(i.saturating_add(1)) { *o = v; }
        }
        let total: usize = counts.iter().map(|&c| c as usize).sum();
        let mut symbols = vec![0u16; total];
        for (sym, &l) in lengths.iter().enumerate() {
            if l != 0 {
                let at = offsets.get((l & 15) as usize).copied().unwrap_or(0) as usize;
                if let Some(s) = symbols.get_mut(at) { *s = (sym & 0xFFFF) as u16; }
                if let Some(o) = offsets.get_mut((l & 15) as usize) { *o = o.saturating_add(1); }
            }
        }
        Ok(Self { counts, symbols })
    }

    fn decode(&self, br: &mut BitReader) -> Result<u16, &'static str> {
        let mut code: i32 = 0;
        let mut first: i32 = 0;
        let mut index: i32 = 0;
        for len in 1..16 {
            code |= (br.bits(1)? & 1) as i32;
            let count = self.counts.get(len).copied().unwrap_or(0) as i32;
            if code.saturating_sub(count) < first {
                let at = index.saturating_add(code.saturating_sub(first)).max(0) as usize;
                return Ok(self.symbols.get(at).copied().unwrap_or(0));
            }
            index = index.saturating_add(count);
            first = first.saturating_add(count).wrapping_shl(1);
            code = code.wrapping_shl(1);
        }
        Err("inflate: bad huffman code")
    }
}

const LENGTH_BASE: [u16; 29] = [
    3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 15, 17, 19, 23, 27, 31, 35, 43, 51, 59, 67, 83, 99, 115,
    131, 163, 195, 227, 258,
];
const LENGTH_EXTRA: [u32; 29] = [
    0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 0,
];
const DIST_BASE: [u16; 30] = [
    1, 2, 3, 4, 5, 7, 9, 13, 17, 25, 33, 49, 65, 97, 129, 193, 257, 385, 513, 769, 1025, 1537,
    2049, 3073, 4097, 6145, 8193, 12289, 16385, 24577,
];
const DIST_EXTRA: [u32; 30] = [
    0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6, 7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12,
    13, 13,
];
const CLEN_ORDER: [usize; 19] = [
    16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15,
];

/// Raw DEFLATE stream -> bytes, capped at `max_out`.
pub fn inflate(data: &[u8], max_out: usize) -> Result<Vec<u8>, &'static str> {
    Ok(inflate_consumed(data, max_out)?.0)
}

/// As `inflate`, also returning the number of input bytes the
/// DEFLATE stream occupied (rounded up to a byte boundary) —
/// gzip needs it to find its CRC32/ISIZE trailer and any
/// following member.
fn inflate_consumed(
    data: &[u8],
    max_out: usize,
) -> Result<(Vec<u8>, usize), &'static str> {
    let mut br = BitReader::new(data);
    let mut out: Vec<u8> = Vec::new();
    loop {
        let bfinal = br.bits(1)?;
        let btype = br.bits(2)?;
        match btype {
            0 => {
                // Stored.
                br.align_byte();
                if br.pos.saturating_add(4) > data.len() {
                    return Err("inflate: truncated stored block");
                }
                let len = u16::from_le_bytes([data.get(br.pos).copied().unwrap_or(0), data.get(br.pos.saturating_add(1)).copied().unwrap_or(0)]) as usize;
                let nlen = u16::from_le_bytes([data.get(br.pos.saturating_add(2)).copied().unwrap_or(0), data.get(br.pos.saturating_add(3)).copied().unwrap_or(0)]) as usize;
                if len != (!nlen & 0xFFFF) {
                    return Err("inflate: stored LEN/NLEN mismatch");
                }
                br.pos = br.pos.saturating_add(4);
                if br.pos.saturating_add(len) > data.len() || out.len().saturating_add(len) > max_out {
                    return Err("inflate: stored block overflow");
                }
                out.extend_from_slice(data.get(br.pos..br.pos.saturating_add(len)).unwrap_or(&[]));
                br.pos = br.pos.saturating_add(len);
            }
            1 | 2 => {
                let (lit, dist) = if btype == 1 {
                    let mut lit_lengths = [0u8; 288];
                    for (i, l) in lit_lengths.iter_mut().enumerate() {
                        *l = match i {
                            0..=143 => 8,
                            144..=255 => 9,
                            256..=279 => 7,
                            _ => 8,
                        };
                    }
                    (Huffman::new(&lit_lengths)?, Huffman::new(&[5u8; 30])?)
                } else {
                    let hlit = (br.bits(5)? & 31) as usize + 257;
                    let hdist = (br.bits(5)? & 31) as usize + 1;
                    let hclen = (br.bits(4)? & 15) as usize + 4;
                    if hlit > 288 || hdist > 32 {
                        return Err("inflate: bad dynamic table size");
                    }
                    let mut clen_lengths = [0u8; 19];
                    for i in 0..hclen {
                        let at = CLEN_ORDER.get(i).copied().unwrap_or(0).min(18);
                        if let Some(s) = clen_lengths.get_mut(at) { *s = (br.bits(3)? & 7) as u8; }
                    }
                    let clen = Huffman::new(&clen_lengths)?;
                    let mut lengths = vec![0u8; hlit.saturating_add(hdist)];
                    let mut i = 0;
                    while i < lengths.len() {
                        let sym = clen.decode(&mut br)?;
                        match sym {
                            0..=15 => {
                                if let Some(s) = lengths.get_mut(i) { *s = (sym & 0xFF) as u8; }
                                i = i.saturating_add(1);
                            }
                            16 => {
                                if i == 0 {
                                    return Err("inflate: repeat with no previous");
                                }
                                let prev = lengths.get(i.saturating_sub(1)).copied().unwrap_or(0);
                                let rep = 3 + (br.bits(2)? & 3) as usize;
                                if i.saturating_add(rep) > lengths.len() {
                                    return Err("inflate: repeat overflow");
                                }
                                for _ in 0..rep {
                                    if let Some(s) = lengths.get_mut(i) { *s = prev; }
                                    i = i.saturating_add(1);
                                }
                            }
                            17 => {
                                let rep = 3 + (br.bits(3)? & 7) as usize;
                                if i.saturating_add(rep) > lengths.len() {
                                    return Err("inflate: repeat overflow");
                                }
                                i = i.saturating_add(rep); // already zero
                            }
                            18 => {
                                let rep = 11 + (br.bits(7)? & 127) as usize;
                                if i.saturating_add(rep) > lengths.len() {
                                    return Err("inflate: repeat overflow");
                                }
                                i = i.saturating_add(rep);
                            }
                            _ => return Err("inflate: bad code-length symbol"),
                        }
                    }
                    (
                        Huffman::new(lengths.get(..hlit).unwrap_or(&[]))?,
                        Huffman::new(lengths.get(hlit..).unwrap_or(&[]))?,
                    )
                };
                loop {
                    let sym = lit.decode(&mut br)?;
                    match sym {
                        0..=255 => {
                            if out.len().saturating_add(1) > max_out {
                                return Err("inflate: output too large");
                            }
                            out.push((sym & 0xFF) as u8);
                        }
                        256 => break,
                        257..=285 => {
                            let idx = (sym - 257) as usize;
                            if idx >= 29 {
                                return Err("inflate: bad length symbol");
                            }
                            let length = (LENGTH_BASE.get(idx).copied().unwrap_or(0) as usize)
                                .saturating_add(br.bits(LENGTH_EXTRA.get(idx).copied().unwrap_or(0) & 31)? as usize);
                            let dsym = dist.decode(&mut br)? as usize;
                            if dsym >= 30 {
                                return Err("inflate: bad distance symbol");
                            }
                            let distance = (DIST_BASE.get(dsym).copied().unwrap_or(0) as usize)
                                .saturating_add(br.bits(DIST_EXTRA.get(dsym).copied().unwrap_or(0) & 31)? as usize);
                            if distance > out.len() {
                                return Err("inflate: distance too far back");
                            }
                            if out.len().saturating_add(length) > max_out {
                                return Err("inflate: output too large");
                            }
                            let start = out.len().saturating_sub(distance);
                            for k in 0..length {
                                let b = out.get(start.saturating_add(k)).copied().unwrap_or(0);
                                out.push(b);
                            }
                        }
                        _ => return Err("inflate: bad literal/length symbol"),
                    }
                }
            }
            _ => return Err("inflate: reserved block type"),
        }
        if bfinal == 1 {
            break;
        }
    }
    let consumed = br.pos.saturating_add(if br.bit > 0 { 1 } else { 0 });
    Ok((out, consumed))
}

/// zlib stream (RFC 1950): 2-byte header, DEFLATE, Adler-32
/// (not verified).
pub fn unzlib(data: &[u8], max_out: usize) -> Result<Vec<u8>, &'static str> {
    if data.len() < 2 {
        return Err("zlib: truncated");
    }
    let cmf = data[0];
    if cmf & 0x0F != 8 {
        return Err("zlib: not deflate");
    }
    if (data[0] as u32 * 256 + data[1] as u32) % 31 != 0 {
        return Err("zlib: bad header check");
    }
    if data[1] & 0x20 != 0 {
        return Err("zlib: preset dictionary unsupported");
    }
    inflate(&data[2..], max_out)
}

/// CRC-32 (IEEE, as used by gzip) of `data`.
fn crc32(data: &[u8]) -> u32 {
    let mut table = [0u32; 256];
    for i in 0..256usize {
        let mut c = (i & 0xFF) as u32;
        for k in 0..8usize {
            let _ = k;
            c = if c & 1 != 0 {
                0xEDB8_8320 ^ (c >> 1)
            } else {
                c >> 1
            };
        }
        if let Some(entry) = table.get_mut(i) { *entry = c; }
    }
    let mut crc = 0xFFFF_FFFFu32;
    for j in 0..data.len() {
        let b = data.get(j).copied().unwrap_or(0);
        crc = table.get(((crc ^ b as u32) & 0xFF) as usize).copied().unwrap_or(0) ^ (crc >> 8);
    }
    crc ^ 0xFFFF_FFFF
}

/// gzip stream (RFC 1952) -> bytes, capped at `max_out`
/// (Stage 73, for HTTP `Content-Encoding: gzip`). Handles the
/// optional FEXTRA/FNAME/FCOMMENT/FHCRC header fields and
/// multi-member streams; each member's CRC32 and ISIZE are
/// verified, so a corrupt body is an error rather than garbage
/// handed to the HTML parser. Trailing zero padding after the
/// last member is tolerated.
pub fn gunzip(data: &[u8], max_out: usize) -> Result<Vec<u8>, &'static str> {
    let mut out: Vec<u8> = Vec::new();
    let mut pos = 0usize;
    loop {
        // Header: ID1 ID2 CM FLG MTIME(4) XFL OS.
        if pos.saturating_add(10) > data.len() {
            return Err("gzip: truncated header");
        }
        if data.get(pos).copied().unwrap_or(0) != 0x1F || data.get(pos.saturating_add(1)).copied().unwrap_or(0) != 0x8B {
            return Err("gzip: bad magic");
        }
        if data.get(pos.saturating_add(2)).copied().unwrap_or(0) != 8 {
            return Err("gzip: not deflate");
        }
        let flg = data.get(pos.saturating_add(3)).copied().unwrap_or(0);
        if flg & 0xE0 != 0 {
            return Err("gzip: reserved flag bits set");
        }
        let header_start = pos;
        pos = pos.saturating_add(10);
        if flg & 0x04 != 0 {
            // FEXTRA: XLEN (LE16) + XLEN bytes.
            if pos.saturating_add(2) > data.len() {
                return Err("gzip: truncated FEXTRA");
            }
            let xlen = u16::from_le_bytes([data.get(pos).copied().unwrap_or(0), data.get(pos.saturating_add(1)).copied().unwrap_or(0)]) as usize;
            pos = pos.saturating_add(2);
            if pos.saturating_add(xlen) > data.len() {
                return Err("gzip: truncated FEXTRA");
            }
            pos = pos.saturating_add(xlen);
        }
        for flag in [0x08u8, 0x10] {
            // FNAME, then FCOMMENT: zero-terminated.
            if flg & flag != 0 {
                while pos < data.len() && data.get(pos).copied().unwrap_or(0) != 0 {
                    pos = pos.saturating_add(1);
                }
                if pos >= data.len() {
                    return Err("gzip: unterminated name/comment");
                }
                pos = pos.saturating_add(1); // the NUL
            }
        }
        if flg & 0x02 != 0 {
            // FHCRC: low 16 bits of the header CRC32.
            if pos.saturating_add(2) > data.len() {
                return Err("gzip: truncated FHCRC");
            }
            let want = u16::from_le_bytes([data.get(pos).copied().unwrap_or(0), data.get(pos.saturating_add(1)).copied().unwrap_or(0)]);
            if (crc32(data.get(header_start..pos).unwrap_or(&[])) & 0xFFFF) as u16 != want {
                return Err("gzip: header CRC mismatch");
            }
            pos = pos.saturating_add(2);
        }
        if out.len() > max_out {
            return Err("gzip: output too large");
        }
        let (member, consumed) = inflate_consumed(data.get(pos..).unwrap_or(&[]), max_out.saturating_sub(out.len()))?;
        pos = pos.saturating_add(consumed);
        // Trailer: CRC32 + ISIZE, both LE32.
        if pos.saturating_add(8) > data.len() {
            return Err("gzip: truncated trailer");
        }
        let want_crc = u32::from_le_bytes([data.get(pos).copied().unwrap_or(0), data.get(pos.saturating_add(1)).copied().unwrap_or(0), data.get(pos.saturating_add(2)).copied().unwrap_or(0), data.get(pos.saturating_add(3)).copied().unwrap_or(0)]);
        let want_size =
            u32::from_le_bytes([data.get(pos.saturating_add(4)).copied().unwrap_or(0), data.get(pos.saturating_add(5)).copied().unwrap_or(0), data.get(pos.saturating_add(6)).copied().unwrap_or(0), data.get(pos.saturating_add(7)).copied().unwrap_or(0)]);
        pos = pos.saturating_add(8);
        if crc32(&member) != want_crc {
            return Err("gzip: CRC mismatch");
        }
        if member.len() as u64 & 0xFFFF_FFFF != want_size as u64 {
            return Err("gzip: ISIZE mismatch");
        }
        out.extend_from_slice(&member);
        if pos >= data.len() {
            return Ok(out);
        }
        if data.get(pos..).unwrap_or(&[]).iter().all(|&b| b == 0) {
            return Ok(out); // zero padding after last member
        }
        // Otherwise another member must follow.
    }
}

/// HTTP `Content-Encoding: deflate` body -> bytes, capped at
/// `max_out`. RFC 9110 defines "deflate" as the zlib format
/// (RFC 1950); some old servers send raw DEFLATE instead, so a
/// body whose first two bytes are not a valid zlib header is
/// tried as raw DEFLATE. A body with a valid zlib header is
/// only ever decoded as zlib — never reinterpreted as raw if
/// that fails.
pub fn http_deflate(data: &[u8], max_out: usize) -> Result<Vec<u8>, &'static str> {
    let zlib_header_ok = data.len() >= 2
        && data[0] & 0x0F == 8
        && (data[0] as u32 * 256 + data[1] as u32) % 31 == 0
        && data[1] & 0x20 == 0;
    if zlib_header_ok {
        unzlib(data, max_out)
    } else {
        inflate(data, max_out)
    }
}

// ================= PNG =================

fn be32(b: &[u8]) -> u32 {
    u32::from_be_bytes([b.get(0).copied().unwrap_or(0), b.get(1).copied().unwrap_or(0), b.get(2).copied().unwrap_or(0), b.get(3).copied().unwrap_or(0)])
}

pub fn decode_png(data: &[u8]) -> Result<Image, &'static str> {
    if data.len() < 8 || &data[..8] != b"\x89PNG\r\n\x1a\n" {
        return Err("png: bad signature");
    }
    let mut pos = 8usize;
    let (mut width, mut height) = (0u32, 0u32);
    let (mut bit_depth, mut color_type, mut interlace) = (0u8, 0u8, 0u8);
    let mut palette: Vec<[u8; 3]> = Vec::new();
    let mut trns: Vec<u8> = Vec::new();
    let mut idat: Vec<u8> = Vec::new();
    let mut seen_ihdr = false;
    while pos.saturating_add(8) <= data.len() {
        let len = be32(data.get(pos..pos.saturating_add(4)).unwrap_or(&[])) as usize;
        let ctype = data.get(pos.saturating_add(4)..pos.saturating_add(8)).unwrap_or(&[]);
        let start = pos.saturating_add(8);
        // r36: checked (start+len wraps on 32-bit for len near u32::MAX)
        if len > data.len().saturating_sub(start) {
            return Err("png: truncated chunk");
        }
        let chunk = data.get(start..start.saturating_add(len)).unwrap_or(&[]);
        match ctype {
            b"IHDR" => {
                if seen_ihdr {
                    return Err("png: duplicate IHDR"); // r36
                }
                if len < 13 {
                    return Err("png: short IHDR");
                }
                width = be32(chunk.get(0..4).unwrap_or(&[]));
                height = be32(chunk.get(4..8).unwrap_or(&[]));
                bit_depth = chunk.get(8).copied().unwrap_or(0);
                color_type = chunk.get(9).copied().unwrap_or(0);
                if chunk.get(10).copied().unwrap_or(0) != 0 || chunk.get(11).copied().unwrap_or(0) != 0 {
                    return Err("png: bad compression/filter method");
                }
                interlace = chunk.get(12).copied().unwrap_or(0);
                check_dims(width, height)?; // r36: fail before copying IDAT
                seen_ihdr = true;
            }
            b"PLTE" => {
                // r36: palette indices are <=255; cap stored entries
                for rgb in chunk.chunks_exact(3) {
                    if palette.len() < 256 {
                        palette.push([rgb.get(0).copied().unwrap_or(0), rgb.get(1).copied().unwrap_or(0), rgb.get(2).copied().unwrap_or(0)]);
                    }
                }
            }
            b"tRNS" => trns = chunk.get(..chunk.len().min(256)).unwrap_or(&[]).to_vec(), // r36 cap
            b"IDAT" => {
                // r36: cap copied compressed data (1Mpx image; 32MiB is generous)
                if idat.len().saturating_add(chunk.len()) > 33_554_432 {
                    return Err("png: IDAT too large");
                }
                idat.extend_from_slice(chunk);
            }
            b"IEND" => break,
            _ => {}
        }
        pos = start.saturating_add(len).saturating_add(4); // skip CRC (not verified)
    }
    if !seen_ihdr {
        return Err("png: no IHDR");
    }
    check_dims(width, height)?;
    let channels: usize = match color_type {
        0 => 1,
        2 => 3,
        3 => 1,
        4 => 2,
        6 => 4,
        _ => return Err("png: bad colour type"),
    };
    let depth_ok = match color_type {
        0 => matches!(bit_depth, 1 | 2 | 4 | 8 | 16),
        3 => matches!(bit_depth, 1 | 2 | 4 | 8),
        _ => matches!(bit_depth, 8 | 16),
    };
    if !depth_ok {
        return Err("png: bad bit depth for colour type");
    }
    if interlace > 1 {
        return Err("png: bad interlace method");
    }
    if color_type == 3 && palette.is_empty() {
        return Err("png: palette image without PLTE");
    }

    let bits_per_pixel = channels.saturating_mul(bit_depth as usize);
    // Upper bound on inflated size: every row (incl. Adam7 pass
    // rows, which total <= full rows + 7) plus filter bytes.
    let row_bytes = (width as usize).saturating_mul(bits_per_pixel).saturating_add(7) / 8;
    let max_raw = row_bytes.saturating_add(1).saturating_mul((height as usize).saturating_add(7)).saturating_add(64);
    let raw = unzlib(&idat, max_raw)?;

    let mut pixels = vec![0xFF000000u32; (width as usize).saturating_mul(height as usize)]; // r36 capped by check_dims

    // Adam7 pass geometry: (x_start, y_start, x_step, y_step).
    let passes: &[(u32, u32, u32, u32)] = if interlace == 1 {
        &[
            (0, 0, 8, 8),
            (4, 0, 8, 8),
            (0, 4, 4, 8),
            (2, 0, 4, 4),
            (0, 2, 2, 4),
            (1, 0, 2, 2),
            (0, 1, 1, 2),
        ]
    } else {
        &[(0, 0, 1, 1)]
    };

    let bpp = (bits_per_pixel.saturating_add(7) / 8).max(1); // filter byte offset
    let mut offset = 0usize;
    for &(x0, y0, dx, dy) in passes {
        if width <= x0 || height <= y0 {
            continue;
        }
        let pw = width.saturating_sub(x0).saturating_add(dx).saturating_sub(1) / dx.max(1);
        let ph = height.saturating_sub(y0).saturating_add(dy).saturating_sub(1) / dy.max(1);
        let prow_bytes = (pw as usize).saturating_mul(bits_per_pixel).saturating_add(7) / 8;
        let mut prev_row = vec![0u8; prow_bytes];
        for row in 0..ph {
            if offset.saturating_add(1).saturating_add(prow_bytes) > raw.len() {
                return Err("png: truncated image data");
            }
            let filter = raw.get(offset).copied().unwrap_or(0);
            let mut cur = raw.get(offset.saturating_add(1)..offset.saturating_add(1).saturating_add(prow_bytes)).unwrap_or(&[]).to_vec();
            offset = offset.saturating_add(1).saturating_add(prow_bytes);
            unfilter(filter, &mut cur, &prev_row, bpp)?;
            let y = y0.saturating_add(row.saturating_mul(dy));
            for col in 0..pw {
                let x = x0.saturating_add(col.saturating_mul(dx));
                let px = png_pixel(
                    &cur,
                    col as usize,
                    channels,
                    bit_depth,
                    color_type,
                    &palette,
                    &trns,
                )?;
                if let Some(slot) = pixels.get_mut((y as usize).saturating_mul(width as usize).saturating_add(x as usize)) { *slot = px; }
            }
            prev_row = cur;
        }
    }

    Ok(Image {
        width,
        height,
        pixels,
                        intrinsic_width: None,
                        intrinsic_height: None,
                        intrinsic_ratio: None,
                        svg_meet: false,
    })
}

fn unfilter(
    filter: u8,
    cur: &mut [u8],
    prev: &[u8],
    bpp: usize,
) -> Result<(), &'static str> {
    match filter {
        0 => {}
        1 => {
            for i in bpp..cur.len() {
                let v = cur.get(i).copied().unwrap_or(0).wrapping_add(cur.get(i.saturating_sub(bpp)).copied().unwrap_or(0));
                if let Some(slot) = cur.get_mut(i) { *slot = v; }
            }
        }
        2 => {
            for i in 0..cur.len() {
                let v = cur.get(i).copied().unwrap_or(0).wrapping_add(prev.get(i).copied().unwrap_or(0));
                if let Some(slot) = cur.get_mut(i) { *slot = v; }
            }
        }
        3 => {
            for i in 0..cur.len() {
                let left = if i >= bpp { cur.get(i.saturating_sub(bpp)).copied().unwrap_or(0) as u16 } else { 0 };
                let up = prev.get(i).copied().unwrap_or(0) as u16;
                let v = cur.get(i).copied().unwrap_or(0).wrapping_add(((left.saturating_add(up) / 2) & 0xFF) as u8);
                if let Some(slot) = cur.get_mut(i) { *slot = v; }
            }
        }
        4 => {
            for i in 0..cur.len() {
                let a = if i >= bpp { cur.get(i.saturating_sub(bpp)).copied().unwrap_or(0) as i32 } else { 0 };
                let b = prev.get(i).copied().unwrap_or(0) as i32;
                let c = if i >= bpp { prev.get(i.saturating_sub(bpp)).copied().unwrap_or(0) as i32 } else { 0 };
                let p = a.saturating_add(b).saturating_sub(c);
                let pa = p.saturating_sub(a).saturating_abs();
                let pb = p.saturating_sub(b).saturating_abs();
                let pc = p.saturating_sub(c).saturating_abs();
                let pred = if pa <= pb && pa <= pc {
                    a
                } else if pb <= pc {
                    b
                } else {
                    c
                };
                let v = cur.get(i).copied().unwrap_or(0).wrapping_add((pred & 0xFF) as u8);
                if let Some(slot) = cur.get_mut(i) { *slot = v; }
            }
        }
        _ => return Err("png: bad row filter"),
    }
    Ok(())
}

/// Extract sample `idx` (channel) of pixel `col` from an
/// unfiltered row, as a raw value at the image bit depth.
fn sample(row: &[u8], col: usize, idx: usize, channels: usize, bit_depth: u8) -> u16 {
    let bit_pos = col.saturating_mul(channels).saturating_add(idx).saturating_mul(bit_depth as usize);
    match bit_depth {
        16 => {
            let byte = bit_pos / 8;
            ((row.get(byte).copied().unwrap_or(0) as u16) << 8) | row.get(byte.saturating_add(1)).copied().unwrap_or(0) as u16
        }
        8 => row.get(bit_pos / 8).copied().unwrap_or(0) as u16,
        d => {
            let byte = row.get(bit_pos / 8).copied().unwrap_or(0);
            let shift = 8u8.saturating_sub(d).saturating_sub((bit_pos % 8) as u8);
            ((byte >> (shift & 7)) & ((1u8.wrapping_shl((d & 7) as u32)).saturating_sub(1))) as u16
        }
    }
}

/// Scale a raw sample to 8 bits.
fn scale(v: u16, bit_depth: u8) -> u8 {
    match bit_depth {
        16 => ((v >> 8) % 256) as u8,
        8 => (v % 256) as u8,
        1 => {
            if v == 0 {
                0
            } else {
                255
            }
        }
        2 => (v.saturating_mul(85) % 256) as u8,
        4 => (v.saturating_mul(17) % 256) as u8,
        _ => (v % 256) as u8,
    }
}

fn png_pixel(
    row: &[u8],
    col: usize,
    channels: usize,
    bit_depth: u8,
    color_type: u8,
    palette: &[[u8; 3]],
    trns: &[u8],
) -> Result<u32, &'static str> {
    let s = |i: usize| sample(row, col, i, channels, bit_depth);
    let (r, g, b, a): (u8, u8, u8, u8) = match color_type {
        0 => {
            let v = s(0);
            let grey = scale(v, bit_depth);
            let alpha = if trns.len() >= 2 {
                let t = ((trns.get(0).copied().unwrap_or(0) as u16).wrapping_shl(8)) | trns.get(1).copied().unwrap_or(0) as u16;
                if v == t {
                    0
                } else {
                    255
                }
            } else {
                255
            };
            (grey, grey, grey, alpha)
        }
        2 => {
            let (rv, gv, bv) = (s(0), s(1), s(2));
            let alpha = if trns.len() >= 6 {
                let t = |i: usize| ((trns.get(i).copied().unwrap_or(0) as u16).wrapping_shl(8)) | trns.get(i.saturating_add(1)).copied().unwrap_or(0) as u16;
                if rv == t(0) && gv == t(2) && bv == t(4) {
                    0
                } else {
                    255
                }
            } else {
                255
            };
            (
                scale(rv, bit_depth),
                scale(gv, bit_depth),
                scale(bv, bit_depth),
                alpha,
            )
        }
        3 => {
            let idx = s(0) as usize;
            let rgb = palette.get(idx).ok_or("png: palette index out of range")?;
            let alpha = trns.get(idx).copied().unwrap_or(255);
            (rgb[0], rgb[1], rgb[2], alpha)
        }
        4 => {
            let grey = scale(s(0), bit_depth);
            (grey, grey, grey, scale(s(1), bit_depth))
        }
        6 => (
            scale(s(0), bit_depth),
            scale(s(1), bit_depth),
            scale(s(2), bit_depth),
            scale(s(3), bit_depth),
        ),
        _ => return Err("png: bad colour type"),
    };
    Ok(((a as u32) << 24) | ((r as u32) << 16) | ((g as u32) << 8) | b as u32)
}

// ================= JPEG (baseline + progressive) =================

const ZIGZAG: [usize; 64] = [
    0, 1, 8, 16, 9, 2, 3, 10, 17, 24, 32, 25, 18, 11, 4, 5, 12, 19, 26, 33, 40, 48, 41, 34, 27,
    20, 13, 6, 7, 14, 21, 28, 35, 42, 49, 56, 57, 50, 43, 36, 29, 22, 15, 23, 30, 37, 44, 51,
    58, 59, 52, 45, 38, 31, 39, 46, 53, 60, 61, 54, 47, 55, 62, 63,
];

#[derive(Clone, Copy)]
struct JpegComp {
    id: u8,
    h: usize,
    v: usize,
    tq: usize,
    dc_table: usize,
    ac_table: usize,
    dc_pred: i32,
}

/// JPEG Huffman table: counts per length + symbols, decoded by
/// walking bits MSB-first.
#[derive(Clone)]
struct JpegHuff {
    counts: [u16; 17],
    symbols: Vec<u8>,
}

impl JpegHuff {
    fn decode(&self, br: &mut JpegBits) -> Result<u8, &'static str> {
        let mut code: i32 = 0;
        let mut first: i32 = 0;
        let mut index: i32 = 0;
        for len in 1..17 {
            code = code.wrapping_shl(1) | (br.bit()? & 1) as i32;
            let count = self.counts.get(len).copied().unwrap_or(0) as i32;
            if code.saturating_sub(count) < first {
                let at = index.saturating_add(code.saturating_sub(first)).max(0) as usize;
                return Ok(self.symbols.get(at).copied().unwrap_or(0));
            }
            index = index.saturating_add(count);
            first = first.saturating_add(count).wrapping_shl(1);
        }
        Err("jpeg: bad huffman code")
    }
}

/// Entropy-coded bit reader: MSB first, FF00 unstuffing, stops
/// at markers (records the marker instead of consuming it as
/// data).
struct JpegBits<'a> {
    data: &'a [u8],
    pos: usize,
    acc: u32,
    nbits: u32,
    marker: Option<u8>,
}

impl<'a> JpegBits<'a> {
    fn new(data: &'a [u8], pos: usize) -> Self {
        Self {
            data,
            pos,
            acc: 0,
            nbits: 0,
            marker: None,
        }
    }
    /// Load entropy bytes until at least `need` bits are
    /// buffered. Deliberately loads no more than needed
    /// (Stage 73): the old fill-to-32-bits over-buffered, so
    /// at a restart marker / scan end the buffered-byte count
    /// included 0xFF padding inserted at the marker and the
    /// rewind in `rewind_to_marker` overshot into entropy
    /// data before an earlier restart marker (progressive
    /// EOB-run blocks consume no bits, so this repeated).
    /// With need-based loading, `nbits < 8` after every
    /// `bits()` call and `pos` is exactly the next unread
    /// byte — the marker at a scan/restart boundary.
    fn fill(&mut self, need: u32) {
        while self.nbits < need {
            if self.pos >= self.data.len() {
                // Pad with 1 bits past the end (truncated scans
                // then fail on marker/dimension checks).
                self.acc = self.acc.wrapping_shl(8) | 0xFF;
                self.nbits = self.nbits.saturating_add(8);
                continue;
            }
            let b = self.data.get(self.pos).copied().unwrap_or(0);
            if b == 0xFF {
                let next = if self.pos.saturating_add(1) < self.data.len() {
                    self.data.get(self.pos.saturating_add(1)).copied().unwrap_or(0)
                } else {
                    0
                };
                if next == 0x00 {
                    self.acc = self.acc.wrapping_shl(8) | 0xFF;
                    self.nbits = self.nbits.saturating_add(8);
                    self.pos = self.pos.saturating_add(2);
                } else if next == 0xFF {
                    self.pos = self.pos.saturating_add(1); // fill byte
                } else {
                    // A real marker: do not consume as data.
                    if self.marker.is_none() {
                        self.marker = Some(next);
                    }
                    self.acc = self.acc.wrapping_shl(8) | 0xFF;
                    self.nbits = self.nbits.saturating_add(8);
                }
            } else {
                self.acc = self.acc.wrapping_shl(8) | b as u32;
                self.nbits = self.nbits.saturating_add(8);
                self.pos = self.pos.saturating_add(1);
            }
        }
    }
    fn bit(&mut self) -> Result<u32, &'static str> {
        self.bits(1)
    }
    fn bits(&mut self, n: u32) -> Result<u32, &'static str> {
        if n == 0 {
            return Ok(0);
        }
        if self.nbits < n {
            self.fill(n);
        }
        let shift = self.nbits.saturating_sub(n);
        let v = (self.acc >> (shift & 31)) & (1u32.wrapping_shl(n & 31)).saturating_sub(1);
        self.nbits = self.nbits.saturating_sub(n);
        self.acc &= (1u32.wrapping_shl(self.nbits & 31)).saturating_sub(1);
        Ok(v)
    }
    /// Discard the partial byte in `acc` and scan forward
    /// from `pos` to the next marker (FF followed by a byte
    /// that is not 00 stuffing or FF fill). With need-based
    /// filling `pos` is already at the marker at a scan or
    /// restart boundary; the scan only skips fill bytes.
    /// Returns the position of the marker's FF byte, or None
    /// at EOF.
    fn rewind_to_marker(&mut self) -> Option<usize> {
        // Drop partial-byte bits: bits already pulled from the
        // stream beyond the byte boundary are padding 1s or the
        // start of the marker. Rewind: whole bytes buffered in
        // acc that came from real data belong to the marker.
        let buffered_bytes = (self.nbits / 8) as usize;
        self.pos = self.pos.saturating_sub(buffered_bytes);
        self.acc = 0;
        self.nbits = 0;
        self.marker = None;
        while self.pos.saturating_add(1) < self.data.len() {
            if self.data.get(self.pos).copied().unwrap_or(0) == 0xFF && self.data.get(self.pos.saturating_add(1)).copied().unwrap_or(0) != 0x00 {
                if self.data.get(self.pos.saturating_add(1)).copied().unwrap_or(0) == 0xFF {
                    self.pos = self.pos.saturating_add(1); // fill byte
                    continue;
                }
                return Some(self.pos);
            }
            self.pos = self.pos.saturating_add(1);
        }
        None
    }

    /// Discard bits to the next byte boundary and consume a
    /// restart marker if present. Returns the marker byte seen.
    fn restart(&mut self) -> Option<u8> {
        let at = self.rewind_to_marker()?;
        let m = self.data.get(at.saturating_add(1)).copied().unwrap_or(0);
        self.pos = at.saturating_add(2);
        Some(m)
    }

    /// End of a progressive scan: position of the next marker
    /// (not consumed), or the end of the data if there is none
    /// (missing EOI — the caller renders what it has).
    fn finish_scan_pos(&mut self) -> usize {
        self.rewind_to_marker().unwrap_or(self.data.len())
    }
}

/// Receive `n` bits and sign-extend per JPEG EXTEND.
fn receive_extend(br: &mut JpegBits, n: u32) -> Result<i32, &'static str> {
    if n == 0 {
        return Ok(0);
    }
    let v = (br.bits(n & 31)? & 0xFFFF) as i32;
    if v < (1i32).wrapping_shl(n.saturating_sub(1) & 31) {
        Ok(v.saturating_sub((1i32).wrapping_shl(n & 31).saturating_sub(1)))
    } else {
        Ok(v)
    }
}

/// Separable float IDCT (direct form with a cosine table).
/// Input is dequantised coefficients in raster order; output is
/// level-shifted, clamped samples.
#[allow(clippy::approx_constant)] // DCT cosine table coefficients, not named constants
fn idct_block(coef: &[i32; 64], out: &mut [u8; 64]) {
    // cos((2x+1)*u*pi/16) for x,u in 0..8, precomputed.
    const COS: [[f32; 8]; 8] = [
        [1.0, 1.0, 1.0, 1.0, 1.0, 1.0, 1.0, 1.0],
        [
            0.980785, 0.831470, 0.555570, 0.195090, -0.195090, -0.555570, -0.831470, -0.980785,
        ],
        [
            0.923880, 0.382683, -0.382683, -0.923880, -0.923880, -0.382683, 0.382683, 0.923880,
        ],
        [
            0.831470, -0.195090, -0.980785, -0.555570, 0.555570, 0.980785, 0.195090, -0.831470,
        ],
        [
            0.707107, -0.707107, -0.707107, 0.707107, 0.707107, -0.707107, -0.707107, 0.707107,
        ],
        [
            0.555570, -0.980785, 0.195090, 0.831470, -0.831470, -0.195090, 0.980785, -0.555570,
        ],
        [
            0.382683, -0.923880, 0.923880, -0.382683, -0.382683, 0.923880, -0.923880, 0.382683,
        ],
        [
            0.195090, -0.555570, 0.831470, -0.980785, 0.980785, -0.831470, 0.555570, -0.195090,
        ],
    ];
    const C: [f32; 8] = [
        0.353553, // 1/(2*sqrt2) folded: C0/sqrt2 form below
        0.5, 0.5, 0.5, 0.5, 0.5, 0.5, 0.5,
    ];
    // Rows: tmp[y][x] = sum_u C[u] * coef[y][u] * cos[x][u]
    // where COS[u][x] above is cos((2x+1)u pi/16).
    let mut tmp = [0f32; 64];
    for y in 0..8usize {
        for x in 0..8usize {
            let mut sum = 0f32;
            for u in 0..8usize {
                // r36 attempt 4: min/max caps (clamp's spec
                // does not bound NaN) + one op per let, so
                // every NotNan goal has bounded operands;
                // all caps are identity on true values
                // (|cu|,|cos| <= 1, |cf| <= 2^24, |sum| < 2^26).
                let cu = C.get(u).copied().unwrap_or(0.0).min(1.0).max(-1.0);
                let cf = (coef.get(y.saturating_mul(8).saturating_add(u)).copied().unwrap_or(0)
                    .clamp(-16_777_216, 16_777_216) as f32).min(16777216.0).max(-16777216.0);
                let cos = COS.get(u).and_then(|row| row.get(x)).copied().unwrap_or(0.0)
                    .min(1.0).max(-1.0);
                sum = sum.min(1000000000.0).max(-1000000000.0);
                let prod = (cu * cf).min(1000000000.0).max(-1000000000.0);
                let term = (prod * cos).min(1000000000.0).max(-1000000000.0);
                sum += term;
            }
            if let Some(slot) = tmp.get_mut(y.saturating_mul(8).saturating_add(x)) { *slot = sum; }
        }
    }
    for y in 0..8usize {
        for x in 0..8usize {
            let mut sum = 0f32;
            for v in 0..8usize {
                let cv = C.get(v).copied().unwrap_or(0.0).min(1.0).max(-1.0);
                let tv = tmp.get(v.saturating_mul(8).saturating_add(x)).copied().unwrap_or(0.0)
                    .min(1000000000.0).max(-1000000000.0);
                let cos = COS.get(v).and_then(|row| row.get(y)).copied().unwrap_or(0.0)
                    .min(1.0).max(-1.0);
                sum = sum.min(1000000000.0).max(-1000000000.0);
                let prod = (cv * tv).min(1000000000.0).max(-1000000000.0);
                let term = (prod * cos).min(1000000000.0).max(-1000000000.0);
                sum += term;
            }
            let val = sum.min(1000000000.0).max(-1000000000.0) + 128.5;
            let px = if !(val > 0.0) {
                0
            } else if val >= 255.0 {
                255
            } else {
                trunc_i64(val.min(255.0).max(0.0)).clamp(0, 255) as u8
            };
            if let Some(slot) = out.get_mut(y.saturating_mul(8).saturating_add(x)) { *slot = px; }
        }
    }
}

pub fn decode_jpeg(data: &[u8]) -> Result<Image, &'static str> {
    if data.len() < 2 || data[0] != 0xFF || data[1] != 0xD8 {
        return Err("jpeg: bad signature");
    }
    let mut pos = 2usize;
    let mut qtables: [Option<[u16; 64]>; 4] = [None, None, None, None];
    let mut dc_tables: [Option<JpegHuff>; 4] = [None, None, None, None];
    let mut ac_tables: [Option<JpegHuff>; 4] = [None, None, None, None];
    let (mut width, mut height) = (0u32, 0u32);
    let mut comps: Vec<JpegComp> = Vec::new();
    let mut restart_interval = 0usize;
    // Progressive (SOF2, Stage 73): coefficients accumulate
    // over multiple scans, then render at EOI. `coeffs[ci]` is
    // a raster of 8x8 blocks (quantised coefficients, raster
    // order within a block) covering the MCU-padded grid;
    // `coeff_dims[ci]` is its (blocks_x, blocks_y).
    let mut progressive = false;
    let mut seen_scan = false;
    let mut seen_sof = false; // r36
    let mut scan_count = 0usize; // r36
    let mut coeffs: Vec<Vec<[i32; 64]>> = Vec::new();
    let mut coeff_dims: Vec<(usize, usize)> = Vec::new();

    loop {
        // Find next marker.
        if pos.saturating_add(1) >= data.len() {
            if progressive && seen_scan {
                // Missing EOI after complete scans: render
                // what was decoded rather than failing.
                return render_coeffs(width, height, &comps, &qtables, &coeffs, &coeff_dims);
            }
            return Err("jpeg: truncated (no scan)");
        }
        if data.get(pos).copied().unwrap_or(0) != 0xFF {
            return Err("jpeg: expected marker");
        }
        let mut marker = data.get(pos.saturating_add(1)).copied().unwrap_or(0);
        while marker == 0xFF {
            pos = pos.saturating_add(1);
            if pos.saturating_add(1) >= data.len() {
                return Err("jpeg: truncated marker");
            }
            marker = data.get(pos.saturating_add(1)).copied().unwrap_or(0);
        }
        pos = pos.saturating_add(2);
        match marker {
            0xD8 => {}                       // SOI again
            0xD9 => {
                // EOI
                if progressive && seen_scan {
                    return render_coeffs(
                        width,
                        height,
                        &comps,
                        &qtables,
                        &coeffs,
                        &coeff_dims,
                    );
                }
                return Err("jpeg: EOI before scan");
            }
            0x01 | 0xD0..=0xD7 => {}         // standalone
            0xC0 | 0xC1 | 0xC2 => {
                // SOF0/SOF1 (sequential) / SOF2 (progressive)
                if seen_sof {
                    return Err("jpeg: duplicate SOF"); // r36: realloc/reset loop
                }
                seen_sof = true;
                progressive = marker == 0xC2;
                let (seg, next) = segment(data, pos)?;
                if seg.len() < 6 {
                    return Err("jpeg: short SOF");
                }
                if seg.get(0).copied().unwrap_or(0) != 8 {
                    return Err("jpeg: only 8-bit samples supported");
                }
                height = ((seg.get(1).copied().unwrap_or(0) as u32) << 8) | seg.get(2).copied().unwrap_or(0) as u32;
                width = ((seg.get(3).copied().unwrap_or(0) as u32) << 8) | seg.get(4).copied().unwrap_or(0) as u32;
                check_dims(width, height)?;
                let ncomp = seg.get(5).copied().unwrap_or(0) as usize;
                if ncomp != 1 && ncomp != 3 {
                    return Err("jpeg: only 1/3-component supported");
                }
                if seg.len() < 6usize.saturating_add(ncomp.saturating_mul(3)) {
                    return Err("jpeg: short SOF components");
                }
                comps.clear();
                for i in 0..ncomp {
                    let c = seg.get(6usize.saturating_add(i.saturating_mul(3))..6usize.saturating_add(i.saturating_mul(3)).saturating_add(3)).unwrap_or(&[]);
                    let (h, v) = ((c.get(1).copied().unwrap_or(0) >> 4) as usize, (c.get(1).copied().unwrap_or(0) & 0x0F) as usize);
                    if h == 0 || h > 4 || v == 0 || v > 4 {
                        return Err("jpeg: bad sampling factor");
                    }
                    comps.push(JpegComp {
                        id: c.get(0).copied().unwrap_or(0),
                        h,
                        v,
                        tq: c.get(2).copied().unwrap_or(0) as usize & 3,
                        dc_table: 0,
                        ac_table: 0,
                        dc_pred: 0,
                    });
                }
                if progressive {
                    let hmax = comps.iter().map(|c| c.h).max().unwrap_or(1);
                    let vmax = comps.iter().map(|c| c.v).max().unwrap_or(1);
                    let mcus_x = (width as usize).saturating_add(hmax.saturating_mul(8)).saturating_sub(1) / hmax.saturating_mul(8).max(1);
                    let mcus_y = (height as usize).saturating_add(vmax.saturating_mul(8)).saturating_sub(1) / vmax.saturating_mul(8).max(1);
                    coeffs.clear();
                    coeff_dims.clear();
                    for c in comps.iter() {
                        let (bx, by) = (mcus_x.saturating_mul(c.h), mcus_y.saturating_mul(c.v));
                        coeffs.push(vec![[0i32; 64]; bx.saturating_mul(by)]);
                        coeff_dims.push((bx, by));
                    }
                }
                pos = next;
            }
            0xC3..=0xCF if marker != 0xC4 && marker != 0xC8 && marker != 0xCC => {
                return Err("jpeg: unsupported frame type");
            }
            0xDB => {
                // DQT
                let (seg, next) = segment(data, pos)?;
                let mut i = 0;
                while i < seg.len() {
                    let pq = seg.get(i).copied().unwrap_or(0) >> 4;
                    let tq = (seg.get(i).copied().unwrap_or(0) & 0x0F) as usize;
                    i = i.saturating_add(1);
                    if tq > 3 {
                        return Err("jpeg: bad quant table id");
                    }
                    let mut table = [0u16; 64];
                    if pq == 0 {
                        if i.saturating_add(64) > seg.len() {
                            return Err("jpeg: short DQT");
                        }
                        for k in 0..64 {
                            let at = ZIGZAG.get(k).copied().unwrap_or(0) & 63;
                            if let Some(slot) = table.get_mut(at) { *slot = seg.get(i.saturating_add(k)).copied().unwrap_or(0) as u16; }
                        }
                        i = i.saturating_add(64);
                    } else {
                        if i.saturating_add(128) > seg.len() {
                            return Err("jpeg: short DQT16");
                        }
                        for k in 0..64 {
                            let at = ZIGZAG.get(k).copied().unwrap_or(0) & 63;
                            let v = ((seg.get(i.saturating_add(2usize.saturating_mul(k))).copied().unwrap_or(0) as u16) << 8) | seg.get(i.saturating_add(2usize.saturating_mul(k)).saturating_add(1)).copied().unwrap_or(0) as u16;
                            if let Some(slot) = table.get_mut(at) { *slot = v; }
                        }
                        i = i.saturating_add(128);
                    }
                    if let Some(slot) = qtables.get_mut(tq & 3) { *slot = Some(table); }
                }
                pos = next;
            }
            0xC4 => {
                // DHT
                let (seg, next) = segment(data, pos)?;
                let mut i = 0;
                while i < seg.len() {
                    let class = seg.get(i).copied().unwrap_or(0) >> 4;
                    let id = (seg.get(i).copied().unwrap_or(0) & 0x0F) as usize;
                    i = i.saturating_add(1);
                    if id > 3 || i.saturating_add(16) > seg.len() {
                        return Err("jpeg: bad DHT");
                    }
                    let mut counts = [0u16; 17];
                    let mut total = 0usize;
                    for len in 1..17 {
                        let c = seg.get(i.saturating_add(len).saturating_sub(1)).copied().unwrap_or(0) as u16;
                        if let Some(slot) = counts.get_mut(len) { *slot = c; }
                        total = total.saturating_add(c as usize);
                    }
                    i = i.saturating_add(16);
                    if i.saturating_add(total) > seg.len() {
                        return Err("jpeg: short DHT symbols");
                    }
                    let table = JpegHuff {
                        counts,
                        symbols: seg.get(i..i.saturating_add(total)).unwrap_or(&[]).to_vec(),
                    };
                    i = i.saturating_add(total);
                    if class == 0 {
                        if let Some(slot) = dc_tables.get_mut(id & 3) { *slot = Some(table); }
                    } else {
                        if let Some(slot) = ac_tables.get_mut(id & 3) { *slot = Some(table); }
                    }
                }
                pos = next;
            }
            0xDD => {
                // DRI
                let (seg, next) = segment(data, pos)?;
                if seg.len() >= 2 {
                    restart_interval = ((seg.get(0).copied().unwrap_or(0) as usize) << 8) | seg.get(1).copied().unwrap_or(0) as usize;
                }
                pos = next;
            }
            0xDA => {
                // SOS. Baseline: a single interleaved scan,
                // decoded and finished here. Progressive: one
                // of several scans (DC or AC, possibly a
                // single component), decoded into `coeffs`;
                // the marker loop then continues to the next
                // scan / EOI.
                let (seg, next) = segment(data, pos)?;
                if comps.is_empty() || width == 0 {
                    return Err("jpeg: scan before frame");
                }
                if seg.is_empty() {
                    return Err("jpeg: short SOS");
                }
                let ns = seg.get(0).copied().unwrap_or(0) as usize;
                if ns == 0 || ns > comps.len() || seg.len() < 1usize.saturating_add(ns.saturating_mul(2)).saturating_add(3) {
                    return Err("jpeg: bad SOS component count");
                }
                scan_count = scan_count.saturating_add(1); // r36: unbounded progressive scans = CPU amplification
                if scan_count > 64 {
                    return Err("jpeg: too many scans");
                }
                let mut scan_comps: Vec<usize> = Vec::new();
                for i in 0..ns {
                    let id = seg.get(1usize.saturating_add(i.saturating_mul(2))).copied().unwrap_or(0);
                    let tt = seg.get(2usize.saturating_add(i.saturating_mul(2))).copied().unwrap_or(0);
                    let ci = comps
                        .iter()
                        .position(|c| c.id == id)
                        .ok_or("jpeg: scan component not in frame")?;
                    if scan_comps.contains(&ci) {
                        return Err("jpeg: duplicate scan component"); // r36
                    }
                    if let Some(comp) = comps.get_mut(ci) {
                        comp.dc_table = (tt >> 4) as usize & 3;
                        comp.ac_table = (tt & 0x0F) as usize & 3;
                    }
                    scan_comps.push(ci);
                }
                // Spectral selection / successive approximation.
                let ss = seg.get(1usize.saturating_add(ns.saturating_mul(2))).copied().unwrap_or(0) as usize;
                let se = seg.get(2usize.saturating_add(ns.saturating_mul(2))).copied().unwrap_or(0) as usize;
                let ah = (seg.get(3usize.saturating_add(ns.saturating_mul(2))).copied().unwrap_or(0) >> 4) as usize;
                let al = (seg.get(3usize.saturating_add(ns.saturating_mul(2))).copied().unwrap_or(0) & 0x0F) as usize;
                if !progressive {
                    if ns != comps.len() {
                        return Err("jpeg: unsupported scan (non-interleaved?)");
                    }
                    return decode_scan(
                        data,
                        next,
                        width,
                        height,
                        &mut comps,
                        &qtables,
                        &dc_tables,
                        &ac_tables,
                        restart_interval,
                    );
                }
                if ss > se || se > 63 || ah > 13 || al > 13 {
                    return Err("jpeg: bad progressive scan parameters");
                }
                if ss > 0 && ns != 1 {
                    // AC scans are always single-component.
                    return Err("jpeg: interleaved AC scan");
                }
                pos = decode_prog_scan(
                    data,
                    next,
                    width,
                    height,
                    &mut comps,
                    &scan_comps,
                    ss,
                    se,
                    ah,
                    al,
                    &dc_tables,
                    &ac_tables,
                    restart_interval,
                    &mut coeffs,
                    &coeff_dims,
                )?;
                seen_scan = true;
            }
            _ => {
                // APPn / COM / DNL etc.: skip segment.
                let (_, next) = segment(data, pos)?;
                pos = next;
            }
        }
    }
}

fn segment(data: &[u8], pos: usize) -> Result<(&[u8], usize), &'static str> {
    if pos.saturating_add(2) > data.len() {
        return Err("jpeg: truncated segment");
    }
    let len = (((data.get(pos).copied().unwrap_or(0) as usize) << 8) | data.get(pos.saturating_add(1)).copied().unwrap_or(0) as usize).max(2);
    if pos.saturating_add(len) > data.len() {
        return Err("jpeg: segment overruns file");
    }
    Ok((data.get(pos.saturating_add(2)..pos.saturating_add(len)).unwrap_or(&[]), pos.saturating_add(len)))
}

#[allow(clippy::too_many_arguments)]
fn decode_scan(
    data: &[u8],
    start: usize,
    width: u32,
    height: u32,
    comps: &mut [JpegComp],
    qtables: &[Option<[u16; 64]>; 4],
    dc_tables: &[Option<JpegHuff>; 4],
    ac_tables: &[Option<JpegHuff>; 4],
    restart_interval: usize,
) -> Result<Image, &'static str> {
    let hmax = comps.iter().map(|c| c.h).max().unwrap_or(1);
    let vmax = comps.iter().map(|c| c.v).max().unwrap_or(1);
    let mcu_w = hmax.saturating_mul(8);
    let mcu_h = vmax.saturating_mul(8);
    let mcus_x = (width as usize).saturating_add(mcu_w).saturating_sub(1) / mcu_w.max(1);
    let mcus_y = (height as usize).saturating_add(mcu_h).saturating_sub(1) / mcu_h.max(1);

    // Per-component sample planes at their sampled resolution.
    let mut planes: Vec<Vec<u8>> = Vec::new();
    let mut plane_dims: Vec<(usize, usize)> = Vec::new();
    for c in comps.iter() {
        let pw = mcus_x.saturating_mul(c.h).saturating_mul(8);
        let ph = mcus_y.saturating_mul(c.v).saturating_mul(8);
        planes.push(vec![0u8; pw.saturating_mul(ph)]);
        plane_dims.push((pw, ph));
    }

    let mut br = JpegBits::new(data, start);
    let mut mcu_count = 0usize;
    for my in 0..mcus_y {
        for mx in 0..mcus_x {
            if restart_interval > 0 && mcu_count > 0 && mcu_count % restart_interval == 0 {
                match br.restart() {
                    Some(0xD0..=0xD7) => {}
                    _ => return Err("jpeg: expected restart marker"),
                }
                for c in comps.iter_mut() {
                    c.dc_pred = 0;
                }
            }
            for ci in 0..comps.len() {
                let (ch, cv, tq, dct, act) = {
                    let c = comps.get(ci).copied().unwrap_or(JpegComp { id: 0, h: 1, v: 1, tq: 0, dc_table: 0, ac_table: 0, dc_pred: 0 });
                    (c.h, c.v, c.tq, c.dc_table, c.ac_table)
                };
                let qtable = qtables.get(tq & 3).and_then(|t| t.as_ref()).ok_or("jpeg: missing quant table")?;
                let dc_table = dc_tables.get(dct & 3).and_then(|t| t.as_ref()).ok_or("jpeg: missing DC table")?;
                let ac_table = ac_tables.get(act & 3).and_then(|t| t.as_ref()).ok_or("jpeg: missing AC table")?;
                for by in 0..cv {
                    for bx in 0..ch {
                        let mut coef = [0i32; 64];
                        // DC
                        let t = dc_table.decode(&mut br)? as u32;
                        if t > 15 {
                            return Err("jpeg: bad DC category");
                        }
                        // r36: saturating (crafted DC diffs x 16-bit quant overflowed)
                        let diff = receive_extend(&mut br, t)?;
                        let pred = comps.get(ci).map(|c| c.dc_pred).unwrap_or(0).saturating_add(diff);
                        if let Some(c) = comps.get_mut(ci) { c.dc_pred = pred; }
                        if let Some(slot) = coef.get_mut(0) { *slot = pred.saturating_mul(qtable.get(0).copied().unwrap_or(0) as i32); }
                        // AC
                        let mut k = 1usize;
                        while k < 64 {
                            let rs = ac_table.decode(&mut br)?;
                            let (run, size) = ((rs >> 4) as usize, (rs & 0x0F) as u32);
                            if size == 0 {
                                if run != 15 {
                                    break; // EOB
                                }
                                k = k.saturating_add(16); // ZRL
                                continue;
                            }
                            if size > 15 {
                                return Err("jpeg: bad AC size");
                            }
                            k = k.saturating_add(run);
                            if k >= 64 {
                                return Err("jpeg: AC coefficient overflow");
                            }
                            let val = receive_extend(&mut br, size)?;
                            let at = ZIGZAG.get(k).copied().unwrap_or(0) & 63;
                            if let Some(slot) = coef.get_mut(at) { *slot = val.saturating_mul(qtable.get(at).copied().unwrap_or(0) as i32); } // r36
                            k = k.saturating_add(1);
                        }
                        let mut block = [0u8; 64];
                        idct_block(&coef, &mut block);
                        let (pw, _ph) = plane_dims.get(ci).copied().unwrap_or((0, 0));
                        let ox = mx.saturating_mul(ch).saturating_add(bx).saturating_mul(8);
                        let oy = my.saturating_mul(cv).saturating_add(by).saturating_mul(8);
                        for row in 0..8usize {
                            let dst = oy.saturating_add(row).saturating_mul(pw).saturating_add(ox);
                            if let Some(plane) = planes.get_mut(ci) {
                                if let Some(slice) = plane.get_mut(dst..dst.saturating_add(8)) {
                                    slice.copy_from_slice(block.get(row.saturating_mul(8)..row.saturating_mul(8).saturating_add(8)).unwrap_or(&[]));
                                }
                            }
                        }
                    }
                }
            }
            mcu_count = mcu_count.saturating_add(1);
        }
    }

    render_planes(width, height, comps, &plane_dims, &planes)
}

/// Upsample (nearest) + colour-convert per-component sample
/// planes to the output image. Shared by the baseline scan
/// decoder and the progressive coefficient renderer.
fn render_planes(
    width: u32,
    height: u32,
    comps: &[JpegComp],
    plane_dims: &[(usize, usize)],
    planes: &[Vec<u8>],
) -> Result<Image, &'static str> {
    let hmax = comps.iter().map(|c| c.h).max().unwrap_or(1);
    let vmax = comps.iter().map(|c| c.v).max().unwrap_or(1);
    // r36 attempt 4: branch-fact divisors (max(1)'s
    // spec did not discharge the nonzero goals).
    let hdiv = if hmax == 0 { 1 } else { hmax };
    let vdiv = if vmax == 0 { 1 } else { vmax };
    let mut pixels = vec![0xFF000000u32; (width as usize).saturating_mul(height as usize)]; // r36 capped
    let sample = |ci: usize, x: usize, y: usize| -> u8 {
        let c = comps.get(ci).copied().unwrap_or(JpegComp { id: 0, h: 1, v: 1, tq: 0, dc_table: 0, ac_table: 0, dc_pred: 0 });
        let (pw, ph) = plane_dims.get(ci).copied().unwrap_or((0, 0));
        // Map output pixel to this component's sampled grid.
        let sx = (x.saturating_mul(c.h) / hdiv).min(pw.saturating_sub(1));
        let sy = (y.saturating_mul(c.v) / vdiv).min(ph.saturating_sub(1));
        planes.get(ci).and_then(|p| p.get(sy.saturating_mul(pw).saturating_add(sx))).copied().unwrap_or(0)
    };
    for y in 0..height as usize {
        for x in 0..width as usize {
            let (r, g, b) = if comps.len() == 1 {
                let v = sample(0, x, y);
                (v, v, v)
            } else {
                let yy = (sample(0, x, y) as f32).min(255.0).max(0.0);
                let cb = ((sample(1, x, y) as f32) - 128.0).min(127.0).max(-128.0);
                let cr = ((sample(2, x, y) as f32) - 128.0).min(127.0).max(-128.0);
                let r = yy + (1.402 * cr).min(1000.0).max(-1000.0);
                let g1 = yy - (0.344136 * cb).min(1000.0).max(-1000.0);
                let g = g1.min(1000.0).max(-1000.0)
                    - (0.714136 * cr).min(1000.0).max(-1000.0);
                let b = yy + (1.772 * cb).min(1000.0).max(-1000.0);
                (clamp8(r), clamp8(g), clamp8(b))
            };
            if let Some(slot) = pixels.get_mut(y.saturating_mul(width as usize).saturating_add(x)) {
                *slot = 0xFF000000 | ((r as u32) << 16) | ((g as u32) << 8) | b as u32;
            }
        }
    }
    Ok(Image {
        width,
        height,
        pixels,
                        intrinsic_width: None,
                        intrinsic_height: None,
                        intrinsic_ratio: None,
                        svg_meet: false,
    })
}

/// One progressive scan (Stage 73): decode entropy data at
/// `start` into the accumulated coefficients, returning the
/// position of the next marker. DC scans (Ss=0) may be
/// interleaved over several components (MCU order, as
/// baseline) or single-component (block raster); AC scans
/// (Ss>0) are always single-component block raster.
#[allow(clippy::too_many_arguments)]
fn decode_prog_scan(
    data: &[u8],
    start: usize,
    width: u32,
    height: u32,
    comps: &mut [JpegComp],
    scan_comps: &[usize],
    ss: usize,
    se: usize,
    ah: usize,
    al: usize,
    dc_tables: &[Option<JpegHuff>; 4],
    ac_tables: &[Option<JpegHuff>; 4],
    restart_interval: usize,
    coeffs: &mut [Vec<[i32; 64]>],
    coeff_dims: &[(usize, usize)],
) -> Result<usize, &'static str> {
    let hmax = comps.iter().map(|c| c.h).max().unwrap_or(1);
    let vmax = comps.iter().map(|c| c.v).max().unwrap_or(1);
    let mut br = JpegBits::new(data, start);
    let mut eobrun: usize = 0;
    for &ci in scan_comps {
        if let Some(c) = comps.get_mut(ci) { c.dc_pred = 0; }
    }

    // Decode one block of component `ci` at block-grid
    // position (bx, by). A macro because it borrows `br`,
    // `comps`, `coeffs` and `eobrun` together.
    macro_rules! block {
        ($ci:expr, $bx:expr, $by:expr) => {{
            let ci = $ci;
            let (blocks_x, _blocks_y) = coeff_dims.get(ci).copied().unwrap_or((0, 0));
            let dc_table = dc_tables.get(comps.get(ci).map(|c| c.dc_table).unwrap_or(0) & 3).and_then(|t| t.as_ref());
            let ac_table = ac_tables.get(comps.get(ci).map(|c| c.ac_table).unwrap_or(0) & 3).and_then(|t| t.as_ref());
            let mut dummy_coef = [0i32; 64];
            let mut dummy_pred = 0i32;
            let coef = coeffs.get_mut(ci).and_then(|v| v.get_mut(($by).saturating_mul(blocks_x).saturating_add($bx))).unwrap_or(&mut dummy_coef);
            let dc_pred = comps.get_mut(ci).map(|c| &mut c.dc_pred).unwrap_or(&mut dummy_pred);
            decode_prog_block(
                &mut br,
                dc_pred,
                dc_table,
                ac_table,
                ss,
                se,
                ah,
                al,
                coef,
                &mut eobrun,
            )?;
        }};
    }
    macro_rules! restart_check {
        ($count:expr) => {
            if restart_interval > 0 && $count > 0 && $count % restart_interval == 0 {
                match br.restart() {
                    Some(0xD0..=0xD7) => {}
                    _ => return Err("jpeg: expected restart marker"),
                }
                for c in comps.iter_mut() {
                    c.dc_pred = 0;
                }
                eobrun = 0;
            }
        };
    }

    if scan_comps.len() > 1 {
        // Interleaved (DC) scan: MCU raster, as baseline.
        let mcus_x = (width as usize).saturating_add(hmax.saturating_mul(8)).saturating_sub(1) / hmax.saturating_mul(8).max(1);
        let mcus_y = (height as usize).saturating_add(vmax.saturating_mul(8)).saturating_sub(1) / vmax.saturating_mul(8).max(1);
        let mut mcu_count = 0usize;
        for my in 0..mcus_y {
            for mx in 0..mcus_x {
                restart_check!(mcu_count);
                for &ci in scan_comps {
                    let (ch, cv) = comps.get(ci).map(|c| (c.h, c.v)).unwrap_or((0, 0));
                    for by in 0..cv {
                        for bx in 0..ch {
                            block!(ci, mx.saturating_mul(ch).saturating_add(bx), my.saturating_mul(cv).saturating_add(by));
                        }
                    }
                }
                mcu_count = mcu_count.saturating_add(1);
            }
        }
    } else {
        // Single-component scan: block raster over the
        // component's sampled dimensions (which can be
        // smaller than the MCU-padded coefficient grid at
        // the right/bottom edges; block coordinates coincide).
        let ci = scan_comps.get(0).copied().unwrap_or(0);
        let (ch, cv) = comps.get(ci).map(|c| (c.h, c.v)).unwrap_or((0, 0));
        let comp_w = (width as usize).saturating_mul(ch).saturating_add(hmax).saturating_sub(1) / hmax.max(1);
        let comp_h = (height as usize).saturating_mul(cv).saturating_add(vmax).saturating_sub(1) / vmax.max(1);
        let blocks_x = (comp_w.saturating_add(7) / 8).min(coeff_dims.get(ci).map(|d| d.0).unwrap_or(0));
        let blocks_y = (comp_h.saturating_add(7) / 8).min(coeff_dims.get(ci).map(|d| d.1).unwrap_or(0));
        let mut block_count = 0usize;
        for by in 0..blocks_y {
            for bx in 0..blocks_x {
                restart_check!(block_count);
                block!(ci, bx, by);
                block_count = block_count.saturating_add(1);
            }
        }
    }
    Ok(br.finish_scan_pos())
}

/// Decode one 8x8 block of a progressive scan into `coef`
/// (quantised coefficients, raster order). `eobrun` is the
/// AC end-of-block run state carried across blocks.
#[allow(clippy::too_many_arguments)]
fn decode_prog_block(
    br: &mut JpegBits,
    dc_pred: &mut i32,
    dc_table: Option<&JpegHuff>,
    ac_table: Option<&JpegHuff>,
    ss: usize,
    se: usize,
    ah: usize,
    al: usize,
    coef: &mut [i32; 64],
    eobrun: &mut usize,
) -> Result<(), &'static str> {
    if ss == 0 {
        // DC scan.
        if ah == 0 {
            // First: differential, value shifted up by Al.
            let table = dc_table.ok_or("jpeg: missing DC table")?;
            let t = table.decode(br)? as u32;
            if t > 15 {
                return Err("jpeg: bad DC category");
            }
            *dc_pred = dc_pred.saturating_add(receive_extend(br, t)?); // r36
            if let Some(slot) = coef.get_mut(0) { *slot = dc_pred.saturating_mul((1i32).wrapping_shl((al & 31) as u32)); } // r36: was << (overflow)
        } else {
            // Refinement: one bit, ORed into place (the DC
            // successive-approximation value is the arithmetic
            // shift of the coefficient, so the refinement bit
            // is simply the next two's-complement bit).
            if br.bit()? == 1 {
                if let Some(slot) = coef.get_mut(0) { *slot |= (1i32).wrapping_shl((al & 31) as u32); }
            }
        }
        return Ok(());
    }

    // AC scan (single component). Coefficients are
    // sign-magnitude under successive approximation: the
    // first scan sends the full magnitude shifted by Al, a
    // coefficient that first becomes nonzero in a refinement
    // scan has magnitude exactly 1<<Al, and each refinement
    // scan may add 1<<Al to an existing magnitude.
    let table = ac_table.ok_or("jpeg: missing AC table")?;
    let p1: i32 = (1i32).wrapping_shl((al & 31) as u32);
    // Correction bit for an already-nonzero coefficient.
    macro_rules! correct {
        ($idx:expr) => {
            {
                let at = ($idx) & 63;
                let cur = coef.get(at).copied().unwrap_or(0);
                if cur != 0 && br.bit()? == 1 && cur & p1 == 0 {
                    if let Some(slot) = coef.get_mut(at) { *slot = cur.saturating_add(if cur > 0 { p1 } else { p1.saturating_neg() }); } // r36
                }
            }
        };
    }

    if ah == 0 {
        // AC first scan.
        if *eobrun > 0 {
            *eobrun = eobrun.saturating_sub(1);
            return Ok(());
        }
        let mut k = ss;
        while k <= se {
            let rs = table.decode(br)?;
            let (run, size) = ((rs >> 4) as usize, rs & 0x0F);
            if size == 0 {
                if run == 15 {
                    k = k.saturating_add(16); // ZRL
                    continue;
                }
                // EOB run: 2^run blocks, plus `run` extra bits.
                *eobrun = (1usize).wrapping_shl((run & 63) as u32);
                if run > 0 {
                    *eobrun = eobrun.saturating_add(br.bits((run & 31) as u32)? as usize);
                }
                *eobrun = eobrun.saturating_sub(1); // this block
                break;
            }
            if size > 15 {
                return Err("jpeg: bad AC size in first scan");
            }
            // Full shifted magnitude (unlike a refinement
            // scan, where a newly-nonzero coefficient is
            // exactly +/-1<<Al).
            let val = receive_extend(br, size as u32)?;
            k = k.saturating_add(run);
            if k > se {
                return Err("jpeg: AC coefficient overflow");
            }
            let at = ZIGZAG.get(k).copied().unwrap_or(0) & 63;
            if let Some(slot) = coef.get_mut(at) { *slot = val.saturating_mul(p1); } // r36
            k = k.saturating_add(1);
        }
        return Ok(());
    }

    // AC refinement scan.
    if *eobrun > 0 {
        // No new coefficients in this block, but every
        // already-nonzero coefficient still gets its
        // correction bit.
        for k in ss..=se {
            correct!(ZIGZAG.get(k).copied().unwrap_or(0));
        }
        *eobrun = eobrun.saturating_sub(1);
        return Ok(());
    }
    let mut k = ss;
    while k <= se {
        let rs = table.decode(br)?;
        let (run, size) = ((rs >> 4) as usize, rs & 0x0F);
        let new_sign: i32 = if size == 0 {
            if run < 15 {
                // EOB run starts here: correction bits for
                // the remaining nonzero coefficients in this
                // block follow the run-length extra bits.
                *eobrun = (1usize).wrapping_shl((run & 63) as u32);
                if run > 0 {
                    *eobrun = eobrun.saturating_add(br.bits((run & 31) as u32)? as usize);
                }
                for kk in k..=se {
                    correct!(ZIGZAG.get(kk).copied().unwrap_or(0));
                }
                *eobrun = eobrun.saturating_sub(1); // this block
                return Ok(());
            }
            0 // ZRL: 16 still-zero coefficients
        } else {
            if size != 1 {
                return Err("jpeg: bad AC size in refinement scan");
            }
            // Sign bit comes before the correction bits of
            // the nonzero coefficients skipped over below.
            if br.bit()? == 1 {
                1
            } else {
                -1
            }
        };
        // Advance over still-zero coefficients, consuming a
        // correction bit for each already-nonzero coefficient
        // passed. For a new coefficient, `run` zeros are
        // skipped and it lands on the next zero; for ZRL,
        // exactly 16 zeros are skipped and nothing lands.
        let mut zeros_left = if new_sign != 0 { run.saturating_add(1) } else { 16 };
        loop {
            if k > se {
                return Err("jpeg: AC refinement run overflow");
            }
            let idx = ZIGZAG.get(k).copied().unwrap_or(0) & 63;
            if coef.get(idx).copied().unwrap_or(0) != 0 {
                correct!(idx);
            } else {
                zeros_left = zeros_left.saturating_sub(1);
                if zeros_left == 0 {
                    break; // k is the target / last skipped zero
                }
            }
            k = k.saturating_add(1);
        }
        if new_sign != 0 {
            let at = ZIGZAG.get(k).copied().unwrap_or(0) & 63;
            if let Some(slot) = coef.get_mut(at) { *slot = new_sign.saturating_mul(p1); }
        }
        k = k.saturating_add(1);
    }
    Ok(())
}

/// Render accumulated progressive coefficients: dequantise,
/// IDCT each block into sample planes, then the shared
/// upsample/colour-convert.
fn render_coeffs(
    width: u32,
    height: u32,
    comps: &[JpegComp],
    qtables: &[Option<[u16; 64]>; 4],
    coeffs: &[Vec<[i32; 64]>],
    coeff_dims: &[(usize, usize)],
) -> Result<Image, &'static str> {
    let mut planes: Vec<Vec<u8>> = Vec::new();
    let mut plane_dims: Vec<(usize, usize)> = Vec::new();
    for (ci, c) in comps.iter().enumerate() {
        let qtable = qtables.get(c.tq & 3).and_then(|t| t.as_ref()).ok_or("jpeg: missing quant table")?;
        let (blocks_x, blocks_y) = coeff_dims.get(ci).copied().unwrap_or((0, 0));
        let (pw, ph) = (blocks_x.saturating_mul(8), blocks_y.saturating_mul(8));
        let mut plane = vec![0u8; pw.saturating_mul(ph)];
        for by in 0..blocks_y {
            for bx in 0..blocks_x {
                let src = coeffs.get(ci).and_then(|v| v.get(by.saturating_mul(blocks_x).saturating_add(bx))).copied().unwrap_or([0i32; 64]);
                let mut coef = [0i32; 64];
                for i in 0..64usize {
                    let v = src.get(i).copied().unwrap_or(0).saturating_mul(qtable.get(i).copied().unwrap_or(0) as i32); // r36
                    if let Some(slot) = coef.get_mut(i) { *slot = v; }
                }
                let mut block = [0u8; 64];
                idct_block(&coef, &mut block);
                for row in 0..8usize {
                    let dst = by.saturating_mul(8).saturating_add(row).saturating_mul(pw).saturating_add(bx.saturating_mul(8));
                    if let Some(slice) = plane.get_mut(dst..dst.saturating_add(8)) {
                        slice.copy_from_slice(block.get(row.saturating_mul(8)..row.saturating_mul(8).saturating_add(8)).unwrap_or(&[]));
                    }
                }
            }
        }
        planes.push(plane);
        plane_dims.push((pw, ph));
    }
    render_planes(width, height, comps, &plane_dims, &planes)
}

/// NaN-catching clamp to [lo, hi] with the bound
/// stated for the tactic (tts/ttf/pdf bound_f32
/// idiom, r36 attempt 6): NaN goes to lo,
/// infinities clamp. The +-1e9 helpers below are
/// the SVG geometry caps: min/max caps left
/// closure NotNan preconditions at call sites,
/// these carry fin_le ensures instead. Identity
/// on finite values within the caps (every
/// reachable SVG coordinate/scale is: dim()
/// finite-guards, captures are capped at
/// construction); NaN, unreachable here, would
/// go to -1e9 where min/max gave +1e9.
fn bound_f32(v: f32, lo: f32, hi: f32) -> f32
{
    if v > hi {
        hi
    } else if !(v >= lo) {
        lo
    } else {
        v
    }
}

fn add_1e9(a: f32, b: f32) -> f32
{
    let a = bound_f32(a, -1000000000.0, 1000000000.0);
    let b = bound_f32(b, -1000000000.0, 1000000000.0);
    if a >= -1000000000.0 && a <= 1000000000.0 && b >= -1000000000.0 && b <= 1000000000.0 {
        bound_f32(a + b, -1000000000.0, 1000000000.0)
    } else {
        0.0
    }
}

fn sub_1e9(a: f32, b: f32) -> f32
{
    let a = bound_f32(a, -1000000000.0, 1000000000.0);
    let b = bound_f32(b, -1000000000.0, 1000000000.0);
    if a >= -1000000000.0 && a <= 1000000000.0 && b >= -1000000000.0 && b <= 1000000000.0 {
        bound_f32(a - b, -1000000000.0, 1000000000.0)
    } else {
        0.0
    }
}

fn mul_1e9(a: f32, b: f32) -> f32
{
    let a = bound_f32(a, -1000000000.0, 1000000000.0);
    let b = bound_f32(b, -1000000000.0, 1000000000.0);
    if a >= -1000000000.0 && a <= 1000000000.0 && b >= -1000000000.0 && b <= 1000000000.0 {
        bound_f32(a * b, -1000000000.0, 1000000000.0)
    } else {
        0.0
    }
}

/// Half of a +-1e9-capped value (attempt-8 log:
/// the inline `(width_f - capped) / 2.0` meet
/// offset left not_nan_sub/div-ox goals in the
/// huge decode_svg context; same caps, identity
/// on finite values).
fn half_1e9(a: f32) -> f32
{
    let a = bound_f32(a, -1000000000.0, 1000000000.0);
    if a >= -1000000000.0 && a <= 1000000000.0 {
        bound_f32(a / 2.0, -1000000000.0, 1000000000.0)
    } else {
        0.0
    }
}

/// Quotient with the denominator bounded away
/// from zero (ttf div_scale shape; attempt-8 log
/// not_nan_div-t in the line stroker): b clamps
/// to [1e-6, 1e9] -- the ellipse sites' former
/// `.max(1.0e-6)` under their 1e9 caps, and the
/// stroker's steps >= 1 -- a to +-1e9, result
/// to +-1e9 (callers cap tighter). Identity on
/// finite reachable values.
fn div_1e9(a: f32, b: f32) -> f32
{
    let a = bound_f32(a, -1000000000.0, 1000000000.0);
    let b = bound_f32(b, 0.000001, 1000000000.0);
    if a >= -1000000000.0 && a <= 1000000000.0 && b >= 0.000001 && b <= 1000000000.0 {
        bound_f32(a / b, -1000000000.0, 1000000000.0)
    } else {
        0.0
    }
}

/// trunc(x) from the IEEE bits (sbc/pcm idiom, r36
/// attempt 4): the float->int cast's exact-conversion
/// goal is false for fractional x, so every such cast
/// below goes through here. Bit-identical to the
/// saturating `x as i64` on the bounded ranges used.
fn trunc_i64(x: f32) -> i64 {
    let bits = x.to_bits();
    let exp = ((bits >> 23) & 0xff) as i64 - 127;
    let mant = ((bits & 0x007f_ffff) | 0x0080_0000) as u64;
    let mag = if exp < 0 {
        0
    } else if exp >= 63 {
        i64::MAX as u64
    } else if exp >= 23 {
        mant.wrapping_shl((exp - 23) as u32)
    } else {
        mant >> (23 - exp) as u32
    };
    let mag = mag & 0x7fff_ffff_ffff_ffff;
    if bits & 0x8000_0000 != 0 {
        (mag as i64).wrapping_neg()
    } else {
        mag as i64
    }
}

/// Whether finite x has a fractional part, from the
/// bits (floor/ceil: comparing against `t as f32`
/// would need the int->float exact-conversion goal).
fn has_frac(x: f32) -> bool {
    let bits = x.to_bits();
    let exp = ((bits >> 23) & 0xff) as i32;
    if exp < 127 {
        x != 0.0
    } else if exp >= 150 {
        false
    } else {
        bits & ((1u32 << ((150 - exp) & 31)).saturating_sub(1)) != 0
    }
}

fn clamp8(v: f32) -> u8 {
    if v.is_nan() {
        0
    } else {
        trunc_i64(v.min(255.0).max(0.0) + 0.5).clamp(0, 255) as u8
    }
}

/// Short description for logs: "png 64x48" style is the caller's
/// job; this names the format from magic bytes.
pub fn format_name(data: &[u8]) -> &'static str {
    if data.len() >= 8 && &data[..8] == b"\x89PNG\r\n\x1a\n" {
        "PNG"
    } else if data.len() >= 2 && data[0] == 0xFF && data[1] == 0xD8 {
        "JPEG"
    } else if data.len() >= 6 && (&data[..6] == b"GIF87a" || &data[..6] == b"GIF89a") {
        "GIF"
    } else if data.len() >= 12 && &data[..4] == b"RIFF" && &data[8..12] == b"WEBP" {
        "WebP"
    } else {
        "unknown"
    }
}

pub fn describe(img: &Image, data: &[u8]) -> String {
    alloc::format!(
        "{} {}x{} ({} bytes)",
        format_name(data),
        img.width,
        img.height,
        data.len()
    )
}

// ================= GIF (Stage 74, animation Stage 76) =================
//
// GIF87a/89a: LZW with variable code width and clear codes,
// interlaced row order, global/local colour tables,
// graphic-control transparency, delay and disposal
// (0/1 keep, 2 clear rect to transparent, 3 restore the
// canvas from before the frame), NETSCAPE2.0 loop count.
// Frames are composited onto the logical-screen canvas;
// `decode_gif` returns the first, `decode_animation` all.

/// Parse and composite every GIF frame. Returns (canvas
/// width, height, [(pixels, duration_ms)], loop count with
/// 0 = forever; no NETSCAPE block means play once).
fn parse_gif(
    data: &[u8],
) -> Result<(u32, u32, Vec<(Vec<u32>, u32)>, u32), &'static str> {
    if data.len() < 13 || (&data[..6] != b"GIF87a" && &data[..6] != b"GIF89a") {
        return Err("gif: bad signature");
    }
    let le16 = |i: usize| -> usize { data.get(i).copied().unwrap_or(0) as usize | ((data.get(i.saturating_add(1)).copied().unwrap_or(0) as usize) << 8) };
    let (screen_w, screen_h) = ((le16(6) & 0xFFFF) as u32, (le16(8) & 0xFFFF) as u32);
    let packed = data.get(10).copied().unwrap_or(0);
    let mut pos = 13usize;
    let read_table = |data: &[u8], pos: &mut usize, size_code: u8| -> Result<Vec<[u8; 3]>, &'static str> {
        let n = (1usize).wrapping_shl(((size_code & 7) as u32).saturating_add(1));
        if pos.saturating_add(n.saturating_mul(3)) > data.len() {
            return Err("gif: truncated colour table");
        }
        let mut table = Vec::with_capacity(n.min(256)); // r36 n<=256 by size_code
        for i in 0..n {
            let at = pos.saturating_add(i.saturating_mul(3));
            table.push([data.get(at).copied().unwrap_or(0), data.get(at.saturating_add(1)).copied().unwrap_or(0), data.get(at.saturating_add(2)).copied().unwrap_or(0)]);
        }
        *pos = pos.saturating_add(n.saturating_mul(3));
        Ok(table)
    };
    let global_table = if packed & 0x80 != 0 {
        read_table(data, &mut pos, packed & 0x07)?
    } else {
        Vec::new()
    };
    // Graphic control state for the next image.
    let mut trans_index: Option<u8> = None;
    let mut delay_ms: u32 = 100;
    let mut disposal: u8 = 0;
    let mut loop_count: u32 = 1;
    let mut canvas: Vec<u32> = Vec::new();
    let mut canvas_dims: Option<(u32, u32)> = None;
    let mut frames: Vec<(Vec<u32>, u32)> = Vec::new();
    'outer: loop {
        if pos >= data.len() {
            break;
        }
        match data.get(pos).copied().unwrap_or(0) {
            0x3B => break, // trailer
            0x21 => {
                // Extension: label byte, then sub-blocks.
                if pos.saturating_add(1) >= data.len() {
                    return Err("gif: truncated extension");
                }
                let label = data.get(pos.saturating_add(1)).copied().unwrap_or(0);
                pos = pos.saturating_add(2);
                if label == 0xF9 {
                    // Graphic control: fixed 4-byte block.
                    if pos >= data.len() || data.get(pos).copied().unwrap_or(0) != 4 || pos.saturating_add(6) > data.len() {
                        return Err("gif: bad graphic control block");
                    }
                    let gce_packed = data.get(pos.saturating_add(1)).copied().unwrap_or(0);
                    disposal = (gce_packed >> 2) & 0x07;
                    let delay_cs = data.get(pos.saturating_add(2)).copied().unwrap_or(0) as u32 | ((data.get(pos.saturating_add(3)).copied().unwrap_or(0) as u32) << 8);
                    // Browsers clamp 0-1cs delays to 100 ms.
                    delay_ms = if delay_cs <= 1 { 100 } else { delay_cs.saturating_mul(10) };
                    trans_index = if gce_packed & 0x01 != 0 {
                        Some(data.get(pos.saturating_add(4)).copied().unwrap_or(0))
                    } else {
                        None
                    };
                    pos = pos.saturating_add(6); // size, 4 bytes, terminator
                } else {
                    // Collect sub-block chain (for NETSCAPE2.0).
                    let mut blocks: Vec<&[u8]> = Vec::new();
                    loop {
                        if pos >= data.len() {
                            return Err("gif: truncated extension data");
                        }
                        let n = data.get(pos).copied().unwrap_or(0) as usize;
                        pos = pos.saturating_add(1);
                        if n == 0 {
                            break;
                        }
                        if pos.saturating_add(n) > data.len() {
                            return Err("gif: truncated extension data");
                        }
                        blocks.push(data.get(pos..pos.saturating_add(n)).unwrap_or(&[]));
                        pos = pos.saturating_add(n);
                    }
                    if label == 0xFF
                        && blocks.len() >= 2
                        && blocks.get(0).copied().unwrap_or(&[]) == b"NETSCAPE2.0"
                        && blocks.get(1).map(|b| b.len()).unwrap_or(0) == 3
                        && blocks.get(1).and_then(|b| b.get(0)).copied().unwrap_or(0) == 1
                    {
                        let b1 = blocks.get(1).copied().unwrap_or(&[]);
                        loop_count =
                            b1.get(1).copied().unwrap_or(0) as u32 | ((b1.get(2).copied().unwrap_or(0) as u32) << 8);
                    }
                }
            }
            0x2C => {
                if pos.saturating_add(10) > data.len() {
                    return Err("gif: truncated image descriptor");
                }
                let (left, top) = (le16(pos.saturating_add(1)), le16(pos.saturating_add(3)));
                let (iw, ih) = (le16(pos.saturating_add(5)), le16(pos.saturating_add(7)));
                let ipacked = data.get(pos.saturating_add(9)).copied().unwrap_or(0);
                pos = pos.saturating_add(10);
                let table = if ipacked & 0x80 != 0 {
                    read_table(data, &mut pos, ipacked & 0x07)?
                } else if !global_table.is_empty() {
                    global_table.clone()
                } else {
                    return Err("gif: no colour table");
                };
                if pos >= data.len() {
                    return Err("gif: missing LZW minimum code size");
                }
                let min_code = data.get(pos).copied().unwrap_or(0);
                pos = pos.saturating_add(1);
                let mut compressed: Vec<u8> = Vec::new();
                loop {
                    if pos >= data.len() {
                        return Err("gif: truncated image data");
                    }
                    let n = data.get(pos).copied().unwrap_or(0) as usize;
                    pos = pos.saturating_add(1);
                    if n == 0 {
                        break;
                    }
                    if pos.saturating_add(n) > data.len() {
                        return Err("gif: truncated image data");
                    }
                    compressed.extend_from_slice(data.get(pos..pos.saturating_add(n)).unwrap_or(&[]));
                    pos = pos.saturating_add(n);
                }
                // r36: validate canvas + frame size BEFORE LZW:
                // iw*ih up to 65535^2 drove a 4GiB with_capacity.
                let (cw0, ch0) = if screen_w > 0 && screen_h > 0 {
                    (screen_w, screen_h)
                } else {
                    ((iw & 0xFFFF) as u32, (ih & 0xFFFF) as u32)
                };
                check_dims(cw0, ch0)?;
                if iw.checked_mul(ih).map(|n| n > MAX_PIXELS).unwrap_or(true) {
                    return Err("gif: frame too large");
                }
                let indices = gif_lzw(&compressed, min_code, iw.saturating_mul(ih))?;
                // Canvas is the logical screen; a degenerate
                // screen size falls back to the image size.
                let (cw, ch) = *canvas_dims.get_or_insert_with(|| {
                    if screen_w > 0 && screen_h > 0 {
                        (screen_w, screen_h)
                    } else {
                        ((iw & 0xFFFF) as u32, (ih & 0xFFFF) as u32)
                    }
                });
                check_dims(cw, ch)?;
                if canvas.is_empty() {
                    canvas = vec![0u32; (cw as usize).saturating_mul(ch as usize)];
                }
                // Disposal 3 restores the pre-frame canvas.
                let saved = if disposal == 3 { Some(canvas.clone()) } else { None };
                let row_order: Vec<usize> = if ipacked & 0x40 != 0 {
                    let mut rows = Vec::with_capacity(ih);
                    for (start, step) in [(0usize, 8usize), (4, 8), (2, 4), (1, 2)] {
                        let mut y = start;
                        while y < ih {
                            rows.push(y);
                            y = y.saturating_add(step);
                        }
                    }
                    rows
                } else {
                    (0..ih).collect()
                };
                for (src_row, &y) in row_order.iter().enumerate() {
                    for x in 0..iw {
                        let idx = indices.get(src_row.saturating_mul(iw).saturating_add(x)).copied().unwrap_or(0);
                        if Some(idx) == trans_index {
                            continue;
                        }
                        let rgb = table
                            .get(idx as usize)
                            .ok_or("gif: palette index out of range")?;
                        let (cx, cy) = (left.saturating_add(x), top.saturating_add(y));
                        if cx < cw as usize && cy < ch as usize {
                            if let Some(slot) = canvas.get_mut(cy.saturating_mul(cw as usize).saturating_add(cx)) {
                                *slot = 0xFF00_0000
                                    | ((rgb.get(0).copied().unwrap_or(0) as u32) << 16)
                                    | ((rgb.get(1).copied().unwrap_or(0) as u32) << 8)
                                    | rgb.get(2).copied().unwrap_or(0) as u32;
                            }
                        }
                    }
                }
                // r36: cap checked before push (was one frame over)
                if frames.len() >= MAX_ANIM_FRAMES
                    || frames.len().saturating_add(1).saturating_mul(cw as usize).saturating_mul(ch as usize) > MAX_ANIM_PIXELS
                {
                    break 'outer;
                }
                frames.push((canvas.clone(), delay_ms));
                // Apply disposal before the next frame.
                match disposal {
                    2 => {
                        for y in top..top.saturating_add(ih).min(ch as usize) {
                            for x in left..left.saturating_add(iw).min(cw as usize) {
                                if let Some(slot) = canvas.get_mut(y.saturating_mul(cw as usize).saturating_add(x)) { *slot = 0; }
                            }
                        }
                    }
                    3 => {
                        if let Some(saved) = saved {
                            canvas = saved;
                        }
                    }
                    _ => {}
                }
                trans_index = None;
                disposal = 0;
                delay_ms = 100;
            }
            _ => return Err("gif: unknown block type"),
        }
    }
    if frames.is_empty() {
        return Err("gif: no image block");
    }
    let (cw, ch) = canvas_dims.unwrap_or((0, 0));
    Ok((cw, ch, frames, loop_count))
}

pub fn decode_gif(data: &[u8]) -> Result<Image, &'static str> {
    if data.len() < 13 {
        return Err("gif: bad signature"); // r36 explicit gate
    }
    let (w, h, mut frames, _) = parse_gif(data)?;
    let (pixels, _) = frames.remove(0);
    Ok(Image { width: w, height: h, pixels, intrinsic_width: None, intrinsic_height: None, intrinsic_ratio: None, svg_meet: false })
}

/// GIF LZW decompression to exactly `expected` palette
/// indices (a short stream is an error; surplus indices
/// after the image is full are ignored, as encoders pad).
fn gif_lzw(data: &[u8], min_code: u8, expected: usize) -> Result<Vec<u8>, &'static str> {
    if !(2..=8).contains(&min_code) {
        return Err("gif: bad LZW minimum code size");
    }
    let clear = (1u16).wrapping_shl((min_code & 15) as u32);
    let eoi = clear.saturating_add(1);
    // Dictionary as (prefix code, suffix byte) chains; entry
    // < clear is a literal. 4096 entries max (12-bit codes).
    let mut prefix = [0u16; 4096];
    let mut suffix = [0u8; 4096];
    let mut out: Vec<u8> = Vec::with_capacity(expected);
    let mut bit_pos = 0usize;
    let total_bits = data.len().saturating_mul(8);
    let read_code = |bit_pos: &mut usize, width: u32| -> Option<u16> {
        if bit_pos.saturating_add(width as usize) > total_bits {
            return None;
        }
        let mut v = 0u32;
        for i in 0..width as usize {
            let p = bit_pos.saturating_add(i);
            v |= (((data.get(p / 8).copied().unwrap_or(0) >> ((p % 8) as u8 & 7)) & 1) as u32).wrapping_shl((i & 31) as u32);
        }
        *bit_pos = bit_pos.saturating_add(width as usize);
        Some((v & 0xFFFF) as u16)
    };
    let mut width = (min_code as u32).saturating_add(1);
    let mut next_code = eoi.saturating_add(1);
    let mut prev: Option<u16> = None;
    let mut stack: Vec<u8> = Vec::new();
    while out.len() < expected {
        let Some(code) = read_code(&mut bit_pos, width) else {
            break;
        };
        if code == clear {
            width = (min_code as u32).saturating_add(1);
            next_code = eoi.saturating_add(1);
            prev = None;
            continue;
        }
        if code == eoi {
            break;
        }
        // Expand the string for `code` (KwKwK: code == the
        // next dictionary slot means prev-string + its own
        // first byte).
        stack.clear();
        let first_byte: u8;
        if code < next_code {
            let mut c = code;
            while c >= clear {
                stack.push(suffix.get((c & 4095) as usize).copied().unwrap_or(0));
                c = prefix.get((c & 4095) as usize).copied().unwrap_or(0);
            }
            first_byte = (c & 0xFF) as u8;
            stack.push(first_byte);
        } else if code == next_code {
            let Some(p) = prev else {
                return Err("gif: LZW code with no previous string");
            };
            let mut c = p;
            while c >= clear {
                stack.push(suffix.get((c & 4095) as usize).copied().unwrap_or(0));
                c = prefix.get((c & 4095) as usize).copied().unwrap_or(0);
            }
            first_byte = (c & 0xFF) as u8;
            stack.push(first_byte);
            // The extra trailing byte is the string's first
            // byte, emitted first after reversal below by
            // pushing it under the stack.
            // (Handled by inserting at the front of output
            // order: see emit loop.)
            // Emit: reversed stack, then first_byte again.
            for &b in stack.iter().rev() {
                out.push(b);
            }
            out.push(first_byte);
            // Add dictionary entry prev + first_byte.
            if next_code < 4096 {
                if let Some(slot) = prefix.get_mut((next_code & 4095) as usize) { *slot = p; }
                if let Some(slot) = suffix.get_mut((next_code & 4095) as usize) { *slot = first_byte; }
                next_code = next_code.saturating_add(1);
                if next_code == (1u16).wrapping_shl(width & 15) && width < 12 {
                    width = width.saturating_add(1);
                }
            }
            prev = Some(code);
            continue;
        } else {
            return Err("gif: LZW code out of range");
        }
        for &b in stack.iter().rev() {
            out.push(b);
        }
        if let Some(p) = prev {
            if next_code < 4096 {
                if let Some(slot) = prefix.get_mut((next_code & 4095) as usize) { *slot = p; }
                if let Some(slot) = suffix.get_mut((next_code & 4095) as usize) { *slot = first_byte; }
                next_code = next_code.saturating_add(1);
                // Code width grows as soon as the next slot
                // to be assigned reaches 2^width: the encoder
                // is one dictionary entry ahead of the
                // decoder, so it widens before emitting a
                // code that needs the extra bit (verified
                // against PIL-encoded noise/gradient GIFs
                // that fill the 12-bit dictionary).
                if next_code == (1u16).wrapping_shl(width & 15) && width < 12 {
                    width = width.saturating_add(1);
                }
            }
        }
        prev = Some(code);
    }
    if out.len() < expected {
        return Err("gif: LZW stream short of image size");
    }
    out.truncate(expected);
    Ok(out)
}

// ================= WebP lossless (VP8L, Stage 74) =================
//
// RIFF container + VP8L bitstream per the WebP Lossless
// Bitstream Specification: all four transforms (predictor,
// cross-colour, subtract-green, colour-indexing with pixel
// bundling), meta prefix codes (entropy image), colour
// cache, LZ77 backward references with the 120-entry
// neighbourhood distance map, simple + normal prefix codes.
// Extended files (VP8X) with a VP8L image chunk work, as do
// animated files (all frames composited, Stage 76). Lossy
// VP8 and ALPH alpha live in vp8.rs (Stage 76).

struct Vp8lBits<'a> {
    data: &'a [u8],
    pos: usize, // bit position
}

impl<'a> Vp8lBits<'a> {
    fn new(data: &'a [u8]) -> Self {
        Self { data, pos: 0 }
    }
    fn read(&mut self, n: u32) -> Result<u32, &'static str> {
        if self.pos.saturating_add(n as usize) > self.data.len().saturating_mul(8) {
            return Err("webp: truncated bitstream");
        }
        let mut v = 0u32;
        for i in 0..n as usize {
            let p = self.pos.saturating_add(i);
            v |= (((self.data.get(p / 8).copied().unwrap_or(0) >> ((p % 8) as u8 & 7)) & 1) as u32).wrapping_shl((i & 31) as u32);
        }
        self.pos = self.pos.saturating_add(n as usize);
        Ok(v)
    }
}

/// Canonical prefix code for VP8L. `single` is the
/// one-symbol tree (decodes consuming no bits); an empty
/// code errors if used.
struct Vp8lHuff {
    counts: [u16; 16],
    symbols: Vec<u16>,
    single: Option<u16>,
    empty: bool,
}

impl Vp8lHuff {
    fn from_lengths(lengths: &[u8]) -> Result<Self, &'static str> {
        let mut counts = [0u16; 16];
        let mut nonzero = 0usize;
        let mut last_sym = 0u16;
        for (i, &l) in lengths.iter().enumerate() {
            if l > 15 {
                return Err("webp: bad code length");
            }
            if l > 0 {
                if let Some(c) = counts.get_mut((l & 15) as usize) { *c = c.saturating_add(1); }
                nonzero = nonzero.saturating_add(1);
                last_sym = (i & 0xFFFF) as u16;
            }
        }
        if nonzero == 0 {
            return Ok(Self { counts, symbols: Vec::new(), single: None, empty: true });
        }
        if nonzero == 1 {
            // Single leaf: length must be 1 per spec, and it
            // consumes no bits when used.
            return Ok(Self { counts, symbols: Vec::new(), single: Some(last_sym), empty: false });
        }
        // Full-tree check: sum of 2^-len == 1.
        let mut left: i32 = 1;
        for len in 1..16 {
            left = left.wrapping_shl(1);
            left = left.saturating_sub(counts.get(len).copied().unwrap_or(0) as i32);
            if left < 0 {
                return Err("webp: over-subscribed prefix code");
            }
        }
        // Incomplete codes (left > 0) are accepted: the
        // canonical codes that exist still decode, and a
        // stream that uses a missing path errors in decode.
        // (libwebp's table builder likewise fills the gaps;
        // its encoder can emit incomplete codes when code
        // lengths are truncated by max_symbol.)
        let _ = left;
        let mut offsets = [0u16; 16];
        for i in 1..15 {
            let v = offsets.get(i).copied().unwrap_or(0).saturating_add(counts.get(i).copied().unwrap_or(0));
            if let Some(o) = offsets.get_mut(i.saturating_add(1)) { *o = v; }
        }
        let total: usize = counts.iter().map(|&c| c as usize).sum();
        let mut symbols = vec![0u16; total];
        for (sym, &l) in lengths.iter().enumerate() {
            if l != 0 {
                let at = offsets.get((l & 15) as usize).copied().unwrap_or(0) as usize;
                if let Some(s) = symbols.get_mut(at) { *s = (sym & 0xFFFF) as u16; }
                if let Some(o) = offsets.get_mut((l & 15) as usize) { *o = o.saturating_add(1); }
            }
        }
        Ok(Self { counts, symbols, single: None, empty: false })
    }

    fn decode(&self, br: &mut Vp8lBits) -> Result<u16, &'static str> {
        if let Some(s) = self.single {
            return Ok(s);
        }
        if self.empty {
            return Err("webp: empty prefix code used");
        }
        let mut code: i32 = 0;
        let mut first: i32 = 0;
        let mut index: i32 = 0;
        for len in 1..16 {
            code = code.wrapping_shl(1) | (br.read(1)? & 1) as i32;
            let count = self.counts.get(len).copied().unwrap_or(0) as i32;
            if code.saturating_sub(count) < first {
                let at = index.saturating_add(code.saturating_sub(first)).max(0) as usize;
                return Ok(self.symbols.get(at).copied().unwrap_or(0));
            }
            index = index.saturating_add(count);
            first = first.saturating_add(count).wrapping_shl(1);
        }
        Err("webp: bad prefix code")
    }
}

/// Read one prefix code (simple or normal) for an alphabet
/// of `alphabet` symbols.
fn vp8l_read_huff(br: &mut Vp8lBits, alphabet: usize) -> Result<Vp8lHuff, &'static str> {
    if br.read(1)? == 1 {
        // Simple: 1 or 2 symbols, each length 1.
        let num = (br.read(1)? & 1) as usize + 1;
        let is_first_8bits = br.read(1)? & 1;
        let sym0 = br.read(1u32.saturating_add(7u32.saturating_mul(is_first_8bits)))? as usize;
        let mut lengths = vec![0u8; alphabet];
        if sym0 >= alphabet {
            return Err("webp: simple-code symbol out of range");
        }
        if let Some(slot) = lengths.get_mut(sym0) { *slot = 1; }
        if num == 2 {
            let sym1 = (br.read(8)? & 0xFF) as usize;
            if sym1 >= alphabet {
                return Err("webp: simple-code symbol out of range");
            }
            if let Some(slot) = lengths.get_mut(sym1) { *slot = 1; }
        }
        return Vp8lHuff::from_lengths(&lengths);
    }
    // Normal: code-length code, then lengths.
    const ORDER: [usize; 19] = [17, 18, 0, 1, 2, 3, 4, 5, 16, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15];
    let num_cl = 4usize.saturating_add((br.read(4)? & 15) as usize);
    let mut cl_lengths = [0u8; 19];
    for i in 0..num_cl {
        let at = ORDER.get(i).copied().unwrap_or(0).min(18);
        if let Some(slot) = cl_lengths.get_mut(at) { *slot = (br.read(3)? & 7) as u8; }
    }
    let cl_code = Vp8lHuff::from_lengths(&cl_lengths)?;
    let max_symbol = if br.read(1)? == 0 {
        alphabet
    } else {
        let length_nbits = 2u32.saturating_add(2u32.saturating_mul(br.read(3)? & 7));
        2usize.saturating_add(br.read(length_nbits)? as usize)
    };
    if max_symbol > alphabet {
        return Err("webp: max_symbol beyond alphabet");
    }
    let mut lengths = vec![0u8; alphabet];
    let mut i = 0usize;
    let mut prev_nonzero = 8u8;
    // max_symbol counts code-length *symbols read* (each
    // literal or repeat instruction), not positions filled:
    // a repeat instruction counts once however many lengths
    // it emits. (Spec: "maximum number of different read
    // symbols"; libwebp decrements it once per iteration.)
    let mut read_symbols = 0usize;
    while i < alphabet && read_symbols < max_symbol {
        read_symbols = read_symbols.saturating_add(1);
        let sym = cl_code.decode(br)?;
        match sym {
            0..=15 => {
                if let Some(slot) = lengths.get_mut(i) { *slot = (sym & 0xFF) as u8; }
                if sym != 0 {
                    prev_nonzero = (sym & 0xFF) as u8;
                }
                i = i.saturating_add(1);
            }
            16 => {
                let rep = 3usize.saturating_add((br.read(2)? & 3) as usize);
                if i.saturating_add(rep) > alphabet {
                    return Err("webp: code-length repeat overflow");
                }
                for _ in 0..rep {
                    if let Some(slot) = lengths.get_mut(i) { *slot = prev_nonzero; }
                    i = i.saturating_add(1);
                }
            }
            17 => {
                let rep = 3usize.saturating_add((br.read(3)? & 7) as usize);
                if i.saturating_add(rep) > alphabet {
                    return Err("webp: code-length repeat overflow");
                }
                i = i.saturating_add(rep);
            }
            18 => {
                let rep = 11usize.saturating_add((br.read(7)? & 127) as usize);
                if i.saturating_add(rep) > alphabet {
                    return Err("webp: code-length repeat overflow");
                }
                i = i.saturating_add(rep);
            }
            _ => return Err("webp: bad code-length symbol"),
        }
    }
    Vp8lHuff::from_lengths(&lengths)
}

struct Vp8lGroup {
    codes: [Vp8lHuff; 5], // green/length/cache, red, blue, alpha, distance
}

fn vp8l_read_group(br: &mut Vp8lBits, cache_size: usize) -> Result<Vp8lGroup, &'static str> {
    Ok(Vp8lGroup {
        codes: [
            vp8l_read_huff(br, 256usize.saturating_add(24).saturating_add(cache_size))?,
            vp8l_read_huff(br, 256)?,
            vp8l_read_huff(br, 256)?,
            vp8l_read_huff(br, 256)?,
            vp8l_read_huff(br, 40)?,
        ],
    })
}

/// Length/distance prefix value (spec §5.2.2).
fn vp8l_prefix_value(br: &mut Vp8lBits, prefix: u16) -> Result<usize, &'static str> {
    if prefix < 4 {
        return Ok((prefix as usize).saturating_add(1));
    }
    let extra_bits = ((prefix as u32).saturating_sub(2)) >> 1;
    let offset = (2u32.saturating_add(prefix as u32 & 1)).wrapping_shl(extra_bits & 31);
    Ok(offset.saturating_add(br.read(extra_bits & 31)?).saturating_add(1) as usize)
}

/// The 120 neighbourhood distance offsets (dx, dy-up),
/// spec §5.2.2, in code order.
const VP8L_DIST_MAP: [(i32, i32); 120] = [
    (0, 1), (1, 0), (1, 1), (-1, 1), (0, 2), (2, 0), (1, 2), (-1, 2), (2, 1), (-2, 1),
    (2, 2), (-2, 2), (0, 3), (3, 0), (1, 3), (-1, 3), (3, 1), (-3, 1), (2, 3), (-2, 3),
    (3, 2), (-3, 2), (0, 4), (4, 0), (1, 4), (-1, 4), (4, 1), (-4, 1), (3, 3), (-3, 3),
    (2, 4), (-2, 4), (4, 2), (-4, 2), (0, 5), (3, 4), (-3, 4), (4, 3), (-4, 3), (5, 0),
    (1, 5), (-1, 5), (5, 1), (-5, 1), (2, 5), (-2, 5), (5, 2), (-5, 2), (4, 4), (-4, 4),
    (3, 5), (-3, 5), (5, 3), (-5, 3), (0, 6), (6, 0), (1, 6), (-1, 6), (6, 1), (-6, 1),
    (2, 6), (-2, 6), (6, 2), (-6, 2), (4, 5), (-4, 5), (5, 4), (-5, 4), (3, 6), (-3, 6),
    (6, 3), (-6, 3), (0, 7), (7, 0), (1, 7), (-1, 7), (5, 5), (-5, 5), (7, 1), (-7, 1),
    (4, 6), (-4, 6), (6, 4), (-6, 4), (2, 7), (-2, 7), (7, 2), (-7, 2), (3, 7), (-3, 7),
    (7, 3), (-7, 3), (5, 6), (-5, 6), (6, 5), (-6, 5), (8, 0), (4, 7), (-4, 7), (7, 4),
    (-7, 4), (8, 1), (8, 2), (6, 6), (-6, 6), (8, 3), (5, 7), (-5, 7), (7, 5), (-7, 5),
    (8, 4), (6, 7), (-6, 7), (7, 6), (-7, 6), (8, 5), (7, 7), (-7, 7), (8, 6), (8, 7),
];

/// Decode an entropy-coded image (no transforms, no meta
/// prefix) of w x h ARGB pixels. Used for transform data,
/// palettes and the entropy image.
fn vp8l_decode_entropy_image(
    br: &mut Vp8lBits,
    w: usize,
    h: usize,
) -> Result<Vec<u32>, &'static str> {
    let (cache_bits, cache_size) = vp8l_read_cache_info(br)?;
    let group = vp8l_read_group(br, cache_size)?;
    vp8l_decode_pixels(br, w, h, &[group], None, 0, cache_bits)
}

fn vp8l_read_cache_info(br: &mut Vp8lBits) -> Result<(u32, usize), &'static str> {
    if br.read(1)? == 0 {
        Ok((0, 0))
    } else {
        let bits = br.read(4)?;
        if !(1..=11).contains(&bits) {
            return Err("webp: bad colour-cache size");
        }
        Ok((bits, (1usize).wrapping_shl(bits & 63)))
    }
}

/// Core pixel loop. `entropy` is (image, prefix_bits,
/// entropy_width) when meta prefix codes are in use.
fn vp8l_decode_pixels(
    br: &mut Vp8lBits,
    w: usize,
    h: usize,
    groups: &[Vp8lGroup],
    entropy: Option<(&[u32], u32, usize)>,
    _unused: u32,
    cache_bits: u32,
) -> Result<Vec<u32>, &'static str> {
    let total = w.checked_mul(h).ok_or("webp: image too large")?;
    if total > MAX_PIXELS {
        return Err("webp: image too large"); // r36 explicit alloc cap
    }
    let mut pixels: Vec<u32> = Vec::with_capacity(total);
    let mut cache: Vec<u32> = if cache_bits > 0 {
        vec![0u32; (1usize).wrapping_shl(cache_bits & 63)]
    } else {
        Vec::new()
    };
    let cache_insert = |cache: &mut Vec<u32>, px: u32| {
        if cache_bits > 0 {
            let idx = (0x1e35a7bdu32.wrapping_mul(px) >> (32u32.saturating_sub(cache_bits) & 31)) as usize;
            if let Some(slot) = cache.get_mut(idx) { *slot = px; }
        }
    };
    while pixels.len() < total {
        let (x, y) = (pixels.len() % w.max(1), pixels.len() / w.max(1));
        let group = match entropy {
            Some((img, prefix_bits, ew)) => {
                let pos = (y >> (prefix_bits & 63)).saturating_mul(ew).saturating_add(x >> (prefix_bits & 63));
                let meta = ((img.get(pos).copied().unwrap_or(0) >> 8) & 0xFFFF) as usize;
                groups.get(meta).ok_or("webp: meta prefix code out of range")?
            }
            None => groups.get(0).ok_or("webp: no prefix code group")?,
        };
        let sym = group.codes.get(0).ok_or("webp: no prefix code")?.decode(br)?;
        if sym < 256 {
            let green = sym as u32;
            let red = group.codes.get(1).ok_or("webp: no prefix code")?.decode(br)? as u32;
            let blue = group.codes.get(2).ok_or("webp: no prefix code")?.decode(br)? as u32;
            let alpha = group.codes.get(3).ok_or("webp: no prefix code")?.decode(br)? as u32;
            let px = (alpha << 24) | (red << 16) | (green << 8) | blue;
            pixels.push(px);
            cache_insert(&mut cache, px);
        } else if sym < 256 + 24 {
            let length = vp8l_prefix_value(br, sym.saturating_sub(256))?;
            let dist_sym = group.codes.get(4).ok_or("webp: no prefix code")?.decode(br)?;
            let dist_code = vp8l_prefix_value(br, dist_sym)?;
            let dist = if dist_code <= 120 {
                let (dx, dy) = VP8L_DIST_MAP.get(dist_code.saturating_sub(1)).copied().unwrap_or((0, 1));
                let d = dx.saturating_add(dy.saturating_mul((w & 0xFFFF) as i32));
                if d < 1 { 1 } else { d as usize }
            } else {
                dist_code.saturating_sub(120)
            };
            if dist > pixels.len() {
                return Err("webp: backward reference before image start");
            }
            if length > total.saturating_sub(pixels.len()) {
                return Err("webp: backward reference overruns image");
            }
            let start = pixels.len().saturating_sub(dist);
            for i in 0..length {
                let px = pixels.get(start.saturating_add(i)).copied().unwrap_or(0);
                pixels.push(px);
                cache_insert(&mut cache, px);
            }
        } else {
            let idx = sym.saturating_sub(280) as usize;
            let px = *cache.get(idx).ok_or("webp: colour-cache index out of range")?;
            pixels.push(px);
            cache_insert(&mut cache, px);
        }
    }
    Ok(pixels)
}

enum Vp8lTransform {
    Predictor { size_bits: u32, tiles: Vec<u32>, tile_w: usize, width: usize },
    CrossColor { size_bits: u32, tiles: Vec<u32>, tile_w: usize, width: usize },
    SubtractGreen { width: usize },
    ColorIndex { palette: Vec<u32>, width_bits: u32, width: usize },
}

impl Vp8lTransform {
    fn width(&self) -> usize {
        match self {
            Vp8lTransform::Predictor { width, .. }
            | Vp8lTransform::CrossColor { width, .. }
            | Vp8lTransform::SubtractGreen { width }
            | Vp8lTransform::ColorIndex { width, .. } => *width,
        }
    }
}

fn div_round_up(n: usize, d: usize) -> usize {
    if d == 0 {
        return 0; // r36: was div-by-zero panic for direct callers
    }
    n.saturating_add(d.saturating_sub(1)) / d.max(1)
}

/// Decode a VP8L bitstream (the chunk payload, starting at
/// the 0x2f signature) to ARGB pixels.
pub(crate) fn decode_vp8l(data: &[u8]) -> Result<Image, &'static str> {
    let mut br = Vp8lBits::new(data);
    if br.read(8)? != 0x2f {
        return Err("webp: bad VP8L signature");
    }
    let width = (br.read(14)? & 0x3FFF) as usize + 1;
    let height = (br.read(14)? & 0x3FFF) as usize + 1;
    let _alpha_is_used = br.read(1)?;
    if br.read(3)? != 0 {
        return Err("webp: unsupported VP8L version");
    }
    check_dims((width & 0xFFFF) as u32, (height & 0xFFFF) as u32)?;
    decode_vp8l_body(&mut br, width, height)
}

/// Decode a VP8L body with externally supplied dimensions:
/// the ALPH chunk form, which omits the signature and the
/// 14-bit width/height fields and starts at the transform
/// flags.
pub(crate) fn decode_vp8l_sized(data: &[u8], width: u32, height: u32) -> Result<Image, &'static str> {
    check_dims(width, height)?;
    let mut br = Vp8lBits::new(data);
    decode_vp8l_body(&mut br, width as usize, height as usize)
}

fn decode_vp8l_body(br: &mut Vp8lBits, width: usize, height: usize) -> Result<Image, &'static str> {
    // Transforms, in stream order. `cur_w` is the coded width
    // at this stage (colour indexing narrows it).
    let mut transforms: Vec<Vp8lTransform> = Vec::new();
    let mut seen = [false; 4];
    let mut cur_w = width;
    while br.read(1)? == 1 {
        let ttype = (br.read(2)? & 3) as usize;
        if seen.get(ttype).copied().unwrap_or(false) {
            return Err("webp: duplicate transform");
        }
        if let Some(slot) = seen.get_mut(ttype) { *slot = true; }
        match ttype {
            0 | 1 => {
                let size_bits = (br.read(3)? & 7).saturating_add(2);
                let tile = (1usize).wrapping_shl(size_bits & 63);
                let tile = if tile == 0 { 1 } else { tile };
                let tile_w = div_round_up(cur_w, tile);
                let tile_h = div_round_up(height, tile);
                let tiles = vp8l_decode_entropy_image(br, tile_w, tile_h)?;
                if ttype == 0 {
                    transforms.push(Vp8lTransform::Predictor {
                        size_bits, tiles, tile_w, width: cur_w,
                    });
                } else {
                    transforms.push(Vp8lTransform::CrossColor {
                        size_bits, tiles, tile_w, width: cur_w,
                    });
                }
            }
            2 => transforms.push(Vp8lTransform::SubtractGreen { width: cur_w }),
            _ => {
                let num_colors = (br.read(8)? & 0xFF) as usize + 1;
                let mut palette = vp8l_decode_entropy_image(br, num_colors, 1)?;
                // Palette is delta-coded per channel.
                for i in 1..palette.len() {
                    let v = add_argb(palette.get(i).copied().unwrap_or(0), palette.get(i.saturating_sub(1)).copied().unwrap_or(0));
                    if let Some(slot) = palette.get_mut(i) { *slot = v; }
                }
                let width_bits = if num_colors <= 2 {
                    3
                } else if num_colors <= 4 {
                    2
                } else if num_colors <= 16 {
                    1
                } else {
                    0
                };
                transforms.push(Vp8lTransform::ColorIndex {
                    palette, width_bits, width: cur_w,
                });
                let tile = (1usize).wrapping_shl(width_bits & 63);
                cur_w = div_round_up(cur_w, if tile == 0 { 1 } else { tile });
            }
        }
    }

    // Main image: colour-cache info, meta prefix, groups, pixels.
    let (cache_bits, cache_size) = vp8l_read_cache_info(br)?;
    let mut entropy_img: Vec<u32> = Vec::new();
    let mut prefix_bits = 0u32;
    let mut entropy_w = 0usize;
    let num_groups = if br.read(1)? == 1 {
        prefix_bits = (br.read(3)? & 7).saturating_add(2);
        let tile = (1usize).wrapping_shl(prefix_bits & 63);
        let tile = if tile == 0 { 1 } else { tile };
        entropy_w = div_round_up(cur_w, tile);
        let entropy_h = div_round_up(height, tile);
        entropy_img = vp8l_decode_entropy_image(br, entropy_w, entropy_h)?;
        let max_meta = entropy_img
            .iter()
            .map(|p| ((p >> 8) & 0xFFFF) as usize)
            .max()
            .unwrap_or(0);
        if max_meta >= 2048 {
            return Err("webp: too many prefix-code groups");
        }
        max_meta.saturating_add(1)
    } else {
        1
    };
    let mut groups: Vec<Vp8lGroup> = Vec::with_capacity(num_groups);
    for _ in 0..num_groups {
        groups.push(vp8l_read_group(br, cache_size)?);
    }
    let entropy = if entropy_img.is_empty() {
        None
    } else {
        Some((entropy_img.as_slice(), prefix_bits, entropy_w))
    };
    let mut pixels = vp8l_decode_pixels(br, cur_w, height, &groups, entropy, 0, cache_bits)?;
    let mut img_w = cur_w;

    // Inverse transforms, last-read first.
    for t in transforms.iter().rev() {
        match t {
            Vp8lTransform::SubtractGreen { .. } => {
                for px in pixels.iter_mut() {
                    let g = (*px >> 8) & 0xFF;
                    let r = (((*px >> 16) & 0xFF).saturating_add(g)) & 0xFF;
                    let b = ((*px & 0xFF).saturating_add(g)) & 0xFF;
                    *px = (*px & 0xFF00_FF00) | (r << 16) | b;
                }
            }
            Vp8lTransform::ColorIndex { palette, width_bits, width: out_w } => {
                let per = (1usize).wrapping_shl(width_bits & 63).max(1);
                let bits_each = 8usize / per;
                let mask = (1u32).wrapping_shl((bits_each & 31) as u32).saturating_sub(1);
                let mut out = vec![0u32; out_w.saturating_mul(height)]; // r36 capped dims
                for y in 0..height {
                    for x in 0..*out_w {
                        let packed = pixels.get(y.saturating_mul(img_w).saturating_add(x / per)).copied().unwrap_or(0);
                        let idx = ((packed >> 8) >> (((x % per).saturating_mul(bits_each) & 31) as u32)) & mask;
                        if let Some(slot) = out.get_mut(y.saturating_mul(*out_w).saturating_add(x)) {
                            *slot = palette.get(idx as usize).copied().unwrap_or(0);
                        }
                    }
                }
                pixels = out;
                img_w = *out_w;
            }
            Vp8lTransform::Predictor { size_bits, tiles, tile_w, .. } => {
                vp8l_inverse_predictor(&mut pixels, img_w, height, *size_bits, tiles, *tile_w)?;
            }
            Vp8lTransform::CrossColor { size_bits, tiles, tile_w, .. } => {
                vp8l_inverse_cross_color(&mut pixels, img_w, height, *size_bits, tiles, *tile_w);
            }
        }
        debug_assert_eq!(img_w, t.width());
    }
    if img_w != width {
        return Err("webp: transform width mismatch");
    }
    Ok(Image { width: (width & 0xFFFF_FFFF) as u32, height: (height & 0xFFFF_FFFF) as u32, pixels, intrinsic_width: None, intrinsic_height: None, intrinsic_ratio: None, svg_meet: false })
}

/// Per-channel wrapping add of two ARGB pixels.
fn add_argb(a: u32, b: u32) -> u32 {
    let mut out = 0u32;
    for i in 0..4u32 {
        let shift = i.saturating_mul(8);
        let v = ((a >> (shift & 31)) & 0xFF).saturating_add((b >> (shift & 31)) & 0xFF);
        out |= (v & 0xFF).wrapping_shl(shift & 31);
    }
    out
}

fn avg2_px(a: u32, b: u32) -> u32 {
    let mut out = 0u32;
    for i in 0..4u32 {
        let shift = i.saturating_mul(8);
        out |= (((a >> (shift & 31)) & 0xFF).saturating_add((b >> (shift & 31)) & 0xFF) / 2).wrapping_shl(shift & 31);
    }
    out
}

fn vp8l_predict(mode: u32, l: u32, t: u32, tl: u32, tr: u32) -> Result<u32, &'static str> {
    Ok(match mode {
        0 => 0xFF00_0000,
        1 => l,
        2 => t,
        3 => tr,
        4 => tl,
        5 => avg2_px(avg2_px(l, tr), t),
        6 => avg2_px(l, tl),
        7 => avg2_px(l, t),
        8 => avg2_px(tl, t),
        9 => avg2_px(t, tr),
        10 => avg2_px(avg2_px(l, tl), avg2_px(t, tr)),
        11 => {
            // Select: L or T, whichever is closer (Manhattan)
            // to L + T - TL per channel.
            let (mut pl, mut pt) = (0i32, 0i32);
            for i in 0..4u32 {
                let shift = i.saturating_mul(8);
                let (lv, tv, tlv) = (
                    ((l >> shift) & 0xFF) as i32,
                    ((t >> shift) & 0xFF) as i32,
                    ((tl >> shift) & 0xFF) as i32,
                );
                let p = lv.saturating_add(tv).saturating_sub(tlv);
                pl = pl.saturating_add(p.saturating_sub(lv).saturating_abs());
                pt = pt.saturating_add(p.saturating_sub(tv).saturating_abs());
            }
            if pl < pt { l } else { t }
        }
        12 | 13 => {
            let mut out = 0u32;
            for i in 0..4u32 {
                let shift = i.saturating_mul(8);
                let (lv, tv, tlv) = (
                    ((l >> shift) & 0xFF) as i32,
                    ((t >> shift) & 0xFF) as i32,
                    ((tl >> shift) & 0xFF) as i32,
                );
                let v = if mode == 12 {
                    lv.saturating_add(tv).saturating_sub(tlv)
                } else {
                    let a = lv.saturating_add(tv) / 2;
                    a.saturating_add(a.saturating_sub(tlv) / 2)
                };
                out |= ((v.clamp(0, 255) & 0xFF) as u32).wrapping_shl(shift & 31);
            }
            out
        }
        _ => return Err("webp: bad predictor mode"),
    })
}

fn vp8l_inverse_predictor(
    pixels: &mut [u32],
    w: usize,
    h: usize,
    size_bits: u32,
    tiles: &[u32],
    tile_w: usize,
) -> Result<(), &'static str> {
    for y in 0..h {
        for x in 0..w {
            let i = y.saturating_mul(w).saturating_add(x);
            let pred = if x == 0 && y == 0 {
                0xFF00_0000
            } else if y == 0 {
                pixels.get(i.saturating_sub(1)).copied().unwrap_or(0) // top row: L
            } else if x == 0 {
                pixels.get(i.saturating_sub(w)).copied().unwrap_or(0) // left column: T
            } else {
                let tile = tiles.get((y >> (size_bits & 63)).saturating_mul(tile_w).saturating_add(x >> (size_bits & 63))).copied().unwrap_or(0);
                let mode = (tile >> 8) & 0xFF;
                let l = pixels.get(i.saturating_sub(1)).copied().unwrap_or(0);
                let t = pixels.get(i.saturating_sub(w)).copied().unwrap_or(0);
                let tl = pixels.get(i.saturating_sub(w).saturating_sub(1)).copied().unwrap_or(0);
                // Rightmost column: TR is the leftmost pixel
                // of the current row (spec §4.1).
                let tr = if x.saturating_add(1) < w { pixels.get(i.saturating_sub(w).saturating_add(1)).copied().unwrap_or(0) } else { pixels.get(y.saturating_mul(w)).copied().unwrap_or(0) };
                vp8l_predict(mode, l, t, tl, tr)?
            };
            let v = add_argb(pixels.get(i).copied().unwrap_or(0), pred);
            if let Some(slot) = pixels.get_mut(i) { *slot = v; }
        }
    }
    Ok(())
}

fn vp8l_inverse_cross_color(
    pixels: &mut [u32],
    w: usize,
    h: usize,
    size_bits: u32,
    tiles: &[u32],
    tile_w: usize,
) {
    // Tile pixel channels: red = red_to_blue multiplier,
    // green = green_to_blue, blue = green_to_red (each a
    // signed 3.5 fixed-point value). Channel values fed to
    // the delta are signed bytes.
    let delta = |t: u8, c: u8| -> i32 {
        // r36 attempt 4: signed-byte value by arithmetic
        // (the `as i8` reinterpretation cast's InRange
        // goal is false above 127).
        let ti = t as i32;
        let ti = if ti >= 128 { ti - 256 } else { ti };
        let ci = c as i32;
        let ci = if ci >= 128 { ci - 256 } else { ci };
        ti.saturating_mul(ci) >> 5
    };
    for y in 0..h {
        for x in 0..w {
            let i = y.saturating_mul(w).saturating_add(x);
            let tile = tiles.get((y >> (size_bits & 63)).saturating_mul(tile_w).saturating_add(x >> (size_bits & 63))).copied().unwrap_or(0);
            let green_to_red = (tile & 0xFF) as u8;
            let green_to_blue = ((tile >> 8) & 0xFF) as u8;
            let red_to_blue = ((tile >> 16) & 0xFF) as u8;
            let px = pixels.get(i).copied().unwrap_or(0);
            let green = ((px >> 8) & 0xFF) as u8;
            let red = ((px >> 16) & 0xFF) as i32 + delta(green_to_red, green);
            let blue = ((px & 0xFF) as i32)
                .saturating_add(delta(green_to_blue, green))
                .saturating_add(delta(red_to_blue, (red & 0xFF) as u8));
            if let Some(slot) = pixels.get_mut(i) {
                *slot = (px & 0xFF00_FF00)
                    | (((red & 0xFF) as u32) << 16)
                    | ((blue & 0xFF) as u32);
            }
        }
    }
}

/// Apply an ALPH chunk's alpha to a decoded VP8 image.
fn apply_alpha(mut img: Image, alph: &[u8]) -> Result<Image, &'static str> {
    let alpha = super::vp8::decode_alpha(alph, img.width, img.height)?;
    for (px, &a) in img.pixels.iter_mut().zip(alpha.iter()) {
        *px = (*px & 0x00FF_FFFF) | ((a as u32) << 24);
    }
    Ok(img)
}

/// Decode one still image from its sub-chunks: VP8L alone,
/// or ALPH + VP8 (lossy with alpha).
fn decode_webp_still(
    vp8l: Option<&[u8]>,
    vp8: Option<&[u8]>,
    alph: Option<&[u8]>,
) -> Result<Image, &'static str> {
    if let Some(chunk) = vp8l {
        decode_vp8l(chunk)
    } else if let Some(chunk) = vp8 {
        let img = super::vp8::decode_vp8(chunk)?;
        match alph {
            Some(alph) => apply_alpha(img, alph),
            None => Ok(img),
        }
    } else {
        Err("webp: no image chunk")
    }
}

/// Alpha-over composite of `src` onto `dst` (both
/// 0xAARRGGBB), for animated WebP blending.
fn blend_over(dst: u32, src: u32) -> u32 {
    let sa = (src >> 24) & 0xFF;
    if sa == 255 {
        return src;
    }
    if sa == 0 {
        return dst;
    }
    let da = (dst >> 24) & 0xFF;
    let out_a = sa.saturating_add(da.saturating_mul(255u32.saturating_sub(sa)) / 255);
    if out_a == 0 {
        return 0;
    }
    let chan = |shift: u32| -> u32 {
        let s = (src >> (shift & 31)) & 0xFF;
        let d = (dst >> (shift & 31)) & 0xFF;
        s.saturating_mul(sa).saturating_add(d.saturating_mul(da).saturating_mul(255u32.saturating_sub(sa)) / 255) / out_a.max(1)
    };
    (out_a << 24) | (chan(16) << 16) | (chan(8) << 8) | chan(0)
}

/// WebP container: simple VP8L / VP8, extended VP8X with
/// ALPH + VP8 or VP8L, and animated (ANIM/ANMF, every frame
/// composited with blend/disposal). Returns the still (or
/// first composited) image plus the animation when the file
/// has at least two frames.
fn parse_webp(data: &[u8]) -> Result<(Image, Option<Animation>), &'static str> {
    if data.len() < 12 || &data[..4] != b"RIFF" || &data[8..12] != b"WEBP" {
        return Err("webp: bad RIFF header");
    }
    let mut canvas: Option<(u32, u32)> = None;
    let mut bg: u32 = 0; // ANIM background, 0xAARRGGBB
    let mut loop_count: u32 = 0;
    let mut alph: Option<&[u8]> = None;
    let mut still: Option<Image> = None;
    let mut anim_canvas: Vec<u32> = Vec::new();
    let mut frames: Vec<AnimFrame> = Vec::new();
    let mut pos = 12usize;
    while pos.saturating_add(8) <= data.len() {
        let fourcc = data.get(pos..pos.saturating_add(4)).unwrap_or(&[]);
        let size = u32::from_le_bytes([data.get(pos.saturating_add(4)).copied().unwrap_or(0), data.get(pos.saturating_add(5)).copied().unwrap_or(0), data.get(pos.saturating_add(6)).copied().unwrap_or(0), data.get(pos.saturating_add(7)).copied().unwrap_or(0)])
            as usize;
        let start = pos.saturating_add(8);
        if size > data.len().saturating_sub(start) { // r36 checked
            return Err("webp: truncated chunk");
        }
        let chunk = data.get(start..start.saturating_add(size)).unwrap_or(&[]);
        match fourcc {
            b"VP8L" => {
                if still.is_some() {
                    return Err("webp: duplicate image chunk"); // r36 CPU amplification
                }
                still = Some(decode_vp8l(chunk)?);
            }
            b"VP8 " => {
                if still.is_some() {
                    return Err("webp: duplicate image chunk"); // r36
                }
                let img = super::vp8::decode_vp8(chunk)?;
                still = Some(match alph {
                    Some(alph) => apply_alpha(img, alph)?,
                    None => img,
                });
            }
            b"ALPH" => alph = Some(chunk),
            b"VP8X" => {
                if chunk.len() < 10 {
                    return Err("webp: short VP8X");
                }
                let w = (chunk.get(4).copied().unwrap_or(0) as u32) | ((chunk.get(5).copied().unwrap_or(0) as u32) << 8) | ((chunk.get(6).copied().unwrap_or(0) as u32) << 16);
                let h = (chunk.get(7).copied().unwrap_or(0) as u32) | ((chunk.get(8).copied().unwrap_or(0) as u32) << 8) | ((chunk.get(9).copied().unwrap_or(0) as u32) << 16);
                // r36: canvas must not change once frames exist
                // (anim_canvas sized for the old canvas -> OOB panic)
                if !frames.is_empty() && canvas != Some((w.saturating_add(1), h.saturating_add(1))) {
                    return Err("webp: canvas changed mid-animation");
                }
                canvas = Some((w.saturating_add(1), h.saturating_add(1)));
            }
            b"ANIM" => {
                if chunk.len() < 6 {
                    return Err("webp: short ANIM");
                }
                // Background colour is stored BGRA.
                bg = ((chunk.get(3).copied().unwrap_or(0) as u32) << 24)
                    | ((chunk.get(2).copied().unwrap_or(0) as u32) << 16)
                    | ((chunk.get(1).copied().unwrap_or(0) as u32) << 8)
                    | chunk.get(0).copied().unwrap_or(0) as u32;
                loop_count = chunk.get(4).copied().unwrap_or(0) as u32 | ((chunk.get(5).copied().unwrap_or(0) as u32) << 8);
            }
            b"ANMF" => {
                if chunk.len() < 16 {
                    return Err("webp: short ANMF");
                }
                let le24 = |i: usize| -> usize {
                    chunk.get(i).copied().unwrap_or(0) as usize
                        | ((chunk.get(i.saturating_add(1)).copied().unwrap_or(0) as usize) << 8)
                        | ((chunk.get(i.saturating_add(2)).copied().unwrap_or(0) as usize) << 16)
                };
                let (fx, fy) = (le24(0).saturating_mul(2), le24(3).saturating_mul(2));
                let (fw, fh) = (le24(6).saturating_add(1), le24(9).saturating_add(1));
                let duration_ms = (le24(12) & 0xFF_FFFF) as u32;
                let flags = chunk.get(15).copied().unwrap_or(0);
                let (dispose, no_blend) = (flags & 1 != 0, flags & 2 != 0);
                let (mut f_vp8l, mut f_vp8, mut f_alph) = (None, None, None);
                let mut sub = 16usize;
                while sub.saturating_add(8) <= chunk.len() {
                    let scc = chunk.get(sub..sub.saturating_add(4)).unwrap_or(&[]);
                    let ssize = u32::from_le_bytes([
                        chunk.get(sub.saturating_add(4)).copied().unwrap_or(0), chunk.get(sub.saturating_add(5)).copied().unwrap_or(0), chunk.get(sub.saturating_add(6)).copied().unwrap_or(0), chunk.get(sub.saturating_add(7)).copied().unwrap_or(0),
                    ]) as usize;
                    let sstart = sub.saturating_add(8);
                    if ssize > chunk.len().saturating_sub(sstart) { // r36 checked
                        return Err("webp: truncated ANMF sub-chunk");
                    }
                    let schunk = chunk.get(sstart..sstart.saturating_add(ssize)).unwrap_or(&[]);
                    match scc {
                        b"VP8L" => f_vp8l = Some(schunk),
                        b"VP8 " => f_vp8 = Some(schunk),
                        b"ALPH" => f_alph = Some(schunk),
                        _ => {}
                    }
                    sub = sstart.saturating_add(ssize).saturating_add(ssize & 1);
                }
                let frame = decode_webp_still(f_vp8l, f_vp8, f_alph)?;
                // r36: lock canvas at first frame (a later,
                // larger frame resized cw/ch past anim_canvas: OOB)
                if canvas.is_none() {
                    canvas = Some((frame.width, frame.height));
                }
                let (cw, ch) = canvas.unwrap_or((0, 0));
                check_dims(cw, ch)?;
                if anim_canvas.is_empty() {
                    anim_canvas = vec![bg; (cw as usize).saturating_mul(ch as usize)];
                }
                if anim_canvas.len() != (cw as usize).saturating_mul(ch as usize) {
                    return Err("webp: canvas changed mid-animation");
                }
                for y in 0..fh.min(frame.height as usize) {
                    for x in 0..fw.min(frame.width as usize) {
                        let (cx, cy) = (fx.saturating_add(x), fy.saturating_add(y));
                        if cx < cw as usize && cy < ch as usize {
                            let src = frame.pixels.get(y.saturating_mul(frame.width as usize).saturating_add(x)).copied().unwrap_or(0);
                            let idx = cy.saturating_mul(cw as usize).saturating_add(cx);
                            let old = anim_canvas.get(idx).copied().unwrap_or(0);
                            if let Some(slot) = anim_canvas.get_mut(idx) {
                                *slot = if no_blend { src } else { blend_over(old, src) };
                            }
                        }
                    }
                }
                // r36: cap before push (was one frame over)
                if frames.len() >= MAX_ANIM_FRAMES
                    || frames.len().saturating_add(1).saturating_mul(cw as usize).saturating_mul(ch as usize) > MAX_ANIM_PIXELS
                {
                    break;
                }
                frames.push(AnimFrame {
                    image: Image {
                        width: cw,
                        height: ch,
                        pixels: anim_canvas.clone(),
                        intrinsic_width: None,
                        intrinsic_height: None,
                        intrinsic_ratio: None,
                        svg_meet: false,
                    },
                    duration_ms: if duration_ms == 0 { 100 } else { duration_ms },
                });
                if dispose {
                    for y in fy..fy.saturating_add(fh).min(ch as usize) {
                        for x in fx..fx.saturating_add(fw).min(cw as usize) {
                            if let Some(slot) = anim_canvas.get_mut(y.saturating_mul(cw as usize).saturating_add(x)) { *slot = bg; }
                        }
                    }
                }
            }
            _ => {} // ICCP / EXIF / XMP: skip
        }
        pos = start.saturating_add(size).saturating_add(size & 1);
    }
    if !frames.is_empty() {
        let (cw, ch) = frames.get(0).map(|f| (f.image.width, f.image.height)).unwrap_or((0, 0));
        let first = Image {
            width: cw,
            height: ch,
            pixels: frames.get(0).map(|f| f.image.pixels.clone()).unwrap_or_default(),
                        intrinsic_width: None,
                        intrinsic_height: None,
                        intrinsic_ratio: None,
                        svg_meet: false,
        };
        let animation = if frames.len() >= 2 {
            Some(Animation { width: cw, height: ch, frames, loop_count })
        } else {
            None
        };
        return Ok((first, animation));
    }
    match still {
        Some(img) => Ok((img, None)),
        None => Err("webp: no image chunk"),
    }
}

pub fn decode_webp(data: &[u8]) -> Result<Image, &'static str> {
    if data.len() < 12 {
        return Err("webp: bad RIFF header"); // r36 explicit gate
    }
    Ok(parse_webp(data)?.0)
}

// ================= SVG as image =================
//
// Bounded rasteriser for SVG used as an <img> source: root
// width/height/viewBox give the intrinsic dimensions and ratio
// (each may be absent); rect/circle/ellipse/line/polyline/
// polygon shapes with fill/stroke are painted. Text, paths,
// gradients and transforms beyond translate/scale are not
// rendered — an honest subset, enough for icon-style SVGs and
// the replaced-element sizing rules to be exercised for real.

fn svg_attr<'a>(tag: &'a str, name: &str) -> Option<&'a str> {
    // name="value" or name='value', word-boundary before name.
    let bytes = tag.as_bytes();
    let mut i = 0usize;
    while i.saturating_add(name.len()) < bytes.len() {
        // r36: byte compare (str slicing panicked inside multibyte chars)
        if bytes.get(i..i.saturating_add(name.len())).unwrap_or(&[]) == name.as_bytes()
            && (i == 0 || bytes.get(i.saturating_sub(1)).map(|b| b.is_ascii_whitespace()).unwrap_or(false))
        {
            let rest = tag.get(i.saturating_add(name.len())..).unwrap_or("").trim_start();
            if let Some(rest) = rest.strip_prefix('=') {
                let rest = rest.trim_start();
                if let Some(q) = rest.chars().next() {
                    if q == '"' || q == '\'' {
                        let inner = rest.get(1..).unwrap_or("");
                        if let Some(end) = inner.find(q) {
                            return Some(inner.get(..end).unwrap_or(""));
                        }
                    }
                }
            }
        }
        i = i.saturating_add(1);
    }
    None
}

fn svg_length(v: Option<&str>) -> Option<f32> {
    let v = v?.trim();
    if v.ends_with('%') {
        return None;
    }
    let num: String = v.chars()
        .take_while(|c| c.is_ascii_digit() || *c == '.' || *c == '-')
        .collect();
    let n: f32 = num.parse().ok()?;
    let unit = v.get(num.len()..).unwrap_or("");
    let scale = match unit.trim() {
        "" | "px" => 1.0,
        "pt" => 96.0 / 72.0,
        "pc" => 16.0,
        "mm" => 96.0 / 25.4,
        "cm" => 96.0 / 2.54,
        "in" => 96.0,
        "em" | "rem" => 16.0,
        _ => return None,
    };
    // Zero is a real length: an SVG with width="0px"
    // has intrinsic width 0, not no intrinsic width
    // (which would give it the 300px default).
    // r36: huge digit strings parse to inf; non-finite is absent
    let scaled = (n.min(1.0e9).max(0.0) * scale).min(1.0e10).max(0.0);
    if n >= 0.0 && scaled.is_finite() && n <= 1.0e9 { Some(scaled) } else { None }
}

fn svg_color(v: &str) -> Option<u32> {
    let v = v.trim().to_ascii_lowercase();
    if v == "none" || v == "transparent" {
        return None;
    }
    if let Some(hex) = v.strip_prefix('#') {
        if !hex.is_ascii() {
            return None; // r36: #éa sliced inside a char (panic)
        }
        let h = |s: &str| u32::from_str_radix(s, 16).ok();
        return match hex.len() {
            3 => {
                let r = h(hex.get(0..1).unwrap_or(""))?.saturating_mul(17);
                let g = h(hex.get(1..2).unwrap_or(""))?.saturating_mul(17);
                let b = h(hex.get(2..3).unwrap_or(""))?.saturating_mul(17);
                Some(0xFF000000 | (r << 16) | (g << 8) | b)
            }
            6 => h(hex).map(|n| 0xFF000000 | n),
            8 => h(hex).map(|n| ((n & 0xFF) << 24) | (n >> 8)),
            _ => None,
        };
    }
    if let Some(inner) = v.strip_prefix("rgb(").and_then(|s| s.strip_suffix(')')) {
        let parts: Vec<f32> = inner.split(',')
            .filter_map(|p| p.trim().trim_end_matches('%').parse().ok())
            .collect();
        if parts.len() >= 3 {
            let c = |x: f32| if x.is_nan() { 0 } else { trunc_i64(x.min(255.0).max(0.0)).clamp(0, 255) as u32 };
            return Some(0xFF000000 | (c(parts.get(0).copied().unwrap_or(0.0)) << 16)
                | (c(parts.get(1).copied().unwrap_or(0.0)) << 8) | c(parts.get(2).copied().unwrap_or(0.0)));
        }
        return None;
    }
    let rgb = match v.as_str() {
        "black" => 0x000000, "white" => 0xFFFFFF, "red" => 0xFF0000,
        "green" => 0x008000, "lime" => 0x00FF00, "blue" => 0x0000FF,
        "yellow" => 0xFFFF00, "cyan" | "aqua" => 0x00FFFF,
        "magenta" | "fuchsia" => 0xFF00FF, "gray" | "grey" => 0x808080,
        "silver" => 0xC0C0C0, "maroon" => 0x800000, "olive" => 0x808000,
        "purple" => 0x800080, "teal" => 0x008080, "navy" => 0x000080,
        "orange" => 0xFFA500, "pink" => 0xFFC0CB, "brown" => 0xA52A2A,
        "gold" => 0xFFD700, "violet" => 0xEE82EE, "indigo" => 0x4B0082,
        "coral" => 0xFF7F50, "salmon" => 0xFA8072, "khaki" => 0xF0E68C,
        "beige" => 0xF5F5DC, "ivory" => 0xFFFFF0, "turquoise" => 0x40E0D0,
        "tan" => 0xD2B48C, "skyblue" => 0x87CEEB, "lavender" => 0xE6E6FA,
        "darkblue" => 0x00008B, "darkgreen" => 0x006400,
        "darkred" => 0x8B0000, "lightblue" => 0xADD8E6,
        "lightgreen" => 0x90EE90, "lightgray" | "lightgrey" => 0xD3D3D3,
        "dimgray" | "dimgrey" => 0x696969, "slategray" => 0x708090,
        "crimson" => 0xDC143C, "tomato" => 0xFF6347,
        "orchid" => 0xDA70D6, "plum" => 0xDDA0DD, "peru" => 0xCD853F,
        "sienna" => 0xA0522D, "chocolate" => 0xD2691E,
        "firebrick" => 0xB22222, "forestgreen" => 0x228B22,
        "royalblue" => 0x4169E1, "steelblue" => 0x4682B4,
        "seagreen" => 0x2E8B57, "darkorange" => 0xFF8C00,
        "hotpink" => 0xFF69B4, "deeppink" => 0xFF1493,
        "mediumblue" => 0x0000CD, "springgreen" => 0x00FF7F,
        "chartreuse" => 0x7FFF00, "goldenrod" => 0xDAA520,
        _ => return None,
    };
    Some(0xFF000000 | rgb)
}

// core has no f32::floor/ceil/round (std-only); these also clamp to a
// sane raster neighbourhood so a hostile SVG cannot spin the loops
// below over billions of off-screen pixels (put() bounds-checks).
fn floor_i32(v: f32) -> i32 {
    if v.is_nan() {
        return 0; // r36 preserve pre-fix NaN behaviour
    }
    if !v.is_finite() {
        return if v > 0.0 { 8192 } else { -8192 }; // r36: -inf did i32::MIN-1
    }
    let v = v.min(8192.0).max(-8192.0); // identity: result clamps below
    let t = trunc_i64(v).clamp(-8192, 8192) as i32;
    let f = if v < 0.0 && has_frac(v) { t.saturating_sub(1) } else { t };
    f.clamp(-8192, 8192)
}
fn sqrt_f32(v: f32) -> f32 {
    if !(v > 0.0) {
        return 0.0;
    }
    let v = v.min(1.0e18).max(0.0);
    let mut y = v;
    for _ in 0..24 {
        // r36 attempt 4: cap y each step (loop-carried
        // y was abstract NaN to the tactic); identity
        // for v >= 1e-20, which covers the diagonal
        // use (vw, vh >= 1e-6); tinier v now converges
        // from 1e-20 instead of from v.
        y = y.min(1.0e18).max(1.0e-20);
        let q = (v / y).min(1.0e38).max(0.0);
        let s = (y + q).min(1.0e38).max(0.0);
        y = 0.5 * s;
    }
    y
}

fn ceil_i32(v: f32) -> i32 {
    if v.is_nan() {
        return 0; // r36 preserve pre-fix NaN behaviour
    }
    if !v.is_finite() {
        return if v > 0.0 { 8192 } else { -8192 }; // r36: +inf did i32::MAX+1
    }
    let v = v.min(8192.0).max(-8192.0); // identity: result clamps below
    let t = trunc_i64(v).clamp(-8192, 8192) as i32;
    let c = if v > 0.0 && has_frac(v) { t.saturating_add(1) } else { t };
    c.clamp(-8192, 8192)
}

pub fn decode_svg(data: &[u8]) -> Result<Image, &'static str> {
    let text = core::str::from_utf8(data).map_err(|_| "svg: not utf8")?;
    let start = text.find("<svg").ok_or("svg: no root")?;
    let root_end = text.get(start..).unwrap_or("").find('>')
        .map(|i| start.saturating_add(i)).ok_or("svg: unclosed root")?;
    let root = text.get(start..root_end).unwrap_or("");
    let iw = svg_length(svg_attr(root, "width"));
    let ih = svg_length(svg_attr(root, "height"));
    let view_box: Option<(f32, f32, f32, f32)> =
        svg_attr(root, "viewBox").and_then(|v| {
            let nums: Vec<f32> = v.split(|c: char| {
                c.is_whitespace() || c == ','
            }).filter(|s| !s.is_empty())
                .filter_map(|s| s.parse().ok()).collect();
            // r36: NaN/inf viewBox origin/size poisoned mapping + ratio
            if nums.len() == 4 && nums.iter().all(|n| n.is_finite())
                && nums.get(2).copied().unwrap_or(0.0) > 0.0 && nums.get(3).copied().unwrap_or(0.0) > 0.0 {
                Some((nums.get(0).copied().unwrap_or(0.0).min(1000000000.0).max(-1000000000.0),
                      nums.get(1).copied().unwrap_or(0.0).min(1000000000.0).max(-1000000000.0),
                      nums.get(2).copied().unwrap_or(0.0).min(1000000000.0).max(0.000001),
                      nums.get(3).copied().unwrap_or(0.0).min(1000000000.0).max(0.000001)))
            } else {
                None
            }
        });
    // A zero intrinsic dimension gives no ratio from the
    // dimensions (0/20 is not a ratio); the viewBox ratio
    // still applies.
    let ratio = match (iw, ih) {
        (Some(w), Some(h)) if w > 0.0 && h > 0.0 => Some(
            w.min(1000000000.0).max(0.0) / h.min(1000000000.0).max(0.000001)),
        _ => view_box.map(|(_, _, w, h)|
            w.min(1000000000.0).max(0.0) / h.min(1000000000.0).max(0.000001)),
    };
    // r36 attempt 4: cap intrinsic/ratio values with
    // min/max (identity on svg_length's range; a ratio
    // beyond 1e9 previously flowed as inf into the
    // raster fit and reset it to 300x150 -- now it
    // fits at the cap instead).
    let iw = iw.map(|w| w.min(1000000000.0).max(0.0));
    let ih = ih.map(|h| h.min(1000000000.0).max(0.0));
    let ratio = ratio.map(|r| r.min(1000000000.0).max(0.0));
    // Raster size: intrinsic dims, else ratio fitted into the
    // 300x150 default object size, else 300x150.
    let (rw, rh) = match (iw, ih, ratio) {
        (Some(w), Some(h), _) => (w, h),
        (Some(w), None, Some(r)) => (w, (w / r.min(1000000000.0).max(0.000001)).min(1000000000.0).max(0.0)),
        (None, Some(h), Some(r)) => ((h * r).min(1000000000.0).max(0.0), h),
        (Some(w), None, None) => (w, 150.0),
        (None, Some(h), None) => (300.0, h),
        (None, None, Some(r)) => {
            let r = r.min(1000000000.0).max(0.000001);
            if 300.0 / r <= 150.0 { (300.0, (300.0 / r).min(1000000000.0).max(0.0)) }
            else { ((150.0 * r).min(1000000000.0).max(0.0), 150.0) }
        }
        (None, None, None) => (300.0, 150.0),
    };
    // A zero intrinsic dimension still needs a raster
    // to paint scaled into the used box (percentage
    // shapes resolve against the viewport, so rasterize
    // at the default object size; layout keeps the
    // zero intrinsic dimension).
    let (rw, rh) = if !(rw > 0.0) || !(rh > 0.0) {
        (300.0, 150.0)
    } else {
        (rw.min(1.0e9).max(0.0), rh.min(1.0e9).max(0.0))
    };
    // A viewBox SVG is vector content: rasterize small
    // intrinsic sizes up to the default object size so
    // shapes clipped by the viewport edge do not depend
    // on the intrinsic size (the same SVG at 10x20 and
    // at ratio-only 75x150 must paint the same circle).
    let (rw, rh) = if view_box.is_some() && rw < 300.0 && rh < 150.0 {
        let rw = rw.min(1000000000.0).max(0.000001);
        let rh = rh.min(1000000000.0).max(0.000001);
        let scale = ((300.0 / rw).min(150.0 / rh)).min(1000000000.0).max(0.0);
        ((rw * scale).min(1000000000.0).max(0.0),
         (rh * scale).min(1000000000.0).max(0.0))
    } else {
        (rw, rh)
    };
    let width = (trunc_i64(rw.min(8192.0).max(0.0) + 0.5).clamp(0, 8192) as u32).clamp(1, MAX_DIM);
    let height = (trunc_i64(rh.min(8192.0).max(0.0) + 0.5).clamp(0, 8192) as u32).clamp(1, MAX_DIM);
    if (width as usize).saturating_mul(height as usize) > MAX_PIXELS {
        return Err("svg: too large");
    }
    let mut pixels = vec![0u32; (width as usize).saturating_mul(height as usize)];
    // Coordinate mapping: viewBox -> raster (preserveAspectRatio
    // none stretches; default meet centres).
    let (vx, vy, vw, vh) = view_box.unwrap_or((0.0, 0.0, rw, rh));
    let (vx, vy) = (vx.min(1000000000.0).max(-1000000000.0), vy.min(1000000000.0).max(-1000000000.0));
    let (vw, vh) = (vw.min(1000000000.0).max(0.000001), vh.min(1000000000.0).max(0.000001));
    let par_none = svg_attr(root, "preserveAspectRatio")
        .map(|v| v.trim().starts_with("none")).unwrap_or(false);
    let width_f = width.min(4096) as f32;
    let height_f = height.min(4096) as f32;
    let (sx, sy, ox, oy) = if par_none || view_box.is_none() {
        ((width_f / vw).min(1000000000.0).max(-1000000000.0),
         (height_f / vh).min(1000000000.0).max(-1000000000.0), 0.0, 0.0)
    } else {
        let s = ((width_f / vw).min(height_f / vh)).min(1000000000.0).max(-1000000000.0);
        // r36 attempt-8 log: ox/oy through the
        // fin_le helpers (raw sub/div left NotNan
        // goals); same +-1e9 caps, identity finite.
        let ox = half_1e9(sub_1e9(width_f, mul_1e9(vw, s)));
        let oy = half_1e9(sub_1e9(height_f, mul_1e9(vh, s)));
        (s, s, ox, oy)
    };
    // r36 attempt 4: closures cap their captures with
    // min/max inside the body, so no NotNan precondition
    // is left for callers (identity: captures are
    // already within +-1e9 at construction).
    // r36 attempt 6: min/max caps still left closure
    // NotNan preconditions (add/sub) at rect/circle
    // call sites; map_x/map_y now go through the
    // bound_1e9 helpers (bound_f32 ensures), same
    // +-1e9 caps, identity on finite values.
    let map_x = |x: f32| {
        let d = sub_1e9(x, vx);
        let p = mul_1e9(d, sx);
        add_1e9(ox, p)
    };
    let map_y = |y: f32| {
        let d = sub_1e9(y, vy);
        let p = mul_1e9(d, sy);
        add_1e9(oy, p)
    };
    let dim = |v: Option<&str>, basis: f32| -> f32 {
        let r = match v {
            Some(s) if s.trim().ends_with('%') => {
                let pct = s.trim().trim_end_matches('%').parse::<f32>()
                    .unwrap_or(0.0).min(1000000000.0).max(-1000000000.0);
                let basis = basis.min(1000000000.0).max(-1000000000.0);
                ((pct / 100.0).min(10000000.0).max(-10000000.0) * basis)
                    .min(1000000000.0).max(-1000000000.0)
            }
            other => svg_length(other).unwrap_or(0.0)
                .min(1000000000.0).max(-1000000000.0),
        };
        if r.is_finite() { r.min(1000000000.0).max(-1000000000.0) } else { 0.0 }
    };
    let mut put = |pixels: &mut Vec<u32>, x: i32, y: i32, c: u32| {
        if x >= 0 && y >= 0 && (x as u32) < width && (y as u32) < height {
            if let Some(slot) = pixels.get_mut((y as usize).saturating_mul(width as usize).saturating_add(x as usize)) { *slot = c; }
        }
    };
    // Walk shape elements in document order.
    let mut pos = root_end;
    let mut shape_count = 0usize; // r36 work cap
    while let Some(rel) = text.get(pos..).unwrap_or("").find('<') {
        let tag_start = pos.saturating_add(rel);
        let Some(rel_end) = text.get(tag_start..).unwrap_or("").find('>') else { break };
        let tag = text.get(tag_start..tag_start.saturating_add(rel_end)).unwrap_or("");
        pos = tag_start.saturating_add(rel_end).saturating_add(1);
        let name: String = tag.get(1..).unwrap_or("").chars()
            .take_while(|c| c.is_ascii_alphanumeric())
            .collect();
        if !matches!(name.as_str(),
            "rect" | "circle" | "ellipse" | "line" | "polygon"
            | "polyline")
        {
            continue;
        }
        shape_count = shape_count.saturating_add(1); // r36: each shape can paint 1Mpx
        if shape_count > 8192 {
            break;
        }
        let style = svg_attr(tag, "style").unwrap_or("");
        let fill_decl = style.split(';').find_map(|d| {
            d.split_once(':').and_then(|(k, v)| {
                if k.trim() == "fill" { Some(v.trim()) } else { None }
            })
        });
        let fill = fill_decl.or_else(|| svg_attr(tag, "fill"))
            .map(svg_color).unwrap_or(Some(0xFF000000));
        let opacity: f32 = svg_attr(tag, "fill-opacity")
            .and_then(|v| v.parse().ok()).unwrap_or(1.0);
        let fill = fill.map(|c| {
            let op = if opacity.is_nan() { 0.0 } else { opacity.min(1.0).max(0.0) };
            let alpha = ((c >> 24) as f32).min(255.0).max(0.0);
            let a = trunc_i64((alpha * op).min(255.0).max(0.0)).clamp(0, 255) as u32;
            (a << 24) | (c & 0x00FFFFFF)
        });
        let Some(color) = fill else { continue };
        if color >> 24 == 0 {
            continue;
        }
        match name.as_str() {
            "rect" => {
                let x = dim(svg_attr(tag, "x"), vw);
                let y = dim(svg_attr(tag, "y"), vh);
                let w = dim(svg_attr(tag, "width"), vw);
                let h = dim(svg_attr(tag, "height"), vh);
                let x = x.min(1000000000.0).max(-1000000000.0);
                let y = y.min(1000000000.0).max(-1000000000.0);
                let w = w.min(1000000000.0).max(-1000000000.0);
                let h = h.min(1000000000.0).max(-1000000000.0);
                let (x0, y0) = (map_x(x).min(1000000000.0).max(-1000000000.0),
                                map_y(y).min(1000000000.0).max(-1000000000.0));
                let (x1, y1) = (map_x(add_1e9(x, w))
                                    .min(1000000000.0).max(-1000000000.0),
                                map_y(add_1e9(y, h))
                                    .min(1000000000.0).max(-1000000000.0));
                // r36: intersect with raster (was +-8192: 268M iters/shape)
                for py in floor_i32(y0).max(0)..ceil_i32(y1).min(height as i32) {
                    for px in floor_i32(x0).max(0)..ceil_i32(x1).min(width as i32) {
                        if (px.clamp(-8192, 8192) as f32) + 0.5 >= x0.min(x1)
                            && (px.clamp(-8192, 8192) as f32) + 0.5 < x0.max(x1)
                            && (py.clamp(-8192, 8192) as f32) + 0.5 >= y0.min(y1)
                            && (py.clamp(-8192, 8192) as f32) + 0.5 < y0.max(y1)
                        {
                            put(&mut pixels, px, py, color);
                        }
                    }
                }
            }
            "circle" | "ellipse" => {
                let cx = dim(svg_attr(tag, "cx"), vw);
                let cy = dim(svg_attr(tag, "cy"), vh);
                let (rx, ry) = if name == "circle" {
                    // A percentage radius resolves against
                    // the normalized diagonal of the
                    // viewport, not its width.
                    let vw2 = (vw * vw).min(1.0e18).max(0.0);
                    let vh2 = (vh * vh).min(1.0e18).max(0.0);
                    let diag = sqrt_f32(((vw2 + vh2).min(1.0e18).max(0.0)) / 2.0)
                        .min(1000000000.0).max(0.0);
                    let r = dim(svg_attr(tag, "r"), diag);
                    (r, r)
                } else {
                    (dim(svg_attr(tag, "rx"), vw),
                     dim(svg_attr(tag, "ry"), vh))
                };
                if rx <= 0.0 || ry <= 0.0 {
                    continue;
                }
                let cx = cx.min(1000000000.0).max(-1000000000.0);
                let cy = cy.min(1000000000.0).max(-1000000000.0);
                let rx = rx.min(1000000000.0).max(-1000000000.0);
                let ry = ry.min(1000000000.0).max(-1000000000.0);
                let (cxp, cyp) = (map_x(cx).min(1000000000.0).max(-1000000000.0),
                                  map_y(cy).min(1000000000.0).max(-1000000000.0));
                let sxa = sx.abs().min(1000000000.0).max(0.0);
                let sya = sy.abs().min(1000000000.0).max(0.0);
                // r36 attempt-8 log: radii, loop
                // bounds and dxn/dyn_/dx/dy through
                // the fin_le helpers (raw mul/sub
                // left NotNan goals); same caps --
                // floor/ceil clamp to +-8192, so the
                // helpers' +-1e9 result cap is the
                // identity there. Identity finite.
                let (rxp, ryp) = (mul_1e9(rx, sxa).min(1000000000.0).max(0.0),
                                  mul_1e9(ry, sya).min(1000000000.0).max(0.0));
                for py in floor_i32(sub_1e9(cyp, ryp)).max(0)..ceil_i32(add_1e9(cyp, ryp)).min(height as i32) {
                    for px in floor_i32(sub_1e9(cxp, rxp)).max(0)..ceil_i32(add_1e9(cxp, rxp)).min(width as i32) {
                        let dxn = sub_1e9(add_1e9(px.clamp(-8192, 8192) as f32, 0.5), cxp);
                        let dyn_ = sub_1e9(add_1e9(py.clamp(-8192, 8192) as f32, 0.5), cyp);
                        let dx = div_1e9(dxn, rxp).min(1000000.0).max(-1000000.0);
                        let dy = div_1e9(dyn_, ryp).min(1000000.0).max(-1000000.0);
                        let dx2 = (dx * dx).min(1.0e12).max(0.0);
                        let dy2 = (dy * dy).min(1.0e12).max(0.0);
                        if dx2 + dy2 <= 1.0 {
                            put(&mut pixels, px, py, color);
                        }
                    }
                }
            }
            "polygon" | "polyline" | "line" => {
                let pts: Vec<(f32, f32)> = if name == "line" {
                    vec![
                        (dim(svg_attr(tag, "x1"), vw),
                         dim(svg_attr(tag, "y1"), vh)),
                        (dim(svg_attr(tag, "x2"), vw),
                         dim(svg_attr(tag, "y2"), vh)),
                    ]
                } else {
                    let nums: Vec<f32> = svg_attr(tag, "points")
                        .unwrap_or("")
                        .split(|c: char| c.is_whitespace() || c == ',')
                        .filter(|s| !s.is_empty())
                        // r36: finite only, capped (per-pixel O(n) fill)
                        .filter_map(|s| s.parse::<f32>().ok())
                        .filter(|n| n.is_finite())
                        .take(8192).collect();
                    nums.chunks_exact(2)
                        .map(|c| (c.get(0).copied().unwrap_or(0.0), c.get(1).copied().unwrap_or(0.0))).collect()
                };
                if pts.len() < 2 {
                    continue;
                }
                let mapped: Vec<(f32, f32)> = pts.iter()
                    .map(|(x, y)| (map_x(*x), map_y(*y))).collect();
                if name == "polygon" {
                    let min_x = mapped.iter().map(|p| p.0)
                        .fold(f32::INFINITY, f32::min);
                    let max_x = mapped.iter().map(|p| p.0)
                        .fold(f32::NEG_INFINITY, f32::max);
                    let min_y = mapped.iter().map(|p| p.1)
                        .fold(f32::INFINITY, f32::min);
                    let max_y = mapped.iter().map(|p| p.1)
                        .fold(f32::NEG_INFINITY, f32::max);
                    for py in floor_i32(min_y).max(0)..ceil_i32(max_y).min(height as i32) {
                        for px in floor_i32(min_x).max(0)..ceil_i32(max_x).min(width as i32) {
                            let (x, y) = ((px.clamp(-8192, 8192) as f32) + 0.5,
                                          (py.clamp(-8192, 8192) as f32) + 0.5);
                            let mut inside = false;
                            let mut j = mapped.len().saturating_sub(1);
                            for i in 0..mapped.len() {
                                let (xi, yi) = mapped.get(i).copied().unwrap_or((0.0, 0.0));
                                let (xj, yj) = mapped.get(j).copied().unwrap_or((0.0, 0.0));
                                let xi = xi.min(1000000000.0).max(-1000000000.0);
                                let yi = yi.min(1000000000.0).max(-1000000000.0);
                                let xj = xj.min(1000000000.0).max(-1000000000.0);
                                let yj = yj.min(1000000000.0).max(-1000000000.0);
                                // r36 attempt-8 log: den/dx/dy
                                // through sub_1e9 (raw dy sub
                                // left a NotNan goal); same
                                // +-1e9 caps, identity finite.
                                let den = sub_1e9(yj, yi);
                                let dx = sub_1e9(xj, xi);
                                let dy = sub_1e9(y, yi);
                                let num = (dx * dy).min(1.0e18).max(-1.0e18);
                                let den_d = if den == 0.0 { 1.0 } else { den };
                                // r36 attempt-10 log: raw cross
                                // add left a NotNan goal (both
                                // operands already +-1e9-capped,
                                // so the goal was true); through
                                // add_1e9, same caps, identity
                                // (old-vs-new sweep incl. NaN/inf
                                // quotient: 0 diffs).
                                let cross = add_1e9(
                                    (num / den_d).min(1000000000.0).max(-1000000000.0), xi);
                                if (yi > y) != (yj > y) && den != 0.0
                                    && x < cross
                                {
                                    inside = !inside;
                                }
                                j = i;
                            }
                            if inside {
                                put(&mut pixels, px, py, color);
                            }
                        }
                    }
                } else {
                    // Stroke the segments (1px).
                    for seg in mapped.windows(2) {
                        let (x0, y0) = seg.get(0).copied().unwrap_or((0.0, 0.0));
                        let (x1, y1) = seg.get(1).copied().unwrap_or((0.0, 0.0));
                        let x0 = x0.min(1000000000.0).max(-1000000000.0);
                        let y0 = y0.min(1000000000.0).max(-1000000000.0);
                        let x1 = x1.min(1000000000.0).max(-1000000000.0);
                        let y1 = y1.min(1000000000.0).max(-1000000000.0);
                        // r36 attempt-8 log: ddx/ddy/t/fx/fy
                        // through the fin_le helpers (raw
                        // div/add/mul left NotNan goals);
                        // same +-1e9 caps, identity finite.
                        let ddx = sub_1e9(x1, x0);
                        let ddy = sub_1e9(y1, y0);
                        let steps = ceil_i32(ddx.abs()
                            .max(ddy.abs())).max(1);
                        for i in 0..=steps {
                            let t = div_1e9(i.clamp(0, 8192) as f32,
                                            steps.clamp(1, 8192) as f32);
                            let t = t.min(1.0).max(0.0);
                            let fx = add_1e9(x0, mul_1e9(ddx, t))
                                .min(1000000000.0).max(-1000000000.0);
                            let fy = add_1e9(y0, mul_1e9(ddy, t))
                                .min(1000000000.0).max(-1000000000.0);
                            put(&mut pixels,
                                if fx >= 0.0 { floor_i32(fx) } else { ceil_i32(fx) },
                                if fy >= 0.0 { floor_i32(fy) } else { ceil_i32(fy) }, color);
                        }
                    }
                }
            }
            _ => {}
        }
    }
    // No intrinsic dimensions and no ratio: the default
    // object size 300x150 is a concrete size (no ratio).
    let (iw, ih) = if iw.is_none() && ih.is_none() && ratio.is_none() {
        (Some(300.0), Some(150.0))
    } else {
        (iw, ih)
    };
    Ok(Image {
        width,
        height,
        pixels,
        intrinsic_width: iw,
        intrinsic_height: ih,
        intrinsic_ratio: ratio,
        svg_meet: view_box.is_some() && !par_none,
    })
}
