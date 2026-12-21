// LENAOS-LINK: 24be7a64-2e45-584e-a17a-e3bf7abcc473 component=opus-celt-rate area=opus-celt-rate
// Round 36 (21 Dec 2026, local only): proved-build
// preparation following opus-silk / opus-silk-synth.
// Crafted parameters / pub fields clamp to the coded
// domain (identity on genuine frames), integer
// arithmetic saturates, float state is finite-clamped
// (NaN -> 0, infinities -> bound; loud where the API
// already errors by name). Contracts in x-pair /
// specs.z_in / specs.fin_le form (specs/Lib.antt),
// accumulator invariants in proofs/Invariants.antt.
// Findings below marked FIXED are fixed both sides;
// the rest still pin as-is behaviour.
//! CELT bit-allocation computation and fine-energy
//! decoding (RFC 6716 §4.3.3 and §4.3.2.2), in-tree,
//! no crates. Slice 5 toward WebM audio: slice 1
//! (`opus.rs`) parses packets, slice 2
//! (`opus_range.rs`) is the entropy layer, slice 3
//! (`opus_celt_energy.rs`) decodes the header flags
//! and coarse band energies, slice 4
//! (`opus_celt_alloc.rs`) decodes TF resolution /
//! spreading / dynamic allocation boosts /
//! allocation trim, and this slice runs the
//! allocation computation those symbols feed and
//! then decodes the fine-energy refinement.
//!
//! The allocation computation is the reference
//! `clt_compute_allocation` + `interp_bits2pulses`
//! transcribed operation for operation, because the
//! encoder and decoder must agree bit-exactly or
//! every later symbol desyncs: the skip / intensity
//! / dual-stereo reservations, the per-band
//! thresholds and trim tilt, the bisection between
//! two of the eleven normative allocation prototype
//! vectors (`band_allocation`, 1/32 bit/sample), the
//! 6-step interpolation between them, the
//! skip-flag walk from the top band down (the only
//! allocation symbols in the stream besides
//! intensity/dual-stereo), the leftover
//! redistribution per coefficient, and the split of
//! each coded band's bits into fine-energy bits
//! (`ebits`, at most `MAX_FINE_BITS` = 8) and PVQ
//! shape bits, with cap excess carried forward as
//! `balance` and partly converted to extra fine
//! bits. Skipped bands keep at most one fine bit
//! per channel and no shape bits. All accounting is
//! in 1/8-bit units (`BITRES` = 3), exactly as in
//! the reference, including its integer-division
//! and shift precedence.
//!
//! Fine energy (§4.3.2.2) is then raw bits from the
//! end of the frame, band by band, channel by
//! channel: for a band with `B` fine bits the
//! refinement `f` in `[0, 2**B)` corrects the
//! coarse log2 band amplitude by
//! `(f + 1/2) / 2**B - 1/2`.
//! `CeltEnergyDecoder::decode_frame_with_fine`
//! chains header + coarse + allocation header +
//! allocation + fine on the one range decoder and
//! feeds the coarse+fine energies back as the
//! inter-frame prediction state.
//!
//! Honest limits: this stops where PVQ shape
//! decoding starts (slice 6, `opus_celt_pvq.rs`,
//! runs it — split/theta symbols and pulse
//! vectors — via `decode_frame_with_shape`).
//! Slice 7 (`opus_celt_synth.rs`) finishes the CELT
//! frame — anti-collapse, energy finalisation (the
//! last raw-bit pass, which needs the bits left
//! after PVQ), denormalisation, IMDCT/overlap-add
//! to PCM. SILK is still not decoded, and the
//! player has no audio sink / A/V sync yet, so WebM
//! playback is still silent even though CELT PCM
//! decodes. Two consequences:
//! (1) the prediction state fed back is
//! coarse+fine, where the reference also adds the
//! finalisation offset, so reconstructed energies
//! can differ from the reference by at most half a
//! fine step of the previous frame until
//! finalisation lands — the decoded `qi` and fine
//! values themselves are exact either way;
//! (2) hybrid frames are rejected by name by the
//! standalone CELT-only entry points upstream,
//! because their CELT section shares the SILK
//! range stream; slice 11 (`opus_hybrid.rs`)
//! enters that section on the live decoder.
//!
//! Verification: `tests/opus_celt_rate_host_test.rs`
//! checks hand-computed table values, the
//! starved/silence allocation, an invariant sweep
//! over totals / LM / channels / trim / offsets /
//! band ranges, crafted full frames whose
//! skip/intensity/dual-stereo and fine symbols must
//! reproduce the exact allocation, fine values,
//! refined energies and final tell, and real
//! ffmpeg/libopus WebM fixtures asserting the
//! allocation matches the signal (coded bands,
//! fine bits and PVQ bits per frame, refined
//! energies within half a coarse step of coarse,
//! tell inside the frame).

use super::opus_celt_alloc::EBANDS;
use super::opus_celt_energy::NB_EBANDS;
use super::opus_range::RangeDecoder;

/// Allocation accounting resolution: all bit counts
/// in this module are in 1/8-bit units.
pub const BITRES: i32 = 3;
/// Most fine-energy bits per band/channel.
pub const MAX_FINE_BITS: i32 = 8;
/// Fine-energy allocation offset (`FINE_OFFSET`).
const FINE_OFFSET: i32 = 21;
/// Interpolation steps between allocation
/// prototypes (`ALLOC_STEPS`).
const ALLOC_STEPS: i32 = 6;

/// Conservative log2 in 1/8 bits (`LOG2_FRAC_TABLE`),
/// indexed by a band count 0..=23; used for the
/// intensity reservation.
pub const LOG2_FRAC_TABLE: [i32; 24] = [
    0, 8, 13, 16, 19, 21, 23, 24, 26, 27, 28, 29, 30, 31, 32, 32, 33, 34, 34, 35, 36, 36, 37, 37,
];

/// `log2(band width)` in 1/8 bits, conservatively
/// rounded up (the reference `logN`, i.e.
/// `log2_frac(width, BITRES)`): widths are
/// 1,1,1,1,1,1,1,1,2,2,2,2,4,4,4,6,6,8,12,18,22.
pub const LOG_N: [i32; NB_EBANDS] = [
    0, 0, 0, 0, 0, 0, 0, 0, 8, 8, 8, 8, 16, 16, 16, 21, 21, 24, 29, 34, 36,
];

/// The eleven allocation prototype vectors
/// (normative `band_allocation`), in 1/32
/// bit/sample per band; the computation bisects
/// and interpolates between two of them.
pub const BAND_ALLOCATION: [[u8; NB_EBANDS]; 11] = [
    [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
    [
        90, 80, 75, 69, 63, 56, 49, 40, 34, 29, 20, 18, 10, 0, 0, 0, 0, 0, 0, 0, 0,
    ],
    [
        110, 100, 90, 84, 78, 71, 65, 58, 51, 45, 39, 32, 26, 20, 12, 0, 0, 0, 0, 0, 0,
    ],
    [
        118, 110, 103, 93, 86, 80, 75, 70, 65, 59, 53, 47, 40, 31, 23, 15, 4, 0, 0, 0, 0,
    ],
    [
        126, 119, 112, 104, 95, 89, 83, 78, 72, 66, 60, 54, 47, 39, 32, 25, 17, 12, 1, 0, 0,
    ],
    [
        134, 127, 120, 114, 103, 97, 91, 85, 78, 72, 66, 60, 54, 47, 41, 35, 29, 23, 16, 10, 1,
    ],
    [
        144, 137, 130, 124, 113, 107, 101, 95, 88, 82, 76, 70, 64, 57, 51, 45, 39, 33, 26, 15, 1,
    ],
    [
        152, 145, 138, 132, 123, 117, 111, 105, 98, 92, 86, 80, 74, 67, 61, 55, 49, 43, 36, 20, 1,
    ],
    [
        162, 155, 148, 142, 133, 127, 121, 115, 108, 102, 96, 90, 84, 77, 71, 65, 59, 53, 46, 30,
        1,
    ],
    [
        172, 165, 158, 152, 143, 137, 131, 125, 118, 112, 106, 100, 94, 87, 81, 75, 69, 63, 56,
        45, 20,
    ],
    [
        200, 200, 200, 200, 200, 200, 200, 200, 198, 193, 188, 183, 178, 173, 168, 163, 158, 153,
        148, 129, 104,
    ],
];

/// The result of the allocation computation for one
/// CELT frame. Per-band arrays are valid for bands
/// `start..end`; other entries 0.
#[derive(Debug, Clone)]
pub struct CeltAllocation {
    /// Bands `start..coded_bands` carry PVQ shape;
    /// bands `coded_bands..end` are skipped (fine
    /// energy only). Always at least `start + 1`.
    pub coded_bands: usize,
    /// Intensity stereo start band (bands at or
    /// above it share one shape), or 0 when not
    /// signalled / mono.
    pub intensity: usize,
    /// Dual-stereo flag (independent shapes above
    /// the intensity band).
    pub dual_stereo: bool,
    /// PVQ shape bits per band, 1/8-bit units (the
    /// reference `pulses` array before
    /// `quant_all_bands` converts it).
    pub pvq_bits: [i32; NB_EBANDS],
    /// Fine-energy bits per band/channel, 0..=8.
    pub ebits: [i32; NB_EBANDS],
    /// Fine-energy finalisation priority per band
    /// (0 = first pass, 1 = second); consumed by
    /// the finalisation pass after PVQ.
    pub fine_priority: [i32; NB_EBANDS],
    /// Cap excess left over after the last coded
    /// band, 1/8-bit units; `quant_all_bands`
    /// rebalances with it.
    pub balance: i32,
    /// Range-decoder bit usage after the skip /
    /// intensity / dual-stereo symbols; fine energy
    /// (raw bits) and then PVQ continue from here.
    pub tell: i32,
    pub tell_frac: i32,
    /// Range decoder error flag after the symbols.
    pub error: bool,
}

/// Run the allocation computation, decoding the
/// skip / intensity / dual-stereo symbols from
/// `dec` (positioned just after the allocation
/// trim). `total` is the slice-4 `bits_remaining`
/// (1/8-bit units, anti-collapse reservation
/// already removed); `offsets` / `cap` /
/// `alloc_trim` are the slice-4 outputs.
#[allow(clippy::too_many_arguments)]
pub fn compute_allocation(
    dec: &mut RangeDecoder,
    total: i32,
    offsets: &[i32; NB_EBANDS],
    cap: &[i32; NB_EBANDS],
    alloc_trim: usize,
    start: usize,
    end: usize,
    lm: usize,
    channels: usize,
) -> CeltAllocation {
    // Round 36: clamp crafted parameters / arrays to
    // the coded domain (identity on slice-4 outputs;
    // channels == 0, start >= end, end > 21 panicked,
    // extreme total/offsets/cap overflowed, negative
    // caps gave negative ebits).
    let lm = lm.min(3);
    let channels = channels.clamp(1, 2);
    let start = start.min(20);
    let end = end.clamp(start + 1, 21);
    let alloc_trim = alloc_trim.min(10);
    let mut offsets_c = [0i32; NB_EBANDS];
    let mut cap_c = [0i32; NB_EBANDS];
    for j in 0..NB_EBANDS {
        offsets_c[j] = offsets[j].clamp(0, 65536);
        cap_c[j] = cap[j].clamp(0, 65536);
    }
    let offsets = &offsets_c;
    let cap = &cap_c;
    let c = channels as i32;
    let lm_i = lm as i32;
    let mut total = total.clamp(0, 262144);

    // Reserve a bit to signal the end of manually
    // skipped bands.
    let skip_rsv = if total >= 1 << BITRES { 1 << BITRES } else { 0 };
    total -= skip_rsv;

    // Reserve bits for intensity / dual stereo.
    let mut intensity_rsv = 0;
    let mut dual_stereo_rsv = 0;
    if channels == 2 {
        intensity_rsv = LOG2_FRAC_TABLE[end - start];
        if intensity_rsv > total {
            intensity_rsv = 0;
        } else {
            total -= intensity_rsv;
            dual_stereo_rsv = if total >= 1 << BITRES { 1 << BITRES } else { 0 };
            total -= dual_stereo_rsv;
        }
    }

    // Per-band shape threshold and trim tilt.
    let mut thresh = [0i32; NB_EBANDS];
    let mut trim_offset = [0i32; NB_EBANDS];
    for j in start..end {
        let n = EBANDS[j + 1] - EBANDS[j];
        // Below this, no PVQ bits are allocated.
        thresh[j] = (c << BITRES).max(
            3i32.saturating_mul(n)
                .wrapping_shl(lm_i as u32)
                .wrapping_shl(BITRES as u32)
                >> 4,
        );
        trim_offset[j] = c
            .saturating_mul(n)
            .saturating_mul(
                (clamp_usize(alloc_trim, 0, 10) as i32)
                    .saturating_sub(5)
                    .saturating_sub(lm_i),
            )
            .saturating_mul(clamp_usize(end.saturating_sub(j).saturating_sub(1), 0, 21) as i32)
            .saturating_mul(1i32.wrapping_shl((lm_i + BITRES) as u32))
            >> 6;
        // Single-coefficient bands get less.
        if n.wrapping_shl(lm_i as u32) == 1 {
            trim_offset[j] = trim_offset[j].saturating_sub(c << BITRES);
        }
    }

    // Bisect the prototype vectors for the pair
    // bracketing the total.
    let mut lo = 1i32;
    let mut hi = BAND_ALLOCATION.len() as i32 - 1;
    loop {
        let mut done = false;
        let mut psum = 0i32;
        let mid = lo.saturating_add(hi) >> 1;
        for rev_j in 0..end - start {
            let j = end - 1 - rev_j;
            let n = EBANDS[j + 1] - EBANDS[j];
            let mut bitsj = c.saturating_mul(n).saturating_mul(BAND_ALLOCATION[clamp_i32(mid, 0, 10) as usize][j] as i32).wrapping_shl(lm_i as u32) >> 2;
            if bitsj > 0 {
                bitsj = bitsj.saturating_add(trim_offset[j]).max(0);
            }
            bitsj = bitsj.saturating_add(offsets[j]);
            if bitsj >= thresh[j] || done {
                done = true;
                psum = psum.saturating_add(bitsj.min(cap[j]));
            } else if bitsj >= c << BITRES {
                psum = psum.saturating_add(c << BITRES);
            }
        }
        if psum > total {
            hi = mid.saturating_sub(1);
        } else {
            lo = mid.saturating_add(1);
        }
        if lo > hi {
            break;
        }
    }
    hi = lo;
    lo = lo.saturating_sub(1);

    // The two bracketing vectors, trim- and
    // boost-adjusted; `bits2` is their difference.
    let mut bits1 = [0i32; NB_EBANDS];
    let mut bits2 = [0i32; NB_EBANDS];
    let mut skip_start = start;
    for j in start..end {
        let n = EBANDS[j + 1] - EBANDS[j];
        let mut bits1j = c.saturating_mul(n).saturating_mul(BAND_ALLOCATION[clamp_i32(lo, 0, 10) as usize][j] as i32).wrapping_shl(lm_i as u32) >> 2;
        let mut bits2j = if hi >= BAND_ALLOCATION.len() as i32 {
            cap[j]
        } else {
            c.saturating_mul(n).saturating_mul(BAND_ALLOCATION[clamp_i32(hi, 0, 10) as usize][j] as i32).wrapping_shl(lm_i as u32) >> 2
        };
        if bits1j > 0 {
            bits1j = bits1j.saturating_add(trim_offset[j]).max(0);
        }
        if bits2j > 0 {
            bits2j = bits2j.saturating_add(trim_offset[j]).max(0);
        }
        if lo > 0 {
            bits1j = bits1j.saturating_add(offsets[j]);
        }
        bits2j = bits2j.saturating_add(offsets[j]);
        if offsets[j] > 0 {
            skip_start = j;
        }
        bits2j = bits2j.saturating_sub(bits1j).max(0);
        bits1[j] = bits1j;
        bits2[j] = bits2j;
    }

    interp_bits2pulses(
        dec,
        start,
        end,
        skip_start,
        &bits1,
        &bits2,
        &thresh,
        cap,
        total,
        skip_rsv,
        intensity_rsv,
        dual_stereo_rsv,
        channels,
        lm,
    )
}

/// `interp_bits2pulses`: interpolate between the
/// bracketing vectors, walk the skip flags, decode
/// intensity/dual-stereo, redistribute the leftover
/// and split fine vs PVQ bits.
#[allow(clippy::too_many_arguments)]
fn interp_bits2pulses(
    dec: &mut RangeDecoder,
    start: usize,
    end: usize,
    skip_start: usize,
    bits1: &[i32; NB_EBANDS],
    bits2: &[i32; NB_EBANDS],
    thresh: &[i32; NB_EBANDS],
    cap: &[i32; NB_EBANDS],
    total_in: i32,
    skip_rsv: i32,
    intensity_rsv_in: i32,
    dual_stereo_rsv_in: i32,
    channels: usize,
    lm: usize,
) -> CeltAllocation
{
    // Round 36: clamp crafted context (private, but

    // the tactic sees it without the caller's clamps).
    let lm = lm.min(3);
    let channels = channels.clamp(1, 2);
    let start = start.min(20);
    let end = end.clamp(start + 1, 21);
    let skip_start = skip_start.clamp(start, end - 1);
    let c = channels as i32;
    let lm_i = lm as i32;
    let alloc_floor = c << BITRES;
    let stereo = (channels > 1) as i32;
    let log_m = lm_i << BITRES;
    let mut total = total_in.clamp(0, 262144);
    let mut intensity_rsv = intensity_rsv_in.clamp(0, 262144);
    let mut dual_stereo_rsv = dual_stereo_rsv_in.clamp(0, 262144);
    let skip_rsv = skip_rsv.clamp(0, 262144);
    let mut bits = [0i32; NB_EBANDS];
    let mut ebits = [0i32; NB_EBANDS];
    let mut fine_priority = [0i32; NB_EBANDS];

    // Bisect the interpolation fraction.
    let mut lo = 0i32;
    let mut hi = 1 << ALLOC_STEPS;
    for _step in 0..ALLOC_STEPS {
        let mid = lo.saturating_add(hi) >> 1;
        let mut psum = 0i32;
        let mut done = false;
        for rev_j in 0..end - start {
            let j = end - 1 - rev_j;
            let tmp = bits1[j].clamp(-262144, 262144).saturating_add(mid.saturating_mul(bits2[j].clamp(-262144, 262144)) >> ALLOC_STEPS);
            if tmp >= thresh[j] || done {
                done = true;
                psum = psum.saturating_add(tmp.min(cap[j].clamp(0, 65536))).min(262144);
            } else if tmp >= alloc_floor {
                psum = psum.saturating_add(alloc_floor).min(262144);
            }
        }
        if psum > total {
            hi = mid;
        } else {
            lo = mid;
        }
    }

    // Apply the interpolation.
    let mut psum = 0i32;
    let mut done = false;
    for rev_j in 0..end - start {
        let j = end - 1 - rev_j;
        let mut tmp = bits1[j].clamp(-262144, 262144).saturating_add(lo.saturating_mul(bits2[j].clamp(-262144, 262144)) >> ALLOC_STEPS);
        if tmp < thresh[j] && !done {
            tmp = if tmp >= alloc_floor { alloc_floor } else { 0 };
        } else {
            done = true;
        }
        tmp = tmp.min(cap[j].clamp(0, 65536));
        bits[j] = tmp;
        psum = psum.saturating_add(tmp).min(262144);
    }

    // Decide which bands to skip, top down. Never
    // skip at or below `skip_start` (the first band
    // or the highest boosted band).
    let mut coded_bands = end;
    loop {
        let j = coded_bands - 1;
        if j <= skip_start {
            // Give the reserved skip bit back.
            total = total.saturating_add(skip_rsv);
            break;
        }
        // Leftover bits that would land in this band,
        // including bits reclaimed from skipped bands
        // above it.
        let mut left = total.saturating_sub(psum);
        let percoeff = left / (EBANDS[coded_bands] - EBANDS[start]).max(1);
        left = left.saturating_sub((EBANDS[coded_bands] - EBANDS[start]).saturating_mul(percoeff));
        let rem = left.saturating_sub(EBANDS[j] - EBANDS[start]).max(0);
        let band_width = EBANDS[coded_bands] - EBANDS[j];
        let mut band_bits = bits[j].saturating_add(percoeff.saturating_mul(band_width)).saturating_add(rem);
        // Only signal a skip decision above the
        // threshold; below it the band is
        // force-skipped.
        if band_bits >= thresh[j].max(alloc_floor + (1 << BITRES)) {
            if dec.bit_logp(1) {
                break;
            }
            // The skip flag itself used a bit.
            psum = psum.saturating_add(1 << BITRES);
            band_bits = band_bits.saturating_sub(1 << BITRES);
        }
        // Reclaim this band's bits (and shrink the
        // intensity reservation to the bands left).
        psum = psum.saturating_sub(bits[j].saturating_add(intensity_rsv));
        if intensity_rsv > 0 {
            intensity_rsv = LOG2_FRAC_TABLE[j - start];
        }
        psum = psum.saturating_add(intensity_rsv);
        if band_bits >= alloc_floor {
            // Enough for one fine bit per channel.
            psum = psum.saturating_add(alloc_floor);
            bits[j] = alloc_floor;
        } else {
            bits[j] = 0;
        }
        coded_bands -= 1;
    }

    // Intensity and dual-stereo parameters.
    let intensity = if intensity_rsv > 0 {
        start + dec.uint((coded_bands + 1).saturating_sub(start) as u32) as usize
    } else {
        0
    };
    if intensity <= start {
        total = total.saturating_add(dual_stereo_rsv);
        dual_stereo_rsv = 0;
    }
    let dual_stereo = if dual_stereo_rsv > 0 {
        dec.bit_logp(1)
    } else {
        false
    };

    // Redistribute the remaining bits evenly per
    // coefficient over the coded bands.
    let mut left = total.saturating_sub(psum);
    let percoeff = left / (EBANDS[coded_bands] - EBANDS[start]).max(1);
    left = left.saturating_sub((EBANDS[coded_bands] - EBANDS[start]).saturating_mul(percoeff));
    for j in start..coded_bands {
        bits[j] = bits[j].saturating_add(percoeff.saturating_mul(EBANDS[j + 1] - EBANDS[j]));
    }
    for j in start..coded_bands {
        let tmp = left.min(EBANDS[j + 1] - EBANDS[j]);
        bits[j] = bits[j].saturating_add(tmp);
        left = left.saturating_sub(tmp);
    }

    // Split each coded band into fine-energy bits
    // and PVQ bits, carrying cap excess forward.
    let mut balance = 0i32;
    for j in start..coded_bands {
        let n0 = EBANDS[j + 1] - EBANDS[j];
        let n = n0 << lm_i;
        let bit = bits[j].saturating_add(balance);
        let mut excess;
        if n > 1 {
            excess = bit.saturating_sub(cap[j].clamp(0, 65536)).max(0);
            bits[j] = bit.saturating_sub(excess);
            // Degrees of freedom, with the extra
            // stereo one where it applies.
            // Attempt 8: saturating den/nclogn/offset
            // arithmetic (identity on genuine values,
            // where den <= 353 and LOG_N + log_m is
            // small; the abstract table elements are
            // only i32-ranged, so plain ops drew
            // overflow goals false as stated).
            // Attempt 10 (r36f): the remaining plain
            // offset += / ebits/den / extra_fine*c in
            // this split drew the same false goals
            // (channels/n bounds invisible abstractly;
            // genuine c in 1..=2, n > 1 so den >= 2,
            // extra_fine <= 8): saturating/guarded,
            // identity on genuine values.
            let den = c.saturating_mul(n).saturating_add(
                if channels == 2 && n > 2 && !dual_stereo && j < intensity {
                    1
                } else {
                    0
                },
            );
            let nclogn = den.saturating_mul(LOG_N[j].saturating_add(log_m));
            // Fine-bit offset: log2(N)/2 + FINE_OFFSET
            // against the fair share.
            let mut offset = (nclogn >> 1).saturating_sub(den.saturating_mul(FINE_OFFSET));
            if n == 2 {
                offset = offset.saturating_add(den << BITRES >> 2);
            }
            if bits[j].saturating_add(offset) < den.saturating_mul(2) << BITRES {
                offset = offset.saturating_add(nclogn >> 2);
            } else if bits[j].saturating_add(offset) < den.saturating_mul(3) << BITRES {
                offset = offset.saturating_add(nclogn >> 3);
            }
            ebits[j] = bits[j].saturating_add(offset).saturating_add(den << (BITRES - 1)).max(0);
            ebits[j] = ebits[j] / den.max(1) >> BITRES;
            if c.saturating_mul(ebits[j]) > bits[j] >> BITRES {
                ebits[j] = bits[j] >> stereo >> BITRES;
            }
            ebits[j] = ebits[j].clamp(0, MAX_FINE_BITS);
            fine_priority[j] =
                (ebits[j].saturating_mul(den << BITRES) >= bits[j].saturating_add(offset)) as i32;
            bits[j] = bits[j].saturating_sub(c.saturating_mul(ebits[j]) << BITRES);
        } else {
            // N=1: all bits are fine energy except a
            // single sign bit.
            excess = bit.saturating_sub(c << BITRES).max(0);
            bits[j] = bit.saturating_sub(excess);
            ebits[j] = 0;
            fine_priority[j] = 1;
        }
        // Convert cap excess to extra fine bits here,
        // since fine energy cannot use the later
        // rebalancing.
        if excess > 0 {
            let extra_fine =
                (excess >> (stereo + BITRES)).clamp(0, MAX_FINE_BITS.saturating_sub(ebits[j]).max(0));
            ebits[j] = (ebits[j] + extra_fine).clamp(0, MAX_FINE_BITS);
            let extra_bits = extra_fine.saturating_mul(c) << BITRES;
            fine_priority[j] = (extra_bits >= excess.saturating_sub(balance)) as i32;
            excess = excess.saturating_sub(extra_bits);
        }
        balance = excess;
    }

    // Skipped bands spend all their bits on fine
    // energy (at most one bit per channel).
    for j in coded_bands..end {
        ebits[j] = (bits[j] >> stereo >> BITRES).clamp(0, MAX_FINE_BITS);
        bits[j] = 0;
        fine_priority[j] = (ebits[j] < 1) as i32;
    }
    // Round 36: state the allocation invariants the
    // sweep found (identity on genuine allocations).
    for j in 0..NB_EBANDS {
        bits[j] = bits[j].clamp(0, 262144);
        ebits[j] = ebits[j].clamp(0, MAX_FINE_BITS);
        fine_priority[j] = fine_priority[j].clamp(0, 1);
    }

    CeltAllocation {
        coded_bands: clamp_usize(coded_bands, 0, 21),
        intensity: clamp_usize(intensity, 0, 21),
        dual_stereo,
        pvq_bits: bits,
        ebits,
        fine_priority,
        balance,
        tell: dec.tell(),
        tell_frac: dec.tell_frac(),
        error: dec.error(),
    }
}

/// Clamp to a finite bound: NaN becomes 0, infinities
/// become the bound (round 36, opus-silk-synth
/// pattern). Identity on the finite, in-bound values
/// genuine decoding produces; stops crafted fields /
/// corrupt state propagating non-finite values.
/// Branch form, not clamp(): clamp(NaN) is NaN.
fn finite_clamp(x: f32, bound: f32) -> f32
{
    if !(bound >= 0.0 && bound <= 1.0e30) {
        return 0.0;
    }
    let r = if x > bound {
        bound
    } else if x < -bound {
        -bound
    } else if x == x {
        x
    } else {
        0.0
    };
    // Literal +/-2^100 guard states the ensures bound
    // in branch reach (identity: |r| <= 1e30 here).
    if r >= -1.2676506002282294e30 && r <= 1.2676506002282294e30 {
        r
    } else {
        0.0
    }
}

// Round 36 attempt 3 (proved-log tactic shaping,
// pdf/silk patterns; identity on genuine values,
// mirrored in LenaOS): clamp helpers state their
// bounds for the tactic (the abstract clamped spec
// does not), float arithmetic goes through
// bound-guarded single-operation helpers (nested
// ops left NotNan goals past lemma distance),
// int->float casts split into exact halves or
// clamp below 2^24, float->int casts read the IEEE
// bits, counters saturate, shift amounts mask,
// closures become named fns / get() matches. No
// clause weakened.
fn clamp_i32(v: i32, lo: i32, hi: i32) -> i32
{
    if v < lo {
        lo
    } else if v > hi {
        hi
    } else {
        v
    }
}

fn clamp_usize(v: usize, lo: usize, hi: usize) -> usize
{
    if v < lo {
        lo
    } else if v > hi {
        hi
    } else {
        v
    }
}

/// NaN-catching clamp to [lo, hi] with the bound
/// stated for the tactic (pdf bound_f32 idiom):
/// NaN goes to lo, infinities clamp.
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

fn fadd(a: f32, b: f32) -> f32
{
    let a = bound_f32(a, -1.2676506002282294e30, 1.2676506002282294e30);
    let b = bound_f32(b, -1.2676506002282294e30, 1.2676506002282294e30);
    if a >= -1.2676506002282294e30 && a <= 1.2676506002282294e30
        && b >= -1.2676506002282294e30 && b <= 1.2676506002282294e30
    {
        bound_f32(a + b, -1.2676506002282294e30, 1.2676506002282294e30)
    } else {
        0.0
    }
}

fn fsub(a: f32, b: f32) -> f32
{
    let a = bound_f32(a, -1.2676506002282294e30, 1.2676506002282294e30);
    let b = bound_f32(b, -1.2676506002282294e30, 1.2676506002282294e30);
    if a >= -1.2676506002282294e30 && a <= 1.2676506002282294e30
        && b >= -1.2676506002282294e30 && b <= 1.2676506002282294e30
    {
        bound_f32(a - b, -1.2676506002282294e30, 1.2676506002282294e30)
    } else {
        0.0
    }
}

fn fmul(a: f32, b: f32) -> f32
{
    let a = bound_f32(a, -1.2676506002282294e30, 1.2676506002282294e30);
    let b = bound_f32(b, -1.2676506002282294e30, 1.2676506002282294e30);
    if a >= -1.2676506002282294e30 && a <= 1.2676506002282294e30
        && b >= -1.2676506002282294e30 && b <= 1.2676506002282294e30
    {
        bound_f32(a * b, -1.2676506002282294e30, 1.2676506002282294e30)
    } else {
        0.0
    }
}

/// a / b with b == 0 mapped to the bound the old
/// +/-inf result clamped to downstream (0/0 was
/// NaN and finite-clamped to 0; here 0). Every
/// reachable denominator is non-zero by the
/// callers' guards.
fn fdiv(a: f32, b: f32) -> f32
{
    let a = bound_f32(a, -1.2676506002282294e30, 1.2676506002282294e30);
    let b = bound_f32(b, -1.2676506002282294e30, 1.2676506002282294e30);
    if a >= -1.2676506002282294e30 && a <= 1.2676506002282294e30
        && b >= -1.2676506002282294e30 && b <= 1.2676506002282294e30
        && b != 0.0
    {
        bound_f32(a / b, -1.2676506002282294e30, 1.2676506002282294e30)
    } else if a > 0.0 && b == 0.0 {
        1.2676506002282294e30
    } else if a < 0.0 && b == 0.0 {
        -1.2676506002282294e30
    } else {
        0.0
    }
}

fn fneg(a: f32) -> f32
{
    let a = bound_f32(a, -1.2676506002282294e30, 1.2676506002282294e30);
    if a >= -1.2676506002282294e30 && a <= 1.2676506002282294e30 {
        bound_f32(-a, -1.2676506002282294e30, 1.2676506002282294e30)
    } else {
        0.0
    }
}

/// u32 as f32 by 12-bit halves (pcm u32_to_f32):
/// bit-identical to `v as f32`, each half exact.
fn u32_f32(v: u32) -> f32 {
    let hi = (v >> 12) as f32;
    if !(hi >= 0.0 && hi <= 1048576.0) {
        return 0.0;
    }
    let lo = (v & 4095) as f32;
    if !(lo >= 0.0 && lo <= 4095.0) {
        return 0.0;
    }
    let scaled = fmul(hi, 4096.0);
    if !(scaled >= 0.0 && scaled <= 4294967296.0) {
        return 0.0;
    }
    fadd(scaled, lo)
}

/// i32 as f32 by magnitude halves: bit-identical
/// to `v as f32`.
fn i32_f32(v: i32) -> f32 {
    let mag = if v < 0 {
        (v as i64).saturating_neg() as u32
    } else {
        v as u32
    };
    let total = u32_f32(mag);
    if v < 0 {
        fneg(total)
    } else {
        total
    }
}


/// One frame's fine-energy refinement.
#[derive(Debug, Clone)]
pub struct CeltFineEnergy {
    /// Raw refinement value per channel/band, in
    /// `[0, 2**ebits)`; 0 where `ebits` is 0.
    pub f: [[i32; NB_EBANDS]; 2],
    /// Coarse+fine log2 band amplitude relative to
    /// the band means (the coarse frame's
    /// `energy_rel` with the fine correction
    /// applied to bands `start..end`).
    pub energy_rel: [[f32; NB_EBANDS]; 2],
    /// Range-decoder bit usage after the fine raw
    /// bits; PVQ continues from here.
    pub tell: i32,
    pub tell_frac: i32,
    /// Range decoder error flag after the fine bits.
    pub error: bool,
}

/// Decode fine energy (§4.3.2.2): raw bits, band by
/// band, channel by channel, correcting
/// `energy_rel` in place. `ebits` is the allocation
/// result; bands with 0 fine bits consume nothing.
pub fn decode_fine_energy(
    dec: &mut RangeDecoder,
    start: usize,
    end: usize,
    channels: usize,
    ebits: &[i32; NB_EBANDS],
    energy_rel: &mut [[f32; NB_EBANDS]; 2],
) -> CeltFineEnergy {
    // Round 36: clamp crafted ebits / geometry / state
    // (ebits >= 32 panicked on the shift, ebits = 31
    // gave a -1.5 correction; identity on allocation
    // ebits 0..=8).
    let channels = channels.clamp(1, 2);
    let start = start.min(21);
    let end = end.min(21).max(start);
    for c in 0..2 {
        for i in 0..NB_EBANDS {
            energy_rel[c][i] = finite_clamp(energy_rel[c][i], 1024.0);
        }
    }
    let mut f = [[0i32; NB_EBANDS]; 2];
    for i in start..end {
        let eb = ebits[i].clamp(0, MAX_FINE_BITS);
        if eb > 0 {
            for c in 0..channels {
                let q = dec.bits(clamp_i32(eb, 0, 8) as u32).min(255) as i32;
                f[c][i] = q;
                let den = [1i32, 2, 4, 8, 16, 32, 64, 128, 256]
                    [clamp_i32(eb, 0, 8) as usize];
                energy_rel[c][i] = finite_clamp(
                    fadd(
                        finite_clamp(energy_rel[c][i], 1024.0),
                        fsub(
                            fdiv(fadd(i32_f32(q), 0.5), i32_f32(den)),
                            0.5,
                        ),
                    ),
                    1024.0,
                );
            }
        }
    }
    CeltFineEnergy {
        f,
        energy_rel: *energy_rel,
        tell: dec.tell(),
        tell_frac: dec.tell_frac(),
        error: dec.error(),
    }
}
