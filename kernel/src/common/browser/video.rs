// LENAOS-LINK: 60a11320-94d2-55df-8254-3f4bed46a428 component=video area=video
//! <video> playback: WebM/VP8 player state machine.
//!
//! The in-tree VP8 decoder (vp8.rs) decodes key frames and
//! inter frames (motion compensation against the last /
//! golden / altref reference frames), so playback shows
//! every frame. Frames are decoded in stream order through
//! a stateful `Vp8Decoder`; seeking re-decodes from the
//! key frame at or before the target through to the target
//! frame, which is exact (invisible altref frames update
//! the references but are not displayed). Decoded frame
//! counts are reported in the player state.
//!
//! Audio tracks in the WebM are inventoried by the
//! demuxer. Opus packets are parsed and validated
//! (opus.rs: OpusHead + RFC 6716 framing + exact packet
//! durations), the player reports that inventory, and
//! CELT-only Opus packets now decode to real 48 kHz PCM
//! (`decode_opus_pcm`, slice 7: anti-collapse,
//! finalisation, denormalisation, IMDCT/overlap-add,
//! post-filter, de-emphasis — verified against libopus
//! fixtures to 16-bit quantisation). Slice 10 adds
//! SILK-only reconstruction (`opus_silk_synth.rs`:
//! NLSF-to-LPC, LTP/LPC synthesis, stereo unmixing,
//! resampling to 48 kHz), so SILK packets are audible
//! too; slice 11 adds hybrid decoding
//! (`opus_hybrid.rs`: SILK low band + CELT bands
//! 17+ on one shared range decoder, summed at
//! 48 kHz; slice 12 cross-fades redundancy
//! frames, recovers missing/corrupt packets
//! from the next packet's LBRR where present,
//! and applies §4.5 transition resets), so every
//! Opus mode is audible through the one
//! `OpusPcmDecoder`.
//! Vorbis is inventoried only. Slice 8
//! wires that PCM to the audio sink
//! with A/V sync (see `take_audio`): the player keeps
//! a media-timeline PCM queue, submits stereo i16
//! ahead of the video position to a target buffer,
//! drops audio that falls more than 120 ms behind
//! the picture, holds submission when the sink is
//! already over-buffered (drift), and silence-pads
//! timeline gaps (missing packets, DTX/decode
//! errors, decode underrun) so the
//! timeline never
//! slips. Pause/seek/loop bump `audio_generation`
//! so the browser flushes the sink; the next chunk
//! re-aligns to the new position, warming the CELT
//! decoder on up to 50 packets before the target.
//! No H.264 anywhere: royalty-free VP8 first.
//!
//! The player is a pure state machine over (file bytes,
//! demuxed frame index, tick clock) so the host test
//! (tests/video_host_test.rs) drives exactly the code the
//! browser runs.

use alloc::sync::Arc;
use alloc::vec::Vec;

use super::image::Image;
use super::{opus, opus_celt_synth, opus_hybrid, vorbis, vp8, webm};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PlayState {
    Paused,
    Playing,
    Ended,
}

/// Decoded Opus audio for a WebM track: interleaved
/// f32 PCM at 48 kHz from every packet (CELT-only,
/// SILK-only and hybrid all decode, slice 11),
/// with the packet-mode mix counted honestly.
/// `redundancy_frames` / `redundancy_crossfaded`
/// count hybrid mode-transition redundancy
/// frames parsed and decoded/cross-faded.
/// Nothing is faked.
#[derive(Debug, Clone)]
pub struct OpusPcm {
    pub pcm: Vec<f32>,
    pub channels: usize,
    pub sample_rate: u32,
    pub samples_per_channel: usize,
    pub celt_packets: u64,
    pub silk_packets: u64,
    pub hybrid_packets: u64,
    pub redundancy_frames: u64,
    /// Redundancy frames decoded and cross-faded
    /// (slice 12; equals `redundancy_frames` when
    /// every redundant frame decoded cleanly).
    pub redundancy_crossfaded: u64,
    /// DTX (empty) frames decoded as comfort noise
    /// / silence (slice 16; before that a DTX
    /// packet failed the whole one-shot decode).
    pub dtx_frames: u64,
}

/// Decoded Vorbis audio for a WebM track:
/// interleaved f32 PCM at the stream's native rate
/// (slice 14, `vorbis.rs`), with block counts.
#[derive(Debug, Clone)]
pub struct VorbisPcm {
    pub pcm: Vec<f32>,
    pub channels: usize,
    pub sample_rate: u32,
    pub samples_per_channel: usize,
    pub packets: u64,
    pub short_blocks: u64,
    pub long_blocks: u64,
}

/// Audio sample rate: Opus always decodes at 48 kHz
/// and the HDA/AC97 sink runs at 48 kHz, so no
/// resampling sits between decoder and DMA ring.
pub const AUDIO_RATE: u32 = 48_000;
const SAMPLES_PER_MS: i64 = 48;
/// Keep this much audio queued in the sink ahead of
/// the video position. The HDA ring holds ~341 ms,
/// so 240 ms leaves refill headroom on both sides.
pub const AUDIO_TARGET_BUFFER_MS: i64 = 240;
/// Sink already holding more than this: submit
/// nothing this tick (audio clock ahead of the video
/// clock — drift correction by holding, not by
/// resampling or duplicating samples).
pub const AUDIO_MAX_BUFFER_MS: i64 = 400;
/// Next audio to submit is more than this behind the
/// video position (stall, long decode): drop it and
/// re-align to the picture instead of playing stale
/// audio late.
pub const AUDIO_DROP_LATE_MS: i64 = 120;
/// CELT packets decoded-and-discarded before a seek
/// target to warm energy/synth state (~1 s at the
/// usual 20 ms packet size).
const AUDIO_WARMUP_PACKETS: usize = 50;

/// Milliseconds -> 48 kHz sample index, saturating
/// (round 33): a crafted Duration/timestamp near
/// i64::MAX overflowed `ms * 48` (panic with overflow
/// checks, wrap without); negative positions clamp
/// to the stream start, as take_audio always did.
/// Unsigned result (round 36, r36k log): the value
/// was always >= 0, and `0 ≤ result` on an i64
/// result typed the literal ℕ against ℤ (graphics
/// integer_sqrt pattern). The ensures now states
/// the real bound, result <= i64::MAX, so the
/// callers' `as i64` cast back to the signed
/// timeline is exact; clamping at i64::MAX (not
/// u64::MAX) keeps every value identical to the
/// old i64 saturating_mul, saturation included.
fn ms_to_sample(ms: i64) -> u64
{
    if ms <= 0 {
        0
    } else {
        // 48 = SAMPLES_PER_MS.
        let r = (ms as u64).saturating_mul(48);
        if r > 9223372036854775807 {
            9223372036854775807
        } else {
            r
        }
    }
}

/// Clamp to 0..=1 with NaN -> 0 (round 33):
/// f32::clamp propagates NaN, so controls_hit with
/// an infinite box returned Seek(NaN), outside its
/// documented 0.0..=1.0 fraction.
fn clamp01(x: f32) -> f32
{
    if x >= 0.0 && x <= 1.0 {
        x
    } else if x > 1.0 {
        1.0
    } else {
        0.0
    }
}

// ---------- Bounded-arithmetic helpers (round 36) ----------
// r36i log: raw float ops in vorbis_to_stereo48 /
// controls_hit / seek_fraction left NotNan and exact-
// cast goals open -- PCM elements, resampler phase and
// control geometry carry no finiteness contract, so a
// NaN/inf operand propagated (infinite click x sought
// to 0; huge seek ratio rounded to exactly 1). The
// tactic discharges a float goal only from literal
// bound facts in branch reach (opus-hybrid round 36 /
// opus-celt-merged pattern, helpers copied from
// there). Every guard is identity on the finite,
// in-bound values genuine playback produces; non-
// finite operands map to 0 / the bound instead of
// propagating. Mirrored in LenaOS video.rs (without
// ensures/total).

/// NaN-catching clamp to [lo, hi] with the bound
/// stated for the tactic: NaN goes to lo.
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


/// Exact IEEE product except NaN -> 0 (round 36,
/// r36l log: take_audio's gain/sample products).
/// fmul above maps a NaN operand to its bound,
/// which would turn a NaN PCM sample (or NaN
/// gain) into loud negative audio; the old raw
/// product was NaN there and sample_to_i16 maps
/// NaN to silence, so silence is preserved here.
/// Finite operands (literal +-f32::MAX guard, so
/// the tactic sees finiteness) multiply exactly,
/// overflow to +/-inf included; inf times a
/// non-zero keeps its sign; 0 * inf and any NaN
/// operand give 0. Bit-identical to `a * b`
/// whenever that is not NaN, so the i16 output
/// is unchanged for every input.
fn fmul_or_zero(a: f32, b: f32) -> f32 {
    if a >= -3.4028235e38 && a <= 3.4028235e38
        && b >= -3.4028235e38 && b <= 3.4028235e38
    {
        a * b
    } else if a == 0.0 || b == 0.0 {
        0.0
    } else if (a > 0.0 && b > 0.0)
        || (a < 0.0 && b < 0.0)
    {
        f32::INFINITY
    } else if (a > 0.0 && b < 0.0)
        || (a < 0.0 && b > 0.0)
    {
        f32::NEG_INFINITY
    } else {
        0.0
    }
}

/// a / b with b == 0 mapped to the bound the old
/// +/-inf result clamped to downstream (0/0 was
/// NaN; here 0). Reachable denominators are
/// non-zero by the callers' guards.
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

fn bound_f64(v: f64, lo: f64, hi: f64) -> f64
{
    if v > hi {
        hi
    } else if !(v >= lo) {
        lo
    } else {
        v
    }
}

fn dadd(a: f64, b: f64) -> f64
{
    let a = bound_f64(a, -1.2676506002282294e30, 1.2676506002282294e30);
    let b = bound_f64(b, -1.2676506002282294e30, 1.2676506002282294e30);
    if a >= -1.2676506002282294e30 && a <= 1.2676506002282294e30
        && b >= -1.2676506002282294e30 && b <= 1.2676506002282294e30
    {
        bound_f64(a + b, -1.2676506002282294e30, 1.2676506002282294e30)
    } else {
        0.0
    }
}

fn dsub(a: f64, b: f64) -> f64
{
    let a = bound_f64(a, -1.2676506002282294e30, 1.2676506002282294e30);
    let b = bound_f64(b, -1.2676506002282294e30, 1.2676506002282294e30);
    if a >= -1.2676506002282294e30 && a <= 1.2676506002282294e30
        && b >= -1.2676506002282294e30 && b <= 1.2676506002282294e30
    {
        bound_f64(a - b, -1.2676506002282294e30, 1.2676506002282294e30)
    } else {
        0.0
    }
}

/// usize as f64, clamped below 2^24 so the cast is
/// exact (identity at the call site: a Vorbis packet
/// yields at most 4096 frames, blocksize <= 8192).
fn usize_f64(v: usize) -> f64
{
    if v > 16777216 {
        16777216.0
    } else {
        bound_f64(v as f64, 0.0, 16777216.0)
    }
}

/// u64 as f32, clamped below 2^24 so the cast is
/// exact (seek_fraction shifts both sides below
/// 2^24 first, so the clamp is identity there).
fn u64_f32_small(v: u64) -> f32
{
    if v > 16777216 {
        16777216.0
    } else {
        bound_f32(v as f32, 0.0, 16777216.0)
    }
}

/// i64 as f64, clamped to +/-2^24 so the cast is
/// exact (identity at the call site: the resampler
/// index is at most the packet frame count).
fn i64_f64_small(v: i64) -> f64
{
    let v = v.clamp(-16777216, 16777216);
    bound_f64(v as f64, -16777216.0, 16777216.0)
}

/// f64 -> f32 rounding (round-to-nearest-even) by
/// bits, for |v| <= 2^40 (0 outside, incl.
/// NaN/inf): `v as f32` has an exact-conversion
/// goal a fractional value does not meet.
/// Bit-identical to `v as f32` on the guarded
/// range (opus-hybrid f64_to_f32_big, round 36).
fn f64_to_f32_big(v: f64) -> f32
{
    if !(v >= -1099511627776.0 && v <= 1099511627776.0) {
        return 0.0;
    }
    let bits = v.to_bits();
    let sign = ((bits >> 63) as u32) << 31;
    let exp = ((bits >> 52) & 0x7ff).min(1063);
    if exp < 873 {
        let z = f32::from_bits(sign);
        return if z >= -1099511627776.0 && z <= 1099511627776.0 {
            z
        } else {
            0.0
        };
    }
    let m = ((1u64 << 52) | (bits & 0x000f_ffff_ffff_ffff))
        .min(0x001f_ffff_ffff_ffff);
    let shift = if exp >= 897 {
        29u64
    } else {
        (926u64.saturating_sub(exp)).min(53).max(30)
    };
    let sh = shift.min(63) as u32;
    let mut q = (m >> sh).min(0x00ff_ffff);
    let rem = m & (1u64 << sh).saturating_sub(1);
    let half = 1u64 << sh.saturating_sub(1);
    if rem > half || (rem == half && q % 2 == 1) {
        q = q.saturating_add(1).min(0x0100_0000);
    }
    let out = if exp >= 897 {
        let (q, fexp) = if q >= 0x0100_0000 {
            (0x0080_0000u64, exp.saturating_sub(895))
        } else {
            (q, exp.saturating_sub(896))
        };
        let frac = q.saturating_sub(0x0080_0000).min(0x007f_ffff) as u32;
        let fexp = fexp.min(168) as u32;
        f32::from_bits(sign | (fexp << 23) | frac)
    } else {
        f32::from_bits(sign | (q.min(0x0080_0000) as u32))
    };
    if out >= -1099511627776.0 && out <= 1099511627776.0 {
        out
    } else {
        0.0
    }
}

/// trunc(x) for f64, from the IEEE bits (the f32
/// trunc_i64 below, widened): the f64 -> int cast
/// Defined goal is false for fractional values.
/// Subnormals and |x| < 1 give 0; |x| >= 2^63
/// saturates.
fn trunc_i64_f64(x: f64) -> i64 {
    let bits = x.to_bits();
    let exp = ((bits >> 52) & 0x7ff) as i64 - 1023;
    let mant = (bits & 0x000f_ffff_ffff_ffff) | 0x0010_0000_0000_0000;
    let mag = if exp < 0 {
        0
    } else if exp >= 63 {
        i64::MAX as u64
    } else if exp >= 52 {
        mant.wrapping_shl((exp - 52) as u32)
    } else {
        mant >> (52 - exp) as u32
    };
    let mag = mag & 0x7fff_ffff_ffff_ffff;
    if bits & 0x8000_0000_0000_0000 != 0 {
        (mag as i64).wrapping_neg()
    } else {
        mag as i64
    }
}

/// One interleaved frame as [L, R] (round 36: a
/// free function with saturating indices instead
/// of the closure, whose call contract carried
/// i * channels overflow goals; identity whenever
/// the index is in bounds, 0.0 outside, as the
/// closure's get().unwrap_or(0.0) did).
fn frame_at(raw: &[f32], i: usize, channels: usize,
            right: usize) -> [f32; 2] {
    let base = i.saturating_mul(channels);
    [
        raw.get(base).copied().unwrap_or(0.0),
        raw.get(base.saturating_add(right))
            .copied()
            .unwrap_or(0.0),
    ]
}

/// trunc(x) for finite x, from the IEEE bits
/// (sbc/pcm pattern, round 24/25): the f32 -> int
/// cast Defined goals are false for fractional
/// values, so the integer part is taken by
/// exponent/mantissa shifts. Subnormals and
/// |x| < 1 give 0; |x| >= 2^63 saturates.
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

/// One output sample: clamp to -1..=1, scale, and
/// truncate via trunc_i64 (NaN -> 0, as the old
/// `as i16` cast did for muted/NaN volume).
fn sample_to_i16(s: f32) -> i16 {
    if s >= -1.0 && s <= 1.0 {
        trunc_i64(s * 32767.0).clamp(-32768, 32767) as i16
    } else if s > 1.0 {
        32767
    } else if s < -1.0 {
        -32767
    } else {
        0
    }
}

/// Honest counters for the A/V-sync path, reported
/// in the status line / serial log. Silence frames
/// are timeline slots padded with zeros (seek
/// offset, underrun, PLC beyond its cap) — PLC
/// extrapolated frames are counted separately,
/// never passed off as decoded signal. The per-mode packet counters
/// count packets fed to the decoder (DTX packets
/// decode to counted comfort noise, slice 16;
/// corrupt packets are PLC-concealed).
#[derive(Debug, Clone, Copy, Default)]
pub struct AudioSyncStats {
    pub submitted_frames: u64,
    pub dropped_frames: u64,
    pub silence_frames: u64,
    pub celt_packets: u64,
    pub silk_packets: u64,
    pub hybrid_packets: u64,
    pub underruns: u64,
    pub holds: u64,
    pub flushes: u64,
    /// LBRR FEC recoveries in the streaming path
    /// (slice 12): packets recovered from the next
    /// packet's LBRR instead of silence-padding a
    /// timeline gap / corrupt packet, and samples
    /// per channel recovered. Redundancy frames
    /// cross-faded during streaming decode.
    pub fec_packets: u64,
    pub fec_recovered_frames: u64,
    pub redundancy_crossfaded: u64,
    /// PLC concealment in the streaming path
    /// (slice 13): calls, samples per channel
    /// concealed by extrapolation, DTX comfort
    /// samples, and samples that stayed silence
    /// (beyond the 60 ms cap / no history).
    pub plc_calls: u64,
    pub plc_frames: u64,
    pub plc_comfort_frames: u64,
    pub plc_silence_frames: u64,
    /// Vorbis packets decoded in the streaming path
    /// (slice 14).
    pub vorbis_packets: u64,
}

/// One <video> element's player.
pub struct VideoPlayer {
    data: Vec<u8>,
    webm: webm::Webm,
    state: PlayState,
    /// Current presentation position in ms.
    position_ms: i64,
    /// Tick (ms clock) at which playback last (re)started
    /// or was last polled, for position integration.
    last_tick: u64,
    /// Index of the frame currently displayed.
    displayed: usize,
    /// Index of the last frame fed to the decoder
    /// (usize::MAX = decoder needs a key frame).
    decoded_upto: usize,
    decoder: vp8::Vp8Decoder,
    pub current_image: Option<Arc<Image>>,
    /// Inter frames decoded (motion-compensated).
    pub inter_decoded: u64,
    /// Key frames actually decoded.
    pub keyframes_decoded: u64,
    /// Invisible (altref) frames decoded but not shown.
    pub invisible_decoded: u64,
    pub loop_playback: bool,
    pub muted: bool,
    pub volume: f32,
    /// Last decode error, if any (shown in controls).
    pub error: Option<&'static str>,
    // ---- A/V sync (slice 8) ----
    /// Stateful unified Opus decoder (CELT, SILK and
    /// hybrid) for the streaming path (separate from
    /// `decode_opus_pcm`'s one-shot).
    audio_dec: opus_hybrid::OpusPcmDecoder,
    /// Stateful Vorbis decoder for an A_VORBIS track
    /// (slice 14), created on audio reset from the
    /// track CodecPrivate; None for Opus tracks.
    vorbis_dec: Option<vorbis::VorbisDecoder>,
    /// Resampler state (native rate -> 48 kHz sink):
    /// native-sample position of the next output
    /// frame relative to the next decoded chunk, and
    /// the last stereo frame of the previous chunk
    /// for interpolation across chunk boundaries.
    vorbis_rs_pos: f64,
    vorbis_rs_carry: [f32; 2],
    /// 48 kHz timeline sample where the next Vorbis
    /// segment starts (cumulative produced samples,
    /// anchored at the first packet timestamp).
    vorbis_next_sample: i64,
    /// Next retained audio packet to decode into the
    /// queue.
    audio_next_packet: usize,
    /// Decoded stereo f32 PCM on the media timeline.
    /// Frame `audio_queue_head` sits at media sample
    /// `audio_queue_start`; frames before the head are
    /// already submitted (compacted periodically).
    audio_queue: Vec<f32>,
    audio_queue_head: usize,
    audio_queue_start: i64,
    /// Next media sample (48 kHz) to submit to the sink.
    audio_cursor: i64,
    /// Cursor/queue aligned to the current position.
    /// Cleared by play-from-pause/seek/loop/end; the
    /// next `take_audio` re-aligns (with warmup).
    audio_started: bool,
    audio_eof: bool,
    /// A regular packet has been decoded into the
    /// queue since the last reset; timeline gaps
    /// after that are missing packets eligible for
    /// LBRR FEC recovery, while the initial gap
    /// after a seek is just the seek offset.
    audio_decoded_any: bool,
    /// OpusHead pre-skip frames still to discard at
    /// the very start of the stream.
    audio_skip: i64,
    /// OpusHead output gain as a linear factor.
    audio_gain: f32,
    /// Last audio decode error, if any.
    pub audio_error: Option<&'static str>,
    pub audio_stats: AudioSyncStats,
    /// Bumped whenever queued sink audio becomes stale
    /// (pause, seek, loop, end, restart). The browser
    /// watches it and flushes/restarts the sink.
    pub audio_generation: u64,
}

impl VideoPlayer {
    pub fn new(data: Vec<u8>) -> Result<VideoPlayer, &'static str> {
        let webm = webm::demux(&data)?;
        let mut p = VideoPlayer {
            data,
            webm,
            state: PlayState::Paused,
            position_ms: 0,
            last_tick: 0,
            displayed: usize::MAX,
            decoded_upto: usize::MAX,
            decoder: vp8::Vp8Decoder::new(),
            current_image: None,
            inter_decoded: 0,
            keyframes_decoded: 0,
            invisible_decoded: 0,
            loop_playback: false,
            muted: false,
            volume: 1.0,
            error: None,
            audio_dec: opus_hybrid::OpusPcmDecoder::new(),
            vorbis_dec: None,
            vorbis_rs_pos: 0.0,
            vorbis_rs_carry: [0.0, 0.0],
            vorbis_next_sample: 0,
            audio_next_packet: 0,
            audio_queue: Vec::new(),
            audio_queue_head: 0,
            audio_queue_start: 0,
            audio_cursor: 0,
            audio_started: false,
            audio_eof: false,
            audio_decoded_any: false,
            audio_skip: 0,
            audio_gain: 1.0,
            audio_error: None,
            audio_stats: AudioSyncStats::default(),
            audio_generation: 0,
        };
        p.show_frame_at(0);
        Ok(p)
    }

    pub fn width(&self) -> u32 {
        self.webm.width
    }
    pub fn height(&self) -> u32 {
        self.webm.height
    }
    pub fn duration_ms(&self) -> u64 {
        self.webm.duration_ms
    }
    pub fn position_ms(&self) -> i64 {
        self.position_ms
    }
    pub fn state(&self) -> PlayState {
        self.state
    }
    pub fn is_paused(&self) -> bool {
        self.state != PlayState::Playing
    }
    pub fn frame_count(&self) -> usize {
        self.webm.frames.len()
    }
    pub fn keyframe_count(&self) -> usize {
        let mut n = 0usize;
        for i in 0..self.webm.frames.len() {
            if self.webm.frames[i].keyframe {
                n = n.saturating_add(1);
            }
        }
        n
    }
    /// Duration as i64, clamped (round 33): the demuxer
    /// saturates a crafted Duration to u64::MAX, whose
    /// `as i64` cast is -1 -- seek clamped to 0 and
    /// playback never ended. Clamp to i64::MAX instead.
    fn duration_i64(&self) -> i64 {
        self.webm.duration_ms.min(i64::MAX as u64) as i64
    }
    pub fn audio_codec(&self) -> Option<&str> {
        self.webm.audio_codec.as_deref()
    }
    /// Audio packets retained by the demuxer (first audio
    /// track, file order).
    pub fn audio_packet_count(&self) -> usize {
        self.webm.audio_frame_refs.len()
    }
    /// Parsed OpusHead for an A_OPUS track, when the
    /// CodecPrivate carries a valid one.
    pub fn opus_head(&self) -> Option<opus::OpusHead> {
        let track = self.webm.audio_track.as_ref()?;
        if track.codec != "A_OPUS" {
            return None;
        }
        opus::parse_opus_head(&track.codec_private).ok()
    }
    /// Validate every retained Opus packet and total the
    /// inventory (packets/frames/48 kHz samples/mode mix).
    /// None for non-Opus audio; Err names the first bad
    /// packet's framing error. For PCM see
    /// `decode_opus_pcm`.
    pub fn opus_inventory(&self) -> Option<Result<opus::OpusInventory, &'static str>> {
        let track = self.webm.audio_track.as_ref()?;
        if track.codec != "A_OPUS" {
            return None;
        }
        let mut inv = opus::OpusInventory::new();
        for i in 0..self.webm.audio_frame_refs.len() {
            let f = self.webm.audio_frame_refs[i];
            if let Err(e) = inv.feed(self.webm.frame_bytes(&self.data, &f)) {
                return Some(Err(e));
            }
        }
        Some(Ok(inv))
    }

    /// Decode the retained Opus track to PCM. Every
    /// packet — CELT-only, SILK-only and hybrid —
    /// decodes in file order through the one
    /// stateful `OpusPcmDecoder` (slice 11), so
    /// decoder state carries across mode switches
    /// with the §4.5 transition handling in
    /// `opus_hybrid.rs`. DTX packets decode to
    /// comfort noise of exactly their duration
    /// (slice 16, counted in `dtx_frames`), as in
    /// the streaming path. None for non-Opus audio;
    /// Err names the first framing/decode error.
    /// This is the one-shot decode; playback uses
    /// the streaming sync path (`take_audio`).
    pub fn decode_opus_pcm(&self) -> Option<Result<OpusPcm, &'static str>> {
        let track = self.webm.audio_track.as_ref()?;
        if track.codec != "A_OPUS" {
            return None;
        }
        let mut dec = opus_hybrid::OpusPcmDecoder::new();
        let mut out = OpusPcm {
            pcm: Vec::new(),
            channels: 0,
            sample_rate: 48_000,
            samples_per_channel: 0,
            celt_packets: 0,
            silk_packets: 0,
            hybrid_packets: 0,
            redundancy_frames: 0,
            redundancy_crossfaded: 0,
            dtx_frames: 0,
        };
        for i in 0..self.webm.audio_frame_refs.len() {
            let f = self.webm.audio_frame_refs[i];
            let packet = self.webm.frame_bytes(&self.data, &f);
            let info = match opus::parse_packet(packet) {
                Ok(i) => i,
                Err(e) => return Some(Err(e)),
            };
            match info.mode {
                opus::Mode::CeltOnly => out.celt_packets = out.celt_packets.saturating_add(1),
                opus::Mode::SilkOnly => out.silk_packets = out.silk_packets.saturating_add(1),
                opus::Mode::Hybrid => out.hybrid_packets = out.hybrid_packets.saturating_add(1),
            }
            out.channels = if info.stereo { 2 } else { 1 };
            match dec.decode_packet(packet, &mut out.pcm) {
                Ok(n) => out.samples_per_channel = out.samples_per_channel.saturating_add(n),
                Err(e) => return Some(Err(e)),
            }
        }
        out.redundancy_frames = dec.redundancy_frames;
        out.redundancy_crossfaded = dec.redundancy_crossfaded;
        out.dtx_frames = dec.dtx_frames;
        Some(Ok(out))
    }

    /// True when this player has an Opus audio track
    /// the sync path can play (CELT, SILK and hybrid
    /// packets all audible).
    pub fn has_opus_audio(&self) -> bool {
        matches!(&self.webm.audio_track, Some(t) if t.codec == "A_OPUS")
            && !self.webm.audio_frame_refs.is_empty()
    }

    /// True when this player has a Vorbis audio track
    /// the sync path can play (slice 14; floor-1
    /// streams, which is what libvorbis emits).
    pub fn has_vorbis_audio(&self) -> bool {
        matches!(&self.webm.audio_track, Some(t) if t.codec == "A_VORBIS")
            && !self.webm.audio_frame_refs.is_empty()
    }

    /// True when the sync path can play this player's
    /// audio track (Opus or Vorbis).
    pub fn has_audio(&self) -> bool {
        self.has_opus_audio() || self.has_vorbis_audio()
    }

    /// Decode the retained Vorbis track to PCM at its
    /// native rate (one-shot; playback uses the
    /// streaming sync path, which resamples to the
    /// 48 kHz sink). None for non-Vorbis audio; Err
    /// names the first header/decode error.
    pub fn decode_vorbis_pcm(&self) -> Option<Result<VorbisPcm, &'static str>> {
        let track = self.webm.audio_track.as_ref()?;
        if track.codec != "A_VORBIS" {
            return None;
        }
        let mut dec = match vorbis::VorbisDecoder::from_codec_private(
            &track.codec_private,
        ) {
            Ok(d) => d,
            Err(e) => return Some(Err(e)),
        };
        let mut pcm: Vec<f32> = Vec::new();
        let mut samples = 0usize;
        for i in 0..self.webm.audio_frame_refs.len() {
            let f = self.webm.audio_frame_refs[i];
            let packet = self.webm.frame_bytes(&self.data, &f);
            match dec.decode_packet(packet, &mut pcm) {
                Ok(n) => samples = samples.saturating_add(n),
                Err(e) => return Some(Err(e)),
            }
        }
        samples = samples.saturating_add(dec.flush(&mut pcm));
        Some(Ok(VorbisPcm {
            pcm,
            channels: dec.info().channels,
            sample_rate: dec.info().sample_rate,
            samples_per_channel: samples,
            packets: dec.packets,
            short_blocks: dec.short_blocks,
            long_blocks: dec.long_blocks,
        }))
    }

    /// Force the next `take_audio` to re-align to the
    /// current position and tell the browser (via
    /// `audio_generation`) to flush the sink.
    pub fn audio_flush(&mut self) {
        self.audio_started = false;
        self.audio_generation = self.audio_generation.wrapping_add(1);
        self.audio_stats.flushes = self.audio_stats.flushes.saturating_add(1);
    }

    fn audio_queue_end(&self) -> i64 {
        self.audio_queue_start.saturating_add(
            (self.audio_queue.len() / 2)
                .saturating_sub(self.audio_queue_head) as i64,
        )
    }

    /// Align cursor/queue/decoder to `position_ms`.
    /// Finds the first packet ending after the target,
    /// warms the Opus decoder on up to
    /// AUDIO_WARMUP_PACKETS packets before it
    /// (decoded and discarded, so overlap-add /
    /// post-filter / energy / SILK state is
    /// near-exact), and
    /// arms OpusHead pre-skip + output gain at the
    /// stream start.
    fn audio_reset(&mut self, position_ms: i64) {
        self.audio_queue.clear();
        self.audio_queue_head = 0;
        self.audio_decoded_any = false;
        self.audio_cursor = ms_to_sample(position_ms) as i64;
        self.audio_queue_start = self.audio_cursor;
        self.audio_eof = false;
        self.audio_error = None;
        self.audio_skip = 0;
        self.audio_gain = 1.0;
        self.vorbis_dec = None;
        if self.has_vorbis_audio() {
            // Vorbis (slice 14): build the decoder from
            // CodecPrivate, warm it on the two packets
            // before the target (overlap-add needs the
            // previous block), and anchor the produced
            // timeline at the previous packet's
            // timestamp. A header error is named and
            // the track stays silent, never faked.
            let track = self.webm.audio_track.clone().unwrap();
            match vorbis::VorbisDecoder::from_codec_private(&track.codec_private) {
                Ok(mut dec) => {
                    // Round 33: a crafted CodecPrivate
                    // rate of 1 Hz made the resampler
                    // emit 48000 frames per input frame
                    // (unbounded allocation); rates
                    // outside 4 kHz..=384 kHz are named
                    // and the track stays silent. The
                    // one-shot native-rate decode is
                    // unaffected.
                    let rate = dec.info().sample_rate;
                    if !(4000..=384_000).contains(&rate) {
                        self.audio_error =
                            Some("vorbis: sample rate out of range");
                        self.audio_eof = true;
                        self.audio_next_packet =
                            self.webm.audio_frame_refs.len();
                        self.audio_started = true;
                        return;
                    }
                    let mut idx = self.webm.audio_frame_refs.len();
                    for i in 0..self.webm.audio_frame_refs.len() {
                        if self.webm.audio_frame_refs[i].timestamp_ms
                            > position_ms
                        {
                            idx = i;
                            break;
                        }
                    }
                    let warm_start = idx.saturating_sub(2);
                    let mut scratch: Vec<f32> = Vec::new();
                    for i in warm_start..idx {
                        let f = self.webm.audio_frame_refs[i];
                        let packet: Vec<u8> =
                            self.webm.frame_bytes(&self.data, &f).to_vec();
                        scratch.clear();
                        let _ = dec.decode_packet(&packet, &mut scratch);
                    }
                    self.vorbis_next_sample = if idx > 0 {
                        self.webm.audio_frame_refs[idx - 1]
                            .timestamp_ms
                            .saturating_mul(SAMPLES_PER_MS)
                    } else {
                        0
                    };
                    self.vorbis_rs_pos = 0.0;
                    self.vorbis_rs_carry = [0.0, 0.0];
                    self.vorbis_dec = Some(dec);
                    self.audio_next_packet = idx;
                    self.audio_eof = idx >= self.webm.audio_frame_refs.len();
                }
                Err(e) => {
                    self.audio_error = Some(e);
                    self.audio_eof = true;
                    self.audio_next_packet = self.webm.audio_frame_refs.len();
                }
            }
            self.audio_started = true;
            return;
        }
        if let Some(head) = self.opus_head() {
            // Output gain: Q8 dB -> linear 2^(dB/6.0206).
            let db = head.output_gain_q8 as f32 / 256.0;
            self.audio_gain = opus_celt_synth::exp2_f32(db / 6.020_6);
            if position_ms <= 0 {
                self.audio_skip = head.pre_skip as i64;
            }
        }
        // First packet whose end is after the cursor.
        let mut idx = self.webm.audio_frame_refs.len();
        for i in 0..self.webm.audio_frame_refs.len() {
            let f = self.webm.audio_frame_refs[i];
            let dur = opus::parse_packet(self.webm.frame_bytes(&self.data, &f))
                .map(|info| info.total_samples() as i64)
                .unwrap_or(0);
            if f.timestamp_ms
                .saturating_mul(SAMPLES_PER_MS)
                .saturating_add(dur)
                > self.audio_cursor
            {
                idx = i;
                break;
            }
        }
        self.audio_dec.reset();
        let warm_start = idx.saturating_sub(AUDIO_WARMUP_PACKETS);
        let mut scratch: Vec<f32> = Vec::new();
        for i in warm_start..idx {
            let f = self.webm.audio_frame_refs[i];
            let packet: Vec<u8> = self.webm.frame_bytes(&self.data, &f).to_vec();
            if opus::parse_packet(&packet).is_ok() {
                scratch.clear();
                let _ = self.audio_dec.decode_packet(&packet, &mut scratch);
            }
        }
        self.audio_next_packet = idx;
        self.audio_eof = idx >= self.webm.audio_frame_refs.len();
        self.audio_started = true;
    }

    /// Convert one decoded Vorbis chunk (interleaved,
    /// native rate/channels) to stereo 48 kHz for the
    /// sink. Linear interpolation with phase/carry
    /// across chunks; mono duplicates, 3/5/6/7/8-channel
    /// Vorbis order (L, C, R, ...) takes L/R, other
    /// layouts take the first two channels. That is a
    /// stated downmix simplification, not a mixdown.
    fn vorbis_to_stereo48(
        &mut self,
        raw: &[f32],
        channels: usize,
        rate: u32,
        last: bool,
    ) -> Vec<f32> {
        if channels == 0 || !(4000..=384_000).contains(&rate) {
            return Vec::new();
        }
        let frames = raw.len() / channels;
        if frames == 0 {
            return Vec::new();
        }
        let right = if channels == 1 {
            0
        } else if channels == 3 || channels >= 5 {
            2
        } else {
            1
        };
        let mut out: Vec<f32> = Vec::new();
        if rate == AUDIO_RATE {
            for i in 0..frames {
                let f = frame_at(raw, i, channels, right);
                out.push(f[0]);
                out.push(f[1]);
            }
            self.vorbis_rs_carry =
                frame_at(raw, frames.saturating_sub(1), channels, right);
            self.vorbis_rs_pos = 0.0;
            return out;
        }
        let step = rate as f64 / AUDIO_RATE as f64;
        // Round 36: the carried phase is in (-1, 8] by
        // construction (it ends a chunk in
        // (limit, limit + step], step <= 8, minus the
        // chunk length); anything else (NaN/inf from
        // a corrupt state) resets to the chunk start
        // instead of casting NaN/huge to an index.
        let mut pos = if self.vorbis_rs_pos >= -1.0
            && self.vorbis_rs_pos <= 8.0
        {
            self.vorbis_rs_pos
        } else {
            0.0
        };
        let limit = if last {
            dsub(usize_f64(frames), 1.0)
        } else {
            dsub(dsub(usize_f64(frames), 1.0), 1e-9)
        };
        // Counted loop (round 33): rate >= 4000 bounds
        // the output to 12 frames per input frame.
        let max_out = frames.saturating_mul(12).saturating_add(4);
        for _ in 0..max_out {
            if !(pos <= limit) {
                break;
            }
            // floor(pos) by bits (round 36): pos > -1
            // on every reachable path, so a negative
            // pos floors to -1 (the carry frame).
            let i = if pos < 0.0 {
                -1
            } else {
                trunc_i64_f64(pos)
            };
            let frac =
                f64_to_f32_big(dsub(pos, i64_f64_small(i)));
            let a = if i < 0 {
                self.vorbis_rs_carry
            } else {
                frame_at(raw, i as usize, channels, right)
            };
            let b = frame_at(
                raw,
                (i.saturating_add(1).max(0) as usize)
                    .min(frames.saturating_sub(1)),
                channels,
                right,
            );
            out.push(fadd(a[0], fmul(fsub(b[0], a[0]), frac)));
            out.push(fadd(a[1], fmul(fsub(b[1], a[1]), frac)));
            pos = dadd(pos, step);
        }
        self.vorbis_rs_carry =
            frame_at(raw, frames.saturating_sub(1), channels, right);
        self.vorbis_rs_pos = dsub(pos, usize_f64(frames));
        out
    }

    /// Vorbis streaming decode (slice 14): decode
    /// packets into the 48 kHz timeline queue until
    /// it covers `end_sample` or the track ends.
    /// Produced segments are placed by cumulative
    /// produced samples anchored at packet timestamps
    /// (see audio_reset); gaps silence-pad and
    /// overlaps trim, exactly as the Opus path. A
    /// decode error (e.g. floor 0) is named in
    /// `audio_error` and ends the track honestly.
    fn vorbis_ensure_until(&mut self, end_sample: i64) {
        // Counted loop: at most one iteration per
        // retained packet (round 33).
        let remaining = self
            .webm
            .audio_frame_refs
            .len()
            .saturating_sub(self.audio_next_packet);
        for _ in 0..remaining {
            if self.audio_queue_end() >= end_sample
                || self.audio_next_packet
                    >= self.webm.audio_frame_refs.len()
            {
                break;
            }
            // Round 33: a segment starting past the
            // target pads silence only up to the
            // target and is not decoded yet, instead
            // of allocating the whole crafted gap.
            if self.vorbis_next_sample > end_sample {
                let gap = end_sample
                    .saturating_sub(self.audio_queue_end());
                if gap > 0 {
                    self.audio_queue.resize(
                        self.audio_queue
                            .len()
                            .saturating_add((gap as usize).saturating_mul(2)),
                        0.0,
                    );
                    self.audio_stats.silence_frames = self
                        .audio_stats
                        .silence_frames
                        .saturating_add(gap as u64);
                }
                break;
            }
            let f = self.webm.audio_frame_refs[self.audio_next_packet];
            let packet: Vec<u8> = self.webm.frame_bytes(&self.data, &f).to_vec();
            self.audio_next_packet = self.audio_next_packet.saturating_add(1);
            let last = self.audio_next_packet >= self.webm.audio_frame_refs.len();
            let mut raw: Vec<f32> = Vec::new();
            let (channels, rate) = {
                let dec = self.vorbis_dec.as_ref().unwrap();
                (dec.info().channels, dec.info().sample_rate)
            };
            let produced = {
                let dec = self.vorbis_dec.as_mut().unwrap();
                match dec.decode_packet(&packet, &mut raw) {
                    Ok(n) => n,
                    Err(e) => {
                        self.audio_error = Some(e);
                        self.audio_eof = true;
                        return;
                    }
                }
            };
            self.audio_stats.vorbis_packets = self.audio_stats.vorbis_packets.saturating_add(1);
            self.audio_decoded_any = true;
            if produced == 0 {
                continue;
            }
            let pcm = self.vorbis_to_stereo48(&raw, channels, rate, last);
            let seg_start = self.vorbis_next_sample;
            let seg_frames = (pcm.len() / 2) as i64;
            self.vorbis_next_sample = self.vorbis_next_sample.saturating_add(seg_frames);
            let queue_end = self.audio_queue_end();
            if seg_start.saturating_add(seg_frames) <= queue_end {
                continue;
            }
            if seg_start > queue_end {
                let gap = seg_start.saturating_sub(queue_end);
                self.audio_queue.resize(
                    self.audio_queue
                        .len()
                        .saturating_add((gap as usize).saturating_mul(2)),
                    0.0,
                );
                self.audio_stats.silence_frames = self.audio_stats.silence_frames.saturating_add(gap as u64);
            }
            let trim = self
                .audio_queue_end()
                .saturating_sub(seg_start)
                .max(0) as usize;
            self.audio_queue.extend_from_slice(
                pcm.get(trim.saturating_mul(2)..).unwrap_or(&[]),
            );
        }
        if self.audio_next_packet >= self.webm.audio_frame_refs.len() {
            self.audio_eof = true;
        }
    }

    /// Conceal `samples` per channel with PLC
    /// (slice 13) and return stereo PCM, updating
    /// the PLC counters. `dtx` selects comfort
    /// noise at the measured tail level.
    fn audio_plc_stereo(&mut self, samples: usize, ch: usize, dtx: bool) -> Vec<f32> {
        // Round 33: cap concealment at 10 s; callers
        // need at most a packet duration or the
        // 240 ms target gap, never a crafted
        // timestamp-sized allocation.
        let samples = samples.min(480_000);
        // Round 36: the decoder clamps channels to
        // 1..=2, so the raw stride is 1 or 2 whatever
        // the caller asked for; indexing by an
        // unclamped ch (0 repeats sample 0, 3 reads a
        // stereo buffer at stride 3) was wrong, and
        // the decoder's requires state 1..=2.
        let ch = if ch == 2 { 2 } else { 1 };
        let (s0, c0, z0) = (
            self.audio_dec.plc_samples,
            self.audio_dec.plc_comfort_samples,
            self.audio_dec.plc_silence_samples,
        );
        let mut raw: Vec<f32> = Vec::new();
        if dtx {
            self.audio_dec.decode_plc_dtx(samples, ch, &mut raw);
        } else {
            self.audio_dec.decode_plc(samples, ch, &mut raw);
        }
        self.audio_stats.plc_calls = self.audio_stats.plc_calls.saturating_add(1);
        self.audio_stats.plc_frames = self.audio_stats.plc_frames.saturating_add(self.audio_dec.plc_samples.saturating_sub(s0));
        self.audio_stats.plc_comfort_frames =
            self.audio_stats.plc_comfort_frames.saturating_add(self.audio_dec.plc_comfort_samples.saturating_sub(c0));
        self.audio_stats.plc_silence_frames =
            self.audio_stats.plc_silence_frames.saturating_add(self.audio_dec.plc_silence_samples.saturating_sub(z0));
        self.audio_stats.silence_frames = self.audio_stats.silence_frames.saturating_add(self.audio_dec.plc_silence_samples.saturating_sub(z0));
        let mut pcm: Vec<f32> =
            Vec::with_capacity(samples.saturating_mul(2));
        for sidx in 0..samples {
            let l = raw
                .get(sidx.saturating_mul(ch))
                .copied()
                .unwrap_or(0.0);
            let r = if ch == 2 {
                raw.get(sidx.saturating_mul(ch).saturating_add(1))
                    .copied()
                    .unwrap_or(l)
            } else {
                l
            };
            pcm.push(l);
            pcm.push(r);
        }
        pcm
    }

    /// Decode packets until the queue covers
    /// `end_sample` on the media timeline (or EOF /
    /// decode error). Timeline gaps and corrupt
    /// packets are first offered LBRR FEC recovery
    /// from the next packet (slice 12); what cannot
    /// be recovered (DTX, no LBRR, CELT-only)
    /// becomes counted silence of exactly the
    /// right length;
    /// overlapping packets (lacing, duplicate
    /// timestamps) are trimmed, never double-played.
    fn audio_ensure_until(&mut self, end_sample: i64) {
        // Compact submitted frames occasionally.
        if self.audio_queue_head > 48_000 {
            let head = self.audio_queue_head;
            self.audio_queue.drain(..head.saturating_mul(2));
            self.audio_queue_head = 0;
        }
        if self.vorbis_dec.is_some() {
            self.vorbis_ensure_until(end_sample);
            return;
        }
        // Counted loop: at most one iteration per
        // retained packet (round 33).
        let remaining = self
            .webm
            .audio_frame_refs
            .len()
            .saturating_sub(self.audio_next_packet);
        for _ in 0..remaining {
            if self.audio_queue_end() >= end_sample
                || self.audio_next_packet
                    >= self.webm.audio_frame_refs.len()
            {
                break;
            }
            let f = self.webm.audio_frame_refs[self.audio_next_packet];
            let packet: Vec<u8> = self.webm.frame_bytes(&self.data, &f).to_vec();
            let info = match opus::parse_packet(&packet) {
                Ok(i) => i,
                Err(e) => {
                    self.audio_next_packet =
                        self.audio_next_packet.saturating_add(1);
                    self.audio_error = Some(e);
                    self.audio_eof = true;
                    break;
                }
            };
            let dur = info.total_samples() as i64;
            let mut seg_start =
                f.timestamp_ms.saturating_mul(SAMPLES_PER_MS);
            // Round 33: a packet starting past the
            // target is not consumed (or allocated
            // for) yet -- pad/conceal only up to the
            // target. Before, one packet at 10 s
            // made the first 240 ms take allocate
            // and count 476,160 silence frames, and
            // a crafted timestamp could demand an
            // unbounded allocation / PLC run.
            let effective0 =
                seg_start.saturating_add(self.audio_skip.min(dur));
            if effective0 > end_sample {
                let gap = end_sample
                    .saturating_sub(self.audio_queue_end());
                if gap > 0 {
                    if self.audio_decoded_any {
                        let ch0 = if info.stereo { 2 } else { 1 };
                        let concealed =
                            self.audio_plc_stereo(gap as usize, ch0, false);
                        self.audio_queue.extend_from_slice(&concealed);
                    } else {
                        self.audio_queue.resize(
                            self.audio_queue.len().saturating_add(
                                (gap as usize).saturating_mul(2),
                            ),
                            0.0,
                        );
                        self.audio_stats.silence_frames = self
                            .audio_stats
                            .silence_frames
                            .saturating_add(gap as u64);
                    }
                }
                break;
            }
            self.audio_next_packet =
                self.audio_next_packet.saturating_add(1);
            let ch = if info.stereo { 2 } else { 1 };
            // Timeline gap after streaming has
            // started means packet(s) missing from
            // the file. Slice 12: this packet's LBRR
            // describes the immediately preceding
            // (lost) packet, recovered into the tail
            // of the gap. Slice 13: everything LBRR
            // cannot cover — the head of a multi-
            // packet gap, CELT-only gaps, FEC-off
            // streams — is PLC-concealed in exact
            // timeline slots (decaying, capped at
            // 60 ms consecutive, then counted
            // silence). PLC for the head is generated
            // before the FEC recovery so decoder
            // state advances chronologically; if FEC
            // then fails, the reserved tail is
            // concealed as the continuation.
            let effective_start =
                seg_start.saturating_add(self.audio_skip.min(dur));
            let gap_before = effective_start
                .saturating_sub(self.audio_queue_end());
            let mut fec_pcm: Vec<f32> = Vec::new();
            if self.audio_decoded_any && gap_before > 0 {
                let reserve = if gap_before >= dur
                    && info.mode != opus::Mode::CeltOnly
                {
                    dur
                } else {
                    0
                };
                let head = gap_before.saturating_sub(reserve);
                if head > 0 {
                    fec_pcm = self.audio_plc_stereo(head as usize, ch, false);
                }
                let mut fec_done = false;
                if reserve > 0 {
                    let mut raw_fec: Vec<f32> = Vec::new();
                    if let Ok(n) =
                        self.audio_dec.decode_fec_packet(&packet, &mut raw_fec)
                    {
                        if n == reserve.max(0) as usize {
                            for sidx in 0..n {
                                let l =
                                    raw_fec
                                        .get(sidx.saturating_mul(ch))
                                        .copied()
                                        .unwrap_or(0.0);
                                let r = if ch == 2 {
                                    raw_fec
                                                .get(
                                                    sidx.saturating_mul(ch)
                                                        .saturating_add(1),
                                                )
                                                .copied()
                                                .unwrap_or(l)
                                } else {
                                    l
                                };
                                fec_pcm.push(l);
                                fec_pcm.push(r);
                            }
                            self.audio_stats.fec_packets = self.audio_stats.fec_packets.saturating_add(1);
                            self.audio_stats.fec_recovered_frames = self.audio_stats.fec_recovered_frames.saturating_add(n as u64);
                            fec_done = true;
                        }
                    }
                }
                if reserve > 0 && !fec_done {
                    let tail = self.audio_plc_stereo(reserve as usize, ch, false);
                    fec_pcm.extend_from_slice(&tail);
                }
            }
            // Decode to stereo f32 (mono duplicated).
            // All three modes go through the one
            // decoder; hybrid packets are audible
            // (slice 11) with redundancy cross-fade
            // (slice 12). A corrupt packet is first
            // offered LBRR FEC recovery from the
            // next packet (slice 12); failing that
            // it is PLC-concealed for exactly its
            // duration (slice 13), and a DTX packet
            // gets comfort noise at the measured
            // tail level. Playback continues and the
            // timeline never slips.
            match info.mode {
                opus::Mode::CeltOnly => self.audio_stats.celt_packets = self.audio_stats.celt_packets.saturating_add(1),
                opus::Mode::SilkOnly => self.audio_stats.silk_packets = self.audio_stats.silk_packets.saturating_add(1),
                opus::Mode::Hybrid => self.audio_stats.hybrid_packets = self.audio_stats.hybrid_packets.saturating_add(1),
            }
            let cross_before = self.audio_dec.redundancy_crossfaded;
            let plc_before = (
                self.audio_dec.plc_calls,
                self.audio_dec.plc_comfort_samples,
                self.audio_dec.plc_silence_samples,
            );
            let mut pcm: Vec<f32> = Vec::new();
            let mut raw: Vec<f32> = Vec::new();
            match self.audio_dec.decode_packet(&packet, &mut raw) {
                Ok(n) => {
                    // DTX frames inside the packet
                    // generated comfort noise in the
                    // decoder (slice 16); count it in
                    // the same PLC counters the
                    // concealment path uses.
                    self.audio_stats.plc_calls =
                        self.audio_stats.plc_calls.saturating_add(self.audio_dec.plc_calls.saturating_sub(plc_before.0));
                    self.audio_stats.plc_comfort_frames =
                        self.audio_stats.plc_comfort_frames.saturating_add(self.audio_dec.plc_comfort_samples.saturating_sub(plc_before.1));
                    let dtx_silence =
                        self.audio_dec.plc_silence_samples.saturating_sub(plc_before.2);
                    self.audio_stats.plc_silence_frames = self.audio_stats.plc_silence_frames.saturating_add(dtx_silence);
                    self.audio_stats.silence_frames = self.audio_stats.silence_frames.saturating_add(dtx_silence);
                    pcm.reserve(n.saturating_mul(2));
                    for sidx in 0..n {
                        let l = raw
                            .get(sidx.saturating_mul(ch))
                            .copied()
                            .unwrap_or(0.0);
                        let r = if ch == 2 {
                            raw.get(
                                    sidx.saturating_mul(ch)
                                        .saturating_add(1),
                                )
                                .copied()
                                .unwrap_or(l)
                        } else {
                            l
                        };
                        pcm.push(l);
                        pcm.push(r);
                    }
                    // Counted pad to the packet
                    // duration (round 33).
                    let pad_to = (dur.max(0) as usize)
                        .saturating_sub(pcm.len() / 2);
                    for _ in 0..pad_to {
                        pcm.push(0.0);
                        pcm.push(0.0);
                        self.audio_stats.silence_frames = self.audio_stats.silence_frames.saturating_add(1);
                    }
                }
                Err(e) => {
                    self.audio_error = Some(e);
                    let mut recovered = false;
                    if !e.contains("DTX") {
                        if let Some(nf) =
                            self.webm.audio_frame_refs.get(self.audio_next_packet)
                        {
                            let next_packet: Vec<u8> =
                                self.webm.frame_bytes(&self.data, nf).to_vec();
                            if let Ok(ninfo) = opus::parse_packet(&next_packet) {
                                if ninfo.total_samples() as i64 == dur
                                    && ninfo.mode != opus::Mode::CeltOnly
                                {
                                    let nch = if ninfo.stereo { 2 } else { 1 };
                                    let mut raw_fec: Vec<f32> = Vec::new();
                                    if let Ok(n) = self
                                        .audio_dec
                                        .decode_fec_packet(&next_packet, &mut raw_fec)
                                    {
                                        for sidx in 0..n {
                                            let l = raw_fec
                                                .get(sidx.saturating_mul(nch))
                                                .copied()
                                                .unwrap_or(0.0);
                                            let r = if nch == 2 {
                                                raw_fec
                                                    .get(
                                                        sidx.saturating_mul(nch)
                                                            .saturating_add(1),
                                                    )
                                                    .copied()
                                                    .unwrap_or(l)
                                            } else {
                                                l
                                            };
                                            pcm.push(l);
                                            pcm.push(r);
                                        }
                                        self.audio_stats.fec_packets = self.audio_stats.fec_packets.saturating_add(1);
                                        self.audio_stats.fec_recovered_frames =
                                            self.audio_stats.fec_recovered_frames.saturating_add(n as u64);
                                        recovered = true;
                                    }
                                }
                            }
                        }
                    }
                    if !recovered {
                        // DTX: comfort noise at the
                        // measured level. Corrupt with
                        // no LBRR: PLC extrapolation.
                        // Both exact-duration, counted.
                        let dtx = e.contains("DTX");
                        pcm = self.audio_plc_stereo(dur as usize, ch, dtx);
                    }
                }
            }
            self.audio_stats.redundancy_crossfaded =
                self.audio_stats.redundancy_crossfaded.saturating_add(self.audio_dec.redundancy_crossfaded.saturating_sub(cross_before));
            self.audio_decoded_any = true;
            // OpusHead pre-skip: encoder delay at the
            // stream start is not part of the timeline.
            if self.audio_skip > 0 {
                let skip = self.audio_skip.min(dur);
                seg_start = seg_start.saturating_add(skip);
                pcm.drain(..(skip as usize).saturating_mul(2));
                self.audio_skip =
                    self.audio_skip.saturating_sub(skip);
            }
            let seg_frames = (pcm.len() / 2) as i64;
            let queue_end = self.audio_queue_end();
            if seg_start.saturating_add(seg_frames) <= queue_end {
                continue; // entirely already covered
            }
            if seg_start > queue_end {
                let gap = seg_start.saturating_sub(queue_end);
                let fec_frames = (fec_pcm.len() / 2) as i64;
                if fec_frames > 0 && fec_frames <= gap {
                    // Concealed/recovered audio for
                    // the gap, exactly on timeline;
                    // any remainder (pre-skip edge)
                    // is counted silence.
                    let silence =
                        gap.saturating_sub(fec_frames);
                    if silence > 0 {
                        self.audio_queue.resize(
                            self.audio_queue.len().saturating_add(
                                (silence as usize).saturating_mul(2),
                            ),
                            0.0,
                        );
                        self.audio_stats.silence_frames = self.audio_stats.silence_frames.saturating_add(silence as u64);
                    }
                    self.audio_queue.extend_from_slice(&fec_pcm);
                } else {
                    self.audio_queue.resize(
                        self.audio_queue
                            .len()
                            .saturating_add((gap as usize).saturating_mul(2)),
                        0.0,
                    );
                    self.audio_stats.silence_frames = self.audio_stats.silence_frames.saturating_add(gap as u64);
                }
            }
            let trim = self
                .audio_queue_end()
                .saturating_sub(seg_start)
                .max(0) as usize;
            self.audio_queue.extend_from_slice(
                pcm.get(trim.saturating_mul(2)..).unwrap_or(&[]),
            );
        }
        if self.audio_next_packet >= self.webm.audio_frame_refs.len() {
            self.audio_eof = true;
        }
    }

    /// A/V-sync submission decision for one player
    /// tick. `sink_buffered_frames` is how much audio
    /// the sink already holds unplayed. Returns the
    /// next stereo i16 chunk to write to the sink
    /// (possibly empty), already volume/mute/gain
    /// applied. Pure over (position, sink state) so
    /// the host test drives exactly this logic with a
    /// fake sink.
    ///
    /// Policy: keep AUDIO_TARGET_BUFFER_MS queued
    /// ahead of the video position; hold when the sink
    /// holds over AUDIO_MAX_BUFFER_MS (audio clock
    /// ahead — drift); drop and re-align when the
    /// next audio is over AUDIO_DROP_LATE_MS behind
    /// the picture; silence-pad underrun (counted)
    /// rather than stall the timeline. At track EOF
    /// returns what remains, then empty.
    pub fn take_audio(&mut self, sink_buffered_frames: usize) -> Vec<i16> {
        if self.state != PlayState::Playing || !self.has_audio() {
            return Vec::new();
        }
        if !self.audio_started {
            let pos = self.position_ms;
            self.audio_reset(pos);
        }
        let pos_sample = ms_to_sample(self.position_ms) as i64;
        // Saturating timeline subtractions (round
        // 36, r36l log): cursor/queue_start are
        // >= 0 on every reachable path (reset from
        // ms_to_sample, then saturating_add of
        // non-negative takes), so each difference
        // below fits i64 and saturation is the
        // identity; stated saturating so the proof
        // does not need that field invariant, which
        // the tactic cannot see across calls.
        // Drop stale audio after a stall.
        if self.audio_cursor
            < pos_sample.saturating_sub(AUDIO_DROP_LATE_MS * SAMPLES_PER_MS)
        {
            self.audio_stats.dropped_frames =
                self.audio_stats.dropped_frames.saturating_add(pos_sample.saturating_sub(self.audio_cursor) as u64);
            self.audio_cursor = pos_sample;
            if self.audio_queue_end() <= self.audio_cursor {
                self.audio_queue.clear();
                self.audio_queue_head = 0;
                self.audio_queue_start = self.audio_cursor;
            }
        }
        // Advance the queue head to the cursor.
        if self.audio_queue_start < self.audio_cursor {
            let adv = (self.audio_cursor.saturating_sub(self.audio_queue_start) as usize)
                .min((self.audio_queue.len() / 2)
                    .saturating_sub(self.audio_queue_head));
            self.audio_queue_head = self.audio_queue_head.saturating_add(adv);
            self.audio_queue_start = self.audio_queue_start.saturating_add(adv as i64);
            if self.audio_queue_start < self.audio_cursor {
                // Queue exhausted before the cursor:
                // re-base (ensure pads from here).
                self.audio_queue.clear();
                self.audio_queue_head = 0;
                self.audio_queue_start = self.audio_cursor;
            }
        }
        // Compare in usize (round 33): `as i64` wrapped
        // a huge sink count negative and submitted
        // instead of holding.
        if sink_buffered_frames
            > (AUDIO_MAX_BUFFER_MS * SAMPLES_PER_MS) as usize
        {
            self.audio_stats.holds = self.audio_stats.holds.saturating_add(1);
            return Vec::new();
        }
        let mut want = (AUDIO_TARGET_BUFFER_MS * SAMPLES_PER_MS)
            .saturating_sub(sink_buffered_frames.min(i64::MAX as usize) as i64);
        // Never submit past target ahead of the picture,
        // however empty the sink claims to be.
        want = want.min(
            pos_sample
                .saturating_add(AUDIO_TARGET_BUFFER_MS * SAMPLES_PER_MS)
                .saturating_sub(self.audio_cursor),
        );
        if want <= 0 {
            return Vec::new();
        }
        self.audio_ensure_until(self.audio_cursor.saturating_add(want));
        let avail = self.audio_queue_end().saturating_sub(self.audio_cursor).max(0);
        let take = want.min(avail);
        let gain = if self.muted {
            0.0
        } else {
            fmul_or_zero(clamp01(self.volume), self.audio_gain)
        };
        let mut out: Vec<i16> =
            Vec::with_capacity((want.saturating_mul(2)) as usize);
        for i in 0..take as usize {
            let base = self
                .audio_queue_head
                .saturating_add(i)
                .saturating_mul(2);
            for c in 0..2 {
                // Saturating index (r36l): base is
                // already saturating_mul; at the
                // saturation point get() must miss
                // (silence), not wrap to sample 0.
                let s = fmul_or_zero(
                    self.audio_queue
                        .get(base.saturating_add(c))
                        .copied()
                        .unwrap_or(0.0),
                    gain,
                );
                out.push(sample_to_i16(s));
            }
        }
        self.audio_queue_head = self.audio_queue_head.saturating_add(take as usize);
        self.audio_queue_start = self.audio_queue_start.saturating_add(take);
        self.audio_cursor = self.audio_cursor.saturating_add(take);
        let mut submitted = take;
        if take < want && !self.audio_eof {
            // Underrun (decode error / missing data):
            // pad silence so A/V sync survives; counted.
            let pad = want - take;
            out.resize(
                out.len()
                    .saturating_add((pad as usize).saturating_mul(2)),
                0,
            );
            self.audio_stats.silence_frames = self.audio_stats.silence_frames.saturating_add(pad as u64);
            self.audio_stats.underruns = self.audio_stats.underruns.saturating_add(1);
            self.audio_cursor = self.audio_cursor.saturating_add(pad);
            self.audio_queue_start = self.audio_cursor;
            submitted = submitted.saturating_add(pad);
        }
        self.audio_stats.submitted_frames = self.audio_stats.submitted_frames.saturating_add(submitted as u64);
        out
    }

    /// One-line audio-sync status for serial logs.
    pub fn audio_status_line(&self) -> alloc::string::String {
        let s = &self.audio_stats;
        alloc::format!(
            "audio sub={} drop={} pad={} celt={} silk={} hybrid={} vorbis={} fec={}/{} plc={}/{}+{} redx={} under={} holds={} flush={} cursor_ms={} eof={}{}",
            s.submitted_frames,
            s.dropped_frames,
            s.silence_frames,
            s.celt_packets,
            s.silk_packets,
            s.hybrid_packets,
            s.vorbis_packets,
            s.fec_packets,
            s.fec_recovered_frames,
            s.plc_calls,
            s.plc_frames,
            s.plc_comfort_frames,
            s.redundancy_crossfaded,
            s.underruns,
            s.holds,
            s.flushes,
            self.audio_cursor / SAMPLES_PER_MS,
            self.audio_eof,
            match self.audio_error {
                Some(e) => alloc::format!(" err={}", e),
                None => alloc::string::String::new(),
            },
        )
    }

    /// Index of the last displayed frame at or before `ms`
    /// (0 if none). Invisible altref frames carry a future
    /// timestamp and sit earlier in the file, so the whole
    /// list is scanned and they are skipped here (they are
    /// still decoded, in file order, on the way).
    fn frame_at_or_before(&self, ms: i64) -> usize {
        let mut best = 0usize;
        for i in 0..self.webm.frames.len() {
            let f = self.webm.frames[i];
            if !f.invisible && f.timestamp_ms <= ms {
                best = i;
            }
        }
        best
    }

    /// Index of the last key frame at or before frame
    /// `target` in decode (file) order.
    fn keyframe_at_or_before_index(&self, target: usize) -> usize {
        // Counted reverse scan (round 33). Round 36:
        // clamp the target into the frame list and
        // read through get() -- an out-of-range
        // target panicked on frames[i].
        if self.webm.frames.is_empty() {
            return 0;
        }
        let target = target.min(self.webm.frames.len().saturating_sub(1));
        for k in 0..target.saturating_add(1) {
            let i = target.saturating_sub(k);
            let key = match self.webm.frames.get(i) {
                Some(f) => f.keyframe,
                None => false,
            };
            if key || i == 0 {
                return i;
            }
        }
        0
    }

    /// Decode frame `idx` through the stream decoder and,
    /// if it is a shown frame, display it. Returns true
    /// when the displayed image changed.
    fn decode_frame(&mut self, idx: usize) -> bool {
        // Round 36: an out-of-range index is a named
        // error, not an indexing panic.
        let frame = match self.webm.frames.get(idx) {
            Some(f) => *f,
            None => {
                self.error =
                    Some("video: frame index out of range");
                self.decoded_upto = usize::MAX;
                return false;
            }
        };
        // Copy the payload out so the decoder borrow does
        // not fight the player borrow.
        let bytes: Vec<u8> = self.webm.frame_bytes(&self.data, &frame).to_vec();
        match self.decoder.decode(&bytes) {
            Ok(decoded) => {
                self.decoded_upto = idx;
                if decoded.keyframe {
                    self.keyframes_decoded = self.keyframes_decoded.saturating_add(1);
                } else {
                    self.inter_decoded = self.inter_decoded.saturating_add(1);
                }
                self.error = None;
                if decoded.show_frame {
                    self.current_image = Some(Arc::new(decoded.image));
                    self.displayed = idx;
                    true
                } else {
                    self.invisible_decoded = self.invisible_decoded.saturating_add(1);
                    false
                }
            }
            Err(e) => {
                self.error = Some(e);
                // Force a restart from a key frame next time.
                self.decoded_upto = usize::MAX;
                false
            }
        }
    }

    /// Decode and display the frame at or before `ms`,
    /// decoding every intervening frame in order (inter
    /// frames depend on their predecessors). A backward or
    /// discontinuous jump restarts from the key frame at or
    /// before the target. Returns true when the displayed
    /// image changed.
    fn show_frame_at(&mut self, ms: i64) -> bool {
        if self.webm.frames.is_empty() {
            return false;
        }
        let target = self.frame_at_or_before(ms);
        if target == self.displayed && self.current_image.is_some() {
            return false;
        }
        let start = if self.decoded_upto != usize::MAX
            && self.decoded_upto < target
            && self.current_image.is_some()
        {
            // Continue sequentially from where we are, unless
            // a key frame between here and the target makes
            // a restart cheaper and equally exact. (Decoding
            // through is always correct; restart only when
            // the key frame is the target itself.)
            let target_key = match self.webm.frames.get(target) {
                Some(f) => f.keyframe,
                None => false,
            };
            if target_key {
                target
            } else {
                self.decoded_upto.saturating_add(1)
            }
        } else if self.decoded_upto == target {
            // Already decoded (e.g. an invisible frame was
            // the target); nothing new to show.
            return false;
        } else {
            self.keyframe_at_or_before_index(target)
        };
        let mut changed = false;
        for idx in start..target.saturating_add(1) {
            if self.decode_frame(idx) {
                changed = true;
            }
            if self.error.is_some() {
                break;
            }
        }
        changed
    }

    pub fn play(&mut self, now_tick: u64) {
        if self.state == PlayState::Ended {
            self.position_ms = 0;
            self.displayed = usize::MAX;
            self.decoded_upto = usize::MAX;
            self.decoder = vp8::Vp8Decoder::new();
            self.show_frame_at(0);
        }
        if self.state != PlayState::Playing {
            // (Re)start audio aligned to the position;
            // the browser flushes any stale sink audio.
            self.audio_flush();
        }
        self.state = PlayState::Playing;
        self.last_tick = now_tick;
    }

    pub fn pause(&mut self) {
        if self.state == PlayState::Playing {
            self.state = PlayState::Paused;
            // Browser stops/flushes the sink; resume
            // re-aligns audio to the paused position
            // (the ~240 ms that was queued is dropped,
            // not played late).
            self.audio_flush();
        }
    }

    pub fn toggle(&mut self, now_tick: u64) {
        if self.state == PlayState::Playing {
            self.pause();
        } else {
            self.play(now_tick);
        }
    }

    /// Seek to an absolute position (ms, clamped). Decodes
    /// from the key frame at or before the target through
    /// to the target frame, so the displayed frame is
    /// exact; position reports the requested time, as
    /// HTMLMediaElement does.
    pub fn seek_ms(&mut self, ms: i64, now_tick: u64) -> bool {
        let dur = self.duration_i64();
        self.position_ms = ms.clamp(0, dur.max(0));
        self.last_tick = now_tick;
        if self.state == PlayState::Ended && self.position_ms < dur {
            self.state = PlayState::Paused;
        }
        // Queued sink audio is from the old position:
        // flush it; next chunk re-aligns (with decoder
        // warmup) to the seek target.
        self.audio_flush();
        self.show_frame_at(self.position_ms)
    }

    /// Advance playback to `now_tick` (1 tick = 1 ms).
    /// Returns true when the displayed frame changed and
    /// the page should re-render.
    pub fn poll(&mut self, now_tick: u64) -> bool {
        if self.state != PlayState::Playing {
            self.last_tick = now_tick;
            return false;
        }
        // Round 36: range-check before the cast -- a
        // tick jump past i64::MAX (or a regression)
        // cast negative and advanced nothing, with
        // last_tick still updated (the credited-
        // regression pin); keep exactly that without
        // the inexact cast.
        let diff = now_tick.wrapping_sub(self.last_tick);
        self.last_tick = now_tick;
        if diff == 0 || diff > i64::MAX as u64 {
            return false;
        }
        let elapsed = diff as i64;
        self.position_ms = self.position_ms.saturating_add(elapsed);
        let dur = self.duration_i64();
        if dur > 0 && self.position_ms >= dur {
            if self.loop_playback {
                self.position_ms %= dur.max(1);
                self.displayed = usize::MAX;
                self.decoded_upto = usize::MAX;
                self.decoder = vp8::Vp8Decoder::new();
                self.audio_flush();
            } else {
                self.position_ms = dur;
                self.state = PlayState::Ended;
                self.audio_flush();
            }
        }
        self.show_frame_at(self.position_ms)
    }

    /// One-line status for serial logs / controls overlay.
    pub fn status_line(&self) -> alloc::string::String {
        alloc::format!(
            "{}x{} {} pos={}ms dur={}ms frames={} keyframes={} decoded={} inter_decoded={} invisible={} audio={}",
            self.width(),
            self.height(),
            match self.state {
                PlayState::Playing => "playing",
                PlayState::Paused => "paused",
                PlayState::Ended => "ended",
            },
            self.position_ms,
            self.duration_ms(),
            self.frame_count(),
            self.keyframe_count(),
            self.keyframes_decoded,
            self.inter_decoded,
            self.invisible_decoded,
            self.audio_codec().unwrap_or("none"),
        )
    }
}

/// Native-controls geometry, shared by render (paint) and
/// the browser click handler (hit-test) so they cannot
/// drift. Coordinates are relative to the video box.
/// Layout: a 28 px bar at the bottom of the box; play/pause
/// button 36 px wide at the left; seek track fills the
/// rest with 8 px padding; time text is painted by render
/// between button and track on wide boxes (hit-test only
/// needs button + track).
pub const CONTROLS_H: f32 = 28.0;
pub const PLAY_BTN_W: f32 = 36.0;

#[derive(Debug, Clone, Copy, PartialEq)]
pub enum ControlHit {
    PlayPause,
    /// Seek to this fraction (0.0..=1.0) of the duration.
    Seek(f32),
    None,
}

pub fn controls_hit(box_w: f32, box_h: f32, x: f32, y: f32) -> ControlHit {
    // Round 36: bounded subtraction/division -- a
    // NaN box still falls through to PlayPause (the
    // pinned finding: every comparison is false),
    // but an infinite click x no longer seeks to 0
    // through inf/inf.
    if box_w <= 0.0 || box_h <= CONTROLS_H || x < 0.0
        || y < fsub(box_h, CONTROLS_H) || y >= box_h
    {
        return ControlHit::None;
    }
    if x < PLAY_BTN_W {
        return ControlHit::PlayPause;
    }
    let track_x0 = PLAY_BTN_W + 8.0;
    let track_x1 = fsub(box_w, 8.0).max(track_x0 + 1.0);
    if x >= track_x0 && x <= track_x1 {
        let frac = fdiv(
            fsub(x, track_x0),
            fsub(track_x1, track_x0),
        );
        return ControlHit::Seek(clamp01(frac));
    }
    ControlHit::None
}

/// Seek-track fill fraction for painting.
pub fn seek_fraction(position_ms: i64, duration_ms: u64) -> f32 {
    if duration_ms == 0 || position_ms <= 0 {
        return 0.0;
    }
    if position_ms as u64 >= duration_ms {
        return 1.0;
    }
    // Round 36: shift both sides below 2^24 before
    // the f32 casts, so they are exact; the plain
    // casts rounded a near-end huge position and
    // its duration to the same f32 and reported a
    // fraction of exactly 1 before the end. The
    // shifted ratio differs from the true ratio by
    // under 2^-23 relative.
    let mut pos = position_ms as u64;
    let mut dur = duration_ms;
    if dur > 16777216 {
        let shift = 64u32
            .saturating_sub(dur.leading_zeros())
            .saturating_sub(24)
            .min(40);
        pos >>= shift;
        dur >>= shift;
        // Truncation must not round a before-end
        // position up to the end.
        if pos >= dur {
            pos = dur.saturating_sub(1);
        }
    }
    clamp01(fdiv(u64_f32_small(pos), u64_f32_small(dur)))
}
