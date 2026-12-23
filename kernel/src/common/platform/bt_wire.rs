// LENAOS-LINK: c367e025-9cd1-58af-8fb9-977d5ffec339 component=bt-wire area=bt-wire mirrored=no
//! Bluetooth wire framing below/above the existing stack
//! (LenaOS 1.1 wireless slice, 22 Dec 2026).
//!
//! What already exists and is NOT duplicated here:
//! `super::bluetooth` (HCI event semantics, pairing, L2CAP
//! signalling, SDP, AVDTP, AVRCP, A2DP media *send*) and
//! `super::sbc` (SBC encoder + header summary), plus the
//! USB HID boot-report parser in `drivers::usb::hid_report`.
//!
//! What this file adds, all protocol/codec level:
//! - H4 packet framing parse/encode for all four packet
//!   types (command, ACL, SCO, event) as one checked layer,
//!   where previously only events/commands were framed.
//! - ACL -> L2CAP fragment reassembly (PB-flag handling),
//!   which the blocking one-packet receive path did not do.
//! - HIDP (Bluetooth HID profile): transaction headers,
//!   keyboard/mouse report parsing, and conversion to the
//!   8-byte boot report the existing HID parser consumes —
//!   so a Bluetooth keyboard reaches the same input path
//!   as a USB one. HIDP was entirely absent.
//! - A2DP media *receive* framing: RTP header parse, SBC
//!   payload header, and splitting/validating the SBC
//!   frames inside (all channel modes incl. joint/dual,
//!   which the encoder never emits but a receiver must
//!   parse), with sequence-gap accounting.
//!
//! Honest limits: no Bluetooth radio has been exercised by
//! this code (QEMU here has no dongle model; same gate as
//! the rest of the BT stack). Verified by host tests
//! (`tests/wireless_host_test.rs`) against hand-built
//! packets and seeded random no-panic fuzzing. `core`-only,
//! fixed buffers, no alloc.

/// Why a packet was refused. Parsers never panic on input.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    TooShort,
    /// Length field overruns the buffer.
    Truncated,
    /// Length fields disagree with each other / trailing
    /// bytes that would be a smuggled second packet.
    LengthMismatch,
    Malformed,
    NoSpace,
    /// Reassembly: continuation with nothing in progress,
    /// or a fragment for a different handle/CID.
    OrphanFragment,
    /// Reassembly buffer would overflow.
    TooLarge,
}

// ============================ H4 framing ===========================

pub const H4_COMMAND: u8 = 0x01;
pub const H4_ACL: u8 = 0x02;
pub const H4_SCO: u8 = 0x03;
pub const H4_EVENT: u8 = 0x04;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum H4Packet<'a> {
    Command {
        opcode: u16,
        params: &'a [u8],
    },
    Acl {
        handle: u16,
        /// Packet-boundary flag: 0b00 first (flushable),
        /// 0b01 continuation, 0b10 first (non-flushable),
        /// 0b11 complete L2CAP PDU (LE).
        pb: u8,
        /// Broadcast flag.
        bc: u8,
        data: &'a [u8],
    },
    Sco {
        handle: u16,
        /// Packet status flag (correctly received etc.).
        status: u8,
        data: &'a [u8],
    },
    Event {
        code: u8,
        params: &'a [u8],
    },
}

impl H4Packet<'_> {
    pub fn ogf_ocf(opcode: u16) -> (u8, u16) {
        ((opcode >> 10) as u8, opcode & 0x03FF)
    }
}

/// Parse exactly one H4 packet. The buffer must be exactly
/// the packet: trailing bytes are refused (they would be a
/// second, smuggled packet — same rule as the existing
/// event parser).
pub fn parse_h4(packet: &[u8]) -> Result<H4Packet<'_>, Error> {
    if packet.len() < 2 {
        return Err(Error::TooShort);
    }
    match packet[0] {
        H4_COMMAND => {
            if packet.len() < 4 {
                return Err(Error::TooShort);
            }
            let plen = packet[3] as usize;
            if packet.len() != 4 + plen {
                return Err(Error::LengthMismatch);
            }
            Ok(H4Packet::Command {
                opcode: u16::from_le_bytes([packet[1], packet[2]]),
                params: &packet[4..],
            })
        }
        H4_ACL => {
            if packet.len() < 5 {
                return Err(Error::TooShort);
            }
            let field = u16::from_le_bytes([packet[1], packet[2]]);
            let dlen = u16::from_le_bytes([packet[3], packet[4]]) as usize;
            if packet.len() != 5 + dlen {
                return Err(Error::LengthMismatch);
            }
            Ok(H4Packet::Acl {
                handle: field & 0x0FFF,
                pb: ((field >> 12) & 0x03) as u8,
                bc: ((field >> 14) & 0x03) as u8,
                data: &packet[5..],
            })
        }
        H4_SCO => {
            if packet.len() < 4 {
                return Err(Error::TooShort);
            }
            let field = u16::from_le_bytes([packet[1], packet[2]]);
            let dlen = packet[3] as usize;
            if packet.len() != 4 + dlen {
                return Err(Error::LengthMismatch);
            }
            Ok(H4Packet::Sco {
                handle: field & 0x0FFF,
                status: ((field >> 12) & 0x03) as u8,
                data: &packet[4..],
            })
        }
        H4_EVENT => {
            if packet.len() < 3 {
                return Err(Error::TooShort);
            }
            let plen = packet[2] as usize;
            if packet.len() != 3 + plen {
                return Err(Error::LengthMismatch);
            }
            Ok(H4Packet::Event {
                code: packet[1],
                params: &packet[3..],
            })
        }
        _ => Err(Error::Malformed),
    }
}

pub fn encode_h4_command(out: &mut [u8], opcode: u16, params: &[u8]) -> Result<usize, Error> {
    if params.len() > 255 {
        return Err(Error::Malformed);
    }
    if out.len() < 4 + params.len() {
        return Err(Error::NoSpace);
    }
    out[0] = H4_COMMAND;
    out[1..3].copy_from_slice(&opcode.to_le_bytes());
    out[3] = params.len() as u8;
    out[4..4 + params.len()].copy_from_slice(params);
    Ok(4 + params.len())
}

pub fn encode_h4_acl(
    out: &mut [u8],
    handle: u16,
    pb: u8,
    bc: u8,
    data: &[u8],
) -> Result<usize, Error> {
    if data.len() > u16::MAX as usize {
        return Err(Error::Malformed);
    }
    if out.len() < 5 + data.len() {
        return Err(Error::NoSpace);
    }
    let field = (handle & 0x0FFF) | (((pb & 0x03) as u16) << 12) | (((bc & 0x03) as u16) << 14);
    out[0] = H4_ACL;
    out[1..3].copy_from_slice(&field.to_le_bytes());
    out[3..5].copy_from_slice(&(data.len() as u16).to_le_bytes());
    out[5..5 + data.len()].copy_from_slice(data);
    Ok(5 + data.len())
}

pub fn encode_h4_sco(out: &mut [u8], handle: u16, data: &[u8]) -> Result<usize, Error> {
    if data.len() > 255 {
        return Err(Error::Malformed);
    }
    if out.len() < 4 + data.len() {
        return Err(Error::NoSpace);
    }
    out[0] = H4_SCO;
    out[1..3].copy_from_slice(&(handle & 0x0FFF).to_le_bytes());
    out[3] = data.len() as u8;
    out[4..4 + data.len()].copy_from_slice(data);
    Ok(4 + data.len())
}

// ============================ L2CAP reassembly ===========================

/// Largest L2CAP PDU we reassemble. A2DP media and HID
/// reports are far below this; SDP responses are the big
/// ones and 4 KiB covers them with room.
pub const L2CAP_MAX_PDU: usize = 4096;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Reassembly {
    /// Fragment stored; PDU not yet complete.
    Pending,
    /// PDU complete: (handle, cid, length in buffer).
    Complete { handle: u16, cid: u16, len: usize },
}

/// Reassembles one L2CAP PDU from ACL fragments. One PDU
/// at a time (the stack is single-device, blocking style);
/// a new first-fragment abandons any partial PDU, which is
/// the correct recovery when a continuation was lost.
pub struct L2capReassembler {
    buf: [u8; L2CAP_MAX_PDU],
    have: usize,
    want: usize,
    handle: u16,
    cid: u16,
    active: bool,
}

impl Default for L2capReassembler {
    fn default() -> Self {
        Self::new()
    }
}

impl L2capReassembler {
    pub const fn new() -> Self {
        L2capReassembler {
            buf: [0; L2CAP_MAX_PDU],
            have: 0,
            want: 0,
            handle: 0,
            cid: 0,
            active: false,
        }
    }

    pub fn reset(&mut self) {
        self.active = false;
        self.have = 0;
        self.want = 0;
    }

    /// The completed PDU payload (valid after
    /// `Reassembly::Complete`, until the next feed).
    pub fn pdu(&self) -> &[u8] {
        &self.buf[..self.have.min(self.want)]
    }

    /// Feed one parsed ACL packet's fields.
    pub fn feed(&mut self, handle: u16, pb: u8, data: &[u8]) -> Result<Reassembly, Error> {
        match pb {
            // First fragment (flushable or not) or complete.
            0b00 | 0b10 | 0b11 => {
                if data.len() < 4 {
                    self.reset();
                    return Err(Error::TooShort);
                }
                let l2_len = u16::from_le_bytes([data[0], data[1]]) as usize;
                let cid = u16::from_le_bytes([data[2], data[3]]);
                if l2_len > L2CAP_MAX_PDU {
                    self.reset();
                    return Err(Error::TooLarge);
                }
                let avail = data.len() - 4;
                if avail > l2_len {
                    // More bytes than the PDU declares: the
                    // ACL length and L2CAP length disagree.
                    self.reset();
                    return Err(Error::LengthMismatch);
                }
                self.handle = handle;
                self.cid = cid;
                self.want = l2_len;
                self.have = avail;
                self.buf[..avail].copy_from_slice(&data[4..]);
                self.active = true;
                if self.have == self.want {
                    self.active = false;
                    Ok(Reassembly::Complete {
                        handle,
                        cid,
                        len: self.want,
                    })
                } else {
                    Ok(Reassembly::Pending)
                }
            }
            // Continuation.
            0b01 => {
                if !self.active {
                    return Err(Error::OrphanFragment);
                }
                if handle != self.handle {
                    return Err(Error::OrphanFragment);
                }
                if self.have + data.len() > self.want {
                    self.reset();
                    return Err(Error::LengthMismatch);
                }
                self.buf[self.have..self.have + data.len()].copy_from_slice(data);
                self.have += data.len();
                if self.have == self.want {
                    self.active = false;
                    Ok(Reassembly::Complete {
                        handle: self.handle,
                        cid: self.cid,
                        len: self.want,
                    })
                } else {
                    Ok(Reassembly::Pending)
                }
            }
            _ => Err(Error::Malformed),
        }
    }
}

// ============================ HIDP ===========================

/// HID profile L2CAP PSMs.
pub const PSM_HID_CONTROL: u16 = 0x0011;
pub const PSM_HID_INTERRUPT: u16 = 0x0013;

// HIDP transaction types (high nibble of the header byte).
pub const HIDP_HANDSHAKE: u8 = 0x0;
pub const HIDP_CONTROL: u8 = 0x1;
pub const HIDP_GET_REPORT: u8 = 0x4;
pub const HIDP_SET_REPORT: u8 = 0x5;
pub const HIDP_GET_PROTOCOL: u8 = 0x6;
pub const HIDP_SET_PROTOCOL: u8 = 0x7;
pub const HIDP_DATA: u8 = 0xA;

// HIDP handshake result codes (low nibble).
pub const HIDP_HS_SUCCESS: u8 = 0x0;
pub const HIDP_HS_NOT_READY: u8 = 0x1;
pub const HIDP_HS_INVALID_REPORT_ID: u8 = 0x2;
pub const HIDP_HS_UNSUPPORTED: u8 = 0x3;
pub const HIDP_HS_INVALID_PARAMETER: u8 = 0x4;
pub const HIDP_HS_UNKNOWN_ERROR: u8 = 0xE;
pub const HIDP_HS_FATAL_ERROR: u8 = 0xF;

// HIDP control operations (low nibble).
pub const HIDP_CTRL_NOP: u8 = 0x0;
pub const HIDP_CTRL_HARD_RESET: u8 = 0x1;
pub const HIDP_CTRL_SOFT_RESET: u8 = 0x2;
pub const HIDP_CTRL_SUSPEND: u8 = 0x3;
pub const HIDP_CTRL_EXIT_SUSPEND: u8 = 0x4;
pub const HIDP_CTRL_VIRTUAL_CABLE_UNPLUG: u8 = 0x5;

// Report types (low nibble of a DATA header, and of
// GET/SET_REPORT).
pub const HID_REPORT_OTHER: u8 = 0;
pub const HID_REPORT_INPUT: u8 = 1;
pub const HID_REPORT_OUTPUT: u8 = 2;
pub const HID_REPORT_FEATURE: u8 = 3;

pub const HID_PROTOCOL_BOOT: u8 = 0;
pub const HID_PROTOCOL_REPORT: u8 = 1;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HidpMessage<'a> {
    pub transaction: u8,
    pub parameter: u8,
    /// Report id byte, present on GET/SET_REPORT when the
    /// size-present bit (parameter bit 3) is set, and on
    /// DATA reports from devices that use report ids
    /// (the caller knows from the SDP descriptor; see
    /// `parse_keyboard_report`).
    pub payload: &'a [u8],
}

pub fn parse_hidp(payload: &[u8]) -> Result<HidpMessage<'_>, Error> {
    if payload.is_empty() {
        return Err(Error::TooShort);
    }
    let transaction = payload[0] >> 4;
    let parameter = payload[0] & 0x0F;
    match transaction {
        HIDP_HANDSHAKE | HIDP_CONTROL | HIDP_GET_REPORT | HIDP_SET_REPORT
        | HIDP_GET_PROTOCOL | HIDP_SET_PROTOCOL | HIDP_DATA => Ok(HidpMessage {
            transaction,
            parameter,
            payload: &payload[1..],
        }),
        _ => Err(Error::Malformed),
    }
}

pub fn encode_hidp(out: &mut [u8], transaction: u8, parameter: u8, payload: &[u8]) -> Result<usize, Error> {
    if out.len() < 1 + payload.len() {
        return Err(Error::NoSpace);
    }
    out[0] = ((transaction & 0x0F) << 4) | (parameter & 0x0F);
    out[1..1 + payload.len()].copy_from_slice(payload);
    Ok(1 + payload.len())
}

/// A parsed keyboard input report. Bluetooth keyboards in
/// report protocol usually prefix a report-id byte; in
/// boot protocol they send the plain 8-byte report. Both
/// shapes land here.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KeyboardReport {
    pub report_id: Option<u8>,
    pub modifiers: u8,
    pub keys: [u8; 6],
    /// All six slots 0x01: more keys down than the report
    /// can hold. Key state is unknown, not "six 0x01 keys".
    pub phantom: bool,
}

impl KeyboardReport {
    /// The 8-byte boot-protocol report the existing USB HID
    /// parser (`drivers::usb::hid_report`) consumes, so BT
    /// and USB keyboards share press/release diffing, layout
    /// and IME handling.
    pub fn to_boot_report(&self) -> [u8; 8] {
        let mut r = [0u8; 8];
        r[0] = self.modifiers;
        r[2..8].copy_from_slice(&self.keys);
        r
    }
}

/// Parse a keyboard report body (after the HIDP DATA
/// header). `expect_report_id`: from the device's SDP HID
/// descriptor — true for report-protocol keyboards that
/// number their reports. With it set, a 9-byte body is
/// id+8; without, the body must be exactly 8. A body of
/// any other length is refused rather than guessed at:
/// guessing is how a mouse report becomes keystrokes.
pub fn parse_keyboard_report(body: &[u8], expect_report_id: bool) -> Result<KeyboardReport, Error> {
    let (report_id, report) = if expect_report_id {
        if body.len() != 9 {
            return Err(Error::LengthMismatch);
        }
        (Some(body[0]), &body[1..])
    } else {
        if body.len() != 8 {
            return Err(Error::LengthMismatch);
        }
        (None, body)
    };
    let mut keys = [0u8; 6];
    keys.copy_from_slice(&report[2..8]);
    Ok(KeyboardReport {
        report_id,
        modifiers: report[0],
        keys,
        phantom: keys == [0x01; 6],
    })
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MouseReport {
    pub report_id: Option<u8>,
    pub buttons: u8,
    pub dx: i8,
    pub dy: i8,
    pub wheel: i8,
}

/// Parse a mouse report body: [id?] buttons dx dy [wheel].
pub fn parse_mouse_report(body: &[u8], expect_report_id: bool) -> Result<MouseReport, Error> {
    let (report_id, report) = if expect_report_id {
        if body.len() < 4 {
            return Err(Error::TooShort);
        }
        (Some(body[0]), &body[1..])
    } else {
        (None, body)
    };
    if report.len() < 3 || report.len() > 4 {
        return Err(Error::LengthMismatch);
    }
    Ok(MouseReport {
        report_id,
        buttons: report[0],
        dx: report[1] as i8,
        dy: report[2] as i8,
        wheel: if report.len() == 4 {
            report[3] as i8
        } else {
            0
        },
    })
}

/// Press/release diff between two keyboard reports, for
/// callers that do not route through the USB HID parser.
/// Phantom reports diff to nothing (state unknown).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KeyDiff {
    pub pressed: [u8; 6],
    pub pressed_count: usize,
    pub released: [u8; 6],
    pub released_count: usize,
}

pub fn key_diff(prev: &KeyboardReport, now: &KeyboardReport) -> KeyDiff {
    let mut diff = KeyDiff {
        pressed: [0; 6],
        pressed_count: 0,
        released: [0; 6],
        released_count: 0,
    };
    if prev.phantom || now.phantom {
        return diff;
    }
    for &k in now.keys.iter() {
        if k != 0 && !prev.keys.contains(&k) && diff.pressed_count < 6 {
            diff.pressed[diff.pressed_count] = k;
            diff.pressed_count += 1;
        }
    }
    for &k in prev.keys.iter() {
        if k != 0 && !now.keys.contains(&k) && diff.released_count < 6 {
            diff.released[diff.released_count] = k;
            diff.released_count += 1;
        }
    }
    diff
}

// ============================ A2DP / SBC receive ===========================

pub const SBC_SYNC: u8 = 0x9C;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SbcChannelMode {
    Mono,
    DualChannel,
    Stereo,
    JointStereo,
}

impl SbcChannelMode {
    pub fn channels(&self) -> usize {
        match self {
            SbcChannelMode::Mono => 1,
            _ => 2,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SbcFrameInfo {
    pub sample_rate: u32,
    pub blocks: u8,
    pub channel_mode: SbcChannelMode,
    pub loudness_alloc: bool,
    pub subbands: u8,
    pub bitpool: u8,
    /// Total frame length in bytes, header included.
    pub frame_len: usize,
    /// PCM samples per channel in this frame.
    pub samples: usize,
}

/// Parse and validate one SBC frame header, computing the
/// exact frame length for every channel mode — including
/// joint stereo (one extra bit per subband) and dual
/// channel (bitpool counted per channel), which the
/// in-tree encoder never emits but any A2DP source may.
/// Bit-exact length: header 32 bits + scale factors
/// 4*subbands*channels + joint bits + blocks*bitpool
/// (doubled for dual), rounded up to whole bytes.
pub fn parse_sbc_frame(frame: &[u8]) -> Result<SbcFrameInfo, Error> {
    if frame.len() < 4 {
        return Err(Error::TooShort);
    }
    if frame[0] != SBC_SYNC {
        return Err(Error::Malformed);
    }
    let b = frame[1];
    let sample_rate = match b >> 6 {
        0 => 16_000,
        1 => 32_000,
        2 => 44_100,
        _ => 48_000,
    };
    let blocks = match (b >> 4) & 0x03 {
        0 => 4,
        1 => 8,
        2 => 12,
        _ => 16,
    };
    let channel_mode = match (b >> 2) & 0x03 {
        0 => SbcChannelMode::Mono,
        1 => SbcChannelMode::DualChannel,
        2 => SbcChannelMode::Stereo,
        _ => SbcChannelMode::JointStereo,
    };
    let loudness_alloc = b & 0x02 == 0;
    let subbands = if b & 0x01 != 0 { 8 } else { 4 };
    let bitpool = frame[2];
    if !(2..=250).contains(&bitpool) {
        return Err(Error::Malformed);
    }
    let channels = channel_mode.channels();
    let joint_bits = if channel_mode == SbcChannelMode::JointStereo {
        subbands as usize
    } else {
        0
    };
    let audio_bits = blocks as usize
        * bitpool as usize
        * if channel_mode == SbcChannelMode::DualChannel {
            2
        } else {
            1
        };
    let total_bits = 32 + 4 * subbands as usize * channels + joint_bits + audio_bits;
    let frame_len = total_bits.div_ceil(8);
    if frame.len() < frame_len {
        return Err(Error::Truncated);
    }
    Ok(SbcFrameInfo {
        sample_rate,
        blocks,
        channel_mode,
        loudness_alloc,
        subbands,
        bitpool,
        frame_len,
        samples: blocks as usize * subbands as usize,
    })
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct A2dpMedia<'a> {
    pub marker: bool,
    pub payload_type: u8,
    pub sequence: u16,
    pub timestamp: u32,
    pub ssrc: u32,
    /// SBC payload header: fragmentation flags + frame count.
    pub fragmented: bool,
    pub first_fragment: bool,
    pub last_fragment: bool,
    pub declared_frames: u8,
    /// The SBC frames, concatenated. Split with
    /// [`split_sbc_frames`]; for a fragmented packet this
    /// is a partial frame and must not be split yet.
    pub sbc_data: &'a [u8],
}

/// Parse an A2DP media packet: RTP header (with CSRC list,
/// extension and padding honoured) + SBC payload header.
/// This is the receive mirror of `bluetooth::a2dp_media_packet`.
pub fn parse_a2dp_media(packet: &[u8]) -> Result<A2dpMedia<'_>, Error> {
    if packet.len() < 13 {
        return Err(Error::TooShort);
    }
    let b0 = packet[0];
    if b0 >> 6 != 2 {
        return Err(Error::Malformed); // RTP version must be 2
    }
    let padding = b0 & 0x20 != 0;
    let extension = b0 & 0x10 != 0;
    let csrc_count = (b0 & 0x0F) as usize;
    let mut off = 12 + csrc_count * 4;
    if packet.len() < off {
        return Err(Error::Truncated);
    }
    if extension {
        if packet.len() < off + 4 {
            return Err(Error::Truncated);
        }
        let ext_words = u16::from_be_bytes([packet[off + 2], packet[off + 3]]) as usize;
        off += 4 + ext_words * 4;
        if packet.len() < off {
            return Err(Error::Truncated);
        }
    }
    let mut end = packet.len();
    if padding {
        let pad = *packet.last().ok_or(Error::TooShort)? as usize;
        if pad == 0 || pad > end - off {
            return Err(Error::Malformed);
        }
        end -= pad;
    }
    if end < off + 1 {
        return Err(Error::TooShort);
    }
    let sbc_header = packet[off];
    Ok(A2dpMedia {
        marker: packet[1] & 0x80 != 0,
        payload_type: packet[1] & 0x7F,
        sequence: u16::from_be_bytes([packet[2], packet[3]]),
        timestamp: u32::from_be_bytes([packet[4], packet[5], packet[6], packet[7]]),
        ssrc: u32::from_be_bytes([packet[8], packet[9], packet[10], packet[11]]),
        fragmented: sbc_header & 0x80 != 0,
        first_fragment: sbc_header & 0x40 != 0,
        last_fragment: sbc_header & 0x20 != 0,
        declared_frames: sbc_header & 0x0F,
        sbc_data: &packet[off + 1..end],
    })
}

/// Split concatenated SBC frames, validating each header
/// and that the frames exactly fill the buffer (trailing
/// bytes are an error, not padding to ignore). Writes
/// (offset, info) per frame into `out`; returns the count.
/// The count is also checked against `declared` when the
/// caller passes the payload-header frame count.
pub fn split_sbc_frames(
    data: &[u8],
    declared: Option<u8>,
    out: &mut [(usize, SbcFrameInfo)],
) -> Result<usize, Error> {
    let mut off = 0usize;
    let mut n = 0usize;
    while off < data.len() {
        let info = parse_sbc_frame(&data[off..])?;
        if n >= out.len() {
            return Err(Error::NoSpace);
        }
        out[n] = (off, info);
        n += 1;
        off += info.frame_len;
    }
    if off != data.len() {
        return Err(Error::LengthMismatch);
    }
    if let Some(d) = declared {
        if d as usize != n {
            return Err(Error::LengthMismatch);
        }
    }
    if n == 0 {
        return Err(Error::TooShort);
    }
    Ok(n)
}

/// Sequence accounting for a media stream: how many packets
/// were lost between `prev` and `now` (wrapping u16).
/// A duplicate/reordered packet reports as a huge gap;
/// callers treat anything over a small threshold as a
/// stream restart, not a loss count.
pub fn sequence_gap(prev: u16, now: u16) -> u16 {
    now.wrapping_sub(prev).wrapping_sub(1)
}


// ============================ SSP pairing policy ===========================
//
// Slice D (22 Dec 2026): who may pair, and with what
// protection. The stack previously declared NoInputNoOutput
// and auto-confirmed, so every initiated pairing was Just
// Works — no MITM protection. That is tolerable for a
// speaker the user just put in pairing mode; for a HID
// keyboard it is a keystroke-injection hole (any nearby
// radio can impersonate the keyboard during the pairing
// window). LenaOS has a display and a keyboard, so it now
// declares KeyboardDisplay and requires a MITM-protected
// association model for HID devices, failing closed until
// the confirmation UI exists. Pure decision layer; the
// HCI dialogue stays in `super::bluetooth`.

/// HCI IO capability values.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IoCap {
    DisplayOnly = 0x00,
    DisplayYesNo = 0x01,
    KeyboardOnly = 0x02,
    NoInputNoOutput = 0x03,
    KeyboardDisplay = 0x04,
}

impl IoCap {
    pub fn from_hci(v: u8) -> Option<IoCap> {
        match v {
            0x00 => Some(IoCap::DisplayOnly),
            0x01 => Some(IoCap::DisplayYesNo),
            0x02 => Some(IoCap::KeyboardOnly),
            0x03 => Some(IoCap::NoInputNoOutput),
            0x04 => Some(IoCap::KeyboardDisplay),
            _ => None,
        }
    }
    fn has_display(self) -> bool {
        matches!(self, IoCap::DisplayOnly | IoCap::DisplayYesNo | IoCap::KeyboardDisplay)
    }
    fn has_yes_no(self) -> bool {
        matches!(self, IoCap::DisplayYesNo | IoCap::KeyboardDisplay)
    }
    fn has_keyboard(self) -> bool {
        matches!(self, IoCap::KeyboardOnly | IoCap::KeyboardDisplay)
    }
}

/// What LenaOS declares: it has a screen and a keyboard.
pub fn local_io_cap() -> IoCap {
    IoCap::KeyboardDisplay
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AssociationModel {
    /// No MITM protection.
    JustWorks,
    NumericComparison,
    PasskeyEntry,
}

impl AssociationModel {
    pub fn mitm_protected(self) -> bool {
        self != AssociationModel::JustWorks
    }
}

/// Association model from the two IO capabilities (Core
/// spec SSP table, simplified to the three models we
/// support; OOB is not offered). `mitm_required` is our
/// authentication requirement: without it the controller
/// may fall back to Just Works even when both sides could
/// do better, so a MITM-capable pairing must ask for it.
pub fn association_model(
    local: IoCap,
    remote: IoCap,
    mitm_required: bool,
) -> AssociationModel {
    if !mitm_required {
        return AssociationModel::JustWorks;
    }
    if local.has_yes_no() && remote.has_yes_no() {
        return AssociationModel::NumericComparison;
    }
    // One side can type, the other can display (or both
    // can type): passkey entry.
    if (local.has_keyboard() && remote.has_display())
        || (remote.has_keyboard() && local.has_display())
        || (local.has_keyboard() && remote.has_keyboard())
    {
        return AssociationModel::PasskeyEntry;
    }
    AssociationModel::JustWorks
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DeviceKind {
    Hid,
    Audio,
    Other,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PairingDecision {
    Allow(AssociationModel),
    /// Pairing we did not initiate is never accepted.
    RefuseUnsolicited,
    /// HID device whose only model is Just Works.
    RefuseNoMitm,
}

/// Decide a pairing. `initiated` = the user asked to pair
/// with this device. HID requires MITM protection; audio
/// may use Just Works for an initiated pairing (the user
/// putting a speaker in pairing mode is the consent).
pub fn pairing_decision(
    kind: DeviceKind,
    remote: IoCap,
    initiated: bool,
) -> PairingDecision {
    if !initiated {
        return PairingDecision::RefuseUnsolicited;
    }
    let model = association_model(local_io_cap(), remote, true);
    if kind == DeviceKind::Hid && !model.mitm_protected() {
        return PairingDecision::RefuseNoMitm;
    }
    PairingDecision::Allow(model)
}

/// Class-of-device major class 0x05 = peripheral (HID
/// keyboards/mice/gamepads).
pub fn is_hid_class(class: u32) -> bool {
    (class >> 8) & 0x1F == 0x05
}

/// In-kernel self-test (pure logic). Returns (pass, fail).
pub fn selftest() -> (u32, u32) {
    let mut pass = 0u32;
    let mut fail = 0u32;
    let mut check = |ok: bool| {
        if ok {
            pass += 1;
        } else {
            fail += 1;
        }
    };
    // HCI Reset command roundtrip (opcode 0x0C03).
    let mut buf = [0u8; 16];
    let n = encode_h4_command(&mut buf, 0x0C03, &[]).unwrap_or(0);
    check(matches!(
        parse_h4(&buf[..n]),
        Ok(H4Packet::Command { opcode: 0x0C03, params }) if params.is_empty()
    ));
    check(H4Packet::ogf_ocf(0x0C03) == (0x03, 0x003));
    // HIDP keyboard: DATA/input, report id 1, shift + 'a'.
    let body = [0x01, 0x02, 0x00, 0x04, 0, 0, 0, 0, 0];
    match parse_keyboard_report(&body, true) {
        Ok(r) => {
            check(r.modifiers == 0x02 && r.keys[0] == 0x04);
            check(r.to_boot_report()[2] == 0x04);
        }
        Err(_) => check(false),
    }
    // SBC joint-stereo 44.1k frame length known answer:
    // bitpool 53, 16 blocks, 8 subbands -> 119 bytes.
    let mut frame = [0u8; 119];
    frame[0] = SBC_SYNC;
    frame[1] = (0b10 << 6) | (0b11 << 4) | (0b11 << 2) | 1;
    frame[2] = 53;
    match parse_sbc_frame(&frame) {
        Ok(info) => check(info.frame_len == 119 && info.samples == 128),
        Err(_) => check(false),
    }
    // SSP pairing policy (slice D): HID Just Works refused,
    // audio Just Works only when initiated.
    check(
        pairing_decision(DeviceKind::Hid, IoCap::NoInputNoOutput, true)
            == PairingDecision::RefuseNoMitm,
    );
    check(
        pairing_decision(DeviceKind::Audio, IoCap::NoInputNoOutput, true)
            == PairingDecision::Allow(AssociationModel::JustWorks),
    );
    check(
        pairing_decision(DeviceKind::Audio, IoCap::NoInputNoOutput, false)
            == PairingDecision::RefuseUnsolicited,
    );
    check(is_hid_class(0x002540) && !is_hid_class(0x240414));
    check(sequence_gap(10, 11) == 0);
    check(sequence_gap(10, 13) == 2);
    check(parse_h4(&[0x09, 0x00]).is_err());
    (pass, fail)
}
