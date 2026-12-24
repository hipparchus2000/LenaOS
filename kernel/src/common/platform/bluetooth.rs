// LENAOS-LINK: 8a698c71-75a9-5ed6-b0dd-796ba7f1141b component=bluetooth area=bluetooth
//! Bluetooth Classic A2DP stack: HCI pairing/inquiry,
//! L2CAP signalling, SDP, AVDTP, SBC media packets and
//! AVRCP pass-through, over the existing USB HCI transport
//! (xHCI/DWC2) or an H4 UART byte stream.
//!
//! Honest limits (see docs/VIDEO-BT.md):
//! - QEMU in this VM has no Bluetooth dongle model, so the
//!   over-air path is verified against a scripted fake peer
//!   (fixtures below) plus packet-level checks, NOT against
//!   a real speaker/headphones. First real test needs a
//!   physical USB dongle + A2DP sink.
//! - Pi onboard Bluetooth is UART-attached and needs
//!   firmware loading + a BT UART driver; the H4 parser
//!   here is ready for it, but that wiring does not exist
//!   yet. The console PL011 is not stolen for it.
//! - Pairing supports SSP "Just Works" auto-confirm and
//!   legacy PIN "0000" for initiated audio pairing, and
//!   (slice A) user-confirmed numeric comparison / passkey
//!   entry via the `bt_wire::PairingPrompt` logic: a HID
//!   pairing prompts (Settings status line + serial
//!   `bluetooth pair-confirm|pair-reject|pair-passkey:NNNNNN`)
//!   and no HCI reply is sent until the user decides or the
//!   prompt expires. Unsolicited PIN/confirmation/passkey
//!   requests are declined, incoming ACL is
//!   accepted only from an already-paired device, the
//!   controller is connectable but not discoverable, and a
//!   connection that fails authentication or encryption is
//!   dropped rather than used unpaired. Link keys are kept
//!   in RAM only (no persistent pairing store yet), so
//!   devices re-pair after reboot.
//! - ACL receive on USB is a blocking bulk transfer, so the
//!   connect sequence is step/blocking style; media send is
//!   paced by the caller. AVRCP responses are read
//!   opportunistically after sending a command.

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use spin::Mutex;

use super::{hci_command, l2cap_frame, l2cap_parse};
use crate::println;

// ============================ addresses ============================

/// BD_ADDR in wire order (LSB first, as on HCI).
pub type BdAddr = [u8; 6];

pub fn fmt_addr(a: &BdAddr) -> String {
    // Digit-table pushes (same uppercase hex as the old
    // format!("{:02X}:...")); the format length was what
    // the proof could not discharge. Wire order reversed.
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    let mut s = String::new();
    for i in 0..6 {
        if i > 0 {
            s.push(':');
        }
        let b = a[5 - i];
        s.push(HEX[(b >> 4) as usize] as char);
        s.push(HEX[(b & 0x0F) as usize] as char);
    }
    s
}

/// Monotonic milliseconds for pairing-prompt deadlines.
fn now_ms() -> u64 {
    crate::drivers::timer::ticks()
}

pub fn parse_addr(s: &str) -> Option<BdAddr> {
    // Strict canonical form only: exactly six groups of two
    // hex digits. (from_str_radix also accepted 1-digit
    // groups and a leading '+', aliasing distinct strings
    // onto one address.)
    let b = s.as_bytes();
    if b.len() != 17 {
        return None;
    }
    let hex = |c: u8| -> Option<u8> {
        match c {
            b'0'..=b'9' => Some(c - b'0'),
            b'a'..=b'f' => Some(c - b'a' + 10),
            b'A'..=b'F' => Some(c - b'A' + 10),
            _ => None,
        }
    };
    let mut out = [0u8; 6];
    for i in 0..6 {
        if i > 0 && b[i * 3 - 1] != b':' {
            return None;
        }
        out[5 - i] = (hex(b[i * 3])? << 4) | hex(b[i * 3 + 1])?;
    }
    Some(out)
}

/// Device names come from the air: strip control characters
/// (log/terminal injection via newline or ESC) and cap the
/// length before the name reaches logs or the UI.
fn sanitize_name(raw: &str) -> String {
    raw.chars()
        .take(64)
        .map(|c| if c.is_control() { '?' } else { c })
        .collect()
}

// ============================ HCI ============================

pub const HCI_CMD_INQUIRY: u16 = 0x0401;
pub const HCI_CMD_CREATE_CONNECTION: u16 = 0x0405;
pub const HCI_CMD_DISCONNECT: u16 = 0x0406;
pub const HCI_CMD_REMOTE_NAME_REQUEST: u16 = 0x0419;
pub const HCI_CMD_AUTH_REQUESTED: u16 = 0x0411;
pub const HCI_CMD_LINK_KEY_REPLY: u16 = 0x040B;
pub const HCI_CMD_LINK_KEY_NEG_REPLY: u16 = 0x040C;
pub const HCI_CMD_PIN_CODE_REPLY: u16 = 0x040D;
pub const HCI_CMD_PIN_CODE_NEG_REPLY: u16 = 0x040E;
pub const HCI_CMD_WRITE_SCAN_ENABLE: u16 = 0x0C1A;
pub const HCI_CMD_WRITE_SIMPLE_PAIRING_MODE: u16 = 0x0C56;
pub const HCI_CMD_IO_CAPABILITY_REPLY: u16 = 0x042B;
pub const HCI_CMD_USER_CONFIRMATION_REPLY: u16 = 0x042C;
pub const HCI_CMD_USER_CONFIRMATION_NEG_REPLY: u16 = 0x042D;
pub const HCI_CMD_USER_PASSKEY_REPLY: u16 = 0x042E;
pub const HCI_CMD_USER_PASSKEY_NEG_REPLY: u16 = 0x042F;
pub const HCI_CMD_WRITE_LOCAL_NAME: u16 = 0x0C13;
pub const HCI_CMD_WRITE_CLASS_OF_DEVICE: u16 = 0x0C24;
pub const HCI_CMD_ACCEPT_CONNECTION: u16 = 0x0409;
pub const HCI_CMD_REJECT_CONNECTION: u16 = 0x040A;
pub const HCI_CMD_SET_CONNECTION_ENCRYPTION: u16 = 0x0413;
pub const HCI_CMD_IO_CAPABILITY_NEG_REPLY: u16 = 0x042A;

pub const HCI_EVT_INQUIRY_COMPLETE: u8 = 0x01;
pub const HCI_EVT_INQUIRY_RESULT: u8 = 0x02;
pub const HCI_EVT_CONNECTION_COMPLETE: u8 = 0x03;
pub const HCI_EVT_CONNECTION_REQUEST: u8 = 0x04;
pub const HCI_EVT_DISCONNECTION_COMPLETE: u8 = 0x05;
pub const HCI_EVT_AUTH_COMPLETE: u8 = 0x06;
pub const HCI_EVT_REMOTE_NAME_COMPLETE: u8 = 0x07;
pub const HCI_EVT_COMMAND_STATUS: u8 = 0x0F;
pub const HCI_EVT_LINK_KEY_REQUEST: u8 = 0x17;
pub const HCI_EVT_PIN_CODE_REQUEST: u8 = 0x16;
pub const HCI_EVT_LINK_KEY_NOTIFICATION: u8 = 0x18;
pub const HCI_EVT_NUM_COMPLETED_PACKETS: u8 = 0x13;
pub const HCI_EVT_IO_CAPABILITY_REQUEST: u8 = 0x31;
pub const HCI_EVT_IO_CAPABILITY_RESPONSE: u8 = 0x32;
pub const HCI_EVT_USER_CONFIRMATION_REQUEST: u8 = 0x33;
pub const HCI_EVT_USER_PASSKEY_REQUEST: u8 = 0x34;
pub const HCI_EVT_SIMPLE_PAIRING_COMPLETE: u8 = 0x36;
pub const HCI_EVT_EXTENDED_INQUIRY_RESULT: u8 = 0x2F;
pub const HCI_EVT_ENCRYPTION_CHANGE: u8 = 0x08;

#[derive(Debug, Clone, PartialEq)]
pub enum BtEvent {
    CommandComplete { opcode: u16, status: u8, params: Vec<u8> },
    CommandStatus { opcode: u16, status: u8 },
    InquiryResult { addr: BdAddr, class: u32, clock_offset: u16 },
    InquiryComplete { status: u8 },
    ConnectionComplete { status: u8, handle: u16, addr: BdAddr, link_type: u8, encryption: bool },
    ConnectionRequest { addr: BdAddr, class: u32, link_type: u8 },
    DisconnectionComplete { status: u8, handle: u16, reason: u8 },
    AuthComplete { status: u8, handle: u16 },
    RemoteName { status: u8, addr: BdAddr, name: String },
    LinkKeyRequest { addr: BdAddr },
    PinCodeRequest { addr: BdAddr },
    LinkKeyNotification { addr: BdAddr, key: [u8; 16], key_type: u8 },
    IoCapabilityRequest { addr: BdAddr },
    IoCapabilityResponse { addr: BdAddr, capability: u8 },
    UserConfirmationRequest { addr: BdAddr, value: u32 },
    UserPasskeyRequest { addr: BdAddr },
    SimplePairingComplete { status: u8, addr: BdAddr },
    EncryptionChange { status: u8, handle: u16, enabled: bool },
    NumCompletedPackets,
    Other { code: u8 },
}

fn addr_at(p: &[u8], off: usize) -> BdAddr {
    // Bounded: a short slice yields zeroes rather than
    // panicking (callers length-check first; this keeps
    // the helper total for every offset).
    let mut a = [0u8; 6];
    if let Some(s) = p.get(off..).and_then(|rest| rest.get(..6)) {
        a.copy_from_slice(s);
    }
    a
}

/// Parse one H4 event packet (type 0x04). Bounds-checked;
/// unknown/short events become Other/Err, never a panic.
pub fn parse_event(packet: &[u8]) -> Result<BtEvent, &'static str> {
    if packet.len() < 3 || packet[0] != 0x04 {
        return Err("bt: not an H4 event packet");
    }
    let code = packet[1];
    let plen = packet[2] as usize;
    if packet.len() != 3 + plen {
        // Trailing bytes past the declared length are a
        // second, smuggled packet, not padding.
        return Err("bt: event length mismatch");
    }
    let p = &packet[3..3 + plen];
    let need = |n: usize| -> Result<(), &'static str> {
        if p.len() < n {
            Err("bt: short event params")
        } else {
            Ok(())
        }
    };
    let exact = |n: usize| -> Result<(), &'static str> {
        if p.len() != n {
            Err("bt: bad event param length")
        } else {
            Ok(())
        }
    };
    Ok(match code {
        0x0E => {
            need(4)?;
            BtEvent::CommandComplete {
                opcode: u16::from_le_bytes([p[1], p[2]]),
                status: p[3],
                params: p[4..].to_vec(),
            }
        }
        HCI_EVT_COMMAND_STATUS => {
            exact(4)?;
            BtEvent::CommandStatus {
                status: p[0],
                opcode: u16::from_le_bytes([p[2], p[3]]),
            }
        }
        HCI_EVT_INQUIRY_RESULT => {
            // num(1) then per response addr(6) pscan(1)
            // reserved(2) class(3) clock(2) = 14 bytes. The
            // declared count must match the length exactly;
            // we return the first, the stack drains the rest
            // via parse_inquiry_results.
            need(15)?;
            if p[0] == 0 || p.len() != 1 + p[0] as usize * 14 {
                return Err("bt: inquiry result count mismatch");
            }
            BtEvent::InquiryResult {
                addr: addr_at(p, 1),
                class: (p[10] as u32) | ((p[11] as u32) << 8) | ((p[12] as u32) << 16),
                clock_offset: u16::from_le_bytes([p[13], p[14]]),
            }
        }
        HCI_EVT_EXTENDED_INQUIRY_RESULT => {
            // One response: num(1) addr(6) pscan(1)
            // reserved(1) class(3) clock(2) rssi(1) EIR(240).
            // Note the single reserved byte: class/clock sit
            // one byte earlier than in Inquiry Result.
            exact(255)?;
            if p[0] != 1 {
                return Err("bt: extended inquiry count mismatch");
            }
            BtEvent::InquiryResult {
                addr: addr_at(p, 1),
                class: (p[9] as u32) | ((p[10] as u32) << 8) | ((p[11] as u32) << 16),
                clock_offset: u16::from_le_bytes([p[12], p[13]]),
            }
        }
        HCI_EVT_INQUIRY_COMPLETE => {
            exact(1)?;
            BtEvent::InquiryComplete { status: p[0] }
        }
        HCI_EVT_CONNECTION_COMPLETE => {
            exact(11)?;
            BtEvent::ConnectionComplete {
                status: p[0],
                handle: u16::from_le_bytes([p[1], p[2]]) & 0x0FFF,
                addr: addr_at(p, 3),
                link_type: p[9],
                encryption: p[10] != 0,
            }
        }
        HCI_EVT_CONNECTION_REQUEST => {
            exact(10)?;
            BtEvent::ConnectionRequest {
                addr: addr_at(p, 0),
                class: (p[6] as u32) | ((p[7] as u32) << 8) | ((p[8] as u32) << 16),
                link_type: p[9],
            }
        }
        HCI_EVT_DISCONNECTION_COMPLETE => {
            exact(4)?;
            BtEvent::DisconnectionComplete {
                status: p[0],
                handle: u16::from_le_bytes([p[1], p[2]]) & 0x0FFF,
                reason: p[3],
            }
        }
        HCI_EVT_AUTH_COMPLETE => {
            exact(3)?;
            BtEvent::AuthComplete {
                status: p[0],
                handle: u16::from_le_bytes([p[1], p[2]]) & 0x0FFF,
            }
        }
        HCI_EVT_REMOTE_NAME_COMPLETE => {
            need(7)?;
            let raw = &p[7..];
            let end = raw.iter().position(|&b| b == 0).unwrap_or(raw.len());
            BtEvent::RemoteName {
                status: p[0],
                addr: addr_at(p, 1),
                name: sanitize_name(&String::from_utf8_lossy(&raw[..end])),
            }
        }
        HCI_EVT_LINK_KEY_REQUEST => {
            exact(6)?;
            BtEvent::LinkKeyRequest { addr: addr_at(p, 0) }
        }
        HCI_EVT_PIN_CODE_REQUEST => {
            exact(6)?;
            BtEvent::PinCodeRequest { addr: addr_at(p, 0) }
        }
        HCI_EVT_LINK_KEY_NOTIFICATION => {
            exact(23)?;
            let mut key = [0u8; 16];
            key.copy_from_slice(&p[6..22]);
            BtEvent::LinkKeyNotification {
                addr: addr_at(p, 0),
                key,
                key_type: p[22],
            }
        }
        HCI_EVT_IO_CAPABILITY_REQUEST => {
            exact(6)?;
            BtEvent::IoCapabilityRequest { addr: addr_at(p, 0) }
        }
        HCI_EVT_IO_CAPABILITY_RESPONSE => {
            exact(9)?;
            BtEvent::IoCapabilityResponse {
                addr: addr_at(p, 0),
                capability: p[6],
            }
        }
        HCI_EVT_USER_CONFIRMATION_REQUEST => {
            exact(10)?;
            BtEvent::UserConfirmationRequest {
                addr: addr_at(p, 0),
                value: u32::from_le_bytes([p[6], p[7], p[8], p[9]]),
            }
        }
        HCI_EVT_USER_PASSKEY_REQUEST => {
            exact(6)?;
            BtEvent::UserPasskeyRequest { addr: addr_at(p, 0) }
        }
        HCI_EVT_SIMPLE_PAIRING_COMPLETE => {
            exact(7)?;
            BtEvent::SimplePairingComplete {
                status: p[0],
                addr: addr_at(p, 1),
            }
        }
        HCI_EVT_ENCRYPTION_CHANGE => {
            exact(4)?;
            BtEvent::EncryptionChange {
                status: p[0],
                handle: u16::from_le_bytes([p[1], p[2]]) & 0x0FFF,
                enabled: p[3] != 0,
            }
        }
        HCI_EVT_NUM_COMPLETED_PACKETS => {
            // num_handles(1) then (handle, count) u16 pairs.
            if p.is_empty() || (p.len() - 1) % 4 != 0 || p[0] as usize != (p.len() - 1) / 4 {
                return Err("bt: num-completed count mismatch");
            }
            BtEvent::NumCompletedPackets
        }
        _ => BtEvent::Other { code },
    })
}

/// All inquiry responses in one Inquiry Result (or single
/// Extended Inquiry Result) event. Malformed packets —
/// declared length/count not matching the bytes present —
/// yield no results rather than a clamped partial list.
pub fn parse_inquiry_results(packet: &[u8]) -> Vec<(BdAddr, u32)> {
    let mut out = Vec::new();
    if packet.len() < 3 || packet[0] != 0x04 || packet.len() != 3 + packet[2] as usize {
        return out;
    }
    let p = &packet[3..];
    if packet[1] == HCI_EVT_EXTENDED_INQUIRY_RESULT {
        if p.len() == 255 && p[0] == 1 {
            out.push((
                addr_at(p, 1),
                (p[9] as u32) | ((p[10] as u32) << 8) | ((p[11] as u32) << 16),
            ));
        }
        return out;
    }
    if packet[1] != HCI_EVT_INQUIRY_RESULT || p.is_empty() {
        return out;
    }
    let n = p[0] as usize;
    if n == 0 || p.len() != 1 + n * 14 {
        return out;
    }
    for i in 0..n {
        let off = 1 + i * 14;
        out.push((
            addr_at(p, off),
            (p[off + 9] as u32) | ((p[off + 10] as u32) << 8) | ((p[off + 11] as u32) << 16),
        ));
    }
    out
}

// ============================ H4 UART parser ============================

/// Incremental H4 byte-stream parser for a UART-attached
/// controller (Pi onboard BT once its UART + firmware path
/// exists). Feed bytes as they arrive; complete packets are
/// returned. Invalid type/length resynchronises by dropping
/// one byte. Bounded: a packet over 4 KiB is dropped.
pub struct H4Parser {
    buf: Vec<u8>,
}

impl H4Parser {
    pub fn new() -> Self {
        Self { buf: Vec::new() }
    }

    pub fn feed(&mut self, bytes: &[u8]) -> Vec<Vec<u8>> {
        // Process in bounded chunks: appending a huge feed
        // wholesale then trimming the front silently dropped
        // whole valid packets from the middle of the stream
        // (and doubled the caller's allocation).
        let mut out = Vec::new();
        let mut rest = bytes;
        loop {
            if self.buf.len() < 8192 {
                let take = (8192 - self.buf.len()).min(rest.len());
                self.buf.extend_from_slice(&rest[..take]);
                rest = &rest[take..];
            }
            loop {
                if self.buf.is_empty() {
                    break;
                }
                let total = match self.buf[0] {
                    0x01 => {
                        if self.buf.len() < 4 {
                            break;
                        }
                        4 + self.buf[3] as usize
                    }
                    0x02 | 0x03 => {
                        if self.buf.len() < 5 {
                            break;
                        }
                        5 + u16::from_le_bytes([self.buf[3], self.buf[4]]) as usize
                    }
                    0x04 => {
                        if self.buf.len() < 3 {
                            break;
                        }
                        3 + self.buf[2] as usize
                    }
                    _ => {
                        self.buf.drain(..1);
                        continue;
                    }
                };
                if total > 4096 {
                    self.buf.drain(..1);
                    continue;
                }
                if self.buf.len() < total {
                    break;
                }
                out.push(self.buf.drain(..total).collect());
            }
            if rest.is_empty() {
                break;
            }
            // Inner loop leaves at most one incomplete packet
            // (<= 4096 bytes) buffered, so there is always
            // room for the next chunk; this cannot spin.
            if self.buf.len() >= 8192 {
                self.buf.clear();
            }
        }
        out
    }
}

impl Default for H4Parser {
    fn default() -> Self {
        Self::new()
    }
}

// ============================ L2CAP signalling ============================

pub const PSM_SDP: u16 = 0x0001;
pub const PSM_AVDTP: u16 = 0x0019;
pub const PSM_AVRCP: u16 = 0x0017;
pub const PSM_AVRCP_BROWSING: u16 = 0x001B;
pub const CID_SIGNALLING: u16 = 0x0001;

pub const L2CAP_CONN_REQ: u8 = 0x02;
pub const L2CAP_CONN_RSP: u8 = 0x03;
pub const L2CAP_CONFIG_REQ: u8 = 0x04;
pub const L2CAP_CONFIG_RSP: u8 = 0x05;
pub const L2CAP_DISCONN_REQ: u8 = 0x06;
pub const L2CAP_DISCONN_RSP: u8 = 0x07;
pub const L2CAP_INFO_REQ: u8 = 0x0A;
pub const L2CAP_INFO_RSP: u8 = 0x0B;

#[derive(Debug, Clone, PartialEq)]
pub enum Sig {
    ConnReq { id: u8, psm: u16, scid: u16 },
    ConnRsp { id: u8, dcid: u16, scid: u16, result: u16, status: u16 },
    ConfigReq { id: u8, dcid: u16, mtu: Option<u16> },
    ConfigRsp { id: u8, scid: u16, result: u16 },
    DisconnReq { id: u8, dcid: u16, scid: u16 },
    DisconnRsp { id: u8, dcid: u16, scid: u16 },
    InfoReq { id: u8, info_type: u16 },
    InfoRsp { id: u8, info_type: u16, result: u16 },
    CommandReject { id: u8, reason: u16 },
    Other { code: u8, id: u8 },
}

pub fn sig_encode(code: u8, id: u8, body: &[u8]) -> Vec<u8> {
    // The length field is u16: truncate the body to fit
    // rather than wrapping the length onto a shorter,
    // attacker-shaped packet. Callers send <= 8-byte bodies.
    let body = &body[..body.len().min(65535)];
    let mut out = alloc::vec![code, id];
    out.extend_from_slice(&(body.len() as u16).to_le_bytes());
    out.extend_from_slice(body);
    out
}

pub fn sig_parse(payload: &[u8]) -> Result<Sig, &'static str> {
    if payload.len() < 4 {
        return Err("l2cap sig: short");
    }
    let (code, id) = (payload[0], payload[1]);
    let len = u16::from_le_bytes([payload[2], payload[3]]) as usize;
    if payload.len() != 4 + len {
        return Err("l2cap sig: length mismatch");
    }
    let b = &payload[4..4 + len];
    let u16at = |o: usize| -> Result<u16, &'static str> {
        b.get(o..o + 2)
            .map(|s| u16::from_le_bytes([s[0], s[1]]))
            .ok_or("l2cap sig: short body")
    };
    // Dynamic CIDs start at 0x0040; anything below is the
    // signalling/reserved range and cannot be a channel.
    let cid = |o: usize| -> Result<u16, &'static str> {
        let v = u16at(o)?;
        if v < 0x0040 {
            Err("l2cap sig: reserved CID")
        } else {
            Ok(v)
        }
    };
    let exact = |n: usize| -> Result<(), &'static str> {
        if b.len() != n {
            Err("l2cap sig: bad body length")
        } else {
            Ok(())
        }
    };
    Ok(match code {
        L2CAP_CONN_REQ => {
            exact(4)?;
            let psm = u16at(0)?;
            // PSMs are odd (fixed and dynamic alike); an even
            // or zero PSM is not a service we can be asked for.
            if psm == 0 || psm % 2 == 0 {
                return Err("l2cap sig: bad PSM");
            }
            Sig::ConnReq { id, psm, scid: cid(2)? }
        }
        L2CAP_CONN_RSP => {
            exact(8)?;
            let result = u16at(4)?;
            Sig::ConnRsp {
                id,
                // dcid is only meaningful on success/pending.
                dcid: if result <= 1 { cid(0)? } else { u16at(0)? },
                scid: cid(2)?,
                result,
                status: u16at(6)?,
            }
        }
        L2CAP_CONFIG_REQ => {
            if b.len() < 4 {
                return Err("l2cap sig: short body");
            }
            if u16at(2)? & 0x0001 != 0 {
                return Err("l2cap sig: fragmented config unsupported");
            }
            // Options: type(1) len(1) value; MTU type 0x01
            // len 2. Malformed or duplicated options are
            // rejected, not silently skipped/last-wins.
            let mut mtu = None;
            let mut o = 4;
            while o < b.len() {
                if o + 2 > b.len() {
                    return Err("l2cap sig: truncated option");
                }
                let (t, l) = (b[o], b[o + 1] as usize);
                if o + 2 + l > b.len() {
                    return Err("l2cap sig: option past body");
                }
                if t == 0x01 {
                    if l != 2 || mtu.is_some() {
                        return Err("l2cap sig: bad/duplicate MTU option");
                    }
                    let v = u16::from_le_bytes([b[o + 2], b[o + 3]]);
                    if v == 0 {
                        return Err("l2cap sig: zero MTU");
                    }
                    mtu = Some(v);
                }
                o += 2 + l;
            }
            Sig::ConfigReq { id, dcid: cid(0)?, mtu }
        }
        L2CAP_CONFIG_RSP => {
            if b.len() < 6 {
                return Err("l2cap sig: short body");
            }
            if u16at(2)? & 0x0001 != 0 {
                return Err("l2cap sig: fragmented config unsupported");
            }
            Sig::ConfigRsp { id, scid: cid(0)?, result: u16at(4)? }
        }
        L2CAP_DISCONN_REQ => {
            exact(4)?;
            Sig::DisconnReq { id, dcid: cid(0)?, scid: cid(2)? }
        }
        L2CAP_DISCONN_RSP => {
            exact(4)?;
            Sig::DisconnRsp { id, dcid: cid(0)?, scid: cid(2)? }
        }
        L2CAP_INFO_REQ => {
            exact(2)?;
            Sig::InfoReq { id, info_type: u16at(0)? }
        }
        L2CAP_INFO_RSP => {
            if b.len() < 4 {
                return Err("l2cap sig: short body");
            }
            Sig::InfoRsp { id, info_type: u16at(0)?, result: u16at(2)? }
        }
        0x01 => {
            if b.len() < 2 {
                return Err("l2cap sig: short body");
            }
            Sig::CommandReject { id, reason: u16at(0)? }
        }
        _ => Sig::Other { code, id },
    })
}

pub fn config_req_body(dcid: u16, mtu: u16) -> Vec<u8> {
    let mut b = Vec::new();
    b.extend_from_slice(&dcid.to_le_bytes());
    b.extend_from_slice(&0u16.to_le_bytes()); // flags
    b.push(0x01); // MTU option
    b.push(2);
    b.extend_from_slice(&mtu.to_le_bytes());
    b
}

// ============================ SDP ============================

pub const UUID_AUDIO_SINK: u16 = 0x110B;
pub const UUID_AUDIO_SOURCE: u16 = 0x110A;
pub const UUID_AVDTP: u16 = 0x0019;
pub const UUID_AVCTP: u16 = 0x0017;
pub const UUID_AVRCP: u16 = 0x110E;
pub const UUID_AVRCP_TARGET: u16 = 0x110C;
pub const UUID_L2CAP: u16 = 0x0100;

/// SDP ServiceSearchAttribute request for Audio Sink (0x110B),
/// asking for ServiceClassIDList(0x0001),
/// ProtocolDescriptorList(0x0004) and
/// BluetoothProfileDescriptorList(0x0009). Data elements are
/// hand-encoded: 0x35 = sequence, 0x19 = UUID16, 0x09 = u16,
/// 0x0A = u32.
pub fn sdp_search_audio_sink(tid: u16) -> Vec<u8> {
    // Explicit fixed-shape packet (24 bytes): header,
    // ServiceSearchPattern (sequence of one UUID16 Audio
    // Sink), MaximumAttributeByteCount 0x0400,
    // AttributeIDList (sequence of u16 ids 0x0001, 0x0004,
    // 0x0009), ContinuationState none. Parameter length
    // 19 = 0x0013.
    let tid = tid.to_be_bytes();
    let sink = UUID_AUDIO_SINK.to_be_bytes();
    alloc::vec![
        0x06, tid[0], tid[1], 0x00, 19,
        0x35, 0x03, 0x19, sink[0], sink[1],
        0x04, 0x00,
        0x35, 0x09, 0x09, 0x00, 0x01, 0x09, 0x00, 0x04, 0x09, 0x00, 0x09,
        0x00,
    ]
}

#[derive(Debug, Clone, Default, PartialEq)]
pub struct SdpInfo {
    pub has_audio_sink: bool,
    pub has_avrcp_target: bool,
    /// PSMs found in protocol descriptor lists, in order.
    pub psms: Vec<u16>,
}

/// SDP ServiceSearchAttribute response parser. Strict:
/// declared lengths must match the bytes present, a
/// continuation state (partial attribute list) is an error
/// rather than a silently incomplete answer, and UUIDs /
/// PSMs only count where they belong — Audio Sink inside
/// the ServiceClassIDList (attr 0x0001), PSMs inside the
/// ProtocolDescriptorList (attr 0x0004). (The old walker
/// collected every UUID16 anywhere in the document, so a
/// response could claim to be an audio sink by embedding
/// the UUID in an unrelated attribute.)
pub fn sdp_parse_response(payload: &[u8]) -> Result<SdpInfo, &'static str> {
    if payload.len() < 5 || payload[0] != 0x07 {
        return Err("sdp: not a ServiceSearchAttribute response");
    }
    let plen = u16::from_be_bytes([payload[3], payload[4]]) as usize;
    if payload.len() != 5 + plen {
        return Err("sdp: length mismatch");
    }
    let p = &payload[5..];
    if p.len() < 3 {
        return Err("sdp: short response");
    }
    let attr_len = u16::from_be_bytes([p[0], p[1]]) as usize;
    if p.len() != 2 + attr_len + 1 {
        return Err("sdp: attribute length mismatch");
    }
    if p[2 + attr_len] != 0 {
        return Err("sdp: partial response (continuation state)");
    }
    let data = &p[2..2 + attr_len];
    let mut info = SdpInfo::default();
    // Top level: one sequence, either a single attribute
    // list (id/value pairs) or a sequence of attribute
    // lists, one per service record.
    let (ty, hlen, vlen) = elem_header(data, 0).ok_or("sdp: malformed element")?;
    if ty != 6 || hlen > data.len() || vlen != data.len() - hlen {
        return Err("sdp: attribute lists not a single sequence");
    }
    let top = &data[hlen..];
    let children = elem_children(top)?;
    let mut all_seq = !children.is_empty();
    for i in 0..children.len() {
        if children[i].0 != 6 {
            all_seq = false;
        }
    }
    if all_seq {
        // Sequence of records; an empty top sequence falls
        // through to the pairs form (zero attributes).
        for &(_, h, v) in &children {
            sdp_attr_pairs(v, &mut info)?;
            let _ = h;
        }
    } else {
        sdp_attr_pairs(top, &mut info)?;
    }
    Ok(info)
}

/// (type, header_len, value) for each element in `data`,
/// which must be consumed exactly.
fn elem_children(data: &[u8]) -> Result<Vec<(u8, usize, &[u8])>, &'static str> {
    let mut out = Vec::new();
    let mut pos = 0;
    while pos < data.len() {
        let (ty, hlen, vlen) = elem_header(data, pos).ok_or("sdp: malformed element")?;
        // Bounded against the remaining bytes before any
        // pos+hlen+vlen arithmetic (overflow-shaped lengths
        // are malformed, not wrapping slices).
        let remaining = data.len() - pos;
        if hlen > remaining || vlen > remaining - hlen {
            return Err("sdp: malformed element");
        }
        out.push((ty, hlen, &data[pos + hlen..pos + hlen + vlen]));
        pos += hlen + vlen;
    }
    Ok(out)
}

/// Validate an element subtree structurally (types, size
/// encodings, exact consumption) to a bounded depth.
fn sdp_validate(data: &[u8], depth: usize) -> Result<(), &'static str> {
    if depth > 8 {
        return Err("sdp: nesting too deep");
    }
    for (ty, _h, val) in elem_children(data)? {
        if ty == 6 || ty == 7 {
            sdp_validate(val, depth + 1)?;
        }
    }
    Ok(())
}

fn sdp_attr_pairs(data: &[u8], info: &mut SdpInfo) -> Result<(), &'static str> {
    sdp_validate(data, 0)?;
    let pairs = elem_children(data)?;
    if pairs.len() % 2 != 0 {
        return Err("sdp: attribute id without value");
    }
    // Bound stated without pair + 1 (its overflow goal
    // is false abstractly: pair alone is only known
    // < 2^64 in the loop context) and elements read
    // with get, so no index/arithmetic goal remains;
    // identical pairs visited, the ok_or errors are
    // unreachable under the loop bound.
    let mut pair = 0;
    while pair < pairs.len().saturating_sub(1) {
        let (id_ty, _h, id_val) =
            pairs.get(pair).copied().ok_or("sdp: attribute id without value")?;
        if id_ty != 1 || id_val.len() != 2 {
            return Err("sdp: attribute id is not a u16");
        }
        let attr = u16::from_be_bytes([id_val[0], id_val[1]]);
        let (val_ty, _h, val) = pairs
            .get(pair.saturating_add(1))
            .copied()
            .ok_or("sdp: attribute id without value")?;
        match attr {
            0x0001 => {
                // ServiceClassIDList: sequence of UUIDs.
                if val_ty != 6 {
                    return Err("sdp: class list not a sequence");
                }
                for (t, _h, v) in elem_children(val)? {
                    if t == 3 && v.len() == 2 {
                        let uuid = u16::from_be_bytes([v[0], v[1]]);
                        if uuid == UUID_AUDIO_SINK {
                            info.has_audio_sink = true;
                        }
                        if uuid == UUID_AVRCP_TARGET {
                            info.has_avrcp_target = true;
                        }
                    }
                }
            }
            0x0004 => {
                // ProtocolDescriptorList: PSMs only from
                // [UUID L2CAP, u16 PSM] inside this subtree.
                if val_ty != 6 {
                    return Err("sdp: protocol list not a sequence");
                }
                sdp_psms_scoped(val, 0, &mut info.psms)?;
            }
            _ => {}
        }
        pair = pair.saturating_add(2);
    }
    Ok(())
}

fn sdp_psms_scoped(data: &[u8], depth: usize, out: &mut Vec<u16>) -> Result<(), &'static str> {
    if depth > 8 {
        return Err("sdp: nesting too deep");
    }
    for (ty, _h, val) in elem_children(data)? {
        if ty == 6 || ty == 7 {
            let kids = elem_children(val)?;
            if kids.len() >= 2 {
                let (t0, _h0, v0) = kids[0];
                let (t1, _h1, v1) = kids[1];
                if t0 == 3 && v0.len() == 2 && t1 == 1 && v1.len() == 2 {
                    let uuid = u16::from_be_bytes([v0[0], v0[1]]);
                    let psm = u16::from_be_bytes([v1[0], v1[1]]);
                    if uuid == UUID_L2CAP && psm != 0 && psm % 2 == 1 {
                        out.push(psm);
                    }
                }
            }
            sdp_psms_scoped(val, depth + 1, out)?;
        }
    }
    Ok(())
}

fn elem_header(data: &[u8], pos: usize) -> Option<(u8, usize, usize)> {
    // (type, header_len, value_len), with the SDP type/size
    // combinations validated and all arithmetic checked
    // (a u32 element length overflowed pos+hlen+vlen on
    // 32-bit targets).
    let b = *data.get(pos)?;
    let ty = b >> 3;
    let size_idx = b & 0x07;
    let (hlen, vlen) = match size_idx {
        0 => (1, if ty == 0 { 0 } else { 1 }),
        1 => (1, 2),
        2 => (1, 4),
        3 => (1, 8),
        4 => (1, 16),
        5 => (2, *data.get(pos + 1)? as usize),
        6 => (
            3,
            u16::from_be_bytes([*data.get(pos + 1)?, *data.get(pos + 2)?]) as usize,
        ),
        _ => (
            5,
            u32::from_be_bytes([
                *data.get(pos + 1)?,
                *data.get(pos + 2)?,
                *data.get(pos + 3)?,
                *data.get(pos + 4)?,
            ]) as usize,
        ),
    };
    let valid = match ty {
        0 => size_idx == 0,                    // nil
        1 | 2 => size_idx <= 4,                // unsigned / signed int
        3 => matches!(size_idx, 1 | 2 | 4),    // UUID 16/32/128
        4 | 6 | 7 | 8 => size_idx >= 5,        // text/seq/alt/URL: sized
        5 => size_idx == 0,                    // boolean
        _ => false,
    };
    if !valid {
        return None;
    }
    let end = pos.checked_add(hlen)?.checked_add(vlen)?;
    if end > data.len() {
        return None;
    }
    Some((ty, hlen, vlen))
}

// ============================ AVDTP / A2DP ============================

pub const AVDTP_DISCOVER: u8 = 0x01;
pub const AVDTP_GET_CAPABILITIES: u8 = 0x02;
pub const AVDTP_SET_CONFIGURATION: u8 = 0x03;
pub const AVDTP_OPEN: u8 = 0x06;
pub const AVDTP_START: u8 = 0x07;
pub const AVDTP_CLOSE: u8 = 0x08;
pub const AVDTP_SUSPEND: u8 = 0x09;
pub const AVDTP_ABORT: u8 = 0x0A;
pub const AVDTP_GET_ALL_CAPABILITIES: u8 = 0x0C;

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct SbcCaps {
    /// Bitmask: 16k=0x8, 32k=0x4, 44.1k=0x2, 48k=0x1.
    pub freq_mask: u8,
    /// Bitmask: mono=0x8, dual=0x4, stereo=0x2, joint=0x1.
    pub channel_mask: u8,
    /// Bitmask: 4=0x8, 8=0x4, 12=0x2, 16=0x1 blocks.
    pub block_mask: u8,
    /// Bitmask: 4 subbands=0x2, 8 subbands=0x1.
    pub subband_mask: u8,
    /// Bitmask: SNR=0x2, loudness=0x1.
    pub alloc_mask: u8,
    pub min_bitpool: u8,
    pub max_bitpool: u8,
}

impl SbcCaps {
    pub fn encode(&self) -> [u8; 4] {
        // Mask every field to its wire width: the struct
        // fields are public, so out-of-range masks must not
        // bleed into neighbouring fields.
        [
            ((self.freq_mask & 0x0F) << 4) | (self.channel_mask & 0x0F),
            ((self.block_mask & 0x0F) << 4)
                | ((self.subband_mask & 0x03) << 2)
                | (self.alloc_mask & 0x03),
            self.min_bitpool,
            self.max_bitpool,
        ]
    }
    pub fn decode(b: &[u8]) -> Option<SbcCaps> {
        if b.len() < 4 {
            return None;
        }
        Some(SbcCaps {
            freq_mask: b[0] >> 4,
            channel_mask: b[0] & 0x0F,
            block_mask: b[1] >> 4,
            subband_mask: (b[1] >> 2) & 0x03,
            alloc_mask: b[1] & 0x03,
            min_bitpool: b[2],
            max_bitpool: b[3],
        })
    }
    /// What LenaOS offers as A2DP source.
    pub fn ours() -> SbcCaps {
        SbcCaps {
            freq_mask: 0x3,    // 44.1k + 48k
            channel_mask: 0xA, // mono + stereo
            block_mask: 0x1,   // 16 blocks
            subband_mask: 0x1, // 8 subbands
            alloc_mask: 0x3,   // SNR + loudness
            min_bitpool: 2,
            max_bitpool: 53,
        }
    }
    /// Negotiate a concrete configuration against a sink's
    /// caps: prefer 48 kHz stereo, 16 blocks, 8 subbands,
    /// loudness, bitpool 49 (clamped to sink range).
    pub fn negotiate(&self) -> Option<super::sbc::SbcConfig> {
        use super::sbc::{AllocMethod, ChannelMode, SbcConfig};
        let sample_rate = if self.freq_mask & 0x1 != 0 {
            48000
        } else if self.freq_mask & 0x2 != 0 {
            44100
        } else if self.freq_mask & 0x4 != 0 {
            32000
        } else if self.freq_mask & 0x8 != 0 {
            16000
        } else {
            return None;
        };
        let channels = if self.channel_mask & 0x2 != 0 {
            ChannelMode::Stereo
        } else if self.channel_mask & 0x8 != 0 {
            ChannelMode::Mono
        } else {
            return None;
        };
        if self.block_mask & 0x1 == 0 || self.subband_mask & 0x1 == 0 {
            return None; // we only encode 16 blocks / 8 subbands
        }
        // Prefer SNR: its bit-allocation rule is the one we
        // have verified most exactly against a reference
        // decoder (see docs/VIDEO-BT.md).
        let alloc = if self.alloc_mask & 0x2 != 0 {
            AllocMethod::Snr
        } else if self.alloc_mask & 0x1 != 0 {
            AllocMethod::Loudness
        } else {
            return None;
        };
        // Intersect the sink's range with ours (2..=53).
        // clamp(min, max) panicked when a sink advertised
        // min > max, and a sink minimum above 53 would have
        // produced a bitpool our encoder cannot emit.
        let lo = self.min_bitpool.max(2);
        let hi = self.max_bitpool.min(53);
        if lo > hi {
            return None;
        }
        let bitpool = 49u8.clamp(lo, hi);
        Some(SbcConfig {
            sample_rate,
            channels,
            blocks: 16,
            subbands: 8,
            alloc,
            bitpool,
        })
    }
    pub fn from_config(c: &super::sbc::SbcConfig) -> SbcCaps {
        use super::sbc::{AllocMethod, ChannelMode};
        SbcCaps {
            freq_mask: match c.sample_rate {
                16000 => 0x8,
                32000 => 0x4,
                44100 => 0x2,
                _ => 0x1,
            },
            channel_mask: match c.channels {
                ChannelMode::Mono => 0x8,
                ChannelMode::Stereo => 0x2,
            },
            block_mask: 0x1,
            subband_mask: 0x1,
            alloc_mask: match c.alloc {
                AllocMethod::Snr => 0x2,
                AllocMethod::Loudness => 0x1,
            },
            min_bitpool: c.bitpool.clamp(2, 53),
            max_bitpool: c.bitpool.clamp(2, 53),
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct AvdtpMsg {
    pub transaction: u8,
    pub is_response: bool,
    pub is_reject: bool,
    pub signal: u8,
    pub body: Vec<u8>,
}

/// AVDTP signalling header: transaction(4) packet-type(2)
/// message-type(2), then signal id. Single packet only
/// (our messages are small; fragmented responses are
/// reassembled by the caller if ever needed — sinks answer
/// Discover/GetCaps in one packet in practice).
pub fn avdtp_encode(transaction: u8, is_response: bool, signal: u8, body: &[u8]) -> Vec<u8> {
    let mut out = alloc::vec![
        ((transaction & 0x0F) << 4) | if is_response { 0x02 } else { 0x00 },
        signal & 0x3F,
    ];
    out.extend_from_slice(body);
    out
}

pub fn avdtp_parse(payload: &[u8]) -> Result<AvdtpMsg, &'static str> {
    if payload.len() < 2 {
        return Err("avdtp: short");
    }
    // Packet type must be single (00): a fragmented start/
    // continue/end packet is not a complete message, and
    // treating its body as one misreads the fragment header
    // as signal parameters.
    if payload[0] & 0x0C != 0 {
        return Err("avdtp: fragmented packet unsupported");
    }
    // Signal id: reserved top bits clear, known range only.
    if payload[1] & 0xC0 != 0 || payload[1] == 0 || payload[1] > 0x0D {
        return Err("avdtp: bad signal id");
    }
    // Message type: 00 command, 01 general reject,
    // 10 accept, 11 reject. General reject used to fall
    // through as neither response nor reject, so callers
    // checking only is_reject accepted it as success.
    let msg_type = payload[0] & 0x03;
    Ok(AvdtpMsg {
        transaction: payload[0] >> 4,
        is_response: msg_type != 0x00,
        is_reject: msg_type == 0x01 || msg_type == 0x03,
        signal: payload[1],
        body: payload[2..].to_vec(),
    })
}

/// Stream endpoints from a Discover response body:
/// (seid, is_sink, media_type).
pub fn avdtp_parse_discover(body: &[u8]) -> Vec<(u8, bool, u8)> {
    // SEIDs are 1..=62 and media type 0..=2 (audio/video/
    // multimedia); entries outside that are not endpoints
    // we may address commands to.
    let mut out = Vec::new();
    let mut i = 0;
    while i + 1 < body.len() {
        let seid = body[i] >> 2;
        let is_sink = body[i + 1] & 0x08 != 0;
        let media = body[i + 1] >> 4;
        if (1..=62).contains(&seid) && media <= 2 {
            out.push((seid, is_sink, media));
        }
        i += 2;
    }
    out
}

/// SBC caps from a Get Capabilities response body, if the
/// media codec capability (category 7, SBC type 0) is there.
pub fn avdtp_parse_sbc_caps(body: &[u8]) -> Option<SbcCaps> {
    let mut pos = 0;
    while pos < body.len() {
        if body.len() - pos < 2 {
            break;
        }
        let (cat, len) = (body[pos], body[pos + 1] as usize);
        if len > body.len() - pos - 2 {
            return None;
        }
        let val = &body[pos + 2..pos + 2 + len];
        if cat == 0x07 {
            // Media codec capability: exactly media type(1)
            // codec type(1) codec info(4 for SBC). A second
            // codec category or a non-SBC first codec means
            // no SBC endpoint here, whatever follows.
            if len == 6 && val[0] == 0x00 && val[1] == 0x00 {
                return SbcCaps::decode(&val[2..6]);
            }
            return None;
        }
        pos += 2 + len;
    }
    None
}

/// Set Configuration body: ACP SEID, INT SEID, then service
/// capabilities (media transport + media codec SBC).
pub fn avdtp_set_config_body(acp_seid: u8, int_seid: u8, caps: &SbcCaps) -> Vec<u8> {
    let mut b = alloc::vec![(acp_seid & 0x3F) << 2, (int_seid & 0x3F) << 2];
    b.extend_from_slice(&[0x01, 0x00]); // media transport
    b.extend_from_slice(&[0x07, 0x06, 0x00, 0x00]); // media codec, audio, SBC
    b.extend_from_slice(&caps.encode());
    b
}

/// A2DP media packet: RTP header (V=2, PT=96) + SBC payload
/// header (frame count, no fragmentation) + SBC frames.
pub fn a2dp_media_packet(seq: u16, timestamp: u32, ssrc: u32, sbc_frames: &[u8], frame_count: u8) -> Vec<u8> {
    let mut out = Vec::with_capacity(13 + sbc_frames.len());
    out.push(0x80); // V=2, no padding/extension/CSRC
    out.push(0x60); // marker 0, PT 96
    out.extend_from_slice(&seq.to_be_bytes());
    out.extend_from_slice(&timestamp.to_be_bytes());
    out.extend_from_slice(&ssrc.to_be_bytes());
    out.push(frame_count.min(15)); // SBC payload header (4-bit count)
    out.extend_from_slice(sbc_frames);
    out
}

// ============================ AVRCP ============================

pub const AVRCP_PLAY: u8 = 0x44;
pub const AVRCP_PAUSE: u8 = 0x46;
pub const AVRCP_STOP: u8 = 0x45;
pub const AVRCP_NEXT: u8 = 0x4B;
pub const AVRCP_PREVIOUS: u8 = 0x4C;
pub const AVRCP_VOLUME_UP: u8 = 0x41;
pub const AVRCP_VOLUME_DOWN: u8 = 0x42;

/// AVCTP + AVRCP pass-through command (press or release).
/// AVCTP: transaction(4) packet-type(2) CR(1) IPID(1),
/// PID 0x110E. AV/C: ctype CONTROL(0), subunit panel,
/// opcode PASS THROUGH (0x7C), operation id, length 0.
pub fn avrcp_passthrough(transaction: u8, op: u8, pressed: bool) -> Vec<u8> {
    alloc::vec![
        (transaction & 0x0F) << 4, // command, single packet
        0x11,
        0x0E, // PID AVRCP
        0x00, // ctype control
        0x48, // subunit type panel (0x09<<3), id 0
        0x7C, // pass through
        if pressed { op & 0x7F } else { (op & 0x7F) | 0x80 },
        0x00, // operation data length
    ]
}

#[derive(Debug, Clone, PartialEq)]
pub struct AvrcpResponse {
    pub transaction: u8,
    pub ctype: u8, // 0x09 accepted, 0x0A rejected, 0x0C implemented/stable
    pub op: u8,
    pub pressed: bool,
}

pub fn avrcp_parse_response(payload: &[u8]) -> Result<AvrcpResponse, &'static str> {
    if payload.len() != 8 || payload[1] != 0x11 || payload[2] != 0x0E {
        return Err("avrcp: not an AVCTP/AVRCP packet");
    }
    // AVCTP header: single packet, C/R = response, IPID 0.
    // A command packet (our own, echoed) is not a response.
    if payload[0] & 0x0F != 0x02 {
        return Err("avrcp: not a response packet");
    }
    if payload[4] != 0x48 || payload[5] != 0x7C || payload[7] != 0 {
        return Err("avrcp: not panel pass-through");
    }
    if !(0x08..=0x0D).contains(&(payload[3] & 0x0F)) {
        return Err("avrcp: bad response ctype");
    }
    Ok(AvrcpResponse {
        transaction: payload[0] >> 4,
        ctype: payload[3] & 0x0F,
        op: payload[6] & 0x7F,
        pressed: payload[6] & 0x80 == 0,
    })
}

// ============================ transport + stack ============================

/// HCI transport: USB (xHCI/DWC2) in the kernel glue, a
/// scripted fake peer in fixtures, H4 UART later.
pub trait Transport {
    fn send_command(&mut self, h4: &[u8]) -> Result<(), &'static str>;
    /// Next H4 event packet, waiting up to timeout_ms.
    fn next_event(&mut self, timeout_ms: u64) -> Option<Vec<u8>>;
    fn acl_send(&mut self, h4: &[u8]) -> Result<(), &'static str>;
    /// One H4 ACL packet (blocking on USB bulk IN).
    fn acl_recv(&mut self) -> Result<Vec<u8>, &'static str>;
    fn present(&self) -> bool;
}

#[derive(Debug, Clone, PartialEq)]
pub enum DeviceState {
    Discovered,
    Pairing,
    Paired,
    Connected,
    Streaming,
    Failed,
}

#[derive(Debug, Clone)]
pub struct Device {
    pub addr: BdAddr,
    pub name: String,
    pub class: u32,
    pub state: DeviceState,
    pub handle: Option<u16>,
    pub link_key: Option<[u8; 16]>,
    pub has_audio_sink: bool,
    /// IO capability from the peer's IO Capability
    /// Response, if seen. HID numeric comparison prompts
    /// only with this evidence of a MITM model (slice A).
    pub remote_io_cap: Option<u8>,
}

impl Device {
    pub fn is_audio(&self) -> bool {
        // Major device class 0x04 = audio/video.
        (self.class >> 8) & 0x1F == 0x04 || self.has_audio_sink
    }
    pub fn describe(&self) -> String {
        format!(
            "{} {} class=0x{:06x} state={:?}{}",
            fmt_addr(&self.addr),
            if self.name.is_empty() { "(unnamed)".into() } else { sanitize_name(&self.name) },
            self.class,
            self.state,
            if self.is_audio() { " audio" } else { "" }
        )
    }
}

#[derive(Debug, Clone, Copy, PartialEq)]
struct Channel {
    // Channels belong to one device on one ACL handle:
    // a channel opened to one speaker must never be reused
    // for (or answer packets from) another.
    addr: BdAddr,
    handle: u16,
    psm: u16,
    local_cid: u16,
    remote_cid: u16,
    configured: bool,
}

pub struct BtStack {
    pub local_addr: Option<BdAddr>,
    pub devices: Vec<Device>,
    pub status: String,
    next_cid: u16,
    next_sig_id: u8,
    next_transaction: u8,
    channels: Vec<Channel>,
    pub stream_config: Option<super::sbc::SbcConfig>,
    pub streaming: bool,
    stream_addr: Option<BdAddr>,
    acp_seid: Option<u8>,
    media_seq: u16,
    media_timestamp: u32,
    encoder: Option<super::sbc::SbcEncoder>,
    pub packets_sent: u64,
    pub frames_sent: u64,
    /// Pending user pairing prompt (slice A), if any.
    pub pairing: super::bt_wire::PairingPrompt,
}

impl BtStack {
    pub fn new() -> Self {
        Self {
            local_addr: None,
            devices: Vec::new(),
            status: String::from("not initialised"),
            next_cid: 0x0040,
            next_sig_id: 1,
            next_transaction: 0,
            channels: Vec::new(),
            stream_config: None,
            streaming: false,
            stream_addr: None,
            acp_seid: None,
            media_seq: 0,
            media_timestamp: 0,
            encoder: None,
            packets_sent: 0,
            frames_sent: 0,
            pairing: super::bt_wire::PairingPrompt::new(),
        }
    }

    fn sig_id(&mut self) -> u8 {
        let id = self.next_sig_id;
        self.next_sig_id = self.next_sig_id.wrapping_add(1).max(1);
        id
    }
    fn transaction(&mut self) -> u8 {
        let t = self.next_transaction;
        self.next_transaction = self.next_transaction.wrapping_add(1) & 0x0F;
        t
    }

    /// Look up or create a device, bounded: inquiry/event
    /// floods from spoofed addresses must not grow the table
    /// without limit. At capacity, an unconnected unpaired
    /// entry is evicted; if every slot is paired/connected,
    /// a new device is refused (None).
    fn device_mut(&mut self, addr: &BdAddr) -> Option<&mut Device> {
        if let Some(i) = self.devices.iter().position(|d| &d.addr == addr) {
            return Some(&mut self.devices[i]);
        }
        if self.devices.len() >= 64 {
            let evict = self
                .devices
                .iter()
                .position(|d| d.handle.is_none() && d.link_key.is_none());
            match evict {
                Some(i) => {
                    self.devices.remove(i);
                }
                None => return None,
            }
        }
        self.devices.push(Device {
            addr: *addr,
            name: String::new(),
            class: 0,
            state: DeviceState::Discovered,
            handle: None,
            link_key: None,
            has_audio_sink: false,
            remote_io_cap: None,
        });
        let n = self.devices.len();
        Some(&mut self.devices[n - 1])
    }

    fn known(&self, addr: &BdAddr) -> Option<&Device> {
        self.devices.iter().find(|d| &d.addr == addr)
    }

    /// HID-class device (keyboard/mouse): pairing must be
    /// MITM-protected (bt_wire::pairing_decision), never
    /// auto-confirmed Just Works.
    fn is_hid(&self, addr: &BdAddr) -> bool {
        self.known(addr)
            .map(|d| super::bt_wire::is_hid_class(d.class))
            .unwrap_or(false)
    }

    /// True while a pairing/connection this stack initiated
    /// to `addr` is in progress — the only state in which
    /// Just Works confirmation / legacy PIN replies are
    /// given. Unsolicited requests get negative replies.
    fn pairing_initiated(&self, addr: &BdAddr) -> bool {
        self.known(addr)
            .map(|d| d.state == DeviceState::Pairing)
            .unwrap_or(false)
    }

    /// The prompt line Settings/serial show while a pairing
    /// decision is owed. The six digits are the point of
    /// numeric comparison, so they are in the line; a
    /// passkey being typed is not echoed, only its length.
    pub fn pairing_prompt_line(&self) -> Option<String> {
        let view = self.pairing.view()?;
        let name = String::from_utf8_lossy(view.name_bytes());
        let name = if name.is_empty() { "(unnamed)".into() } else { name.into_owned() };
        Some(match view.value_digits() {
            Some(digits) => format!(
                "PAIRING: {} {} shows {} - check the same digits there, then 'bluetooth pair-confirm' or 'bluetooth pair-reject'",
                name,
                fmt_addr(&view.addr),
                String::from_utf8_lossy(&digits)
            ),
            None => format!(
                "PAIRING: type the 6-digit passkey shown on {} {} via 'bluetooth pair-passkey:NNNNNN' ({} entered) or 'bluetooth pair-reject'",
                name,
                fmt_addr(&view.addr),
                view.entered_len
            ),
        })
    }

    /// Execute a pairing-prompt action: show it, or send
    /// the HCI reply it names. ShowPrompt sends nothing —
    /// the controller waits for the user.
    fn apply_pairing_action(
        &mut self,
        t: &mut dyn Transport,
        action: super::bt_wire::PairingAction,
    ) {
        use super::bt_wire::PairingAction as A;
        match action {
            A::None => {}
            A::ShowPrompt(_) => {
                if let Some(line) = self.pairing_prompt_line() {
                    println!("[bt] {}", line);
                    self.status = line;
                }
            }
            A::Confirm { addr } => {
                let _ = t.send_command(&hci_command(HCI_CMD_USER_CONFIRMATION_REPLY, &addr));
                self.status = format!("pairing confirmed for {}", fmt_addr(&addr));
                println!("[bt] user confirmed pairing {}", fmt_addr(&addr));
            }
            A::SubmitPasskey { addr, value } => {
                let mut p = addr.to_vec();
                p.extend_from_slice(&value.to_le_bytes());
                let _ = t.send_command(&hci_command(HCI_CMD_USER_PASSKEY_REPLY, &p));
                self.status = format!("passkey submitted for {}", fmt_addr(&addr));
                println!("[bt] user passkey submitted for {}", fmt_addr(&addr));
            }
            A::RefuseConfirmation { addr, reason } => {
                let _ = t.send_command(&hci_command(
                    HCI_CMD_USER_CONFIRMATION_NEG_REPLY,
                    &addr,
                ));
                self.status =
                    format!("pairing refused for {} ({:?})", fmt_addr(&addr), reason);
                println!("[bt] pairing confirmation refused {} {:?}", fmt_addr(&addr), reason);
            }
            A::RefusePasskey { addr, reason } => {
                let _ = t.send_command(&hci_command(
                    HCI_CMD_USER_PASSKEY_NEG_REPLY,
                    &addr,
                ));
                self.status =
                    format!("passkey pairing refused for {} ({:?})", fmt_addr(&addr), reason);
                println!("[bt] passkey pairing refused {} {:?}", fmt_addr(&addr), reason);
            }
        }
    }

    /// User pressed confirm on the prompt they were shown.
    pub fn pairing_user_confirm(
        &mut self,
        t: &mut dyn Transport,
    ) -> Result<String, &'static str> {
        let view = self.pairing.view().ok_or("bt: no pairing prompt pending")?;
        let action = self.pairing.user_confirm(view.id, now_ms());
        if action == super::bt_wire::PairingAction::None {
            return Err("bt: prompt is not a numeric-comparison prompt");
        }
        self.apply_pairing_action(t, action);
        // Collect SSP-complete / link-key / auth-complete
        // so the device state is settled when this returns.
        self.pump(t, 1500);
        Ok(self.status.clone())
    }

    pub fn pairing_user_reject(
        &mut self,
        t: &mut dyn Transport,
    ) -> Result<String, &'static str> {
        let view = self.pairing.view().ok_or("bt: no pairing prompt pending")?;
        let action = self.pairing.user_reject(view.id, now_ms());
        if action == super::bt_wire::PairingAction::None {
            return Err("bt: pairing prompt already gone");
        }
        self.apply_pairing_action(t, action);
        self.pump(t, 1000);
        Ok(self.status.clone())
    }

    /// User typed a whole passkey (serial/Settings field).
    /// Exactly six ASCII digits, validated before the
    /// prompt is touched, then fed through the same digit
    /// logic a keypad UI would use.
    pub fn pairing_user_passkey(
        &mut self,
        t: &mut dyn Transport,
        digits: &str,
    ) -> Result<String, &'static str> {
        let bytes = digits.as_bytes();
        if bytes.len() != 6 || !bytes.iter().all(|b| b.is_ascii_digit()) {
            return Err("bt: passkey must be exactly 6 digits");
        }
        let view = self.pairing.view().ok_or("bt: no pairing prompt pending")?;
        // Start from a clean entry whatever a keypad left.
        while self.pairing.view().map(|v| v.entered_len).unwrap_or(0) > 0 {
            if self.pairing.user_backspace(view.id, now_ms()).is_none() {
                break;
            }
        }
        for &b in bytes {
            if self.pairing.user_digit(view.id, b - b'0', now_ms()).is_none() {
                return Err("bt: passkey entry refused (prompt expired or wrong kind)");
            }
        }
        let action = self.pairing.user_submit_passkey(view.id, now_ms());
        if action == super::bt_wire::PairingAction::None {
            return Err("bt: passkey submit refused");
        }
        self.apply_pairing_action(t, action);
        self.pump(t, 1500);
        Ok(self.status.clone())
    }

    /// Expire the prompt if its deadline passed, sending
    /// the HCI negative reply. Called from pump/connect
    /// waits and snapshot polls, so expiry does not depend
    /// on the user looking at the right screen.
    pub fn pairing_tick(&mut self, t: &mut dyn Transport) {
        let action = self.pairing.tick(now_ms());
        self.apply_pairing_action(t, action);
    }

    /// Send an HCI command and wait for its Command Complete
    /// (handling pairing events that arrive meanwhile).
    fn command(
        &mut self,
        t: &mut dyn Transport,
        opcode: u16,
        params: &[u8],
        timeout_ms: u64,
    ) -> Result<Vec<u8>, &'static str> {
        t.send_command(&hci_command(opcode, params))?;
        let mut waited = 0u64;
        // Bounded event budget: a controller/peer flooding
        // unrelated events must not spin this loop forever
        // (the timeout only advanced on silence).
        for _ in 0..512 {
            match t.next_event(500) {
                Some(pkt) => match parse_event(&pkt) {
                    Ok(BtEvent::CommandComplete { opcode: op, status, params })
                        if op == opcode =>
                    {
                        if status != 0 {
                            println!("[bt] cmd 0x{:04x} status {}", opcode, status);
                            return Err("bt: HCI command failed");
                        }
                        return Ok(params);
                    }
                    Ok(ev) => self.handle_event(t, ev),
                    Err(e) => println!("[bt] event parse: {}", e),
                },
                None => {
                    waited = waited.saturating_add(500);
                    if waited >= timeout_ms {
                        return Err("bt: HCI command timeout");
                    }
                }
            }
        }
        Err("bt: HCI command event flood")
    }

    /// React to asynchronous HCI events, including the
    /// pairing dialogue (SSP Just Works auto-confirm, legacy
    /// PIN 0000, stored link key reply).
    pub fn handle_event(&mut self, t: &mut dyn Transport, ev: BtEvent) {
        match ev {
            BtEvent::InquiryResult { addr, class, .. } => {
                if let Some(d) = self.device_mut(&addr) {
                    d.class = class;
                    println!("[bt] found {}", d.describe());
                }
            }
            BtEvent::ConnectionComplete { status, handle, addr, .. } => {
                if status == 0 {
                    match self.known(&addr) {
                        Some(_) => {
                            if let Some(d) = self.device_mut(&addr) {
                                d.handle = Some(handle);
                                if d.state == DeviceState::Discovered
                                    || d.state == DeviceState::Pairing
                                {
                                    d.state = DeviceState::Connected;
                                }
                            }
                            println!(
                                "[bt] connected {} handle 0x{:03x}",
                                fmt_addr(&addr),
                                handle
                            );
                        }
                        None => {
                            // An ACL we never asked for and did
                            // not accept: drop it, do not track
                            // (or trust) the device.
                            println!("[bt] unsolicited ACL from {} — disconnecting", fmt_addr(&addr));
                            let mut p = handle.to_le_bytes().to_vec();
                            p.push(0x13);
                            let _ = t.send_command(&hci_command(HCI_CMD_DISCONNECT, &p));
                        }
                    }
                } else if let Some(d) = self.devices.iter_mut().find(|d| d.addr == addr) {
                    d.state = DeviceState::Failed;
                    println!("[bt] connection to {} failed status {}", fmt_addr(&addr), status);
                }
            }
            BtEvent::DisconnectionComplete { handle, reason, .. } => {
                let mut gone: Option<BdAddr> = None;
                for d in self.devices.iter_mut() {
                    if d.handle == Some(handle) {
                        d.handle = None;
                        d.state = if d.link_key.is_some() {
                            DeviceState::Paired
                        } else {
                            DeviceState::Discovered
                        };
                        println!("[bt] disconnected {} reason {}", fmt_addr(&d.addr), reason);
                        gone = Some(d.addr);
                    }
                }
                if let Some(addr) = gone {
                    self.pairing.cancel(&addr);
                    self.channels.retain(|c| c.addr != addr);
                    if self.stream_addr == Some(addr) {
                        self.streaming = false;
                        self.stream_addr = None;
                        self.acp_seid = None;
                        self.stream_config = None;
                        self.encoder = None;
                    }
                }
            }
            BtEvent::AuthComplete { status, handle } => {
                println!("[bt] auth complete handle 0x{:03x} status {}", handle, status);
                if status == 0 {
                    for d in self.devices.iter_mut() {
                        if d.handle == Some(handle) {
                            d.state = DeviceState::Paired;
                        }
                    }
                } else {
                    // Async pairing path (prompt answered
                    // outside connect): an unauthenticated
                    // ACL must not linger usable. Drop it.
                    // The blocking connect loop intercepts
                    // its own AuthComplete before here.
                    let mut gone = None;
                    for d in self.devices.iter_mut() {
                        if d.handle == Some(handle) {
                            d.handle = None;
                            d.state = if d.link_key.is_some() {
                                DeviceState::Paired
                            } else {
                                DeviceState::Failed
                            };
                            gone = Some(d.addr);
                        }
                    }
                    if let Some(addr) = gone {
                        self.pairing.cancel(&addr);
                        self.channels.retain(|c| c.addr != addr);
                        let mut p = handle.to_le_bytes().to_vec();
                        p.push(0x13);
                        let _ = t.send_command(&hci_command(HCI_CMD_DISCONNECT, &p));
                    }
                }
            }
            BtEvent::EncryptionChange { status, handle, enabled } => {
                println!(
                    "[bt] encryption handle 0x{:03x} status {} enabled {}",
                    handle, status, enabled
                );
            }
            BtEvent::RemoteName { status, addr, name } => {
                // Only name devices we already know; a name
                // event alone must not create a table entry.
                if status == 0 {
                    if let Some(d) = self.devices.iter_mut().find(|d| d.addr == addr) {
                        d.name = name;
                    }
                }
            }
            BtEvent::LinkKeyRequest { addr } => {
                let key = self.known(&addr).and_then(|d| d.link_key);
                match key {
                    Some(k) => {
                        let mut p = addr.to_vec();
                        p.extend_from_slice(&k);
                        let _ = t.send_command(&hci_command(HCI_CMD_LINK_KEY_REPLY, &p));
                    }
                    None => {
                        let _ = t.send_command(&hci_command(
                            HCI_CMD_LINK_KEY_NEG_REPLY,
                            &addr,
                        ));
                    }
                }
            }
            BtEvent::PinCodeRequest { addr } => {
                if self.pairing_initiated(&addr) {
                    // Legacy pairing we initiated: speakers
                    // use 0000.
                    let mut p = addr.to_vec();
                    p.push(4);
                    p.extend_from_slice(b"0000");
                    p.resize(6 + 1 + 16, 0);
                    let _ = t.send_command(&hci_command(HCI_CMD_PIN_CODE_REPLY, &p));
                    println!("[bt] PIN 0000 replied to {}", fmt_addr(&addr));
                } else {
                    println!("[bt] unsolicited PIN request from {} — declined", fmt_addr(&addr));
                    let _ = t.send_command(&hci_command(HCI_CMD_PIN_CODE_NEG_REPLY, &addr));
                }
            }
            BtEvent::LinkKeyNotification { addr, key, .. } => {
                // Only store keys for a pairing/connection in
                // progress with a known device; an unsolicited
                // notification must not mint a "paired" device.
                let accept = self
                    .known(&addr)
                    .map(|d| d.state == DeviceState::Pairing || d.handle.is_some())
                    .unwrap_or(false);
                if accept {
                    if let Some(d) = self.device_mut(&addr) {
                        d.link_key = Some(key);
                        d.state = DeviceState::Paired;
                    }
                    println!("[bt] paired {} (link key in RAM only)", fmt_addr(&addr));
                } else {
                    println!("[bt] unsolicited link key from {} — ignored", fmt_addr(&addr));
                }
            }
            BtEvent::IoCapabilityRequest { addr } => {
                if self.pairing_initiated(&addr)
                    || self.known(&addr).map(|d| d.link_key.is_some()).unwrap_or(false)
                {
                    let mut p = addr.to_vec();
                    if self.is_hid(&addr) {
                        // KeyboardDisplay, no OOB, MITM
                        // required + dedicated bonding: a HID
                        // pairing must be MITM-protected
                        // (slice-D pen test: Just Works HID
                        // is a keystroke-injection hole).
                        p.extend_from_slice(&[0x04, 0x00, 0x03]);
                    } else {
                        // NoInputNoOutput, no OOB, MITM not
                        // required: Just Works for a pairing
                        // we initiated (or a known paired
                        // device), e.g. a speaker.
                        p.extend_from_slice(&[0x03, 0x00, 0x00]);
                    }
                    let _ = t.send_command(&hci_command(HCI_CMD_IO_CAPABILITY_REPLY, &p));
                } else {
                    let _ = t.send_command(&hci_command(
                        HCI_CMD_IO_CAPABILITY_NEG_REPLY,
                        &addr,
                    ));
                }
            }
            BtEvent::UserConfirmationRequest { addr, value } => {
                if self.is_hid(&addr) {
                    // Never auto-confirm a HID pairing: the
                    // numeric value must be compared by the
                    // user (slice A prompt logic). No HCI
                    // reply until they confirm/reject or the
                    // prompt expires; without MITM evidence
                    // (remote IO capability) it is refused.
                    let remote = self
                        .known(&addr)
                        .and_then(|d| d.remote_io_cap)
                        .and_then(super::bt_wire::IoCap::from_hci);
                    let name = self
                        .known(&addr)
                        .map(|d| d.name.clone())
                        .unwrap_or_default();
                    let action = self.pairing.request_confirmation(
                        addr,
                        super::bt_wire::DeviceKind::Hid,
                        remote,
                        self.pairing_initiated(&addr),
                        value,
                        name.as_bytes(),
                        now_ms(),
                    );
                    self.apply_pairing_action(t, action);
                } else if self.pairing_initiated(&addr) {
                    println!(
                        "[bt] numeric comparison {} for {} (auto-confirm, Just Works, initiated pairing)",
                        value,
                        fmt_addr(&addr)
                    );
                    let _ = t.send_command(&hci_command(HCI_CMD_USER_CONFIRMATION_REPLY, &addr));
                } else {
                    println!("[bt] unsolicited confirmation request from {} — declined", fmt_addr(&addr));
                    let _ = t.send_command(&hci_command(
                        HCI_CMD_USER_CONFIRMATION_NEG_REPLY,
                        &addr,
                    ));
                }
            }
            BtEvent::UserPasskeyRequest { addr } => {
                // Slice A: prompt for the passkey the peer
                // displays, for a pairing we initiated;
                // unsolicited requests are refused inside
                // the prompt logic.
                let name = self
                    .known(&addr)
                    .map(|d| d.name.clone())
                    .unwrap_or_default();
                let initiated = self.pairing_initiated(&addr);
                let action = self.pairing.request_passkey(
                    addr,
                    initiated,
                    name.as_bytes(),
                    now_ms(),
                );
                self.apply_pairing_action(t, action);
            }
            BtEvent::SimplePairingComplete { status, addr } => {
                println!("[bt] SSP complete {} status {}", fmt_addr(&addr), status);
                // Pairing resolved either way: a prompt for
                // this device is moot and must not linger
                // to be confirmed against a later pairing.
                self.pairing.cancel(&addr);
                if status == 0 {
                    if let Some(d) = self.devices.iter_mut().find(|d| d.addr == addr) {
                        d.state = DeviceState::Paired;
                    }
                }
            }
            BtEvent::IoCapabilityResponse { addr, capability } => {
                // Evidence for the HID MITM decision when a
                // confirmation request follows (slice A).
                if let Some(d) = self.devices.iter_mut().find(|d| d.addr == addr) {
                    d.remote_io_cap = Some(capability);
                }
            }
            BtEvent::ConnectionRequest { addr, link_type, .. } => {
                // Accept incoming ACL only from an already
                // paired device (speaker reconnecting);
                // anyone else is rejected, not auto-paired.
                let paired = self
                    .known(&addr)
                    .map(|d| d.link_key.is_some())
                    .unwrap_or(false);
                if paired && link_type == 0x01 {
                    let mut p = addr.to_vec();
                    p.push(0x01); // remain slave
                    let _ = t.send_command(&hci_command(HCI_CMD_ACCEPT_CONNECTION, &p));
                } else {
                    println!("[bt] incoming ACL from unpaired {} — rejected", fmt_addr(&addr));
                    let mut p = addr.to_vec();
                    p.push(0x0E); // reason: security
                    let _ = t.send_command(&hci_command(HCI_CMD_REJECT_CONNECTION, &p));
                }
            }
            _ => {}
        }
    }

    /// Drain pending events for up to timeout_ms total.
    pub fn pump(&mut self, t: &mut dyn Transport, timeout_ms: u64) {
        let mut waited = 0u64;
        // Bounded: an event flood must not keep pump (and
        // therefore disconnect) spinning past its timeout.
        for _ in 0..512 {
            match t.next_event(100) {
                Some(pkt) => {
                    if packet_is_inquiry_result(&pkt) {
                        for (addr, class) in parse_inquiry_results(&pkt) {
                            if let Some(d) = self.device_mut(&addr) {
                                d.class = class;
                                println!("[bt] found {}", d.describe());
                            }
                        }
                    } else if let Ok(ev) = parse_event(&pkt) {
                        self.handle_event(t, ev);
                    }
                }
                None => {
                    self.pairing_tick(t);
                    waited = waited.saturating_add(100);
                    if waited >= timeout_ms {
                        break;
                    }
                }
            }
        }
    }

    /// Reset controller, read BD_ADDR, enable SSP, and set
    /// scan enable to page-scan only (0x02: connectable so a
    /// paired speaker can reconnect, NOT inquiry-discoverable
    /// — the old 0x03 made us discoverable to anyone).
    pub fn init(&mut self, t: &mut dyn Transport) -> Result<(), &'static str> {
        if !t.present() {
            self.status = String::from("no Bluetooth controller (USB dongle not enumerated)");
            return Err("bt: no controller");
        }
        self.command(t, super::HCI_CMD_RESET, &[], 5000)?;
        let params = self.command(t, super::HCI_CMD_READ_BD_ADDR, &[], 5000)?;
        if params.len() < 6 {
            return Err("bt: controller did not report a BD_ADDR");
        }
        self.local_addr = Some(addr_at(&params, 0));
        // SSP and scan-enable are security settings: failure
        // is reported, not silently continued past.
        self.command(t, HCI_CMD_WRITE_SIMPLE_PAIRING_MODE, &[0x01], 2000)?;
        let mut name = alloc::vec![0u8; 248];
        name[..6].copy_from_slice(b"LenaOS");
        let _ = self.command(t, HCI_CMD_WRITE_LOCAL_NAME, &name, 2000);
        // Class: audio/video, loudspeaker-ish source.
        let _ = self.command(t, HCI_CMD_WRITE_CLASS_OF_DEVICE, &[0x14, 0x04, 0x24], 2000);
        self.command(t, HCI_CMD_WRITE_SCAN_ENABLE, &[0x02], 2000)?;
        self.status = format!(
            "controller {} ready",
            self.local_addr.map(|a| fmt_addr(&a)).unwrap_or_default()
        );
        println!("[bt] {}", self.status);
        Ok(())
    }

    /// Inquiry scan (~10 s) + remote names for audio devices.
    pub fn scan(&mut self, t: &mut dyn Transport) -> Result<usize, &'static str> {
        if !t.present() {
            self.status = String::from("no Bluetooth controller — cannot scan");
            return Err("bt: no controller");
        }
        t.send_command(&hci_command(
            HCI_CMD_INQUIRY,
            &[0x33, 0x8B, 0x9E, 8, 0],
        ))?;
        let mut waited = 0u64;
        let mut complete = false;
        for _ in 0..2048 {
            match t.next_event(500) {
                Some(pkt) => {
                    if packet_is_inquiry_result(&pkt) {
                        for (addr, class) in parse_inquiry_results(&pkt) {
                            if let Some(d) = self.device_mut(&addr) {
                                d.class = class;
                                println!("[bt] found {}", d.describe());
                            }
                        }
                    } else if let Ok(ev) = parse_event(&pkt) {
                        match ev {
                            BtEvent::InquiryComplete { status } => {
                                if status != 0 {
                                    return Err("bt: inquiry failed");
                                }
                                complete = true;
                                break;
                            }
                            BtEvent::CommandStatus { opcode, status }
                                if opcode == HCI_CMD_INQUIRY && status != 0 =>
                            {
                                return Err("bt: inquiry refused");
                            }
                            ev => self.handle_event(t, ev),
                        }
                    }
                }
                None => {
                    waited = waited.saturating_add(500);
                    if waited > 15000 {
                        break;
                    }
                }
            }
        }
        if !complete {
            // A timed-out / flooded inquiry is not a
            // successful scan with however many devices
            // happened to answer.
            return Err("bt: inquiry did not complete");
        }
        // Remote names, audio devices only, capped: naming
        // every nearby device is slow and announces us.
        let mut addrs: Vec<BdAddr> = Vec::new();
        for i in 0..self.devices.len() {
            if addrs.len() >= 16 {
                break;
            }
            if self.devices[i].is_audio() {
                addrs.push(self.devices[i].addr);
            }
        }
        for addr in addrs {
            let mut p = addr.to_vec();
            p.extend_from_slice(&[0x01, 0x00, 0x00, 0x00]);
            let _ = t.send_command(&hci_command(HCI_CMD_REMOTE_NAME_REQUEST, &p));
            self.pump(t, 1500);
        }
        self.status = format!("scan done: {} device(s)", self.devices.len());
        Ok(self.devices.len())
    }

    /// ACL connect + authentication (pairing if needed).
    pub fn connect(&mut self, t: &mut dyn Transport, addr: BdAddr) -> Result<u16, &'static str> {
        if !t.present() {
            return Err("bt: no controller");
        }
        if let Some(d) = self.known(&addr) {
            if let Some(h) = d.handle {
                if d.state != DeviceState::Pairing {
                    return Ok(h);
                }
                // ACL up, pairing still in flight (slice A
                // prompt flow): collect what has arrived,
                // then either the pairing settled or the
                // user still owes a decision. Never start a
                // second connection/auth over the first.
                self.pump(t, 2000);
                if self.pairing.is_pending_for(&addr) {
                    return Err("bt: pairing prompt pending - confirm or reject it, then connect again");
                }
                match self.known(&addr) {
                    Some(d) if d.handle == Some(h)
                        && d.state != DeviceState::Pairing =>
                    {
                        return Ok(h);
                    }
                    Some(d) if d.handle.is_some() => {
                        return Err("bt: pairing still in progress");
                    }
                    _ => {}
                }
            }
        }
        match self.device_mut(&addr) {
            Some(d) => d.state = DeviceState::Pairing,
            None => return Err("bt: device table full"),
        }
        let mut p = addr.to_vec();
        p.extend_from_slice(&[0x18, 0xCC]); // packet type DM1/DH1/DM3/DH3/DM5/DH5
        p.push(0x01); // page scan repetition mode R1
        p.push(0x00); // reserved
        p.extend_from_slice(&[0x00, 0x00]); // clock offset unknown
        p.push(0x01); // allow role switch
        t.send_command(&hci_command(HCI_CMD_CREATE_CONNECTION, &p))?;
        let mut waited = 0u64;
        let mut handle = None;
        for _ in 0..512 {
            match t.next_event(500) {
                Some(pkt) => match parse_event(&pkt) {
                    Ok(BtEvent::ConnectionComplete { status, handle: h, addr: a, link_type, .. })
                        if a == addr =>
                    {
                        if status != 0 || link_type != 0x01 {
                            if let Some(d) = self.device_mut(&addr) {
                                d.state = DeviceState::Failed;
                            }
                            return Err("bt: connection failed");
                        }
                        if let Some(d) = self.device_mut(&addr) {
                            d.handle = Some(h);
                        }
                        handle = Some(h);
                        break;
                    }
                    Ok(ev) => self.handle_event(t, ev),
                    Err(_) => {}
                },
                None => {
                    waited = waited.saturating_add(500);
                    if waited > 15000 {
                        break;
                    }
                }
            }
        }
        let handle = match handle {
            Some(h) => h,
            None => {
                if let Some(d) = self.device_mut(&addr) {
                    d.state = DeviceState::Failed;
                }
                return Err("bt: connection timeout");
            }
        };
        // Authenticate, then encrypt. Either failing drops
        // the ACL: continuing unpaired/unencrypted (the old
        // behaviour) silently downgraded every stream.
        if t.send_command(&hci_command(HCI_CMD_AUTH_REQUESTED, &handle.to_le_bytes())).is_err() {
            return Err(self.fail_connect(t, addr, handle, "bt: authentication request failed"));
        }
        let mut waited = 0u64;
        let mut authed = false;
        for _ in 0..512 {
            match t.next_event(500) {
                Some(pkt) => match parse_event(&pkt) {
                    Ok(BtEvent::AuthComplete { status, handle: h }) if h == handle => {
                        authed = status == 0;
                        break;
                    }
                    Ok(ev) => {
                        self.handle_event(t, ev);
                        if self.pairing.is_pending_for(&addr) {
                            // The user must decide, and they
                            // cannot while connect blocks the
                            // main loop: return with the ACL
                            // and prompt intact. pair-confirm
                            // / pair-passkey pumps completion;
                            // connect again afterwards.
                            return Err("bt: pairing prompt pending - confirm or reject it, then connect again");
                        }
                    }
                    Err(_) => {}
                },
                None => {
                    self.pairing_tick(t);
                    waited = waited.saturating_add(500);
                    if waited > 15000 {
                        break;
                    }
                }
            }
        }
        if !authed {
            return Err(self.fail_connect(t, addr, handle, "bt: authentication failed"));
        }
        let mut p = handle.to_le_bytes().to_vec();
        p.push(0x01); // encryption on
        if t.send_command(&hci_command(HCI_CMD_SET_CONNECTION_ENCRYPTION, &p)).is_err() {
            return Err(self.fail_connect(t, addr, handle, "bt: encryption request failed"));
        }
        let mut waited = 0u64;
        let mut encrypted = false;
        for _ in 0..512 {
            match t.next_event(500) {
                Some(pkt) => match parse_event(&pkt) {
                    Ok(BtEvent::EncryptionChange { status, handle: h, enabled })
                        if h == handle =>
                    {
                        encrypted = status == 0 && enabled;
                        break;
                    }
                    Ok(BtEvent::CommandStatus { opcode, status })
                        if opcode == HCI_CMD_SET_CONNECTION_ENCRYPTION && status != 0 =>
                    {
                        break;
                    }
                    Ok(ev) => self.handle_event(t, ev),
                    Err(_) => {}
                },
                None => {
                    waited = waited.saturating_add(500);
                    if waited > 15000 {
                        break;
                    }
                }
            }
        }
        if !encrypted {
            return Err(self.fail_connect(t, addr, handle, "bt: encryption failed"));
        }
        if let Some(d) = self.device_mut(&addr) {
            if d.state == DeviceState::Pairing {
                d.state = DeviceState::Connected;
            }
        }
        Ok(handle)
    }

    /// Drop the ACL and clear channel/device state after a
    /// failed authentication/encryption step; returns the
    /// error to propagate.
    fn fail_connect(
        &mut self,
        t: &mut dyn Transport,
        addr: BdAddr,
        handle: u16,
        msg: &'static str,
    ) -> &'static str {
        let mut p = handle.to_le_bytes().to_vec();
        p.push(0x13);
        let _ = t.send_command(&hci_command(HCI_CMD_DISCONNECT, &p));
        self.channels.retain(|c| c.addr != addr);
        if let Some(d) = self.device_mut(&addr) {
            d.handle = None;
            d.state = if d.link_key.is_some() {
                DeviceState::Paired
            } else {
                DeviceState::Failed
            };
        }
        msg
    }

    fn handle_of(&self, addr: &BdAddr) -> Result<u16, &'static str> {
        self.devices
            .iter()
            .find(|d| &d.addr == addr)
            .and_then(|d| d.handle)
            .ok_or("bt: not connected")
    }

    /// Open an L2CAP channel to a PSM (signalling on CID 1,
    /// then config both ways). Blocking ACL receive.
    pub fn l2cap_connect(
        &mut self,
        t: &mut dyn Transport,
        addr: BdAddr,
        psm: u16,
    ) -> Result<u16, &'static str> {
        if !matches!(psm, PSM_SDP | PSM_AVDTP | PSM_AVRCP | PSM_AVRCP_BROWSING) {
            return Err("bt: unsupported PSM");
        }
        if let Some(ch) = self
            .channels
            .iter()
            .find(|c| c.addr == addr && c.psm == psm && c.configured)
        {
            return Ok(ch.local_cid);
        }
        let handle = self.handle_of(&addr)?;
        // Allocate a CID that is not in use, wrapping through
        // the dynamic range instead of incrementing into the
        // reserved range / colliding after 0xFFFF.
        // Normalise the starting point into the dynamic
        // range first, so the subtraction cannot underflow
        // whatever next_cid holds.
        let start = if self.next_cid < 0x0040 { 0x0040 } else { self.next_cid };
        let mut local_cid = None;
        for i in 0..65472u32 {
            let cand = (0x0040 + ((start as u32 - 0x0040 + i) % 65472)) as u16;
            let mut in_use = false;
            for j in 0..self.channels.len() {
                if self.channels[j].local_cid == cand {
                    in_use = true;
                }
            }
            if !in_use {
                local_cid = Some(cand);
                self.next_cid = if cand == 0xFFFF { 0x0040 } else { cand + 1 };
                break;
            }
        }
        let local_cid = local_cid.ok_or("bt: no free L2CAP CID")?;
        let id = self.sig_id();
        let mut body = Vec::new();
        body.extend_from_slice(&psm.to_le_bytes());
        body.extend_from_slice(&local_cid.to_le_bytes());
        t.acl_send(&l2cap_frame(
            handle,
            CID_SIGNALLING,
            &sig_encode(L2CAP_CONN_REQ, id, &body),
        ))?;
        // Wait for the matching ConnRsp: same identifier, our
        // SCID, on this device's ACL handle. Anything else is
        // ignored within a bounded budget (a pending-result
        // flood used to loop forever).
        let mut remote_cid = None;
        for _ in 0..64 {
            let pkt = t.acl_recv()?;
            let (h, cid, payload) = l2cap_parse(&pkt)?;
            if h != handle || cid != CID_SIGNALLING {
                continue;
            }
            match sig_parse(&payload) {
                Ok(Sig::ConnRsp { id: rid, dcid, scid, result, .. })
                    if rid == id && scid == local_cid =>
                {
                    if result == 0 {
                        remote_cid = Some(dcid);
                        break;
                    } else if result == 1 {
                        continue;
                    } else {
                        return Err("bt: L2CAP connection refused");
                    }
                }
                Ok(Sig::ConfigReq { id: rid, dcid, .. }) if dcid == local_cid => {
                    let mut b = Vec::new();
                    b.extend_from_slice(&dcid.to_le_bytes());
                    b.extend_from_slice(&0u16.to_le_bytes());
                    b.extend_from_slice(&0u16.to_le_bytes());
                    t.acl_send(&l2cap_frame(
                        handle,
                        CID_SIGNALLING,
                        &sig_encode(L2CAP_CONFIG_RSP, rid, &b),
                    ))?;
                }
                _ => {}
            }
        }
        let remote_cid = remote_cid.ok_or("bt: L2CAP connection not answered")?;
        let cfg_id = self.sig_id();
        t.acl_send(&l2cap_frame(
            handle,
            CID_SIGNALLING,
            &sig_encode(L2CAP_CONFIG_REQ, cfg_id, &config_req_body(remote_cid, 672)),
        ))?;
        let mut got_rsp = false;
        let mut got_req = false;
        for _ in 0..64 {
            if got_rsp && got_req {
                break;
            }
            let pkt = t.acl_recv()?;
            let (h, cid, payload) = l2cap_parse(&pkt)?;
            if h != handle || cid != CID_SIGNALLING {
                continue;
            }
            match sig_parse(&payload) {
                // ConfigRsp SCID names the responder's
                // endpoint: our peer's remote CID.
                Ok(Sig::ConfigRsp { id: rid, scid, result })
                    if rid == cfg_id && scid == remote_cid =>
                {
                    if result != 0 {
                        return Err("bt: L2CAP config refused");
                    }
                    got_rsp = true;
                }
                Ok(Sig::ConfigReq { id: rid, dcid, .. }) if dcid == local_cid => {
                    let mut b = Vec::new();
                    b.extend_from_slice(&dcid.to_le_bytes());
                    b.extend_from_slice(&0u16.to_le_bytes());
                    b.extend_from_slice(&0u16.to_le_bytes());
                    t.acl_send(&l2cap_frame(
                        handle,
                        CID_SIGNALLING,
                        &sig_encode(L2CAP_CONFIG_RSP, rid, &b),
                    ))?;
                    got_req = true;
                }
                _ => {}
            }
        }
        if !(got_rsp && got_req) {
            // Proceeding "configured" after N unrelated
            // packets (the old behaviour) sent media on a
            // channel the peer never agreed to.
            return Err("bt: L2CAP configuration incomplete");
        }
        self.channels.push(Channel {
            addr,
            handle,
            psm,
            local_cid,
            remote_cid,
            configured: true,
        });
        println!(
            "[bt] L2CAP PSM 0x{:04x} local CID 0x{:04x} remote CID 0x{:04x}",
            psm, local_cid, remote_cid
        );
        Ok(local_cid)
    }

    fn channel(&self, addr: BdAddr, psm: u16) -> Result<Channel, &'static str> {
        self.channels
            .iter()
            .find(|c| c.addr == addr && c.psm == psm && c.configured)
            .copied()
            .ok_or("bt: L2CAP channel not open")
    }

    /// Send on a channel and read one response packet on it
    /// (skipping signalling, answering config requests for
    /// our own channels). Packets on another device's ACL
    /// handle are never accepted as this channel's response.
    fn channel_request(
        &mut self,
        t: &mut dyn Transport,
        addr: BdAddr,
        psm: u16,
        payload: &[u8],
    ) -> Result<Vec<u8>, &'static str> {
        if payload.len() > 672 {
            return Err("bt: channel payload past MTU");
        }
        let handle = self.handle_of(&addr)?;
        let ch = self.channel(addr, psm)?;
        if ch.handle != handle {
            return Err("bt: stale L2CAP channel");
        }
        t.acl_send(&l2cap_frame(handle, ch.remote_cid, payload))?;
        for _ in 0..16 {
            let pkt = t.acl_recv()?;
            let (h, cid, data) = l2cap_parse(&pkt)?;
            if h != handle {
                continue;
            }
            if cid == ch.local_cid {
                return Ok(data);
            }
            if cid == CID_SIGNALLING {
                if let Ok(Sig::ConfigReq { id, dcid, .. }) = sig_parse(&data) {
                    if self
                        .channels
                        .iter()
                        .any(|c| c.addr == addr && c.local_cid == dcid)
                    {
                        let mut b = Vec::new();
                        b.extend_from_slice(&dcid.to_le_bytes());
                        b.extend_from_slice(&0u16.to_le_bytes());
                        b.extend_from_slice(&0u16.to_le_bytes());
                        t.acl_send(&l2cap_frame(
                            handle,
                            CID_SIGNALLING,
                            &sig_encode(L2CAP_CONFIG_RSP, id, &b),
                        ))?;
                    }
                }
            }
        }
        Err("bt: no response on channel")
    }

    /// SDP: confirm the device is an A2DP sink.
    pub fn sdp_audio_sink(
        &mut self,
        t: &mut dyn Transport,
        addr: BdAddr,
    ) -> Result<SdpInfo, &'static str> {
        self.l2cap_connect(t, addr, PSM_SDP)?;
        let tid = self.transaction() as u16 | 0x100;
        let resp = self.channel_request(t, addr, PSM_SDP, &sdp_search_audio_sink(tid))?;
        if resp.len() < 5 || u16::from_be_bytes([resp[1], resp[2]]) != tid {
            return Err("bt: SDP response transaction mismatch");
        }
        let info = sdp_parse_response(&resp)?;
        println!(
            "[bt] SDP {} audio_sink={} avrcp_target={} psms={:04x?}",
            fmt_addr(&addr),
            info.has_audio_sink,
            info.has_avrcp_target,
            info.psms
        );
        if info.has_audio_sink {
            if let Some(d) = self.device_mut(&addr) {
                d.has_audio_sink = true;
            }
        }
        Ok(info)
    }

    /// AVDTP: discover sink endpoint, get SBC caps, set
    /// configuration, open, start. Ready to stream after.
    /// One AVDTP request/response exchange with matching:
    /// the reply must be a response (not a command echo),
    /// carry our transaction label and the signal we sent,
    /// and not be a (general) reject.
    fn avdtp_request(
        &mut self,
        t: &mut dyn Transport,
        addr: BdAddr,
        signal: u8,
        body: &[u8],
    ) -> Result<AvdtpMsg, &'static str> {
        let tr = self.transaction();
        let resp = self.channel_request(t, addr, PSM_AVDTP, &avdtp_encode(tr, false, signal, body))?;
        let msg = avdtp_parse(&resp)?;
        if !msg.is_response || msg.transaction != tr || msg.signal != signal {
            return Err("bt: AVDTP response mismatch");
        }
        if msg.is_reject {
            return Err("bt: AVDTP request rejected");
        }
        Ok(msg)
    }

    pub fn avdtp_open_stream(
        &mut self,
        t: &mut dyn Transport,
        addr: BdAddr,
    ) -> Result<super::sbc::SbcConfig, &'static str> {
        if self.streaming {
            if self.stream_addr == Some(addr) {
                if let Some(c) = self.stream_config {
                    return Ok(c);
                }
            }
            return Err("bt: already streaming to another device");
        }
        self.l2cap_connect(t, addr, PSM_AVDTP)?;
        let msg = self.avdtp_request(t, addr, AVDTP_DISCOVER, &[])?;
        let endpoints = avdtp_parse_discover(&msg.body);
        let (acp_seid, _, _) = endpoints
            .iter()
            .find(|(_, is_sink, media)| *is_sink && *media == 0)
            .copied()
            .ok_or("bt: no A2DP sink endpoint")?;
        let msg = self.avdtp_request(
            t,
            addr,
            AVDTP_GET_ALL_CAPABILITIES,
            &[(acp_seid & 0x3F) << 2],
        )?;
        let caps = avdtp_parse_sbc_caps(&msg.body)
            .ok_or("bt: sink has no SBC capability")?;
        let config = caps
            .negotiate()
            .ok_or("bt: no common SBC configuration")?;
        println!(
            "[bt] AVDTP sink SEID {} negotiated {} Hz {:?} bitpool {}",
            acp_seid, config.sample_rate, config.channels, config.bitpool
        );
        self.avdtp_request(
            t,
            addr,
            AVDTP_SET_CONFIGURATION,
            &avdtp_set_config_body(acp_seid, 1, &SbcCaps::from_config(&config)),
        )?;
        self.avdtp_request(t, addr, AVDTP_OPEN, &[(acp_seid & 0x3F) << 2])?;
        self.open_media_channel(t, addr)?;
        self.avdtp_request(t, addr, AVDTP_START, &[(acp_seid & 0x3F) << 2])?;
        self.stream_config = Some(config);
        self.encoder = Some(super::sbc::SbcEncoder::new(config));
        self.streaming = true;
        self.stream_addr = Some(addr);
        self.acp_seid = Some(acp_seid);
        if let Some(d) = self.device_mut(&addr) {
            d.state = DeviceState::Streaming;
        }
        self.status = format!(
            "streaming SBC {} Hz to {}",
            config.sample_rate,
            fmt_addr(&addr)
        );
        println!("[bt] {}", self.status);
        Ok(config)
    }

    fn open_media_channel(
        &mut self,
        t: &mut dyn Transport,
        addr: BdAddr,
    ) -> Result<(), &'static str> {
        // Second L2CAP channel to PSM_AVDTP for media, stored
        // under a distinct key (PSM | 0x8000) for this device.
        // Failure is an error: media must not silently fall
        // back onto the signalling channel.
        let saved: Vec<Channel> = self
            .channels
            .iter()
            .filter(|c| c.addr == addr && c.psm == PSM_AVDTP)
            .copied()
            .collect();
        self.channels
            .retain(|c| !(c.addr == addr && c.psm == PSM_AVDTP));
        let r = self.l2cap_connect(t, addr, PSM_AVDTP);
        match r {
            Ok(_) => {
                for c in self.channels.iter_mut() {
                    if c.addr == addr && c.psm == PSM_AVDTP {
                        c.psm = PSM_AVDTP | 0x8000;
                    }
                }
                self.channels.extend(saved);
                Ok(())
            }
            Err(e) => {
                self.channels
                    .retain(|c| !(c.addr == addr && c.psm == PSM_AVDTP));
                self.channels.extend(saved);
                Err(e)
            }
        }
    }

    /// Encode interleaved i16 PCM (at the negotiated rate)
    /// to SBC and send as A2DP media packets. Returns frames
    /// sent. Caller paces in real time.
    pub fn stream_pcm(
        &mut self,
        t: &mut dyn Transport,
        addr: BdAddr,
        pcm: &[i16],
    ) -> Result<usize, &'static str> {
        // Only while actually streaming to this device: after
        // suspend/disconnect the config and encoder linger,
        // and media must not flow on a suspended stream.
        if !self.streaming || self.stream_addr != Some(addr) {
            return Err("bt: stream not open");
        }
        let config = self.stream_config.ok_or("bt: stream not open")?;
        let handle = self.handle_of(&addr)?;
        let ch = self.channel(addr, PSM_AVDTP | 0x8000)?;
        if ch.handle != handle {
            return Err("bt: stale L2CAP channel");
        }
        let frame_len = config.frame_length();
        if frame_len == 0 {
            return Err("bt: bad SBC frame length");
        }
        let enc = self.encoder.as_mut().ok_or("bt: no encoder")?;
        let frames = enc.encode(pcm);
        if frames.is_empty() {
            return Ok(0);
        }
        if frames.len() % frame_len != 0 {
            // A partial trailing frame would be sent as
            // malformed SBC; refuse the whole batch.
            return Err("bt: encoder produced a partial frame");
        }
        let mut sent = 0usize;
        for chunk in frames.chunks(frame_len.saturating_mul(5)) {
            let count = (chunk.len() / frame_len).min(5) as u8;
            let pkt = a2dp_media_packet(
                self.media_seq,
                self.media_timestamp,
                0x4C454E41, // "LENA"
                chunk,
                count,
            );
            t.acl_send(&l2cap_frame(handle, ch.remote_cid, &pkt))?;
            self.media_seq = self.media_seq.wrapping_add(1);
            self.media_timestamp = self
                .media_timestamp
                .wrapping_add((count as u32).wrapping_mul(config.samples_per_frame().min(65025) as u32));
            self.packets_sent = self.packets_sent.saturating_add(1);
            sent = sent.saturating_add(count as usize);
        }
        self.frames_sent = self.frames_sent.saturating_add(sent as u64);
        Ok(sent)
    }

    pub fn suspend(&mut self, t: &mut dyn Transport, addr: BdAddr) -> Result<(), &'static str> {
        if !self.streaming || self.stream_addr != Some(addr) {
            return Err("bt: not streaming to this device");
        }
        // Suspend addresses the sink's ACP SEID (learned at
        // Discover), not our local INT SEID.
        let acp_seid = self.acp_seid.ok_or("bt: no stream endpoint")?;
        self.avdtp_request(t, addr, AVDTP_SUSPEND, &[(acp_seid & 0x3F) << 2])?;
        self.streaming = false;
        if let Some(d) = self.device_mut(&addr) {
            if d.state == DeviceState::Streaming {
                d.state = DeviceState::Connected;
            }
        }
        Ok(())
    }

    /// AVRCP pass-through (play/pause/next/...). Opens the
    /// AVRCP channel on first use. A rejected or mismatched
    /// response is an error, not a logged success.
    pub fn avrcp(
        &mut self,
        t: &mut dyn Transport,
        addr: BdAddr,
        op: u8,
    ) -> Result<(), &'static str> {
        if !matches!(
            op,
            AVRCP_PLAY
                | AVRCP_PAUSE
                | AVRCP_STOP
                | AVRCP_NEXT
                | AVRCP_PREVIOUS
                | AVRCP_VOLUME_UP
                | AVRCP_VOLUME_DOWN
        ) {
            return Err("bt: unsupported AVRCP operation");
        }
        self.l2cap_connect(t, addr, PSM_AVRCP)?;
        for pressed in [true, false] {
            let tr = self.transaction();
            let resp = self.channel_request(
                t,
                addr,
                PSM_AVRCP,
                &avrcp_passthrough(tr, op, pressed),
            )?;
            let r = avrcp_parse_response(&resp)?;
            if r.transaction != tr || r.op != op || r.pressed != pressed {
                return Err("bt: AVRCP response mismatch");
            }
            // 0x09 accepted, 0x0C implemented/stable.
            if r.ctype != 0x09 && r.ctype != 0x0C {
                return Err("bt: AVRCP command rejected");
            }
            println!(
                "[bt] AVRCP op 0x{:02x} {} ctype 0x{:x}",
                r.op,
                if r.pressed { "press" } else { "release" },
                r.ctype
            );
        }
        Ok(())
    }

    pub fn disconnect(
        &mut self,
        t: &mut dyn Transport,
        addr: BdAddr,
    ) -> Result<(), &'static str> {
        let handle = self.handle_of(&addr)?;
        let mut p = handle.to_le_bytes().to_vec();
        p.push(0x13); // remote user terminated
        t.send_command(&hci_command(HCI_CMD_DISCONNECT, &p))?;
        self.pump(t, 2000);
        // Clear local state whether or not the disconnection
        // event arrived: channels/stream must not outlive
        // the ACL they belong to.
        self.channels.retain(|c| c.addr != addr);
        if self.stream_addr == Some(addr) {
            self.streaming = false;
            self.stream_addr = None;
            self.acp_seid = None;
            self.stream_config = None;
            self.encoder = None;
        }
        if let Some(d) = self.devices.iter_mut().find(|d| d.addr == addr) {
            d.handle = None;
            d.state = if d.link_key.is_some() {
                DeviceState::Paired
            } else {
                DeviceState::Discovered
            };
        }
        Ok(())
    }

    pub fn status_line(&self, present: bool) -> String {
        // A pending pairing decision outranks routine
        // status: Settings truncates this line, and the
        // digits the user must compare are at its start.
        if let Some(line) = self.pairing_prompt_line() {
            return line;
        }
        format!(
            "controller={} local={} devices={} streaming={} packets={} status={}",
            if present { "present" } else { "absent" },
            self.local_addr.map(|a| fmt_addr(&a)).unwrap_or_else(|| "-".into()),
            self.devices.len(),
            self.streaming,
            self.packets_sent,
            self.status
        )
    }
}

impl Default for BtStack {
    fn default() -> Self {
        Self::new()
    }
}

fn packet_is_inquiry_result(pkt: &[u8]) -> bool {
    pkt.len() >= 2
        && pkt[0] == 0x04
        && (pkt[1] == HCI_EVT_INQUIRY_RESULT || pkt[1] == HCI_EVT_EXTENDED_INQUIRY_RESULT)
}

// ============================ global state ============================

pub static STACK: Mutex<Option<BtStack>> = Mutex::new(None);

pub fn with_stack<R>(f: impl FnOnce(&mut BtStack) -> R) -> R {
    let mut guard = STACK.lock();
    let stack = guard.get_or_insert_with(BtStack::new);
    f(stack)
}

// ============================ fixtures ============================

/// Scripted fake controller + A2DP sink. Verifies the full
/// sequence (init, scan, pair, SDP, AVDTP, media, AVRCP)
/// at packet level. This is NOT over-air verification: no
/// radio, no real speaker. QEMU has no BT dongle model.
pub struct FakePeer {
    events: Vec<Vec<u8>>,
    acl_in: Vec<Vec<u8>>,
    pub media_packets: usize,
    pub media_frames: usize,
    pub media_sbc_sync_ok: bool,
    next_remote_cid: u16,
    peer_addr: BdAddr,
    // (remote_cid, local_cid, psm, is_media) per channel, so
    // the fixture works whatever order channels open in.
    chans: Vec<(u16, u16, u16, bool)>,
    /// HCI opcodes sent to the fake controller, in order
    /// (pairing-prompt selftest asserts no reply is sent
    /// before the user decides).
    pub sent_opcodes: Vec<u16>,
}

impl FakePeer {
    pub fn new() -> Self {
        Self {
            events: Vec::new(),
            acl_in: Vec::new(),
            media_packets: 0,
            media_frames: 0,
            media_sbc_sync_ok: true,
            next_remote_cid: 0x0050,
            peer_addr: [0x66, 0x55, 0x44, 0x33, 0x22, 0x11],
            chans: Vec::new(),
            sent_opcodes: Vec::new(),
        }
    }
    fn event(&mut self, code: u8, params: &[u8]) {
        let params = &params[..params.len().min(255)];
        let mut p = alloc::vec![0x04, code, params.len() as u8];
        p.extend_from_slice(params);
        self.events.push(p);
    }
    fn cmd_complete(&mut self, opcode: u16, extra: &[u8]) {
        let mut p = alloc::vec![0x01];
        p.extend_from_slice(&opcode.to_le_bytes());
        p.push(0x00);
        p.extend_from_slice(extra);
        self.event(0x0E, &p);
    }
    fn acl(&mut self, cid: u16, payload: &[u8]) {
        self.acl_in.push(l2cap_frame(0x0040, cid, payload));
    }
}

impl Default for FakePeer {
    fn default() -> Self {
        Self::new()
    }
}

impl Transport for FakePeer {
    fn present(&self) -> bool {
        true
    }
    fn send_command(&mut self, h4: &[u8]) -> Result<(), &'static str> {
        if h4.len() < 4 || h4[0] != 0x01 {
            return Err("fake: bad command");
        }
        let opcode = u16::from_le_bytes([h4[1], h4[2]]);
        self.sent_opcodes.push(opcode);
        match opcode {
            super::HCI_CMD_READ_BD_ADDR => {
                self.cmd_complete(opcode, &[0x01, 0x02, 0x03, 0x04, 0x05, 0x06])
            }
            HCI_CMD_INQUIRY => {
                // One audio device: class 0x240414 (audio/video,
                // loudspeaker), then inquiry complete.
                let mut p = alloc::vec![0x01];
                p.extend_from_slice(&self.peer_addr);
                p.extend_from_slice(&[0x01, 0x00, 0x00]); // pscan + reserved
                p.extend_from_slice(&[0x14, 0x04, 0x24]); // class LE
                p.extend_from_slice(&[0x00, 0x00]); // clock offset
                self.event(HCI_EVT_INQUIRY_RESULT, &p);
                self.event(HCI_EVT_INQUIRY_COMPLETE, &[0x00]);
            }
            HCI_CMD_REMOTE_NAME_REQUEST => {
                let mut p = alloc::vec![0x00];
                p.extend_from_slice(&self.peer_addr);
                let mut name = alloc::vec![0u8; 248];
                name[..12].copy_from_slice(b"Test Speaker");
                p.extend_from_slice(&name);
                self.event(HCI_EVT_REMOTE_NAME_COMPLETE, &p);
            }
            HCI_CMD_CREATE_CONNECTION => {
                let mut p = alloc::vec![0x00, 0x40, 0x00];
                p.extend_from_slice(&self.peer_addr);
                p.extend_from_slice(&[0x01, 0x00]); // ACL, encryption off
                self.event(HCI_EVT_CONNECTION_COMPLETE, &p);
            }
            HCI_CMD_AUTH_REQUESTED => {
                let peer = self.peer_addr;
                self.event(HCI_EVT_IO_CAPABILITY_REQUEST, &peer);
                let mut p = self.peer_addr.to_vec();
                p.extend_from_slice(&123456u32.to_le_bytes());
                self.event(HCI_EVT_USER_CONFIRMATION_REQUEST, &p);
                let mut p = self.peer_addr.to_vec();
                p.extend_from_slice(&[0xAB; 16]);
                p.push(0x04); // authenticated combination key
                self.event(HCI_EVT_LINK_KEY_NOTIFICATION, &p);
                self.event(HCI_EVT_SIMPLE_PAIRING_COMPLETE, &{
                    let mut q = alloc::vec![0x00];
                    q.extend_from_slice(&self.peer_addr);
                    q
                });
                self.event(HCI_EVT_AUTH_COMPLETE, &[0x00, 0x40, 0x00]);
            }
            HCI_CMD_DISCONNECT => {
                self.event(HCI_EVT_DISCONNECTION_COMPLETE, &[0x00, 0x40, 0x00, 0x13]);
            }
            HCI_CMD_SET_CONNECTION_ENCRYPTION => {
                self.event(HCI_EVT_COMMAND_STATUS, &[0x00, 0x01, 0x13, 0x04]);
                self.event(HCI_EVT_ENCRYPTION_CHANGE, &[0x00, 0x40, 0x00, 0x01]);
            }
            _ => self.cmd_complete(opcode, &[]),
        }
        Ok(())
    }
    fn next_event(&mut self, _timeout_ms: u64) -> Option<Vec<u8>> {
        if self.events.is_empty() {
            None
        } else {
            Some(self.events.remove(0))
        }
    }
    fn acl_send(&mut self, h4: &[u8]) -> Result<(), &'static str> {
        let (_h, cid, payload) = l2cap_parse(h4)?;
        if cid == CID_SIGNALLING {
            match sig_parse(&payload)? {
                Sig::ConnReq { id, psm, scid } => {
                    let dcid = self.next_remote_cid;
                    let media = psm == PSM_AVDTP
                        && self.chans.iter().any(|c| c.2 == PSM_AVDTP);
                    self.chans.push((dcid, scid, psm, media));
                    self.next_remote_cid = if dcid == 0xFFFF { 0x0050 } else { dcid + 1 };
                    let mut b = Vec::new();
                    b.extend_from_slice(&dcid.to_le_bytes());
                    b.extend_from_slice(&scid.to_le_bytes());
                    b.extend_from_slice(&0u16.to_le_bytes()); // success
                    b.extend_from_slice(&0u16.to_le_bytes());
                    self.acl(CID_SIGNALLING, &sig_encode(L2CAP_CONN_RSP, id, &b));
                    // Peer config request on our local CID.
                    self.acl(
                        CID_SIGNALLING,
                        &sig_encode(L2CAP_CONFIG_REQ, 0x40, &config_req_body(scid, 672)),
                    );
                }
                Sig::ConfigReq { id, dcid, .. } => {
                    let mut b = Vec::new();
                    b.extend_from_slice(&dcid.to_le_bytes());
                    b.extend_from_slice(&0u16.to_le_bytes());
                    b.extend_from_slice(&0u16.to_le_bytes());
                    self.acl(CID_SIGNALLING, &sig_encode(L2CAP_CONFIG_RSP, id, &b));
                }
                _ => {}
            }
            return Ok(());
        }
        // Channel payloads by the PSM the channel was opened
        // to (second AVDTP channel = media). An unexpected
        // CID is an error, not a subtraction underflow.
        let mut found = None;
        for i in 0..self.chans.len() {
            if self.chans[i].0 == cid {
                found = Some(self.chans[i]);
                break;
            }
        }
        let Some((_, local_cid, psm, media)) = found else {
            return Err("fake: unexpected CID");
        };
        if psm == PSM_SDP {
                // SDP response with Audio Sink + AVRCP target.
                fn seq(items: &[u8]) -> Vec<u8> {
                    let mut v = alloc::vec![0x35, items.len().min(255) as u8];
                    v.extend_from_slice(items);
                    v
                }
                fn uuid(u: u16) -> Vec<u8> {
                    let mut v = alloc::vec![0x19];
                    v.extend_from_slice(&u.to_be_bytes());
                    v
                }
                fn u16e(u: u16) -> Vec<u8> {
                    let mut v = alloc::vec![0x09];
                    v.extend_from_slice(&u.to_be_bytes());
                    v
                }
                let mut attrs = Vec::new();
                let mut class_list = uuid(UUID_AUDIO_SINK);
                class_list.extend_from_slice(&uuid(UUID_AVRCP_TARGET));
                attrs.extend_from_slice(&u16e(0x0001));
                attrs.extend_from_slice(&seq(&class_list));
                let mut proto = seq(&{
                    let mut v = uuid(UUID_L2CAP);
                    v.extend_from_slice(&u16e(PSM_AVDTP));
                    v
                });
                proto.extend_from_slice(&seq(&{
                    let mut v = uuid(UUID_AVDTP);
                    v.extend_from_slice(&u16e(0x0103));
                    v
                }));
                attrs.extend_from_slice(&u16e(0x0004));
                attrs.extend_from_slice(&seq(&proto));
                let attr_list = seq(&attrs);
                let mut resp = alloc::vec![0x07];
                // Echo the request transaction id.
                let tid = if payload.len() >= 3 {
                    u16::from_be_bytes([payload[1], payload[2]])
                } else {
                    0x0100
                };
                resp.extend_from_slice(&tid.to_be_bytes());
                let mut params = Vec::new();
                params.extend_from_slice(&(attr_list.len().min(65535) as u16).to_be_bytes());
                params.extend_from_slice(&attr_list);
                params.push(0x00); // continuation
                resp.extend_from_slice(&(params.len().min(65535) as u16).to_be_bytes());
                resp.extend_from_slice(&params);
                self.acl(local_cid, &resp);
        } else if psm == PSM_AVDTP && !media {
                let msg = avdtp_parse(&payload)?;
                let body: Vec<u8> = match msg.signal {
                    AVDTP_DISCOVER => alloc::vec![0x04, 0x08, 0x08, 0x00],
                    AVDTP_GET_ALL_CAPABILITIES | AVDTP_GET_CAPABILITIES => {
                        let caps = SbcCaps {
                            freq_mask: 0x3,
                            channel_mask: 0xA,
                            block_mask: 0x1,
                            subband_mask: 0x1,
                            alloc_mask: 0x3,
                            min_bitpool: 2,
                            max_bitpool: 53,
                        };
                        let mut b = alloc::vec![0x01, 0x00, 0x07, 0x06, 0x00, 0x00];
                        b.extend_from_slice(&caps.encode());
                        b
                    }
                    _ => Vec::new(),
                };
                self.acl(
                    local_cid,
                    &avdtp_encode(msg.transaction, true, msg.signal, &body),
                );
        } else if psm == PSM_AVDTP && media {
                // Media packet: validate RTP + SBC sync bytes.
                self.media_packets = self.media_packets.saturating_add(1);
                if payload.len() < 14 || payload[0] != 0x80 || payload[13] != 0x9C {
                    self.media_sbc_sync_ok = false;
                } else {
                    self.media_frames = self.media_frames.saturating_add((payload[12] & 0x0F) as usize);
                }
        } else if psm == PSM_AVRCP {
                if payload.len() < 8 {
                    return Err("fake: short AVRCP packet");
                }
                // AVRCP response: accepted.
                let mut resp = payload.clone();
                resp[0] |= 0x02; // C/R = response
                resp[3] = 0x09; // ctype accepted
                self.acl(local_cid, &resp);
        }
        Ok(())
    }
    fn acl_recv(&mut self) -> Result<Vec<u8>, &'static str> {
        if self.acl_in.is_empty() {
            Err("fake: no ACL packet queued")
        } else {
            Ok(self.acl_in.remove(0))
        }
    }
}

struct NoController;
impl Transport for NoController {
    fn present(&self) -> bool {
        false
    }
    fn send_command(&mut self, _h4: &[u8]) -> Result<(), &'static str> {
        Err("bt: no controller")
    }
    fn next_event(&mut self, _t: u64) -> Option<Vec<u8>> {
        None
    }
    fn acl_send(&mut self, _h4: &[u8]) -> Result<(), &'static str> {
        Err("bt: no controller")
    }
    fn acl_recv(&mut self) -> Result<Vec<u8>, &'static str> {
        Err("bt: no controller")
    }
}

fn check(pass: &mut u32, fail: &mut u32, name: &str, ok: bool) {
    if ok {
        *pass = pass.saturating_add(1);
        println!("[bluetooth] PASS {}", name);
    } else {
        *fail = fail.saturating_add(1);
        println!("[bluetooth] FAIL {}", name);
    }
}

/// In-guest Bluetooth self-test (serial `bluetooth test`).
/// Prints PASS/FAIL lines; returns (pass, fail).
pub fn selftest() -> (u32, u32) {
    let mut pass = 0u32;
    let mut fail = 0u32;

    // Address round-trip.
    let a = parse_addr("11:22:33:44:55:66").unwrap();
    check(&mut pass, &mut fail, "bdaddr parse/fmt", fmt_addr(&a) == "11:22:33:44:55:66");
    check(
        &mut pass, &mut fail,
        "bdaddr strict form",
        parse_addr("1:2:3:4:5:6").is_none() && parse_addr("+1:22:33:44:55:66").is_none(),
    );
    check(
        &mut pass, &mut fail,
        "sbc negotiate min>max refused",
        SbcCaps { min_bitpool: 60, max_bitpool: 53, ..SbcCaps::ours() }
            .negotiate()
            .is_none(),
    );
    check(
        &mut pass, &mut fail,
        "avdtp general reject",
        avdtp_parse(&[0x51, AVDTP_DISCOVER, 0x31])
            .map(|m| m.is_reject)
            .unwrap_or(false),
    );

    // H4 parser: split feeds + garbage resync.
    let mut h4 = H4Parser::new();
    let pkt = hci_command(super::HCI_CMD_RESET, &[]);
    let mut got = h4.feed(&[0xFF, 0x00]);
    // get, not slicing: hci_command has no length
    // contract for the index goals to use (the packet
    // is 4 bytes; a short one now fails the check
    // below honestly instead of panicking).
    got.extend(h4.feed(pkt.get(..2).unwrap_or(&[])));
    got.extend(h4.feed(pkt.get(2..).unwrap_or(&[])));
    check(&mut pass, &mut fail, "h4 parser split+resync", got.len() == 1 && got.first() == Some(&pkt));
    let evt = alloc::vec![0x04, 0x0E, 0x04, 0x01, 0x03, 0x0C, 0x00];
    let got = h4.feed(&evt);
    check(
        &mut pass, &mut fail,
        "h4 event parse",
        got.len() == 1
            && matches!(
                got.first().map(|g| parse_event(g)),
                Some(Ok(BtEvent::CommandComplete { opcode: 0x0C03, status: 0, .. }))
            ),
    );

    // L2CAP signalling round-trip.
    let sig = sig_encode(L2CAP_CONN_REQ, 7, &[0x19, 0x00, 0x40, 0x00]);
    check(
        &mut pass, &mut fail,
        "l2cap sig round-trip",
        sig_parse(&sig)
            == Ok(Sig::ConnReq { id: 7, psm: PSM_AVDTP, scid: 0x40 }),
    );

    // SDP request shape + response parse via fake peer below;
    // caps negotiation here.
    let req = sdp_search_audio_sink(0x101);
    check(&mut pass, &mut fail, "sdp request shape", req.first() == Some(&0x06) && req.len() == 24);
    let caps = SbcCaps::decode(&[0x3A, 0x17, 2, 53]).unwrap();
    let cfg = caps.negotiate().unwrap();
    check(
        &mut pass, &mut fail,
        "sbc caps negotiate 48k stereo bp49",
        cfg.sample_rate == 48000 && cfg.bitpool == 49,
    );
    check(
        &mut pass, &mut fail,
        "sbc caps encode round-trip",
        SbcCaps::decode(&caps.encode()) == Some(caps),
    );

    // Media packet header.
    let pkt = a2dp_media_packet(5, 1024, 0x4C454E41, &[0x9C, 0xF9], 1);
    check(
        &mut pass, &mut fail,
        "a2dp media packet header",
        pkt.first() == Some(&0x80) && pkt.get(12) == Some(&1) && pkt.get(13) == Some(&0x9C),
    );

    // AVRCP encode/parse.
    let cmd = avrcp_passthrough(3, AVRCP_PLAY, true);
    let mut resp = cmd.clone();
    resp[0] |= 0x02;
    resp[3] = 0x09;
    check(
        &mut pass, &mut fail,
        "avrcp passthrough round-trip",
        matches!(avrcp_parse_response(&resp), Ok(r) if r.op == AVRCP_PLAY && r.pressed),
    );

    // No controller: honest failure, no fake success.
    let mut stack = BtStack::new();
    let mut none = NoController;
    check(&mut pass, &mut fail, "no-controller init fails", stack.init(&mut none).is_err());
    check(&mut pass, &mut fail, "no-controller scan fails", stack.scan(&mut none).is_err());

    // Full fake-peer sequence.
    let mut peer = FakePeer::new();
    let mut stack = BtStack::new();
    let addr = peer.peer_addr;
    check(&mut pass, &mut fail, "fake init", stack.init(&mut peer).is_ok());
    check(
        &mut pass, &mut fail,
        "fake local addr",
        match stack.local_addr { Some(a) => fmt_addr(&a) == "06:05:04:03:02:01", None => false },
    );
    check(&mut pass, &mut fail, "fake scan finds speaker", stack.scan(&mut peer) == Ok(1));
    check(
        &mut pass, &mut fail,
        "fake scan name+audio class",
        match stack.devices.first() { Some(d) => d.name == "Test Speaker" && d.is_audio(), None => false },
    );
    check(&mut pass, &mut fail, "fake connect+pair", stack.connect(&mut peer, addr).is_ok());
    check(
        &mut pass, &mut fail,
        "fake paired state",
        match stack.devices.first() { Some(d) => d.link_key.is_some(), None => false },
    );
    let sdp = stack.sdp_audio_sink(&mut peer, addr);
    check(
        &mut pass, &mut fail,
        "fake sdp audio sink",
        matches!(&sdp, Ok(i) if i.has_audio_sink && i.has_avrcp_target && i.psms.contains(&PSM_AVDTP)),
    );
    let cfg = stack.avdtp_open_stream(&mut peer, addr);
    check(
        &mut pass, &mut fail,
        "fake avdtp open/start",
        matches!(&cfg, Ok(c) if c.sample_rate == 48000) && stack.streaming,
    );
    // Stream 0.1 s of stereo PCM (silence + ramp).
    let mut pcm = alloc::vec![0i16; 4800 * 2];
    for i in 0..4800 {
        let v = ((i * 37) % 2000) as i16 - 1000;
        if let Some(s) = pcm.get_mut(i * 2) { *s = v; }
        if let Some(s) = pcm.get_mut(i * 2 + 1) { *s = v; }
    }
    let sent = stack.stream_pcm(&mut peer, addr, &pcm);
    check(
        &mut pass, &mut fail,
        "fake media packets sent",
        matches!(sent, Ok(n) if n >= 30) && peer.media_packets > 0 && peer.media_sbc_sync_ok,
    );
    check(
        &mut pass, &mut fail,
        "fake avrcp play",
        stack.avrcp(&mut peer, addr, AVRCP_PLAY).is_ok(),
    );
    check(&mut pass, &mut fail, "fake suspend", stack.suspend(&mut peer, addr).is_ok());
    check(&mut pass, &mut fail, "fake disconnect", stack.disconnect(&mut peer, addr).is_ok());

    // HID pairing prompt (slice A): no HCI reply before
    // the user decides; confirm/reject/passkey each send
    // exactly their reply; unsolicited HID is refused.
    {
        let kb: BdAddr = [0x11, 0x22, 0x33, 0x44, 0x55, 0x66];
        let mut peer = FakePeer::new();
        let mut stack = BtStack::new();
        if let Some(d) = stack.device_mut(&kb) {
            d.name = String::from("Keyboard");
            d.class = 0x002540; // peripheral / keyboard
            d.state = DeviceState::Pairing;
        }
        stack.handle_event(&mut peer, BtEvent::IoCapabilityResponse {
            addr: kb, capability: 0x04, // KeyboardDisplay
        });
        stack.handle_event(&mut peer, BtEvent::UserConfirmationRequest {
            addr: kb, value: 42,
        });
        check(&mut pass, &mut fail, "hid prompt pending, no reply yet",
            stack.pairing.view().is_some()
                && !peer.sent_opcodes.contains(&HCI_CMD_USER_CONFIRMATION_REPLY)
                && !peer.sent_opcodes.contains(&HCI_CMD_USER_CONFIRMATION_NEG_REPLY));
        check(&mut pass, &mut fail, "hid prompt line shows digits",
            stack.pairing_prompt_line()
                .map(|l| l.contains("000042"))
                .unwrap_or(false));
        check(&mut pass, &mut fail, "hid prompt confirm sends reply",
            stack.pairing_user_confirm(&mut peer).is_ok()
                && peer.sent_opcodes.contains(&HCI_CMD_USER_CONFIRMATION_REPLY)
                && stack.pairing.view().is_none());
        // Reject path.
        stack.handle_event(&mut peer, BtEvent::UserConfirmationRequest {
            addr: kb, value: 424242,
        });
        check(&mut pass, &mut fail, "hid prompt reject sends negative",
            stack.pairing_user_reject(&mut peer).is_ok()
                && peer.sent_opcodes.contains(&HCI_CMD_USER_CONFIRMATION_NEG_REPLY));
        // Passkey path: bad form refused without touching
        // the prompt, six digits submit.
        stack.handle_event(&mut peer, BtEvent::UserPasskeyRequest { addr: kb });
        check(&mut pass, &mut fail, "passkey bad form refused, prompt kept",
            stack.pairing_user_passkey(&mut peer, "12345").is_err()
                && stack.pairing.view().is_some());
        check(&mut pass, &mut fail, "passkey submit sends reply",
            stack.pairing_user_passkey(&mut peer, "012345").is_ok()
                && peer.sent_opcodes.contains(&HCI_CMD_USER_PASSKEY_REPLY)
                && stack.pairing.view().is_none());
        // Unsolicited HID confirmation: immediate negative,
        // no prompt (device no longer in Pairing state).
        if let Some(d) = stack.device_mut(&kb) {
            d.state = DeviceState::Discovered;
        }
        let neg_before = peer.sent_opcodes.iter()
            .filter(|&&op| op == HCI_CMD_USER_CONFIRMATION_NEG_REPLY).count();
        stack.handle_event(&mut peer, BtEvent::UserConfirmationRequest {
            addr: kb, value: 111111,
        });
        let neg_after = peer.sent_opcodes.iter()
            .filter(|&&op| op == HCI_CMD_USER_CONFIRMATION_NEG_REPLY).count();
        check(&mut pass, &mut fail, "unsolicited hid refused, no prompt",
            neg_after == neg_before + 1 && stack.pairing.view().is_none());
    }

    // Connect -> prompt -> confirm -> reconnect, against
    // the fake peer as a HID keyboard: connect must return
    // with the prompt pending (not block on the user, not
    // drop the ACL), confirm pumps completion to Paired,
    // and a second connect settles on the same handle.
    {
        let mut peer = FakePeer::new();
        let mut stack = BtStack::new();
        let addr = peer.peer_addr;
        check(&mut pass, &mut fail, "hid fake init", stack.init(&mut peer).is_ok());
        if let Some(d) = stack.device_mut(&addr) {
            d.name = String::from("Keyboard");
            d.class = 0x002540;
            d.remote_io_cap = Some(0x04); // KeyboardDisplay
        }
        let first = stack.connect(&mut peer, addr);
        check(&mut pass, &mut fail, "hid connect returns prompt pending",
            first == Err("bt: pairing prompt pending - confirm or reject it, then connect again")
                && stack.pairing.view().is_some());
        check(&mut pass, &mut fail, "hid confirm pumps to paired",
            stack.pairing_user_confirm(&mut peer).is_ok()
                && stack.devices.first()
                    .map(|d| d.link_key.is_some() && d.state == DeviceState::Paired)
                    .unwrap_or(false));
        check(&mut pass, &mut fail, "hid reconnect settles on handle",
            stack.connect(&mut peer, addr).is_ok());
    }

    println!("[bluetooth] selftest {} pass {} fail", pass, fail);
    (pass, fail)
}

// ============================ service glue ============================

/// USB HCI transport adapter: xHCI on x86, DWC2 on Pi.
/// (Pi onboard UART Bluetooth is not wired yet — see the
/// module docs; a USB dongle is the supported path today.)
pub struct UsbTransport;

impl Transport for UsbTransport {
    fn present(&self) -> bool {
        #[cfg(target_arch = "aarch64")]
        {
            crate::usb::bt::present() || crate::drivers::usb::xhci::bt_present()
        }
        #[cfg(not(target_arch = "aarch64"))]
        {
            crate::drivers::usb::xhci::bt_present()
        }
    }
    fn send_command(&mut self, h4: &[u8]) -> Result<(), &'static str> {
        #[cfg(target_arch = "aarch64")]
        {
            if crate::usb::bt::present() {
                return crate::usb::bt::send_command(h4)
                    .map_err(|_| "bt: DWC2 HCI command failed");
            }
        }
        crate::drivers::usb::xhci::bt_send_command(h4)
    }
    fn next_event(&mut self, timeout_ms: u64) -> Option<Vec<u8>> {
        #[cfg(target_arch = "aarch64")]
        {
            if crate::usb::bt::present() {
                return crate::usb::bt::next_event(timeout_ms);
            }
        }
        crate::drivers::usb::xhci::bt_next_event(timeout_ms)
    }
    fn acl_send(&mut self, h4: &[u8]) -> Result<(), &'static str> {
        #[cfg(target_arch = "aarch64")]
        {
            if crate::usb::bt::present() {
                return crate::usb::bt::acl_send(h4)
                    .map(|_| ())
                    .map_err(|_| "bt: DWC2 ACL send failed");
            }
        }
        crate::drivers::usb::xhci::bt_acl_send(h4)
    }
    fn acl_recv(&mut self) -> Result<Vec<u8>, &'static str> {
        #[cfg(target_arch = "aarch64")]
        {
            if crate::usb::bt::present() {
                return crate::usb::bt::acl_recv()
                    .map_err(|_| "bt: DWC2 ACL receive failed");
            }
        }
        crate::drivers::usb::xhci::bt_acl_recv()
    }
}

/// One user action from serial or Settings. Returns a status
/// line for display. Never fakes success without a controller.
pub fn action(action: &str, addr: Option<BdAddr>) -> String {
    let mut t = UsbTransport;
    with_stack(|stack| {
        let result: Result<String, &'static str> = (|| {
            match action {
                "status" => Ok(stack.status_line(t.present())),
                "init" => {
                    stack.init(&mut t)?;
                    Ok(stack.status.clone())
                }
                "scan" => {
                    if stack.local_addr.is_none() {
                        stack.init(&mut t)?;
                    }
                    let n = stack.scan(&mut t)?;
                    Ok(format!("scan: {} device(s) found", n))
                }
                "connect" => {
                    let addr = addr
                        .or_else(|| {
                            stack
                                .devices
                                .iter()
                                .find(|d| d.is_audio())
                                .map(|d| d.addr)
                        })
                        .ok_or("bt: no audio device known — scan first")?;
                    if stack.local_addr.is_none() {
                        stack.init(&mut t)?;
                    }
                    stack.connect(&mut t, addr)?;
                    let info = stack.sdp_audio_sink(&mut t, addr)?;
                    if !info.has_audio_sink {
                        return Err("bt: device is not an A2DP audio sink");
                    }
                    let cfg = stack.avdtp_open_stream(&mut t, addr)?;
                    Ok(format!(
                        "streaming to {} at {} Hz (SBC bitpool {})",
                        fmt_addr(&addr),
                        cfg.sample_rate,
                        cfg.bitpool
                    ))
                }
                "tone" => {
                    let addr = addr
                        .or_else(|| {
                            stack
                                .devices
                                .iter()
                                .find(|d| d.state == DeviceState::Streaming)
                                .map(|d| d.addr)
                        })
                        .ok_or("bt: not streaming — connect first")?;
                    let cfg = stack.stream_config.ok_or("bt: stream not open")?;
                    if !matches!(cfg.sample_rate, 16000 | 32000 | 44100 | 48000) {
                        return Err("bt: unsupported sample rate");
                    }
                    // 2 s 440 Hz sine, paced in 100 ms chunks.
                    let rate = cfg.sample_rate as usize;
                    let channels = cfg.channels.count();
                    let chunk = rate / 10;
                    let mut phase = 0.0f32;
                    let step = 2.0 * core::f32::consts::PI * 440.0 / rate as f32;
                    for _ in 0..20 {
                        let start = crate::drivers::timer::ticks();
                        let mut pcm = alloc::vec![0i16; chunk.saturating_mul(channels)];
                        for i in 0..chunk {
                            if !phase.is_finite() {
                                phase = 0.0;
                            }
                            let v = tone_sample_value(sin_approx(phase));
                            phase += step;
                            if !phase.is_finite() {
                                phase = 0.0;
                            }
                            if phase > 2.0 * core::f32::consts::PI {
                                phase -= 2.0 * core::f32::consts::PI;
                            }
                            for c in 0..channels {
                                if let Some(s) = pcm.get_mut(i.saturating_mul(channels).saturating_add(c)) {
                                    *s = v;
                                }
                            }
                        }
                        stack.stream_pcm(&mut t, addr, &pcm)?;
                        // Bounded pacing: a stalled timer must
                        // not spin here forever.
                        for _ in 0..10_000_000u32 {
                            if crate::drivers::timer::ticks().wrapping_sub(start) >= 95 {
                                break;
                            }
                            core::hint::spin_loop();
                        }
                    }
                    Ok(format!(
                        "tone sent: {} packets, {} SBC frames",
                        stack.packets_sent, stack.frames_sent
                    ))
                }
                "play" | "pause" | "next" | "prev" | "volup" | "voldown" => {
                    let addr = addr
                        .or_else(|| stack.devices.iter().find(|d| d.handle.is_some()).map(|d| d.addr))
                        .ok_or("bt: not connected")?;
                    let op = match action {
                        "play" => AVRCP_PLAY,
                        "pause" => AVRCP_PAUSE,
                        "next" => AVRCP_NEXT,
                        "prev" => AVRCP_PREVIOUS,
                        "volup" => AVRCP_VOLUME_UP,
                        _ => AVRCP_VOLUME_DOWN,
                    };
                    stack.avrcp(&mut t, addr, op)?;
                    Ok(format!("AVRCP {} sent", action))
                }
                "stop" => {
                    let addr = addr
                        .or_else(|| stack.devices.iter().find(|d| d.handle.is_some()).map(|d| d.addr))
                        .ok_or("bt: not connected")?;
                    stack.suspend(&mut t, addr)?;
                    Ok(String::from("stream suspended"))
                }
                "disconnect" => {
                    let addr = addr
                        .or_else(|| stack.devices.iter().find(|d| d.handle.is_some()).map(|d| d.addr))
                        .ok_or("bt: not connected")?;
                    stack.disconnect(&mut t, addr)?;
                    Ok(String::from("disconnected"))
                }
                "pair-confirm" => stack.pairing_user_confirm(&mut t),
                "pair-reject" => stack.pairing_user_reject(&mut t),
                _ if action.starts_with("pair-passkey:") => {
                    stack.pairing_user_passkey(&mut t, &action["pair-passkey:".len()..])
                }
                _ => Err("bt: unknown action"),
            }
        })();
        match result {
            Ok(msg) => {
                stack.status = msg.clone();
                msg
            }
            Err(e) => {
                let msg = format!("{} ({})", e, stack.status_line(t.present()));
                stack.status = msg.clone();
                msg
            }
        }
    })
}

/// Snapshot for Settings UI: (present, status, device lines).
pub fn snapshot() -> (bool, String, Vec<String>) {
    let mut t = UsbTransport;
    let present = t.present();
    with_stack(|stack| {
        // Settings polls this: an expired prompt refuses
        // itself here even if nothing else is pumping.
        stack.pairing_tick(&mut t);
        (
            present,
            stack.status_line(present),
            stack.devices.iter().map(|d| d.describe()).collect(),
        )
    })
}

/// Truncating f32 -> i64 from the IEEE bits (sbc /
/// pcm trunc_i64 pattern): a float -> int cast is an
/// exact-conversion goal in the model, false for
/// fractional values, so the cast cannot be proved
/// however tight the guard. Bit-identical to
/// `x as i64` on the guarded range used below.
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
    // mag < 2^63 above, so the mask is a no-op;
    // it states the i64 range for the cast.
    let mag = mag & 0x7fff_ffff_ffff_ffff;
    if bits & 0x8000_0000 != 0 {
        (mag as i64).wrapping_neg()
    } else {
        mag as i64
    }
}

/// One 440 Hz tone sample from a sine value: the old
/// inline `(s * 12000.0) as i16` under an [-2, 2]
/// guard, extracted into this small context (the
/// action closure's cast goal was out of tactic
/// reach there) and truncating via trunc_i64.
/// Identical for every s: in guard the product is
/// in [-24000, 24000], so the i16-range guard and
/// clamp are no-ops; out of guard (NaN included) 0.
fn tone_sample_value(s: f32) -> i16 {
    let prod = if s >= -2.0 && s <= 2.0 {
        s * 12000.0
    } else {
        0.0
    };
    if prod >= -32768.0 && prod <= 32767.0 {
        trunc_i64(prod).clamp(-32768, 32767) as i16
    } else {
        0
    }
}

fn sin_approx(x: f32) -> f32 {
    // Bounded (sbc cos_approx idiom): non-finite or huge
    // input is silence, not an infinite range-reduction
    // loop (inf - 2pi is still inf). Callers pass a tone
    // phase in [0, 2pi + step]; 64 counted steps cover
    // |x| <= 405 identically to repeated subtraction.
    if !(x >= -405.0 && x <= 405.0) {
        return 0.0;
    }
    let tau = 2.0 * core::f32::consts::PI;
    let mut x = x;
    for _step in 0usize..64 {
        // Literal re-clamp at the loop head so every
        // subtraction operand is bounded in-branch.
        if x > 405.0 {
            x = 405.0;
        } else if !(x >= -405.0) {
            x = -405.0;
        }
        if x > core::f32::consts::PI {
            x -= tau;
        } else if x < -core::f32::consts::PI {
            x += tau;
        } else {
            break;
        }
        if x > 405.0 {
            x = 405.0;
        } else if !(x >= -405.0) {
            x = -405.0;
        }
    }
    if x > 4.0 {
        x = 4.0;
    } else if !(x >= -4.0) {
        x = -4.0;
    }
    let x2 = x * x;
    if !(x2 >= 0.0 && x2 <= 16.0) {
        return 0.0;
    }
    // Polynomial decomposed into guarded lets (nested
    // NotNan goals past depth two are out of tactic reach);
    // same operations, same order, bit-identical.
    let q1 = x2 / 42.0;
    if !(q1 >= -2.0 && q1 <= 2.0) {
        return 0.0;
    }
    let t1 = 1.0 - q1;
    if !(t1 >= -2.0 && t1 <= 2.0) {
        return 0.0;
    }
    let q2 = x2 / 20.0;
    if !(q2 >= -2.0 && q2 <= 2.0) {
        return 0.0;
    }
    let p2 = q2 * t1;
    if !(p2 >= -4.0 && p2 <= 4.0) {
        return 0.0;
    }
    let t2 = 1.0 - p2;
    if !(t2 >= -2.0 && t2 <= 2.0) {
        return 0.0;
    }
    let q3 = x2 / 6.0;
    if !(q3 >= -2.0 && q3 <= 2.0) {
        return 0.0;
    }
    let p3 = q3 * t2;
    if !(p3 >= -4.0 && p3 <= 4.0) {
        return 0.0;
    }
    let t3 = 1.0 - p3;
    if !(t3 >= -2.0 && t3 <= 2.0) {
        return 0.0;
    }
    let r = x * t3;
    if !(r >= -2.0 && r <= 2.0) {
        return 0.0;
    }
    r
}
