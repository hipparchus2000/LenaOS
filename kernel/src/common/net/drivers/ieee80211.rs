// LENAOS-LINK: 568cbdb3-d37d-5bdc-9c28-7c34480045c5 component=ieee80211 area=ieee80211 mirrored=no
//! IEEE 802.11 frame parsing/building — protocol level only
//! (LenaOS 1.1 wireless slice, 22 Dec 2026).
//!
//! This is the SoftMAC frame layer an AR9271 (ath9k_htc) or
//! any other 802.11 radio needs above the transport: frame
//! control, addresses, management fixed fields, tagged
//! information elements (SSID, rates, DS channel, RSN),
//! LLC/SNAP data encapsulation, FCS (CRC-32) checking, and
//! builders for the station-mode management frames a join
//! sequence sends (probe request, open-system auth, assoc
//! request, deauth).
//!
//! Honest limits:
//! - No radio is driven by this file. There is no AR9271 in
//!   the building yet (in transit) and QEMU has no Atheros
//!   model, so nothing here has touched RF. It is verified
//!   by host tests against hand-built frames
//!   (`tests/wireless_host_test.rs`), including seeded
//!   random no-panic fuzzing of every parser entry point —
//!   802.11 frames are untrusted input from the air, so
//!   every length is checked before it is believed.
//! - No MLME state machine, rate control, aggregation
//!   (A-MPDU), or WPA supplicant here (slice D added the
//!   scan cache, anti-downgrade join policy and EAPOL-Key
//!   parsing below; MIC/PTK crypto sits with the future
//!   supplicant). Those sit
//!   above this layer and are only meaningful against a
//!   live radio; the RSN element parsing/building below is
//!   the piece a WPA2-PSK join will need first.
//! - Protected (encrypted) data bodies are reported as
//!   opaque payload; CCMP/TKIP decryption is not here.
//!
//! The module is `core`-only (no alloc): parsers borrow the
//! input slice, builders write into a caller buffer. That
//! keeps it host-testable by `#[path]` inclusion and shaped
//! like the components Rattle proves.

/// Why a frame was refused. Parsers never panic on input;
/// every refusal is one of these.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    /// Shorter than the fixed header for its type/subtype.
    TooShort,
    /// Protocol-version bits nonzero (not an 802.11 frame
    /// this stack speaks; version 0 is the only one defined).
    BadVersion,
    /// A length field claims bytes past the end of input.
    Truncated,
    /// Structurally invalid field (e.g. SSID over 32 bytes,
    /// RSN counts that overrun the element).
    Malformed,
    /// FCS present and does not match the frame body.
    BadFcs,
    /// Builder output buffer too small.
    NoSpace,
}

pub type Mac = [u8; 6];
pub const BROADCAST: Mac = [0xFF; 6];

pub fn is_broadcast(m: &Mac) -> bool {
    *m == BROADCAST
}
/// I/G bit: group (multicast/broadcast) address.
pub fn is_multicast(m: &Mac) -> bool {
    m[0] & 0x01 != 0
}
/// U/L bit: locally administered address.
pub fn is_locally_administered(m: &Mac) -> bool {
    m[0] & 0x02 != 0
}

// ============================ frame control ===========================

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FrameType {
    Management,
    Control,
    Data,
    Extension,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FrameControl {
    pub version: u8,
    pub ty: FrameType,
    pub subtype: u8,
    pub to_ds: bool,
    pub from_ds: bool,
    pub more_frag: bool,
    pub retry: bool,
    pub power_mgmt: bool,
    pub more_data: bool,
    pub protected: bool,
    /// Order / HT-control-present bit.
    pub order: bool,
}

impl FrameControl {
    pub fn parse(b: [u8; 2]) -> FrameControl {
        let ty = match (b[0] >> 2) & 0x03 {
            0 => FrameType::Management,
            1 => FrameType::Control,
            2 => FrameType::Data,
            _ => FrameType::Extension,
        };
        FrameControl {
            version: b[0] & 0x03,
            ty,
            subtype: (b[0] >> 4) & 0x0F,
            to_ds: b[1] & 0x01 != 0,
            from_ds: b[1] & 0x02 != 0,
            more_frag: b[1] & 0x04 != 0,
            retry: b[1] & 0x08 != 0,
            power_mgmt: b[1] & 0x10 != 0,
            more_data: b[1] & 0x20 != 0,
            protected: b[1] & 0x40 != 0,
            order: b[1] & 0x80 != 0,
        }
    }

    pub fn encode(&self) -> [u8; 2] {
        let ty = match self.ty {
            FrameType::Management => 0,
            FrameType::Control => 1,
            FrameType::Data => 2,
            FrameType::Extension => 3,
        };
        let mut flags = 0u8;
        if self.to_ds {
            flags |= 0x01;
        }
        if self.from_ds {
            flags |= 0x02;
        }
        if self.more_frag {
            flags |= 0x04;
        }
        if self.retry {
            flags |= 0x08;
        }
        if self.power_mgmt {
            flags |= 0x10;
        }
        if self.more_data {
            flags |= 0x20;
        }
        if self.protected {
            flags |= 0x40;
        }
        if self.order {
            flags |= 0x80;
        }
        [
            (self.version & 0x03) | (ty << 2) | ((self.subtype & 0x0F) << 4),
            flags,
        ]
    }

    /// QoS data subtype (bit 3 of the subtype).
    pub fn is_qos_data(&self) -> bool {
        self.ty == FrameType::Data && self.subtype & 0x08 != 0
    }
}

// Management subtypes.
pub const MGMT_ASSOC_REQ: u8 = 0;
pub const MGMT_ASSOC_RESP: u8 = 1;
pub const MGMT_REASSOC_REQ: u8 = 2;
pub const MGMT_REASSOC_RESP: u8 = 3;
pub const MGMT_PROBE_REQ: u8 = 4;
pub const MGMT_PROBE_RESP: u8 = 5;
pub const MGMT_BEACON: u8 = 8;
pub const MGMT_ATIM: u8 = 9;
pub const MGMT_DISASSOC: u8 = 10;
pub const MGMT_AUTH: u8 = 11;
pub const MGMT_DEAUTH: u8 = 12;
pub const MGMT_ACTION: u8 = 13;

// Control subtypes.
pub const CTRL_BLOCK_ACK_REQ: u8 = 8;
pub const CTRL_BLOCK_ACK: u8 = 9;
pub const CTRL_PS_POLL: u8 = 10;
pub const CTRL_RTS: u8 = 11;
pub const CTRL_CTS: u8 = 12;
pub const CTRL_ACK: u8 = 13;
pub const CTRL_CF_END: u8 = 14;
pub const CTRL_CF_END_ACK: u8 = 15;

// ============================ whole frame ===========================

/// A parsed frame. `body` is everything after the MAC
/// header (management fixed fields + elements, or the data
/// payload, or the control remainder), excluding the FCS
/// when the caller said one is present.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Frame<'a> {
    pub fc: FrameControl,
    pub duration: u16,
    pub addr1: Mac,
    pub addr2: Option<Mac>,
    pub addr3: Option<Mac>,
    pub addr4: Option<Mac>,
    /// Sequence control, when the header carries one
    /// (management and data; not control).
    pub frag: u8,
    pub seq: u16,
    pub header_len: usize,
    pub body: &'a [u8],
}

fn mac_at(b: &[u8], off: usize) -> Mac {
    let mut m = [0u8; 6];
    m.copy_from_slice(&b[off..off + 6]);
    m
}

/// Header length for this frame control, or None if the
/// type/subtype has no fixed header shape we accept.
fn header_len(fc: &FrameControl) -> Option<usize> {
    match fc.ty {
        FrameType::Management => Some(24),
        FrameType::Data => {
            let mut n = 24;
            if fc.to_ds && fc.from_ds {
                n += 6; // addr4 (WDS)
            }
            if fc.is_qos_data() {
                n += 2; // QoS control
                if fc.order {
                    n += 4; // HT control
                }
            }
            Some(n)
        }
        FrameType::Control => match fc.subtype {
            // CTS/ACK carry only addr1.
            CTRL_CTS | CTRL_ACK => Some(10),
            CTRL_RTS | CTRL_PS_POLL | CTRL_CF_END | CTRL_CF_END_ACK
            | CTRL_BLOCK_ACK_REQ | CTRL_BLOCK_ACK => Some(16),
            _ => None,
        },
        FrameType::Extension => None,
    }
}

/// Parse one frame. `has_fcs`: the last 4 bytes are the
/// 802.11 FCS and are checked (CRC-32) then excluded.
/// Radios usually strip/check FCS in hardware and hand up
/// the frame without it; monitor paths may include it.
pub fn parse_frame(frame: &[u8], has_fcs: bool) -> Result<Frame<'_>, Error> {
    let mut end = frame.len();
    if has_fcs {
        if end < 4 {
            return Err(Error::TooShort);
        }
        end -= 4;
        let want = u32::from_le_bytes([
            frame[end],
            frame[end + 1],
            frame[end + 2],
            frame[end + 3],
        ]);
        if crc32(&frame[..end]) != want {
            return Err(Error::BadFcs);
        }
    }
    let frame = &frame[..end];
    if frame.len() < 10 {
        return Err(Error::TooShort);
    }
    let fc = FrameControl::parse([frame[0], frame[1]]);
    if fc.version != 0 {
        return Err(Error::BadVersion);
    }
    let hlen = header_len(&fc).ok_or(Error::Malformed)?;
    if frame.len() < hlen {
        return Err(Error::TooShort);
    }
    let duration = u16::from_le_bytes([frame[2], frame[3]]);
    let addr1 = mac_at(frame, 4);
    let (addr2, addr3, addr4, frag, seq) = match fc.ty {
        FrameType::Control => {
            let a2 = if hlen >= 16 {
                Some(mac_at(frame, 10))
            } else {
                None
            };
            (a2, None, None, 0, 0)
        }
        _ => {
            let sc = u16::from_le_bytes([frame[22], frame[23]]);
            let a4 = if fc.ty == FrameType::Data && fc.to_ds && fc.from_ds {
                Some(mac_at(frame, 24))
            } else {
                None
            };
            (
                Some(mac_at(frame, 10)),
                Some(mac_at(frame, 16)),
                a4,
                (sc & 0x000F) as u8,
                sc >> 4,
            )
        }
    };
    Ok(Frame {
        fc,
        duration,
        addr1,
        addr2,
        addr3,
        addr4,
        frag,
        seq,
        header_len: hlen,
        body: &frame[hlen..],
    })
}

/// CRC-32 (IEEE 802.3 polynomial, reflected) — the 802.11
/// FCS. Bitwise: frames here are management-sized and this
/// runs at scan/join rates, not data rates; hardware checks
/// FCS on the data path anyway.
pub fn crc32(data: &[u8]) -> u32 {
    let mut crc: u32 = 0xFFFF_FFFF;
    for &b in data {
        crc ^= b as u32;
        for _ in 0..8 {
            let mask = (crc & 1).wrapping_neg();
            crc = (crc >> 1) ^ (0xEDB8_8320 & mask);
        }
    }
    !crc
}

// ============================ capability ===========================

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Capability(pub u16);

impl Capability {
    pub fn ess(&self) -> bool {
        self.0 & 0x0001 != 0
    }
    pub fn ibss(&self) -> bool {
        self.0 & 0x0002 != 0
    }
    /// Privacy: WEP/WPA encryption in use.
    pub fn privacy(&self) -> bool {
        self.0 & 0x0010 != 0
    }
    pub fn short_preamble(&self) -> bool {
        self.0 & 0x0020 != 0
    }
    pub fn qos(&self) -> bool {
        self.0 & 0x0080 != 0
    }
    pub fn short_slot(&self) -> bool {
        self.0 & 0x0400 != 0
    }
}

// ============================ management body ===========================

/// Fixed fields of a management frame, by subtype. The
/// remaining bytes are tagged elements (see [`elements`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MgmtFixed {
    BeaconLike {
        timestamp: u64,
        interval_tu: u16,
        capability: Capability,
    },
    AssocReq {
        capability: Capability,
        listen_interval: u16,
    },
    ReassocReq {
        capability: Capability,
        listen_interval: u16,
        current_ap: Mac,
    },
    AssocResp {
        capability: Capability,
        status: u16,
        aid: u16,
    },
    Auth {
        algorithm: u16,
        seq: u16,
        status: u16,
    },
    /// Deauth / disassoc reason code.
    Reason(u16),
    /// Action frame category byte.
    Action(u8),
    /// Probe request / ATIM: elements start immediately.
    None,
}

pub const AUTH_OPEN_SYSTEM: u16 = 0;
pub const AUTH_SHARED_KEY: u16 = 1;
pub const AUTH_SAE: u16 = 3;
pub const STATUS_SUCCESS: u16 = 0;
pub const REASON_UNSPECIFIED: u16 = 1;
pub const REASON_DEAUTH_LEAVING: u16 = 3;

/// Split a management body into fixed fields + element
/// bytes. `subtype` is the frame-control subtype.
pub fn mgmt_fixed(subtype: u8, body: &[u8]) -> Result<(MgmtFixed, &[u8]), Error> {
    let need = |n: usize| -> Result<(), Error> {
        if body.len() < n {
            Err(Error::TooShort)
        } else {
            Ok(())
        }
    };
    let u16le = |off: usize| u16::from_le_bytes([body[off], body[off + 1]]);
    match subtype {
        MGMT_BEACON | MGMT_PROBE_RESP => {
            need(12)?;
            let mut ts = [0u8; 8];
            ts.copy_from_slice(&body[..8]);
            Ok((
                MgmtFixed::BeaconLike {
                    timestamp: u64::from_le_bytes(ts),
                    interval_tu: u16le(8),
                    capability: Capability(u16le(10)),
                },
                &body[12..],
            ))
        }
        MGMT_ASSOC_REQ => {
            need(4)?;
            Ok((
                MgmtFixed::AssocReq {
                    capability: Capability(u16le(0)),
                    listen_interval: u16le(2),
                },
                &body[4..],
            ))
        }
        MGMT_REASSOC_REQ => {
            need(10)?;
            Ok((
                MgmtFixed::ReassocReq {
                    capability: Capability(u16le(0)),
                    listen_interval: u16le(2),
                    current_ap: mac_at(body, 4),
                },
                &body[10..],
            ))
        }
        MGMT_ASSOC_RESP | MGMT_REASSOC_RESP => {
            need(6)?;
            Ok((
                MgmtFixed::AssocResp {
                    capability: Capability(u16le(0)),
                    status: u16le(2),
                    // AID is 14 bits; top two bits are set by
                    // the AP and carry no meaning.
                    aid: u16le(4) & 0x3FFF,
                },
                &body[6..],
            ))
        }
        MGMT_AUTH => {
            need(6)?;
            Ok((
                MgmtFixed::Auth {
                    algorithm: u16le(0),
                    seq: u16le(2),
                    status: u16le(4),
                },
                &body[6..],
            ))
        }
        MGMT_DEAUTH | MGMT_DISASSOC => {
            need(2)?;
            Ok((MgmtFixed::Reason(u16le(0)), &body[2..]))
        }
        MGMT_ACTION => {
            need(1)?;
            Ok((MgmtFixed::Action(body[0]), &body[1..]))
        }
        MGMT_PROBE_REQ | MGMT_ATIM => Ok((MgmtFixed::None, body)),
        _ => Err(Error::Malformed),
    }
}

// ============================ information elements ===========================

pub const IE_SSID: u8 = 0;
pub const IE_SUPPORTED_RATES: u8 = 1;
pub const IE_DS_CHANNEL: u8 = 3;
pub const IE_TIM: u8 = 5;
pub const IE_COUNTRY: u8 = 7;
pub const IE_EXTENDED_RATES: u8 = 50;
pub const IE_RSN: u8 = 48;
pub const IE_HT_CAPABILITIES: u8 = 45;
pub const IE_HT_OPERATION: u8 = 61;
pub const IE_VENDOR_SPECIFIC: u8 = 221;

/// Iterator over tagged elements. A truncated final element
/// ends iteration with an error item exactly once, so a
/// caller scanning for one element still sees every whole
/// element before the damage.
pub struct Elements<'a> {
    rest: &'a [u8],
    failed: bool,
}

pub fn elements(bytes: &[u8]) -> Elements<'_> {
    Elements {
        rest: bytes,
        failed: false,
    }
}

impl<'a> Iterator for Elements<'a> {
    type Item = Result<(u8, &'a [u8]), Error>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.failed || self.rest.is_empty() {
            return None;
        }
        if self.rest.len() < 2 {
            self.failed = true;
            return Some(Err(Error::Truncated));
        }
        let id = self.rest[0];
        let len = self.rest[1] as usize;
        if self.rest.len() < 2 + len {
            self.failed = true;
            return Some(Err(Error::Truncated));
        }
        let value = &self.rest[2..2 + len];
        self.rest = &self.rest[2 + len..];
        Some(Ok((id, value)))
    }
}

/// First element with this id, if present and the element
/// stream is intact up to it.
pub fn find_ie<'a>(bytes: &'a [u8], id: u8) -> Option<&'a [u8]> {
    for item in elements(bytes) {
        match item {
            Ok((eid, value)) if eid == id => return Some(value),
            Ok(_) => {}
            Err(_) => return None,
        }
    }
    None
}

/// SSID from element bytes: at most 32 bytes, may be empty
/// (hidden / wildcard). Not required to be UTF-8 — SSIDs
/// are octet strings; display code must sanitise.
pub fn ssid(bytes: &[u8]) -> Option<&[u8]> {
    let v = find_ie(bytes, IE_SSID)?;
    if v.len() > 32 {
        return None;
    }
    Some(v)
}

/// DS parameter set channel (2.4 GHz beacons).
pub fn ds_channel(bytes: &[u8]) -> Option<u8> {
    let v = find_ie(bytes, IE_DS_CHANNEL)?;
    v.first().copied()
}

/// Supported rates in units of 500 kbit/s, basic-rate bit
/// stripped, from Supported + Extended rate elements.
/// Writes into `out`, returns the count.
pub fn rates(bytes: &[u8], out: &mut [u8]) -> usize {
    let mut n = 0;
    for id in [IE_SUPPORTED_RATES, IE_EXTENDED_RATES] {
        if let Some(v) = find_ie(bytes, id) {
            for &r in v {
                if n < out.len() {
                    out[n] = r & 0x7F;
                    n += 1;
                }
            }
        }
    }
    n
}

// ---- RSN (WPA2) element ----

/// Cipher suite types (OUI 00-0F-AC).
pub const CIPHER_USE_GROUP: u8 = 0;
pub const CIPHER_WEP40: u8 = 1;
pub const CIPHER_TKIP: u8 = 2;
pub const CIPHER_CCMP: u8 = 4;
pub const CIPHER_WEP104: u8 = 5;
pub const CIPHER_BIP: u8 = 6;
pub const CIPHER_GCMP: u8 = 8;

/// AKM suite types (OUI 00-0F-AC).
pub const AKM_8021X: u8 = 1;
pub const AKM_PSK: u8 = 2;
pub const AKM_FT_8021X: u8 = 3;
pub const AKM_FT_PSK: u8 = 4;
pub const AKM_SAE: u8 = 8;
pub const AKM_PSK_SHA256: u8 = 6;

pub const RSN_OUI: [u8; 3] = [0x00, 0x0F, 0xAC];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RsnInfo {
    pub version: u16,
    /// Group cipher suite type, if the OUI is the RSN OUI.
    pub group_cipher: Option<u8>,
    /// Pairwise cipher suite types (RSN OUI only), up to 8.
    pub pairwise: [u8; 8],
    pub pairwise_count: usize,
    /// AKM suite types (RSN OUI only), up to 8.
    pub akm: [u8; 8],
    pub akm_count: usize,
    pub capabilities: u16,
}

impl RsnInfo {
    pub fn supports_psk_ccmp(&self) -> bool {
        self.akm[..self.akm_count].contains(&AKM_PSK)
            && self.pairwise[..self.pairwise_count].contains(&CIPHER_CCMP)
    }
    pub fn supports_sae(&self) -> bool {
        self.akm[..self.akm_count].contains(&AKM_SAE)
    }
}

/// Parse an RSN element value (the bytes after id/length).
/// Counts are believed only after bounds-checking against
/// the element length — this is air-supplied data.
pub fn parse_rsn(v: &[u8]) -> Result<RsnInfo, Error> {
    // version(2) group(4) pairwise-count(2) ...
    if v.len() < 8 {
        return Err(Error::TooShort);
    }
    let version = u16::from_le_bytes([v[0], v[1]]);
    if version != 1 {
        return Err(Error::Malformed);
    }
    let group_cipher = if v[2..5] == RSN_OUI {
        Some(v[5])
    } else {
        None
    };
    let mut info = RsnInfo {
        version,
        group_cipher,
        pairwise: [0; 8],
        pairwise_count: 0,
        akm: [0; 8],
        akm_count: 0,
        capabilities: 0,
    };
    let mut off = 6;
    let read_suites = |v: &[u8], off: &mut usize, out: &mut [u8; 8]| -> Result<usize, Error> {
        if v.len() < *off + 2 {
            return Err(Error::Truncated);
        }
        let count = u16::from_le_bytes([v[*off], v[*off + 1]]) as usize;
        *off += 2;
        if count > 64 || v.len() < *off + count * 4 {
            return Err(Error::Truncated);
        }
        let mut stored = 0;
        for i in 0..count {
            let s = &v[*off + i * 4..*off + i * 4 + 4];
            if s[..3] == RSN_OUI && stored < out.len() {
                out[stored] = s[3];
                stored += 1;
            }
        }
        *off += count * 4;
        Ok(stored)
    };
    info.pairwise_count = read_suites(v, &mut off, &mut info.pairwise)?;
    info.akm_count = read_suites(v, &mut off, &mut info.akm)?;
    if v.len() >= off + 2 {
        info.capabilities = u16::from_le_bytes([v[off], v[off + 1]]);
    }
    Ok(info)
}

// ============================ data / LLC-SNAP ===========================

pub const ETHERTYPE_IPV4: u16 = 0x0800;
pub const ETHERTYPE_ARP: u16 = 0x0806;
pub const ETHERTYPE_IPV6: u16 = 0x86DD;
pub const ETHERTYPE_EAPOL: u16 = 0x888E;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Snap<'a> {
    pub oui: [u8; 3],
    pub ethertype: u16,
    pub payload: &'a [u8],
}

/// LLC/SNAP header (AA AA 03 + OUI + ethertype) at the
/// start of a data frame body. Non-SNAP LLC is refused:
/// station data traffic to an AP is SNAP-encapsulated.
pub fn parse_snap(body: &[u8]) -> Result<Snap<'_>, Error> {
    if body.len() < 8 {
        return Err(Error::TooShort);
    }
    if body[0] != 0xAA || body[1] != 0xAA || body[2] != 0x03 {
        return Err(Error::Malformed);
    }
    Ok(Snap {
        oui: [body[3], body[4], body[5]],
        ethertype: u16::from_be_bytes([body[6], body[7]]),
        payload: &body[8..],
    })
}

// ============================ channels ===========================

/// Centre frequency in MHz for a channel number, 2.4 GHz
/// (1..=14) and the common 5 GHz UNII channels.
pub fn channel_freq_mhz(channel: u8) -> Option<u16> {
    match channel {
        1..=13 => Some(2407 + 5 * channel as u16),
        14 => Some(2484),
        32..=177 => Some(5000 + 5 * channel as u16),
        _ => None,
    }
}

pub fn freq_channel(mhz: u16) -> Option<u8> {
    match mhz {
        2484 => Some(14),
        2412..=2472 if (mhz - 2407) % 5 == 0 => Some(((mhz - 2407) / 5) as u8),
        5160..=5885 if (mhz - 5000) % 5 == 0 => Some(((mhz - 5000) / 5) as u8),
        _ => None,
    }
}

// ============================ builders ===========================

struct Writer<'a> {
    buf: &'a mut [u8],
    pos: usize,
}

impl<'a> Writer<'a> {
    fn put(&mut self, bytes: &[u8]) -> Result<(), Error> {
        if self.pos + bytes.len() > self.buf.len() {
            return Err(Error::NoSpace);
        }
        self.buf[self.pos..self.pos + bytes.len()].copy_from_slice(bytes);
        self.pos += bytes.len();
        Ok(())
    }
    fn u8(&mut self, v: u8) -> Result<(), Error> {
        self.put(&[v])
    }
    fn u16le(&mut self, v: u16) -> Result<(), Error> {
        self.put(&v.to_le_bytes())
    }
    fn ie(&mut self, id: u8, value: &[u8]) -> Result<(), Error> {
        if value.len() > 255 {
            return Err(Error::Malformed);
        }
        self.u8(id)?;
        self.u8(value.len() as u8)?;
        self.put(value)
    }
    fn mgmt_header(
        &mut self,
        subtype: u8,
        dst: &Mac,
        src: &Mac,
        bssid: &Mac,
        seq: u16,
    ) -> Result<(), Error> {
        let fc = FrameControl {
            version: 0,
            ty: FrameType::Management,
            subtype,
            to_ds: false,
            from_ds: false,
            more_frag: false,
            retry: false,
            power_mgmt: false,
            more_data: false,
            protected: false,
            order: false,
        };
        self.put(&fc.encode())?;
        self.u16le(0)?; // duration: radio fills/overrides
        self.put(dst)?;
        self.put(src)?;
        self.put(bssid)?;
        self.u16le((seq & 0x0FFF) << 4)
    }
}

/// 802.11b/g basic+extended rate set in 500 kbit/s units
/// (1, 2, 5.5, 11, 6, 9, 12, 18, 24, 36, 48, 54 Mbit/s).
pub const RATES_BG: [u8; 12] = [2, 4, 11, 22, 12, 18, 24, 36, 48, 72, 96, 108];

/// Probe request. Empty SSID = wildcard scan.
pub fn build_probe_request(
    out: &mut [u8],
    src: &Mac,
    ssid_wanted: &[u8],
    seq: u16,
) -> Result<usize, Error> {
    if ssid_wanted.len() > 32 {
        return Err(Error::Malformed);
    }
    let mut w = Writer { buf: out, pos: 0 };
    w.mgmt_header(MGMT_PROBE_REQ, &BROADCAST, src, &BROADCAST, seq)?;
    w.ie(IE_SSID, ssid_wanted)?;
    w.ie(IE_SUPPORTED_RATES, &RATES_BG[..8])?;
    w.ie(IE_EXTENDED_RATES, &RATES_BG[8..])?;
    Ok(w.pos)
}

/// Open-system authentication request (transaction 1). WPA2
/// still starts with open-system auth; the key exchange is
/// EAPOL after association.
pub fn build_auth_open(
    out: &mut [u8],
    src: &Mac,
    bssid: &Mac,
    seq: u16,
) -> Result<usize, Error> {
    let mut w = Writer { buf: out, pos: 0 };
    w.mgmt_header(MGMT_AUTH, bssid, src, bssid, seq)?;
    w.u16le(AUTH_OPEN_SYSTEM)?;
    w.u16le(1)?;
    w.u16le(STATUS_SUCCESS)?;
    Ok(w.pos)
}

/// RSN element value for WPA2-PSK/CCMP (what a station
/// sends in the assoc request; group cipher CCMP).
pub fn rsn_psk_ccmp_value(out: &mut [u8]) -> Result<usize, Error> {
    let mut w = Writer { buf: out, pos: 0 };
    w.u16le(1)?; // version
    w.put(&RSN_OUI)?;
    w.u8(CIPHER_CCMP)?; // group
    w.u16le(1)?; // pairwise count
    w.put(&RSN_OUI)?;
    w.u8(CIPHER_CCMP)?;
    w.u16le(1)?; // AKM count
    w.put(&RSN_OUI)?;
    w.u8(AKM_PSK)?;
    w.u16le(0)?; // capabilities: no preauth, no MFP
    Ok(w.pos)
}

/// Association request for an infrastructure BSS.
/// `rsn_value` is the RSN element value (see
/// [`rsn_psk_ccmp_value`]) or empty for an open network.
pub fn build_assoc_request(
    out: &mut [u8],
    src: &Mac,
    bssid: &Mac,
    ssid_wanted: &[u8],
    rsn_value: &[u8],
    seq: u16,
) -> Result<usize, Error> {
    if ssid_wanted.is_empty() || ssid_wanted.len() > 32 {
        return Err(Error::Malformed);
    }
    let mut w = Writer { buf: out, pos: 0 };
    w.mgmt_header(MGMT_ASSOC_REQ, bssid, src, bssid, seq)?;
    // Capability: ESS + short preamble + short slot, plus
    // privacy when joining an encrypted BSS.
    let mut cap: u16 = 0x0001 | 0x0020 | 0x0400;
    if !rsn_value.is_empty() {
        cap |= 0x0010;
    }
    w.u16le(cap)?;
    w.u16le(10)?; // listen interval (beacon periods)
    w.ie(IE_SSID, ssid_wanted)?;
    w.ie(IE_SUPPORTED_RATES, &RATES_BG[..8])?;
    w.ie(IE_EXTENDED_RATES, &RATES_BG[8..])?;
    if !rsn_value.is_empty() {
        w.ie(IE_RSN, rsn_value)?;
    }
    Ok(w.pos)
}

pub fn build_deauth(
    out: &mut [u8],
    src: &Mac,
    bssid: &Mac,
    reason: u16,
    seq: u16,
) -> Result<usize, Error> {
    let mut w = Writer { buf: out, pos: 0 };
    w.mgmt_header(MGMT_DEAUTH, bssid, src, bssid, seq)?;
    w.u16le(reason)?;
    Ok(w.pos)
}

/// Data frame to the AP (ToDS=1, FromDS=0) carrying an
/// LLC/SNAP payload: addr1=BSSID, addr2=station,
/// addr3=final destination.
pub fn build_data_tods(
    out: &mut [u8],
    src: &Mac,
    bssid: &Mac,
    dst: &Mac,
    ethertype: u16,
    payload: &[u8],
    seq: u16,
) -> Result<usize, Error> {
    let mut w = Writer { buf: out, pos: 0 };
    let fc = FrameControl {
        version: 0,
        ty: FrameType::Data,
        subtype: 0,
        to_ds: true,
        from_ds: false,
        more_frag: false,
        retry: false,
        power_mgmt: false,
        more_data: false,
        protected: false,
        order: false,
    };
    w.put(&fc.encode())?;
    w.u16le(0)?;
    w.put(bssid)?;
    w.put(src)?;
    w.put(dst)?;
    w.u16le((seq & 0x0FFF) << 4)?;
    w.put(&[0xAA, 0xAA, 0x03, 0, 0, 0])?;
    w.put(&ethertype.to_be_bytes())?;
    w.put(payload)?;
    Ok(w.pos)
}


// ============================ scan cache / join policy ===========================
//
// Slice D (22 Dec 2026): the decision layer above frame
// parsing, ready for the AR9271 when it arrives. A scan
// cache of BSS entries from beacons/probe responses, and
// a join policy that refuses security downgrades: a saved
// WPA2 network must never silently join an open evil twin
// with the same SSID and a stronger signal, and WEP-era /
// malformed-RSN BSSs are never joinable at all. Pure and
// core-only like the rest of this file; RSSI/channel come
// from the radio, timestamps from the caller.

/// Security a BSS advertises, classified from capability
/// privacy bit + RSN element. `LegacyOrBroken` covers WEP
/// (privacy with no RSN), TKIP-only, and malformed RSN:
/// recorded so the UI can show it, never joinable.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Security {
    Open,
    Wpa2PskCcmp,
    Wpa3Sae,
    LegacyOrBroken,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum JoinPolicy {
    /// Saved WPA2/WPA3 network: only PSK-CCMP or SAE BSSs.
    RequirePskCcmp,
    /// User explicitly chose an open network.
    AllowOpen,
}

pub const SCAN_CACHE_CAP: usize = 32;
/// Entries older than this are not joinable (a BSS that
/// stopped beaconing is gone, however strong it was).
pub const SCAN_MAX_AGE_MS: u64 = 30_000;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BssEntry {
    pub bssid: Mac,
    pub ssid: [u8; 32],
    pub ssid_len: usize,
    pub channel: u8,
    pub rssi_dbm: i8,
    pub security: Security,
    pub capability: u16,
    pub last_seen_ms: u64,
}

impl BssEntry {
    pub fn ssid_bytes(&self) -> &[u8] {
        &self.ssid[..self.ssid_len.min(32)]
    }
    /// SSIDs are octet strings from the air: display form
    /// replaces controls and non-ASCII with '?' so a hostile
    /// SSID cannot forge log lines or terminal escapes.
    pub fn ssid_display(&self, out: &mut [u8]) -> usize {
        let mut n = 0;
        for &b in self.ssid_bytes() {
            if n >= out.len() {
                break;
            }
            out[n] = if (0x20..0x7F).contains(&b) { b } else { b'?' };
            n += 1;
        }
        n
    }
    fn joinable(&self, policy: JoinPolicy) -> bool {
        match (policy, self.security) {
            (_, Security::LegacyOrBroken) => false,
            (JoinPolicy::RequirePskCcmp, Security::Open) => false,
            _ => true,
        }
    }
}

fn classify_security(capability: Capability, ies: &[u8]) -> Security {
    match find_ie(ies, IE_RSN) {
        Some(rsn) => match parse_rsn(rsn) {
            Ok(info) if info.supports_psk_ccmp() => Security::Wpa2PskCcmp,
            Ok(info) if info.supports_sae()
                && info.pairwise[..info.pairwise_count].contains(&CIPHER_CCMP) =>
            {
                Security::Wpa3Sae
            }
            // RSN present but not a combination we can join
            // (TKIP-only, 802.1X-only, malformed): broken
            // for us, and crucially not "open".
            _ => Security::LegacyOrBroken,
        },
        None => {
            if capability.privacy() {
                Security::LegacyOrBroken // WEP era
            } else {
                Security::Open
            }
        }
    }
}

pub struct ScanCache {
    entries: [Option<BssEntry>; SCAN_CACHE_CAP],
    count: usize,
}

impl Default for ScanCache {
    fn default() -> Self {
        Self::new()
    }
}

impl ScanCache {
    pub const fn new() -> Self {
        ScanCache { entries: [None; SCAN_CACHE_CAP], count: 0 }
    }
    pub fn len(&self) -> usize {
        self.count
    }
    pub fn is_empty(&self) -> bool {
        self.count == 0
    }

    /// Record one beacon / probe-response frame. Returns
    /// false for anything that is not an infrastructure BSS
    /// announcement (other subtypes, IBSS, malformed).
    /// Re-observing a BSSID updates it in place; a full
    /// cache evicts the stalest entry.
    pub fn observe(
        &mut self,
        frame_bytes: &[u8],
        rssi_dbm: i8,
        channel_hint: u8,
        now_ms: u64,
    ) -> bool {
        let Ok(frame) = parse_frame(frame_bytes, false) else {
            return false;
        };
        if frame.fc.ty != FrameType::Management
            || !matches!(frame.fc.subtype, MGMT_BEACON | MGMT_PROBE_RESP)
        {
            return false;
        }
        let Some(bssid) = frame.addr3 else { return false };
        // addr2 is the transmitter; a beacon whose BSSID is
        // not its transmitter is spoof-shaped, refuse it.
        if frame.addr2 != Some(bssid) || is_multicast(&bssid) {
            return false;
        }
        let Ok((fixed, ies)) = mgmt_fixed(frame.fc.subtype, frame.body) else {
            return false;
        };
        let MgmtFixed::BeaconLike { capability, .. } = fixed else {
            return false;
        };
        if !capability.ess() || capability.ibss() {
            return false;
        }
        let Some(ssid) = ssid(ies) else { return false };
        let channel = ds_channel(ies)
            .filter(|c| channel_freq_mhz(*c).is_some())
            .unwrap_or(channel_hint);
        let mut entry = BssEntry {
            bssid,
            ssid: [0; 32],
            ssid_len: ssid.len(),
            channel,
            rssi_dbm,
            security: classify_security(capability, ies),
            capability: capability.0,
            last_seen_ms: now_ms,
        };
        entry.ssid[..ssid.len()].copy_from_slice(ssid);
        for slot in self.entries.iter_mut() {
            if let Some(e) = slot {
                if e.bssid == bssid {
                    *e = entry;
                    return true;
                }
            }
        }
        if self.count < SCAN_CACHE_CAP {
            for slot in self.entries.iter_mut() {
                if slot.is_none() {
                    *slot = Some(entry);
                    self.count += 1;
                    return true;
                }
            }
        }
        // Full: evict the stalest (oldest last-seen).
        let mut oldest = 0usize;
        let mut oldest_ms = u64::MAX;
        for (i, slot) in self.entries.iter().enumerate() {
            if let Some(e) = slot {
                if e.last_seen_ms < oldest_ms {
                    oldest_ms = e.last_seen_ms;
                    oldest = i;
                }
            }
        }
        self.entries[oldest] = Some(entry);
        true
    }

    /// Strongest joinable BSS for `ssid_wanted` under
    /// `policy`, ignoring entries older than
    /// SCAN_MAX_AGE_MS. Ties break on channel then BSSID
    /// so the choice is deterministic.
    pub fn best_for_ssid(
        &self,
        ssid_wanted: &[u8],
        policy: JoinPolicy,
        now_ms: u64,
    ) -> Option<BssEntry> {
        let mut best: Option<BssEntry> = None;
        for slot in self.entries.iter() {
            let Some(e) = slot else { continue };
            if e.ssid_bytes() != ssid_wanted || !e.joinable(policy) {
                continue;
            }
            if now_ms.saturating_sub(e.last_seen_ms) > SCAN_MAX_AGE_MS {
                continue;
            }
            let better = match &best {
                None => true,
                Some(b) => {
                    e.rssi_dbm > b.rssi_dbm
                        || (e.rssi_dbm == b.rssi_dbm
                            && (e.channel, e.bssid) < (b.channel, b.bssid))
                }
            };
            if better {
                best = Some(*e);
            }
        }
        best
    }
}

// ============================ EAPOL-Key ===========================
//
// The WPA2 4-way handshake carrier (802.1X EAPOL, key
// descriptor type 2 = RSN). Parsing/classification only:
// MIC verification and PTK derivation need HMAC-SHA1 and
// the PMK, which live with the future supplicant — this
// layer guarantees the supplicant only ever sees bounded,
// structurally sound messages with a replay counter it
// can check for monotonicity.

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EapolMessage {
    One,
    Two,
    Three,
    Four,
    /// Bit pattern that is none of the four (group-key
    /// handshake shares some shapes; the supplicant
    /// decides by state, this only classifies).
    Other,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EapolKey<'a> {
    pub version: u8,
    pub descriptor_type: u8,
    pub key_info: u16,
    pub key_len: u16,
    pub replay_counter: u64,
    pub nonce: [u8; 32],
    pub mic: [u8; 16],
    pub key_data: &'a [u8],
}

impl EapolKey<'_> {
    fn bit(&self, n: u16) -> bool {
        self.key_info & (1 << n) != 0
    }
    pub fn pairwise(&self) -> bool {
        self.bit(3)
    }
    pub fn install(&self) -> bool {
        self.bit(6)
    }
    pub fn ack(&self) -> bool {
        self.bit(7)
    }
    pub fn mic_present(&self) -> bool {
        self.bit(8)
    }
    pub fn secure(&self) -> bool {
        self.bit(9)
    }
    pub fn encrypted_key_data(&self) -> bool {
        self.bit(12)
    }
    pub fn message(&self) -> EapolMessage {
        match (
            self.ack(),
            self.mic_present(),
            self.install(),
            self.secure(),
        ) {
            (true, false, false, false) => EapolMessage::One,
            (false, true, false, false) => EapolMessage::Two,
            (true, true, true, true) => EapolMessage::Three,
            (false, true, false, true) => EapolMessage::Four,
            _ => EapolMessage::Other,
        }
    }
}

/// Parse an EAPOL-Key packet (the payload after LLC/SNAP
/// ethertype 0x888E). Declared lengths are believed only
/// after bounds-checking against the packet.
pub fn parse_eapol_key(p: &[u8]) -> Result<EapolKey<'_>, Error> {
    // 4-byte EAPOL header + 95-byte key body minimum.
    if p.len() < 4 + 95 {
        return Err(Error::TooShort);
    }
    if p[1] != 3 {
        return Err(Error::Malformed); // not an EAPOL-Key packet
    }
    let declared = u16::from_be_bytes([p[2], p[3]]) as usize;
    if declared < 95 || 4 + declared > p.len() {
        return Err(Error::Truncated);
    }
    let body = &p[4..4 + declared];
    let key_data_len = u16::from_be_bytes([body[93], body[94]]) as usize;
    if 95 + key_data_len > declared {
        return Err(Error::Truncated);
    }
    let mut nonce = [0u8; 32];
    nonce.copy_from_slice(&body[13..45]);
    let mut mic = [0u8; 16];
    mic.copy_from_slice(&body[77..93]);
    Ok(EapolKey {
        version: p[0],
        descriptor_type: body[0],
        key_info: u16::from_be_bytes([body[1], body[2]]),
        key_len: u16::from_be_bytes([body[3], body[4]]),
        replay_counter: u64::from_be_bytes([
            body[5], body[6], body[7], body[8], body[9], body[10], body[11],
            body[12],
        ]),
        nonce,
        mic,
        key_data: &body[95..95 + key_data_len],
    })
}

/// Replay counters must strictly increase within a
/// handshake; an equal or backwards counter is a replay.
pub fn eapol_replay_ok(previous: u64, next: u64) -> bool {
    next > previous
}

/// In-kernel self-test (pure logic; host test in
/// `tests/wireless_host_test.rs` is the thorough one).
/// Returns (pass, fail).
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
    // CRC-32 known answer ("123456789" check value).
    check(crc32(b"123456789") == 0xCBF4_3926);
    let src: Mac = [0x02, 0x11, 0x22, 0x33, 0x44, 0x55];
    let bssid: Mac = [0x00, 0xaa, 0xbb, 0xcc, 0xdd, 0xee];
    let mut buf = [0u8; 256];
    let n = build_probe_request(&mut buf, &src, b"LenaNet", 7).unwrap_or(0);
    check(n > 24);
    match parse_frame(&buf[..n], false) {
        Ok(f) => {
            check(f.fc.subtype == MGMT_PROBE_REQ);
            check(f.seq == 7);
            check(ssid(f.body) == Some(&b"LenaNet"[..]));
        }
        Err(_) => check(false),
    }
    let mut rsn = [0u8; 32];
    let rn = rsn_psk_ccmp_value(&mut rsn).unwrap_or(0);
    match parse_rsn(&rsn[..rn]) {
        Ok(info) => check(info.supports_psk_ccmp()),
        Err(_) => check(false),
    }
    let n = build_assoc_request(&mut buf, &src, &bssid, b"LenaNet", &rsn[..rn], 9)
        .unwrap_or(0);
    match parse_frame(&buf[..n], false) {
        Ok(f) => match mgmt_fixed(f.fc.subtype, f.body) {
            Ok((_, ies)) => check(find_ie(ies, IE_RSN).is_some()),
            Err(_) => check(false),
        },
        Err(_) => check(false),
    }
    // Scan cache + anti-downgrade join policy (slice D):
    // open evil twin stronger than the WPA2 AP must not win
    // a RequirePskCcmp join.
    {
        let beacon = |bssid: &Mac, cap: u16, rsn: &[u8]| -> [u8; 128] {
            let mut f = [0u8; 128];
            let fc = FrameControl {
                version: 0, ty: FrameType::Management, subtype: MGMT_BEACON,
                to_ds: false, from_ds: false, more_frag: false, retry: false,
                power_mgmt: false, more_data: false, protected: false,
                order: false,
            };
            f[..2].copy_from_slice(&fc.encode());
            f[4..10].copy_from_slice(&BROADCAST);
            f[10..16].copy_from_slice(bssid);
            f[16..22].copy_from_slice(bssid);
            // fixed: timestamp(8) interval(2) capability(2)
            f[32..34].copy_from_slice(&100u16.to_le_bytes());
            f[34..36].copy_from_slice(&cap.to_le_bytes());
            let mut n = 36;
            f[n] = IE_SSID;
            f[n + 1] = 7;
            f[n + 2..n + 9].copy_from_slice(b"HomeNet");
            n += 9;
            if !rsn.is_empty() {
                f[n] = IE_RSN;
                f[n + 1] = rsn.len() as u8;
                f[n + 2..n + 2 + rsn.len()].copy_from_slice(rsn);
                n += 2 + rsn.len();
            }
            let _ = n;
            f
        };
        let mut cache = ScanCache::new();
        let f = beacon(&bssid, 0x0011, &rsn[..rn]);
        check(cache.observe(&f, -70, 6, 1_000));
        let twin: Mac = [0x02, 0x66, 0x66, 0x66, 0x66, 0x66];
        let f = beacon(&twin, 0x0001, &[]);
        check(cache.observe(&f, -40, 6, 1_100));
        check(
            cache
                .best_for_ssid(b"HomeNet", JoinPolicy::RequirePskCcmp, 2_000)
                .map(|e| e.bssid)
                == Some(bssid),
        );
        // EAPOL-Key message 1 classification + replay rule.
        let mut eapol = [0u8; 99];
        eapol[0] = 2;
        eapol[1] = 3;
        eapol[2..4].copy_from_slice(&95u16.to_be_bytes());
        eapol[4] = 2;
        eapol[5..7].copy_from_slice(&0x008Au16.to_be_bytes());
        eapol[9..17].copy_from_slice(&7u64.to_be_bytes());
        match parse_eapol_key(&eapol) {
            Ok(k) => {
                check(k.message() == EapolMessage::One);
                check(k.replay_counter == 7);
            }
            Err(_) => check(false),
        }
        check(eapol_replay_ok(7, 8) && !eapol_replay_ok(7, 7));
    }
    check(channel_freq_mhz(6) == Some(2437));
    check(freq_channel(2437) == Some(6));
    check(parse_frame(&[0x80], false).is_err());
    (pass, fail)
}
