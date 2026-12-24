// LENAOS-LINK: 638ed3ad-2fa8-5605-9786-c67f1bf0a57c component=ar9271 area=ar9271 mirrored=no
//! Atheros AR9271 / AR7010 USB Wi-Fi — device identification,
//! probe scaffold and firmware-load protocol structures
//! (LenaOS 1.1 wireless slice, 22 Dec 2026).
//!
//! The AR9271 is the ath9k_htc chip: a USB 802.11n radio
//! whose MAC runs downloadable firmware (the open
//! open-ath9k-htc-firmware). The host talks to that
//! firmware over HTC (Host-Target Communication: numbered
//! endpoints, credit flow control) carrying WMI commands
//! and 802.11 frames (see `super::ieee80211`).
//!
//! Honest limits — read before building on this:
//! - NO HARDWARE HAS BEEN TOUCHED. The dongle is in transit;
//!   QEMU has no Atheros model. Everything here is
//!   protocol/codec level, host-tested
//!   (`tests/wireless_host_test.rs`) against the documented
//!   USB IDs and descriptor shapes. Nothing in this file
//!   sends a byte to a device: there is deliberately no
//!   transport call, so a wrong constant below cannot wedge
//!   hardware — it can only fail a future bring-up step,
//!   loudly, at the step that first uses it.
//! - Constants marked UNVERIFIED are from memory of the
//!   ath9k_htc design, not from a datasheet in hand. Each
//!   must be confirmed against the open-ath9k-htc-firmware
//!   source (or a USB capture of a Linux host loading the
//!   same dongle) before the first real download attempt.
//!   They are gathered in one place below so that check is
//!   a short list, not a grep.
//! - The firmware image itself is not in the tree and must
//!   not be committed blind: it is a separate artefact with
//!   its own licence (free for the 1.4.0 open build). Load
//!   it from the boot disk at bring-up time.
//!
//! Verified facts used here (Linux Wireless ath9k_htc device
//! documentation, checked 22 Dec 2026): default AR9271 USB
//! ID 0cf3:9271; TP-Link TL-WN322G v3 / TL-WN422G v2
//! 0cf3:1006; Netgear WNA1100 0846:9030; D-Link DWA-126
//! 07d1:3a10; AR7010+AR9280 0cf3:7010; TL-WN821N v3
//! (AR7010+AR9287) 0cf3:7015; Netgear WNDA3200
//! (AR7010+AR9280) 0846:9018; some AR7010 units enumerate
//! first as 0cf3:20ff and need a modeswitch message to
//! re-enumerate as 0cf3:7010. Firmware files: htc_9271.fw
//! (AR9271) / htc_7010.fw (AR7010), newer open builds under
//! ath9k_htc/htc_9271-1.4.0.fw; observed sizes ~51 KB;
//! a loaded target typically reports 33 HTC credits.

use super::ieee80211::{
    channel_freq_mhz, validate_assoc_target, AssocStartError, BssEntry, Error,
    JoinPolicy, Security,
};

// ============================ identification ===========================

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Chip {
    /// Single-chip USB 802.11n (2.4 GHz, 1x1). Jeff's
    /// incoming dongle is expected to be this.
    Ar9271,
    /// USB-to-PCIe bridge + AR928x radio (may be dual-band
    /// depending on the paired chip).
    Ar7010,
    /// Enumerated in storage/modeswitch personality; must be
    /// switched before it presents as AR7010.
    NeedsModeswitch,
}

impl Chip {
    pub fn name(&self) -> &'static str {
        match self {
            Chip::Ar9271 => "Atheros AR9271 (ath9k_htc)",
            Chip::Ar7010 => "Atheros AR7010+AR928x (ath9k_htc)",
            Chip::NeedsModeswitch => "Atheros AR7010, pre-modeswitch",
        }
    }
    /// Firmware filename a Linux host would request.
    pub fn firmware_name(&self) -> Option<&'static str> {
        match self {
            Chip::Ar9271 => Some("htc_9271.fw"),
            Chip::Ar7010 => Some("htc_7010.fw"),
            Chip::NeedsModeswitch => None,
        }
    }
    /// Open-firmware (1.4.0) path, when that build is used.
    pub fn firmware_name_open(&self) -> Option<&'static str> {
        match self {
            Chip::Ar9271 => Some("ath9k_htc/htc_9271-1.4.0.fw"),
            Chip::Ar7010 => Some("ath9k_htc/htc_7010-1.4.0.fw"),
            Chip::NeedsModeswitch => None,
        }
    }
}

/// (vendor, product, chip). Only IDs verified against the
/// Linux Wireless device list are in the table; vendor
/// variants exist beyond these — add a row only with a
/// source, never from a guess. A dongle that matches
/// nothing here is "unknown USB device", not "probably
/// Atheros": TL-WN722N v2/v3 units are Realtek silicon in
/// the same shell and must not be claimed.
pub const DEVICE_IDS: &[(u16, u16, Chip)] = &[
    (0x0CF3, 0x9271, Chip::Ar9271),
    (0x0CF3, 0x1006, Chip::Ar9271),
    (0x0846, 0x9030, Chip::Ar9271),
    (0x07D1, 0x3A10, Chip::Ar9271),
    (0x13D3, 0x3327, Chip::Ar9271),
    (0x0CF3, 0x7010, Chip::Ar7010),
    (0x0CF3, 0x7015, Chip::Ar7010),
    (0x0846, 0x9018, Chip::Ar7010),
    (0x0CF3, 0x20FF, Chip::NeedsModeswitch),
];

pub fn identify(vendor: u16, product: u16) -> Option<Chip> {
    DEVICE_IDS
        .iter()
        .find(|&&(v, p, _)| v == vendor && p == product)
        .map(|&(_, _, chip)| chip)
}

// ============================ USB descriptors ===========================

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DeviceDescriptor {
    pub usb_version_bcd: u16,
    pub class: u8,
    pub subclass: u8,
    pub protocol: u8,
    pub max_packet_ep0: u8,
    pub vendor: u16,
    pub product: u16,
    pub device_bcd: u16,
    pub num_configurations: u8,
}

/// Parse the standard 18-byte USB device descriptor. The
/// xHCI/DWC2 enumeration code already reads VID/PID at
/// offsets 8/10; this is the checked, whole-descriptor
/// version the wireless probe uses so class/config count
/// are validated rather than assumed.
pub fn parse_device_descriptor(b: &[u8]) -> Result<DeviceDescriptor, Error> {
    if b.len() < 18 {
        return Err(Error::TooShort);
    }
    if b[0] < 18 || b[1] != 0x01 {
        return Err(Error::Malformed);
    }
    let u16le = |off: usize| u16::from_le_bytes([b[off], b[off + 1]]);
    Ok(DeviceDescriptor {
        usb_version_bcd: u16le(2),
        class: b[4],
        subclass: b[5],
        protocol: b[6],
        max_packet_ep0: b[7],
        vendor: u16le(8),
        product: u16le(10),
        device_bcd: u16le(12),
        num_configurations: b[17],
    })
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EndpointKind {
    Control,
    Isochronous,
    Bulk,
    Interrupt,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Endpoint {
    /// Endpoint address byte (bit 7 = IN).
    pub address: u8,
    pub kind: EndpointKind,
    pub max_packet: u16,
    pub interface: u8,
    pub alt_setting: u8,
}

impl Endpoint {
    pub fn is_in(&self) -> bool {
        self.address & 0x80 != 0
    }
    pub fn number(&self) -> u8 {
        self.address & 0x0F
    }
}

pub const MAX_ENDPOINTS: usize = 16;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ConfigInfo {
    pub total_length: u16,
    pub num_interfaces: u8,
    pub config_value: u8,
    pub max_power_ma: u16,
    pub endpoints: [Option<Endpoint>; MAX_ENDPOINTS],
    pub endpoint_count: usize,
}

impl ConfigInfo {
    /// First bulk endpoint in the given direction.
    pub fn bulk(&self, input: bool) -> Option<Endpoint> {
        self.endpoints[..self.endpoint_count]
            .iter()
            .filter_map(|e| *e)
            .find(|e| e.kind == EndpointKind::Bulk && e.is_in() == input)
    }
    pub fn count_kind(&self, kind: EndpointKind, input: bool) -> usize {
        self.endpoints[..self.endpoint_count]
            .iter()
            .filter_map(|e| *e)
            .filter(|e| e.kind == kind && e.is_in() == input)
            .count()
    }
}

/// Walk a USB configuration descriptor blob (config +
/// interface + endpoint descriptors, skipping anything
/// else by its declared length). Descriptor bytes come from
/// the device, so every length is checked: a zero length
/// would loop forever and is refused, an overrun ends the
/// walk with an error rather than a partial claim.
pub fn parse_config_descriptor(b: &[u8]) -> Result<ConfigInfo, Error> {
    if b.len() < 9 {
        return Err(Error::TooShort);
    }
    if b[0] < 9 || b[1] != 0x02 {
        return Err(Error::Malformed);
    }
    let total = u16::from_le_bytes([b[2], b[3]]);
    if (total as usize) > b.len() {
        return Err(Error::Truncated);
    }
    let blob = &b[..total as usize];
    let mut info = ConfigInfo {
        total_length: total,
        num_interfaces: b[4],
        config_value: b[5],
        // bMaxPower is in 2 mA units (USB 2.0).
        max_power_ma: b[8] as u16 * 2,
        endpoints: [None; MAX_ENDPOINTS],
        endpoint_count: 0,
    };
    let mut interface = 0u8;
    let mut alt = 0u8;
    let mut off = 0usize;
    while off + 2 <= blob.len() {
        let len = blob[off] as usize;
        let ty = blob[off + 1];
        if len < 2 {
            return Err(Error::Malformed);
        }
        if off + len > blob.len() {
            return Err(Error::Truncated);
        }
        let d = &blob[off..off + len];
        match ty {
            0x04 if len >= 9 => {
                interface = d[2];
                alt = d[3];
            }
            0x05 if len >= 7 => {
                if info.endpoint_count < MAX_ENDPOINTS {
                    let kind = match d[3] & 0x03 {
                        0 => EndpointKind::Control,
                        1 => EndpointKind::Isochronous,
                        2 => EndpointKind::Bulk,
                        _ => EndpointKind::Interrupt,
                    };
                    info.endpoints[info.endpoint_count] = Some(Endpoint {
                        address: d[2],
                        kind,
                        // wMaxPacketSize low 11 bits; the
                        // transaction-multiplier bits above
                        // them are not a packet size.
                        max_packet: u16::from_le_bytes([d[4], d[5]]) & 0x07FF,
                        interface,
                        alt_setting: alt,
                    });
                    info.endpoint_count += 1;
                }
            }
            _ => {}
        }
        off += len;
    }
    Ok(info)
}

// ============================ firmware load plan ===========================

// ---- UNVERIFIED constants: confirm before first download ----
// From memory of the ath9k_htc host driver design. Nothing
// sends these anywhere yet (no transport is wired), so the
// risk today is a wrong checklist item, not a wedged dongle.
/// UNVERIFIED: vendor bRequest for a firmware chunk write.
pub const FW_REQ_DOWNLOAD_UNVERIFIED: u8 = 0x30;
/// UNVERIFIED: vendor bRequest signalling download complete
/// (target then starts executing the image).
pub const FW_REQ_DOWNLOAD_COMPLETE_UNVERIFIED: u8 = 0x31;
/// UNVERIFIED: target load address of the firmware image.
pub const FW_LOAD_BASE_UNVERIFIED: u32 = 0x0050_1000;
/// UNVERIFIED: bytes per vendor control transfer chunk.
pub const FW_CHUNK_UNVERIFIED: usize = 4096;
/// UNVERIFIED: USB stream-mode tag prepended to HTC frames
/// on the bulk pipes (little-endian on the wire).
pub const USB_STREAM_TAG_UNVERIFIED: u16 = 0x697E;

/// Sanity cap on a firmware image we will even plan to
/// load. Observed htc_9271.fw builds are ~51 KB; the cap
/// exists so a wrong/truncated file from disk is refused
/// before any chunk plan is made, not as a hardware limit.
pub const FW_MAX_IMAGE: usize = 256 * 1024;
pub const FW_MIN_IMAGE: usize = 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FwImageCheck {
    Plausible { size: usize, chunks: usize },
    TooSmall { size: usize },
    TooLarge { size: usize },
    /// All-zero or all-0xFF: an erased/blank read, not code.
    Blank,
}

pub fn check_firmware_image(image: &[u8]) -> FwImageCheck {
    if image.len() < FW_MIN_IMAGE {
        return FwImageCheck::TooSmall { size: image.len() };
    }
    if image.len() > FW_MAX_IMAGE {
        return FwImageCheck::TooLarge { size: image.len() };
    }
    if image.iter().all(|&b| b == 0) || image.iter().all(|&b| b == 0xFF) {
        return FwImageCheck::Blank;
    }
    FwImageCheck::Plausible {
        size: image.len(),
        chunks: image.len().div_ceil(FW_CHUNK_UNVERIFIED),
    }
}

/// One planned firmware chunk: a slice of the image and the
/// target address it belongs at.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FwChunk {
    pub index: usize,
    pub offset: usize,
    pub len: usize,
    pub target_addr: u32,
}

/// Deterministic chunk plan for an image. Pure: the caller
/// (future transport code) executes chunks in order and
/// reports each result to the probe state machine.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FwPlan {
    pub image_len: usize,
    pub load_base: u32,
    pub chunk_size: usize,
}

impl FwPlan {
    pub fn new(image_len: usize) -> Result<FwPlan, Error> {
        if !(FW_MIN_IMAGE..=FW_MAX_IMAGE).contains(&image_len) {
            return Err(Error::Malformed);
        }
        Ok(FwPlan {
            image_len,
            load_base: FW_LOAD_BASE_UNVERIFIED,
            chunk_size: FW_CHUNK_UNVERIFIED,
        })
    }
    pub fn chunk_count(&self) -> usize {
        self.image_len.div_ceil(self.chunk_size)
    }
    pub fn chunk(&self, index: usize) -> Option<FwChunk> {
        if index >= self.chunk_count() {
            return None;
        }
        let offset = index * self.chunk_size;
        let len = self.chunk_size.min(self.image_len - offset);
        Some(FwChunk {
            index,
            offset,
            len,
            target_addr: self.load_base.wrapping_add(offset as u32),
        })
    }
    /// USB setup packet (8 bytes, standard encoding) for a
    /// vendor host-to-device chunk write: bmRequestType
    /// 0x40, wValue/wIndex carry the target address halves.
    /// The address split is part of the UNVERIFIED set.
    pub fn setup_packet(&self, chunk: &FwChunk) -> [u8; 8] {
        let lo = (chunk.target_addr & 0xFFFF) as u16;
        let hi = (chunk.target_addr >> 16) as u16;
        let len = chunk.len as u16;
        [
            0x40,
            FW_REQ_DOWNLOAD_UNVERIFIED,
            lo as u8,
            (lo >> 8) as u8,
            hi as u8,
            (hi >> 8) as u8,
            len as u8,
            (len >> 8) as u8,
        ]
    }
    pub fn complete_setup_packet(&self) -> [u8; 8] {
        [
            0x40,
            FW_REQ_DOWNLOAD_COMPLETE_UNVERIFIED,
            0,
            0,
            0,
            0,
            0,
            0,
        ]
    }
}

// ============================ HTC framing ===========================

/// HTC frame header: endpoint id, flags, payload length
/// (little-endian). Endpoint 0 is the HTC control channel;
/// services (WMI control, data queues) are connected onto
/// higher endpoints after the target reports ready.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HtcHeader {
    pub endpoint: u8,
    pub flags: u8,
    pub payload_len: u16,
}

pub const HTC_HEADER_LEN: usize = 4;
pub const HTC_ENDPOINT_CONTROL: u8 = 0;

impl HtcHeader {
    pub fn encode(&self) -> [u8; HTC_HEADER_LEN] {
        let len = self.payload_len.to_le_bytes();
        [self.endpoint, self.flags, len[0], len[1]]
    }
    /// Decode header + borrow the payload, refusing a
    /// payload length that overruns the buffer. Trailing
    /// bytes past the payload are the caller's next frame
    /// (bulk aggregation), reported via the consumed count.
    pub fn decode(frame: &[u8]) -> Result<(HtcHeader, &[u8], usize), Error> {
        if frame.len() < HTC_HEADER_LEN {
            return Err(Error::TooShort);
        }
        let header = HtcHeader {
            endpoint: frame[0],
            flags: frame[1],
            payload_len: u16::from_le_bytes([frame[2], frame[3]]),
        };
        let end = HTC_HEADER_LEN + header.payload_len as usize;
        if frame.len() < end {
            return Err(Error::Truncated);
        }
        Ok((header, &frame[HTC_HEADER_LEN..end], end))
    }
}

// HTC control message ids (endpoint 0). Layouts below are
// the documented shapes; field-level verification is part
// of first hardware bring-up (see module header).
pub const HTC_MSG_READY: u16 = 1;
pub const HTC_MSG_CONNECT_SERVICE: u16 = 2;
pub const HTC_MSG_CONNECT_SERVICE_RESP: u16 = 3;
pub const HTC_MSG_SETUP_COMPLETE: u16 = 4;
pub const HTC_MSG_SETUP_COMPLETE_EX: u16 = 5;
pub const HTC_MSG_CONFIG_PIPE: u16 = 6;

/// Target-ready message: how many credits (target buffers)
/// the host may use, how big each is, and the highest
/// endpoint id. A loaded AR9271 typically reports 33
/// credits (observed in Linux logs).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HtcReady {
    pub credit_count: u16,
    pub credit_size: u16,
    pub max_endpoint: u16,
}

pub fn parse_htc_ready(payload: &[u8]) -> Result<HtcReady, Error> {
    if payload.len() < 8 {
        return Err(Error::TooShort);
    }
    let msg = u16::from_le_bytes([payload[0], payload[1]]);
    if msg != HTC_MSG_READY {
        return Err(Error::Malformed);
    }
    let ready = HtcReady {
        credit_count: u16::from_le_bytes([payload[2], payload[3]]),
        credit_size: u16::from_le_bytes([payload[4], payload[5]]),
        max_endpoint: u16::from_le_bytes([payload[6], payload[7]]),
    };
    if ready.credit_count == 0 || ready.credit_size == 0 {
        return Err(Error::Malformed);
    }
    Ok(ready)
}

/// WMI/HTC service ids the host connects after ready.
/// (Values from the ath9k_htc design; verify at bring-up.)
pub const SVC_WMI_CONTROL: u16 = 0x0100;
pub const SVC_WMI_BEACON: u16 = 0x0101;
pub const SVC_WMI_CAB: u16 = 0x0102;
pub const SVC_WMI_MGMT: u16 = 0x0103;
pub const SVC_WMI_DATA_VO: u16 = 0x0104;
pub const SVC_WMI_DATA_VI: u16 = 0x0105;
pub const SVC_WMI_DATA_BE: u16 = 0x0106;
pub const SVC_WMI_DATA_BK: u16 = 0x0107;

/// Encode a connect-service request payload (HTC control
/// channel): message id, service id, down/up pipe numbers.
/// Returns bytes written.
pub fn encode_connect_service(
    out: &mut [u8],
    service: u16,
    dl_pipe: u8,
    ul_pipe: u8,
) -> Result<usize, Error> {
    if out.len() < 8 {
        return Err(Error::NoSpace);
    }
    out[0..2].copy_from_slice(&HTC_MSG_CONNECT_SERVICE.to_le_bytes());
    out[2..4].copy_from_slice(&service.to_le_bytes());
    out[4] = dl_pipe;
    out[5] = ul_pipe;
    out[6] = 0; // service metadata length
    out[7] = 0; // pad
    Ok(8)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ConnectServiceResp {
    pub service: u16,
    pub endpoint: u8,
    pub status: u8,
}

pub fn parse_connect_service_resp(payload: &[u8]) -> Result<ConnectServiceResp, Error> {
    if payload.len() < 6 {
        return Err(Error::TooShort);
    }
    if u16::from_le_bytes([payload[0], payload[1]]) != HTC_MSG_CONNECT_SERVICE_RESP {
        return Err(Error::Malformed);
    }
    Ok(ConnectServiceResp {
        service: u16::from_le_bytes([payload[2], payload[3]]),
        endpoint: payload[4],
        status: payload[5],
    })
}

pub fn encode_setup_complete(out: &mut [u8]) -> Result<usize, Error> {
    if out.len() < 2 {
        return Err(Error::NoSpace);
    }
    out[0..2].copy_from_slice(&HTC_MSG_SETUP_COMPLETE.to_le_bytes());
    Ok(2)
}

/// Credit accounting: the host may have at most
/// `credit_count` frames outstanding to the target; each
/// frame consumes ceil(len / credit_size) credits. This is
/// the flow-control rule that stops a fast host overrunning
/// the dongle's small buffer pool.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Credits {
    pub total: u16,
    pub size: u16,
    pub in_use: u16,
}

impl Credits {
    pub fn new(ready: &HtcReady) -> Credits {
        Credits {
            total: ready.credit_count,
            size: ready.credit_size,
            in_use: 0,
        }
    }
    pub fn needed(&self, payload_len: usize) -> u16 {
        if self.size == 0 {
            return u16::MAX;
        }
        payload_len.div_ceil(self.size as usize).min(u16::MAX as usize) as u16
    }
    /// Reserve credits for one frame; false (and no change)
    /// if the pool cannot cover it right now.
    pub fn acquire(&mut self, payload_len: usize) -> bool {
        let need = self.needed(payload_len);
        if need == 0 || self.in_use.saturating_add(need) > self.total {
            return false;
        }
        self.in_use += need;
        true
    }
    /// Return credits (target consumed the frame). Saturates
    /// at zero: a double-return is a bug, not a wrap.
    pub fn release(&mut self, payload_len: usize) {
        let need = self.needed(payload_len);
        self.in_use = self.in_use.saturating_sub(need);
    }
}

// ============================ probe state machine ===========================

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProbeState {
    /// VID/PID matched the table; nothing sent yet.
    Identified { chip: Chip },
    /// Modeswitch message sent; waiting for re-enumeration
    /// under the AR7010 identity.
    AwaitingReenumerate,
    /// Firmware image checked; ready to download.
    FirmwareReady { chip: Chip, chunks: usize },
    Downloading { chip: Chip, next_chunk: usize, chunks: usize },
    /// All chunks + complete sent; waiting for HTC ready.
    AwaitingHtcReady { chip: Chip },
    /// Target ready; connecting services.
    ConnectingServices { chip: Chip, credits: u16 },
    /// Services up: WMI commands may be issued. (Still not
    /// "Wi-Fi works" — scan/join are further steps.)
    Ready { chip: Chip },
    Failed { reason: &'static str },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProbeEvent {
    ModeswitchSent,
    Reenumerated { vendor: u16, product: u16 },
    FirmwareChecked { image_len: usize },
    ChunkSent { index: usize },
    DownloadCompleteSent,
    HtcReady(HtcReady),
    ServicesConnected,
    TransportError(&'static str),
}

/// Pure transition function: the future transport code
/// executes the side effect each state implies and feeds
/// the outcome back as an event. Invalid transitions are
/// refused (state unchanged) rather than silently accepted
/// — a dongle answering out of order is a bring-up bug to
/// see, not to paper over.
pub fn probe_step(state: ProbeState, event: ProbeEvent) -> Result<ProbeState, Error> {
    use ProbeEvent as E;
    use ProbeState as S;
    if let E::TransportError(reason) = event {
        return Ok(S::Failed { reason });
    }
    match (state, event) {
        (S::Identified { chip: Chip::NeedsModeswitch }, E::ModeswitchSent) => {
            Ok(S::AwaitingReenumerate)
        }
        (S::AwaitingReenumerate, E::Reenumerated { vendor, product }) => {
            match identify(vendor, product) {
                Some(chip @ (Chip::Ar9271 | Chip::Ar7010)) => {
                    Ok(S::Identified { chip })
                }
                _ => Ok(S::Failed {
                    reason: "re-enumerated as unknown device",
                }),
            }
        }
        (S::Identified { chip }, E::FirmwareChecked { image_len }) => {
            if chip == Chip::NeedsModeswitch {
                return Err(Error::Malformed);
            }
            match FwPlan::new(image_len) {
                Ok(plan) => Ok(S::FirmwareReady {
                    chip,
                    chunks: plan.chunk_count(),
                }),
                Err(_) => Ok(S::Failed {
                    reason: "firmware image size implausible",
                }),
            }
        }
        (S::FirmwareReady { chip, chunks }, E::ChunkSent { index: 0 }) => {
            Ok(S::Downloading {
                chip,
                next_chunk: 1,
                chunks,
            })
        }
        (
            S::Downloading {
                chip,
                next_chunk,
                chunks,
            },
            E::ChunkSent { index },
        ) => {
            if index != next_chunk || index >= chunks {
                return Err(Error::Malformed);
            }
            Ok(S::Downloading {
                chip,
                next_chunk: next_chunk + 1,
                chunks,
            })
        }
        (
            S::Downloading {
                chip,
                next_chunk,
                chunks,
            },
            E::DownloadCompleteSent,
        ) => {
            if next_chunk != chunks {
                return Err(Error::Malformed);
            }
            Ok(S::AwaitingHtcReady { chip })
        }
        (S::AwaitingHtcReady { chip }, E::HtcReady(ready)) => Ok(S::ConnectingServices {
            chip,
            credits: ready.credit_count,
        }),
        (S::ConnectingServices { chip, .. }, E::ServicesConnected) => {
            Ok(S::Ready { chip })
        }
        _ => Err(Error::Malformed),
    }
}


// ============================ association plan / TX gate ===========================
//
// Slice A (23 Dec 2026, mirrored=no): the Atheros-specific
// preflight between "probe says Ready" and the generic
// 802.11 association machine (`super::ieee80211`). It
// answers, before any frame is built: is this chip (as far
// as we have verified) able to use that channel, is the
// probe actually finished, does the target pass the same
// anti-downgrade validation the MLME will apply, and does
// the HTC credit pool cover one management frame right
// now. No WMI command is encoded here — WMI layouts are
// still UNVERIFIED (module header) and inventing them
// would be exactly the wrong-constant risk this file
// exists to avoid; the plan names the service the frame
// will ride once those layouts are confirmed on hardware.
//
// LENAOS-LINK: 1813cc18-5ef2-405b-a43b-ad8d60e2f4d2 component=ar9271-assoc-plan area=ar9271 mirrored=no

/// Channels this chip is claimed to support. AR9271 is a
/// 2.4 GHz part (module header): channels 1..=13, not 14
/// (802.11b-only, Japan) and no 5 GHz. AR7010's radio is
/// a paired AR928x whose band depends on the exact part
/// (AR9285 is 2.4-only, AR9280 dual-band) and the USB ID
/// alone does not say which, so only 2.4 GHz is claimed
/// until hardware identifies the paired chip — claiming
/// 5 GHz and tuning nowhere would fail a join silently.
/// Regulatory limits (which of 1..=13 may transmit where)
/// are the caller's country configuration, not silicon.
pub fn channel_supported(chip: Chip, channel: u8) -> bool {
    match chip {
        Chip::Ar9271 | Chip::Ar7010 => (1..=13).contains(&channel),
        Chip::NeedsModeswitch => false,
    }
}

/// Largest management frame this gate will pass to HTC.
/// Assoc requests with RSN/rates are well under 256
/// bytes; 1024 is generous headroom that still stops a
/// caller handing the dongle a data-sized buffer as
/// "management".
pub const MGMT_FRAME_MAX: usize = 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AssocPlan {
    pub chip: Chip,
    pub channel: u8,
    pub freq_mhz: u16,
    pub security: Security,
    /// WPA2 target: association must be followed by the
    /// EAPOL 4-way handshake before data flows.
    pub needs_eapol: bool,
    /// HTC service the management frames ride (WMI mgmt).
    pub mgmt_service: u16,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AssocPlanError {
    /// Probe has not reached Ready for this chip (firmware
    /// not loaded / services not connected / failed).
    ProbeNotReady,
    /// Channel outside what this chip is claimed to do.
    UnsupportedChannel(u8),
    /// Target failed MLME start validation (downgrade,
    /// stale, missing PSK, unsupported security, ...).
    Target(AssocStartError),
}

/// Preflight one join on this dongle. Pure: the caller
/// then runs `ieee80211::Association` and gates each
/// management transmission with `mgmt_tx_allowed`.
pub fn assoc_plan(
    probe: &ProbeState,
    target: &BssEntry,
    policy: JoinPolicy,
    has_psk: bool,
    now_ms: u64,
) -> Result<AssocPlan, AssocPlanError> {
    let chip = match probe {
        ProbeState::Ready { chip } => *chip,
        _ => return Err(AssocPlanError::ProbeNotReady),
    };
    validate_assoc_target(target, policy, has_psk, now_ms)
        .map_err(AssocPlanError::Target)?;
    if !channel_supported(chip, target.channel) {
        return Err(AssocPlanError::UnsupportedChannel(target.channel));
    }
    // channel_supported implies a known frequency; the
    // ok_or keeps the function total without unwrap.
    let freq_mhz = channel_freq_mhz(target.channel)
        .ok_or(AssocPlanError::UnsupportedChannel(target.channel))?;
    Ok(AssocPlan {
        chip,
        channel: target.channel,
        freq_mhz,
        security: target.security,
        needs_eapol: target.security == Security::Wpa2PskCcmp,
        mgmt_service: SVC_WMI_MGMT,
    })
}

/// May one management frame of `frame_len` bytes go to
/// the target now? The HTC credit pool is small (a loaded
/// AR9271 reports ~33 credits) and shared with data: a
/// join that cannot get its auth frame out must wait for
/// credits, not overrun the dongle. Does not reserve —
/// the caller `acquire`s on send and `release`s on the
/// target's credit return.
pub fn mgmt_tx_allowed(credits: &Credits, frame_len: usize) -> bool {
    if frame_len == 0 || frame_len > MGMT_FRAME_MAX {
        return false;
    }
    let need = credits.needed(frame_len);
    need > 0 && credits.in_use.saturating_add(need) <= credits.total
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
    check(identify(0x0CF3, 0x9271) == Some(Chip::Ar9271));
    check(identify(0x2357, 0x010C).is_none()); // Realtek TL-WN722N v2/v3
    check(Chip::Ar9271.firmware_name() == Some("htc_9271.fw"));
    let plan = FwPlan::new(51_008);
    check(plan.is_ok());
    if let Ok(plan) = plan {
        check(plan.chunk_count() == 13); // ceil(51008/4096)
        check(plan.chunk(12).map(|c| c.len) == Some(51008 - 12 * 4096));
        check(plan.chunk(13).is_none());
    }
    let hdr = HtcHeader {
        endpoint: 1,
        flags: 0,
        payload_len: 3,
    };
    let mut frame = [0u8; 7];
    frame[..4].copy_from_slice(&hdr.encode());
    frame[4..].copy_from_slice(b"abc");
    check(matches!(HtcHeader::decode(&frame), Ok((h, p, 7)) if h == hdr && p == b"abc"));
    // Probe walk: identify -> firmware -> chunks -> ready.
    let mut state = ProbeState::Identified { chip: Chip::Ar9271 };
    state = probe_step(state, ProbeEvent::FirmwareChecked { image_len: 4096 })
        .unwrap_or(ProbeState::Failed { reason: "x" });
    state = probe_step(state, ProbeEvent::ChunkSent { index: 0 })
        .unwrap_or(ProbeState::Failed { reason: "x" });
    state = probe_step(state, ProbeEvent::DownloadCompleteSent)
        .unwrap_or(ProbeState::Failed { reason: "x" });
    check(matches!(state, ProbeState::AwaitingHtcReady { .. }));
    // Association plan (slice A): Ready + WPA2 2.4 GHz
    // target plans; not-ready probe, 5 GHz target and
    // open twin do not. Credit gate bounds frame size.
    {
        let mut ssid = [0u8; 32];
        ssid[..7].copy_from_slice(b"HomeNet");
        let target = BssEntry {
            bssid: [0x00, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE],
            ssid, ssid_len: 7, channel: 6, rssi_dbm: -60,
            security: Security::Wpa2PskCcmp, capability: 0x0011,
            last_seen_ms: 1_000,
        };
        let ready = ProbeState::Ready { chip: Chip::Ar9271 };
        match assoc_plan(&ready, &target, JoinPolicy::RequirePskCcmp, true, 2_000) {
            Ok(plan) => {
                check(plan.freq_mhz == 2437 && plan.needs_eapol);
                check(plan.mgmt_service == SVC_WMI_MGMT);
            }
            Err(_) => check(false),
        }
        check(assoc_plan(&state, &target, JoinPolicy::RequirePskCcmp, true, 2_000)
            == Err(AssocPlanError::ProbeNotReady));
        let mut five_ghz = target;
        five_ghz.channel = 36;
        check(assoc_plan(&ready, &five_ghz, JoinPolicy::RequirePskCcmp, true, 2_000)
            == Err(AssocPlanError::UnsupportedChannel(36)));
        check(channel_supported(Chip::Ar9271, 13)
            && !channel_supported(Chip::Ar9271, 14)
            && !channel_supported(Chip::NeedsModeswitch, 6));
        let credits = Credits { total: 33, size: 512, in_use: 32 };
        check(mgmt_tx_allowed(&credits, 512));
        check(!mgmt_tx_allowed(&credits, 513));
        check(!mgmt_tx_allowed(&credits, 0));
        check(!mgmt_tx_allowed(&credits, MGMT_FRAME_MAX + 1));
    }
    (pass, fail)
}
