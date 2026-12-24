//! Host test for the LenaOS 1.1 wireless protocol layer:
//! `ieee80211.rs` + `ar9271.rs` (net/drivers) and
//! `bt_wire.rs` (platform: H4, L2CAP reassembly, HIDP,
//! A2DP/SBC receive framing).
//!
//! Compiles standalone, no cargo / no kernel build:
//!   rustc -O --edition 2021 tests/wireless_host_test.rs -o /tmp/wireless_host_test
//!   /tmp/wireless_host_test
//!
//! No radio is involved anywhere: frames/packets are
//! hand-built, boundary cases follow the house recipe
//! (limit-1 / limit / limit+1), and every parser entry
//! point is fuzzed with seeded random bytes to prove it
//! refuses instead of panicking — 802.11 and Bluetooth
//! input is untrusted by definition.

// Driver API surface is deliberately complete (same
// dead_code policy as the kernel workspace).
#![allow(dead_code)]

#[path = "../kernel/src/common/net/drivers/ieee80211.rs"]
mod ieee80211;

// ar9271.rs refers to `super::ieee80211`; at the test
// crate root that resolves to the sibling module above,
// same shape as net::drivers in the kernel.
#[path = "../kernel/src/common/net/drivers/ar9271.rs"]
mod ar9271;

#[path = "../kernel/src/common/platform/bt_wire.rs"]
mod bt_wire;

use ar9271::*;
use bt_wire::*;
use ieee80211::*;

static mut CHECKS: usize = 0;

macro_rules! check {
    ($cond:expr, $msg:expr) => {{
        unsafe { CHECKS += 1 };
        if !$cond {
            panic!("CHECK FAILED ({}): {}", unsafe { CHECKS }, $msg);
        }
    }};
}

/// Deterministic PRNG (xorshift64*) so failures reproduce.
struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.0 = x;
        x.wrapping_mul(0x2545F4914F6CDD1D)
    }
    fn below(&mut self, n: usize) -> usize {
        (self.next() % n as u64) as usize
    }
    fn fill(&mut self, buf: &mut [u8]) {
        for b in buf.iter_mut() {
            *b = self.next() as u8;
        }
    }
}

const SRC: Mac = [0x02, 0x11, 0x22, 0x33, 0x44, 0x55];
const BSSID: Mac = [0x00, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE];

// ============================ 802.11 ===========================

fn test_fc_roundtrip() {
    for ty in [FrameType::Management, FrameType::Control, FrameType::Data] {
        for subtype in 0..16u8 {
            for flags in [0u8, 0xFF, 0x55, 0xAA] {
                let fc = FrameControl {
                    version: 0,
                    ty,
                    subtype,
                    to_ds: flags & 0x01 != 0,
                    from_ds: flags & 0x02 != 0,
                    more_frag: flags & 0x04 != 0,
                    retry: flags & 0x08 != 0,
                    power_mgmt: flags & 0x10 != 0,
                    more_data: flags & 0x20 != 0,
                    protected: flags & 0x40 != 0,
                    order: flags & 0x80 != 0,
                };
                check!(FrameControl::parse(fc.encode()) == fc, "fc roundtrip");
            }
        }
    }
}

fn beacon_frame() -> Vec<u8> {
    // Hand-built beacon: FC 0x80 0x00, duration 0,
    // dst broadcast, src=bssid=BSSID, seq 0x123,
    // timestamp, interval 100 TU, capability ESS+privacy,
    // SSID "LenaNet", rates, DS channel 6, RSN PSK/CCMP.
    let mut f = Vec::new();
    f.extend_from_slice(&[0x80, 0x00, 0, 0]);
    f.extend_from_slice(&BROADCAST);
    f.extend_from_slice(&BSSID);
    f.extend_from_slice(&BSSID);
    f.extend_from_slice(&(0x123u16 << 4).to_le_bytes());
    f.extend_from_slice(&123_456_789u64.to_le_bytes());
    f.extend_from_slice(&100u16.to_le_bytes());
    f.extend_from_slice(&0x0011u16.to_le_bytes());
    f.extend_from_slice(&[0, 7]);
    f.extend_from_slice(b"LenaNet");
    f.extend_from_slice(&[1, 4, 0x82, 0x84, 0x8B, 0x96]);
    f.extend_from_slice(&[3, 1, 6]);
    let mut rsn = [0u8; 32];
    let rn = rsn_psk_ccmp_value(&mut rsn).unwrap();
    f.push(48);
    f.push(rn as u8);
    f.extend_from_slice(&rsn[..rn]);
    f
}

fn test_beacon_parse() {
    let f = beacon_frame();
    let frame = parse_frame(&f, false).unwrap();
    check!(frame.fc.ty == FrameType::Management, "beacon type");
    check!(frame.fc.subtype == MGMT_BEACON, "beacon subtype");
    check!(frame.addr1 == BROADCAST, "beacon dst");
    check!(frame.addr2 == Some(BSSID), "beacon src");
    check!(frame.addr3 == Some(BSSID), "beacon bssid");
    check!(frame.seq == 0x123 && frame.frag == 0, "beacon seq");
    let (fixed, ies) = mgmt_fixed(frame.fc.subtype, frame.body).unwrap();
    match fixed {
        MgmtFixed::BeaconLike { timestamp, interval_tu, capability } => {
            check!(timestamp == 123_456_789, "beacon ts");
            check!(interval_tu == 100, "beacon interval");
            check!(capability.ess() && capability.privacy(), "beacon cap");
            check!(!capability.ibss(), "beacon not ibss");
        }
        _ => check!(false, "beacon fixed shape"),
    }
    check!(ssid(ies) == Some(&b"LenaNet"[..]), "beacon ssid");
    check!(ds_channel(ies) == Some(6), "beacon channel");
    let mut rates_buf = [0u8; 16];
    let n = rates(ies, &mut rates_buf);
    check!(n == 4 && rates_buf[..4] == [2, 4, 11, 22], "beacon rates basic bit stripped");
    let rsn = parse_rsn(find_ie(ies, IE_RSN).unwrap()).unwrap();
    check!(rsn.supports_psk_ccmp(), "beacon rsn psk/ccmp");
    check!(!rsn.supports_sae(), "beacon rsn not sae");
    check!(rsn.group_cipher == Some(CIPHER_CCMP), "beacon rsn group");

    // FCS: append correct FCS -> parses; corrupt -> BadFcs.
    let mut with_fcs = f.clone();
    with_fcs.extend_from_slice(&crc32(&f).to_le_bytes());
    check!(parse_frame(&with_fcs, true).is_ok(), "fcs ok");
    let last = with_fcs.len() - 1;
    with_fcs[last] ^= 0xFF;
    check!(parse_frame(&with_fcs, true) == Err(ieee80211::Error::BadFcs), "fcs corrupt refused");
    // Truncations at every boundary.
    for cut in [0usize, 1, 9, 10, 23] {
        check!(parse_frame(&f[..cut], false).is_err(), "beacon truncated refused");
    }
    check!(parse_frame(&f[..24], false).is_ok(), "beacon header-only parses");
    // Version bits set -> refused.
    let mut bad = f.clone();
    bad[0] |= 0x01;
    check!(parse_frame(&bad, false) == Err(ieee80211::Error::BadVersion), "version refused");
}

fn test_builders_roundtrip() {
    let mut buf = [0u8; 512];
    // Probe request, wildcard and directed, SSID limits.
    let n = build_probe_request(&mut buf, &SRC, b"", 0).unwrap();
    let frame = parse_frame(&buf[..n], false).unwrap();
    check!(frame.fc.subtype == MGMT_PROBE_REQ, "probe subtype");
    check!(ssid(frame.body) == Some(&b""[..]), "probe wildcard ssid");
    let ssid32 = [b'x'; 32];
    check!(build_probe_request(&mut buf, &SRC, &ssid32, 4095).is_ok(), "ssid 32 ok");
    let ssid33 = [b'x'; 33];
    check!(build_probe_request(&mut buf, &SRC, &ssid33, 0).is_err(), "ssid 33 refused");
    // Seq wraps at 12 bits.
    let n = build_probe_request(&mut buf, &SRC, b"a", 4096).unwrap();
    check!(parse_frame(&buf[..n], false).unwrap().seq == 0, "seq masks to 12 bits");
    // Tiny buffer -> NoSpace, not a partial write panic.
    let mut tiny = [0u8; 10];
    check!(build_probe_request(&mut tiny, &SRC, b"LenaNet", 0).is_err(), "tiny buffer refused");

    // Auth open-system.
    let n = build_auth_open(&mut buf, &SRC, &BSSID, 3).unwrap();
    let frame = parse_frame(&buf[..n], false).unwrap();
    let (fixed, _) = mgmt_fixed(frame.fc.subtype, frame.body).unwrap();
    check!(
        fixed == MgmtFixed::Auth { algorithm: AUTH_OPEN_SYSTEM, seq: 1, status: 0 },
        "auth fixed"
    );

    // Assoc request with RSN; parse back every piece.
    let mut rsn = [0u8; 32];
    let rn = rsn_psk_ccmp_value(&mut rsn).unwrap();
    let n = build_assoc_request(&mut buf, &SRC, &BSSID, b"LenaNet", &rsn[..rn], 4).unwrap();
    let frame = parse_frame(&buf[..n], false).unwrap();
    let (fixed, ies) = mgmt_fixed(frame.fc.subtype, frame.body).unwrap();
    match fixed {
        MgmtFixed::AssocReq { capability, listen_interval } => {
            check!(capability.ess() && capability.privacy(), "assoc cap privacy with rsn");
            check!(listen_interval == 10, "assoc listen");
        }
        _ => check!(false, "assoc fixed shape"),
    }
    check!(ssid(ies) == Some(&b"LenaNet"[..]), "assoc ssid");
    check!(parse_rsn(find_ie(ies, IE_RSN).unwrap()).unwrap().supports_psk_ccmp(), "assoc rsn");
    check!(build_assoc_request(&mut buf, &SRC, &BSSID, b"", &[], 0).is_err(), "assoc empty ssid refused");

    // Deauth.
    let n = build_deauth(&mut buf, &SRC, &BSSID, REASON_DEAUTH_LEAVING, 5).unwrap();
    let frame = parse_frame(&buf[..n], false).unwrap();
    let (fixed, _) = mgmt_fixed(frame.fc.subtype, frame.body).unwrap();
    check!(fixed == MgmtFixed::Reason(REASON_DEAUTH_LEAVING), "deauth reason");

    // Data ToDS + SNAP/EAPOL detection.
    let payload = [1u8, 2, 3, 4];
    let n = build_data_tods(&mut buf, &SRC, &BSSID, &BROADCAST, ETHERTYPE_EAPOL, &payload, 6).unwrap();
    let frame = parse_frame(&buf[..n], false).unwrap();
    check!(frame.fc.ty == FrameType::Data && frame.fc.to_ds && !frame.fc.from_ds, "data tods");
    check!(frame.addr1 == BSSID && frame.addr2 == Some(SRC) && frame.addr3 == Some(BROADCAST), "data addrs");
    let snap = parse_snap(frame.body).unwrap();
    check!(snap.ethertype == ETHERTYPE_EAPOL && snap.payload == &payload[..], "snap eapol");
    check!(parse_snap(&[0xAA, 0xAA, 0x03]).is_err(), "snap short refused");
    check!(parse_snap(&[0x00, 0x00, 0x03, 0, 0, 0, 0x08, 0x00]).is_err(), "non-snap refused");
}

fn test_control_and_qos_headers() {
    // ACK: 10-byte header, addr1 only.
    let mut ack = [0u8; 10];
    ack[0] = 0xD4; // control, subtype 13
    ack[4..10].copy_from_slice(&SRC);
    let frame = parse_frame(&ack, false).unwrap();
    check!(frame.fc.subtype == CTRL_ACK && frame.addr2.is_none(), "ack shape");
    check!(parse_frame(&ack[..9], false).is_err(), "ack truncated");
    // RTS: 16-byte header with addr2.
    let mut rts = [0u8; 16];
    rts[0] = 0xB4; // control, subtype 11
    rts[4..10].copy_from_slice(&BSSID);
    rts[10..16].copy_from_slice(&SRC);
    let frame = parse_frame(&rts, false).unwrap();
    check!(frame.addr2 == Some(SRC), "rts addr2");
    // QoS data: subtype 8, header 26; +Order -> 30.
    let mut qos = [0u8; 64];
    qos[0] = 0x88; // data, subtype 8
    qos[1] = 0x02; // FromDS
    let frame = parse_frame(&qos[..26], false).unwrap();
    check!(frame.header_len == 26 && frame.fc.is_qos_data(), "qos header 26");
    qos[1] |= 0x80; // Order -> HT control present
    let frame = parse_frame(&qos[..30], false).unwrap();
    check!(frame.header_len == 30, "qos+ht header 30");
    check!(parse_frame(&qos[..29], false).is_err(), "qos+ht truncated");
    // WDS data: ToDS+FromDS -> addr4, header 30.
    let mut wds = [0u8; 64];
    wds[0] = 0x08;
    wds[1] = 0x03;
    wds[24..30].copy_from_slice(&SRC);
    let frame = parse_frame(&wds[..30], false).unwrap();
    check!(frame.header_len == 30 && frame.addr4 == Some(SRC), "wds addr4");
    // Extension type refused.
    let mut ext = [0u8; 24];
    ext[0] = 0x0C;
    check!(parse_frame(&ext, false).is_err(), "extension type refused");
}

fn test_ie_and_rsn_edges() {
    // Truncated element: iterator yields whole ones, then error.
    let ies = [0u8, 3, b'a', b'b', b'c', 1, 10, 2, 4];
    let items: Vec<_> = elements(&ies).collect();
    check!(items.len() == 2 && items[0].is_ok() && items[1].is_err(), "ie truncation");
    check!(ssid(&ies) == Some(&b"abc"[..]), "ssid before damage");
    check!(find_ie(&ies, 1).is_none(), "damaged element not found");
    // SSID over 32 refused by ssid() even though IE parses.
    let mut big = vec![0u8, 33];
    big.extend_from_slice(&[b'y'; 33]);
    check!(ssid(&big).is_none(), "oversize ssid refused");
    // RSN with lying counts.
    let mut rsn = [0u8; 32];
    let rn = rsn_psk_ccmp_value(&mut rsn).unwrap();
    let mut lying = rsn[..rn].to_vec();
    lying[6] = 0xFF; // pairwise count huge
    lying[7] = 0xFF;
    check!(parse_rsn(&lying).is_err(), "rsn lying count refused");
    check!(parse_rsn(&rsn[..7]).is_err(), "rsn short refused");
    let mut v2 = rsn[..rn].to_vec();
    v2[0] = 2;
    check!(parse_rsn(&v2).is_err(), "rsn version 2 refused");
    // Channels.
    check!(channel_freq_mhz(1) == Some(2412), "ch1");
    check!(channel_freq_mhz(13) == Some(2472), "ch13");
    check!(channel_freq_mhz(14) == Some(2484), "ch14");
    check!(channel_freq_mhz(0).is_none() && channel_freq_mhz(15).is_none(), "ch invalid");
    check!(channel_freq_mhz(36) == Some(5180), "ch36");
    for ch in 1..=14u8 {
        check!(freq_channel(channel_freq_mhz(ch).unwrap()) == Some(ch), "channel roundtrip");
    }
    check!(freq_channel(2438).is_none(), "off-grid freq");
    // CRC known answers.
    check!(crc32(b"") == 0, "crc empty");
    check!(crc32(b"123456789") == 0xCBF4_3926, "crc check value");
    check!(is_broadcast(&BROADCAST) && is_multicast(&BROADCAST), "broadcast bits");
    check!(is_locally_administered(&SRC) && !is_multicast(&SRC), "local unicast bits");
}

// ============================ AR9271 ===========================

fn test_identify() {
    check!(identify(0x0CF3, 0x9271) == Some(Chip::Ar9271), "default ar9271");
    check!(identify(0x0CF3, 0x1006) == Some(Chip::Ar9271), "tl-wn422g");
    check!(identify(0x0846, 0x9030) == Some(Chip::Ar9271), "wna1100");
    check!(identify(0x07D1, 0x3A10) == Some(Chip::Ar9271), "dwa-126");
    check!(identify(0x0CF3, 0x7010) == Some(Chip::Ar7010), "ar7010");
    check!(identify(0x0CF3, 0x7015) == Some(Chip::Ar7010), "tl-wn821n");
    check!(identify(0x0CF3, 0x20FF) == Some(Chip::NeedsModeswitch), "modeswitch");
    // Realtek TL-WN722N v2/v3 must NOT be claimed as Atheros.
    check!(identify(0x2357, 0x010C).is_none(), "realtek not claimed");
    check!(identify(0x0CF3, 0x9272).is_none(), "near-miss pid not claimed");
    check!(identify(0, 0).is_none(), "zero ids");
    check!(Chip::Ar9271.firmware_name() == Some("htc_9271.fw"), "fw name 9271");
    check!(Chip::Ar7010.firmware_name() == Some("htc_7010.fw"), "fw name 7010");
    check!(Chip::NeedsModeswitch.firmware_name().is_none(), "no fw pre-modeswitch");
}

fn test_usb_descriptors() {
    // Device descriptor for a 0cf3:9271 dongle.
    let mut dev = [0u8; 18];
    dev[0] = 18;
    dev[1] = 0x01;
    dev[2..4].copy_from_slice(&0x0200u16.to_le_bytes());
    dev[7] = 64;
    dev[8..10].copy_from_slice(&0x0CF3u16.to_le_bytes());
    dev[10..12].copy_from_slice(&0x9271u16.to_le_bytes());
    dev[17] = 1;
    let d = parse_device_descriptor(&dev).unwrap();
    check!(d.vendor == 0x0CF3 && d.product == 0x9271, "dev desc ids");
    check!(identify(d.vendor, d.product) == Some(Chip::Ar9271), "dev desc identifies");
    check!(parse_device_descriptor(&dev[..17]).is_err(), "dev desc short");
    let mut bad = dev;
    bad[1] = 0x02;
    check!(parse_device_descriptor(&bad).is_err(), "dev desc wrong type");

    // Config: 1 interface, bulk IN 0x81, bulk OUT 0x02,
    // interrupt IN 0x83 (the ath9k_htc-ish shape).
    let mut cfg = Vec::new();
    cfg.extend_from_slice(&[9, 0x02, 0, 0, 1, 1, 0, 0x80, 250]); // 500 mA
    cfg.extend_from_slice(&[9, 0x04, 0, 0, 3, 0xFF, 0xFF, 0xFF, 0]);
    cfg.extend_from_slice(&[7, 0x05, 0x81, 0x02, 0x00, 0x02, 0]); // bulk in 512
    cfg.extend_from_slice(&[7, 0x05, 0x02, 0x02, 0x00, 0x02, 0]); // bulk out 512
    cfg.extend_from_slice(&[7, 0x05, 0x83, 0x03, 0x40, 0x00, 1]); // int in 64
    let total = cfg.len() as u16;
    cfg[2..4].copy_from_slice(&total.to_le_bytes());
    let info = parse_config_descriptor(&cfg).unwrap();
    check!(info.endpoint_count == 3, "cfg endpoints");
    check!(info.max_power_ma == 500, "cfg power");
    check!(info.bulk(true).map(|e| e.address) == Some(0x81), "bulk in found");
    check!(info.bulk(false).map(|e| e.address) == Some(0x02), "bulk out found");
    check!(info.bulk(true).map(|e| e.max_packet) == Some(512), "bulk mps");
    check!(info.count_kind(EndpointKind::Interrupt, true) == 1, "int in count");
    // Lying total length, zero-length descriptor, overrun.
    let mut lying = cfg.clone();
    lying[2] = 0xFF;
    lying[3] = 0xFF;
    check!(parse_config_descriptor(&lying).is_err(), "cfg lying total");
    let mut zero = cfg.clone();
    zero[9] = 0;
    check!(parse_config_descriptor(&zero).is_err(), "cfg zero-length desc refused");
    let mut overrun = cfg.clone();
    overrun[9] = 200;
    check!(parse_config_descriptor(&overrun).is_err(), "cfg overrun refused");
}

fn test_firmware_plan() {
    // Image checks at the boundaries.
    check!(matches!(check_firmware_image(&vec![1u8; FW_MIN_IMAGE - 1]), FwImageCheck::TooSmall { .. }), "fw too small");
    check!(matches!(check_firmware_image(&vec![1u8; FW_MIN_IMAGE]), FwImageCheck::Plausible { .. }), "fw min ok");
    check!(matches!(check_firmware_image(&vec![1u8; FW_MAX_IMAGE]), FwImageCheck::Plausible { .. }), "fw max ok");
    check!(matches!(check_firmware_image(&vec![1u8; FW_MAX_IMAGE + 1]), FwImageCheck::TooLarge { .. }), "fw too large");
    check!(check_firmware_image(&vec![0u8; 51_008]) == FwImageCheck::Blank, "fw blank zero");
    check!(check_firmware_image(&vec![0xFFu8; 51_008]) == FwImageCheck::Blank, "fw blank ff");
    // Real observed size: 51008 bytes, 13 chunks of 4096.
    let plan = FwPlan::new(51_008).unwrap();
    check!(plan.chunk_count() == 13, "fw chunks 51008");
    let mut covered = 0usize;
    for i in 0..plan.chunk_count() {
        let c = plan.chunk(i).unwrap();
        check!(c.offset == covered, "fw chunks contiguous");
        check!(c.target_addr == plan.load_base + c.offset as u32, "fw chunk addr");
        covered += c.len;
    }
    check!(covered == 51_008, "fw plan covers image");
    check!(plan.chunk(13).is_none(), "fw chunk past end");
    // Exact-multiple size: no empty tail chunk.
    check!(FwPlan::new(8192).unwrap().chunk_count() == 2, "fw exact multiple");
    check!(FwPlan::new(0).is_err() && FwPlan::new(FW_MAX_IMAGE + 1).is_err(), "fw plan bounds");
    // Setup packet shape: vendor OUT, wLength = chunk len.
    let c = plan.chunk(0).unwrap();
    let setup = plan.setup_packet(&c);
    check!(setup[0] == 0x40, "setup bmRequestType vendor out");
    check!(u16::from_le_bytes([setup[6], setup[7]]) as usize == c.len, "setup wLength");
}

fn test_htc_and_credits() {
    // Ready message: 33 credits (observed), size 512, max ep 9.
    let mut payload = Vec::new();
    payload.extend_from_slice(&HTC_MSG_READY.to_le_bytes());
    payload.extend_from_slice(&33u16.to_le_bytes());
    payload.extend_from_slice(&512u16.to_le_bytes());
    payload.extend_from_slice(&9u16.to_le_bytes());
    let ready = parse_htc_ready(&payload).unwrap();
    check!(ready.credit_count == 33 && ready.credit_size == 512, "htc ready fields");
    check!(parse_htc_ready(&payload[..7]).is_err(), "htc ready short");
    let mut zero = payload.clone();
    zero[2] = 0;
    zero[3] = 0;
    check!(parse_htc_ready(&zero).is_err(), "htc ready zero credits refused");

    // Frame header roundtrip + aggregation (consumed count).
    let hdr = HtcHeader { endpoint: 1, flags: 0, payload_len: 4 };
    let mut frame = hdr.encode().to_vec();
    frame.extend_from_slice(b"wmi!");
    frame.extend_from_slice(&[0xAA, 0xBB]); // next frame's start
    let (h, p, consumed) = HtcHeader::decode(&frame).unwrap();
    check!(h == hdr && p == b"wmi!" && consumed == 8, "htc frame decode");
    check!(HtcHeader::decode(&frame[..6]).is_err(), "htc frame truncated");
    check!(HtcHeader::decode(&frame[..3]).is_err(), "htc header short");

    // Connect-service encode/parse pair.
    let mut buf = [0u8; 16];
    let n = encode_connect_service(&mut buf, SVC_WMI_CONTROL, 2, 1).unwrap();
    check!(n == 8 && u16::from_le_bytes([buf[2], buf[3]]) == SVC_WMI_CONTROL, "connect svc encode");
    let mut resp = Vec::new();
    resp.extend_from_slice(&HTC_MSG_CONNECT_SERVICE_RESP.to_le_bytes());
    resp.extend_from_slice(&SVC_WMI_CONTROL.to_le_bytes());
    resp.extend_from_slice(&[1, 0]);
    let r = parse_connect_service_resp(&resp).unwrap();
    check!(r.endpoint == 1 && r.status == 0, "connect svc resp");

    // Credits: acquire to the limit, refuse past it, release.
    let mut credits = Credits::new(&ready);
    check!(credits.needed(512) == 1 && credits.needed(513) == 2 && credits.needed(1) == 1, "credits needed");
    for _ in 0..33 {
        check!(credits.acquire(512), "credits acquire within pool");
    }
    check!(!credits.acquire(1), "credits pool exhausted refuses");
    credits.release(512);
    check!(credits.acquire(512), "credits reuse after release");
    // Double-release saturates instead of wrapping.
    let mut c2 = Credits::new(&ready);
    c2.release(512);
    check!(c2.in_use == 0, "credits release saturates");
}

fn test_probe_machine() {
    use ProbeEvent as E;
    use ProbeState as S;
    // Happy path, AR9271, 2-chunk image.
    let mut s = S::Identified { chip: Chip::Ar9271 };
    s = probe_step(s, E::FirmwareChecked { image_len: 5000 }).unwrap();
    check!(matches!(s, S::FirmwareReady { chunks: 2, .. }), "probe fw ready");
    // Out-of-order chunk refused, state usable after.
    check!(probe_step(s, E::ChunkSent { index: 1 }).is_err(), "probe chunk order");
    s = probe_step(s, E::ChunkSent { index: 0 }).unwrap();
    // Complete before all chunks refused.
    check!(probe_step(s, E::DownloadCompleteSent).is_err(), "probe early complete refused");
    s = probe_step(s, E::ChunkSent { index: 1 }).unwrap();
    s = probe_step(s, E::DownloadCompleteSent).unwrap();
    check!(matches!(s, S::AwaitingHtcReady { .. }), "probe awaiting ready");
    let ready = HtcReady { credit_count: 33, credit_size: 512, max_endpoint: 9 };
    s = probe_step(s, E::HtcReady(ready)).unwrap();
    s = probe_step(s, E::ServicesConnected).unwrap();
    check!(matches!(s, S::Ready { chip: Chip::Ar9271 }), "probe ready");
    // Implausible firmware -> Failed, not a panic.
    let s = probe_step(S::Identified { chip: Chip::Ar9271 }, E::FirmwareChecked { image_len: 10 }).unwrap();
    check!(matches!(s, S::Failed { .. }), "probe bad fw fails");
    // Modeswitch path.
    let mut s = S::Identified { chip: Chip::NeedsModeswitch };
    check!(probe_step(s, E::FirmwareChecked { image_len: 5000 }).is_err(), "no fw before modeswitch");
    s = probe_step(s, E::ModeswitchSent).unwrap();
    s = probe_step(s, E::Reenumerated { vendor: 0x0CF3, product: 0x7010 }).unwrap();
    check!(matches!(s, S::Identified { chip: Chip::Ar7010 }), "modeswitch to ar7010");
    // Re-enumerating as something unknown -> Failed.
    let s = probe_step(S::AwaitingReenumerate, E::Reenumerated { vendor: 0x2357, product: 0x010C }).unwrap();
    check!(matches!(s, S::Failed { .. }), "reenumerate unknown fails");
    // Transport error from any state -> Failed.
    let s = probe_step(S::Ready { chip: Chip::Ar9271 }, E::TransportError("usb stall")).unwrap();
    check!(matches!(s, S::Failed { reason: "usb stall" }), "transport error fails");
}

// ============================ Bluetooth ===========================

fn test_h4() {
    let mut buf = [0u8; 64];
    // Command: HCI Reset 0x0C03, no params.
    let n = encode_h4_command(&mut buf, 0x0C03, &[]).unwrap();
    check!(&buf[..n] == [0x01, 0x03, 0x0C, 0x00], "h4 reset bytes");
    match parse_h4(&buf[..n]).unwrap() {
        H4Packet::Command { opcode, params } => {
            check!(opcode == 0x0C03 && params.is_empty(), "h4 command parse");
            check!(H4Packet::ogf_ocf(opcode) == (0x03, 0x003), "ogf/ocf split");
        }
        _ => check!(false, "h4 command shape"),
    }
    // ACL with handle/PB/BC.
    let n = encode_h4_acl(&mut buf, 0x0041, 0b10, 0, &[1, 2, 3]).unwrap();
    match parse_h4(&buf[..n]).unwrap() {
        H4Packet::Acl { handle, pb, bc, data } => {
            check!(handle == 0x41 && pb == 0b10 && bc == 0 && data == [1, 2, 3], "h4 acl parse");
        }
        _ => check!(false, "h4 acl shape"),
    }
    // SCO.
    let n = encode_h4_sco(&mut buf, 0x0042, &[9u8; 30]).unwrap();
    match parse_h4(&buf[..n]).unwrap() {
        H4Packet::Sco { handle, status, data } => {
            check!(handle == 0x42 && status == 0 && data.len() == 30, "h4 sco parse");
        }
        _ => check!(false, "h4 sco shape"),
    }
    // Event: Command Complete for Reset.
    let evt = [0x04, 0x0E, 0x04, 0x01, 0x03, 0x0C, 0x00];
    match parse_h4(&evt).unwrap() {
        H4Packet::Event { code, params } => check!(code == 0x0E && params.len() == 4, "h4 event parse"),
        _ => check!(false, "h4 event shape"),
    }
    // Smuggled trailing byte refused on every type.
    let mut smuggled = evt.to_vec();
    smuggled.push(0x04);
    check!(parse_h4(&smuggled) == Err(bt_wire::Error::LengthMismatch), "h4 trailing refused");
    check!(parse_h4(&[0x05, 0x00]).is_err(), "h4 unknown type refused");
    check!(parse_h4(&[]).is_err() && parse_h4(&[0x04]).is_err(), "h4 empty refused");
    check!(encode_h4_command(&mut buf, 0x0401, &[0u8; 256]).is_err(), "h4 cmd params cap");
    check!(encode_h4_sco(&mut buf, 1, &[0u8; 256]).is_err(), "h4 sco cap");
}

fn test_l2cap_reassembly() {
    // PDU: len 10, cid 0x0040, payload 0..10, split 6+4.
    let mut pdu = Vec::new();
    pdu.extend_from_slice(&10u16.to_le_bytes());
    pdu.extend_from_slice(&0x0040u16.to_le_bytes());
    pdu.extend_from_slice(&[0, 1, 2, 3, 4, 5, 6, 7, 8, 9]);
    let mut r = L2capReassembler::new();
    // Orphan continuation first.
    check!(r.feed(0x41, 0b01, &[1, 2]).is_err(), "orphan continuation refused");
    check!(r.feed(0x41, 0b10, &pdu[..10]).unwrap() == Reassembly::Pending, "first fragment pending");
    // Continuation on the wrong handle refused.
    check!(r.feed(0x42, 0b01, &pdu[10..]).is_err(), "wrong-handle continuation refused");
    match r.feed(0x41, 0b01, &pdu[10..]).unwrap() {
        Reassembly::Complete { handle, cid, len } => {
            check!(handle == 0x41 && cid == 0x40 && len == 10, "reassembly complete fields");
            check!(r.pdu() == &pdu[4..], "reassembly payload");
        }
        _ => check!(false, "reassembly should complete"),
    }
    // Single-packet PDU.
    let mut r = L2capReassembler::new();
    check!(matches!(r.feed(0x41, 0b10, &pdu).unwrap(), Reassembly::Complete { .. }), "single packet pdu");
    // Declared length past buffer cap refused.
    let mut big = Vec::new();
    big.extend_from_slice(&((L2CAP_MAX_PDU + 1) as u16).to_le_bytes());
    big.extend_from_slice(&0x0040u16.to_le_bytes());
    big.extend_from_slice(&[0u8; 8]);
    check!(r.feed(0x41, 0b10, &big) == Err(bt_wire::Error::TooLarge), "oversize pdu refused");
    // ACL carrying more than L2CAP declares refused.
    let mut over = pdu.clone();
    over.push(0xFF);
    check!(r.feed(0x41, 0b10, &over).is_err(), "acl/l2cap length disagreement refused");
    // New first fragment abandons a partial PDU (lost continuation).
    let mut r = L2capReassembler::new();
    check!(r.feed(0x41, 0b10, &pdu[..8]).unwrap() == Reassembly::Pending, "partial pending");
    check!(matches!(r.feed(0x41, 0b10, &pdu).unwrap(), Reassembly::Complete { .. }), "restart after loss");
}

fn test_hidp() {
    // DATA/input header + keyboard report with report id.
    let mut msg = vec![(HIDP_DATA << 4) | HID_REPORT_INPUT];
    msg.extend_from_slice(&[0x01, 0x02, 0x00, 0x04, 0x05, 0, 0, 0, 0]); // shift, a+b
    let parsed = parse_hidp(&msg).unwrap();
    check!(parsed.transaction == HIDP_DATA && parsed.parameter == HID_REPORT_INPUT, "hidp header");
    let report = parse_keyboard_report(parsed.payload, true).unwrap();
    check!(report.report_id == Some(1) && report.modifiers == 0x02, "hidp kbd fields");
    check!(report.keys[..2] == [0x04, 0x05] && !report.phantom, "hidp kbd keys");
    check!(report.to_boot_report() == [0x02, 0, 0x04, 0x05, 0, 0, 0, 0], "boot report conversion");
    // Boot-protocol shape (no report id).
    let boot = [0x00, 0x00, 0x1E, 0, 0, 0, 0, 0];
    check!(parse_keyboard_report(&boot, false).unwrap().keys[0] == 0x1E, "boot kbd");
    // Wrong lengths refused both ways (no guessing).
    check!(parse_keyboard_report(&boot, true).is_err(), "kbd id expected but 8 bytes");
    check!(parse_keyboard_report(&msg[1..], false).is_err(), "kbd 9 bytes no id expected");
    // Phantom state.
    let phantom = [0x00, 0x00, 1, 1, 1, 1, 1, 1];
    check!(parse_keyboard_report(&phantom, false).unwrap().phantom, "phantom detected");
    // Key diff.
    let prev = parse_keyboard_report(&[0, 0, 0x04, 0x05, 0, 0, 0, 0], false).unwrap();
    let now = parse_keyboard_report(&[0, 0, 0x05, 0x06, 0, 0, 0, 0], false).unwrap();
    let diff = key_diff(&prev, &now);
    check!(diff.pressed[..diff.pressed_count] == [0x06], "diff pressed");
    check!(diff.released[..diff.released_count] == [0x04], "diff released");
    let phantom_report = parse_keyboard_report(&phantom, false).unwrap();
    let diff = key_diff(&prev, &phantom_report);
    check!(diff.pressed_count == 0 && diff.released_count == 0, "phantom diffs to nothing");
    // Mouse with and without wheel/id.
    let mouse = parse_mouse_report(&[0x01, 0x05, 0xFB, 0x01], false).unwrap();
    check!(mouse.buttons == 1 && mouse.dx == 5 && mouse.dy == -5 && mouse.wheel == 1, "mouse fields");
    let mouse = parse_mouse_report(&[0x02, 0x00, 0x01, 0x02], true).unwrap();
    check!(mouse.report_id == Some(2) && mouse.dx == 1 && mouse.dy == 2 && mouse.wheel == 0, "mouse id shape");
    check!(parse_mouse_report(&[0x01, 0x02], false).is_err(), "mouse short refused");
    // Handshake/control encode + parse; unknown transaction refused.
    let mut buf = [0u8; 8];
    let n = encode_hidp(&mut buf, HIDP_HANDSHAKE, HIDP_HS_SUCCESS, &[]).unwrap();
    check!(buf[..n] == [0x00], "handshake success byte");
    let n = encode_hidp(&mut buf, HIDP_CONTROL, HIDP_CTRL_VIRTUAL_CABLE_UNPLUG, &[]).unwrap();
    check!(parse_hidp(&buf[..n]).unwrap().parameter == HIDP_CTRL_VIRTUAL_CABLE_UNPLUG, "control unplug");
    check!(parse_hidp(&[0x30]).is_err(), "unknown hidp transaction refused");
    check!(parse_hidp(&[]).is_err(), "empty hidp refused");
    check!(PSM_HID_CONTROL == 0x0011 && PSM_HID_INTERRUPT == 0x0013, "hid psms");
}

fn sbc_frame(rate_bits: u8, blocks_bits: u8, mode_bits: u8, subbands8: bool, bitpool: u8) -> Vec<u8> {
    // Build a zero-filled frame of the exact computed length
    // by first asking the parser with a generous buffer.
    let header = (rate_bits << 6) | (blocks_bits << 4) | (mode_bits << 2) | (subbands8 as u8);
    let mut probe = vec![0u8; 1024];
    probe[0] = SBC_SYNC;
    probe[1] = header;
    probe[2] = bitpool;
    let info = parse_sbc_frame(&probe).unwrap();
    probe.truncate(info.frame_len);
    probe
}

fn test_sbc_framing() {
    // Known answer: 44.1k joint stereo, 16 blocks, 8
    // subbands, bitpool 53 -> 119 bytes, 128 samples.
    let f = sbc_frame(0b10, 0b11, 0b11, true, 53);
    check!(f.len() == 119, "sbc joint 119");
    let info = parse_sbc_frame(&f).unwrap();
    check!(info.sample_rate == 44_100 && info.blocks == 16 && info.samples == 128, "sbc joint fields");
    check!(info.channel_mode == SbcChannelMode::JointStereo, "sbc joint mode");
    // Stereo same config: no joint bits -> 118 bytes.
    check!(sbc_frame(0b10, 0b11, 0b10, true, 53).len() == 118, "sbc stereo 118");
    // Dual channel: bitpool per channel -> much longer.
    let dual = sbc_frame(0b10, 0b11, 0b01, true, 26);
    let info = parse_sbc_frame(&dual).unwrap();
    check!(info.channel_mode == SbcChannelMode::DualChannel, "sbc dual mode");
    // 4 + 8 (scale) + 16*26*2/8=104 -> 116.
    check!(dual.len() == 116, "sbc dual length");
    // Mono 16k, 4 blocks, 4 subbands, bitpool 16:
    // bits = 32 + 16 + 64 = 112 -> 14 bytes.
    let mono = sbc_frame(0b00, 0b00, 0b00, false, 16);
    check!(mono.len() == 14, "sbc mono length");
    let info = parse_sbc_frame(&mono).unwrap();
    check!(info.sample_rate == 16_000 && info.samples == 16, "sbc mono fields");
    // Cross-check against the encoder's frame_length formula
    // for the subset it emits (stereo/mono, 8 subbands,
    // 16 blocks): 4 + (4*8*ch)/8 + ceil(16*bitpool/8).
    for (mode_bits, ch) in [(0b00u8, 1usize), (0b10, 2)] {
        for bitpool in [2u8, 20, 35, 53] {
            let f = sbc_frame(0b10, 0b11, mode_bits, true, bitpool);
            let expect = 4 + (4 * 8 * ch) / 8 + (16 * bitpool as usize).div_ceil(8);
            check!(f.len() == expect, "sbc length matches encoder formula");
        }
    }
    // Refusals: bad sync, bitpool out of range, truncated.
    let mut bad = f.clone();
    bad[0] = 0x9D;
    check!(parse_sbc_frame(&bad).is_err(), "sbc bad sync");
    let mut bad = f.clone();
    bad[2] = 1;
    check!(parse_sbc_frame(&bad).is_err(), "sbc bitpool 1 refused");
    bad[2] = 251;
    check!(parse_sbc_frame(&bad).is_err(), "sbc bitpool 251 refused");
    check!(parse_sbc_frame(&f[..f.len() - 1]).is_err(), "sbc truncated refused");
    check!(parse_sbc_frame(&f[..3]).is_err(), "sbc header short");
}

fn test_a2dp_media() {
    // Mirror of bluetooth::a2dp_media_packet's layout:
    // RTP V2 PT96, seq, timestamp, SSRC, SBC header, frames.
    let frame = sbc_frame(0b10, 0b11, 0b11, true, 53);
    let mut packet = Vec::new();
    packet.push(0x80);
    packet.push(0x60);
    packet.extend_from_slice(&100u16.to_be_bytes());
    packet.extend_from_slice(&1280u32.to_be_bytes());
    packet.extend_from_slice(&0xDEADBEEFu32.to_be_bytes());
    packet.push(2); // two SBC frames, no fragmentation
    packet.extend_from_slice(&frame);
    packet.extend_from_slice(&frame);
    let media = parse_a2dp_media(&packet).unwrap();
    check!(media.sequence == 100 && media.timestamp == 1280, "a2dp rtp fields");
    check!(media.payload_type == 96 && !media.marker, "a2dp pt");
    check!(media.declared_frames == 2 && !media.fragmented, "a2dp sbc header");
    let mut out = [(0usize, parse_sbc_frame(&frame).unwrap()); 4];
    let n = split_sbc_frames(media.sbc_data, Some(media.declared_frames), &mut out).unwrap();
    check!(n == 2 && out[0].0 == 0 && out[1].0 == 119, "a2dp split offsets");
    check!(out[0].1.samples + out[1].1.samples == 256, "a2dp samples per packet");
    // Declared count lying -> refused.
    check!(split_sbc_frames(media.sbc_data, Some(3), &mut out).is_err(), "a2dp count mismatch");
    // Trailing garbage -> refused.
    let mut dirty = media.sbc_data.to_vec();
    dirty.push(0x00);
    check!(split_sbc_frames(&dirty, None, &mut out).is_err(), "a2dp trailing garbage");
    // Fragmented packet header bits.
    let mut frag = packet.clone();
    frag[12] = 0x80 | 0x40 | 1;
    let media = parse_a2dp_media(&frag).unwrap();
    check!(media.fragmented && media.first_fragment && !media.last_fragment, "a2dp fragment bits");
    // RTP version != 2 refused; CSRC list honoured.
    let mut bad = packet.clone();
    bad[0] = 0x40;
    check!(parse_a2dp_media(&bad).is_err(), "rtp version refused");
    let mut csrc = Vec::new();
    csrc.push(0x81); // V2, 1 CSRC
    csrc.push(0x60);
    csrc.extend_from_slice(&7u16.to_be_bytes());
    csrc.extend_from_slice(&0u32.to_be_bytes());
    csrc.extend_from_slice(&1u32.to_be_bytes());
    csrc.extend_from_slice(&2u32.to_be_bytes()); // CSRC
    csrc.push(1);
    csrc.extend_from_slice(&frame);
    let media = parse_a2dp_media(&csrc).unwrap();
    check!(media.sequence == 7 && media.declared_frames == 1, "rtp csrc skipped");
    check!(media.sbc_data.len() == frame.len(), "rtp csrc payload");
    // Sequence gaps incl. wrap.
    check!(sequence_gap(100, 101) == 0, "seq no gap");
    check!(sequence_gap(100, 104) == 3, "seq gap 3");
    check!(sequence_gap(65535, 0) == 0, "seq wrap no gap");
    check!(sequence_gap(65535, 2) == 2, "seq wrap gap");
}

// ============================ fuzz ===========================

fn test_fuzz_no_panic() {
    let mut rng = Rng(0x1E4A_0511_2026_1222);
    let mut buf = [0u8; 300];
    for i in 0..20_000 {
        let len = rng.below(280);
        rng.fill(&mut buf[..len]);
        let data = &buf[..len];
        // Every parser must refuse or parse, never panic.
        let _ = parse_frame(data, i % 2 == 0);
        let _ = mgmt_fixed((i % 16) as u8, data);
        for item in elements(data) {
            let _ = item;
        }
        let _ = find_ie(data, (i % 256) as u8);
        let _ = ssid(data);
        let _ = ds_channel(data);
        let mut rates_buf = [0u8; 8];
        let _ = rates(data, &mut rates_buf);
        let _ = parse_rsn(data);
        let _ = parse_snap(data);
        let _ = parse_device_descriptor(data);
        let _ = parse_config_descriptor(data);
        let _ = check_firmware_image(data);
        let _ = HtcHeader::decode(data);
        let _ = parse_htc_ready(data);
        let _ = parse_connect_service_resp(data);
        let _ = parse_h4(data);
        let _ = parse_hidp(data);
        let _ = parse_keyboard_report(data, i % 2 == 0);
        let _ = parse_mouse_report(data, i % 2 == 0);
        let _ = parse_sbc_frame(data);
        let _ = parse_a2dp_media(data);
        let mut out = [(0usize, SbcFrameInfo {
            sample_rate: 0,
            blocks: 0,
            channel_mode: SbcChannelMode::Mono,
            loudness_alloc: false,
            subbands: 0,
            bitpool: 0,
            frame_len: 0,
            samples: 0,
        }); 4];
        let _ = split_sbc_frames(data, Some((i % 16) as u8), &mut out);
        // Reassembler with random fragments.
        let mut r = L2capReassembler::new();
        for _ in 0..4 {
            let flen = rng.below(64);
            let mut frag = [0u8; 64];
            rng.fill(&mut frag[..flen]);
            let _ = r.feed((i % 0x1000) as u16, (rng.next() % 4) as u8, &frag[..flen]);
        }
        // Probe machine with random events.
        let mut state = ProbeState::Identified { chip: Chip::Ar9271 };
        for _ in 0..8 {
            let event = match rng.below(6) {
                0 => ProbeEvent::FirmwareChecked { image_len: rng.below(300_000) },
                1 => ProbeEvent::ChunkSent { index: rng.below(20) },
                2 => ProbeEvent::DownloadCompleteSent,
                3 => ProbeEvent::HtcReady(HtcReady {
                    credit_count: (rng.next() % 64) as u16,
                    credit_size: 512,
                    max_endpoint: 9,
                }),
                4 => ProbeEvent::ServicesConnected,
                _ => ProbeEvent::Reenumerated {
                    vendor: rng.next() as u16,
                    product: rng.next() as u16,
                },
            };
            if let Ok(next) = probe_step(state, event) {
                state = next;
            }
        }
    }
    check!(true, "fuzz completed without panic");
}


// ============================ slice A: pairing prompt ===========================

const KB_ADDR: [u8; 6] = [0x11, 0x22, 0x33, 0x44, 0x55, 0x66];
const OTHER_ADDR: [u8; 6] = [0x77, 0x66, 0x55, 0x44, 0x33, 0x22];

fn prompt_id(action: PairingAction) -> u32 {
    match action {
        PairingAction::ShowPrompt(v) => v.id,
        other => panic!("expected ShowPrompt, got {:?}", other),
    }
}

fn test_pairing_prompt() {
    // Value bounds: 999999 prompts, 1000000 refused.
    let mut p = PairingPrompt::new();
    let id = prompt_id(p.request_confirmation(
        KB_ADDR, DeviceKind::Hid, Some(IoCap::KeyboardDisplay), true, 999_999,
        b"Keyboard", 0,
    ));
    check!(p.view().unwrap().value_digits() == Some(*b"999999"), "prompt max value digits");
    // Duplicate request: same id, deadline not extended.
    let dup = p.request_confirmation(
        KB_ADDR, DeviceKind::Hid, Some(IoCap::KeyboardDisplay), true, 999_999,
        b"Keyboard", 10_000,
    );
    check!(prompt_id(dup) == id, "prompt duplicate same id");
    check!(
        p.view().unwrap().deadline_ms == PAIRING_PROMPT_TIMEOUT_MS,
        "prompt duplicate deadline unchanged"
    );
    // Second device while busy: refused, first prompt kept.
    check!(
        matches!(
            p.request_confirmation(
                OTHER_ADDR, DeviceKind::Hid, Some(IoCap::KeyboardDisplay), true, 1,
                b"Evil", 10_000,
            ),
            PairingAction::RefuseConfirmation { reason: PairingRefusal::Busy, .. }
        ),
        "prompt busy refuses second device"
    );
    check!(p.is_pending_for(&KB_ADDR), "prompt busy keeps first");
    // Stale id cannot confirm; live id at deadline-1 can.
    check!(p.user_confirm(id + 1, 10_000) == PairingAction::None, "prompt stale id");
    check!(p.view().is_some(), "prompt stale id keeps prompt");
    check!(
        p.user_confirm(id, PAIRING_PROMPT_TIMEOUT_MS - 1)
            == PairingAction::Confirm { addr: KB_ADDR },
        "prompt confirm at deadline-1"
    );
    check!(
        matches!(
            p.request_confirmation(
                KB_ADDR, DeviceKind::Hid, Some(IoCap::KeyboardDisplay), true,
                1_000_000, b"Keyboard", 0,
            ),
            PairingAction::RefuseConfirmation { reason: PairingRefusal::BadValue, .. }
        ),
        "prompt value 1000000 refused"
    );
    // HID MITM evidence: unknown and NoInputNoOutput
    // refused; DisplayYesNo / KeyboardOnly allowed (MITM
    // models exist); unsolicited always refused.
    for (remote, ok) in [
        (None, false),
        (Some(IoCap::NoInputNoOutput), false),
        (Some(IoCap::DisplayYesNo), true),
        (Some(IoCap::KeyboardOnly), true),
        (Some(IoCap::DisplayOnly), true),
    ] {
        let mut p = PairingPrompt::new();
        let a = p.request_confirmation(KB_ADDR, DeviceKind::Hid, remote, true, 1, b"K", 0);
        check!(matches!(a, PairingAction::ShowPrompt(_)) == ok, "prompt hid mitm evidence");
    }
    let mut p = PairingPrompt::new();
    check!(
        matches!(
            p.request_confirmation(
                KB_ADDR, DeviceKind::Hid, Some(IoCap::KeyboardDisplay), false, 1,
                b"K", 0,
            ),
            PairingAction::RefuseConfirmation { reason: PairingRefusal::Unsolicited, .. }
        ),
        "prompt unsolicited refused"
    );
    check!(
        matches!(
            p.request_passkey(KB_ADDR, false, b"K", 0),
            PairingAction::RefusePasskey { reason: PairingRefusal::Unsolicited, .. }
        ),
        "passkey unsolicited refused"
    );
    // Expiry: tick at deadline-1 nothing, at deadline a
    // timeout refusal, exactly once. Late confirm also
    // refuses as timeout rather than confirming.
    let mut p = PairingPrompt::new();
    let id = prompt_id(p.request_passkey(KB_ADDR, true, b"K", 5_000));
    check!(p.tick(5_000 + PAIRING_PROMPT_TIMEOUT_MS - 1) == PairingAction::None, "prompt tick early");
    check!(
        matches!(
            p.user_confirm(id, 5_000 + PAIRING_PROMPT_TIMEOUT_MS),
            PairingAction::RefusePasskey { reason: PairingRefusal::TimedOut, .. }
        ),
        "prompt late confirm is timeout"
    );
    check!(p.tick(5_000 + PAIRING_PROMPT_TIMEOUT_MS + 1) == PairingAction::None, "prompt timeout once");
    // Passkey digits: 9 ok, 10 refused; backspace at 0
    // refused; 5 digits cannot submit, 6 can, 7th refused.
    let mut p = PairingPrompt::new();
    let id = prompt_id(p.request_passkey(KB_ADDR, true, b"K", 0));
    check!(p.user_backspace(id, 0).is_none(), "passkey backspace empty");
    check!(p.user_digit(id, 10, 0).is_none(), "passkey digit 10 refused");
    for d in [9u8, 0, 0, 0, 0] {
        check!(p.user_digit(id, d, 0).is_some(), "passkey digit accepted");
    }
    check!(p.user_submit_passkey(id, 0) == PairingAction::None, "passkey 5 digits no submit");
    check!(p.view().unwrap().entered_len == 5, "passkey entered count kept");
    check!(p.user_backspace(id, 0).unwrap().entered_len == 4, "passkey backspace");
    check!(p.user_digit(id, 0, 0).is_some(), "passkey refill 5");
    check!(p.user_digit(id, 1, 0).is_some(), "passkey refill 6");
    check!(p.user_digit(id, 2, 0).is_none(), "passkey 7th digit refused");
    check!(
        p.user_submit_passkey(id, 0)
            == PairingAction::SubmitPasskey { addr: KB_ADDR, value: 900_001 },
        "passkey submit value"
    );
    // Digit entry after expiry refused; tick still emits
    // the timeout refusal (not swallowed by the renderer).
    let mut p = PairingPrompt::new();
    let id = prompt_id(p.request_passkey(KB_ADDR, true, b"K", 0));
    check!(p.user_digit(id, 1, PAIRING_PROMPT_TIMEOUT_MS).is_none(), "passkey digit expired");
    check!(
        matches!(
            p.tick(PAIRING_PROMPT_TIMEOUT_MS),
            PairingAction::RefusePasskey { reason: PairingRefusal::TimedOut, .. }
        ),
        "passkey expiry refusal after digit attempt"
    );
    // Name sanitising: controls/non-ASCII become '?', NUL
    // ends it, cap is 32.
    let mut p = PairingPrompt::new();
    let long = [b'A'; 40];
    let id = prompt_id(p.request_passkey(KB_ADDR, true, &long, 0));
    check!(p.view().unwrap().name_len == PAIRING_NAME_CAP, "prompt name capped");
    check!(p.cancel(&KB_ADDR) && p.view().is_none(), "prompt cancel");
    let _ = id;
    let mut p = PairingPrompt::new();
    prompt_id(p.request_passkey(KB_ADDR, true, b"Bad\x1b[31m\nName\x00tail", 0));
    check!(
        p.view().unwrap().name_bytes() == b"Bad?[31m?Name",
        "prompt name sanitised"
    );
    // Cooldown: 2 rejections still prompt, 3rd cools down;
    // refused at cooldown-1, allowed at cooldown end.
    // A different address is unaffected.
    let mut p = PairingPrompt::new();
    for round in 0..PAIRING_MAX_FAILURES {
        let id = prompt_id(p.request_passkey(KB_ADDR, true, b"K", round as u64 * 10));
        check!(
            matches!(p.user_reject(id, round as u64 * 10),
                PairingAction::RefusePasskey { reason: PairingRefusal::UserRejected, .. }),
            "prompt reject"
        );
    }
    let cooled_from = (PAIRING_MAX_FAILURES as u64 - 1) * 10;
    check!(
        matches!(
            p.request_passkey(KB_ADDR, true, b"K", cooled_from + PAIRING_COOLDOWN_MS - 1),
            PairingAction::RefusePasskey { reason: PairingRefusal::Cooldown, .. }
        ),
        "prompt cooldown at limit-1"
    );
    check!(
        matches!(p.request_passkey(OTHER_ADDR, true, b"O", cooled_from + 1),
            PairingAction::ShowPrompt(_)),
        "prompt cooldown is per-address"
    );
    check!(p.cancel(&OTHER_ADDR), "prompt cancel other");
    let id = prompt_id(p.request_passkey(
        KB_ADDR, true, b"K", cooled_from + PAIRING_COOLDOWN_MS,
    ));
    check!(p.user_reject(id, cooled_from + PAIRING_COOLDOWN_MS).is_refusal(), "prompt after cooldown");
    // Seeded random operations: no panic, invariants hold,
    // Confirm/Submit only ever name the pending address.
    let mut rng = Rng(0xB7A1_2026_1223_0001);
    let mut p = PairingPrompt::new();
    let mut now = 0u64;
    for _ in 0..20_000 {
        now = now.saturating_add(rng.below(5_000) as u64);
        let addr = if rng.below(2) == 0 { KB_ADDR } else { OTHER_ADDR };
        let pending_addr = p.view().map(|v| v.addr);
        let action = match rng.below(7) {
            0 => p.request_confirmation(
                addr,
                if rng.below(2) == 0 { DeviceKind::Hid } else { DeviceKind::Audio },
                [None, Some(IoCap::NoInputNoOutput), Some(IoCap::KeyboardDisplay)]
                    [rng.below(3)],
                rng.below(4) != 0,
                (rng.next() % 1_100_000) as u32,
                b"Rand",
                now,
            ),
            1 => p.request_passkey(addr, rng.below(4) != 0, b"Rand", now),
            2 => p.user_confirm(rng.next() as u32, now),
            3 => p.user_reject(p.view().map(|v| v.id).unwrap_or(0), now),
            4 => {
                if let Some(v) = p.view() {
                    let _ = p.user_digit(v.id, (rng.next() % 12) as u8, now);
                    let _ = p.user_backspace(v.id, now);
                }
                PairingAction::None
            }
            5 => p.user_submit_passkey(p.view().map(|v| v.id).unwrap_or(0), now),
            _ => p.tick(now),
        };
        match action {
            PairingAction::Confirm { addr } | PairingAction::SubmitPasskey { addr, .. } => {
                check!(pending_addr == Some(addr), "fuzz confirm names pending addr");
            }
            PairingAction::ShowPrompt(v) => {
                check!(v.entered_len <= 6 && v.name_len <= PAIRING_NAME_CAP, "fuzz view bounds");
            }
            _ => {}
        }
        if let Some(v) = p.view() {
            check!(v.entered_len <= 6, "fuzz entered bound");
        }
    }
    check!(true, "pairing prompt fuzz completed");
}

trait IsRefusal {
    fn is_refusal(&self) -> bool;
}
impl IsRefusal for PairingAction {
    fn is_refusal(&self) -> bool {
        matches!(
            self,
            PairingAction::RefuseConfirmation { .. } | PairingAction::RefusePasskey { .. }
        )
    }
}

// ============================ slice A: association ===========================

fn bss(security: Security, channel: u8, last_seen_ms: u64) -> BssEntry {
    let mut ssid = [0u8; 32];
    ssid[..7].copy_from_slice(b"HomeNet");
    BssEntry {
        bssid: BSSID,
        ssid,
        ssid_len: 7,
        channel,
        rssi_dbm: -60,
        security,
        capability: 0x0011,
        last_seen_ms,
    }
}

fn assoc_cfg(target: BssEntry) -> AssocConfig {
    AssocConfig {
        own: SRC,
        target,
        policy: JoinPolicy::RequirePskCcmp,
        has_psk: true,
        beacon_timeout_ms: 0,
        initial_seq: 0,
    }
}

fn mgmt_from(subtype: u8, dst: &Mac, tx: &Mac, bssid: &Mac, body: &[u8]) -> Vec<u8> {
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
    let mut f = Vec::new();
    f.extend_from_slice(&fc.encode());
    f.extend_from_slice(&[0, 0]);
    f.extend_from_slice(dst);
    f.extend_from_slice(tx);
    f.extend_from_slice(bssid);
    f.extend_from_slice(&[0, 0]);
    f.extend_from_slice(body);
    f
}

fn auth_resp(status: u16) -> Vec<u8> {
    let mut body = Vec::new();
    body.extend_from_slice(&AUTH_OPEN_SYSTEM.to_le_bytes());
    body.extend_from_slice(&2u16.to_le_bytes());
    body.extend_from_slice(&status.to_le_bytes());
    mgmt_from(MGMT_AUTH, &SRC, &BSSID, &BSSID, &body)
}

fn assoc_resp(status: u16, aid: u16) -> Vec<u8> {
    let mut body = Vec::new();
    body.extend_from_slice(&0x0011u16.to_le_bytes());
    body.extend_from_slice(&status.to_le_bytes());
    body.extend_from_slice(&aid.to_le_bytes());
    mgmt_from(MGMT_ASSOC_RESP, &SRC, &BSSID, &BSSID, &body)
}

fn beacon(security_rsn: bool) -> Vec<u8> {
    let mut body = Vec::new();
    body.extend_from_slice(&[0u8; 8]); // timestamp
    body.extend_from_slice(&100u16.to_le_bytes());
    let cap: u16 = if security_rsn { 0x0011 } else { 0x0001 };
    body.extend_from_slice(&cap.to_le_bytes());
    body.push(IE_SSID);
    body.push(7);
    body.extend_from_slice(b"HomeNet");
    if security_rsn {
        let mut rsn = [0u8; 32];
        let n = rsn_psk_ccmp_value(&mut rsn).unwrap();
        body.push(IE_RSN);
        body.push(n as u8);
        body.extend_from_slice(&rsn[..n]);
    }
    mgmt_from(MGMT_BEACON, &BROADCAST, &BSSID, &BSSID, &body)
}

fn eapol_payload(key_info: u16, key_len: u16, replay: u64, key_data: &[u8]) -> Vec<u8> {
    let declared = 95 + key_data.len();
    let mut p = Vec::new();
    p.push(2);
    p.push(3);
    p.extend_from_slice(&(declared as u16).to_be_bytes());
    p.push(2); // descriptor: RSN
    p.extend_from_slice(&key_info.to_be_bytes());
    p.extend_from_slice(&key_len.to_be_bytes());
    p.extend_from_slice(&replay.to_be_bytes());
    let mut nonce = [0u8; 32];
    nonce[0] = 0xA5;
    p.extend_from_slice(&nonce);
    p.extend_from_slice(&[0u8; 16]); // IV
    p.extend_from_slice(&[0u8; 8]); // RSC
    p.extend_from_slice(&[0u8; 8]); // ID
    p.extend_from_slice(&[0x5A; 16]); // MIC
    p.extend_from_slice(&(key_data.len() as u16).to_be_bytes());
    p.extend_from_slice(key_data);
    p
}

const EAPOL1_INFO: u16 = 0x008A; // pairwise + ack
const EAPOL3_INFO: u16 = 0x13CA; // + install/secure/mic/encrypted

fn associated_wpa2() -> Association {
    let mut a = Association::new();
    check!(matches!(
        a.start(assoc_cfg(bss(Security::Wpa2PskCcmp, 6, 1_000)), 1_000),
        Ok(AssocAction::SendAuth { attempt: 1, .. })
    ), "assoc start");
    check!(matches!(a.on_frame(&auth_resp(0), 1_100),
        AssocAction::SendAssoc { attempt: 1, .. }), "assoc auth ok");
    check!(a.on_frame(&assoc_resp(0, 0xC001), 1_200)
        == AssocAction::Associated { aid: 1 }, "assoc associated not connected");
    a
}

fn test_association() {
    // Start validation bounds.
    let now = 100_000u64;
    let fresh = now - SCAN_MAX_AGE_MS;
    check!(validate_assoc_target(&bss(Security::Wpa2PskCcmp, 6, fresh),
        JoinPolicy::RequirePskCcmp, true, now).is_ok(), "assoc age at limit ok");
    check!(validate_assoc_target(&bss(Security::Wpa2PskCcmp, 6, fresh - 1),
        JoinPolicy::RequirePskCcmp, true, now) == Err(AssocStartError::StaleBss),
        "assoc age limit+1 stale");
    for (ssid_len, ok) in [(0usize, false), (1, true), (32, true), (33, false)] {
        let mut t = bss(Security::Wpa2PskCcmp, 6, now);
        t.ssid_len = ssid_len;
        check!(validate_assoc_target(&t, JoinPolicy::RequirePskCcmp, true, now).is_ok() == ok,
            "assoc ssid len bounds");
    }
    for (channel, ok) in [(0u8, false), (1, true), (14, true), (15, false), (36, true)] {
        check!(validate_assoc_target(&bss(Security::Wpa2PskCcmp, channel, now),
            JoinPolicy::RequirePskCcmp, true, now).is_ok() == ok, "assoc channel bounds");
    }
    check!(validate_assoc_target(&bss(Security::Open, 6, now),
        JoinPolicy::AllowOpen, false, now).is_ok(), "assoc open explicit ok");
    check!(validate_assoc_target(&bss(Security::Open, 6, now),
        JoinPolicy::AllowOpen, true, now) == Err(AssocStartError::Downgrade),
        "assoc open with psk downgrade");
    check!(validate_assoc_target(&bss(Security::Open, 6, now),
        JoinPolicy::RequirePskCcmp, false, now) == Err(AssocStartError::Downgrade),
        "assoc open twin downgrade");
    check!(validate_assoc_target(&bss(Security::Wpa2PskCcmp, 6, now),
        JoinPolicy::RequirePskCcmp, false, now) == Err(AssocStartError::MissingPsk),
        "assoc wpa2 missing psk");
    for sec in [Security::Wpa3Sae, Security::LegacyOrBroken] {
        check!(validate_assoc_target(&bss(sec, 6, now),
            JoinPolicy::RequirePskCcmp, true, now)
            == Err(AssocStartError::UnsupportedSecurity), "assoc unsupported security");
    }
    let mut t = bss(Security::Wpa2PskCcmp, 6, now);
    t.bssid = BROADCAST;
    check!(validate_assoc_target(&t, JoinPolicy::RequirePskCcmp, true, now)
        == Err(AssocStartError::BadBssid), "assoc broadcast bssid");
    let mut a = Association::new();
    let mut cfg = assoc_cfg(bss(Security::Wpa2PskCcmp, 6, now));
    cfg.own = BROADCAST;
    check!(a.start(cfg, now) == Err(AssocStartError::BadOwnMac), "assoc own mac");

    // Sequence wrap 4095 -> 0 across auth/assoc.
    let mut a = Association::new();
    let mut cfg = assoc_cfg(bss(Security::Wpa2PskCcmp, 6, 1_000));
    cfg.initial_seq = 4095;
    check!(a.start(cfg, 1_000) == Ok(AssocAction::SendAuth { seq: 4095, attempt: 1 }),
        "assoc seq 4095");
    check!(a.on_frame(&auth_resp(0), 1_100)
        == AssocAction::SendAssoc { seq: 0, attempt: 1 }, "assoc seq wraps");
    // Busy: target cannot be swapped mid-join.
    check!(a.start(cfg, 1_100) == Err(AssocStartError::Busy), "assoc busy");

    // Auth timeout retries: deadline-1 nothing, deadline
    // retry, attempts exhausted -> fail. Backoff grows.
    let mut a = Association::new();
    a.start(assoc_cfg(bss(Security::Wpa2PskCcmp, 6, 0)), 0).unwrap();
    check!(a.tick(ASSOC_AUTH_TIMEOUT_MS - 1) == AssocAction::None, "auth tick early");
    check!(matches!(a.tick(ASSOC_AUTH_TIMEOUT_MS),
        AssocAction::SendAuth { attempt: 2, .. }), "auth retry 2");
    let d2 = ASSOC_AUTH_TIMEOUT_MS + ASSOC_AUTH_TIMEOUT_MS * 2;
    check!(a.tick(d2 - 1) == AssocAction::None, "auth backoff deadline-1");
    check!(matches!(a.tick(d2), AssocAction::SendAuth { attempt: 3, .. }), "auth retry 3");
    let d3 = d2 + ASSOC_AUTH_TIMEOUT_MS * 3;
    check!(a.tick(d3) == AssocAction::Failed(AssocFailure::AuthTimeout), "auth timeout fail");
    check!(a.state() == AssocState::Failed, "auth failed state");
    check!(a.stats().retries == 2, "auth retry count");

    // Auth/assoc rejection, AP-busy retry, AID bounds.
    let mut a = Association::new();
    a.start(assoc_cfg(bss(Security::Wpa2PskCcmp, 6, 0)), 0).unwrap();
    check!(a.on_frame(&auth_resp(13), 100)
        == AssocAction::Failed(AssocFailure::AuthRejected(13)), "auth rejected");
    let mut a = Association::new();
    a.start(assoc_cfg(bss(Security::Wpa2PskCcmp, 6, 0)), 0).unwrap();
    a.on_frame(&auth_resp(0), 100);
    check!(matches!(a.on_frame(&assoc_resp(STATUS_ASSOC_TRY_AGAIN_LATER, 0), 200),
        AssocAction::SendAssoc { attempt: 2, .. }), "assoc ap-busy retry");
    check!(a.on_frame(&assoc_resp(0, 0xC000), 300)
        == AssocAction::Failed(AssocFailure::BadAid(0)), "assoc aid 0");
    for (aid, ok) in [(1u16, true), (2007, true), (2008, false)] {
        let mut a = Association::new();
        a.start(assoc_cfg(bss(Security::Wpa2PskCcmp, 6, 0)), 0).unwrap();
        a.on_frame(&auth_resp(0), 100);
        let action = a.on_frame(&assoc_resp(0, 0xC000 | aid), 200);
        check!(matches!(action, AssocAction::Associated { .. }) == ok, "assoc aid bounds");
    }
    let mut a = Association::new();
    a.start(assoc_cfg(bss(Security::Wpa2PskCcmp, 6, 0)), 0).unwrap();
    a.on_frame(&auth_resp(0), 100);
    check!(a.on_frame(&assoc_resp(18, 0), 200)
        == AssocAction::Failed(AssocFailure::AssocRejected(18)), "assoc rejected");

    // Wrong-BSSID / wrong-destination frames ignored;
    // broadcast deauth from target fails the join.
    let mut a = Association::new();
    a.start(assoc_cfg(bss(Security::Wpa2PskCcmp, 6, 0)), 0).unwrap();
    let evil: Mac = [0x02, 0x66, 0x66, 0x66, 0x66, 0x66];
    let mut body = Vec::new();
    body.extend_from_slice(&[0, 0, 2, 0, 0, 0]);
    check!(a.on_frame(&mgmt_from(MGMT_AUTH, &SRC, &evil, &evil, &body), 100)
        == AssocAction::Ignored, "assoc wrong bssid ignored");
    check!(a.on_frame(&mgmt_from(MGMT_AUTH, &evil, &BSSID, &BSSID, &body), 100)
        == AssocAction::Ignored, "assoc wrong dst ignored");
    check!(a.state() == AssocState::Authenticating, "assoc still authenticating");
    let deauth = mgmt_from(MGMT_DEAUTH, &BROADCAST, &BSSID, &BSSID, &7u16.to_le_bytes());
    check!(a.on_frame(&deauth, 200)
        == AssocAction::Failed(AssocFailure::Deauthenticated(7)), "assoc broadcast deauth");

    // Open join connects at assoc; disconnect deauths and
    // a fresh start works afterwards.
    let mut a = Association::new();
    let mut cfg = assoc_cfg(bss(Security::Open, 6, 0));
    cfg.policy = JoinPolicy::AllowOpen;
    cfg.has_psk = false;
    a.start(cfg, 0).unwrap();
    a.on_frame(&auth_resp(0), 100);
    check!(a.on_frame(&assoc_resp(0, 0xC002), 200)
        == AssocAction::Connected { aid: 2 }, "open connected");
    check!(matches!(a.disconnect(),
        AssocAction::SendDeauth { reason: REASON_DEAUTH_LEAVING, .. }), "disconnect deauth");
    check!(a.state() == AssocState::Idle, "disconnect idle");
    check!(a.start(cfg, 300).is_ok(), "restart after disconnect");

    // EAPOL sequencing and bounds.
    let mut a = associated_wpa2();
    check!(a.on_eapol(&eapol_payload(EAPOL1_INFO, 15, 7, &[]), 1_300)
        == AssocAction::Ignored, "eapol1 key_len 15");
    check!(a.on_eapol(&eapol_payload(EAPOL1_INFO, 17, 7, &[]), 1_300)
        == AssocAction::Ignored, "eapol1 key_len 17");
    let mut zero_nonce = eapol_payload(EAPOL1_INFO, 16, 7, &[]);
    zero_nonce[17] = 0;
    check!(a.on_eapol(&zero_nonce, 1_300) == AssocAction::Ignored, "eapol1 zero anonce");
    check!(a.on_eapol(&eapol_payload(EAPOL1_INFO, 16, 7, &[1]), 1_300)
        == AssocAction::Ignored, "eapol1 key data refused");
    check!(a.on_eapol(&eapol_payload(EAPOL1_INFO, 16, 7, &[]), 1_300)
        == AssocAction::SendEapol2 { replay_counter: 7 }, "eapol1 -> send 2");
    check!(a.anonce()[0] == 0xA5, "eapol anonce stored");
    // Message 3 replay must exceed message 1's.
    check!(a.on_eapol(&eapol_payload(EAPOL3_INFO, 16, 7, &[1; 16]), 1_400)
        == AssocAction::Ignored, "eapol3 replay equal refused");
    check!(a.stats().replay_refusals >= 1, "eapol replay counted");
    check!(a.on_eapol(&eapol_payload(EAPOL3_INFO, 16, 8, &[1; 16]), 1_400)
        == AssocAction::VerifyEapol3 { replay_counter: 8 }, "eapol3 verify");
    check!(a.state() == AssocState::AwaitingMicVerdict, "eapol not connected pre-mic");
    check!(a.eapol3_verified(1_500)
        == AssocAction::SendEapol4 { replay_counter: 8, reinstall_key: true },
        "eapol verified installs");
    check!(a.state() == AssocState::Connected, "eapol connected");
    // KRACK shape: retransmitted message 3, no reinstall.
    check!(a.on_eapol(&eapol_payload(EAPOL3_INFO, 16, 8, &[1; 16]), 1_600)
        == AssocAction::SendEapol4 { replay_counter: 8, reinstall_key: false },
        "eapol3 retransmit no reinstall");
    check!(a.on_eapol(&eapol_payload(EAPOL3_INFO, 16, 9, &[1; 16]), 1_700)
        == AssocAction::Ignored, "eapol3 new replay while connected ignored");
    // Beacon downgrade from the pinned BSSID fails it.
    check!(a.on_frame(&beacon(true), 1_800) == AssocAction::None, "beacon same security");
    check!(a.on_frame(&beacon(false), 1_900)
        == AssocAction::Failed(AssocFailure::SecurityDowngrade), "beacon downgrade fails");

    // MIC failure fails closed; verdict after EAPOL
    // deadline fails as timeout.
    let mut a = associated_wpa2();
    a.on_eapol(&eapol_payload(EAPOL1_INFO, 16, 7, &[]), 1_300);
    a.on_eapol(&eapol_payload(EAPOL3_INFO, 16, 8, &[1; 16]), 1_400);
    check!(a.eapol3_mic_failed()
        == AssocAction::Failed(AssocFailure::MicVerificationFailed), "mic failed");
    let mut a = associated_wpa2();
    a.on_eapol(&eapol_payload(EAPOL1_INFO, 16, 7, &[]), 1_300);
    a.on_eapol(&eapol_payload(EAPOL3_INFO, 16, 8, &[1; 16]), 1_400);
    let deadline = 1_200 + ASSOC_EAPOL_TIMEOUT_MS;
    check!(a.eapol3_verified(deadline)
        == AssocAction::Failed(AssocFailure::EapolTimeout), "mic verdict too late");
    // EAPOL timeout via tick, deadline-1 vs deadline.
    let mut a = associated_wpa2();
    check!(a.tick(deadline - 1) == AssocAction::None, "eapol tick early");
    check!(a.tick(deadline) == AssocAction::Failed(AssocFailure::EapolTimeout),
        "eapol tick deadline");

    // Message-1 retransmissions bounded.
    let mut a = associated_wpa2();
    for i in 0..ASSOC_MAX_EAPOL2_SENDS {
        check!(matches!(
            a.on_eapol(&eapol_payload(EAPOL1_INFO, 16, 7 + i as u64, &[]), 1_300),
            AssocAction::SendEapol2 { .. }
        ), "eapol1 retransmit answered");
    }
    check!(a.on_eapol(&eapol_payload(EAPOL1_INFO, 16, 99, &[]), 1_300)
        == AssocAction::Ignored, "eapol1 retransmit cap");
    check!(a.stats().eapol2_sends == ASSOC_MAX_EAPOL2_SENDS as u32, "eapol2 send count");

    // EAPOL via a real FromDS data frame; wrong addr3 ignored.
    let mut a = associated_wpa2();
    let payload = eapol_payload(EAPOL1_INFO, 16, 7, &[]);
    let fc = FrameControl {
        version: 0, ty: FrameType::Data, subtype: 0,
        to_ds: false, from_ds: true, more_frag: false, retry: false,
        power_mgmt: false, more_data: false, protected: false, order: false,
    };
    let mut frame = Vec::new();
    frame.extend_from_slice(&fc.encode());
    frame.extend_from_slice(&[0, 0]);
    frame.extend_from_slice(&SRC);
    frame.extend_from_slice(&BSSID);
    frame.extend_from_slice(&BSSID);
    frame.extend_from_slice(&[0, 0]);
    frame.extend_from_slice(&[0xAA, 0xAA, 0x03, 0, 0, 0]);
    frame.extend_from_slice(&ETHERTYPE_EAPOL.to_be_bytes());
    frame.extend_from_slice(&payload);
    check!(a.on_frame(&frame, 1_300)
        == AssocAction::SendEapol2 { replay_counter: 7 }, "eapol via data frame");

    // Beacon-loss timeout (opt-in): at limit ok, past fails.
    let mut a = Association::new();
    let mut cfg = assoc_cfg(bss(Security::Open, 6, 0));
    cfg.policy = JoinPolicy::AllowOpen;
    cfg.has_psk = false;
    cfg.beacon_timeout_ms = 5_000;
    a.start(cfg, 0).unwrap();
    a.on_frame(&auth_resp(0), 100);
    a.on_frame(&assoc_resp(0, 0xC001), 200);
    check!(a.tick(200 + 5_000) == AssocAction::None, "beacon timeout at limit");
    check!(a.on_frame(&beacon(false), 5_200) == AssocAction::None, "beacon refreshes");
    check!(a.tick(5_200 + 5_001) == AssocAction::Failed(AssocFailure::BeaconLost),
        "beacon lost past limit");

    // Seeded random frames/events against a WPA2 join:
    // never Connected without a MIC verdict (none is ever
    // given here), never panics.
    let mut rng = Rng(0xA550_C202_6122_3002);
    let mut a = Association::new();
    a.start(assoc_cfg(bss(Security::Wpa2PskCcmp, 6, 0)), 0).unwrap();
    let mut now = 0u64;
    let mut buf = [0u8; 160];
    for _ in 0..20_000 {
        now = now.saturating_add(rng.below(2_000) as u64);
        match rng.below(5) {
            0 => {
                let len = rng.below(150);
                rng.fill(&mut buf[..len]);
                // Bias half the frames to look like they
                // came from the target BSSID.
                if len >= 24 && rng.below(2) == 0 {
                    buf[10..16].copy_from_slice(&BSSID);
                    buf[16..22].copy_from_slice(&BSSID);
                    buf[4..10].copy_from_slice(&SRC);
                }
                let _ = a.on_frame(&buf[..len], now);
            }
            1 => {
                let info = [EAPOL1_INFO, EAPOL3_INFO, 0x010A, 0x030A][rng.below(4)];
                let _ = a.on_eapol(
                    &eapol_payload(info, 16, rng.next() % 20, &[1; 16]),
                    now,
                );
            }
            2 => {
                let _ = a.tick(now);
            }
            3 => {
                let _ = a.on_frame(&auth_resp((rng.next() % 20) as u16), now);
                let _ = a.on_frame(
                    &assoc_resp((rng.next() % 20) as u16, 0xC001),
                    now,
                );
            }
            _ => {
                if !a.is_active() {
                    let _ = a.start(
                        assoc_cfg(bss(Security::Wpa2PskCcmp, 6, now)),
                        now,
                    );
                }
            }
        }
        check!(a.state() != AssocState::Connected, "fuzz wpa2 never connected without mic");
    }
    check!(true, "association fuzz completed");
}

// ============================ slice A: AR9271 plan ===========================

fn test_assoc_plan() {
    let ready = ProbeState::Ready { chip: Chip::Ar9271 };
    let target = bss(Security::Wpa2PskCcmp, 6, 1_000);
    let plan = assoc_plan(&ready, &target, JoinPolicy::RequirePskCcmp, true, 2_000)
        .unwrap();
    check!(plan.channel == 6 && plan.freq_mhz == 2437 && plan.needs_eapol, "plan wpa2");
    check!(plan.mgmt_service == SVC_WMI_MGMT, "plan mgmt service");
    // Probe must be Ready for a chip.
    for probe in [
        ProbeState::Identified { chip: Chip::Ar9271 },
        ProbeState::AwaitingHtcReady { chip: Chip::Ar9271 },
        ProbeState::Failed { reason: "x" },
    ] {
        check!(assoc_plan(&probe, &target, JoinPolicy::RequirePskCcmp, true, 2_000)
            == Err(AssocPlanError::ProbeNotReady), "plan probe not ready");
    }
    // Channel claim bounds: 1 and 13 in, 0/14/36 out.
    for (channel, ok) in [(0u8, false), (1, true), (13, true), (14, false), (36, false)] {
        let t = bss(Security::Wpa2PskCcmp, channel, 1_000);
        let result = assoc_plan(&ready, &t, JoinPolicy::RequirePskCcmp, true, 2_000);
        check!(result.is_ok() == ok, "plan channel bounds");
        check!(channel_supported(Chip::Ar9271, channel) == ok, "channel_supported bounds");
    }
    check!(!channel_supported(Chip::NeedsModeswitch, 6), "modeswitch no channel");
    // Downgrade target refused through the plan too.
    let twin = bss(Security::Open, 6, 1_000);
    check!(assoc_plan(&ready, &twin, JoinPolicy::RequirePskCcmp, true, 2_000)
        == Err(AssocPlanError::Target(AssocStartError::Downgrade)), "plan downgrade");
    // Open plan needs no EAPOL.
    let plan = assoc_plan(&ready, &twin, JoinPolicy::AllowOpen, false, 2_000).unwrap();
    check!(!plan.needs_eapol, "plan open no eapol");
    // Credit gate: frame-size and pool bounds.
    let credits = Credits { total: 33, size: 512, in_use: 32 };
    check!(!mgmt_tx_allowed(&credits, 0), "mgmt gate empty frame");
    check!(mgmt_tx_allowed(&credits, 1), "mgmt gate 1 byte 1 credit");
    check!(mgmt_tx_allowed(&credits, 512), "mgmt gate at credit size");
    check!(!mgmt_tx_allowed(&credits, 513), "mgmt gate 2 credits unavailable");
    let empty_pool = Credits { total: 33, size: 512, in_use: 31 };
    check!(mgmt_tx_allowed(&empty_pool, 1024), "mgmt gate max frame fits");
    check!(!mgmt_tx_allowed(&empty_pool, MGMT_FRAME_MAX + 1), "mgmt gate oversize");
    let full = Credits { total: 33, size: 512, in_use: 33 };
    check!(!mgmt_tx_allowed(&full, 1), "mgmt gate pool full");
}

fn test_selftests() {
    let (p, f) = ieee80211::selftest();
    check!(f == 0 && p >= 10, "ieee80211 selftest");
    let (p, f) = ar9271::selftest();
    check!(f == 0 && p >= 8, "ar9271 selftest");
    let (p, f) = bt_wire::selftest();
    check!(f == 0 && p >= 8, "bt_wire selftest");
}

fn main() {
    test_fc_roundtrip();
    test_beacon_parse();
    test_builders_roundtrip();
    test_control_and_qos_headers();
    test_ie_and_rsn_edges();
    test_identify();
    test_usb_descriptors();
    test_firmware_plan();
    test_htc_and_credits();
    test_probe_machine();
    test_h4();
    test_l2cap_reassembly();
    test_hidp();
    test_sbc_framing();
    test_a2dp_media();
    test_fuzz_no_panic();
    test_pairing_prompt();
    test_association();
    test_assoc_plan();
    test_selftests();
    println!("wireless_host_test: {} checks PASS", unsafe { CHECKS });
}
