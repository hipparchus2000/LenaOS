//! Host regression tests, Rattle round 35 bluetooth slice.
//! Bugs verified pre-fix (22 pass / 55 fail, overflow-
//! checks on), fixed in kernel/src/common/platform/bluetooth.rs
//! and mirrored in LenaOS-Rattle components/bluetooth.
//!   ~/.cargo/bin/rustc -O -C overflow-checks=on \
//!     --edition 2021 \
//!     tests/rattle_round35_bluetooth_host_test.rs \
//!     -o /tmp/r35bt && timeout 60 /tmp/r35bt
//! Boundary method (Jeff): limit-1/limit/limit+1, seeded
//! random in/above/below range, type extremes, halfway.
extern crate alloc;
extern crate self as spin;
#[macro_export]
macro_rules! println { ($($t:tt)*) => {{}}; }
pub struct Mutex<T>(std::sync::Mutex<T>);
impl<T> Mutex<T> {
    pub const fn new(v: T) -> Self { Self(std::sync::Mutex::new(v)) }
    pub fn lock(&self) -> std::sync::MutexGuard<'_, T> { self.0.lock().unwrap() }
}
pub mod drivers {
    pub mod usb { pub mod xhci {
        pub fn bt_present() -> bool { false }
        pub fn bt_send_command(_h: &[u8]) -> Result<(), &'static str> { Err("bt: no controller") }
        pub fn bt_next_event(_t: u64) -> Option<Vec<u8>> { None }
        pub fn bt_acl_send(_h: &[u8]) -> Result<(), &'static str> { Err("bt: no controller") }
        pub fn bt_acl_recv() -> Result<Vec<u8>, &'static str> { Err("bt: no controller") }
    } }
    pub mod timer {
        use std::sync::Mutex;
        static T: Mutex<u64> = Mutex::new(0);
        pub fn ticks() -> u64 { let mut t = T.lock().unwrap(); *t += 100; *t }
    }
}
pub mod platform {
    pub const HCI_CMD_RESET: u16 = 0x0C03;
    pub const HCI_CMD_READ_BD_ADDR: u16 = 0x1009;
    pub fn hci_command(opcode: u16, params: &[u8]) -> Vec<u8> {
        let mut out = vec![0x01];
        out.extend_from_slice(&opcode.to_le_bytes());
        out.push(params.len().min(255) as u8);
        out.extend_from_slice(&params[..params.len().min(255)]);
        out
    }
    pub fn l2cap_frame(handle: u16, cid: u16, payload: &[u8]) -> Vec<u8> {
        let mut out = vec![0x02];
        out.extend_from_slice(&(handle | (0b10 << 12)).to_le_bytes());
        out.extend_from_slice(&((payload.len() + 4) as u16).to_le_bytes());
        out.extend_from_slice(&(payload.len() as u16).to_le_bytes());
        out.extend_from_slice(&cid.to_le_bytes());
        out.extend_from_slice(payload);
        out
    }
    pub fn l2cap_parse(packet: &[u8]) -> Result<(u16, u16, Vec<u8>), &'static str> {
        if packet.len() < 9 || packet[0] != 0x02 { return Err("l2cap: not ACL"); }
        let handle = u16::from_le_bytes([packet[1], packet[2]]) & 0x0FFF;
        let acl_len = u16::from_le_bytes([packet[3], packet[4]]) as usize;
        if packet.len() < 5 + acl_len || acl_len < 4 { return Err("l2cap: truncated"); }
        let l2_len = u16::from_le_bytes([packet[5], packet[6]]) as usize;
        let cid = u16::from_le_bytes([packet[7], packet[8]]);
        if 4 + l2_len > acl_len { return Err("l2cap: len past ACL"); }
        Ok((handle, cid, packet[9..9 + l2_len].to_vec()))
    }
    pub mod sbc {
        #[derive(Debug, Clone, Copy, PartialEq, Eq)]
        pub enum ChannelMode { Mono, Stereo }
        impl ChannelMode { pub fn count(self) -> usize { match self { Self::Mono => 1, Self::Stereo => 2 } } }
        #[derive(Debug, Clone, Copy, PartialEq, Eq)]
        pub enum AllocMethod { Snr, Loudness }
        #[derive(Debug, Clone, Copy, PartialEq, Eq)]
        pub struct SbcConfig { pub sample_rate: u32, pub channels: ChannelMode,
            pub blocks: u8, pub subbands: u8, pub alloc: AllocMethod, pub bitpool: u8 }
        impl SbcConfig {
            pub fn samples_per_frame(&self) -> usize { self.blocks as usize * self.subbands as usize }
            pub fn frame_length(&self) -> usize {
                4 + (4 * self.subbands as usize * self.channels.count()) / 8
                    + (self.blocks as usize * self.bitpool as usize).div_ceil(8)
            }
        }
        pub struct SbcEncoder { config: SbcConfig, buffered: usize }
        impl SbcEncoder {
            pub fn new(config: SbcConfig) -> Self { Self { config, buffered: 0 } }
            pub fn encode(&mut self, pcm: &[i16]) -> Vec<u8> {
                let per = self.config.samples_per_frame() * self.config.channels.count();
                let total = self.buffered + pcm.len();
                let frames = total / per; self.buffered = total % per;
                let fl = self.config.frame_length();
                let mut out = vec![0u8; frames * fl];
                for i in 0..frames { out[i * fl] = 0x9C; }
                out
            }
        }
    }
    #[path = "../../kernel/src/common/platform/bluetooth.rs"]
    pub mod bluetooth;
}
use platform::bluetooth::*;
use platform::{l2cap_frame, l2cap_parse};

static mut PASS: u32 = 0;
static mut FAIL: u32 = 0;
fn check(name: &str, f: impl FnOnce() -> bool) {
    let ok = std::panic::catch_unwind(std::panic::AssertUnwindSafe(f)).unwrap_or(false);
    unsafe { if ok { PASS += 1; } else { FAIL += 1; std::println!("FAIL {}", name); } }
}
struct Rng(u64);
impl Rng { fn next(&mut self) -> u64 { let mut x = self.0; x ^= x << 13; x ^= x >> 7; x ^= x << 17; self.0 = x; x }
    fn byte(&mut self) -> u8 { (self.next() >> 32) as u8 } }

// Scripted peer with knobs (mirrors FakePeer + faults).
#[derive(Default, Clone)]
struct Knobs { auth_fail: bool, enc_fail: bool, wrong_sig_id: bool, wrong_scid: bool,
    no_config: bool, pending_flood: bool, wrong_sdp_tid: bool, sdp_no_sink: bool,
    wrong_avdtp_tr: bool, general_reject: bool, avrcp_reject: bool, wrong_handle: bool, junk_config: bool }
struct Peer { events: Vec<Vec<u8>>, acl_in: Vec<Vec<u8>>, knobs: Knobs,
    cmds: Vec<u16>, cmd_params: Vec<(u16, Vec<u8>)>, acl_sent: Vec<(u16, Vec<u8>)>, next_remote: u16, acl_recvd: usize,
    suspend_seid: Option<u8>, media: usize, chans: Vec<(u16, u16, u16, bool)> }
impl Peer {
    fn new(k: Knobs) -> Self { Self { events: vec![], acl_in: vec![], knobs: k, cmds: vec![], cmd_params: vec![],
        acl_sent: vec![], next_remote: 0x50, acl_recvd: 0, suspend_seid: None, media: 0, chans: vec![] } }
    fn event(&mut self, code: u8, p: &[u8]) { let mut v = vec![0x04, code, p.len() as u8]; v.extend_from_slice(p); self.events.push(v); }
    fn cmd_complete(&mut self, op: u16, extra: &[u8]) { let mut p = vec![0x01]; p.extend_from_slice(&op.to_le_bytes()); p.push(0); p.extend_from_slice(extra); self.event(0x0E, &p); }
    fn acl(&mut self, cid: u16, payload: &[u8]) { let h = if self.knobs.wrong_handle { 0x41 } else { 0x40 }; self.acl_in.push(l2cap_frame(h, cid, payload)); }
    fn addr(&self) -> BdAddr { [0x66, 0x55, 0x44, 0x33, 0x22, 0x11] }
}
impl Transport for Peer {
    fn present(&self) -> bool { true }
    fn send_command(&mut self, h4: &[u8]) -> Result<(), &'static str> {
        if h4.len() < 4 || h4[0] != 0x01 { return Err("bad"); }
        let op = u16::from_le_bytes([h4[1], h4[2]]); self.cmds.push(op); self.cmd_params.push((op, h4[4..].to_vec()));
        match op {
            0x1009 => self.cmd_complete(op, &[1, 2, 3, 4, 5, 6]),
            HCI_CMD_INQUIRY => {
                let mut p = vec![1u8]; p.extend_from_slice(&self.addr());
                p.extend_from_slice(&[1, 0, 0, 0x14, 0x04, 0x24, 0, 0]);
                self.event(HCI_EVT_INQUIRY_RESULT, &p);
                self.event(HCI_EVT_INQUIRY_COMPLETE, &[0]);
            }
            HCI_CMD_REMOTE_NAME_REQUEST => {
                let mut p = vec![0u8]; p.extend_from_slice(&self.addr());
                let mut n = vec![0u8; 248]; n[..12].copy_from_slice(b"Test Speaker");
                p.extend_from_slice(&n); self.event(HCI_EVT_REMOTE_NAME_COMPLETE, &p);
            }
            HCI_CMD_CREATE_CONNECTION => {
                let mut p = vec![0, 0x40, 0]; p.extend_from_slice(&self.addr());
                p.extend_from_slice(&[1, 0]); self.event(HCI_EVT_CONNECTION_COMPLETE, &p);
            }
            HCI_CMD_AUTH_REQUESTED => {
                if self.knobs.auth_fail { self.event(HCI_EVT_AUTH_COMPLETE, &[5, 0x40, 0]); }
                else {
                    let a = self.addr(); self.event(HCI_EVT_IO_CAPABILITY_REQUEST, &a);
                    let mut p = a.to_vec(); p.extend_from_slice(&123456u32.to_le_bytes());
                    self.event(HCI_EVT_USER_CONFIRMATION_REQUEST, &p);
                    let mut p = a.to_vec(); p.extend_from_slice(&[0xAB; 16]); p.push(4);
                    self.event(HCI_EVT_LINK_KEY_NOTIFICATION, &p);
                    let mut p = vec![0u8]; p.extend_from_slice(&a);
                    self.event(HCI_EVT_SIMPLE_PAIRING_COMPLETE, &p);
                    self.event(HCI_EVT_AUTH_COMPLETE, &[0, 0x40, 0]);
                }
            }
            0x0413 => { // set connection encryption
                self.event(HCI_EVT_COMMAND_STATUS, &[0, 1, 0x13, 0x04]);
                self.event(0x08, &[if self.knobs.enc_fail { 5 } else { 0 }, 0x40, 0, if self.knobs.enc_fail { 0 } else { 1 }]);
            }
            HCI_CMD_DISCONNECT => self.event(HCI_EVT_DISCONNECTION_COMPLETE, &[0, 0x40, 0, 0x13]),
            _ => self.cmd_complete(op, &[]),
        }
        Ok(())
    }
    fn next_event(&mut self, _t: u64) -> Option<Vec<u8>> {
        if self.events.is_empty() { None } else { Some(self.events.remove(0)) }
    }
    fn acl_send(&mut self, h4: &[u8]) -> Result<(), &'static str> {
        let (_h, cid, payload) = l2cap_parse(h4)?;
        self.acl_sent.push((cid, payload.clone()));
        if cid == CID_SIGNALLING {
            match sig_parse(&payload)? {
                Sig::ConnReq { id, psm, scid } => {
                    let media = psm == PSM_AVDTP && self.chans.iter().any(|c| c.2 == PSM_AVDTP);
                    self.chans.push((self.next_remote, scid, psm, media));
                    let dcid = self.next_remote; self.next_remote += 1;
                    let rid = if self.knobs.wrong_sig_id { id.wrapping_add(1).max(1) } else { id };
                    let rscid = if self.knobs.wrong_scid { scid + 9 } else { scid };
                    let mut b = Vec::new();
                    b.extend_from_slice(&dcid.to_le_bytes()); b.extend_from_slice(&rscid.to_le_bytes());
                    b.extend_from_slice(&(if self.knobs.pending_flood { 1u16 } else { 0 }).to_le_bytes());
                    b.extend_from_slice(&0u16.to_le_bytes());
                    if self.knobs.pending_flood {
                        for _ in 0..5000 { self.acl(CID_SIGNALLING, &sig_encode(L2CAP_CONN_RSP, rid, &b)); }
                    } else {
                        self.acl(CID_SIGNALLING, &sig_encode(L2CAP_CONN_RSP, rid, &b));
                        if self.knobs.junk_config {
                            for _ in 0..16 { self.acl(CID_SIGNALLING, &sig_encode(0x77, 0x41, &[])); }
                        } else if !self.knobs.no_config {
                            self.acl(CID_SIGNALLING, &sig_encode(L2CAP_CONFIG_REQ, 0x40, &config_req_body(scid, 672)));
                        }
                    }
                }
                Sig::ConfigReq { id, dcid, .. } => {
                    if !self.knobs.no_config {
                        let mut b = Vec::new(); b.extend_from_slice(&dcid.to_le_bytes());
                        b.extend_from_slice(&0u16.to_le_bytes()); b.extend_from_slice(&0u16.to_le_bytes());
                        self.acl(CID_SIGNALLING, &sig_encode(L2CAP_CONFIG_RSP, id, &b));
                    }
                }
                _ => {}
            }
            return Ok(());
        }
        let Some(&(_, local, psm, media)) = self.chans.iter().find(|c| c.0 == cid) else {
            return Err("fake: unexpected CID");
        };
        match (psm, media) {
            (PSM_SDP, _) => {
                fn seq(i: &[u8]) -> Vec<u8> { let mut v = vec![0x35, i.len() as u8]; v.extend_from_slice(i); v }
                fn uuid(u: u16) -> Vec<u8> { let mut v = vec![0x19]; v.extend_from_slice(&u.to_be_bytes()); v }
                fn u16e(u: u16) -> Vec<u8> { let mut v = vec![0x09]; v.extend_from_slice(&u.to_be_bytes()); v }
                let sink = if self.knobs.sdp_no_sink { 0x110A } else { UUID_AUDIO_SINK };
                let mut attrs = Vec::new();
                let mut cl = uuid(sink); cl.extend_from_slice(&uuid(UUID_AVRCP_TARGET));
                attrs.extend_from_slice(&u16e(1)); attrs.extend_from_slice(&seq(&cl));
                let mut proto = seq(&{ let mut v = uuid(UUID_L2CAP); v.extend_from_slice(&u16e(PSM_AVDTP)); v });
                proto.extend_from_slice(&seq(&{ let mut v = uuid(UUID_AVDTP); v.extend_from_slice(&u16e(0x0103)); v }));
                attrs.extend_from_slice(&u16e(4)); attrs.extend_from_slice(&seq(&proto));
                let attr_list = seq(&attrs);
                let tid = u16::from_be_bytes([payload[1], payload[2]]);
                let rtid = if self.knobs.wrong_sdp_tid { tid ^ 1 } else { tid };
                let mut resp = vec![0x07]; resp.extend_from_slice(&rtid.to_be_bytes());
                let mut params = Vec::new();
                params.extend_from_slice(&(attr_list.len() as u16).to_be_bytes());
                params.extend_from_slice(&attr_list); params.push(0);
                resp.extend_from_slice(&(params.len() as u16).to_be_bytes());
                resp.extend_from_slice(&params);
                self.acl(local, &resp);
            }
            (PSM_AVDTP, false) => {
                let msg = avdtp_parse(&payload)?;
                if msg.signal == AVDTP_SUSPEND { self.suspend_seid = msg.body.first().map(|b| b >> 2); }
                let body: Vec<u8> = match msg.signal {
                    AVDTP_DISCOVER => vec![0x08, 0x08, 0x04, 0x00], // sink SEID 2, source SEID 1
                    AVDTP_GET_ALL_CAPABILITIES | AVDTP_GET_CAPABILITIES => {
                        let caps = SbcCaps { freq_mask: 3, channel_mask: 0xA, block_mask: 1,
                            subband_mask: 1, alloc_mask: 3, min_bitpool: 2, max_bitpool: 53 };
                        let mut b = vec![1, 0, 7, 6, 0, 0]; b.extend_from_slice(&caps.encode()); b
                    }
                    _ => vec![],
                };
                if self.knobs.general_reject && msg.signal == AVDTP_DISCOVER {
                    let mut r = vec![(msg.transaction << 4) | 0x01, msg.signal]; r.extend_from_slice(&[0x31]);
                    self.acl(local, &r);
                } else {
                    let tr = if self.knobs.wrong_avdtp_tr { (msg.transaction + 1) & 0xF } else { msg.transaction };
                    self.acl(local, &avdtp_encode(tr, true, msg.signal, &body));
                }
            }
            (PSM_AVDTP, true) => { self.media += 1; }
            (PSM_AVRCP, _) => {
                let mut resp = payload.clone(); resp[0] |= 2;
                resp[3] = if self.knobs.avrcp_reject { 0x0A } else { 0x09 };
                self.acl(local, &resp);
            }
            _ => {}
        }
        Ok(())
    }
    fn acl_recv(&mut self) -> Result<Vec<u8>, &'static str> {
        self.acl_recvd += 1;
        if self.acl_in.is_empty() { Err("fake: none") } else { Ok(self.acl_in.remove(0)) }
    }
}
fn connected(k: Knobs) -> (BtStack, Peer, BdAddr) {
    let mut peer = Peer::new(k); let mut st = BtStack::new();
    st.init(&mut peer).unwrap(); st.scan(&mut peer).unwrap();
    let addr = st.devices[0].addr; st.connect(&mut peer, addr).unwrap();
    (st, peer, addr)
}

fn main() {
    std::panic::set_hook(Box::new(|_| {}));
    // ---- addresses ----
    check("addr valid+fmt", || { let a = parse_addr("11:22:33:44:55:66").unwrap(); fmt_addr(&a) == "11:22:33:44:55:66" });
    check("addr 1-digit refused", || parse_addr("1:2:3:4:5:6").is_none());
    check("addr +sign refused", || parse_addr("+1:22:33:44:55:66").is_none());
    check("addr space refused", || parse_addr(" 11:22:33:44:55:66").is_none() && parse_addr("11:22:33:44:55:6 ").is_none());
    check("addr 3-digit refused", || parse_addr("111:22:33:44:55:66").is_none());
    check("addr extremes", || parse_addr("00:00:00:00:00:00") == Some([0; 6]) && parse_addr("FF:FF:FF:FF:FF:FF") == Some([0xFF; 6]));
    check("addr halfway", || parse_addr("7F:80:7F:80:7F:80").is_some());
    check("addr random roundtrip x512", || { let mut r = Rng(0x12345678); (0..512).all(|_| {
        let a: BdAddr = [r.byte(), r.byte(), r.byte(), r.byte(), r.byte(), r.byte()];
        parse_addr(&fmt_addr(&a)) == Some(a) }) });
    check("addr junk lengths", || ["", "11:22:33:44:55", "11:22:33:44:55:66:77", "11-22-33-44-55-66", "gg:22:33:44:55:66"].iter().all(|s| parse_addr(s).is_none()));

    // ---- HCI event parser ----
    check("event trailing refused", || parse_event(&[0x04, 0x01, 1, 0, 0xFF]).is_err());
    check("event fixed extra refused", || parse_event(&[0x04, 0x01, 2, 0, 0]).is_err());
    check("event truncated plen+-1", || parse_event(&[0x04, 0x01, 1]).is_err() && parse_event(&[0x04, 0x01, 0]).is_err()
        && parse_event(&[0x04, 0x01, 1, 0]).is_ok());
    check("event inquiry num0 refused", || { let mut p = vec![0x04, 0x02, 15, 0]; p.extend_from_slice(&[1; 14]); parse_event(&p).is_err() });
    check("event inquiry num mismatch", || { let mut p = vec![0x04, 0x02, 15, 2]; p.extend_from_slice(&[1; 14]); parse_event(&p).is_err() });
    check("extended inquiry class offset", || {
        let mut p = vec![0x04, 0x2F, 0, 1]; p.extend_from_slice(&[6, 5, 4, 3, 2, 1]);
        p.extend_from_slice(&[1, 0, 0x14, 0x04, 0x24, 0x34, 0x12, 0xC0]); p.extend_from_slice(&[0u8; 240]);
        p[2] = (p.len() - 3) as u8;
        matches!(parse_event(&p), Ok(BtEvent::InquiryResult { class: 0x240414, clock_offset: 0x1234, .. })) });
    check("remote name control sanitised", || {
        let mut p = vec![0x04, 0x07, 0, 0]; p.extend_from_slice(&[1; 6]);
        p.extend_from_slice(b"Evil\n\x1b[31mName\0junk"); p[2] = (p.len() - 3) as u8;
        matches!(parse_event(&p), Ok(BtEvent::RemoteName { name, .. }) if !name.contains('\n') && !name.contains('\x1b')) });
    check("inquiry results exact", || {
        let mut p = vec![0x04, 0x02, 0, 1]; p.extend_from_slice(&[6, 5, 4, 3, 2, 1, 1, 0, 0, 0x14, 0x04, 0x24, 0, 0]);
        p[2] = (p.len() - 3) as u8;
        parse_inquiry_results(&p).len() == 1
            && parse_inquiry_results(&[p.clone(), vec![0]].concat()).is_empty()
            && { let mut q = p.clone(); q[3] = 2; parse_inquiry_results(&q).is_empty() }
            && { let mut q = p.clone(); q[2] = 200; parse_inquiry_results(&q).is_empty() } });
    check("parsers random no-panic x4000", || { let mut r = Rng(0xBEEF); (0..4000).all(|_| {
        let n = (r.next() % 80) as usize; let buf: Vec<u8> = (0..n).map(|_| r.byte()).collect();
        let _ = parse_event(&buf); let _ = parse_inquiry_results(&buf); let _ = sig_parse(&buf);
        let _ = sdp_parse_response(&buf); let _ = avdtp_parse(&buf); let _ = avdtp_parse_discover(&buf);
        let _ = avdtp_parse_sbc_caps(&buf); let _ = avrcp_parse_response(&buf); let _ = SbcCaps::decode(&buf); true }) });

    // ---- H4 ----
    check("h4 many packets one feed", || { let mut h = H4Parser::new();
        let pkt = vec![0x04, 0x01, 1, 0]; let feed: Vec<u8> = pkt.repeat(3000);
        h.feed(&feed).len() == 3000 });
    check("h4 garbage+split", || { let mut h = H4Parser::new();
        let pkt = platform::hci_command(0x0C03, &[]);
        let mut got = h.feed(&[0xFF, 0]); got.extend(h.feed(&pkt[..2])); got.extend(h.feed(&pkt[2..]));
        got == vec![pkt] });
    check("h4 oversize acl resync to event", || { let mut h = H4Parser::new();
        let mut feed = vec![0x02, 0x40, 0x20, 0xFF, 0xFF]; feed.extend_from_slice(&[0x04, 0x01, 1, 0]);
        h.feed(&feed).contains(&vec![0x04, 0x01, 1, 0]) });

    // ---- L2CAP sig ----
    check("sig trailing refused", || { let mut s = sig_encode(L2CAP_CONN_REQ, 7, &[0x19, 0, 0x40, 0]); s.push(0); sig_parse(&s).is_err() });
    check("sig connrsp short status refused", || sig_parse(&sig_encode(L2CAP_CONN_RSP, 1, &[0x50, 0, 0x40, 0, 0, 0])).is_err());
    check("sig reserved scid refused", || sig_parse(&sig_encode(L2CAP_CONN_REQ, 1, &[0x19, 0, 0x02, 0])).is_err());
    check("sig even psm refused", || sig_parse(&sig_encode(L2CAP_CONN_REQ, 1, &[0x18, 0, 0x40, 0])).is_err());
    check("sig config malformed option refused", || {
        let mut b = config_req_body(0x50, 672); b.push(0x02); b.push(9); b.push(1);
        sig_parse(&sig_encode(L2CAP_CONFIG_REQ, 3, &b)).is_err() });
    check("sig config mtu0 refused", || sig_parse(&sig_encode(L2CAP_CONFIG_REQ, 3, &config_req_body(0x50, 0))).is_err());
    check("sig config dup mtu refused", || { let mut b = config_req_body(0x50, 672);
        b.extend_from_slice(&[1, 2, 0x40, 0]); sig_parse(&sig_encode(L2CAP_CONFIG_REQ, 3, &b)).is_err() });
    check("sig encode oversize truncates cleanly", || { let s = sig_encode(2, 1, &vec![0u8; 70000]);
        s.len() == 4 + 65535 && u16::from_le_bytes([s[2], s[3]]) == 65535 });
    check("sig boundaries id/psm/cid", || [0u8, 1, 127, 128, 255].iter().all(|&id|
        matches!(sig_parse(&sig_encode(L2CAP_CONN_REQ, id, &[0x19, 0, 0x40, 0])), Ok(Sig::ConnReq { id: i, .. }) if i == id)));

    // ---- SDP ----
    fn sdp_resp(attrs: &[u8], cont: u8) -> Vec<u8> {
        fn seq(i: &[u8]) -> Vec<u8> { let mut v = vec![0x35, i.len() as u8]; v.extend_from_slice(i); v }
        let list = seq(attrs);
        let mut resp = vec![0x07, 0x01, 0x00];
        let mut params = Vec::new();
        params.extend_from_slice(&(list.len() as u16).to_be_bytes());
        params.extend_from_slice(&list); params.push(cont);
        resp.extend_from_slice(&(params.len() as u16).to_be_bytes());
        resp.extend_from_slice(&params); resp
    }
    fn uuid_e(u: u16) -> Vec<u8> { let mut v = vec![0x19]; v.extend_from_slice(&u.to_be_bytes()); v }
    fn u16_e(u: u16) -> Vec<u8> { let mut v = vec![0x09]; v.extend_from_slice(&u.to_be_bytes()); v }
    fn seq_e(i: &[u8]) -> Vec<u8> { let mut v = vec![0x35, i.len() as u8]; v.extend_from_slice(i); v }
    check("sdp uuid outside class list ignored", || {
        // AudioSink UUID only inside a bogus attribute (0x9999), not 0x0001.
        let mut attrs = u16_e(0x9999); attrs.extend_from_slice(&seq_e(&uuid_e(UUID_AUDIO_SINK)));
        matches!(sdp_parse_response(&sdp_resp(&attrs, 0)), Ok(i) if !i.has_audio_sink) });
    check("sdp psm outside proto list ignored", || {
        let mut attrs = u16_e(0x9999);
        let pair = { let mut v = uuid_e(UUID_L2CAP); v.extend_from_slice(&u16_e(PSM_AVDTP)); seq_e(&v) };
        attrs.extend_from_slice(&seq_e(&pair));
        matches!(sdp_parse_response(&sdp_resp(&attrs, 0)), Ok(i) if i.psms.is_empty()) });
    check("sdp continuation refused", || { let mut attrs = u16_e(1);
        attrs.extend_from_slice(&seq_e(&uuid_e(UUID_AUDIO_SINK)));
        sdp_parse_response(&sdp_resp(&attrs, 1)).is_err() });
    check("sdp trailing/clamped refused", || { let mut attrs = u16_e(1);
        attrs.extend_from_slice(&seq_e(&uuid_e(UUID_AUDIO_SINK)));
        let r = sdp_resp(&attrs, 0);
        sdp_parse_response(&[r.clone(), vec![0]].concat()).is_err()
            && { let mut q = r.clone(); q[3] = 0xFF; q[4] = 0xFF; sdp_parse_response(&q).is_err() }
            && { let mut q = r; q[5] = 0xFF; q[6] = 0xFF; sdp_parse_response(&q).is_err() } });
    check("sdp huge elem len no overflow", || {
        // sequence header size_idx 7 with u32 len 0xFFFFFFFF inside attr list
        let attrs = vec![0x37, 0xFF, 0xFF, 0xFF, 0xFF];
        sdp_parse_response(&sdp_resp(&attrs, 0)).is_err() });
    check("sdp legit sink+psm", || { let mut attrs = u16_e(1);
        attrs.extend_from_slice(&seq_e(&uuid_e(UUID_AUDIO_SINK)));
        let pair = { let mut v = uuid_e(UUID_L2CAP); v.extend_from_slice(&u16_e(PSM_AVDTP)); seq_e(&v) };
        attrs.extend_from_slice(&u16_e(4)); attrs.extend_from_slice(&seq_e(&pair));
        matches!(sdp_parse_response(&sdp_resp(&attrs, 0)), Ok(i) if i.has_audio_sink && i.psms == vec![PSM_AVDTP]) });

    // ---- SBC caps ----
    let base = SbcCaps { freq_mask: 3, channel_mask: 0xA, block_mask: 1, subband_mask: 1, alloc_mask: 3, min_bitpool: 2, max_bitpool: 53 };
    check("negotiate min>max none not panic", || SbcCaps { min_bitpool: 60, max_bitpool: 53, ..base }.negotiate().is_none());
    check("negotiate min>ours none", || SbcCaps { min_bitpool: 54, max_bitpool: 60, ..base }.negotiate().is_none());
    check("negotiate max<2 none", || SbcCaps { min_bitpool: 0, max_bitpool: 1, ..base }.negotiate().is_none());
    check("negotiate clamp boundaries", || SbcCaps { min_bitpool: 50, max_bitpool: 53, ..base }.negotiate().unwrap().bitpool == 50
        && SbcCaps { min_bitpool: 2, max_bitpool: 48, ..base }.negotiate().unwrap().bitpool == 48
        && SbcCaps { min_bitpool: 49, max_bitpool: 49, ..base }.negotiate().unwrap().bitpool == 49);
    check("negotiate random bitpool in range x512", || { let mut r = Rng(99); (0..512).all(|_| {
        let (a, b) = (r.byte(), r.byte());
        match (SbcCaps { min_bitpool: a, max_bitpool: b, ..base }).negotiate() {
            Some(c) => c.bitpool >= a.max(2) && c.bitpool <= b.min(53) && a.max(2) <= b.min(53),
            None => a.max(2) > b.min(53),
        } }) });
    check("caps encode masks overflow fields", || SbcCaps { freq_mask: 0xFF, channel_mask: 0xFF,
        block_mask: 0xFF, subband_mask: 0xFF, alloc_mask: 0xFF, min_bitpool: 2, max_bitpool: 53 }.encode() == [0xFF, 0xFF, 2, 53]);
    check("caps decode boundaries", || SbcCaps::decode(&[0, 0, 0, 0]).is_some()
        && SbcCaps::decode(&[0xFF; 4]).unwrap().freq_mask == 0xF && SbcCaps::decode(&[1, 2, 3]).is_none());

    // ---- AVDTP / AVRCP parsers ----
    check("avdtp general reject flagged", || avdtp_parse(&[0x51, AVDTP_DISCOVER, 0x31]).map(|m| m.is_reject) == Ok(true));
    check("avdtp fragmented refused", || avdtp_parse(&[0x54, AVDTP_DISCOVER]).is_err() && avdtp_parse(&[0x58, AVDTP_DISCOVER]).is_err());
    check("avdtp signal0/reserved refused", || avdtp_parse(&[0x50, 0]).is_err() && avdtp_parse(&[0x50, 0x40 | 1]).is_err()
        && avdtp_parse(&[0x50, 0x3F]).is_err());
    check("discover invalid seids filtered", || avdtp_parse_discover(&[0x00, 0x08, 0x04, 0x08, 0xFC, 0x08]) == vec![(1, true, 0)]);
    check("discover trailing odd dropped-safe", || avdtp_parse_discover(&[0x04, 0x08, 0xFF]).len() == 1);
    check("set config seid shift no overflow", || avdtp_set_config_body(0xFF, 0xFF, &base).len() == 12);
    check("avrcp command not response", || avrcp_parse_response(&avrcp_passthrough(3, AVRCP_PLAY, true)).is_err());
    check("avrcp trailing/subunit refused", || { let mut r = avrcp_passthrough(3, AVRCP_PLAY, true);
        r[0] |= 2; r[3] = 9; let good = r.clone(); r.push(0);
        avrcp_parse_response(&good).is_ok() && avrcp_parse_response(&r).is_err()
            && { let mut q = good; q[4] = 0; avrcp_parse_response(&q).is_err() } });

    // ---- pairing / connection gates ----
    check("pin unknown refused", || { let mut st = BtStack::new(); let mut p = Peer::new(Knobs::default());
        st.handle_event(&mut p, BtEvent::PinCodeRequest { addr: [9; 6] });
        !p.cmds.contains(&HCI_CMD_PIN_CODE_REPLY) });
    check("confirm unknown refused", || { let mut st = BtStack::new(); let mut p = Peer::new(Knobs::default());
        st.handle_event(&mut p, BtEvent::UserConfirmationRequest { addr: [9; 6], value: 1 });
        !p.cmds.contains(&HCI_CMD_USER_CONFIRMATION_REPLY) });
    check("incoming unknown rejected", || { let mut st = BtStack::new(); let mut p = Peer::new(Knobs::default());
        st.handle_event(&mut p, BtEvent::ConnectionRequest { addr: [9; 6], class: 0, link_type: 1 });
        !p.cmds.contains(&0x0409) && p.cmds.contains(&0x040A) });
    check("link key unknown not stored", || { let mut st = BtStack::new(); let mut p = Peer::new(Knobs::default());
        st.handle_event(&mut p, BtEvent::LinkKeyNotification { addr: [9; 6], key: [1; 16], key_type: 4 });
        st.devices.is_empty() });
    check("devices bounded flood", || { let mut st = BtStack::new(); let mut p = Peer::new(Knobs::default());
        for i in 0..5000u32 { let a = [(i & 0xFF) as u8, (i >> 8) as u8, 1, 2, 3, 4];
            st.handle_event(&mut p, BtEvent::InquiryResult { addr: a, class: 0, clock_offset: 0 }); }
        st.devices.len() <= 64 });
    check("scan enable not discoverable", || { let mut p = Peer::new(Knobs::default()); let mut st = BtStack::new();
        // capture scan-enable param via cmds only: re-run with recording peer below in differential;
        st.init(&mut p).is_ok() && p.cmd_params.iter().any(|(op, v)| *op == HCI_CMD_WRITE_SCAN_ENABLE && v == &[0x02]) });
    check("auth fail connect err", || { let mut p = Peer::new(Knobs { auth_fail: true, ..Default::default() });
        let mut st = BtStack::new(); st.init(&mut p).unwrap(); st.scan(&mut p).unwrap();
        let a = st.devices[0].addr; st.connect(&mut p, a).is_err() && st.devices[0].handle.is_none() });
    check("encryption fail connect err", || { let mut p = Peer::new(Knobs { enc_fail: true, ..Default::default() });
        let mut st = BtStack::new(); st.init(&mut p).unwrap(); st.scan(&mut p).unwrap();
        let a = st.devices[0].addr; st.connect(&mut p, a).is_err() });
    check("happy connect encrypted", || { let (st, p, _a) = connected(Knobs::default());
        st.devices[0].link_key.is_some() && p.cmds.contains(&0x0413) });

    // ---- L2CAP / SDP / AVDTP matching + termination ----
    check("l2cap wrong sig id refused", || { let (mut st, mut p, a) = connected(Knobs { wrong_sig_id: true, ..Default::default() });
        st.l2cap_connect(&mut p, a, PSM_SDP).is_err() });
    check("l2cap wrong scid refused", || { let (mut st, mut p, a) = connected(Knobs { wrong_scid: true, ..Default::default() });
        st.l2cap_connect(&mut p, a, PSM_SDP).is_err() });
    check("l2cap no config refused", || { let (mut st, mut p, a) = connected(Knobs { no_config: true, ..Default::default() });
        st.l2cap_connect(&mut p, a, PSM_SDP).is_err() });
    check("l2cap junk config not configured", || { let (mut st, mut p, a) = connected(Knobs { junk_config: true, ..Default::default() });
        st.l2cap_connect(&mut p, a, PSM_SDP).is_err() });
    check("l2cap pending flood bounded", || { let (mut st, mut p, a) = connected(Knobs { pending_flood: true, ..Default::default() });
        let r = st.l2cap_connect(&mut p, a, PSM_SDP); r.is_err() && p.acl_recvd < 500 });
    check("l2cap wrong handle refused", || { let (mut st, mut p, a) = connected(Knobs { wrong_handle: true, ..Default::default() });
        st.l2cap_connect(&mut p, a, PSM_SDP).is_err() });
    check("sdp wrong tid refused", || { let (mut st, mut p, a) = connected(Knobs { wrong_sdp_tid: true, ..Default::default() });
        st.sdp_audio_sink(&mut p, a).is_err() });
    check("avdtp wrong transaction refused", || { let (mut st, mut p, a) = connected(Knobs { wrong_avdtp_tr: true, ..Default::default() });
        st.avdtp_open_stream(&mut p, a).is_err() && !st.streaming });
    check("avdtp general reject refused", || { let (mut st, mut p, a) = connected(Knobs { general_reject: true, ..Default::default() });
        st.avdtp_open_stream(&mut p, a).is_err() && !st.streaming });
    check("avrcp rejected err", || { let (mut st, mut p, a) = connected(Knobs { avrcp_reject: true, ..Default::default() });
        st.avdtp_open_stream(&mut p, a).unwrap(); st.avrcp(&mut p, a, AVRCP_PLAY).is_err() });
    check("avrcp bogus op refused", || { let (mut st, mut p, a) = connected(Knobs::default());
        st.avrcp(&mut p, a, 0x00).is_err() && st.avrcp(&mut p, a, 0xFF).is_err() });
    check("suspend uses acp seid + stream gate", || { let (mut st, mut p, a) = connected(Knobs::default());
        st.avdtp_open_stream(&mut p, a).unwrap();
        let pcm = vec![100i16; 9600];
        let sent1 = st.stream_pcm(&mut p, a, &pcm).unwrap();
        st.suspend(&mut p, a).unwrap();
        sent1 > 0 && p.suspend_seid == Some(2) && st.stream_pcm(&mut p, a, &pcm).is_err() });
    check("disconnect clears local state", || { let (mut st, mut p, a) = connected(Knobs::default());
        st.avdtp_open_stream(&mut p, a).unwrap(); st.disconnect(&mut p, a).unwrap();
        st.devices[0].handle.is_none() && !st.streaming && st.stream_config.is_none() });
    check("event flood bounded", || {
        struct Flood { n: usize }
        impl Transport for Flood {
            fn present(&self) -> bool { true }
            fn send_command(&mut self, _h: &[u8]) -> Result<(), &'static str> { Ok(()) }
            fn next_event(&mut self, _t: u64) -> Option<Vec<u8>> { self.n += 1;
                if self.n > 100000 { None } else { Some(vec![0x04, 0x13, 0]) } }
            fn acl_send(&mut self, _h: &[u8]) -> Result<(), &'static str> { Ok(()) }
            fn acl_recv(&mut self) -> Result<Vec<u8>, &'static str> { Err("none") }
        }
        let mut st = BtStack::new(); let mut f = Flood { n: 0 };
        st.init(&mut f).is_err() && f.n < 5000 });
    check("fake peer full sequence", || { let mut peer = FakePeer::new(); let mut st = BtStack::new();
        st.init(&mut peer).unwrap(); st.scan(&mut peer).unwrap();
        let a = st.devices[0].addr; st.connect(&mut peer, a).unwrap();
        st.sdp_audio_sink(&mut peer, a).unwrap(); st.avdtp_open_stream(&mut peer, a).unwrap();
        st.stream_pcm(&mut peer, a, &vec![0i16; 9600]).unwrap() > 0
            && st.avrcp(&mut peer, a, AVRCP_PAUSE).is_ok() && st.suspend(&mut peer, a).is_ok()
            && st.disconnect(&mut peer, a).is_ok() });
    check("selftest passes", || { let (pass, fail) = selftest(); fail == 0 && pass >= 20 });
    check("action unknown/no controller", || action("bogus", None).contains("unknown")
        && action("status", None).contains("absent"));

    std::println!("PASS {} FAIL {}", unsafe { PASS }, unsafe { FAIL });
    if unsafe { FAIL } > 0 { std::process::exit(1); }
}
