//! Industrial protocol frame codecs, both roles each: Modbus/TCP,
//! EtherNet/IP, PROFINET, OPC UA, CAN/CANopen, MQTT/Sparkplug B,
//! HART, PTP/TSN, EtherCAT. Rust port of industrial/protocols.py
//! (26 Dec 2026). Pure byte-frame functions: no sockets in-kernel yet,
//! transport binding (kernel net / raw Ethernet / serial) is the next
//! slice and is labelled as such. PROFINET/EtherCAT are frame-level
//! simulation, not certified, no hardware conformance claim. OPC UA
//! subset, SecurityMode None, no security claim. PTP software
//! timestamps labelled, no hardware claim.
//!
//! GUID 9ee0ecca-441b-43f2-9ccf-e3be6c27aeb5 (industrial)
//! Clauses (industrial/CONTRACTS.md, UNPROVED until Rattle port):
//! requires { 1 ≤ function_code × function_code ≤ 6 × function_code ≢ 2 × function_code ≢ 4 }
//! ensures { write_readback ≡ written_value }
//! ensures { bad_address ≡ true → exception_code ≡ 2 }

#[cfg(test)]
extern crate alloc;
use alloc::string::String;
use alloc::vec::Vec;

// ---------- Modbus/TCP ----------
pub struct ModbusServer { pub coils: [bool; 64], pub regs: [u16; 64] }
impl Default for ModbusServer { fn default() -> Self { Self::new() } }
impl ModbusServer {
    pub fn new() -> Self { ModbusServer { coils: [false; 64], regs: [0; 64] } }
    /// Handle one PDU. Bounds-checked: bad address/qty -> exception
    /// (fc|0x80, 0x02 illegal data address), never panic/wrap.
    pub fn handle_pdu(&mut self, pdu: &[u8]) -> Vec<u8> {
        if pdu.is_empty() { return alloc::vec![0x80, 1]; }
        let fc = pdu[0];
        let exc = |code: u8| alloc::vec![fc | 0x80, code];
        if !matches!(fc, 1 | 3 | 5 | 6) { return exc(1); }
        if pdu.len() < 5 { return exc(3); }
        let addr = u16::from_be_bytes([pdu[1], pdu[2]]) as usize;
        let val = u16::from_be_bytes([pdu[3], pdu[4]]);
        match fc {
            3 => {
                let qty = val as usize;
                if qty == 0 || addr.checked_add(qty).map_or(true, |e| e > 64) { return exc(2); }
                let mut out = alloc::vec![3u8, (qty * 2) as u8];
                for i in 0..qty { out.extend_from_slice(&self.regs[addr + i].to_be_bytes()); }
                out
            }
            6 => {
                if addr >= 64 { return exc(2); }
                self.regs[addr] = val;
                pdu[..5].to_vec()
            }
            1 => {
                let qty = val as usize;
                if qty == 0 || addr.checked_add(qty).map_or(true, |e| e > 64) { return exc(2); }
                let n = (qty + 7) / 8;
                let mut data = alloc::vec![0u8; n];
                for i in 0..qty { if self.coils[addr + i] { data[i / 8] |= 1 << (i % 8); } }
                let mut out = alloc::vec![1u8, n as u8];
                out.extend_from_slice(&data);
                out
            }
            _ => { // 5
                if addr >= 64 { return exc(2); }
                self.coils[addr] = val == 0xFF00;
                pdu[..5].to_vec()
            }
        }
    }
    /// Full MBAP frame in -> MBAP frame out.
    pub fn handle_frame(&mut self, frame: &[u8]) -> Option<Vec<u8>> {
        if frame.len() < 8 { return None; }
        let resp = self.handle_pdu(&frame[7..]);
        let mut out = Vec::new();
        out.extend_from_slice(&frame[0..2]); // tid
        out.extend_from_slice(&[0, 0]); // pid
        out.extend_from_slice(&((resp.len() + 1) as u16).to_be_bytes());
        out.push(frame[6]); // unit
        out.extend_from_slice(&resp);
        Some(out)
    }
}
pub fn modbus_request(tid: u16, unit: u8, pdu: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(&tid.to_be_bytes());
    out.extend_from_slice(&[0, 0]);
    out.extend_from_slice(&((pdu.len() + 1) as u16).to_be_bytes());
    out.push(unit);
    out.extend_from_slice(pdu);
    out
}
pub fn modbus_write_reg_pdu(addr: u16, val: u16) -> [u8; 5] {
    let a = addr.to_be_bytes(); let v = val.to_be_bytes();
    [6, a[0], a[1], v[0], v[1]]
}
pub fn modbus_read_regs_pdu(addr: u16, qty: u16) -> [u8; 5] {
    let a = addr.to_be_bytes(); let q = qty.to_be_bytes();
    [3, a[0], a[1], q[0], q[1]]
}

// ---------- EtherNet/IP ----------
pub fn eip_encap(cmd: u16, data: &[u8], session: u32, context: [u8; 8]) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(&cmd.to_le_bytes());
    out.extend_from_slice(&(data.len() as u16).to_le_bytes());
    out.extend_from_slice(&session.to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes());
    out.extend_from_slice(&context);
    out.extend_from_slice(&0u32.to_le_bytes());
    out.extend_from_slice(data);
    out
}
pub struct EipAdapter { pub vendor: u16, pub value: u16, pub session: u32 }
impl Default for EipAdapter { fn default() -> Self { Self::new() } }
impl EipAdapter {
    pub fn new() -> Self { EipAdapter { vendor: 0x1234, value: 0, session: 0x1122_3344 } }
    fn cip(&mut self, req: &[u8]) -> Vec<u8> {
        if req.is_empty() { return alloc::vec![0x80, 0, 8, 0]; }
        let service = req[0];
        let attr = if req.len() > 7 { req[7] } else { 1 };
        match service {
            0x0E => {
                let val = if attr == 1 { self.vendor } else { self.value };
                let mut out = alloc::vec![0x8E, 0, 0, 0];
                out.extend_from_slice(&val.to_le_bytes());
                out
            }
            0x10 => {
                if req.len() < 10 { return alloc::vec![0x90, 0, 8, 0]; }
                self.value = u16::from_le_bytes([req[8], req[9]]);
                alloc::vec![0x90, 0, 0, 0]
            }
            _ => alloc::vec![service | 0x80, 0, 8, 0],
        }
    }
    pub fn handle(&mut self, frame: &[u8]) -> Option<Vec<u8>> {
        if frame.len() < 24 { return None; }
        let cmd = u16::from_le_bytes([frame[0], frame[1]]);
        let len = u16::from_le_bytes([frame[2], frame[3]]) as usize;
        let session = u32::from_le_bytes([frame[4], frame[5], frame[6], frame[7]]);
        let mut ctx = [0u8; 8];
        ctx.copy_from_slice(&frame[12..20]);
        let data = &frame[24..core::cmp::min(frame.len(), 24 + len)];
        match cmd {
            0x0063 => { // ListIdentity
                let product = b"BareMetalMind-IO";
                let mut item = Vec::new();
                item.extend_from_slice(&0x000Cu16.to_le_bytes());
                item.extend_from_slice(&38u16.to_le_bytes());
                item.extend_from_slice(&1u16.to_le_bytes());
                item.extend_from_slice(&0u16.to_le_bytes());
                item.extend_from_slice(&[127, 0, 0, 1]);
                item.extend_from_slice(&[0u8; 8]);
                item.extend_from_slice(&self.vendor.to_le_bytes());
                item.extend_from_slice(&1u16.to_le_bytes());
                item.extend_from_slice(&1u16.to_le_bytes());
                item.extend_from_slice(&0x0100u16.to_le_bytes());
                item.extend_from_slice(&0x1234_5678u32.to_le_bytes());
                item.push(product.len() as u8);
                let mut name = [0u8; 18];
                name[..product.len()].copy_from_slice(product);
                item.extend_from_slice(&name);
                item.push(0);
                let mut payload = Vec::new();
                payload.extend_from_slice(&1u16.to_le_bytes());
                payload.extend_from_slice(&item);
                Some(eip_encap(cmd, &payload, 0, ctx))
            }
            0x0065 => { // RegisterSession
                let mut payload = Vec::new();
                payload.extend_from_slice(&1u16.to_le_bytes());
                payload.extend_from_slice(&0u16.to_le_bytes());
                Some(eip_encap(cmd, &payload, self.session, ctx))
            }
            0x006F => { // SendRRData
                if data.len() < 8 { return None; }
                let count = u16::from_le_bytes([data[6], data[7]]) as usize;
                let mut off = 8usize;
                let mut cip: &[u8] = &[];
                for _ in 0..count {
                    if off + 4 > data.len() { break; }
                    let typ = u16::from_le_bytes([data[off], data[off + 1]]);
                    let ln = u16::from_le_bytes([data[off + 2], data[off + 3]]) as usize;
                    off += 4;
                    if typ == 0x00B2 && off + ln <= data.len() { cip = &data[off..off + ln]; }
                    off += ln;
                }
                let resp = self.cip(cip);
                let mut payload = Vec::new();
                payload.extend_from_slice(&0u32.to_le_bytes());
                payload.extend_from_slice(&0u16.to_le_bytes());
                payload.extend_from_slice(&2u16.to_le_bytes());
                payload.extend_from_slice(&0u16.to_le_bytes());
                payload.extend_from_slice(&0u16.to_le_bytes());
                payload.extend_from_slice(&0x00B2u16.to_le_bytes());
                payload.extend_from_slice(&(resp.len() as u16).to_le_bytes());
                payload.extend_from_slice(&resp);
                Some(eip_encap(cmd, &payload, session, ctx))
            }
            _ => Some(eip_encap(cmd, &[], session, ctx)),
        }
    }
}
pub fn eip_cip_request(service: u8, attr: u8, value: Option<u16>, session: u32) -> Vec<u8> {
    let mut req = alloc::vec![service, 3, 0x20, 0x01, 0x24, 0x01, 0x30, attr];
    if let Some(v) = value { req.extend_from_slice(&v.to_le_bytes()); }
    let mut payload = Vec::new();
    payload.extend_from_slice(&0u32.to_le_bytes());
    payload.extend_from_slice(&0u16.to_le_bytes());
    payload.extend_from_slice(&2u16.to_le_bytes());
    payload.extend_from_slice(&0u16.to_le_bytes());
    payload.extend_from_slice(&0u16.to_le_bytes());
    payload.extend_from_slice(&0x00B2u16.to_le_bytes());
    payload.extend_from_slice(&(req.len() as u16).to_le_bytes());
    payload.extend_from_slice(&req);
    eip_encap(0x006F, &payload, session, [0; 8])
}

// ---------- PROFINET (frame simulation) ----------
pub const PN_MAC_CTRL: [u8; 6] = [0x00, 0x11, 0x22, 0x33, 0x44, 0x55];
pub const PN_MAC_DEV: [u8; 6] = [0x66, 0x77, 0x88, 0x99, 0xAA, 0xBB];
pub fn pn_frame(dst: [u8; 6], src: [u8; 6], frame_id: u16, payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(&dst);
    out.extend_from_slice(&src);
    out.extend_from_slice(&0x8892u16.to_be_bytes());
    out.extend_from_slice(&frame_id.to_be_bytes());
    out.extend_from_slice(payload);
    out
}
pub struct ProfinetDevice { pub name: String, pub vendor: u16, pub device: u16, pub io_in: [u8; 4] }
impl Default for ProfinetDevice { fn default() -> Self { Self::new() } }
impl ProfinetDevice {
    pub fn new() -> Self {
        ProfinetDevice { name: String::from("baremetalmind-io"), vendor: 0x1234, device: 1, io_in: [0; 4] }
    }
    pub fn handle(&mut self, frame: &[u8]) -> Option<Vec<u8>> {
        if frame.len() < 16 { return None; }
        let mut src = [0u8; 6];
        src.copy_from_slice(&frame[6..12]);
        if u16::from_be_bytes([frame[12], frame[13]]) != 0x8892 { return None; }
        let fid = u16::from_be_bytes([frame[14], frame[15]]);
        let payload = &frame[16..];
        if fid == 0xFEFE { // DCP Identify
            let mut blocks = Vec::new();
            blocks.extend_from_slice(&[1, 2]);
            blocks.extend_from_slice(&(self.name.len() as u16).to_be_bytes());
            blocks.extend_from_slice(self.name.as_bytes());
            if self.name.len() % 2 == 1 { blocks.push(0); }
            blocks.extend_from_slice(&[2, 3]);
            blocks.extend_from_slice(&4u16.to_be_bytes());
            blocks.extend_from_slice(&self.vendor.to_be_bytes());
            blocks.extend_from_slice(&self.device.to_be_bytes());
            let mut body = alloc::vec![5u8, 0];
            body.extend_from_slice(&1u32.to_be_bytes());
            body.extend_from_slice(&0u16.to_be_bytes());
            body.extend_from_slice(&(blocks.len() as u16).to_be_bytes());
            body.extend_from_slice(&blocks);
            return Some(pn_frame(src, PN_MAC_DEV, 0xFEFF, &body));
        }
        if (0x8000..0xC000).contains(&fid) {
            for i in 0..4 { self.io_in[i] = if i < payload.len() { payload[i] } else { 0 }; }
            let mut body = self.io_in.to_vec();
            body.extend_from_slice(&[0x35, 0x00]);
            return Some(pn_frame(src, PN_MAC_DEV, fid, &body));
        }
        None
    }
}
pub fn pn_identify_name(resp: &[u8]) -> Option<String> {
    if resp.len() < 26 { return None; }
    let mut data = &resp[26..]; // eth(14)+fid(2)+dcp hdr(10)
    while data.len() >= 4 {
        let (opt, sub) = (data[0], data[1]);
        let ln = u16::from_be_bytes([data[2], data[3]]) as usize;
        if data.len() < 4 + ln { return None; }
        if opt == 1 && sub == 2 {
            return core::str::from_utf8(&data[4..4 + ln]).ok().map(String::from);
        }
        let adv = 4 + ln + (ln % 2);
        if adv > data.len() { return None; }
        data = &data[adv..];
    }
    None
}

// ---------- OPC UA (UA-TCP binary subset, SecurityMode None) ----------
pub fn ua_str(s: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(&(s.len() as i32).to_le_bytes());
    out.extend_from_slice(s);
    out
}
pub fn ua_nodeid(ns: u8, ident: &str) -> Vec<u8> {
    let mut out = alloc::vec![1u8, ns];
    out.extend_from_slice(&ua_str(ident.as_bytes()));
    out
}
#[derive(Clone, Debug, PartialEq)]
pub enum UaValue { Bool(bool), Int(i32), Double(f64), Str(String) }
pub fn ua_variant(v: &UaValue) -> Vec<u8> {
    match v {
        UaValue::Bool(b) => alloc::vec![1, if *b { 1 } else { 0 }],
        UaValue::Int(i) => { let mut o = alloc::vec![6]; o.extend_from_slice(&i.to_le_bytes()); o }
        UaValue::Double(d) => { let mut o = alloc::vec![11]; o.extend_from_slice(&d.to_le_bytes()); o }
        UaValue::Str(s) => { let mut o = alloc::vec![12]; o.extend_from_slice(&ua_str(s.as_bytes())); o }
    }
}
pub fn ua_parse_variant(b: &[u8], off: usize) -> Option<(UaValue, usize)> {
    let t = *b.get(off)?;
    match t {
        1 => Some((UaValue::Bool(*b.get(off + 1)? != 0), off + 2)),
        6 => Some((UaValue::Int(i32::from_le_bytes(b.get(off + 1..off + 5)?.try_into().ok()?)), off + 5)),
        11 => Some((UaValue::Double(f64::from_le_bytes(b.get(off + 1..off + 9)?.try_into().ok()?)), off + 9)),
        12 => {
            let ln = i32::from_le_bytes(b.get(off + 1..off + 5)?.try_into().ok()?) as usize;
            let s = core::str::from_utf8(b.get(off + 5..off + 5 + ln)?).ok()?;
            Some((UaValue::Str(String::from(s)), off + 5 + ln))
        }
        _ => None,
    }
}
pub fn ua_msg(kind: &[u8; 3], body: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(kind);
    out.push(b'F');
    out.extend_from_slice(&((8 + body.len()) as u32).to_le_bytes());
    out.extend_from_slice(body);
    out
}
pub struct OpcUaServer { pub nodes: Vec<(String, UaValue)> }
impl Default for OpcUaServer { fn default() -> Self { Self::new() } }
impl OpcUaServer {
    pub fn new() -> Self {
        OpcUaServer { nodes: alloc::vec![
            (String::from("Temperature"), UaValue::Double(21.4)),
            (String::from("Setpoint"), UaValue::Int(22)),
            (String::from("Running"), UaValue::Bool(true)),
            (String::from("Name"), UaValue::Str(String::from("BareMetalMind"))),
        ] }
    }
    fn node_name(rest: &[u8]) -> Option<String> {
        if rest.len() < 6 { return None; }
        let ln = i32::from_le_bytes(rest[2..6].try_into().ok()?) as usize;
        core::str::from_utf8(rest.get(6..6 + ln)?).ok().map(String::from)
    }
    pub fn handle(&mut self, frame: &[u8]) -> Option<Vec<u8>> {
        if frame.len() < 8 { return None; }
        let kind = &frame[0..3];
        let body = &frame[8..];
        if kind == b"HEL" {
            let mut b = Vec::new();
            for v in [0u32, 65536, 65536, 0, 0] { b.extend_from_slice(&v.to_le_bytes()); }
            return Some(ua_msg(b"ACK", &b));
        }
        if kind == b"OPN" {
            let mut b = Vec::new();
            b.extend_from_slice(&1u32.to_le_bytes());
            b.extend_from_slice(&1u32.to_le_bytes());
            b.extend_from_slice(&ua_str(b"http://opcfoundation.org/UA/SecurityPolicy#None"));
            return Some(ua_msg(b"OPN", &b));
        }
        if body.len() < 4 { return None; }
        let svc = &body[0..4];
        let rest = &body[4..];
        let out: Vec<u8> = if svc == b"CREA" {
            let mut b = b"CREA".to_vec();
            b.extend_from_slice(&ua_nodeid(1, "session-1"));
            b.extend_from_slice(&(self.nodes.len() as u32).to_le_bytes());
            b
        } else if svc == b"ACTI" {
            let mut b = b"ACTI".to_vec();
            b.extend_from_slice(&0u32.to_le_bytes());
            b
        } else if svc == b"BROW" {
            let mut b = b"BROW".to_vec();
            b.extend_from_slice(&(self.nodes.len() as u32).to_le_bytes());
            for (n, _) in &self.nodes { b.extend_from_slice(&ua_nodeid(2, n)); }
            b
        } else if svc == b"READ" {
            let name = Self::node_name(rest)?;
            let val = self.nodes.iter().find(|(n, _)| *n == name).map(|(_, v)| v.clone())
                .unwrap_or(UaValue::Int(0));
            let mut b = b"READ".to_vec();
            b.extend_from_slice(&ua_variant(&val));
            b.extend_from_slice(&0u32.to_le_bytes());
            b
        } else if svc == b"WRIT" {
            let name = Self::node_name(rest)?;
            let (val, _) = ua_parse_variant(rest, 6 + name.len())?;
            if let Some(slot) = self.nodes.iter_mut().find(|(n, _)| *n == name) { slot.1 = val; }
            else { self.nodes.push((name, val)); }
            let mut b = b"WRIT".to_vec();
            b.extend_from_slice(&0u32.to_le_bytes());
            b
        } else {
            return Some(ua_msg(b"ERR", &0x800F_0000u32.to_le_bytes()));
        };
        Some(ua_msg(b"MSG", &out))
    }
}

// ---------- CAN / CANopen (simulated bus, real frame encoding) ----------
pub fn can_crc15(bits: &[u8]) -> u16 {
    let mut crc: u16 = 0;
    for &bit in bits {
        let nxt = bit ^ ((crc >> 14) as u8 & 1);
        crc = (crc << 1) & 0x7FFF;
        if nxt != 0 { crc ^= 0x4599; }
    }
    crc
}
pub fn can_frame(can_id: u16, data: &[u8], rtr: bool) -> Vec<u8> {
    let mut bits: Vec<u8> = Vec::new();
    for i in (0..=10).rev() { bits.push(((can_id >> i) & 1) as u8); }
    bits.extend_from_slice(&[if rtr { 1 } else { 0 }, 0, 0]);
    for i in (0..=3).rev() { bits.push(((data.len() >> i) & 1) as u8); }
    for byte in data { for i in (0..=7).rev() { bits.push((byte >> i) & 1); } }
    let crc = can_crc15(&bits);
    for i in (0..=14).rev() { bits.push(((crc >> i) & 1) as u8); }
    bits.extend_from_slice(&[1, 1, 1]); // CRC delim, ACK slot, ACK delim
    // pack to bytes for trace (bit-stuffing omitted, labelled)
    let mut out = Vec::new();
    for chunk in bits.chunks(8) {
        let mut byte = 0u8;
        for (j, bit) in chunk.iter().enumerate() { byte |= bit << (7 - j); }
        out.push(byte);
    }
    out
}
#[derive(Clone, Copy, PartialEq, Debug)]
pub enum NmtState { PreOperational, Operational, Stopped }
pub struct CanOpenNode {
    pub id: u8,
    pub od: Vec<((u16, u8), u32)>,
    pub state: NmtState,
}
impl CanOpenNode {
    pub fn new(id: u8) -> Self {
        CanOpenNode { id, state: NmtState::PreOperational, od: alloc::vec![
            ((0x1000, 0), 0x0004_0192), ((0x2000, 1), 5050), ((0x2000, 2), 214)] }
    }
    fn od_get(&self, idx: u16, sub: u8) -> u32 {
        self.od.iter().find(|(k, _)| *k == (idx, sub)).map(|(_, v)| *v).unwrap_or(0)
    }
    fn od_set(&mut self, idx: u16, sub: u8, val: u32) {
        if let Some(slot) = self.od.iter_mut().find(|(k, _)| *k == (idx, sub)) { slot.1 = val; }
        else { self.od.push(((idx, sub), val)); }
    }
    pub fn handle(&mut self, can_id: u16, data: &[u8]) -> Option<(u16, Vec<u8>)> {
        if can_id == 0x000 { // NMT
            if data.len() < 2 { return None; }
            let (cmd, target) = (data[0], data[1]);
            if target == 0 || target == self.id {
                self.state = match cmd {
                    1 => NmtState::Operational, 2 => NmtState::Stopped,
                    128 => NmtState::PreOperational, _ => self.state,
                };
            }
            return None;
        }
        if can_id == 0x600 + self.id as u16 {
            if data.len() < 8 { return None; }
            let cs = data[0];
            let index = u16::from_le_bytes([data[1], data[2]]);
            let sub = data[3];
            let resp = if cs == 0x40 {
                let mut r = alloc::vec![0x43u8, data[1], data[2], data[3]];
                r.extend_from_slice(&self.od_get(index, sub).to_le_bytes());
                r
            } else {
                self.od_set(index, sub, u32::from_le_bytes(data[4..8].try_into().ok()?));
                alloc::vec![0x60, data[1], data[2], data[3], 0, 0, 0, 0]
            };
            return Some((0x580 + self.id as u16, resp));
        }
        None
    }
    pub fn heartbeat(&self) -> (u16, Vec<u8>) {
        let b = match self.state { NmtState::Stopped => 4, NmtState::Operational => 5, NmtState::PreOperational => 127 };
        (0x700 + self.id as u16, alloc::vec![b])
    }
    pub fn tpdo1(&self) -> (u16, Vec<u8>) {
        let mut d = Vec::new();
        d.extend_from_slice(&(self.od_get(0x2000, 1) as u16).to_le_bytes());
        d.extend_from_slice(&(self.od_get(0x2000, 2) as u16).to_le_bytes());
        (0x180 + self.id as u16, d)
    }
}
pub fn canopen_sdo_read_req(node: u8, index: u16, sub: u8) -> (u16, Vec<u8>) {
    let mut d = alloc::vec![0x40u8];
    d.extend_from_slice(&index.to_le_bytes());
    d.push(sub);
    d.extend_from_slice(&[0, 0, 0, 0]);
    (0x600 + node as u16, d)
}
pub fn canopen_sdo_write_req(node: u8, index: u16, sub: u8, val: u32) -> (u16, Vec<u8>) {
    let mut d = alloc::vec![0x23u8];
    d.extend_from_slice(&index.to_le_bytes());
    d.push(sub);
    d.extend_from_slice(&val.to_le_bytes());
    (0x600 + node as u16, d)
}

// ---------- MQTT 3.1.1 + Sparkplug B ----------
pub fn mqtt_len(mut n: usize) -> Vec<u8> {
    let mut out = Vec::new();
    loop {
        let mut d = (n % 128) as u8;
        n /= 128;
        if n > 0 { d |= 128; }
        out.push(d);
        if n == 0 { return out; }
    }
}
pub fn mqtt_str(s: &str) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(&(s.len() as u16).to_be_bytes());
    out.extend_from_slice(s.as_bytes());
    out
}
pub fn mqtt_pkt(ptype: u8, body: &[u8]) -> Vec<u8> {
    let mut out = alloc::vec![ptype];
    out.extend_from_slice(&mqtt_len(body.len()));
    out.extend_from_slice(body);
    out
}
pub fn mqtt_connect(client_id: &str) -> Vec<u8> {
    let mut body = mqtt_str("MQTT");
    body.extend_from_slice(&[4, 2]);
    body.extend_from_slice(&60u16.to_be_bytes());
    body.extend_from_slice(&mqtt_str(client_id));
    mqtt_pkt(0x10, &body)
}
pub fn mqtt_publish(topic: &str, payload: &[u8]) -> Vec<u8> {
    let mut body = mqtt_str(topic);
    body.extend_from_slice(payload);
    mqtt_pkt(0x30, &body)
}
pub fn mqtt_subscribe(topic: &str) -> Vec<u8> {
    let mut body = Vec::new();
    body.extend_from_slice(&1u16.to_be_bytes());
    body.extend_from_slice(&mqtt_str(topic));
    body.push(0);
    mqtt_pkt(0x82, &body)
}
/// Parse one packet; returns (type, body, total_len).
pub fn mqtt_parse(frame: &[u8]) -> Option<(u8, &[u8], usize)> {
    if frame.len() < 2 { return None; }
    let mut off = 1usize;
    let (mut ln, mut mult) = (0usize, 1usize);
    loop {
        let b = *frame.get(off)?;
        off += 1;
        ln += ((b & 127) as usize) * mult;
        mult *= 128;
        if b & 128 == 0 { break; }
        if off > 5 { return None; }
    }
    let body = frame.get(off..off + ln)?;
    Some((frame[0], body, off + ln))
}
pub fn sparkplug_payload(timestamp_ms: u64, metrics: &[(&str, f32)]) -> Vec<u8> {
    fn varint(mut n: u64) -> Vec<u8> {
        let mut out = Vec::new();
        loop {
            let mut d = (n & 127) as u8;
            n >>= 7;
            if n > 0 { d |= 128; }
            out.push(d);
            if n == 0 { return out; }
        }
    }
    let mut out = alloc::vec![0x08u8];
    out.extend_from_slice(&varint(timestamp_ms));
    for (name, val) in metrics {
        let mut m = alloc::vec![0x0Au8];
        m.extend_from_slice(&varint(name.len() as u64));
        m.extend_from_slice(name.as_bytes());
        m.push(0x35); // field 6 float
        m.extend_from_slice(&val.to_le_bytes());
        out.push(0x12);
        out.extend_from_slice(&varint(m.len() as u64));
        out.extend_from_slice(&m);
    }
    out
}
pub struct MqttBroker { pub subs: Vec<String> }
impl Default for MqttBroker { fn default() -> Self { Self::new() } }
impl MqttBroker {
    pub fn new() -> Self { MqttBroker { subs: Vec::new() } }
    /// Handle one packet; returns reply/forwarded frames.
    pub fn handle(&mut self, frame: &[u8]) -> Vec<Vec<u8>> {
        let (ptype, body, _) = match mqtt_parse(frame) { Some(v) => v, None => return Vec::new() };
        match ptype >> 4 {
            1 => alloc::vec![mqtt_pkt(0x20, &[0, 0])], // CONNECT -> CONNACK
            8 => { // SUBSCRIBE
                if body.len() < 4 { return Vec::new(); }
                let tlen = u16::from_be_bytes([body[2], body[3]]) as usize;
                if let Some(t) = body.get(4..4 + tlen) {
                    if let Ok(s) = core::str::from_utf8(t) { self.subs.push(String::from(s)); }
                }
                let mut ack = body[0..2].to_vec();
                ack.push(0);
                alloc::vec![mqtt_pkt(0x90, &ack)]
            }
            3 => { // PUBLISH -> forward to matching subs (frame only; transport binds later)
                if body.len() < 2 { return Vec::new(); }
                let tlen = u16::from_be_bytes([body[0], body[1]]) as usize;
                let topic = match body.get(2..2 + tlen).and_then(|t| core::str::from_utf8(t).ok()) {
                    Some(t) => String::from(t), None => return Vec::new(),
                };
                let mut payload = &body[2 + tlen..];
                if (ptype >> 1) & 3 != 0 { if payload.len() < 2 { return Vec::new(); } payload = &payload[2..]; }
                let matched = self.subs.iter().any(|pat| {
                    pat == &topic || (pat.ends_with("/#") && topic.starts_with(&pat[..pat.len() - 1]))
                });
                if matched { alloc::vec![mqtt_publish(&topic, payload)] } else { Vec::new() }
            }
            12 => alloc::vec![mqtt_pkt(0xD0, &[])], // PINGREQ
            _ => Vec::new(),
        }
    }
}

// ---------- HART (simulated serial, real frame format) ----------
pub fn hart_frame(address: &[u8; 5], command: u8, data: &[u8], master: bool) -> Vec<u8> {
    let delim = if master { 0x82 } else { 0x06 };
    let mut body = alloc::vec![delim];
    body.extend_from_slice(address);
    body.push(command);
    body.push(data.len() as u8);
    body.extend_from_slice(data);
    let chk = body.iter().fold(0u8, |a, b| a ^ b);
    let mut out = alloc::vec![0xFFu8; 5];
    out.extend_from_slice(&body);
    out.push(chk);
    out
}
pub struct HartDevice { pub address: [u8; 5], pub pv: f32 }
impl Default for HartDevice { fn default() -> Self { Self::new() } }
impl HartDevice {
    pub fn new() -> Self { HartDevice { address: [0x26, 0x12, 0x34, 0x56, 0x78], pv: 21.4 } }
    pub fn handle(&mut self, frame: &[u8]) -> Option<Vec<u8>> {
        if frame.len() < 14 { return None; }
        let body = &frame[5..frame.len() - 1];
        if body.len() < 8 { return None; }
        let cmd = body[6];
        let data = &body[8..];
        let resp: Vec<u8> = match cmd {
            0 => {
                let mut r = alloc::vec![0xFE, 0x26, 0x12, 0x05, 0x07];
                r.extend_from_slice(&self.address[2..]);
                r.extend_from_slice(&[1, 0]);
                r
            }
            1 => { let mut r = alloc::vec![57u8]; r.extend_from_slice(&self.pv.to_be_bytes()); r }
            3 => {
                let mut r = alloc::vec![57u8];
                r.extend_from_slice(&self.pv.to_be_bytes());
                r.push(48);
                r.extend_from_slice(&48.0f32.to_be_bytes());
                r
            }
            35 => {
                if data.len() < 5 { return None; }
                self.pv = f32::from_be_bytes(data[1..5].try_into().ok()?);
                let mut r = alloc::vec![0u8, 0];
                r.extend_from_slice(data);
                r
            }
            _ => alloc::vec![64, 0],
        };
        let mut payload = alloc::vec![0u8, 0];
        payload.extend_from_slice(&resp);
        Some(hart_frame(&self.address, cmd, &payload, false))
    }
}

// ---------- PTP (IEEE 1588) + TSN schedule ----------
pub fn ptp_msg(mtype: u8, seq: u16, ts_ns: i64) -> Vec<u8> {
    let sec = ts_ns.div_euclid(1_000_000_000);
    let ns = ts_ns.rem_euclid(1_000_000_000) as u32;
    let mut hdr = alloc::vec![mtype, 2];
    hdr.extend_from_slice(&44u16.to_be_bytes());
    hdr.extend_from_slice(&[0, 0]);
    hdr.extend_from_slice(&0u16.to_be_bytes());
    hdr.extend_from_slice(&0i64.to_be_bytes()); // correction
    hdr.extend_from_slice(&[0u8; 4]);
    hdr.extend_from_slice(&[0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77]);
    hdr.extend_from_slice(&1u16.to_be_bytes());
    hdr.extend_from_slice(&seq.to_be_bytes());
    hdr.extend_from_slice(&[0, 0]);
    debug_assert_eq!(hdr.len(), 34);
    hdr.extend_from_slice(&sec.to_be_bytes()[2..8]);
    hdr.extend_from_slice(&ns.to_be_bytes());
    hdr
}
pub fn ptp_parse(frame: &[u8]) -> Option<(u8, u16, i64)> {
    if frame.len() < 44 { return None; }
    let mtype = frame[0] & 0x0F;
    let seq = u16::from_be_bytes([frame[30], frame[31]]);
    let mut sec_bytes = [0u8; 8];
    sec_bytes[2..8].copy_from_slice(&frame[34..40]);
    let sec = i64::from_be_bytes(sec_bytes);
    let ns = u32::from_be_bytes(frame[40..44].try_into().ok()?) as i64;
    Some((mtype, seq, sec * 1_000_000_000 + ns))
}
/// offset == ((t2-t1)-(t4-t3))/2, delay == ((t2-t1)+(t4-t3))/2.
/// Software timestamps unless caller supplies hardware ones.
pub fn ptp_offset_delay(t1: i64, t2: i64, t3: i64, t4: i64) -> (i64, i64) {
    (((t2 - t1) - (t4 - t3)) / 2, ((t2 - t1) + (t4 - t3)) / 2)
}
pub struct TsnSchedule { pub cycle_ns: u64, pub gcl: Vec<(u64, u8)> }
impl TsnSchedule {
    pub fn validate(&self) -> bool {
        self.gcl.iter().map(|(d, _)| *d).sum::<u64>() == self.cycle_ns
            && self.gcl.iter().all(|(d, _)| *d > 0)
    }
    pub fn gate_open(&self, queue: u8, t_ns: u64) -> bool {
        if self.cycle_ns == 0 { return false; }
        let mut t = t_ns % self.cycle_ns;
        for (dur, mask) in &self.gcl {
            if t < *dur { return (mask >> queue) & 1 != 0; }
            t -= dur;
        }
        false
    }
    pub fn worst_latency_ns(&self, queue: u8) -> u64 {
        let (mut worst, mut cur) = (0u64, 0u64);
        for _ in 0..2 {
            for (dur, mask) in &self.gcl {
                if (mask >> queue) & 1 != 0 { cur = 0; }
                else { cur += dur; if cur > worst { worst = cur; } }
            }
        }
        core::cmp::min(worst, self.cycle_ns)
    }
}

// ---------- EtherCAT (frame simulation; ESC hardware note) ----------
pub const EC_MAC_MASTER: [u8; 6] = [0x00, 0x11, 0x22, 0x33, 0x44, 0x55];
pub const EC_MAC_SLAVE: [u8; 6] = [0x66, 0x77, 0x88, 0x99, 0xAA, 0xBB];
pub struct EcDatagram { pub cmd: u8, pub addr: u16, pub offset: u16, pub data: Vec<u8>, pub wkc: u16 }
pub fn ec_frame(datagrams: &[EcDatagram]) -> Vec<u8> {
    let mut body = Vec::new();
    for (i, d) in datagrams.iter().enumerate() {
        body.push(d.cmd);
        body.push(0);
        body.extend_from_slice(&d.addr.to_le_bytes());
        body.extend_from_slice(&d.offset.to_le_bytes());
        let ln = (d.data.len() as u16) | if i + 1 < datagrams.len() { 0x8000 } else { 0 };
        body.extend_from_slice(&ln.to_le_bytes());
        body.extend_from_slice(&d.data);
        body.extend_from_slice(&d.wkc.to_le_bytes());
    }
    let mut out = Vec::new();
    out.extend_from_slice(&EC_MAC_SLAVE);
    out.extend_from_slice(&EC_MAC_MASTER);
    out.extend_from_slice(&0x88A4u16.to_be_bytes());
    out.extend_from_slice(&((body.len() as u16) | 0x1000).to_be_bytes());
    out.extend_from_slice(&body);
    out
}
pub fn ec_parse(frame: &[u8]) -> Option<Vec<EcDatagram>> {
    if frame.len() < 16 || u16::from_be_bytes([frame[12], frame[13]]) != 0x88A4 { return None; }
    let mut off = 16usize;
    let mut out = Vec::new();
    while off + 8 <= frame.len() {
        let cmd = frame[off];
        let addr = u16::from_le_bytes([frame[off + 2], frame[off + 3]]);
        let offset = u16::from_le_bytes([frame[off + 4], frame[off + 5]]);
        let ln = u16::from_le_bytes([frame[off + 6], frame[off + 7]]);
        let dlen = (ln & 0x7FF) as usize;
        if off + 10 + dlen > frame.len() { return None; }
        let data = frame[off + 8..off + 8 + dlen].to_vec();
        let wkc = u16::from_le_bytes([frame[off + 8 + dlen], frame[off + 9 + dlen]]);
        out.push(EcDatagram { cmd, addr, offset, data, wkc });
        off += 10 + dlen;
        if ln & 0x8000 == 0 { break; }
    }
    Some(out)
}
pub struct EtherCatSlave {
    pub station: u16,
    pub outputs: [u8; 4],
    pub inputs: [u8; 4],
}
impl Default for EtherCatSlave { fn default() -> Self { Self::new() } }
impl EtherCatSlave {
    pub fn new() -> Self { EtherCatSlave { station: 0x1001, outputs: [0; 4], inputs: [1, 0, 255, 7] } }
    pub fn handle(&mut self, frame: &[u8]) -> Option<Vec<u8>> {
        let dgs = ec_parse(frame)?;
        let mut out_dgs = Vec::new();
        for mut d in dgs {
            if d.addr == self.station {
                d.wkc = 1;
                match d.cmd {
                    4 => { // FPRD register read
                        let reg: &[u8] = match d.offset { 0x0000 => &[0x01, 0x00], 0x0910 => &[0x08], _ => &[] };
                        for i in 0..d.data.len() { d.data[i] = if i < reg.len() { reg[i] } else { 0 }; }
                    }
                    5 => { // FPWR outputs
                        for i in 0..core::cmp::min(4, d.data.len()) { self.outputs[i] = d.data[i]; }
                    }
                    12 => { // LRW inputs
                        for i in 0..d.data.len() { d.data[i] = if i < 4 { self.inputs[i] } else { 0 }; }
                    }
                    _ => {}
                }
            } else {
                d.wkc = 0;
            }
            out_dgs.push(d);
        }
        // reply frame: master dst, slave src
        let mut body = Vec::new();
        for (i, d) in out_dgs.iter().enumerate() {
            body.push(d.cmd);
            body.push(0);
            body.extend_from_slice(&d.addr.to_le_bytes());
            body.extend_from_slice(&d.offset.to_le_bytes());
            let ln = (d.data.len() as u16) | if i + 1 < out_dgs.len() { 0x8000 } else { 0 };
            body.extend_from_slice(&ln.to_le_bytes());
            body.extend_from_slice(&d.data);
            body.extend_from_slice(&d.wkc.to_le_bytes());
        }
        let mut out = Vec::new();
        out.extend_from_slice(&EC_MAC_MASTER);
        out.extend_from_slice(&EC_MAC_SLAVE);
        out.extend_from_slice(&0x88A4u16.to_be_bytes());
        out.extend_from_slice(&((body.len() as u16) | 0x1000).to_be_bytes());
        out.extend_from_slice(&body);
        Some(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn modbus_write_readback_and_bounds() {
        let mut s = ModbusServer::new();
        let req = modbus_request(1, 1, &modbus_write_reg_pdu(10, 5050));
        s.handle_frame(&req).unwrap();
        let resp = s.handle_frame(&modbus_request(2, 1, &modbus_read_regs_pdu(10, 1))).unwrap();
        assert_eq!(u16::from_be_bytes([resp[9], resp[10]]), 5050);
        // bad address -> exception, no panic
        let bad = s.handle_pdu(&modbus_read_regs_pdu(63, 2));
        assert_eq!(bad, alloc::vec![0x83, 2]);
        assert_eq!(s.handle_pdu(&[7, 0, 0, 0, 0]), alloc::vec![0x87, 1]);
        assert_eq!(s.handle_pdu(&[]), alloc::vec![0x80, 1]);
    }
    #[test]
    fn eip_session_and_attr() {
        let mut a = EipAdapter::new();
        let reg = a.handle(&eip_encap(0x0065, &[1, 0, 0, 0], 0, [0; 8])).unwrap();
        assert_eq!(u32::from_le_bytes(reg[4..8].try_into().unwrap()), 0x1122_3344);
        a.handle(&eip_cip_request(0x10, 2, Some(1234), a.session)).unwrap();
        let got = a.handle(&eip_cip_request(0x0E, 2, None, a.session)).unwrap();
        assert_eq!(u16::from_le_bytes(got[got.len() - 2..].try_into().unwrap()), 1234);
        let vendor = a.handle(&eip_cip_request(0x0E, 1, None, a.session)).unwrap();
        assert_eq!(u16::from_le_bytes(vendor[vendor.len() - 2..].try_into().unwrap()), 0x1234);
    }
    #[test]
    fn profinet_identify_and_cyclic() {
        let mut dev = ProfinetDevice::new();
        let mut body = alloc::vec![5u8, 0];
        body.extend_from_slice(&1u32.to_be_bytes());
        body.extend_from_slice(&0u16.to_be_bytes());
        body.extend_from_slice(&4u16.to_be_bytes());
        body.extend_from_slice(&[0xFF, 0xFF, 0, 0]);
        let resp = dev.handle(&pn_frame([1, 14, 207, 0, 0, 0], PN_MAC_CTRL, 0xFEFE, &body)).unwrap();
        assert_eq!(pn_identify_name(&resp).unwrap(), "baremetalmind-io");
        let cyc = dev.handle(&pn_frame(PN_MAC_DEV, PN_MAC_CTRL, 0x8001, &[9, 8, 7, 6, 0x35, 0])).unwrap();
        assert_eq!(&cyc[16..20], &[9, 8, 7, 6]);
    }
    #[test]
    fn opcua_read_write() {
        let mut srv = OpcUaServer::new();
        assert_eq!(&srv.handle(&ua_msg(b"HEL", &[])).unwrap()[0..3], b"ACK");
        let mut read = b"READ".to_vec();
        read.extend_from_slice(&ua_nodeid(2, "Temperature"));
        let resp = srv.handle(&ua_msg(b"MSG", &read)).unwrap();
        let (v, _) = ua_parse_variant(&resp, 12).unwrap();
        assert_eq!(v, UaValue::Double(21.4));
        let mut write = b"WRIT".to_vec();
        write.extend_from_slice(&ua_nodeid(2, "Setpoint"));
        write.extend_from_slice(&ua_variant(&UaValue::Int(5050)));
        srv.handle(&ua_msg(b"MSG", &write)).unwrap();
        let mut read2 = b"READ".to_vec();
        read2.extend_from_slice(&ua_nodeid(2, "Setpoint"));
        let resp2 = srv.handle(&ua_msg(b"MSG", &read2)).unwrap();
        assert_eq!(ua_parse_variant(&resp2, 12).unwrap().0, UaValue::Int(5050));
    }
    #[test]
    fn canopen_nmt_sdo() {
        let mut node = CanOpenNode::new(5);
        node.handle(0x000, &[1, 5]);
        assert_eq!(node.state, NmtState::Operational);
        let (id, req) = canopen_sdo_read_req(5, 0x1000, 0);
        let (_, resp) = node.handle(id, &req).unwrap();
        assert_eq!(u32::from_le_bytes(resp[4..8].try_into().unwrap()), 0x0004_0192);
        let (id, req) = canopen_sdo_write_req(5, 0x2000, 1, 1234);
        node.handle(id, &req).unwrap();
        let (id, req) = canopen_sdo_read_req(5, 0x2000, 1);
        let (_, resp) = node.handle(id, &req).unwrap();
        assert_eq!(u32::from_le_bytes(resp[4..8].try_into().unwrap()), 1234);
        assert_eq!(node.heartbeat().1, alloc::vec![5]);
        assert!(!can_frame(0x185, &[1, 2], false).is_empty());
    }
    #[test]
    fn mqtt_sparkplug_route() {
        let mut broker = MqttBroker::new();
        assert_eq!(broker.handle(&mqtt_connect("lena"))[0][0], 0x20);
        broker.handle(&mqtt_subscribe("spBv1.0/lena/DDATA/#"));
        let payload = sparkplug_payload(1_700_000_000_000, &[("temperature", 21.4), ("count", 5050.0)]);
        let fwd = broker.handle(&mqtt_publish("spBv1.0/lena/DDATA/node1", &payload));
        assert_eq!(fwd.len(), 1);
        let (ptype, body, _) = mqtt_parse(&fwd[0]).unwrap();
        assert_eq!(ptype, 0x30);
        let tlen = u16::from_be_bytes([body[0], body[1]]) as usize;
        assert_eq!(&body[2 + tlen..], &payload[..]);
    }
    #[test]
    fn hart_pv() {
        let mut dev = HartDevice::new();
        let resp = dev.handle(&hart_frame(&dev.address, 1, &[], true)).unwrap();
        let payload = &resp[5..resp.len() - 1][10..];
        assert_eq!(payload[0], 57);
        assert!((f32::from_be_bytes(payload[1..5].try_into().unwrap()) - 21.4).abs() < 0.001);
    }
    #[test]
    fn ptp_and_tsn() {
        let f = ptp_msg(0x8, 7, 1_700_000_000_123_456_789);
        let (t, seq, ts) = ptp_parse(&f).unwrap();
        assert_eq!((t, seq, ts), (8, 7, 1_700_000_000_123_456_789));
        let (off, delay) = ptp_offset_delay(1000, 1100, 1200, 1250);
        assert_eq!((off, delay), (25, 75));
        let tsn = TsnSchedule { cycle_ns: 1_000_000, gcl: alloc::vec![(250_000, 0b01), (750_000, 0b10)] };
        assert!(tsn.validate());
        assert!(tsn.gate_open(0, 100_000));
        assert!(!tsn.gate_open(0, 500_000));
        assert_eq!(tsn.worst_latency_ns(0), 750_000);
    }
    #[test]
    fn ethercat_lrw() {
        let mut slave = EtherCatSlave::new();
        let frame = ec_frame(&[EcDatagram { cmd: 12, addr: 0x1001, offset: 0x1000, data: alloc::vec![0, 0, 0, 0], wkc: 0 }]);
        let resp = slave.handle(&frame).unwrap();
        let dgs = ec_parse(&resp).unwrap();
        assert_eq!(dgs[0].data, alloc::vec![1, 0, 255, 7]);
        assert_eq!(dgs[0].wkc, 1);
    }
}
