//! Industrial HMI runtime: boots instead of the login screen in the
//! industrial flavour. Runs the real Rust scan engine (tank-fill ST
//! program), draws live tag values, scan stats and protocol codec
//! status to the framebuffer. White background, black text, ochre
//! ring (brand rule: never white logo text on white/ochre).
//! GUID 9ee0ecca-441b-43f2-9ccf-e3be6c27aeb5 (industrial)

use super::plc::{self, Value};
use super::protocols as proto;
use crate::drivers::vesa::{self, colors};
use crate::println;

const OCHRE: u32 = 0xFFC6_781F;
const INK: u32 = 0xFF11_1111;
const PAPER: u32 = 0xFFFF_FFFF;
const PANEL: u32 = 0xFFF4_F1EA;
const GREEN: u32 = 0xFF1E_8E3E;
const RED: u32 = 0xFFC0_2222;
const GREY: u32 = 0xFF66_6666;

fn ring(cx: i32, cy: i32, r: i32, color: u32) {
    for dy in -r..=r {
        for dx in -r..=r {
            let d2 = dx * dx + dy * dy;
            if d2 <= r * r && d2 >= (r - 4) * (r - 4) {
                vesa::fill_rect(cx + dx, cy + dy, 1, 1, color);
            }
        }
    }
}

/// Exercise every protocol codec once (both roles, in-kernel) and
/// return one status line per protocol for the HMI/serial log.
pub fn protocol_selftest() -> alloc::vec::Vec<alloc::string::String> {
    let mut lines = alloc::vec::Vec::new();
    // Modbus write 5050 + readback
    let mut mb = proto::ModbusServer::new();
    mb.handle_frame(&proto::modbus_request(1, 1, &proto::modbus_write_reg_pdu(10, 5050)));
    let resp = mb.handle_frame(&proto::modbus_request(2, 1, &proto::modbus_read_regs_pdu(10, 1)))
        .unwrap_or_default();
    let v = if resp.len() >= 11 { u16::from_be_bytes([resp[9], resp[10]]) } else { 0 };
    lines.push(alloc::format!("Modbus/TCP   write/readback {}", v));
    // EtherNet/IP set/get attribute
    let mut eip = proto::EipAdapter::new();
    eip.handle(&proto::eip_cip_request(0x10, 2, Some(1234), eip.session));
    let got = eip.handle(&proto::eip_cip_request(0x0E, 2, None, eip.session)).unwrap_or_default();
    let v = if got.len() >= 2 { u16::from_le_bytes([got[got.len() - 2], got[got.len() - 1]]) } else { 0 };
    lines.push(alloc::format!("EtherNet/IP  CIP attr {}", v));
    // PROFINET DCP identify
    let mut pn = proto::ProfinetDevice::new();
    let mut body = alloc::vec![5u8, 0];
    body.extend_from_slice(&1u32.to_be_bytes());
    body.extend_from_slice(&0u16.to_be_bytes());
    body.extend_from_slice(&4u16.to_be_bytes());
    body.extend_from_slice(&[0xFF, 0xFF, 0, 0]);
    let resp = pn.handle(&proto::pn_frame([1, 14, 207, 0, 0, 0], proto::PN_MAC_CTRL, 0xFEFE, &body))
        .unwrap_or_default();
    lines.push(alloc::format!("PROFINET     DCP {}",
        proto::pn_identify_name(&resp).unwrap_or_else(|| alloc::string::String::from("?"))));
    // OPC UA read Temperature
    let mut ua = proto::OpcUaServer::new();
    let mut read = b"READ".to_vec();
    read.extend_from_slice(&proto::ua_nodeid(2, "Temperature"));
    let resp = ua.handle(&proto::ua_msg(b"MSG", &read)).unwrap_or_default();
    let t = proto::ua_parse_variant(&resp, 12)
        .map(|(v, _)| match v { proto::UaValue::Double(d) => d, _ => 0.0 }).unwrap_or(0.0);
    lines.push(alloc::format!("OPC UA       Temperature {:.1}", t));
    // CANopen SDO device type
    let mut node = proto::CanOpenNode::new(5);
    node.handle(0x000, &[1, 5]);
    let (id, req) = proto::canopen_sdo_read_req(5, 0x1000, 0);
    let dt = node.handle(id, &req)
        .map(|(_, r)| u32::from_le_bytes(r[4..8].try_into().unwrap_or([0; 4]))).unwrap_or(0);
    lines.push(alloc::format!("CAN/CANopen  devtype {:#010x}", dt));
    // MQTT/Sparkplug route
    let mut broker = proto::MqttBroker::new();
    broker.handle(&proto::mqtt_connect("lena-industrial"));
    broker.handle(&proto::mqtt_subscribe("spBv1.0/lena/DDATA/#"));
    let payload = proto::sparkplug_payload(0, &[("temperature", 21.4)]);
    let fwd = broker.handle(&proto::mqtt_publish("spBv1.0/lena/DDATA/node1", &payload));
    lines.push(alloc::format!("MQTT/Sparkplug routed {}", fwd.len()));
    // HART primary variable
    let mut hart = proto::HartDevice::new();
    let resp = hart.handle(&proto::hart_frame(&hart.address, 1, &[], true)).unwrap_or_default();
    let pv = if resp.len() >= 20 {
        f32::from_be_bytes(resp[16..20].try_into().unwrap_or([0; 4]))
    } else { 0.0 };
    lines.push(alloc::format!("HART         PV {:.1} C", pv));
    // PTP offset/delay + TSN
    let (off, delay) = proto::ptp_offset_delay(1000, 1100, 1200, 1250);
    let tsn = proto::TsnSchedule { cycle_ns: 1_000_000, gcl: alloc::vec![(250_000, 1), (750_000, 2)] };
    lines.push(alloc::format!("PTP/TSN      off {}ns delay {}ns qbv {}",
        off, delay, if tsn.validate() { "ok" } else { "BAD" }));
    // EtherCAT LRW inputs
    let mut ec = proto::EtherCatSlave::new();
    let frame = proto::ec_frame(&[proto::EcDatagram {
        cmd: 12, addr: 0x1001, offset: 0x1000, data: alloc::vec![0, 0, 0, 0], wkc: 0 }]);
    let resp = ec.handle(&frame).unwrap_or_default();
    let dgs = proto::ec_parse(&resp).unwrap_or_default();
    let wkc = dgs.first().map(|d| d.wkc).unwrap_or(0);
    lines.push(alloc::format!("EtherCAT     LRW wkc {}", wkc));
    lines
}

/// Boot the HMI: run tank scans until the high interlock cuts the
/// pump, draw the screen, log to serial. Returns after drawing;
/// caller keeps the normal command loop alive underneath.
pub fn run() {
    println!("[industrial] LenaOS Industrial PLC/HMI (Rust scan engine, UNPROVED)");
    let mut plc = match plc::tank_plc() {
        Ok(p) => p,
        Err(e) => { println!("[industrial] ST compile failed: {}", e); return; }
    };
    let clock = || crate::drivers::timer::ticks() * 1000;
    for _ in 0..30 {
        if let Err(e) = plc.scan(&clock) {
            println!("[industrial] scan fault: {}", e);
            return;
        }
        if plc.db.get("PUMP").map(|v| v.as_bool()).unwrap_or(false) {
            let level = plc.db.get("LEVEL").map(|v| v.as_real()).unwrap_or(0.0);
            plc.db.set("LEVEL", Value::Real(level + 3.0));
        }
    }
    let level = plc.db.get("LEVEL").map(|v| v.as_real()).unwrap_or(0.0);
    let pump = plc.db.get("PUMP").map(|v| v.as_bool()).unwrap_or(false);
    let alarm = plc.db.get("ALARM").map(|v| v.as_bool()).unwrap_or(false);
    println!("[industrial] tank: level {:.1} pump {} alarm {} scans {} mean {}us max {}us watchdog {}",
        level, pump, alarm, plc.scan_count, plc.mean_us(), plc.max_us(), plc.watchdog_trips);
    let proto_lines = protocol_selftest();
    for l in &proto_lines { println!("[industrial] {}", l); }
    draw(&plc, level, pump, alarm, &proto_lines);
    println!("[industrial] HMI drawn");
}

fn draw(plc: &plc::Plc, level: f64, pump: bool, alarm: bool, proto_lines: &[alloc::string::String]) {
    vesa::clear(PAPER);
    // Header: ochre ring, black text on white
    ring(64, 52, 34, OCHRE);
    vesa::draw_text_prop("LenaOS", 42, 38, INK, 1);
    vesa::draw_text_prop("Industrial", 34, 56, INK, 1);
    vesa::draw_text_prop("LenaOS Industrial PLC/HMI", 120, 30, INK, 2);
    vesa::draw_text_prop("Rust scan engine in-kernel - not certified, not safety-rated", 120, 66, GREY, 1);

    // Tank panel
    vesa::fill_rect(60, 130, 320, 420, PANEL);
    vesa::draw_text_prop("Tank fill", 84, 150, INK, 2);
    // tank outline + level fill (0..100 -> 0..300px)
    vesa::fill_rect(120, 210, 180, 304, INK);
    vesa::fill_rect(124, 214, 172, 296, PAPER);
    let fill_h = ((level.clamp(0.0, 100.0) / 100.0) * 296.0) as i32;
    vesa::fill_rect(124, 214 + 296 - fill_h, 172, fill_h as u32, if alarm { RED } else { OCHRE });
    vesa::draw_text_prop(&alloc::format!("LEVEL {:.1}", level), 124, 522, INK, 1);
    // lamps
    let lamp = |x: i32, y: i32, on: bool, label: &str, on_color: u32| {
        vesa::fill_rect(x, y, 22, 22, if on { on_color } else { colors::LIGHT_GRAY });
        vesa::draw_text_prop(label, x + 32, y + 2, INK, 1);
    };
    lamp(84, 556, pump, "PUMP", GREEN);
    lamp(220, 556, alarm, "ALARM", RED);

    // Tag table
    vesa::fill_rect(420, 130, 380, 420, PANEL);
    vesa::draw_text_prop("Tags", 444, 150, INK, 2);
    let mut y = 196;
    for tag in plc.db.tags() {
        let val = match tag.value {
            Value::Bool(b) => alloc::format!("{}", b),
            Value::Real(r) => alloc::format!("{:.1}", r),
            Value::Int(i) => alloc::format!("{}", i),
        };
        let io = match tag.io { plc::Io::Input => "in", plc::Io::Output => "out", plc::Io::Memory => "mem" };
        vesa::draw_text(&alloc::format!("{:<10} {:<8} {}", tag.name, val, io), 444, y, INK, 1);
        y += 30;
    }
    vesa::draw_text_prop(&alloc::format!("scans {}  mean {}us  max {}us  watchdog {}",
        plc.scan_count, plc.mean_us(), plc.max_us(), plc.watchdog_trips), 444, y + 16, GREY, 1);

    // Protocol status
    vesa::fill_rect(840, 130, 380, 420, PANEL);
    vesa::draw_text_prop("Protocols (in-kernel codecs)", 864, 150, INK, 1);
    let mut y = 196;
    for l in proto_lines {
        vesa::draw_text(l, 864, y, INK, 1);
        y += 30;
    }
    vesa::draw_text_prop("frame codecs both roles; transport binding next slice", 864, y + 16, GREY, 1);

    vesa::draw_text_prop("Structured Text tank program - deterministic scan, LLM never writes outputs",
        60, 640, GREY, 1);
}
