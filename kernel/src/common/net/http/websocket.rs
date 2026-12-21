// LENAOS-LINK: ebbec45e-0670-5260-b00a-6014f9e8e0bf component=websocket area=websocket
//! WebSocket client transport (RFC 6455) over the existing TCP
//! socket layer, with TLS 1.3 for `wss://` via `crate::tls`.
//!
//! The browser JS engine owns the `WebSocket` object semantics;
//! this module owns the wire: upgrade handshake (with
//! Sec-WebSocket-Accept verification), masked client frames,
//! fragmented message reassembly, ping/pong, and the close
//! handshake. Reads are non-blocking (`poll_message`) so the JS
//! timer pump can drive sockets without stalling the desktop —
//! the blocking `socket::recv` (10 s wait) is never used here.

use alloc::boxed::Box;
use alloc::string::{String, ToString};
use alloc::vec::Vec;

use crate::net::socket::{self, SocketDomain, SocketProtocol, SocketType};
use crate::net::{tcp, Port};
use crate::tls::TlsStream;

use super::{resolve_host, HttpError};

/// One complete message (or control outcome) from `poll_message`.
#[derive(Debug, Clone, PartialEq)]
pub enum WsMessage {
    Text(String),
    Binary(Vec<u8>),
    /// Peer sent a close frame: code (1005 if none), reason.
    Close(u16, String),
    /// Transport died without a close frame (TCP close / error /
    /// protocol violation). JS maps this to error + close 1006.
    Failed,
}

enum Transport {
    Plain(usize), // socket fd
    Tls(Box<TlsStream>),
}

pub struct WsStream {
    transport: Transport,
    /// Bytes read from the wire but not yet consumed as frames.
    rx: Vec<u8>,
    /// Fragmented message reassembly: (opcode, payload).
    frag: Option<(u8, Vec<u8>)>,
    /// Negotiated subprotocol ("" if none).
    pub protocol: String,
    /// We have sent a close frame.
    close_sent: bool,
    /// Transport is finished; further polls return None.
    done: bool,
}

fn base64_encode(data: &[u8]) -> String {
    const T: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    for chunk in data.chunks(3) {
        let b = [chunk[0], *chunk.get(1).unwrap_or(&0), *chunk.get(2).unwrap_or(&0)];
        out.push(T[(b[0] >> 2) as usize] as char);
        out.push(T[(((b[0] & 3) << 4) | (b[1] >> 4)) as usize] as char);
        out.push(if chunk.len() > 1 {
            T[(((b[1] & 15) << 2) | (b[2] >> 6)) as usize] as char
        } else {
            '='
        });
        out.push(if chunk.len() > 2 {
            T[(b[2] & 63) as usize] as char
        } else {
            '='
        });
    }
    out
}

fn has_crlf(s: &str) -> bool {
    s.contains('\r') || s.contains('\n')
}

struct WsUrl {
    secure: bool,
    host: String,
    port: u16,
    path_query: String,
}

fn parse_ws_url(url: &str) -> Result<WsUrl, HttpError> {
    // CR/LF/space anywhere in the URL would be
    // interpolated into the request line / Host
    // header (request splitting). Reject up front.
    if has_crlf(url) || url.contains(' ') {
        return Err(HttpError::InvalidUrl);
    }
    let (secure, rest) = if let Some(r) = url.strip_prefix("ws://") {
        (false, r)
    } else if let Some(r) = url.strip_prefix("wss://") {
        (true, r)
    } else {
        return Err(HttpError::InvalidUrl);
    };
    let (host_port, path_query) = match rest.find('/') {
        Some(i) => (&rest[..i], &rest[i..]),
        None => (rest, "/"),
    };
    // Strip userinfo if present (not sent; browsers reject it for
    // WebSocket, but tolerating is harmless here).
    let host_port = match host_port.rfind('@') {
        Some(i) => &host_port[i + 1..],
        None => host_port,
    };
    let (host, port) = match host_port.rfind(':') {
        Some(i) if !host_port[i + 1..].is_empty() => (
            host_port[..i].to_string(),
            host_port[i + 1..]
                .parse::<u16>()
                .map_err(|_| HttpError::InvalidUrl)?,
        ),
        _ => (
            host_port.trim_end_matches(':').to_string(),
            if secure { 443 } else { 80 },
        ),
    };
    if host.is_empty() {
        return Err(HttpError::InvalidUrl);
    }
    let path_query = path_query.split('#').next().unwrap_or("/");
    Ok(WsUrl {
        secure,
        host,
        port,
        path_query: if path_query.is_empty() {
            String::from("/")
        } else {
            path_query.to_string()
        },
    })
}

impl WsStream {
    /// Connect and run the upgrade handshake. Blocking (like the
    /// HTTP client): DNS + TCP + optional TLS + HTTP upgrade,
    /// bounded by the socket/TLS deadlines. `protocols` is the
    /// Sec-WebSocket-Protocol offer list; `origin` the page origin
    /// if known.
    pub fn connect(
        url: &str,
        protocols: &[String],
        origin: Option<&str>,
        principal: Option<&crate::platform::permissions::Principal>,
    ) -> Result<WsStream, HttpError> {
        if let Some(principal) = principal {
            crate::platform::permissions::check_network(principal, url, false)
                .map_err(|_| HttpError::ConnectionFailed)?;
        }
        let u = parse_ws_url(url)?;
        let ip = resolve_host(&u.host)?;
        if let Some(principal) = principal {
            crate::platform::permissions::check_resolved_ip(
                principal,
                &u.host,
                *ip.as_bytes(),
                false,
            )
            .map_err(|_| HttpError::ConnectionFailed)?;
            crate::platform::permissions::record_network(principal, &u.host, 0)
                .map_err(|_| HttpError::ConnectionFailed)?;
        }
        let mut nonce = [0u8; 16];
        crate::crypto::rng::fill_bytes(&mut nonce);
        let key = base64_encode(&nonce);

        // Protocol/origin are interpolated into request
        // headers; reject CRLF injection.
        for p in protocols {
            if has_crlf(p) {
                return Err(HttpError::InvalidUrl);
            }
        }
        if let Some(o) = origin {
            if has_crlf(o) {
                return Err(HttpError::InvalidUrl);
            }
        }
        let host_header = if (u.secure && u.port == 443) || (!u.secure && u.port == 80) {
            u.host.clone()
        } else {
            alloc::format!("{}:{}", u.host, u.port)
        };
        let mut req = alloc::format!(
            "GET {} HTTP/1.1\r\nHost: {}\r\nUpgrade: websocket\r\n\
             Connection: Upgrade\r\nSec-WebSocket-Key: {}\r\n\
             Sec-WebSocket-Version: 13\r\n",
            u.path_query,
            host_header,
            key
        );
        if !protocols.is_empty() {
            req.push_str(&alloc::format!(
                "Sec-WebSocket-Protocol: {}\r\n",
                protocols.join(", ")
            ));
        }
        if let Some(o) = origin {
            if !o.is_empty() {
                req.push_str(&alloc::format!("Origin: {}\r\n", o));
            }
        }
        req.push_str("\r\n");

        let transport = if u.secure {
            Transport::Tls(Box::new(
                TlsStream::connect(&u.host, ip, u.port)
                    .map_err(|_| HttpError::TlsError)?,
            ))
        } else {
            let fd = socket::socket(SocketDomain::Inet, SocketType::Stream, SocketProtocol::Tcp)
                .map_err(|_| HttpError::ConnectionFailed)?;
            if socket::connect(fd, ip, Port::new(u.port)).is_err() {
                let _ = socket::close(fd);
                return Err(HttpError::ConnectionFailed);
            }
            Transport::Plain(fd)
        };

        let mut stream = WsStream {
            transport,
            rx: Vec::new(),
            frag: None,
            protocol: String::new(),
            close_sent: false,
            done: false,
        };
        stream
            .write_raw(req.as_bytes())
            .map_err(|_| HttpError::ConnectionFailed)?;

        // Read the upgrade response head (blocking with deadline,
        // like HTTP). Any bytes past \r\n\r\n are frame data.
        let head_end = stream.read_head()?;
        let head = String::from_utf8_lossy(&stream.rx[..head_end]).into_owned();
        stream.rx.drain(..head_end);

        let mut lines = head.lines();
        let status_line = lines.next().unwrap_or("");
        // The status line must actually be a 101
        // response, not merely contain " 101" somewhere.
        if !(status_line.starts_with("HTTP/1.1 101 ")
            || status_line == "HTTP/1.1 101"
            || status_line.starts_with("HTTP/1.0 101 ")
            || status_line == "HTTP/1.0 101")
        {
            return Err(HttpError::InvalidResponse);
        }
        let mut accept_ok = false;
        let mut accept_seen = false;
        let mut upgrade_ok = false;
        let mut connection_ok = false;
        for line in lines {
            let Some((name, value)) = line.split_once(':') else {
                continue;
            };
            let value = value.trim();
            match name.trim().to_ascii_lowercase().as_str() {
                "sec-websocket-accept" => {
                    if accept_seen {
                        return Err(HttpError::InvalidResponse);
                    }
                    accept_seen = true;
                    let expect = base64_encode(&crate::crypto::sha1::hash(
                        alloc::format!("{}258EAFA5-E914-47DA-95CA-C5AB0DC85B11", key)
                            .as_bytes(),
                    ));
                    accept_ok = value == expect;
                }
                "upgrade" => {
                    upgrade_ok = value.eq_ignore_ascii_case("websocket");
                }
                "connection" => {
                    connection_ok =
                        value.to_ascii_lowercase().contains("upgrade");
                }
                "sec-websocket-protocol" => {
                    // Only accept a protocol we offered.
                    if protocols.iter().any(|p| p == value) {
                        stream.protocol = value.to_string();
                    } else {
                        // Unsolicited subprotocol: fail the
                        // handshake (RFC 6455).
                        return Err(HttpError::InvalidResponse);
                    }
                }
                _ => {}
            }
        }
        if !accept_ok || !upgrade_ok || !connection_ok {
            return Err(HttpError::InvalidResponse);
        }
        Ok(stream)
    }

    /// Read the handshake response head into `rx`;
    /// returns the head length (past the blank line).
    /// Counted attempts: a legitimate head is at most
    /// 64 KiB + one chunk and every successful read
    /// adds at least one byte, so 131072 attempts is
    /// more than twice the worst legitimate count; the
    /// 15 s deadline still bounds it in practice.
    fn read_head(&mut self) -> Result<usize, HttpError> {
        let deadline =
            crate::drivers::timer::elapsed_ms().saturating_add(15_000);
        for _attempt in 0..131072 {
            if let Some(pos) = find_subslice(&self.rx, b"\r\n\r\n") {
                return Ok(pos.saturating_add(4).min(self.rx.len()));
            }
            if self.rx.len() > 64 * 1024 {
                return Err(HttpError::InvalidResponse);
            }
            if crate::drivers::timer::elapsed_ms() > deadline {
                return Err(HttpError::Timeout);
            }
            match self.read_blocking_chunk() {
                Ok(n) if n > 0 => {}
                _ => return Err(HttpError::ConnectionFailed),
            }
        }
        Err(HttpError::Timeout)
    }

    fn write_raw(&mut self, data: &[u8]) -> Result<(), ()> {
        match &mut self.transport {
            Transport::Plain(fd) => {
                // Counted steps (each Ok(n>0) sends at
                // least one byte) and n clamped to the
                // remaining bytes: a lying send reporting
                // more than asked panicked the next slice.
                let mut sent = 0usize;
                for _step in 0..data.len() {
                    if sent >= data.len() {
                        break;
                    }
                    match socket::send(*fd, &data[sent..], 0) {
                        Ok(n) if n > 0 => {
                            sent = sent
                                .saturating_add(n.min(data.len() - sent));
                        }
                        _ => return Err(()),
                    }
                }
                if sent < data.len() {
                    Err(())
                } else {
                    Ok(())
                }
            }
            Transport::Tls(t) => t.write_all(data).map_err(|_| ()),
        }
    }

    /// Blocking read of one chunk into `rx` (handshake only).
    fn read_blocking_chunk(&mut self) -> Result<usize, ()> {
        let mut buf = [0u8; 4096];
        let n = match &mut self.transport {
            Transport::Plain(fd) => socket::recv(*fd, &mut buf, 0).map_err(|_| ())?,
            Transport::Tls(t) => t.read(&mut buf).map_err(|_| ())?,
        };
        let n = n.min(buf.len());
        self.rx.extend_from_slice(&buf[..n]);
        Ok(n)
    }

    /// Non-blocking read of whatever is available into `rx`.
    /// Returns false on transport EOF/error.
    fn read_available(&mut self) -> bool {
        crate::net::poll();
        let mut buf = [0u8; 4096];
        match &mut self.transport {
            Transport::Plain(fd) => {
                let Some(conn) = socket::tcp_id(*fd) else {
                    return false;
                };
                // Counted pages: one call moves at most
                // 256 pages = 1 MiB (was an unbounded
                // drain growing rx without limit); the
                // caller polls for the rest. Counts
                // clamped to the buffer before slicing.
                for _page in 0..256 {
                    match tcp::receive(conn, &mut buf) {
                        Ok(n) if n > 0 => {
                            let n = n.min(buf.len());
                            self.rx.extend_from_slice(&buf[..n]);
                        }
                        Ok(_) => {
                            return !matches!(
                                tcp::state(conn),
                                Some(tcp::TcpState::CloseWait)
                                    | Some(tcp::TcpState::LastAck)
                                    | Some(tcp::TcpState::TimeWait)
                                    | Some(tcp::TcpState::Closed)
                                    | None
                            );
                        }
                        Err(_) => return false,
                    }
                }
                true
            }
            Transport::Tls(t) => match t.try_read(&mut buf) {
                Ok(n) if n > 0 => {
                    let n = n.min(buf.len());
                    self.rx.extend_from_slice(&buf[..n]);
                    true
                }
                Ok(_) => true,
                Err(_) => false,
            },
        }
    }

    fn send_frame(&mut self, opcode: u8, payload: &[u8]) -> Result<(), ()> {
        let mask = ((crate::crypto::rng::random_u64() & 0xFFFF_FFFF) as u32).to_be_bytes();
        let mut frame = Vec::with_capacity(payload.len().saturating_add(14));
        frame.push(0x80 | (opcode & 0x0F));
        if payload.len() < 126 {
            frame.push(0x80 | payload.len() as u8);
        } else if payload.len() <= 0xFFFF {
            frame.push(0x80 | 126);
            frame.extend_from_slice(&(payload.len() as u16).to_be_bytes());
        } else {
            frame.push(0x80 | 127);
            frame.extend_from_slice(&(payload.len() as u64).to_be_bytes());
        }
        frame.extend_from_slice(&mask);
        for i in 0..payload.len() {
            frame.push(payload[i] ^ mask[i % 4]);
        }
        self.write_raw(&frame)
    }

    pub fn send_text(&mut self, text: &str) -> Result<(), ()> {
        if self.close_sent || self.done {
            return Err(());
        }
        self.send_frame(1, text.as_bytes())
    }

    pub fn send_binary(&mut self, data: &[u8]) -> Result<(), ()> {
        if self.close_sent || self.done {
            return Err(());
        }
        self.send_frame(2, data)
    }

    /// Send a close frame (once) and mark closing. The peer's
    /// echo (or transport EOF) completes via `poll_message`.
    pub fn close(&mut self, code: u16, reason: &str) {
        if self.close_sent || self.done {
            return;
        }
        self.close_sent = true;
        let mut payload = Vec::new();
        if code != 1005 {
            payload.extend_from_slice(&code.to_be_bytes());
            let r = reason.as_bytes();
            payload.extend_from_slice(&r[..r.len().min(123)]);
        }
        let _ = self.send_frame(8, &payload);
    }

    fn shutdown(&mut self) {
        if self.done {
            return;
        }
        self.done = true;
        match &mut self.transport {
            Transport::Plain(fd) => {
                let _ = socket::close(*fd);
            }
            Transport::Tls(t) => t.close(),
        }
    }

    /// Poll for one complete message without blocking. Returns
    /// None when nothing complete is available yet.
    pub fn poll_message(&mut self) -> Option<WsMessage> {
        if self.done {
            return None;
        }
        // At most 1024 frames consumed per poll: an
        // endless ping/fragment stream stalled the
        // desktop pump forever; caller polls again.
        for _step in 0..1024 {
            // Try to parse a frame from rx first.
            match self.parse_frame() {
                FrameParse::Incomplete => {}
                FrameParse::ProtocolError => {
                    self.shutdown();
                    return Some(WsMessage::Failed);
                }
                FrameParse::Frame(fin, opcode, payload) => match opcode {
                    9 => {
                        // Ping -> pong with identical payload.
                        let _ = self.send_frame(10, &payload);
                        continue;
                    }
                    10 => continue, // pong: ignore
                    8 => {
                        if payload.len() == 1 {
                            self.shutdown();
                            return Some(WsMessage::Failed);
                        }
                        let (code, reason) = if payload.len() >= 2 {
                            (
                                u16::from_be_bytes([payload[0], payload[1]]),
                                String::from_utf8_lossy(&payload[2..]).into_owned(),
                            )
                        } else {
                            (1005, String::new())
                        };
                        if !self.close_sent {
                            // Echo the close frame (RFC 6455 §5.5.1).
                            self.close(code, "");
                        }
                        self.shutdown();
                        return Some(WsMessage::Close(code, reason));
                    }
                    0 | 1 | 2 => {
                        if opcode != 0 {
                            if self.frag.is_some() {
                                self.shutdown();
                                return Some(WsMessage::Failed);
                            }
                            if fin {
                                return Some(message_from(opcode, payload));
                            }
                            self.frag = Some((opcode, payload));
                        } else {
                            match &mut self.frag {
                                Some((_, acc)) => {
                                    acc.extend_from_slice(&payload);
                                    if acc.len() > 16 * 1024 * 1024 {
                                        self.shutdown();
                                        return Some(WsMessage::Failed);
                                    }
                                }
                                None => {
                                    self.shutdown();
                                    return Some(WsMessage::Failed);
                                }
                            }
                            if fin {
                                let (op, acc) = self.frag.take().unwrap();
                                return Some(message_from(op, acc));
                            }
                        }
                        continue;
                    }
                    _ => {
                        self.shutdown();
                        return Some(WsMessage::Failed);
                    }
                },
            }
            // Need more bytes. If the read added nothing
            // and rx holds a partial frame, return None
            // (this used to loop forever).
            let before = self.rx.len();
            if !self.read_available() {
                self.shutdown();
                return Some(if self.close_sent {
                    // We initiated close and transport ended: clean
                    // enough for JS (code from our close is kept
                    // by the caller).
                    WsMessage::Close(1005, String::new())
                } else {
                    WsMessage::Failed
                });
            }
            if self.rx.len() <= before {
                return None;
            }
        }
        None
    }

    fn parse_frame(&mut self) -> FrameParse {
        let b = &self.rx;
        if b.len() < 2 {
            return FrameParse::Incomplete;
        }
        let fin = b[0] & 0x80 != 0;
        let rsv = b[0] & 0x70;
        let opcode = b[0] & 0x0F;
        let masked = b[1] & 0x80 != 0;
        let mut len = (b[1] & 0x7F) as u64;
        let mut pos = 2usize;
        if len == 126 {
            if b.len() < pos + 2 {
                return FrameParse::Incomplete;
            }
            len = u16::from_be_bytes([b[pos], b[pos + 1]]) as u64;
            pos += 2;
        } else if len == 127 {
            if b.len() < pos + 8 {
                return FrameParse::Incomplete;
            }
            len = u64::from_be_bytes([
                b[pos], b[pos + 1], b[pos + 2], b[pos + 3],
                b[pos + 4], b[pos + 5], b[pos + 6], b[pos + 7],
            ]);
            pos += 8;
        }
        // Server frames must not be masked; no extensions were
        // negotiated so RSV must be zero; control frames are
        // never fragmented and carry <=125 bytes.
        if masked || rsv != 0 || len > 16 * 1024 * 1024 {
            return FrameParse::ProtocolError;
        }
        if opcode >= 8 && (!fin || len > 125) {
            return FrameParse::ProtocolError;
        }
        let end = pos.saturating_add(len as usize);
        if b.len() < end {
            return FrameParse::Incomplete;
        }
        let payload = b[pos..end].to_vec();
        self.rx.drain(..end);
        FrameParse::Frame(fin, opcode, payload)
    }
}

enum FrameParse {
    Incomplete,
    ProtocolError,
    Frame(bool, u8, Vec<u8>),
}

fn message_from(opcode: u8, payload: Vec<u8>) -> WsMessage {
    if opcode == 1 {
        // Invalid UTF-8 in a text message is a protocol failure
        // (close 1007); surface as Failed (error + 1006) — the
        // distinction is not observable to most apps.
        match String::from_utf8(payload) {
            Ok(s) => WsMessage::Text(s),
            Err(_) => WsMessage::Failed,
        }
    } else {
        WsMessage::Binary(payload)
    }
}

fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() {
        return Some(0);
    }
    if haystack.len() < needle.len() {
        return None;
    }
    for i in 0..haystack.len() - needle.len() + 1 {
        if &haystack[i..i + needle.len()] == needle {
            return Some(i);
        }
    }
    None
}
