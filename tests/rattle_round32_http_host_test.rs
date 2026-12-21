//! Host regression tests, Rattle round 32 http-client slice.
//!
//! Bugs verified pre-fix against the current LenaOS source
//! (probe program, overflow-checks on), fixed in
//! kernel/src/common/net/http/mod.rs and mirrored in
//! LenaOS-Rattle components/http-client:
//!  - scheme downgrade: ftp://host:21 accepted and sent over
//!    plaintext HTTP; HTTPS://host:443 likewise not https.
//!  - HTTPS path skipped the resolved-IP private-address
//!    check the HTTP path does for app principals.
//!  - URL: userinfo (user@host), empty host and port 0
//!    accepted; fragment kept in path and sent; query-only
//!    URL mangled the host; IPv6 literals unparsed; spaces
//!    sent verbatim in the request line.
//!  - request: caller Host/Content-Length duplicated, CRLF
//!    header injection verbatim, empty POST sent no
//!    Content-Length, Host omitted port 80/443 regardless of
//!    scheme, Version::Http2 emitted on the wire.
//!  - response: huge Content-Length / chunk size overflowed
//!    (panic); truncated CL body silently empty; zero-header
//!    and no-reason-phrase responses rejected; malformed
//!    header lines skipped; duplicate differing CL last-wins;
//!    truncated chunked accepted; consumed length was
//!    header+decoded, not wire; 100 Continue not skipped;
//!    no header/body size caps.
//!  - client: partial socket send not looped; recv/TLS read
//!    error treated as EOF and partial response parsed; fd
//!    leaked on connect/send error; 301/302 kept POST+body;
//!    Authorization stripped only cross-host (not downgrade
//!    or port change); follow/max redirects unconfigurable;
//!    timeout_ms dead field removed.
//! The full protocol differential (171 checks) lives in
//! LenaOS-Rattle components/http-client/tests/differential.rs;
//! this host test pins the LenaOS side directly, with the
//! real cookies/brotli/websocket submodules and scripted
//! socket/DNS/TLS/permissions edges.
//!   rustc -O -C overflow-checks=on --edition 2021 \
//!     tests/rattle_round32_http_host_test.rs -o /tmp/r32http
//!   /tmp/r32http
//! Boundary method (Jeff): limit-1/limit/limit+1, seeded
//! random in range, storage-type boundaries, halfway points.
extern crate alloc;
extern crate self as lazy_static;
extern crate self as spin;

#[macro_export]
macro_rules! println {
    ($($t:tt)*) => { std::println!($($t)*) };
}
#[macro_export]
macro_rules! lazy_static {
    (static ref $name:ident: $ty:ty = $init:expr;) => {
        static $name: $crate::Lazy<$ty> = $crate::Lazy::new(|| $init);
    };
}
pub struct Lazy<T> {
    cell: std::sync::OnceLock<T>,
    init: fn() -> T,
}
impl<T> Lazy<T> {
    pub const fn new(init: fn() -> T) -> Self {
        Self { cell: std::sync::OnceLock::new(), init }
    }
}
impl<T> std::ops::Deref for Lazy<T> {
    type Target = T;
    fn deref(&self) -> &T {
        self.cell.get_or_init(self.init)
    }
}
/// spin::Mutex stand-in (cookies submodule).
pub struct Mutex<T>(std::sync::Mutex<T>);
impl<T> Mutex<T> {
    pub const fn new(v: T) -> Self {
        Self(std::sync::Mutex::new(v))
    }
    pub fn lock(&self) -> std::sync::MutexGuard<'_, T> {
        self.0.lock().unwrap()
    }
}

pub mod net {
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct Ipv4Address([u8; 4]);
    impl Ipv4Address {
        pub const fn new(bytes: [u8; 4]) -> Self {
            Self(bytes)
        }
        pub fn as_bytes(&self) -> &[u8; 4] {
            &self.0
        }
    }
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct Port(u16);
    impl Port {
        pub const fn new(num: u16) -> Self {
            Self(num)
        }
        pub fn as_u16(&self) -> u16 {
            self.0
        }
    }
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct SocketAddr {
        pub ip: Ipv4Address,
        pub port: Port,
    }
    impl SocketAddr {
        pub fn new_v4(ip: Ipv4Address, port: Port) -> Self {
            Self { ip, port }
        }
    }
    pub fn poll() {}
    pub mod tcp {
        #[derive(Debug, Clone, Copy, PartialEq, Eq)]
        pub enum TcpState {
            CloseWait,
            LastAck,
            TimeWait,
            Closed,
            Established,
        }
        pub fn receive(_conn: usize, _buf: &mut [u8]) -> Result<usize, ()> {
            Ok(0)
        }
        pub fn state(_conn: usize) -> Option<TcpState> {
            Some(TcpState::Closed)
        }
    }
    pub mod socket {
        use super::{Ipv4Address, Port};
        use std::sync::Mutex;
        #[derive(Debug, Clone, Copy, PartialEq, Eq)]
        pub enum SocketDomain {
            Inet = 2,
            Inet6 = 10,
        }
        #[derive(Debug, Clone, Copy, PartialEq, Eq)]
        pub enum SocketType {
            Stream = 1,
            Dgram = 2,
        }
        #[derive(Debug, Clone, Copy, PartialEq, Eq)]
        pub enum SocketProtocol {
            Default = 0,
            Tcp = 6,
            Udp = 17,
        }
        #[derive(Debug, Clone, Copy, PartialEq, Eq)]
        pub struct SocketError;
        struct State {
            recv: Vec<u8>,
            recv_pos: usize,
            scripts: std::collections::VecDeque<Vec<u8>>,
            sent: Vec<u8>,
            next_fd: usize,
            connects: Vec<(Ipv4Address, u16)>,
            closes: u32,
            fail_connect: bool,
            fail_send: bool,
            fail_recv: bool,
            send_cap: Option<usize>,
        }
        static STATE: Mutex<State> = Mutex::new(State {
            recv: Vec::new(),
            recv_pos: 0,
            scripts: std::collections::VecDeque::new(),
            sent: Vec::new(),
            next_fd: 3,
            connects: Vec::new(),
            closes: 0,
            fail_connect: false,
            fail_send: false,
            fail_recv: false,
            send_cap: None,
        });
        pub fn socket(
            _d: SocketDomain,
            _t: SocketType,
            _p: SocketProtocol,
        ) -> Result<usize, SocketError> {
            let mut s = STATE.lock().unwrap();
            let fd = s.next_fd;
            s.next_fd += 1;
            Ok(fd)
        }
        pub fn connect(_fd: usize, addr: Ipv4Address, port: Port) -> Result<(), SocketError> {
            let mut s = STATE.lock().unwrap();
            s.connects.push((addr, port.as_u16()));
            s.recv = s.scripts.pop_front().unwrap_or_default();
            s.recv_pos = 0;
            if s.fail_connect {
                Err(SocketError)
            } else {
                Ok(())
            }
        }
        pub fn send(_fd: usize, data: &[u8], _flags: i32) -> Result<usize, SocketError> {
            let mut s = STATE.lock().unwrap();
            if s.fail_send {
                return Err(SocketError);
            }
            let n = s.send_cap.map_or(data.len(), |c| c.min(data.len()));
            s.sent.extend_from_slice(&data[..n]);
            Ok(n)
        }
        pub fn recv(_fd: usize, buf: &mut [u8], _flags: i32) -> Result<usize, SocketError> {
            let mut s = STATE.lock().unwrap();
            if s.recv_pos >= s.recv.len() && s.fail_recv {
                return Err(SocketError);
            }
            let n = buf.len().min(s.recv.len() - s.recv_pos);
            buf[..n].copy_from_slice(&s.recv[s.recv_pos..s.recv_pos + n]);
            s.recv_pos += n;
            Ok(n)
        }
        pub fn close(_fd: usize) -> Result<(), SocketError> {
            STATE.lock().unwrap().closes += 1;
            Ok(())
        }
        pub fn tcp_id(_fd: usize) -> Option<usize> {
            None
        }
        pub fn reset() {
            *STATE.lock().unwrap() = State {
                recv: Vec::new(),
                recv_pos: 0,
                scripts: std::collections::VecDeque::new(),
                sent: Vec::new(),
                next_fd: 3,
                connects: Vec::new(),
                closes: 0,
                fail_connect: false,
                fail_send: false,
                fail_recv: false,
                send_cap: None,
            };
        }
        pub fn queue_recv(data: &[u8]) {
            STATE.lock().unwrap().scripts.push_back(data.to_vec());
        }
        pub fn sent() -> Vec<u8> {
            STATE.lock().unwrap().sent.clone()
        }
        pub fn connects() -> Vec<(Ipv4Address, u16)> {
            STATE.lock().unwrap().connects.clone()
        }
        pub fn closes() -> u32 {
            STATE.lock().unwrap().closes
        }
        pub fn set_fail_connect(v: bool) {
            STATE.lock().unwrap().fail_connect = v;
        }
        pub fn set_fail_send(v: bool) {
            STATE.lock().unwrap().fail_send = v;
        }
        pub fn set_fail_recv(v: bool) {
            STATE.lock().unwrap().fail_recv = v;
        }
        pub fn set_send_cap(v: Option<usize>) {
            STATE.lock().unwrap().send_cap = v;
        }
    }
    pub mod dns {
        use super::Ipv4Address;
        use std::sync::Mutex;
        static MAP: Mutex<Vec<(String, Ipv4Address)>> = Mutex::new(Vec::new());
        static QUERIES: Mutex<Vec<String>> = Mutex::new(Vec::new());
        pub fn resolve(host: &str) -> Option<Ipv4Address> {
            QUERIES.lock().unwrap().push(host.to_string());
            MAP.lock()
                .unwrap()
                .iter()
                .find(|(h, _)| h == host)
                .map(|(_, ip)| *ip)
        }
        pub fn reset() {
            MAP.lock().unwrap().clear();
            QUERIES.lock().unwrap().clear();
        }
        pub fn set(host: &str, ip: Ipv4Address) {
            MAP.lock().unwrap().push((host.to_string(), ip));
        }
        pub fn queries() -> Vec<String> {
            QUERIES.lock().unwrap().clone()
        }
    }
}

pub mod tls {
    use crate::net::Ipv4Address;
    use std::sync::Mutex;
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct TlsError;
    struct State {
        recv: Vec<u8>,
        recv_pos: usize,
        sent: Vec<u8>,
        fail_connect: bool,
        fail_read: bool,
        connects: Vec<(String, Ipv4Address, u16)>,
        closes: u32,
    }
    static STATE: Mutex<State> = Mutex::new(State {
        recv: Vec::new(),
        recv_pos: 0,
        sent: Vec::new(),
        fail_connect: false,
        fail_read: false,
        connects: Vec::new(),
        closes: 0,
    });
    pub struct TlsStream;
    impl TlsStream {
        pub fn connect(server_name: &str, ip: Ipv4Address, port: u16) -> Result<Self, TlsError> {
            let mut s = STATE.lock().unwrap();
            s.connects.push((server_name.to_string(), ip, port));
            if s.fail_connect {
                Err(TlsError)
            } else {
                Ok(TlsStream)
            }
        }
        pub fn write_all(&mut self, data: &[u8]) -> Result<(), TlsError> {
            STATE.lock().unwrap().sent.extend_from_slice(data);
            Ok(())
        }
        pub fn read(&mut self, buf: &mut [u8]) -> Result<usize, TlsError> {
            let mut s = STATE.lock().unwrap();
            if s.recv_pos >= s.recv.len() && s.fail_read {
                return Err(TlsError);
            }
            let n = buf.len().min(s.recv.len() - s.recv_pos);
            buf[..n].copy_from_slice(&s.recv[s.recv_pos..s.recv_pos + n]);
            s.recv_pos += n;
            Ok(n)
        }
        pub fn try_read(&mut self, buf: &mut [u8]) -> Result<usize, TlsError> {
            self.read(buf)
        }
        pub fn close(&mut self) {
            STATE.lock().unwrap().closes += 1;
        }
    }
    pub fn reset() {
        *STATE.lock().unwrap() = State {
            recv: Vec::new(),
            recv_pos: 0,
            sent: Vec::new(),
            fail_connect: false,
            fail_read: false,
            connects: Vec::new(),
            closes: 0,
        };
    }
    pub fn queue_recv(data: &[u8]) {
        STATE.lock().unwrap().recv.extend_from_slice(data);
    }
    pub fn sent() -> Vec<u8> {
        STATE.lock().unwrap().sent.clone()
    }
    pub fn connects() -> Vec<(String, Ipv4Address, u16)> {
        STATE.lock().unwrap().connects.clone()
    }
    pub fn closes() -> u32 {
        STATE.lock().unwrap().closes
    }
    pub fn set_fail_connect(v: bool) {
        STATE.lock().unwrap().fail_connect = v;
    }
    pub fn set_fail_read(v: bool) {
        STATE.lock().unwrap().fail_read = v;
    }
}

pub mod platform {
    pub mod permissions {
        use std::sync::Mutex;
        #[derive(Debug, Clone)]
        pub struct Principal {
            pub app_id: String,
        }
        impl Principal {
            pub fn storage_partition(&self) -> String {
                format!("app:{}", self.app_id)
            }
        }
        struct State {
            resolved_ok: bool,
            resolved_checks: usize,
        }
        static STATE: Mutex<State> = Mutex::new(State {
            resolved_ok: true,
            resolved_checks: 0,
        });
        pub fn check_network(
            _p: &Principal,
            _url: &str,
            _user_navigation: bool,
        ) -> Result<(), String> {
            Ok(())
        }
        pub fn record_network(_p: &Principal, _host: &str, _n: u64) -> Result<(), String> {
            Ok(())
        }
        pub fn check_resolved_ip(
            _p: &Principal,
            _host: &str,
            _ip: [u8; 4],
            _user_navigation: bool,
        ) -> Result<(), String> {
            let mut s = STATE.lock().unwrap();
            s.resolved_checks += 1;
            if s.resolved_ok {
                Ok(())
            } else {
                Err("private".to_string())
            }
        }
        pub fn record_network_bytes(_p: &Principal, _n: u64) {}
        pub fn with_system_broker<R>(f: impl FnOnce() -> R) -> R {
            f()
        }
        pub fn reset() {
            *STATE.lock().unwrap() = State {
                resolved_ok: true,
                resolved_checks: 0,
            };
        }
        pub fn set_resolved_ok(v: bool) {
            STATE.lock().unwrap().resolved_ok = v;
        }
        pub fn resolved_checks() -> usize {
            STATE.lock().unwrap().resolved_checks
        }
    }
}

pub mod browser {
    pub mod image {
        use std::sync::Mutex;
        static GUNZIP: Mutex<Option<Result<Vec<u8>, &'static str>>> = Mutex::new(None);
        pub fn gunzip(_data: &[u8], _cap: usize) -> Result<Vec<u8>, &'static str> {
            GUNZIP
                .lock()
                .unwrap()
                .clone()
                .unwrap_or_else(|| Err("stub"))
        }
        pub fn http_deflate(_data: &[u8], _cap: usize) -> Result<Vec<u8>, &'static str> {
            Err("stub")
        }
        pub fn set_gunzip(v: Result<Vec<u8>, &'static str>) {
            *GUNZIP.lock().unwrap() = Some(v);
        }
        pub fn reset() {
            *GUNZIP.lock().unwrap() = None;
        }
    }
}

pub mod drivers {
    pub mod timer {
        pub fn wall_clock_unix() -> Option<u64> {
            Some(1_800_000_000)
        }
        pub fn elapsed_ms() -> u64 {
            0
        }
    }
}
pub mod fs {
    pub mod boot_disk {
        pub fn read_file(_path: &str) -> Option<Vec<u8>> {
            None
        }
        pub fn write_file(_path: &str, _data: &[u8]) -> bool {
            true
        }
    }
}
pub mod crypto {
    pub mod rng {
        pub fn fill_bytes(buf: &mut [u8]) {
            for (i, b) in buf.iter_mut().enumerate() {
                *b = (i as u8).wrapping_mul(37).wrapping_add(11);
            }
        }
        pub fn random_u64() -> u64 {
            0x1234_5678_9abc_def0
        }
    }
    pub mod sha1 {
        pub fn hash(_data: &[u8]) -> [u8; 20] {
            [0x42; 20]
        }
    }
}

#[path = "../kernel/src/common/net/http/mod.rs"]
pub mod http;

use http::*;
static mut PASS: u32 = 0;
static mut FAIL: u32 = 0;
macro_rules! check {
    ($n:expr, $c:expr) => {
        if $c {
            unsafe { PASS += 1 }
        } else {
            unsafe { FAIL += 1 }
            std::println!("FAIL {}", $n);
        }
    };
}
fn reset_all() {
    net::socket::reset();
    net::dns::reset();
    tls::reset();
    platform::permissions::reset();
    browser::image::reset();
}
fn main() {
    // Scheme downgrade closed.
    check!("ftp with port rejected", Url::parse("ftp://h:21/p").is_err());
    check!("uppercase https is https",
        Url::parse("HTTPS://EXAMPLE.COM/p").map(|u| (u.is_https(), u.port, u.host))
            == Ok((true, 443, "example.com".to_string())));
    check!("userinfo rejected", Url::parse("http://user@h/p").is_err());
    check!("empty host rejected", Url::parse("http:///p").is_err());
    check!("port zero rejected", Url::parse("http://h:0/p").is_err());
    check!("fragment stripped",
        Url::parse("http://h/p#frag").map(|u| u.path) == Ok("/p".to_string()));
    check!("query only url",
        Url::parse("http://h?q=1").map(|u| (u.host, u.path, u.query))
            == Ok(("h".to_string(), "/".to_string(), "q=1".to_string())));
    check!("ipv6 literal",
        Url::parse("http://[::1]:8080/p").map(|u| format!("{}", u))
            == Ok("http://[::1]:8080/p".to_string()));
    for (p, ok) in [(0u32, false), (1, true), (32768, true), (65535, true), (65536, false)] {
        check!("port boundary", Url::parse(&format!("http://h:{}/", p)).is_ok() == ok);
    }
    // Seeded random ports/statuses/chunked bodies.
    let mut seed = 0x32_2026_1221u64;
    let mut rnd = move || {
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        seed
    };
    for _ in 0..3 {
        let p = 1 + rnd() % 65535;
        check!("port random", Url::parse(&format!("http://h:{}/", p))
            .map(|u| u.port as u64) == Ok(p));
        let code = 200 + rnd() % 400;
        let wire = format!("HTTP/1.1 {} R\r\nContent-Length: 0\r\n\r\n", code);
        check!("status random", Response::parse(wire.as_bytes())
            .map(|(r, _)| r.status as u64) == Ok(code));
    }

    // Request serialisation hardening.
    let mut req = Request::get("http://example.com/").unwrap();
    req.header("Host", "evil.example");
    req.header("X-Inject", "v\r\nInjected: 1");
    req.headers.insert("Content-Length".into(), "999".into());
    let bytes = String::from_utf8(req.to_bytes()).unwrap();
    check!("single host, no injection", bytes.matches("Host:").count() == 1
        && !bytes.contains("Injected") && !bytes.contains("999"));
    let req = Request::post("https://example.com/s", Vec::new()).unwrap();
    check!("empty post CL zero",
        String::from_utf8(req.to_bytes()).unwrap().contains("Content-Length: 0\r\n"));
    let req = Request::get("https://example.com:80/p").unwrap();
    check!("host port scheme-aware",
        String::from_utf8(req.to_bytes()).unwrap().contains("Host: example.com:80\r\n"));

    // Response parsing hardening.
    check!("huge CL no overflow",
        Response::parse(b"HTTP/1.1 200 OK\r\nContent-Length: 18446744073709551615\r\n\r\nx").is_err());
    check!("huge chunk no overflow",
        Response::parse(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\nffffffffffffffff\r\nx").is_err());
    check!("truncated CL error",
        Response::parse(b"HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\nshort").is_err());
    check!("zero headers ok",
        Response::parse(b"HTTP/1.1 204 No Content\r\n\r\n").map(|(r, _)| r.status) == Ok(204));
    check!("no reason phrase ok",
        Response::parse(b"HTTP/1.1 200\r\n\r\n").map(|(r, _)| r.status) == Ok(200));
    check!("status 600 rejected", Response::parse(b"HTTP/1.1 600 X\r\n\r\n").is_err());
    check!("status 599 ok",
        Response::parse(b"HTTP/1.1 599 X\r\nContent-Length: 0\r\n\r\n").is_ok());
    check!("malformed header rejected",
        Response::parse(b"HTTP/1.1 200 OK\r\nBadLine\r\n\r\nx").is_err());
    check!("differing duplicate CL rejected",
        Response::parse(b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nContent-Length: 2\r\n\r\nhello").is_err());
    check!("agreeing duplicate CL ok",
        Response::parse(b"HTTP/1.1 200 OK\r\nContent-Length: 5, 5\r\n\r\nhello")
            .map(|(r, _)| r.body) == Ok(b"hello".to_vec()));
    let wire = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\nX-T: t\r\n\r\nNEXT";
    check!("chunked wire consumed",
        Response::parse(wire).map(|(r, u)| (r.body, u))
            == Ok((b"hello".to_vec(), wire.len() - 4)));
    check!("chunked truncated rejected",
        Response::parse(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n").is_err());
    check!("100 continue skipped",
        Response::parse(b"HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nhi")
            .map(|(r, _)| (r.status, r.body)) == Ok((200, b"hi".to_vec())));
    for (n, ok) in [(256usize, true), (257, false)] {
        let mut wire = String::from("HTTP/1.1 200 OK\r\n");
        for i in 0..n {
            wire.push_str(&format!("X-H{}: v\r\n", i));
        }
        wire.push_str("\r\n");
        check!("header count boundary", Response::parse(wire.as_bytes()).is_ok() == ok);
    }

    // HTTPS resolved-IP check (was skipped).
    reset_all();
    net::dns::set("example.com", net::Ipv4Address::new([10, 0, 0, 5]));
    platform::permissions::set_resolved_ok(false);
    tls::queue_recv(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok");
    let mut req = Request::get("https://example.com/").unwrap();
    req.principal = Some(platform::permissions::Principal { app_id: "app1".into() });
    check!("https private ip blocked", Client::new().request(&req).is_err()
        && platform::permissions::resolved_checks() == 1
        && tls::connects().is_empty());
    reset_all();
    net::dns::set("example.com", net::Ipv4Address::new([10, 0, 0, 5]));
    platform::permissions::set_resolved_ok(false);
    let mut req = Request::get("http://example.com/").unwrap();
    req.principal = Some(platform::permissions::Principal { app_id: "app1".into() });
    check!("http private ip blocked", Client::new().request(&req).is_err()
        && net::socket::connects().is_empty());

    // Partial send looped; errors close the socket; recv
    // error is not EOF.
    reset_all();
    net::dns::set("example.com", net::Ipv4Address::new([1, 2, 3, 4]));
    net::socket::set_send_cap(Some(4));
    net::socket::queue_recv(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n");
    let resp = Client::new().get("http://example.com/").unwrap();
    check!("partial send looped", resp.status == 200
        && net::socket::sent().ends_with(b"\r\n\r\n")
        && net::socket::sent().len() > 100);
    reset_all();
    net::dns::set("example.com", net::Ipv4Address::new([1, 2, 3, 4]));
    net::socket::set_fail_connect(true);
    check!("connect error closes", Client::new().get("http://example.com/").is_err()
        && net::socket::closes() == 1);
    reset_all();
    net::dns::set("example.com", net::Ipv4Address::new([1, 2, 3, 4]));
    net::socket::queue_recv(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nhi");
    net::socket::set_fail_recv(true);
    check!("recv error not eof", Client::new().get("http://example.com/").is_err()
        && net::socket::closes() == 1);
    reset_all();
    net::dns::set("example.com", net::Ipv4Address::new([1, 2, 3, 4]));
    tls::queue_recv(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nhi");
    tls::set_fail_read(true);
    check!("tls read error not eof",
        Client::new().get("https://example.com/").err() == Some(HttpError::TlsError)
            && tls::closes() == 1);

    // Redirect method conversion + auth stripping.
    for (code, converts) in [(301u16, true), (302, true), (303, true), (307, false)] {
        reset_all();
        net::dns::set("example.com", net::Ipv4Address::new([1, 2, 3, 4]));
        net::socket::queue_recv(format!(
            "HTTP/1.1 {} R\r\nLocation: /done\r\nContent-Length: 0\r\n\r\n", code).as_bytes());
        net::socket::queue_recv(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n");
        let req = Request::post("http://example.com/submit", b"data".to_vec()).unwrap();
        Client::new().request(&req).unwrap();
        let sent = String::from_utf8(net::socket::sent()).unwrap();
        check!("redirect conversion", sent.contains("GET /done HTTP/1.1") == converts
            && sent.matches("data").count() == if converts { 1 } else { 2 });
    }
    reset_all();
    net::dns::set("example.com", net::Ipv4Address::new([1, 2, 3, 4]));
    tls::queue_recv(b"HTTP/1.1 302 Found\r\nLocation: http://example.com/plain\r\nContent-Length: 0\r\n\r\n");
    net::socket::queue_recv(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n");
    let mut req = Request::get("https://example.com/start").unwrap();
    req.header("Authorization", "Basic secret");
    Client::new().request(&req).unwrap();
    check!("auth stripped on downgrade",
        !String::from_utf8(net::socket::sent()).unwrap().contains("Authorization")
            && String::from_utf8(tls::sent()).unwrap().contains("Authorization: Basic secret"));

    // Client configurability + clamp.
    let mut client = Client::new();
    check!("client defaults", client.follow_redirects() && client.max_redirects() == 10);
    client.set_max_redirects(u32::MAX);
    check!("max redirects clamped", client.max_redirects() == 100);
    client.set_follow_redirects(false);
    reset_all();
    net::dns::set("example.com", net::Ipv4Address::new([1, 2, 3, 4]));
    net::socket::queue_recv(b"HTTP/1.1 302 Found\r\nLocation: /x\r\nContent-Length: 0\r\n\r\n");
    check!("follow off", client.get("http://example.com/").map(|r| r.status) == Ok(302));

    // Real cookie jar round-trip through the client.
    reset_all();
    net::dns::set("cookies.example", net::Ipv4Address::new([1, 2, 3, 4]));
    net::socket::queue_recv(
        b"HTTP/1.1 200 OK\r\nSet-Cookie: sess=abc; Path=/\r\nContent-Length: 0\r\n\r\n");
    Client::new().get("http://cookies.example/").unwrap();
    net::socket::queue_recv(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n");
    Client::new().get("http://cookies.example/again").unwrap();
    check!("cookie jar roundtrip",
        String::from_utf8(net::socket::sent()).unwrap().contains("Cookie: sess=abc"));

    std::println!("PASS {} FAIL {}", unsafe { PASS }, unsafe { FAIL });
    if unsafe { FAIL } > 0 {
        std::process::exit(1);
    }
}
