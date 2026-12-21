//! Host regression tests for the Rattle round 26 bug
//! merge-back:
//!   1. net-dhcp: zero-length message-type option (53,0)
//!      panicked at buffer end / smuggled an OFFER or ACK
//!      from the following byte; lease-end/renew times
//!      overflowed near u64::MAX (saturating now).
//!   2. net-socket: print_sockets copied the 15-byte
//!      Ipv4Address::format() into a 16-byte buffer
//!      (copy_from_slice panic, both address sites);
//!      stream connect leaked the TCP connection on
//!      timeout/closed and on socket-vanished lookup.
//!   3. vault: write_sector/read_sector panicked on a
//!      truncated image or inflated sector_count;
//!      format_with_salt could produce images open()
//!      refuses (iterations 0 or >10M, sector_count
//!      >1M) — clamped to open's caps now.
//!   4. brotli: dictionary_word slice-panicked on a
//!      short/empty dictionary, appended before the
//!      meta-block limit check, and a zero-length word
//!      under single-symbol codes spun forever
//!      (step bound now).
//!   5. ext2: 2048/4096-byte devices could never mount
//!      (superblock at byte 1024 is not device-aligned;
//!      read_bytes aligns down now), rev_level > 1 was
//!      accepted, directory size / read_dir entries
//!      were uncapped (blocks_count blocks /
//!      1,048,576 entries now).
//!
//! The real kernel modules are included with host stubs
//! for their edges (timer, TCP/UDP, crypto, dictionary,
//! block device), like tests/rattle_round24_host_test.rs
//! but including the modules under test directly.
//!   rustc -O -C overflow-checks=on --edition 2021 \
//!     tests/rattle_round26_host_test.rs -o /tmp/r26_test
//!   /tmp/r26_test
//!
//! Boundary method (Jeff): limit-1/limit/limit+1, ~3
//! seeded-random values in the good range, 2 above, 2
//! below, storage-type boundaries and halfway points.
//! Checks run under catch_unwind so one panic does not
//! hide the rest (pre-fix evidence run).

extern crate alloc;
extern crate self as spin;
extern crate self as lazy_static;
pub use spin_stub::Mutex;

#[macro_export]
macro_rules! println {
    ($($t:tt)*) => { std::println!($($t)*) };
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

#[macro_export]
macro_rules! lazy_static {
    ($(static ref $name:ident : $ty:ty = $expr:expr;)*) => {
        $(static $name: $crate::Lazy<$ty> =
            $crate::Lazy::new(|| $expr);)*
    };
}

mod spin_stub {
    pub struct Mutex<T>(std::sync::Mutex<T>);
    impl<T> Mutex<T> {
        pub const fn new(v: T) -> Self {
            Self(std::sync::Mutex::new(v))
        }
        pub fn lock(&self) -> std::sync::MutexGuard<'_, T> {
            // Recover from poisoning so a panicking check
            // does not cascade into every later check.
            self.0.lock().unwrap_or_else(|e| e.into_inner())
        }
    }
}

// ---- host edge stubs ----
pub mod drivers {
    pub mod timer {
        use std::sync::atomic::{AtomicU64, Ordering};
        static NOW: AtomicU64 = AtomicU64::new(0);
        pub fn set_now(ms: u64) {
            NOW.store(ms, Ordering::SeqCst);
        }
        pub fn elapsed_ms() -> u64 {
            NOW.load(Ordering::SeqCst)
        }
        pub fn sleep_ms(ms: u64) {
            NOW.fetch_add(ms, Ordering::SeqCst);
        }
    }
}

pub mod crypto {
    pub mod rng {
        pub fn random_u64() -> u64 {
            0x1122_3344_5566_7788
        }
        pub fn fill_bytes(buf: &mut [u8]) {
            for (i, b) in buf.iter_mut().enumerate() {
                *b = 0xA5 ^ (i as u8);
            }
        }
    }
    fn mix(seed: u64, parts: &[&[u8]]) -> u64 {
        // Cheap deterministic stub hash (10M-iteration
        // PBKDF2 cases run through here).
        let mut h = seed ^ 0xcbf2_9ce4_8422_2325;
        for part in parts {
            for &b in *part {
                h = (h ^ b as u64).wrapping_mul(0x0000_0100_0000_01b3);
            }
        }
        h ^ (h >> 29)
    }
    pub mod sha256 {
        pub fn hmac(key: &[u8], data: &[u8]) -> [u8; 32] {
            let mut out = [0u8; 32];
            for i in 0..4 {
                let h = super::mix(0x1000 + i as u64, &[key, data]);
                out[i * 8..i * 8 + 8]
                    .copy_from_slice(&h.to_le_bytes());
            }
            out
        }
    }
    pub mod chacha20 {
        pub struct ChaCha20Poly1305;
        fn stream(key: &[u8; 32], nonce: &[u8; 12], data: &mut [u8]) {
            for (i, b) in data.iter_mut().enumerate() {
                let h = super::mix(i as u64, &[&key[..], &nonce[..]]);
                *b ^= (h >> ((i % 8) * 8)) as u8;
            }
        }
        fn tag(
            key: &[u8; 32],
            nonce: &[u8; 12],
            aad: &[u8],
            cipher: &[u8],
        ) -> [u8; 16] {
            let mut out = [0u8; 16];
            for i in 0..2 {
                let h = super::mix(
                    0x2000 + i as u64,
                    &[&key[..], &nonce[..], aad, cipher],
                );
                out[i * 8..i * 8 + 8]
                    .copy_from_slice(&h.to_le_bytes());
            }
            out
        }
        impl ChaCha20Poly1305 {
            pub fn encrypt_in_place(
                key: &[u8; 32],
                nonce: &[u8; 12],
                aad: &[u8],
                data: &mut [u8],
            ) -> [u8; 16] {
                stream(key, nonce, data);
                tag(key, nonce, aad, data)
            }
            pub fn decrypt_in_place(
                key: &[u8; 32],
                nonce: &[u8; 12],
                aad: &[u8],
                data: &mut [u8],
                expected: &[u8; 16],
            ) -> bool {
                if &tag(key, nonce, aad, data) != expected {
                    return false;
                }
                stream(key, nonce, data);
                true
            }
        }
    }
}

pub mod fs {
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct Permissions {
        pub owner_read: bool,
        pub owner_write: bool,
        pub owner_execute: bool,
        pub group_read: bool,
        pub group_write: bool,
        pub group_execute: bool,
        pub other_read: bool,
        pub other_write: bool,
        pub other_execute: bool,
    }
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum FileType {
        Regular,
        Directory,
        CharDevice,
        BlockDevice,
        Fifo,
        Symlink,
        Socket,
        Unknown,
    }
    #[derive(Debug, Clone)]
    pub struct Metadata {
        pub file_type: FileType,
        pub size: u64,
        pub permissions: Permissions,
        pub created: u64,
        pub modified: u64,
        pub accessed: u64,
        pub uid: u32,
        pub gid: u32,
        pub nlink: u32,
        pub block_size: u32,
        pub blocks: u64,
    }
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum FsError {
        PermissionDenied,
        NotFound,
        AlreadyExists,
        NotDirectory,
        IsDirectory,
        InvalidArgument,
        IoError,
        ReadOnly,
        InvalidFilesystem,
    }
    pub type FsResult<T> = Result<T, FsError>;
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct INode(u64);
    impl INode {
        pub const fn new(num: u64) -> Self {
            Self(num)
        }
        pub fn as_u64(self) -> u64 {
            self.0
        }
    }
    pub trait FileSystem: Send + Sync {
        fn name(&self) -> &str;
        fn root(&self) -> INode;
        fn read_metadata(&self, inode: INode) -> FsResult<Metadata>;
        fn write_metadata(
            &self,
            inode: INode,
            metadata: &Metadata,
        ) -> FsResult<()>;
        fn read(
            &self,
            inode: INode,
            offset: u64,
            buf: &mut [u8],
        ) -> FsResult<usize>;
        fn write(
            &self,
            inode: INode,
            offset: u64,
            buf: &[u8],
        ) -> FsResult<usize>;
        fn lookup(&self, parent: INode, name: &str) -> FsResult<INode>;
        fn create(
            &self,
            parent: INode,
            name: &str,
            file_type: FileType,
        ) -> FsResult<INode>;
        fn remove(&self, parent: INode, name: &str) -> FsResult<()>;
        fn read_dir(
            &self,
            inode: INode,
        ) -> FsResult<Vec<(String, INode)>>;
    }
}

pub mod storage {
    #[derive(Debug)]
    pub enum StorageError {
        IoError,
    }
    pub trait BlockDevice: Send + Sync {
        fn name(&self) -> &str;
        fn block_size(&self) -> usize;
        fn block_count(&self) -> u64;
        fn read_blocks(
            &self,
            start: u64,
            count: usize,
            buf: &mut [u8],
        ) -> Result<(), StorageError>;
        fn write_blocks(
            &self,
            start: u64,
            count: usize,
            buf: &[u8],
        ) -> Result<(), StorageError>;
        fn flush(&self) -> Result<(), StorageError>;
    }
}

pub mod net {
    use std::sync::atomic::{AtomicUsize, Ordering};

    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
    pub struct Ipv4Address([u8; 4]);
    impl Ipv4Address {
        pub const fn new(bytes: [u8; 4]) -> Self {
            Self(bytes)
        }
        pub const fn from_octets(a: u8, b: u8, c: u8, d: u8) -> Self {
            Self([a, b, c, d])
        }
        pub const fn unspecified() -> Self {
            Self([0, 0, 0, 0])
        }
        pub fn as_bytes(&self) -> &[u8; 4] {
            &self.0
        }
        /// Exact copy of the kernel format(): 15 bytes,
        /// zero-padded — the length print_sockets got wrong.
        pub fn format(&self) -> [u8; 15] {
            let mut buf = [0u8; 15];
            let mut pos = 0;
            for i in 0..4 {
                let num = self.0[i];
                if num >= 100 {
                    buf[pos] = b'0' + num / 100;
                    pos += 1;
                }
                if num >= 10 {
                    buf[pos] = b'0' + (num % 100) / 10;
                    pos += 1;
                }
                buf[pos] = b'0' + num % 10;
                pos += 1;
                if i < 3 {
                    buf[pos] = b'.';
                    pos += 1;
                }
            }
            buf
        }
    }

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct MacAddress([u8; 6]);
    impl MacAddress {
        pub const fn new(bytes: [u8; 6]) -> Self {
            Self(bytes)
        }
        pub fn as_bytes(&self) -> &[u8; 6] {
            &self.0
        }
    }
    pub const OUR_MAC: [u8; 6] = [0x52, 0x54, 0x00, 0x12, 0x34, 0x56];

    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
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
    pub enum NetError {
        NoDevice,
        PacketTooLarge,
    }

    pub struct NetworkConfig {
        pub ip: Ipv4Address,
        pub netmask: Ipv4Address,
        pub gateway: Ipv4Address,
        pub dns: Ipv4Address,
        pub dns2: Ipv4Address,
    }
    pub static CONFIG_COUNT: AtomicUsize = AtomicUsize::new(0);
    pub fn set_config(_config: NetworkConfig) {
        CONFIG_COUNT.fetch_add(1, Ordering::SeqCst);
    }
    pub fn default_mac() -> Option<MacAddress> {
        Some(MacAddress::new(OUR_MAC))
    }
    pub fn default_interface() -> Option<usize> {
        Some(0)
    }
    pub static SENT_TYPES: std::sync::Mutex<Vec<u8>> =
        std::sync::Mutex::new(Vec::new());
    pub fn clear_sent() {
        SENT_TYPES.lock().unwrap().clear();
    }
    pub fn sent_types() -> Vec<u8> {
        SENT_TYPES.lock().unwrap().clone()
    }
    pub fn send_packet(
        _iface: usize,
        data: &[u8],
    ) -> Result<usize, NetError> {
        // DHCP message type: frame 42 + BOOTP 240 + opt 53,1,T
        if data.len() > 42 + 243 {
            SENT_TYPES.lock().unwrap().push(data[42 + 242]);
        }
        Ok(data.len())
    }
    pub static INJECT: std::sync::Mutex<std::collections::VecDeque<Vec<u8>>> =
        std::sync::Mutex::new(std::collections::VecDeque::new());
    pub fn queue_inject(packet: Vec<u8>) {
        INJECT.lock().unwrap().push_back(packet);
    }
    /// Vanish hook: poll() closes this fd (socket removed
    /// during a connect wait) when set.
    pub static VANISH_FD: AtomicUsize = AtomicUsize::new(usize::MAX);
    pub fn poll() -> usize {
        let fd = VANISH_FD.swap(usize::MAX, Ordering::SeqCst);
        if fd != usize::MAX {
            let _ = socket::close(fd);
        }
        let packet = INJECT.lock().unwrap().pop_front();
        if let Some(packet) = packet {
            dhcp::process_dhcp_packet(&packet);
            return 1;
        }
        0
    }

    pub mod tcp {
        use super::{Ipv4Address, Port};
        use std::sync::atomic::{AtomicUsize, AtomicU8, Ordering};
        #[derive(Debug, Clone, Copy, PartialEq, Eq)]
        pub enum TcpState {
            Closed,
            Listen,
            SynSent,
            Established,
            CloseWait,
            LastAck,
            TimeWait,
        }
        #[derive(Debug, Clone, Copy, PartialEq, Eq)]
        pub struct ConnectionId {
            pub local_addr: Ipv4Address,
            pub local_port: Port,
            pub remote_addr: Ipv4Address,
            pub remote_port: Port,
        }
        /// 0 Closed, 1 TimeWait, 2 SynSent forever
        /// (timeout), 3 SynSent then Established (vanish
        /// test), 4 Established.
        pub static MODE: AtomicU8 = AtomicU8::new(4);
        pub static STATE_CALLS: AtomicUsize = AtomicUsize::new(0);
        pub static CLOSE_COUNT: AtomicUsize = AtomicUsize::new(0);
        pub fn set_mode(mode: u8) {
            MODE.store(mode, Ordering::SeqCst);
            STATE_CALLS.store(0, Ordering::SeqCst);
        }
        pub fn close_count() -> usize {
            CLOSE_COUNT.load(Ordering::SeqCst)
        }
        pub fn connect(
            remote_addr: Ipv4Address,
            remote_port: Port,
        ) -> Result<ConnectionId, ()> {
            Ok(ConnectionId {
                local_addr: Ipv4Address::from_octets(10, 0, 0, 5),
                local_port: Port::new(40000),
                remote_addr,
                remote_port,
            })
        }
        pub fn state(_id: ConnectionId) -> Option<TcpState> {
            let call = STATE_CALLS.fetch_add(1, Ordering::SeqCst);
            Some(match MODE.load(Ordering::SeqCst) {
                0 => TcpState::Closed,
                1 => TcpState::TimeWait,
                2 => TcpState::SynSent,
                3 => {
                    if call == 0 {
                        TcpState::SynSent
                    } else {
                        TcpState::Established
                    }
                }
                _ => TcpState::Established,
            })
        }
        pub fn close(_id: ConnectionId) -> Result<(), ()> {
            CLOSE_COUNT.fetch_add(1, Ordering::SeqCst);
            Ok(())
        }
        pub fn send(_id: ConnectionId, data: &[u8]) -> Result<usize, ()> {
            Ok(data.len())
        }
        pub fn receive(
            _id: ConnectionId,
            _buf: &mut [u8],
        ) -> Result<usize, ()> {
            Ok(0)
        }
        pub fn listen(_port: Port) -> Result<(), ()> {
            Ok(())
        }
        pub fn accept(_port: Port) -> Option<ConnectionId> {
            None
        }
    }

    pub mod udp {
        use super::{Ipv4Address, Port};
        pub fn bind(_port: Port) -> Result<(), ()> {
            Ok(())
        }
        pub fn send_to(
            _local: Port,
            _addr: Ipv4Address,
            _port: Port,
            data: &[u8],
        ) -> Result<usize, ()> {
            Ok(data.len())
        }
        pub fn receive_from(
            _local: Port,
            _buf: &mut [u8],
        ) -> Option<(Ipv4Address, Port, usize)> {
            None
        }
        pub fn close(_port: Port) {}
    }

    pub use crate::dhcp;
    pub use crate::socket;
    pub mod http {
        pub use crate::brotli;
        pub use crate::brotli_dict;
    }
}

// Kernel modules included at crate root (their `super::`
// edges land here: dhcp -> set_config, brotli ->
// brotli_dict); re-exported under net:: above.
pub fn set_config(config: net::NetworkConfig) {
    net::set_config(config);
}
    pub mod brotli_dict {
        use std::ops::Range;
        use std::sync::atomic::{AtomicUsize, Ordering};
        /// Controllable-length dictionary: slicing past
        /// the set length panics exactly like the real
        /// empty/short dictionary did.
        pub struct Dict;
        static LEN: AtomicUsize = AtomicUsize::new(0);
        static BUF: [u8; 262_144] = [b'a'; 262_144];
        pub static DICTIONARY: Dict = Dict;
        pub fn set_dict_len(n: usize) {
            LEN.store(n, Ordering::SeqCst);
        }
        impl Dict {
            pub fn len(&self) -> usize {
                LEN.load(Ordering::SeqCst)
            }
            pub fn is_empty(&self) -> bool {
                self.len() == 0
            }
        }
        impl std::ops::Index<Range<usize>> for Dict {
            type Output = [u8];
            fn index(&self, range: Range<usize>) -> &[u8] {
                &BUF[..self.len()][range]
            }
        }
        /// 0: omit-last-9 (zero-length word for
        /// length <= 9); 1: identity; 2: pre+word+suf.
        pub static TRANSFORMS: &[(&[u8], u8, &[u8])] = &[
            (b"", 9, b""),
            (b"", 0, b""),
            (b"pre", 0, b"suf"),
        ];
    }
#[path = "../kernel/src/common/net/http/brotli.rs"]
pub mod brotli;
#[path = "../kernel/src/common/net/dhcp.rs"]
pub mod dhcp;
#[path = "../kernel/src/common/net/socket.rs"]
pub mod socket;

pub mod platform {
    pub use crate::vault;
}
#[path = "../kernel/src/common/platform/vault.rs"]
pub mod vault;

#[path = "../kernel/src/common/fs/ext2/mod.rs"]
pub mod ext2;

use net::http::brotli::brotli_decompress;
use net::{tcp, Ipv4Address, Port};
use platform::vault::Vault;

static mut PASS: u32 = 0;
static mut FAIL: u32 = 0;
macro_rules! check {
    ($name:expr, $cond:expr) => {{
        let r = std::panic::catch_unwind(
            std::panic::AssertUnwindSafe(|| $cond),
        );
        match r {
            Ok(true) => unsafe { PASS += 1 },
            Ok(false) => {
                unsafe { FAIL += 1 }
                std::println!("FAIL {}", $name);
            }
            Err(_) => {
                unsafe { FAIL += 1 }
                std::println!("FAIL (panic) {}", $name);
            }
        }
    }};
}

fn rng(seed: &mut u32) -> u32 {
    let mut s = *seed;
    s ^= s << 13;
    s ^= s >> 17;
    s ^= s << 5;
    *seed = s;
    s
}

// ---------- DHCP helpers ----------
const XID: u32 = 0x5566_7788; // rng stub low half
fn dhcp_packet(options: &[u8]) -> Vec<u8> {
    let mut p = vec![0u8; 240];
    p[0] = 2; // BOOTREPLY
    p[4..8].copy_from_slice(&XID.to_be_bytes());
    p[16..20].copy_from_slice(&[10, 0, 0, 5]); // yiaddr
    p[28..34].copy_from_slice(&net::OUR_MAC);
    p[236..240].copy_from_slice(&[0x63, 0x82, 0x53, 0x63]);
    p.extend_from_slice(options);
    p
}
fn ack_packet(lease_secs: u32) -> Vec<u8> {
    let mut opts = vec![53, 1, 5, 51, 4];
    opts.extend_from_slice(&lease_secs.to_be_bytes());
    opts.extend_from_slice(&[54, 4, 10, 0, 0, 1, 255]);
    dhcp_packet(&opts)
}

/// Drive start_dhcp with one injected reply; returns the
/// DHCP message types sent. An accepted OFFER produces a
/// REQUEST (3); a rejected one only DISCOVERs (1).
/// start_dhcp times out after 10s of stub time when no
/// ACK follows, leaving the state Requesting/Selecting.
fn offer_case(options: &[u8]) -> Vec<u8> {
    drivers::timer::set_now(0);
    net::clear_sent();
    net::queue_inject(dhcp_packet(options));
    let _ = dhcp::start_dhcp();
    net::sent_types()
}
/// Get to Requesting via a valid OFFER.
fn drive_requesting() {
    let sent = offer_case(&[53, 1, 2, 54, 4, 10, 0, 0, 1, 255]);
    assert!(sent.contains(&3), "valid offer must request");
    net::clear_sent();
}

fn dhcp_tests(seed: &mut u32) {
    std::println!("== dhcp ==");
    // Zero-length message-type option: smuggled types.
    check!("offer (53,0,2) rejected, no REQUEST",
        !offer_case(&[53, 0, 2, 255]).contains(&3));
    check!("offer (53,0) at end no panic, rejected",
        !offer_case(&[53, 0]).contains(&3));
    drive_requesting();
    dhcp::process_dhcp_packet(&dhcp_packet(&[53, 0, 5, 255]));
    check!("ack (53,0,5) rejected, not bound", !dhcp::is_bound());
    drive_requesting();
    check!("ack (53,0) at end no panic, not bound", {
        dhcp::process_dhcp_packet(&dhcp_packet(&[53, 0]));
        !dhcp::is_bound()
    });
    drive_requesting();
    dhcp::process_dhcp_packet(&dhcp_packet(&[53, 0, 6, 255]));
    drivers::timer::set_now(1_000_000);
    dhcp::process_dhcp_packet(&ack_packet(3600));
    check!("nak (53,0,6) not smuggled, valid ack then binds",
        dhcp::is_bound());
    // Length boundaries 0/1/2 for a real OFFER type byte.
    check!("offer len0 rejected",
        !offer_case(&[53, 0, 2, 255]).contains(&3));
    check!("offer len1 accepted",
        offer_case(&[53, 1, 2, 54, 4, 10, 0, 0, 1, 255]).contains(&3));
    check!("offer len2 accepted",
        offer_case(&[53, 2, 2, 0, 255]).contains(&3));
    check!("offer wrong type rejected",
        !offer_case(&[53, 1, 5, 255]).contains(&3));
    // Seeded random valid offers (random server/gateway).
    for _ in 0..3 {
        let mut opts = vec![53, 1, 2, 54, 4];
        opts.extend_from_slice(&rng(seed).to_be_bytes());
        opts.extend_from_slice(&[3, 4]);
        opts.extend_from_slice(&rng(seed).to_be_bytes());
        opts.push(255);
        check!("seeded valid offer", offer_case(&opts).contains(&3));
    }
    // Seeded random option garbage: never panic.
    for _ in 0..20 {
        let n = (rng(seed) % 40) as usize;
        let opts: Vec<u8> =
            (0..n).map(|_| (rng(seed) & 0xFF) as u8).collect();
        let _ = offer_case(&opts);
    }
    check!("seeded garbage options no panic", true);

    // Lease arithmetic: renew-at exact via tick boundary,
    // saturation near u64::MAX (pre-fix: overflow panic).
    let ack_at = |now: u64, lease: u32| -> bool {
        drive_requesting();
        drivers::timer::set_now(now);
        dhcp::process_dhcp_packet(&ack_packet(lease));
        dhcp::is_bound()
    };
    check!("lease 0 binds", ack_at(1_000_000, 0));
    check!("lease 1s binds", ack_at(1_000_000, 1));
    // Renew boundary: tick just before T1 keeps Bound and
    // sends nothing; tick at T1 renews (REQUEST, unbound).
    check!("renew exact boundary lease 2s", {
        let bound = ack_at(1_000_000, 2);
        net::clear_sent();
        drivers::timer::set_now(1_000_999);
        dhcp::tick();
        let quiet = dhcp::is_bound() && net::sent_types().is_empty();
        drivers::timer::set_now(1_001_000);
        dhcp::tick();
        bound && quiet && !dhcp::is_bound()
            && net::sent_types().contains(&3)
    });
    for _ in 0..3 {
        let lease = 2 + rng(seed) % 1_000_000;
        let t = 5_000_000u64;
        let bound = ack_at(t, lease);
        net::clear_sent();
        drivers::timer::set_now(t + lease as u64 * 500 - 1);
        dhcp::tick();
        let quiet = dhcp::is_bound() && net::sent_types().is_empty();
        drivers::timer::set_now(t + lease as u64 * 500);
        dhcp::tick();
        check!("seeded lease renew exact",
            bound && quiet && !dhcp::is_bound());
    }
    // Type extremes.
    check!("lease u32::MAX at 0 binds", ack_at(0, u32::MAX));
    check!("lease 1 at MAX-1000 binds, expires at MAX", {
        let bound = ack_at(u64::MAX - 1000, 1);
        drivers::timer::set_now(u64::MAX - 1);
        dhcp::tick();
        // renew-at = MAX-500 has passed: renewing, unbound
        let renewed = !dhcp::is_bound();
        bound && renewed
    });
    check!("lease 2 at MAX-1000 saturates, bound until MAX", {
        let bound = ack_at(u64::MAX - 1000, 2);
        drivers::timer::set_now(u64::MAX - 1);
        dhcp::tick();
        let still = dhcp::is_bound();
        drivers::timer::set_now(u64::MAX);
        dhcp::tick();
        bound && still && !dhcp::is_bound()
    });
    check!("lease u32::MAX at MAX-1000 saturates",
        ack_at(u64::MAX - 1000, u32::MAX));
    check!("lease u32::MAX at MAX saturates",
        ack_at(u64::MAX, u32::MAX));
    check!("lease u32::MAX at MAX/2 binds",
        ack_at(u64::MAX / 2, u32::MAX));
}

// ---------- socket helpers ----------
fn socket_tests(seed: &mut u32) {
    std::println!("== socket ==");
    drivers::timer::set_now(0);
    tcp::set_mode(4);
    // print_sockets local site: bound addr+port.
    let fd = socket::socket(
        socket::SocketDomain::Inet,
        socket::SocketType::Stream,
        socket::SocketProtocol::Tcp,
    )
    .unwrap();
    socket::bind(fd, Ipv4Address::from_octets(192, 168, 0, 1), Port::new(8080))
        .unwrap();
    check!("print_sockets local addr no panic", {
        socket::print_sockets();
        true
    });
    let _ = socket::close(fd);
    // Remote site too: established connect sets
    // remote_addr/remote_port.
    drivers::timer::set_now(0);
    tcp::set_mode(4);
    let fd2 = socket::socket(
        socket::SocketDomain::Inet,
        socket::SocketType::Stream,
        socket::SocketProtocol::Tcp,
    )
    .unwrap();
    socket::connect(fd2, Ipv4Address::from_octets(255, 255, 255, 255), Port::new(65535))
        .unwrap();
    check!("print_sockets remote addr no panic", {
        socket::print_sockets();
        true
    });
    // Octet digit boundaries + seeded random addresses.
    for octets in [
        [0, 0, 0, 0], [9, 10, 99, 100], [255, 254, 100, 9],
        [1, 2, 3, 4],
    ] {
        let f = socket::socket(
            socket::SocketDomain::Inet,
            socket::SocketType::Stream,
            socket::SocketProtocol::Tcp,
        )
        .unwrap();
        socket::bind(f, Ipv4Address::new(octets), Port::new(0)).unwrap();
        drivers::timer::set_now(0);
        tcp::set_mode(4);
        socket::connect(f, Ipv4Address::new(octets), Port::new(1)).unwrap();
        check!("print_sockets octet boundaries", {
            socket::print_sockets();
            true
        });
    }
    for _ in 0..3 {
        let octets = rng(seed).to_be_bytes();
        let f = socket::socket(
            socket::SocketDomain::Inet,
            socket::SocketType::Stream,
            socket::SocketProtocol::Tcp,
        )
        .unwrap();
        let port = (rng(seed) & 0xFFFF) as u16;
        socket::bind(f, Ipv4Address::new(octets), Port::new(port)).unwrap();
        drivers::timer::set_now(0);
        tcp::set_mode(4);
        socket::connect(f, Ipv4Address::new(octets), Port::new(port)).unwrap();
        check!("print_sockets seeded addr", {
            socket::print_sockets();
            true
        });
    }

    // Connect leak: every failure path closes the TCP conn.
    let connect_case = |mode: u8, vanish: bool| -> (bool, usize) {
        drivers::timer::set_now(0);
        tcp::set_mode(mode);
        let f = socket::socket(
            socket::SocketDomain::Inet,
            socket::SocketType::Stream,
            socket::SocketProtocol::Tcp,
        )
        .unwrap();
        if vanish {
            net::VANISH_FD.store(f, std::sync::atomic::Ordering::SeqCst);
        }
        let before = tcp::close_count();
        let r = socket::connect(
            f,
            Ipv4Address::from_octets(10, 0, 0, 9),
            Port::new(80),
        );
        (r.is_ok(), tcp::close_count() - before)
    };
    check!("connect Closed closes tcp",
        connect_case(0, false) == (false, 1));
    check!("connect TimeWait closes tcp",
        connect_case(1, false) == (false, 1));
    check!("connect timeout closes tcp",
        connect_case(2, false) == (false, 1));
    check!("connect vanished socket closes tcp",
        connect_case(3, true) == (false, 1));
    check!("connect Established keeps tcp",
        connect_case(4, false) == (true, 0));
    // Port boundaries on the established path + print.
    for port in [0u16, 1, 65534, 65535] {
        drivers::timer::set_now(0);
        tcp::set_mode(4);
        let f = socket::socket(
            socket::SocketDomain::Inet,
            socket::SocketType::Stream,
            socket::SocketProtocol::Tcp,
        )
        .unwrap();
        let ok = socket::connect(
            f,
            Ipv4Address::from_octets(10, 0, 0, 9),
            Port::new(port),
        )
        .is_ok();
        check!("connect port boundary + print", ok && {
            socket::print_sockets();
            true
        });
    }
}

// ---------- vault ----------
fn header_u32(image: &[u8], off: usize) -> u32 {
    u32::from_le_bytes(image[off..off + 4].try_into().unwrap())
}
fn vault_tests(seed: &mut u32) {
    std::println!("== vault ==");
    let salt = [7u8; 16];
    // Normal round-trip, seeded sector counts in range.
    for sectors in [0u32, 1, 2, 3] {
        let mut v = Vault::format_with_salt("pw", sectors, salt, 10);
        check!("format sector header exact",
            header_u32(&v.image, 28) == sectors
                && header_u32(&v.image, 24) == 10);
        if sectors > 0 {
            let mut data = [0u8; 512];
            data[0..4].copy_from_slice(b"data");
            check!("write/read round-trip",
                v.write_sector(sectors - 1, &data)
                    && v.read_sector(sectors - 1)
                        .map(|d| d[0..4] == *b"data") == Some(true));
        }
        check!("open formatted image",
            Vault::open("pw", v.image.clone()).is_ok());
    }
    for _ in 0..3 {
        let sectors = 1 + rng(seed) % 20;
        let iters = 1 + rng(seed) % 1000;
        let v = Vault::format_with_salt("pw", sectors, salt, iters);
        check!("seeded format headers exact + opens",
            header_u32(&v.image, 28) == sectors
                && header_u32(&v.image, 24) == iters
                && Vault::open("pw", v.image.clone()).is_ok());
    }
    // Iterations clamp to open's cap 1..=10,000,000.
    let v = Vault::format_with_salt("pw", 1, salt, 0);
    check!("iterations 0 clamped to 1, opens",
        header_u32(&v.image, 24) == 1
            && Vault::open("pw", v.image.clone()).is_ok());
    let v = Vault::format_with_salt("pw", 1, salt, 1);
    check!("iterations 1 exact", header_u32(&v.image, 24) == 1);
    let v = Vault::format_with_salt("pw", 1, salt, 10_000_000);
    check!("iterations cap exact",
        header_u32(&v.image, 24) == 10_000_000);
    // (u32 type extremes are tested on the open() header
    // side below: formatting at u32::MAX iterations
    // pre-fix would run the KDF ~4 billion times.)
    for iters in [10_000_001u32] {
        let v = Vault::format_with_salt("pw", 1, salt, iters);
        check!("iterations above cap clamped",
            header_u32(&v.image, 24) == 10_000_000);
    }
    for _ in 0..2 {
        let iters = 10_000_001 + rng(seed) % 1_000_000;
        let v = Vault::format_with_salt("pw", 1, salt, iters);
        check!("seeded iterations above cap clamped",
            header_u32(&v.image, 24) == 10_000_000);
    }
    // open() header caps: boundaries both sides. (Sector
    // clamp in format is not run at the 1M cap — it would
    // write 1M sectors; the rejection side is tested
    // here, as in the Rattle slice.)
    let base = Vault::format_with_salt("pw", 2, salt, 10).image;
    let open_err = |off: usize, val: u32| -> &'static str {
        let mut img = base.clone();
        img[off..off + 4].copy_from_slice(&val.to_le_bytes());
        Vault::open("pw", img).err().unwrap_or("ok")
    };
    check!("open iterations 0 implausible",
        open_err(24, 0).contains("iteration"));
    check!("open iterations cap+1 implausible",
        open_err(24, 10_000_001).contains("iteration"));
    check!("open iterations u32::MAX implausible",
        open_err(24, u32::MAX).contains("iteration"));
    check!("open sector cap-1 truncated not implausible",
        open_err(28, 999_999).contains("truncated"));
    check!("open sector cap truncated not implausible",
        open_err(28, 1_000_000).contains("truncated"));
    check!("open sector cap+1 implausible",
        open_err(28, 1_000_001).contains("sector"));
    check!("open sector u32::MAX/2 implausible",
        open_err(28, u32::MAX / 2).contains("sector"));
    check!("open sector u32::MAX implausible",
        open_err(28, u32::MAX).contains("sector"));
    for _ in 0..2 {
        let sectors = 1_000_001 + rng(seed) % 1_000_000;
        check!("seeded sector above cap implausible",
            open_err(28, sectors).contains("sector"));
    }

    // Truncated image: write false / read None, no panic,
    // generation not bumped.
    let full = Vault::format_with_salt("pw", 4, salt, 10);
    let full_len = full.image.len();
    for trunc in [0usize, 80, 127, 128, full_len - 1] {
        let mut v = Vault::format_with_salt("pw", 4, salt, 10);
        let gen_before = v.sector_generation(3);
        v.image.truncate(trunc);
        check!("truncated image write false",
            !v.write_sector(3, &[1u8; 512])
                && v.sector_generation(3) == gen_before);
        check!("truncated image read None", v.read_sector(3).is_none());
    }
    for _ in 0..3 {
        let trunc = (rng(seed) as usize) % full_len;
        let mut v = Vault::format_with_salt("pw", 4, salt, 10);
        v.image.truncate(trunc);
        check!("seeded truncation write/read fail closed",
            !v.write_sector(3, &[1u8; 512]) && v.read_sector(3).is_none());
    }
    // Inflated sector_count (pub field).
    for inflated in [5u32, 100, 1_000_000, u32::MAX / 2, u32::MAX] {
        let mut v = Vault::format_with_salt("pw", 4, salt, 10);
        v.sector_count = inflated;
        check!("inflated sector_count write beyond image false",
            !v.write_sector(4, &[1u8; 512]));
        check!("inflated sector_count read beyond image None",
            v.read_sector(4).is_none());
        check!("inflated sector_count write sector0 false",
            !v.write_sector(0, &[1u8; 512]));
        check!("inflated sector_count read sector0 None",
            v.read_sector(0).is_none());
    }
    // Built-in selftest (round-trip, tamper, generation,
    // v1 migration) still passes under the guard.
    check!("vault selftest", platform::vault::selftest().1 == 0);
    // Out-of-range sector boundaries on a healthy vault.
    let mut v = Vault::format_with_salt("pw", 4, salt, 10);
    check!("sector cap-1 ok", v.write_sector(3, &[2u8; 512]));
    check!("sector cap refused", !v.write_sector(4, &[2u8; 512]));
    check!("sector u32::MAX refused",
        !v.write_sector(u32::MAX, &[2u8; 512])
            && v.read_sector(u32::MAX).is_none());
}

// ---------- brotli ----------
fn unhex(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}
struct Bits {
    bytes: Vec<u8>,
    cur: u32,
    n: u32,
}
impl Bits {
    fn new() -> Self {
        Bits { bytes: Vec::new(), cur: 0, n: 0 }
    }
    fn push(&mut self, value: u32, bits: u32) {
        self.cur |= value << self.n;
        self.n += bits;
        while self.n >= 8 {
            self.bytes.push((self.cur & 0xFF) as u8);
            self.cur >>= 8;
            self.n -= 8;
        }
    }
    fn finish(mut self) -> Vec<u8> {
        if self.n > 0 {
            self.bytes.push((self.cur & 0xFF) as u8);
        }
        self.bytes
    }
}
/// Stream whose only command is insert-0 + a dictionary
/// word (copy length 4), all codes single-symbol.
/// dst symbol 16 = direct distance 1 -> word id 0
/// (transform 0, omit-9: zero-length word, zero bits
/// consumed per command — the zero-progress spin).
/// dst 33 + 9 extra bits (3) = distance 1025 -> word id
/// 1024 (transform 1, identity, 4 bytes out).
/// dst 35 + 10 extra bits (3) = distance 2049 -> word id
/// 2048 (transform 2, "pre"+word+"suf", 10 bytes out).
fn dict_stream(mlen: u32, dst_symbol: u32, extra: u32, extra_bits: u32) -> Vec<u8> {
    let mut b = Bits::new();
    b.push(0, 1); // window 16
    b.push(1, 1); // ISLAST
    b.push(0, 1); // not ISLASTEMPTY
    b.push(0, 2); // MNIBBLES = 4
    b.push(mlen - 1, 16);
    b.push(0, 1); // lit block types = 1
    b.push(0, 1); // cmd block types = 1
    b.push(0, 1); // dst block types = 1
    b.push(0, 2); // NPOSTFIX
    b.push(1, 4); // NDIRECT = 1
    b.push(0, 2); // literal context mode
    b.push(0, 1); // NTREESL = 1
    b.push(0, 1); // NTREESD = 1
    b.push(1, 2); // lit simple single 'a' (width 8)
    b.push(0, 2);
    b.push(b'a' as u32, 8);
    b.push(1, 2); // cmd simple single 130: ilen 0, clen 4
    b.push(0, 2);
    b.push(130, 10);
    b.push(1, 2); // dst simple single symbol (width 7)
    b.push(0, 2);
    b.push(dst_symbol, 7);
    if extra_bits > 0 {
        b.push(extra, extra_bits);
    }
    b.finish()
}

fn brotli_tests(seed: &mut u32) {
    std::println!("== brotli ==");
    use net::http::brotli_dict::set_dict_len;
    // Reference vectors still decode.
    set_dict_len(0);
    check!("empty stream",
        brotli_decompress(&unhex("3b"), 1024) == Ok(vec![]));
    let hello = unhex("1b1000f88d946ede445586966c206f014f1c601c");
    check!("hello vector",
        brotli_decompress(&hello, 1024)
            == Ok(b"hello hello hello".to_vec()));
    check!("hello cap 16 err / 17 ok / 18 ok",
        brotli_decompress(&hello, 16).is_err()
            && brotli_decompress(&hello, 17).is_ok()
            && brotli_decompress(&hello, 18).is_ok());
    for cap in [0usize, 1, 255, 65536, usize::MAX / 2, usize::MAX] {
        check!("hello type-boundary cap",
            brotli_decompress(&hello, cap).is_ok() == (cap >= 17));
    }
    // Dictionary-referencing stream, empty dictionary:
    // error, not panic.
    check!("dictionary stream empty dict errs",
        brotli_decompress(
            &unhex("1b2a00889c09364ea87737bc2433a34b9033bc427b4b90b23998c881435ba0f7dea7150ee90b4789ea0c1be0563506"),
            4096,
        )
        .is_err());
    // Dictionary bounds via identity word (length 4 at
    // offset 0): dict len 0/3 err, 4/5 ok.
    for (dict_len, want_ok) in
        [(0usize, false), (3, false), (4, true), (5, true)]
    {
        set_dict_len(dict_len);
        check!("dict len boundary identity word", {
            let r = brotli_decompress(&dict_stream(4, 33, 3, 9), 4096);
            r.is_ok() == want_ok
                && r.map(|v| v == b"aaaa".to_vec()).unwrap_or(!want_ok)
        });
    }
    set_dict_len(262_144);
    // Limit check: identity word produces 4; mlen 3 err,
    // 4 ok, 5 err (second command overruns remainder).
    check!("identity word mlen 3 err",
        brotli_decompress(&dict_stream(3, 33, 3, 9), 4096).is_err());
    check!("identity word mlen 4 ok",
        brotli_decompress(&dict_stream(4, 33, 3, 9), 4096)
            == Ok(b"aaaa".to_vec()));
    check!("identity word mlen 5 err",
        brotli_decompress(&dict_stream(5, 33, 3, 9), 4096).is_err());
    // Transform word produces 10 (pre+aaaa+suf):
    // mlen 9 err, 10 ok, 11 err.
    check!("transform word mlen 9 err",
        brotli_decompress(&dict_stream(9, 35, 3, 10), 4096).is_err());
    check!("transform word mlen 10 ok",
        brotli_decompress(&dict_stream(10, 35, 3, 10), 4096)
            == Ok(b"preaaaasuf".to_vec()));
    check!("transform word mlen 11 err",
        brotli_decompress(&dict_stream(11, 35, 3, 10), 4096).is_err());
    // Seeded mlen around the transform limit.
    for _ in 0..3 {
        let mlen = 1 + rng(seed) % 20;
        let r = brotli_decompress(&dict_stream(mlen, 35, 3, 10), 4096);
        check!("seeded mlen vs word limit",
            r.is_ok() == (mlen == 10));
    }
    // Seeded garbage: error or within cap, never panic.
    for _ in 0..100 {
        let n = (rng(seed) % 65) as usize;
        let data: Vec<u8> =
            (0..n).map(|_| (rng(seed) & 0xFF) as u8).collect();
        let r = brotli_decompress(&data, 4096);
        check!("seeded garbage bounded",
            r.as_ref().map(|v| v.len() <= 4096).unwrap_or(true));
    }
    // Zero-progress stream must error (step bound), not spin.
    std::println!("-- zero-progress stream (pre-fix: hangs here)");
    check!("zero-progress stream errs",
        brotli_decompress(&dict_stream(4, 16, 0, 0), 4096).is_err());
}

// ---------- ext2 ----------
struct MemDev {
    img: Vec<u8>,
    dev_bs: usize,
}
impl storage::BlockDevice for MemDev {
    fn name(&self) -> &str {
        "mem"
    }
    fn block_size(&self) -> usize {
        self.dev_bs
    }
    fn block_count(&self) -> u64 {
        (self.img.len() / self.dev_bs.max(1)) as u64
    }
    fn read_blocks(
        &self,
        start: u64,
        count: usize,
        buf: &mut [u8],
    ) -> Result<(), storage::StorageError> {
        let off = start as usize * self.dev_bs;
        let len = count * self.dev_bs;
        if off + len > self.img.len() || buf.len() < len {
            return Err(storage::StorageError::IoError);
        }
        buf[..len].copy_from_slice(&self.img[off..off + len]);
        Ok(())
    }
    fn write_blocks(
        &self,
        _start: u64,
        _count: usize,
        _buf: &[u8],
    ) -> Result<(), storage::StorageError> {
        Err(storage::StorageError::IoError)
    }
    fn flush(&self) -> Result<(), storage::StorageError> {
        Ok(())
    }
}

fn put_u32(img: &mut [u8], off: usize, v: u32) {
    img[off..off + 4].copy_from_slice(&v.to_le_bytes());
}
fn put_u16(img: &mut [u8], off: usize, v: u16) {
    img[off..off + 2].copy_from_slice(&v.to_le_bytes());
}
fn dir_entry(img: &mut [u8], off: usize, ino: u32, rec: u16, name: &[u8]) {
    put_u32(img, off, ino);
    put_u16(img, off + 4, rec);
    img[off + 6] = name.len() as u8;
    img[off + 7] = 1; // filetype regular (2 for dirs, unused)
    img[off + 8..off + 8 + name.len()].copy_from_slice(name);
}

/// Synthetic ext2 image: root inode 2 (dir block 10 with
/// hello.txt -> inode 11, file block 11), inode table
/// block 5. Geometry follows mkfs conventions the driver
/// validates.
fn make_ext2(
    fs_bs: usize,
    blocks_count: u32,
    rev: u32,
    root_size: u32,
    root_ptrs: [u32; 15],
) -> Vec<u8> {
    let log_bs = match fs_bs {
        1024 => 0,
        2048 => 1,
        _ => 2,
    };
    let first_data: u32 = if fs_bs == 1024 { 1 } else { 0 };
    let bpg = (fs_bs * 8) as u32;
    let groups = (blocks_count - first_data).div_ceil(bpg);
    let ipg = 16u32;
    let inodes_count = groups * ipg;
    let mut img = vec![0u8; blocks_count as usize * fs_bs];
    let sb = 1024usize;
    put_u32(&mut img, sb, inodes_count);
    put_u32(&mut img, sb + 4, blocks_count);
    put_u32(&mut img, sb + 20, first_data);
    put_u32(&mut img, sb + 24, log_bs);
    put_u32(&mut img, sb + 28, log_bs);
    put_u32(&mut img, sb + 32, bpg);
    put_u32(&mut img, sb + 36, bpg);
    put_u32(&mut img, sb + 40, ipg);
    put_u16(&mut img, sb + 56, 0xEF53);
    put_u32(&mut img, sb + 76, rev);
    put_u32(&mut img, sb + 84, 11);
    put_u16(&mut img, sb + 88, 128);
    put_u32(&mut img, sb + 96, 0x0002); // incompat filetype
    put_u32(&mut img, sb + 100, 0x0002); // ro-compat large file
    // Group descriptors.
    let gd_off = if fs_bs == 1024 { 2 * fs_bs } else { fs_bs };
    for g in 0..groups as usize {
        let off = gd_off + g * 32;
        put_u32(&mut img, off, 3); // block bitmap
        put_u32(&mut img, off + 4, 4); // inode bitmap
        put_u32(&mut img, off + 8, 5); // inode table
    }
    // Root inode (2) and hello.txt inode (11) in table.
    let table = 5 * fs_bs;
    let root = table + 128;
    put_u16(&mut img, root, 0x41ED);
    put_u32(&mut img, root + 4, root_size);
    put_u16(&mut img, root + 26, 2);
    for (i, p) in root_ptrs.iter().enumerate() {
        put_u32(&mut img, root + 40 + i * 4, *p);
    }
    let file = table + 10 * 128;
    put_u16(&mut img, file, 0x81A4);
    put_u32(&mut img, file + 4, 5);
    put_u16(&mut img, file + 26, 1);
    put_u32(&mut img, file + 40, 11);
    // Root directory block 10.
    let dir = 10 * fs_bs;
    dir_entry(&mut img, dir, 2, 12, b".");
    dir_entry(&mut img, dir + 12, 2, 12, b"..");
    dir_entry(&mut img, dir + 24, 11, (fs_bs - 24) as u16, b"hello.txt");
    img[11 * fs_bs..11 * fs_bs + 5].copy_from_slice(b"hello");
    img
}

fn mount(img: Vec<u8>, dev_bs: usize) -> Result<ext2::Ext2Fs, fs::FsError> {
    ext2::Ext2Fs::new(Box::new(MemDev { img, dev_bs }))
}

/// Image whose root directory holds `n` entries named "a"
/// (85 per 1K block: rec_len 12 for a 1-char name, last
/// entry stretched), via direct + single + double
/// indirect pointers. blocks_count 20000.
fn make_big_dir(n: usize) -> Vec<u8> {
    let fs_bs = 1024usize;
    let dir_blocks = n.div_ceil(85);
    let mut ptrs = [0u32; 15];
    for i in 0..12.min(dir_blocks) {
        ptrs[i] = 1000 + i as u32;
    }
    if dir_blocks > 12 {
        ptrs[12] = 90;
    }
    if dir_blocks > 268 {
        ptrs[13] = 91;
    }
    let mut img = make_ext2(
        fs_bs,
        20_000,
        1,
        (dir_blocks * fs_bs) as u32,
        ptrs,
    );
    // Indirect pointer blocks.
    for i in 12..dir_blocks.min(268) {
        put_u32(&mut img, 90 * fs_bs + (i - 12) * 4, 1000 + i as u32);
    }
    for i in 268..dir_blocks {
        let idx = i - 268;
        let second = idx / 256;
        put_u32(&mut img, 91 * fs_bs + second * 4, 92 + second as u32);
        put_u32(
            &mut img,
            (92 + second) * fs_bs + (idx % 256) * 4,
            1000 + i as u32,
        );
    }
    // Directory blocks.
    let mut remaining = n;
    for i in 0..dir_blocks {
        let block = (1000 + i) * fs_bs;
        let here = remaining.min(85);
        for e in 0..here {
            let rec = if e + 1 == here {
                (fs_bs - e * 12) as u16
            } else {
                12
            };
            dir_entry(&mut img, block + e * 12, 11, rec, b"a");
        }
        remaining -= here;
    }
    img
}

fn ext2_tests(seed: &mut u32) {
    std::println!("== ext2 ==");
    use fs::FileSystem;
    let mut ptrs = [0u32; 15];
    ptrs[0] = 10;
    // Device/fs block-size combinations: 2048/4096
    // devices mount (align-down superblock read).
    for (dev_bs, fs_bs) in [
        (512usize, 1024usize),
        (1024, 1024),
        (2048, 2048),
        (2048, 4096),
        (4096, 4096),
        (512, 4096),
        (512, 2048),
    ] {
        let img = make_ext2(fs_bs, 64, 1, fs_bs as u32, ptrs);
        let mounted = mount(img, dev_bs);
        check!("mount dev/fs combo + list + read",
            mounted.map(|f| {
                let entries = f.read_dir(fs::INode::new(2))
                    .unwrap_or_default();
                let hello = f.lookup(fs::INode::new(2), "hello.txt");
                let mut buf = [0u8; 5];
                let read = hello
                    .and_then(|ino| f.read(ino, 0, &mut buf));
                entries.iter().any(|(n, _)| n == "hello.txt")
                    && read == Ok(5)
                    && &buf == b"hello"
            }) == Ok(true));
    }
    // Invalid device block sizes (boundaries + type max).
    for dev_bs in [0usize, 511, 513, 8192, usize::MAX] {
        let img = make_ext2(1024, 64, 1, 1024, ptrs);
        check!("invalid dev_bs refused", mount(img, dev_bs).is_err());
    }
    // rev_level: 0/1 mount, >1 refused.
    for (rev, want_ok) in
        [(0u32, true), (1, true), (2, false), (3, false),
         (u32::MAX / 2, false), (u32::MAX, false)]
    {
        let img = make_ext2(1024, 64, rev, 1024, ptrs);
        check!("rev_level boundary", mount(img, 512).is_ok() == want_ok);
    }
    for _ in 0..2 {
        let rev = 2 + rng(seed) % 1_000_000;
        let img = make_ext2(1024, 64, rev, 1024, ptrs);
        check!("seeded rev_level above refused", mount(img, 512).is_err());
    }
    // Directory size cap: blocks_count blocks (64 here).
    // Root directory blocks cycle through block 10 (direct
    // + single-indirect pointers), so an uncapped walk
    // happily returns one hello.txt per claimed block.
    let cyclic_dir = |dir_blocks: u32| -> Vec<u8> {
        let mut p = [0u32; 15];
        for i in 0..12 {
            p[i] = 10;
        }
        p[12] = 13; // single-indirect block
        let mut img = make_ext2(1024, 64, 1, dir_blocks * 1024, p);
        for i in 0..256 {
            put_u32(&mut img, 13 * 1024 + i * 4, 10);
        }
        img
    };
    let dir_count = |img: Vec<u8>| -> Option<usize> {
        mount(img, 512)
            .ok()
            .and_then(|f| f.read_dir(fs::INode::new(2)).ok())
            .map(|e| e.len())
    };
    check!("dir size cap-1 blocks ok", dir_count(cyclic_dir(63)) == Some(63));
    check!("dir size cap blocks ok", dir_count(cyclic_dir(64)) == Some(64));
    check!("dir size cap+1 blocks refused", dir_count(cyclic_dir(65)).is_none());
    check!("dir size 0 blocks ok", dir_count(cyclic_dir(0)) == Some(0));
    for _ in 0..3 {
        let blocks = 1 + rng(seed) % 64;
        check!("seeded dir size in cap",
            dir_count(cyclic_dir(blocks)) == Some(blocks as usize));
    }
    for _ in 0..2 {
        let blocks = 65 + rng(seed) % 200;
        check!("seeded dir size above cap refused",
            dir_count(cyclic_dir(blocks)).is_none());
    }
    // Non-multiple / type-extreme directory sizes.
    for size in [1023u32, 1025, u32::MAX, (u32::MAX / 1024) * 1024] {
        let mut p = [0u32; 15];
        p[0] = 10;
        let img = make_ext2(1024, 64, 1, size, p);
        check!("dir size extreme refused", dir_count(img).is_none());
    }
    // read_dir entry cap 1,048,576: cap-1 / cap / cap+1.
    for (n, want) in [
        (1_048_575usize, Some(1_048_575usize)),
        (1_048_576, Some(1_048_576)),
        (1_048_577, None),
    ] {
        let f = mount(make_big_dir(n), 512).unwrap();
        let entries = f.read_dir(fs::INode::new(2));
        let got = entries.map(|e| e.len()).ok();
        if got != want {
            std::println!("entry cap n={} got={:?} want={:?}", n, got, want);
        }
        check!("read_dir entry cap boundary", got == want);
    }
    for _ in 0..3 {
        let n = 1 + (rng(seed) % 5000) as usize;
        let f = mount(make_big_dir(n), 512).unwrap();
        let got = f.read_dir(fs::INode::new(2)).map(|e| e.len());
        if got != Ok(n) {
            std::println!("seeded read_dir n={} got={:?}", n, got);
        }
        check!("seeded read_dir count", got == Ok(n));
    }
}

fn main() {
    let mut seed = 0x26_12_2026u32;
    // R26_ONLY=<section> runs one section (used for the
    // pre-fix evidence run, where brotli hangs).
    let only = std::env::var("R26_ONLY").unwrap_or_default();
    if only.is_empty() || only == "dhcp" {
        dhcp_tests(&mut seed);
    }
    if only.is_empty() || only == "socket" {
        socket_tests(&mut seed);
    }
    if only.is_empty() || only == "vault" {
        vault_tests(&mut seed);
    }
    if only.is_empty() || only == "brotli" {
        brotli_tests(&mut seed);
    }
    if only.is_empty() || only == "ext2" {
        ext2_tests(&mut seed);
    }
    std::println!("{}/{} passed", unsafe { PASS }, unsafe { PASS + FAIL });
    if unsafe { FAIL } > 0 {
        std::process::exit(1);
    }
}
