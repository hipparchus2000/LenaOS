// LENAOS-LINK: f52b05e8-e118-521c-9986-6d70fb0ecf70 component=users area=users
//! User Management System
//!
//! Multi-user support for LenaOS with authentication and permissions.
//!
//! Round 29 security slice (Jeff, 21 Dec 2026): there are NO
//! built-in default accounts any more -- a system with no
//! accounts must go through first-boot setup, which asks for
//! the admin details (`replace_all_with_admin` only works
//! while setup is armed via `begin_setup`, and is refused
//! outright once setup has completed). Passwords are stored
//! as PBKDF2-HMAC-SHA256 (own implementation on the in-tree
//! SHA-256, no libraries) with a per-password 16-byte random
//! salt and a stored iteration count; credential material is
//! private to this module and redacted from `Debug`, so
//! `list_users`/`current_user` no longer hand out hashes.
//! Five failed logins lock the account for one hour; the
//! failure count and lock expiry are persisted in the user
//! database, so the lockout survives a reboot.

use alloc::string::String;
use alloc::vec::Vec;
use alloc::format;
use alloc::collections::BTreeMap;
use spin::Mutex;
use core::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use lazy_static::lazy_static;

use crate::println;
use crate::crypto::sha256;

/// On-disk user database (TK2-08): one line per user, `:`-separated —
/// `id:username:credential:is_admin:is_active:home:shell:group-ids`
/// plus, since round 29, `:failed-logins:locked-until-unix` (the
/// lockout state, persisted so it survives a reboot). The
/// credential field is `v2$<iterations>$<salt-hex>$<hash-hex>`
/// (PBKDF2-HMAC-SHA256); a bare 64-char hex field is a legacy
/// pre-round-29 hash (single SHA-256 of password + "WebbOS"),
/// still accepted at login and transparently upgraded to v2 on
/// the first successful login. Read at boot in `init()` (the
/// boot disk is mounted before then) and rewritten after every
/// mutation, so users created in User Manager survive a reboot.
const USERS_FILE: &str = "/users.txt";

/// PBKDF2-HMAC-SHA256 iteration count for newly set passwords.
/// Stored per user, so this can be raised later without
/// invalidating existing accounts. 100k iterations measured
/// ~0.17 s on the build VM; estimated ~0.4-1 s on a Pi 5/4 --
/// a noticeable but acceptable login pause that makes offline
/// guessing against a stolen /users.txt ~100k times dearer
/// than the old single SHA-256.
pub const PASSWORD_ITERATIONS: u32 = 100_000;
/// Per-password random salt length (bytes).
const SALT_LEN: usize = 16;
/// Failed logins that trigger a lockout.
pub const MAX_FAILED_LOGINS: u32 = 5;
/// Lockout duration in seconds (one hour).
pub const LOCKOUT_SECS: u64 = 3600;

/// Session privilege mirrors (atomics, so the boot-disk write
/// policy can ask without taking USER_MANAGER — save_to_disk runs
/// with that lock held). Updated on login/logout/setup.
static SESSION_LOGGED_IN: AtomicBool = AtomicBool::new(false);
static SESSION_IS_ADMIN: AtomicBool = AtomicBool::new(false);
static SESSION_USER_ID: AtomicU32 = AtomicU32::new(0);

fn note_session(user: Option<&User>) {
    match user {
        Some(u) => {
            SESSION_USER_ID.store(u.id, Ordering::Relaxed);
            SESSION_IS_ADMIN.store(u.is_admin, Ordering::Relaxed);
            SESSION_LOGGED_IN.store(true, Ordering::Relaxed);
        }
        None => {
            SESSION_LOGGED_IN.store(false, Ordering::Relaxed);
            SESSION_IS_ADMIN.store(false, Ordering::Relaxed);
            SESSION_USER_ID.store(0, Ordering::Relaxed);
        }
    }
}

/// True when a non-admin user is logged in (write-policy input).
pub fn session_is_normal_user() -> bool {
    SESSION_LOGGED_IN.load(Ordering::Relaxed)
        && !SESSION_IS_ADMIN.load(Ordering::Relaxed)
}

/// True when user management is allowed: admin session, or no
/// session at all (first-boot setup / serial console).
pub fn session_can_administer() -> bool {
    !SESSION_LOGGED_IN.load(Ordering::Relaxed)
        || SESSION_IS_ADMIN.load(Ordering::Relaxed)
}

fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

fn hex_decode(s: &str) -> Option<[u8; 32]> {
    let mut out = [0u8; 32];
    if hex_decode_into(s, &mut out) {
        Some(out)
    } else {
        None
    }
}

/// Decode exactly `out.len()` bytes of lowercase hex.
fn hex_decode_into(s: &str, out: &mut [u8]) -> bool {
    let bytes = s.as_bytes();
    if bytes.len() != out.len() * 2 {
        return false;
    }
    let nibble = |c: u8| -> Option<u8> {
        match c {
            b'0'..=b'9' => Some(c - b'0'),
            b'a'..=b'f' => Some(c - b'a' + 10),
            _ => None,
        }
    };
    for i in 0..out.len() {
        let hi = match nibble(bytes[i * 2]) {
            Some(v) => v,
            None => return false,
        };
        let lo = match nibble(bytes[i * 2 + 1]) {
            Some(v) => v,
            None => return false,
        };
        out[i] = (hi << 4) | lo;
    }
    true
}

/// PBKDF2-HMAC-SHA256 (RFC 2898), 32-byte output (one block),
/// on the in-tree SHA-256/HMAC (no libraries).
/// `iterations` is clamped to at least 1: a stored 0 means a
/// legacy credential and never reaches here, but a corrupt
/// count must not produce an unhashed comparison.
fn pbkdf2_hmac_sha256(
    password: &str,
    salt: &[u8; SALT_LEN],
    iterations: u32,
) -> [u8; 32] {
    let iterations = if iterations == 0 { 1 } else { iterations };
    let mut msg = [0u8; SALT_LEN + 4];
    msg[..SALT_LEN].copy_from_slice(salt);
    msg[SALT_LEN..].copy_from_slice(&1u32.to_be_bytes());
    let mut u = sha256::hmac(password.as_bytes(), &msg);
    let mut out = u;
    for _ in 1..iterations {
        u = sha256::hmac(password.as_bytes(), &u);
        for i in 0..32 {
            out[i] ^= u[i];
        }
    }
    out
}

/// Constant-time equality for credential comparison: the loop
/// always runs over every byte, so timing does not leak how
/// much of the hash matched.
fn ct_eq(a: &[u8; 32], b: &[u8; 32]) -> bool {
    let mut diff: u8 = 0;
    for i in 0..32 {
        diff |= a[i] ^ b[i];
    }
    diff == 0
}

/// Random bytes for salts: the kernel ChaCha20 DRBG (seeded
/// from RDRAND where available, timer/CNTVCT mixer otherwise).
/// A salt need not be secret, but it must be unique per
/// password so identical passwords store differently and
/// precomputation does not transfer between accounts.
fn fill_random(buf: &mut [u8]) {
    crate::crypto::rng::fill_bytes(buf);
}

/// Wall-clock Unix seconds, or 0 when no clock is known yet
/// (no RTC reading and no NTP sync -- the Pi at first login).
/// Lockout handling treats 0 as "unknown", never as 1970.
fn now_unix() -> u64 {
    crate::drivers::timer::wall_clock_unix().unwrap_or(0)
}

/// Monotonic milliseconds since boot (lockout deadline base
/// when the wall clock is unknown).
fn elapsed_ms() -> u64 {
    crate::drivers::timer::elapsed_ms()
}

/// Hash a newly set password: fresh random salt, current
/// iteration count. Returns (salt, hash).
fn hash_new_password(password: &str) -> ([u8; SALT_LEN], [u8; 32]) {
    let mut salt = [0u8; SALT_LEN];
    fill_random(&mut salt);
    let hash = pbkdf2_hmac_sha256(password, &salt, PASSWORD_ITERATIONS);
    (salt, hash)
}

/// Legacy pre-round-29 hash, kept only to verify (and then
/// upgrade) credentials stored by older builds.
fn legacy_hash_password(password: &str) -> [u8; 32] {
    let mut hasher = sha256::Sha256::new();
    hasher.update(password.as_bytes());
    hasher.update(b"WebbOS");
    hasher.finalize()
}

/// Username rules (slice-D pen test): the name becomes a
/// home directory (`/home/<name>`) and a field in
/// /users.txt, so it must be a single safe path component:
/// 1-32 chars of [A-Za-z0-9._-], not "." / "..", not
/// starting with '.' or '-' (hidden/option-shaped), not
/// ending with '.' (FAT alias). Before, "../../etc" was a
/// valid username and its home escaped /home.
pub fn valid_username(username: &str) -> bool {
    !username.is_empty()
        && username.len() <= 32
        && username != "."
        && username != ".."
        && !username.starts_with('.')
        && !username.starts_with('-')
        && !username.ends_with('.')
        && username
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

/// User ID type
pub type UserId = u32;

/// Group ID type
pub type GroupId = u32;

/// User account. Credential material (hash, salt, iteration
/// count) and lockout state are private to this module:
/// `list_users`/`current_user` hand out clones, and before
/// round 29 any caller could read every account's password
/// hash off them. `Debug` is manual and redacts the
/// credential fields for the same reason.
#[derive(Clone)]
pub struct User {
    pub id: UserId,
    pub username: String,
    password_hash: [u8; 32],
    password_salt: [u8; SALT_LEN],
    /// PBKDF2 iterations; 0 = legacy single-SHA-256 credential.
    password_iterations: u32,
    /// Consecutive failed logins (persisted).
    failed_logins: u32,
    /// Wall-clock Unix time the lockout ends; 0 = not locked.
    /// Persisted, so the lockout survives a reboot.
    locked_until: u64,
    /// In-memory monotonic lockout deadline (elapsed_ms base),
    /// set when a lock engages or is loaded. This is what
    /// enforces the hour when the wall clock is unknown or
    /// steps backwards; not persisted.
    lock_deadline_ms: u64,
    pub home_directory: String,
    pub shell: String,
    pub groups: Vec<GroupId>,
    pub is_admin: bool,
    pub is_active: bool,
}

impl core::fmt::Debug for User {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(
            f,
            "User {{ id: {}, username: {:?}, is_admin: {}, is_active: {} }}",
            self.id, self.username, self.is_admin, self.is_active
        )
    }
}

impl User {
    /// Verify a password against the stored credential,
    /// constant-time. Legacy credentials use the old hash;
    /// the caller upgrades them after a successful login.
    fn verify_password(&self, password: &str) -> bool {
        let candidate = if self.password_iterations == 0 {
            legacy_hash_password(password)
        } else {
            pbkdf2_hmac_sha256(
                password,
                &self.password_salt,
                self.password_iterations,
            )
        };
        ct_eq(&candidate, &self.password_hash)
    }

    /// Seconds of lockout remaining (0 = not locked). The
    /// wall-clock remainder is capped at the lockout duration
    /// so a corrupt far-future `locked_until` (or a clock
    /// stepped backwards) cannot lock an account for longer
    /// than an hour of uptime; the monotonic deadline covers
    /// the unknown-clock case.
    fn lockout_remaining_secs(&self, now: u64, elapsed: u64) -> u64 {
        let mut remaining: u64 = 0;
        if now > 0 && self.locked_until > now {
            // Only a plausible expiry counts from the wall
            // clock. A far-future locked_until (corrupt
            // file, clock stepped backwards) must not read
            // as a perpetual capped hour: the monotonic
            // deadline below governs those, and it was
            // capped at one hour when set/loaded.
            let wall = self.locked_until - now;
            if wall <= LOCKOUT_SECS {
                remaining = wall;
            }
        }
        if self.lock_deadline_ms > elapsed {
            let mono = (self.lock_deadline_ms - elapsed)
                .saturating_add(999)
                / 1000;
            if mono > remaining {
                remaining = mono;
            }
        }
        remaining
    }
}

/// User group
#[derive(Debug, Clone)]
pub struct Group {
    pub id: GroupId,
    pub name: String,
    pub members: Vec<UserId>,
}

/// Session for logged-in user
#[derive(Debug, Clone)]
pub struct Session {
    pub session_id: u64,
    pub user_id: UserId,
    pub start_time: u64, // Unix timestamp
}

/// User manager
pub struct UserManager {
    users: BTreeMap<UserId, User>,
    groups: BTreeMap<GroupId, Group>,
    sessions: BTreeMap<u64, Session>,
    next_user_id: UserId,
    next_group_id: GroupId,
    next_session_id: u64,
    current_user: Option<UserId>,
    /// First-boot setup armed (`begin_setup`): the only state
    /// in which `replace_all_with_admin` will run. Disarmed
    /// when setup completes, so the call is refused outright
    /// afterwards (round 29; before, any logged-in user could
    /// replace every account with their own admin).
    setup_armed: bool,
}

impl UserManager {
    /// Create new user manager
    fn new() -> Self {
        // Round 29: NO built-in default accounts. Before, this
        // created admin/admin and user/user, which stood until
        // setup ran or a /users.txt appeared -- well-known
        // credentials on any image that skipped setup. Now an
        // empty manager means "setup has not run": the boot
        // hook runs the first-boot wizard (which asks for the
        // admin details) whenever there are no accounts, and
        // `init()` loads the persisted accounts otherwise.
        Self {
            users: BTreeMap::new(),
            groups: BTreeMap::new(),
            sessions: BTreeMap::new(),
            next_user_id: 1000,
            next_group_id: 1000,
            next_session_id: 1,
            current_user: None,
            setup_armed: false,
        }
    }
    
    /// Create a new user (internal)
    fn create_user_internal(
        &mut self,
        username: &str,
        password: &str,
        home: &str,
        shell: &str,
        is_admin: bool,
    ) -> UserId {
        let id = self.next_user_id;
        // Saturating: a loaded id near u32::MAX made
        // the next create panic on overflow (Rattle
        // round 27, reproduced). At MAX the id repeats
        // rather than wrapping/panicking.
        self.next_user_id = self.next_user_id.saturating_add(1);
        
        let (password_salt, password_hash) = hash_new_password(password);

        let user = User {
            id,
            username: String::from(username),
            password_hash,
            password_salt,
            password_iterations: PASSWORD_ITERATIONS,
            failed_logins: 0,
            locked_until: 0,
            lock_deadline_ms: 0,
            home_directory: String::from(home),
            shell: String::from(shell),
            groups: Vec::new(),
            is_admin,
            is_active: true,
        };
        
        self.users.insert(id, user);
        id
    }
    
    /// Create a new user (public API)
    pub fn create_user(
        &mut self,
        username: &str,
        password: &str,
        is_admin: bool,
    ) -> Result<UserId, UserError> {
        // Check if username already exists
        if self.find_user_by_name(username).is_some() {
            return Err(UserError::UsernameExists);
        }
        
        if !valid_username(username) {
            return Err(UserError::InvalidUsername);
        }
        
        if password.len() < 4 || password.len() > 256 {
            return Err(UserError::WeakPassword);
        }
        
        let home = format!("/home/{}", username);
        let id = self.create_user_internal(username, password, &home, "/bin/shell", is_admin);
        self.save_to_disk();

        println!("[users] Created user '{}' with ID {}", username, id);
        Ok(id)
    }

    /// Serialise the whole user list to the on-disk database.
    /// Best-effort: a failed write is logged, the in-memory change stands.
    fn save_to_disk(&self) {
        let mut text = String::new();
        for user in self.users.values() {
            let groups: Vec<String> = user.groups.iter().map(|g| format!("{}", g)).collect();
            // Credential field: v2 PBKDF2 form, or the bare
            // legacy hash for an account that has not logged
            // in since the upgrade (its password is unknown
            // here, so it cannot be rehashed yet).
            let credential = if user.password_iterations == 0 {
                hex_encode(&user.password_hash)
            } else {
                format!(
                    "v2${}${}${}",
                    user.password_iterations,
                    hex_encode(&user.password_salt),
                    hex_encode(&user.password_hash)
                )
            };
            text.push_str(&format!(
                "{}:{}:{}:{}:{}:{}:{}:{}:{}:{}\n",
                user.id,
                user.username,
                credential,
                if user.is_admin { 1 } else { 0 },
                if user.is_active { 1 } else { 0 },
                user.home_directory,
                user.shell,
                groups.join(","),
                user.failed_logins,
                user.locked_until,
            ));
        }
        let _sys = crate::fs::boot_disk::as_caller(
            crate::fs::boot_disk::WriteCaller::System,
        );
        if crate::fs::boot_disk::write_file(USERS_FILE, text.as_bytes()) {
            println!("[users] Saved {} users to {}", self.users.len(), USERS_FILE);
        } else {
            println!("[users] WARNING: could not save users to {}", USERS_FILE);
        }
    }

    /// Load the user list from the on-disk database. Returns
    /// true if at least one valid user was loaded. Corrupt
    /// lines are skipped; an empty/missing file leaves the
    /// current (on first boot: empty, setup-pending) list in
    /// place. Accepts both the 8-field legacy line and the
    /// 10-field round-29 line with lockout state.
    fn load_from_disk(&mut self) -> bool {
        let Some(data) = crate::fs::boot_disk::read_file(USERS_FILE) else {
            return false;
        };
        let Ok(text) = core::str::from_utf8(&data) else {
            println!("[users] WARNING: {} is not valid UTF-8, ignoring", USERS_FILE);
            return false;
        };
        let mut loaded: BTreeMap<UserId, User> = BTreeMap::new();
        let mut next_id: UserId = 1000;
        for line in text.lines() {
            let line = line.trim_end();
            if line.is_empty() {
                continue;
            }
            let parts: Vec<&str> = line.split(':').collect();
            if parts.len() != 8 && parts.len() != 10 {
                println!("[users] WARNING: skipping malformed user line: {}", line);
                continue;
            }
            let Ok(id) = parts[0].parse::<UserId>() else {
                println!("[users] WARNING: skipping user line with bad id: {}", line);
                continue;
            };
            // Credential: v2$iterations$salt-hex$hash-hex, or
            // a bare legacy hash. A v2 line with a zero or
            // absurd iteration count is corrupt: skip it
            // rather than verify against a weakened KDF.
            let (password_hash, password_salt, password_iterations) =
                if let Some(rest) = parts[2].strip_prefix("v2$") {
                    let fields: Vec<&str> = rest.split('$').collect();
                    if fields.len() != 3 {
                        println!("[users] WARNING: skipping user line with bad credential: {}", line);
                        continue;
                    }
                    let Ok(iterations) = fields[0].parse::<u32>() else {
                        println!("[users] WARNING: skipping user line with bad iterations: {}", line);
                        continue;
                    };
                    if iterations == 0 || iterations > 10_000_000 {
                        println!("[users] WARNING: skipping user line with absurd iterations: {}", line);
                        continue;
                    }
                    let mut salt = [0u8; SALT_LEN];
                    let Some(hash) = hex_decode(fields[2]) else {
                        println!("[users] WARNING: skipping user line with bad hash: {}", line);
                        continue;
                    };
                    if !hex_decode_into(fields[1], &mut salt) {
                        println!("[users] WARNING: skipping user line with bad salt: {}", line);
                        continue;
                    }
                    (hash, salt, iterations)
                } else {
                    let Some(hash) = hex_decode(parts[2]) else {
                        println!("[users] WARNING: skipping user line with bad hash: {}", line);
                        continue;
                    };
                    (hash, [0u8; SALT_LEN], 0)
                };
            // Lockout state (10-field lines). Unparseable
            // values read as 0: the file is only writable by
            // the system, so corruption here is not an attack
            // surface worth bricking an account over; the
            // far-future cap in lockout_remaining_secs bounds
            // what a corrupt locked_until can do.
            let (failed_logins, locked_until) = if parts.len() == 10 {
                (
                    parts[8].parse::<u32>().unwrap_or(0),
                    parts[9].parse::<u64>().unwrap_or(0),
                )
            } else {
                (0, 0)
            };
            // A hand-edited /users.txt must not mint a
            // traversal username, a duplicate username
            // (authenticate finds the first; the second is a
            // shadow account) or a duplicate id (silently
            // overwriting the earlier account).
            if !valid_username(parts[1])
                || loaded.contains_key(&id)
                || loaded.values().any(|u: &User| u.username == parts[1])
            {
                println!("[users] WARNING: skipping user line with invalid/duplicate name or id: {}", line);
                continue;
            }
            let groups: Vec<GroupId> = parts[7]
                .split(',')
                .filter(|s| !s.is_empty())
                .filter_map(|s| s.parse::<GroupId>().ok())
                .collect();
            loaded.insert(id, User {
                id,
                username: String::from(parts[1]),
                password_hash,
                password_salt,
                password_iterations,
                failed_logins,
                locked_until,
                lock_deadline_ms: 0,
                home_directory: String::from(parts[5]),
                shell: String::from(parts[6]),
                groups,
                is_admin: parts[3] == "1",
                is_active: parts[4] == "1",
            });
            if id >= next_id {
                // Saturating: id == u32::MAX in
                // /users.txt panicked init (round 27).
                next_id = id.saturating_add(1);
            }
        }
        if loaded.is_empty() {
            return false;
        }
        // Re-arm monotonic lockout deadlines from the
        // persisted wall-clock expiry: with a known clock the
        // remainder is locked_until - now (capped at one
        // hour); with no clock yet, a persisted lock runs a
        // full hour of uptime, so rebooting cannot shorten
        // it. An already-expired lock clears its counters.
        let now = now_unix();
        let elapsed = elapsed_ms();
        for user in loaded.values_mut() {
            if user.locked_until > 0 {
                if now > 0 && user.locked_until <= now {
                    user.locked_until = 0;
                    user.failed_logins = 0;
                } else {
                    let remaining = if now > 0 {
                        let wall = user.locked_until - now;
                        if wall > LOCKOUT_SECS { LOCKOUT_SECS } else { wall }
                    } else {
                        LOCKOUT_SECS
                    };
                    user.lock_deadline_ms = elapsed
                        .saturating_add(remaining.saturating_mul(1000));
                }
            }
        }
        self.users = loaded;
        self.next_user_id = next_id;
        println!("[users] Loaded {} users from {}", self.users.len(), USERS_FILE);
        true
    }
    
    /// Authenticate user. Round 29: lockout is checked
    /// before the password (a locked account refuses even
    /// the correct password, and attempts during the lock do
    /// not extend it); failures count towards the lock and
    /// persist immediately; success clears the counters and
    /// upgrades a legacy credential to PBKDF2. An unknown
    /// username still pays the full KDF cost against a dummy
    /// salt, so timing does not reveal which accounts exist.
    pub fn authenticate(&mut self, username: &str, password: &str) -> Option<UserId> {
        let now = now_unix();
        let elapsed = elapsed_ms();
        let found = self
            .users
            .values()
            .find(|u| u.username == username)
            .map(|u| u.id);
        let Some(id) = found else {
            let dummy = pbkdf2_hmac_sha256(
                password,
                &[0u8; SALT_LEN],
                PASSWORD_ITERATIONS,
            );
            let _ = ct_eq(&dummy, &[0u8; 32]);
            return None;
        };
        let user = self.users.get_mut(&id)?;
        if user.lockout_remaining_secs(now, elapsed) > 0 {
            println!(
                "[users] Login for '{}' refused: account locked ({}s remaining)",
                username,
                user.lockout_remaining_secs(now, elapsed)
            );
            return None;
        }
        // An expired lock (or a stale counter at/over the
        // limit) resets before this attempt is judged, so
        // the first failure after the hour counts as one.
        let mut dirty = false;
        if user.locked_until != 0 || user.failed_logins >= MAX_FAILED_LOGINS {
            user.locked_until = 0;
            user.lock_deadline_ms = 0;
            user.failed_logins = 0;
            dirty = true;
        }
        if user.verify_password(password) && user.is_active {
            if user.failed_logins != 0 {
                user.failed_logins = 0;
                dirty = true;
            }
            if user.password_iterations == 0 {
                // Transparent legacy upgrade on first
                // successful login.
                let (salt, hash) = hash_new_password(password);
                user.password_salt = salt;
                user.password_hash = hash;
                user.password_iterations = PASSWORD_ITERATIONS;
                dirty = true;
                println!(
                    "[users] Upgraded '{}' to salted PBKDF2 credential",
                    username
                );
            }
            if dirty {
                self.save_to_disk();
            }
            return Some(id);
        }
        if user.is_active {
            user.failed_logins = user.failed_logins.saturating_add(1);
            if user.failed_logins >= MAX_FAILED_LOGINS {
                user.locked_until = now.saturating_add(LOCKOUT_SECS);
                user.lock_deadline_ms = elapsed
                    .saturating_add(LOCKOUT_SECS.saturating_mul(1000));
                println!(
                    "[users] Account '{}' locked for {}s after {} failed logins",
                    username, LOCKOUT_SECS, user.failed_logins
                );
            }
            self.save_to_disk();
        } else if dirty {
            self.save_to_disk();
        }
        None
    }
    
    /// Login user and create session
    pub fn login(&mut self, username: &str, password: &str) -> Option<u64> {
        if let Some(user_id) = self.authenticate(username, password) {
            let session_id = self.next_session_id;
            self.next_session_id = self.next_session_id.saturating_add(1);
            
            let session = Session {
                session_id,
                user_id,
                start_time: get_current_time(),
            };
            
            self.sessions.insert(session_id, session);
            self.current_user = Some(user_id);
            note_session(self.users.get(&user_id));
            
            println!("[users] User '{}' logged in (session {})", username, session_id);
            Some(session_id)
        } else {
            None
        }
    }
    
    /// Logout user
    pub fn logout(&mut self, session_id: u64) -> bool {
        if let Some(session) = self.sessions.remove(&session_id) {
            if let Some(user) = self.users.get(&session.user_id) {
                println!("[users] User '{}' logged out", user.username);
            }
            
            // Session consistency (slice-D pen test): if
            // the current user's session ended, current_user
            // and the privilege mirrors must not keep
            // pointing at them just because another session
            // exists. Fall back to a remaining session.
            if self.current_user == Some(session.user_id)
                && !self.sessions.values().any(|s| s.user_id == session.user_id)
            {
                self.current_user =
                    self.sessions.values().next().map(|s| s.user_id);
                match self.current_user {
                    Some(id) => note_session(self.users.get(&id)),
                    None => note_session(None),
                }
            }
            
            true
        } else {
            false
        }
    }
    
    /// Get current user
    pub fn current_user(&self) -> Option<&User> {
        self.current_user.and_then(|id| self.users.get(&id))
    }
    
    /// Get user by ID
    pub fn get_user(&self, id: UserId) -> Option<&User> {
        self.users.get(&id)
    }
    
    /// Find user by name
    pub fn find_user_by_name(&self, username: &str) -> Option<&User> {
        self.users.values().find(|u| u.username == username)
    }
    
    /// Get all users
    pub fn list_users(&self) -> Vec<&User> {
        self.users.values().collect()
    }
    
    /// Change password
    pub fn change_password(&mut self, user_id: UserId, new_password: &str) -> Result<(), UserError> {
        if new_password.len() < 4 || new_password.len() > 256 {
            return Err(UserError::WeakPassword);
        }
        
        if let Some(user) = self.users.get_mut(&user_id) {
            let (salt, hash) = hash_new_password(new_password);
            user.password_salt = salt;
            user.password_hash = hash;
            user.password_iterations = PASSWORD_ITERATIONS;
            // A password reset (own or admin's) also clears
            // any lockout: the new credential starts clean.
            user.failed_logins = 0;
            user.locked_until = 0;
            user.lock_deadline_ms = 0;
            println!("[users] Password changed for user '{}'", user.username);
            self.save_to_disk();
            Ok(())
        } else {
            Err(UserError::UserNotFound)
        }
    }
    
    /// Delete user
    pub fn delete_user(&mut self, user_id: UserId) -> Result<(), UserError> {
        // Prevent deleting the last admin
        if let Some(user) = self.users.get(&user_id) {
            if user.is_admin {
                let admin_count = self.users.values().filter(|u| u.is_admin).count();
                if admin_count <= 1 {
                    return Err(UserError::CannotDeleteLastAdmin);
                }
            }
        }
        
        if let Some(user) = self.users.remove(&user_id) {
            // End all sessions for this user, and clear the
            // current-user/privilege mirrors if they pointed
            // at the deleted account.
            self.sessions.retain(|_, s| s.user_id != user_id);
            if self.current_user == Some(user_id) {
                self.current_user =
                    self.sessions.values().next().map(|s| s.user_id);
                match self.current_user {
                    Some(id) => note_session(self.users.get(&id)),
                    None => note_session(None),
                }
            }
            println!("[users] Deleted user '{}'", user.username);
            self.save_to_disk();
            Ok(())
        } else {
            Err(UserError::UserNotFound)
        }
    }
    
    /// Set user active/inactive
    pub fn set_user_admin(&mut self, user_id: UserId, admin: bool) -> Result<(), UserError> {
        if !admin {
            if let Some(user) = self.users.get(&user_id) {
                if user.is_admin && self.users.values().filter(|u| u.is_admin).count() <= 1 {
                    return Err(UserError::CannotDeleteLastAdmin);
                }
            }
        }
        match self.users.get_mut(&user_id) {
            Some(user) => { user.is_admin = admin; self.save_to_disk(); Ok(()) }
            None => Err(UserError::UserNotFound),
        }
    }

    pub fn set_user_active(&mut self, user_id: UserId, active: bool) -> Result<(), UserError> {
        if !active && self.current_user == Some(user_id) {
            // Deactivating the logged-in user ends their
            // sessions: a deactivated account must not keep
            // a live admin/user session.
            self.sessions.retain(|_, s| s.user_id != user_id);
            self.current_user =
                self.sessions.values().next().map(|s| s.user_id);
            match self.current_user {
                Some(id) => note_session(self.users.get(&id)),
                None => note_session(None),
            }
        }
        if let Some(user) = self.users.get_mut(&user_id) {
            user.is_active = active;
            println!("[users] User '{}' {}", user.username,
                if active { "activated" } else { "deactivated" });
            self.save_to_disk();
            Ok(())
        } else {
            Err(UserError::UserNotFound)
        }
    }
    
    /// Get active sessions
    pub fn list_sessions(&self) -> Vec<&Session> {
        self.sessions.values().collect()
    }
    
    /// Get session info
    pub fn get_session(&self, session_id: u64) -> Option<&Session> {
        self.sessions.get(&session_id)
    }
}

/// User errors
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UserError {
    UserNotFound,
    UsernameExists,
    InvalidUsername,
    WeakPassword,
    CannotDeleteLastAdmin,
    NotAuthenticated,
    PermissionDenied,
}

// Global user manager
lazy_static! {
    static ref USER_MANAGER: Mutex<UserManager> = Mutex::new(UserManager::new());
}

/// Get current time (wall clock; 0 when unknown yet).
fn get_current_time() -> u64 {
    now_unix()
}

/// Initialize user system
pub fn init() {
    println!("[users] Initializing user management system...");

    // TK2-08: load the persisted user list (the boot disk is
    // mounted before this runs). Round 29: on a first boot
    // there is no file and NO default accounts -- the list
    // stays empty and the boot hook runs first-boot setup to
    // ask for the admin details before any login is possible.
    let mut manager = USER_MANAGER.lock();
    manager.load_from_disk();
    println!("[users] {} users configured", manager.users.len());
    if manager.users.is_empty() {
        println!("[users] No accounts: first-boot setup required");
    }

    // List users
    for user in manager.list_users() {
        println!("[users]   - {} ({})", 
            user.username,
            if user.is_admin { "admin" } else { "user" }
        );
    }
}

/// Login user
pub fn login(username: &str, password: &str) -> Option<u64> {
    USER_MANAGER.lock().login(username, password)
}

/// Logout user
pub fn logout(session_id: u64) -> bool {
    USER_MANAGER.lock().logout(session_id)
}

/// Get current user
pub fn current_user() -> Option<User> {
    USER_MANAGER.lock().current_user().cloned()
}

/// Verify the current session user's own password without
/// creating a session (1.1 screenlock unlock). Runs the
/// full `authenticate` path, so failures count towards
/// the same 5-failure / 1-hour account lockout as login
/// and a locked account refuses even the correct
/// password. False when there is no session.
pub fn verify_current_user(password: &str) -> bool {
    let mut manager = USER_MANAGER.lock();
    let Some(current_id) = manager.current_user else {
        return false;
    };
    let Some(username) = manager
        .users
        .get(&current_id)
        .map(|u| u.username.clone())
    else {
        return false;
    };
    manager.authenticate(&username, password) == Some(current_id)
}

/// Create new user (requires admin)
pub fn create_user(username: &str, password: &str, is_admin: bool) -> Result<UserId, UserError> {
    if !session_can_administer() {
        println!("[users] BLOCKED create_user by normal user");
        return Err(UserError::PermissionDenied);
    }
    USER_MANAGER.lock().create_user(username, password, is_admin)
}

/// List all users
pub fn list_users() -> Vec<User> {
    USER_MANAGER.lock().list_users().into_iter().cloned().collect()
}

/// Delete user
pub fn delete_user(user_id: UserId) -> Result<(), UserError> {
    if !session_can_administer() {
        println!("[users] BLOCKED delete_user by normal user");
        return Err(UserError::PermissionDenied);
    }
    USER_MANAGER.lock().delete_user(user_id)
}

/// Activate / deactivate a user (Stage 11, User Manager window)
pub fn set_user_admin(user_id: UserId, admin: bool) -> Result<(), UserError> {
    if !session_can_administer() {
        println!("[users] BLOCKED set_user_admin by normal user");
        return Err(UserError::PermissionDenied);
    }
    let r = USER_MANAGER.lock().set_user_admin(user_id, admin);
    if r.is_ok() && SESSION_USER_ID.load(Ordering::Relaxed) == user_id {
        SESSION_IS_ADMIN.store(admin, Ordering::Relaxed);
    }
    r
}
pub fn set_user_active(user_id: UserId, active: bool) -> Result<(), UserError> {
    if !session_can_administer() {
        println!("[users] BLOCKED set_user_active by normal user");
        return Err(UserError::PermissionDenied);
    }
    USER_MANAGER.lock().set_user_active(user_id, active)
}

/// Change password (admin/setup session only). Slice-D
/// pen test: this used to also allow the account owner
/// with no old-password check, so anyone at an unlocked
/// session (or code running as the user) could set a new
/// password and lock the owner out. Owners use
/// `change_own_password`, which verifies the old one.
pub fn change_password(user_id: UserId, new_password: &str) -> Result<(), UserError> {
    if !session_can_administer() {
        println!("[users] BLOCKED change_password by normal user");
        return Err(UserError::PermissionDenied);
    }
    USER_MANAGER.lock().change_password(user_id, new_password)
}

/// Change the current session user's own password,
/// verifying the old password first (full authenticate
/// path, so failures count towards the account lockout).
pub fn change_own_password(
    old_password: &str,
    new_password: &str,
) -> Result<(), UserError> {
    let user_id = SESSION_USER_ID.load(Ordering::Relaxed);
    if !SESSION_LOGGED_IN.load(Ordering::Relaxed) || user_id == 0 {
        return Err(UserError::NotAuthenticated);
    }
    if !verify_current_user(old_password) {
        return Err(UserError::PermissionDenied);
    }
    USER_MANAGER.lock().change_password(user_id, new_password)
}

/// True when at least one account exists. The boot hook runs
/// first-boot setup whenever this is false, so a system with
/// no accounts can never reach a login screen.
pub fn has_users() -> bool {
    !USER_MANAGER.lock().users.is_empty()
}

/// Arm first-boot setup: the only state in which
/// `replace_all_with_admin` will run. Requires an admin
/// session or no session (the boot-time wizard / serial
/// console); a logged-in normal user cannot arm setup.
/// Returns false when refused.
pub fn begin_setup() -> bool {
    if !session_can_administer() {
        println!("[users] BLOCKED begin_setup by normal user");
        return false;
    }
    USER_MANAGER.lock().setup_armed = true;
    true
}

/// Seconds until `username`'s lockout ends (0 = not locked
/// or no such account). For the login screen message; it
/// reveals lock state only, never credential material.
pub fn lockout_remaining_secs(username: &str) -> u64 {
    let manager = USER_MANAGER.lock();
    let now = now_unix();
    let elapsed = elapsed_ms();
    match manager.users.values().find(|u| u.username == username) {
        Some(user) => user.lockout_remaining_secs(now, elapsed),
        None => 0,
    }
}

/// First-boot setup (Stage 75, gated round 29): replace ALL
/// accounts with a single admin account, and persist.
/// Refused outright unless setup is armed (`begin_setup`,
/// called by the first-boot wizard); completing setup
/// disarms it, so this cannot be used after setup to take
/// over the machine -- before round 29 it had no check at
/// all and a logged-in normal user could replace every
/// account with their own admin. Sessions are dropped too.
pub fn replace_all_with_admin(username: &str, password: &str) -> Result<UserId, UserError> {
    if !USER_MANAGER.lock().setup_armed {
        println!("[users] BLOCKED replace_all_with_admin: setup not armed");
        return Err(UserError::PermissionDenied);
    }
    if !valid_username(username) {
        return Err(UserError::InvalidUsername);
    }
    if password.len() < 4 || password.len() > 256 {
        return Err(UserError::WeakPassword);
    }
    let mut manager = USER_MANAGER.lock();
    manager.setup_armed = false;
    manager.users.clear();
    manager.sessions.clear();
    manager.current_user = None;
    note_session(None);
    manager.next_user_id = 1000;
    let home = format!("/home/{}", username);
    let id = manager.create_user_internal(username, password, &home, "/bin/shell", true);
    manager.save_to_disk();
    println!("[users] First-boot admin '{}' created (ID {}); previous accounts removed", username, id);
    Ok(id)
}

/// Print user info
pub fn print_users() {
    println!("\nUser Accounts:");
    println!("{:<6} {:<16} {:<10} {:<12} {}", "ID", "Username", "Type", "Status", "Home");
    println!("{:-<70}", "");
    
    for user in list_users() {
        println!("{:<6} {:<16} {:<10} {:<12} {}",
            user.id,
            user.username,
            if user.is_admin { "admin" } else { "user" },
            if user.is_active { "active" } else { "inactive" },
            user.home_directory
        );
    }
}

/// Print sessions
pub fn print_sessions() {
    let manager = USER_MANAGER.lock();
    let sessions = manager.list_sessions();
    
    println!("\nActive Sessions:");
    println!("{:<12} {:<8} {:<16} {}", "Session ID", "User ID", "Username", "Start Time");
    println!("{:-<60}", "");
    
    for session in sessions {
        if let Some(user) = manager.get_user(session.user_id) {
            println!("{:<12} {:<8} {:<16} {}",
                session.session_id,
                session.user_id,
                user.username,
                session.start_time
            );
        }
    }
}
