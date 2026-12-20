// LENAOS-LINK: 29348cbc-4391-57e7-a1f2-b5cb9360d56c component=rsa area=rsa
//! RSA signature verification (PKCS#1 v1.5 and RSASSA-PSS).
//!
//! Verification only — the kernel never signs with RSA. Public keys
//! come from X.509 certificates (`crate::tls::x509`). Supported hash
//! algorithms: SHA-256, SHA-384, SHA-512. ECDSA is NOT supported and
//! is rejected loudly by the caller.

use crate::crypto::bignum::BigUint;
use crate::crypto::sha256;
use crate::crypto::sha384;
use alloc::vec::Vec;

/// Which hash a signature uses.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RsaHash {
    Sha256,
    Sha384,
    Sha512,
}

impl RsaHash {
    pub fn digest_len(self) -> usize {
        match self {
            RsaHash::Sha256 => 32,
            RsaHash::Sha384 => 48,
            RsaHash::Sha512 => 64,
        }
    }

    /// DigestInfo prefix (RFC 8017 §9.2) for PKCS#1 v1.5.
    fn digest_info_prefix(self) -> &'static [u8] {
        match self {
            // SHA-256
            RsaHash::Sha256 => &[
                0x30, 0x31, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04,
                0x02, 0x01, 0x05, 0x00, 0x04, 0x20,
            ],
            // SHA-384
            RsaHash::Sha384 => &[
                0x30, 0x41, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04,
                0x02, 0x02, 0x05, 0x00, 0x04, 0x30,
            ],
            // SHA-512
            RsaHash::Sha512 => &[
                0x30, 0x51, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04,
                0x02, 0x03, 0x05, 0x00, 0x04, 0x40,
            ],
        }
    }

    pub fn hash(self, data: &[u8]) -> Vec<u8> {
        match self {
            RsaHash::Sha256 => sha256::hash(data).to_vec(),
            RsaHash::Sha384 => sha384::hash(data).to_vec(),
            RsaHash::Sha512 => sha384::hash512(data).to_vec(),
        }
    }
}

/// RSA public key (n, e).
#[derive(Debug, Clone)]
pub struct RsaPublicKey {
    pub n: BigUint,
    pub e: BigUint,
}

impl RsaPublicKey {
    pub fn from_be_bytes(n_bytes: &[u8], e_bytes: &[u8]) -> Self {
        Self {
            n: BigUint::from_be_bytes(n_bytes),
            e: BigUint::from_be_bytes(e_bytes),
        }
    }

    /// Modulus length in bytes.
    pub fn key_len(&self) -> usize {
        (self.n.bit_len() + 7) / 8
    }

    /// Structural key validation. Without it, a certificate carrying
    /// e = 1 verifies any forged EM verbatim (s^1 mod n = s), an even
    /// modulus/exponent is not an RSA key at all, and an attacker
    /// chosen huge exponent or modulus is a modpow denial of service.
    /// Bounds: modulus odd, 1024..=8192 bits (1024 floor keeps the
    /// in-kernel self-test key working; real CAs are >= 2048);
    /// exponent odd, 3 <= e < n, at most 256 bits.
    pub fn is_valid(&self) -> bool {
        let n_bits = self.n.bit_len();
        if !self.n.is_odd() || !(1024..=8192).contains(&n_bits) {
            return false;
        }
        if !self.e.is_odd()
            || self.e.cmp_abs(&BigUint::from_u32(3)) == core::cmp::Ordering::Less
            || self.e.cmp_abs(&self.n) != core::cmp::Ordering::Less
            || self.e.bit_len() > 256
        {
            return false;
        }
        true
    }

    /// Raw RSA operation: m = s^e mod n, as exactly key_len() bytes.
    /// None for a structurally invalid key (see is_valid).
    pub fn raw_verify(&self, sig: &[u8]) -> Option<Vec<u8>> {
        if !self.is_valid() {
            return None;
        }
        let k = self.key_len();
        if sig.len() != k || k == 0 {
            return None;
        }
        let s = BigUint::from_be_bytes(sig);
        if s.cmp_abs(&self.n) != core::cmp::Ordering::Less {
            return None;
        }
        Some(s.modpow(&self.e, &self.n).to_be_bytes(k))
    }
}

/// PKCS#1 v1.5 signature verification (RFC 8017 §8.2.2).
/// `digest` is the hash of the signed message.
pub fn pkcs1_v15_verify(
    key: &RsaPublicKey,
    hash: RsaHash,
    digest: &[u8],
    sig: &[u8],
) -> bool {
    if digest.len() != hash.digest_len() {
        return false;
    }
    let Some(em) = key.raw_verify(sig) else {
        return false;
    };
    let k = em.len();
    let prefix = hash.digest_info_prefix();
    let t_len = prefix.len() + digest.len();
    if k < t_len + 11 {
        return false;
    }
    // EM = 0x00 || 0x01 || PS(0xFF) || 0x00 || T
    if em[0] != 0x00 || em[1] != 0x01 {
        return false;
    }
    let ps_len = k - t_len - 3;
    if !em[2..2 + ps_len].iter().all(|&b| b == 0xFF) {
        return false;
    }
    if em[2 + ps_len] != 0x00 {
        return false;
    }
    let t_start = 3 + ps_len;
    if em[t_start..t_start + prefix.len()] != *prefix {
        return false;
    }
    crate::crypto::constant_time_eq(&em[t_start + prefix.len()..], digest)
}

/// MGF1 mask generation (RFC 8017 §B.2.1) with the given hash.
fn mgf1(hash: RsaHash, seed: &[u8], out_len: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(out_len);
    let mut counter: u32 = 0;
    while out.len() < out_len {
        let mut data = Vec::with_capacity(seed.len() + 4);
        data.extend_from_slice(seed);
        data.extend_from_slice(&counter.to_be_bytes());
        let h = hash.hash(&data);
        let n = core::cmp::min(h.len(), out_len - out.len());
        out.extend_from_slice(&h[..n]);
        counter += 1;
    }
    out
}

/// RSASSA-PSS verification (RFC 8017 §8.1.2).
/// `digest` is the hash of the signed message; `salt_len` is the
/// expected salt length (None = hash length, the usual case).
pub fn pss_verify(
    key: &RsaPublicKey,
    hash: RsaHash,
    digest: &[u8],
    sig: &[u8],
    salt_len: Option<usize>,
) -> bool {
    if digest.len() != hash.digest_len() {
        return false;
    }
    let Some(em_full) = key.raw_verify(sig) else {
        return false;
    };
    let h_len = hash.digest_len();
    let salt_len = salt_len.unwrap_or(h_len);
    // emLen = ceil((modBits - 1) / 8) (RFC 8017 §9.1.2). When
    // modBits % 8 == 1, emLen is one byte shorter than the modulus
    // length k that raw_verify returns: the encoded message is the
    // low emLen bytes and the leading byte(s) must be zero. The old
    // code indexed the k-byte buffer with emLen-derived offsets, so
    // every valid signature under such a modulus was rejected (and
    // its length check `em.len() != em_len && em.len() != k` could
    // never fire).
    let mod_bits = key.n.bit_len();
    let em_len = (mod_bits - 1 + 7) / 8;
    if em_len > em_full.len() || em_full[..em_full.len() - em_len].iter().any(|&b| b != 0) {
        return false;
    }
    let em = &em_full[em_full.len() - em_len..];
    if em[em.len() - 1] != 0xbc {
        return false;
    }
    // DB = PS || 0x01 || salt needs masked_db_len >= salt_len + 1;
    // the old `< salt_len` check let salt_len == masked_db_len
    // through to `masked_db_len - salt_len - 1`, which underflowed
    // (panic / wrapped slice index). Checked arithmetic throughout:
    // salt_len here can come from a certificate's PSS parameters.
    let Some(masked_db_len) = em_len.checked_sub(h_len + 1) else {
        return false;
    };
    if salt_len >= masked_db_len {
        return false;
    }
    let masked_db = &em[..masked_db_len];
    let h = &em[masked_db_len..masked_db_len + h_len];
    // Top bits of the first byte must be zero.
    let top_bits = 8 * em_len - (mod_bits - 1);
    if top_bits > 0 && masked_db[0] >> (8 - top_bits) != 0 {
        return false;
    }
    let db_mask = mgf1(hash, h, masked_db_len);
    let mut db = Vec::with_capacity(masked_db_len);
    for i in 0..masked_db_len {
        db.push(masked_db[i] ^ db_mask[i]);
    }
    if top_bits > 0 {
        db[0] &= 0xff >> top_bits;
    }
    // DB = PS(0x00) || 0x01 || salt
    let ps_len = masked_db_len - salt_len - 1;
    if !db[..ps_len].iter().all(|&b| b == 0) {
        return false;
    }
    if db[ps_len] != 0x01 {
        return false;
    }
    let salt = &db[ps_len + 1..];
    // H' = Hash(0x00*8 || digest || salt)
    let mut m_prime = Vec::with_capacity(8 + digest.len() + salt.len());
    m_prime.extend_from_slice(&[0u8; 8]);
    m_prime.extend_from_slice(digest);
    m_prime.extend_from_slice(salt);
    let h_prime = hash.hash(&m_prime);
    crate::crypto::constant_time_eq(h, &h_prime)
}
