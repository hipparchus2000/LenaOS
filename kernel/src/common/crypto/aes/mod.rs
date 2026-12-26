// LENAOS-LINK: 592705f0-dde3-557a-822e-adca05938ee3 component=aes area=aes
//! AES-GCM AEAD (FIPS 197 AES-128/256 + NIST SP 800-38D GCM).
//!
//! Real implementation replacing the previous XOR placeholder, which
//! ignored the nonce and AAD, produced a dummy tag, and could not
//! even decrypt its own output. Still not offered by the TLS stack
//! (ChaCha20-Poly1305 only there); this module is correct standalone
//! so enabling AES-GCM suites later does not ship a stub.
//!
//! Not constant-time: the S-box is a table lookup and GHASH is a
//! bit-serial loop (branchless masks, but table lookups can leak via
//! cache timing). Acceptable for the current unused-in-TLS status;
//! revisit before wiring into a handshake.

/// AES block size in bytes
pub const BLOCK_SIZE: usize = 16;

/// AES-128 key size
pub const KEY_SIZE_128: usize = 16;

/// AES-256 key size
pub const AES_256_KEY_SIZE: usize = 32;

/// GCM tag size
pub const TAG_SIZE: usize = 16;

/// AES-GCM instance (expanded round keys).
pub struct AesGcm {
    round_keys: [[u8; 16]; 15],
    rounds: usize,
    sbox: [u8; 256],
}

/// GF(2^8) multiply mod the AES polynomial x^8+x^4+x^3+x+1.
fn gf_mul(mut a: u8, mut b: u8) -> u8 {
    let mut r = 0u8;
    while b != 0 {
        if b & 1 != 0 {
            r ^= a;
        }
        let hi = a & 0x80;
        a <<= 1;
        if hi != 0 {
            a ^= 0x1b;
        }
        b >>= 1;
    }
    r
}

/// Build the AES S-box algorithmically (multiplicative inverse in
/// GF(2^8) plus the affine transform) instead of embedding a
/// 256-entry table that could hide a typo.
fn build_sbox() -> [u8; 256] {
    let mut sbox = [0u8; 256];
    for i in 0..256usize {
        let x = i as u8;
        // Inverse: x^254 (0 maps to 0).
        let mut inv = 0u8;
        if x != 0 {
            let mut result = 1u8;
            let mut base = x;
            let mut exp = 254u16;
            while exp > 0 {
                if exp & 1 != 0 {
                    result = gf_mul(result, base);
                }
                base = gf_mul(base, base);
                exp >>= 1;
            }
            inv = result;
        }
        let mut s = inv;
        let mut rot = inv;
        for _ in 0..4 {
            rot = rot.rotate_left(1);
            s ^= rot;
        }
        sbox[i] = s ^ 0x63;
    }
    sbox
}

impl AesGcm {
    fn expand(key: &[u8]) -> Self {
        let sbox = build_sbox();
        let nk = key.len() / 4; // 4 or 8
        let rounds = nk + 6; // 10 or 14
        let total_words = 4 * (rounds + 1);
        let mut w = [[0u8; 4]; 60];
        for i in 0..nk {
            w[i].copy_from_slice(&key[4 * i..4 * i + 4]);
        }
        let mut rcon = 1u8;
        for i in nk..total_words {
            let mut temp = w[i - 1];
            if i % nk == 0 {
                // RotWord + SubWord + Rcon
                temp = [
                    sbox[temp[1] as usize] ^ rcon,
                    sbox[temp[2] as usize],
                    sbox[temp[3] as usize],
                    sbox[temp[0] as usize],
                ];
                rcon = gf_mul(rcon, 2);
            } else if nk > 6 && i % nk == 4 {
                temp = [
                    sbox[temp[0] as usize],
                    sbox[temp[1] as usize],
                    sbox[temp[2] as usize],
                    sbox[temp[3] as usize],
                ];
            }
            for j in 0..4 {
                w[i][j] = w[i - nk][j] ^ temp[j];
            }
        }
        let mut round_keys = [[0u8; 16]; 15];
        for r in 0..=rounds {
            for c in 0..4 {
                round_keys[r][4 * c..4 * c + 4].copy_from_slice(&w[4 * r + c]);
            }
        }
        Self { round_keys, rounds, sbox }
    }

    /// Create new AES-128-GCM instance
    pub fn new_128(key: &[u8; KEY_SIZE_128]) -> Self {
        Self::expand(key)
    }

    /// Create new AES-256-GCM instance
    pub fn new_256(key: &[u8; AES_256_KEY_SIZE]) -> Self {
        Self::expand(key)
    }

    /// Encrypt one 16-byte block (FIPS 197). State is column-major:
    /// s[4*c + r] is row r, column c.
    fn encrypt_block(&self, input: &[u8; 16]) -> [u8; 16] {
        let mut s = *input;
        let add_rk = |s: &mut [u8; 16], rk: &[u8; 16]| {
            for i in 0..16 {
                s[i] ^= rk[i];
            }
        };
        add_rk(&mut s, &self.round_keys[0]);
        for round in 1..self.rounds {
            for b in s.iter_mut() {
                *b = self.sbox[*b as usize];
            }
            // ShiftRows: row r rotates left by r.
            let old = s;
            for r in 0..4 {
                for c in 0..4 {
                    s[4 * c + r] = old[4 * ((c + r) % 4) + r];
                }
            }
            // MixColumns
            for c in 0..4 {
                let a = [s[4 * c], s[4 * c + 1], s[4 * c + 2], s[4 * c + 3]];
                s[4 * c] = gf_mul(a[0], 2) ^ gf_mul(a[1], 3) ^ a[2] ^ a[3];
                s[4 * c + 1] = a[0] ^ gf_mul(a[1], 2) ^ gf_mul(a[2], 3) ^ a[3];
                s[4 * c + 2] = a[0] ^ a[1] ^ gf_mul(a[2], 2) ^ gf_mul(a[3], 3);
                s[4 * c + 3] = gf_mul(a[0], 3) ^ a[1] ^ a[2] ^ gf_mul(a[3], 2);
            }
            add_rk(&mut s, &self.round_keys[round]);
        }
        for b in s.iter_mut() {
            *b = self.sbox[*b as usize];
        }
        let old = s;
        for r in 0..4 {
            for c in 0..4 {
                s[4 * c + r] = old[4 * ((c + r) % 4) + r];
            }
        }
        add_rk(&mut s, &self.round_keys[self.rounds]);
        s
    }

    /// GHASH multiplication in GF(2^128) (SP 800-38D Algorithm 1),
    /// branchless via masks.
    fn gf128_mul(x: &[u8; 16], y: &[u8; 16]) -> [u8; 16] {
        let mut z = [0u8; 16];
        let mut v = *y;
        for i in 0..128 {
            let bit = (x[i / 8] >> (7 - (i % 8))) & 1;
            let mask = 0u8.wrapping_sub(bit); // 0x00 or 0xff
            for j in 0..16 {
                z[j] ^= v[j] & mask;
            }
            // v >>= 1 as a big-endian bit string; reduce if LSB was set.
            let lsb = v[15] & 1;
            let mut carry = 0u8;
            for j in 0..16 {
                let next = v[j] & 1;
                v[j] = (v[j] >> 1) | (carry << 7);
                carry = next;
            }
            let rmask = 0u8.wrapping_sub(lsb);
            v[0] ^= 0xe1 & rmask; // R = 11100001 || 0^120
        }
        z
    }

    fn ghash(h: &[u8; 16], aad: &[u8], ciphertext: &[u8]) -> [u8; 16] {
        let mut y = [0u8; 16];
        let absorb = |y: &mut [u8; 16], data: &[u8]| {
            for chunk in data.chunks(16) {
                let mut block = [0u8; 16];
                block[..chunk.len()].copy_from_slice(chunk);
                for j in 0..16 {
                    block[j] ^= y[j];
                }
                *y = Self::gf128_mul(&block, h);
            }
        };
        absorb(&mut y, aad);
        absorb(&mut y, ciphertext);
        let mut len_block = [0u8; 16];
        len_block[..8].copy_from_slice(&((aad.len() as u64) * 8).to_be_bytes());
        len_block[8..].copy_from_slice(&((ciphertext.len() as u64) * 8).to_be_bytes());
        for j in 0..16 {
            len_block[j] ^= y[j];
        }
        Self::gf128_mul(&len_block, h)
    }

    /// J0 per SP 800-38D §7.1: 96-bit nonce || 0x00000001, otherwise
    /// GHASH_H(nonce || padding || 0^64 || [len(nonce)]_64). That is
    /// ghash with the nonce in the ciphertext position (empty AAD),
    /// which puts 0^64 first and the nonce bit length second; passing
    /// it as AAD swapped the halves and gave non-standard ciphertext
    /// for every non-96-bit nonce (12-byte nonces unaffected).
    fn j0(&self, h: &[u8; 16], nonce: &[u8]) -> [u8; 16] {
        if nonce.len() == 12 {
            let mut j0 = [0u8; 16];
            j0[..12].copy_from_slice(nonce);
            j0[15] = 1;
            j0
        } else {
            Self::ghash(h, &[], nonce)
        }
    }

    /// GCTR starting at inc32(J0), applied in place.
    fn ctr_crypt(&self, j0: &[u8; 16], data: &mut [u8]) {
        let mut counter = *j0;
        for chunk in data.chunks_mut(16) {
            // inc32: increment the low 32 bits modulo 2^32.
            let low = u32::from_be_bytes(counter[12..16].try_into().unwrap());
            counter[12..16].copy_from_slice(&low.wrapping_add(1).to_be_bytes());
            let keystream = self.encrypt_block(&counter);
            for (i, b) in chunk.iter_mut().enumerate() {
                *b ^= keystream[i];
            }
        }
    }

    fn compute_tag(&self, h: &[u8; 16], j0: &[u8; 16], aad: &[u8], ciphertext: &[u8]) -> [u8; TAG_SIZE] {
        let s = Self::ghash(h, aad, ciphertext);
        let e_j0 = self.encrypt_block(j0);
        let mut tag = [0u8; TAG_SIZE];
        for i in 0..16 {
            tag[i] = s[i] ^ e_j0[i];
        }
        tag
    }

    /// Encrypt in place and return tag. The nonce must never repeat
    /// under the same key (GCM nonce reuse is catastrophic); 12-byte
    /// nonces are the standard form, other lengths are GHASH-derived.
    pub fn encrypt_in_place(
        &self,
        nonce: &[u8],
        aad: &[u8],
        plaintext: &mut [u8],
    ) -> [u8; TAG_SIZE] {
        let h = self.encrypt_block(&[0u8; 16]);
        let j0 = self.j0(&h, nonce);
        self.ctr_crypt(&j0, plaintext);
        self.compute_tag(&h, &j0, aad, plaintext)
    }

    /// Decrypt in place and verify tag. On tag failure the buffer is
    /// zeroed, so unauthenticated plaintext is never released.
    pub fn decrypt_in_place(
        &self,
        nonce: &[u8],
        aad: &[u8],
        ciphertext: &mut [u8],
        tag: &[u8; TAG_SIZE],
    ) -> bool {
        let h = self.encrypt_block(&[0u8; 16]);
        let j0 = self.j0(&h, nonce);
        let expected = self.compute_tag(&h, &j0, aad, ciphertext);
        if !crate::crypto::constant_time_eq(tag, &expected) {
            for b in ciphertext.iter_mut() {
                *b = 0;
            }
            return false;
        }
        self.ctr_crypt(&j0, ciphertext);
        true
    }
}

/// Initialize AES module
pub fn init() {
    crate::println!("[aes] AES-128/256-GCM initialized");
}
