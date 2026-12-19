// Copyright The OpenSSL Project Authors. All Rights Reserved.
// Licensed under the Apache License 2.0 (the "License").
// Modified for Rattle in 2026. The changes are under GPL-3.0-only.
//
// Port of crypto/aes/aes_core.c, the OPENSSL_AES_CONST_TIME half. The state
// is two 64-bit words of two columns each, loaded little-endian, and the
// S-box is computed with masks and shifts. No table is indexed by key or
// data, and no branch depends on them.

pub const AES_MAXNR: usize = 14;
pub const AES_BLOCK_SIZE: usize = 16;

// Both directions use this one schedule, as in the constant-time C code.
#[derive(Clone, Copy)]
pub struct AES_KEY {
    pub rd_key: [u64; 30],
    pub rounds: usize,
}

impl AES_KEY {
    pub fn new() -> AES_KEY {
        AES_KEY { rd_key: [0u64; 30], rounds: 0 }
    }
}

// Multiplies each byte by x modulo x^8 + x^4 + x^3 + x + 1.
fn XtimeLong(w: u64) -> u64 {
    let b = w & 0x8080808080808080;
    let a = w ^ b;
    ((b - (b >> 7)) & 0x1B1B1B1B1B1B1B1B) ^ (a << 1)
}

// Rotates each byte right by one bit.
fn RotBytes(y: u64) -> u64 {
    ((y & 0xFEFEFEFEFEFEFEFE) >> 1) | ((y & 0x0101010101010101) << 7)
}

// The change of coordinates ahead of the inversion in SubLong. Entry i masks
// the input rotated right by i bits. The C code unrolls this and the three
// maps below.
const SUB_IN: [u64; 8] = [
    0xDDDDDDDDDDDDDDDD,
    0x5757575757575757,
    0x1C1C1C1C1C1C1C1C,
    0x4A4A4A4A4A4A4A4A,
    0x4242424242424242,
    0x6464646464646464,
    0xE0E0E0E0E0E0E0E0,
    0x0000000000000000,
];

// The way back, combined with the affine map of the S-box.
const SUB_OUT: [u64; 8] = [
    0x3939393939393939,
    0x3F3F3F3F3F3F3F3F,
    0x0000000000000000,
    0x9797979797979797,
    0x9B9B9B9B9B9B9B9B,
    0x3C3C3C3C3C3C3C3C,
    0xDDDDDDDDDDDDDDDD,
    0x7272727272727272,
];

// The same pair for the inverse S-box.
const INV_SUB_IN: [u64; 8] = [
    0xFDFDFDFDFDFDFDFD,
    0x5E5E5E5E5E5E5E5E,
    0xF3F3F3F3F3F3F3F3,
    0xF5F5F5F5F5F5F5F5,
    0x7878787878787878,
    0x7777777777777777,
    0x1515151515151515,
    0xA5A5A5A5A5A5A5A5,
];

const INV_SUB_OUT: [u64; 8] = [
    0xB5B5B5B5B5B5B5B5,
    0x4040404040404040,
    0x8080808080808080,
    0x1616161616161616,
    0xEBEBEBEBEBEBEBEB,
    0x9797979797979797,
    0xFBFBFBFBFBFBFBFB,
    0x7D7D7D7D7D7D7D7D,
];

fn LinearMap(x: u64, m: &[u64; 8]) -> u64 {
    let mut y = x;
    let mut r = 0u64;
    let mut i = 0;
    while i < 8 {
        r ^= y & m[i];
        y = RotBytes(y);
        i += 1;
    }
    r
}

// Multiplies in GF(2^2), in every pair of bits that lies under the mask hi
// of high bits.
fn Mul2(a: u64, b: u64, hi: u64) -> u64 {
    let mut r = a & b;
    r ^= (r & hi) >> 1;
    r ^ ((((a << 1) & b) ^ ((b << 1) & a)) & hi)
}

// Multiplies each pair of bits by the constant 2 of GF(2^2), keeping those
// under the mask hi of high bits.
fn Twice2(a: u64, hi: u64) -> u64 {
    let mut r = a & hi;
    r |= r >> 1;
    r ^ ((a << 1) & hi)
}

// Multiplies in GF(2^4), in every nibble. s is b with the two halves of each
// nibble swapped.
fn Mul4(a: u64, s: u64, b: u64) -> u64 {
    let mut r = Mul2(a, b, 0xAAAAAAAAAAAAAAAA);
    let t = Mul2(s, b, 0xAAAAAAAAAAAAAAAA);
    let h = (r & 0xCCCCCCCCCCCCCCCC) >> 2;
    r ^= ((t << 2) ^ t) & 0xCCCCCCCCCCCCCCCC;
    r ^ Twice2(h, 0x2222222222222222)
}

fn SwapPairs(x: u64) -> u64 {
    ((x & 0xCCCCCCCCCCCCCCCC) >> 2) | ((x & 0x3333333333333333) << 2)
}

// Inverts each byte in GF(GF(GF(2^2)^2)^2), with 0 going to 0. The comment
// above SubWord in aes_core.c derives the formula.
fn InvertLong(x: u64) -> u64 {
    let a1 = x ^ ((x & 0xF0F0F0F0F0F0F0F0) >> 4);

    // the norm, down to one nibble per byte
    let mut a3 = Mul4(x, SwapPairs(x), a1);
    let a5 = Twice2(a3, 0xA0A0A0A0A0A0A0A0);
    let mut a4 = a5 & 0xC0C0C0C0C0C0C0C0;
    let a6 = a4 >> 2;
    a4 ^= (a5 << 2) & 0xC0C0C0C0C0C0C0C0;
    a4 |= Twice2(a6, 0x2020202020202020);
    a3 ^= a4 >> 4;
    a3 &= 0x0F0F0F0F0F0F0F0F;

    // its inverse in GF(2^4)
    let a2 = a3 ^ ((a3 & 0x0C0C0C0C0C0C0C0C) >> 2);
    a4 = Mul2(a3, a2, 0x0A0A0A0A0A0A0A0A);
    a4 ^= Twice2(a4, 0x0808080808080808) >> 2;
    a4 &= 0x0303030303030303;
    a4 ^= (a4 & 0x0202020202020202) >> 1;
    a4 |= a4 << 2;
    a3 = Mul2(a2, a4, 0x0A0A0A0A0A0A0A0A);
    a3 |= a3 << 4;

    Mul4(a1, SwapPairs(a1), a3)
}

// The S-box on each byte.
fn SubLong(w: u64) -> u64 {
    LinearMap(InvertLong(LinearMap(w, &SUB_IN)), &SUB_OUT) ^ 0x6363636363636363
}

// The inverse S-box on each byte.
fn InvSubLong(w: u64) -> u64 {
    LinearMap(InvertLong(LinearMap(w ^ 0x6363636363636363, &INV_SUB_IN)), &INV_SUB_OUT)
}

fn SubWord(w: u32) -> u32 {
    SubLong(w as u64) as u32
}

// One half of ShiftRows: a is the half that is replaced, b the other one.
fn ShiftHalf(a: u64, b: u64) -> u64 {
    (a & 0x000000FF000000FF)
        | ((a & 0x0000FF0000000000) >> 32)
        | ((b & 0x000000000000FF00) << 32)
        | (b & 0x00FF000000FF0000)
        | ((b & 0xFF00000000000000) >> 32)
        | ((a & 0x00000000FF000000) << 32)
}

fn InvShiftHalf(a: u64, b: u64) -> u64 {
    (a & 0x000000FF000000FF)
        | ((b & 0x0000FF0000000000) >> 32)
        | ((a & 0x000000000000FF00) << 32)
        | (b & 0x00FF000000FF0000)
        | ((a & 0xFF00000000000000) >> 32)
        | ((b & 0x00000000FF000000) << 32)
}

// MixColumns on two columns.
fn MixLong(w: u64) -> u64 {
    let x = XtimeLong(w);
    let mut s = w;
    s ^= ((s & 0xFFFF0000FFFF0000) >> 16) | ((s & 0x0000FFFF0000FFFF) << 16);
    s ^= ((s & 0xFF00FF00FF00FF00) >> 8) | ((s & 0x00FF00FF00FF00FF) << 8);
    s ^= w ^ x;
    // each byte also takes the doubled byte that follows it in the column
    s ^ ((x >> 8) & 0x00FFFFFF00FFFFFF) ^ ((x << 24) & 0xFF000000FF000000)
}

fn InvMixLong(w: u64) -> u64 {
    let mut s = MixLong(w);
    let mut x = XtimeLong(XtimeLong(w));
    x ^= ((x & 0xFFFF0000FFFF0000) >> 16) | ((x & 0x0000FFFF0000FFFF) << 16);
    s ^= x;
    x = XtimeLong(x);
    x ^= ((x & 0xFF00FF00FF00FF00) >> 8) | ((x & 0x00FF00FF00FF00FF) << 8);
    s ^ x
}

fn load64(inp: &[u8; 16], pos: usize) -> u64 {
    let mut v = 0u64;
    let mut i = 0;
    while i < 8 {
        v |= (inp[pos + i] as u64) << (8 * i);
        i += 1;
    }
    v
}

fn store128(s0: u64, s1: u64) -> [u8; 16] {
    let mut out = [0u8; 16];
    let mut i = 0;
    while i < 8 {
        out[i] = (s0 >> (8 * i)) as u8;
        out[8 + i] = (s1 >> (8 * i)) as u8;
        i += 1;
    }
    out
}

fn Cipher(inp: &[u8; 16], w: &[u64; 30], nr: usize) -> [u8; 16] {
    let mut s0 = load64(inp, 0) ^ w[0];
    let mut s1 = load64(inp, 8) ^ w[1];
    let mut i = 1;
    while i < nr {
        let t0 = SubLong(s0);
        let t1 = SubLong(s1);
        s0 = MixLong(ShiftHalf(t0, t1)) ^ w[2 * i];
        s1 = MixLong(ShiftHalf(t1, t0)) ^ w[2 * i + 1];
        i += 1;
    }
    let t0 = SubLong(s0);
    let t1 = SubLong(s1);
    s0 = ShiftHalf(t0, t1) ^ w[2 * nr];
    s1 = ShiftHalf(t1, t0) ^ w[2 * nr + 1];
    store128(s0, s1)
}

fn InvCipher(inp: &[u8; 16], w: &[u64; 30], nr: usize) -> [u8; 16] {
    let mut s0 = load64(inp, 0) ^ w[2 * nr];
    let mut s1 = load64(inp, 8) ^ w[2 * nr + 1];
    let mut i = nr - 1;
    while i > 0 {
        let t0 = InvSubLong(InvShiftHalf(s0, s1));
        let t1 = InvSubLong(InvShiftHalf(s1, s0));
        s0 = InvMixLong(t0 ^ w[2 * i]);
        s1 = InvMixLong(t1 ^ w[2 * i + 1]);
        i -= 1;
    }
    let t0 = InvSubLong(InvShiftHalf(s0, s1));
    let t1 = InvSubLong(InvShiftHalf(s1, s0));
    store128(t0 ^ w[0], t1 ^ w[1])
}

// nk is the key length in 32-bit words: 4, 6 or 8.
fn KeyExpansion(key: &[u8], w: &mut [u64; 30], nr: usize, nk: usize) {
    let n = nk / 2;
    let mut i = 0;
    while i < n {
        let mut v = 0u64;
        let mut j = 0;
        while j < 8 {
            v |= (key[8 * i + j] as u64) << (8 * j);
            j += 1;
        }
        w[i] = v;
        i += 1;
    }

    let mut rcon = 1u64;
    let mut prev = w[n - 1];
    while i < (nr + 1) * 2 {
        let mut temp = (prev >> 32) as u32;
        if i % n == 0 {
            // the low byte is the first one, so RotWord is a right rotation
            temp = SubWord((temp >> 8) | (temp << 24)) ^ (rcon as u32);
            rcon = XtimeLong(rcon);
        } else if nk > 6 && i % n == 2 {
            temp = SubWord(temp);
        }
        let old = w[i - n];
        let lo = (old as u32) ^ temp;
        let hi = ((old >> 32) as u32) ^ lo;
        prev = (lo as u64) | ((hi as u64) << 32);
        w[i] = prev;
        i += 1;
    }
}

// Returns 0, or -2 if bits is not a key size or userKey does not have that
// many bits.
pub fn AES_set_encrypt_key(userKey: &[u8], bits: usize, key: &mut AES_KEY) -> i32 {
    if bits != 128 && bits != 192 && bits != 256 {
        return -2;
    }
    if userKey.len() != bits / 8 {
        return -2;
    }
    let rounds = bits / 32 + 6;
    *key = AES_KEY::new();
    key.rounds = rounds;
    KeyExpansion(userKey, &mut key.rd_key, rounds, bits / 32);
    0
}

pub fn AES_set_decrypt_key(userKey: &[u8], bits: usize, key: &mut AES_KEY) -> i32 {
    AES_set_encrypt_key(userKey, bits, key)
}

pub fn AES_encrypt(inp: &[u8; 16], key: &AES_KEY) -> [u8; 16] {
    Cipher(inp, &key.rd_key, key.rounds)
}

pub fn AES_decrypt(inp: &[u8; 16], key: &AES_KEY) -> [u8; 16] {
    InvCipher(inp, &key.rd_key, key.rounds)
}
