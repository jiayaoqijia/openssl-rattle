// Copyright The OpenSSL Project Authors. All Rights Reserved.
// Licensed under the Apache License 2.0 (the "License").
// Modified for Rattle in 2026. The changes are under GPL-3.0-only.
//
// Port of providers/implementations/macs/kmac_prov.c (NIST SP 800-185).
// Functions return 1, or 0 on failure.
//
//   KMAC(K, X, L, S) = cSHAKE(bytepad(encode_string(K), w) | X |
//                             right_encode(L), L, "KMAC", S)
//
// The prefix of cSHAKE is absorbed here too, as in C.

use evp_md::EVP_DigestFinalXOF;
use evp_md::EVP_DigestInit_ex;
use evp_md::EVP_DigestUpdate;
use evp_md::EVP_MD_CTX_new;
use evp_md::EVP_MD_get_block_size;
use evp_md::EVP_MD_get_size;
use evp_md::EVP_MD;
use evp_md::EVP_MD_CTX;

pub const KMAC_MAX_BLOCKSIZE: usize = 168;
pub const KMAC_MIN_KEY: usize = 4;
pub const KMAC_MAX_KEY: usize = 512;
pub const KMAC_MAX_CUSTOM: usize = 512;
// the length in bits has to fit in three bytes
pub const KMAC_MAX_OUTPUT_LEN: usize = 0xFFFFFF / 8;

// encode_string("KMAC")
const kmac_string: [u8; 6] = [0x01, 0x20, 0x4B, 0x4D, 0x41, 0x43];

// After kmac_init, md holds the state that follows the padded key.
#[derive(Clone, Copy)]
pub struct KMAC_CTX {
    pub digest: EVP_MD,
    pub keyed: EVP_MD_CTX,
    pub ctx: EVP_MD_CTX,
    pub out_len: usize,
    pub xof_mode: bool,
    pub key_set: bool,
}

// digest is KECCAK_KMAC128 or KECCAK_KMAC256.
fn kmac_new(digest: EVP_MD) -> KMAC_CTX {
    KMAC_CTX {
        digest: digest,
        keyed: EVP_MD_CTX_new(),
        ctx: EVP_MD_CTX_new(),
        out_len: EVP_MD_get_size(digest),
        xof_mode: false,
        key_set: false,
    }
}

pub fn kmac128_new() -> KMAC_CTX {
    kmac_new(EVP_MD::KECCAK_KMAC128)
}

pub fn kmac256_new() -> KMAC_CTX {
    kmac_new(EVP_MD::KECCAK_KMAC256)
}

pub fn kmac_size(kctx: &KMAC_CTX) -> usize {
    kctx.out_len
}

pub fn kmac_block_size(kctx: &KMAC_CTX) -> usize {
    EVP_MD_get_block_size(kctx.digest)
}

// The "size" parameter.
pub fn kmac_set_size(kctx: &mut KMAC_CTX, size: usize) -> i32 {
    if size > KMAC_MAX_OUTPUT_LEN {
        return 0;
    }
    kctx.out_len = size;
    1
}

// The "xof" parameter: whether the output length is left out of the input, so
// that a longer output continues a shorter one.
pub fn kmac_set_xof(kctx: &mut KMAC_CTX, xof: bool) {
    kctx.xof_mode = xof;
}

// Absorbs bits as left_encode or right_encode: big-endian, with its length in
// bytes ahead of it or after it. Returns how many bytes that took, or 0.
fn absorb_encode(ctx: &mut EVP_MD_CTX, bits: usize, left: bool) -> usize {
    let mut n = 1;
    while n < 8 && (bits >> (8 * n)) != 0 {
        n += 1;
    }
    let mut buf = [0u8; 9];
    let start = if left { 1 } else { 0 };
    let mut i = 0;
    while i < n {
        buf[start + i] = (bits >> (8 * (n - 1 - i))) as u8;
        i += 1;
    }
    buf[if left { 0 } else { n }] = n as u8;
    if EVP_DigestUpdate(ctx, &buf[0..n + 1]) != 1 {
        return 0;
    }
    n + 1
}

// Absorbs encode_string(s). Returns how many bytes that took, or 0.
fn absorb_string(ctx: &mut EVP_MD_CTX, s: &[u8]) -> usize {
    let n = absorb_encode(ctx, s.len() * 8, true);
    if n == 0 || EVP_DigestUpdate(ctx, s) != 1 {
        return 0;
    }
    n + s.len()
}

// Ends a bytepad: after n bytes, adds zeros up to a multiple of w.
fn absorb_pad(ctx: &mut EVP_MD_CTX, n: usize, w: usize) -> i32 {
    let zeros = [0u8; KMAC_MAX_BLOCKSIZE];
    let rest = n % w;
    if rest == 0 {
        return 1;
    }
    EVP_DigestUpdate(ctx, &zeros[0..w - rest])
}

// custom is the customization string S, which may be empty.
pub fn kmac_init(kctx: &mut KMAC_CTX, key: &[u8], custom: &[u8]) -> i32 {
    kctx.key_set = false;
    if key.len() < KMAC_MIN_KEY || key.len() > KMAC_MAX_KEY || custom.len() > KMAC_MAX_CUSTOM {
        return 0;
    }
    let w = EVP_MD_get_block_size(kctx.digest);
    let mut ctx = EVP_MD_CTX_new();
    if EVP_DigestInit_ex(&mut ctx, kctx.digest) != 1 {
        return 0;
    }

    // bytepad(encode_string("KMAC") | encode_string(S), w)
    let mut n = absorb_encode(&mut ctx, w, true);
    if n == 0 || EVP_DigestUpdate(&mut ctx, &kmac_string) != 1 {
        return 0;
    }
    let c = absorb_string(&mut ctx, custom);
    if c == 0 || absorb_pad(&mut ctx, n + 6 + c, w) != 1 {
        return 0;
    }

    // bytepad(encode_string(K), w)
    n = absorb_encode(&mut ctx, w, true);
    let k = absorb_string(&mut ctx, key);
    if n == 0 || k == 0 || absorb_pad(&mut ctx, n + k, w) != 1 {
        return 0;
    }

    kctx.keyed = ctx;
    kctx.key_set = true;
    kmac_init_reuse(kctx)
}

// Starts a new message under the same key and customization string.
pub fn kmac_init_reuse(kctx: &mut KMAC_CTX) -> i32 {
    if !kctx.key_set {
        return 0;
    }
    kctx.ctx = kctx.keyed;
    1
}

pub fn kmac_update(kctx: &mut KMAC_CTX, data: &[u8]) -> i32 {
    EVP_DigestUpdate(&mut kctx.ctx, data)
}

// Writes kmac_size bytes to out and their number to outl.
pub fn kmac_final(kctx: &mut KMAC_CTX, out: &mut [u8], outl: &mut usize) -> i32 {
    let n = kctx.out_len;
    if out.len() < n {
        return 0;
    }
    // KMACXOF encodes a length of 0
    let lbits = if kctx.xof_mode { 0 } else { n * 8 };
    if absorb_encode(&mut kctx.ctx, lbits, false) == 0 {
        return 0;
    }
    if EVP_DigestFinalXOF(&mut kctx.ctx, &mut out[0..n]) != 1 {
        return 0;
    }
    *outl = n;
    1
}
