// Copyright The OpenSSL Project Authors. All Rights Reserved.
// Licensed under the Apache License 2.0 (the "License").
// Modified for Rattle in 2026. The changes are under GPL-3.0-only.
//
// Port of crypto/modes/gcm128.c (NIST SP 800-38D).
//
// GHASH differs from the C code on purpose. The portable C version looks up
// 4-bit tables with an index that depends on the hash key and the data,
// which can leak through the cache. This one multiplies bit by bit under
// masks, algorithm 1 of SP 800-38D, so that its time is constant.

use crate::block128;
use crate::CRYPTO_memcmp;
use crate::BLOCK128;

#[derive(Clone, Copy)]
pub struct GCM128_CONTEXT {
    // the counter block, its encryption, and the encryption of the first one
    pub Yi: [u8; 16],
    pub EKi: [u8; 16],
    pub EK0: [u8; 16],
    // the bytes of AAD and of message so far
    pub alen: u64,
    pub mlen: u64,
    // the hash and its key, each as two big-endian halves
    pub Xi: [u64; 2],
    pub H: [u64; 2],
    // how far into a block the message and the AAD are
    pub mres: usize,
    pub ares: usize,
    pub block: BLOCK128,
}

// Xi = Xi * H in GF(2^128).
fn gcm_gmult(Xi: &mut [u64; 2], H: &[u64; 2]) {
    let mut z0 = 0u64;
    let mut z1 = 0u64;
    let mut v0 = H[0];
    let mut v1 = H[1];
    let mut i = 0;
    while i < 128 {
        let bit = (Xi[i / 64] >> (63 - i % 64)) & 1;
        let take = 0u64.wrapping_sub(bit);
        z0 ^= v0 & take;
        z1 ^= v1 & take;
        let carry = 0u64.wrapping_sub(v1 & 1);
        v1 = (v1 >> 1) | (v0 << 63);
        v0 = (v0 >> 1) ^ (0xe100000000000000 & carry);
        i += 1;
    }
    Xi[0] = z0;
    Xi[1] = z1;
}

// Adds byte n of a block to the hash.
fn gcm_absorb(Xi: &mut [u64; 2], n: usize, b: u8) {
    Xi[n / 8] ^= (b as u64) << (56 - 8 * (n % 8));
}

fn load64_be(b: &[u8; 16], pos: usize) -> u64 {
    let mut v = 0u64;
    let mut i = 0;
    while i < 8 {
        v = (v << 8) | (b[pos + i] as u64);
        i += 1;
    }
    v
}

fn gcm_store(Xi: &[u64; 2]) -> [u8; 16] {
    let mut out = [0u8; 16];
    let mut i = 0;
    while i < 16 {
        out[i] = (Xi[i / 8] >> (56 - 8 * (i % 8))) as u8;
        i += 1;
    }
    out
}

// Adds one to the last 32 bits of the counter block.
fn gcm_ctr_inc(Yi: &mut [u8; 16]) {
    let mut c = 1u32;
    let mut n = 16;
    while n > 12 {
        n -= 1;
        c += Yi[n] as u32;
        Yi[n] = c as u8;
        c >>= 8;
    }
}

pub fn CRYPTO_gcm128_init(block: &BLOCK128) -> GCM128_CONTEXT {
    let h = block128(block, &[0u8; 16]);
    GCM128_CONTEXT {
        Yi: [0u8; 16],
        EKi: [0u8; 16],
        EK0: [0u8; 16],
        alen: 0,
        mlen: 0,
        Xi: [0u64; 2],
        H: [load64_be(&h, 0), load64_be(&h, 8)],
        mres: 0,
        ares: 0,
        block: *block,
    }
}

// Starts a message. iv may have any length.
pub fn CRYPTO_gcm128_setiv(ctx: &mut GCM128_CONTEXT, iv: &[u8]) {
    let len = iv.len();
    ctx.alen = 0;
    ctx.mlen = 0;
    ctx.mres = 0;
    ctx.ares = 0;
    ctx.Xi = [0u64; 2];

    if len == 12 {
        let mut y = [0u8; 16];
        let mut i = 0;
        while i < 12 {
            y[i] = iv[i];
            i += 1;
        }
        y[15] = 1;
        ctx.Yi = y;
    } else {
        let H = ctx.H;
        let mut y = [0u64; 2];
        let mut i = 0;
        while i < len {
            gcm_absorb(&mut y, i % 16, iv[i]);
            i += 1;
            if i % 16 == 0 || i == len {
                gcm_gmult(&mut y, &H);
            }
        }
        y[1] ^= (len as u64) << 3;
        gcm_gmult(&mut y, &H);
        ctx.Yi = gcm_store(&y);
    }

    let first = ctx.Yi;
    ctx.EK0 = block128(&ctx.block, &first);
    gcm_ctr_inc(&mut ctx.Yi);
}

// May be called many times, but only ahead of the message. Returns 0, -1 if
// there is too much data, or -2 if the message has started.
pub fn CRYPTO_gcm128_aad(ctx: &mut GCM128_CONTEXT, aad: &[u8]) -> i32 {
    if ctx.mlen != 0 {
        return -2;
    }
    let alen = ctx.alen + aad.len() as u64;
    if alen > 1u64 << 61 {
        return -1;
    }
    ctx.alen = alen;

    let H = ctx.H;
    let mut x = ctx.Xi;
    let mut n = ctx.ares;
    let mut i = 0;
    while i < aad.len() {
        gcm_absorb(&mut x, n, aad[i]);
        n = (n + 1) % 16;
        if n == 0 {
            gcm_gmult(&mut x, &H);
        }
        i += 1;
    }
    ctx.Xi = x;
    ctx.ares = n;
    0
}

// The common part of encryption and decryption: both hash the ciphertext.
fn gcm_crypt(ctx: &mut GCM128_CONTEXT, inp: &[u8], out: &mut [u8], enc: bool) -> i32 {
    let len = inp.len();
    if out.len() < len {
        return -1;
    }
    let mlen = ctx.mlen + len as u64;
    if mlen > (1u64 << 36) - 32 {
        return -1;
    }
    ctx.mlen = mlen;

    let H = ctx.H;
    let mut x = ctx.Xi;
    if ctx.ares != 0 {
        // the first call ends the AAD
        gcm_gmult(&mut x, &H);
        ctx.ares = 0;
    }
    let mut ks = ctx.EKi;
    let mut y = ctx.Yi;
    let mut n = ctx.mres;
    let mut i = 0;
    while i < len {
        if n == 0 {
            ks = block128(&ctx.block, &y);
            gcm_ctr_inc(&mut y);
        }
        let c = inp[i];
        let r = c ^ ks[n];
        out[i] = r;
        gcm_absorb(&mut x, n, if enc { r } else { c });
        n = (n + 1) % 16;
        if n == 0 {
            gcm_gmult(&mut x, &H);
        }
        i += 1;
    }
    ctx.EKi = ks;
    ctx.Yi = y;
    ctx.Xi = x;
    ctx.mres = n;
    0
}

// Returns 0, or -1 if there is too much data or out is too short.
pub fn CRYPTO_gcm128_encrypt(ctx: &mut GCM128_CONTEXT, inp: &[u8], out: &mut [u8]) -> i32 {
    gcm_crypt(ctx, inp, out, true)
}

pub fn CRYPTO_gcm128_decrypt(ctx: &mut GCM128_CONTEXT, inp: &[u8], out: &mut [u8]) -> i32 {
    gcm_crypt(ctx, inp, out, false)
}

fn gcm_end(ctx: &mut GCM128_CONTEXT) {
    let H = ctx.H;
    let mut x = ctx.Xi;
    if ctx.mres != 0 || ctx.ares != 0 {
        gcm_gmult(&mut x, &H);
    }
    x[0] ^= ctx.alen << 3;
    x[1] ^= ctx.mlen << 3;
    gcm_gmult(&mut x, &H);
    x[0] ^= load64_be(&ctx.EK0, 0);
    x[1] ^= load64_be(&ctx.EK0, 8);
    ctx.Xi = x;
}

// Ends the message and compares its tag, of 1 to 16 bytes. Returns 0 if they
// match.
pub fn CRYPTO_gcm128_finish(ctx: &mut GCM128_CONTEXT, tag: &[u8]) -> i32 {
    gcm_end(ctx);
    if tag.len() == 0 || tag.len() > 16 {
        return -1;
    }
    let got = gcm_store(&ctx.Xi);
    CRYPTO_memcmp(&got[0..tag.len()], tag)
}

// Ends the message and returns its tag.
pub fn CRYPTO_gcm128_tag(ctx: &mut GCM128_CONTEXT) -> [u8; 16] {
    gcm_end(ctx);
    gcm_store(&ctx.Xi)
}
