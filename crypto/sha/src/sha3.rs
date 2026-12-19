// Copyright The OpenSSL Project Authors. All Rights Reserved.
// Licensed under the Apache License 2.0 (the "License").
// Modified for Rattle in 2026. The changes are under GPL-3.0-only.
//
// Port of crypto/sha/sha3.c: SHA-3 and SHAKE over Keccak-f[1600].

use crate::keccak1600::KeccakF1600;
use crate::keccak1600::SHA3_absorb;

pub const KECCAK1600_WIDTH: usize = 1600;
// The largest rate is SHAKE128's, 168 bytes.
pub const SHA3_MAX_BLOCK: usize = 168;

pub const XOF_STATE_INIT: u8 = 0;
pub const XOF_STATE_ABSORB: u8 = 1;
pub const XOF_STATE_FINAL: u8 = 2;
pub const XOF_STATE_SQUEEZE: u8 = 3;

#[derive(Clone, Copy)]
pub struct KECCAK1600_CTX {
    pub A: [u64; 25],
    pub block_size: usize,
    pub md_size: usize,
    pub bufsz: usize,
    pub buf: [u8; 168],
    pub pad: u8,
    pub xof_state: u8,
    // how many bytes of the current squeezed block were handed out
    pub squeezed: usize,
}

impl KECCAK1600_CTX {
    pub fn new(pad: u8, bitlen: usize) -> KECCAK1600_CTX {
        let mut c = KECCAK1600_CTX {
            A: [0u64; 25],
            block_size: 0,
            md_size: 0,
            bufsz: 0,
            buf: [0u8; 168],
            pad: pad,
            xof_state: XOF_STATE_INIT,
            squeezed: 0,
        };
        ossl_sha3_init(&mut c, pad, bitlen);
        c
    }

    // SHAKE128 has bitlen 128, SHAKE256 has 256.
    pub fn new_shake(bitlen: usize) -> KECCAK1600_CTX {
        let mut c = KECCAK1600_CTX::new(0x1f, bitlen);
        c.md_size = bitlen / 4;
        c
    }

    // The sponge under KMAC, which is cSHAKE (SP 800-185) without its prefix.
    // KMAC128 has bitlen 128, KMAC256 has 256.
    pub fn new_kmac(bitlen: usize) -> KECCAK1600_CTX {
        let mut c = KECCAK1600_CTX::new(0x04, bitlen);
        c.md_size = bitlen / 4;
        c
    }
}

pub fn ossl_sha3_reset(ctx: &mut KECCAK1600_CTX) {
    let mut i = 0;
    while i < 25 {
        ctx.A[i] = 0;
        i += 1;
    }
    ctx.bufsz = 0;
    ctx.squeezed = 0;
    ctx.xof_state = XOF_STATE_INIT;
}

pub fn ossl_sha3_init(ctx: &mut KECCAK1600_CTX, pad: u8, bitlen: usize) -> i32 {
    let bsz = (KECCAK1600_WIDTH - bitlen * 2) / 8;
    if bsz > SHA3_MAX_BLOCK || bsz == 0 {
        return 0;
    }
    ossl_sha3_reset(ctx);
    ctx.block_size = bsz;
    ctx.md_size = bitlen / 8;
    ctx.pad = pad;
    1
}

pub fn ossl_sha3_update(ctx: &mut KECCAK1600_CTX, inp: &[u8]) -> i32 {
    let bsz = ctx.block_size;
    let len = inp.len();
    let mut pos = 0;

    if len == 0 {
        return 1;
    }
    if ctx.xof_state == XOF_STATE_SQUEEZE || ctx.xof_state == XOF_STATE_FINAL {
        return 0;
    }
    ctx.xof_state = XOF_STATE_ABSORB;

    if ctx.bufsz != 0 {
        while ctx.bufsz < bsz && pos < len {
            ctx.buf[ctx.bufsz] = inp[pos];
            ctx.bufsz += 1;
            pos += 1;
        }
        if ctx.bufsz < bsz {
            return 1;
        }
        let block = ctx.buf;
        SHA3_absorb(&mut ctx.A, &block[0..bsz], 0, bsz);
        ctx.bufsz = 0;
    }

    let rem = SHA3_absorb(&mut ctx.A, inp, pos, bsz);
    pos = len - rem;
    while pos < len {
        ctx.buf[ctx.bufsz] = inp[pos];
        ctx.bufsz += 1;
        pos += 1;
    }
    1
}

// Pads the buffered input and absorbs the last block.
fn sha3_pad_absorb(ctx: &mut KECCAK1600_CTX) {
    let bsz = ctx.block_size;
    let mut i = ctx.bufsz;
    while i < bsz {
        ctx.buf[i] = 0;
        i += 1;
    }
    ctx.buf[ctx.bufsz] = ctx.pad;
    ctx.buf[bsz - 1] |= 0x80;
    let block = ctx.buf;
    SHA3_absorb(&mut ctx.A, &block[0..bsz], 0, bsz);
    ctx.bufsz = 0;
    ctx.squeezed = 0;
}

// Hands out bytes of the sponge, carrying the position across calls.
fn sha3_take(ctx: &mut KECCAK1600_CTX, out: &mut [u8]) {
    let bsz = ctx.block_size;
    let mut pos = 0;
    while pos < out.len() {
        if ctx.squeezed == bsz {
            KeccakF1600(&mut ctx.A);
            ctx.squeezed = 0;
        }
        let i = ctx.squeezed;
        out[pos] = (ctx.A[i / 8] >> (8 * (i % 8))) as u8;
        ctx.squeezed += 1;
        pos += 1;
    }
}

// Writes outlen bytes. For SHA-3 outlen is md_size, for SHAKE it is any
// length.
pub fn ossl_sha3_final(ctx: &mut KECCAK1600_CTX, out: &mut [u8], outlen: usize) -> i32 {
    if out.len() < outlen {
        return 0;
    }
    if ctx.xof_state == XOF_STATE_SQUEEZE || ctx.xof_state == XOF_STATE_FINAL {
        return 0;
    }
    sha3_pad_absorb(ctx);
    ctx.xof_state = XOF_STATE_FINAL;
    if outlen == 0 {
        return 1;
    }
    sha3_take(ctx, &mut out[0..outlen]);
    1
}

// Incremental output for the XOFs. May be called many times.
pub fn ossl_sha3_squeeze(ctx: &mut KECCAK1600_CTX, out: &mut [u8]) -> i32 {
    if ctx.xof_state == XOF_STATE_FINAL {
        return 0;
    }
    if ctx.xof_state != XOF_STATE_SQUEEZE {
        sha3_pad_absorb(ctx);
        ctx.xof_state = XOF_STATE_SQUEEZE;
    }
    sha3_take(ctx, out);
    1
}
