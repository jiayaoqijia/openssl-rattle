// Copyright The OpenSSL Project Authors. All Rights Reserved.
// Licensed under the Apache License 2.0 (the "License").
// Modified for Rattle in 2026. The changes are under GPL-3.0-only.
//
// Port of crypto/modes/xts128.c (IEEE Std 1619). The tweak is two 64-bit
// words, loaded little-endian.

use crate::block128;
use crate::get_block;
use crate::put_block;
use crate::xor_block;
use crate::BLOCK128;

// block1 processes the data, in either direction. block2 encrypts the tweak.
#[derive(Clone, Copy)]
pub struct XTS128_CONTEXT {
    pub block1: BLOCK128,
    pub block2: BLOCK128,
}

// Multiplies the tweak by x in GF(2^128).
fn xts_double(t: &[u8; 16]) -> [u8; 16] {
    let mut r = [0u8; 16];
    let mut c = 0u32;
    let mut i = 0;
    while i < 16 {
        c += (t[i] as u32) << 1;
        r[i] = c as u8;
        c >>= 8;
        i += 1;
    }
    // c is the bit that fell off the end
    r[0] ^= (0x87 * c) as u8;
    r
}

fn xts_block(ctx: &XTS128_CONTEXT, b: &[u8; 16], tweak: &[u8; 16]) -> [u8; 16] {
    xor_block(&block128(&ctx.block1, &xor_block(b, tweak)), tweak)
}

// Processes one data unit. Returns 0, or -1 if it is shorter than a block or
// out is shorter than inp.
pub fn CRYPTO_xts128_encrypt(
    ctx: &XTS128_CONTEXT,
    iv: &[u8; 16],
    inp: &[u8],
    out: &mut [u8],
    enc: bool,
) -> i32 {
    let total = inp.len();
    if total < 16 || out.len() < total {
        return -1;
    }
    let tail = total % 16;
    // When stealing, decryption leaves the last whole block for the end.
    let mut whole = total - tail;
    if !enc && tail != 0 {
        whole -= 16;
    }

    let mut tweak = block128(&ctx.block2, iv);
    let mut last = [0u8; 16];
    let mut pos = 0;
    while pos < whole {
        last = xts_block(ctx, &get_block(inp, pos), &tweak);
        put_block(out, pos, &last);
        pos += 16;
        tweak = xts_double(&tweak);
    }
    if tail == 0 {
        return 0;
    }

    if enc {
        let mut i = 0;
        while i < tail {
            let c = inp[pos + i];
            out[pos + i] = last[i];
            last[i] = c;
            i += 1;
        }
        put_block(out, pos - 16, &xts_block(ctx, &last, &tweak));
    } else {
        // the last two blocks take their tweaks in the opposite order
        last = xts_block(ctx, &get_block(inp, pos), &xts_double(&tweak));
        let mut i = 0;
        while i < tail {
            let c = inp[pos + 16 + i];
            out[pos + 16 + i] = last[i];
            last[i] = c;
            i += 1;
        }
        put_block(out, pos, &xts_block(ctx, &last, &tweak));
    }
    0
}
