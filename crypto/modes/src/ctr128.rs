// Copyright The OpenSSL Project Authors. All Rights Reserved.
// Licensed under the Apache License 2.0 (the "License").
// Modified for Rattle in 2026. The changes are under GPL-3.0-only.
//
// Port of crypto/modes/ctr128.c.

use crate::block128;
use crate::BLOCK128;

// Adds one to the whole block, taken as a big-endian number.
fn ctr128_inc(counter: &mut [u8; 16]) {
    let mut c = 1u32;
    let mut n = 16;
    while n > 0 {
        n -= 1;
        c += counter[n] as u32;
        counter[n] = c as u8;
        c >>= 8;
    }
}

// ecount_buf is the encrypted counter and num how many of its bytes are used.
// Both start at zero. Returns 1, or 0 if out is shorter than inp.
pub fn CRYPTO_ctr128_encrypt(
    inp: &[u8],
    out: &mut [u8],
    block: &BLOCK128,
    ivec: &mut [u8; 16],
    ecount_buf: &mut [u8; 16],
    num: &mut usize,
) -> i32 {
    let len = inp.len();
    if out.len() < len || *num >= 16 {
        return 0;
    }
    let mut ks = *ecount_buf;
    let mut n = *num;
    let mut l = 0;
    while l < len {
        if n == 0 {
            ks = block128(block, ivec);
            ctr128_inc(ivec);
        }
        out[l] = inp[l] ^ ks[n];
        l += 1;
        n = (n + 1) % 16;
    }
    *ecount_buf = ks;
    *num = n;
    1
}
