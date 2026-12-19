// Copyright The OpenSSL Project Authors. All Rights Reserved.
// Licensed under the Apache License 2.0 (the "License").
// Modified for Rattle in 2026. The changes are under GPL-3.0-only.
//
// Port of crypto/modes/ofb128.c.

use crate::block128;
use crate::BLOCK128;

// num counts the bytes of the current block that are already used. Returns
// 1, or 0 if out is shorter than inp.
pub fn CRYPTO_ofb128_encrypt(
    inp: &[u8],
    out: &mut [u8],
    block: &BLOCK128,
    ivec: &mut [u8; 16],
    num: &mut usize,
) -> i32 {
    let len = inp.len();
    if out.len() < len || *num >= 16 {
        return 0;
    }
    let mut iv = *ivec;
    let mut n = *num;
    let mut l = 0;
    while l < len {
        if n == 0 {
            iv = block128(block, &iv);
        }
        out[l] = inp[l] ^ iv[n];
        l += 1;
        n = (n + 1) % 16;
    }
    *ivec = iv;
    *num = n;
    1
}
