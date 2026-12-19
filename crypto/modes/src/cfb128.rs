// Copyright The OpenSSL Project Authors. All Rights Reserved.
// Licensed under the Apache License 2.0 (the "License").
// Modified for Rattle in 2026. The changes are under GPL-3.0-only.
//
// Port of crypto/modes/cfb128.c. Each function returns 1, or 0 if out is
// shorter than inp.

use crate::block128;
use crate::BLOCK128;

// num counts the bytes of the current block that are already used.
pub fn CRYPTO_cfb128_encrypt(
    inp: &[u8],
    out: &mut [u8],
    block: &BLOCK128,
    ivec: &mut [u8; 16],
    num: &mut usize,
    enc: bool,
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
        let c = inp[l];
        let r = iv[n] ^ c;
        out[l] = r;
        iv[n] = if enc { r } else { c };
        l += 1;
        n = (n + 1) % 16;
    }
    *ivec = iv;
    *num = n;
    1
}

// One step of 8-bit feedback.
pub fn CRYPTO_cfb128_8_encrypt(
    inp: &[u8],
    out: &mut [u8],
    block: &BLOCK128,
    ivec: &mut [u8; 16],
    enc: bool,
) -> i32 {
    let len = inp.len();
    if out.len() < len {
        return 0;
    }
    let mut iv = *ivec;
    let mut n = 0;
    while n < len {
        let ks = block128(block, &iv);
        let c = inp[n];
        let r = c ^ ks[0];
        out[n] = r;
        // shift the new ciphertext byte into the IV
        let mut i = 0;
        while i < 15 {
            iv[i] = iv[i + 1];
            i += 1;
        }
        iv[15] = if enc { r } else { c };
        n += 1;
    }
    *ivec = iv;
    1
}

// 1-bit feedback over whole bytes, most significant bit first.
pub fn CRYPTO_cfb128_1_encrypt(
    inp: &[u8],
    out: &mut [u8],
    block: &BLOCK128,
    ivec: &mut [u8; 16],
    enc: bool,
) -> i32 {
    let len = inp.len();
    if out.len() < len {
        return 0;
    }
    let mut iv = *ivec;
    let mut n = 0;
    while n < len {
        let byte = inp[n];
        let mut r = 0u8;
        let mut bit = 0;
        while bit < 8 {
            let ks = block128(block, &iv);
            let c = (byte >> (7 - bit)) & 1;
            let o = c ^ (ks[0] >> 7);
            r |= o << (7 - bit);
            // shift the new ciphertext bit into the IV
            let mut i = 0;
            while i < 15 {
                iv[i] = (iv[i] << 1) | (iv[i + 1] >> 7);
                i += 1;
            }
            iv[15] = (iv[15] << 1) | (if enc { o } else { c });
            bit += 1;
        }
        out[n] = r;
        n += 1;
    }
    *ivec = iv;
    1
}
