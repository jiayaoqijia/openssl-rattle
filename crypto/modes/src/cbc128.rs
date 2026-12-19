// Copyright The OpenSSL Project Authors. All Rights Reserved.
// Licensed under the Apache License 2.0 (the "License").
// Modified for Rattle in 2026. The changes are under GPL-3.0-only.
//
// Port of crypto/modes/cbc128.c. The C functions also take a length that is
// not a multiple of 16; nothing in the providers does that, so these return
// 0 for one, and 1 otherwise.

use crate::block128;
use crate::get_block;
use crate::put_block;
use crate::xor_block;
use crate::BLOCK128;

pub fn CRYPTO_cbc128_encrypt(inp: &[u8], out: &mut [u8], block: &BLOCK128, ivec: &mut [u8; 16]) -> i32 {
    let len = inp.len();
    if len % 16 != 0 || out.len() < len {
        return 0;
    }
    let mut iv = *ivec;
    let mut pos = 0;
    while pos < len {
        iv = block128(block, &xor_block(&get_block(inp, pos), &iv));
        put_block(out, pos, &iv);
        pos += 16;
    }
    *ivec = iv;
    1
}

pub fn CRYPTO_cbc128_decrypt(inp: &[u8], out: &mut [u8], block: &BLOCK128, ivec: &mut [u8; 16]) -> i32 {
    let len = inp.len();
    if len % 16 != 0 || out.len() < len {
        return 0;
    }
    let mut iv = *ivec;
    let mut pos = 0;
    while pos < len {
        let c = get_block(inp, pos);
        put_block(out, pos, &xor_block(&block128(block, &c), &iv));
        iv = c;
        pos += 16;
    }
    *ivec = iv;
    1
}
