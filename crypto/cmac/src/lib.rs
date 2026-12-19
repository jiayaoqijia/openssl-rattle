// Copyright The OpenSSL Project Authors. All Rights Reserved.
// Licensed under the Apache License 2.0 (the "License").
// Modified for Rattle in 2026. The changes are under GPL-3.0-only.
//
// Port of crypto/cmac/cmac.c (NIST SP 800-38B), and of the checks that
// providers/implementations/macs/cmac_prov.c adds. Functions return 1, or 0
// on failure.

#![allow(non_snake_case, non_camel_case_types, non_upper_case_globals)]

use evp_cipher::generic::aes_block;
use evp_cipher::EVP_CIPHER;
use evp_cipher::EVP_CIPH_CBC_MODE;
use modes::block128;
use modes::xor_block;
use modes::BLOCK128;

#[derive(Clone, Copy)]
pub enum CMAC_KEY {
    // before CMAC_Init
    None,
    Set(BLOCK128),
}

#[derive(Clone, Copy)]
pub struct CMAC_CTX {
    pub key: CMAC_KEY,
    pub k1: [u8; 16],
    pub k2: [u8; 16],
    // the chaining value
    pub tbl: [u8; 16],
    // the last block, which waits here until it is known not to be the end
    pub last_block: [u8; 16],
    pub nlast_block: usize,
}

pub fn CMAC_CTX_new() -> CMAC_CTX {
    CMAC_CTX {
        key: CMAC_KEY::None,
        k1: [0u8; 16],
        k2: [0u8; 16],
        tbl: [0u8; 16],
        last_block: [0u8; 16],
        nlast_block: 0,
    }
}

pub fn CMAC_size(_ctx: &CMAC_CTX) -> usize {
    16
}

// Doubles l in GF(2^128).
fn make_kn(l: &[u8; 16]) -> [u8; 16] {
    let mut k = [0u8; 16];
    let carry = l[0] >> 7;
    let mut i = 0;
    while i < 15 {
        k[i] = (l[i] << 1) | (l[i + 1] >> 7);
        i += 1;
    }
    k[15] = (l[15] << 1) ^ (0u8.wrapping_sub(carry) & 0x87);
    k
}

// cipher must be in CBC mode, as cmac_prov.c demands.
pub fn CMAC_Init(ctx: &mut CMAC_CTX, key: &[u8], cipher: &EVP_CIPHER) -> i32 {
    ctx.key = CMAC_KEY::None;
    if cipher.mode != EVP_CIPH_CBC_MODE || key.len() != cipher.key_len {
        return 0;
    }
    let block = aes_block(key, true);
    ctx.k1 = make_kn(&block128(&block, &[0u8; 16]));
    ctx.k2 = make_kn(&ctx.k1);
    ctx.key = CMAC_KEY::Set(block);
    CMAC_Init_reuse(ctx)
}

// CMAC_Init with everything NULL: starts a new message under the same key.
pub fn CMAC_Init_reuse(ctx: &mut CMAC_CTX) -> i32 {
    ctx.tbl = [0u8; 16];
    ctx.nlast_block = 0;
    match &ctx.key {
        CMAC_KEY::None => 0,
        CMAC_KEY::Set(_) => 1,
    }
}

pub fn CMAC_Update(ctx: &mut CMAC_CTX, data: &[u8]) -> i32 {
    let block = match &ctx.key {
        CMAC_KEY::None => {
            return 0;
        }
        CMAC_KEY::Set(b) => b,
    };
    let mut tbl = ctx.tbl;
    let mut last = ctx.last_block;
    let mut n = ctx.nlast_block;
    let mut i = 0;
    while i < data.len() {
        if n == 16 {
            // more data follows, so this block is not the last one
            tbl = block128(block, &xor_block(&tbl, &last));
            n = 0;
        }
        last[n] = data[i];
        n += 1;
        i += 1;
    }
    ctx.tbl = tbl;
    ctx.last_block = last;
    ctx.nlast_block = n;
    1
}

// Writes 16 bytes to out and their number to poutlen.
pub fn CMAC_Final(ctx: &mut CMAC_CTX, out: &mut [u8], poutlen: &mut usize) -> i32 {
    let block = match &ctx.key {
        CMAC_KEY::None => {
            return 0;
        }
        CMAC_KEY::Set(b) => b,
    };
    if out.len() < 16 {
        return 0;
    }
    let mut last = ctx.last_block;
    let n = ctx.nlast_block;
    if n == 16 {
        last = xor_block(&last, &ctx.k1);
    } else {
        last[n] = 0x80;
        let mut i = n + 1;
        while i < 16 {
            last[i] = 0;
            i += 1;
        }
        last = xor_block(&last, &ctx.k2);
    }
    let mac = block128(block, &xor_block(&ctx.tbl, &last));
    let mut i = 0;
    while i < 16 {
        out[i] = mac[i];
        i += 1;
    }
    *poutlen = 16;
    1
}
