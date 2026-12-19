// Copyright The OpenSSL Project Authors. All Rights Reserved.
// Licensed under the Apache License 2.0 (the "License").
// Modified for Rattle in 2026. The changes are under GPL-3.0-only.
//
// Port of providers/implementations/ciphers/cipher_aes_xts.c. Each update is
// a data unit of its own, under the same iv.

use crate::copy_iv;
use crate::generic::aes_block;
use crate::EVP_CIPHER;
use aes::aes_core::AES_KEY;
use modes::xts128::CRYPTO_xts128_encrypt;
use modes::xts128::XTS128_CONTEXT;
use modes::CRYPTO_memcmp;
use modes::BLOCK128;

pub const XTS_MAX_BLOCKS_PER_DATA_UNIT: usize = 1 << 20;

#[derive(Clone, Copy)]
pub struct PROV_AES_XTS_CTX {
    // of both keys together
    pub keylen: usize,
    pub enc: bool,
    pub key_set: bool,
    pub iv_set: bool,
    pub iv: [u8; 16],
    pub xts: XTS128_CONTEXT,
}

pub fn xts_new(cipher: &EVP_CIPHER, enc: bool) -> PROV_AES_XTS_CTX {
    let none = BLOCK128::AES_encrypt(AES_KEY::new());
    PROV_AES_XTS_CTX {
        keylen: cipher.key_len,
        enc: enc,
        key_set: false,
        iv_set: false,
        iv: [0u8; 16],
        xts: XTS128_CONTEXT { block1: none, block2: none },
    }
}

pub fn xts_init(ctx: &mut PROV_AES_XTS_CTX, key: &[u8], iv: &[u8]) -> i32 {
    if iv.len() != 0 {
        if iv.len() != 16 {
            return 0;
        }
        copy_iv(&mut ctx.iv, iv);
        ctx.iv_set = true;
    }
    if key.len() != 0 {
        let n = key.len();
        if n != ctx.keylen {
            return 0;
        }
        // Two equal keys weaken XTS. As in C, they can still decrypt.
        if ctx.enc && CRYPTO_memcmp(&key[0..n / 2], &key[n / 2..n]) == 0 {
            return 0;
        }
        ctx.xts.block1 = aes_block(&key[0..n / 2], ctx.enc);
        ctx.xts.block2 = aes_block(&key[n / 2..n], true);
        ctx.key_set = true;
    }
    1
}

pub fn xts_stream_update(ctx: &PROV_AES_XTS_CTX, out: &mut [u8], outl: &mut usize, inp: &[u8]) -> i32 {
    let len = inp.len();
    if out.len() < len || !ctx.key_set || !ctx.iv_set {
        return 0;
    }
    if len < 16 || len > XTS_MAX_BLOCKS_PER_DATA_UNIT * 16 {
        return 0;
    }
    if CRYPTO_xts128_encrypt(&ctx.xts, &ctx.iv, inp, out, ctx.enc) != 0 {
        return 0;
    }
    *outl = len;
    1
}
