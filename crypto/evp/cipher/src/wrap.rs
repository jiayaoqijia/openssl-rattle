// Copyright The OpenSSL Project Authors. All Rights Reserved.
// Licensed under the Apache License 2.0 (the "License").
// Modified for Rattle in 2026. The changes are under GPL-3.0-only.
//
// Port of providers/implementations/ciphers/cipher_aes_wrp.c. The key to wrap
// must come in one update.

use crate::copy_iv;
use crate::generic::aes_block;
use crate::EVP_CIPHER;
use aes::aes_core::AES_KEY;
use modes::wrap128::CRYPTO_128_unwrap;
use modes::wrap128::CRYPTO_128_unwrap_pad;
use modes::wrap128::CRYPTO_128_wrap;
use modes::wrap128::CRYPTO_128_wrap_pad;
use modes::BLOCK128;

#[derive(Clone, Copy)]
pub struct PROV_AES_WRAP_CTX {
    pub cipher: EVP_CIPHER,
    pub block: BLOCK128,
    pub iv: [u8; 8],
    pub enc: bool,
    pub key_set: bool,
    pub iv_set: bool,
    pub updated: bool,
}

pub fn wrap_new(cipher: &EVP_CIPHER, enc: bool) -> PROV_AES_WRAP_CTX {
    PROV_AES_WRAP_CTX {
        cipher: *cipher,
        block: BLOCK128::AES_encrypt(AES_KEY::new()),
        iv: [0u8; 8],
        enc: enc,
        key_set: false,
        iv_set: false,
        updated: false,
    }
}

pub fn wrap_init(ctx: &mut PROV_AES_WRAP_CTX, key: &[u8], iv: &[u8]) -> i32 {
    ctx.updated = false;
    if iv.len() != 0 {
        if iv.len() != ctx.cipher.iv_len {
            return 0;
        }
        copy_iv(&mut ctx.iv[0..iv.len()], iv);
        ctx.iv_set = true;
    }
    if key.len() != 0 {
        if key.len() != ctx.cipher.key_len {
            return 0;
        }
        // SP 800-38F section 5.1: the cipher function may be either direction
        // of AES. Unwrapping uses the other one.
        ctx.block = aes_block(key, ctx.enc != ctx.cipher.wrap_inv);
        ctx.key_set = true;
    }
    1
}

// Wrapping adds up to 15 bytes, so out must have room for them.
pub fn wrap_cipher(ctx: &mut PROV_AES_WRAP_CTX, out: &mut [u8], outl: &mut usize, inp: &[u8]) -> i32 {
    let len = inp.len();
    let pad = ctx.cipher.wrap_pad;
    if len == 0 {
        return 1;
    }
    if (!ctx.enc && (len < 16 || len % 8 != 0)) || (!pad && len % 8 != 0) {
        return 0;
    }
    if ctx.updated || !ctx.key_set {
        return 0;
    }
    ctx.updated = true;

    let ivlen = if ctx.iv_set { ctx.cipher.iv_len } else { 0 };
    let iv = &ctx.iv[0..ivlen];
    let n = if ctx.enc {
        if pad {
            CRYPTO_128_wrap_pad(&ctx.block, iv, out, inp)
        } else {
            CRYPTO_128_wrap(&ctx.block, iv, out, inp)
        }
    } else {
        if pad {
            CRYPTO_128_unwrap_pad(&ctx.block, iv, out, inp)
        } else {
            CRYPTO_128_unwrap(&ctx.block, iv, out, inp)
        }
    };
    if n == 0 {
        return 0;
    }
    *outl = n;
    1
}
