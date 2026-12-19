// Copyright The OpenSSL Project Authors. All Rights Reserved.
// Licensed under the Apache License 2.0 (the "License").
// Modified for Rattle in 2026. The changes are under GPL-3.0-only.
//
// Port of providers/implementations/macs/gmac_prov.c: the tag of a GCM
// message that is all additional data. Functions return 1, or 0 on failure.

use evp_cipher::EVP_CIPHER;
use evp_cipher::EVP_CIPHER_CTX;
use evp_cipher::EVP_CIPHER_CTX_get_tag;
use evp_cipher::EVP_CIPHER_CTX_new;
use evp_cipher::EVP_CIPHER_CTX_set_ivlen;
use evp_cipher::EVP_CIPHER_CTX_set_key_length;
use evp_cipher::EVP_CIPH_GCM_MODE;
use evp_cipher::EVP_CipherFinal_ex;
use evp_cipher::EVP_CipherInit_ex;
use evp_cipher::EVP_CipherInit_reuse;
use evp_cipher::EVP_CipherUpdateAAD;

pub const EVP_GCM_TLS_TAG_LEN: usize = 16;

#[derive(Clone, Copy)]
pub struct GMAC_CTX {
    pub ctx: EVP_CIPHER_CTX,
}

pub fn gmac_new() -> GMAC_CTX {
    GMAC_CTX { ctx: EVP_CIPHER_CTX_new() }
}

pub fn gmac_size() -> usize {
    EVP_GCM_TLS_TAG_LEN
}

// cipher must be in GCM mode. iv may have 1 to 128 bytes.
pub fn gmac_init(macctx: &mut GMAC_CTX, cipher: &EVP_CIPHER, key: &[u8], iv: &[u8]) -> i32 {
    if cipher.mode != EVP_CIPH_GCM_MODE {
        return 0;
    }
    if EVP_CipherInit_ex(&mut macctx.ctx, cipher, &[], &[], true) != 1 {
        return 0;
    }
    if EVP_CIPHER_CTX_set_key_length(&macctx.ctx, key.len()) != 1 {
        return 0;
    }
    if EVP_CipherInit_reuse(&mut macctx.ctx, key, &[]) != 1 {
        return 0;
    }
    gmac_init_reuse(macctx, iv)
}

// Starts a new message under the same key. It needs an iv of its own: two
// messages with the same one give the hash key away.
pub fn gmac_init_reuse(macctx: &mut GMAC_CTX, iv: &[u8]) -> i32 {
    if EVP_CIPHER_CTX_set_ivlen(&mut macctx.ctx, iv.len()) != 1 {
        return 0;
    }
    EVP_CipherInit_reuse(&mut macctx.ctx, &[], iv)
}

pub fn gmac_update(macctx: &mut GMAC_CTX, data: &[u8]) -> i32 {
    EVP_CipherUpdateAAD(&mut macctx.ctx, data)
}

// Writes 16 bytes to out and their number to outl.
pub fn gmac_final(macctx: &mut GMAC_CTX, out: &mut [u8], outl: &mut usize) -> i32 {
    if out.len() < EVP_GCM_TLS_TAG_LEN {
        return 0;
    }
    let mut none = [0u8; 1];
    let mut hlen = 0usize;
    if EVP_CipherFinal_ex(&mut macctx.ctx, &mut none, &mut hlen) != 1 {
        return 0;
    }
    if EVP_CIPHER_CTX_get_tag(&mut macctx.ctx, &mut out[0..EVP_GCM_TLS_TAG_LEN]) != 1 {
        return 0;
    }
    *outl = EVP_GCM_TLS_TAG_LEN;
    1
}
