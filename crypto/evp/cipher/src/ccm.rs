// Copyright The OpenSSL Project Authors. All Rights Reserved.
// Licensed under the Apache License 2.0 (the "License").
// Modified for Rattle in 2026. The changes are under GPL-3.0-only.
//
// Port of providers/implementations/ciphers/ciphercommon_ccm.c, without its
// TLS record functions. The message must come in one update.

use crate::copy_iv;
use crate::generic::aes_block;
use crate::EVP_CIPHER;
use aes::aes_core::AES_KEY;
use modes::ccm128::CRYPTO_ccm128_aad;
use modes::ccm128::CRYPTO_ccm128_decrypt;
use modes::ccm128::CRYPTO_ccm128_encrypt;
use modes::ccm128::CRYPTO_ccm128_init;
use modes::ccm128::CRYPTO_ccm128_setiv;
use modes::ccm128::CRYPTO_ccm128_tag;
use modes::ccm128::CCM128_CONTEXT;
use modes::CRYPTO_memcmp;
use modes::OPENSSL_cleanse;
use modes::BLOCK128;

#[derive(Clone, Copy)]
pub struct PROV_CCM_CTX {
    pub keylen: usize,
    // the size of the length field, and of the tag
    pub l: usize,
    pub m: usize,
    pub enc: bool,
    pub key_set: bool,
    pub iv_set: bool,
    pub tag_set: bool,
    pub len_set: bool,
    pub iv: [u8; 16],
    pub tag: [u8; 16],
    pub ccm: CCM128_CONTEXT,
}

pub fn ccm_new(cipher: &EVP_CIPHER, enc: bool) -> PROV_CCM_CTX {
    PROV_CCM_CTX {
        keylen: cipher.key_len,
        l: 8,
        m: 12,
        enc: enc,
        key_set: false,
        iv_set: false,
        tag_set: false,
        len_set: false,
        iv: [0u8; 16],
        tag: [0u8; 16],
        ccm: CRYPTO_ccm128_init(12, 8, &BLOCK128::AES_encrypt(AES_KEY::new())),
    }
}

pub fn ccm_get_ivlen(ctx: &PROV_CCM_CTX) -> usize {
    15 - ctx.l
}

// The lengths of the iv and the tag must be set before the key.
pub fn ccm_init(ctx: &mut PROV_CCM_CTX, key: &[u8], iv: &[u8]) -> i32 {
    if iv.len() != 0 {
        if iv.len() != ccm_get_ivlen(ctx) {
            return 0;
        }
        copy_iv(&mut ctx.iv[0..iv.len()], iv);
        ctx.iv_set = true;
    }
    if key.len() != 0 {
        if key.len() != ctx.keylen {
            return 0;
        }
        ctx.ccm = CRYPTO_ccm128_init(ctx.m, ctx.l, &aes_block(key, true));
        ctx.key_set = true;
    }
    1
}

pub fn ccm_set_ivlen(ctx: &mut PROV_CCM_CTX, ivlen: usize) -> i32 {
    if ivlen < 7 || ivlen > 13 {
        return 0;
    }
    let l = 15 - ivlen;
    if ctx.l != l {
        ctx.l = l;
        ctx.iv_set = false;
    }
    1
}

pub fn ccm_set_taglen(ctx: &mut PROV_CCM_CTX, taglen: usize) -> i32 {
    if taglen % 2 != 0 || taglen < 4 || taglen > 16 {
        return 0;
    }
    ctx.m = taglen;
    1
}

pub fn ccm_set_tag(ctx: &mut PROV_CCM_CTX, tag: &[u8]) -> i32 {
    if ctx.enc || ccm_set_taglen(ctx, tag.len()) != 1 {
        return 0;
    }
    copy_iv(&mut ctx.tag[0..tag.len()], tag);
    ctx.tag_set = true;
    1
}

// The tag can be read once, and ends the message.
pub fn ccm_get_tag(ctx: &mut PROV_CCM_CTX, tag: &mut [u8]) -> i32 {
    if !ctx.enc || !ctx.tag_set {
        return 0;
    }
    if CRYPTO_ccm128_tag(&ctx.ccm, tag) == 0 {
        return 0;
    }
    ctx.tag_set = false;
    ctx.iv_set = false;
    ctx.len_set = false;
    1
}

pub fn ccm_set_length(ctx: &mut PROV_CCM_CTX, mlen: usize) -> i32 {
    if !ctx.key_set || !ctx.iv_set {
        return 0;
    }
    let ivlen = ccm_get_ivlen(ctx);
    if CRYPTO_ccm128_setiv(&mut ctx.ccm, &ctx.iv[0..ivlen], mlen) != 0 {
        return 0;
    }
    ctx.len_set = true;
    1
}

pub fn ccm_aad_update(ctx: &mut PROV_CCM_CTX, aad: &[u8]) -> i32 {
    if !ctx.key_set || !ctx.iv_set {
        return 0;
    }
    if !ctx.len_set && aad.len() != 0 {
        return 0;
    }
    CRYPTO_ccm128_aad(&mut ctx.ccm, aad);
    1
}

fn ccm_auth_decrypt(ctx: &mut PROV_CCM_CTX, out: &mut [u8], inp: &[u8]) -> i32 {
    let m = ctx.m;
    let mut ok = CRYPTO_ccm128_decrypt(&mut ctx.ccm, inp, out) == 0;
    if ok {
        let mut tag = [0u8; 16];
        ok = CRYPTO_ccm128_tag(&ctx.ccm, &mut tag[0..m]) != 0 && CRYPTO_memcmp(&tag[0..m], &ctx.tag[0..m]) == 0;
    }
    if !ok {
        OPENSSL_cleanse(out);
        return 0;
    }
    1
}

pub fn ccm_stream_update(ctx: &mut PROV_CCM_CTX, out: &mut [u8], outl: &mut usize, inp: &[u8]) -> i32 {
    let len = inp.len();
    if out.len() < len || !ctx.key_set || !ctx.iv_set {
        return 0;
    }
    if !ctx.len_set && ccm_set_length(ctx, len) != 1 {
        return 0;
    }
    if ctx.enc {
        if CRYPTO_ccm128_encrypt(&mut ctx.ccm, inp, &mut out[0..len]) != 0 {
            return 0;
        }
        ctx.tag_set = true;
    } else {
        if !ctx.tag_set {
            return 0;
        }
        if ccm_auth_decrypt(ctx, &mut out[0..len], inp) != 1 {
            return 0;
        }
        // finished: another call must fail
        ctx.iv_set = false;
        ctx.tag_set = false;
        ctx.len_set = false;
    }
    *outl = len;
    1
}

// If there was no update, the message is empty, and this processes it.
pub fn ccm_stream_final(ctx: &mut PROV_CCM_CTX) -> i32 {
    if !ctx.key_set {
        return 0;
    }
    if ctx.iv_set && (!ctx.enc || !ctx.tag_set) {
        let mut none = [0u8; 1];
        let mut n = 0usize;
        return ccm_stream_update(ctx, &mut none, &mut n, &[]);
    }
    1
}
