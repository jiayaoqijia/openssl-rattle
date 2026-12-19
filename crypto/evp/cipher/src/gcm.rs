// Copyright The OpenSSL Project Authors. All Rights Reserved.
// Licensed under the Apache License 2.0 (the "License").
// Modified for Rattle in 2026. The changes are under GPL-3.0-only.
//
// Port of providers/implementations/ciphers/ciphercommon_gcm.c, without its
// TLS record functions. There is no random generator in this port yet, so
// encrypting without an iv fails where C would make one up.

use crate::copy_iv;
use crate::generic::aes_block;
use crate::EVP_CIPHER;
use aes::aes_core::AES_KEY;
use modes::gcm128::CRYPTO_gcm128_aad;
use modes::gcm128::CRYPTO_gcm128_decrypt;
use modes::gcm128::CRYPTO_gcm128_encrypt;
use modes::gcm128::CRYPTO_gcm128_finish;
use modes::gcm128::CRYPTO_gcm128_init;
use modes::gcm128::CRYPTO_gcm128_setiv;
use modes::gcm128::CRYPTO_gcm128_tag;
use modes::gcm128::GCM128_CONTEXT;
use modes::BLOCK128;

pub const GCM_IV_MAX_SIZE: usize = 128;
pub const GCM_TAG_MAX_SIZE: usize = 16;

pub const IV_STATE_UNINITIALISED: u32 = 0;
pub const IV_STATE_BUFFERED: u32 = 1; // in iv, not yet in gcm
pub const IV_STATE_COPIED: u32 = 2; // in use
pub const IV_STATE_FINISHED: u32 = 3; // used, and not to be used again

#[derive(Clone, Copy)]
pub struct PROV_GCM_CTX {
    pub keylen: usize,
    pub ivlen: usize,
    // 0 until there is a tag
    pub taglen: usize,
    pub iv_state: u32,
    pub enc: bool,
    pub key_set: bool,
    pub iv: [u8; GCM_IV_MAX_SIZE],
    pub tag: [u8; GCM_TAG_MAX_SIZE],
    pub gcm: GCM128_CONTEXT,
}

pub fn gcm_new(cipher: &EVP_CIPHER, enc: bool) -> PROV_GCM_CTX {
    PROV_GCM_CTX {
        keylen: cipher.key_len,
        ivlen: cipher.iv_len,
        taglen: 0,
        iv_state: IV_STATE_UNINITIALISED,
        enc: enc,
        key_set: false,
        iv: [0u8; GCM_IV_MAX_SIZE],
        tag: [0u8; GCM_TAG_MAX_SIZE],
        gcm: CRYPTO_gcm128_init(&BLOCK128::AES_encrypt(AES_KEY::new())),
    }
}

pub fn gcm_init(ctx: &mut PROV_GCM_CTX, key: &[u8], iv: &[u8]) -> i32 {
    if iv.len() != 0 {
        if iv.len() != ctx.ivlen {
            return 0;
        }
        copy_iv(&mut ctx.iv[0..iv.len()], iv);
        ctx.iv_state = IV_STATE_BUFFERED;
    }
    if key.len() != 0 {
        if key.len() != ctx.keylen {
            return 0;
        }
        ctx.gcm = CRYPTO_gcm128_init(&aes_block(key, true));
        ctx.key_set = true;
        if ctx.iv_state == IV_STATE_COPIED {
            // the new gcm does not have the iv yet (C leaves its counter at 0)
            ctx.iv_state = IV_STATE_BUFFERED;
        }
    }
    1
}

pub fn gcm_set_ivlen(ctx: &mut PROV_GCM_CTX, ivlen: usize) -> i32 {
    if ivlen == 0 || ivlen > GCM_IV_MAX_SIZE {
        return 0;
    }
    if ctx.ivlen != ivlen {
        // an iv of the old length is no longer any good
        if ctx.iv_state != IV_STATE_UNINITIALISED {
            ctx.iv_state = IV_STATE_FINISHED;
        }
        ctx.ivlen = ivlen;
    }
    1
}

pub fn gcm_set_tag(ctx: &mut PROV_GCM_CTX, tag: &[u8]) -> i32 {
    if ctx.enc || tag.len() == 0 || tag.len() > GCM_TAG_MAX_SIZE {
        return 0;
    }
    copy_iv(&mut ctx.tag[0..tag.len()], tag);
    ctx.taglen = tag.len();
    1
}

pub fn gcm_get_tag(ctx: &PROV_GCM_CTX, tag: &mut [u8]) -> i32 {
    if !ctx.enc || ctx.taglen == 0 || tag.len() == 0 || tag.len() > GCM_TAG_MAX_SIZE {
        return 0;
    }
    copy_iv(tag, &ctx.tag);
    1
}

// Gets the iv into place. Returns 0 if there is no key, or no fresh iv.
fn gcm_ready(ctx: &mut PROV_GCM_CTX) -> i32 {
    if !ctx.key_set || ctx.iv_state == IV_STATE_FINISHED || ctx.iv_state == IV_STATE_UNINITIALISED {
        return 0;
    }
    if ctx.iv_state == IV_STATE_BUFFERED {
        CRYPTO_gcm128_setiv(&mut ctx.gcm, &ctx.iv[0..ctx.ivlen]);
        ctx.iv_state = IV_STATE_COPIED;
    }
    1
}

pub fn gcm_aad_update(ctx: &mut PROV_GCM_CTX, aad: &[u8]) -> i32 {
    if aad.len() == 0 {
        return 1;
    }
    if gcm_ready(ctx) != 1 || CRYPTO_gcm128_aad(&mut ctx.gcm, aad) != 0 {
        return 0;
    }
    1
}

pub fn gcm_stream_update(ctx: &mut PROV_GCM_CTX, out: &mut [u8], outl: &mut usize, inp: &[u8]) -> i32 {
    let len = inp.len();
    if len == 0 {
        return 1;
    }
    if out.len() < len || gcm_ready(ctx) != 1 {
        return 0;
    }
    let rv = if ctx.enc {
        CRYPTO_gcm128_encrypt(&mut ctx.gcm, inp, out)
    } else {
        CRYPTO_gcm128_decrypt(&mut ctx.gcm, inp, out)
    };
    if rv != 0 {
        return 0;
    }
    *outl = len;
    1
}

pub fn gcm_stream_final(ctx: &mut PROV_GCM_CTX) -> i32 {
    if gcm_ready(ctx) != 1 {
        return 0;
    }
    if ctx.enc {
        ctx.tag = CRYPTO_gcm128_tag(&mut ctx.gcm);
        ctx.taglen = GCM_TAG_MAX_SIZE;
    } else {
        if ctx.taglen == 0 {
            return 0;
        }
        if CRYPTO_gcm128_finish(&mut ctx.gcm, &ctx.tag[0..ctx.taglen]) != 0 {
            return 0;
        }
    }
    ctx.iv_state = IV_STATE_FINISHED;
    1
}
