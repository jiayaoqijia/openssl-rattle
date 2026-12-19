// Copyright The OpenSSL Project Authors. All Rights Reserved.
// Licensed under the Apache License 2.0 (the "License").
// Modified for Rattle in 2026. The changes are under GPL-3.0-only.
//
// Port of crypto/hmac/hmac.c.

#![allow(non_snake_case, non_camel_case_types, non_upper_case_globals)]

use evp_md::EVP_DigestFinal_ex;
use evp_md::EVP_DigestInit_ex;
use evp_md::EVP_DigestUpdate;
use evp_md::EVP_MD_CTX_new;
use evp_md::EVP_MD_get_block_size;
use evp_md::EVP_MD_get_size;
use evp_md::EVP_MD_xof;
use evp_md::EVP_MAX_MD_SIZE;
use evp_md::EVP_MD;
use evp_md::EVP_MD_CTX;

// The largest block is SHA3-224's rate, 144 bytes.
pub const HMAC_MAX_MD_CBLOCK_SIZE: usize = 144;

#[derive(Clone, Copy)]
pub struct HMAC_CTX {
    pub md: EVP_MD,
    pub md_ctx: EVP_MD_CTX,
    pub i_ctx: EVP_MD_CTX,
    pub o_ctx: EVP_MD_CTX,
    pub ready: bool,
}

pub fn HMAC_CTX_new() -> HMAC_CTX {
    HMAC_CTX {
        md: EVP_MD::SHA256,
        md_ctx: EVP_MD_CTX_new(),
        i_ctx: EVP_MD_CTX_new(),
        o_ctx: EVP_MD_CTX_new(),
        ready: false,
    }
}

pub fn HMAC_CTX_copy(dctx: &mut HMAC_CTX, sctx: &HMAC_CTX) -> i32 {
    *dctx = *sctx;
    1
}

pub fn HMAC_size(ctx: &HMAC_CTX) -> usize {
    EVP_MD_get_size(ctx.md)
}

// Sets the key and the digest. XOFs are refused, as in OpenSSL.
pub fn HMAC_Init_ex(ctx: &mut HMAC_CTX, key: &[u8], md: EVP_MD) -> i32 {
    if EVP_MD_xof(md) {
        return 0;
    }
    let block = EVP_MD_get_block_size(md);
    if block > HMAC_MAX_MD_CBLOCK_SIZE {
        return 0;
    }
    ctx.md = md;

    let mut keytmp = [0u8; 144];
    if key.len() > block {
        let mut h = [0u8; 64];
        let mut hlen = 0usize;
        let mut c = EVP_MD_CTX_new();
        if EVP_DigestInit_ex(&mut c, md) != 1
            || EVP_DigestUpdate(&mut c, key) != 1
            || EVP_DigestFinal_ex(&mut c, &mut h, &mut hlen) != 1
        {
            return 0;
        }
        let mut i = 0;
        while i < hlen {
            keytmp[i] = h[i];
            h[i] = 0;
            i += 1;
        }
    } else {
        let mut i = 0;
        while i < key.len() {
            keytmp[i] = key[i];
            i += 1;
        }
    }

    let mut pad = [0u8; 144];
    let mut i = 0;
    while i < block {
        pad[i] = 0x36 ^ keytmp[i];
        i += 1;
    }
    if EVP_DigestInit_ex(&mut ctx.i_ctx, md) != 1
        || EVP_DigestUpdate(&mut ctx.i_ctx, &pad[0..block]) != 1
    {
        return 0;
    }

    i = 0;
    while i < block {
        pad[i] = 0x5c ^ keytmp[i];
        i += 1;
    }
    if EVP_DigestInit_ex(&mut ctx.o_ctx, md) != 1
        || EVP_DigestUpdate(&mut ctx.o_ctx, &pad[0..block]) != 1
    {
        return 0;
    }

    i = 0;
    while i < 144 {
        keytmp[i] = 0;
        pad[i] = 0;
        i += 1;
    }
    ctx.md_ctx = ctx.i_ctx;
    ctx.ready = true;
    1
}

// Starts a new message under the key that is already set.
pub fn HMAC_Init_reuse(ctx: &mut HMAC_CTX) -> i32 {
    if !ctx.ready {
        return 0;
    }
    ctx.md_ctx = ctx.i_ctx;
    1
}

pub fn HMAC_Update(ctx: &mut HMAC_CTX, data: &[u8]) -> i32 {
    if !ctx.ready {
        return 0;
    }
    EVP_DigestUpdate(&mut ctx.md_ctx, data)
}

pub fn HMAC_Final(ctx: &mut HMAC_CTX, md: &mut [u8], len: &mut usize) -> i32 {
    if !ctx.ready {
        return 0;
    }
    let mut buf = [0u8; 64];
    let mut n = 0usize;
    if EVP_DigestFinal_ex(&mut ctx.md_ctx, &mut buf, &mut n) != 1 {
        return 0;
    }
    ctx.md_ctx = ctx.o_ctx;
    if EVP_DigestUpdate(&mut ctx.md_ctx, &buf[0..n]) != 1 {
        return 0;
    }
    let mut i = 0;
    while i < EVP_MAX_MD_SIZE {
        buf[i] = 0;
        i += 1;
    }
    EVP_DigestFinal_ex(&mut ctx.md_ctx, md, len)
}

pub fn HMAC(md: EVP_MD, key: &[u8], data: &[u8], out: &mut [u8], len: &mut usize) -> i32 {
    let mut c = HMAC_CTX_new();
    if HMAC_Init_ex(&mut c, key, md) != 1 {
        return 0;
    }
    if HMAC_Update(&mut c, data) != 1 {
        return 0;
    }
    HMAC_Final(&mut c, out, len)
}
