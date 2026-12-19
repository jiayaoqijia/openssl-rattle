// Copyright The OpenSSL Project Authors. All Rights Reserved.
// Licensed under the Apache License 2.0 (the "License").
// Modified for Rattle in 2026. The changes are under GPL-3.0-only.
//
// Port of the cipher half of crypto/evp, with the AES ciphers of
// providers/implementations/ciphers behind it.
//
// An empty slice stands for the NULL key or iv of the C functions. Where C
// passes a NULL output or input to EVP_CipherUpdate, there is a function of
// its own: EVP_CipherUpdateAAD and EVP_CIPHER_CTX_set_ccm_length. Functions
// return 1, or 0 on failure.

#![allow(non_snake_case, non_camel_case_types, non_upper_case_globals)]

pub mod ccm;
pub mod gcm;
pub mod generic;
pub mod names;
pub mod wrap;
pub mod xts;

use ccm::PROV_CCM_CTX;
use gcm::PROV_GCM_CTX;
use generic::PROV_CIPHER_CTX;
use wrap::PROV_AES_WRAP_CTX;
use xts::PROV_AES_XTS_CTX;

pub use names::EVP_get_cipherbyname;

pub const EVP_CIPH_ECB_MODE: u32 = 0x1;
pub const EVP_CIPH_CBC_MODE: u32 = 0x2;
pub const EVP_CIPH_CFB_MODE: u32 = 0x3;
pub const EVP_CIPH_OFB_MODE: u32 = 0x4;
pub const EVP_CIPH_CTR_MODE: u32 = 0x5;
pub const EVP_CIPH_GCM_MODE: u32 = 0x6;
pub const EVP_CIPH_CCM_MODE: u32 = 0x7;
pub const EVP_CIPH_XTS_MODE: u32 = 0x10001;
pub const EVP_CIPH_WRAP_MODE: u32 = 0x10002;

pub const EVP_MAX_BLOCK_LENGTH: usize = 32;

#[derive(Clone, Copy)]
pub struct EVP_CIPHER {
    pub mode: u32,
    pub key_len: usize,
    pub iv_len: usize,
    pub block_size: usize,
    // the width of the feedback in CFB mode: 128, 8 or 1
    pub cfb_bits: usize,
    // for key wrap: with padding, and with the inverse cipher
    pub wrap_pad: bool,
    pub wrap_inv: bool,
}

pub fn EVP_CIPHER_get_mode(cipher: &EVP_CIPHER) -> u32 {
    cipher.mode
}

pub fn EVP_CIPHER_get_key_length(cipher: &EVP_CIPHER) -> usize {
    cipher.key_len
}

pub fn EVP_CIPHER_get_iv_length(cipher: &EVP_CIPHER) -> usize {
    cipher.iv_len
}

pub fn EVP_CIPHER_get_block_size(cipher: &EVP_CIPHER) -> usize {
    cipher.block_size
}

// Stands for the provider context that algctx points to.
#[derive(Clone, Copy)]
pub enum CIPHER_ALGCTX {
    None,
    Generic(PROV_CIPHER_CTX),
    GCM(PROV_GCM_CTX),
    CCM(PROV_CCM_CTX),
    XTS(PROV_AES_XTS_CTX),
    Wrap(PROV_AES_WRAP_CTX),
}

// EVP_CIPHER_CTX_copy is an assignment.
#[derive(Clone, Copy)]
pub struct EVP_CIPHER_CTX {
    pub algctx: CIPHER_ALGCTX,
}

pub fn EVP_CIPHER_CTX_new() -> EVP_CIPHER_CTX {
    EVP_CIPHER_CTX { algctx: CIPHER_ALGCTX::None }
}

// Sets the cipher and the direction, and forgets everything else. key and iv
// may follow later, with EVP_CipherInit_reuse.
pub fn EVP_CipherInit_ex(ctx: &mut EVP_CIPHER_CTX, cipher: &EVP_CIPHER, key: &[u8], iv: &[u8], enc: bool) -> i32 {
    ctx.algctx = if cipher.mode == EVP_CIPH_GCM_MODE {
        CIPHER_ALGCTX::GCM(gcm::gcm_new(cipher, enc))
    } else if cipher.mode == EVP_CIPH_CCM_MODE {
        CIPHER_ALGCTX::CCM(ccm::ccm_new(cipher, enc))
    } else if cipher.mode == EVP_CIPH_XTS_MODE {
        CIPHER_ALGCTX::XTS(xts::xts_new(cipher, enc))
    } else if cipher.mode == EVP_CIPH_WRAP_MODE {
        CIPHER_ALGCTX::Wrap(wrap::wrap_new(cipher, enc))
    } else {
        CIPHER_ALGCTX::Generic(generic::cipher_new(cipher, enc))
    };
    EVP_CipherInit_reuse(ctx, key, iv)
}

// EVP_CipherInit_ex with a NULL cipher and -1 for enc: starts a new message
// with the same cipher and direction.
pub fn EVP_CipherInit_reuse(ctx: &mut EVP_CIPHER_CTX, key: &[u8], iv: &[u8]) -> i32 {
    match &mut ctx.algctx {
        CIPHER_ALGCTX::None => 0,
        CIPHER_ALGCTX::Generic(c) => generic::cipher_init(c, key, iv),
        CIPHER_ALGCTX::GCM(c) => gcm::gcm_init(c, key, iv),
        CIPHER_ALGCTX::CCM(c) => ccm::ccm_init(c, key, iv),
        CIPHER_ALGCTX::XTS(c) => xts::xts_init(c, key, iv),
        CIPHER_ALGCTX::Wrap(c) => wrap::wrap_init(c, key, iv),
    }
}

// Sets outl to the number of bytes written to out. With padding, out needs
// room for a block more than inp.
pub fn EVP_CipherUpdate(ctx: &mut EVP_CIPHER_CTX, out: &mut [u8], outl: &mut usize, inp: &[u8]) -> i32 {
    *outl = 0;
    match &mut ctx.algctx {
        CIPHER_ALGCTX::None => 0,
        CIPHER_ALGCTX::Generic(c) => generic::cipher_update(c, out, outl, inp),
        CIPHER_ALGCTX::GCM(c) => gcm::gcm_stream_update(c, out, outl, inp),
        CIPHER_ALGCTX::CCM(c) => ccm::ccm_stream_update(c, out, outl, inp),
        CIPHER_ALGCTX::XTS(c) => xts::xts_stream_update(c, out, outl, inp),
        CIPHER_ALGCTX::Wrap(c) => wrap::wrap_cipher(c, out, outl, inp),
    }
}

// EVP_CipherUpdate with a NULL out: additional data, for GCM and CCM.
pub fn EVP_CipherUpdateAAD(ctx: &mut EVP_CIPHER_CTX, aad: &[u8]) -> i32 {
    match &mut ctx.algctx {
        CIPHER_ALGCTX::GCM(c) => gcm::gcm_aad_update(c, aad),
        CIPHER_ALGCTX::CCM(c) => ccm::ccm_aad_update(c, aad),
        _ => 0,
    }
}

// EVP_CipherUpdate with a NULL out and a NULL in: the length of the message,
// which CCM needs ahead of the additional data.
pub fn EVP_CIPHER_CTX_set_ccm_length(ctx: &mut EVP_CIPHER_CTX, mlen: usize) -> i32 {
    match &mut ctx.algctx {
        CIPHER_ALGCTX::CCM(c) => ccm::ccm_set_length(c, mlen),
        _ => 0,
    }
}

// Ends the message. When decrypting with GCM, only a result of 1 says that
// the output of the updates is authentic.
pub fn EVP_CipherFinal_ex(ctx: &mut EVP_CIPHER_CTX, out: &mut [u8], outl: &mut usize) -> i32 {
    *outl = 0;
    match &mut ctx.algctx {
        CIPHER_ALGCTX::None => 0,
        CIPHER_ALGCTX::Generic(c) => generic::cipher_final(c, out, outl),
        CIPHER_ALGCTX::GCM(c) => gcm::gcm_stream_final(c),
        CIPHER_ALGCTX::CCM(c) => ccm::ccm_stream_final(c),
        CIPHER_ALGCTX::XTS(_) => 1,
        CIPHER_ALGCTX::Wrap(_) => 1,
    }
}

// Padding is on at first. Only ECB and CBC look at it.
pub fn EVP_CIPHER_CTX_set_padding(ctx: &mut EVP_CIPHER_CTX, pad: bool) -> i32 {
    match &mut ctx.algctx {
        CIPHER_ALGCTX::Generic(c) => {
            c.pad = pad;
        }
        _ => {}
    }
    1
}

// The key length of these ciphers is fixed, so this only compares it.
pub fn EVP_CIPHER_CTX_set_key_length(ctx: &EVP_CIPHER_CTX, keylen: usize) -> i32 {
    let have = match &ctx.algctx {
        CIPHER_ALGCTX::None => {
            return 0;
        }
        CIPHER_ALGCTX::Generic(c) => c.cipher.key_len,
        CIPHER_ALGCTX::GCM(c) => c.keylen,
        CIPHER_ALGCTX::CCM(c) => c.keylen,
        CIPHER_ALGCTX::XTS(c) => c.keylen,
        CIPHER_ALGCTX::Wrap(c) => c.cipher.key_len,
    };
    if have == keylen {
        1
    } else {
        0
    }
}

pub fn EVP_CIPHER_CTX_get_iv_length(ctx: &EVP_CIPHER_CTX) -> usize {
    match &ctx.algctx {
        CIPHER_ALGCTX::None => 0,
        CIPHER_ALGCTX::Generic(c) => c.cipher.iv_len,
        CIPHER_ALGCTX::GCM(c) => c.ivlen,
        CIPHER_ALGCTX::CCM(c) => ccm::ccm_get_ivlen(c),
        CIPHER_ALGCTX::XTS(_) => 16,
        CIPHER_ALGCTX::Wrap(c) => c.cipher.iv_len,
    }
}

// EVP_CTRL_AEAD_SET_IVLEN. Comes before the iv.
pub fn EVP_CIPHER_CTX_set_ivlen(ctx: &mut EVP_CIPHER_CTX, ivlen: usize) -> i32 {
    match &mut ctx.algctx {
        CIPHER_ALGCTX::GCM(c) => gcm::gcm_set_ivlen(c, ivlen),
        CIPHER_ALGCTX::CCM(c) => ccm::ccm_set_ivlen(c, ivlen),
        _ => 0,
    }
}

// EVP_CTRL_AEAD_SET_TAG with a NULL tag. Only CCM needs it, ahead of the key.
pub fn EVP_CIPHER_CTX_set_taglen(ctx: &mut EVP_CIPHER_CTX, taglen: usize) -> i32 {
    match &mut ctx.algctx {
        CIPHER_ALGCTX::CCM(c) => ccm::ccm_set_taglen(c, taglen),
        _ => 0,
    }
}

// EVP_CTRL_AEAD_SET_TAG: the expected tag, when decrypting.
pub fn EVP_CIPHER_CTX_set_tag(ctx: &mut EVP_CIPHER_CTX, tag: &[u8]) -> i32 {
    match &mut ctx.algctx {
        CIPHER_ALGCTX::GCM(c) => gcm::gcm_set_tag(c, tag),
        CIPHER_ALGCTX::CCM(c) => ccm::ccm_set_tag(c, tag),
        _ => 0,
    }
}

// EVP_CTRL_AEAD_GET_TAG: fills tag, after encrypting.
pub fn EVP_CIPHER_CTX_get_tag(ctx: &mut EVP_CIPHER_CTX, tag: &mut [u8]) -> i32 {
    match &mut ctx.algctx {
        CIPHER_ALGCTX::GCM(c) => gcm::gcm_get_tag(c, tag),
        CIPHER_ALGCTX::CCM(c) => ccm::ccm_get_tag(c, tag),
        _ => 0,
    }
}

// Fills iv, which must have the length of the iv. For the chained and counter
// modes this is the value that continues the message.
pub fn EVP_CIPHER_CTX_get_updated_iv(ctx: &EVP_CIPHER_CTX, iv: &mut [u8]) -> i32 {
    if iv.len() != EVP_CIPHER_CTX_get_iv_length(ctx) {
        return 0;
    }
    match &ctx.algctx {
        CIPHER_ALGCTX::None => {
            return 0;
        }
        CIPHER_ALGCTX::Generic(c) => copy_iv(iv, &c.iv),
        CIPHER_ALGCTX::GCM(c) => copy_iv(iv, &c.iv),
        CIPHER_ALGCTX::CCM(c) => copy_iv(iv, &c.iv),
        CIPHER_ALGCTX::XTS(c) => copy_iv(iv, &c.iv),
        CIPHER_ALGCTX::Wrap(c) => copy_iv(iv, &c.iv),
    }
    1
}

// Fills dst from the start of src.
pub fn copy_iv(dst: &mut [u8], src: &[u8]) {
    let mut i = 0;
    while i < dst.len() {
        dst[i] = src[i];
        i += 1;
    }
}
