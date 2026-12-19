// Copyright The OpenSSL Project Authors. All Rights Reserved.
// Licensed under the Apache License 2.0 (the "License").
// Modified for Rattle in 2026. The changes are under GPL-3.0-only.
//
// Port of providers/implementations/ciphers/ciphercommon.c,
// ciphercommon_block.c and cipher_aes_hw.c: ECB, CBC, CFB, OFB and CTR.

use crate::copy_iv;
use crate::EVP_CIPHER;
use crate::EVP_CIPH_CBC_MODE;
use crate::EVP_CIPH_CFB_MODE;
use crate::EVP_CIPH_CTR_MODE;
use crate::EVP_CIPH_ECB_MODE;
use crate::EVP_CIPH_OFB_MODE;
use aes::aes_core::AES_set_decrypt_key;
use aes::aes_core::AES_set_encrypt_key;
use aes::aes_core::AES_KEY;
use modes::block128;
use modes::cbc128::CRYPTO_cbc128_decrypt;
use modes::cbc128::CRYPTO_cbc128_encrypt;
use modes::cfb128::CRYPTO_cfb128_1_encrypt;
use modes::cfb128::CRYPTO_cfb128_8_encrypt;
use modes::cfb128::CRYPTO_cfb128_encrypt;
use modes::ctr128::CRYPTO_ctr128_encrypt;
use modes::get_block;
use modes::ofb128::CRYPTO_ofb128_encrypt;
use modes::put_block;
use modes::BLOCK128;

#[derive(Clone, Copy)]
pub struct PROV_CIPHER_CTX {
    pub cipher: EVP_CIPHER,
    pub block: BLOCK128,
    // the iv as it was set, and as it is now
    pub oiv: [u8; 16],
    pub iv: [u8; 16],
    // a partial block, or the encrypted counter in CTR mode
    pub buf: [u8; 16],
    pub bufsz: usize,
    // how much of the keystream block is used, in the stream modes
    pub num: usize,
    pub enc: bool,
    pub pad: bool,
    pub key_set: bool,
    pub iv_set: bool,
}

// The block cipher under key. The caller has checked the length of the key.
pub fn aes_block(key: &[u8], encrypt: bool) -> BLOCK128 {
    let mut ks = AES_KEY::new();
    if encrypt {
        AES_set_encrypt_key(key, key.len() * 8, &mut ks);
        BLOCK128::AES_encrypt(ks)
    } else {
        AES_set_decrypt_key(key, key.len() * 8, &mut ks);
        BLOCK128::AES_decrypt(ks)
    }
}

pub fn cipher_new(cipher: &EVP_CIPHER, enc: bool) -> PROV_CIPHER_CTX {
    PROV_CIPHER_CTX {
        cipher: *cipher,
        block: BLOCK128::AES_encrypt(AES_KEY::new()),
        oiv: [0u8; 16],
        iv: [0u8; 16],
        buf: [0u8; 16],
        bufsz: 0,
        num: 0,
        enc: enc,
        pad: true,
        key_set: false,
        iv_set: false,
    }
}

fn is_block_mode(mode: u32) -> bool {
    mode == EVP_CIPH_ECB_MODE || mode == EVP_CIPH_CBC_MODE
}

pub fn cipher_init(ctx: &mut PROV_CIPHER_CTX, key: &[u8], iv: &[u8]) -> i32 {
    let mode = ctx.cipher.mode;
    ctx.num = 0;
    ctx.bufsz = 0;
    if iv.len() != 0 && mode != EVP_CIPH_ECB_MODE {
        if iv.len() != ctx.cipher.iv_len {
            return 0;
        }
        copy_iv(&mut ctx.iv, iv);
        ctx.oiv = ctx.iv;
        ctx.iv_set = true;
    }
    if iv.len() == 0
        && ctx.iv_set
        && (mode == EVP_CIPH_CBC_MODE || mode == EVP_CIPH_CFB_MODE || mode == EVP_CIPH_OFB_MODE)
    {
        // a new message that starts from the same iv
        ctx.iv = ctx.oiv;
    }
    if key.len() != 0 {
        if key.len() != ctx.cipher.key_len {
            return 0;
        }
        ctx.block = aes_block(key, ctx.enc || !is_block_mode(mode));
        ctx.key_set = true;
    }
    1
}

fn cipher_ecb(block: &BLOCK128, out: &mut [u8], inp: &[u8]) -> i32 {
    let mut pos = 0;
    while pos < inp.len() {
        put_block(out, pos, &block128(block, &get_block(inp, pos)));
        pos += 16;
    }
    1
}

// The cipher function of the hardware table. out has the length of inp, which
// is whole blocks for ECB and CBC.
fn cipher_hw(c: &mut PROV_CIPHER_CTX, out: &mut [u8], inp: &[u8]) -> i32 {
    let mode = c.cipher.mode;
    if mode == EVP_CIPH_ECB_MODE {
        cipher_ecb(&c.block, out, inp)
    } else if mode == EVP_CIPH_CBC_MODE {
        if c.enc {
            CRYPTO_cbc128_encrypt(inp, out, &c.block, &mut c.iv)
        } else {
            CRYPTO_cbc128_decrypt(inp, out, &c.block, &mut c.iv)
        }
    } else if mode == EVP_CIPH_CFB_MODE {
        if c.cipher.cfb_bits == 1 {
            CRYPTO_cfb128_1_encrypt(inp, out, &c.block, &mut c.iv, c.enc)
        } else if c.cipher.cfb_bits == 8 {
            CRYPTO_cfb128_8_encrypt(inp, out, &c.block, &mut c.iv, c.enc)
        } else {
            CRYPTO_cfb128_encrypt(inp, out, &c.block, &mut c.iv, &mut c.num, c.enc)
        }
    } else if mode == EVP_CIPH_OFB_MODE {
        CRYPTO_ofb128_encrypt(inp, out, &c.block, &mut c.iv, &mut c.num)
    } else if mode == EVP_CIPH_CTR_MODE {
        CRYPTO_ctr128_encrypt(inp, out, &c.block, &mut c.iv, &mut c.buf, &mut c.num)
    } else {
        0
    }
}

pub fn cipher_update(ctx: &mut PROV_CIPHER_CTX, out: &mut [u8], outl: &mut usize, inp: &[u8]) -> i32 {
    if !ctx.key_set {
        return 0;
    }
    if is_block_mode(ctx.cipher.mode) {
        return block_update(ctx, out, outl, inp);
    }
    let len = inp.len();
    if out.len() < len || cipher_hw(ctx, &mut out[0..len], inp) != 1 {
        return 0;
    }
    *outl = len;
    1
}

fn block_update(ctx: &mut PROV_CIPHER_CTX, out: &mut [u8], outl: &mut usize, inp: &[u8]) -> i32 {
    let len = inp.len();
    let mut pos = 0;
    let mut done = 0;

    // first top up a block that an earlier call began
    if ctx.bufsz != 0 {
        while ctx.bufsz < 16 && pos < len {
            ctx.buf[ctx.bufsz] = inp[pos];
            ctx.bufsz += 1;
            pos += 1;
        }
    }
    // When decrypting with padding, a block that ends the data so far is held
    // back, since it may be the last one.
    if ctx.bufsz == 16 && (ctx.enc || pos < len || !ctx.pad) {
        if out.len() < 16 {
            return 0;
        }
        let full = ctx.buf;
        if cipher_hw(ctx, &mut out[0..16], &full) != 1 {
            return 0;
        }
        ctx.bufsz = 0;
        done = 16;
    }

    let mut n = (len - pos) / 16 * 16;
    if n > 0 {
        if !ctx.enc && ctx.pad && n == len - pos {
            n -= 16;
        }
        if out.len() < done + n {
            return 0;
        }
        if cipher_hw(ctx, &mut out[done..done + n], &inp[pos..pos + n]) != 1 {
            return 0;
        }
        done += n;
        pos += n;
    }
    while pos < len {
        ctx.buf[ctx.bufsz] = inp[pos];
        ctx.bufsz += 1;
        pos += 1;
    }
    *outl = done;
    1
}

pub fn cipher_final(ctx: &mut PROV_CIPHER_CTX, out: &mut [u8], outl: &mut usize) -> i32 {
    if !ctx.key_set {
        return 0;
    }
    if !is_block_mode(ctx.cipher.mode) {
        return 1;
    }
    if ctx.enc {
        return block_final_encrypt(ctx, out, outl);
    }
    block_final_decrypt(ctx, out, outl)
}

fn block_final_encrypt(ctx: &mut PROV_CIPHER_CTX, out: &mut [u8], outl: &mut usize) -> i32 {
    if ctx.pad {
        // PKCS#7: each added byte holds how many there are
        let fill = (16 - ctx.bufsz) as u8;
        while ctx.bufsz < 16 {
            ctx.buf[ctx.bufsz] = fill;
            ctx.bufsz += 1;
        }
    } else if ctx.bufsz == 0 {
        return 1;
    } else if ctx.bufsz != 16 {
        return 0;
    }
    if out.len() < 16 {
        return 0;
    }
    let full = ctx.buf;
    if cipher_hw(ctx, &mut out[0..16], &full) != 1 {
        return 0;
    }
    ctx.bufsz = 0;
    *outl = 16;
    1
}

// The length of the data in a padded block, or 16 if the padding is wrong.
// As in C, the time tells the two apart, so a caller must authenticate the
// ciphertext before it gets here.
fn unpadblock(buf: &[u8; 16]) -> usize {
    let pad = buf[15] as usize;
    if pad == 0 || pad > 16 {
        return 16;
    }
    let mut i = 0;
    while i < pad {
        if buf[15 - i] as usize != pad {
            return 16;
        }
        i += 1;
    }
    16 - pad
}

fn block_final_decrypt(ctx: &mut PROV_CIPHER_CTX, out: &mut [u8], outl: &mut usize) -> i32 {
    if ctx.bufsz != 16 {
        return if ctx.bufsz == 0 && !ctx.pad { 1 } else { 0 };
    }
    let full = ctx.buf;
    let mut plain = [0u8; 16];
    if cipher_hw(ctx, &mut plain, &full) != 1 {
        return 0;
    }
    let mut n = 16;
    if ctx.pad {
        n = unpadblock(&plain);
        if n == 16 {
            return 0;
        }
    }
    if out.len() < n {
        return 0;
    }
    let mut i = 0;
    while i < n {
        out[i] = plain[i];
        i += 1;
    }
    ctx.bufsz = 0;
    *outl = n;
    1
}
