// Copyright The OpenSSL Project Authors. All Rights Reserved.
// Licensed under the Apache License 2.0 (the "License").
// Modified for Rattle in 2026. The changes are under GPL-3.0-only.
//
// Port of OpenSSL crypto/modes: the modes of operation of a 128-bit block
// cipher.

#![allow(non_snake_case, non_camel_case_types, non_upper_case_globals)]

use aes::aes_core::AES_decrypt;
use aes::aes_core::AES_encrypt;
use aes::aes_core::AES_KEY;

pub mod cbc128;
pub mod ccm128;
pub mod cfb128;
pub mod ctr128;
pub mod gcm128;
pub mod ofb128;
pub mod wrap128;
pub mod xts128;

// Stands for a block128_f together with its key argument.
#[derive(Clone, Copy)]
pub enum BLOCK128 {
    AES_encrypt(AES_KEY),
    AES_decrypt(AES_KEY),
}

pub fn block128(block: &BLOCK128, inp: &[u8; 16]) -> [u8; 16] {
    match block {
        BLOCK128::AES_encrypt(key) => AES_encrypt(inp, key),
        BLOCK128::AES_decrypt(key) => AES_decrypt(inp, key),
    }
}

// The 16 bytes of inp at pos.
pub fn get_block(inp: &[u8], pos: usize) -> [u8; 16] {
    let mut b = [0u8; 16];
    let mut i = 0;
    while i < 16 {
        b[i] = inp[pos + i];
        i += 1;
    }
    b
}

pub fn put_block(out: &mut [u8], pos: usize, b: &[u8; 16]) {
    let mut i = 0;
    while i < 16 {
        out[pos + i] = b[i];
        i += 1;
    }
}

pub fn xor_block(a: &[u8; 16], b: &[u8; 16]) -> [u8; 16] {
    let mut r = [0u8; 16];
    let mut i = 0;
    while i < 16 {
        r[i] = a[i] ^ b[i];
        i += 1;
    }
    r
}

pub fn OPENSSL_cleanse(buf: &mut [u8]) {
    let mut i = 0;
    while i < buf.len() {
        buf[i] = 0;
        i += 1;
    }
}

// From crypto/cpuid.c. Returns 0 if the two are equal. The time depends only
// on their length.
pub fn CRYPTO_memcmp(a: &[u8], b: &[u8]) -> i32 {
    if a.len() != b.len() {
        return 1;
    }
    let mut x = 0u8;
    let mut i = 0;
    while i < a.len() {
        x |= a[i] ^ b[i];
        i += 1;
    }
    x as i32
}
