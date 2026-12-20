// Copyright 2026 The openssl-rattle Authors
// SPDX-License-Identifier: GPL-3.0-only
//
// Compares the proved GHASH with the one in the port of
// crypto/modes/gcm128.c. That one is a part of GCM: the tag of a message
// without text is the hash of its additional data and their length, plus the
// encryption of the first counter block.

#![allow(non_snake_case)]

use aes::aes_core::AES_KEY;
use aes::aes_core::AES_encrypt;
use aes::aes_core::AES_set_encrypt_key;
use ghash::GHASH;
use ghash::GHASH_init;
use ghash::GHASH_update;
use modes::BLOCK128;
use modes::gcm128::CRYPTO_gcm128_aad;
use modes::gcm128::CRYPTO_gcm128_init;
use modes::gcm128::CRYPTO_gcm128_setiv;
use modes::gcm128::CRYPTO_gcm128_tag;

// Bytes that differ from one seed to the next.
fn message(n: usize, seed: u32) -> Vec<u8> {
    let mut x = seed.wrapping_mul(2654435761);
    let mut v = Vec::new();
    let mut i = 0;
    while i < n {
        x = x.wrapping_mul(1664525).wrapping_add(1013904223);
        v.push((x >> 24) as u8);
        i += 1;
    }
    v
}

// The text with zeros up to a whole block, and then its length in bits.
fn with_length(text: &[u8]) -> Vec<u8> {
    let mut v = testutil::copy_range(text, 0, text.len());
    while v.len() % 16 != 0 {
        v.push(0);
    }
    testutil::append(&mut v, &(8 * text.len() as u64).to_be_bytes());
    testutil::append(&mut v, &[0u8; 8]);
    v
}

fn agree(n: usize) -> bool {
    let mut k = AES_KEY::new();
    AES_set_encrypt_key(&message(16, (1000 + n) as u32), 128, &mut k);
    let h = AES_encrypt(&[0u8; 16], &k);
    let text = message(n, n as u32);

    let mut port = CRYPTO_gcm128_init(&BLOCK128::AES_encrypt(k));
    CRYPTO_gcm128_setiv(&mut port, &[7u8; 12]);
    CRYPTO_gcm128_aad(&mut port, &text);
    let mut want = CRYPTO_gcm128_tag(&mut port);
    let mut i = 0;
    while i < 16 {
        want[i] ^= port.EK0[i];
        i += 1;
    }

    // all at once, and in two parts of which the first has whole blocks
    let all = with_length(&text);
    let key = GHASH_init(&h);
    let cut = n / 32 * 16;
    let first = GHASH_update(&key, 0, &all[0..cut]);
    let both = GHASH_update(&key, first, &all[cut..all.len()]);
    testutil::eq(&GHASH(&h, &all), &want) && testutil::eq(&both.to_be_bytes(), &want)
}

fn main() {
    let mut r = testutil::report_new();
    let mut n = 0;
    while n <= 300 {
        testutil::check(&mut r, agree(n), n, "DIFFERS_FROM_PORT");
        n += 1;
    }
    testutil::finish("ghash_test", &r);
}
