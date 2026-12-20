// Copyright The OpenSSL Project Authors. All Rights Reserved.
// Licensed under the Apache License 2.0 (the "License").
// Modified for Rattle in 2026. The changes are under GPL-3.0-only.
//
// Runs the proved counter mode over the CTR stanzas of evpciph_aes_common.txt,
// and compares it with the port of crypto/modes/ctr128.c.

#![allow(non_snake_case)]

use aes_core::AES_KEY;
use aes_core::AES_set_encrypt_key;
use aes_ctr::AES_ctr128_encrypt;
use modes::BLOCK128;
use modes::ctr128::CRYPTO_ctr128_encrypt;
use testutil::Report;
use testutil::Stanza;

// The text under this key and counter block, or nothing if either has a size
// that AES doesn't have.
fn ctr(key: &[u8], iv: &[u8], text: &[u8]) -> Option<Vec<u8>> {
    let mut k = AES_KEY::new();
    if iv.len() != 16 || AES_set_encrypt_key(key, 8 * key.len(), &mut k) != 0 {
        return None;
    }
    let mut v = testutil::copy_range(text, 0, text.len());
    AES_ctr128_encrypt(&mut v, &k, &modes::get_block(iv, 0));
    Some(v)
}

fn same(got: &Option<Vec<u8>>, want: &[u8]) -> bool {
    match got {
        Some(v) => testutil::eq(v, want),
        None => false,
    }
}

fn vector(st: &Stanza, r: &mut Report) {
    let name = testutil::get(st, b"Cipher");
    if !testutil::eq(&name, b"aes-128-ctr")
        && !testutil::eq(&name, b"aes-192-ctr")
        && !testutil::eq(&name, b"aes-256-ctr")
    {
        return;
    }
    let key = testutil::parse_bin(&testutil::get(st, b"Key"));
    let iv = testutil::parse_bin(&testutil::get(st, b"IV"));
    let plain = testutil::parse_bin(&testutil::get(st, b"Plaintext"));
    let secret = testutil::parse_bin(&testutil::get(st, b"Ciphertext"));
    match (key, iv, plain, secret) {
        (Some(k), Some(t), Some(p), Some(c)) => {
            let ok = same(&ctr(&k, &t, &p), &c) && same(&ctr(&k, &t, &c), &p);
            testutil::check(r, ok, st.line, "CIPHER_MISMATCH");
        }
        _ => {
            testutil::failed(r, st.line, "bad value");
        }
    }
}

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

fn agree(key: &[u8], iv: &[u8], text: &[u8]) -> bool {
    let mut k = aes::aes_core::AES_KEY::new();
    aes::aes_core::AES_set_encrypt_key(key, 8 * key.len(), &mut k);
    let mut want = testutil::zeros(text.len());
    let mut counter = modes::get_block(iv, 0);
    let mut stream = [0u8; 16];
    let mut num = 0;
    let block = BLOCK128::AES_encrypt(k);
    let done = CRYPTO_ctr128_encrypt(text, &mut want, &block, &mut counter, &mut stream, &mut num);
    done == 1 && same(&ctr(key, iv, text), &want) && same(&ctr(key, iv, &want), text)
}

// Every length up to 300 bytes, for each size of key, from a counter that is
// somewhere and from some whose last n bytes are all 255, so that the sum
// carries over, for n = 16 past the end.
fn compare(r: &mut Report) {
    let sizes: [usize; 3] = [16, 24, 32];
    let mut n = 0;
    while n <= 300 {
        let mut ok = true;
        let mut s = 0;
        while s < 3 {
            let key = message(sizes[s], (3 * n + s) as u32);
            let text = message(n, 77);
            let mut iv = message(16, (1000 + n) as u32);
            ok = ok && agree(&key, &iv, &text);
            let last = n % 17;
            let mut i = 16 - last;
            while i < 16 {
                iv[i] = 255;
                i += 1;
            }
            ok = ok && agree(&key, &iv, &text);
            s += 1;
        }
        testutil::check(r, ok, n, "DIFFERS_FROM_PORT");
        n += 1;
    }
}

fn main() {
    let mut r = testutil::report_new();
    let files = testutil::load_files();
    let mut i = 0;
    while i < files.len() {
        let stanzas = testutil::parse_stanzas(&files[i]);
        let mut j = 0;
        while j < stanzas.len() {
            vector(&stanzas[j], &mut r);
            j += 1;
        }
        i += 1;
    }
    compare(&mut r);
    testutil::finish("aes_ctr_test", &r);
}
