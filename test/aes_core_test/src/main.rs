// Copyright The OpenSSL Project Authors. All Rights Reserved.
// Licensed under the Apache License 2.0 (the "License").
// Modified for Rattle in 2026. The changes are under GPL-3.0-only.
//
// Runs the proved AES over the ECB stanzas of evpciph_aes_common.txt, and
// compares it with the port of crypto/aes/aes_core.c.

#![allow(non_snake_case)]

use aes_core::AES_KEY;
use aes_core::AES_decrypt;
use aes_core::AES_encrypt;
use aes_core::AES_set_decrypt_key;
use aes_core::AES_set_encrypt_key;
use testutil::Report;
use testutil::Stanza;

fn block(data: &[u8], at: usize) -> [u8; 16] {
    let mut b = [0u8; 16];
    let mut i = 0;
    while i < 16 {
        b[i] = data[at + i];
        i += 1;
    }
    b
}

// Every whole block of data on its own, which is what ECB does.
fn ecb(key: &[u8], data: &[u8], enc: bool) -> Option<Vec<u8>> {
    let mut k = AES_KEY::new();
    let bits = 8 * key.len();
    let ok = if enc { AES_set_encrypt_key(key, bits, &mut k) } else { AES_set_decrypt_key(key, bits, &mut k) };
    if ok != 0 || data.len() % 16 != 0 {
        return None;
    }
    let mut out = Vec::new();
    let mut at = 0;
    while at < data.len() {
        let b = block(data, at);
        let done = if enc { AES_encrypt(&b, &k) } else { AES_decrypt(&b, &k) };
        testutil::append(&mut out, &done);
        at += 16;
    }
    Some(out)
}

fn same(got: &Option<Vec<u8>>, want: &[u8]) -> bool {
    match got {
        Some(v) => testutil::eq(v, want),
        None => false,
    }
}

fn vector(st: &Stanza, r: &mut Report) {
    let name = testutil::get(st, b"Cipher");
    if !testutil::eq(&name, b"AES-128-ECB")
        && !testutil::eq(&name, b"AES-192-ECB")
        && !testutil::eq(&name, b"AES-256-ECB")
    {
        return;
    }
    let key = testutil::parse_bin(&testutil::get(st, b"Key"));
    let plain = testutil::parse_bin(&testutil::get(st, b"Plaintext"));
    let secret = testutil::parse_bin(&testutil::get(st, b"Ciphertext"));
    match (key, plain, secret) {
        (Some(k), Some(p), Some(c)) => {
            let op = testutil::get(st, b"Operation");
            let mut ok = true;
            if !testutil::eq(&op, b"DECRYPT") {
                ok = ok && same(&ecb(&k, &p, true), &c);
            }
            if !testutil::eq(&op, b"ENCRYPT") {
                ok = ok && same(&ecb(&k, &c, false), &p);
            }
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

// Whether the proved AES and the port have the same key schedule, and agree on
// `turns` blocks in both directions, each block made from the one before.
fn agree(key: &[u8], first: [u8; 16], turns: usize) -> bool {
    let bits = 8 * key.len();
    let mut k = AES_KEY::new();
    let mut p = aes::aes_core::AES_KEY::new();
    if AES_set_encrypt_key(key, bits, &mut k) != 0 || aes::aes_core::AES_set_encrypt_key(key, bits, &mut p) != 0 {
        return false;
    }
    let mut ok = k.rounds == p.rounds;
    let mut i = 0;
    while i < 2 * (p.rounds + 1) {
        ok = ok && k.rd_key[i] == p.rd_key[i];
        i += 1;
    }
    let mut b = first;
    i = 0;
    while i < turns {
        let c = AES_encrypt(&b, &k);
        let d = AES_decrypt(&b, &k);
        ok = ok && testutil::eq(&c, &aes::aes_core::AES_encrypt(&b, &p));
        ok = ok && testutil::eq(&d, &aes::aes_core::AES_decrypt(&b, &p));
        ok = ok && testutil::eq(&AES_decrypt(&c, &k), &b) && testutil::eq(&AES_encrypt(&d, &k), &b);
        b = c;
        i += 1;
    }
    ok
}

// 200 keys of each size with 20 blocks each, and then every byte at every
// place of a block.
fn compare(r: &mut Report) {
    let sizes: [usize; 3] = [16, 24, 32];
    let mut s = 0;
    while s < 3 {
        let mut n = 0;
        while n < 200 {
            let key = message(sizes[s], (1000 * s + n) as u32);
            let first = block(&message(16, (5000 + n) as u32), 0);
            testutil::check(r, agree(&key, first, 20), n, "DIFFERS_FROM_PORT");
            n += 1;
        }
        s += 1;
    }
    let mut v = 0;
    while v < 256 {
        let mut ok = true;
        let mut at = 0;
        while at < 16 {
            let mut b = [0u8; 16];
            b[at] = v as u8;
            ok = ok && agree(&message(sizes[at % 3], 7), b, 1);
            at += 1;
        }
        testutil::check(r, ok, v, "DIFFERS_FROM_PORT");
        v += 1;
    }
}

// A size that AES doesn't have, or that isn't the key's, is refused, and the
// old key stays.
fn refusals(r: &mut Report) {
    let key = message(32, 1);
    let b = [7u8; 16];
    let sizes: [usize; 9] = [0, 1, 127, 129, 160, 224, 255, 257, 512];
    let mut k = AES_KEY::new();
    let _ = AES_set_encrypt_key(&key[0..16], 128, &mut k);
    let before = AES_encrypt(&b, &k);
    let mut i = 0;
    while i < sizes.len() {
        let mut ok = AES_set_encrypt_key(&key, sizes[i], &mut k) == -2;
        ok = ok && AES_set_decrypt_key(&key, sizes[i], &mut k) == -2;
        testutil::check(r, ok && testutil::eq(&AES_encrypt(&b, &k), &before), sizes[i], "NOT_REFUSED");
        i += 1;
    }
    let mut n = 0;
    while n <= 32 {
        let mut ok = true;
        if n != 16 {
            ok = ok && AES_set_encrypt_key(&key[0..n], 128, &mut k) == -2;
        }
        if n != 24 {
            ok = ok && AES_set_encrypt_key(&key[0..n], 192, &mut k) == -2;
        }
        if n != 32 {
            ok = ok && AES_set_encrypt_key(&key[0..n], 256, &mut k) == -2;
        }
        testutil::check(r, ok && testutil::eq(&AES_encrypt(&b, &k), &before), n, "NOT_REFUSED");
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
    refusals(&mut r);
    testutil::finish("aes_core_test", &r);
}
