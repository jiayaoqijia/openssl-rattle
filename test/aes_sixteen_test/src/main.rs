// Copyright 2026 The openssl-rattle Authors
// SPDX-License-Identifier: GPL-3.0-only
//
// Runs the proved AES for 16 blocks over the ECB stanzas of
// evpciph_aes_common.txt, with each block in each of the 16 places, and
// compares it with the port of crypto/aes/aes_core.c.

#![allow(non_snake_case)]

use aes_core::AES_KEY;
use aes_core::AES_set_encrypt_key;
use aes_sixteen::AES_PLANES;
use aes_sixteen::AES_encrypt16;
use testutil::Report;
use testutil::Stanza;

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

fn sixteen(seed: u32) -> [u8; 256] {
    let v = message(256, seed);
    let mut out = [0u8; 256];
    let mut i = 0;
    while i < 256 {
        out[i] = v[i];
        i += 1;
    }
    out
}

fn planes(key: &[u8]) -> Option<AES_PLANES> {
    let mut k = AES_KEY::new();
    if AES_set_encrypt_key(key, 8 * key.len(), &mut k) != 0 {
        return None;
    }
    Some(AES_PLANES::new(&k))
}

// Whether each whole block of `plain` becomes that of `secret`, wherever it
// stands among 15 others.
fn places(key: &[u8], plain: &[u8], secret: &[u8], seed: u32) -> bool {
    let k = match planes(key) {
        Some(k) => k,
        None => return false,
    };
    if plain.len() != secret.len() || plain.len() % 16 != 0 {
        return false;
    }
    let mut ok = true;
    let mut at = 0;
    while at < plain.len() {
        let mut place = 0;
        while place < 16 {
            let mut inp = sixteen(seed);
            let mut i = 0;
            while i < 16 {
                inp[16 * place + i] = plain[at + i];
                i += 1;
            }
            let out = AES_encrypt16(&inp, &k);
            ok = ok && testutil::eq(&out[16 * place..16 * place + 16], &secret[at..at + 16]);
            place += 1;
        }
        at += 16;
    }
    ok
}

fn vector(st: &Stanza, r: &mut Report) {
    let name = testutil::get(st, b"Cipher");
    if !testutil::eq(&name, b"AES-128-ECB")
        && !testutil::eq(&name, b"AES-192-ECB")
        && !testutil::eq(&name, b"AES-256-ECB")
    {
        return;
    }
    if testutil::eq(&testutil::get(st, b"Operation"), b"DECRYPT") {
        return;
    }
    let key = testutil::parse_bin(&testutil::get(st, b"Key"));
    let plain = testutil::parse_bin(&testutil::get(st, b"Plaintext"));
    let secret = testutil::parse_bin(&testutil::get(st, b"Ciphertext"));
    match (key, plain, secret) {
        (Some(k), Some(p), Some(c)) => {
            testutil::check(r, places(&k, &p, &c, st.line as u32), st.line, "CIPHER_MISMATCH");
        }
        _ => {
            testutil::failed(r, st.line, "bad value");
        }
    }
}

// Whether all 16 blocks come out as the port gives them, one after another.
fn agree(key: &[u8], seed: u32) -> bool {
    let k = match planes(key) {
        Some(k) => k,
        None => return false,
    };
    let mut p = aes::aes_core::AES_KEY::new();
    aes::aes_core::AES_set_encrypt_key(key, 8 * key.len(), &mut p);
    let inp = sixteen(seed);
    let out = AES_encrypt16(&inp, &k);
    let mut ok = true;
    let mut j = 0;
    while j < 16 {
        let mut b = [0u8; 16];
        let mut i = 0;
        while i < 16 {
            b[i] = inp[16 * j + i];
            i += 1;
        }
        ok = ok && testutil::eq(&out[16 * j..16 * j + 16], &aes::aes_core::AES_encrypt(&b, &p));
        j += 1;
    }
    ok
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
    let sizes: [usize; 3] = [16, 24, 32];
    let mut n = 0;
    while n < 300 {
        let key = message(sizes[n % 3], n as u32);
        testutil::check(&mut r, agree(&key, 7000 + n as u32), n, "DIFFERS_FROM_PORT");
        n += 1;
    }
    testutil::finish("aes_sixteen_test", &r);
}
