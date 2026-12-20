// Copyright 2026 The openssl-rattle Authors
// SPDX-License-Identifier: GPL-3.0-only
//
// Runs the proved GCM over the GCM stanzas of evpciph_aes_common.txt, and
// compares it with the port of crypto/modes/gcm128.c.

#![allow(non_snake_case)]

use aes_gcm::AES_GCM_ERROR;
use aes_gcm::AES_GCM_KEY;
use aes_gcm::AES_GCM_open;
use aes_gcm::AES_GCM_seal;
use ghash::GHASH;
use modes::BLOCK128;
use modes::gcm128::CRYPTO_gcm128_aad;
use modes::gcm128::CRYPTO_gcm128_encrypt;
use modes::gcm128::CRYPTO_gcm128_init;
use modes::gcm128::CRYPTO_gcm128_setiv;
use modes::gcm128::CRYPTO_gcm128_tag;
use testutil::Report;
use testutil::Stanza;

struct Message {
    key: Vec<u8>,
    iv: Vec<u8>,
    aad: Vec<u8>,
    text: Vec<u8>,
}

struct Sealed {
    text: Vec<u8>,
    tag: [u8; 16],
}

fn copy(v: &[u8]) -> Vec<u8> {
    testutil::copy_range(v, 0, v.len())
}

fn seal(m: &Message) -> Option<Sealed> {
    let key = AES_GCM_KEY::new(&m.key)?;
    let mut text = copy(&m.text);
    match AES_GCM_seal(&key, &m.iv, &m.aad, &mut text) {
        Ok(tag) => Some(Sealed { text: text, tag: tag }),
        Err(_) => None,
    }
}

// Whether opening gives m.text.
fn opens(m: &Message, s: &Sealed) -> bool {
    match AES_GCM_KEY::new(&m.key) {
        Some(key) => {
            let mut text = copy(&s.text);
            match AES_GCM_open(&key, &m.iv, &m.aad, &mut text, &s.tag) {
                Ok(_) => testutil::eq(&text, &m.text),
                Err(_) => false,
            }
        }
        None => false,
    }
}

// Whether opening says that the tag is wrong, and leaves the buffer alone.
fn refuses(m: &Message, s: &Sealed) -> bool {
    match AES_GCM_KEY::new(&m.key) {
        Some(key) => {
            let mut text = copy(&s.text);
            match AES_GCM_open(&key, &m.iv, &m.aad, &mut text, &s.tag) {
                Err(AES_GCM_ERROR::Tag) => testutil::eq(&text, &s.text),
                _ => false,
            }
        }
        None => false,
    }
}

// The tag in the file, as 16 bytes.
fn block(v: &[u8]) -> Option<[u8; 16]> {
    if v.len() == 16 { Some(modes::get_block(v, 0)) } else { None }
}

// The file spells some names in capitals.
fn lower(v: &[u8]) -> Vec<u8> {
    let mut out = copy(v);
    let mut i = 0;
    while i < out.len() {
        out[i] = out[i].to_ascii_lowercase();
        i += 1;
    }
    out
}

// Some stanzas have a shorter tag, which is the start of the whole one.
fn vector(st: &Stanza, r: &mut Report) {
    let name = lower(&testutil::get(st, b"Cipher"));
    if !testutil::eq(&name, b"aes-128-gcm")
        && !testutil::eq(&name, b"aes-192-gcm")
        && !testutil::eq(&name, b"aes-256-gcm")
    {
        return;
    }
    let mut ok = true;
    let m = Message {
        key: bin(st, b"Key", &mut ok),
        iv: bin(st, b"IV", &mut ok),
        aad: bin(st, b"AAD", &mut ok),
        text: bin(st, b"Plaintext", &mut ok),
    };
    let secret = bin(st, b"Ciphertext", &mut ok);
    let tag = bin(st, b"Tag", &mut ok);
    if !ok {
        testutil::failed(r, st.line, "bad value");
        return;
    }
    if testutil::has(st, b"Result") {
        let right = match block(&tag) {
            Some(t) => refuses(&m, &Sealed { text: secret, tag: t }),
            None => false,
        };
        testutil::check(r, right, st.line, "NOT_REFUSED");
        return;
    }
    let right = match seal(&m) {
        Some(s) => testutil::eq(&s.text, &secret) && testutil::starts_with(&s.tag, &tag) && opens(&m, &s),
        None => false,
    };
    testutil::check(r, right, st.line, "CIPHER_MISMATCH");
}

// A value, or nothing if the stanza doesn't have it.
fn bin(st: &Stanza, key: &[u8], ok: &mut bool) -> Vec<u8> {
    if !testutil::has(st, key) {
        return Vec::new();
    }
    match testutil::parse_bin(&testutil::get(st, key)) {
        Some(v) => v,
        None => {
            *ok = false;
            Vec::new()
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

fn by_port(m: &Message) -> Sealed {
    let mut k = aes::aes_core::AES_KEY::new();
    aes::aes_core::AES_set_encrypt_key(&m.key, 8 * m.key.len(), &mut k);
    let mut ctx = CRYPTO_gcm128_init(&BLOCK128::AES_encrypt(k));
    CRYPTO_gcm128_setiv(&mut ctx, &m.iv);
    CRYPTO_gcm128_aad(&mut ctx, &m.aad);
    let mut text = testutil::zeros(m.text.len());
    CRYPTO_gcm128_encrypt(&mut ctx, &m.text, &mut text);
    Sealed { text: text, tag: CRYPTO_gcm128_tag(&mut ctx) }
}

// Sealing does the same as the port, and opening undoes it.
fn agree(m: &Message) -> bool {
    let want = by_port(m);
    match seal(m) {
        Some(s) => testutil::eq(&s.text, &want.text) && testutil::eq(&s.tag, &want.tag) && opens(m, &s),
        None => false,
    }
}

// The bytes with bit `bit` changed, counted around.
fn spoiled(v: &[u8], bit: usize) -> Vec<u8> {
    let mut out = copy(v);
    if out.len() > 0 {
        let i = bit / 8 % out.len();
        out[i] ^= 1 << (bit % 8);
    }
    out
}

// Opening refuses the message once one bit of it is another one.
fn guards(m: &Message, bit: usize) -> bool {
    let s = match seal(m) {
        Some(s) => s,
        None => return false,
    };
    let tag = modes::get_block(&spoiled(&s.tag, bit), 0);
    let mut ok = refuses(m, &Sealed { text: copy(&s.text), tag: tag });
    let iv = Message { key: copy(&m.key), iv: spoiled(&m.iv, bit), aad: copy(&m.aad), text: Vec::new() };
    ok = ok && refuses(&iv, &s);
    if m.aad.len() > 0 {
        let aad = Message { key: copy(&m.key), iv: copy(&m.iv), aad: spoiled(&m.aad, bit), text: Vec::new() };
        ok = ok && refuses(&aad, &s);
    }
    if s.text.len() > 0 {
        ok = ok && refuses(m, &Sealed { text: spoiled(&s.text, bit), tag: s.tag });
    }
    ok
}

// Every length up to 600 bytes of the text, of the additional data and of the
// IV, for each size of key.
fn compare(r: &mut Report) {
    let sizes: [usize; 3] = [16, 24, 32];
    let mut n = 0;
    while n <= 600 {
        let mut ok = true;
        let mut s = 0;
        while s < 3 {
            let seed = (10 * n + s) as u32;
            let mut m = Message {
                key: message(sizes[s], seed),
                iv: message(12, 1000 + seed),
                aad: message(n * 7 % 50, 2000 + seed),
                text: message(n, 3000 + seed),
            };
            ok = ok && agree(&m) && guards(&m, n + 601 * s);
            m.aad = message(n, 4000 + seed);
            m.text = message(n * 11 % 50, 5000 + seed);
            ok = ok && agree(&m) && guards(&m, n + 601 * s);
            m.iv = message(if n == 0 { 1 } else { n }, 6000 + seed);
            ok = ok && agree(&m) && guards(&m, n + 601 * s);
            s += 1;
        }
        testutil::check(r, ok, n, "DIFFERS_FROM_PORT");
        n += 1;
    }
}

// The product of two blocks is the hash of one with the other as the key.
fn times(a: &[u8; 16], b: &[u8; 16]) -> [u8; 16] {
    GHASH(b, a)
}

// h^(2^128 - 2), which is its inverse.
fn inverse(h: &[u8; 16]) -> [u8; 16] {
    let mut v = *h;
    let mut i = 0;
    while i < 126 {
        v = times(&times(&v, &v), h);
        i += 1;
    }
    times(&v, &v)
}

// The last 32 bits of the counter wrap around in the middle of the text, after
// n + 1 blocks or so: among the 16 that are encrypted first, or later. For
// that, this works out the IV of 16 bytes whose first counter block is a given
// one.
fn wraps(r: &mut Report) {
    let key = message(16, 99);
    let mut k = aes::aes_core::AES_KEY::new();
    aes::aes_core::AES_set_encrypt_key(&key, 128, &mut k);
    let h = aes::aes_core::AES_encrypt(&[0u8; 16], &k);
    let back = inverse(&h);
    let mut n = 0;
    while n < 40 {
        let mut want = modes::get_block(&message(16, 500 + n as u32), 0);
        want[12] = 255;
        want[13] = 255;
        want[14] = 255;
        want[15] = 255 - n as u8;
        let mut iv = times(&want, &back);
        iv[15] ^= 128;
        iv = times(&iv, &back);

        let mut whole = copy(&iv);
        testutil::append(&mut whole, &testutil::zeros(15));
        whole.push(128);
        let m = Message { key: copy(&key), iv: copy(&iv), aad: Vec::new(), text: message(700, 600 + n as u32) };
        let ok = testutil::eq(&GHASH(&h, &whole), &want) && agree(&m);
        testutil::check(r, ok, n, "WRAPS_DIFFERENTLY");
        n += 1;
    }
}

// Only the three sizes of key, and no empty IV.
fn refusals(r: &mut Report) {
    let mut ok = true;
    let mut n = 0;
    while n <= 40 {
        let right = n == 16 || n == 24 || n == 32;
        ok = ok && AES_GCM_KEY::new(&message(n, 1)).is_some() == right;
        n += 1;
    }
    testutil::check(r, ok, 0, "KEY_SIZES");

    let text = message(40, 2);
    let mut v = copy(&text);
    let refused = match AES_GCM_KEY::new(&message(16, 3)) {
        Some(key) => {
            let first = match AES_GCM_seal(&key, &[], &[], &mut v) {
                Err(AES_GCM_ERROR::Length) => true,
                _ => false,
            };
            let second = match AES_GCM_open(&key, &[], &[], &mut v, &[0; 16]) {
                Err(AES_GCM_ERROR::Length) => true,
                _ => false,
            };
            first && second
        }
        None => false,
    };
    testutil::check(r, refused && testutil::eq(&v, &text), 0, "EMPTY_IV");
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
    wraps(&mut r);
    refusals(&mut r);
    testutil::finish("aes_gcm_test", &r);
}
