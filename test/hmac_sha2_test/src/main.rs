// Copyright 2026 The openssl-rattle Authors
// SPDX-License-Identifier: GPL-3.0-only
//
// Runs the proved HMAC over the SHA-2 stanzas of evpmac_common.txt, and
// compares it with the port of crypto/hmac/hmac.c on every key of up to 300
// bytes, with texts of several lengths, in two pieces, and with the key reused.

#![allow(non_snake_case)]

use evp_md::EVP_get_digestbyname;
use hmac_sha2::HMAC_SHA224;
use hmac_sha2::HMAC_SHA224_Final;
use hmac_sha2::HMAC_SHA224_Init;
use hmac_sha2::HMAC_SHA256;
use hmac_sha2::HMAC_SHA256_Final;
use hmac_sha2::HMAC_SHA256_Init;
use hmac_sha2::HMAC_SHA256_Init_reuse;
use hmac_sha2::HMAC_SHA256_Update;
use hmac_sha2::HMAC_SHA384;
use hmac_sha2::HMAC_SHA384_Final;
use hmac_sha2::HMAC_SHA384_Init;
use hmac_sha2::HMAC_SHA512;
use hmac_sha2::HMAC_SHA512_Final;
use hmac_sha2::HMAC_SHA512_Init;
use hmac_sha2::HMAC_SHA512_Init_reuse;
use hmac_sha2::HMAC_SHA512_Update;
use testutil::Report;
use testutil::Stanza;

const NAMES: [&[u8]; 4] = [b"SHA224", b"SHA256", b"SHA384", b"SHA512"];

// Whether every way to compute the MAC gives `want`: at once, in two pieces,
// and once more after the key is reused.
fn all_ways(name: &[u8], key: &[u8], text: &[u8], cut: usize, want: &[u8]) -> bool {
    let (a, b) = text.split_at(cut);
    if testutil::eq(name, b"SHA224") || testutil::eq(name, b"SHA256") {
        let short = testutil::eq(name, b"SHA224");
        let mut c = if short { HMAC_SHA224_Init(key) } else { HMAC_SHA256_Init(key) };
        HMAC_SHA256_Update(&mut c, a);
        HMAC_SHA256_Update(&mut c, b);
        let first = c;
        HMAC_SHA256_Init_reuse(&mut c);
        HMAC_SHA256_Update(&mut c, text);
        if short {
            return testutil::eq(&HMAC_SHA224(key, text), want)
                && testutil::eq(&HMAC_SHA224_Final(&first), want)
                && testutil::eq(&HMAC_SHA224_Final(&c), want);
        }
        return testutil::eq(&HMAC_SHA256(key, text), want)
            && testutil::eq(&HMAC_SHA256_Final(&first), want)
            && testutil::eq(&HMAC_SHA256_Final(&c), want);
    }
    let short = testutil::eq(name, b"SHA384");
    let mut c = if short { HMAC_SHA384_Init(key) } else { HMAC_SHA512_Init(key) };
    HMAC_SHA512_Update(&mut c, a);
    HMAC_SHA512_Update(&mut c, b);
    let first = c;
    HMAC_SHA512_Init_reuse(&mut c);
    HMAC_SHA512_Update(&mut c, text);
    if short {
        return testutil::eq(&HMAC_SHA384(key, text), want)
            && testutil::eq(&HMAC_SHA384_Final(&first), want)
            && testutil::eq(&HMAC_SHA384_Final(&c), want);
    }
    testutil::eq(&HMAC_SHA512(key, text), want)
        && testutil::eq(&HMAC_SHA512_Final(&first), want)
        && testutil::eq(&HMAC_SHA512_Final(&c), want)
}

fn vector(st: &Stanza, r: &mut Report) {
    if !testutil::eq(&testutil::get(st, b"MAC"), b"HMAC") {
        return;
    }
    let alg = testutil::get(st, b"Algorithm");
    let mut i = 0;
    while i < NAMES.len() {
        if testutil::eq(&alg, NAMES[i]) && testutil::fips_only(st) {
            // It asks for the limits of OpenSSL's FIPS provider, which is not ported.
            testutil::skipped(r);
        } else if testutil::eq(&alg, NAMES[i]) {
            let key = testutil::parse_bin(&testutil::get(st, b"Key"));
            let text = testutil::parse_bin(&testutil::get(st, b"Input"));
            let want = testutil::parse_bin(&testutil::get(st, b"Output"));
            let ok = match (key, text, want) {
                (Some(key), Some(text), Some(want)) => all_ways(NAMES[i], &key, &text, text.len() / 2, &want),
                _ => false,
            };
            testutil::check(r, ok, st.line, "MAC_MISMATCH");
        }
        i += 1;
    }
}

// Bytes that differ from one length to the next.
fn message(n: usize, seed: u32) -> Vec<u8> {
    let mut x = (n as u32).wrapping_mul(2654435761).wrapping_add(seed);
    let mut v = Vec::new();
    let mut i = 0;
    while i < n {
        x = x.wrapping_mul(1664525).wrapping_add(1013904223);
        v.push((x >> 24) as u8);
        i += 1;
    }
    v
}

fn compare(r: &mut Report) {
    let lengths: [usize; 12] = [0, 1, 28, 55, 56, 63, 64, 111, 112, 127, 128, 300];
    let mut n = 0;
    while n <= 300 {
        let key = message(n, 1);
        let mut ok = true;
        let mut i = 0;
        while i < NAMES.len() {
            let mut j = 0;
            while j < lengths.len() {
                let text = message(lengths[j], n as u32);
                let mut want = [0u8; 64];
                let mut size = 0usize;
                let done = match EVP_get_digestbyname(NAMES[i]) {
                    Some(md) => hmac::HMAC(md, &key, &text, &mut want, &mut size),
                    None => 0,
                };
                ok = ok && done == 1 && all_ways(NAMES[i], &key, &text, n % (text.len() + 1), &want[..size]);
                j += 1;
            }
            i += 1;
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
    testutil::finish("hmac_sha2_test", &r);
}
