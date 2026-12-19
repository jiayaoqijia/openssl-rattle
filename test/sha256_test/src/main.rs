// Copyright The OpenSSL Project Authors. All Rights Reserved.
// Licensed under the Apache License 2.0 (the "License").
// Modified for Rattle in 2026. The changes are under GPL-3.0-only.
//
// Runs the proved SHA-256 over evpmd_sha.txt, and compares it with the port of
// crypto/sha/sha256.c on every length up to 300 bytes, cut at every place.

use sha256::SHA224;
use sha256::SHA224_Init;
use sha256::SHA256;
use sha256::SHA256_Final;
use sha256::SHA256_Init;
use sha256::SHA256_Update;
use testutil::Report;
use testutil::Stanza;

fn vector(st: &Stanza, r: &mut Report) {
    let name = testutil::get(st, b"Digest");
    let short = testutil::eq(&name, b"SHA224");
    if !short && !testutil::eq(&name, b"SHA256") {
        return;
    }
    let expected = match testutil::parse_bin(&testutil::get(st, b"Output")) {
        Some(v) => v,
        None => {
            testutil::failed(r, st.line, "bad Output");
            return;
        }
    };
    let mut c = if short { SHA224_Init() } else { SHA256_Init() };
    // Each Input may be followed by Ncopy (repeat the bytes) and Count (repeat the update).
    let mut k = 0;
    while k < st.pairs.len() {
        if !testutil::eq(&st.pairs[k].key, b"Input") {
            k += 1;
            continue;
        }
        let once = match testutil::parse_bin(&st.pairs[k].value) {
            Some(v) => v,
            None => {
                testutil::failed(r, st.line, "bad Input");
                return;
            }
        };
        let mut copies = 1;
        let mut count = 1;
        k += 1;
        while k < st.pairs.len() && !testutil::eq(&st.pairs[k].key, b"Input") {
            if testutil::eq(&st.pairs[k].key, b"Ncopy") {
                copies = testutil::parse_usize(&st.pairs[k].value).unwrap_or(1);
            }
            if testutil::eq(&st.pairs[k].key, b"Count") {
                count = testutil::parse_usize(&st.pairs[k].value).unwrap_or(1);
            }
            k += 1;
        }
        let mut input: Vec<u8> = Vec::new();
        let mut i = 0;
        while i < copies {
            testutil::append(&mut input, &once);
            i += 1;
        }
        i = 0;
        while i < count {
            SHA256_Update(&mut c, &input);
            i += 1;
        }
    }
    let md = SHA256_Final(&c);
    let size = if short { 28 } else { 32 };
    testutil::check(r, testutil::eq(&md[..size], &expected), st.line, "DIGEST_MISMATCH");
}

fn message(n: usize) -> Vec<u8> {
    let mut v: Vec<u8> = Vec::new();
    let mut x: u32 = 0x2545f491;
    let mut i = 0;
    while i < n {
        x = x.wrapping_mul(1664525).wrapping_add(1013904223);
        v.push((x >> 24) as u8);
        i += 1;
    }
    v
}

fn compare(r: &mut Report) {
    let mut n = 0;
    while n <= 300 {
        let m = message(n);
        let mut want = [0u8; 32];
        sha::sha256::SHA256(&m, &mut want);
        let mut want224 = [0u8; 28];
        sha::sha256::SHA224(&m, &mut want224);
        let mut ok = testutil::eq(&SHA256(&m), &want) && testutil::eq(&SHA224(&m), &want224);
        let mut cut = 0;
        while cut <= n {
            let mut c = SHA256_Init();
            SHA256_Update(&mut c, &m[..cut]);
            SHA256_Update(&mut c, &m[cut..]);
            ok = ok && testutil::eq(&SHA256_Final(&c), &want);
            cut += 1;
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
    testutil::finish("sha256_test", &r);
}
