// Copyright The OpenSSL Project Authors. All Rights Reserved.
// Licensed under the Apache License 2.0 (the "License").
// Modified for Rattle in 2026. The changes are under GPL-3.0-only.
//
// Runs the proved SHA-512 and its three variants over evpmd_sha.txt, and compares them with the port of
// crypto/sha/sha512.c on every length up to 300 bytes, cut at every place.

use sha512::SHA384;
use sha512::SHA384_Init;
use sha512::SHA512;
use sha512::SHA512_224;
use sha512::SHA512_256;
use sha512::SHA512_CTX;
use sha512::SHA512_Final;
use sha512::SHA512_Init;
use sha512::SHA512_Update;
use sha512::sha512_224_init;
use sha512::sha512_256_init;
use testutil::Report;
use testutil::Stanza;

fn vector(st: &Stanza, r: &mut Report) {
    let name = testutil::get(st, b"Digest");
    let (mut c, size) = if testutil::eq(&name, b"SHA512") {
        (SHA512_Init(), 64)
    } else if testutil::eq(&name, b"SHA384") {
        (SHA384_Init(), 48)
    } else if testutil::eq(&name, b"SHA512-224") {
        (sha512_224_init(), 28)
    } else if testutil::eq(&name, b"SHA512-256") {
        (sha512_256_init(), 32)
    } else {
        return;
    };
    let expected = match testutil::parse_bin(&testutil::get(st, b"Output")) {
        Some(v) => v,
        None => {
            testutil::failed(r, st.line, "bad Output");
            return;
        }
    };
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
            SHA512_Update(&mut c, &input);
            i += 1;
        }
    }
    let md = SHA512_Final(&c);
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

fn with_port(start: &sha::sha512::SHA512_CTX, m: &[u8]) -> [u8; 64] {
    let mut c = *start;
    let mut md = [0u8; 64];
    sha::sha512::SHA512_Update(&mut c, m);
    sha::sha512::SHA512_Final(&mut md, &mut c);
    md
}

fn cut_anywhere(start: &SHA512_CTX, m: &[u8], want: &[u8]) -> bool {
    let mut ok = true;
    let mut cut = 0;
    while cut <= m.len() {
        let mut c = *start;
        SHA512_Update(&mut c, &m[..cut]);
        SHA512_Update(&mut c, &m[cut..]);
        ok = ok && testutil::eq(&SHA512_Final(&c)[..want.len()], want);
        cut += 1;
    }
    ok
}

fn compare(r: &mut Report) {
    let mut n = 0;
    while n <= 300 {
        let m = message(n);
        let w512 = with_port(&sha::sha512::SHA512_CTX::new(), &m);
        let w384 = with_port(&sha::sha512::SHA512_CTX::new384(), &m);
        let w224 = with_port(&sha::sha512::SHA512_CTX::new512_224(), &m);
        let w256 = with_port(&sha::sha512::SHA512_CTX::new512_256(), &m);
        let mut ok = testutil::eq(&SHA512(&m), &w512) && testutil::eq(&SHA384(&m), &w384[..48]);
        ok = ok && testutil::eq(&SHA512_224(&m), &w224[..28]) && testutil::eq(&SHA512_256(&m), &w256[..32]);
        ok = ok && cut_anywhere(&SHA512_Init(), &m, &w512) && cut_anywhere(&SHA384_Init(), &m, &w384[..48]);
        ok = ok && cut_anywhere(&sha512_224_init(), &m, &w224[..28]);
        ok = ok && cut_anywhere(&sha512_256_init(), &m, &w256[..32]);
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
    testutil::finish("sha512_test", &r);
}
