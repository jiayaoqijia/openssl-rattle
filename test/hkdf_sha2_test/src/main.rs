// Copyright 2026 The openssl-rattle Authors
// SPDX-License-Identifier: GPL-3.0-only
//
// Runs the proved HKDF over the SHA-2 stanzas of evpkdf_hkdf.txt, which hold
// the test cases of RFC 5869, and over those of evpkdf_tls13_kdf.txt, whose
// steps are HKDF with the labels of RFC 8446. Then it compares the proved HKDF
// with the port of providers/implementations/kdfs/hkdf.c.

use evp_md::EVP_get_digestbyname;
use evp_md::EVP_Digest;
use hkdf_sha2::HKDF_SHA224;
use hkdf_sha2::HKDF_SHA224_Expand;
use hkdf_sha2::HKDF_SHA224_Extract;
use hkdf_sha2::HKDF_SHA256;
use hkdf_sha2::HKDF_SHA256_Expand;
use hkdf_sha2::HKDF_SHA256_Extract;
use hkdf_sha2::HKDF_SHA384;
use hkdf_sha2::HKDF_SHA384_Expand;
use hkdf_sha2::HKDF_SHA384_Extract;
use hkdf_sha2::HKDF_SHA512;
use hkdf_sha2::HKDF_SHA512_Expand;
use hkdf_sha2::HKDF_SHA512_Extract;
use testutil::Report;
use testutil::Stanza;

const NAMES: [&[u8]; 4] = [b"SHA224", b"SHA256", b"SHA384", b"SHA512"];
const NAMES2: [&[u8]; 4] = [b"SHA2-224", b"SHA2-256", b"SHA2-384", b"SHA2-512"];
const SIZES: [usize; 4] = [28, 32, 48, 64];

fn extract(alg: usize, salt: &[u8], ikm: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    if alg == 0 {
        testutil::append(&mut out, &HKDF_SHA224_Extract(salt, ikm));
    } else if alg == 1 {
        testutil::append(&mut out, &HKDF_SHA256_Extract(salt, ikm));
    } else if alg == 2 {
        testutil::append(&mut out, &HKDF_SHA384_Extract(salt, ikm));
    } else {
        testutil::append(&mut out, &HKDF_SHA512_Extract(salt, ikm));
    }
    out
}

fn expand(alg: usize, prk: &[u8], info: &[u8], okm: &mut [u8]) -> i32 {
    if alg == 0 {
        HKDF_SHA224_Expand(prk, info, okm)
    } else if alg == 1 {
        HKDF_SHA256_Expand(prk, info, okm)
    } else if alg == 2 {
        HKDF_SHA384_Expand(prk, info, okm)
    } else {
        HKDF_SHA512_Expand(prk, info, okm)
    }
}

fn both(alg: usize, salt: &[u8], ikm: &[u8], info: &[u8], okm: &mut [u8]) -> i32 {
    if alg == 0 {
        HKDF_SHA224(salt, ikm, info, okm)
    } else if alg == 1 {
        HKDF_SHA256(salt, ikm, info, okm)
    } else if alg == 2 {
        HKDF_SHA384(salt, ikm, info, okm)
    } else {
        HKDF_SHA512(salt, ikm, info, okm)
    }
}

// The value of the first `Ctrl` line that starts with `name:` or `hexname:`.
fn ctrl(st: &Stanza, name: &[u8]) -> Vec<u8> {
    let mut plain = testutil::copy_range(name, 0, name.len());
    plain.push(0x3a);
    let mut hex = testutil::copy_range(b"hex", 0, 3);
    testutil::append(&mut hex, &plain);
    let mut all = Vec::new();
    let mut i = 0;
    while i < st.pairs.len() {
        if testutil::starts_with(&st.pairs[i].key, b"Ctrl.") {
            let v = &st.pairs[i].value;
            match testutil::after_prefix(v, &plain) {
                Some(x) => testutil::append(&mut all, &x),
                None => {}
            }
            match testutil::after_prefix(v, &hex) {
                Some(x) => match testutil::unhex(&x) {
                    Some(bytes) => testutil::append(&mut all, &bytes),
                    None => {}
                },
                None => {}
            }
        }
        i += 1;
    }
    all
}

// The HkdfLabel of RFC 8446, section 7.1, as hkdf.c takes it.
fn hkdf_label(size: usize, prefix: &[u8], label: &[u8], context: &[u8]) -> Vec<u8> {
    let mut v = Vec::new();
    v.push((size / 256) as u8);
    v.push((size % 256) as u8);
    v.push((prefix.len() + label.len()) as u8);
    testutil::append(&mut v, prefix);
    testutil::append(&mut v, label);
    v.push(context.len() as u8);
    testutil::append(&mut v, context);
    v
}

// The extract step of TLS 1.3: the salt is derived from the secret before it,
// if there is one, and an empty key stands for zeros.
fn tls13_extract(alg: usize, st: &Stanza) -> Vec<u8> {
    let before = ctrl(st, b"salt");
    let mut key = ctrl(st, b"key");
    if key.len() == 0 {
        key = testutil::zeros(SIZES[alg]);
    }
    if before.len() == 0 {
        return extract(alg, &before, &key);
    }
    let mut empty = [0u8; 64];
    let mut size = 0usize;
    match EVP_get_digestbyname(NAMES[alg]) {
        Some(md) => {
            EVP_Digest(&key[0..0], &mut empty, &mut size, md);
        }
        None => {}
    }
    let info = hkdf_label(SIZES[alg], &ctrl(st, b"prefix"), &ctrl(st, b"label"), &empty[..size]);
    let mut salt = testutil::zeros(SIZES[alg]);
    expand(alg, &before, &info, &mut salt);
    extract(alg, &salt, &key)
}

fn vector(st: &Stanza, r: &mut Report) {
    let kdf = testutil::get(st, b"KDF");
    let tls = testutil::eq(&kdf, b"TLS13-KDF");
    if !tls && !testutil::eq(&kdf, b"HKDF") {
        return;
    }
    let digest = ctrl(st, b"digest");
    let mut alg = 0;
    while alg < 4 && !testutil::eq(&digest, NAMES[alg]) && !testutil::eq(&digest, NAMES2[alg]) {
        alg += 1;
    }
    if alg == 4 {
        return;
    }
    if testutil::fips_only(st) || testutil::has(st, b"Result") {
        // A mode that TLS 1.3 doesn't have, and cases for OpenSSL's FIPS provider only.
        testutil::skipped(r);
        return;
    }
    let want = match testutil::parse_bin(&testutil::get(st, b"Output")) {
        Some(v) => v,
        None => {
            testutil::failed(r, st.line, "bad Output");
            return;
        }
    };
    let mode = ctrl(st, b"mode");
    let key = ctrl(st, b"key");
    let mut got = testutil::zeros(want.len());
    let mut ok = 1;
    if testutil::eq(&mode, b"EXTRACT_ONLY") {
        got = if tls { tls13_extract(alg, st) } else { extract(alg, &ctrl(st, b"salt"), &key) };
    } else if testutil::eq(&mode, b"EXPAND_ONLY") {
        let info = if tls {
            hkdf_label(want.len(), &ctrl(st, b"prefix"), &ctrl(st, b"label"), &ctrl(st, b"data"))
        } else {
            ctrl(st, b"info")
        };
        ok = expand(alg, &key, &info, &mut got);
    } else {
        ok = both(alg, &ctrl(st, b"salt"), &key, &ctrl(st, b"info"), &mut got);
    }
    testutil::check(r, ok == 1 && testutil::eq(&got, &want), st.line, "KDF_MISMATCH");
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

// Whether the proved HKDF and the port agree on this input, in both steps and
// at once.
fn agree(alg: usize, salt: &[u8], ikm: &[u8], info: &[u8], size: usize) -> bool {
    let md = match EVP_get_digestbyname(NAMES[alg]) {
        Some(md) => md,
        None => return false,
    };
    let mut want_prk = testutil::zeros(SIZES[alg]);
    let mut want = testutil::zeros(size);
    let mut want_both = testutil::zeros(size);
    let first = kdfs::hkdf::HKDF_Extract(md, salt, ikm, &mut want_prk);
    let second = kdfs::hkdf::HKDF_Expand(md, &want_prk, info, &mut want);
    let third = kdfs::hkdf::HKDF(md, salt, ikm, info, &mut want_both);
    let prk = extract(alg, salt, ikm);
    let mut got = testutil::zeros(size);
    let mut got_both = testutil::zeros(size);
    let done = expand(alg, &prk, info, &mut got);
    let done_both = both(alg, salt, ikm, info, &mut got_both);
    first == 1
        && second == done
        && third == done_both
        && testutil::eq(&prk, &want_prk)
        && testutil::eq(&got, &want)
        && testutil::eq(&got_both, &want_both)
        && testutil::eq(&got_both, &got)
}

// Every output length from 1 to 300, with salts, keys and infos of several
// lengths, and then the lengths around the limit of 255 blocks.
fn compare(r: &mut Report) {
    let lengths: [usize; 9] = [0, 1, 20, 55, 63, 64, 65, 128, 200];
    let mut n = 1;
    while n <= 300 {
        let mut ok = true;
        let mut alg = 0;
        while alg < 4 {
            let mut i = 0;
            while i < lengths.len() {
                let salt = message(lengths[i], n as u32);
                let ikm = message(lengths[(i + n) % lengths.len()], 1);
                let info = message(lengths[(i + 2 * n + 1) % lengths.len()], 2);
                ok = ok && agree(alg, &salt, &ikm, &info, n);
                i += 1;
            }
            alg += 1;
        }
        testutil::check(r, ok, n, "DIFFERS_FROM_PORT");
        n += 1;
    }
    let mut alg = 0;
    while alg < 4 {
        let key = message(40, 3);
        let limit = 255 * SIZES[alg];
        testutil::check(r, agree(alg, &key, &key, &key, limit), limit, "DIFFERS_FROM_PORT");
        let mut okm = testutil::zeros(limit + 1);
        let refused = both(alg, &key, &key, &key, &mut okm) == 0 && agree(alg, &key, &key, &key, limit + 1);
        testutil::check(r, refused && testutil::eq(&okm, &testutil::zeros(limit + 1)), limit + 1, "NOT_REFUSED");
        let nothing = expand(alg, &key, &key, &mut okm[0..0]) == 1;
        testutil::check(r, nothing, 0, "NO_OUTPUT_REFUSED");
        alg += 1;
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
    testutil::finish("hkdf_sha2_test", &r);
}
