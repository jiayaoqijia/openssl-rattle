// Copyright 2026 The openssl-rattle Authors
// SPDX-License-Identifier: GPL-3.0-only
//
// Runs the proved SHA-3 and SHAKE over evpmd_sha.txt, whose vectors are from NIST's examples and its CAVP
// files. It compares them with the port of crypto/sha/sha3.c for every length of a message or an output up
// to two blocks of SHAKE128, cut at every place, and with Python's hashlib for every length up to 1000.

use sha3::KECCAK1600_CTX;
use sha3::SHA3_224;
use sha3::SHA3_224_Init;
use sha3::SHA3_256;
use sha3::SHA3_256_Init;
use sha3::SHA3_384;
use sha3::SHA3_384_Init;
use sha3::SHA3_512;
use sha3::SHA3_512_Init;
use sha3::SHAKE128;
use sha3::SHAKE128_Init;
use sha3::SHAKE256;
use sha3::SHAKE256_Init;
use sha3::ossl_sha3_final;
use sha3::ossl_sha3_squeeze;
use sha3::ossl_sha3_update;
use sha3::sha3_pad_absorb;
use testutil::Report;
use testutil::Stanza;

/// Two blocks of the largest rate, and a few bytes more
const LONGEST: usize = 340;

/// The six functions: a context, the length of a digest or 0 for SHAKE, and the port's padding and bits
fn function(i: usize) -> (KECCAK1600_CTX, usize, u8, usize) {
    if i == 0 {
        (SHA3_224_Init(), 28, 0x06, 224)
    } else if i == 1 {
        (SHA3_256_Init(), 32, 0x06, 256)
    } else if i == 2 {
        (SHA3_384_Init(), 48, 0x06, 384)
    } else if i == 3 {
        (SHA3_512_Init(), 64, 0x06, 512)
    } else if i == 4 {
        (SHAKE128_Init(), 0, 0x1f, 128)
    } else {
        (SHAKE256_Init(), 0, 0x1f, 256)
    }
}

fn zeros(n: usize) -> Vec<u8> {
    let mut v: Vec<u8> = Vec::new();
    let mut i = 0;
    while i < n {
        v.push(0);
        i += 1;
    }
    v
}

/// The function in one call
fn whole(i: usize, m: &[u8], n: usize) -> Vec<u8> {
    let mut out = zeros(n);
    if i == 0 {
        out[..].copy_from_slice(&SHA3_224(m));
    } else if i == 1 {
        out[..].copy_from_slice(&SHA3_256(m));
    } else if i == 2 {
        out[..].copy_from_slice(&SHA3_384(m));
    } else if i == 3 {
        out[..].copy_from_slice(&SHA3_512(m));
    } else if i == 4 {
        SHAKE128(m, &mut out);
    } else {
        SHAKE256(m, &mut out);
    }
    out
}

fn vector(st: &Stanza, r: &mut Report) {
    let name = testutil::get(st, b"Digest");
    let i = if testutil::eq(&name, b"SHA3-224") {
        0
    } else if testutil::eq(&name, b"SHA3-256") || testutil::eq(&name, b"Sha3-256") {
        1
    } else if testutil::eq(&name, b"SHA3-384") {
        2
    } else if testutil::eq(&name, b"SHA3-512") {
        3
    } else if testutil::eq(&name, b"SHAKE128") {
        4
    } else if testutil::eq(&name, b"SHAKE256") {
        5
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
    let once = match testutil::parse_bin(&testutil::get(st, b"Input")) {
        Some(v) => v,
        None => {
            testutil::failed(r, st.line, "bad Input");
            return;
        }
    };
    let mut count = 1;
    let mut k = 0;
    while k < st.pairs.len() {
        if testutil::eq(&st.pairs[k].key, b"Count") {
            count = testutil::parse_usize(&st.pairs[k].value).unwrap_or(1);
        }
        k += 1;
    }
    let mut c = function(i).0;
    let mut input: Vec<u8> = Vec::new();
    k = 0;
    while k < count {
        ossl_sha3_update(&mut c, &once);
        testutil::append(&mut input, &once);
        k += 1;
    }
    let mut out = zeros(expected.len());
    ossl_sha3_final(&c, &mut out);
    let ok = testutil::eq(&out, &expected) && testutil::eq(&whole(i, &input, expected.len()), &expected);
    testutil::check(r, ok, st.line, "DIGEST_MISMATCH");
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

fn with_port(i: usize, m: &[u8], n: usize) -> Vec<u8> {
    let (_, _, pad, bits) = function(i);
    let mut c = sha::sha3::KECCAK1600_CTX::new(pad, bits);
    let mut out = zeros(n);
    sha::sha3::ossl_sha3_update(&mut c, m);
    sha::sha3::ossl_sha3_final(&mut c, &mut out, n);
    out
}

/// The message in two pieces, cut at every place. This has every length that a piece and the buffer can have
/// together, up to two blocks: where CVE-2022-37454 was, with lengths that overflowed 32 bits.
fn messages_in_pieces(i: usize, m: &[u8], want: &[u8]) -> bool {
    let mut ok = true;
    let mut cut = 0;
    while cut <= m.len() {
        let mut c = function(i).0;
        let mut out = zeros(want.len());
        ossl_sha3_update(&mut c, &m[..cut]);
        ossl_sha3_update(&mut c, &m[cut..]);
        ossl_sha3_final(&c, &mut out);
        ok = ok && testutil::eq(&out, want);
        cut += 1;
    }
    ok
}

/// The output in two pieces, cut at every place, and in pieces of 1, 2, 3 .. bytes
fn outputs_in_pieces(c: &KECCAK1600_CTX, want: &[u8]) -> bool {
    let mut ok = true;
    let mut cut = 0;
    while cut <= want.len() {
        let mut output = sha3_pad_absorb(c);
        let mut first = zeros(cut);
        let mut second = zeros(want.len() - cut);
        ossl_sha3_squeeze(&mut output, &mut first);
        ossl_sha3_squeeze(&mut output, &mut second);
        ok = ok && testutil::eq(&first, &want[..cut]) && testutil::eq(&second, &want[cut..]);
        cut += 1;
    }
    let mut output = sha3_pad_absorb(c);
    let mut at = 0;
    let mut size = 1;
    while at + size <= want.len() {
        let mut piece = zeros(size);
        ossl_sha3_squeeze(&mut output, &mut piece);
        ok = ok && testutil::eq(&piece, &want[at..at + size]);
        at += size;
        size += 1;
    }
    ok
}

fn compare(r: &mut Report) {
    let mut n = 0;
    while n <= LONGEST {
        let m = message(n);
        let mut ok = true;
        let mut i = 0;
        while i < 6 {
            let (c, digest, _, _) = function(i);
            let size = if digest == 0 { 32 } else { digest };
            let want = with_port(i, &m, size);
            ok = ok && testutil::eq(&whole(i, &m, size), &want) && messages_in_pieces(i, &m, &want);
            if digest == 0 {
                // The same with an output of n bytes, for a message of 100
                let short = message(100);
                let long = with_port(i, &short, n);
                let mut taken = c;
                ossl_sha3_update(&mut taken, &short);
                ok = ok && testutil::eq(&whole(i, &short, n), &long) && outputs_in_pieces(&taken, &long);
            }
            i += 1;
        }
        testutil::check(r, ok, n, "DIFFERS_FROM_PORT");
        n += 1;
    }
}

/// One digest over the digests for every length from 0 to 1000, where that for length n is in `1 + n % 400`
/// bytes for SHAKE. The values are from Python's hashlib.
fn all_lengths(i: usize, want: &[u8], r: &mut Report) {
    let m = message(1000);
    let (mut all, digest, _, _) = function(i);
    let mut n = 0;
    while n <= 1000 {
        let size = if digest == 0 { 1 + n % 400 } else { digest };
        ossl_sha3_update(&mut all, &whole(i, &m[..n], size));
        n += 1;
    }
    let mut out = zeros(want.len());
    ossl_sha3_final(&all, &mut out);
    testutil::check(r, testutil::eq(&out, want), i, "DIFFERS_FROM_HASHLIB");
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
    all_lengths(
        0,
        &[
            0x96, 0xa8, 0xc4, 0xb8, 0x21, 0x8b, 0xad, 0x9a, 0x5f, 0x3b, 0xdd, 0x48, 0xb5, 0x8d, 0x78, 0x59,
            0x60, 0xcc, 0x63, 0x3f, 0xbd, 0x60, 0x6c, 0x2a, 0xb5, 0x41, 0xb0, 0xdc,
        ],
        &mut r,
    );
    all_lengths(
        1,
        &[
            0x64, 0x05, 0x0b, 0xb2, 0xb3, 0xab, 0x3b, 0x4e, 0xd8, 0x47, 0x23, 0x22, 0x77, 0x58, 0x32, 0x95,
            0xe8, 0x16, 0x58, 0x62, 0xc9, 0x6a, 0xa2, 0x21, 0xaf, 0xc2, 0x99, 0x2f, 0xde, 0x44, 0x16, 0xca,
        ],
        &mut r,
    );
    all_lengths(
        2,
        &[
            0x4e, 0x13, 0xcc, 0x6a, 0x34, 0x20, 0xe8, 0x9b, 0x0b, 0x85, 0x52, 0x1f, 0x9d, 0xd9, 0x83, 0xb7,
            0xae, 0x54, 0xc2, 0x58, 0xfb, 0x39, 0x47, 0xd8, 0x1b, 0xa2, 0xe7, 0x69, 0xd4, 0x59, 0x07, 0x74,
            0xff, 0x1f, 0xa9, 0xa7, 0x61, 0x2b, 0xaa, 0x57, 0xfb, 0x3d, 0x13, 0x56, 0x9e, 0x9c, 0x9b, 0x73,
        ],
        &mut r,
    );
    all_lengths(
        3,
        &[
            0x3b, 0xc8, 0x43, 0x84, 0x9e, 0x91, 0x38, 0xeb, 0xbb, 0xaf, 0x9f, 0x62, 0xd5, 0x42, 0xb2, 0xfc,
            0x9e, 0x76, 0x8f, 0xb9, 0x3f, 0xb5, 0xe1, 0xe6, 0xe0, 0xd5, 0x0d, 0x1e, 0x11, 0xdd, 0x3c, 0x72,
            0x5a, 0xe4, 0x72, 0xed, 0x31, 0xd3, 0xd4, 0x34, 0x50, 0x3a, 0xd8, 0xce, 0xe4, 0x1e, 0x14, 0x89,
            0x6d, 0x40, 0xb6, 0x1b, 0x9e, 0xec, 0x55, 0x6f, 0x55, 0xa2, 0x42, 0x52, 0x83, 0xf7, 0x11, 0x63,
        ],
        &mut r,
    );
    all_lengths(
        4,
        &[
            0x6e, 0x59, 0x77, 0x03, 0x3d, 0x8b, 0xfb, 0x47, 0x3a, 0xa0, 0x58, 0x37, 0x34, 0x80, 0x54, 0xa4,
            0x3d, 0xdc, 0xdf, 0x60, 0x31, 0x1e, 0x85, 0xf9, 0x10, 0xab, 0xa0, 0x74, 0xef, 0x46, 0x2b, 0x48,
        ],
        &mut r,
    );
    all_lengths(
        5,
        &[
            0x27, 0xf3, 0xab, 0x5e, 0x24, 0x36, 0x2b, 0x86, 0xc0, 0x8b, 0xde, 0x44, 0xba, 0x2e, 0xe4, 0x86,
            0x2b, 0x28, 0x32, 0x4c, 0x62, 0x88, 0xd0, 0x2a, 0x63, 0x18, 0x4f, 0xae, 0x46, 0xb8, 0x23, 0x63,
        ],
        &mut r,
    );
    testutil::finish("sha3_test", &r);
}
