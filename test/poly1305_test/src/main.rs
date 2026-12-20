// Copyright 2026 The openssl-rattle Authors
// SPDX-License-Identifier: GPL-3.0-only
//
// Runs the proved Poly1305 over examples of RFC 8439, and compares it with
// OpenSSL 3.0.13, by way of Python's `cryptography`.

#![allow(non_snake_case)]

use poly1305::Poly1305;
use poly1305::Poly1305_Final;
use poly1305::Poly1305_Init;
use poly1305::Poly1305_Update;
use testutil::Report;

fn hex(text: &[u8]) -> Vec<u8> {
    match testutil::unhex(text) {
        Some(v) => v,
        None => Vec::new(),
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

fn key(v: &[u8]) -> [u8; 32] {
    let mut k = [0; 32];
    if v.len() == 32 {
        k.copy_from_slice(v);
    }
    k
}

fn vector(number: usize, k: &[u8], text: &[u8], want: &[u8], r: &mut Report) {
    let ok = testutil::eq(&Poly1305(&key(&hex(k)), &hex(text)), &hex(want));
    testutil::check(r, ok, number, "VECTOR");
}

// Section 2.5.2, and those of appendix A.3 that have a number here. Numbers 5
// to 11 were made to find wrong carries and an unfinished reduction.
fn vectors(r: &mut Report) {
    vector(
        0,
        b"85d6be7857556d337f4452fe42d506a80103808afb0db2fd4abff6af4149f51b",
        b"43727970746f6772617068696320466f72756d2052657365617263682047726f7570",
        b"a8061dc1305136c6c22b8baf0c0127a9",
        r,
    );
    vector(
        1,
        b"0000000000000000000000000000000000000000000000000000000000000000",
        b"000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000\
          00000000000000000000000000000000",
        b"00000000000000000000000000000000",
        r,
    );
    vector(
        4,
        b"1c9240a5eb55d38af333888604f6b5f0473917c1402b80099dca5cbc207075c0",
        b"2754776173206272696c6c69672c20616e642074686520736c6974687920746f7665730a446964206779726520616e64\
          2067696d626c6520696e2074686520776162653a0a416c6c206d696d737920776572652074686520626f726f676f7665\
          732c0a416e6420746865206d6f6d65207261746873206f757467726162652e",
        b"4541669a7eaaee61e708dc7cbcc5eb62",
        r,
    );
    vector(
        5,
        b"0200000000000000000000000000000000000000000000000000000000000000",
        b"ffffffffffffffffffffffffffffffff",
        b"03000000000000000000000000000000",
        r,
    );
    vector(
        6,
        b"02000000000000000000000000000000ffffffffffffffffffffffffffffffff",
        b"02000000000000000000000000000000",
        b"03000000000000000000000000000000",
        r,
    );
    vector(
        7,
        b"0100000000000000000000000000000000000000000000000000000000000000",
        b"fffffffffffffffffffffffffffffffff0ffffffffffffffffffffffffffffff11000000000000000000000000000000",
        b"05000000000000000000000000000000",
        r,
    );
    vector(
        8,
        b"0100000000000000000000000000000000000000000000000000000000000000",
        b"fffffffffffffffffffffffffffffffffbfefefefefefefefefefefefefefefe01010101010101010101010101010101",
        b"00000000000000000000000000000000",
        r,
    );
    vector(
        9,
        b"0200000000000000000000000000000000000000000000000000000000000000",
        b"fdffffffffffffffffffffffffffffff",
        b"faffffffffffffffffffffffffffffff",
        r,
    );
    vector(
        10,
        b"0100000000000000040000000000000000000000000000000000000000000000",
        b"e33594d7505e43b900000000000000003394d7505e4379cd010000000000000000000000000000000000000000000000\
          01000000000000000000000000000000",
        b"14000000000000005500000000000000",
        r,
    );
    vector(
        11,
        b"0100000000000000040000000000000000000000000000000000000000000000",
        b"e33594d7505e43b900000000000000003394d7505e4379cd010000000000000000000000000000000000000000000000",
        b"13000000000000000000000000000000",
        r,
    );
}

// One digest over the tags of every length from 0 to 1000, with another key
// for each
fn all_lengths(r: &mut Report) {
    let mut all = sha256::SHA256_Init();
    let mut n = 0;
    while n <= 1000 {
        let seed = n as u32;
        sha256::SHA256_Update(&mut all, &Poly1305(&key(&message(32, seed)), &message(n, seed + 9000)));
        n += 1;
    }
    let want =
        &[
            0xdb, 0x2c, 0xf6, 0x8a, 0xaa, 0x8f, 0xf9, 0x7d, 0x3e, 0xd7, 0x14, 0x94, 0xbd, 0x7f, 0x69, 0xaf,
            0xb5, 0xbb, 0xc6, 0x1c, 0x97, 0x03, 0xe0, 0x22, 0xde, 0x14, 0x8f, 0x56, 0xd8, 0x24, 0xfe, 0x94,
        ];
    testutil::check(r, testutil::eq(&sha256::SHA256_Final(&all), want), 0, "DIFFERS_FROM_OPENSSL");
}

// Blocks that bring the accumulator close to 2^130 - 5 or to a full word. They
// also serve as r and as s.
const SPECIAL: [[u8; 16]; 10] = [
    [0; 16],
    [1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
    [255; 16],
    [251, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255],
    [250, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255],
    [2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
    [0, 0, 0, 0, 0, 0, 0, 0, 4, 0, 0, 0, 0, 0, 0, 0],
    [255, 255, 255, 255, 255, 255, 255, 255, 0, 0, 0, 0, 0, 0, 0, 0],
    [0, 0, 0, 0, 0, 0, 0, 0, 255, 255, 255, 255, 255, 255, 255, 255],
    [254; 16],
];

fn joined(parts: &[usize]) -> Vec<u8> {
    let mut v = Vec::new();
    for &i in parts {
        testutil::append(&mut v, &SPECIAL[i]);
    }
    v
}

// One digest over the tags of all messages of one to three of these blocks,
// with r from them and s from four of them
fn special(i: usize, want: &[u8], r: &mut Report) {
    let mut all = sha256::SHA256_Init();
    for s in [0, 2, 7, 8] {
        let k = key(&joined(&[i, s]));
        let mut a = 0;
        while a < 10 {
            sha256::SHA256_Update(&mut all, &Poly1305(&k, &joined(&[a])));
            let mut b = 0;
            while b < 10 {
                sha256::SHA256_Update(&mut all, &Poly1305(&k, &joined(&[a, b])));
                let mut c = 0;
                while c < 10 {
                    sha256::SHA256_Update(&mut all, &Poly1305(&k, &joined(&[a, b, c])));
                    c += 1;
                }
                b += 1;
            }
            a += 1;
        }
    }
    testutil::check(r, testutil::eq(&sha256::SHA256_Final(&all), want), i, "SPECIAL_BLOCKS");
}

fn specials(r: &mut Report) {
    special(
        0,
        &[
            0xa2, 0xc3, 0x2d, 0x23, 0x92, 0x07, 0x6e, 0x39, 0x85, 0x29, 0x61, 0x47, 0x27, 0x7e, 0x4f, 0x0a,
            0x80, 0xa7, 0x53, 0x4b, 0x69, 0xbc, 0x59, 0x7a, 0x19, 0xe3, 0x24, 0xfc, 0xd7, 0x72, 0xf9, 0x1f,
        ],
        r,
    );
    special(
        1,
        &[
            0x5a, 0x0b, 0xd3, 0xb9, 0x83, 0x20, 0xf9, 0x21, 0xc1, 0x6a, 0xa7, 0x43, 0x45, 0x6a, 0x8c, 0xae,
            0x06, 0xea, 0x92, 0x8d, 0x81, 0x83, 0xfe, 0x04, 0x5d, 0xab, 0x20, 0x4a, 0xc5, 0x2b, 0xec, 0x24,
        ],
        r,
    );
    special(
        2,
        &[
            0xbf, 0x56, 0x50, 0xea, 0xf7, 0xd1, 0x55, 0x02, 0xd1, 0xa8, 0x77, 0x27, 0x85, 0x90, 0xad, 0x45,
            0x72, 0x37, 0xf4, 0x42, 0x9d, 0x1a, 0x8b, 0x27, 0x3d, 0x1d, 0xc0, 0x03, 0x0a, 0xee, 0x81, 0x57,
        ],
        r,
    );
    special(
        3,
        &[
            0x28, 0x70, 0x44, 0xa0, 0x4b, 0x6a, 0xb3, 0x9a, 0x67, 0x5e, 0xed, 0x3c, 0x0f, 0x3c, 0x82, 0x8d,
            0xb0, 0x2d, 0x2f, 0x57, 0x58, 0xc5, 0x3b, 0xdb, 0x77, 0xb7, 0x99, 0xb8, 0xe6, 0xda, 0x21, 0xb0,
        ],
        r,
    );
    special(
        4,
        &[
            0xcb, 0x50, 0xf6, 0x99, 0xc8, 0x80, 0x51, 0x85, 0x9c, 0xe8, 0x5f, 0x8a, 0x25, 0x3b, 0xc3, 0xb4,
            0x35, 0xe2, 0x2a, 0x84, 0x9c, 0x6f, 0xb6, 0x00, 0xd9, 0x79, 0xac, 0x5f, 0xd5, 0x8e, 0x96, 0x2d,
        ],
        r,
    );
    special(
        5,
        &[
            0xfc, 0x6f, 0x3a, 0x39, 0xbe, 0x87, 0x1a, 0xcd, 0xb9, 0xf2, 0x9b, 0xc9, 0x1e, 0xc0, 0x7d, 0x67,
            0x88, 0xb2, 0xfe, 0x48, 0x18, 0xd8, 0x86, 0xfa, 0xa1, 0xb8, 0xf7, 0x99, 0x14, 0x79, 0xad, 0x37,
        ],
        r,
    );
    special(
        6,
        &[
            0x56, 0xf3, 0xb0, 0xfd, 0x89, 0xad, 0xc1, 0xa4, 0x6f, 0xd3, 0xa0, 0xeb, 0xf4, 0x0a, 0xff, 0x2b,
            0xdb, 0xc3, 0xee, 0xc3, 0x3d, 0x42, 0xb3, 0x56, 0x0d, 0xbb, 0x05, 0x5d, 0xaf, 0xa9, 0xf0, 0xb4,
        ],
        r,
    );
    special(
        7,
        &[
            0x4c, 0xe3, 0xdc, 0x02, 0x91, 0x58, 0x3b, 0x64, 0x2a, 0x0a, 0x52, 0x6c, 0x17, 0x96, 0x65, 0x39,
            0x38, 0xf2, 0xfc, 0x56, 0xd0, 0xe0, 0x27, 0x9a, 0xe8, 0x04, 0xc6, 0xc0, 0xda, 0x58, 0x0c, 0x62,
        ],
        r,
    );
    special(
        8,
        &[
            0xe1, 0x4e, 0xbd, 0xfa, 0x8a, 0x7c, 0x1d, 0xec, 0x86, 0xf6, 0x65, 0x4a, 0x90, 0x83, 0xff, 0x90,
            0x9d, 0x23, 0xe4, 0x2f, 0x16, 0x28, 0x95, 0x6a, 0x73, 0xc9, 0xf3, 0x49, 0xcf, 0x83, 0x53, 0xcc,
        ],
        r,
    );
    special(
        9,
        &[
            0xc6, 0x83, 0xc1, 0xe1, 0x34, 0x48, 0xb3, 0xa5, 0x44, 0x64, 0x27, 0x71, 0x8f, 0x58, 0x56, 0x96,
            0x65, 0x75, 0x74, 0x98, 0x0a, 0x2d, 0x77, 0xa4, 0xd4, 0x8a, 0x1a, 0x9b, 0xb2, 0x52, 0x8c, 0x39,
        ],
        r,
    );
}

// A message in three pieces, cut at every two places. Each length from 0 to 80
// is one check.
fn in_pieces(r: &mut Report) {
    let mut len = 0;
    while len <= 80 {
        let k = key(&message(32, len as u32));
        let m = message(len, 7);
        let want = Poly1305(&k, &m);
        let mut ok = true;
        let mut i = 0;
        while i <= len {
            let mut j = i;
            while j <= len {
                let mut ctx = Poly1305_Init(&k);
                Poly1305_Update(&mut ctx, &m[..i]);
                Poly1305_Update(&mut ctx, &m[i..j]);
                Poly1305_Update(&mut ctx, &m[j..]);
                ok = ok && testutil::eq(&Poly1305_Final(&ctx), &want);
                j += 1;
            }
            i += 1;
        }
        testutil::check(r, ok, len, "PIECES");
        len += 1;
    }
}

fn main() {
    let mut r = testutil::report_new();
    vectors(&mut r);
    all_lengths(&mut r);
    specials(&mut r);
    in_pieces(&mut r);
    testutil::finish("poly1305_test", &r);
}
