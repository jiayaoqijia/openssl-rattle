// Copyright 2026 The openssl-rattle Authors
// SPDX-License-Identifier: GPL-3.0-only
//
// Runs the proved ChaCha20 over the examples of RFC 8439, and compares it with
// OpenSSL 3.0.13, by way of Python's `cryptography`.

#![allow(non_snake_case)]

use chacha::ChaCha20_ctr32;
use chacha::chacha20_block;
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

fn iv(v: &[u8]) -> [u8; 12] {
    let mut n = [0; 12];
    if v.len() == 12 {
        n.copy_from_slice(v);
    }
    n
}

// ChaCha20_ctr32, or false if the block numbers would reach 2^32. That function
// asks for a proof that they don't.
fn xor(text: &mut [u8], k: &[u8; 32], counter: u32, n: &[u8; 12]) -> bool {
    if text.len() > 64 * (0x1_0000_0000 - counter as usize) {
        return false;
    }
    ChaCha20_ctr32(text, k, counter, n);
    true
}

// One block, which is also what 64 zeros become.
fn block(number: usize, k: &[u8], counter: u32, n: &[u8], want: &[u8], r: &mut Report) {
    let k = key(&hex(k));
    let n = iv(&hex(n));
    let want = hex(want);
    let mut text = testutil::zeros(64);
    let ok = xor(&mut text, &k, counter, &n)
        && testutil::eq(&chacha20_block(&k, counter, &n), &want)
        && testutil::eq(&text, &want);
    testutil::check(r, ok, number, "BLOCK");
}

// Section 2.3.2, and the five blocks of appendix A.1
fn blocks(r: &mut Report) {
    block(
        0,
        b"000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f",
        1,
        b"000000090000004a00000000",
        b"10f1e7e4d13b5915500fdd1fa32071c4c7d1f4c733c068030422aa9ac3d46c4ed2826446079faa0914c2d705d98b02a2\
          b5129cd1de164eb9cbd083e8a2503c4e",
        r,
    );
    block(
        1,
        b"0000000000000000000000000000000000000000000000000000000000000000",
        0,
        b"000000000000000000000000",
        b"76b8e0ada0f13d90405d6ae55386bd28bdd219b8a08ded1aa836efcc8b770dc7da41597c5157488d7724e03fb8d84a37\
          6a43b8f41518a11cc387b669b2ee6586",
        r,
    );
    block(
        2,
        b"0000000000000000000000000000000000000000000000000000000000000000",
        1,
        b"000000000000000000000000",
        b"9f07e7be5551387a98ba977c732d080dcb0f29a048e3656912c6533e32ee7aed29b721769ce64e43d57133b074d839d5\
          31ed1f28510afb45ace10a1f4b794d6f",
        r,
    );
    block(
        3,
        b"0000000000000000000000000000000000000000000000000000000000000001",
        1,
        b"000000000000000000000000",
        b"3aeb5224ecf849929b9d828db1ced4dd832025e8018b8160b82284f3c949aa5a8eca00bbb4a73bdad192b5c42f73f2fd\
          4e273644c8b36125a64addeb006c13a0",
        r,
    );
    block(
        4,
        b"00ff000000000000000000000000000000000000000000000000000000000000",
        2,
        b"000000000000000000000000",
        b"72d54dfbf12ec44b362692df94137f328fea8da73990265ec1bbbea1ae9af0ca13b25aa26cb4a648cb9b9d1be65b2c09\
          24a66c54d545ec1b7374f4872e99f096",
        r,
    );
    block(
        5,
        b"0000000000000000000000000000000000000000000000000000000000000000",
        0,
        b"000000000000000000000002",
        b"c2c64d378cd536374ae204b9ef933fcd1a8b2288b3dfa49672ab765b54ee27c78a970e0e955c14f3a88e741b97c286f7\
          5f8fc299e8148362fa198a39531bed6d",
        r,
    );
}

// Section 2.4.2
fn example(r: &mut Report) {
    let k = key(&hex(b"000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f"));
    let n = iv(&hex(b"000000000000004a00000000"));
    let text =
        b"Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, \
          sunscreen would be it.";
    let want = hex(
        b"6e2e359a2568f98041ba0728dd0d6981e97e7aec1d4360c20a27afccfd9fae0bf91b65c5524733ab8f593dabcd62b357\
          1639d624e65152ab8f530c359f0861d807ca0dbf500d6a6156a38e088a22b65e52bc514d16ccf806818ce91ab7793736\
          5af90bbf74a35be6b40b8eedf2785e42874d",
    );
    let mut v = testutil::copy_range(text, 0, text.len());
    let done = xor(&mut v, &k, 1, &n);
    testutil::check(r, done && testutil::eq(&v, &want), 0, "EXAMPLE");
    let done = xor(&mut v, &k, 1, &n);
    testutil::check(r, done && testutil::eq(&v, text), 0, "EXAMPLE_BACK");
}

// One digest over the texts of every length from 0 to 1000, with another key,
// IV and counter for each. Each text starts at another place in memory.
fn all_lengths(r: &mut Report) {
    let mut all = sha256::SHA256_Init();
    let mut done = true;
    let mut n = 0;
    while n <= 1000 {
        let seed = n as u32;
        let at = n % 37;
        let mut v = testutil::zeros(at);
        testutil::append(&mut v, &message(n, seed + 9000));
        done = done && xor(&mut v[at..], &key(&message(32, seed)), 7 * seed, &iv(&message(12, seed + 5000)));
        sha256::SHA256_Update(&mut all, &v[at..]);
        n += 1;
    }
    let want =
        &[
            0xd4, 0x50, 0xcc, 0xfa, 0x75, 0xbc, 0xae, 0xfd, 0x98, 0x54, 0x45, 0x05, 0x20, 0x04, 0xa0, 0x03,
            0x90, 0x94, 0xad, 0x84, 0xb8, 0x03, 0x30, 0xc4, 0x79, 0x78, 0x8c, 0x90, 0x26, 0x35, 0xae, 0xe0,
        ];
    testutil::check(r, done && testutil::eq(&sha256::SHA256_Final(&all), want), 0, "DIFFERS_FROM_OPENSSL");
}

// The same over 1 to 20 blocks, the last of which has the number 2^32 - 1.
fn last_blocks(r: &mut Report) {
    let k = key(&message(32, 1));
    let mut all = sha256::SHA256_Init();
    let mut done = true;
    let mut n = 1;
    while n <= 20 {
        let mut v = message(64 * n, 3);
        done = done && xor(&mut v, &k, 0xffffffff - (n as u32 - 1), &iv(&message(12, 2)));
        sha256::SHA256_Update(&mut all, &v);
        n += 1;
    }
    let want =
        &[
            0xd2, 0xbe, 0xe6, 0xe2, 0xa1, 0x02, 0x06, 0xa0, 0x16, 0x26, 0x25, 0x39, 0xbd, 0x78, 0xf9, 0x1a,
            0xd0, 0xfa, 0x17, 0x3d, 0x81, 0x78, 0xe9, 0x70, 0xc4, 0xf9, 0x55, 0xca, 0xeb, 0x26, 0xa3, 0x25,
        ];
    testutil::check(r, done && testutil::eq(&sha256::SHA256_Final(&all), want), 0, "LAST_BLOCKS");
}

// A text in two parts, cut at each block: the second one starts with a later
// block. Each length from 0 to 640 is one check.
fn in_parts(r: &mut Report) {
    let k = key(&message(32, 4));
    let n = iv(&message(12, 5));
    let mut len = 0;
    while len <= 640 {
        let text = message(len, 6);
        let mut whole = testutil::copy_range(&text, 0, len);
        let mut ok = xor(&mut whole, &k, 9, &n);
        let mut blocks = 0;
        while 64 * blocks <= len {
            let mut v = testutil::copy_range(&text, 0, len);
            let (first, second) = v.split_at_mut(64 * blocks);
            ok = ok && xor(first, &k, 9, &n) && xor(second, &k, 9 + blocks as u32, &n);
            ok = ok && testutil::eq(&v, &whole);
            blocks += 1;
        }
        testutil::check(r, ok, len, "PARTS");
        len += 1;
    }
}

fn main() {
    let mut r = testutil::report_new();
    blocks(&mut r);
    example(&mut r);
    all_lengths(&mut r);
    last_blocks(&mut r);
    in_parts(&mut r);
    testutil::finish("chacha_test", &r);
}
