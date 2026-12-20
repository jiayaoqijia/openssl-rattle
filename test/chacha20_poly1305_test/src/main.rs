// Copyright 2026 The openssl-rattle Authors
// SPDX-License-Identifier: GPL-3.0-only
//
// Runs the proved AEAD over the two examples of RFC 8439, and compares it with
// OpenSSL 3.0.13, by way of Python's `cryptography`.

#![allow(non_snake_case)]

use chacha20_poly1305::CHACHA20_POLY1305_ERROR;
use chacha20_poly1305::CHACHA20_POLY1305_MAX;
use chacha20_poly1305::ChaCha20_Poly1305_open;
use chacha20_poly1305::ChaCha20_Poly1305_seal;
use chacha20_poly1305::ChaCha20_Poly1305_supported;
use testutil::Report;

struct Message {
    key: [u8; 32],
    iv: [u8; 12],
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

fn new_message(key: &[u8], iv: &[u8], aad: Vec<u8>, text: Vec<u8>) -> Message {
    let mut m = Message { key: [0; 32], iv: [0; 12], aad: aad, text: text };
    if key.len() == 32 && iv.len() == 12 {
        m.key.copy_from_slice(key);
        m.iv.copy_from_slice(iv);
    }
    m
}

// A message with these lengths, which differs from one seed to the next
fn made(text: usize, aad: usize, seed: u32) -> Message {
    new_message(&message(32, seed), &message(12, seed + 5000), message(aad, seed + 13000), message(text, seed + 9000))
}

fn seal(m: &Message) -> Option<Sealed> {
    let mut text = copy(&m.text);
    match ChaCha20_Poly1305_seal(&m.key, &m.iv, &m.aad, &mut text) {
        Ok(tag) => Some(Sealed { text: text, tag: tag }),
        Err(_) => None,
    }
}

// Whether opening gives m.text.
fn opens(m: &Message, s: &Sealed) -> bool {
    let mut text = copy(&s.text);
    match ChaCha20_Poly1305_open(&m.key, &m.iv, &m.aad, &mut text, &s.tag) {
        Ok(_) => testutil::eq(&text, &m.text),
        Err(_) => false,
    }
}

// Whether opening says that the tag is wrong, and leaves the buffer alone.
fn refuses(m: &Message, s: &Sealed) -> bool {
    let mut text = copy(&s.text);
    match ChaCha20_Poly1305_open(&m.key, &m.iv, &m.aad, &mut text, &s.tag) {
        Err(CHACHA20_POLY1305_ERROR::Tag) => testutil::eq(&text, &s.text),
        _ => false,
    }
}

// `want` is the ciphertext and then the tag.
fn vector(number: usize, m: &Message, want: &[u8], r: &mut Report) {
    let ok = match seal(m) {
        Some(s) => {
            let mut both = copy(&s.text);
            testutil::append(&mut both, &s.tag);
            testutil::eq(&both, want) && opens(m, &s)
        }
        None => false,
    };
    testutil::check(r, ok, number, "VECTOR");
}

// Section 2.8.2, and appendix A.5
fn vectors(r: &mut Report) {
    let first = new_message(
        &hex(b"808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f"),
        &hex(b"070000004041424344454647"),
        hex(b"50515253c0c1c2c3c4c5c6c7"),
        copy(
            b"Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, \
              sunscreen would be it.",
        ),
    );
    let want = hex(
        b"d31a8d34648e60db7b86afbc53ef7ec2a4aded51296e08fea9e2b5a736ee62d63dbea45e8ca9671282fafb69da92728b\
          1a71de0a9e060b2905d6a5b67ecd3b3692ddbd7f2d778b8c9803aee328091b58fab324e4fad675945585808b4831d7bc\
          3ff4def08e4b7a9de576d26586cec64b61161ae10b594f09e26a7e902ecbd0600691",
    );
    vector(1, &first, &want, r);
    let second = new_message(
        &hex(b"1c9240a5eb55d38af333888604f6b5f0473917c1402b80099dca5cbc207075c0"),
        &hex(b"000000000102030405060708"),
        hex(b"f33388860000000000004e91"),
        hex(
            b"496e7465726e65742d4472616674732061726520647261667420646f63756d656e74732076616c696420666f72206120\
              6d6178696d756d206f6620736978206d6f6e74687320616e64206d617920626520757064617465642c207265706c6163\
              65642c206f72206f62736f6c65746564206279206f7468657220646f63756d656e747320617420616e792074696d652e\
              20497420697320696e617070726f70726961746520746f2075736520496e7465726e65742d4472616674732061732072\
              65666572656e6365206d6174657269616c206f7220746f2063697465207468656d206f74686572207468616e20617320\
              2fe2809c776f726b20696e2070726f67726573732e2fe2809d",
        ),
    );
    let want = hex(
        b"64a0861575861af460f062c79be643bd5e805cfd345cf389f108670ac76c8cb24c6cfc18755d43eea09ee94e382d26b0\
          bdb7b73c321b0100d4f03b7f355894cf332f830e710b97ce98c8a84abd0b948114ad176e008d33bd60f982b1ff37c855\
          9797a06ef4f0ef61c186324e2b3506383606907b6a7c02b0f9f6157b53c867e4b9166c767b804d46a59b5216cde7a4e9\
          9040c5a40433225ee282a1b0a06c523eaf4534d7f83fa1155b0047718cbc546a0d072b04b3564eea1b422273f548271a\
          0bb2316053fa76991955ebd63159434ecebb4e466dae5a1073a6727627097a1049e617d91d361094fa68f0ff77987130\
          305beaba2eda04df997b714d6c6f2c29a6ad5cb4022b02709beead9d67890cbb22392336fea1851f38",
    );
    vector(2, &second, &want, r);
}

// Seals a message for each length up to `most`, and opens it again. The digest
// is over all ciphertexts and tags.
fn compare(number: usize, most: usize, long_aad: bool, want: &[u8], r: &mut Report) {
    let mut all = sha256::SHA256_Init();
    let mut n = 0;
    while n <= most {
        let m = if long_aad { made(n % 67, n, n as u32) } else { made(n, n % 67, n as u32) };
        let ok = match seal(&m) {
            Some(s) => {
                sha256::SHA256_Update(&mut all, &s.text);
                sha256::SHA256_Update(&mut all, &s.tag);
                opens(&m, &s)
            }
            None => false,
        };
        testutil::check(r, ok, n, "OPENS");
        n += 1;
    }
    testutil::check(r, testutil::eq(&sha256::SHA256_Final(&all), want), number, "DIFFERS_FROM_OPENSSL");
}

// The bytes with bit `bit` changed, counted around.
fn flip(v: &mut [u8], bit: usize) {
    if v.len() > 0 {
        let i = bit / 8 % v.len();
        v[i] = v[i] ^ (1 << (bit % 8) as u32);
    }
}

// Opening refuses the message once one bit of it is another one: each bit of
// the tag, and as many of the ciphertext, the additional data, the IV and the
// key. Each bit is one check.
fn guards(r: &mut Report) {
    let mut bit = 0;
    while bit < 256 {
        let mut ok = true;
        let mut part = 0;
        while part < 5 {
            let mut m = made(61, 35, bit as u32);
            match seal(&m) {
                Some(mut s) => {
                    if part == 0 {
                        flip(&mut s.tag, bit);
                    } else if part == 1 {
                        flip(&mut s.text, 2 * bit);
                    } else if part == 2 {
                        flip(&mut m.aad, bit);
                    } else if part == 3 {
                        flip(&mut m.iv, bit);
                    } else {
                        flip(&mut m.key, bit);
                    }
                    ok = ok && refuses(&m, &s);
                }
                None => ok = false,
            }
            part += 1;
        }
        testutil::check(r, ok, bit, "GUARDS");
        bit += 1;
    }
}

// A byte moved from the additional data to the text, with the same bytes in
// all, and a ciphertext that is cut
fn moved(r: &mut Report) {
    let m = made(40, 20, 1);
    let ok = match seal(&m) {
        Some(s) => {
            let shorter = new_message(&m.key, &m.iv, testutil::copy_range(&m.aad, 0, 19), copy(&m.text));
            let mut longer = testutil::copy_range(&m.aad, 19, 20);
            testutil::append(&mut longer, &s.text);
            let cut = testutil::copy_range(&s.text, 0, 39);
            refuses(&shorter, &Sealed { text: longer, tag: s.tag }) && refuses(&m, &Sealed { text: cut, tag: s.tag })
        }
        None => false,
    };
    testutil::check(r, ok, 0, "MOVED");
}

// Both functions ask this one about the length before anything else. A text
// that is too long has more than 256 GiB, so only the rule itself is run here.
fn lengths(r: &mut Report) {
    testutil::check(r, CHACHA20_POLY1305_MAX == 274877906880, 0, "LONGEST");
    for len in [0, 1, 64, CHACHA20_POLY1305_MAX - 1, CHACHA20_POLY1305_MAX] {
        testutil::check(r, ChaCha20_Poly1305_supported(len), len, "SUPPORTED");
    }
    for len in [CHACHA20_POLY1305_MAX + 1, CHACHA20_POLY1305_MAX + 64, 1 << 40, usize::MAX] {
        testutil::check(r, !ChaCha20_Poly1305_supported(len), len, "TOO_LONG");
    }
}

fn main() {
    let mut r = testutil::report_new();
    vectors(&mut r);
    compare(
        1,
        1000,
        false,
        &[
            0x9a, 0x23, 0xe3, 0x72, 0xa0, 0x44, 0x73, 0x40, 0xff, 0x4b, 0x3d, 0xd7, 0xf4, 0x47, 0x77, 0x89,
            0xa7, 0x57, 0x53, 0xa8, 0xbc, 0x3f, 0x01, 0x2f, 0xd6, 0xb1, 0x7a, 0xc7, 0x06, 0x63, 0x35, 0x69,
        ],
        &mut r,
    );
    compare(
        2,
        300,
        true,
        &[
            0x49, 0x12, 0x17, 0xcc, 0xdb, 0x32, 0x84, 0xe2, 0x51, 0x6c, 0x4c, 0x93, 0x2d, 0x1b, 0xb5, 0xf9,
            0xa6, 0xb3, 0x64, 0x97, 0xbc, 0x90, 0x92, 0xdc, 0xd1, 0xd6, 0xdf, 0xc3, 0xdf, 0xda, 0x19, 0x7f,
        ],
        &mut r,
    );
    guards(&mut r);
    moved(&mut r);
    lengths(&mut r);
    testutil::finish("chacha20_poly1305_test", &r);
}
