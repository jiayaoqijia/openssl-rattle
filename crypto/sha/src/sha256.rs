// Copyright The OpenSSL Project Authors. All Rights Reserved.
// Licensed under the Apache License 2.0 (the "License").
// Modified for Rattle in 2026. The changes are under GPL-3.0-only.
//
// Port of crypto/sha/sha256.c: SHA-224 and SHA-256.

pub const SHA256_CBLOCK: usize = 64;
pub const SHA224_DIGEST_LENGTH: usize = 28;
pub const SHA256_DIGEST_LENGTH: usize = 32;

#[derive(Clone, Copy)]
pub struct SHA256_CTX {
    pub h: [u32; 8],
    pub len: u64,
    pub data: [u8; 64],
    pub num: usize,
    pub md_len: usize,
}

const K256: [u32; 64] = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
];

const IV224: [u32; 8] = [
    0xc1059ed8, 0x367cd507, 0x3070dd17, 0xf70e5939, 0xffc00b31, 0x68581511, 0x64f98fa7, 0xbefa4fa4,
];

const IV256: [u32; 8] = [
    0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
];

impl SHA256_CTX {
    pub fn new() -> SHA256_CTX {
        SHA256_CTX { h: IV256, len: 0, data: [0u8; 64], num: 0, md_len: SHA256_DIGEST_LENGTH }
    }

    // SHA-256 cut to 192 bits (ossl_sha256_192_init)
    pub fn new192() -> SHA256_CTX {
        SHA256_CTX { h: IV256, len: 0, data: [0u8; 64], num: 0, md_len: 24 }
    }

    pub fn new224() -> SHA256_CTX {
        SHA256_CTX { h: IV224, len: 0, data: [0u8; 64], num: 0, md_len: SHA224_DIGEST_LENGTH }
    }
}

pub fn SHA224_Init(c: &mut SHA256_CTX) -> i32 {
    *c = SHA256_CTX::new224();
    1
}

pub fn SHA256_Init(c: &mut SHA256_CTX) -> i32 {
    *c = SHA256_CTX::new();
    1
}

// One 64-byte block of `p` starting at `off`.
fn sha256_block_data_order(h: &mut [u32; 8], p: &[u8], off: usize) {
    let mut w = [0u32; 64];
    let mut i = 0;
    while i < 16 {
        let j = off + 4 * i;
        w[i] = ((p[j] as u32) << 24)
            | ((p[j + 1] as u32) << 16)
            | ((p[j + 2] as u32) << 8)
            | (p[j + 3] as u32);
        i += 1;
    }
    while i < 64 {
        let x = w[i - 15];
        let y = w[i - 2];
        let s0 = x.rotate_right(7) ^ x.rotate_right(18) ^ (x >> 3);
        let s1 = y.rotate_right(17) ^ y.rotate_right(19) ^ (y >> 10);
        w[i] = w[i - 16].wrapping_add(s0).wrapping_add(w[i - 7]).wrapping_add(s1);
        i += 1;
    }

    let mut a = h[0];
    let mut b = h[1];
    let mut c = h[2];
    let mut d = h[3];
    let mut e = h[4];
    let mut f = h[5];
    let mut g = h[6];
    let mut hh = h[7];

    i = 0;
    while i < 64 {
        let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
        let ch = (e & f) ^ (!e & g);
        let t1 = hh
            .wrapping_add(s1)
            .wrapping_add(ch)
            .wrapping_add(K256[i])
            .wrapping_add(w[i]);
        let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
        let maj = (a & b) ^ (a & c) ^ (b & c);
        let t2 = s0.wrapping_add(maj);
        hh = g;
        g = f;
        f = e;
        e = d.wrapping_add(t1);
        d = c;
        c = b;
        b = a;
        a = t1.wrapping_add(t2);
        i += 1;
    }

    h[0] = h[0].wrapping_add(a);
    h[1] = h[1].wrapping_add(b);
    h[2] = h[2].wrapping_add(c);
    h[3] = h[3].wrapping_add(d);
    h[4] = h[4].wrapping_add(e);
    h[5] = h[5].wrapping_add(f);
    h[6] = h[6].wrapping_add(g);
    h[7] = h[7].wrapping_add(hh);
}

pub fn SHA256_Update(c: &mut SHA256_CTX, data: &[u8]) -> i32 {
    let len = data.len();
    let mut pos = 0;
    c.len = c.len.wrapping_add(len as u64);

    if c.num != 0 {
        while c.num < 64 && pos < len {
            c.data[c.num] = data[pos];
            c.num += 1;
            pos += 1;
        }
        if c.num < 64 {
            return 1;
        }
        let block = c.data;
        sha256_block_data_order(&mut c.h, &block, 0);
        c.num = 0;
    }
    while len - pos >= 64 {
        sha256_block_data_order(&mut c.h, data, pos);
        pos += 64;
    }
    while pos < len {
        c.data[c.num] = data[pos];
        c.num += 1;
        pos += 1;
    }
    1
}

pub fn SHA224_Update(c: &mut SHA256_CTX, data: &[u8]) -> i32 {
    SHA256_Update(c, data)
}

pub fn SHA256_Final(md: &mut [u8], c: &mut SHA256_CTX) -> i32 {
    if md.len() < c.md_len || c.md_len > 32 {
        return 0;
    }
    let bits = c.len.wrapping_mul(8);
    let mut n = c.num;
    c.data[n] = 0x80;
    n += 1;
    if n > 56 {
        while n < 64 {
            c.data[n] = 0;
            n += 1;
        }
        let block = c.data;
        sha256_block_data_order(&mut c.h, &block, 0);
        n = 0;
    }
    while n < 56 {
        c.data[n] = 0;
        n += 1;
    }
    let mut i = 0;
    while i < 8 {
        c.data[56 + i] = (bits >> (56 - 8 * i)) as u8;
        i += 1;
    }
    let block = c.data;
    sha256_block_data_order(&mut c.h, &block, 0);

    i = 0;
    while i < c.md_len {
        md[i] = (c.h[i / 4] >> (24 - 8 * (i % 4))) as u8;
        i += 1;
    }
    i = 0;
    while i < 64 {
        c.data[i] = 0;
        i += 1;
    }
    c.num = 0;
    1
}

pub fn SHA224_Final(md: &mut [u8], c: &mut SHA256_CTX) -> i32 {
    SHA256_Final(md, c)
}

pub fn SHA224(d: &[u8], md: &mut [u8]) -> i32 {
    let mut c = SHA256_CTX::new224();
    SHA256_Update(&mut c, d);
    SHA256_Final(md, &mut c)
}

pub fn SHA256(d: &[u8], md: &mut [u8]) -> i32 {
    let mut c = SHA256_CTX::new();
    SHA256_Update(&mut c, d);
    SHA256_Final(md, &mut c)
}
