// Copyright The OpenSSL Project Authors. All Rights Reserved.
// Licensed under the Apache License 2.0 (the "License").
// Modified for Rattle in 2026. The changes are under GPL-3.0-only.
//
// Port of crypto/sha/sha1dgst.c and sha_local.h.

pub const SHA_CBLOCK: usize = 64;
pub const SHA_DIGEST_LENGTH: usize = 20;

#[derive(Clone, Copy)]
pub struct SHA_CTX {
    pub h: [u32; 5],
    pub len: u64,
    pub data: [u8; 64],
    pub num: usize,
}

impl SHA_CTX {
    pub fn new() -> SHA_CTX {
        SHA_CTX {
            h: [0x67452301, 0xefcdab89, 0x98badcfe, 0x10325476, 0xc3d2e1f0],
            len: 0,
            data: [0u8; 64],
            num: 0,
        }
    }
}

pub fn SHA1_Init(c: &mut SHA_CTX) -> i32 {
    c.h[0] = 0x67452301;
    c.h[1] = 0xefcdab89;
    c.h[2] = 0x98badcfe;
    c.h[3] = 0x10325476;
    c.h[4] = 0xc3d2e1f0;
    c.len = 0;
    c.num = 0;
    let mut i = 0;
    while i < 64 {
        c.data[i] = 0;
        i += 1;
    }
    1
}

// One 64-byte block of `p` starting at `off`.
fn sha1_block_data_order(h: &mut [u32; 5], p: &[u8], off: usize) {
    let mut w = [0u32; 80];
    let mut i = 0;
    while i < 16 {
        let j = off + 4 * i;
        w[i] = ((p[j] as u32) << 24)
            | ((p[j + 1] as u32) << 16)
            | ((p[j + 2] as u32) << 8)
            | (p[j + 3] as u32);
        i += 1;
    }
    while i < 80 {
        w[i] = (w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16]).rotate_left(1);
        i += 1;
    }

    let mut a = h[0];
    let mut b = h[1];
    let mut c = h[2];
    let mut d = h[3];
    let mut e = h[4];

    i = 0;
    while i < 80 {
        let f: u32;
        let k: u32;
        if i < 20 {
            f = (b & c) | (!b & d);
            k = 0x5a827999;
        } else if i < 40 {
            f = b ^ c ^ d;
            k = 0x6ed9eba1;
        } else if i < 60 {
            f = (b & c) | (b & d) | (c & d);
            k = 0x8f1bbcdc;
        } else {
            f = b ^ c ^ d;
            k = 0xca62c1d6;
        }
        let t = a
            .rotate_left(5)
            .wrapping_add(f)
            .wrapping_add(e)
            .wrapping_add(k)
            .wrapping_add(w[i]);
        e = d;
        d = c;
        c = b.rotate_left(30);
        b = a;
        a = t;
        i += 1;
    }

    h[0] = h[0].wrapping_add(a);
    h[1] = h[1].wrapping_add(b);
    h[2] = h[2].wrapping_add(c);
    h[3] = h[3].wrapping_add(d);
    h[4] = h[4].wrapping_add(e);
}

pub fn SHA1_Update(c: &mut SHA_CTX, data: &[u8]) -> i32 {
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
        sha1_block_data_order(&mut c.h, &block, 0);
        c.num = 0;
    }
    while len - pos >= 64 {
        sha1_block_data_order(&mut c.h, data, pos);
        pos += 64;
    }
    while pos < len {
        c.data[c.num] = data[pos];
        c.num += 1;
        pos += 1;
    }
    1
}

pub fn SHA1_Final(md: &mut [u8], c: &mut SHA_CTX) -> i32 {
    if md.len() < SHA_DIGEST_LENGTH {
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
        sha1_block_data_order(&mut c.h, &block, 0);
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
    sha1_block_data_order(&mut c.h, &block, 0);

    i = 0;
    while i < 5 {
        md[4 * i] = (c.h[i] >> 24) as u8;
        md[4 * i + 1] = (c.h[i] >> 16) as u8;
        md[4 * i + 2] = (c.h[i] >> 8) as u8;
        md[4 * i + 3] = c.h[i] as u8;
        i += 1;
    }
    // OPENSSL_cleanse of the buffered input
    i = 0;
    while i < 64 {
        c.data[i] = 0;
        i += 1;
    }
    c.num = 0;
    1
}

pub fn SHA1(d: &[u8], md: &mut [u8]) -> i32 {
    let mut c = SHA_CTX::new();
    SHA1_Update(&mut c, d);
    SHA1_Final(md, &mut c)
}
