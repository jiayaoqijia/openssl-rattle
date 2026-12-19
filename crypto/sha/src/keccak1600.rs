// Copyright The OpenSSL Project Authors. All Rights Reserved.
// Licensed under the Apache License 2.0 (the "License").
// Modified for Rattle in 2026. The changes are under GPL-3.0-only.
//
// Port of crypto/sha/keccak1600.c (the reference C path, no assembly).

const RHOTATES: [[u32; 5]; 5] = [
    [0, 1, 62, 28, 27],
    [36, 44, 6, 55, 20],
    [3, 10, 43, 25, 39],
    [41, 45, 15, 21, 8],
    [18, 2, 61, 56, 14],
];

const IOTAS: [u64; 24] = [
    0x0000000000000001, 0x0000000000008082, 0x800000000000808a, 0x8000000080008000,
    0x000000000000808b, 0x0000000080000001, 0x8000000080008081, 0x8000000000008009,
    0x000000000000008a, 0x0000000000000088, 0x0000000080008009, 0x000000008000000a,
    0x000000008000808b, 0x800000000000008b, 0x8000000000008089, 0x8000000000008003,
    0x8000000000008002, 0x8000000000000080, 0x000000000000800a, 0x800000008000000a,
    0x8000000080008081, 0x8000000000008080, 0x0000000080000001, 0x8000000080008008,
];

// The state is A[y][x] flattened as a[5 * y + x].
pub fn KeccakF1600(a: &mut [u64; 25]) {
    let mut round = 0;
    while round < 24 {
        // Theta
        let mut c = [0u64; 5];
        let mut x = 0;
        while x < 5 {
            c[x] = a[x] ^ a[5 + x] ^ a[10 + x] ^ a[15 + x] ^ a[20 + x];
            x += 1;
        }
        x = 0;
        while x < 5 {
            let d = c[(x + 4) % 5] ^ c[(x + 1) % 5].rotate_left(1);
            let mut y = 0;
            while y < 5 {
                a[5 * y + x] ^= d;
                y += 1;
            }
            x += 1;
        }

        // Rho and Pi
        let mut t = [0u64; 25];
        let mut y = 0;
        while y < 5 {
            x = 0;
            while x < 5 {
                t[5 * ((2 * x + 3 * y) % 5) + y] = a[5 * y + x].rotate_left(RHOTATES[y][x]);
                x += 1;
            }
            y += 1;
        }

        // Chi
        y = 0;
        while y < 5 {
            x = 0;
            while x < 5 {
                a[5 * y + x] = t[5 * y + x] ^ (!t[5 * y + (x + 1) % 5] & t[5 * y + (x + 2) % 5]);
                x += 1;
            }
            y += 1;
        }

        // Iota
        a[0] ^= IOTAS[round];
        round += 1;
    }
}

// Absorbs whole blocks of `r` bytes from inp[off..] and returns how many
// bytes are left over.
pub fn SHA3_absorb(a: &mut [u64; 25], inp: &[u8], off: usize, r: usize) -> usize {
    let mut pos = off;
    let mut len = inp.len() - off;
    while len >= r {
        let mut i = 0;
        while i < r {
            a[i / 8] ^= (inp[pos + i] as u64) << (8 * (i % 8));
            i += 1;
        }
        KeccakF1600(a);
        pos += r;
        len -= r;
    }
    len
}

// Squeezes out.len() bytes. `next` says the state has already produced a
// full block, so it is permuted before more output is taken.
pub fn SHA3_squeeze(a: &mut [u64; 25], out: &mut [u8], r: usize, next: bool) {
    let mut pos = 0;
    let len = out.len();
    let mut first = !next;
    while pos < len {
        if !first {
            KeccakF1600(a);
        }
        first = false;
        let mut i = 0;
        while i < r && pos < len {
            out[pos] = (a[i / 8] >> (8 * (i % 8))) as u8;
            pos += 1;
            i += 1;
        }
    }
}
