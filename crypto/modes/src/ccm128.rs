// Copyright The OpenSSL Project Authors. All Rights Reserved.
// Licensed under the Apache License 2.0 (the "License").
// Modified for Rattle in 2026. The changes are under GPL-3.0-only.
//
// Port of crypto/modes/ccm128.c (NIST SP 800-38C).

use crate::block128;
use crate::get_block;
use crate::put_block;
use crate::xor_block;
use crate::BLOCK128;

#[derive(Clone, Copy)]
pub struct CCM128_CONTEXT {
    pub nonce: [u8; 16],
    pub cmac: [u8; 16],
    pub blocks: u64,
    pub block: BLOCK128,
}

// M is the tag length, even and 4 to 16. L is the size of the length field,
// 2 to 8, which leaves 15 - L bytes for the nonce.
pub fn CRYPTO_ccm128_init(M: usize, L: usize, block: &BLOCK128) -> CCM128_CONTEXT {
    let mut nonce = [0u8; 16];
    nonce[0] = (((L - 1) & 7) | ((((M - 2) / 2) & 7) << 3)) as u8;
    CCM128_CONTEXT { nonce: nonce, cmac: [0u8; 16], blocks: 0, block: *block }
}

// Sets the nonce and the length of the message. Returns 0, or -1 if the
// nonce is too short.
pub fn CRYPTO_ccm128_setiv(ctx: &mut CCM128_CONTEXT, nonce: &[u8], mlen: usize) -> i32 {
    let L = (ctx.nonce[0] & 7) as usize;
    if nonce.len() < 14 - L {
        return -1;
    }
    let m = mlen as u64;
    let mut i = 0;
    while i < 8 {
        ctx.nonce[8 + i] = (m >> (56 - 8 * i)) as u8;
        i += 1;
    }
    ctx.nonce[0] &= 0xbf; // clear the Adata flag
    i = 0;
    while i < 14 - L {
        ctx.nonce[1 + i] = nonce[i];
        i += 1;
    }
    0
}

// Authenticates all of the additional data. To be called at most once per
// message: as in C, a second call starts the MAC over.
pub fn CRYPTO_ccm128_aad(ctx: &mut CCM128_CONTEXT, aad: &[u8]) {
    let alen = aad.len() as u64;
    if alen == 0 {
        return;
    }
    ctx.nonce[0] |= 0x40; // set the Adata flag
    let b0 = ctx.nonce;
    let mut x = block128(&ctx.block, &b0);
    ctx.blocks += 1;

    // the length, in 2, 6 or 10 bytes
    let mut i;
    if alen < 0x10000 - 0x100 {
        x[0] ^= (alen >> 8) as u8;
        x[1] ^= alen as u8;
        i = 2;
    } else {
        x[0] ^= 0xff;
        let mut n = 8;
        if alen < 1u64 << 32 {
            x[1] ^= 0xfe;
            n = 4;
        } else {
            x[1] ^= 0xff;
        }
        i = 2;
        while n > 0 {
            n -= 1;
            x[i] ^= (alen >> (8 * n)) as u8;
            i += 1;
        }
    }

    let mut pos = 0;
    while pos < aad.len() {
        while i < 16 && pos < aad.len() {
            x[i] ^= aad[pos];
            i += 1;
            pos += 1;
        }
        x = block128(&ctx.block, &x);
        ctx.blocks += 1;
        i = 0;
    }
    ctx.cmac = x;
}

// Adds one to the last 64 bits of the counter block. The counter field may
// not be larger than that.
fn ctr64_inc(counter: &mut [u8; 16]) {
    let mut c = 1u32;
    let mut n = 16;
    while n > 8 {
        n -= 1;
        c += counter[n] as u32;
        counter[n] = c as u8;
        c >>= 8;
    }
}

// Encrypts or decrypts the whole message. The MAC is over the plaintext.
// Returns 0, -1 if the length is not the one given to setiv or out is too
// short, or -2 if there is too much data.
fn ccm_crypt(ctx: &mut CCM128_CONTEXT, inp: &[u8], out: &mut [u8], enc: bool) -> i32 {
    let len = inp.len();
    if out.len() < len {
        return -1;
    }
    let flags0 = ctx.nonce[0];
    let mut ctr = ctx.nonce;
    let mut mac = ctx.cmac;
    if flags0 & 0x40 == 0 {
        mac = block128(&ctx.block, &ctr);
        ctx.blocks += 1;
    }

    // read the length back, and put a counter of 1 in its place
    let L = flags0 & 7;
    ctr[0] = L;
    let mut n = 0u64;
    let mut i = 15 - L as usize;
    while i < 16 {
        n = (n << 8) | (ctr[i] as u64);
        ctr[i] = 0;
        i += 1;
    }
    ctr[15] = 1;
    if n != len as u64 {
        ctx.nonce = ctr;
        return -1;
    }
    if enc {
        ctx.blocks += ((len as u64 + 15) >> 3) | 1;
        if ctx.blocks > 1u64 << 61 {
            return -2;
        }
    }

    let mut pos = 0;
    while len - pos >= 16 {
        let b = get_block(inp, pos);
        let r = xor_block(&b, &block128(&ctx.block, &ctr));
        ctr64_inc(&mut ctr);
        mac = xor_block(&mac, if enc { &b } else { &r });
        mac = block128(&ctx.block, &mac);
        put_block(out, pos, &r);
        pos += 16;
    }
    if pos < len {
        let ks = block128(&ctx.block, &ctr);
        i = 0;
        while pos < len {
            let c = inp[pos];
            let r = c ^ ks[i];
            mac[i] ^= if enc { c } else { r };
            out[pos] = r;
            i += 1;
            pos += 1;
        }
        mac = block128(&ctx.block, &mac);
    }

    // the tag is encrypted under counter 0
    i = 15 - L as usize;
    while i < 16 {
        ctr[i] = 0;
        i += 1;
    }
    ctx.cmac = xor_block(&mac, &block128(&ctx.block, &ctr));
    ctr[0] = flags0;
    ctx.nonce = ctr;
    0
}

pub fn CRYPTO_ccm128_encrypt(ctx: &mut CCM128_CONTEXT, inp: &[u8], out: &mut [u8]) -> i32 {
    ccm_crypt(ctx, inp, out, true)
}

pub fn CRYPTO_ccm128_decrypt(ctx: &mut CCM128_CONTEXT, inp: &[u8], out: &mut [u8]) -> i32 {
    ccm_crypt(ctx, inp, out, false)
}

// Fills tag. Returns its length, or 0 if that is not the M given to init.
pub fn CRYPTO_ccm128_tag(ctx: &CCM128_CONTEXT, tag: &mut [u8]) -> usize {
    let M = (((ctx.nonce[0] >> 3) & 7) as usize) * 2 + 2;
    if tag.len() != M {
        return 0;
    }
    let mut i = 0;
    while i < M {
        tag[i] = ctx.cmac[i];
        i += 1;
    }
    M
}
