// Copyright The OpenSSL Project Authors. All Rights Reserved.
// Licensed under the Apache License 2.0 (the "License").
// Modified for Rattle in 2026. The changes are under GPL-3.0-only.
//
// Port of crypto/modes/wrap128.c: key wrap (RFC 3394) and key wrap with
// padding (RFC 5649). Every function returns the length of the output, or 0
// on failure.

use crate::block128;
use crate::OPENSSL_cleanse;
use crate::CRYPTO_memcmp;
use crate::BLOCK128;

const default_iv: [u8; 8] = [0xA6, 0xA6, 0xA6, 0xA6, 0xA6, 0xA6, 0xA6, 0xA6];
const default_aiv: [u8; 4] = [0xA6, 0x59, 0x59, 0xA6];

pub const CRYPTO128_WRAP_MAX: usize = 1 << 31;

// Adds the step counter to the last four bytes of A.
fn wrap_xor_t(A: &mut [u8; 16], t: usize) {
    A[7] ^= t as u8;
    A[6] ^= (t >> 8) as u8;
    A[5] ^= (t >> 16) as u8;
    A[4] ^= (t >> 24) as u8;
}

fn get8(buf: &[u8], pos: usize, b: &mut [u8; 16]) {
    let mut i = 0;
    while i < 8 {
        b[8 + i] = buf[pos + i];
        i += 1;
    }
}

fn put8(buf: &mut [u8], pos: usize, b: &[u8; 16]) {
    let mut i = 0;
    while i < 8 {
        buf[pos + i] = b[8 + i];
        i += 1;
    }
}

// Wraps the inlen bytes that are already at out[8..], and puts the encrypted
// iv ahead of them.
fn wrap_raw(block: &BLOCK128, iv: &[u8; 8], out: &mut [u8], inlen: usize) -> usize {
    // A is the first half of this block
    let mut B = [0u8; 16];
    let mut i = 0;
    while i < 8 {
        B[i] = iv[i];
        i += 1;
    }
    let mut t = 1;
    let mut j = 0;
    while j < 6 {
        i = 0;
        while i < inlen {
            get8(out, 8 + i, &mut B);
            B = block128(block, &B);
            wrap_xor_t(&mut B, t);
            put8(out, 8 + i, &B);
            i += 8;
            t += 1;
        }
        j += 1;
    }
    i = 0;
    while i < 8 {
        out[i] = B[i];
        i += 1;
    }
    inlen + 8
}

// Unwraps inp into out and returns the iv that was found.
fn unwrap_raw(block: &BLOCK128, inp: &[u8], out: &mut [u8]) -> [u8; 8] {
    let inlen = inp.len() - 8;
    let mut B = [0u8; 16];
    let mut i = 0;
    while i < 8 {
        B[i] = inp[i];
        i += 1;
    }
    i = 0;
    while i < inlen {
        out[i] = inp[8 + i];
        i += 1;
    }
    let mut t = 6 * (inlen / 8);
    let mut j = 0;
    while j < 6 {
        i = inlen;
        while i > 0 {
            i -= 8;
            wrap_xor_t(&mut B, t);
            get8(out, i, &mut B);
            B = block128(block, &B);
            put8(out, i, &B);
            t -= 1;
        }
        j += 1;
    }
    let mut iv = [0u8; 8];
    i = 0;
    while i < 8 {
        iv[i] = B[i];
        i += 1;
    }
    iv
}

// iv has 8 bytes, or none for the default one. out needs 8 bytes more than
// inp.
pub fn CRYPTO_128_wrap(block: &BLOCK128, iv: &[u8], out: &mut [u8], inp: &[u8]) -> usize {
    let inlen = inp.len();
    if inlen % 8 != 0 || inlen < 16 || inlen > CRYPTO128_WRAP_MAX || out.len() < inlen + 8 {
        return 0;
    }
    let mut a = default_iv;
    if iv.len() == 8 {
        let mut i = 0;
        while i < 8 {
            a[i] = iv[i];
            i += 1;
        }
    } else if iv.len() != 0 {
        return 0;
    }
    let mut i = 0;
    while i < inlen {
        out[8 + i] = inp[i];
        i += 1;
    }
    wrap_raw(block, &a, out, inlen)
}

// out needs 8 bytes less than inp. It is cleared if the iv is wrong.
pub fn CRYPTO_128_unwrap(block: &BLOCK128, iv: &[u8], out: &mut [u8], inp: &[u8]) -> usize {
    let total = inp.len();
    if total % 8 != 0 || total < 24 || total - 8 > CRYPTO128_WRAP_MAX || out.len() < total - 8 {
        return 0;
    }
    if iv.len() != 0 && iv.len() != 8 {
        return 0;
    }
    let n = total - 8;
    let got = unwrap_raw(block, inp, out);
    let bad = if iv.len() == 0 { CRYPTO_memcmp(&got, &default_iv) } else { CRYPTO_memcmp(&got, iv) };
    if bad != 0 {
        OPENSSL_cleanse(&mut out[0..n]);
        return 0;
    }
    n
}

// icv has 4 bytes, or none for the default one. out needs the length of inp
// rounded up to a multiple of 8, and 8 bytes more.
pub fn CRYPTO_128_wrap_pad(block: &BLOCK128, icv: &[u8], out: &mut [u8], inp: &[u8]) -> usize {
    let inlen = inp.len();
    if inlen == 0 || inlen >= CRYPTO128_WRAP_MAX {
        return 0;
    }
    let padded_len = (inlen + 7) / 8 * 8;
    if out.len() < padded_len + 8 {
        return 0;
    }

    // RFC 5649 section 3: the alternative initial value
    let mut aiv = [0u8; 8];
    let mut i = 0;
    if icv.len() == 4 {
        while i < 4 {
            aiv[i] = icv[i];
            i += 1;
        }
    } else if icv.len() == 0 {
        while i < 4 {
            aiv[i] = default_aiv[i];
            i += 1;
        }
    } else {
        return 0;
    }
    aiv[4] = (inlen >> 24) as u8;
    aiv[5] = (inlen >> 16) as u8;
    aiv[6] = (inlen >> 8) as u8;
    aiv[7] = inlen as u8;

    i = 0;
    while i < padded_len {
        out[8 + i] = if i < inlen { inp[i] } else { 0 };
        i += 1;
    }
    if padded_len == 8 {
        // section 4.1: a single block is encrypted as it is
        let mut B = [0u8; 16];
        i = 0;
        while i < 8 {
            B[i] = aiv[i];
            B[8 + i] = out[8 + i];
            i += 1;
        }
        B = block128(block, &B);
        i = 0;
        while i < 16 {
            out[i] = B[i];
            i += 1;
        }
        return 16;
    }
    wrap_raw(block, &aiv, out, padded_len)
}

// Checks the alternative initial value and the padding of an unwrapped key.
// Returns the length of the key, or 0.
fn unwrap_pad_check(aiv: &[u8; 8], icv: &[u8], out: &[u8]) -> usize {
    let bad = if icv.len() == 0 {
        CRYPTO_memcmp(&aiv[0..4], &default_aiv)
    } else {
        CRYPTO_memcmp(&aiv[0..4], icv)
    };
    if bad != 0 {
        return 0;
    }
    let padded_len = out.len();
    let ptext_len =
        ((aiv[4] as usize) << 24) | ((aiv[5] as usize) << 16) | ((aiv[6] as usize) << 8) | (aiv[7] as usize);
    if ptext_len <= padded_len - 8 || ptext_len > padded_len {
        return 0;
    }
    let zeros = [0u8; 8];
    if CRYPTO_memcmp(&out[ptext_len..padded_len], &zeros[0..padded_len - ptext_len]) != 0 {
        return 0;
    }
    ptext_len
}

// out needs 8 bytes less than inp. It is cleared on failure.
pub fn CRYPTO_128_unwrap_pad(block: &BLOCK128, icv: &[u8], out: &mut [u8], inp: &[u8]) -> usize {
    let total = inp.len();
    if total % 8 != 0 || total < 16 || total >= CRYPTO128_WRAP_MAX || out.len() < total - 8 {
        return 0;
    }
    if icv.len() != 0 && icv.len() != 4 {
        return 0;
    }
    let padded_len = total - 8;
    let mut aiv = [0u8; 8];
    if total == 16 {
        // section 4.2: a single block is decrypted as it is
        let mut B = [0u8; 16];
        let mut i = 0;
        while i < 16 {
            B[i] = inp[i];
            i += 1;
        }
        B = block128(block, &B);
        i = 0;
        while i < 8 {
            aiv[i] = B[i];
            out[i] = B[8 + i];
            i += 1;
        }
    } else {
        aiv = unwrap_raw(block, inp, out);
    }
    let n = unwrap_pad_check(&aiv, icv, &out[0..padded_len]);
    if n == 0 {
        OPENSSL_cleanse(&mut out[0..padded_len]);
    }
    n
}
