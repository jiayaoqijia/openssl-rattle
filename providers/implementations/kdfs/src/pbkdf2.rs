// Copyright The OpenSSL Project Authors. All Rights Reserved.
// Licensed under the Apache License 2.0 (the "License").
// Modified for Rattle in 2026. The changes are under GPL-3.0-only.
//
// Port of providers/implementations/kdfs/pbkdf2.c (RFC 8018 section 5.2).

use evp_md::EVP_MD_get_size;
use evp_md::EVP_MD;
use hmac::HMAC_CTX_new;
use hmac::HMAC_Final;
use hmac::HMAC_Init_ex;
use hmac::HMAC_Init_reuse;
use hmac::HMAC_Update;

pub const KDF_PBKDF2_MIN_KEY_LEN_BITS: usize = 112;
pub const KDF_PBKDF2_MIN_ITERATIONS: u64 = 1000;
pub const KDF_PBKDF2_MIN_SALT_LEN: usize = 128 / 8;

// Fills key with PBKDF2-HMAC(pass, salt, iter), with no lower bound on the
// sizes, as crypto/evp/p5_crpt2.c does.
pub fn PKCS5_PBKDF2_HMAC(pass: &[u8], salt: &[u8], iter: u64, digest: EVP_MD, key: &mut [u8]) -> i32 {
    pbkdf2_derive(pass, salt, iter, digest, key, false)
}

// With lower_bound_checks, the SP 800-132 limits on the key, the salt and
// the iteration count apply.
pub fn pbkdf2_derive(
    pass: &[u8],
    salt: &[u8],
    iter: u64,
    digest: EVP_MD,
    key: &mut [u8],
    lower_bound_checks: bool,
) -> i32 {
    let mdlen = EVP_MD_get_size(digest);
    let keylen = key.len();
    if iter == 0 {
        return 0;
    }
    if lower_bound_checks {
        if keylen * 8 < KDF_PBKDF2_MIN_KEY_LEN_BITS {
            return 0;
        }
        if salt.len() < KDF_PBKDF2_MIN_SALT_LEN {
            return 0;
        }
        if iter < KDF_PBKDF2_MIN_ITERATIONS {
            return 0;
        }
    }
    // at most 2^32 - 1 blocks
    if (keylen / mdlen) as u64 >= 0xffffffff {
        return 0;
    }

    let mut hctx_tpl = HMAC_CTX_new();
    if HMAC_Init_ex(&mut hctx_tpl, pass, digest) != 1 {
        return 0;
    }

    let mut digtmp = [0u8; 64];
    let mut block = [0u8; 64];
    let mut done = 0;
    let mut i: u32 = 1;
    while done < keylen {
        let mut cplen = mdlen;
        if keylen - done < mdlen {
            cplen = keylen - done;
        }
        let itmp = [(i >> 24) as u8, (i >> 16) as u8, (i >> 8) as u8, i as u8];

        let mut hctx = hctx_tpl;
        let mut n = 0usize;
        if HMAC_Init_reuse(&mut hctx) != 1
            || HMAC_Update(&mut hctx, salt) != 1
            || HMAC_Update(&mut hctx, &itmp) != 1
            || HMAC_Final(&mut hctx, &mut digtmp, &mut n) != 1
        {
            return 0;
        }
        let mut k = 0;
        while k < mdlen {
            block[k] = digtmp[k];
            k += 1;
        }
        let mut j: u64 = 1;
        while j < iter {
            hctx = hctx_tpl;
            if HMAC_Init_reuse(&mut hctx) != 1
                || HMAC_Update(&mut hctx, &digtmp[0..mdlen]) != 1
                || HMAC_Final(&mut hctx, &mut digtmp, &mut n) != 1
            {
                return 0;
            }
            k = 0;
            while k < mdlen {
                block[k] ^= digtmp[k];
                k += 1;
            }
            j += 1;
        }
        k = 0;
        while k < cplen {
            key[done + k] = block[k];
            k += 1;
        }
        done += cplen;
        i = i.wrapping_add(1);
    }
    let mut k = 0;
    while k < 64 {
        digtmp[k] = 0;
        block[k] = 0;
        k += 1;
    }
    1
}
