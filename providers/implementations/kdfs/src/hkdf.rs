// Copyright The OpenSSL Project Authors. All Rights Reserved.
// Licensed under the Apache License 2.0 (the "License").
// Modified for Rattle in 2026. The changes are under GPL-3.0-only.
//
// Port of providers/implementations/kdfs/hkdf.c (RFC 5869, and the TLS 1.3
// labels of RFC 8446 section 7.1).

use evp_md::EVP_Digest;
use evp_md::EVP_MD_get_size;
use evp_md::EVP_MD;
use hmac::HMAC_CTX_new;
use hmac::HMAC_Final;
use hmac::HMAC_Init_ex;
use hmac::HMAC_Init_reuse;
use hmac::HMAC_Update;
use hmac::HMAC;

pub const HKDF_MAXBUF: usize = 2048;
pub const HKDF_MAXINFO: usize = 32 * 1024;

// PRK = HMAC-Hash(salt, IKM). Writes EVP_MD_get_size bytes to prk.
pub fn HKDF_Extract(md: EVP_MD, salt: &[u8], ikm: &[u8], prk: &mut [u8]) -> i32 {
    let sz = EVP_MD_get_size(md);
    if prk.len() != sz {
        return 0;
    }
    let mut n = 0usize;
    HMAC(md, salt, ikm, prk, &mut n)
}

// OKM = T(1) | T(2) | ..., with T(n) = HMAC-Hash(PRK, T(n-1) | info | n).
pub fn HKDF_Expand(md: EVP_MD, prk: &[u8], info: &[u8], okm: &mut [u8]) -> i32 {
    let dig_len = EVP_MD_get_size(md);
    let okm_len = okm.len();
    let mut n = okm_len / dig_len;
    if okm_len % dig_len != 0 {
        n += 1;
    }
    if n > 255 || okm_len == 0 {
        return 0;
    }

    let mut hmac = HMAC_CTX_new();
    if HMAC_Init_ex(&mut hmac, prk, md) != 1 {
        return 0;
    }

    let mut prev = [0u8; 64];
    let mut done = 0;
    let mut i = 1usize;
    while i <= n {
        let ctr = [i as u8];
        if i > 1 {
            if HMAC_Init_reuse(&mut hmac) != 1 {
                return 0;
            }
            if HMAC_Update(&mut hmac, &prev[0..dig_len]) != 1 {
                return 0;
            }
        }
        if HMAC_Update(&mut hmac, info) != 1 {
            return 0;
        }
        if HMAC_Update(&mut hmac, &ctr) != 1 {
            return 0;
        }
        let mut len = 0usize;
        if HMAC_Final(&mut hmac, &mut prev, &mut len) != 1 {
            return 0;
        }
        let mut copy = dig_len;
        if done + dig_len > okm_len {
            copy = okm_len - done;
        }
        let mut j = 0;
        while j < copy {
            okm[done + j] = prev[j];
            j += 1;
        }
        done += copy;
        i += 1;
    }
    let mut j = 0;
    while j < 64 {
        prev[j] = 0;
        j += 1;
    }
    1
}

pub fn HKDF(md: EVP_MD, salt: &[u8], ikm: &[u8], info: &[u8], okm: &mut [u8]) -> i32 {
    let mut prk = [0u8; 64];
    let sz = EVP_MD_get_size(md);
    if HKDF_Extract(md, salt, ikm, &mut prk[0..sz]) != 1 {
        return 0;
    }
    let ok = HKDF_Expand(md, &prk[0..sz], info, okm);
    let mut i = 0;
    while i < 64 {
        prk[i] = 0;
        i += 1;
    }
    ok
}

// HKDF-Expand-Label(Secret, Label, Context, Length) of RFC 8446. `prefix`
// is "tls13 " for TLS.
pub fn prov_tls13_hkdf_expand(
    md: EVP_MD,
    key: &[u8],
    prefix: &[u8],
    label: &[u8],
    data: &[u8],
    out: &mut [u8],
) -> i32 {
    // uint16 length, a label of at most 255 bytes and a context of at most
    // 255 bytes, each with a one-byte length
    let mut hkdflabel = [0u8; 514];
    let outlen = out.len();
    if prefix.len() + label.len() > 255 || data.len() > 255 || outlen > 0xffff {
        return 0;
    }
    let mut n = 0;
    hkdflabel[n] = (outlen >> 8) as u8;
    hkdflabel[n + 1] = outlen as u8;
    n += 2;
    hkdflabel[n] = (prefix.len() + label.len()) as u8;
    n += 1;
    let mut i = 0;
    while i < prefix.len() {
        hkdflabel[n] = prefix[i];
        n += 1;
        i += 1;
    }
    i = 0;
    while i < label.len() {
        hkdflabel[n] = label[i];
        n += 1;
        i += 1;
    }
    hkdflabel[n] = data.len() as u8;
    n += 1;
    i = 0;
    while i < data.len() {
        hkdflabel[n] = data[i];
        n += 1;
        i += 1;
    }
    HKDF_Expand(md, key, &hkdflabel[0..n], out)
}

// Derive-Secret's extract step: the next secret in the key schedule, from
// the previous one and new input keying material. An empty prevsecret
// starts the schedule, and an empty insecret stands for a string of zeros.
pub fn prov_tls13_hkdf_generate_secret(
    md: EVP_MD,
    prevsecret: &[u8],
    insecret: &[u8],
    prefix: &[u8],
    label: &[u8],
    out: &mut [u8],
) -> i32 {
    let mdlen = EVP_MD_get_size(md);
    if out.len() != mdlen {
        return 0;
    }
    let zeros = [0u8; 64];
    let mut preextractsec = [0u8; 64];

    let ok;
    if prevsecret.len() == 0 {
        // salt is empty, which HMAC treats as a key of zeros
        if insecret.len() == 0 {
            ok = HKDF_Extract(md, &zeros[0..0], &zeros[0..mdlen], out);
        } else {
            ok = HKDF_Extract(md, &zeros[0..0], insecret, out);
        }
    } else {
        // the salt is Derive-Secret(prev, "derived", "")
        let mut hash = [0u8; 64];
        let mut hlen = 0usize;
        if EVP_Digest(&zeros[0..0], &mut hash, &mut hlen, md) != 1 {
            return 0;
        }
        if prov_tls13_hkdf_expand(
            md,
            prevsecret,
            prefix,
            label,
            &hash[0..mdlen],
            &mut preextractsec[0..mdlen],
        ) != 1
        {
            return 0;
        }
        if insecret.len() == 0 {
            ok = HKDF_Extract(md, &preextractsec[0..mdlen], &zeros[0..mdlen], out);
        } else {
            ok = HKDF_Extract(md, &preextractsec[0..mdlen], insecret, out);
        }
    }
    let mut i = 0;
    while i < 64 {
        preextractsec[i] = 0;
        i += 1;
    }
    ok
}
