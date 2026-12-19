// Copyright The OpenSSL Project Authors. All Rights Reserved.
// Licensed under the Apache License 2.0 (the "License").
// Modified for Rattle in 2026. The changes are under GPL-3.0-only.
//
// Port of crypto/evp/digest.c: the EVP_MD layer. It lives in a crate of its
// own, below crypto/evp, so that HMAC, the KDFs and RSA can use it without
// depending on the whole EVP front end.

#![allow(non_snake_case, non_camel_case_types, non_upper_case_globals)]

use sha::sha1::SHA1_Final;
use sha::sha1::SHA1_Update;
use sha::sha1::SHA_CTX;
use sha::sha256::SHA256_Final;
use sha::sha256::SHA256_Update;
use sha::sha256::SHA256_CTX;
use sha::sha3::ossl_sha3_final;
use sha::sha3::ossl_sha3_squeeze;
use sha::sha3::ossl_sha3_update;
use sha::sha3::KECCAK1600_CTX;
use sha::sha512::SHA512_Final;
use sha::sha512::SHA512_Update;
use sha::sha512::SHA512_CTX;

pub const EVP_MAX_MD_SIZE: usize = 64;
pub const EVP_MAX_BLOCK_LENGTH: usize = 168;

#[derive(Clone, Copy)]
pub enum EVP_MD {
    SHA1,
    SHA224,
    SHA256,
    SHA384,
    SHA512,
    SHA512_224,
    SHA512_256,
    SHA3_224,
    SHA3_256,
    SHA3_384,
    SHA3_512,
    SHAKE128,
    SHAKE256,
    KECCAK_224,
    KECCAK_256,
    KECCAK_384,
    KECCAK_512,
    SHA256_192,
    KECCAK_KMAC128,
    KECCAK_KMAC256,
}

pub fn EVP_sha1() -> EVP_MD {
    EVP_MD::SHA1
}

pub fn EVP_sha224() -> EVP_MD {
    EVP_MD::SHA224
}

pub fn EVP_sha256() -> EVP_MD {
    EVP_MD::SHA256
}

pub fn EVP_sha384() -> EVP_MD {
    EVP_MD::SHA384
}

pub fn EVP_sha512() -> EVP_MD {
    EVP_MD::SHA512
}

pub fn EVP_sha512_224() -> EVP_MD {
    EVP_MD::SHA512_224
}

pub fn EVP_sha512_256() -> EVP_MD {
    EVP_MD::SHA512_256
}

pub fn EVP_sha3_224() -> EVP_MD {
    EVP_MD::SHA3_224
}

pub fn EVP_sha3_256() -> EVP_MD {
    EVP_MD::SHA3_256
}

pub fn EVP_sha3_384() -> EVP_MD {
    EVP_MD::SHA3_384
}

pub fn EVP_sha3_512() -> EVP_MD {
    EVP_MD::SHA3_512
}

pub fn EVP_shake128() -> EVP_MD {
    EVP_MD::SHAKE128
}

pub fn EVP_shake256() -> EVP_MD {
    EVP_MD::SHAKE256
}

// A small integer per digest, for callers that want to compare two.
pub fn EVP_MD_get_type(md: EVP_MD) -> u32 {
    match md {
        EVP_MD::SHA1 => 1,
        EVP_MD::SHA224 => 2,
        EVP_MD::SHA256 => 3,
        EVP_MD::SHA384 => 4,
        EVP_MD::SHA512 => 5,
        EVP_MD::SHA512_224 => 6,
        EVP_MD::SHA512_256 => 7,
        EVP_MD::SHA3_224 => 8,
        EVP_MD::SHA3_256 => 9,
        EVP_MD::SHA3_384 => 10,
        EVP_MD::SHA3_512 => 11,
        EVP_MD::SHAKE128 => 12,
        EVP_MD::SHAKE256 => 13,
        EVP_MD::KECCAK_224 => 14,
        EVP_MD::KECCAK_256 => 15,
        EVP_MD::KECCAK_384 => 16,
        EVP_MD::KECCAK_512 => 17,
        EVP_MD::SHA256_192 => 18,
        EVP_MD::KECCAK_KMAC128 => 19,
        EVP_MD::KECCAK_KMAC256 => 20,
    }
}

pub fn EVP_MD_get_size(md: EVP_MD) -> usize {
    match md {
        EVP_MD::SHA1 => 20,
        EVP_MD::SHA224 => 28,
        EVP_MD::SHA256 => 32,
        EVP_MD::SHA384 => 48,
        EVP_MD::SHA512 => 64,
        EVP_MD::SHA512_224 => 28,
        EVP_MD::SHA512_256 => 32,
        EVP_MD::SHA3_224 => 28,
        EVP_MD::SHA3_256 => 32,
        EVP_MD::SHA3_384 => 48,
        EVP_MD::SHA3_512 => 64,
        // the default output lengths of the XOFs
        EVP_MD::SHAKE128 => 32,
        EVP_MD::SHAKE256 => 64,
        EVP_MD::KECCAK_224 => 28,
        EVP_MD::KECCAK_256 => 32,
        EVP_MD::KECCAK_384 => 48,
        EVP_MD::KECCAK_512 => 64,
        EVP_MD::SHA256_192 => 24,
        EVP_MD::KECCAK_KMAC128 => 32,
        EVP_MD::KECCAK_KMAC256 => 64,
    }
}

pub fn EVP_MD_get_block_size(md: EVP_MD) -> usize {
    match md {
        EVP_MD::SHA1 => 64,
        EVP_MD::SHA224 => 64,
        EVP_MD::SHA256 => 64,
        EVP_MD::SHA384 => 128,
        EVP_MD::SHA512 => 128,
        EVP_MD::SHA512_224 => 128,
        EVP_MD::SHA512_256 => 128,
        EVP_MD::SHA3_224 => 144,
        EVP_MD::SHA3_256 => 136,
        EVP_MD::SHA3_384 => 104,
        EVP_MD::SHA3_512 => 72,
        EVP_MD::SHAKE128 => 168,
        EVP_MD::SHAKE256 => 136,
        EVP_MD::KECCAK_224 => 144,
        EVP_MD::KECCAK_256 => 136,
        EVP_MD::KECCAK_384 => 104,
        EVP_MD::KECCAK_512 => 72,
        EVP_MD::SHA256_192 => 64,
        EVP_MD::KECCAK_KMAC128 => 168,
        EVP_MD::KECCAK_KMAC256 => 136,
    }
}

pub fn EVP_MD_xof(md: EVP_MD) -> bool {
    match md {
        EVP_MD::SHAKE128 => true,
        EVP_MD::SHAKE256 => true,
        EVP_MD::KECCAK_KMAC128 => true,
        EVP_MD::KECCAK_KMAC256 => true,
        _ => false,
    }
}

fn upper(c: u8) -> u8 {
    if c >= 0x61 && c <= 0x7a {
        c - 0x20
    } else {
        c
    }
}

// Compares a name with an upper-case candidate, ignoring case.
fn name_is(name: &[u8], want: &[u8]) -> bool {
    if name.len() != want.len() {
        return false;
    }
    let mut i = 0;
    while i < name.len() {
        if upper(name[i]) != want[i] {
            return false;
        }
        i += 1;
    }
    true
}

pub fn EVP_get_digestbyname(name: &[u8]) -> Option<EVP_MD> {
    if name_is(name, b"SHA1") || name_is(name, b"SHA-1") {
        return Some(EVP_MD::SHA1);
    }
    if name_is(name, b"SHA224") || name_is(name, b"SHA2-224") || name_is(name, b"SHA-224") {
        return Some(EVP_MD::SHA224);
    }
    if name_is(name, b"SHA256") || name_is(name, b"SHA2-256") || name_is(name, b"SHA-256") {
        return Some(EVP_MD::SHA256);
    }
    if name_is(name, b"SHA384") || name_is(name, b"SHA2-384") || name_is(name, b"SHA-384") {
        return Some(EVP_MD::SHA384);
    }
    if name_is(name, b"SHA512") || name_is(name, b"SHA2-512") || name_is(name, b"SHA-512") {
        return Some(EVP_MD::SHA512);
    }
    if name_is(name, b"SHA512-224")
        || name_is(name, b"SHA2-512/224")
        || name_is(name, b"SHA512/224")
        || name_is(name, b"SHA-512/224")
    {
        return Some(EVP_MD::SHA512_224);
    }
    if name_is(name, b"SHA512-256")
        || name_is(name, b"SHA2-512/256")
        || name_is(name, b"SHA512/256")
        || name_is(name, b"SHA-512/256")
    {
        return Some(EVP_MD::SHA512_256);
    }
    if name_is(name, b"SHA3-224") {
        return Some(EVP_MD::SHA3_224);
    }
    if name_is(name, b"SHA3-256") {
        return Some(EVP_MD::SHA3_256);
    }
    if name_is(name, b"SHA3-384") {
        return Some(EVP_MD::SHA3_384);
    }
    if name_is(name, b"SHA3-512") {
        return Some(EVP_MD::SHA3_512);
    }
    if name_is(name, b"SHAKE128") || name_is(name, b"SHAKE-128") {
        return Some(EVP_MD::SHAKE128);
    }
    if name_is(name, b"SHAKE256") || name_is(name, b"SHAKE-256") {
        return Some(EVP_MD::SHAKE256);
    }
    if name_is(name, b"KECCAK-224") {
        return Some(EVP_MD::KECCAK_224);
    }
    if name_is(name, b"KECCAK-256") {
        return Some(EVP_MD::KECCAK_256);
    }
    if name_is(name, b"KECCAK-384") {
        return Some(EVP_MD::KECCAK_384);
    }
    if name_is(name, b"KECCAK-512") {
        return Some(EVP_MD::KECCAK_512);
    }
    if name_is(name, b"SHA256-192") || name_is(name, b"SHA2-256/192") || name_is(name, b"SHA-256/192") {
        return Some(EVP_MD::SHA256_192);
    }
    if name_is(name, b"KECCAK-KMAC-128") || name_is(name, b"KECCAK-KMAC128") {
        return Some(EVP_MD::KECCAK_KMAC128);
    }
    if name_is(name, b"KECCAK-KMAC-256") || name_is(name, b"KECCAK-KMAC256") {
        return Some(EVP_MD::KECCAK_KMAC256);
    }
    None
}

#[derive(Clone, Copy)]
pub enum MD_STATE {
    None,
    Sha1(SHA_CTX),
    Sha256(SHA256_CTX),
    Sha512(SHA512_CTX),
    Keccak(KECCAK1600_CTX),
}

#[derive(Clone, Copy)]
pub struct EVP_MD_CTX {
    pub digest: EVP_MD,
    pub state: MD_STATE,
}

pub fn EVP_MD_CTX_new() -> EVP_MD_CTX {
    EVP_MD_CTX { digest: EVP_MD::SHA256, state: MD_STATE::None }
}

pub fn EVP_MD_CTX_reset(ctx: &mut EVP_MD_CTX) -> i32 {
    ctx.state = MD_STATE::None;
    1
}

pub fn EVP_MD_CTX_copy_ex(out: &mut EVP_MD_CTX, inp: &EVP_MD_CTX) -> i32 {
    *out = *inp;
    1
}

pub fn EVP_MD_CTX_get0_md(ctx: &EVP_MD_CTX) -> EVP_MD {
    ctx.digest
}

pub fn EVP_DigestInit_ex(ctx: &mut EVP_MD_CTX, md: EVP_MD) -> i32 {
    ctx.digest = md;
    ctx.state = match md {
        EVP_MD::SHA1 => MD_STATE::Sha1(SHA_CTX::new()),
        EVP_MD::SHA224 => MD_STATE::Sha256(SHA256_CTX::new224()),
        EVP_MD::SHA256 => MD_STATE::Sha256(SHA256_CTX::new()),
        EVP_MD::SHA384 => MD_STATE::Sha512(SHA512_CTX::new384()),
        EVP_MD::SHA512 => MD_STATE::Sha512(SHA512_CTX::new()),
        EVP_MD::SHA512_224 => MD_STATE::Sha512(SHA512_CTX::new512_224()),
        EVP_MD::SHA512_256 => MD_STATE::Sha512(SHA512_CTX::new512_256()),
        EVP_MD::SHA3_224 => MD_STATE::Keccak(KECCAK1600_CTX::new(0x06, 224)),
        EVP_MD::SHA3_256 => MD_STATE::Keccak(KECCAK1600_CTX::new(0x06, 256)),
        EVP_MD::SHA3_384 => MD_STATE::Keccak(KECCAK1600_CTX::new(0x06, 384)),
        EVP_MD::SHA3_512 => MD_STATE::Keccak(KECCAK1600_CTX::new(0x06, 512)),
        EVP_MD::SHAKE128 => MD_STATE::Keccak(KECCAK1600_CTX::new_shake(128)),
        EVP_MD::SHAKE256 => MD_STATE::Keccak(KECCAK1600_CTX::new_shake(256)),
        EVP_MD::KECCAK_224 => MD_STATE::Keccak(KECCAK1600_CTX::new(0x01, 224)),
        EVP_MD::KECCAK_256 => MD_STATE::Keccak(KECCAK1600_CTX::new(0x01, 256)),
        EVP_MD::KECCAK_384 => MD_STATE::Keccak(KECCAK1600_CTX::new(0x01, 384)),
        EVP_MD::KECCAK_512 => MD_STATE::Keccak(KECCAK1600_CTX::new(0x01, 512)),
        EVP_MD::SHA256_192 => MD_STATE::Sha256(SHA256_CTX::new192()),
        EVP_MD::KECCAK_KMAC128 => MD_STATE::Keccak(KECCAK1600_CTX::new_kmac(128)),
        EVP_MD::KECCAK_KMAC256 => MD_STATE::Keccak(KECCAK1600_CTX::new_kmac(256)),
    };
    1
}

pub fn EVP_DigestInit(ctx: &mut EVP_MD_CTX, md: EVP_MD) -> i32 {
    EVP_DigestInit_ex(ctx, md)
}

pub fn EVP_DigestUpdate(ctx: &mut EVP_MD_CTX, data: &[u8]) -> i32 {
    match &mut ctx.state {
        MD_STATE::None => 0,
        MD_STATE::Sha1(c) => SHA1_Update(c, data),
        MD_STATE::Sha256(c) => SHA256_Update(c, data),
        MD_STATE::Sha512(c) => SHA512_Update(c, data),
        MD_STATE::Keccak(c) => ossl_sha3_update(c, data),
    }
}

// Writes the digest to md and its length to size.
pub fn EVP_DigestFinal_ex(ctx: &mut EVP_MD_CTX, md: &mut [u8], size: &mut usize) -> i32 {
    let n = EVP_MD_get_size(ctx.digest);
    if md.len() < n {
        return 0;
    }
    let ok = match &mut ctx.state {
        MD_STATE::None => 0,
        MD_STATE::Sha1(c) => SHA1_Final(md, c),
        MD_STATE::Sha256(c) => SHA256_Final(md, c),
        MD_STATE::Sha512(c) => SHA512_Final(md, c),
        MD_STATE::Keccak(c) => ossl_sha3_final(c, md, n),
    };
    if ok == 1 {
        *size = n;
    }
    ctx.state = MD_STATE::None;
    ok
}

pub fn EVP_DigestFinal(ctx: &mut EVP_MD_CTX, md: &mut [u8], size: &mut usize) -> i32 {
    EVP_DigestFinal_ex(ctx, md, size)
}

// Fills all of out from an XOF and ends the context.
pub fn EVP_DigestFinalXOF(ctx: &mut EVP_MD_CTX, out: &mut [u8]) -> i32 {
    if !EVP_MD_xof(ctx.digest) {
        return 0;
    }
    let n = out.len();
    let ok = match &mut ctx.state {
        MD_STATE::Keccak(c) => ossl_sha3_final(c, out, n),
        _ => 0,
    };
    ctx.state = MD_STATE::None;
    ok
}

// Takes more output from an XOF. May be called again.
pub fn EVP_DigestSqueeze(ctx: &mut EVP_MD_CTX, out: &mut [u8]) -> i32 {
    if !EVP_MD_xof(ctx.digest) {
        return 0;
    }
    match &mut ctx.state {
        MD_STATE::Keccak(c) => ossl_sha3_squeeze(c, out),
        _ => 0,
    }
}

pub fn EVP_Digest(data: &[u8], md: &mut [u8], size: &mut usize, digest: EVP_MD) -> i32 {
    let mut ctx = EVP_MD_CTX_new();
    if EVP_DigestInit_ex(&mut ctx, digest) != 1 {
        return 0;
    }
    if EVP_DigestUpdate(&mut ctx, data) != 1 {
        return 0;
    }
    EVP_DigestFinal_ex(&mut ctx, md, size)
}
