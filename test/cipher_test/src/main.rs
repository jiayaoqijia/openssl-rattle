// Copyright The OpenSSL Project Authors. All Rights Reserved.
// Licensed under the Apache License 2.0 (the "License").
// Modified for Rattle in 2026. The changes are under GPL-3.0-only.
//
// The Cipher stanzas of test/evp_test.c, run over the evpciph_aes files. A
// stanza whose cipher is not ported counts as skipped.

#![allow(non_snake_case, non_camel_case_types)]

use evp_cipher::EVP_CIPHER;
use evp_cipher::EVP_CIPHER_CTX;
use evp_cipher::EVP_CIPHER_CTX_get_iv_length;
use evp_cipher::EVP_CIPHER_CTX_get_tag;
use evp_cipher::EVP_CIPHER_CTX_get_updated_iv;
use evp_cipher::EVP_CIPHER_CTX_new;
use evp_cipher::EVP_CIPHER_CTX_set_ccm_length;
use evp_cipher::EVP_CIPHER_CTX_set_ivlen;
use evp_cipher::EVP_CIPHER_CTX_set_key_length;
use evp_cipher::EVP_CIPHER_CTX_set_padding;
use evp_cipher::EVP_CIPHER_CTX_set_tag;
use evp_cipher::EVP_CIPHER_CTX_set_taglen;
use evp_cipher::EVP_CIPH_CCM_MODE;
use evp_cipher::EVP_CIPH_GCM_MODE;
use evp_cipher::EVP_CIPH_WRAP_MODE;
use evp_cipher::EVP_CIPH_XTS_MODE;
use evp_cipher::EVP_CipherFinal_ex;
use evp_cipher::EVP_CipherInit_ex;
use evp_cipher::EVP_CipherInit_reuse;
use evp_cipher::EVP_CipherUpdate;
use evp_cipher::EVP_CipherUpdateAAD;
use evp_cipher::EVP_get_cipherbyname;
use testutil::Report;
use testutil::Stanza;

struct CIPHER_DATA {
    cipher: EVP_CIPHER,
    aead: bool,
    key: Vec<u8>,
    iv: Vec<u8>,
    next_iv: Vec<u8>,
    plaintext: Vec<u8>,
    ciphertext: Vec<u8>,
    aad: Vec<Vec<u8>>,
    tag: Vec<u8>,
    tag_late: bool,
}

// The value of a key, or nothing if it is absent. Clears ok if it is bad.
fn bin(st: &Stanza, key: &[u8], ok: &mut bool) -> Vec<u8> {
    if !testutil::has(st, key) {
        return Vec::new();
    }
    match testutil::parse_bin(&testutil::get(st, key)) {
        Some(v) => v,
        None => {
            *ok = false;
            Vec::new()
        }
    }
}

// There may be several AAD lines. All of them go in, in order.
fn all_aad(st: &Stanza, ok: &mut bool) -> Vec<Vec<u8>> {
    let mut all = Vec::new();
    let mut i = testutil::find_from(st, b"AAD", 0);
    while i < st.pairs.len() {
        match testutil::parse_bin(&st.pairs[i].value) {
            Some(v) => {
                all.push(v);
            }
            None => {
                *ok = false;
            }
        }
        i = testutil::find_from(st, b"AAD", i + 1);
    }
    all
}

// Feeds data in one call, or as 1, n - 2 and 1 bytes.
fn aad_update(ctx: &mut EVP_CIPHER_CTX, aad: &[u8], frag: bool) -> i32 {
    let n = aad.len();
    if !frag || n < 3 {
        return EVP_CipherUpdateAAD(ctx, aad);
    }
    if EVP_CipherUpdateAAD(ctx, &aad[0..1]) != 1 || EVP_CipherUpdateAAD(ctx, &aad[1..n - 1]) != 1 {
        return 0;
    }
    EVP_CipherUpdateAAD(ctx, &aad[n - 1..n])
}

fn update(ctx: &mut EVP_CIPHER_CTX, out: &mut [u8], outl: &mut usize, inp: &[u8], frag: bool) -> i32 {
    let n = inp.len();
    if !frag || n < 3 {
        return EVP_CipherUpdate(ctx, out, outl, inp);
    }
    let end = out.len();
    let mut done = 0usize;
    let mut chunk = 0usize;
    if EVP_CipherUpdate(ctx, out, &mut chunk, &inp[0..1]) != 1 {
        return 0;
    }
    done += chunk;
    if EVP_CipherUpdate(ctx, &mut out[done..end], &mut chunk, &inp[1..n - 1]) != 1 {
        return 0;
    }
    done += chunk;
    if EVP_CipherUpdate(ctx, &mut out[done..end], &mut chunk, &inp[n - 1..n]) != 1 {
        return 0;
    }
    *outl = done + chunk;
    1
}

// Sets the cipher, the lengths, the tag, the key and the iv, in the order of
// cipher_test_enc. Returns the name of the error, or "".
fn cipher_test_init(ctx: &mut EVP_CIPHER_CTX, c: &CIPHER_DATA, enc: bool) -> &'static str {
    if EVP_CipherInit_ex(ctx, &c.cipher, &[], &[], enc) != 1 {
        return "CIPHERINIT_ERROR";
    }
    if c.iv.len() != 0 {
        if c.aead {
            if EVP_CIPHER_CTX_set_ivlen(ctx, c.iv.len()) != 1 {
                return "INVALID_IV_LENGTH";
            }
        } else if c.iv.len() != EVP_CIPHER_CTX_get_iv_length(ctx) {
            return "INVALID_IV_LENGTH";
        }
    }
    if c.aead {
        if enc || c.tag_late {
            if c.cipher.mode != EVP_CIPH_GCM_MODE && EVP_CIPHER_CTX_set_taglen(ctx, c.tag.len()) != 1 {
                return "TAG_LENGTH_SET_ERROR";
            }
        } else if EVP_CIPHER_CTX_set_tag(ctx, &c.tag) != 1 {
            return "TAG_SET_ERROR";
        }
    }
    if EVP_CIPHER_CTX_set_key_length(ctx, c.key.len()) != 1 {
        return "INVALID_KEY_LENGTH";
    }
    if EVP_CipherInit_reuse(ctx, &c.key, &c.iv) != 1 {
        return "KEY_SET_ERROR";
    }
    if c.iv.len() != 0 {
        let mut iv = testutil::zeros(c.iv.len());
        if EVP_CIPHER_CTX_get_updated_iv(ctx, &mut iv) != 1 || !testutil::eq(&iv, &c.iv) {
            return "INVALID_IV";
        }
    }
    ""
}

// Runs one direction. Returns the name of the error, or "".
fn cipher_test_enc(c: &CIPHER_DATA, enc: bool, frag: bool) -> &'static str {
    let inp = if enc { &c.plaintext } else { &c.ciphertext };
    let expected = if enc { &c.ciphertext } else { &c.plaintext };

    let mut ctx_base = EVP_CIPHER_CTX_new();
    let err = cipher_test_init(&mut ctx_base, c, enc);
    if err.len() != 0 {
        return err;
    }
    let mut ctx = ctx_base;

    if c.cipher.mode == EVP_CIPH_CCM_MODE && EVP_CIPHER_CTX_set_ccm_length(&mut ctx, expected.len()) != 1 {
        return "CCM_PLAINTEXT_LENGTH_SET_ERROR";
    }
    let mut i = 0;
    while i < c.aad.len() {
        if aad_update(&mut ctx, &c.aad[i], frag) != 1 {
            return "AAD_SET_ERROR";
        }
        i += 1;
    }
    if !enc && c.tag_late && EVP_CIPHER_CTX_set_tag(&mut ctx, &c.tag) != 1 {
        return "TAG_SET_ERROR";
    }
    EVP_CIPHER_CTX_set_padding(&mut ctx, false);

    let mut out = testutil::zeros(inp.len() + 64);
    let end = out.len();
    let mut n = 0usize;
    let mut last = 0usize;
    if update(&mut ctx, &mut out, &mut n, inp, frag) != 1 {
        return "CIPHERUPDATE_ERROR";
    }
    if EVP_CipherFinal_ex(&mut ctx, &mut out[n..end], &mut last) != 1 {
        return "CIPHERFINAL_ERROR";
    }
    if !testutil::eq(&out[0..n + last], expected) {
        return "VALUE_MISMATCH";
    }
    if enc && c.aead {
        let mut tag = testutil::zeros(c.tag.len());
        if EVP_CIPHER_CTX_get_tag(&mut ctx, &mut tag) != 1 {
            return "TAG_RETRIEVE_ERROR";
        }
        if !testutil::eq(&tag, &c.tag) {
            return "TAG_VALUE_MISMATCH";
        }
    }
    if c.next_iv.len() != 0 {
        let mut iv = testutil::zeros(c.iv.len());
        if EVP_CIPHER_CTX_get_updated_iv(&ctx, &mut iv) != 1 || !testutil::eq(&iv, &c.next_iv) {
            return "INVALID_NEXT_IV";
        }
    }
    ""
}

// The first error of all the ways to run the stanza, or "".
fn cipher_test_run(c: &CIPHER_DATA, encrypt: bool, decrypt: bool) -> &'static str {
    // these take the whole message in one call
    let one_shot = c.cipher.mode == EVP_CIPH_CCM_MODE
        || c.cipher.mode == EVP_CIPH_XTS_MODE
        || c.cipher.mode == EVP_CIPH_WRAP_MODE;
    let mut frag = 0;
    while frag < 2 {
        if frag == 0 || !one_shot {
            if encrypt {
                let err = cipher_test_enc(c, true, frag == 1);
                if err.len() != 0 {
                    return err;
                }
            }
            if decrypt {
                let err = cipher_test_enc(c, false, frag == 1);
                if err.len() != 0 {
                    return err;
                }
            }
        }
        frag += 1;
    }
    ""
}

fn run_cipher(st: &Stanza, r: &mut Report) {
    let cipher = match EVP_get_cipherbyname(&testutil::get(st, b"Cipher")) {
        Some(c) => c,
        None => {
            testutil::skipped(r);
            return;
        }
    };
    let mut ok = true;
    let c = CIPHER_DATA {
        cipher: cipher,
        aead: cipher.mode == EVP_CIPH_GCM_MODE || cipher.mode == EVP_CIPH_CCM_MODE,
        key: bin(st, b"Key", &mut ok),
        iv: bin(st, b"IV", &mut ok),
        next_iv: bin(st, b"NextIV", &mut ok),
        plaintext: bin(st, b"Plaintext", &mut ok),
        ciphertext: bin(st, b"Ciphertext", &mut ok),
        aad: all_aad(st, &mut ok),
        tag: bin(st, b"Tag", &mut ok),
        tag_late: testutil::has(st, b"SetTagLate"),
    };
    if !ok {
        testutil::failed(r, st.line, "bad hex");
        return;
    }
    let op = testutil::get(st, b"Operation");
    let err = cipher_test_run(&c, !testutil::eq(&op, b"DECRYPT"), !testutil::eq(&op, b"ENCRYPT"));
    let want = testutil::get(st, b"Result");
    if testutil::eq(err.as_bytes(), &want) {
        testutil::passed(r);
    } else if err.len() == 0 {
        testutil::failed(r, st.line, "an error was expected");
    } else {
        testutil::failed(r, st.line, err);
    }
}

fn main() {
    let mut r = testutil::report_new();
    let files = testutil::load_files();
    let mut f = 0;
    while f < files.len() {
        let stanzas = testutil::parse_stanzas(&files[f]);
        let mut i = 0;
        while i < stanzas.len() {
            let st = &stanzas[i];
            if testutil::has(st, b"Cipher") {
                if testutil::fips_only(st) {
                    testutil::skipped(&mut r);
                } else {
                    run_cipher(st, &mut r);
                }
            }
            i += 1;
        }
        f += 1;
    }
    testutil::finish("cipher_test", &r);
}
