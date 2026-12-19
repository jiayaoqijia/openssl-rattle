// Copyright The OpenSSL Project Authors. All Rights Reserved.
// Licensed under the Apache License 2.0 (the "License").
//
// The MAC stanzas of test/evp_test.c that name HMAC, run over
// evpmac_common.txt.

use evp_md::EVP_MD_get_block_size;
use evp_md::EVP_get_digestbyname;
use hmac::HMAC_CTX_new;
use hmac::HMAC_Final;
use hmac::HMAC_Init_ex;
use hmac::HMAC_Init_reuse;
use hmac::HMAC_Update;
use hmac::HMAC_size;
use hmac::HMAC;
use testutil::Report;
use testutil::Stanza;

fn run_hmac(st: &Stanza, r: &mut Report) {
    let md = match EVP_get_digestbyname(&testutil::get(st, b"Algorithm")) {
        Some(m) => m,
        None => {
            testutil::skipped(r);
            return;
        }
    };
    if testutil::has(st, b"Ctrl") || testutil::has(st, b"Custom") || testutil::has(st, b"IV") {
        testutil::skipped(r);
        return;
    }
    let want_error = testutil::has(st, b"Result");
    let key = match testutil::parse_bin(&testutil::get(st, b"Key")) {
        Some(v) => v,
        None => {
            testutil::failed(r, st.line, "bad Key");
            return;
        }
    };
    let input = match testutil::parse_bin(&testutil::get(st, b"Input")) {
        Some(v) => v,
        None => {
            testutil::failed(r, st.line, "bad Input");
            return;
        }
    };
    let expected = match testutil::parse_bin(&testutil::get(st, b"Output")) {
        Some(v) => v,
        None => {
            testutil::failed(r, st.line, "bad Output");
            return;
        }
    };

    let mut ctx = HMAC_CTX_new();
    if HMAC_Init_ex(&mut ctx, &key, md) != 1 {
        testutil::check(r, want_error, st.line, "MAC_INIT_ERROR");
        return;
    }
    if want_error {
        testutil::failed(r, st.line, "an error was expected");
        return;
    }
    if testutil::has(st, b"OutputSize") {
        match testutil::parse_usize(&testutil::get(st, b"OutputSize")) {
            Some(v) => {
                if v != HMAC_size(&ctx) {
                    testutil::failed(r, st.line, "MAC_SIZE_MISMATCH");
                    return;
                }
            }
            None => {}
        }
    }
    if testutil::has(st, b"BlockSize") {
        match testutil::parse_usize(&testutil::get(st, b"BlockSize")) {
            Some(v) => {
                if v != EVP_MD_get_block_size(md) {
                    testutil::failed(r, st.line, "MAC_BLOCK_SIZE_MISMATCH");
                    return;
                }
            }
            None => {}
        }
    }

    // once in pieces, once in one call, and once more on the reused context
    let mut got = [0u8; 64];
    let mut got_len = 0usize;
    let half = input.len() / 2;
    if HMAC_Update(&mut ctx, &input[0..half]) != 1
        || HMAC_Update(&mut ctx, &input[half..input.len()]) != 1
        || HMAC_Final(&mut ctx, &mut got, &mut got_len) != 1
    {
        testutil::failed(r, st.line, "MAC_FINAL_ERROR");
        return;
    }
    if !testutil::eq(&got[0..got_len], &expected) {
        testutil::failed(r, st.line, "MAC_MISMATCH");
        return;
    }

    let mut one = [0u8; 64];
    let mut one_len = 0usize;
    if HMAC(md, &key, &input, &mut one, &mut one_len) != 1 || !testutil::eq(&one[0..one_len], &expected) {
        testutil::failed(r, st.line, "one-shot MAC_MISMATCH");
        return;
    }

    let mut again = [0u8; 64];
    let mut again_len = 0usize;
    if HMAC_Init_reuse(&mut ctx) != 1
        || HMAC_Update(&mut ctx, &input) != 1
        || HMAC_Final(&mut ctx, &mut again, &mut again_len) != 1
        || !testutil::eq(&again[0..again_len], &expected)
    {
        testutil::failed(r, st.line, "reinit MAC_MISMATCH");
        return;
    }
    testutil::passed(r);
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
            if testutil::has(st, b"MAC") {
                if testutil::fips_only(st) || !testutil::eq(&testutil::get(st, b"MAC"), b"HMAC") {
                    testutil::skipped(&mut r);
                } else {
                    run_hmac(st, &mut r);
                }
            }
            i += 1;
        }
        f += 1;
    }
    testutil::finish("mac_test", &r);
}
