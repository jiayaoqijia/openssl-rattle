// Copyright The OpenSSL Project Authors. All Rights Reserved.
// Licensed under the Apache License 2.0 (the "License").
// Modified for Rattle in 2026. The changes are under GPL-3.0-only.
//
// The Digest stanzas of test/evp_test.c, run over evpmd_*.txt.

use evp_md::EVP_DigestFinalXOF;
use evp_md::EVP_DigestFinal_ex;
use evp_md::EVP_DigestInit_ex;
use evp_md::EVP_DigestSqueeze;
use evp_md::EVP_DigestUpdate;
use evp_md::EVP_MD_CTX_new;
use evp_md::EVP_MD_xof;
use evp_md::EVP_get_digestbyname;
use testutil::Report;
use testutil::Stanza;

fn run(st: &Stanza, r: &mut Report) {
    let name = testutil::get(st, b"Digest");
    let md = match EVP_get_digestbyname(&name) {
        Some(m) => m,
        None => {
            testutil::skipped(r);
            return;
        }
    };
    if testutil::has(st, b"Padding") {
        testutil::skipped(r);
        return;
    }
    let expected = match testutil::parse_bin(&testutil::get(st, b"Output")) {
        Some(v) => v,
        None => {
            testutil::failed(r, st.line, "bad Output");
            return;
        }
    };

    let mut ctx = EVP_MD_CTX_new();
    if EVP_DigestInit_ex(&mut ctx, md) != 1 {
        testutil::failed(r, st.line, "DIGESTINIT_ERROR");
        return;
    }

    // Each Input may be followed by Ncopy (repeat the bytes) and Count
    // (how many times to feed the result).
    let n = st.pairs.len();
    let mut i = 0;
    while i < n {
        if testutil::eq(&st.pairs[i].key, b"Input") {
            let base = match testutil::parse_bin(&st.pairs[i].value) {
                Some(v) => v,
                None => {
                    testutil::failed(r, st.line, "bad Input");
                    return;
                }
            };
            let mut ncopy = 1;
            let mut count = 1;
            let mut j = i + 1;
            while j < n && !testutil::eq(&st.pairs[j].key, b"Input") {
                if testutil::eq(&st.pairs[j].key, b"Ncopy") {
                    ncopy = match testutil::parse_usize(&st.pairs[j].value) {
                        Some(v) => v,
                        None => 0,
                    };
                }
                if testutil::eq(&st.pairs[j].key, b"Count") {
                    count = match testutil::parse_usize(&st.pairs[j].value) {
                        Some(v) => v,
                        None => 0,
                    };
                }
                j += 1;
            }
            let mut buf: Vec<u8> = Vec::new();
            let mut k = 0;
            while k < ncopy {
                testutil::append(&mut buf, &base);
                k += 1;
            }
            k = 0;
            while k < count {
                if EVP_DigestUpdate(&mut ctx, &buf) != 1 {
                    testutil::failed(r, st.line, "DIGESTUPDATE_ERROR");
                    return;
                }
                k += 1;
            }
        }
        i += 1;
    }

    let mut got = testutil::zeros(if expected.len() > 64 { expected.len() } else { 64 });
    let mut got_len = 0usize;
    if EVP_MD_xof(md) {
        // also take the same output in uneven pieces from a copy
        let mut dup = ctx;
        got_len = expected.len();
        if EVP_DigestFinalXOF(&mut ctx, &mut got[0..got_len]) != 1 {
            testutil::failed(r, st.line, "DIGESTFINALXOF_ERROR");
            return;
        }
        let mut again = testutil::zeros(got_len);
        let mut done = 0;
        let mut step = 1;
        while done < got_len {
            let mut take = step;
            if take > got_len - done {
                take = got_len - done;
            }
            if EVP_DigestSqueeze(&mut dup, &mut again[done..done + take]) != 1 {
                testutil::failed(r, st.line, "DIGESTSQUEEZE_ERROR");
                return;
            }
            done += take;
            step = step * 3 + 1;
        }
        if !testutil::eq(&again, &got[0..got_len]) {
            testutil::failed(r, st.line, "squeeze differs from final");
            return;
        }
    } else if EVP_DigestFinal_ex(&mut ctx, &mut got, &mut got_len) != 1 {
        testutil::failed(r, st.line, "DIGESTFINAL_ERROR");
        return;
    }

    if got_len != expected.len() {
        testutil::failed(r, st.line, "DIGEST_LENGTH_MISMATCH");
        return;
    }
    testutil::check(r, testutil::eq(&got[0..got_len], &expected), st.line, "DIGEST_MISMATCH");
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
            if testutil::has(st, b"Digest") {
                if testutil::fips_only(st) {
                    testutil::skipped(&mut r);
                } else {
                    run(st, &mut r);
                }
            }
            i += 1;
        }
        f += 1;
    }
    testutil::finish("digest_test", &r);
}
