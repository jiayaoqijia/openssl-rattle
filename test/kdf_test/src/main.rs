// Copyright The OpenSSL Project Authors. All Rights Reserved.
// Licensed under the Apache License 2.0 (the "License").
// Modified for Rattle in 2026. The changes are under GPL-3.0-only.
//
// The KDF stanzas of test/evp_test.c for HKDF, TLS13-KDF and PBKDF2, run
// over evpkdf_hkdf.txt, evpkdf_tls13_kdf.txt and evpkdf_pbkdf2.txt.

use evp_md::EVP_MD_get_size;
use evp_md::EVP_MD_xof;
use evp_md::EVP_get_digestbyname;
use evp_md::EVP_MD;
use kdfs::hkdf::prov_tls13_hkdf_expand;
use kdfs::hkdf::prov_tls13_hkdf_generate_secret;
use kdfs::hkdf::HKDF_Expand;
use kdfs::hkdf::HKDF_Extract;
use kdfs::hkdf::HKDF;
use kdfs::pbkdf2::pbkdf2_derive;
use testutil::Report;
use testutil::Stanza;

// What the Ctrl lines of a stanza set.
struct Params {
    md: Option<EVP_MD>,
    bad_md: bool,
    mode: u8,
    key: Vec<u8>,
    has_key: bool,
    salt: Vec<u8>,
    info: Vec<u8>,
    data: Vec<u8>,
    prefix: Vec<u8>,
    label: Vec<u8>,
    pass: Vec<u8>,
    iter: u64,
    pkcs5: usize,
    bad: bool,
}

const MODE_EXTRACT_AND_EXPAND: u8 = 0;
const MODE_EXTRACT_ONLY: u8 = 1;
const MODE_EXPAND_ONLY: u8 = 2;

// Takes `name:text` or `hexname:hex`.
fn text_or_hex(v: &[u8], name: &[u8]) -> Option<Vec<u8>> {
    let mut plain = testutil::copy_range(name, 0, name.len());
    plain.push(0x3a);
    match testutil::after_prefix(v, &plain) {
        Some(x) => return Some(x),
        None => {}
    }
    let mut hex = testutil::copy_range(b"hex", 0, 3);
    testutil::append(&mut hex, &plain);
    match testutil::after_prefix(v, &hex) {
        Some(x) => testutil::unhex(&x),
        None => None,
    }
}

fn params(st: &Stanza) -> Params {
    let mut p = Params {
        md: None,
        bad_md: false,
        mode: MODE_EXTRACT_AND_EXPAND,
        key: Vec::new(),
        has_key: false,
        salt: Vec::new(),
        info: Vec::new(),
        data: Vec::new(),
        prefix: Vec::new(),
        label: Vec::new(),
        pass: Vec::new(),
        iter: 0,
        pkcs5: 0,
        bad: false,
    };
    let mut i = 0;
    while i < st.pairs.len() {
        let k = &st.pairs[i].key;
        let v = &st.pairs[i].value;
        if testutil::starts_with(k, b"Ctrl.") {
            if testutil::starts_with(v, b"digest:") {
                p.md = EVP_get_digestbyname(&v[7..v.len()]);
                match p.md {
                    Some(_) => {}
                    None => p.bad_md = true,
                }
            } else if testutil::starts_with(v, b"mode:") {
                let m = &v[5..v.len()];
                if testutil::eq(m, b"EXTRACT_ONLY") {
                    p.mode = MODE_EXTRACT_ONLY;
                } else if testutil::eq(m, b"EXPAND_ONLY") {
                    p.mode = MODE_EXPAND_ONLY;
                } else {
                    p.mode = MODE_EXTRACT_AND_EXPAND;
                }
            } else if testutil::starts_with(v, b"iter:") {
                match testutil::parse_usize(&v[5..v.len()]) {
                    Some(x) => p.iter = x as u64,
                    None => p.bad = true,
                }
            } else if testutil::starts_with(v, b"pkcs5:") {
                match testutil::parse_usize(&v[6..v.len()]) {
                    Some(x) => p.pkcs5 = x,
                    None => p.bad = true,
                }
            } else {
                let mut seen = false;
                match text_or_hex(v, b"key") {
                    Some(x) => {
                        p.key = x;
                        p.has_key = true;
                        seen = true;
                    }
                    None => {}
                }
                match text_or_hex(v, b"salt") {
                    Some(x) => {
                        p.salt = x;
                        seen = true;
                    }
                    None => {}
                }
                match text_or_hex(v, b"info") {
                    Some(x) => {
                        testutil::append(&mut p.info, &x);
                        seen = true;
                    }
                    None => {}
                }
                match text_or_hex(v, b"data") {
                    Some(x) => {
                        p.data = x;
                        seen = true;
                    }
                    None => {}
                }
                match text_or_hex(v, b"prefix") {
                    Some(x) => {
                        p.prefix = x;
                        seen = true;
                    }
                    None => {}
                }
                match text_or_hex(v, b"label") {
                    Some(x) => {
                        p.label = x;
                        seen = true;
                    }
                    None => {}
                }
                match text_or_hex(v, b"pass") {
                    Some(x) => {
                        p.pass = x;
                        seen = true;
                    }
                    None => {}
                }
                if !seen {
                    p.bad = true;
                }
            }
        }
        i += 1;
    }
    p
}

// Runs the derivation. Returns 1 on success, 0 on an error, and 2 if the
// stanza asks for something that isn't ported.
fn derive(kdf: &[u8], p: &Params, out: &mut [u8]) -> i32 {
    if p.bad_md {
        return 2;
    }
    let md = match p.md {
        Some(m) => m,
        None => return 0,
    };
    if EVP_MD_xof(md) {
        return 0;
    }
    if testutil::eq(kdf, b"HKDF") {
        if !p.has_key {
            return 0;
        }
        if p.mode == MODE_EXTRACT_ONLY {
            return HKDF_Extract(md, &p.salt, &p.key, out);
        }
        if p.mode == MODE_EXPAND_ONLY {
            return HKDF_Expand(md, &p.key, &p.info, out);
        }
        return HKDF(md, &p.salt, &p.key, &p.info, out);
    }
    if testutil::eq(kdf, b"TLS13-KDF") {
        if p.mode == MODE_EXTRACT_ONLY {
            return prov_tls13_hkdf_generate_secret(md, &p.salt, &p.key, &p.prefix, &p.label, out);
        }
        if p.mode == MODE_EXPAND_ONLY {
            return prov_tls13_hkdf_expand(md, &p.key, &p.prefix, &p.label, &p.data, out);
        }
        return 0;
    }
    if testutil::eq(kdf, b"PBKDF2") {
        return pbkdf2_derive(&p.pass, &p.salt, p.iter, md, out, false);
    }
    2
}

fn run(st: &Stanza, r: &mut Report) {
    let kdf = testutil::get(st, b"KDF");
    if !(testutil::eq(&kdf, b"HKDF") || testutil::eq(&kdf, b"TLS13-KDF") || testutil::eq(&kdf, b"PBKDF2")) {
        testutil::skipped(r);
        return;
    }
    let p = params(st);
    if p.bad {
        testutil::failed(r, st.line, "a Ctrl line was not understood");
        return;
    }
    let want_error = testutil::has(st, b"Result");
    let expected = match testutil::parse_bin(&testutil::get(st, b"Output")) {
        Some(v) => v,
        None => {
            testutil::failed(r, st.line, "bad Output");
            return;
        }
    };
    let mut outlen = expected.len();
    if want_error && outlen == 0 {
        outlen = match p.md {
            Some(m) => EVP_MD_get_size(m),
            None => 32,
        };
    }
    let mut got = testutil::zeros(outlen);
    let ok = derive(&kdf, &p, &mut got);
    if ok == 2 {
        testutil::skipped(r);
        return;
    }
    if want_error {
        testutil::check(r, ok != 1, st.line, "an error was expected");
        return;
    }
    if ok != 1 {
        testutil::failed(r, st.line, "KDF_DERIVE_ERROR");
        return;
    }
    testutil::check(r, testutil::eq(&got, &expected), st.line, "KDF_MISMATCH");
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
            if testutil::has(st, b"KDF") {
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
    testutil::finish("kdf_test", &r);
}
