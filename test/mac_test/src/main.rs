// Copyright The OpenSSL Project Authors. All Rights Reserved.
// Licensed under the Apache License 2.0 (the "License").
// Modified for Rattle in 2026. The changes are under GPL-3.0-only.
//
// The MAC stanzas of test/evp_test.c, run over evpmac_common.txt. A stanza
// whose MAC or algorithm is not ported counts as skipped.

#![allow(non_snake_case, non_camel_case_types)]

use cmac::CMAC_CTX_new;
use cmac::CMAC_Final;
use cmac::CMAC_Init;
use cmac::CMAC_Init_reuse;
use cmac::CMAC_Update;
use cmac::CMAC_size;
use cmac::CMAC_CTX;
use evp_cipher::EVP_get_cipherbyname;
use evp_cipher::EVP_CIPHER;
use evp_md::EVP_MD_get_block_size;
use evp_md::EVP_get_digestbyname;
use evp_md::EVP_MD;
use hmac::HMAC_CTX_new;
use hmac::HMAC_Final;
use hmac::HMAC_Init_ex;
use hmac::HMAC_Init_reuse;
use hmac::HMAC_Update;
use hmac::HMAC_size;
use hmac::HMAC;
use hmac::HMAC_CTX;
use macs::gmac::gmac_final;
use macs::gmac::gmac_init;
use macs::gmac::gmac_init_reuse;
use macs::gmac::gmac_new;
use macs::gmac::gmac_size;
use macs::gmac::gmac_update;
use macs::gmac::GMAC_CTX;
use macs::kmac::kmac128_new;
use macs::kmac::kmac256_new;
use macs::kmac::kmac_block_size;
use macs::kmac::kmac_final;
use macs::kmac::kmac_init;
use macs::kmac::kmac_init_reuse;
use macs::kmac::kmac_set_size;
use macs::kmac::kmac_set_xof;
use macs::kmac::kmac_size;
use macs::kmac::kmac_update;
use macs::kmac::KMAC_CTX;
use testutil::Report;
use testutil::Stanza;

// Stands for EVP_MAC_CTX.
enum MAC_CTX {
    HMAC(HMAC_CTX, EVP_MD),
    CMAC(CMAC_CTX, EVP_CIPHER),
    GMAC(GMAC_CTX, EVP_CIPHER),
    KMAC(KMAC_CTX),
}

// The MAC and its Algorithm, or None if one of them is not ported.
fn mac_fetch(name: &[u8], alg: &[u8]) -> Option<MAC_CTX> {
    if testutil::eq(name, b"HMAC") {
        return match EVP_get_digestbyname(alg) {
            Some(md) => Some(MAC_CTX::HMAC(HMAC_CTX_new(), md)),
            None => None,
        };
    }
    if testutil::eq(name, b"CMAC") {
        return match EVP_get_cipherbyname(alg) {
            Some(c) => Some(MAC_CTX::CMAC(CMAC_CTX_new(), c)),
            None => None,
        };
    }
    if testutil::eq(name, b"GMAC") {
        return match EVP_get_cipherbyname(alg) {
            Some(c) => Some(MAC_CTX::GMAC(gmac_new(), c)),
            None => None,
        };
    }
    if testutil::eq(name, b"KMAC128") {
        return Some(MAC_CTX::KMAC(kmac128_new()));
    }
    if testutil::eq(name, b"KMAC256") {
        return Some(MAC_CTX::KMAC(kmac256_new()));
    }
    None
}

fn mac_init(mac: &mut MAC_CTX, key: &[u8], iv: &[u8], custom: &[u8]) -> i32 {
    match mac {
        MAC_CTX::HMAC(c, md) => HMAC_Init_ex(c, key, *md),
        MAC_CTX::CMAC(c, cipher) => CMAC_Init(c, key, cipher),
        MAC_CTX::GMAC(c, cipher) => gmac_init(c, cipher, key, iv),
        MAC_CTX::KMAC(c) => kmac_init(c, key, custom),
    }
}

// The same key again. Only GMAC takes the iv.
fn mac_reinit(mac: &mut MAC_CTX, iv: &[u8]) -> i32 {
    match mac {
        MAC_CTX::HMAC(c, _) => HMAC_Init_reuse(c),
        MAC_CTX::CMAC(c, _) => CMAC_Init_reuse(c),
        MAC_CTX::GMAC(c, _) => gmac_init_reuse(c, iv),
        MAC_CTX::KMAC(c) => kmac_init_reuse(c),
    }
}

fn mac_update(mac: &mut MAC_CTX, data: &[u8]) -> i32 {
    match mac {
        MAC_CTX::HMAC(c, _) => HMAC_Update(c, data),
        MAC_CTX::CMAC(c, _) => CMAC_Update(c, data),
        MAC_CTX::GMAC(c, _) => gmac_update(c, data),
        MAC_CTX::KMAC(c) => kmac_update(c, data),
    }
}

fn mac_final(mac: &mut MAC_CTX, out: &mut [u8], outl: &mut usize) -> i32 {
    match mac {
        MAC_CTX::HMAC(c, _) => HMAC_Final(c, out, outl),
        MAC_CTX::CMAC(c, _) => CMAC_Final(c, out, outl),
        MAC_CTX::GMAC(c, _) => gmac_final(c, out, outl),
        MAC_CTX::KMAC(c) => kmac_final(c, out, outl),
    }
}

fn mac_size(mac: &MAC_CTX) -> usize {
    match mac {
        MAC_CTX::HMAC(c, _) => HMAC_size(c),
        MAC_CTX::CMAC(c, _) => CMAC_size(c),
        MAC_CTX::GMAC(_, _) => gmac_size(),
        MAC_CTX::KMAC(c) => kmac_size(c),
    }
}

// 0 for GMAC, which does not have one.
fn mac_block_size(mac: &MAC_CTX) -> usize {
    match mac {
        MAC_CTX::HMAC(_, md) => EVP_MD_get_block_size(*md),
        MAC_CTX::CMAC(_, cipher) => cipher.block_size,
        MAC_CTX::GMAC(_, _) => 0,
        MAC_CTX::KMAC(c) => kmac_block_size(c),
    }
}

fn mac_set_size(mac: &mut MAC_CTX, size: usize) -> i32 {
    match mac {
        MAC_CTX::KMAC(c) => kmac_set_size(c, size),
        _ => 0,
    }
}

fn mac_set_xof(mac: &mut MAC_CTX, xof: bool) -> i32 {
    match mac {
        MAC_CTX::KMAC(c) => {
            kmac_set_xof(c, xof);
            1
        }
        _ => 0,
    }
}

// Whether every Ctrl is one of size and xof.
fn ctrls_known(st: &Stanza) -> bool {
    let mut i = testutil::find_from(st, b"Ctrl", 0);
    while i < st.pairs.len() {
        let v = &st.pairs[i].value;
        if !testutil::starts_with(v, b"size:") && !testutil::starts_with(v, b"xof:") {
            return false;
        }
        i = testutil::find_from(st, b"Ctrl", i + 1);
    }
    true
}

fn mac_set_ctrls(mac: &mut MAC_CTX, st: &Stanza) -> i32 {
    let mut i = testutil::find_from(st, b"Ctrl", 0);
    while i < st.pairs.len() {
        let v = &st.pairs[i].value;
        let is_size = testutil::starts_with(v, b"size:");
        let text = testutil::after_prefix(v, if is_size { b"size:" } else { b"xof:" });
        let n = match text {
            Some(t) => match testutil::parse_usize(&t) {
                Some(n) => n,
                None => {
                    return 0;
                }
            },
            None => {
                return 0;
            }
        };
        let ok = if is_size { mac_set_size(mac, n) } else { mac_set_xof(mac, n != 0) };
        if ok != 1 {
            return 0;
        }
        i = testutil::find_from(st, b"Ctrl", i + 1);
    }
    1
}

// Whether key is absent, or says what have is.
fn size_matches(st: &Stanza, key: &[u8], have: usize) -> bool {
    if !testutil::has(st, key) {
        return true;
    }
    match testutil::parse_usize(&testutil::get(st, key)) {
        Some(v) => v == have,
        None => false,
    }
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

// MACs the input in two pieces that meet at split.
fn mac_matches(mac: &mut MAC_CTX, input: &[u8], split: usize, expected: &[u8]) -> bool {
    let mut got = testutil::zeros(mac_size(mac) + 64);
    let mut got_len = 0usize;
    if mac_update(mac, &input[0..split]) != 1
        || mac_update(mac, &input[split..input.len()]) != 1
        || mac_final(mac, &mut got, &mut got_len) != 1
    {
        return false;
    }
    testutil::eq(&got[0..got_len], expected)
}

// Returns the name of the error, or "".
fn mac_test_run(mac: &mut MAC_CTX, st: &Stanza) -> &'static str {
    let mut ok = true;
    let key = bin(st, b"Key", &mut ok);
    let iv = bin(st, b"IV", &mut ok);
    let custom = bin(st, b"Custom", &mut ok);
    let input = bin(st, b"Input", &mut ok);
    let expected = bin(st, b"Output", &mut ok);
    if !ok {
        return "bad hex";
    }

    if mac_set_ctrls(mac, st) != 1 || mac_init(mac, &key, &iv, &custom) != 1 {
        return "MAC_INIT_ERROR";
    }
    if !size_matches(st, b"OutputSize", mac_size(mac)) {
        return "MAC_SIZE_MISMATCH";
    }
    if !size_matches(st, b"BlockSize", mac_block_size(mac)) {
        return "MAC_BLOCK_SIZE_MISMATCH";
    }
    if testutil::has(st, b"XOF") {
        // EVP_MAC_finalXOF: as much output as the stanza has
        if mac_set_xof(mac, true) != 1 || mac_set_size(mac, expected.len()) != 1 {
            return "MAC_FINAL_ERROR";
        }
    }

    // once in halves, and once more on the reused context
    if !mac_matches(mac, &input, input.len() / 2, &expected) {
        return "MAC_MISMATCH";
    }
    if !testutil::has(st, b"NoReinit") {
        if mac_reinit(mac, &iv) != 1 {
            return "MAC_REINIT_ERROR";
        }
        if !mac_matches(mac, &input, input.len(), &expected) {
            return "reinit MAC_MISMATCH";
        }
    }

    match mac {
        MAC_CTX::HMAC(_, md) => {
            let mut one = [0u8; 64];
            let mut one_len = 0usize;
            if HMAC(*md, &key, &input, &mut one, &mut one_len) != 1 || !testutil::eq(&one[0..one_len], &expected) {
                return "one-shot MAC_MISMATCH";
            }
        }
        _ => {}
    }
    ""
}

// Drops " by EVP_PKEY". Such a stanza asks for the same MAC through the older
// EVP_PKEY interface, which is not ported, so it runs the MAC itself.
fn mac_name(st: &Stanza) -> Vec<u8> {
    let name = testutil::get(st, b"MAC");
    let mut i = 0;
    while i < name.len() {
        if name[i] == b' ' {
            return testutil::copy_range(&name, 0, i);
        }
        i += 1;
    }
    name
}

fn run_mac(st: &Stanza, r: &mut Report) {
    let mut mac = match mac_fetch(&mac_name(st), &testutil::get(st, b"Algorithm")) {
        Some(m) => m,
        None => {
            testutil::skipped(r);
            return;
        }
    };
    if !ctrls_known(st) {
        testutil::skipped(r);
        return;
    }
    let err = mac_test_run(&mut mac, st);
    if testutil::eq(err.as_bytes(), &testutil::get(st, b"Result")) {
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
            if testutil::has(st, b"MAC") {
                if testutil::fips_only(st) {
                    testutil::skipped(&mut r);
                } else {
                    run_mac(st, &mut r);
                }
            }
            i += 1;
        }
        f += 1;
    }
    testutil::finish("mac_test", &r);
}
