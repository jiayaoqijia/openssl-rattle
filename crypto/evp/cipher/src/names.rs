// Copyright The OpenSSL Project Authors. All Rights Reserved.
// Licensed under the Apache License 2.0 (the "License").
// Modified for Rattle in 2026. The changes are under GPL-3.0-only.
//
// The AES names of providers/implementations/include/prov/names.h.

use crate::EVP_CIPHER;
use crate::EVP_CIPH_CBC_MODE;
use crate::EVP_CIPH_CCM_MODE;
use crate::EVP_CIPH_CFB_MODE;
use crate::EVP_CIPH_CTR_MODE;
use crate::EVP_CIPH_ECB_MODE;
use crate::EVP_CIPH_GCM_MODE;
use crate::EVP_CIPH_OFB_MODE;
use crate::EVP_CIPH_WRAP_MODE;
use crate::EVP_CIPH_XTS_MODE;

fn to_upper(b: u8) -> u8 {
    if b >= b'a' && b <= b'z' {
        b - 32
    } else {
        b
    }
}

// Whether name has upper at pos, in either case.
fn has_at(name: &[u8], pos: usize, upper: &[u8]) -> bool {
    if name.len() < pos + upper.len() {
        return false;
    }
    let mut i = 0;
    while i < upper.len() {
        if to_upper(name[pos + i]) != upper[i] {
            return false;
        }
        i += 1;
    }
    true
}

// Whether name ends with upper at pos.
fn rest_is(name: &[u8], pos: usize, upper: &[u8]) -> bool {
    name.len() == pos + upper.len() && has_at(name, pos, upper)
}

fn new_cipher(mode: u32, bits: usize, iv_len: usize, block_size: usize) -> EVP_CIPHER {
    EVP_CIPHER {
        mode: mode,
        key_len: bits / 8,
        iv_len: iv_len,
        block_size: block_size,
        cfb_bits: 128,
        wrap_pad: false,
        wrap_inv: false,
    }
}

fn new_cfb(bits: usize, cfb_bits: usize) -> EVP_CIPHER {
    let mut c = new_cipher(EVP_CIPH_CFB_MODE, bits, 16, 1);
    c.cfb_bits = cfb_bits;
    c
}

fn new_wrap(bits: usize, pad: bool, inv: bool) -> EVP_CIPHER {
    let mut c = new_cipher(EVP_CIPH_WRAP_MODE, bits, if pad { 4 } else { 8 }, 8);
    c.wrap_pad = pad;
    c.wrap_inv = inv;
    c
}

fn basic_mode(name: &[u8], pos: usize, bits: usize) -> Option<EVP_CIPHER> {
    if rest_is(name, pos, b"ECB") {
        Some(new_cipher(EVP_CIPH_ECB_MODE, bits, 0, 16))
    } else if rest_is(name, pos, b"CBC") {
        Some(new_cipher(EVP_CIPH_CBC_MODE, bits, 16, 16))
    } else if rest_is(name, pos, b"OFB") {
        Some(new_cipher(EVP_CIPH_OFB_MODE, bits, 16, 1))
    } else if rest_is(name, pos, b"CFB") {
        Some(new_cfb(bits, 128))
    } else if rest_is(name, pos, b"CFB8") {
        Some(new_cfb(bits, 8))
    } else if rest_is(name, pos, b"CFB1") {
        Some(new_cfb(bits, 1))
    } else if rest_is(name, pos, b"CTR") {
        Some(new_cipher(EVP_CIPH_CTR_MODE, bits, 16, 1))
    } else if rest_is(name, pos, b"XTS") && bits != 192 {
        Some(new_cipher(EVP_CIPH_XTS_MODE, 2 * bits, 16, 1))
    } else {
        None
    }
}

fn aead_mode(name: &[u8], pos: usize, bits: usize) -> Option<EVP_CIPHER> {
    if rest_is(name, pos, b"GCM") {
        Some(new_cipher(EVP_CIPH_GCM_MODE, bits, 12, 1))
    } else if rest_is(name, pos, b"CCM") {
        Some(new_cipher(EVP_CIPH_CCM_MODE, bits, 12, 1))
    } else {
        None
    }
}

fn wrap_mode(name: &[u8], pos: usize, bits: usize) -> Option<EVP_CIPHER> {
    if rest_is(name, pos, b"WRAP") {
        Some(new_wrap(bits, false, false))
    } else if rest_is(name, pos, b"WRAP-PAD") {
        Some(new_wrap(bits, true, false))
    } else if rest_is(name, pos, b"WRAP-INV") {
        Some(new_wrap(bits, false, true))
    } else if rest_is(name, pos, b"WRAP-PAD-INV") {
        Some(new_wrap(bits, true, true))
    } else {
        None
    }
}

// Accepts AES-128-CBC and so on, AES128 for AES-128-CBC, id-aes128-GCM, and
// id-aes128-wrap or AES128-WRAP, in either case.
pub fn EVP_get_cipherbyname(name: &[u8]) -> Option<EVP_CIPHER> {
    let id = has_at(name, 0, b"ID-");
    let mut pos = if id { 3 } else { 0 };
    if !has_at(name, pos, b"AES") {
        return None;
    }
    pos += 3;
    let dash = has_at(name, pos, b"-");
    if dash {
        pos += 1;
    }
    let bits = if has_at(name, pos, b"128") {
        128
    } else if has_at(name, pos, b"192") {
        192
    } else if has_at(name, pos, b"256") {
        256
    } else {
        return None;
    };
    pos += 3;

    if name.len() == pos && !id && !dash {
        return Some(new_cipher(EVP_CIPH_CBC_MODE, bits, 16, 16));
    }
    if (id && dash) || !has_at(name, pos, b"-") {
        return None;
    }
    pos += 1;
    if dash {
        match basic_mode(name, pos, bits) {
            Some(c) => {
                return Some(c);
            }
            None => {}
        }
    }
    if dash || id {
        match aead_mode(name, pos, bits) {
            Some(c) => {
                return Some(c);
            }
            None => {}
        }
    }
    match wrap_mode(name, pos, bits) {
        Some(c) => {
            if id && c.wrap_inv {
                return None;
            }
            Some(c)
        }
        None => None,
    }
}
