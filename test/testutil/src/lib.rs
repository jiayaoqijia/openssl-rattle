// Copyright The OpenSSL Project Authors. All Rights Reserved.
// Licensed under the Apache License 2.0 (the "License").
// Modified for Rattle in 2026. The changes are under GPL-3.0-only.
//
// What the test programs share: a reader for the stanza files of
// test/recipes/30-test_evp_data (after test/testutil/stanza.c and the
// parsing half of test/evp_test.c), and a pass/fail count.

pub struct Pair {
    pub key: Vec<u8>,
    pub value: Vec<u8>,
    pub line: usize,
}

pub struct Stanza {
    pub line: usize,
    pub pairs: Vec<Pair>,
}

fn is_space(c: u8) -> bool {
    c == 0x20 || c == 0x09 || c == 0x0d
}

pub fn copy_range(data: &[u8], from: usize, to: usize) -> Vec<u8> {
    let mut v = Vec::new();
    let mut i = from;
    while i < to {
        v.push(data[i]);
        i += 1;
    }
    v
}

pub fn eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut i = 0;
    while i < a.len() {
        if a[i] != b[i] {
            return false;
        }
        i += 1;
    }
    true
}

pub fn starts_with(a: &[u8], prefix: &[u8]) -> bool {
    if a.len() < prefix.len() {
        return false;
    }
    let mut i = 0;
    while i < prefix.len() {
        if a[i] != prefix[i] {
            return false;
        }
        i += 1;
    }
    true
}

// Splits a file into stanzas of `key = value` lines. A blank line ends a
// stanza and `#` starts a comment. A PEM block is kept whole, as a pair
// whose key is "PEM".
pub fn parse_stanzas(data: &[u8]) -> Vec<Stanza> {
    let mut out: Vec<Stanza> = Vec::new();
    let mut pairs: Vec<Pair> = Vec::new();
    let mut first_line = 0;
    let mut line = 0;
    let mut pos = 0;
    let n = data.len();
    let mut pem_start = n;
    let mut pem_line = 0;

    while pos < n {
        let start = pos;
        while pos < n && data[pos] != 0x0a {
            pos += 1;
        }
        let mut end = pos;
        if pos < n {
            pos += 1;
        }
        line += 1;

        if pem_start < n {
            // inside a PEM block
            if end - start >= 9 && starts_with(&data[start..end], b"-----END ") {
                let value = copy_range(data, pem_start, pos);
                pairs.push(Pair { key: copy_range(b"PEM", 0, 3), value: value, line: pem_line });
                pem_start = n;
            }
            continue;
        }

        let mut s = start;
        while s < end && is_space(data[s]) {
            s += 1;
        }
        while end > s && is_space(data[end - 1]) {
            end -= 1;
        }
        if s == end {
            if pairs.len() > 0 {
                out.push(Stanza { line: first_line, pairs: pairs });
                pairs = Vec::new();
            }
            continue;
        }
        if data[s] == 0x23 {
            continue;
        }
        if end - s >= 11 && starts_with(&data[s..end], b"-----BEGIN ") {
            if pairs.len() == 0 {
                first_line = line;
            }
            pem_start = start;
            pem_line = line;
            continue;
        }

        let mut e = s;
        while e < end && data[e] != 0x3d {
            e += 1;
        }
        if e == end {
            // not a pair; keep it so that a test can complain
            if pairs.len() == 0 {
                first_line = line;
            }
            pairs.push(Pair { key: copy_range(data, s, end), value: Vec::new(), line: line });
            continue;
        }
        let mut kend = e;
        while kend > s && is_space(data[kend - 1]) {
            kend -= 1;
        }
        let mut vstart = e + 1;
        while vstart < end && is_space(data[vstart]) {
            vstart += 1;
        }
        if pairs.len() == 0 {
            first_line = line;
        }
        pairs.push(Pair {
            key: copy_range(data, s, kend),
            value: copy_range(data, vstart, end),
            line: line,
        });
    }
    if pairs.len() > 0 {
        out.push(Stanza { line: first_line, pairs: pairs });
    }
    out
}

// The index of the first pair with this key at or after `from`, or
// pairs.len() if there is none.
pub fn find_from(st: &Stanza, key: &[u8], from: usize) -> usize {
    let mut i = from;
    while i < st.pairs.len() {
        if eq(&st.pairs[i].key, key) {
            return i;
        }
        i += 1;
    }
    st.pairs.len()
}

pub fn has(st: &Stanza, key: &[u8]) -> bool {
    find_from(st, key, 0) < st.pairs.len()
}

// A copy of the first value with this key, or nothing.
pub fn get(st: &Stanza, key: &[u8]) -> Vec<u8> {
    let i = find_from(st, key, 0);
    if i < st.pairs.len() {
        return copy_range(&st.pairs[i].value, 0, st.pairs[i].value.len());
    }
    Vec::new()
}

fn hex_val(c: u8) -> u32 {
    if c >= 0x30 && c <= 0x39 {
        return (c - 0x30) as u32;
    }
    if c >= 0x61 && c <= 0x66 {
        return (c - 0x61 + 10) as u32;
    }
    if c >= 0x41 && c <= 0x46 {
        return (c - 0x41 + 10) as u32;
    }
    16
}

pub fn unhex(v: &[u8]) -> Option<Vec<u8>> {
    if v.len() % 2 != 0 {
        return None;
    }
    let mut out = Vec::new();
    let mut i = 0;
    while i < v.len() {
        let hi = hex_val(v[i]);
        let lo = hex_val(v[i + 1]);
        if hi > 15 || lo > 15 {
            return None;
        }
        out.push((hi * 16 + lo) as u8);
        i += 2;
    }
    Some(out)
}

// evp_test.c's parse_bin: a quoted string with C escapes, or hex.
pub fn parse_bin(v: &[u8]) -> Option<Vec<u8>> {
    let n = v.len();
    if n >= 2 && v[0] == 0x22 && v[n - 1] == 0x22 {
        let mut out = Vec::new();
        let mut i = 1;
        while i < n - 1 {
            let c = v[i];
            if c == 0x5c && i + 1 < n - 1 {
                i += 1;
                let d = v[i];
                if d == 0x6e {
                    out.push(0x0a);
                } else {
                    out.push(d);
                }
            } else {
                out.push(c);
            }
            i += 1;
        }
        return Some(out);
    }
    unhex(v)
}

pub fn parse_usize(v: &[u8]) -> Option<usize> {
    if v.len() == 0 || v.len() > 18 {
        return None;
    }
    let mut x = 0usize;
    let mut i = 0;
    while i < v.len() {
        if v[i] < 0x30 || v[i] > 0x39 {
            return None;
        }
        x = x * 10 + (v[i] - 0x30) as usize;
        i += 1;
    }
    Some(x)
}

// For `name:value`, the part after the colon when the name matches.
pub fn after_prefix(v: &[u8], prefix: &[u8]) -> Option<Vec<u8>> {
    if starts_with(v, prefix) {
        return Some(copy_range(v, prefix.len(), v.len()));
    }
    None
}

pub fn append(dst: &mut Vec<u8>, src: &[u8]) {
    let mut i = 0;
    while i < src.len() {
        dst.push(src[i]);
        i += 1;
    }
}

pub fn zeros(n: usize) -> Vec<u8> {
    let mut v = Vec::new();
    let mut i = 0;
    while i < n {
        v.push(0u8);
        i += 1;
    }
    v
}

// The stanza is for the FIPS provider only.
pub fn fips_only(st: &Stanza) -> bool {
    let i = find_from(st, b"Availablein", 0);
    if i < st.pairs.len() {
        return eq(&st.pairs[i].value, b"fips");
    }
    false
}

pub struct Report {
    pub pass: usize,
    pub fail: usize,
    pub skip: usize,
}

pub fn report_new() -> Report {
    Report { pass: 0, fail: 0, skip: 0 }
}

pub fn passed(r: &mut Report) {
    r.pass += 1;
}

pub fn skipped(r: &mut Report) {
    r.skip += 1;
}

pub fn failed(r: &mut Report, line: usize, what: &str) {
    r.fail += 1;
    println!("FAIL at line {}: {}", line, what);
}

pub fn check(r: &mut Report, ok: bool, line: usize, what: &str) {
    if ok {
        passed(r);
    } else {
        failed(r, line, what);
    }
}

// Prints the totals and exits with 1 if anything failed, or if nothing ran.
pub fn finish(name: &str, r: &Report) {
    println!("{}: {} passed, {} failed, {} skipped", name, r.pass, r.fail, r.skip);
    if r.fail > 0 || r.pass == 0 {
        std::process::exit(1);
    }
}

// The contents of each file named on the command line.
pub fn load_files() -> Vec<Vec<u8>> {
    let mut out: Vec<Vec<u8>> = Vec::new();
    let mut first = true;
    for a in std::env::args() {
        if first {
            first = false;
        } else {
            match std::fs::read(a) {
                Ok(v) => out.push(v),
                Err(_) => {
                    println!("cannot read an input file");
                    std::process::exit(2);
                }
            }
        }
    }
    out
}
