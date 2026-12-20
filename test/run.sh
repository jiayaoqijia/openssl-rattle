#!/bin/sh
# Copyright 2026 The openssl-rattle Authors
# SPDX-License-Identifier: GPL-3.0-only
#
# Runs every test program over its vectors. Without an argument, it takes the
# programs that `bazel build //...` made. With one, it takes those of that
# folder, such as target/release after `cargo build --release`.
set -u
bin=${1:-}
here=$(cd "$(dirname "$0")" && pwd)
d=$here/recipes/30-test_evp_data
status=0

run() {
    name=$1
    shift
    program=$here/../bazel-bin/test/$name/$name
    if [ -n "$bin" ]; then
        program=$bin/$name
    fi
    if [ ! -x "$program" ]; then
        echo "$name: not built"
        status=1
        return
    fi
    "$program" "$@" || status=1
}

run digest_test "$d/evpmd_sha.txt"
run cipher_test "$d/evpciph_aes_common.txt" "$d/evpciph_aes_ccm_cavs.txt" "$d/evpciph_aes_wrap.txt"
run mac_test "$d/evpmac_common.txt"
run kdf_test "$d/evpkdf_hkdf.txt" "$d/evpkdf_tls13_kdf.txt" "$d/evpkdf_pbkdf2.txt"
# Cargo can't build the proved crates, which have contracts in their source.
if [ -z "$bin" ]; then
    run sha256_test "$d/evpmd_sha.txt"
    run sha512_test "$d/evpmd_sha.txt"
    run sha3_test "$d/evpmd_sha.txt"
    run hmac_sha2_test "$d/evpmac_common.txt"
    run hkdf_sha2_test "$d/evpkdf_hkdf.txt" "$d/evpkdf_tls13_kdf.txt"
    run aes_core_test "$d/evpciph_aes_common.txt"
    run aes_sixteen_test "$d/evpciph_aes_common.txt"
    run aes_ctr_test "$d/evpciph_aes_common.txt"
    run ghash_test
    run aes_gcm_test "$d/evpciph_aes_common.txt"
    run chacha_test
    run poly1305_test
    run chacha20_poly1305_test
fi
exit $status
