#!/bin/sh
# Runs every test program over its vectors. The argument is the folder that
# holds the programs: target/release for cargo, build/ for rattle.
set -u
bin=${1:-target/release}
here=$(cd "$(dirname "$0")" && pwd)
d=$here/recipes/30-test_evp_data
status=0

run() {
    name=$1
    shift
    if [ ! -x "$bin/$name" ]; then
        echo "$name: not built"
        status=1
        return
    fi
    "$bin/$name" "$@" || status=1
}

run digest_test "$d/evpmd_sha.txt"
run cipher_test "$d/evpciph_aes_common.txt" "$d/evpciph_aes_ccm_cavs.txt" "$d/evpciph_aes_wrap.txt"
run mac_test "$d/evpmac_common.txt"
run kdf_test "$d/evpkdf_hkdf.txt" "$d/evpkdf_tls13_kdf.txt" "$d/evpkdf_pbkdf2.txt"
exit $status
