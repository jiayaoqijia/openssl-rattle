# Third-party sources

What is new here is under the [GNU General Public License, version 3](LICENSE). This page lists what comes from
elsewhere, and whose terms still hold for it.

## OpenSSL

Copyright The OpenSSL Project Authors, under the [Apache License 2.0](licenses/openssl/LICENSE).

| Files | Follow |
|:--|:--|
| `crypto/sha`, `crypto/sha256/src`, `crypto/sha512/src` | `crypto/sha`, and `include/crypto/md32_common.h` |
| `crypto/sha3/src/lib.rt` | `crypto/sha/sha3.c`, and `SHA3_absorb` and `SHA3_squeeze` in `crypto/sha/keccak1600.c` |
| `crypto/aes`, `crypto/aes_core/src` | `crypto/aes/aes_core.c`, the half for `OPENSSL_AES_CONST_TIME` |
| `crypto/modes`, `crypto/aes_ctr/src`, `crypto/ghash/src`, `crypto/aes_gcm/src/lib.rt` | `crypto/modes` |
| `crypto/cmac`, `crypto/hmac`, `crypto/hmac_sha2/src` | `crypto/cmac/cmac.c`, `crypto/hmac/hmac.c` |
| `crypto/evp` | `crypto/evp`, and `providers/implementations/ciphers` |
| `providers/implementations` | `providers/implementations/macs` and `providers/implementations/kdfs` |
| `crypto/hkdf_sha2/src` | `providers/implementations/kdfs/hkdf.c` |

Each of these files is a modified port, and says so at its top with the name of the C file. The changes are under the
GPL.

The test vectors in `test/recipes/30-test_evp_data` are OpenSSL's files, unchanged:

| Files | The same as in |
|:--|:--|
| `evpciph_aes_common.txt`, `evpciph_aes_ccm_cavs.txt`, `evpciph_aes_wrap.txt` | OpenSSL 4.1.1 |
| `evpmd_sha.txt`, `evpmac_common.txt`, `evpkdf_hkdf.txt`, `evpkdf_pbkdf2.txt`, `evpkdf_tls13_kdf.txt` | OpenSSL 3.5.0 |

## evm-rattle

The permutation of SHA-3 and its proof are from the [Keccak-256 in
evm-rattle](https://github.com/jiayaoqijia/evm-rattle/tree/69cfb4ecad26db374c87f593a53e52cbb571147b/keccak), at commit
`69cfb4e`, which is under the GPL-3.0 too. Those are `crypto/sha3/src/keccak1600.rt`, the part of
`crypto/sha3/specs/Fips.antt` for sections 3 to 3.4, and `Round.antt`, `Permutation.antt`, `Checks.antt` and the lemma
`rotl-moves` in `crypto/sha3/proofs`.

## Standards

`crypto/sha256/specs/Fips.antt` and `crypto/sha512/specs/Fips.antt` were written from [FIPS
180-4](https://csrc.nist.gov/pubs/fips/180-4/upd1/final), and `crypto/hmac_sha2/specs/Fips.antt` from [FIPS
198-1](https://csrc.nist.gov/pubs/fips/198-1/final). Both are in the public domain in the United States, and so is [FIPS
202](https://csrc.nist.gov/pubs/fips/202/final), which `crypto/sha3/specs/Fips.antt` was written from.
`crypto/sha3/proofs/Vectors.antt` has outputs of NIST's examples for it, and some from Python's `hashlib`.

`crypto/hkdf_sha2/specs/Rfc.antt` was written from [RFC 5869](https://www.rfc-editor.org/rfc/rfc5869), and
`crypto/hkdf_sha2/proofs/Vectors.antt` has two of its test cases.

`crypto/aes_core/specs/Fips.antt` was written from [FIPS 197](https://csrc.nist.gov/pubs/fips/197/final), and
`crypto/aes_core/proofs/Constants.antt` has its table of the S-box and the examples of its appendix C. It is in the
public domain in the United States too, and so is [NIST SP 800-38A](https://csrc.nist.gov/pubs/sp/800/38/a/final), which
`crypto/aes_ctr/specs/Nist.antt` was written from.

`crypto/ghash/specs/Nist.antt` and `crypto/aes_gcm/specs/Nist.antt` were written from [NIST SP
800-38D](https://csrc.nist.gov/pubs/sp/800/38/d/final), which is in the public domain there as well. The files
`Vectors.antt` in the `proofs` of both crates have test cases 2, 4 and 5 of "The Galois/Counter Mode of Operation
(GCM)", by David A. McGrew and John Viega.

## Needed to build

[Rattle](https://github.com/anthropics/rattle) and its standard library are under the Apache License 2.0. They aren't
part of this repository, but a program that you build contains parts of them.
