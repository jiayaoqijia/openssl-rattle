---
name: openssl-rattle
description: "Use openssl-rattle, a port of OpenSSL's hashes, AES modes, MACs and key derivation to Rattle, with SHA-2, HMAC and HKDF proved against FIPS 180-4, FIPS 198-1 and RFC 5869. Use when Rattle code (.rt files) needs SHA-256, SHA-512, HMAC, HKDF or digests, or SHA-1, SHA-3, AES-GCM, CMAC or PBKDF2, when porting code that calls libcrypto or uses the `sha2` crate, or when a proof has to say what a digest, a MAC or a derived key is."
license: GPL-3.0-only
---

# openssl-rattle

Parts of OpenSSL's libcrypto in Rattle. SHA-2, and HMAC and HKDF with it, are proved correct. The rest is only memory
safe.

## Set up

Rattle builds on x86-64 Linux only. On another system, work in a Linux machine that has a built checkout of
[Rattle](https://github.com/anthropics/rattle). This library is proved with Rattle's commit `3237c1496`.

1. Look for a checkout of `openssl-rattle`. If there is none, clone `https://github.com/jiayaoqijia/openssl-rattle.git` beside the
   project.
2. Add this to the project's `MODULE.bazel`, with the real paths. Every module has to use the same `rattle`.

   ```starlark
   bazel_dep(name = "rattle")
   local_path_override(module_name = "rattle", path = "../rattle/rattle")

   bazel_dep(name = "openssl_rattle")
   local_path_override(module_name = "openssl_rattle", path = "../openssl-rattle")
   ```

3. Add the crate's label from the table below to the `deps` of the target in `BUILD.bazel`, beside `"@rattle//library/std"`.

[`example`](../../example) is a whole program with a contract and its proof. Copy from it, since every build of the
library checks it.

## Choose the crate

| Need | Label in `deps` | What is proved |
|:--|:--|:--|
| SHA-256, SHA-224 | `@openssl_rattle//crypto/sha256` | It computes what FIPS 180-4 defines, and never panics |
| SHA-512, SHA-384, SHA-512/224, SHA-512/256 | `@openssl_rattle//crypto/sha512` | The same |
| HMAC with SHA-224, SHA-256, SHA-384 or SHA-512 | `@openssl_rattle//crypto/hmac_sha2` | It computes what FIPS 198-1 defines, and never panics |
| HKDF with SHA-224, SHA-256, SHA-384 or SHA-512 | `@openssl_rattle//crypto/hkdf_sha2` | It computes what RFC 5869 defines, and never panics |
| Other hashes | `@openssl_rattle//crypto/evp/md` | Only that there is no undefined behaviour |
| AES in its modes | `@openssl_rattle//crypto/evp/cipher` | The same as for other hashes |
| HMAC with another hash, CMAC | `@openssl_rattle//crypto/hmac`, `@openssl_rattle//crypto/cmac` | The same |
| GMAC, KMAC | `@openssl_rattle//providers/implementations/macs` | The same |
| HKDF with another hash, TLS 1.3's KDF, PBKDF2 | `@openssl_rattle//providers/implementations/kdfs` | The same |

Tell the user which of these a claim rests on. Never say that AES, HMAC from `crypto/hmac` or HKDF from
`providers/implementations/kdfs` is proved correct: they are only tested, with OpenSSL's own vectors. Nobody has audited
any of it, and nothing is proved about timing. So **don't use it to protect real data**, and say so if the user is about
to.

## Call it

```rattle
use sha256::{SHA256, SHA256_Init, SHA256_Update, SHA256_Final};

let digest: [u8; 32] = SHA256(b"abc");

let mut c = SHA256_Init();          // or in pieces
SHA256_Update(&mut c, b"a");
SHA256_Update(&mut c, b"bc");
assert!(SHA256_Final(&c) == digest);
```

`HMAC_SHA256(key, data)` works the same way, with `HMAC_SHA256_Init(key)`, `HMAC_SHA256_Update` and `HMAC_SHA256_Final`
for texts in pieces. Compare a MAC that you received with one that you computed in constant time, and never with `==`.

`HKDF_SHA256` derives a key from a secret, and fills a slice of any length up to 255 * 32 bytes. It returns 1, or 0 if the
slice is longer:

```rattle
use hkdf_sha2::HKDF_SHA256;

let mut key = [0; 32];
HKDF_SHA256(salt, secret, b"file key", &mut key);
```

Give each use of a secret its own info, and don't derive keys from a password this way. `HKDF_SHA256_Extract` and
`HKDF_SHA256_Expand` are the two steps.

Two things work as in OpenSSL and are easy to get wrong. GCM writes decrypted data before it has checked the tag, so use
none of it until `EVP_CipherFinal_ex` returns 1. And removing CBC padding takes a time that depends on the data, so
authenticate the ciphertext before you decrypt it.

The names are OpenSSL's, but the proved functions return their results instead of writing through a pointer. The programs in
[`test`](../../test) show how to call the other crates by the name of an algorithm.

## Prove with it

`Rattle.sha256.specs` has `sha256` and `sha224`, the standard as functions from a list of bytes to a list of bytes.
`SHA256(data)` gives `result ≡ sha256 data.now`. For the calls in pieces, `Holds iv256 message` says which message the
context has taken so far. `Rattle.sha512.specs` has the same for SHA-512 and its variants. In `Rattle.hmac_sha2.specs`,
`hmac H B key text` is HMAC with the hash `H` on blocks of `B` bytes, and `HMAC_SHA256(key, data)` gives
`result ≡ hmac sha256 64 key.now data.now`. In `Rattle.hkdf_sha2.specs`, `hkdf HMAC HashLen salt ikm info L` is the first
`L` bytes of HKDF's output.

```rattle
ghost { from Rattle.sha256.specs use sha256 as fips_sha256 };

pub fn is_intact(data: &[u8], digest: &[u8; 32]) -> bool
    ensures yes { result ≡ true → fips_sha256 data.now ≡ digest.now }
    ensures no { result ≡ false → fips_sha256 data.now ≢ digest.now }
{
    SHA256(data) == *digest
}
```

The tactic proves both clauses if it knows what `==` on arrays means. In `proofs/Lib.antt`, take `auto` and `with_lists`
from `Rattle.core.specs.Lemmas.Auto`, and write `pub ruleset default_tactic = (auto, with_lists)`. Equal digests don't
prove that two messages are equal, so a contract can't promise that. This comparison may stop at the first difference:
that's fine for a checksum, but not for a MAC.

The same tactic proves a contract about a derived key. Both functions are in [`example`](../../example):

```rattle
ghost { from Rattle.hmac_sha2.specs use hmac };
ghost { from Rattle.hkdf_sha2.specs use hkdf };
ghost { from text.TextBytes use bytes };

pub fn file_key(secret: &[u8], salt: &[u8]) -> [u8; 32]
    ensures { result ≡ hkdf (hmac fips_sha256 64) 32 salt.now secret.now (bytes "file key") 32 }
{
    let mut key = [0; 32];
    HKDF_SHA256(salt, secret, b"file key", &mut key);
    key
}
```

If the slice's length isn't known, use `done` or `too_long` in the contract of `HKDF_SHA256`, whichever applies.

## Check your work

- `bazel run //PACKAGE:NAME.dev` lists open goals in seconds to minutes, but gives no verdict. Only `bazel build` with
  exit status 0 does.
- The first build also checks Rattle's standard library, which takes about half an hour on 8 cores.
- If a goal stays open, strengthen an invariant or add a lemma. Don't weaken a contract, and don't use `unproved`,
  `proved = False` or an axiom, because then the proof says nothing.
- Rattle's own `rattle` and `antt` skills explain contracts, invariants and tactics.

## License

The library is under GPL-3.0. Tell the user if their project isn't under a compatible license, because a program that
contains the library can then not be distributed.
