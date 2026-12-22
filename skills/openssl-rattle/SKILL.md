---
name: openssl-rattle
description: "Use openssl-rattle, a port of OpenSSL's hashes, AES modes, ChaCha20-Poly1305, MACs and key derivation to Rattle, with SHA-2, SHA-3, HMAC, HKDF, the AES block cipher, AES-CTR, AES-GCM and ChaCha20-Poly1305 proved against FIPS 180-4, FIPS 202, FIPS 198-1, RFC 5869, FIPS 197, NIST SP 800-38A, SP 800-38D and RFC 8439. Use when Rattle code (.rt files) needs SHA-256, SHA-512, SHA-3, SHAKE, HMAC, HKDF, AES, AES-GCM, ChaCha20, Poly1305 or digests, or SHA-1, CMAC or PBKDF2, when porting code that calls libcrypto or uses the `sha2` or `sha3` crate, or when a proof has to say what a digest, a MAC, a derived key or an encrypted block is."
license: GPL-3.0-only
---

# openssl-rattle

Parts of OpenSSL's libcrypto in Rattle. SHA-2, HMAC and HKDF with it, SHA-3 and SHAKE, AES on one block, in counter mode
and in GCM, and ChaCha20-Poly1305 are proved correct. The rest is only memory safe.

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

`@openssl_rattle//openssl` is one crate with all the rows below that compute what a standard defines, as modules:
`use openssl::sha256::SHA256;`. `rattle-pkg add openssl` adds it to a project. Its contracts are those of the single
crates, and a clause that names a definition imports it from there: `from Rattle.openssl.specs.Sha256 use sha256`. A proof
that has to open a definition needs the single crate in `deps` too. Name only single crates to build less.

| Need | Label in `deps` | What is proved |
|:--|:--|:--|
| SHA-256, SHA-224 | `@openssl_rattle//crypto/sha256` | It computes what FIPS 180-4 defines, and never panics |
| SHA-512, SHA-384, SHA-512/224, SHA-512/256 | `@openssl_rattle//crypto/sha512` | The same |
| SHA3-224 to SHA3-512, SHAKE128, SHAKE256 | `@openssl_rattle//crypto/sha3` | It computes what FIPS 202 defines, and never panics |
| HMAC with SHA-224, SHA-256, SHA-384 or SHA-512 | `@openssl_rattle//crypto/hmac_sha2` | It computes what FIPS 198-1 defines, and never panics |
| HKDF with SHA-224, SHA-256, SHA-384 or SHA-512 | `@openssl_rattle//crypto/hkdf_sha2` | It computes what RFC 5869 defines, and never panics |
| AES on one block of 16 bytes | `@openssl_rattle//crypto/aes_core` | It computes what FIPS 197 defines, and never panics |
| AES on 16 blocks at once, for a mode of your own | `@openssl_rattle//crypto/aes_sixteen` | Each block comes out as FIPS 197 defines, and it never panics |
| AES in counter mode | `@openssl_rattle//crypto/aes_ctr` | It computes what NIST SP 800-38A defines, and never panics |
| AES-GCM for a whole message, with a tag of 16 bytes | `@openssl_rattle//crypto/aes_gcm` | It computes what NIST SP 800-38D defines, and never panics |
| ChaCha20-Poly1305 for a whole message | `@openssl_rattle//crypto/chacha20_poly1305` | It computes what RFC 8439 defines, and never panics |
| ChaCha20 or Poly1305 alone | `@openssl_rattle//crypto/chacha`, `@openssl_rattle//crypto/poly1305` | The same |
| SHA-1, or any hash by name | `@openssl_rattle//crypto/evp/md` | Only that there is no undefined behaviour |
| AES in its modes | `@openssl_rattle//crypto/evp/cipher` | The same as for hashes by name |
| HMAC with another hash, CMAC | `@openssl_rattle//crypto/hmac`, `@openssl_rattle//crypto/cmac` | The same |
| GMAC, KMAC | `@openssl_rattle//providers/implementations/macs` | The same |
| HKDF with another hash, TLS 1.3's KDF, PBKDF2 | `@openssl_rattle//providers/implementations/kdfs` | The same |

Tell the user which of these a claim rests on. Never say that another mode of AES than CTR and GCM, anything from
`crypto/evp`, HMAC from `crypto/hmac` or HKDF from `providers/implementations/kdfs` is proved correct: they are only
tested, with OpenSSL's own vectors. Nobody has audited any of it, and nothing is proved about timing. So **don't use it
to protect real data**, and say so if the user is about to.

## Call it

```rattle
use sha256::{SHA256, SHA256_Init, SHA256_Update, SHA256_Final};

let digest: [u8; 32] = SHA256(b"abc");

let mut c = SHA256_Init();          // or in pieces
SHA256_Update(&mut c, b"a");
SHA256_Update(&mut c, b"bc");
assert!(SHA256_Final(&c) == digest);
```

SHA-3 works the same way in one call. SHAKE fills a slice of any length, and can also give its output in pieces:

```rattle
use sha3::{SHA3_256, SHAKE256, SHAKE256_Init, ossl_sha3_squeeze, ossl_sha3_update, sha3_pad_absorb};

let digest: [u8; 32] = SHA3_256(b"abc");
let mut out = [0; 100];
SHAKE256(b"abc", &mut out);

let mut c = SHAKE256_Init();            // the message in pieces
ossl_sha3_update(&mut c, b"a");
ossl_sha3_update(&mut c, b"bc");
let mut output = sha3_pad_absorb(&c);   // and the output too
let mut first = [0; 60];
ossl_sha3_squeeze(&mut output, &mut first);
assert!(first[..] == out[..60]);
```

Finish a digest in pieces with `ossl_sha3_final(&c, &mut digest)`, where `digest` has exactly the digest's length. This
is SHA-3 as NIST defines it. Ethereum's Keccak-256 pads differently and gives other digests, so don't use this one for
it.

`HMAC_SHA256(key, data)` works the same way as `SHA256`, with `HMAC_SHA256_Init(key)`, `HMAC_SHA256_Update` and
`HMAC_SHA256_Final` for texts in pieces. Compare a MAC that you received with one that you computed in constant time,
and never with `==`.

`HKDF_SHA256` derives a key from a secret, and fills a slice of any length up to 255 * 32 bytes. It returns 1, or 0 if the
slice is longer:

```rattle
use hkdf_sha2::HKDF_SHA256;

let mut key = [0; 32];
HKDF_SHA256(salt, secret, b"file key", &mut key);
```

Give each use of a secret its own info, and don't derive keys from a password this way. `HKDF_SHA256_Extract` and
`HKDF_SHA256_Expand` are the two steps.

AES from `aes_core` works on one block with an expanded key, which serves both directions:

```rattle
use aes_core::{AES_KEY, AES_decrypt, AES_encrypt, AES_set_encrypt_key};

let mut schedule = AES_KEY::new();
AES_set_encrypt_key(&key, 256, &mut schedule);   // 0, or -2 if the size isn't 128, 192 or 256, or isn't the key's
let secret: [u8; 16] = AES_encrypt(b"sixteen letters.", &schedule);
assert!(AES_decrypt(&secret, &schedule) == *b"sixteen letters.");
```

Don't encrypt a message by calling it on each block, which is ECB and shows which blocks are equal. For messages, take
GCM from `aes_gcm`. It works on a whole message in place, and also authenticates additional data, which stays readable:

```rattle
use aes_gcm::{AES_GCM_KEY, AES_GCM_open, AES_GCM_seal};

let gcm = AES_GCM_KEY::new(&key).unwrap();              // None if the key doesn't have 16, 24 or 32 bytes
let mut text = *b"a message";
if let Ok(tag) = AES_GCM_seal(&gcm, &iv, b"a header", &mut text) {
    // send the IV, the header, the text and the tag
    assert!(AES_GCM_open(&gcm, &iv, b"a header", &mut text, &tag).is_ok());
}
```

**Never let an IV repeat for a key.** That breaks GCM completely, and nothing here checks it. Take an IV of 12 bytes
that counts the messages of the key, and store the counter where a restart doesn't reset it. Tell the user about this
rule. If `AES_GCM_open` returns an error, the buffer still holds the ciphertext. For messages in pieces or with shorter
tags, take GCM from `crypto/evp/cipher`, and tell the user that it is tested and not proved.

Keep the `AES_GCM_KEY` for all messages of a key, since preparing it takes longer than a short message. It takes 8 KB
of memory. For speed, set `o3 = True` and `whole_program = True` in the `rattle_binary`: the default is a build for
development, which took about eight times as long. OpenSSL is still about six times as fast for long messages, because
Rattle can't reach the processor's instructions for AES. If speed matters, prefer ChaCha20-Poly1305, which is the faster
of the two here. Every program needs a processor with AVX2, and nothing checks that when it runs.

`chacha20_poly1305` works the same way without preparing a key, and needs no AES. The key has 32 bytes:

```rattle
use chacha20_poly1305::{ChaCha20_Poly1305_open, ChaCha20_Poly1305_seal};

let mut text = *b"a message";
if let Ok(tag) = ChaCha20_Poly1305_seal(&key, &iv, b"a header", &mut text) {
    assert!(ChaCha20_Poly1305_open(&key, &iv, b"a header", &mut text, &tag).is_ok());
}
```

The same rule holds: never let an IV repeat for a key. Both return `Err` for a text of more than 64 * (2^32 - 1) bytes.
`Poly1305(key, data)` alone needs a new key for each message, so for a MAC take HMAC instead. `ChaCha20_ctr32` alone
doesn't notice a changed message, and its caller has to prove that the block numbers stay below 2^32.

The counter mode in `aes_ctr` is proved, and encrypts or decrypts a message in place. The 16 bytes of the counter block
are one number, which goes up by 1 with each block:

```rattle
use aes_ctr::AES_ctr128_encrypt;

AES_ctr128_encrypt(&mut text, &schedule, &counter);
```

For many texts with one key, prepare `AES_PLANES::new(&schedule)` from `aes_sixteen` once, and call
`AES_ctr128_encrypt_planes(&mut text, &planes, &counter)`, which has the same promise.

It hides a message only if no counter block is ever used twice with the same key, and it doesn't notice a changed
message. So prefer GCM. If it has to be counter mode, tell the user both, and add a MAC over the counter block and the
encrypted text, with a key of its own.

Two things work as in OpenSSL and are easy to get wrong. The GCM of `crypto/evp/cipher` writes decrypted data before it
has checked the tag, so use none of it until `EVP_CipherFinal_ex` returns 1. And removing CBC padding takes a time that
depends on the data, so authenticate the ciphertext before you decrypt it.

The names are OpenSSL's, but the proved functions return their results instead of writing through a pointer. The programs in
[`test`](../../test) show how to call the other crates by the name of an algorithm.

## Prove with it

`Rattle.sha256.specs` has `sha256` and `sha224`, the standard as functions from a list of bytes to a list of bytes.
`SHA256(data)` gives `result ≡ sha256 data.now`. For the calls in pieces, `Holds iv256 message` says which message the
context has taken so far. `Rattle.sha512.specs` has the same for SHA-512 and its variants. `Rattle.sha3.specs` has
`sha3_256` and the other sizes, and `shake128` and `shake256`, which also take the length of the output. For pieces,
`Absorbs 512 [ 1, 1, 1, 1 ] message` says that a context of SHAKE256 has taken `message`, and
`Squeezes 512 [ 1, 1, 1, 1 ] message given` that its output has given `given`. Its field `output` says what those bytes
are. In `Rattle.hmac_sha2.specs`, `hmac H B key text` is HMAC with the hash `H` on blocks of `B` bytes, and
`HMAC_SHA256(key, data)` gives `result ≡ hmac sha256 64 key.now data.now`. In `Rattle.hkdf_sha2.specs`,
`hkdf HMAC HashLen salt ikm info L` is the first `L` bytes of HKDF's output. In `Rattle.aes_core.specs`,
`encrypt key block` and `decrypt key block` are FIPS 197's, and `Holds key rd_key rounds` says that an `AES_KEY` is the
expansion of `key`. In `Rattle.aes_sixteen.specs`, `HoldsPlanes key keys rounds` says the same of an `AES_PLANES`, and
`block_of text j` is block `j` of a text. In `Rattle.aes_ctr.specs`, `ctr CIPH counter text` is the counter mode with
the block cipher `CIPH`, such as `encrypt key`.

In `Rattle.aes_gcm.specs`, `gcm_ae CIPH iv text aad` is the pair of the ciphertext and the tag, and
`gcm_ad CIPH iv ciphertext aad tag` is `some` text or `none`. `Holds key gcm` says that an `AES_GCM_KEY` belongs to
`key`, and `Supported iv text aad` that the standard allows these lengths. `Rattle.ghash.specs` has `ghash H X`.

In `Rattle.chacha20_poly1305.specs`, `chacha20_aead_encrypt key nonce aad text` is the pair of the ciphertext and the
tag, `chacha20_aead_decrypt key nonce aad ciphertext tag` is `some` text or `none`, and `P_MAX` is the longest text.
`Rattle.chacha.specs` has `chacha20_encrypt key counter nonce text` and `chacha20_block key counter nonce`, and
`Rattle.poly1305.specs` has `poly1305_mac key message`. For pieces, `Holds key message` says which message a `POLY1305`
has taken so far.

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

The same tactic proves contracts about a derived key and about a block. All of these functions are in
[`example`](../../example):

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

```rattle
ghost { from Rattle.sha3.specs use shake256 };

pub fn two_keys(seed: &[u8]) -> ([u8; 32], [u8; 32])
    ensures { result.0 ++ result.1 ≡ shake256 seed.now 64 }
{
    let mut c = SHAKE256_Init();
    ossl_sha3_update(&mut c, seed);
    let mut output = sha3_pad_absorb(&c);
    let mut first = [0; 32];
    let mut second = [0; 32];
    ossl_sha3_squeeze(&mut output, &mut first);
    ossl_sha3_squeeze(&mut output, &mut second);
    (first, second)
}
```

```rattle
ghost { from Rattle.aes_core.specs use encrypt };

pub fn one_block(key: &[u8; 32], block: &[u8; 16]) -> [u8; 16]
    ensures { result ≡ encrypt key.now block.now }
{
    let mut schedule = AES_KEY::new();
    AES_set_encrypt_key(key, 256, &mut schedule);
    AES_encrypt(block, &schedule)
}
```

```rattle
ghost { from Rattle.aes_ctr.specs use ctr };

pub fn in_counter_mode(text: &mut [u8], key: &[u8; 32], counter: &[u8; 16])
    ensures { text.new ≡ ctr (encrypt key.now) counter.now text.old }
{
    let mut schedule = AES_KEY::new();
    AES_set_encrypt_key(key, 256, &mut schedule);
    AES_ctr128_encrypt(text, &schedule, counter);
}
```

```rattle
ghost { from Rattle.aes_gcm.specs use Supported, gcm_ae };

pub fn seal(text: &mut [u8], key: &[u8; 32], iv: &[u8; 12], aad: &[u8]) -> Option<[u8; 16]>
    ensures {
        Supported iv.now text.old aad.now →
          let (C, T) : List ℕ × List ℕ = gcm_ae (encrypt key.now) iv.now text.old aad.now in
            (result ≡ Some T) × (text.new ≡ C)
    }
{
    let key = AES_GCM_KEY::new(key)?;
    AES_GCM_seal(&key, iv, aad, text).ok()
}
```

`AES_GCM_open` has three clauses. `opened` follows `gcm_ad`, `refused` is for lengths that the standard doesn't support,
and `undoes` says that what was sealed comes back. `ChaCha20_Poly1305_open` has the same three:

```rattle
ghost { from Rattle.chacha20_poly1305.specs use P_MAX, chacha20_aead_encrypt };
ghost { from native.List use length };

pub fn open_note(text: &mut [u8], key: &[u8; 32], iv: &[u8; 12], aad: &[u8], tag: &[u8; 16]) -> bool
    ensures comes_back {
        (P : List ℕ) → length P ≤ P_MAX → (text.old, tag.now) ≡ chacha20_aead_encrypt key.now iv.now aad.now P →
          (result ≡ true) × (text.new ≡ P)
    }
    ensures stays { result ≡ false → text.new ≡ text.old }
{
    ChaCha20_Poly1305_open(key, iv, aad, text, tag).is_ok()
}
```

An `AES_KEY` that comes from a caller says nothing about its key. Let such a function require
`Holds k key.now.rd_key key.now.rounds`, or keep the key beside it. `AES_decrypt` also has a clause `undoes`: the block
comes back if it was encrypted with the same key.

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
