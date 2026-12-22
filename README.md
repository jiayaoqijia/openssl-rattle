<p align="center">
  <img src="docs/logo.svg" width="112" alt="" />
</p>

<h1 align="center">openssl-rattle</h1>

<p align="center">
  <strong>OpenSSL's symmetric cryptography, rewritten in a language with proofs</strong>
  <br />
  A port of parts of <a href="https://github.com/openssl/openssl">OpenSSL</a> to <a href="https://github.com/anthropics/rattle">Rattle</a>
</p>

<p align="center">
  <a href="#what-is-proved"><img src="https://img.shields.io/badge/proofs-machine--checked-brightgreen" alt="proofs: machine-checked" /></a>
  <img src="https://img.shields.io/badge/memory%20safety-proved-brightgreen" alt="memory safety: proved" />
  <img src="https://img.shields.io/badge/SHA--2%2C%20SHA--3%2C%20HMAC%2C%20HKDF%2C%20AES--GCM%20and%20ChaCha20--Poly1305-proved%20against%20their%20standards-brightgreen" alt="SHA-2, SHA-3, HMAC, HKDF, AES-GCM and ChaCha20-Poly1305: proved against their standards" />
  <a href="#tests"><img src="https://img.shields.io/badge/tests-11%2C758%20passed-blue" alt="tests: 11,758 passed" /></a>
  <a href="#security"><img src="https://img.shields.io/badge/status-research%2C%20unaudited-orange" alt="status: research, unaudited" /></a>
</p>

<p align="center">
  <a href="https://github.com/anthropics/rattle/tree/3237c1496bb7566637d2bacf51c67d8c984d4e56"><img src="https://img.shields.io/badge/Rattle-3237c1496-blue?logo=anthropic&amp;logoColor=white" alt="Rattle: 3237c1496" /></a>
  <a href="https://github.com/openssl/openssl"><img src="https://img.shields.io/badge/port%20of-OpenSSL-dea584?logo=c&amp;logoColor=white" alt="port of: OpenSSL" /></a>
  <img src="https://img.shields.io/badge/platform-x86--64%20Linux-555555?logo=linux&amp;logoColor=white" alt="platform: x86-64 Linux" />
  <a href="#use-it-with-an-ai-model"><img src="https://img.shields.io/badge/AI%20skill-included-d97757?logo=claude&amp;logoColor=white" alt="AI skill: included" /></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-GPL--3.0-a42e2b?logo=gnu&amp;logoColor=white" alt="license: GPL-3.0" /></a>
</p>

<p align="center">
  <a href="#quickstart">Quickstart</a> &middot;
  <a href="#what-is-proved">What is proved</a> &middot;
  <a href="#what-it-took">What it took</a> &middot;
  <a href="#coverage">Coverage</a> &middot;
  <a href="#design">Design</a> &middot;
  <a href="#tests">Tests</a> &middot;
  <a href="#security">Security</a> &middot;
  <a href="#use-it-with-an-ai-model">AI skill</a> &middot;
  <a href="#faq">FAQ</a>
</p>

---

> [!WARNING]
> **This is a research project. Don't protect real data with it.** Rattle is itself a research preview, nobody has
> audited this code for security, and the proofs say nothing about timing attacks. This isn't an OpenSSL release, and
> the OpenSSL project has no part in it.

The port keeps OpenSSL's structure, its names and its test vectors, so that you can read it beside the C code. The build
proves that all of it is free of undefined behaviour, such as reading past the end of a buffer or using freed memory.
SHA-2, SHA-3, HMAC, HKDF, AES-GCM and ChaCha20-Poly1305, with the ciphers and tags that the last two are made of, go
further: they are proved to compute what their standards define.

```rust
use aes_gcm::{AES_GCM_KEY, AES_GCM_seal};
use chacha20_poly1305::ChaCha20_Poly1305_seal;
use hkdf_sha2::HKDF_SHA256;
use hmac_sha2::HMAC_SHA256;
use sha256::SHA256;
use sha3::SHA3_256;

let digest = SHA256(b"abc");                // proved to be the digest that FIPS 180-4 defines
let another = SHA3_256(b"abc");             // proved to be the digest that FIPS 202 defines
let mac = HMAC_SHA256(b"key", b"message");  // proved to be the MAC that FIPS 198-1 defines
let mut key = [0; 32];
HKDF_SHA256(b"salt", b"a secret", b"its use", &mut key);  // proved to be the key that RFC 5869 defines
let mut text = *b"a message of any length";
let gcm = AES_GCM_KEY::new(&key).unwrap();
let tag = AES_GCM_seal(&gcm, &[1; 12], b"", &mut text);  // proved to encrypt as SP 800-38D defines
HKDF_SHA256(b"salt", b"a secret", b"another use", &mut key);
let tag = ChaCha20_Poly1305_seal(&key, &[1; 12], b"", &mut text);  // proved to encrypt as RFC 8439 defines
```

## Features

- **Hashes**: SHA-1, SHA-2, SHA-3 and SHAKE.
- **Ciphers**: AES with 128, 192 and 256 bits, in nine [modes](#coverage), among them GCM, CCM and XTS, and
  ChaCha20-Poly1305.
- **MACs and key derivation**: HMAC, CMAC, GMAC, KMAC, HKDF, the KDF of TLS 1.3 and PBKDF2.
- **No `unsafe` and no foreign code**: no C and no assembly.
- **OpenSSL's own vectors**: 3,964 of them pass, and 28 that need other algorithms are skipped.

## Quickstart

You need x86-64 Linux with AVX2, gcc, Python 3 and [Bazelisk](https://bazel.build/install/bazelisk), installed as
`bazel`. Rattle has no package manager and no binary release, so build its compiler from source first. That takes four
to six hours, needs [rustup](https://rustup.rs) and 32 GiB of memory, and has to be done once. Rattle's
[README](https://github.com/anthropics/rattle/blob/3237c1496bb7566637d2bacf51c67d8c984d4e56/rattle/README.md#building-from-source)
says more.

```bash
# Rattle, at the commit that this repository is proved with
git clone https://github.com/anthropics/rattle.git
git -C rattle checkout 3237c1496
(cd rattle/antt && rustup target add x86_64-unknown-linux-musl)
(cd rattle/rattle && ./bootstrap.sh)

# This repository, beside it
git clone https://github.com/jiayaoqijia/openssl-rattle.git
cd openssl-rattle
```

Then check every proof, and run the tests:

```bash
bazel build //...
bazel run //example
sh test/run.sh
```

The first build also checks the proofs of Rattle's standard library. It took 29 minutes on a machine with 8 cores (Xeon,
2.2 GHz) and 32 GiB of memory. Every proof was accepted if it ends with exit status 0. The other two commands print:

```
every digest is right
each secret has its own key
one seed gives two keys
the block comes back
and so does the message
a changed message is refused
and so is a note from another page

digest_test: 74 passed, 0 failed, 0 skipped
cipher_test: 3206 passed, 0 failed, 1 skipped
mac_test: 70 passed, 0 failed, 10 skipped
kdf_test: 614 passed, 0 failed, 17 skipped
sha256_test: 307 passed, 0 failed, 0 skipped
sha512_test: 321 passed, 0 failed, 0 skipped
sha3_test: 376 passed, 0 failed, 0 skipped
hmac_sha2_test: 313 passed, 0 failed, 2 skipped
hkdf_sha2_test: 883 passed, 0 failed, 5 skipped
aes_core_test: 919 passed, 0 failed, 0 skipped
aes_sixteen_test: 321 passed, 0 failed, 0 skipped
aes_ctr_test: 611 passed, 0 failed, 0 skipped
ghash_test: 601 passed, 0 failed, 0 skipped
aes_gcm_test: 816 passed, 0 failed, 0 skipped
chacha_test: 651 passed, 0 failed, 0 skipped
poly1305_test: 102 passed, 0 failed, 0 skipped
chacha20_poly1305_test: 1573 passed, 0 failed, 0 skipped
```

### Without Rattle

All but the proved crates is also ordinary Rust, which you can build and test in a minute on any computer, though
without the proofs:

```bash
cargo build --release
sh test/run.sh target/release
```

### In your own project

With [`rattle-pkg`](https://github.com/alt-research/awesome-rattle/tree/master/tools), the package manager for Rattle:

```bash
rattle-pkg add openssl
```

Or by hand: add both modules to your `MODULE.bazel`, with the paths of your checkouts:

```starlark
bazel_dep(name = "rattle")
local_path_override(module_name = "rattle", path = "../rattle/rattle")

bazel_dep(name = "openssl_rattle")
local_path_override(module_name = "openssl_rattle", path = "../openssl-rattle")
```

Then depend on the library in your `BUILD.bazel`:

```starlark
load("@rattle//bazel:rules.bzl", "rattle_binary")

rattle_binary(
    name = "app",
    deps = [
        "@rattle//library/std",
        "@openssl_rattle//openssl",
    ],
)
```

The crate `openssl` holds everything here that is proved to compute what its standard defines, as modules such as
`openssl::sha256` and `openssl::aes_gcm`. Contracts import the definitions from it as well, as in
`from Rattle.openssl.specs.Sha256 use sha256`. To build less, name single crates instead, such as
`@openssl_rattle//crypto/sha256`. The parts that are only memory safe aren't in `openssl`, and have to be named one by one.

## What is proved

```mermaid
flowchart LR
    src["<b>src</b><br/>code with contracts"] --> rattle["<b>rattle</b><br/>the compiler"]
    specs["<b>specs</b><br/>the standard in AnTT"] --> rattle
    rattle --> goals["proof goals"]
    goals --> antt{"<b>AnTT</b><br/>the proof checker"}
    proofs["<b>proofs</b><br/>answers to the goals"] --> antt
    antt -- "each goal is proved" --> exe["x86-64 executable"]
    antt -- "a goal is open" --> stop["no executable"]
    classDef good fill:#d3f9d8,stroke:#2b8a3e,color:#1b1b1b
    classDef bad fill:#ffe3e3,stroke:#c92a2a,color:#1b1b1b
    class exe good
    class stop bad
```

Rattle and its proof checker AnTT check each "proved" here on every build. "Tested" counts OpenSSL's own test cases
that pass.

| Component | No undefined behaviour | Never panics, always ends | Right results | Caveats |
|:--|:-:|:-:|:-:|:--|
| [SHA-256, SHA-224](crypto/sha256) | Proved | Proved | Proved against FIPS 180-4 | Specification, Timing, Erasure |
| [SHA-512, SHA-384, SHA-512/224, SHA-512/256](crypto/sha512) | Proved | Proved | Proved against FIPS 180-4 | Specification, Timing, Erasure |
| [SHA3-224 to SHA3-512, SHAKE128, SHAKE256](crypto/sha3) | Proved | Proved | Proved against FIPS 202 | Specification, Timing, Erasure |
| [HMAC with SHA-224 to SHA-512](crypto/hmac_sha2) | Proved | Proved | Proved against FIPS 198-1 | Specification, Timing, Erasure |
| [HKDF with SHA-224 to SHA-512](crypto/hkdf_sha2) | Proved | Proved | Proved against RFC 5869 | Specification, Timing, Erasure |
| [AES on one block, with its key schedule](crypto/aes_core) | Proved | Proved | Proved against FIPS 197 | Specification, Timing, Erasure |
| [AES on 16 blocks at once](crypto/aes_sixteen) | Proved | Proved | Proved against FIPS 197 | Specification, Timing, Erasure |
| [AES in counter mode](crypto/aes_ctr) | Proved | Proved | Proved against SP 800-38A | Specification, Timing, Erasure, Counters |
| [GHASH](crypto/ghash) | Proved | Proved | Proved against SP 800-38D | Specification, Timing, Erasure |
| [AES-GCM for a whole message](crypto/aes_gcm) | Proved | Proved | Proved against SP 800-38D | Specification, Timing, Erasure, IVs |
| [ChaCha20](crypto/chacha) | Proved | Proved | Proved against RFC 8439 | Specification, Timing, Erasure, Counters |
| [Poly1305](crypto/poly1305) | Proved | Proved | Proved against RFC 8439 | Specification, Timing, Erasure, One key |
| [ChaCha20-Poly1305 for a whole message](crypto/chacha20_poly1305) | Proved | Proved | Proved against RFC 8439 | Specification, Timing, Erasure, IVs |
| [Other hashes](crypto/evp/md) | Proved | No claim | Tested: 74 | Timing, Erasure |
| [AES in all its modes](crypto/evp/cipher) | Proved | No claim | Tested: 3,206 | Timing, Erasure, Padding, Early output |
| [HMAC by name](crypto/hmac), [CMAC](crypto/cmac), [GMAC, KMAC](providers/implementations/macs) | Proved | No claim | Tested: 70 | Timing, Erasure |
| [HKDF by name, TLS 1.3's KDF, PBKDF2](providers/implementations/kdfs) | Proved | No claim | Tested: 614 | Timing, Erasure |

- **Specification**: the proof is about the standard as `Fips.antt`, `Rfc.antt` or `Nist.antt` in each folder's `specs`
  states it. If that file is wrong, the proof is of the wrong thing.
- **Timing**: nothing is proved or measured. [Security](#security) says what the source does.
- **Erasure**: keys and messages stay in memory after use.
- **Counters**: counter mode gives a text away if a counter block is used twice with a key, and so does ChaCha20 if an
  IV and a block number are. Nothing checks that.
- **IVs**: an IV that is used twice with a key breaks GCM completely, and for ChaCha20-Poly1305 it gives away the XOR of
  both texts and lets others forge messages with that IV. Nothing checks that. See [GCM](#aes-gcm) and
  [ChaCha20-Poly1305](#chacha20-poly1305).
- **One key**: a key of Poly1305 is for one message only. Nothing checks that.
- **Padding**: when CBC removes its padding, the time depends on the decrypted data, as in OpenSSL. Authenticate the
  ciphertext before you decrypt it.
- **Early output**: this GCM hands out decrypted data before `EVP_CipherFinal_ex` checks the tag, as in OpenSSL. Use
  none of it until that call returns 1. The proved one checks the tag first.

### SHA-2, HMAC and HKDF

[`crypto/sha256/specs/Fips.antt`](crypto/sha256/specs/Fips.antt) is FIPS 180-4 in 158 lines with comments, and has the
section numbers of the standard. The contracts in [`crypto/sha256/src/lib.rt`](crypto/sha256/src/lib.rt) name nothing
else:

```rust
pub fn SHA256(data: &[u8]) -> [u8; 32]
    ensures { result ≡ specs.sha256 «data».now }
```

The interface with `SHA256_Init`, `SHA256_Update` and `SHA256_Final` has the same promise, however the message is cut
into pieces. The proof also checks the 64 constants against the cube roots of the first 64 primes, as the standard
defines them.

[SHA-512](crypto/sha512/specs/Fips.antt) and its three variants are done the same way, with the 80 constants and all four
starting values checked too. [`HMAC`](crypto/hmac_sha2/specs/Fips.antt) is FIPS 198-1 in 35 lines, and its contract names
the proved hash:

```rust
pub fn HMAC_SHA256(key: &[u8], data: &[u8]) -> [u8; 32]
    ensures { result ≡ hmac sha256 64 key.now «data».now }
```

[HKDF](crypto/hkdf_sha2/specs/Rfc.antt) is sections 2.2 and 2.3 of RFC 5869 in 47 lines, for any HMAC. `HKDF_SHA256`
fills a buffer of up to 255 blocks of 32 bytes, and refuses a longer one without writing to it. The contract covers
every salt, key, info and length, and an empty salt stands for 32 zeros:

```rust
pub fn HKDF_SHA256(salt: &[u8], ikm: &[u8], info: &[u8], okm: &mut [u8]) -> i32
    ensures done {
        length okm.old ≤ 255 * 32 →
          (result ≡ pos 1) × (okm.new ≡ hkdf (hmac sha256 64) 32 salt.now ikm.now info.now (length okm.old))
    }
    ensures too_long { 255 * 32 < length okm.old → (result ≡ pos 0) × (okm.new ≡ okm.old) }
```

Extract and Expand can also be called one at a time, with contracts of their own. The proof also checks that the
definition gives the keys of the first and the third test case of the RFC.

**Others did this too.** [martinshane/rattle-sha256](https://github.com/martinshane/rattle-sha256) is a SHA-256 in
Rattle that is proved against its own statement of FIPS 180-4, also for messages in pieces. So is the one in
[greglum/kurokeep-rattle](https://github.com/greglum/kurokeep-rattle/tree/d0c0b38b31634c7415a20875220d88fc6dbc8d2f/crates/sha256).
[quantumkets385/rattle-sha256sum](https://github.com/quantumkets385/rattle-sha256sum) is a `sha256sum` that is proved
memory safe, and tested for its digests.
[apenugon/rattle-seeds](https://github.com/apenugon/rattle-seeds/tree/4e7ee0d92c29f66f9c19b4340a8e11a98b28b30d) has
SHA-256, SHA-384, SHA-512, HMAC and HKDF among 42 small libraries. Its contracts define the steps of SHA-256, and
promise the length of a whole digest, a MAC or an extracted key.
[jsl/cascabel](https://github.com/jsl/cascabel/tree/f209459782627b522df3da12f477b44491cb7e34/crypto) has HMAC and HKDF
too, whose contracts promise lengths. What this repository adds is OpenSSL's interface, and the rest of its symmetric
cryptography.

### SHA-3 and SHAKE

[`crypto/sha3/specs/Fips.antt`](crypto/sha3/specs/Fips.antt) is FIPS 202 in 182 lines with comments, for messages and
outputs of whole bytes: the five steps of a round, the 24 rounds, the sponge and its padding. Each digest has a contract
like this one:

```rust
pub fn SHA3_256(data: &[u8]) -> [u8; 32]
    ensures { result ≡ specs.sha3_256 «data».now }
```

`SHAKE128` and `SHAKE256` fill a buffer of any length:

```rust
pub fn SHAKE256(data: &[u8], out: &mut [u8])
    ensures { out.new ≡ specs.shake256 «data».now (length out.old) }
```

A message can come in pieces, and so can the output of SHAKE, with the same promise however they are cut.

The standard works on single bits, and the definition on lanes of 64. So the proof also shows that each of the five
steps is the standard's on every bit, and that the padding is the standard's bits, with 01 before them for SHA-3 and
1111 for SHAKE. It works out the 24 round constants and the 25 rotations by the standard's algorithms, and compares them
with the two tables.

**The lengths of CVE-2022-37454.** The SHA-3 code of Keccak's own authors had a buffer overflow from 2011 to 2022. It
added the length of a piece to the number of bytes that were waiting, in 32 bits, so a piece of nearly 4 GiB after a
short one went wrong. The contract of `ossl_sha3_update` is about every piece that fits in memory, so it covers those
lengths, and no test here needs 4 GiB. The code compares the piece with the room that is left, as OpenSSL's does, and
never forms that sum. With the sum in 32 bits planted in it, the build refuses it.

**Others did this too.** The permutation, its definition and its proof are from the [Keccak-256 in
evm-rattle](https://github.com/jiayaoqijia/evm-rattle/tree/69cfb4ecad26db374c87f593a53e52cbb571147b/keccak), which has
the same author.
[mikekelly/rattle-sha3](https://github.com/mikekelly/rattle-sha3/tree/ab323ea0dd838f82a25d3b42cef62a82b0e5e137) has all
six functions, ported from Microsoft's SymCrypt. It proves the permutation against FIPS 202 on the 1,600 bits of the
state, and tests the rest with 4,042 of NIST's vectors.
[joshuaTTL/evm-rattle](https://github.com/joshuaTTL/evm-rattle/tree/1d129db617c9990e59bea24f4829e3adf5fc7452/keccak) has
a Keccak-256 that is proved against its own definition, also for the padding, which isn't that of SHA-3. What is added
here is a proof of the sponge with the standard's padding, for all six functions and in pieces.

### AES

[`crypto/aes_core/specs/Fips.antt`](crypto/aes_core/specs/Fips.antt) is FIPS 197 in 194 lines with comments: the cipher,
its inverse and the key schedule for keys of 128, 192 and 256 bits, with the section numbers of the standard.
`AES_set_encrypt_key` expands a key, and `specs.Holds` says that an expanded key belongs to a key `k`. Then each call
gives the standard's result:

```rust
pub fn AES_encrypt(inp: &[u8; 16], key: &AES_KEY) -> [u8; 16]
    ensures { (k : List ℕ) → specs.Holds k key.now.rd_key key.now.rounds → result ≡ specs.encrypt k inp.now }
```

`AES_decrypt` has the same contract with `specs.decrypt`, and one more clause: what was encrypted with a key comes back
when it is decrypted with that key. A size that AES doesn't have is refused, and so is a key of another length. Neither
changes the expanded key that was there.

The code is OpenSSL's version without tables, which works out the S-box on eight bytes at once. The standard defines the
S-box by inverses in a field of 256 elements, and the proof shows that both agree on every byte. It also checks that the
definition gives the standard's table, and its example for each key size, in both directions.

[`crypto/aes_ctr`](crypto/aes_ctr) has the counter mode on top, for a message of any length. Encrypting and decrypting
are the same call. Its [definition](crypto/aes_ctr/specs/Nist.antt) is section 6.5 of NIST SP 800-38A in 30 lines:

```rust
pub fn AES_ctr128_encrypt(text: &mut [u8], key: &AES_KEY, ivec: &[u8; 16])
    ensures {
        (k : List ℕ) → Holds k key.now.rd_key key.now.rounds → text.new ≡ specs.ctr (encrypt k) ivec.now text.old
    }
```

Counter mode doesn't notice a changed message, so it needs a MAC beside it. [GCM](#aes-gcm) has one. **The other modes
are only tested**, and so is the port of GCM. They are in [`crypto/modes`](crypto/modes), and use the port in
[`crypto/aes`](crypto/aes).

Others have AES-128 in Rattle too, as part of larger programs:
[jsl/cascabel](https://github.com/jsl/cascabel/tree/f209459782627b522df3da12f477b44491cb7e34/crypto/fernet) and
[mikolalysenko/ratgnix](https://github.com/mikolalysenko/ratgnix/blob/174e10f0c1b44198c7ccabfff7a44dff4fb0f53b/crates/tls/src/aes.rt).
When we looked on 2026-12-20, their AES had no contract that says what it computes.

### AES-GCM

[`crypto/aes_gcm`](crypto/aes_gcm) encrypts and authenticates a whole message in place. Its
[definition](crypto/aes_gcm/specs/Nist.antt) is NIST SP 800-38D in 95 lines with comments, for any block cipher.
[GHASH](crypto/ghash/specs/Nist.antt), the hash in it, takes 65 more. The contract covers keys of 128, 192 and 256 bits,
and every text, additional data and IV of a length that the standard supports. Tags have 16 bytes:

```rust
pub fn AES_GCM_seal(key: &AES_GCM_KEY, iv: &[u8], aad: &[u8], text: &mut [u8]) -> Result<[u8; 16], AES_GCM_ERROR>
    ensures sealed {
        (k : List ℕ) → specs.Holds k key.now → specs.Supported iv.now text.old aad.now →
          let (C, T) : List ℕ × List ℕ = specs.gcm_ae (encrypt k) iv.now text.old aad.now in
            (result ≡ Ok T) × (text.new ≡ C)
    }
```

`AES_GCM_open` checks the tag before it decrypts. It is proved that a right tag gives the text, that a wrong one gives
an error and leaves the ciphertext in the buffer, and that what was sealed comes back when it is opened. Both functions
refuse a length that the standard doesn't support, and then change nothing.

> [!CAUTION]
> **Never use an IV twice with the same key.** That breaks GCM completely. Whoever sees two such messages learns the XOR
> of their texts, and can work out how to forge others. Nothing here checks that. Counting the messages of a key in an
> IV of 12 bytes is safe.

The contract says what the tag is. It doesn't say that nobody can forge one, which no proof here is about.

The proof also checks that the definitions give the results of three test cases, one for GHASH and two for GCM, from the
document that proposed GCM to NIST.

**It works on many blocks at once.** The counter mode and GCM encrypt 16 blocks at a time, with
[`crypto/aes_sixteen`](crypto/aes_sixteen). That keeps the blocks bit by bit in eight vectors of 32 bytes, and works out
the S-box with 115 gates on whole vectors. Its contract says that each block comes out as FIPS 197 defines:

```rust
pub fn AES_encrypt16(inp: &[u8; 256], key: &AES_PLANES) -> [u8; 256]
    ensures {
        (k : List ℕ) → specs.HoldsPlanes k key.now.keys key.now.rounds →
          (j : ℕ) → j < 16 → specs.block_of result j ≡ encrypt k (specs.block_of inp.now j)
    }
```

[GHASH](crypto/ghash/src/group.rt) multiplies up to eight blocks at a time, each by its own power of the key, and
reduces their sum once. It keeps 4 KiB of products for each key. Which of them it reads from memory, and in which order,
depends only on the length. The halves of each byte then pick from them inside a vector register.

**It doesn't use the processor's instructions for AES and GHASH.** Rattle has no way to reach them at this commit: its
library has no function for them, and its assembly functions don't know them. OpenSSL uses them, and [is
faster](#speed).

**It needs AVX2**, like everything here, since Rattle compiles for x86-64-v3. Nothing checks for it at run time. On a
processor without AVX2, a program ends at the first instruction that is missing. Sealing, opening and the counter mode
reach one before they write to the text, so they give no wrong result there. This follows from the code, and wasn't
tried on such a processor.

[mikolalysenko/ratgnix](https://github.com/mikolalysenko/ratgnix/blob/174e10f0c1b44198c7ccabfff7a44dff4fb0f53b/crates/tls/src/gcm.rt)
has AES-128-GCM in Rattle too. When we looked on 2026-12-20, it had no contract that says what it computes.

### ChaCha20-Poly1305

[`crypto/chacha20_poly1305`](crypto/chacha20_poly1305) encrypts and authenticates a whole message in place, without AES.
The definition is [RFC 8439](https://www.rfc-editor.org/rfc/rfc8439) in three files with its section numbers:
[ChaCha20](crypto/chacha/specs/Rfc.antt), [Poly1305](crypto/poly1305/specs/Rfc.antt), whose arithmetic is that on
numbers of any size modulo 2^130 - 5, and [how the two are joined](crypto/chacha20_poly1305/specs/Rfc.antt). The
contract covers every key of 32 bytes, IV of 12 bytes and additional data:

```rust
pub fn ChaCha20_Poly1305_seal(
    key: &[u8; 32],
    iv: &[u8; 12],
    aad: &[u8],
    text: &mut [u8],
) -> Result<[u8; 16], CHACHA20_POLY1305_ERROR>
    ensures sealed {
        length text.old ≤ specs.P_MAX →
          let (ciphertext, tag) : List ℕ × List ℕ =
            specs.chacha20_aead_encrypt key.now iv.now aad.now text.old in
            (result ≡ Ok tag) × (text.new ≡ ciphertext)
    }
    ensures refused {
        specs.P_MAX < length text.old →
          (result ≡ Err types.CHACHA20_POLY1305_ERROR.Length) × (text.new ≡ text.old)
    }
```

`P_MAX` is the RFC's limit on a text, 64 bytes less than 256 GiB. `ChaCha20_Poly1305_open` checks the tag before it
decrypts. It is proved that a right tag gives the text, that a wrong one gives an error and leaves the ciphertext in the
buffer, and that what was sealed comes back when it is opened.

> [!CAUTION]
> **Never use an IV twice with the same key.** Whoever sees two such messages learns the XOR of their texts, and can
> work out how to forge others with that IV. Nothing here checks that. An IV that is the number of the message never
> repeats, if one sender alone uses the key.

The contract says what the tag is. As with GCM, no proof here is about how hard it is to forge one.

The two parts can be called alone. [`ChaCha20_ctr32`](crypto/chacha/src/xor.rt) encrypts in place from any block number
on, and works on eight blocks at a time with vectors. Its contract asks that the numbers stay below 2^32, where the
RFC's key stream ends. [`Poly1305_Update`](crypto/poly1305/src/lib.rt) takes a message in pieces of any length. The code
is OpenSSL's for 128-bit integers, which reduces the sum only in part after each block, and the proof shows that the tag
is still the RFC's. It also checks that the definitions give the RFC's examples, with the seven tags of appendix A.3
that were made to find wrong carries.

**Others did this too.** The ChaCha20 here and its proof are from
[chacha20-rattle](https://github.com/jiayaoqijia/chacha20-rattle/tree/288cc4bf2f41279cfc2f8fa718a7e54530a24894), which
has the same author.
[oddurs/sidewinder](https://github.com/oddurs/sidewinder/tree/d3fef8bb1f192a9bcce87e666b105817a46b1047) has ChaCha20,
Poly1305 and this AEAD in place, all proved against RFC 8439, and proofs of kernels in machine code as well.
[greglum/kurokeep-rattle](https://github.com/greglum/kurokeep-rattle/tree/d0c0b38b31634c7415a20875220d88fc6dbc8d2f/crates/chacha20poly1305)
proves sealing and opening into a new buffer.
[safdafang/rattle-crypto](https://github.com/safdafang/rattle-crypto/tree/f8c04ae78eb9a23abd0f68c13692b89665d924f8)
proves the encryption, and
[jsl/cascabel](https://github.com/jsl/cascabel/tree/f209459782627b522df3da12f477b44491cb7e34/crypto) proves its
ChaCha20, but no contract of theirs says what the tag is.
[apenugon/rattle-seeds](https://github.com/apenugon/rattle-seeds/tree/4e7ee0d92c29f66f9c19b4340a8e11a98b28b30d/chacha20poly1305)
promises the lengths of the results, and
[mikolalysenko/ratgnix](https://github.com/mikolalysenko/ratgnix/blob/174e10f0c1b44198c7ccabfff7a44dff4fb0f53b/crates/tls/src/aead.rt)
has no contract. What is added here is OpenSSL's interface, a Poly1305 that takes its message in pieces of any length,
and a check of the text's length at run time.

### Everything else

These files have no contracts. The build proves that they have no undefined behaviour, whatever the input. A wrong index
or an overflow would end the program instead of reading or writing memory that it shouldn't. Whether the results are
right is only tested.

### What the proofs rest on

> [!NOTE]
> Formal verification is never absolute. It moves the trust from the code to a smaller set of things.

- **The contracts.** A proof shows that the code does what they say, not that they say what you want. They are the part
  to review: the definitions in `specs`, and the contracts in `src`, of [`sha256`](crypto/sha256),
  [`sha512`](crypto/sha512), [`sha3`](crypto/sha3), [`hmac_sha2`](crypto/hmac_sha2), [`hkdf_sha2`](crypto/hkdf_sha2),
  [`aes_core`](crypto/aes_core), [`aes_sixteen`](crypto/aes_sixteen), [`aes_ctr`](crypto/aes_ctr),
  [`ghash`](crypto/ghash), [`aes_gcm`](crypto/aes_gcm), [`chacha`](crypto/chacha), [`poly1305`](crypto/poly1305) and
  [`chacha20_poly1305`](crypto/chacha20_poly1305).
- **Rattle.** The proof is as good as AnTT's checker, the front end that reads the source, the contracts of the
  standard library, and the model of the processor and of Linux. Rattle's [threat model](https://github.com/anthropics/rattle/blob/3237c1496bb7566637d2bacf51c67d8c984d4e56/rattle/docs/THREAT_MODEL.md)
  lists these, with the holes that are known.
- **The whole program.** Rattle gives its guarantee to an executable, and the contracts of a library hold in one that
  it has verified. The programs in [`test`](test) are such programs.

[SOUNDNESS.md](SOUNDNESS.md) has the full list of what is claimed, what is assumed and what is left open.

The proofs say nothing about how long a call takes, how much memory it uses or what can be learnt from its timing. A
program can still end because it has no stack or heap left.

## What it took

Memory safety came for free, and correctness did not. Lines, without comments and blank ones:

| | Code | Specification | Proofs written for it |
|:--|--:|--:|--:|
| Ported crates: no undefined behaviour | 4,264 | 0 | 0 |
| `crypto/sha256`: computes what FIPS 180-4 defines | 247 | 114 | 939 |
| `crypto/sha512`: the same, for four more hashes | 314 | 144 | 1,086 |
| `crypto/sha3`: computes what FIPS 202 defines | 348 | 187 | 1,495 |
| `crypto/hmac_sha2`: computes what FIPS 198-1 defines | 230 | 39 | 257 |
| `crypto/hkdf_sha2`: computes what RFC 5869 defines | 146 | 97 | 457 |
| `crypto/aes_core`: computes what FIPS 197 defines | 334 | 255 | 2,127 |
| `crypto/aes_sixteen`: the same, for 16 blocks at once | 372 | 124 | 1,287 |
| `crypto/aes_ctr`: computes what SP 800-38A defines | 49 | 29 | 339 |
| `crypto/ghash`: computes the GHASH of SP 800-38D | 211 | 125 | 1,783 |
| `crypto/aes_gcm`: computes what SP 800-38D defines | 154 | 146 | 768 |
| `crypto/chacha`: computes the ChaCha20 of RFC 8439 | 330 | 214 | 1,144 |
| `crypto/poly1305`: computes the Poly1305 of RFC 8439 | 117 | 80 | 621 |
| `crypto/chacha20_poly1305`: computes the AEAD of RFC 8439 | 79 | 69 | 203 |

- **Rattle found the proofs of memory safety by itself.** The ported files have no contract and no hint.
- **The first hash took about four lines of proof for each line of code.** A reviewer can skip those, since the build
  checks them. What has to be read is the standard, in 94 lines of [`Fips.antt`](crypto/sha256/specs/Fips.antt).
- **What came after was cheaper.** SHA-512 reuses the shape of SHA-256's proof. HMAC needed about one line of proof for
  each line of code, since the hashes below it were already proved. HKDF's proof is mostly
  the same answers for each of four hashes, on 96 lines of lemmas that hold for any HMAC.
- **SHA-3 took about four lines of proof for each line of code**, like the first hash. A quarter of them is about the
  permutation, and the rest about the sponge, its padding and the pieces.
- **AES on one block took the most lines**, about six for each line of code. Its code does arithmetic on eight bytes in
  one word, and the proof has to show that no byte disturbs another. After that, 256 cases settle the S-box.
- **Speed had a price.** The first proved GHASH had 60 lines of code and took one block at a time. The one that takes
  eight has 211, and needs more than eight lines of proof for each. AES on 16 blocks needs three and a half, since bits
  in planes don't disturb each other. Neither the definitions of SP 800-38D and SP 800-38A nor the public contracts
  changed for it.
- **GCM took five lines of proof for each line of code.** It uses the contracts of the block cipher, the counter mode
  and GHASH, and nothing about their code had to be proved again.
- **ChaCha20-Poly1305 took almost four lines of proof for each line of code.** More than half of them belong to the
  ChaCha20, which works on vectors. For Poly1305, a handful of lemmas on numbers modulo 2^130 - 5 settle every carry.
- **Tests and proofs answer different questions.** OpenSSL's 3,964 vectors speak for 3,964 inputs, and the contract of
  `SHA256` speaks for every input. A contract can say the wrong thing and still be proved, so the proved code runs the
  vectors too.

## Coverage

| OpenSSL | Here | Ported |
|:--|:--|:--|
| `crypto/sha` | [`crypto/sha`](crypto/sha) | SHA-1, SHA-224 to SHA-512, SHA-256/192, SHA-512/224, SHA-512/256, SHA3-224 to SHA3-512, SHAKE128, SHAKE256 |
| `crypto/sha/sha256.c` | [`crypto/sha256`](crypto/sha256) | SHA-224 and SHA-256, with proofs |
| `crypto/sha/sha512.c` | [`crypto/sha512`](crypto/sha512) | SHA-384, SHA-512, SHA-512/224 and SHA-512/256, with proofs |
| `crypto/sha/sha3.c`, `crypto/sha/keccak1600.c` | [`crypto/sha3`](crypto/sha3) | SHA3-224 to SHA3-512, SHAKE128 and SHAKE256, with proofs |
| `crypto/aes` | [`crypto/aes`](crypto/aes) | The block cipher and its key schedule |
| `crypto/aes/aes_core.c` | [`crypto/aes_core`](crypto/aes_core) | The block cipher and its key schedule, with proofs |
| `crypto/aes/asm`, its purpose | [`crypto/aes_sixteen`](crypto/aes_sixteen) | Encryption of 16 blocks at once, written anew, with proofs |
| `crypto/modes` | [`crypto/modes`](crypto/modes) | CBC, CFB, OFB, CTR, GCM, CCM, XTS, key wrap with and without padding |
| `crypto/modes/ctr128.c` | [`crypto/aes_ctr`](crypto/aes_ctr) | CTR with AES for a whole message, with proofs |
| `crypto/modes/gcm128.c` | [`crypto/ghash`](crypto/ghash), [`crypto/aes_gcm`](crypto/aes_gcm) | GHASH, and GCM with AES for a whole message, with proofs |
| `crypto/chacha/chacha_enc.c` | [`crypto/chacha`](crypto/chacha) | ChaCha20 for a text in place, with proofs |
| `crypto/poly1305/poly1305.c` | [`crypto/poly1305`](crypto/poly1305) | Poly1305, with proofs |
| `providers/implementations/ciphers`, ChaCha20-Poly1305 | [`crypto/chacha20_poly1305`](crypto/chacha20_poly1305) | ChaCha20-Poly1305 for a whole message, with proofs |
| `crypto/cmac` | [`crypto/cmac`](crypto/cmac) | CMAC |
| `crypto/hmac` | [`crypto/hmac`](crypto/hmac) | HMAC with any of the hashes |
| `crypto/hmac` | [`crypto/hmac_sha2`](crypto/hmac_sha2) | HMAC with SHA-224, SHA-256, SHA-384 and SHA-512, with proofs |
| `providers/implementations/kdfs/hkdf.c` | [`crypto/hkdf_sha2`](crypto/hkdf_sha2) | HKDF with SHA-224, SHA-256, SHA-384 and SHA-512, with proofs |
| `crypto/evp/digest.c` | [`crypto/evp/md`](crypto/evp/md) | Hashes by name, as with `EVP_MD` |
| `crypto/evp`, the ciphers | [`crypto/evp/cipher`](crypto/evp/cipher) | Ciphers by name, as with `EVP_CIPHER_CTX` |
| `providers/implementations/macs` | [`providers/implementations/macs`](providers/implementations/macs) | GMAC, KMAC |
| `providers/implementations/kdfs` | [`providers/implementations/kdfs`](providers/implementations/kdfs) | HKDF, the KDF of TLS 1.3, PBKDF2 |

**Not ported:** TLS, certificates, public keys, random numbers, AES with CTS, OCB, SIV and GCM-SIV, the ciphers that
join CBC and HMAC, and the assembly for each processor. GCM can't make up its own IV, since there are no random
numbers.

### Differences from OpenSSL's interface

The functions keep OpenSSL's names, and most return 1 or 0 as they do in C. But it isn't a drop-in replacement:

- **There is no C interface.** It can be called from Rattle, and the ported crates also from Rust.
- **A slice stands for a pointer and a length**, and an empty one for `NULL`.
- **A context is a plain value.** Nothing has to be freed.
- **Calls that pass `NULL` or a control code in C have their own names**, such as `EVP_CipherUpdateAAD`,
  `EVP_CipherInit_reuse` and `EVP_CIPHER_CTX_set_tag`.
- **There is no error queue**, and no `OSSL_PARAM`, provider or engine to load. `EVP_get_cipherbyname` and
  `EVP_get_digestbyname` find an algorithm.
- **The proved functions return the digest, the MAC or the block** instead of writing it through a pointer. HKDF and
  SHAKE write their output into a slice, since it can have any length.
- **The proved SHA-3 has a type for its output.** `sha3_pad_absorb` ends the message, and returns what
  `ossl_sha3_squeeze` takes the output from. So no message can go on after its output has begun.
- **The proved GCM takes a whole message in one call**, and only makes and accepts tags of 16 bytes. Its functions have
  no counterpart in OpenSSL. The port has OpenSSL's calls for messages in pieces, and shorter tags.
- **ChaCha20-Poly1305 works the same way**, and takes IVs of 12 bytes and tags of 16 only. It isn't reachable by name
  through `crypto/evp`. `ChaCha20_ctr32` takes the key, the block number and the IV instead of the words of the state.
- **The proved HKDF accepts an output of length 0**, as RFC 5869 does. OpenSSL refuses it.

## Design

Each crate stands where OpenSSL has its code, and uses the same ones below it. An arrow goes from a crate to one that
uses it. The proved crates stand on their own, and the tests compare them with the ports. ChaCha20 and Poly1305 have no
port here, and are compared with OpenSSL itself.

```mermaid
flowchart LR
    subgraph crypto
        sha["crypto/sha<br/>SHA-1, SHA-2, SHA-3"] --> md["crypto/evp/md<br/>hashes by name"]
        md --> hmac["crypto/hmac"]
        aes["crypto/aes"] --> modes["crypto/modes<br/>GCM, CCM, XTS, ..."]
        aes --> cipher["crypto/evp/cipher<br/>ciphers by name"]
        modes --> cipher
        modes --> cmac["crypto/cmac"]
        cipher --> cmac
        sha256["crypto/sha256<br/>SHA-256 and SHA-224"] --> hmac2["crypto/hmac_sha2<br/>HMAC with SHA-2"]
        sha512["crypto/sha512<br/>SHA-512 and SHA-384"] --> hmac2
        hmac2 --> hkdf2["crypto/hkdf_sha2<br/>HKDF with SHA-2"]
        sha3["crypto/sha3<br/>SHA-3 and SHAKE"]
        aes2["crypto/aes_core<br/>AES on one block"] --> aes16["crypto/aes_sixteen<br/>AES on 16 blocks"]
        aes16 --> ctr2["crypto/aes_ctr<br/>AES in counter mode"]
        aes16 --> gcm2["crypto/aes_gcm<br/>AES-GCM"]
        ctr2 --> gcm2
        ghash2["crypto/ghash<br/>GHASH"] --> gcm2
        chacha["crypto/chacha<br/>ChaCha20"] --> aead["crypto/chacha20_poly1305<br/>ChaCha20-Poly1305"]
        poly["crypto/poly1305<br/>Poly1305"] --> aead
    end
    subgraph providers
        macs["macs<br/>GMAC, KMAC"]
        kdfs["kdfs<br/>HKDF, TLS 1.3, PBKDF2"]
    end
    md --> macs
    cipher --> macs
    md --> kdfs
    hmac --> kdfs
    classDef proved fill:#d3f9d8,stroke:#2b8a3e,color:#1b1b1b
    classDef safe fill:#d0ebff,stroke:#1971c2,color:#1b1b1b
    class sha256,sha512,sha3,hmac2,hkdf2,aes2,aes16,ctr2,ghash2,gcm2,chacha,poly,aead proved
    class sha,md,hmac,aes,modes,cipher,cmac,macs,kdfs safe
```

Green is proved against the standard, and blue is proved to have no undefined behaviour.

| Folder | Contents |
|:--|:--|
| [`crypto`](crypto), [`providers`](providers) | The port, in OpenSSL's folders |
| [`crypto/sha256`](crypto/sha256), [`crypto/sha512`](crypto/sha512), [`crypto/sha3`](crypto/sha3), [`crypto/hmac_sha2`](crypto/hmac_sha2), [`crypto/hkdf_sha2`](crypto/hkdf_sha2), [`crypto/aes_core`](crypto/aes_core), [`crypto/aes_sixteen`](crypto/aes_sixteen), [`crypto/aes_ctr`](crypto/aes_ctr), [`crypto/ghash`](crypto/ghash), [`crypto/aes_gcm`](crypto/aes_gcm), [`crypto/chacha`](crypto/chacha), [`crypto/poly1305`](crypto/poly1305), [`crypto/chacha20_poly1305`](crypto/chacha20_poly1305) | The proved crates, with their `specs` and `proofs` |
| [`openssl`](openssl) | One crate with all of these that compute what a standard defines, for `rattle-pkg` and for projects that want one name |
| [`test`](test) | The test programs, and OpenSSL's vectors in `test/recipes` |
| [`example`](example) | A small program with a contract and its proof, to start from |
| [`skills`](skills) | The [skill for AI models](#use-it-with-an-ai-model) |
| [`SOUNDNESS.md`](SOUNDNESS.md), [`THIRD_PARTY.md`](THIRD_PARTY.md) | What the proofs claim, and where the code and the vectors come from |

## Tests

`sh test/run.sh` runs OpenSSL's own vectors, from [`test/recipes/30-test_evp_data`](test/recipes/30-test_evp_data),
with programs that Rattle has verified:

| Program | Passed | Failed | Skipped |
|:--|--:|--:|--:|
| `digest_test` | 74 | 0 | 0 |
| `cipher_test` | 3,206 | 0 | 1 |
| `mac_test` | 70 | 0 | 10 |
| `kdf_test` | 614 | 0 | 17 |
| `sha256_test` | 307 | 0 | 0 |
| `sha512_test` | 321 | 0 | 0 |
| `sha3_test` | 376 | 0 | 0 |
| `hmac_sha2_test` | 313 | 0 | 2 |
| `hkdf_sha2_test` | 883 | 0 | 5 |
| `aes_core_test` | 919 | 0 | 0 |
| `aes_sixteen_test` | 321 | 0 | 0 |
| `aes_ctr_test` | 611 | 0 | 0 |
| `ghash_test` | 601 | 0 | 0 |
| `aes_gcm_test` | 816 | 0 | 0 |
| `chacha_test` | 651 | 0 | 0 |
| `poly1305_test` | 102 | 0 | 0 |
| `chacha20_poly1305_test` | 1,573 | 0 | 0 |

`bazel run //test/openssl_test` uses each module of the crate `openssl`, and checks one published answer for the hashes,
HMAC, HKDF and AES.

A case is skipped if its algorithm isn't ported, or if it only applies to OpenSSL's FIPS provider. The last thirteen
programs run the proved crates. Ten of them also compare these with the ports of the C code: the hashes for every length
up to 300 bytes, cut at every place, SHA-3 and SHAKE the same for messages and outputs of up to 340 bytes, HMAC for
every key of up to 300 bytes, HKDF for every output of up to 300 bytes and around the limit of 255 blocks, AES for 600
keys with 20 blocks each, in both directions, and for 300 keys with 16 blocks at once, the counter mode and GHASH for
every message of up to 600 bytes, and GCM for every length up to 600 bytes of the text, of the additional data and of
the IV. Each of those GCM messages is opened again, and refused once a bit of its text, tag, IV or additional data has
changed. In 40 more cases, the 32 bits that GCM counts with wrap around inside the text. `aes_sixteen_test` also puts
OpenSSL's vectors for single blocks into each of the 16 places. `sha3_test` also compares each of the six functions with
Python's `hashlib`, for every length up to 1,000 bytes. `hkdf_sha2_test` runs the three test cases of RFC 5869 for
SHA-256, and 562 steps of TLS 1.3, which are HKDF with labels.

The last three programs run examples of RFC 8439, and compare the results with those of OpenSSL 3.0.13, which were
computed with Python's `cryptography`. ChaCha20 runs for every length up to 1,000 bytes, up to the last block number,
and for texts in two parts. Poly1305 runs for every length up to 1,000 bytes, for 44,400 messages of blocks that bring
its sum close to a carry or to 2^130 - 5, and for messages of up to 80 bytes in three pieces, cut at every two places.
The AEAD runs for every length of the text up to 1,000 bytes and of the additional data up to 300 bytes, and opens each
message again. It refuses a message once a bit of its text, tag, IV, key or additional data has changed. The check of a
text's length is a function of its own, `ChaCha20_Poly1305_supported`, so the limit is tested without a text of 256 GiB.

<details>
<summary><b>180 planted bugs, and the build refused each of them</b></summary>

A contract can be proved and still say too little. As a check on that, these bugs were planted one at a time:

- **SHA-256**: a rotation by 23 instead of 22, a wrong digit in the last constant, one block of padding where two are
  needed, and a length in bytes instead of bits
- **SHA-512**: a wrong digit in a constant, in SHA-384's start value and in SHA-512/224's, a rotation by 62 instead of 61,
  the last round left out, the second block of padding too late, a length in bytes instead of bits, and an update that
  forgets how many bytes are waiting
- **SHA-3 and SHAKE**: theta's column not turned, an offset of rho one too low, pi from the wrong lane, chi without the
  complement in one lane, one wrong bit in a round constant, 22 rounds, a block that replaces the first lanes instead of
  being added, the last lane of a block left out, a full block left waiting, the sum of the lengths in 32 bits as in
  CVE-2022-37454, waiting bytes overwritten by the next piece, the rest of a piece put behind the old bytes, the padding
  from before the standard, SHAKE256 with SHA-3's bits, the last bit of the padding in place of the first ones when both
  are in one byte, the same bit at the end of the buffer, SHA3-384 with the capacity of SHA3-256, no permutation between
  two blocks of output, output that starts at the block again, a position that is lost after a short piece and one too
  high after a long one, and SHA3-512 of an empty message
- **HMAC**: the two pads the wrong way round, the last byte of the key block not padded, a key of exactly one block
  hashed, a long key hashed with the wrong hash, a reused key that keeps the old text, the inner digest of SHA-384 not
  cut to its length, and the outer hash started with the inner pad
- **HKDF**: the counter one too low, the counter before the info, the first block left out of the second one, the empty
  block T(0) replaced by zeros, a MAC that goes on instead of starting again, exactly 255 blocks refused, a 256th block
  allowed, an output that is too long reported as done, salt and key the wrong way round, the key set for the wrong hash,
  the last block cut at the wrong end, and the key expanded without being extracted first
- **AES**: a wrong constant in the S-box, one wrong bit in a mask of its inverse, a reduction that is wrong in one of
  eight bytes, a row that isn't shifted, a row of decryption shifted the wrong way, a last round that mixes the columns,
  a round too few, decryption that skips a round key, a round key added on the wrong side of InvMixColumns, the extra
  SubWord of AES-256 left out, and done for AES-192 too, a round constant that only doubles, RotWord the wrong way, a
  key that is too long accepted, ten rounds for every key, and an old key overwritten when the new one is refused
- **AES on 16 blocks**: one gate that reads a wrong wire, one bit of the S-box's constant at another place, a row of
  every second block not shifted, a column turned the wrong way, a wrong bit in the doubling of MixColumns and a wrong
  term in its sum, the bits of two planes swapped, pairs of bits moved by one place, a round too few, the last round key
  not set, the two halves of each one swapped, the second one added at the end, the same one in all middle rounds, two
  pairs of blocks swapped, and the last two blocks not written
- **Counter mode**: a counter that goes up by 15 after 16 blocks, the same counters for every 16 blocks, the last
  counter block of each 16 left zero, every 256 bytes added to the first ones, the first 256 left as they were, the last
  byte of every 256 too, and some of the last bytes, all of these added to one byte of the stream, each 32 bytes of the
  text added to the first ones of the stream, and the text replaced by the stream
- **GHASH**: another polynomial for the powers of the key, and another one where the sum is reduced, the bit that falls
  out of the key forgotten, the halves of a block swapped when a power is made, its bits taken from the right, the last
  bit of each half left out, a power made from one that isn't there yet, the powers taken one by one instead of two by
  two, the two of a pair swapped, and swapped for the second half of a byte only, a wrong lane in a mask of the table,
  two masks swapped, the last pair of powers without a table, the halves of each byte swapped, only three bits of one,
  one block of each pair not turned around, two pairs of blocks with the same powers, the last byte of the products left
  out, the halves of every second block swapped in the sum, the way for two blocks taken for eight, a last group filled
  up at its end, a last block that isn't whole taken for none, the hash so far thrown away after eight blocks, and that
  hash added to a block of zeros
- **GCM**: the last of the first 16 counter blocks left zero, the text encrypted from the block that the tag uses, the
  17th block with the counter of the 16th or of the 18th, a counter that carries into the IV for one block, one that
  starts again with 1, 16 bytes of the stream skipped in a long text, a text that is one block too long, an empty IV
  accepted, the tag made from the text before its encryption, the text decrypted before the tag is checked, the tag of
  the additional data checked in place of the text's, a hash key from another block, an IV of 12 bytes followed by 0,
  the length of a longer one in the wrong half, lengths in bytes, the two lengths swapped, the additional data left out,
  a tag that is the bare hash, only 12 bytes of the tags compared, only the last one, and differences that cancel each
  other
- **ChaCha20**: a rotation by 13 for 12, two words of a diagonal swapped, 18 rounds for a short text, 18 for a long one,
  the wrong row added at the end, the second of two blocks with the number of the first, two of eight blocks with the
  same number, a wrong digit in a constant, two words of the IV swapped, a block number that starts again in each round
  of the loop, and the last two parts of a text with the same block of key stream
- **Poly1305**: bits of r not cleared, a whole block without the bit above it, a short block without its byte 1, one
  with the bit of a whole block as well, a wrong factor in place of 2^130, four lost carries or bits (in the product, in
  adding a block, above 2^130, in adding s), 2^130 - 5 itself not reduced at the end, s from the wrong half of the key,
  a full block left waiting, and waiting bytes lost when the next piece comes
- **ChaCha20-Poly1305**: the tag made from the text before its encryption, the text encrypted from the block that the
  tag uses, the tag's key from block 1, or from the second half of block 0, 16 zeros after a whole last block, the zeros
  after the text counted from the additional data, the two lengths swapped, one of them with its highest byte first, one
  in bits, the last byte of the tags not compared, only the last one compared, a tag that isn't checked, the text
  decrypted before the check, a text that is one block too long, the longest text refused, and a wrong tag reported as a
  wrong length

Some proofs name the steps of the code, so a build also refuses a change there that does no harm. Each bug was
therefore read against its contract too, and breaks it. For AES on 16 blocks, the counter mode, GHASH and GCM, a bug is
listed only if the proof fails over a value, or if a goal of the contract stays open. Where a bug moves or adds a step,
the same step without the harm was accepted.

</details>

### Speed

The code uses no instructions for AES, SHA or GHASH, so expect it to be slower than OpenSSL's assembly. Only AES-GCM was
timed against OpenSSL itself. These are microseconds for encrypting one message and making its tag, with a key of 256
bits that was prepared before:

| | 16 bytes | 1 KiB | 16 KiB |
|:--|--:|--:|--:|
| The proved AES-GCM | 0.8 to 1.2 | 4.1 to 5.7 | 54 to 74 |
| The proved AES-GCM before, one block at a time | 3.3 to 4.2 | 108 to 111 | 1,698 to 2,224 |
| OpenSSL 3.0.13 | 0.7 to 0.8 | 1.2 to 2.6 | 9 to 13 |
| OpenSSL 3.0.13 without the instructions for AES and GHASH | 1.5 to 2.0 | 9 to 12 | 105 to 161 |
| The proved ChaCha20-Poly1305 | 0.3 to 0.4 | 1.3 to 1.6 | 16 to 18 |

So **OpenSSL is about six times as fast for 16 KiB**. Use it if speed matters. Among the proved ones here,
ChaCha20-Poly1305 is the faster one.

The programs ran in turn, four times, on an Intel Xeon with 2.2 GHz that had other work to do, and each cell has the
fastest and the slowest turn. For the proved code, a turn is the best of 400 rounds. For OpenSSL it is the average over
a second from `openssl speed -aead`, which hashes 13 bytes of additional data as well. Both differences favour the
proved code. Preparing a key for GCM takes 4.5 microseconds, and took 2.6 before. The prepared key takes 8 KB of memory.

**Build with `o3 = True` and `whole_program = True`** in your `rattle_binary`, as these programs were. With Rattle's
default, which is for development, the same GCM took 8 microseconds for 16 bytes and 443 to 623 for 16 KiB.

The proved AES on one block was timed against its port: setting a key, encrypting a block and decrypting one took the
same time, within 5%. A block took 1.1 to 1.8 microseconds. The proved SHA-3 took less than half the time of its port,
and 0.12 milliseconds for a message of 16 KiB.

## Security

Nobody has audited this code. If you think that you have found a security bug, please report it
[privately](https://github.com/jiayaoqijia/openssl-rattle/security/advisories/new), and not in a public issue.
[SECURITY.md](SECURITY.md) says what counts as one. A contract that is proved but says the wrong thing does.

**Nothing is proved about side channels.** The table says what the source does. A compiler can add a branch in the
machine code. That goes for Rattle and also for Cargo: in
[pqc-rattle](https://github.com/jiayaoqijia/pqc-rattle#timing), rustc added branches on secrets that the source didn't
have. Nobody has looked for such branches here, except in AES-GCM.

There we ran one program step by step, 100 times. It prepares a key of 256 bits, and seals and opens a message of 1,733
bytes. Keys, IVs, additional data and texts were different each time, mostly at random, and always equally long. All
runs executed the same instructions in the same order, and used the same addresses in memory. Those were 148,575 steps
for the optimized program, and 696,729 for the one that Rattle builds by default. This is a test and not a proof. It
says nothing about other lengths, a wrong tag, how long an instruction takes, or the program that you build.

| Part | In the source, branches and memory accesses depend on |
|:--|:--|
| AES and its modes, with GHASH | Lengths, and not on keys or data. No address in memory comes from a secret: the proved GHASH has tables, and reads them in a fixed order. XTS refuses a key with two equal halves |
| ChaCha20 and Poly1305 | Lengths, and not on keys or data. There is no lookup table |
| Comparing tags | Their length, and then the result |
| Removing CBC padding | **The decrypted data** |
| Unwrapping a key | Whether the check passes, and with padding the length of the key |
| Hashes, MACs and key derivation | Lengths and public settings, such as the number of rounds |

SHA-1 and ECB are here for compatibility, and are unsafe for most uses.

Report bugs in OpenSSL itself to [OpenSSL](https://openssl-library.org/policies/general/security-policy/).

## Use it with an AI model

[`skills/openssl-rattle`](skills/openssl-rattle/SKILL.md) is a skill for Claude Code and other tools that read [Agent
Skills](https://agentskills.io). It tells the model how to add the proved hashes, HMAC, HKDF, AES-GCM and
ChaCha20-Poly1305 to a project, what they promise, and which parts are only tested. In Claude Code:

```
/plugin marketplace add jiayaoqijia/openssl-rattle
/plugin install openssl-rattle@openssl-rattle
```

Or copy the folder into your tool's folder of skills:

```bash
cp -r skills/openssl-rattle ~/.claude/skills/
```

Then ask for what you need, for example:

> Check the SHA-256 of this download, and prove that a wrong digest is refused.

Rattle's own [two skills](https://github.com/anthropics/rattle/tree/3237c1496bb7566637d2bacf51c67d8c984d4e56/skills)
help with the language and its proofs, so install them too.

## FAQ

### Is it ready for production?

No. It is for research. Use OpenSSL or another library that is maintained and audited.

### Can it replace `libcrypto`?

No. It has no C interface, and covers a small part of OpenSSL. [These](#differences-from-openssls-interface) are the
differences.

### Does it have post-quantum algorithms?

No. [pqc-rattle](https://github.com/jiayaoqijia/pqc-rattle) has ML-KEM, ML-DSA, SLH-DSA and others in Rattle.

### Can I use it from Rust?

The ported crates are ordinary Rust as well, so Cargo can build them, but they aren't published and come without the
proofs. The proved crates need Rattle.

### Why are there two of SHA-2, SHA-3, HMAC, HKDF and AES?

`crypto/sha`, `crypto/hmac`, `crypto/aes` and `providers/implementations/kdfs` are the ports of the C code, which the
other crates use. `crypto/sha256`, `crypto/sha512`, `crypto/sha3`, `crypto/hmac_sha2`, `crypto/hkdf_sha2` and
`crypto/aes_core` are the ones with proofs, and the tests compare the two. `crypto/aes_ctr`, `crypto/ghash` and
`crypto/aes_gcm` are the same for two of the modes in `crypto/modes`, and `crypto/aes_sixteen` makes them fast. ChaCha20
and Poly1305 are here only once, with proofs.

### Do I have to read the proofs?

No. Each build checks them, and refuses a proof with a hole or with an axiom that the build file doesn't list. None
is listed here. Read `Fips.antt`, `Rfc.antt` or `Nist.antt` beside the standard.

### How can I help?

Proving another part against its standard is the most useful step. The KDF of TLS 1.3 and PBKDF2 need little more than
the HKDF and the HMAC that are here. CMAC and the other modes can build on the AES that is here, and KMAC on the SHA-3.
SHA-1 is the hash that is only tested.

### Why is there no CI badge?

There is no CI. Checking the proofs needs a large machine, so each version is built and tested on a Linux machine
before it is pushed.

## Contributing

Issues and pull requests are welcome. [CONTRIBUTING.md](CONTRIBUTING.md) says what a change needs. Changes to `main`
come through pull requests.

## License and credits

openssl-rattle is free software under the [GNU General Public License, version 3](LICENSE). You may use, study, change
and share it. If you distribute a program that contains it, that program has to be under a compatible license, with
its source.

It is a modified port of parts of [OpenSSL](https://github.com/openssl/openssl), copyright The OpenSSL Project Authors,
which is under the [Apache License 2.0](licenses/openssl/LICENSE). The test vectors are OpenSSL's, unchanged. Those
terms still hold for that code, and each file that derives from it says so. [THIRD_PARTY.md](THIRD_PARTY.md) lists them,
with the OpenSSL releases that the vectors are from. OpenSSL is a trademark of its owner, and is named here only to say
where the code comes from.

The layout of this page follows [mlkem-native](https://github.com/pq-code-package/mlkem-native) and
[ETH2030](https://github.com/alt-research/eth2030).
