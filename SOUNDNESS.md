# What the proofs show

Rattle checks a proof about each program that it builds. This page says what the proofs here claim, what they rest on
and what they leave open. Rattle's own [threat
model](https://github.com/anthropics/rattle/blob/3237c1496bb7566637d2bacf51c67d8c984d4e56/rattle/docs/THREAT_MODEL.md)
has the details.

## What is proved

**Every program that Bazel builds here has no undefined behaviour, whatever its input.** Those are the seventeen in
`test` and the one in `example`. None reads or writes out of bounds, uses freed or uninitialised memory, or races
between threads.

- The proof covers a program with every crate below it, and with Rattle's standard library.
- It reaches down to the x86-64 executable.
- No crate uses `unsafe` or calls foreign code. None sets `proved = False`, lists modules as `unproved` or adds an axiom.

**SHA-256 and SHA-224 compute what FIPS 180-4 defines.** This holds for every message that fits in memory, whether it
comes in one piece or in many. They also never panic, and always end. [`Fips.antt`](crypto/sha256/specs/Fips.antt) is
the standard as the proof reads it.

**SHA-512, SHA-384, SHA-512/224 and SHA-512/256 do too**, with their own [`Fips.antt`](crypto/sha512/specs/Fips.antt).

**SHA3-224, SHA3-256, SHA3-384, SHA3-512, SHAKE128 and SHAKE256 compute what FIPS 202 defines**, for every message of
whole bytes that fits in memory. The message may come in many pieces of any length, also of 4 GiB and more, and SHAKE's
output of any length may be taken in many pieces too. They never panic, and always end.
[`Fips.antt`](crypto/sha3/specs/Fips.antt) is the standard as the proof reads it. It writes the five steps on lanes of
64 bits, and [`Bits.antt`](crypto/sha3/proofs/Bits.antt) proves that they are the standard's steps on single bits.
Messages that end inside a byte are left out.

**HMAC with SHA-224, SHA-256, SHA-384 and SHA-512 computes what FIPS 198-1 defines**, for every key and every text. Its
[`Fips.antt`](crypto/hmac_sha2/specs/Fips.antt) says what HMAC is for any hash, and the contracts fill in the proved ones.
Comparing a MAC with the one that came with a message is left to the caller, and has to take the same time wherever they
differ.

**HKDF with SHA-224, SHA-256, SHA-384 and SHA-512 computes what RFC 5869 defines**, for every salt, key, info and output
length. Its [`Rfc.antt`](crypto/hkdf_sha2/specs/Rfc.antt) says what HKDF is for any HMAC. An output of more than 255
blocks is refused, and stays as it was. RFC 5869 asks for a pseudorandom key of at least one hash length in Expand: the
contract holds for shorter ones too, and nothing checks that a key is long enough or secret.

**AES-128, AES-192 and AES-256 on one block compute what FIPS 197 defines**, in both directions, for every key and every
block, and decryption gives back what encryption was given. [`Fips.antt`](crypto/aes_core/specs/Fips.antt) is the
standard as the proof reads it. The contracts of `AES_encrypt` and `AES_decrypt` are about an expanded key that `Holds`
a key, which `AES_set_encrypt_key` and `AES_set_decrypt_key` promise when they return 0. A block cipher alone doesn't
hide equal blocks and doesn't detect changes.

**`AES_encrypt16` encrypts 16 blocks as FIPS 197 defines**, each by itself, for every key and all blocks. It uses the
same `Fips.antt`. Its contract is about round keys that are kept bit by bit, and `AES_PLANES::new` promises them for an
`AES_KEY` that `Holds` a key. The counter mode and AES-GCM are built on it.

**AES in counter mode computes what NIST SP 800-38A defines**, for every key, counter block and message, with the whole
block as the counter. [`Nist.antt`](crypto/aes_ctr/specs/Nist.antt) is its section 6.5 and the counter of appendix B.1.
Nothing checks that no counter block is used twice with a key, which the standard asks for.

**GHASH and AES-GCM compute what NIST SP 800-38D defines**, for every key of 128, 192 or 256 bits, and every text,
additional data and IV whose length the standard supports. Other lengths are refused, and then nothing changes. The
standard as the proof reads it is in two files, for [GHASH](crypto/ghash/specs/Nist.antt) and for
[GCM](crypto/aes_gcm/specs/Nist.antt). Tags have 128 bits, and shorter ones are left out. `AES_GCM_open` returns the
text if the tag is right. Otherwise it returns an error, and the buffer holds what it held before. Opening what was
sealed gives the text back.

Three things are not in those contracts. An IV that is used twice with a key breaks GCM completely, and nothing checks
that. The contracts say what a tag is, and not that it can't be forged. And nothing says how long the comparison of two
tags takes: the source reads all 16 bytes of both. No other mode is proved.

AES-GCM uses no machine code of its own, and needs nothing trusted beyond what the other programs need. Rattle has no
way to reach the processor's instructions for AES and GHASH, so they aren't used.

**ChaCha20, Poly1305 and ChaCha20-Poly1305 compute what RFC 8439 defines**, for every key, every IV of 12 bytes and all
additional data. The RFC as the proofs read it is in three files, for [sections 2.1 to
2.4](crypto/chacha/specs/Rfc.antt), [section 2.5](crypto/poly1305/specs/Rfc.antt) and [sections 2.6 and
2.8](crypto/chacha20_poly1305/specs/Rfc.antt). They never panic, and always end. `ChaCha20_ctr32` requires that the
block numbers stay below 2^32, and a caller has to prove that. Poly1305 may get its message in many pieces of any
length. The AEAD refuses a text of more than 64 * (2^32 - 1) bytes, and then changes nothing. `ChaCha20_Poly1305_open`
returns the text if the tag is right. Otherwise it returns an error, and the buffer holds what it held before. Opening
what was sealed gives the text back.

The same things as for GCM are not in those contracts. An IV that is used twice with a key shows the XOR of the two
texts, and lets others forge messages with that IV. A key of Poly1305 that is used for two messages lets others forge
tags. Nothing checks either. The contracts say what a tag is, and not that it can't be forged, and nothing is said about
timing.

A program of yours that uses these crates needs its own build, and gets its own proof.

## What is not proved

| Question | What there is instead |
|:--|:--|
| Are the results right, outside the thirteen proved crates? | OpenSSL's own vectors, 3,964 of them |
| Can those other crates panic? A panic is defined behaviour | Nothing beyond the tests |
| Does anything take the same time for every key? | Nothing is proved. [This table](README.md#security) says what the source does. One program with AES-GCM ran the same instructions and used the same addresses for 100 keys and messages of one length, which is a test and covers that program only. Removing CBC padding depends on the data |
| Does a program check that the processor has AVX2? | No. Without it, a program ends at the first instruction that is missing. AES-GCM and the counter mode reach one before they write to the text. This follows from the code, and wasn't tried |
| Are keys erased after use? | They are not |
| Can a program run out of memory or stack? | Nothing. Either one ends the program, and the theorem allows that |

## With stable Rust

None of this covers what `cargo` builds. The same sources pass the same tests there, but you rely on rustc, and no
proof comes with the result.

## What the proofs rest on

- **The contracts.** A proof shows that the code does what they say, not that they say what you want.
- **AnTT**, which checks the proofs. It is new.
- **Rattle's front end**, which turns the source into the form that the proofs are about. It isn't proved correct, and
  is known to compile some programs wrongly. Such a program still gets its proof, but of something other than what the
  source says. The tests run the programs that were proved, so they would show a wrong result.
- **The definitions**: what that form means, the logic, and the contracts of the standard library.
- **The machine model**: an x86-64-v3 processor and Linux, as Rattle describes them. That includes AVX2, which not every
  x86-64 processor has.
- **The build**: Rattle's own executable, Bazel and its caches.

## Known problems

- Rattle is a research preview. Its authors list known holes, such as stale proof caches, and expect more.
- The proofs were checked with commit `3237c1496` of Rattle only, and on one kind of machine.
- The last check was of a fresh clone, but with Bazel's disk cache from earlier builds.

## Check it yourself

The [quickstart](README.md#quickstart) has the steps. Trust Bazel's exit status: `bazel build //...` ends with 0 only
if every proof was accepted. If any axiom was used, Rattle prints it and lists it in `NAME.verdict.axioms`. There
should be none.
