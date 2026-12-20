# Security

**Don't use this in production.** It is a research project, nobody has audited it, and only the newest commit on `main`
gets fixes.

## Report a bug

Please report security bugs [privately on
GitHub](https://github.com/jiayaoqijia/openssl-rattle/security/advisories/new), and not in a public issue. Say which
commit you used, and give the input or the code that shows the bug.

Reports are handled as time allows. Fixes go to `main`, and the advisory names you unless you would rather not be
named.

These count as security bugs:

- A result that differs from OpenSSL's or from the standard's, for any input.
- Undefined behaviour in a program that Rattle has verified, such as a read outside a buffer.
- A contract of `crypto/sha256`, `crypto/sha512`, `crypto/sha3`, `crypto/hmac_sha2`, `crypto/hkdf_sha2`,
  `crypto/aes_core`, `crypto/aes_sixteen`, `crypto/aes_ctr`, `crypto/ghash`, `crypto/aes_gcm`, `crypto/chacha`,
  `crypto/poly1305` or `crypto/chacha20_poly1305` that is proved but doesn't say what its standard does, or a proof that
  rests on an axiom.
- A branch or a memory access that depends on a key, in code whose C original has none.

These are known, so they need no report: the proofs say nothing about timing, removing CBC padding takes a time that
depends on the data, the GCM of `crypto/modes` and `crypto/evp` hands out decrypted data before it checks the tag,
nothing notices an IV or a counter block that is used twice with a key, or a key of Poly1305 that is used for two
messages, keys stay in memory after use, and SHA-1 and ECB are here only for compatibility. OpenSSL does the same with
CBC and GCM.

Report bugs in OpenSSL itself to
[OpenSSL](https://openssl-library.org/policies/general/security-policy/).

Bugs in the compiler, the proof checker or the standard library belong to
[Rattle](https://github.com/anthropics/rattle).
