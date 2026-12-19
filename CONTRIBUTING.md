# Contributing

Issues and pull requests are welcome. For a large change, please open an issue first.

For a security problem, see [SECURITY.md](SECURITY.md) instead.

## Setting up

Stable Rust is enough for work on the ported crates:

```sh
cargo build --release
sh test/run.sh target/release
```

The proved SHA-2, HMAC and HKDF, and all verdicts, need Rattle on x86-64 Linux. The [quickstart](README.md#quickstart)
says how.

## What a change needs

1. `bazel build //...` ends with exit status 0. It checks every proof, and nothing else gives a verdict.
   `bazel run //crypto/sha256:sha256.dev` is faster, and lists the goals that are still open.
2. `sh test/run.sh` passes every vector.
3. There are no axioms, no `unproved`, no `proved = False`, and no contract that promises less than before.
4. New behaviour comes with a contract and a test.

Keep OpenSSL's names, structure and copyright lines, so that the port can be read beside the C code. The
[skill](skills/openssl-rattle/SKILL.md) in this repository and [Rattle's
own](https://github.com/anthropics/rattle/tree/3237c1496bb7566637d2bacf51c67d8c984d4e56/skills) help if you work with
an AI model.

There is no CI, because checking the proofs needs a large machine. Please say in the pull request which commands you
ran.

If you can't run the build with Rattle, say so, and a maintainer will.

## Code

The ported crates have to build with both rustc and Rattle, so they use little of the language:

- Plain loops, arrays, slices and `Vec`. No `unsafe`, no dependencies and no assembly.
- Arithmetic that is meant to wrap says so, as in `wrapping_add`.
- No branch and no index depends on a key or on secret data, unless the C original has one there too.
- The top of each file names the C file that it follows.

## Commits and pull requests

- Changes to `main` come through pull requests. Force pushes to it are off, and so is deleting it.
- Start a commit's subject with the part that it changes, such as `hmac: prove SHA-3 too`.
- One change per pull request. A bug fix comes with a test that fails without it.

## License

Your contribution will be under the [GNU General Public License, version 3](LICENSE), like the rest. Start each new
source file with the two lines that the others have. If you take code from elsewhere, say so in the file, and add its
license to `licenses` and its source to [THIRD_PARTY.md](THIRD_PARTY.md).
