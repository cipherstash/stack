# NIST SHA-2 test vectors

These six files are test vectors for SHA-256 and SHA-512. The vectors come
from the Cryptographic Algorithm Validation Program (CAVP) of the US National
Institute of Standards and Technology (NIST).
`tests/sha2_known_answers.rs` reads them to check the `sha2` crate.

| File | What it holds |
| --- | --- |
| `SHA256ShortMsg.rsp` | 65 messages of 0 to 64 bytes, each with its SHA-256 digest |
| `SHA256LongMsg.rsp` | 64 messages of 163 to 6,400 bytes, each with its SHA-256 digest |
| `SHA256Monte.rsp` | a seed and the 100 checkpoints of the SHA-256 Monte Carlo test |
| `SHA512ShortMsg.rsp` | 129 messages of 0 to 128 bytes, each with its SHA-512 digest |
| `SHA512LongMsg.rsp` | 128 messages of 227 to 12,800 bytes, each with its SHA-512 digest |
| `SHA512Monte.rsp` | a seed and the 100 checkpoints of the SHA-512 Monte Carlo test |

## Where they come from

NIST publishes them in `shabytetestvectors.zip`, on the CAVP page for secure
hashing:
<https://csrc.nist.gov/projects/cryptographic-algorithm-validation-program/secure-hashing>.
The zip was downloaded from
<https://csrc.nist.gov/CSRC/media/Projects/Cryptographic-Algorithm-Validation-Program/documents/shs/shabytetestvectors.zip>
on 6 December 2026. The SHA-256 of the zip is:

```text
929ef80b7b3418aca026643f6f248815913b60e01741a44bba9e118067f4c9b8
```

The files are copied from the zip's `shabytetestvectors` folder. Nothing in
them is edited. The files keep the line endings NIST wrote: a carriage return
before each line feed. The SHA-256 of each file is:

```text
75e1cb83994638481808e225b9eb0c1ebd0c232d952ac42b61abce6363be283c  SHA256ShortMsg.rsp
6fac36f37360bcf74ffcf4465c18e30d6d5a04cc90885b901fc3130c16060974  SHA256LongMsg.rsp
29ea30c6bb4b84e425fb8c1d731c6bb852dac935825f2bd1143e5d3c4f10bfb9  SHA256Monte.rsp
e53a36c03609e5a3e3cc4b6e117a499db7864c23ec825c6cec99503a45f40764  SHA512ShortMsg.rsp
b1f3f05d5c209777954d49521d7ea1349447c36a0c52849e044bc397a27dd410  SHA512LongMsg.rsp
8ca78659286c2f01667a98fc7accd32fc171ae7b24ac00f1a8ce6b77770247fa  SHA512Monte.rsp
```

Before the files were added, every vector was checked with Python's `hashlib`.
That includes the Monte Carlo checkpoints. Python's `hashlib` computes SHA-2
with OpenSSL, or LibreSSL on macOS, so the check does not use the `sha2`
crate.

## The file format

Each file starts with lines of comments that begin with `#`. Next is an
`[L = …]` line. That line gives the digest length in bytes.

A message record has three lines:

- `Len`: the message length in bits.
- `Msg`: the message in hex. An empty message is written as `Len = 0` and
  `Msg = 00`.
- `MD`: the digest of the message, in hex.

A Monte Carlo file has one `Seed` line, then 100 records of a `COUNT` line and
an `MD` line.

## The Monte Carlo test

NIST's SHA Validation System document (SHAVS) describes the Monte Carlo test.
Write MD*n* for the *n*th message digest in a chain.

For SHA-2 the test starts with MD0, MD1 and MD2 all equal to the seed. For
each *i* from 3 to 1002, MD*i* is the hash of MD*i*-3, MD*i*-2 and MD*i*-1
joined in that order. MD1002 is the checkpoint. MD1002 is also
the seed for the next `COUNT`.

## Formatting

These files are not JSON. Biome does not format them, so the note at the top
of `tests/fixtures/README.md` about Biome does not cover them.
