//! SHA-256 and SHA-512 from the `sha2` crate, checked against the test
//! vectors of the US National Institute of Standards and Technology (NIST)
//! for byte-oriented messages.
//!
//! `sha2` picks its code for a digest at run time, from the CPU's features.
//! On x86_64 it can use the SHA extensions or AVX2 (Advanced Vector
//! Extensions 2). On aarch64 it can use the SHA2 and SHA3 instructions.
//! Otherwise it uses portable code.
//!
//! Only the code the CPU selects runs, so CI runs this test on x86_64 and on
//! aarch64. `given_this_machine` prints what the machine has.
//!
//! This test checks the `sha2` that `stack-encrypt` depends on, 0.11.
//! `Cargo.lock` also has a `sha2` 0.10. `stack-kms` and `stack-auth` use
//! it. This test does not check that copy.
//!
//! The vectors are in `tests/fixtures/shabytetestvectors`, as NIST publishes
//! them. The README in that folder says where they come from.
//!
//! What the test checks:
//!
//! - Each short and long message, hashed in one call.
//! - The same messages fed to `update` in pieces of 1 byte, and of sizes one
//!   below, at and one above each block size. Each message is also fed in
//!   one random split.
//! - Each long message fed as a run of whole blocks in one `update` call,
//!   then the rest. That checks the code that takes several blocks at once,
//!   on runs of 1, 2, 3, 4, 5 and 8 blocks.
//! - The Monte Carlo files. Each chains 100,000 hashes from a seed and
//!   checks every 1,000th digest.
//!
//! A failure names the file and the record. The message files have no
//! `COUNT` field. A message is named by its place in the file, from 0, and
//! by its `Len`.

use std::fmt::Write as _;
use std::sync::OnceLock;
use std::time::Instant;

use proptest::prelude::Rng;
use proptest::test_runner::{RngAlgorithm, TestRng};
use sha2::{Digest, Sha256, Sha512};

/// The sizes, in bytes, that a message is cut into before it is fed to
/// `update`. A SHA-256 block is 64 bytes. A SHA-512 block is 128 bytes.
const PIECE_SIZES: [usize; 7] = [1, 63, 64, 65, 127, 128, 129];

/// The runs of whole blocks fed to `update` in one call.
const BLOCK_RUNS: [usize; 6] = [1, 2, 3, 4, 5, 8];

/// The base seed of the random split of each message. `split_seed` mixes in
/// the message's place in the file, so each message has a split of its own.
/// A failure names that seed and the split, so the same split can be run
/// again.
const SPLIT_SEED: [u8; 32] = [0x5a; 32];

/// The seed of the random split of the message at `index`.
fn split_seed(index: usize) -> [u8; 32] {
    let mut seed = SPLIT_SEED;
    for (byte, index_byte) in seed.iter_mut().zip((index as u64).to_le_bytes()) {
        *byte ^= index_byte;
    }
    seed
}

/// The CPU features `sha2` picks its code by, as one line.
fn cpu_features() -> &'static str {
    static FEATURES: OnceLock<String> = OnceLock::new();
    FEATURES.get_or_init(|| {
        let mut line = String::new();
        #[cfg(target_arch = "x86_64")]
        {
            for (name, present) in [
                ("sha", std::arch::is_x86_feature_detected!("sha")),
                ("sse4.1", std::arch::is_x86_feature_detected!("sse4.1")),
                ("ssse3", std::arch::is_x86_feature_detected!("ssse3")),
                ("avx2", std::arch::is_x86_feature_detected!("avx2")),
            ] {
                let _ = write!(line, "{name}={present} ");
            }
        }
        #[cfg(target_arch = "aarch64")]
        {
            for (name, present) in [
                ("sha2", std::arch::is_aarch64_feature_detected!("sha2")),
                ("sha3", std::arch::is_aarch64_feature_detected!("sha3")),
            ] {
                let _ = write!(line, "{name}={present} ");
            }
        }
        // `--cfg sha2_backend="soft"` makes `sha2` use its portable code
        // whatever the CPU has.
        #[allow(unexpected_cfgs)]
        let forced_soft = cfg!(sha2_backend = "soft");
        let _ = write!(
            line,
            "arch={} sha2_backend_soft={forced_soft}",
            std::env::consts::ARCH
        );
        line
    })
}

/// The bytes a string of hexadecimal digits spells.
fn hex(digits: &str, file: &str, line: usize) -> Vec<u8> {
    assert!(
        digits.len().is_multiple_of(2) && digits.bytes().all(|b| b.is_ascii_hexdigit()),
        "{file}:{line}: not an even number of hex digits: {digits:?}"
    );
    (0..digits.len())
        .step_by(2)
        .map(|at| {
            u8::from_str_radix(&digits[at..at + 2], 16)
                .unwrap_or_else(|e| panic!("{file}:{line}: bad hex {digits:?}: {e}"))
        })
        .collect()
}

/// One message and its digest.
struct Message {
    /// The `Len` of the record: the message's length in bits.
    bits: usize,
    msg: Vec<u8>,
    md: Vec<u8>,
}

/// One Monte Carlo checkpoint.
struct Checkpoint {
    count: usize,
    md: Vec<u8>,
}

/// The records of one `.rsp` file.
#[derive(Default)]
struct Vectors {
    /// The `[L = …]` header: the digest's length in bytes.
    digest_len: Option<usize>,
    seed: Option<Vec<u8>>,
    messages: Vec<Message>,
    checkpoints: Vec<Checkpoint>,
}

/// Reads a NIST `.rsp` file.
///
/// The parser reads comments, blank lines, the `[L = …]` header, and the
/// `Len`, `Msg`, `MD`, `Seed` and `COUNT` fields. Any other line panics, so
/// a file the parser does not understand fails the test.
fn parse(file: &str, text: &str) -> Vectors {
    let mut vectors = Vectors::default();
    let mut bits: Option<usize> = None;
    let mut msg: Option<Vec<u8>> = None;
    let mut count: Option<usize> = None;
    for (index, raw) in text.lines().enumerate() {
        let line = index + 1;
        let raw = raw.trim_end();
        if raw.is_empty() || raw.starts_with('#') {
            continue;
        }
        if let Some(header) = raw.strip_prefix("[L = ").and_then(|h| h.strip_suffix(']')) {
            let len = header
                .parse()
                .unwrap_or_else(|e| panic!("{file}:{line}: bad header {raw:?}: {e}"));
            assert!(
                vectors.digest_len.replace(len).is_none(),
                "{file}:{line}: a second [L = …] header"
            );
            continue;
        }
        let Some((key, value)) = raw.split_once(" = ") else {
            panic!("{file}:{line}: unknown line {raw:?}");
        };
        match key {
            "Len" => {
                assert!(
                    bits.is_none() && msg.is_none(),
                    "{file}:{line}: Len before the last record's MD"
                );
                let value: usize = value
                    .parse()
                    .unwrap_or_else(|e| panic!("{file}:{line}: bad Len {value:?}: {e}"));
                assert!(
                    value.is_multiple_of(8),
                    "{file}:{line}: Len {value} is not a whole number of bytes"
                );
                bits = Some(value);
            }
            "Msg" => {
                let len = bits.unwrap_or_else(|| panic!("{file}:{line}: Msg before Len")) / 8;
                let mut bytes = hex(value, file, line);
                // NIST writes the empty message as `00`, with `Len = 0`.
                if len == 0 {
                    assert_eq!(bytes, [0], "{file}:{line}: Len 0 with a Msg other than 00");
                    bytes.clear();
                }
                assert_eq!(bytes.len(), len, "{file}:{line}: Msg is not Len bits long");
                assert!(msg.is_none(), "{file}:{line}: a second Msg in one record");
                msg = Some(bytes);
            }
            "Seed" => {
                assert!(
                    vectors.seed.replace(hex(value, file, line)).is_none(),
                    "{file}:{line}: a second Seed"
                );
            }
            "COUNT" => {
                let value = value
                    .parse()
                    .unwrap_or_else(|e| panic!("{file}:{line}: bad COUNT {value:?}: {e}"));
                assert!(count.is_none(), "{file}:{line}: COUNT before the last MD");
                assert!(
                    bits.is_none() && msg.is_none(),
                    "{file}:{line}: COUNT before the last record's MD"
                );
                count = Some(value);
            }
            "MD" => {
                let md = hex(value, file, line);
                let digest_len = vectors
                    .digest_len
                    .unwrap_or_else(|| panic!("{file}:{line}: MD before the [L = …] header"));
                assert_eq!(
                    md.len(),
                    digest_len,
                    "{file}:{line}: MD is not L bytes long"
                );
                if let Some(count) = count.take() {
                    vectors.checkpoints.push(Checkpoint { count, md });
                } else {
                    let (Some(bits), Some(msg)) = (bits.take(), msg.take()) else {
                        panic!("{file}:{line}: MD with no Len and Msg, or COUNT, before it");
                    };
                    vectors.messages.push(Message { bits, msg, md });
                }
            }
            _ => panic!("{file}:{line}: unknown field {key:?}"),
        }
    }
    assert!(
        bits.is_none() && msg.is_none() && count.is_none(),
        "{file}: the last record has no MD"
    );
    vectors
}

/// The digest of `pieces`, each fed to `update` in turn.
fn digest_of_pieces<'a, D: Digest>(pieces: impl IntoIterator<Item = &'a [u8]>) -> Vec<u8> {
    let mut hasher = D::new();
    for piece in pieces {
        hasher.update(piece);
    }
    hasher.finalize().to_vec()
}

/// A split of `len` bytes into random piece sizes, each from 1 to three
/// blocks.
fn random_split(rng: &mut TestRng, len: usize, block: usize) -> Vec<usize> {
    let mut sizes = Vec::new();
    let mut left = len;
    while left > 0 {
        let size = (rng.next_u64() % (3 * block as u64)) as usize + 1;
        let size = size.min(left);
        sizes.push(size);
        left -= size;
    }
    sizes
}

/// Cuts `msg` at the given piece sizes.
fn cut<'a>(msg: &'a [u8], sizes: &[usize]) -> Vec<&'a [u8]> {
    let mut pieces = Vec::with_capacity(sizes.len());
    let mut at = 0;
    for size in sizes {
        pieces.push(&msg[at..at + size]);
        at += size;
    }
    assert_eq!(at, msg.len(), "the split covers the message");
    pieces
}

/// Checks each message's digest in one call, in pieces of each size in
/// `PIECE_SIZES`, and in one random split.
fn check_messages<D: Digest>(file: &str, vectors: &Vectors, block: usize) {
    let features = cpu_features();
    for (index, Message { bits, msg, md }) in vectors.messages.iter().enumerate() {
        assert_eq!(
            D::digest(msg).to_vec(),
            *md,
            "{file} vector {index} (Len {bits}): one call; {features}"
        );
        for size in PIECE_SIZES {
            assert_eq!(
                digest_of_pieces::<D>(msg.chunks(size)),
                *md,
                "{file} vector {index} (Len {bits}): pieces of {size} bytes; {features}"
            );
        }
        let seed = split_seed(index);
        let mut rng = TestRng::from_seed(RngAlgorithm::ChaCha, &seed);
        let sizes = random_split(&mut rng, msg.len(), block);
        assert_eq!(
            digest_of_pieces::<D>(cut(msg, &sizes)),
            *md,
            "{file} vector {index} (Len {bits}): random split {sizes:?} from seed {seed:02x?}; {features}"
        );
    }
}

/// Checks each message's digest when a run of whole blocks from
/// `BLOCK_RUNS` is fed to `update` in one call, then the rest of the
/// message. With nothing buffered, `sha2` passes that run to its block
/// function in one call. Returns how many messages each run was checked on.
fn check_block_runs<D: Digest>(file: &str, vectors: &Vectors, block: usize) -> [usize; 6] {
    let features = cpu_features();
    let mut checked = [0; BLOCK_RUNS.len()];
    for (index, Message { bits, msg, md }) in vectors.messages.iter().enumerate() {
        for (run, blocks) in BLOCK_RUNS.into_iter().enumerate() {
            let len = blocks * block;
            if msg.len() < len {
                continue;
            }
            let (head, tail) = msg.split_at(len);
            assert_eq!(
                digest_of_pieces::<D>([head, tail]),
                *md,
                "{file} vector {index} (Len {bits}): a run of {blocks} blocks ({len} bytes), then the rest; {features}"
            );
            checked[run] += 1;
        }
    }
    checked
}

/// Runs the Monte Carlo test of NIST's SHA Validation System (SHAVS) for
/// SHA-2, and checks every checkpoint.
///
/// Write MD*n* for the *n*th digest in a chain. MD0, MD1 and MD2 all start
/// as the seed. For *i* from 3 to 1002, MD*i* is the hash of MD*i*-3,
/// MD*i*-2 and MD*i*-1 joined in that order. MD1002 is the checkpoint. MD1002
/// is also the seed for the next checkpoint.
fn check_monte_carlo<D: Digest>(file: &str, vectors: &Vectors) {
    let features = cpu_features();
    let mut seed = vectors
        .seed
        .clone()
        .unwrap_or_else(|| panic!("{file}: no Seed"));
    let started = Instant::now();
    for (index, Checkpoint { count, md }) in vectors.checkpoints.iter().enumerate() {
        assert_eq!(*count, index, "{file}: COUNT {count} is out of order");
        let mut chain = [seed.clone(), seed.clone(), seed];
        for _ in 3..=1002 {
            let message = chain.concat();
            let next = D::digest(&message).to_vec();
            chain.rotate_left(1);
            chain[2] = next;
        }
        let [_, _, last] = chain;
        assert_eq!(
            last, *md,
            "{file} COUNT {count}: Monte Carlo checkpoint; {features}"
        );
        seed = last;
    }
    println!(
        "{file}: {} Monte Carlo checkpoints in {:?}",
        vectors.checkpoints.len(),
        started.elapsed()
    );
}

/// Parses a file, then checks the digest length and the number of messages
/// or checkpoints against what NIST publishes in that file.
fn load(file: &str, text: &str, digest_len: usize, messages: usize, checkpoints: usize) -> Vectors {
    let vectors = parse(file, text);
    assert_eq!(
        vectors.digest_len,
        Some(digest_len),
        "{file}: the [L = …] header"
    );
    assert_eq!(
        vectors.messages.len(),
        messages,
        "{file}: the number of messages"
    );
    assert_eq!(
        vectors.checkpoints.len(),
        checkpoints,
        "{file}: the number of Monte Carlo checkpoints"
    );
    assert_eq!(
        vectors.seed.is_some(),
        checkpoints > 0,
        "{file}: a Seed only in a Monte Carlo file"
    );
    vectors
}

mod given_this_machine {
    use super::*;

    /// Prints the CPU features `sha2` selects its code by, so a CI log shows
    /// which code ran. The test asserts nothing: every machine is checked
    /// the same way.
    #[test]
    fn its_cpu_features_are_printed() {
        println!("sha2 CPU features: {}", cpu_features());
    }
}

macro_rules! known_answers {
    (
        $name:ident, $hash:ty, block = $block:expr, digest = $digest:expr,
        short = ($short:literal, $short_count:expr),
        long = ($long:literal, $long_count:expr),
        monte = $monte:literal,
    ) => {
        mod $name {
            use super::*;

            const SHORT: &str = include_str!(concat!("fixtures/shabytetestvectors/", $short));
            const LONG: &str = include_str!(concat!("fixtures/shabytetestvectors/", $long));
            const MONTE: &str = include_str!(concat!("fixtures/shabytetestvectors/", $monte));

            mod given_the_short_messages {
                use super::*;

                #[test]
                fn every_digest_matches_in_one_call_and_in_pieces() {
                    let vectors = load($short, SHORT, $digest, $short_count, 0);
                    check_messages::<$hash>($short, &vectors, $block);
                }
            }

            mod given_the_long_messages {
                use super::*;

                #[test]
                fn every_digest_matches_in_one_call_and_in_pieces() {
                    let vectors = load($long, LONG, $digest, $long_count, 0);
                    check_messages::<$hash>($long, &vectors, $block);
                }

                #[test]
                fn every_digest_matches_after_a_run_of_whole_blocks() {
                    let vectors = load($long, LONG, $digest, $long_count, 0);
                    let checked = check_block_runs::<$hash>($long, &vectors, $block);
                    for (blocks, messages) in BLOCK_RUNS.into_iter().zip(checked) {
                        assert!(
                            messages > 0,
                            "{}: no message is long enough for a run of {blocks} blocks",
                            $long
                        );
                    }
                }
            }

            mod given_the_monte_carlo_seed {
                use super::*;

                #[test]
                fn all_100_checkpoints_match() {
                    let vectors = load($monte, MONTE, $digest, 0, 100);
                    check_monte_carlo::<$hash>($monte, &vectors);
                }
            }
        }
    };
}

known_answers!(
    sha256,
    Sha256,
    block = 64,
    digest = 32,
    short = ("SHA256ShortMsg.rsp", 65),
    long = ("SHA256LongMsg.rsp", 64),
    monte = "SHA256Monte.rsp",
);

known_answers!(
    sha512,
    Sha512,
    block = 128,
    digest = 64,
    short = ("SHA512ShortMsg.rsp", 129),
    long = ("SHA512LongMsg.rsp", 128),
    monte = "SHA512Monte.rsp",
);
