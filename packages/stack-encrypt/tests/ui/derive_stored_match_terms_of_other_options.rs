//! A field of match terms names the options of its match index. A query of
//! the field cannot find terms cut under other options. So a stored struct
//! is not built from the output of a match index with other options.
use stack_encrypt::encrypt::{ciphertext, matching, Declaration as _, EncryptionDeclaration as _};
use stack_encrypt::index::{DefaultMatch, MatchConfig, MatchOptions, MatchTerms, Tokenizer};
use stack_encrypt::kms::FakeDataKeySource;
use stack_encrypt::output::Reader as _;
use stack_encrypt::target::EncryptTarget;
use stack_encrypt::{segment, KeysetCipher, SealedValue};

#[path = "support/stored_error.rs"]
mod stored_error;
use stored_error::StoredError;

/// Whole words, with the case folded.
struct Words;

impl MatchConfig for Words {
    fn options() -> MatchOptions {
        MatchOptions {
            tokenizer: Tokenizer::Standard,
            ..MatchOptions::default()
        }
    }
}

#[derive(EncryptTarget)]
#[stash(plaintext = String, error = StoredError)]
struct Bio {
    sealed: SealedValue,
    words: MatchTerms<Words>,
}

/// The terms of `matching()` name the index, and no options.
async fn from_matching(keyset: &KeysetCipher<'_, FakeDataKeySource>) {
    let output = ciphertext()
        .of::<String>()
        .index(matching())
        .path(segment!("bios"))
        .encrypt("Ada", keyset)
        .typed()
        .await
        .unwrap();
    let _ = output.transcode::<Bio>();
}

/// The terms of another type of options.
async fn from_other_options(keyset: &KeysetCipher<'_, FakeDataKeySource>) {
    let output = ciphertext()
        .of::<String>()
        .index(matching().under::<DefaultMatch>())
        .path(segment!("bios"))
        .encrypt("Ada", keyset)
        .typed()
        .await
        .unwrap();
    let _ = output.transcode::<Bio>();
}

fn main() {}
