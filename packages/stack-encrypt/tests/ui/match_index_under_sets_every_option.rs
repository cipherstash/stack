//! `under` sets every option of a match index, and its prior, from a
//! `MatchConfig`. So it is called on `matching()` alone. A call after any
//! option does not compile: the options of the type would replace it.
use stack_encrypt::encrypt::{downcase, matching};
use stack_encrypt::index::{DefaultMatch, Tokenizer};

fn main() {
    // After a token filter.
    let _ = matching().with_filter(downcase()).under::<DefaultMatch>();

    // After a tokenizer.
    let _ = matching()
        .with_tokenizer(Tokenizer::Standard)
        .under::<DefaultMatch>();

    // After a Bloom filter.
    let _ = matching().with_bloom_filter(6, 1024).under::<DefaultMatch>();

    // After a number of expected tokens.
    let _ = matching().with_expected_tokens(20).under::<DefaultMatch>();
}
