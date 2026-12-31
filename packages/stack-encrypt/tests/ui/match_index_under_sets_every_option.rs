//! `under` sets every option of a match index, and its prior, from a
//! `MatchConfig`. So it is called on `matching()` alone. A call after any
//! option does not compile: the options of the type would replace it.
use stack_encrypt::encrypt::{downcase, matching};
use stack_encrypt::index::{DefaultMatch, Tokenizer};

fn main() {
    // A call after a token filter.
    let _ = matching().with_filter(downcase()).under::<DefaultMatch>();

    // A call after a tokenizer.
    let _ = matching()
        .with_tokenizer(Tokenizer::Standard)
        .under::<DefaultMatch>();

    // A call after a Bloom filter.
    let _ = matching().with_bloom_filter(6, 1024).under::<DefaultMatch>();

    // A call after a number of expected tokens.
    let _ = matching().with_expected_tokens(20).under::<DefaultMatch>();
}
