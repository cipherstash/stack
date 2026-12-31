//! Each chain here sets each option of a match index once, in any order,
//! and must compile. Two token filters are two options. The same filter
//! twice changes nothing. `under` is called on `matching()` alone. The
//! terms of every chain are `MatchTerms<MatchIndex>`, the terms of
//! `matching()`.
use stack_encrypt::encrypt::{
    ciphertext, downcase, matching, short_words, Declaration as _, IndexDeclaration,
    MatchIndex,
};
use stack_encrypt::index::{DefaultMatch, MatchTerms, Tokenizer};
use stack_encrypt::segment;

/// Compiles when the terms of `index` are the terms of `matching()`.
fn has_the_terms_of_matching<I>(index: I) -> I
where
    I: IndexDeclaration<Term = MatchTerms<MatchIndex>>,
{
    index
}

fn main() {
    // Every option once, in the order of the docs.
    let _ = has_the_terms_of_matching(
        matching()
            .with_tokenizer(Tokenizer::Ngram { length: 4 })
            .with_filter(downcase())
            .with_filter(short_words())
            .with_bloom_filter(6, 2048)
            .with_expected_tokens(20),
    );

    // Every option once, in another order, with the filters between them.
    let _ = has_the_terms_of_matching(
        matching()
            .with_filter(downcase())
            .with_expected_tokens(20)
            .with_tokenizer(Tokenizer::Standard)
            .with_filter(short_words())
            .with_bloom_filter(6, 1024),
    );

    // The same filter twice, and each option alone.
    let _ = has_the_terms_of_matching(matching().with_filter(downcase()).with_filter(downcase()));
    let _ = has_the_terms_of_matching(matching().with_tokenizer(Tokenizer::Standard));
    let _ = has_the_terms_of_matching(matching().with_bloom_filter(6, 1024));
    let _ = has_the_terms_of_matching(matching().with_expected_tokens(20));
    let _ = has_the_terms_of_matching(matching());

    // Every option from a type, and the index in a declaration.
    let _ = matching().under::<DefaultMatch>();
    let _ = ciphertext()
        .index(matching().with_tokenizer(Tokenizer::Standard).with_filter(downcase()))
        .path(segment!("name"));
    let _ = ciphertext()
        .index(matching().under::<DefaultMatch>())
        .path(segment!("name"));
}
