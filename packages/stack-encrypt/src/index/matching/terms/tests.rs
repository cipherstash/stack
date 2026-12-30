use std::collections::BTreeMap;

use vitaminc_prf::{PrfError, PrfKeyInit};
use vitaminc_protected::Protected;

use super::*;

#[test]
fn a_match_query_with_no_tokens_verifies_nothing() {
    // A query refuses token-less text before a term exists, so
    // this cannot reach a `MatchQuery` through the API; the guard is for
    // one built any other way, which must never match every row.
    let query = MatchQuery::<DefaultMatch>::new(
        MatchTerms::normalised(vec![1, 2, 3]),
        QueryTokens::default(),
    );
    assert!(!crate::op::Probabilistic::verify(&query, "anything at all"));
    assert!(!crate::op::Probabilistic::verify(&query, ""));
}

/// An equality term is one scalar's: a container, even one holding one
/// scalar, and a scalar with no equality domain have none, and text with
/// no normal form is refused for that reason.
/// A match query's one rule: options the index cannot use are refused
/// before the text is tokenised, then text that cuts no token; text
/// that cuts one comes back as its tokens.
#[test]
fn a_query_is_refused_for_its_options_then_for_cutting_no_token() {
    let zero = MatchOptions {
        tokenizer: Tokenizer::Ngram { length: 0 },
        ..Default::default()
    };
    assert!(matches!(
        QueryTokens::of_query("", &zero),
        Err(TermError::InvalidOptions(_))
    ));
    let options = MatchOptions::default();
    assert!(matches!(
        QueryTokens::of_query("al", &options),
        Err(TermError::EmptyTermText)
    ));
    let tokens = QueryTokens::of_query("ALICE", &options).expect("cuts tokens");
    assert_eq!(
        tokens.0.tokenizer,
        QueryTokens::under("alice", &options)
            .expect("normalizes")
            .0
            .tokenizer
    );
}

mod given_an_ngram_length {
    use super::*;

    fn ngrams(length: usize) -> MatchOptions {
        MatchOptions {
            tokenizer: Tokenizer::Ngram { length },
            ..MatchOptions::default()
        }
    }

    #[test]
    fn accepts_every_length_up_to_the_limit() {
        for length in 1..=MAX_NGRAM_LENGTH {
            assert!(
                ngrams(length).check().is_ok(),
                "an n-gram length of {length} should be accepted"
            );
        }
    }

    #[test]
    fn refuses_a_length_above_the_limit_with_a_message_that_names_it() {
        for length in [MAX_NGRAM_LENGTH + 1, usize::MAX] {
            let refused = ngrams(length).check();

            assert_eq!(
                refused,
                Err((
                    MatchOption::Tokenizer,
                    format!("n-gram length must be at most {MAX_NGRAM_LENGTH}").as_str()
                )),
                "an n-gram length of {length} should be refused"
            );
        }
    }

    /// The text has no normal form, so tokenizing it gives another error.
    #[test]
    fn refuses_a_length_above_the_limit_before_the_text_is_tokenized() {
        let options = ngrams(MAX_NGRAM_LENGTH + 1);
        // Unicode 16 assigns no character to U+0378.
        let text = "\u{0378}";

        let stored = TokenizedText::for_storage(text, &options);
        let query = TokenizedText::for_query(text, &options);

        assert!(
            matches!(stored, Err(TermError::InvalidOptions(_))),
            "a value to store should be refused for the options, got: {stored:?}"
        );
        assert!(
            matches!(query, Err(TermError::InvalidOptions(_))),
            "a query should be refused for the options, got: {query:?}"
        );
    }

    /// The match term of the older index is refused when it is built, so
    /// the call does not load the keyset.
    #[tokio::test]
    async fn refuses_a_term_before_the_keyset_is_loaded() {
        struct TooLong;

        impl MatchConfig for TooLong {
            fn options() -> MatchOptions {
                ngrams(MAX_NGRAM_LENGTH + 1)
            }
        }

        let cipher = crate::tests::cipher().await;
        let keyset = cipher.keyset(stack_kms::IdentifiedBy::Name("acme".to_string().into()));

        for side in [Side::Stored, Side::Query] {
            let term = match_pending::<_, TooLong>(
                &keyset,
                "Ada",
                Context::from_encoded(&b"users/name"[..]),
                TooLong::options(),
                side,
            );

            assert!(
                term.has_failed(),
                "the term of the side {side:?} should be refused before any request"
            );
        }
    }
}

mod given_short_words {
    use super::*;
    use proptest::prelude::*;

    fn options() -> MatchOptions {
        MatchOptions {
            short_words: true,
            ..MatchOptions::default()
        }
    }

    /// The positions `token` sets as one token of the kind `domain`
    /// names, under the widest filter and the most slices, so two
    /// blocks that differ anywhere in their first 32 bytes show it.
    fn positions(prf: &HmacSha256Prf, token: &str, domain: &[u8], context: &[u8]) -> Vec<u16> {
        bloom_positions(
            prf,
            vec![token.to_owned()],
            domain,
            &Context::from_encoded(context),
            16,
            u16::MAX,
        )
        .expect("derives")
    }

    #[test]
    fn the_option_is_valid_beside_ngrams_of_three_or_more() {
        for length in [3, 4, 8] {
            let options = MatchOptions {
                tokenizer: Tokenizer::Ngram { length },
                ..options()
            };
            assert!(
                options.validate().is_ok(),
                "{length}-grams take short words"
            );
        }
    }

    #[test]
    fn the_option_is_refused_beside_the_standard_tokenizer_or_shorter_ngrams() {
        for tokenizer in [
            Tokenizer::Standard,
            Tokenizer::Ngram { length: 1 },
            Tokenizer::Ngram { length: 2 },
        ] {
            let refused = MatchOptions {
                tokenizer,
                ..options()
            }
            .validate();
            assert!(
                matches!(refused, Err(TermError::InvalidOptions(_))),
                "{tokenizer:?}: {refused:?}"
            );
            assert!(
                MatchOptions {
                    tokenizer,
                    ..MatchOptions::default()
                }
                .validate()
                .is_ok(),
                "{tokenizer:?} is valid without the option"
            );
        }
    }

    #[test]
    fn a_query_of_one_short_word_is_accepted_and_of_one_letter_refused() {
        let tokens = QueryTokens::of_query("Ng", &options()).expect("one word token");
        assert_eq!(tokens.0.short_words, ["ng"], "the word, folded");
        assert!(tokens.0.tokenizer.is_empty(), "no trigram in two letters");
        for text in ["N", "", "  ", "n "] {
            assert!(
                matches!(
                    QueryTokens::of_query(text, &options()),
                    Err(TermError::EmptyTermText)
                ),
                "{text:?} still cuts nothing"
            );
        }
        assert!(
            matches!(
                QueryTokens::of_query(
                    "Ng",
                    &MatchOptions {
                        tokenizer: Tokenizer::Standard,
                        ..options()
                    }
                ),
                Err(TermError::InvalidOptions(_))
            ),
            "options are checked before the text"
        );
    }

    #[test]
    fn a_query_that_cuts_an_ngram_keeps_no_short_word() {
        let tokens = QueryTokens::of_query("Mike Ng", &options()).expect("a query");
        assert!(
            tokens.0.short_words.is_empty(),
            "\"Mike Ng\" keeps its trigrams alone: {:?}",
            tokens.0.short_words
        );
        assert_eq!(
            tokens.0.tokenizer,
            ["mik", "ike", "ke ", "e n", " ng"],
            "every trigram of the whole text"
        );
        for row in ["Mike Ng", "Mike Nguyen", "mike ngo"] {
            assert!(
                tokens.verify(row, &options()),
                "\"Mike Ng\" verifies {row:?}"
            );
        }
        assert!(
            !tokens.verify("Ng", &options()),
            "\"Ng\" holds none of its trigrams"
        );
    }

    /// The filter a query sends, against the tokens it verifies by.
    mod given_a_query_filter {
        use super::*;

        fn prf() -> HmacSha256Prf {
            HmacSha256Prf::new(Protected::new([7; 32]))
        }

        fn context() -> Context<'static> {
            Context::from_encoded(&b"users/name"[..])
        }

        /// The filter of `tokens`, each kind under its own domain, as
        /// [`match_term`] folds them.
        fn filter_of(prf: &HmacSha256Prf, tokens: &tokenize::Tokens) -> MatchTerms {
            let mask = options().validate().expect("valid");
            let mut positions = bloom_positions(
                prf,
                tokens.tokenizer.clone(),
                MATCH_DOMAIN,
                &context(),
                3,
                mask,
            )
            .expect("grams");
            positions.extend(
                bloom_positions(
                    prf,
                    tokens.short_words.clone(),
                    MATCH_WORD_DOMAIN,
                    &context(),
                    3,
                    mask,
                )
                .expect("words"),
            );
            MatchTerms::normalised(positions)
        }

        fn derive(text: &str, side: Side) -> MatchTerms {
            match_term(&prf(), text, context(), options(), side).expect("derives")
        }

        #[test]
        fn a_query_of_ngrams_sends_the_filter_of_its_ngrams_alone() {
            let query = derive("Mike Ng", Side::Query);
            let without: MatchTerms = match_term(
                &prf(),
                "Mike Ng",
                context(),
                MatchOptions::default(),
                Side::Stored,
            )
            .expect("derives");
            assert_eq!(
                query, without,
                "the filter the index without the option stores"
            );
            assert!(
                derive("Mike Nguyen", Side::Stored).contains(&query),
                "which \"Mike Nguyen\" holds"
            );
            assert!(
                derive("Mike Ng", Side::Stored).contains(&query)
                    && derive("Mike Ng", Side::Stored) != query,
                "\"Mike Ng\" holds it, and stores its word beside it"
            );
        }

        #[test]
        fn a_query_of_one_short_word_sends_the_filter_the_word_stores() {
            let query = derive("Ng", Side::Query);
            assert_eq!(query, derive("Ng", Side::Stored), "one word token");
            assert!(
                derive("Mike Ng", Side::Stored).contains(&query),
                "held by a row holding the word"
            );
            assert!(
                !derive("Mike Nguyen", Side::Stored).contains(&query),
                "and not by a row holding a longer word it begins"
            );
        }

        /// Text of short and long words, so a query has n-grams, short
        /// words, both, or neither.
        fn text() -> impl Strategy<Value = String> {
            prop::collection::vec(
                prop::sample::select(vec!['a', 'n', 'g', 'é', '李', ' ', ',']),
                0..10,
            )
            .prop_map(|chars| chars.into_iter().collect())
        }

        proptest! {
            /// A query's filter is the filter of exactly the tokens it
            /// verifies by. So no row the filter rejects would verify. A
            /// query that keeps no token has no filter.
            #[test]
            fn the_filter_is_the_filter_of_the_tokens_it_verifies_by(query in text()) {
                let prf = prf();
                let tokens = QueryTokens::under(&query, &options()).expect("normalizes");
                let derived: Result<MatchTerms, TermError> =
                    match_term(&prf, &query, context(), options(), Side::Query);
                if tokens.0.is_empty() {
                    prop_assert!(
                        matches!(derived, Err(TermError::EmptyTermText)),
                        "{:?} keeps no token, and is refused: {:?}",
                        query,
                        derived
                    );
                } else {
                    prop_assert_eq!(
                        derived.expect("a query that keeps a token derives"),
                        filter_of(&prf, &tokens.0),
                        "the filter of {:?}",
                        query
                    );
                }
            }

            /// No false negative: a row that verifies holds the query's
            /// filter, whatever the two texts.
            #[test]
            fn a_row_that_verifies_holds_the_filter(query in text(), row in text()) {
                if let Ok(tokens) = QueryTokens::of_query(&query, &options()) {
                    if tokens.verify(&row, &options()) {
                        prop_assert!(
                            derive(&row, Side::Stored).contains(&derive(&query, Side::Query)),
                            "{:?} verifies {:?} and holds its filter",
                            query,
                            row
                        );
                    }
                }
            }

            /// A query with an n-gram finds every text that contains it
            /// as a run of characters. So a name typed in part finds its
            /// row.
            #[test]
            fn a_query_that_cuts_an_ngram_finds_every_text_it_is_part_of(
                row in text(),
                bounds in (0usize..10, 0usize..10),
            ) {
                let chars: Vec<char> = row.chars().collect();
                let (start, end) = (bounds.0.min(chars.len()), bounds.1.min(chars.len()));
                let query: String = chars[start.min(end)..start.max(end)].iter().collect();
                let tokens = QueryTokens::under(&query, &options()).expect("normalizes");
                if !tokens.0.tokenizer.is_empty() {
                    prop_assert!(
                        tokens.verify(&row, &options()),
                        "{:?} verifies {:?}",
                        query,
                        row
                    );
                    prop_assert!(
                        derive(&row, Side::Stored).contains(&derive(&query, Side::Query)),
                        "{:?} holds the filter of {:?}",
                        row,
                        query
                    );
                }
            }
        }
    }

    /// A word token is framed under its own domain, so it never sets
    /// the bits an n-gram of the same characters sets: pinned for
    /// `ng`, under a fixed key and the widest filter, where the two
    /// would share all sixteen positions if the domains did not part
    /// them.
    #[test]
    fn a_word_token_and_an_ngram_of_the_same_characters_share_no_position() {
        let prf = HmacSha256Prf::new(Protected::new([7; 32]));
        let as_gram = positions(&prf, "ng", MATCH_DOMAIN, b"users/name");
        let as_word = positions(&prf, "ng", MATCH_WORD_DOMAIN, b"users/name");
        assert_eq!(as_gram.len(), 16, "sixteen distinct positions: {as_gram:?}");
        assert!(
            as_gram.iter().all(|p| as_word.binary_search(p).is_err()),
            "no position in common: {as_gram:?} and {as_word:?}"
        );
    }

    /// The stored filter of a value is the union of its two kinds,
    /// each under its own domain: the n-grams' positions under the
    /// match domain, the words' under the word domain.
    #[test]
    fn a_stored_filter_is_the_union_of_both_kinds() {
        let prf = HmacSha256Prf::new(Protected::new([7; 32]));
        let context = Context::from_encoded(&b"users/name"[..]);
        let stored: MatchTerms =
            match_term(&prf, "Mike Ng", context.clone(), options(), Side::Stored).expect("derives");
        let mask = options().validate().expect("valid");
        let mut union = bloom_positions(
            &prf,
            vec![
                "mik".into(),
                "ike".into(),
                "ke ".into(),
                "e n".into(),
                " ng".into(),
            ],
            MATCH_DOMAIN,
            &context,
            3,
            mask,
        )
        .expect("grams");
        union.extend(
            bloom_positions(
                &prf,
                vec!["ng".into()],
                MATCH_WORD_DOMAIN,
                &context,
                3,
                mask,
            )
            .expect("word"),
        );
        assert_eq!(
            stored,
            MatchTerms::normalised(union),
            "the trigrams of the whole text and the word"
        );
        let alone: MatchTerms =
            match_term(&prf, "Ng", context.clone(), options(), Side::Stored).expect("derives");
        assert!(
            !alone.positions().is_empty() && stored.contains(&alone),
            "\"Ng\" stores one token, which \"Mike Ng\" holds: {alone:?}"
        );
        let without: MatchTerms =
            match_term(&prf, "Ng", context, MatchOptions::default(), Side::Stored)
                .expect("derives");
        assert!(
            without.positions().is_empty(),
            "without the option, \"Ng\" is the empty filter"
        );
    }

    proptest! {
        /// For any token, key and context, the word domain and the
        /// match domain derive different blocks: the positions differ.
        #[test]
        fn the_two_domains_never_derive_one_block(
            token in "\\PC{1,4}",
            key in any::<[u8; 32]>(),
            context in prop::collection::vec(any::<u8>(), 1..24),
        ) {
            let prf = HmacSha256Prf::new(Protected::new(key));
            prop_assert_ne!(
                positions(&prf, &token, MATCH_DOMAIN, &context),
                positions(&prf, &token, MATCH_WORD_DOMAIN, &context),
                "a word token and an n-gram of the same characters derive apart"
            );
        }
    }
}

/// The Bloom fold reads a token *stream*: handed a map-shaped PRF input
/// it refuses, rather than folding the entries' blocks as if they were
/// tokens.
#[test]
fn the_bloom_fold_refuses_a_map_shaped_input() {
    let prf = HmacSha256Prf::new(Protected::new([7; 32]));
    let input = BTreeMap::from([("a".to_string(), "alice".to_string())]);

    let result = input
        .prf_visit_with_context(&prf, (), BloomVisitor { k: 3, mask: 255 })
        .into_result();
    assert!(
        matches!(
            result,
            Err(PrfError::Visitor(PrfVisitorError::UnexpectedShape))
        ),
        "{result:?}"
    );
}
