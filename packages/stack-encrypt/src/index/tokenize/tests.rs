use super::*;

/// The tokenizer's tokens of `text` under `tokenizer`, with or without
/// case folding and no short words: the tokens the index cut before the
/// short-word filter existed.
fn cut(text: &str, tokenizer: Tokenizer, downcase: bool) -> Vec<String> {
    let tokens = tokenize(
        text,
        &MatchOptions {
            tokenizer,
            downcase,
            ..MatchOptions::default()
        },
    );
    assert!(
        tokens.short_words.is_empty(),
        "no short word is cut with the option off: {:?}",
        tokens.short_words
    );
    tokens.tokenizer
}

#[test]
fn tokens_are_cut_from_the_nfc_form() {
    let standard = |text| {
        tokens(
            text,
            &MatchOptions {
                tokenizer: Tokenizer::Standard,
                downcase: false,
                ..MatchOptions::default()
            },
            Side::Stored,
        )
        .expect("tokens")
        .tokenizer
    };
    assert_eq!(
        standard("cafe\u{301} au lait"),
        standard("caf\u{e9} au lait"),
        "a combining accent and the precomposed letter cut the same tokens"
    );
    assert_eq!(standard("caf\u{e9}"), vec!["caf\u{e9}"], "the token is NFC");
}

#[test]
fn tokens_refuse_a_code_point_unassigned_in_unicode_16() {
    assert!(
        matches!(
            tokens(
                "a\u{378}b",
                &MatchOptions {
                    tokenizer: Tokenizer::Standard,
                    ..MatchOptions::default()
                },
                Side::Stored,
            ),
            Err(NormalizeError::UnassignedCodePoint)
        ),
        "an unassigned code point has no normal form to tokenize"
    );
}

#[test]
fn ngram_tokenizes_sliding_windows() {
    assert_eq!(
        cut("hello", Tokenizer::Ngram { length: 3 }, true),
        vec!["hel", "ell", "llo"]
    );
}

#[test]
fn a_zero_ngram_length_yields_no_tokens_rather_than_panicking() {
    assert!(cut("hello", Tokenizer::Ngram { length: 0 }, true).is_empty());
}

#[test]
fn ngram_gram_length_text_yields_one_token() {
    assert_eq!(
        cut("hey", Tokenizer::Ngram { length: 3 }, true),
        vec!["hey"]
    );
}

#[test]
fn ngram_short_text_yields_no_tokens() {
    // Mirrors the v1 indexer: a sub-gram-length probe can never match a
    // stored gram, so it must not produce a token at all.
    assert!(cut("hi", Tokenizer::Ngram { length: 3 }, true).is_empty());
}

#[test]
fn ngram_empty_text_yields_no_tokens() {
    assert!(cut("", Tokenizer::Ngram { length: 3 }, true).is_empty());
}

#[test]
fn standard_splits_on_the_v1_separator_set() {
    assert_eq!(
        cut("Hello, World! again", Tokenizer::Standard, true),
        vec!["hello", "world", "again"]
    );
}

#[test]
fn standard_drops_empty_tokens() {
    assert!(cut("  ,;:!  ", Tokenizer::Standard, true).is_empty());
}

#[test]
fn standard_does_not_split_on_other_whitespace() {
    // The v1 separator set is exactly ' ', ',', ';', ':', '!' — tabs and
    // newlines are part of the token, as in v1.
    assert_eq!(cut("a\tb", Tokenizer::Standard, true), vec!["a\tb"]);
}

#[test]
fn downcase_can_be_disabled() {
    assert_eq!(cut("Hi", Tokenizer::Standard, false), vec!["Hi"]);
}

/// Tokens are plaintext: zeroizing them wipes and drops both kinds,
/// which is what a `Zeroizing<Tokens>` does when a query is dropped.
#[test]
fn zeroizing_tokens_clears_both_kinds() {
    let mut tokens = tokenize(
        "Mike Ng",
        &MatchOptions {
            short_words: true,
            ..MatchOptions::default()
        },
    );
    assert!(
        !tokens.tokenizer.is_empty() && !tokens.short_words.is_empty(),
        "both kinds are cut before"
    );
    tokens.zeroize();
    assert!(tokens.is_empty(), "no token of either kind is left after");
}

mod given_short_words {
    use super::*;

    /// The tokens of `text` under `length`-grams, downcased, with the
    /// short-word filter on.
    fn cut(text: &str, length: usize) -> Tokens {
        tokenize(
            text,
            &MatchOptions {
                tokenizer: Tokenizer::Ngram { length },
                short_words: true,
                ..MatchOptions::default()
            },
        )
    }

    #[test]
    fn a_two_letter_word_is_one_token_at_the_start_middle_and_end() {
        for (text, words) in [
            ("Ng Mike", vec!["ng"]),
            ("Mike Ng Smith", vec!["ng"]),
            ("Mike Ng", vec!["ng"]),
            ("Ng", vec!["ng"]),
            ("Li Wu Ho", vec!["li", "wu", "ho"]),
        ] {
            assert_eq!(
                cut(text, 3).short_words,
                words,
                "the short words of {text:?}"
            );
        }
    }

    #[test]
    fn the_ngrams_of_the_whole_text_are_cut_as_without_the_option() {
        for text in ["Mike Ng", "Ng", "a b", "", "Nguyen", "Ng, Mike!"] {
            assert_eq!(
                cut(text, 3).tokenizer,
                super::cut(text, Tokenizer::Ngram { length: 3 }, true),
                "the n-grams of {text:?} do not move"
            );
        }
    }

    #[test]
    fn a_one_letter_word_is_no_token() {
        let tokens = cut("J R R Tolkien", 3);
        assert!(
            tokens.short_words.is_empty(),
            "one-letter words are ignored: {:?}",
            tokens.short_words
        );
        assert!(cut("a", 3).is_empty(), "a one-letter text cuts nothing");
    }

    #[test]
    fn a_word_as_long_as_an_ngram_is_no_word_token() {
        let tokens = cut("Ngo Nguyen", 3);
        assert!(
            tokens.short_words.is_empty(),
            "a word of three letters or more is found by its trigrams: {:?}",
            tokens.short_words
        );
    }

    #[test]
    fn a_four_gram_index_takes_two_and_three_letter_words() {
        let tokens = cut("Le Ngo Nguyen x", 4);
        assert_eq!(
            tokens.short_words,
            vec!["le", "ngo"],
            "under 4-grams, words of 2 and 3 characters are short"
        );
    }

    #[test]
    fn words_split_on_the_standard_separators() {
        assert_eq!(
            cut("Ng,Mike;Li:Wu!Ho Yu", 3).short_words,
            vec!["ng", "li", "wu", "ho", "yu"],
            "space, comma, semicolon, colon and exclamation mark end a word"
        );
        assert_eq!(
            cut("ng\tli", 3).short_words,
            Vec::<String>::new(),
            "a tab does not end a word, as it does not for the standard tokenizer"
        );
        assert_eq!(
            cut("ng.", 3).short_words,
            Vec::<String>::new(),
            "a full stop is part of the word, so `ng.` is three characters"
        );
    }

    #[test]
    fn a_word_is_counted_in_characters_not_bytes() {
        // Six bytes of UTF-8 each, two characters.
        assert_eq!(
            cut("\u{674e}\u{660e} \u{e9}\u{e9}", 3).short_words,
            vec!["\u{674e}\u{660e}", "\u{e9}\u{e9}"],
            "two-character words outside ASCII are short"
        );
        assert_eq!(
            tokens(
                "e\u{301}e\u{301}",
                &MatchOptions {
                    short_words: true,
                    ..MatchOptions::default()
                },
                Side::Stored,
            )
            .expect("normalizes")
            .short_words,
            vec!["\u{e9}\u{e9}"],
            "the characters are counted in NFC: `e` and a combining accent are one"
        );
    }

    #[test]
    fn the_word_is_case_folded_as_the_ngrams_are() {
        let folded = cut("NG", 3);
        assert_eq!(folded.short_words, vec!["ng"], "downcased");
        let kept = tokenize(
            "NG",
            &MatchOptions {
                downcase: false,
                short_words: true,
                ..MatchOptions::default()
            },
        );
        assert_eq!(kept.short_words, vec!["NG"], "kept as written");
    }

    #[test]
    fn the_standard_tokenizer_cuts_no_word_token() {
        // `MatchOptions::validate` refuses the pair; tokenizing before
        // the check cuts no second copy of the words.
        let tokens = tokenize(
            "Mike Ng",
            &MatchOptions {
                tokenizer: Tokenizer::Standard,
                short_words: true,
                ..MatchOptions::default()
            },
        );
        assert!(
            tokens.short_words.is_empty(),
            "the standard tokenizer's words are its own tokens: {:?}",
            tokens.short_words
        );
    }

    mod given_random_text {
        use super::*;
        use proptest::prelude::*;

        /// A word of one to six characters, Latin and not, so words
        /// fall either side of every short-word length and length is
        /// counted in characters.
        fn word() -> impl Strategy<Value = String> {
            prop::collection::vec(
                prop::sample::select(vec!['a', 'n', 'g', 'é', 'ü', '李', '明']),
                1..=6,
            )
            .prop_map(|chars| chars.into_iter().collect())
        }

        /// Words and the separators between them: runs of the standard
        /// separators, and empty runs at either end.
        fn text() -> impl Strategy<Value = (Vec<String>, String)> {
            let gap =
                prop::collection::vec(prop::sample::select(STANDARD_SEPARATORS.to_vec()), 1..=2)
                    .prop_map(|gap| gap.into_iter().collect::<String>());
            (
                prop::collection::vec((word(), gap), 0..10),
                prop::sample::select(vec!["", " ", ","]),
            )
                .prop_map(|(words, lead)| {
                    let mut text = lead.to_owned();
                    for (word, gap) in &words {
                        text.push_str(word);
                        text.push_str(gap);
                    }
                    (words.into_iter().map(|(word, _)| word).collect(), text)
                })
        }

        proptest! {
            /// Every word of 2 characters up to the n-gram length is
            /// exactly one word token, in order, and nothing else is.
            #[test]
            fn every_short_word_is_one_token_and_no_other_word_is(
                (words, text) in text(),
                length in 3usize..=5,
            ) {
                let want: Vec<&str> = words
                    .iter()
                    .map(String::as_str)
                    .filter(|word| (2..length).contains(&word.chars().count()))
                    .collect();
                let tokens = cut(&text, length);
                prop_assert_eq!(
                    &tokens.short_words,
                    &want,
                    "the short words of {:?} under {}-grams",
                    text,
                    length
                );
                for word in &tokens.short_words {
                    let chars = word.chars().count();
                    prop_assert!(
                        (2..length).contains(&chars),
                        "{:?} is {} characters, outside 2..{}",
                        word,
                        chars,
                        length
                    );
                }
            }

            /// A query keeps every n-gram of its text. The query keeps
            /// its short words only when it has no n-gram. The same
            /// text, stored, contains every token the query keeps.
            #[test]
            fn a_query_keeps_its_short_words_only_when_it_cuts_no_ngram(
                (_, text) in text(),
                length in 3usize..=5,
            ) {
                let stored = cut(&text, length);
                let query = stored.clone().into_query();
                prop_assert_eq!(
                    &query.tokenizer,
                    &stored.tokenizer,
                    "a query keeps every n-gram of {:?}",
                    text
                );
                if stored.tokenizer.is_empty() {
                    prop_assert_eq!(
                        &query.short_words,
                        &stored.short_words,
                        "{:?} cuts no n-gram, so its short words are its tokens",
                        text
                    );
                } else {
                    prop_assert!(
                        query.short_words.is_empty(),
                        "{:?} cuts an n-gram, so it keeps no short word: {:?}",
                        text,
                        query.short_words
                    );
                }
                prop_assert!(
                    stored.hold(&query),
                    "{:?} stored holds every token its query keeps",
                    text
                );
            }

            /// The n-grams do not depend on the option: it adds word
            /// tokens and moves nothing else.
            #[test]
            fn the_option_adds_word_tokens_and_moves_no_ngram(
                (_, text) in text(),
                length in 3usize..=5,
            ) {
                prop_assert_eq!(
                    cut(&text, length).tokenizer,
                    super::super::cut(&text, Tokenizer::Ngram { length }, true),
                    "the n-grams of {:?}",
                    text
                );
            }
        }
    }

    mod given_a_query {
        use super::*;

        /// The tokens a query of `text` keeps under 3-grams, downcased,
        /// with short words on, as [`tokens`] returns them.
        fn query(text: &str) -> Tokens {
            tokens(
                text,
                &MatchOptions {
                    short_words: true,
                    ..MatchOptions::default()
                },
                Side::Query,
            )
            .expect("normalizes")
        }

        #[test]
        fn a_query_of_one_short_word_is_that_word() {
            let tokens = query("Ng");
            assert_eq!(tokens.short_words, vec!["ng"], "the word, folded");
            assert!(
                tokens.tokenizer.is_empty(),
                "two letters cut no trigram: {:?}",
                tokens.tokenizer
            );
        }

        #[test]
        fn a_query_that_cuts_an_ngram_is_its_ngrams_alone() {
            for text in ["Mike Ng", "ke Ng", "san fr", "Ng Mike", "Li Wu", "Ng "] {
                let tokens = query(text);
                assert!(
                    tokens.short_words.is_empty(),
                    "{text:?} keeps no short word: {:?}",
                    tokens.short_words
                );
                assert_eq!(
                    tokens.tokenizer,
                    cut(text, 3).tokenizer,
                    "{text:?} keeps every trigram it cuts"
                );
            }
        }

        #[test]
        fn a_stored_value_keeps_its_short_words_beside_its_ngrams() {
            let stored = tokens(
                "Mike Ng",
                &MatchOptions {
                    short_words: true,
                    ..MatchOptions::default()
                },
                Side::Stored,
            )
            .expect("normalizes");
            assert_eq!(stored.short_words, vec!["ng"], "the word is stored");
            assert!(
                stored.hold(&query("Mike Ng")) && stored.hold(&query("Ng")),
                "and both queries are held"
            );
            assert!(
                cut("Mike Nguyen", 3).hold(&query("Mike Ng")),
                "\"Mike Nguyen\" holds the trigrams of \"Mike Ng\""
            );
            assert!(
                !cut("Mike Nguyen", 3).hold(&query("Ng")),
                "and not the word ng"
            );
        }
    }

    #[test]
    fn a_row_holds_a_query_kind_by_kind() {
        let row = cut("Mike Ng", 3);
        assert!(row.hold(&cut("Ng", 3)), "the word query is held");
        assert!(row.hold(&cut("Mike Ng", 3)), "the whole query is held");
        assert!(
            !cut("Nguyen", 3).hold(&cut("Ng", 3)),
            "Nguyen has no word ng"
        );
        let as_gram = Tokens {
            tokenizer: vec!["ng".into()],
            short_words: Vec::new(),
        };
        assert!(
            !row.hold(&as_gram),
            "a word token does not stand in for a token of the tokenizer's"
        );
    }
}

mod given_text_to_lowercase {
    use super::*;
    use proptest::prelude::*;

    /// Every character, beside a `Σ` on either side and between a `Σ`
    /// and a letter: each place where it decides which lower case the
    /// `Σ` takes, as a letter or as a mark the search for a word's end
    /// skips.
    fn beside_a_sigma(c: char) -> [String; 7] {
        [
            format!("{c}"),
            format!("{c}Σ"),
            format!("Σ{c}"),
            format!("a{c}Σ"),
            format!("aΣ{c}"),
            format!("aΣ{c}a"),
            format!("{c}Σ{c}"),
        ]
    }

    #[test]
    fn every_character_folds_as_the_standard_library_folds_it() {
        for c in (0..=u32::from(char::MAX)).filter_map(char::from_u32) {
            for text in beside_a_sigma(c) {
                assert_eq!(
                    *lowercase(&text),
                    text.to_lowercase(),
                    "the lower case of {text:?}"
                );
            }
        }
    }

    /// What keeps the second step from growing its buffer: a character
    /// that folding produced takes no more bytes when it is folded
    /// again.
    #[test]
    fn a_folded_character_does_not_lengthen_when_it_is_folded_again() {
        for c in (0..=u32::from(char::MAX)).filter_map(char::from_u32) {
            for folded in c.to_lowercase() {
                assert!(
                    folded_len(folded) <= folded.len_utf8(),
                    "{folded:?}, from {c:?}, lengthens"
                );
            }
        }
    }

    /// The first step's buffer is sized by `folded_len`; a `Σ` is left
    /// in it unfolded, so it must be as long as its lower case.
    #[test]
    fn the_length_counted_for_a_character_is_the_length_it_is_written_at() {
        assert_eq!(folded_len(SIGMA), SIGMA.len_utf8());
        assert_eq!(folded_len('İ'), 3, "longer than the two bytes of İ");
        assert_eq!(folded_len('A'), 1);
        assert_eq!(folded_len('\u{212A}'), 1, "the Kelvin sign folds to k");
    }

    #[test]
    fn a_sigma_folds_by_its_place_in_the_word() {
        for (text, folded) in [
            ("ΟΔΟΣ", "οδος"),
            ("ΟΔΟΣ ΣΟΦΙΑ", "οδος σοφια"),
            ("Σ", "σ"),
            ("İΣ", "i\u{307}ς"),
            ("ΑΣ'", "ας'"),
            ("ΑΣ'Α", "ασ'α"),
        ] {
            assert_eq!(*lowercase(text), folded, "the lower case of {text:?}");
        }
    }

    proptest! {
        /// Text of letters that lengthen, shorten and keep their length
        /// when folded, `Σ` in every place in a word, and the marks the
        /// search for a word's end skips.
        #[test]
        fn any_text_folds_as_the_standard_library_folds_it(
            text in prop::collection::vec(
                prop::sample::select(vec![
                    'Σ', 'σ', 'ς', 'İ', 'I', 'i', 'Ⱥ', 'ß', 'ẞ', '\u{212A}', 'A', 'é', 'É',
                    '李', '\'', '.', ':', '\u{307}', '\u{301}', '\u{2bc}', ' ', '-', '1',
                    '\u{1c5}',
                ]),
                0..24,
            )
            .prop_map(|chars| chars.into_iter().collect::<String>()),
        ) {
            prop_assert_eq!(&*lowercase(&text), &text.to_lowercase());
        }
    }
}
