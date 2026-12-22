//! The engine pieces that the targets and the data plans are composed of:
//! indexes as types (`Index`, `Indexes`, `indexed`, `Encrypted<Terms>`),
//! `passthrough`, and running a description held in a variable (`run`,
//! `run_decryption`).
//!
//! The load-bearing claim is byte identity: `indexed` is the hand
//! composition `ciphertext().accepting().zip(..)` and what the derive emits,
//! composed once — same terms, a ciphertext either opens — so a field
//! written one way is found and opened the other.

mod common;

use std::sync::atomic::Ordering;

use common::{counting_cipher, stack_cipher};
use stack_encrypt::context::{AeadContext, CallerContext};
use stack_encrypt::index::{
    DefaultMatch, EqualityTerm, MatchConfig, MatchOptions, MatchTerms, OpeTerm, OreTerm, Tokenizer,
};
use stack_encrypt::target::{
    ciphertext, equality, indexed, matching, ope, ore, passthrough, Borrowed, DecryptSource,
    Decryption, EncryptTarget, Encrypted, Encryption, Equality, Index, IndexSpec, Indexes, Match,
    Ope, Ore, Owned,
};
use stack_encrypt::{nonempty, DecryptFrom, EncryptInto, Error, StackCipherText};
use stack_kms::{FakeDataKeySource, IdentifiedBy};
use vitaminc_protected::{Controlled, Protected};

fn caller() -> CallerContext {
    CallerContext::from(nonempty!("users/email"))
}

/// A `Vec` of indexes is an index set sized at run time: its specs are the
/// indexes' in order, its terms a `Vec` in the same order, byte for byte the
/// tuple's; and an empty one is refused when it runs, before any key
/// request, since a field declared indexed derives at least one term.
/// `IndexSpec` implements `Index<u32>` only with the `dynamic` feature, so this
/// test is gated on it; the no-default-features build has no `Vec` index set
/// to exercise.
#[cfg(feature = "dynamic")]
#[tokio::test]
async fn a_vec_of_indexes_is_an_index_set_in_order_and_never_empty() {
    use stack_encrypt::dynamic::frame::OwnedFrame;

    let (cipher, generates, _) = counting_cipher().await;
    let keyset = cipher.default_keyset();

    let list: Vec<IndexSpec> = vec![IndexSpec::Ore, IndexSpec::Equality];
    assert_eq!(
        Indexes::<OwnedFrame>::specs(&list),
        [IndexSpec::Ore, IndexSpec::Equality],
        "the specs are the indexes', in the order given"
    );
    assert_eq!(
        Indexes::<OwnedFrame>::specs(&vec![IndexSpec::Equality]),
        [IndexSpec::Equality]
    );
    assert_eq!(
        Indexes::<u32>::specs(&vec![Equality, Equality]),
        [IndexSpec::Equality, IndexSpec::Equality],
        "a repeated index is reported twice; a plan refuses it, a set does not"
    );

    let terms: Vec<stack_encrypt::dynamic::TermBytes> = keyset
        .run(
            Indexes::<OwnedFrame>::operations::<_, Borrowed>(&list),
            &OwnedFrame::of(34u32).unwrap(),
            caller(),
        )
        .await
        .unwrap();
    let (ore, eq): (OreTerm<u32>, EqualityTerm) = keyset
        .run(
            Indexes::<u32>::operations::<_, Borrowed>(&(Ore, Equality)),
            &34u32,
            caller(),
        )
        .await
        .unwrap();
    assert_eq!(terms.len(), 2);
    assert_eq!(
        terms[0].as_bytes(),
        ore.as_bytes(),
        "the first term is the first index's"
    );
    assert_eq!(
        terms[1].as_bytes(),
        eq.as_bytes(),
        "the second the second's"
    );

    let none: Vec<Equality> = Vec::new();
    let refused: Result<Vec<EqualityTerm>, _> = keyset
        .run(
            Indexes::<u32>::operations::<_, Borrowed>(&none),
            &34u32,
            caller(),
        )
        .await;
    assert!(
        matches!(
            refused,
            Err(Error::Plan(stack_encrypt::PlanError::EmptyIndexes))
        ),
        "{refused:?}"
    );
    assert_eq!(
        generates.load(Ordering::SeqCst),
        0,
        "no key request either way"
    );
}
fn aead() -> AeadContext {
    AeadContext::from(nonempty!("users/email"))
}

/// What the derive emits today for a field with equality and ORE beside its
/// ciphertext: the struct `indexed::<String>((Equality, Ore))` replaces.
#[derive(EncryptTarget, DecryptSource)]
#[stash(plaintext = String)]
struct DerivedEmail {
    c: StackCipherText,
    hm: EqualityTerm,
    ob: OreTerm<String>,
}

mod given_equality_and_ore_over_a_string {
    use super::*;

    #[tokio::test]
    async fn indexed_derives_the_terms_the_hand_composition_and_the_derive_derive() {
        let cipher = stack_cipher().await;
        let keyset = cipher.default_keyset();
        let email = "bob@example.com".to_string();

        let out: Encrypted<(EqualityTerm, OreTerm<String>)> = keyset
            .run(
                indexed::<String, _, Borrowed, _>((Equality, Ore)),
                &email,
                caller(),
            )
            .await
            .expect("indexed");

        let hand = ciphertext::<String, _, Borrowed>()
            .accepting::<CallerContext>()
            .zip(equality::<String, _, Borrowed>())
            .zip(ore::<String, _, Borrowed>());
        let ((hand_c, hand_eq), hand_ore) = keyset.run(hand, &email, caller()).await.expect("hand");

        let derived: DerivedEmail = email
            .clone()
            .encrypt_into_with_context(&keyset, caller())
            .await
            .expect("derived");

        let (eq, ore) = out.terms;
        assert_eq!(eq, hand_eq, "equality term matches the hand composition");
        assert_eq!(ore, hand_ore, "ORE term matches the hand composition");
        assert_eq!(eq, derived.hm, "equality term matches the derive");
        assert_eq!(ore, derived.ob, "ORE term matches the derive");

        // A ciphertext is sealed under a fresh data key, so two seals are
        // never byte-equal; what must agree is that each opens under the
        // same context to the same value, by the other path's reader.
        let as_derived = DerivedEmail {
            c: out.ciphertext,
            hm: eq,
            ob: ore,
        };
        let opened: String = String::decrypt_from_with_context(as_derived, &cipher, caller())
            .await
            .expect("the derive's reader opens indexed's ciphertext");
        assert_eq!(opened, email);
        let opened: String = String::decrypt_from_with_context(
            Encrypted {
                ciphertext: derived.c,
                terms: (),
            },
            &cipher,
            aead(),
        )
        .await
        .expect("Encrypted's reader opens the derive's ciphertext");
        assert_eq!(opened, email);
        let opened: String = String::decrypt_from_with_context(hand_c, &keyset, aead())
            .await
            .expect("the hand composition's ciphertext opens");
        assert_eq!(opened, email);
    }

    #[tokio::test]
    async fn owned_mode_derives_the_same_terms_and_seals_from_one_key_request() {
        let (cipher, generates, _) = counting_cipher().await;
        let keyset = cipher.default_keyset();
        let email = "bob@example.com".to_string();

        let owned = keyset
            .run(
                indexed::<String, _, Owned, _>((Equality, Ore)),
                email.clone(),
                caller(),
            )
            .await
            .expect("owned");
        assert_eq!(generates.load(Ordering::SeqCst), 1, "one batched request");
        let borrowed = keyset
            .run(
                indexed::<String, _, Borrowed, _>((Equality, Ore)),
                &email,
                caller(),
            )
            .await
            .expect("borrowed");

        assert_eq!(
            owned.terms, borrowed.terms,
            "the mode does not change a term"
        );
        let opened: String = String::decrypt_from_with_context(owned, &cipher, aead())
            .await
            .expect("open");
        assert_eq!(opened, email);
    }
}

mod given_a_set_of_indexes {
    use super::*;

    /// A configuration other than the default, so a spec that dropped the
    /// options, or a term derived under the default ones, would show.
    struct Words;
    impl MatchConfig for Words {
        fn options() -> MatchOptions {
            MatchOptions {
                tokenizer: Tokenizer::Standard,
                downcase: false,
                short_words: false,
                k: 4,
                m: 512,
            }
        }
    }

    #[test]
    fn specs_list_each_index_in_order_with_its_parameters() {
        assert_eq!(
            <Equality as Indexes<u32>>::specs(&Equality),
            [IndexSpec::Equality]
        );
        assert_eq!(<Ore as Indexes<u32>>::specs(&Ore), [IndexSpec::Ore]);
        assert_eq!(<Ope as Indexes<u32>>::specs(&Ope), [IndexSpec::Ope]);
        assert_eq!(
            <Match as Indexes<String>>::specs(&Match),
            [IndexSpec::Match(MatchOptions::default())]
        );
        assert_eq!(
            <Match<Words> as Indexes<String>>::specs(&Match::<Words>::new()),
            [IndexSpec::Match(Words::options())],
            "a match index lowers its own configuration"
        );
        assert_eq!(
            <(Ore, Equality) as Indexes<u32>>::specs(&(Ore, Equality)),
            [IndexSpec::Ore, IndexSpec::Equality]
        );
        assert_eq!(
            <(Ope, Ore, Equality) as Indexes<u32>>::specs(&(Ope, Ore, Equality)),
            [IndexSpec::Ope, IndexSpec::Ore, IndexSpec::Equality]
        );
        assert_eq!(
            <(Match<Words>, Ope, Ore, Equality) as Indexes<String>>::specs(&(
                Match::<Words>::new(),
                Ope,
                Ore,
                Equality
            )),
            [
                IndexSpec::Match(Words::options()),
                IndexSpec::Ope,
                IndexSpec::Ore,
                IndexSpec::Equality
            ]
        );
    }

    #[test]
    fn a_match_index_debugs_by_name_whatever_its_configuration() {
        assert_eq!(format!("{:?}", Match), "Match");
        assert_eq!(format!("{:?}", Match::<Words>::new()), "Match");
        let copied = Match::<Words>::new();
        let again = copied;
        assert_eq!(
            <Match<Words> as Index<String>>::spec(&copied),
            <Match<Words> as Index<String>>::spec(&again),
            "a match index is a plain value: copying it keeps its configuration"
        );
    }

    #[test]
    fn a_spec_is_keyed_and_displayed_as_the_record_format_spells_it() {
        for (spec, key) in [
            (IndexSpec::Equality, "eq"),
            (IndexSpec::Match(MatchOptions::default()), "match"),
            (IndexSpec::Ore, "ore"),
            (IndexSpec::Ope, "ope"),
        ] {
            assert_eq!(spec.output_key(), key);
            assert_eq!(spec.to_string(), key);
        }
    }

    /// Each index's term is the standalone operation's, in the order the
    /// indexes were named, for every tuple size.
    #[tokio::test]
    async fn every_tuple_yields_the_standalone_terms_in_order() {
        let cipher = stack_cipher().await;
        let keyset = cipher.default_keyset();
        let text = "Alice Smith".to_string();

        let eq: EqualityTerm = keyset
            .run(equality::<String, _, Borrowed>(), &text, caller())
            .await
            .unwrap();
        let ore_t: OreTerm<String> = keyset
            .run(ore::<String, _, Borrowed>(), &text, caller())
            .await
            .unwrap();
        let ope_t: OpeTerm<String> = keyset
            .run(ope::<String, _, Borrowed>(), &text, caller())
            .await
            .unwrap();
        let words: MatchTerms<Words> = keyset
            .run(matching::<String, _, Borrowed, Words>(), &text, caller())
            .await
            .unwrap();
        let default_match: MatchTerms<DefaultMatch> = keyset
            .run(
                matching::<String, _, Borrowed, DefaultMatch>(),
                &text,
                caller(),
            )
            .await
            .unwrap();
        assert_ne!(
            words.positions(),
            default_match.positions(),
            "the two configurations derive different terms, so the test can tell them apart"
        );

        let one = keyset
            .run(indexed::<String, _, Borrowed, _>(Ope), &text, caller())
            .await
            .unwrap();
        assert_eq!(one.terms, ope_t, "one index's terms are its term");

        let one = keyset
            .run(
                indexed::<String, _, Borrowed, _>(Match::<Words>::new()),
                &text,
                caller(),
            )
            .await
            .unwrap();
        assert_eq!(
            one.terms, words,
            "a match index derives under its own configuration"
        );

        let two = keyset
            .run(
                indexed::<String, _, Borrowed, _>((Ore, Equality)),
                &text,
                caller(),
            )
            .await
            .unwrap();
        assert_eq!(two.terms, (ore_t.clone(), eq.clone()));

        let three = keyset
            .run(
                indexed::<String, _, Borrowed, _>((Ope, Equality, Ore)),
                &text,
                caller(),
            )
            .await
            .unwrap();
        assert_eq!(three.terms, (ope_t.clone(), eq.clone(), ore_t.clone()));

        let four = keyset
            .run(
                indexed::<String, _, Borrowed, _>((Match::<Words>::new(), Ore, Ope, Equality)),
                &text,
                caller(),
            )
            .await
            .unwrap();
        let (m, o, p, e) = four.terms;
        assert_eq!((m, o, p, e), (words, ore_t, ope_t, eq));
        let opened: String = String::decrypt_from_with_context(four.ciphertext, &cipher, aead())
            .await
            .unwrap();
        assert_eq!(opened, text);
    }

    /// The query side: one index, picked by type, its term alone.
    #[tokio::test]
    async fn select_picks_each_index_and_its_operation_is_the_term_alone() {
        let cipher = stack_cipher().await;
        let keyset = cipher.default_keyset();
        let age = 34u32;
        let indexes = (Equality, Ore, Ope);
        let stored = keyset
            .run(indexed::<u32, _, Borrowed, _>(indexes), &age, caller())
            .await
            .unwrap();
        let (eq, ore_t, ope_t) = stored.terms;

        let q: EqualityTerm = keyset
            .run(
                Index::<u32>::operation::<_, Borrowed>(Indexes::<u32>::select::<Equality, _>(
                    &indexes,
                )),
                &age,
                caller(),
            )
            .await
            .unwrap();
        assert_eq!(q, eq, "position 0");
        let q: OreTerm<u32> = keyset
            .run(
                Index::<u32>::operation::<_, Borrowed>(Indexes::<u32>::select::<Ore, _>(&indexes)),
                &age,
                caller(),
            )
            .await
            .unwrap();
        assert_eq!(q, ore_t, "position 1");
        let q: OpeTerm<u32> = keyset
            .run(
                Index::<u32>::operation::<_, Borrowed>(Indexes::<u32>::select::<Ope, _>(&indexes)),
                &age,
                caller(),
            )
            .await
            .unwrap();
        assert_eq!(q, ope_t, "position 2");

        let four = (Equality, Ore, Ope, Match);
        assert_eq!(
            Index::<String>::spec(Indexes::<String>::select::<Match, _>(&four)),
            IndexSpec::Match(MatchOptions::default()),
            "position 3"
        );
        assert_eq!(
            Index::<u32>::spec(<Ore as Indexes<u32>>::select::<Ore, _>(&Ore)),
            IndexSpec::Ore,
            "one index selects itself"
        );
        assert_eq!(
            Index::<u32>::spec(<(Ope, Ore) as Indexes<u32>>::select::<Ope, _>(&(Ope, Ore))),
            IndexSpec::Ope,
            "a pair's first"
        );
        assert_eq!(
            Index::<u32>::spec(<(Ope, Ore) as Indexes<u32>>::select::<Ore, _>(&(Ope, Ore))),
            IndexSpec::Ore,
            "a pair's second"
        );
    }

    /// The query side needs no copy: a term over an owned plaintext that is
    /// not `Clone` runs from the selected index alone.
    #[tokio::test]
    async fn a_selected_index_runs_over_an_owned_plaintext_without_clone() {
        let cipher = stack_cipher().await;
        let keyset = cipher.default_keyset();
        let q: EqualityTerm = keyset
            .run(
                Index::<Protected<String>>::operation::<_, Owned>(&Equality),
                Protected::new("bob".to_string()),
                caller(),
            )
            .await
            .unwrap();
        let typed: EqualityTerm = keyset
            .run(
                equality::<String, _, Borrowed>(),
                &"bob".to_string(),
                caller(),
            )
            .await
            .unwrap();
        assert_eq!(q, typed);
    }
}

/// A set of indexes derives a query's terms through each index's own
/// `query_operation` (`Indexes::query_operations`). A match index's term is
/// the filter of the tokens the query keeps. Every other index's term is the
/// one it stores. The same holds for one index, a tuple, and a `Vec`.
mod given_a_set_holding_a_match_index_with_short_words {
    use super::*;

    /// 3-grams with short-word tokens. So a query with an n-gram derives a
    /// filter other than the one the same text stores.
    struct ShortWords;
    impl MatchConfig for ShortWords {
        fn options() -> MatchOptions {
            MatchOptions {
                short_words: true,
                ..MatchOptions::default()
            }
        }
    }

    /// The text. The query has n-grams, so it keeps its 3-grams alone and
    /// drops the short word "Ng". A stored value contains the word too.
    const TEXT: &str = "Mike Ng";

    /// A keyset over the fake key source, and the stored and query filters
    /// the match index derives for [`TEXT`] alone.
    async fn scenario() -> (
        stack_encrypt::StackCipher<FakeDataKeySource>,
        MatchTerms<ShortWords>,
        MatchTerms<ShortWords>,
    ) {
        let cipher = stack_cipher().await;
        let keyset = cipher.default_keyset();
        let index = Match::<ShortWords>::new();
        let text = TEXT.to_owned();
        let stored = keyset
            .run(
                Index::<String>::operation::<_, Borrowed>(&index),
                &text,
                caller(),
            )
            .await
            .unwrap();
        let queried = keyset
            .run(
                Index::<String>::query_operation::<_, Borrowed>(&index),
                &text,
                caller(),
            )
            .await
            .unwrap();
        assertions::differ(&stored, &queried);
        (cipher, stored, queried)
    }

    #[tokio::test]
    async fn one_index_derives_its_query_filter() {
        let (cipher, stored, queried) = scenario().await;
        let keyset = cipher.default_keyset();
        let index = Match::<ShortWords>::new();
        let text = TEXT.to_owned();
        let query: MatchTerms<ShortWords> = keyset
            .run(
                Indexes::<String>::query_operations::<_, Borrowed>(&index),
                &text,
                caller(),
            )
            .await
            .unwrap();
        assertions::same_filter("one index's query", &query, &queried);
        let store: MatchTerms<ShortWords> = keyset
            .run(
                Indexes::<String>::operations::<_, Borrowed>(&index),
                &text,
                caller(),
            )
            .await
            .unwrap();
        assertions::same_filter("one index's stored terms", &store, &stored);
    }

    #[tokio::test]
    async fn a_tuple_derives_the_query_filter_beside_the_stored_equality_term() {
        let (cipher, stored, queried) = scenario().await;
        let keyset = cipher.default_keyset();
        let indexes = (Equality, Match::<ShortWords>::new());
        let text = TEXT.to_owned();
        let (query_eq, query_match): (EqualityTerm, MatchTerms<ShortWords>) = keyset
            .run(
                Indexes::<String>::query_operations::<_, Borrowed>(&indexes),
                &text,
                caller(),
            )
            .await
            .unwrap();
        let (stored_eq, stored_match): (EqualityTerm, MatchTerms<ShortWords>) = keyset
            .run(
                Indexes::<String>::operations::<_, Borrowed>(&indexes),
                &text,
                caller(),
            )
            .await
            .unwrap();
        assertions::same_filter("the tuple's query", &query_match, &queried);
        assertions::same_filter("the tuple's stored terms", &stored_match, &stored);
        assert_eq!(
            query_eq, stored_eq,
            "the equality index sends the term it stores"
        );
    }

    #[tokio::test]
    async fn a_vec_derives_each_query_filter_in_order() {
        let (cipher, stored, queried) = scenario().await;
        let keyset = cipher.default_keyset();
        let indexes = vec![Match::<ShortWords>::new(), Match::<ShortWords>::new()];
        let text = TEXT.to_owned();
        let query: Vec<MatchTerms<ShortWords>> = keyset
            .run(
                Indexes::<String>::query_operations::<_, Borrowed>(&indexes),
                &text,
                caller(),
            )
            .await
            .unwrap();
        assert_eq!(query.len(), 2, "one query term per index");
        for term in &query {
            assertions::same_filter("the vec's query", term, &queried);
        }
        let store: Vec<MatchTerms<ShortWords>> = keyset
            .run(
                Indexes::<String>::operations::<_, Borrowed>(&indexes),
                &text,
                caller(),
            )
            .await
            .unwrap();
        assert_eq!(store.len(), 2, "one stored term per index");
        for term in &store {
            assertions::same_filter("the vec's stored terms", term, &stored);
        }
    }

    #[tokio::test]
    async fn an_empty_vec_is_refused_before_any_key_request() {
        let (cipher, generates, _) = counting_cipher().await;
        let keyset = cipher.default_keyset();
        let none: Vec<Match<ShortWords>> = Vec::new();
        let refused: Result<Vec<MatchTerms<ShortWords>>, _> = keyset
            .run(
                Indexes::<String>::query_operations::<_, Borrowed>(&none),
                &TEXT.to_owned(),
                caller(),
            )
            .await;
        assert!(
            matches!(
                refused,
                Err(Error::Plan(stack_encrypt::PlanError::EmptyIndexes))
            ),
            "an empty set derives no query: {refused:?}"
        );
        assert_eq!(
            generates.load(Ordering::SeqCst),
            0,
            "no key request for an empty set"
        );
    }

    mod assertions {
        use super::*;

        /// The stored and query filters of one text differ. So this shows a
        /// set that derived the stored filter for a query.
        pub(super) fn differ(stored: &MatchTerms<ShortWords>, queried: &MatchTerms<ShortWords>) {
            assert_ne!(
                stored.positions(),
                queried.positions(),
                "{TEXT:?}: a stored value holds the word token, a query its 3-grams alone"
            );
        }

        /// Two filters set the same positions.
        pub(super) fn same_filter(
            what: &str,
            actual: &MatchTerms<ShortWords>,
            expected: &MatchTerms<ShortWords>,
        ) {
            assert_eq!(
                actual.positions(),
                expected.positions(),
                "{what}: the filter the match index derives on its own"
            );
        }
    }
}

/// An empty `Vec` of indexes handed a plaintext by value. The refusal is the
/// operation that releases the plaintext, so the refusal wipes it, for a
/// stored value and for a query alike.
mod given_an_owned_plaintext_and_an_empty_vec_of_indexes {
    use super::*;
    use std::sync::atomic::AtomicUsize;
    use std::sync::Arc;
    use zeroize::Zeroize;

    /// Text that counts the times it is wiped.
    struct Counted {
        text: String,
        wipes: Arc<AtomicUsize>,
    }
    impl AsRef<str> for Counted {
        fn as_ref(&self) -> &str {
            &self.text
        }
    }
    impl Zeroize for Counted {
        fn zeroize(&mut self) {
            self.text.zeroize();
            let _ = self.wipes.fetch_add(1, Ordering::SeqCst);
        }
    }

    /// The text, its wipe counter, and an empty set of match indexes.
    fn scenario() -> (Counted, Arc<AtomicUsize>, Vec<Match>) {
        let wipes = Arc::new(AtomicUsize::new(0));
        let text = Counted {
            text: "Mike Ng".to_owned(),
            wipes: wipes.clone(),
        };
        (text, wipes, Vec::new())
    }

    #[tokio::test]
    async fn the_stored_terms_refusal_wipes_the_value() {
        let cipher = stack_cipher().await;
        let keyset = cipher.default_keyset();
        let (text, wipes, none) = scenario();
        let refused: Result<Vec<MatchTerms>, _> = keyset
            .run(
                Indexes::<Counted>::operations::<_, Owned>(&none),
                text,
                caller(),
            )
            .await;
        assertions::refused_and_wiped(&refused, &wipes);
    }

    #[tokio::test]
    async fn the_query_terms_refusal_wipes_the_value() {
        let cipher = stack_cipher().await;
        let keyset = cipher.default_keyset();
        let (text, wipes, none) = scenario();
        let refused: Result<Vec<MatchTerms>, _> = keyset
            .run(
                Indexes::<Counted>::query_operations::<_, Owned>(&none),
                text,
                caller(),
            )
            .await;
        assertions::refused_and_wiped(&refused, &wipes);
    }

    mod assertions {
        use super::*;

        /// Refused as an empty set, with the value wiped exactly once.
        pub(super) fn refused_and_wiped(
            refused: &Result<Vec<MatchTerms>, Error>,
            wipes: &AtomicUsize,
        ) {
            assert!(
                matches!(
                    refused,
                    Err(Error::Plan(stack_encrypt::PlanError::EmptyIndexes))
                ),
                "an empty set derives nothing: {refused:?}"
            );
            assert_eq!(
                wipes.load(Ordering::SeqCst),
                1,
                "the refusal wipes the owned value once"
            );
        }
    }
}

mod given_a_passthrough {
    use super::*;

    /// A value that is moved, never copied.
    struct Unclonable(Protected<String>);

    #[tokio::test]
    async fn borrowed_hands_back_a_copy_with_no_key_request_whatever_the_context() {
        let (cipher, generates, retrieves) = counting_cipher().await;
        let keyset = cipher.default_keyset();
        let id = "row-7".to_string();
        // `()` is a context no operation can run under, so a passthrough
        // that consulted its context could not run here at all.
        let out: String = keyset
            .run(passthrough::<String, _, Borrowed, ()>(), &id, ())
            .await
            .expect("passthrough");
        assert_eq!(out, id);
        assert_eq!(generates.load(Ordering::SeqCst), 0, "nothing is sealed");
        assert_eq!(retrieves.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn owned_moves_the_value_through_without_clone() {
        let cipher = stack_cipher().await;
        let keyset = cipher.default_keyset();
        let out = keyset
            .run(
                passthrough::<Unclonable, _, Owned, CallerContext>(),
                Unclonable(Protected::new("row-7".to_string())),
                caller(),
            )
            .await
            .expect("passthrough");
        assert_eq!(out.0.risky_ref(), "row-7");
    }

    /// Beside a sealed field it rides in the same run, which seals only the
    /// ciphertext: one key request, and the carried value is the source.
    #[tokio::test]
    async fn beside_a_sealed_field_it_is_carried_unsealed() {
        let (cipher, generates, _) = counting_cipher().await;
        let keyset = cipher.default_keyset();
        let value = "carried".to_string();
        let both: Encryption<'_, String, (StackCipherText, String), _, AeadContext> =
            ciphertext::<String, _, Borrowed>().zip(passthrough::<String, _, Borrowed, _>());
        let (sealed, carried) = keyset.run(both, &value, aead()).await.expect("run");
        assert_eq!(carried, value);
        assert_eq!(
            generates.load(Ordering::SeqCst),
            1,
            "one batch, for the ciphertext"
        );
        let opened: String = String::decrypt_from_with_context(sealed, &keyset, aead())
            .await
            .expect("open");
        assert_eq!(opened, value);
    }
}

mod given_a_decryption_held_in_a_variable {
    use super::*;

    #[tokio::test]
    async fn run_decryption_opens_it_through_a_keyset_or_the_client() {
        let cipher = stack_cipher().await;
        let keyset = cipher.default_keyset();
        let sealed: StackCipherText = "secret"
            .to_string()
            .encrypt_into_with_context(&keyset, aead())
            .await
            .unwrap();
        let again: StackCipherText = "secret"
            .to_string()
            .encrypt_into_with_context(&keyset, aead())
            .await
            .unwrap();

        let opening: Decryption<String, FakeDataKeySource> =
            stack_encrypt::target::open(sealed, aead());
        assert_eq!(keyset.run_decryption(opening).await.unwrap(), "secret");
        let opening: Decryption<String, FakeDataKeySource> =
            stack_encrypt::target::open(again, aead());
        assert_eq!(cipher.run_decryption(opening).await.unwrap(), "secret");
    }

    #[tokio::test]
    async fn a_keyset_refuses_another_keysets_leaf_and_the_client_opens_it() {
        let cipher = stack_cipher().await;
        let acme = cipher.keyset(IdentifiedBy::Name("acme".to_string().into()));
        let globex = cipher.keyset(IdentifiedBy::Name("globex".to_string().into()));
        let sealed: StackCipherText = "secret"
            .to_string()
            .encrypt_into_with_context(&acme, aead())
            .await
            .unwrap();
        let again: StackCipherText = "secret"
            .to_string()
            .encrypt_into_with_context(&acme, aead())
            .await
            .unwrap();

        let result = globex
            .run_decryption(stack_encrypt::target::open::<String, _>(sealed, aead()))
            .await;
        assert!(
            matches!(result, Err(Error::ForeignKeyset { .. })),
            "{result:?}"
        );
        let opened = cipher
            .run_decryption(stack_encrypt::target::open::<String, _>(again, aead()))
            .await
            .unwrap();
        assert_eq!(opened, "secret");
    }
}

mod given_encrypted_terms_as_a_target {
    use super::*;
    use stack_encrypt::target::TermSet;

    /// A configuration other than the default, so a target that derived its
    /// match terms under the default one would show.
    struct Words;
    impl MatchConfig for Words {
        fn options() -> MatchOptions {
            MatchOptions {
                tokenizer: Tokenizer::Standard,
                downcase: false,
                short_words: false,
                k: 4,
                m: 512,
            }
        }
    }

    /// The typed spelling, `Encrypted<Terms>` as a target, beside the data
    /// spelling, `indexed(indexes)`: the same terms, and each ciphertext
    /// opens through the other's reader.
    async fn same_bytes<S, Terms, X>(value: S, indexes: X)
    where
        S: stack_encrypt::Encrypt
            + stack_encrypt::EncryptRef
            + stack_encrypt::Decrypt
            + zeroize::Zeroize
            + Send
            + Clone
            + PartialEq
            + std::fmt::Debug
            + 'static,
        Terms: TermSet<S> + PartialEq + std::fmt::Debug,
        X: Indexes<S, Terms = Terms>,
    {
        let cipher = stack_cipher().await;
        let keyset = cipher.default_keyset();

        let typed: Encrypted<Terms> = value
            .clone()
            .encrypt_into_with_context(&keyset, caller())
            .await
            .expect("typed");
        let data = keyset
            .run(indexed::<S, _, Borrowed, _>(indexes), &value, caller())
            .await
            .expect("data");
        assert_eq!(
            typed.terms, data.terms,
            "the typed and data spellings agree"
        );

        let opened: S = S::decrypt_from_with_context(
            Encrypted {
                ciphertext: typed.ciphertext,
                terms: (),
            },
            &cipher,
            aead(),
        )
        .await
        .expect("the typed ciphertext opens");
        assert_eq!(opened, value);
        let opened: S = S::decrypt_from_with_context(data, &cipher, aead())
            .await
            .expect("data opens");
        assert_eq!(opened, value);
    }

    #[tokio::test]
    async fn every_term_alone_lowers_to_its_index() {
        same_bytes::<u32, EqualityTerm, _>(7, Equality).await;
        same_bytes::<String, MatchTerms, _>("hello world".into(), Match).await;
        same_bytes::<String, MatchTerms<Words>, _>("Hello World".into(), Match::<Words>::new())
            .await;
        same_bytes::<u32, OreTerm<u32>, _>(7, Ore).await;
        same_bytes::<u32, OpeTerm<u32>, _>(7, Ope).await;
    }

    /// A set holds at most one index for each operator, so the largest set
    /// over text is three: equality, match and one order index. A set that
    /// names an index twice, or two order indexes, is refused
    /// (`combinators.rs`).
    #[tokio::test]
    async fn a_tuple_of_terms_lowers_to_the_tuple_of_their_indexes_in_order() {
        same_bytes::<u32, (EqualityTerm, OreTerm<u32>), _>(7, (Equality, Ore)).await;
        same_bytes::<u32, (OreTerm<u32>, EqualityTerm), _>(7, (Ore, Equality)).await;
        same_bytes::<u32, (OpeTerm<u32>, EqualityTerm), _>(7, (Ope, Equality)).await;
        same_bytes::<String, (MatchTerms<Words>, OpeTerm<String>, EqualityTerm), _>(
            "Hello World".into(),
            (Match::<Words>::new(), Ope, Equality),
        )
        .await;
        same_bytes::<String, (EqualityTerm, MatchTerms, OreTerm<String>), _>(
            "Hello World".into(),
            (Equality, Match, Ore),
        )
        .await;
    }

    #[tokio::test]
    async fn the_typed_spelling_is_the_hand_composition() {
        let cipher = stack_cipher().await;
        let keyset = cipher.default_keyset();
        let email = "bob@example.com".to_string();

        let typed: Encrypted<(EqualityTerm, MatchTerms)> = email
            .clone()
            .encrypt_into_with_context(&keyset, caller())
            .await
            .expect("typed");
        let hand = ciphertext::<String, _, Borrowed>()
            .accepting::<CallerContext>()
            .zip(equality::<String, _, Borrowed>())
            .zip(matching::<String, _, Borrowed, DefaultMatch>());
        let ((hand_c, hand_eq), hand_match) =
            keyset.run(hand, &email, caller()).await.expect("hand");
        assert_eq!(typed.terms, (hand_eq, hand_match));
        let opened: String = String::decrypt_from_with_context(hand_c, &keyset, aead())
            .await
            .expect("hand opens");
        assert_eq!(opened, email);
        let opened: String = String::decrypt_from_with_context(typed, &cipher, aead())
            .await
            .expect("typed opens");
        assert_eq!(opened, email);
    }

    #[test]
    fn the_terms_name_their_indexes() {
        assert_eq!(
            Indexes::<String>::specs(
                &<(MatchTerms<Words>, OpeTerm<String>, EqualityTerm) as TermSet<String>>::INDEXES
            ),
            [
                IndexSpec::Match(Words::options()),
                IndexSpec::Ope,
                IndexSpec::Equality
            ]
        );
    }
}

/// A boolean has no equality term, on the typed path as on the dynamic one
/// (`dynamic::admits`): refused when the term is derived, before any key
/// is minted. (It has no order term either, which is a compile error:
/// `bool` is not `Orderable`, so `OreTerm<bool>`, `OpeTerm<bool>` and
/// `indexed::<bool, _, _, _>(Ore)` do not build.)
#[tokio::test]
async fn a_boolean_has_no_equality_term() {
    use stack_encrypt::index::TermError;

    let (cipher, generates, _) = counting_cipher().await;
    let keyset = cipher.default_keyset();
    let equality_term: Result<EqualityTerm, _> = true
        .encrypt_into_with_context(&keyset, nonempty!("users/flag"))
        .await;
    assert!(matches!(
        equality_term,
        Err(Error::Term(TermError::NoEqualityTerm))
    ));
    assert_eq!(
        generates.load(Ordering::SeqCst),
        0,
        "refused before any key"
    );
}
