//! The match index of a declaration: `ciphertext().index(matching())`.
//!
//! | Declaration | Its outputs | The context of the terms |
//! |---|---|---|
//! | `ciphertext().index(matching()).path(users).path(name)` | `c`, then `match` | `(users, name)` |
//! | The same with `equality()` and `ore::<String>()` before `matching()` | `c`, `eq`, `ore`, then `match` | `(users, name)` for each term |
//! | `matching().path(users).path(name)`, a term alone | `match` | `(users, name)` |
//! | `.query::<op::Matches>()` of a declaration with the match index | `match` | The context of the terms of the declaration |
//! | The same, when the path and a partition are labels | `path`, then `tenant_id`, then `match` | The context of the terms of the declaration |
//!
//! `matching().under::<C>()` stores and queries as `matching()` with the
//! options of `C` set by its methods. Its terms are `MatchTerms<C>`.
//!
//! The stored terms are the terms that the older index derives for a field
//! with the same label and options. The query sends the filter that the
//! older query sends, and `with_result_verifier()` gives the
//! `MatchVerifier` that checks a row by the tokens of the query. A null
//! has no match terms.

mod common;

use std::collections::HashMap;

use common::stack_cipher;
use stack_encrypt::context::{given, label, PathSegment, TenantId, UniqueId};
use stack_encrypt::decrypt::DecryptionDeclaration as _;
use stack_encrypt::encrypt::{
    ciphertext, downcase, equality, matching, ore, record, sequence, short_words, Ciphertext,
    Declaration as _, DefaultTokenizer, EncryptionDeclaration, Encrypts, Indexed, MatchIndex,
    NoFilter as NoTokenFilter, Path, RecordDeclaration as _, WithBloomFilter, WithFilter,
    WithTokenizer,
};
use stack_encrypt::error::refusal::{self, Reason, Step};
use stack_encrypt::index::{
    DefaultMatch, MatchConfig, MatchOptions, MatchTerms, MatchVerifier, TermError, Tokenizer,
};
use stack_encrypt::kms::FakeDataKeySource;
use stack_encrypt::op::Probabilistic as _;
use stack_encrypt::output::HList;
use stack_encrypt::target::EncryptTarget;
use stack_encrypt::{
    op, segment, CipherText, Decrypt, Encrypt, EncryptInto, Encrypted, Error, KeysetCipher, Label,
    NonEmpty, StackCipherText,
};
use zeroize::Zeroize;

// Each `MatchConfig` below gives the older index its options. The
// declaration of each test gives the same options to `matching()` through
// its methods. `matching()` has no token filter, so it does not fold the
// case. The older default, `DefaultMatch`, does: its options are those of
// `matching().with_filter(downcase())`.

/// 3-grams with no token filter: the options of `matching()`.
struct NoFilter;

impl MatchConfig for NoFilter {
    fn options() -> MatchOptions {
        MatchOptions {
            downcase: false,
            ..MatchOptions::default()
        }
    }
}

/// 3-grams, downcased, with short-word tokens: the options of
/// `matching().with_filter(downcase()).with_filter(short_words())`.
struct ShortWords;

impl MatchConfig for ShortWords {
    fn options() -> MatchOptions {
        MatchOptions {
            short_words: true,
            ..MatchOptions::default()
        }
    }
}

/// The match index under the options of [`ShortWords`].
fn short_words_downcased() -> MatchIndex<DefaultTokenizer, WithFilter> {
    matching()
        .with_filter(downcase())
        .with_filter(short_words())
}

/// 3-grams with short-word tokens, and no case folding: the options of
/// `matching().with_filter(short_words())`.
struct ShortWordsAlone;

impl MatchConfig for ShortWordsAlone {
    fn options() -> MatchOptions {
        MatchOptions {
            downcase: false,
            short_words: true,
            ..MatchOptions::default()
        }
    }
}

/// The options of the frozen field `bio`: the standard tokenizer, no case
/// folding, 6 positions for each token, and a filter of 1024. The options
/// of [`words`].
struct Words;

impl MatchConfig for Words {
    fn options() -> MatchOptions {
        MatchOptions {
            tokenizer: Tokenizer::Standard,
            downcase: false,
            k: 6,
            m: 1024,
            ..MatchOptions::default()
        }
    }
}

/// The match index under the options of [`Words`].
fn words() -> MatchIndex<WithTokenizer, NoTokenFilter, WithBloomFilter> {
    matching()
        .with_tokenizer(Tokenizer::Standard)
        .with_bloom_filter(6, 1024)
}

/// 4-grams with no token filter: the options of
/// `matching().with_tokenizer(Tokenizer::Ngram { length: 4 })`.
struct FourGrams;

impl MatchConfig for FourGrams {
    fn options() -> MatchOptions {
        MatchOptions {
            tokenizer: Tokenizer::Ngram { length: 4 },
            downcase: false,
            ..MatchOptions::default()
        }
    }
}

/// 6 positions for each token in a filter of 1024, and no token filter:
/// the options of `matching().with_bloom_filter(6, 1024)`.
struct Bloom;

impl MatchConfig for Bloom {
    fn options() -> MatchOptions {
        MatchOptions {
            downcase: false,
            k: 6,
            m: 1024,
            ..MatchOptions::default()
        }
    }
}

/// The options of the example in the docs of `matching()`: 4-grams, both
/// token filters, and 6 positions for each token in a filter of 2048.
struct Example;

impl MatchConfig for Example {
    fn options() -> MatchOptions {
        MatchOptions {
            tokenizer: Tokenizer::Ngram { length: 4 },
            downcase: true,
            short_words: true,
            k: 6,
            m: 2048,
        }
    }
}

/// The options of [`NoFilter`], with a prior of 20 tokens for each stored
/// value.
struct Prior;

impl MatchConfig for Prior {
    fn options() -> MatchOptions {
        NoFilter::options()
    }

    fn expected_tokens() -> Option<u32> {
        Some(20)
    }
}

/// Options that the index cannot use: a filter of 100 positions.
struct BadSize;

impl MatchConfig for BadSize {
    fn options() -> MatchOptions {
        MatchOptions {
            m: 100,
            ..MatchOptions::default()
        }
    }
}

/// The match index under the options of [`BadSize`].
fn bad_size() -> MatchIndex<DefaultTokenizer, NoTokenFilter, WithBloomFilter> {
    matching().with_bloom_filter(3, 100)
}

/// The match index that folds the case: the options of the older default,
/// [`DefaultMatch`].
fn downcased() -> MatchIndex<DefaultTokenizer, WithFilter> {
    matching().with_filter(downcase())
}

/// The key of each output of `encrypted`, in order.
fn keys(encrypted: &StackCipherText) -> Vec<String> {
    match encrypted {
        CipherText::Map(outputs) => outputs.iter().map(|(key, _)| key.clone()).collect(),
        other => panic!("expected a map of outputs, got: {other:?}"),
    }
}

/// The bytes of the term under `key`.
fn term(encrypted: &StackCipherText, key: &str) -> Vec<u8> {
    let CipherText::Map(outputs) = encrypted else {
        panic!("expected a map of outputs, got: {encrypted:?}");
    };
    outputs
        .iter()
        .find_map(|(at, node)| match node {
            CipherText::Term(term) if at == key => Some(term.as_bytes().to_vec()),
            _ => None,
        })
        .unwrap_or_else(|| panic!("expected a term node under `{key}`, got: {encrypted:?}"))
}

/// The match terms under `match`, under the options of `O`.
fn match_terms<O: MatchConfig>(encrypted: &StackCipherText) -> MatchTerms<O> {
    MatchTerms::from_bytes(&term(encrypted, "match")).expect("match terms")
}

/// Each label node of `encrypted`, in order: its key and its bytes.
fn label_nodes(encrypted: &StackCipherText) -> Vec<(String, Vec<u8>)> {
    let CipherText::Map(outputs) = encrypted else {
        panic!("expected a map of outputs, got: {encrypted:?}");
    };
    outputs
        .iter()
        .filter_map(|(key, node)| match node {
            CipherText::Label(frame) => Some((key.clone(), frame.0.clone())),
            _ => None,
        })
        .collect()
}

/// The outputs of `declaration` for `value`.
async fn stored<D, V>(
    keyset: &KeysetCipher<'_, FakeDataKeySource>,
    declaration: D,
    value: V,
) -> StackCipherText
where
    D: EncryptionDeclaration<GivenPartitions = (), GivenBinds = ()> + Encrypts<V>,
    V: Encrypt,
{
    declaration
        .encrypt(value, keyset)
        .await
        .expect("the value should be sealed and its terms derived")
}

/// The reason, the field, and the steps of the place of `refused`.
fn place_of(refused: Option<Error>) -> (Option<Reason>, Option<String>, Vec<Step>) {
    match refused {
        Some(Error::Input(refusal)) => (
            refusal.reason(),
            refusal.field().map(str::to_owned),
            refusal
                .location()
                .map(|place| place.steps().to_vec())
                .unwrap_or_default(),
        ),
        other => panic!("expected the refusal of an input, got: {other:?}"),
    }
}

/// The location, the row, and the cause of `refused`, when an index refused
/// a value in the walk. `None` for every other error.
fn index_refused(refused: Option<Error>) -> Option<(Vec<Step>, Option<usize>, TermError)> {
    match refused {
        Some(Error::Input(refusal)) => match *refusal {
            refusal::Error::IndexRefused {
                location,
                row,
                cause,
                ..
            } => Some((location.steps().to_vec(), row, cause)),
            _ => None,
        },
        _ => None,
    }
}

/// Values as a host walks them.
mod host {
    use recipher_aead::plaintext::{AnySink, Logical, Physical};
    use stack_encrypt::Encrypt;

    /// A value as a host walks it. A host walks its null as the scalar
    /// `(None, Physical::Null)`, and not as a call to `null()`. The two
    /// mean the same. A host walks an `undefined` as a scalar of the
    /// logical type `Undefined`. An `undefined` is not a null: a
    /// ciphertext seals it as a value.
    pub(super) enum HostValue {
        Null,
        Undefined,
        Text(&'static str),
    }

    impl Encrypt for &HostValue {
        fn visit<S: AnySink>(self, sink: S) -> Result<S::Ok, S::Error> {
            match self {
                HostValue::Null => sink.scalar(None, Physical::Null),
                HostValue::Undefined => sink.scalar(Some(Logical::Undefined), Physical::Null),
                HostValue::Text(text) => sink.scalar(None, Physical::Text(text)),
            }
        }
    }

    impl Encrypt for HostValue {
        fn visit<S: AnySink>(self, sink: S) -> Result<S::Ok, S::Error> {
            (&self).visit(sink)
        }
    }

    /// The null of a host is the null leaf, as the null of text is.
    impl stack_encrypt::EncryptNull for HostValue {}
}

/// The context of the older terms: the label of the paths `users`, `name`.
fn users_name() -> NonEmpty<Label> {
    NonEmpty::from(Label::parse("users/name").expect("a label"))
}

mod given_a_ciphertext_with_the_match_index {
    use super::*;

    #[tokio::test]
    async fn writes_the_terms_under_match_after_c() {
        let cipher = stack_cipher().await;
        let keyset = cipher.default_keyset();

        let encrypted = stored(
            &keyset,
            ciphertext().index(matching()).path(segment!("name")),
            "Ada Lovelace",
        )
        .await;

        assert_eq!(
            keys(&encrypted),
            ["c", "match"],
            "the match terms should be under `match`, after `c`"
        );
        assert!(
            !match_terms::<DefaultMatch>(&encrypted)
                .positions()
                .is_empty(),
            "the terms of text with tokens should set positions"
        );
    }

    #[tokio::test]
    async fn derives_the_same_terms_under_two_binds() {
        let cipher = stack_cipher().await;
        let keyset = cipher.default_keyset();
        let name = |id: u128| {
            ciphertext()
                .index(matching())
                .path(segment!("users"))
                .path(segment!("name"))
                .bind(UniqueId(id))
        };

        let first = stored(&keyset, name(1), "Ada Lovelace").await;
        let second = stored(&keyset, name(2), "Ada Lovelace").await;

        assert_eq!(
            term(&first, "match"),
            term(&second, "match"),
            "a bind should not be in the context of the terms"
        );
    }

    #[tokio::test]
    async fn derives_other_terms_under_two_partitions() {
        let cipher = stack_cipher().await;
        let keyset = cipher.default_keyset();
        let name = |tenant: u64| {
            ciphertext()
                .index(matching())
                .path(segment!("users"))
                .path(segment!("name"))
                .partition(TenantId(tenant))
        };

        let first = stored(&keyset, name(7), "Ada Lovelace").await;
        let second = stored(&keyset, name(8), "Ada Lovelace").await;

        assert_ne!(
            term(&first, "match"),
            term(&second, "match"),
            "a partition should be in the context of the terms"
        );
    }

    #[tokio::test]
    async fn derives_the_same_terms_under_a_label() {
        let cipher = stack_cipher().await;
        let keyset = cipher.default_keyset();

        let labelled = stored(
            &keyset,
            ciphertext()
                .index(matching())
                .path(label(segment!("users")))
                .path(label(segment!("name"))),
            "Ada Lovelace",
        )
        .await;
        let plain = stored(
            &keyset,
            ciphertext()
                .index(matching())
                .path(segment!("users"))
                .path(segment!("name")),
            "Ada Lovelace",
        )
        .await;

        assert_eq!(
            keys(&labelled),
            ["c", "path", "match"],
            "the label should be written by the ciphertext, before the terms"
        );
        assert_eq!(
            term(&labelled, "match"),
            term(&plain, "match"),
            "a label should not change the terms"
        );
    }

    #[tokio::test]
    async fn takes_text_by_value_and_by_reference() {
        let cipher = stack_cipher().await;
        let keyset = cipher.default_keyset();
        let name = ciphertext()
            .index(matching())
            .path(segment!("users"))
            .path(segment!("name"));
        let owned = String::from("Ada Lovelace");

        let by_str = stored(&keyset, name.clone(), "Ada Lovelace").await;
        let by_string = stored(&keyset, name.clone(), &owned).await;
        let by_value = stored(&keyset, name, owned).await;

        assert_eq!(
            term(&by_str, "match"),
            term(&by_string, "match"),
            "a `&String` should have the terms of a `&str`"
        );
        assert_eq!(
            term(&by_str, "match"),
            term(&by_value, "match"),
            "a `String` should have the terms of a `&str`"
        );
    }

    #[tokio::test]
    async fn gives_each_element_of_a_sequence_its_terms() {
        let cipher = stack_cipher().await;
        let keyset = cipher.default_keyset();
        let tag = || ciphertext().index(matching()).path(segment!("tags"));

        let encrypted = sequence()
            .each(tag())
            .encrypt(vec!["red wine", "blue cheese"], &keyset)
            .await
            .expect("each element should be sealed");
        let red = stored(&keyset, tag(), "red wine").await;

        let CipherText::Sequence(elements) = encrypted else {
            panic!("expected a sequence, got: {encrypted:?}");
        };
        let each: Vec<Vec<String>> = elements.iter().map(keys).collect();
        assert_eq!(
            each,
            [["c", "match"], ["c", "match"]],
            "each element should have its ciphertext and its terms"
        );
        assert_eq!(
            term(&elements[0], "match"),
            term(&red, "match"),
            "an element should have the terms of the same value alone"
        );
    }

    #[tokio::test]
    async fn stores_text_with_no_token_as_the_empty_filter() {
        let cipher = stack_cipher().await;
        let keyset = cipher.default_keyset();

        let encrypted = stored(
            &keyset,
            ciphertext().index(matching()).path(segment!("name")),
            "",
        )
        .await;

        assert_eq!(
            keys(&encrypted),
            ["c", "match"],
            "text with no token should still have its terms"
        );
        assert!(
            term(&encrypted, "match").is_empty(),
            "text with no token should be the empty filter"
        );
    }
}

mod given_the_match_index_and_other_indexes {
    use super::*;

    #[tokio::test]
    async fn writes_each_term_in_the_order_of_the_declaration() {
        let cipher = stack_cipher().await;
        let keyset = cipher.default_keyset();

        let match_last = stored(
            &keyset,
            ciphertext()
                .index(equality())
                .index(ore::<String>())
                .index(matching())
                .path(segment!("users"))
                .path(segment!("name")),
            "Ada Lovelace",
        )
        .await;
        let match_first = stored(
            &keyset,
            ciphertext()
                .index(matching())
                .index(equality())
                .index(ore::<String>())
                .path(segment!("users"))
                .path(segment!("name")),
            "Ada Lovelace",
        )
        .await;

        assert_eq!(
            keys(&match_last),
            ["c", "eq", "ore", "match"],
            "the terms should follow `c`, in the order of the indexes"
        );
        assert_eq!(
            keys(&match_first),
            ["c", "match", "eq", "ore"],
            "the terms should follow `c`, in the order of the indexes"
        );
        assert_eq!(
            term(&match_last, "match"),
            term(&match_first, "match"),
            "the order of the indexes should not change the terms"
        );
    }

    #[tokio::test]
    async fn gives_each_operator_the_index_that_answers_it() {
        let cipher = stack_cipher().await;
        let keyset = cipher.default_keyset();
        let name = ciphertext()
            .index(equality())
            .index(ore::<String>())
            .index(matching())
            .path(segment!("users"))
            .path(segment!("name"));
        let stored = stored(&keyset, name.clone(), "Ada Lovelace").await;

        let eq = name
            .clone()
            .query::<op::Eq>()
            .encrypt("Ada Lovelace", &keyset)
            .await
            .expect("the query of `op::Eq` should be derived");
        let lt = name
            .clone()
            .query::<op::Lt>()
            .encrypt("Ada Lovelace", &keyset)
            .await
            .expect("the query of `op::Lt` should be derived");
        let matches = name
            .query::<op::Matches>()
            .encrypt("Ada Lovelace", &keyset)
            .await
            .expect("the query of `op::Matches` should be derived");

        assert_eq!(
            keys(&eq),
            ["eq"],
            "the equality index should answer `op::Eq`"
        );
        assert_eq!(keys(&lt), ["ore"], "the ORE index should answer `op::Lt`");
        assert_eq!(
            keys(&matches),
            ["match"],
            "the match index should answer `op::Matches`"
        );
        assert_eq!(
            term(&eq, "eq"),
            term(&stored, "eq"),
            "the query of `op::Eq` should send the stored equality term"
        );
        assert_eq!(
            term(&lt, "ore"),
            term(&stored, "ore"),
            "the query of `op::Lt` should send the stored ORE term"
        );
        assert_eq!(
            term(&matches, "match"),
            term(&stored, "match"),
            "the query of the whole value should send the stored filter"
        );
    }
}

mod given_a_value_that_the_index_refuses {
    use super::host::HostValue;
    use super::*;

    /// An `undefined` is not a null. So the match index refuses it as not
    /// text, at its field.
    #[tokio::test]
    async fn refuses_an_undefined_value_in_a_record_as_not_text() {
        #[derive(Encrypt)]
        struct Users {
            name: HostValue,
        }
        let cipher = stack_cipher().await;
        let keyset = cipher.default_keyset();
        let call = record()
            .path(segment!("users"))
            .field(
                "name",
                ciphertext().index(matching()).path(segment!("name")),
            )
            .encrypt(
                Users {
                    name: HostValue::Undefined,
                },
                &keyset,
            )
            .pending();

        let failed = call.context().has_failed();
        let refused = call.await.err();

        assert!(failed, "the call should fail before any key is requested");
        assert_eq!(
            place_of(refused),
            (
                Some(Reason::FieldType),
                Some(String::from("name")),
                vec![Step::Key(String::from("name"))]
            ),
            "an `undefined` is not text. The refusal should name its field"
        );
    }

    #[tokio::test]
    async fn refuses_a_number_in_a_record_as_not_text_before_any_key_is_requested() {
        #[derive(Encrypt)]
        struct Users {
            name: u32,
        }
        let cipher = stack_cipher().await;
        let keyset = cipher.default_keyset();
        let call = record()
            .path(segment!("users"))
            .field(
                "name",
                ciphertext().index(matching()).path(segment!("name")),
            )
            .encrypt(Users { name: 7 }, &keyset)
            .pending();

        let failed = call.context().has_failed();
        let refused = call.await.err();

        assert!(failed, "the call should fail before any key is requested");
        assert_eq!(
            place_of(refused),
            (
                Some(Reason::FieldType),
                Some(String::from("name")),
                vec![Step::Key(String::from("name"))]
            ),
            "a number is not text, and the refusal should name its field"
        );
    }

    #[tokio::test]
    async fn names_the_field_and_the_element_of_a_number_in_a_sequence() {
        #[derive(Encrypt)]
        struct Users {
            names: Vec<u32>,
        }
        let cipher = stack_cipher().await;
        let keyset = cipher.default_keyset();

        let refused = record()
            .path(segment!("users"))
            .field(
                "names",
                sequence().each(ciphertext().index(matching()).path(segment!("names"))),
            )
            .encrypt(Users { names: vec![7] }, &keyset)
            .await
            .err();

        assert_eq!(
            place_of(refused),
            (
                Some(Reason::FieldType),
                Some(String::from("names")),
                vec![Step::Key(String::from("names")), Step::Index(0)]
            ),
            "the refusal should name the field, then the element"
        );
    }

    #[tokio::test]
    async fn refuses_text_with_no_normal_form_before_any_key_is_requested() {
        let cipher = stack_cipher().await;
        let keyset = cipher.default_keyset();
        let call = ciphertext()
            .index(matching())
            .path(segment!("users"))
            .encrypt("a\u{0378}b", &keyset)
            .pending();

        let failed = call.context().has_failed();
        let refused = call.await.err();

        assert!(failed, "the call should fail before any key is requested");
        assert!(
            matches!(
                index_refused(refused),
                Some((place, None, TermError::Normalize(_))) if place.is_empty()
            ),
            "text with an unassigned code point should be refused at the root"
        );
    }

    #[tokio::test]
    async fn refuses_options_that_it_cannot_use_before_any_key_is_requested() {
        let cipher = stack_cipher().await;
        let keyset = cipher.default_keyset();
        let call = ciphertext()
            .index(bad_size())
            .path(segment!("users"))
            .encrypt("Ada", &keyset)
            .pending();

        let failed = call.context().has_failed();
        let refused = call.await.err();

        assert!(failed, "the call should fail before any key is requested");
        assert!(
            matches!(
                index_refused(refused),
                Some((place, None, TermError::InvalidOptions(_))) if place.is_empty()
            ),
            "options that the index cannot use should be refused at the root"
        );
    }

    #[tokio::test]
    async fn refuses_options_of_a_type_that_it_cannot_use_before_any_key_is_requested() {
        let cipher = stack_cipher().await;
        let keyset = cipher.default_keyset();
        let call = ciphertext()
            .index(matching().under::<BadSize>())
            .path(segment!("users"))
            .encrypt("Ada", &keyset)
            .pending();

        let failed = call.context().has_failed();
        let refused = call.await.err();

        assert!(failed, "the call should fail before any key is requested");
        assert!(
            matches!(
                index_refused(refused),
                Some((place, None, TermError::InvalidOptions(_))) if place.is_empty()
            ),
            "options of the type that the index cannot use should be refused at the root"
        );
    }

    /// In a record, the refusal of text names the field.
    #[tokio::test]
    async fn names_the_field_of_text_with_no_normal_form() {
        let cipher = stack_cipher().await;
        let keyset = cipher.default_keyset();
        let users = record().path(segment!("users")).field(
            "name",
            ciphertext().index(matching()).path(segment!("name")),
        );
        let value = HashMap::from([(String::from("name"), String::from("a\u{0378}b"))]);

        let refused = users.encrypt(value, &keyset).await.err();

        assert!(
            matches!(
                index_refused(refused),
                Some((place, None, TermError::Normalize(_)))
                    if place == [Step::Key(String::from("name"))]
            ),
            "the refusal should name the field"
        );
    }

    /// In a batch, the refusal names the row, then the field.
    #[tokio::test]
    async fn names_the_row_of_a_batch_and_the_field() {
        let cipher = stack_cipher().await;
        let keyset = cipher.default_keyset();
        let users = sequence().each(record().path(segment!("users")).field(
            "name",
            ciphertext().index(matching()).path(segment!("name")),
        ));
        let rows = vec![
            HashMap::from([(String::from("name"), String::from("Ada"))]),
            HashMap::from([(String::from("name"), String::from("a\u{0378}b"))]),
        ];

        let refused = users.encrypt(rows, &keyset).await.err();

        assert!(
            matches!(
                index_refused(refused),
                Some((place, Some(1), TermError::Normalize(_)))
                    if place == [Step::Key(String::from("name"))]
            ),
            "the refusal should name the second row, then the field"
        );
    }

    /// In a record, options that the index cannot use are refused at the
    /// field, at the first value, whatever the value.
    #[tokio::test]
    async fn names_the_field_of_a_null_under_options_that_it_cannot_use() {
        let cipher = stack_cipher().await;
        let keyset = cipher.default_keyset();
        let users = record().path(segment!("users")).field(
            "name",
            ciphertext().index(bad_size()).path(segment!("name")),
        );
        let value = HashMap::from([(String::from("name"), None::<String>)]);

        let refused = users.encrypt(value, &keyset).await.err();

        assert!(
            matches!(
                index_refused(refused),
                Some((place, None, TermError::InvalidOptions(_)))
                    if place == [Step::Key(String::from("name"))]
            ),
            "the refusal should name the field"
        );
    }
}

mod given_a_null {
    use super::host::HostValue;
    use super::*;

    /// Under a plaintext that can be null, a null that a host walks gets no
    /// match terms. The null is still sealed, and opens as a null.
    #[tokio::test]
    async fn writes_no_match_terms_for_a_null_that_a_host_walks_as_a_scalar() {
        let cipher = stack_cipher().await;
        let keyset = cipher.default_keyset();
        let tags = || {
            sequence().each(
                ciphertext()
                    .of::<Option<String>>()
                    .index(matching())
                    .path(segment!("tags")),
            )
        };

        let encrypted = tags()
            .encrypt(vec![HostValue::Text("red wine"), HostValue::Null], &keyset)
            .await
            .expect("each element should be sealed");
        let each: Vec<Vec<String>> = match &encrypted {
            CipherText::Sequence(elements) => elements.iter().map(keys).collect(),
            other => panic!("expected a sequence, got: {other:?}"),
        };
        let opened: Vec<Option<String>> = tags()
            .decrypt(encrypted, &cipher)
            .await
            .expect("the sequence should open");

        assert_eq!(
            each,
            [vec!["c", "match"], vec!["c"]],
            "a value should have its terms. A null that a host walks should have none"
        );
        assert_eq!(
            opened,
            [Some(String::from("red wine")), None],
            "the null that a host walks should open as a null"
        );
    }

    /// Where nothing is stated, the match index states `String`, and never
    /// a null. So the match index refuses a null that a host walks, as it
    /// refuses a call to `null()`. The error names the row, before any key
    /// request.
    #[tokio::test]
    async fn refuses_a_null_that_a_host_walks_as_a_scalar_where_the_plaintext_is_never_null() {
        let cipher = stack_cipher().await;
        let keyset = cipher.default_keyset();
        let call = sequence()
            .each(ciphertext().index(matching()).path(segment!("tags")))
            .encrypt(vec![HostValue::Text("red wine"), HostValue::Null], &keyset)
            .pending();

        let failed = call.context().has_failed();
        let refused = call.await.err();

        assert!(failed, "the call should fail before any key is requested");
        assert!(
            matches!(
                &refused,
                Some(Error::Input(refusal))
                    if refusal.reason() == Some(Reason::FieldType) && refusal.row() == Some(1)
            ),
            "a plaintext of `String` takes no null, got: {refused:?}"
        );
    }

    /// A user whose name can be missing.
    #[derive(Encrypt, Decrypt, Zeroize, Debug, PartialEq)]
    struct User {
        name: Option<String>,
    }

    /// The declaration of each test states a plaintext that can be null.
    /// The match index takes a null only then.
    fn users() -> impl EncryptionDeclaration<GivenPartitions = (), GivenBinds = ()>
           + Encrypts<User>
           + stack_encrypt::decrypt::DecryptionDeclaration<DecryptPartitions = (), DecryptBinds = ()>
           + stack_encrypt::decrypt::Decrypts<User>
           + Clone {
        record().path(segment!("users")).field(
            "name",
            ciphertext()
                .of::<Option<String>>()
                .index(equality())
                .index(matching())
                .path(segment!("name")),
        )
    }

    /// Where nothing is stated, the match index states `String`, and never
    /// a null. So a null in a field is refused before any key request.
    #[tokio::test]
    async fn refuses_it_where_the_plaintext_is_never_null() {
        let cipher = stack_cipher().await;
        let keyset = cipher.default_keyset();
        let call = record()
            .path(segment!("users"))
            .field(
                "name",
                ciphertext()
                    .index(equality())
                    .index(matching())
                    .path(segment!("name")),
            )
            .encrypt(User { name: None }, &keyset)
            .pending();

        let failed = call.context().has_failed();
        let refused = call.await.err();

        assert!(failed, "the call should fail before any key is requested");
        assert!(
            matches!(
                &refused,
                Some(Error::Input(refusal))
                    if refusal.reason() == Some(Reason::FieldType)
                        && refusal.field() == Some("name")
            ),
            "a plaintext of `String` takes no null, got: {refused:?}"
        );
    }

    /// The keys of the outputs of the field `name`.
    fn name_keys(encrypted: &StackCipherText) -> Option<Vec<String>> {
        let CipherText::Map(fields) = encrypted else {
            panic!("expected a map of fields, got: {encrypted:?}");
        };
        fields
            .iter()
            .find(|(name, _)| name == "name")
            .map(|(_, outputs)| keys(outputs))
    }

    #[tokio::test]
    async fn writes_no_match_terms_for_it() {
        let cipher = stack_cipher().await;
        let keyset = cipher.default_keyset();

        let encrypted = users()
            .encrypt(User { name: None }, &keyset)
            .await
            .expect("a null should be sealed");
        let name = name_keys(&encrypted);
        let opened: User = users()
            .decrypt(encrypted, &cipher)
            .await
            .expect("the record should open");

        assert_eq!(
            name.as_deref(),
            Some(&["c".to_owned(), "eq".to_owned()][..]),
            "a null should have its ciphertext and its equality term, and no match terms"
        );
        assert_eq!(
            opened,
            User { name: None },
            "the null should open as a null"
        );
    }

    #[tokio::test]
    async fn writes_the_match_terms_of_a_value_beside_it() {
        let cipher = stack_cipher().await;
        let keyset = cipher.default_keyset();

        let encrypted = users()
            .encrypt(
                User {
                    name: Some(String::from("Ada Lovelace")),
                },
                &keyset,
            )
            .await
            .expect("the value should be sealed");

        assert_eq!(
            name_keys(&encrypted).as_deref(),
            Some(&["c".to_owned(), "eq".to_owned(), "match".to_owned()][..]),
            "a value should have its ciphertext and both terms"
        );
    }

    #[tokio::test]
    async fn writes_no_match_terms_for_a_null_element_of_a_sequence() {
        let cipher = stack_cipher().await;

        let encrypted = sequence()
            .each(
                ciphertext()
                    .of::<Option<String>>()
                    .index(matching())
                    .path(segment!("tags")),
            )
            .encrypt(
                vec![Some(String::from("red wine")), None],
                &cipher.default_keyset(),
            )
            .await
            .expect("each element should be sealed");

        let CipherText::Sequence(elements) = encrypted else {
            panic!("expected a sequence, got: {encrypted:?}");
        };
        let each: Vec<Vec<String>> = elements.iter().map(keys).collect();
        assert_eq!(
            each,
            [vec!["c", "match"], vec!["c"]],
            "a value should have its terms, and a null none"
        );
    }
}

mod given_an_encrypted_value {
    use super::*;

    #[tokio::test]
    async fn decrypts_it_without_reading_the_terms() {
        let cipher = stack_cipher().await;
        let keyset = cipher.default_keyset();
        let name = ciphertext()
            .index(matching())
            .path(segment!("users"))
            .path(segment!("name"));
        let mut encrypted = stored(&keyset, name.clone(), "Ada Lovelace").await;
        // Terms of an odd length. No decoder of match terms takes them.
        if let CipherText::Map(outputs) = &mut encrypted {
            for (key, node) in outputs.iter_mut() {
                if key == "match" {
                    *node = CipherText::Term(stack_encrypt::Term::new(vec![0]));
                }
            }
        }

        let opened: String = name
            .decrypt(encrypted, &cipher)
            .await
            .expect("the declaration should open the value");

        assert_eq!(
            opened, "Ada Lovelace",
            "the opened value should be the sealed value"
        );
    }

    #[tokio::test]
    async fn decrypts_a_value_that_has_no_terms() {
        let cipher = stack_cipher().await;
        let keyset = cipher.default_keyset();
        let no_terms = stored(&keyset, ciphertext().path(segment!("users")), "Ada").await;

        let opened: String = ciphertext()
            .index(matching())
            .path(segment!("users"))
            .decrypt(no_terms, &cipher)
            .await
            .expect("a value with no terms should decrypt");

        assert_eq!(opened, "Ada", "the opened value should be the sealed value");
    }
}

mod given_a_term_alone {
    use super::*;

    #[tokio::test]
    async fn writes_the_terms_that_are_stored_under_the_same_context() {
        let cipher = stack_cipher().await;
        let keyset = cipher.default_keyset();

        let alone = stored(
            &keyset,
            matching()
                .path(segment!("users"))
                .path(segment!("name"))
                .partition(TenantId(7u64)),
            "Ada Lovelace",
        )
        .await;
        let beside = stored(
            &keyset,
            ciphertext()
                .index(matching())
                .path(segment!("users"))
                .path(segment!("name"))
                .partition(TenantId(7u64)),
            "Ada Lovelace",
        )
        .await;

        assert_eq!(
            keys(&alone),
            ["match"],
            "a term alone should write the terms only"
        );
        assert_eq!(
            term(&alone, "match"),
            term(&beside, "match"),
            "a term alone should be the terms stored beside the ciphertext"
        );
    }
}

/// The terms of a declaration are the terms of the older index under the
/// same options. The keyset, the context, and the text are the same.
mod given_the_older_derivation {
    use super::*;

    /// The texts that each comparison takes: words, short words, mixed
    /// case, accents, punctuation, and text with no token.
    const TEXTS: [&str; 8] = [
        "Ada Lovelace",
        "Ng",
        "Mike Ng",
        "ÉCOLE Polytechnique",
        "e\u{301}cole",
        "  ,;:!  ",
        "",
        "李明 and 王芳",
    ];

    /// The older stored terms of `text` under `users/name`.
    async fn older<O: MatchConfig>(
        keyset: &KeysetCipher<'_, FakeDataKeySource>,
        text: &str,
    ) -> MatchTerms<O> {
        String::from(text)
            .encrypt_into_with_context(keyset, users_name())
            .await
            .expect("the older code should derive the match terms")
    }

    /// The terms that a declaration with `index` stores for `text` under
    /// the paths `users`, `name`, read under the options of `O`. The index
    /// is in any state of its options.
    async fn declared<O: MatchConfig>(
        keyset: &KeysetCipher<'_, FakeDataKeySource>,
        index: MatchIndex<impl Sized, impl Sized, impl Sized, impl Sized>,
        text: &str,
    ) -> MatchTerms<O> {
        let encrypted = stored(
            keyset,
            ciphertext()
                .index(index)
                .path(segment!("users"))
                .path(segment!("name")),
            text,
        )
        .await;
        match_terms(&encrypted)
    }

    /// Assert that `index` stores the terms that the older index stores
    /// under the options of `O`, for each text of [`TEXTS`].
    async fn assert_older_terms<O: MatchConfig>(
        index: MatchIndex<impl Sized, impl Sized, impl Sized, impl Sized>,
    ) {
        let cipher = stack_cipher().await;
        let keyset = cipher.default_keyset();

        for text in TEXTS {
            assert_eq!(
                declared::<O>(&keyset, index.clone(), text).await,
                older::<O>(&keyset, text).await,
                "the terms of {text:?} should be the older terms"
            );
        }
    }

    /// `matching()` has no token filter, so its terms are not those of the
    /// older default.
    #[tokio::test]
    async fn derives_the_stored_terms_under_the_default_options() {
        assert_older_terms::<NoFilter>(matching()).await;
    }

    /// The `downcase` filter gives the options of the older default.
    #[tokio::test]
    async fn derives_the_stored_terms_with_the_downcase_filter() {
        assert_older_terms::<DefaultMatch>(matching().with_filter(downcase())).await;
    }

    #[tokio::test]
    async fn derives_the_stored_terms_with_the_short_words_filter() {
        assert_older_terms::<ShortWordsAlone>(matching().with_filter(short_words())).await;
    }

    #[tokio::test]
    async fn derives_the_stored_terms_with_both_filters() {
        assert_older_terms::<ShortWords>(short_words_downcased()).await;
    }

    #[tokio::test]
    async fn derives_the_stored_terms_with_both_filters_in_the_other_order() {
        assert_older_terms::<ShortWords>(
            matching()
                .with_filter(short_words())
                .with_filter(downcase()),
        )
        .await;
    }

    /// A filter that the index has already changes nothing.
    #[tokio::test]
    async fn derives_the_stored_terms_with_a_filter_given_twice() {
        assert_older_terms::<DefaultMatch>(
            matching().with_filter(downcase()).with_filter(downcase()),
        )
        .await;
    }

    #[tokio::test]
    async fn derives_the_stored_terms_under_the_standard_tokenizer() {
        assert_older_terms::<Words>(words()).await;
    }

    #[tokio::test]
    async fn derives_the_stored_terms_under_another_tokenizer() {
        assert_older_terms::<FourGrams>(matching().with_tokenizer(Tokenizer::Ngram { length: 4 }))
            .await;
    }

    #[tokio::test]
    async fn derives_the_stored_terms_under_other_bloom_settings() {
        assert_older_terms::<Bloom>(matching().with_bloom_filter(6, 1024)).await;
    }

    #[tokio::test]
    async fn derives_the_stored_terms_of_the_example_in_the_docs() {
        assert_older_terms::<Example>(
            matching()
                .with_tokenizer(Tokenizer::Ngram { length: 4 })
                .with_filter(downcase())
                .with_filter(short_words())
                .with_bloom_filter(6, 2048),
        )
        .await;
    }

    /// The prior sizes a fetch. It changes no term.
    #[tokio::test]
    async fn derives_the_stored_terms_with_a_prior() {
        assert_older_terms::<Prior>(matching().with_expected_tokens(20)).await;
    }

    /// The terms of `matching().under::<O>()` for each text of [`TEXTS`],
    /// on the tree route and on the typed route. They are the older terms
    /// under `O`. They are the terms of `chained` too: the index with the
    /// options of `O` set by its methods.
    async fn assert_terms_under<O: MatchConfig>(
        chained: MatchIndex<impl Sized, impl Sized, impl Sized, impl Sized>,
    ) {
        type Typed<O> = stack_encrypt::output::Encrypted<String, HList![MatchTerms<O>]>;
        let cipher = stack_cipher().await;
        let keyset = cipher.default_keyset();
        let name = || {
            ciphertext()
                .of::<String>()
                .index(matching().under::<O>())
                .path(segment!("users"))
                .path(segment!("name"))
        };

        for text in TEXTS {
            let older = older::<O>(&keyset, text).await;
            let tree: MatchTerms<O> = match_terms(&stored(&keyset, name(), text).await);
            let typed: Typed<O> = name()
                .encrypt(text, &keyset)
                .typed()
                .await
                .expect("the typed route should derive the terms");

            assert_eq!(
                tree, older,
                "the terms of {text:?} should be the older terms"
            );
            assert_eq!(
                tree,
                declared::<O>(&keyset, chained.clone(), text).await,
                "the terms of {text:?} should be the terms of the chained options"
            );
            assert_eq!(
                typed.term::<MatchTerms<O>, _>(),
                &older,
                "the typed terms of {text:?} should be the older terms"
            );
        }
    }

    #[tokio::test]
    async fn derives_the_terms_of_a_type_with_the_options_of_matching() {
        assert_terms_under::<NoFilter>(matching()).await;
    }

    #[tokio::test]
    async fn derives_the_terms_of_a_type_with_the_older_default_options() {
        assert_terms_under::<DefaultMatch>(downcased()).await;
    }

    #[tokio::test]
    async fn derives_the_terms_of_a_type_with_both_filters() {
        assert_terms_under::<ShortWords>(short_words_downcased()).await;
    }

    #[tokio::test]
    async fn derives_the_terms_of_a_type_with_the_standard_tokenizer() {
        assert_terms_under::<Words>(words()).await;
    }

    #[tokio::test]
    async fn derives_the_terms_of_a_type_with_every_option() {
        assert_terms_under::<Example>(
            matching()
                .with_tokenizer(Tokenizer::Ngram { length: 4 })
                .with_filter(downcase())
                .with_filter(short_words())
                .with_bloom_filter(6, 2048),
        )
        .await;
    }

    /// The prior of a type changes no term.
    #[tokio::test]
    async fn derives_the_terms_of_a_type_with_a_prior() {
        assert_terms_under::<Prior>(matching().with_expected_tokens(20)).await;
    }

    /// Whatever its options, an index set by its methods derives the terms
    /// of `matching()`, `MatchTerms<MatchIndex>`, on the typed route. The
    /// bytes of the terms are the older terms under the same options.
    #[tokio::test]
    async fn derives_the_terms_of_matching_whatever_the_options() {
        type Typed = stack_encrypt::output::Encrypted<String, HList![MatchTerms<MatchIndex>]>;
        let cipher = stack_cipher().await;
        let keyset = cipher.default_keyset();

        let typed: Typed = ciphertext()
            .of::<String>()
            .index(
                matching()
                    .with_expected_tokens(20)
                    .with_bloom_filter(6, 1024)
                    .with_tokenizer(Tokenizer::Standard),
            )
            .path(segment!("users"))
            .path(segment!("name"))
            .encrypt("Ada Lovelace", &keyset)
            .typed()
            .await
            .expect("the typed route should derive the terms");

        assert_eq!(
            typed.term::<MatchTerms<MatchIndex>, _>().to_bytes(),
            older::<Words>(&keyset, "Ada Lovelace").await.to_bytes(),
            "the terms should be the older terms under the same options"
        );
    }

    /// The older index refuses the same options, with the same message.
    #[tokio::test]
    async fn refuses_the_options_that_the_older_index_refuses() {
        let cipher = stack_cipher().await;
        let keyset = cipher.default_keyset();

        let older: Result<MatchTerms<BadSize>, Error> = String::from("Ada")
            .encrypt_into_with_context(&keyset, users_name())
            .await;
        let declared = ciphertext()
            .index(bad_size())
            .path(segment!("users"))
            .path(segment!("name"))
            .encrypt("Ada", &keyset)
            .await
            .err();

        let older = match older {
            Err(Error::Term(TermError::InvalidOptions(message))) => message,
            other => panic!("the older index should refuse the options, got: {other:?}"),
        };
        assert!(
            matches!(
                index_refused(declared),
                Some((place, None, TermError::InvalidOptions(message)))
                    if place.is_empty() && message == older
            ),
            "the declaration should refuse the options as the older index does"
        );
    }
}

mod given_a_query_of_matches {
    use super::*;

    #[derive(Zeroize)]
    struct Person {
        name: String,
    }

    /// A person whose name is under the match index with default options.
    #[derive(EncryptTarget)]
    #[stash(struct = Person, scope = "users")]
    struct EncryptedPerson {
        name: Encrypted<MatchTerms>,
    }

    /// The same, with short-word tokens.
    #[derive(EncryptTarget)]
    #[stash(struct = Person, scope = "users")]
    struct EncryptedShortPerson {
        name: Encrypted<MatchTerms<ShortWords>>,
    }

    /// A declaration of the name under the paths `users`, `name`, with the
    /// match index `INDEX`.
    type Name<INDEX> = Path<Path<Indexed<Ciphertext, INDEX>, PathSegment>, PathSegment>;

    /// The declaration of the name, with `index`.
    fn name<TOKENIZER, FILTER, BLOOM, EXPECTED>(
        index: MatchIndex<TOKENIZER, FILTER, BLOOM, EXPECTED>,
    ) -> Name<MatchIndex<TOKENIZER, FILTER, BLOOM, EXPECTED>> {
        ciphertext()
            .index(index)
            .path(segment!("users"))
            .path(segment!("name"))
    }

    /// What the query of `text` sends, and its `MatchVerifier`.
    async fn query(
        keyset: &KeysetCipher<'_, FakeDataKeySource>,
        index: MatchIndex<impl Sized, impl Sized, impl Sized, impl Sized>,
        text: &str,
    ) -> (StackCipherText, MatchVerifier) {
        name(index)
            .query::<op::Matches>()
            .encrypt(text, keyset)
            .with_result_verifier()
            .await
            .expect("the query should be derived")
    }

    #[tokio::test]
    async fn sends_the_filter_of_the_older_query() {
        let cipher = stack_cipher().await;
        let keyset = cipher.default_keyset();

        let row: EncryptedPerson = Person {
            name: String::from("ÉCOLE Ada Lovelace, 李明 and 王芳"),
        }
        .encrypt_into(&keyset)
        .await
        .expect("the older record should be sealed");

        for text in ["Ada Lovelace", "ada", "Love", "ÉCOLE", "李明 and 王芳"] {
            let older = EncryptedPerson::NAME
                .matches(text)
                .encrypt(&keyset)
                .await
                .expect("the older code should derive the query");
            let sent = name(downcased())
                .query::<op::Matches>()
                .encrypt(text, &keyset)
                .await
                .expect("the query should be derived");
            let sent_terms: MatchTerms = MatchTerms::from_bytes(&term(&sent, "match"))
                .expect("the query should send match terms");

            assert_eq!(
                keys(&sent),
                ["match"],
                "a query of `op::Matches` should write the terms only"
            );
            assert_eq!(
                term(&sent, "match"),
                older.to_bytes(),
                "the query of {text:?} should send the filter of the older query"
            );
            assert!(
                row.name.terms.contains(&sent_terms),
                "the filter of an older row should contain the query of {text:?}"
            );
        }
    }

    #[tokio::test]
    async fn sends_the_filter_of_the_older_query_with_short_words() {
        let cipher = stack_cipher().await;
        let keyset = cipher.default_keyset();

        let row: EncryptedShortPerson = Person {
            name: String::from("Mike Ng"),
        }
        .encrypt_into(&keyset)
        .await
        .expect("the older record should be sealed");

        // A query of a whole n-gram or more is tokenized into n-grams alone,
        // across its spaces too. So "Ng, Mike" does not find "Mike Ng".
        for (text, found) in [
            ("Ng", true),
            ("Mike Ng", true),
            ("Ng, Mike", false),
            ("Nguyen", false),
        ] {
            let older = EncryptedShortPerson::NAME
                .matches(text)
                .encrypt(&keyset)
                .await
                .expect("the older code should derive the query");
            let (sent, _) = query(&keyset, short_words_downcased(), text).await;

            assert_eq!(
                term(&sent, "match"),
                older.to_bytes(),
                "the query of {text:?} should send the filter of the older query"
            );
            assert_eq!(
                row.name.terms.contains(&match_terms(&sent)),
                found,
                "the filter of the older row \"Mike Ng\" and the query of {text:?}"
            );
        }
    }

    #[tokio::test]
    async fn gives_the_verifier_beside_what_it_sends() {
        let cipher = stack_cipher().await;
        let keyset = cipher.default_keyset();

        let (sent, verifier) = query(&keyset, downcased(), "lovelace").await;
        let plain = name(downcased())
            .query::<op::Matches>()
            .encrypt("lovelace", &keyset)
            .await
            .expect("the query should be derived");
        let older = EncryptedPerson::NAME
            .matches("lovelace")
            .encrypt(&keyset)
            .await
            .expect("the older code should derive the query");

        assert_eq!(
            (keys(&sent), term(&sent, "match")),
            (keys(&plain), term(&plain, "match")),
            "`with_result_verifier` should send what the query sends"
        );
        // The limit reads the number of positions in the filter.
        let stats = op::Stats::measured(1_000_000, [(40, 500_000), (120, 500_000)]);
        assert_eq!(
            verifier.target_limit(10, &stats),
            older.target_limit(10, &stats),
            "the verifier should size a fetch as the older query does"
        );
    }

    #[tokio::test]
    async fn finds_a_stored_value_and_verifies_it() {
        let cipher = stack_cipher().await;
        let keyset = cipher.default_keyset();
        let ada = stored(&keyset, name(downcased()), "Ada Lovelace").await;
        let grace = stored(&keyset, name(downcased()), "Grace Hopper").await;

        let (sent, verifier) = query(&keyset, downcased(), "lovelace").await;
        let sent = match_terms::<DefaultMatch>(&sent);

        assert!(
            match_terms::<DefaultMatch>(&ada).contains(&sent),
            "the stored filter of \"Ada Lovelace\" should contain the query"
        );
        assert!(
            !match_terms::<DefaultMatch>(&grace).contains(&sent),
            "the stored filter of \"Grace Hopper\" should not contain the query"
        );
        let opened: String = name(downcased())
            .decrypt(ada, &cipher)
            .await
            .expect("the value should open");
        assert!(
            verifier.verify(&opened),
            "the decrypted row should verify by the tokens of the query"
        );
    }

    /// `matching()` has no token filter, so a query finds text only in the
    /// same case.
    #[tokio::test]
    async fn finds_text_in_the_same_case_only_by_default() {
        let cipher = stack_cipher().await;
        let keyset = cipher.default_keyset();
        let ada = stored(&keyset, name(matching()), "Ada Lovelace").await;

        let (same_case, same_case_verifier) = query(&keyset, matching(), "Lovelace").await;
        let (_, lower_case_verifier) = query(&keyset, matching(), "lovelace").await;

        assert!(
            match_terms::<NoFilter>(&ada).contains(&match_terms(&same_case)),
            "the stored filter of \"Ada Lovelace\" should contain the query of \"Lovelace\""
        );
        assert!(
            same_case_verifier.verify("Ada Lovelace"),
            "a query in the same case should verify the row"
        );
        assert!(
            !lower_case_verifier.verify("Ada Lovelace"),
            "a query in another case should not verify the row"
        );
    }

    #[tokio::test]
    async fn verifies_as_the_older_query_verifies() {
        let cipher = stack_cipher().await;
        let keyset = cipher.default_keyset();

        for text in ["love", "Ng", "Mike Ng"] {
            let older = EncryptedShortPerson::NAME
                .matches(text)
                .encrypt(&keyset)
                .await
                .expect("the older code should derive the query");
            let (_, verifier) = query(&keyset, short_words_downcased(), text).await;

            for row in ["Ada Lovelace", "Mike Ng", "Mike Nguyen", "Ng", "LOVE"] {
                assert_eq!(
                    verifier.verify(row),
                    older.verify(row),
                    "the query {text:?} should verify {row:?} as the older query does"
                );
            }
        }
    }

    #[tokio::test]
    async fn refuses_text_with_no_token_before_any_key_is_requested() {
        let cipher = stack_cipher().await;
        let keyset = cipher.default_keyset();

        for text in ["", "a", "  ", "Ng"] {
            let call = name(matching())
                .query::<op::Matches>()
                .encrypt(text, &keyset)
                .pending();
            let failed = call.context().has_failed();
            let refused = call.await.err();

            assert!(failed, "the query should fail before any key is requested");
            assert!(
                matches!(refused, Some(Error::Term(TermError::EmptyTermText))),
                "a query of {text:?} would match every row, got: {refused:?}"
            );
        }
    }

    #[tokio::test]
    async fn refuses_text_with_no_token_with_its_verifier() {
        let cipher = stack_cipher().await;
        let keyset = cipher.default_keyset();

        let refused = name(matching())
            .query::<op::Matches>()
            .encrypt("", &keyset)
            .with_result_verifier()
            .await
            .err();

        assert!(
            matches!(refused, Some(Error::Term(TermError::EmptyTermText))),
            "a query of no token would match every row, got: {refused:?}"
        );
    }

    #[tokio::test]
    async fn refuses_text_with_no_normal_form_before_any_key_is_requested() {
        let cipher = stack_cipher().await;
        let keyset = cipher.default_keyset();
        let call = name(matching())
            .query::<op::Matches>()
            .encrypt("a\u{0378}b", &keyset)
            .pending();

        let failed = call.context().has_failed();
        let refused = call.await.err();

        assert!(failed, "the query should fail before any key is requested");
        assert!(
            matches!(refused, Some(Error::Term(TermError::Normalize(_)))),
            "text with an unassigned code point should be refused, got: {refused:?}"
        );
    }

    #[tokio::test]
    async fn refuses_options_that_it_cannot_use_before_any_key_is_requested() {
        let cipher = stack_cipher().await;
        let keyset = cipher.default_keyset();
        let call = name(bad_size())
            .query::<op::Matches>()
            .encrypt("Ada", &keyset)
            .pending();

        let failed = call.context().has_failed();
        let refused = call.await.err();

        assert!(failed, "the query should fail before any key is requested");
        assert!(
            matches!(refused, Some(Error::Term(TermError::InvalidOptions(_)))),
            "options that the index cannot use should be refused, got: {refused:?}"
        );
    }

    #[tokio::test]
    async fn refuses_options_of_a_type_that_it_cannot_use_before_any_key_is_requested() {
        let cipher = stack_cipher().await;
        let keyset = cipher.default_keyset();
        let call = ciphertext()
            .index(matching().under::<BadSize>())
            .path(segment!("users"))
            .path(segment!("name"))
            .query::<op::Matches>()
            .encrypt("Ada", &keyset)
            .pending();

        let failed = call.context().has_failed();
        let refused = call.await.err();

        assert!(failed, "the query should fail before any key is requested");
        assert!(
            matches!(refused, Some(Error::Term(TermError::InvalidOptions(_)))),
            "options of the type that the index cannot use should be refused, got: {refused:?}"
        );
    }

    /// The query of `matching().under::<ShortWords>()` sends the filter of
    /// the query of the chained options. Its verifier verifies as theirs
    /// does.
    #[tokio::test]
    async fn sends_the_filter_of_the_chained_options_under_the_options_of_a_type() {
        let cipher = stack_cipher().await;
        let keyset = cipher.default_keyset();

        for text in ["Ng", "Mike Ng", "lovelace"] {
            let (chained, chained_verifier) = query(&keyset, short_words_downcased(), text).await;
            let (sent, verifier) = ciphertext()
                .index(matching().under::<ShortWords>())
                .path(segment!("users"))
                .path(segment!("name"))
                .query::<op::Matches>()
                .encrypt(text, &keyset)
                .with_result_verifier()
                .await
                .expect("the query should be derived");

            assert_eq!(
                (keys(&sent), term(&sent, "match")),
                (keys(&chained), term(&chained, "match")),
                "the query of {text:?} should send the filter of the chained options"
            );
            for row in ["Ada Lovelace", "Mike Ng", "Mike Nguyen", "Ng"] {
                assert_eq!(
                    verifier.verify(row),
                    chained_verifier.verify(row),
                    "the query {text:?} should verify {row:?} as the chained options do"
                );
            }
        }
    }

    /// The verifier sizes a fetch by the prior of the type.
    #[tokio::test]
    async fn sizes_a_fetch_by_the_prior_of_a_type() {
        let cipher = stack_cipher().await;
        let keyset = cipher.default_keyset();

        let (_, chained) = query(&keyset, matching().with_expected_tokens(20), "lovelace").await;
        let (_, verifier) = ciphertext()
            .index(matching().under::<Prior>())
            .path(segment!("users"))
            .path(segment!("name"))
            .query::<op::Matches>()
            .encrypt("lovelace", &keyset)
            .with_result_verifier()
            .await
            .expect("the query should be derived");
        let (_, no_prior) = query(&keyset, matching(), "lovelace").await;

        // No filter has been measured, so only the prior sizes the fetch.
        let stats = op::Stats::declared(1_000_000);
        assert_eq!(
            verifier.target_limit(10, &stats),
            chained.target_limit(10, &stats),
            "the verifier should size a fetch as the chained prior does"
        );
        assert_ne!(
            verifier.target_limit(10, &stats),
            no_prior.target_limit(10, &stats),
            "the prior of the type should change the fetch"
        );
    }

    #[tokio::test]
    async fn takes_text_by_value_and_by_reference() {
        let cipher = stack_cipher().await;
        let keyset = cipher.default_keyset();
        let query = name(matching()).query::<op::Matches>();
        let owned = String::from("lovelace");

        let by_str = query.clone().encrypt("lovelace", &keyset).await;
        let by_string = query.clone().encrypt(&owned, &keyset).await;
        let by_value = query.encrypt(owned, &keyset).await;

        let sent = |query: Result<StackCipherText, Error>| {
            term(&query.expect("the query should be derived"), "match")
        };
        let by_str = sent(by_str);
        assert_eq!(
            sent(by_string),
            by_str,
            "a `&String` should send what a `&str` sends"
        );
        assert_eq!(
            sent(by_value),
            by_str,
            "a `String` should send what a `&str` sends"
        );
    }

    #[tokio::test]
    async fn takes_a_given_partition_on_the_call_and_drops_the_bind() {
        let cipher = stack_cipher().await;
        let keyset = cipher.default_keyset();
        let name = ciphertext()
            .index(matching())
            .path(segment!("users"))
            .path(segment!("name"))
            .partition(given::<TenantId<u64>>())
            .bind(given::<UniqueId<u128>>());

        let stored = name
            .clone()
            .encrypt("Ada Lovelace", &keyset)
            .with_partition(TenantId(7))
            .with_bind(UniqueId(1))
            .await
            .expect("the value should be sealed");
        let (sent, _) = name
            .clone()
            .query::<op::Matches>()
            .encrypt("Ada Lovelace", &keyset)
            .with_partition(TenantId(7))
            .with_result_verifier()
            .await
            .expect("the query should be derived");
        let other_tenant = name
            .query::<op::Matches>()
            .encrypt("Ada Lovelace", &keyset)
            .with_partition(TenantId(8))
            .await
            .expect("the query should be derived");

        assert_eq!(
            term(&sent, "match"),
            term(&stored, "match"),
            "the query should be derived under the partition that the call gives"
        );
        assert!(
            match_terms::<DefaultMatch>(&stored).contains(&match_terms(&sent)),
            "the stored filter of the tenant should contain the query"
        );
        assert_ne!(
            term(&other_tenant, "match"),
            term(&stored, "match"),
            "the query of another tenant should have other terms"
        );
    }

    #[tokio::test]
    async fn writes_the_label_nodes_then_the_terms() {
        let cipher = stack_cipher().await;
        let keyset = cipher.default_keyset();
        let name = ciphertext()
            .index(matching())
            .path(label(segment!("users")))
            .path(label(segment!("name")))
            .partition(label(TenantId(7u64)));

        let stored = stored(&keyset, name.clone(), "Ada Lovelace").await;
        let (sent, _) = name
            .query::<op::Matches>()
            .encrypt("Ada Lovelace", &keyset)
            .with_result_verifier()
            .await
            .expect("the query should be derived");

        assert_eq!(
            keys(&sent),
            ["path", "tenant_id", "match"],
            "a query should write the label of its path, then of its partition, then the terms"
        );
        assert_eq!(
            label_nodes(&sent),
            label_nodes(&stored),
            "the label nodes of the query should have the bytes of the stored ones"
        );
        assert_eq!(
            term(&sent, "match"),
            term(&stored, "match"),
            "the query should send the stored filter of the same text"
        );
    }
}
