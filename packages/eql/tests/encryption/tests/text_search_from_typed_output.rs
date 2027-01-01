//! The stored EQL v4 text types with a match term, built from the typed
//! output of a declaration, and opened by it.
//!
//! Each of the three types stores a `bf`: the match terms of the text under
//! the options of EQL, [`EqlMatch`]. So each declaration has the match index
//! `matching().under::<EqlMatch>()`, after the indexes of the other terms:
//!
//! | Type | Indexes of the declaration |
//! |---|---|
//! | `TextMatch` | `matching().under::<EqlMatch>()` |
//! | `TextSearch` | `equality()` and `ope::<String>()`, then the match index |
//! | `TextSearchOre` | `equality()` and `ore_block::<String>()`, then the match index |
//!
//! The declaration and the older target give one `v`, `i`, `bf`, `hm`,
//! and `op` for one keyset, value, and column. An `ob` has a new nonce
//! each time, so two `ob` terms of one value are compared by their order.
//! A sealed value has a new nonce each time too, so each side opens the
//! `c` of the other.
//!
//! The visitor refuses match terms under any options other than those of
//! EQL. The way back refuses a `bf` with a position outside the filter of
//! EQL. A declaration opens the frozen `name` column of
//! `fixtures/stored_v4_rows_v1.json`, a `TextMatch`, and seals its
//! plaintexts to the frozen `bf`.

mod common;

use eql_bindings::encryption::{EqlMatch, IntoOutput as _, OutputError};
use eql_bindings::v4::terms::BloomFilter;
use eql_bindings::v4::text::{TextMatch, TextMatchVisitor, TextSearch, TextSearchOre};
use eql_bindings::Identifier;
use stack_encrypt::context::label;
use stack_encrypt::decrypt::DecryptionDeclaration as _;
use stack_encrypt::encrypt::{
    ciphertext, equality, matching, ope, ore_block, Declaration as _, EncryptionDeclaration as _,
    MatchIndex,
};
use stack_encrypt::index::{EqualityTerm, MatchTerms};
use stack_encrypt::output::{Encrypted, HList, Reader as _};
use stack_encrypt::{segment, DecryptFrom as _, EncryptInto as _, NonEmpty, StackCipher};

/// The cipher of the tests.
type Cipher = StackCipher<common::RecordingKeySource>;

/// The values that each test seals, each with a name. One letter cuts no
/// token, and so does empty text: each is stored as the empty filter.
const VALUES: &[(&str, &str)] = &[
    ("a name", "Mike Ng"),
    ("an email", "ada@example.com"),
    ("one letter", "a"),
    ("empty text", ""),
];

/// The value of the tests that seal one value.
const NAME: &str = "Mike Ng";

/// The declaration of a `TextMatch` in the column `users`, `name`.
macro_rules! text_match {
    () => {
        ciphertext()
            .of::<String>()
            .index(matching().under::<EqlMatch>())
            .path(label(segment!("users")))
            .path(label(segment!("name")))
    };
}

/// The declaration of a `TextSearch` in the column `users`, `name`.
macro_rules! text_search {
    () => {
        ciphertext()
            .of::<String>()
            .index(equality())
            .index(ope::<String>())
            .index(matching().under::<EqlMatch>())
            .path(label(segment!("users")))
            .path(label(segment!("name")))
    };
}

/// The declaration of a `TextSearchOre` in the column `users`, `name`.
macro_rules! text_search_ore {
    () => {
        ciphertext()
            .of::<String>()
            .index(equality())
            .index(ore_block::<String>())
            .index(matching().under::<EqlMatch>())
            .path(label(segment!("users")))
            .path(label(segment!("name")))
    };
}

/// The column `users`, `name`, as the older target takes it.
fn users_name() -> NonEmpty<Identifier> {
    Identifier::for_column("users", "name").expect("a column")
}

/// [`NAME`], stored as a `TextMatch` by [`text_match!`].
async fn declared_text_match(cipher: &Cipher) -> TextMatch {
    text_match!()
        .encrypt(NAME, &cipher.default_keyset())
        .typed()
        .await
        .expect("the declaration should seal the value")
        .transcode()
        .expect("a TextMatch")
}

/// The tests of one stored type, in a module named `$module`, built by the
/// declaration that the macro `$declaration` writes.
///
/// `$terms` compares the terms other than `bf` of the declaration
/// (`$declared`) with those of the older target (`$older`), for the value
/// named `$name`.
macro_rules! built_both_ways {
    (
        $module:ident: $stored:ty, $declaration:ident,
        |$name:ident, $declared:ident, $older:ident| $terms:block
    ) => {
        mod $module {
            use super::*;

            #[tokio::test]
            async fn has_the_v_the_i_and_the_terms_of_the_older_target() {
                let (cipher, _) = common::cipher().await;
                let keyset = cipher.default_keyset();
                for &($name, value) in VALUES {
                    let $declared: $stored = $declaration!()
                        .encrypt(value, &keyset)
                        .typed()
                        .await
                        .unwrap_or_else(|error| panic!("{}: the declaration should seal: {error}", $name))
                        .transcode()
                        .unwrap_or_else(|error| panic!("{}: the EQL type should be built: {error}", $name));
                    let $older: $stored = value
                        .to_owned()
                        .encrypt_into_with_context(&keyset, users_name())
                        .await
                        .unwrap_or_else(|error| panic!("{}: the older target should seal: {error}", $name));

                    assert_eq!($declared.v, $older.v, "{}: the two should have one `v`", $name);
                    assert_eq!($declared.i, $older.i, "{}: the two should have one `i`", $name);
                    assert_eq!($declared.bf, $older.bf, "{}: the two should have one `bf`", $name);
                    $terms
                }
            }

            #[tokio::test]
            async fn is_opened_by_the_older_target() {
                let (cipher, _) = common::cipher().await;
                let keyset = cipher.default_keyset();
                for &(name, value) in VALUES {
                    let declared: $stored = $declaration!()
                        .encrypt(value, &keyset)
                        .typed()
                        .await
                        .unwrap_or_else(|error| panic!("{name}: the declaration should seal: {error}"))
                        .transcode()
                        .unwrap_or_else(|error| panic!("{name}: the EQL type should be built: {error}"));

                    let opened = String::decrypt_from_with_context(declared, &cipher, users_name())
                        .await
                        .unwrap_or_else(|error| {
                            panic!("{name}: the older target should open the value of the declaration: {error}")
                        });

                    assert_eq!(opened, value, "{name}: the older target should open the sealed value");
                }
            }

            #[tokio::test]
            async fn is_opened_by_the_declaration_that_stored_it() {
                let (cipher, _) = common::cipher().await;
                let keyset = cipher.default_keyset();
                for &(name, value) in VALUES {
                    let declared: $stored = $declaration!()
                        .encrypt(value, &keyset)
                        .typed()
                        .await
                        .unwrap_or_else(|error| panic!("{name}: the declaration should seal: {error}"))
                        .transcode()
                        .unwrap_or_else(|error| panic!("{name}: the EQL type should be built: {error}"));

                    let opened: String = $declaration!()
                        .decrypt_typed(
                            declared
                                .into_output()
                                .unwrap_or_else(|error| panic!("{name}: the typed output: {error}")),
                            &cipher,
                        )
                        .await
                        .unwrap_or_else(|error| {
                            panic!("{name}: the declaration should open the value that it stored: {error}")
                        });

                    assert_eq!(opened, value, "{name}: the declaration should open the sealed value");
                }
            }

            #[tokio::test]
            async fn opens_the_value_of_the_older_target_after_a_round_trip_through_json() {
                let (cipher, _) = common::cipher().await;
                let keyset = cipher.default_keyset();
                for &(name, value) in VALUES {
                    let older: $stored = value
                        .to_owned()
                        .encrypt_into_with_context(&keyset, users_name())
                        .await
                        .unwrap_or_else(|error| panic!("{name}: the older target should seal: {error}"));
                    let json = serde_json::to_string(&older).expect("the stored type is JSON");
                    let stored: $stored = serde_json::from_str(&json).expect("the JSON is the type");

                    let opened: String = $declaration!()
                        .decrypt_typed(
                            stored
                                .into_output()
                                .unwrap_or_else(|error| panic!("{name}: the typed output: {error}")),
                            &cipher,
                        )
                        .await
                        .unwrap_or_else(|error| {
                            panic!("{name}: the declaration should open the value of the older target: {error}")
                        });

                    assert_eq!(opened, value, "{name}: the declaration should open the sealed value");
                }
            }
        }
    };
}

mod given_each_text_type_with_a_match_term {
    use super::*;

    built_both_ways!(text_match: TextMatch, text_match, |name, declared, older| {
        let _ = (&declared, &older, name);
    });

    built_both_ways!(text_search: TextSearch, text_search, |name, declared, older| {
        assert_eq!(declared.hm, older.hm, "{name}: the two should have one `hm`");
        assert_eq!(declared.op, older.op, "{name}: the two should have one `op`");
    });

    built_both_ways!(text_search_ore: TextSearchOre, text_search_ore, |name, declared, older| {
        assert_eq!(declared.hm, older.hm, "{name}: the two should have one `hm`");
        let ob = |stored: &TextSearchOre| serde_json::to_value(&stored.ob).expect("ob is JSON");
        assert_eq!(
            common::ob_order("TextSearchOre", &ob(&declared), &ob(&older)),
            std::cmp::Ordering::Equal,
            "{name}: the `ob` of the declaration should order equal to the `ob` of the older target"
        );
    });
}

mod given_a_text_match_that_a_declaration_stored {
    use super::*;

    #[tokio::test]
    async fn gives_back_the_match_terms_that_it_stored() {
        let (cipher, _) = common::cipher().await;
        let output = text_match!()
            .encrypt(NAME, &cipher.default_keyset())
            .typed()
            .await
            .expect("the declaration should seal the value");
        let terms = output.term::<MatchTerms<EqlMatch>, _>().clone();
        let stored: TextMatch = output.transcode().expect("a TextMatch");

        let back: Encrypted<String, HList![MatchTerms<EqlMatch>]> =
            stored.into_output().expect("the typed output");

        assert_eq!(
            back.term::<MatchTerms<EqlMatch>, _>(),
            &terms,
            "the terms from `bf` should be the terms of the declaration"
        );
    }

    #[tokio::test]
    async fn writes_each_position_of_the_match_terms_to_bf() {
        let (cipher, _) = common::cipher().await;
        let output = text_match!()
            .encrypt(NAME, &cipher.default_keyset())
            .typed()
            .await
            .expect("the declaration should seal the value");
        let positions: Vec<i16> = output
            .term::<MatchTerms<EqlMatch>, _>()
            .positions()
            .iter()
            .map(|&position| i16::try_from(position).expect("a position below 2048"))
            .collect();

        let stored: TextMatch = output.transcode().expect("a TextMatch");

        assert!(!positions.is_empty(), "a name should cut some tokens");
        assert_eq!(
            stored.bf.0, positions,
            "`bf` should be the positions of the match terms, in their order"
        );
    }
}

mod given_a_path_that_is_not_a_table_and_a_column {
    use super::*;

    #[tokio::test]
    async fn refuses_a_path_of_one_label() {
        let (cipher, _) = common::cipher().await;
        let output = ciphertext()
            .of::<String>()
            .index(matching().under::<EqlMatch>())
            .path(label(segment!("name")))
            .encrypt(NAME, &cipher.default_keyset())
            .typed()
            .await
            .expect("the declaration should seal the value");

        let refused = output.transcode::<TextMatch>();

        assert!(
            matches!(refused, Err(OutputError::PathLength { segments: 1 })),
            "a path of one label should be refused, got: {refused:?}"
        );
    }

    #[tokio::test]
    async fn refuses_a_column_of_more_than_63_bytes() {
        let (cipher, _) = common::cipher().await;
        let output = ciphertext()
            .of::<String>()
            .index(matching().under::<EqlMatch>())
            .path(label(segment!("users")))
            .path(label(segment!(
                "a_column_name_of_sixty_four_bytes_that_postgresql_would_cut_shor"
            )))
            .encrypt(NAME, &cipher.default_keyset())
            .typed()
            .await
            .expect("the declaration should seal the value");

        let refused = output.transcode::<TextMatch>();

        assert!(
            matches!(refused, Err(OutputError::Column(_))),
            "a column of 64 bytes should be refused, got: {refused:?}"
        );
    }

    #[tokio::test]
    async fn refuses_a_path_that_is_not_a_label() {
        let (cipher, _) = common::cipher().await;
        let output = ciphertext()
            .of::<String>()
            .index(matching().under::<EqlMatch>())
            .path(segment!("users"))
            .path(segment!("name"))
            .encrypt(NAME, &cipher.default_keyset())
            .typed()
            .await
            .expect("the declaration should seal the value");

        let refused = output.transcode::<TextMatch>();

        assert!(
            matches!(refused, Err(OutputError::NoPath)),
            "a path with no label should be refused, got: {refused:?}"
        );
    }
}

mod given_an_output_that_the_type_does_not_name {
    use super::*;

    #[tokio::test]
    async fn the_visitor_refuses_an_output_with_no_term_for_bf() {
        let (cipher, _) = common::cipher().await;
        let output = ciphertext()
            .of::<String>()
            .path(label(segment!("users")))
            .path(label(segment!("name")))
            .encrypt(NAME, &cipher.default_keyset())
            .typed()
            .await
            .expect("the declaration should seal the value");

        let refused = output.read(TextMatchVisitor::<String>::new());

        assert!(
            matches!(refused, Err(OutputError::TermMissing { key: "bf" })),
            "an output with no match terms should be refused, got: {refused:?}"
        );
    }

    #[tokio::test]
    async fn the_visitor_refuses_match_terms_under_the_default_options() {
        let (cipher, _) = common::cipher().await;
        let output = ciphertext()
            .of::<String>()
            .index(matching())
            .path(label(segment!("users")))
            .path(label(segment!("name")))
            .encrypt(NAME, &cipher.default_keyset())
            .typed()
            .await
            .expect("the declaration should seal the value");

        // `transcode::<TextMatch>()` does not compile for this output: the
        // visitor alone is what refuses it when the code runs.
        let refused = output.read(TextMatchVisitor::<String>::new());

        assert!(
            matches!(
                refused,
                Err(OutputError::TermNotStored { term })
                    if term == std::any::type_name::<MatchTerms<MatchIndex>>()
            ),
            "match terms under options other than EQL's should be refused, got: {refused:?}"
        );
    }

    #[tokio::test]
    async fn the_visitor_refuses_a_term_that_the_type_has_no_key_for() {
        let (cipher, _) = common::cipher().await;
        let output = ciphertext()
            .of::<String>()
            .index(equality())
            .index(matching().under::<EqlMatch>())
            .path(label(segment!("users")))
            .path(label(segment!("name")))
            .encrypt(NAME, &cipher.default_keyset())
            .typed()
            .await
            .expect("the declaration should seal the value");

        let refused = output.read(TextMatchVisitor::<String>::new());

        assert!(
            matches!(
                refused,
                Err(OutputError::TermNotStored { term })
                    if term == std::any::type_name::<EqualityTerm>()
            ),
            "an equality term, which `TextMatch` has no key for, should be refused, got: {refused:?}"
        );
    }
}

mod given_a_bf_that_is_not_a_filter_of_eql {
    use super::*;

    /// The typed output of `stored`, or the error of the way back.
    fn output_of(
        stored: TextMatch,
    ) -> Result<Encrypted<String, HList![MatchTerms<EqlMatch>]>, OutputError> {
        stored.into_output()
    }

    #[tokio::test]
    async fn refuses_a_negative_position() {
        let (cipher, _) = common::cipher().await;
        let stored = TextMatch {
            bf: BloomFilter(vec![1, -1]),
            ..declared_text_match(&cipher).await
        };

        let refused = output_of(stored);

        assert!(
            matches!(
                refused,
                Err(OutputError::TermNotRead { term })
                    if term == std::any::type_name::<MatchTerms<EqlMatch>>()
            ),
            "a negative position should be refused, got: {:?}",
            refused.err()
        );
    }

    #[tokio::test]
    async fn refuses_a_position_at_the_size_of_the_filter() {
        let (cipher, _) = common::cipher().await;
        let stored = TextMatch {
            bf: BloomFilter(vec![1, 2048]),
            ..declared_text_match(&cipher).await
        };

        let refused = output_of(stored);

        assert!(
            matches!(
                refused,
                Err(OutputError::TermNotRead { term })
                    if term == std::any::type_name::<MatchTerms<EqlMatch>>()
            ),
            "a position of 2048, outside a filter of 2048 bits, should be refused, got: {:?}",
            refused.err()
        );
    }

    #[tokio::test]
    async fn reads_the_last_position_of_the_filter() {
        let (cipher, _) = common::cipher().await;
        let stored = TextMatch {
            bf: BloomFilter(vec![2047, 0]),
            ..declared_text_match(&cipher).await
        };

        let output = output_of(stored).expect("each position is in the filter");

        assert_eq!(
            output.term::<MatchTerms<EqlMatch>, _>().positions(),
            [0, 2047],
            "the terms should have each position of `bf`, in ascending order"
        );
    }
}

mod given_the_frozen_rows_that_the_go_sdk_stored {
    use super::*;

    /// The fixture `stored_v4_rows_v1.json`, and a cipher over its seed.
    async fn fixture() -> (
        serde_json::Value,
        StackCipher<stack_kms::DeterministicSource>,
    ) {
        let path = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("fixtures/stored_v4_rows_v1.json");
        let fixture: serde_json::Value = serde_json::from_str(
            &std::fs::read_to_string(path).expect("fixtures/stored_v4_rows_v1.json is committed"),
        )
        .expect("the fixture is JSON");
        let seed: [u8; 32] = fixture["seed"]
            .as_str()
            .expect("the fixture has a seed")
            .as_bytes()
            .try_into()
            .expect("a seed of 32 bytes");
        let cipher = StackCipher::builder()
            .kms(stack_kms::DeterministicSource::new(seed))
            .init()
            .await
            .expect("a cipher over the seed of the fixture");
        (fixture, cipher)
    }

    /// The declaration of the column `profiles`, `name`: a `TextMatch`.
    macro_rules! profiles_name {
        () => {
            ciphertext()
                .of::<String>()
                .index(matching().under::<EqlMatch>())
                .path(label(segment!("profiles")))
                .path(label(segment!("name")))
        };
    }

    /// Each row of the fixture: the plaintext of `name`, and its stored
    /// `TextMatch`.
    fn names(fixture: &serde_json::Value) -> Vec<(String, TextMatch)> {
        let rows = fixture["rows"].as_array().expect("the fixture has rows");
        assert_eq!(rows.len(), 2, "the fixture should have two rows");
        rows.iter()
            .map(|row| {
                let plaintext = row["plaintext"]["name"]
                    .as_str()
                    .expect("the plaintext of `name` is text")
                    .to_owned();
                let stored: TextMatch = serde_json::from_value(row["stored"]["name"].clone())
                    .expect("the stored `name` is a TextMatch");
                (plaintext, stored)
            })
            .collect()
    }

    #[tokio::test]
    async fn a_declaration_opens_each_name() {
        let (fixture, cipher) = fixture().await;

        for (expected, stored) in names(&fixture) {
            let output = stored
                .into_output()
                .expect("the typed output should be built from the frozen value");
            let opened: String = profiles_name!()
                .decrypt_typed(output, &cipher)
                .await
                .expect("the declaration should open the frozen value");

            assert_eq!(
                opened, expected,
                "the declaration should open the value that the Go SDK stored"
            );
        }
    }

    #[tokio::test]
    async fn a_declaration_seals_each_name_to_the_frozen_v_i_and_bf() {
        let (fixture, cipher) = fixture().await;

        for (plaintext, frozen) in names(&fixture) {
            let declared: TextMatch = profiles_name!()
                .encrypt(plaintext.as_str(), &cipher.default_keyset())
                .typed()
                .await
                .expect("the declaration should seal the value")
                .transcode()
                .expect("a TextMatch");

            assert_eq!(declared.v, frozen.v, "the `v` should be the frozen `v`");
            assert_eq!(declared.i, frozen.i, "the `i` should be the frozen `i`");
            assert_eq!(declared.bf, frozen.bf, "the `bf` should be the frozen `bf`");
        }
    }
}
