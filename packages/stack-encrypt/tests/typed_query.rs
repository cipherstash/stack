//! The typed output of a query: `declaration.query::<Op>().encrypt(..).typed()`.
//!
//! | Query | The output |
//! |---|---|
//! | `op::Eq` of a declaration with the equality index | `EncryptedQuery<HList![EqualityTerm]>` |
//! | `op::Matches` of a declaration with the match index | `EncryptedQuery<HList![MatchTerms<MatchIndex>]>` |
//! | `op::Lt` of a declaration with an ORE index of `u32` | `EncryptedQuery<HList![OreTerm<u32>]>` |
//! | `op::Between` of the same | `EncryptedQuery<HList![RangeQuery<OreTerm<u32>>]>` |
//! | `op::Eq` of a field of a stored record | the output of the same query of the field alone |
//!
//! The output has the labelled path of the declaration and the term. The
//! output has no label. Each term is the term that the tree route sends for the
//! same query.

mod common;

use std::sync::atomic::Ordering;

use common::stack_cipher;
use stack_encrypt::context::{label, TenantId};
use stack_encrypt::encrypt::{
    ciphertext, equality, matching, ore, Declaration as _, EncryptionDeclaration as _,
};
use stack_encrypt::index::{EqualityTerm, MatchIndex, MatchTerms, OreTerm, RangeQuery, TermError};
use stack_encrypt::kms::IdentifiedBy;
use stack_encrypt::output::{EncryptedQuery, HCons, HList, HNil, Path};
use stack_encrypt::{op, segment, CipherText, Error, NonEmpty, StackCipherText};

const EMAIL: &str = "ada@example.com";

/// Each segment of `path`, as text.
fn texts(path: &Path) -> Vec<&str> {
    path.segments()
        .iter()
        .map(|segment| segment.as_str())
        .collect()
}

/// The node under `key` of the tree of a query.
fn node<'t>(tree: &'t StackCipherText, key: &str) -> &'t StackCipherText {
    let CipherText::Map(outputs) = tree else {
        panic!("expected a map of outputs, got: {tree:?}");
    };
    outputs
        .iter()
        .find_map(|(at, node)| (at == key).then_some(node))
        .unwrap_or_else(|| panic!("expected a node under `{key}`, got: {tree:?}"))
}

/// The bytes of the term under `key` of the tree of a query.
fn tree_term(tree: &StackCipherText, key: &str) -> Vec<u8> {
    match node(tree, key) {
        CipherText::Term(term) => term.as_bytes().to_vec(),
        other => panic!("expected a term under `{key}`, got: {other:?}"),
    }
}

/// The two terms of the sequence under `key` of the tree of a query: the
/// low bound, then the high bound.
fn tree_bounds(tree: &StackCipherText, key: &str) -> (Vec<u8>, Vec<u8>) {
    match node(tree, key) {
        CipherText::Sequence(terms) => match terms.as_slice() {
            [CipherText::Term(low), CipherText::Term(high)] => {
                (low.as_bytes().to_vec(), high.as_bytes().to_vec())
            }
            other => panic!("expected two terms, got: {other:?}"),
        },
        other => panic!("expected a sequence under `{key}`, got: {other:?}"),
    }
}

/// The one term of a query output, and its path.
fn only_term<TERM>(query: EncryptedQuery<HList![TERM]>) -> (Path, TERM) {
    let (path, HCons(term, HNil)) = query.into_parts();
    (path, term)
}

mod given_a_declaration_with_the_equality_index {
    use super::*;

    #[tokio::test]
    async fn the_output_has_the_path_and_the_term_that_the_tree_route_sends() {
        let cipher = stack_cipher().await;
        let keyset = cipher.default_keyset();
        let email = ciphertext()
            .of::<String>()
            .index(equality())
            .path(label(segment!("users")))
            .path(label(segment!("email")));

        let typed: EncryptedQuery<HList![EqualityTerm]> = email
            .query::<op::Eq>()
            .encrypt(EMAIL, &keyset)
            .typed()
            .await
            .expect("the typed query should be derived");
        let tree = email
            .query::<op::Eq>()
            .encrypt(EMAIL, &keyset)
            .await
            .expect("the query should be derived");

        let term: &EqualityTerm = typed.term();
        assert_eq!(
            term.as_bytes(),
            tree_term(&tree, "eq").as_slice(),
            "the typed term should be the term that the tree route sends"
        );
        assert_eq!(
            texts(typed.path()),
            ["users", "email"],
            "the path should be the labelled path of the declaration"
        );
    }

    #[tokio::test]
    async fn a_path_that_is_not_a_label_is_not_in_the_output() {
        let cipher = stack_cipher().await;
        let keyset = cipher.default_keyset();
        let email = ciphertext()
            .of::<String>()
            .index(equality())
            .path(segment!("users"))
            .path(segment!("email"));

        let typed = email
            .query::<op::Eq>()
            .encrypt(EMAIL, &keyset)
            .typed()
            .await
            .expect("the typed query should be derived");

        assert!(
            typed.path().is_empty(),
            "a path with no label should give an empty path, got {:?}",
            texts(typed.path())
        );
    }

    #[tokio::test]
    async fn the_term_is_derived_under_the_partition_that_the_caller_gives() {
        let cipher = stack_cipher().await;
        let keyset = cipher.default_keyset();
        let email = ciphertext()
            .of::<String>()
            .index(equality())
            .path(label(segment!("users")))
            .path(label(segment!("email")))
            .partition(label(stack_encrypt::context::given::<TenantId<u64>>()));
        let typed_of = |tenant: u64| {
            email
                .query::<op::Eq>()
                .encrypt(EMAIL, &keyset)
                .typed()
                .with_partition(TenantId(tenant))
        };

        let (_, tenant_42) = only_term(typed_of(42).await.expect("the query of the tenant 42"));
        let (_, tenant_43) = only_term(typed_of(43).await.expect("the query of the tenant 43"));
        let tree = email
            .query::<op::Eq>()
            .encrypt(EMAIL, &keyset)
            .with_partition(TenantId(42u64))
            .await
            .expect("the query should be derived");

        assert_eq!(
            tenant_42.as_bytes(),
            tree_term(&tree, "eq").as_slice(),
            "the typed term should be the term that the tree route sends for the tenant 42"
        );
        assert_ne!(
            tenant_42, tenant_43,
            "another tenant should give another term"
        );
    }
}

/// A `NonEmpty` has the term of the value inside it. So a query of a
/// declaration of either type finds a row of the other.
mod given_a_plaintext_that_is_never_empty {
    use super::*;

    /// The tests for the plaintext `NonEmpty<$inside>`, and the value
    /// `$value` of the type `$inside`.
    macro_rules! tests_of_a_plaintext {
        ($module:ident, $inside:ty, $value:expr) => {
            mod $module {
                use super::*;

                /// The declaration of a value with the plaintext `$plaintext`.
                macro_rules! value {
                    ($plaintext:ty) => {
                        ciphertext()
                            .of::<$plaintext>()
                            .index(equality())
                            .path(segment!("value"))
                    };
                }

                fn not_empty() -> NonEmpty<$inside> {
                    NonEmpty::new($value).expect("the value is not empty")
                }

                #[tokio::test]
                async fn a_query_has_the_term_of_a_row_of_either_type() {
                    let cipher = stack_cipher().await;
                    let keyset = cipher.default_keyset();

                    /// The term of the query of `$given`, when the plaintext
                    /// is `$plaintext`.
                    macro_rules! query_of {
                        ($plaintext:ty, $given:expr) => {
                            only_term(
                                value!($plaintext)
                                    .query::<op::Eq>()
                                    .encrypt($given, &keyset)
                                    .typed()
                                    .await
                                    .expect("the query should be derived"),
                            )
                            .1
                        };
                    }
                    /// The term of a row with `$given`, when the plaintext is
                    /// `$plaintext`.
                    macro_rules! row_of {
                        ($plaintext:ty, $given:expr) => {{
                            let row = value!($plaintext)
                                .encrypt($given, &keyset)
                                .typed()
                                .await
                                .expect("the value should be encrypted");
                            let (_, _, HCons(term, HNil), _) = row.into_parts();
                            term
                        }};
                    }

                    let rows: [EqualityTerm; 2] = [
                        row_of!($inside, $value),
                        row_of!(NonEmpty<$inside>, not_empty()),
                    ];
                    let queries: [EqualityTerm; 4] = [
                        query_of!($inside, $value),
                        query_of!(NonEmpty<$inside>, not_empty()),
                        query_of!(NonEmpty<$inside>, &not_empty()),
                        query_of!(Option<NonEmpty<$inside>>, Some(not_empty())),
                    ];

                    for row in &rows {
                        for query in &queries {
                            assert_eq!(query, row, "the query should find the row");
                        }
                    }
                }
            }
        };
    }

    tests_of_a_plaintext!(text, String, EMAIL.to_owned());
    tests_of_a_plaintext!(bytes, Vec<u8>, vec![0u8, 7]);
}

mod given_a_declaration_with_the_match_index {
    use super::*;

    #[tokio::test]
    async fn the_output_has_the_match_term_that_the_tree_route_sends() {
        let cipher = stack_cipher().await;
        let keyset = cipher.default_keyset();
        let name = ciphertext()
            .of::<String>()
            .index(matching())
            .path(label(segment!("users")))
            .path(label(segment!("name")));

        let typed: EncryptedQuery<HList![MatchTerms<MatchIndex>]> = name
            .query::<op::Matches>()
            .encrypt("Ada Lovelace", &keyset)
            .typed()
            .await
            .expect("the typed query should be derived");
        let tree = name
            .query::<op::Matches>()
            .encrypt("Ada Lovelace", &keyset)
            .await
            .expect("the query should be derived");

        let (path, term) = only_term(typed);
        assert_eq!(
            Vec::from(term),
            tree_term(&tree, "match"),
            "the typed term should be the term that the tree route sends"
        );
        assert_eq!(
            texts(&path),
            ["users", "name"],
            "the path should be the labelled path of the declaration"
        );
    }

    #[tokio::test]
    async fn a_text_with_no_token_is_refused() {
        let cipher = stack_cipher().await;
        let keyset = cipher.default_keyset();
        let name = ciphertext()
            .of::<String>()
            .index(matching())
            .path(segment!("users"))
            .path(segment!("name"));

        let refused: Result<EncryptedQuery<HList![MatchTerms<MatchIndex>]>, Error> = name
            .query::<op::Matches>()
            .encrypt("", &keyset)
            .typed()
            .await;

        assert!(
            matches!(refused, Err(Error::Term(TermError::EmptyTermText))),
            "a text with no token should be refused on the typed route, as on the tree route: \
             {refused:?}"
        );
    }

    #[tokio::test]
    async fn a_refusal_comes_before_the_keyset_loads() {
        let (cipher, loads) = common::loads_counting_cipher().await;
        let keyset = cipher.keyset(IdentifiedBy::Name("tenant".to_string().into()));
        let name = ciphertext()
            .of::<String>()
            .index(matching())
            .path(segment!("users"))
            .path(segment!("name"));

        let refused: Result<EncryptedQuery<HList![MatchTerms<MatchIndex>]>, Error> = name
            .query::<op::Matches>()
            .encrypt("", &keyset)
            .typed()
            .await;
        let loads_when_refused = loads.load(Ordering::SeqCst);
        let derived: Result<EncryptedQuery<HList![MatchTerms<MatchIndex>]>, Error> = name
            .query::<op::Matches>()
            .encrypt("Ada", &keyset)
            .typed()
            .await;

        assert!(
            matches!(refused, Err(Error::Term(TermError::EmptyTermText))),
            "a text with no token should be refused: {refused:?}"
        );
        assert_eq!(
            loads_when_refused, 0,
            "the keyset should not load for a refused query"
        );
        assert!(derived.is_ok(), "a text with a token should be derived");
        assert_eq!(
            loads.load(Ordering::SeqCst),
            1,
            "the keyset should load for the query that is derived"
        );
    }
}

mod given_a_declaration_with_an_order_index {
    use super::*;

    #[tokio::test]
    async fn a_query_of_one_value_has_the_order_term() {
        let cipher = stack_cipher().await;
        let keyset = cipher.default_keyset();
        let age = ciphertext()
            .of::<u32>()
            .index(ore::<u32>())
            .path(segment!("users"))
            .path(segment!("age"));

        let typed: EncryptedQuery<HList![OreTerm<u32>]> = age
            .query::<op::Lt>()
            .encrypt(34u32, &keyset)
            .typed()
            .await
            .expect("the typed query should be derived");
        let tree = age
            .query::<op::Lt>()
            .encrypt(34u32, &keyset)
            .await
            .expect("the query should be derived");

        let (_, term) = only_term(typed);
        assert_eq!(
            Vec::from(term),
            tree_term(&tree, "ore"),
            "the typed term should be the term that the tree route sends"
        );
    }

    #[tokio::test]
    async fn a_query_of_a_range_has_one_range_of_the_two_bounds() {
        let cipher = stack_cipher().await;
        let keyset = cipher.default_keyset();
        let age = ciphertext()
            .of::<u32>()
            .index(ore::<u32>())
            .path(segment!("users"))
            .path(segment!("age"));

        let typed: EncryptedQuery<HList![RangeQuery<OreTerm<u32>>]> = age
            .query::<op::Between>()
            .encrypt((18u32, 65u32), &keyset)
            .typed()
            .await
            .expect("the typed query should be derived");
        let tree = age
            .query::<op::Between>()
            .encrypt((18u32, 65u32), &keyset)
            .await
            .expect("the query should be derived");

        let (_, range) = only_term(typed);
        let (low, high) = range.into_bounds();
        let (tree_low, tree_high) = tree_bounds(&tree, "ore");
        assert_eq!(
            Vec::from(low),
            tree_low,
            "the low bound should be the first term that the tree route sends"
        );
        assert_eq!(
            Vec::from(high),
            tree_high,
            "the high bound should be the second term that the tree route sends"
        );
    }
}
