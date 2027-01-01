//! A query of a field into a query struct:
//! `keyset.encrypt_with(EncryptedPerson::EMAIL.query::<op::Eq>(), value)`.
//!
//! A query struct is the operand of a query, such as the value that SQL
//! compares a column with. It stores the terms of the query, and may store
//! its path. It has no sealed value and no label.
//!
//! `#[derive(QueryTarget)]` writes the code of each query struct here:
//!
//! - `Satisfies<OP, Self>` for the stored type of each field that it
//!   queries, from `#[stash(satisfies(OP = Stored))]`. The call finds the
//!   query struct from that impl, so the `let` names no type.
//! - `DeclaredQuery<FIELD, OP, PLAINTEXT>` for each
//!   `#[stash(plaintext = ..)]`: the declaration of the query of a
//!   `PLAINTEXT`, from the declaration of the field.
//! - `Transcode<NoCiphertext, ..>` and its visitor: the struct, built from
//!   the path and the terms.
//!
//! | Query struct | Operator | Its terms |
//! |---|---|---|
//! | `TextEqQuery` | `op::Eq`, on an email and on a nickname | the equality term |
//! | `CityQuery` | `op::Eq`, on a city, with no path field | the equality term |
//! | `BioQuery` | `op::Matches` | the match terms |
//! | `AgeQuery` | `op::Lt`, `op::Lte`, `op::Gt`, `op::Gte`, and `op::Eq` | the ORE term |
//! | `AgeRangeQuery` | `op::Between` | the ORE terms of the low bound and of the high bound |
//! | `IntegerRange` | `op::Between`, on a count of visits | the ORE terms of the low bound and of the high bound |
//!
//! The calls that do not compile are in `tests/ui/query_struct_*.rs`.

mod common;

use std::sync::atomic::Ordering;

use common::stack_cipher;
use stack_encrypt::context::TenantId;
use stack_encrypt::index::{DefaultMatch, EqualityTerm, MatchTerms, OreTerm, TermError};
use stack_encrypt::kms::IdentifiedBy;
use stack_encrypt::output::stored::TranscodeError;
use stack_encrypt::output::Path;
use stack_encrypt::target::{EncryptTarget, QueryTarget};
use stack_encrypt::{op, Decrypt, Encrypt, Error, SealedValue};
use zeroize::Zeroize;

/// The plaintext of one person.
#[derive(Debug, Clone, PartialEq, Encrypt, Decrypt, Zeroize)]
struct Person {
    id: u64,
    email: String,
    nickname: String,
    city: String,
    bio: String,
    age: i32,
    visits: u32,
}

/// Ada, the person 7, who is 36.
fn ada() -> Person {
    Person {
        id: 7,
        email: "ada@example.com".to_owned(),
        nickname: "Countess".to_owned(),
        city: "London".to_owned(),
        bio: "Ada Lovelace wrote the first program".to_owned(),
        age: 36,
        visits: 12,
    }
}

/// An email as a field of a record stores it, with an equality term.
#[derive(Debug, Clone, EncryptTarget)]
#[stash(plaintext = String, error = TranscodeError)]
struct Email {
    path: Path,
    sealed: SealedValue,
    tenant: TenantId<u64>,
    hm: EqualityTerm,
}

/// A nickname as a field of a record stores it, with an equality term.
/// It is another stored type than `Email`, with the same query struct.
#[derive(Debug, Clone, EncryptTarget)]
#[stash(plaintext = String, error = TranscodeError)]
struct Nickname {
    path: Path,
    sealed: SealedValue,
    tenant: TenantId<u64>,
    hm: EqualityTerm,
}

/// A city as a field of a record stores it, with an equality term. Its
/// query struct has no path field.
#[derive(Debug, Clone, EncryptTarget)]
#[stash(plaintext = String, error = TranscodeError)]
struct City {
    path: Path,
    sealed: SealedValue,
    tenant: TenantId<u64>,
    hm: EqualityTerm,
}

/// A bio as a field of a record stores it, with the match terms of its
/// words.
#[derive(Debug, Clone, EncryptTarget)]
#[stash(plaintext = String, error = TranscodeError)]
struct Bio {
    path: Path,
    sealed: SealedValue,
    tenant: TenantId<u64>,
    bf: MatchTerms<DefaultMatch>,
}

/// An age as a field of a record stores it, with an ORE term.
#[derive(Debug, Clone, EncryptTarget)]
#[stash(plaintext = i32, error = TranscodeError)]
struct Age {
    path: Path,
    sealed: SealedValue,
    tenant: TenantId<u64>,
    ore: OreTerm<i32>,
}

/// A count as a field of a record stores it, with an ORE term.
#[derive(Debug, Clone, EncryptTarget)]
#[stash(plaintext = u32, error = TranscodeError)]
struct IntegerOrd {
    path: Path,
    sealed: SealedValue,
    tenant: TenantId<u64>,
    ore: OreTerm<u32>,
}

/// One person as a stored record of `people`. The caller gives the
/// tenant.
#[derive(Debug, Clone, EncryptTarget)]
#[stash(record = Person, path = "people", partition(label, TenantId<u64>))]
struct EncryptedPerson {
    #[stash(passthrough)]
    id: u64,
    email: Email,
    nickname: Nickname,
    city: City,
    bio: Bio,
    age: Age,
    visits: IntegerOrd,
}

/// Ada as a stored record of the tenant 42.
async fn sealed_ada(
    keyset: &stack_encrypt::KeysetCipher<'_, stack_encrypt::kms::FakeDataKeySource>,
) -> EncryptedPerson {
    keyset
        .encrypt_stored(ada())
        .with_partition(TenantId(42u64))
        .await
        .expect("the call should seal Ada")
}

/// The operand of `=` on an email or a nickname: its path and its
/// equality term.
#[derive(Debug, PartialEq, QueryTarget)]
#[stash(plaintext = String, satisfies(op::Eq = Email, op::Eq = Nickname))]
struct TextEqQuery {
    i: Path,
    hm: EqualityTerm,
}

/// The operand of `=` on a city: its equality term alone. The query drops
/// the path.
///
/// It derives `EncryptTarget` too, as the query types of EQL do. The older
/// half of `EncryptTarget` and `QueryTarget` both read `plaintext`. The
/// older half ignores `satisfies`.
#[derive(Debug, PartialEq, EncryptTarget, QueryTarget)]
#[stash(plaintext = String, satisfies(op::Eq = City))]
struct CityQuery {
    hm: EqualityTerm,
}

/// The operand of a match on a bio: its path and its match terms.
#[derive(Debug, PartialEq, QueryTarget)]
#[stash(plaintext = String, satisfies(op::Matches = Bio))]
struct BioQuery {
    i: Path,
    bf: MatchTerms<DefaultMatch>,
}

/// The operand of `<`, `<=`, `>`, `>=`, and `=` on an age: its version,
/// its path, and its ORE term.
#[derive(Debug, PartialEq, QueryTarget)]
#[stash(plaintext = i32, satisfies((op::Lt, op::Lte, op::Gt, op::Gte, op::Eq) = Age))]
struct AgeQuery {
    #[stash(default = Self::VERSION)]
    version: u8,
    i: Path,
    ore: OreTerm<i32>,
}

impl AgeQuery {
    /// The version of each operand of an age.
    const VERSION: u8 = 1;
}

/// The operand of `BETWEEN` on an age: its path, and the ORE terms of the
/// two bounds. Its query takes a pair of two ages.
#[derive(Debug, PartialEq, QueryTarget)]
#[stash(plaintext = (i32, i32), satisfies(op::Between = Age))]
struct AgeRangeQuery {
    i: Path,
    #[stash(low)]
    lo: OreTerm<i32>,
    #[stash(high)]
    hi: OreTerm<i32>,
}

/// The operand of `BETWEEN` on a count: the ORE terms of the two bounds.
/// Its query takes a pair of two counts.
#[derive(Debug, PartialEq, QueryTarget)]
#[stash(plaintext = (u32, u32), satisfies(op::Between = IntegerOrd))]
struct IntegerRange {
    #[stash(low)]
    lo: OreTerm<u32>,
    #[stash(high)]
    hi: OreTerm<u32>,
}

/// Each segment of `path`, as text.
fn texts(path: &Path) -> Vec<&str> {
    path.segments()
        .iter()
        .map(|segment| segment.as_str())
        .collect()
}

mod given_an_equality_query_struct {
    use super::*;

    #[tokio::test]
    async fn the_query_struct_is_inferred_from_the_stored_type_of_the_field() {
        let cipher = stack_cipher().await;
        let keyset = cipher.default_keyset();
        let stored = sealed_ada(&keyset).await;

        let operand = keyset
            .encrypt_with(EncryptedPerson::EMAIL.query::<op::Eq>(), "ada@example.com")
            .with_partition(TenantId(42u64))
            .await
            .expect("the query should be derived");

        assert_eq!(
            operand.hm, stored.email.hm,
            "the query should have the term that the record stores for the same email"
        );
        assert_eq!(
            operand.i, stored.email.path,
            "the query should have the path of the field"
        );
        assert_eq!(
            texts(&operand.i),
            ["people", "email"],
            "the path should be the path of the record, then the field"
        );
    }

    #[tokio::test]
    async fn a_string_and_a_borrow_of_one_pick_the_query_of_a_string() {
        let cipher = stack_cipher().await;
        let keyset = cipher.default_keyset();
        let email = String::from("ada@example.com");

        let owned = keyset
            .encrypt_with(EncryptedPerson::EMAIL.query::<op::Eq>(), email.clone())
            .with_partition(TenantId(42u64))
            .await
            .expect("the query of a `String` should be derived");
        let borrowed = keyset
            .encrypt_with(EncryptedPerson::EMAIL.query::<op::Eq>(), &email)
            .with_partition(TenantId(42u64))
            .await
            .expect("the query of a `&String` should be derived");

        assert_eq!(
            owned, borrowed,
            "a borrow should give the query struct of the owned value"
        );
    }

    #[tokio::test]
    async fn the_term_is_derived_under_the_partition() {
        let cipher = stack_cipher().await;
        let keyset = cipher.default_keyset();
        let stored = sealed_ada(&keyset).await;

        let other_tenant: TextEqQuery = keyset
            .encrypt_with(EncryptedPerson::EMAIL.query::<op::Eq>(), "ada@example.com")
            .with_partition(TenantId(43u64))
            .await
            .expect("the query should be derived");

        assert_ne!(
            other_tenant.hm, stored.email.hm,
            "the query of another tenant should not find the email of the tenant 42"
        );
    }

    #[tokio::test]
    async fn the_query_struct_has_the_term_of_the_typed_query() {
        let cipher = stack_cipher().await;
        let keyset = cipher.default_keyset();

        let operand: TextEqQuery = keyset
            .encrypt_with(EncryptedPerson::EMAIL.query::<op::Eq>(), "ada@example.com")
            .with_partition(TenantId(42u64))
            .await
            .expect("the query should be derived");
        let typed = EncryptedPerson::EMAIL
            .query::<op::Eq>()
            .encrypt("ada@example.com", &keyset)
            .typed()
            .with_partition(TenantId(42u64))
            .await
            .expect("the typed query should be derived");

        let term: &EqualityTerm = typed.term();
        assert_eq!(
            &operand.hm, term,
            "the query struct should have the term of the typed query of the field"
        );
    }
}

mod given_a_query_struct_of_two_stored_types {
    use super::*;

    #[tokio::test]
    async fn the_query_of_a_nickname_is_inferred_as_the_query_struct_of_an_email() {
        let cipher = stack_cipher().await;
        let keyset = cipher.default_keyset();
        let stored = sealed_ada(&keyset).await;

        let operand = keyset
            .encrypt_with(EncryptedPerson::NICKNAME.query::<op::Eq>(), "Countess")
            .with_partition(TenantId(42u64))
            .await
            .expect("the query should be derived");
        let _: &TextEqQuery = &operand;

        assert_eq!(
            operand.hm, stored.nickname.hm,
            "the query should have the term that the record stores for the same nickname"
        );
        assert_eq!(
            texts(&operand.i),
            ["people", "nickname"],
            "the path should be the path of the record, then the field"
        );
    }
}

mod given_a_query_struct_with_no_path_field {
    use super::*;

    #[tokio::test]
    async fn the_query_struct_has_the_term_that_the_record_stores() {
        let cipher = stack_cipher().await;
        let keyset = cipher.default_keyset();
        let stored = sealed_ada(&keyset).await;

        let operand = keyset
            .encrypt_with(EncryptedPerson::CITY.query::<op::Eq>(), "London")
            .with_partition(TenantId(42u64))
            .await
            .expect("the query should be derived, with its path dropped");
        let _: &CityQuery = &operand;

        assert_eq!(
            operand.hm, stored.city.hm,
            "the query should have the term that the record stores for the same city"
        );
    }
}

mod given_a_query_struct_of_several_operators {
    use super::*;

    #[tokio::test]
    async fn each_operator_of_the_order_index_gives_the_query_struct() {
        let cipher = stack_cipher().await;
        let keyset = cipher.default_keyset();
        let stored = sealed_ada(&keyset).await;

        let below = keyset
            .encrypt_with(EncryptedPerson::AGE.query::<op::Lt>(), 40)
            .with_partition(TenantId(42u64))
            .await
            .expect("the query of `<` should be derived");
        let above = keyset
            .encrypt_with(EncryptedPerson::AGE.query::<op::Gte>(), 30)
            .with_partition(TenantId(42u64))
            .await
            .expect("the query of `>=` should be derived");
        let equal = keyset
            .encrypt_with(EncryptedPerson::AGE.query::<op::Eq>(), 36)
            .with_partition(TenantId(42u64))
            .await
            .expect("the query of `=` should be derived");
        let _: [&AgeQuery; 3] = [&below, &above, &equal];

        assert!(
            stored.age.ore < below.ore,
            "the stored age, 36, should be below the operand of `< 40`"
        );
        assert!(
            stored.age.ore > above.ore,
            "the stored age, 36, should be above the operand of `>= 30`"
        );
        assert_eq!(
            equal.ore, stored.age.ore,
            "the operand of `= 36` should be the term that the record stores for 36"
        );
        assert_eq!(
            equal.version,
            AgeQuery::VERSION,
            "the operand should have the version of its default"
        );
    }
}

mod given_a_match_query_struct {
    use super::*;

    #[tokio::test]
    async fn the_stored_terms_contain_the_query_of_a_word_of_the_bio() {
        let cipher = stack_cipher().await;
        let keyset = cipher.default_keyset();
        let stored = sealed_ada(&keyset).await;
        let query_of = |text: &'static str| {
            keyset
                .encrypt_with(EncryptedPerson::BIO.query::<op::Matches>(), text)
                .with_partition(TenantId(42u64))
        };

        let found: BioQuery = query_of("Lovelace")
            .await
            .expect("the query should be derived");
        let missed: BioQuery = query_of("Hopper")
            .await
            .expect("the query should be derived");

        assert!(
            stored.bio.bf.contains(&found.bf),
            "the stored terms should contain the query of a word of the bio"
        );
        assert!(
            !stored.bio.bf.contains(&missed.bf),
            "the stored terms should not contain the query of another word"
        );
        assert_eq!(
            texts(&found.i),
            ["people", "bio"],
            "the path should be the path of the record, then the field"
        );
    }

    #[tokio::test]
    async fn a_refusal_of_the_typed_query_comes_before_the_keyset_loads() {
        let (cipher, loads) = common::loads_counting_cipher().await;
        let keyset = cipher.keyset(IdentifiedBy::Name("tenant".to_string().into()));
        let query_of = |text: &'static str| {
            EncryptedPerson::BIO
                .query::<op::Matches>()
                .encrypt(text, &keyset)
                .typed()
                .with_partition(TenantId(42u64))
        };

        let refused = query_of("").await;
        let loads_when_refused = loads.load(Ordering::SeqCst);
        let derived = query_of("Lovelace").await;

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

mod given_a_range_query_struct {
    use super::*;

    #[tokio::test]
    async fn the_low_and_the_high_bound_compare_with_the_stored_term() {
        let cipher = stack_cipher().await;
        let keyset = cipher.default_keyset();
        let stored = sealed_ada(&keyset).await;

        let operand: AgeRangeQuery = keyset
            .encrypt_with(EncryptedPerson::AGE.query::<op::Between>(), (30, 40))
            .with_partition(TenantId(42u64))
            .await
            .expect("the query should be derived");

        assert!(
            operand.lo < stored.age.ore,
            "the low bound, 30, should be below the stored age, 36"
        );
        assert!(
            operand.hi > stored.age.ore,
            "the high bound, 40, should be above the stored age, 36"
        );
        assert_eq!(
            texts(&operand.i),
            ["people", "age"],
            "the path should be the path of the record, then the field"
        );
    }

    #[tokio::test]
    async fn the_bounds_are_the_terms_of_each_value_alone() {
        let cipher = stack_cipher().await;
        let keyset = cipher.default_keyset();

        let range: AgeRangeQuery = keyset
            .encrypt_with(EncryptedPerson::AGE.query::<op::Between>(), (36, 37))
            .with_partition(TenantId(42u64))
            .await
            .expect("the query should be derived");
        let stored = sealed_ada(&keyset).await;

        assert_eq!(
            range.lo, stored.age.ore,
            "the low bound, 36, should be the term that the record stores for 36"
        );
        assert_ne!(
            range.hi, stored.age.ore,
            "the high bound, 37, should not be the term of 36"
        );
    }
}

mod given_a_range_query_struct_of_a_pair_of_counts {
    use super::*;

    #[tokio::test]
    async fn the_query_of_a_pair_of_counts_builds_the_range() {
        let cipher = stack_cipher().await;
        let keyset = cipher.default_keyset();
        let stored = sealed_ada(&keyset).await;

        let range = keyset
            .encrypt_with(
                EncryptedPerson::VISITS.query::<op::Between>(),
                (12u32, 20u32),
            )
            .with_partition(TenantId(42u64))
            .await
            .expect("the query should be derived");

        let IntegerRange { lo, hi } = &range;
        assert_eq!(
            lo, &stored.visits.ore,
            "the low bound, 12, should be the term that the record stores for 12"
        );
        assert!(
            hi > lo,
            "the high bound, 20, should be above the low bound, 12"
        );
        assert!(
            range.hi > stored.visits.ore,
            "the high bound, 20, should be above the stored count, 12"
        );
    }
}
