//! A query of a field into a query struct:
//! `keyset.encrypt_with(EncryptedPerson::EMAIL.query::<op::Eq>(), value)`.
//!
//! A query struct is the operand of a query, such as the value that SQL
//! compares a column with. It stores a path and the terms of the query. It
//! has no sealed value and no label.
//!
//! The query structs here are written by hand, with the impls that a
//! derive of a query struct writes:
//!
//! - `Satisfies<OP, Self>` for the stored type of each field that it
//!   queries. The call finds the query struct from that impl, so the `let`
//!   names no type.
//! - `DeclaredQuery<FIELD, OP, PLAINTEXT>`: the declaration of the query
//!   of a `PLAINTEXT`, from the declaration of the field. The query of an
//!   email or a bio takes a `String`. The query of a range of ages takes a
//!   pair of two `i32` bounds.
//! - `Transcode<NoCiphertext, ..>` and its visitor: the struct, built from
//!   the path and the terms.
//!
//! | Query struct | Operator | Its terms |
//! |---|---|---|
//! | `EmailQuery` | `op::Eq` | the equality term |
//! | `BioQuery` | `op::Matches` | the match terms |
//! | `AgeRangeQuery` | `op::Between` | the ORE terms of the low bound and of the high bound |
//!
//! The calls that do not compile are in `tests/ui/query_struct_*.rs`.

mod common;

use std::sync::atomic::Ordering;

use common::stack_cipher;
use stack_encrypt::context::TenantId;
use stack_encrypt::encrypt::{DeclaredOutput, Encrypts, Queries};
use stack_encrypt::index::{
    DefaultMatch, EqualityTerm, MatchTerms, OreTerm, RangeQuery, TermError,
};
use stack_encrypt::kms::IdentifiedBy;
use stack_encrypt::output::stored::{DeclaredQuery, Satisfies, TranscodeError};
use stack_encrypt::output::{
    EncryptedQuery, HList, HNil, Label, NoCiphertext, OutputVisitor, OutputsReader, Path, Term,
    Transcode, Visitor,
};
use stack_encrypt::target::EncryptTarget;
use stack_encrypt::{op, Decrypt, Encrypt, Error, SealedValue};
use zeroize::Zeroize;

/// The plaintext of one person.
#[derive(Debug, Clone, PartialEq, Encrypt, Decrypt, Zeroize)]
struct Person {
    id: u64,
    email: String,
    bio: String,
    age: i32,
}

/// Ada, the person 7, who is 36.
fn ada() -> Person {
    Person {
        id: 7,
        email: "ada@example.com".to_owned(),
        bio: "Ada Lovelace wrote the first program".to_owned(),
        age: 36,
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

/// One person as a stored record of `people`. The caller gives the
/// tenant.
#[derive(Debug, Clone, EncryptTarget)]
#[stash(record = Person, path = "people", partition(label, TenantId<u64>))]
struct EncryptedPerson {
    #[stash(passthrough)]
    id: u64,
    email: Email,
    bio: Bio,
    age: Age,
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

/// What a visitor of a query struct collects: the path, and one term of
/// the kind `TERM` for the field `field`.
struct Collected<TERM> {
    field: &'static str,
    path: Option<Path>,
    term: Option<TERM>,
}

impl<TERM> Collected<TERM> {
    /// Nothing collected, for the term field `field`.
    fn for_field(field: &'static str) -> Self {
        Self {
            field,
            path: None,
            term: None,
        }
    }

    /// The path and the term, or the refusal of a missing one.
    fn into_parts(self) -> Result<(Path, TERM), TranscodeError> {
        let path = self.path.ok_or(TranscodeError::PathMissing)?;
        let term = self
            .term
            .ok_or(TranscodeError::TermMissing { field: self.field })?;
        Ok((path, term))
    }
}

/// A query struct takes its path and one term of the kind `TERM`. It
/// refuses a label, a second term, and a term of another kind.
impl<TERM: Term> OutputVisitor<NoCiphertext> for Collected<TERM> {
    type Error = TranscodeError;

    fn ciphertext(self, leaf: NoCiphertext) -> Result<Self, TranscodeError> {
        match leaf {}
    }

    fn path(mut self, path: Path) -> Result<Self, TranscodeError> {
        self.path = Some(path);
        Ok(self)
    }

    fn label<LABEL: Label>(self, _: &LABEL) -> Result<Self, TranscodeError> {
        Err(TranscodeError::LabelNotStored { key: LABEL::KEY })
    }

    fn term<GIVEN: Term>(mut self, term: GIVEN) -> Result<Self, TranscodeError> {
        match term.downcast::<TERM>() {
            Ok(term) if self.term.is_none() => {
                self.term = Some(term);
                Ok(self)
            }
            _ => Err(TranscodeError::TermNotStored {
                term: std::any::type_name::<GIVEN>(),
            }),
        }
    }
}

/// The operand of `=` on an email: its path and its equality term.
#[derive(Debug, PartialEq)]
struct EmailQuery {
    i: Path,
    hm: EqualityTerm,
}

/// An email is compared with `=` through an `EmailQuery`.
impl Satisfies<op::Eq, EmailQuery> for Email {}

/// The query of the equality index of the field, of a `String`. A `&str`
/// picks this impl too.
impl<FIELD> DeclaredQuery<FIELD, op::Eq, String> for EmailQuery
where
    FIELD: Queries<op::Eq> + Clone,
    FIELD::Query: DeclaredOutput<HNil, HNil> + Encrypts<String>,
{
    type Declaration = FIELD::Query;

    fn declaration(field: FIELD) -> FIELD::Query {
        field.query::<op::Eq>()
    }
}

/// Builds an `EmailQuery` from its path and its equality term.
struct EmailQueryVisitor;

impl Visitor<NoCiphertext> for EmailQueryVisitor {
    type Value = EmailQuery;
    type Error = TranscodeError;

    fn encrypted<READER: OutputsReader<NoCiphertext>>(
        self,
        reader: READER,
    ) -> Result<EmailQuery, TranscodeError> {
        let (i, hm) = reader
            .read_outputs(Collected::<EqualityTerm>::for_field("hm"))?
            .into_parts()?;
        Ok(EmailQuery { i, hm })
    }
}

impl Transcode<NoCiphertext, EncryptedQuery<HList![EqualityTerm]>> for EmailQuery {
    type Visitor = EmailQueryVisitor;

    fn visitor() -> EmailQueryVisitor {
        EmailQueryVisitor
    }
}

/// The operand of a match on a bio: its path and its match terms.
#[derive(Debug, PartialEq)]
struct BioQuery {
    i: Path,
    bf: MatchTerms<DefaultMatch>,
}

/// A bio is matched through a `BioQuery`.
impl Satisfies<op::Matches, BioQuery> for Bio {}

/// The query of the match index of the field, of a `String`.
impl<FIELD> DeclaredQuery<FIELD, op::Matches, String> for BioQuery
where
    FIELD: Queries<op::Matches> + Clone,
    FIELD::Query: DeclaredOutput<HNil, HNil> + Encrypts<String>,
{
    type Declaration = FIELD::Query;

    fn declaration(field: FIELD) -> FIELD::Query {
        field.query::<op::Matches>()
    }
}

/// Builds a `BioQuery` from its path and its match terms.
struct BioQueryVisitor;

impl Visitor<NoCiphertext> for BioQueryVisitor {
    type Value = BioQuery;
    type Error = TranscodeError;

    fn encrypted<READER: OutputsReader<NoCiphertext>>(
        self,
        reader: READER,
    ) -> Result<BioQuery, TranscodeError> {
        let (i, bf) = reader
            .read_outputs(Collected::<MatchTerms<DefaultMatch>>::for_field("bf"))?
            .into_parts()?;
        Ok(BioQuery { i, bf })
    }
}

impl Transcode<NoCiphertext, EncryptedQuery<HList![MatchTerms<DefaultMatch>]>> for BioQuery {
    type Visitor = BioQueryVisitor;

    fn visitor() -> BioQueryVisitor {
        BioQueryVisitor
    }
}

/// The operand of `BETWEEN` on an age: its path, and the ORE terms of the
/// two bounds.
#[derive(Debug, PartialEq)]
struct AgeRangeQuery {
    i: Path,
    lo: OreTerm<i32>,
    hi: OreTerm<i32>,
}

/// An age is compared with `BETWEEN` through an `AgeRangeQuery`.
impl Satisfies<op::Between, AgeRangeQuery> for Age {}

/// The query of the order index of the field, of a pair of two `i32`
/// bounds.
impl<FIELD> DeclaredQuery<FIELD, op::Between, (i32, i32)> for AgeRangeQuery
where
    FIELD: Queries<op::Between> + Clone,
    FIELD::Query: DeclaredOutput<HNil, HNil> + Encrypts<(i32, i32)>,
{
    type Declaration = FIELD::Query;

    fn declaration(field: FIELD) -> FIELD::Query {
        field.query::<op::Between>()
    }
}

/// Builds an `AgeRangeQuery` from its path and the range of its bounds.
struct AgeRangeQueryVisitor;

impl Visitor<NoCiphertext> for AgeRangeQueryVisitor {
    type Value = AgeRangeQuery;
    type Error = TranscodeError;

    fn encrypted<READER: OutputsReader<NoCiphertext>>(
        self,
        reader: READER,
    ) -> Result<AgeRangeQuery, TranscodeError> {
        let (i, range) = reader
            .read_outputs(Collected::<RangeQuery<OreTerm<i32>>>::for_field("lo"))?
            .into_parts()?;
        let (lo, hi) = range.into_bounds();
        Ok(AgeRangeQuery { i, lo, hi })
    }
}

impl Transcode<NoCiphertext, EncryptedQuery<HList![RangeQuery<OreTerm<i32>>]>> for AgeRangeQuery {
    type Visitor = AgeRangeQueryVisitor;

    fn visitor() -> AgeRangeQueryVisitor {
        AgeRangeQueryVisitor
    }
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

        let other_tenant: EmailQuery = keyset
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

        let operand: EmailQuery = keyset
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
