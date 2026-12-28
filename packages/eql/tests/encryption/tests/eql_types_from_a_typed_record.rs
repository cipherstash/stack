//! Each field of a typed record, built into its EQL type, and the record
//! opened again from those EQL values.
//!
//! The record `accounts` has two fields: `email`, a `String` with an
//! equality index, and `age`, an `i32` with an OPE index. The record states
//! the labelled path segment `accounts`, and each field states its own. So
//! the typed output has the segment `accounts` once, around the map of the
//! two fields.
//!
//! A visitor of the test picks each entry of the map. It gives the entry to
//! the visitor that the derive writes for its EQL type, such as
//! `TextEqVisitor`. The reader gives that visitor the full path of the
//! field.
//! So `email` becomes a `TextEq` in the column `accounts`, `email`, and
//! `age` becomes an `IntegerOrd` in the column `accounts`, `age`. Each one
//! has the `hm` or `op` of the older target.
//!
//! On the way back, `into_output` gives the output of each field, with its
//! full path. The test takes off the segment that the record states, and
//! builds the output of the record from the two outputs. The declaration
//! of the record opens it.
//!
//! The visitor of an EQL type is given the sealed value of a field, not its
//! plaintext. So the compiler does not check the plaintext of a field.
//! Three tests pin what happens with the record `ledger`, whose field
//! `balance` is an `i64`:
//!
//! - With an equality index, the visitor of a `TextEq` builds one. Text
//!   has no fixed width, so the way back gives its output too. Decryption
//!   refuses it, after a key request.
//! - With an equality index, the visitor of an `IntegerEq` builds one. The
//!   way back refuses it before any key request.
//! - With an OPE index, the visitor of an `IntegerOrd` refuses the OPE term
//!   over an `i64`.

mod common;

use std::marker::PhantomData;

use eql_bindings::encryption::{IntoOutput as _, OutputError};
use eql_bindings::v4::integer::{IntegerOrd, IntegerOrdVisitor};
use eql_bindings::v4::text::{TextEq, TextEqVisitor};
use eql_bindings::Identifier;
use stack_encrypt::context::label;
use stack_encrypt::decrypt::DecryptionDeclaration as _;
use stack_encrypt::encrypt::{
    ciphertext, equality, ope, record, Declaration as _, EncryptionDeclaration as _,
    RecordDeclaration as _,
};
use stack_encrypt::index::{EqualityTerm, OpeTerm};
use stack_encrypt::output::{
    list, Encrypted, Entry, EntryVisitor, HList, HNil, Map, MapReader, Path, Reader, UnderContext,
    Visitor,
};
use stack_encrypt::{segment, Decrypt, Encrypt, EncryptInto as _, Error, SealedValue};
use zeroize::Zeroize;

/// One row of the table `ledger`.
#[derive(Debug, Clone, PartialEq, Encrypt, Decrypt, Zeroize)]
struct Ledger {
    balance: i64,
}

/// The output of a row of `ledger`, whose field `balance` has the terms
/// `TERMS`.
type LedgerOutput<TERMS> = UnderContext<HNil, Map<HList![Entry<Encrypted<i64, TERMS>>]>>;

/// A visitor that builds the field `balance` of a row with the visitor
/// `VISITOR` of an EQL type, such as `TextEqVisitor<String>`.
struct BalanceVisitor<VISITOR>(PhantomData<VISITOR>);

/// The EQL value of the field `balance` that `VISITOR` builds, once it is
/// read.
struct Balance<VISITOR>(Option<VISITOR::Value>, PhantomData<VISITOR>)
where
    VISITOR: Visitor<SealedValue>;

impl<VISITOR> Visitor<SealedValue> for BalanceVisitor<VISITOR>
where
    VISITOR: Visitor<SealedValue, Error = OutputError> + Default,
{
    type Value = Option<VISITOR::Value>;
    type Error = OutputError;

    fn map<READER>(self, entries: READER) -> Result<Option<VISITOR::Value>, OutputError>
    where
        READER: MapReader<SealedValue>,
    {
        Ok(entries
            .read_entries(Balance::<VISITOR>(None, PhantomData))?
            .0)
    }
}

impl<VISITOR> EntryVisitor<SealedValue> for Balance<VISITOR>
where
    VISITOR: Visitor<SealedValue, Error = OutputError> + Default,
{
    type Error = OutputError;

    fn entry<READER>(self, key: &str, node: READER) -> Result<Self, OutputError>
    where
        READER: Reader<SealedValue>,
    {
        match key {
            "balance" => Ok(Self(Some(node.read(VISITOR::default())?), PhantomData)),
            _ => Ok(self),
        }
    }
}

/// The number of data keys that the key source has been asked for.
fn keys_requested(calls: &std::sync::Mutex<common::Calls>) -> usize {
    let calls = calls.lock().expect("the lock");
    calls.generate.len() + calls.retrieve.len()
}

mod given_a_field_of_an_i64_read_by_the_visitor_of_a_text_eq {
    use eql_bindings::v4::text::TextEq;

    use super::*;

    /// A visitor is given the sealed value, not its plaintext. So the
    /// compiler does not check that the field is text. Text has no fixed
    /// width, so the way back does not refuse it either. Decryption refuses
    /// it, after a key request.
    #[tokio::test]
    async fn builds_a_text_eq_that_decryption_refuses_after_a_key_request() {
        let (cipher, calls) = common::cipher().await;
        let output: LedgerOutput<HList![EqualityTerm]> = record()
            .path(label(segment!("ledger")))
            .field(
                "balance",
                ciphertext()
                    .of::<i64>()
                    .index(equality())
                    .path(label(segment!("balance"))),
            )
            .encrypt(Ledger { balance: 7 }, &cipher.default_keyset())
            .typed()
            .await
            .expect("the declaration should seal the row");

        let stored: TextEq = output
            .read(BalanceVisitor::<TextEqVisitor<String>>(PhantomData))
            .expect("the visitor does not read the plaintext of the field")
            .expect("the row should have a `balance`");
        let output: Encrypted<String, HList![EqualityTerm]> = stored
            .into_output()
            .expect("text has no fixed width, so the way back should not see the plaintext");
        let before = keys_requested(&calls);
        let refused: Result<String, Error> = ciphertext()
            .of::<String>()
            .index(equality())
            .path(label(segment!("ledger")))
            .path(label(segment!("balance")))
            .decrypt_typed(output, &cipher)
            .await;

        assert!(
            matches!(refused, Err(Error::OpenedType { .. })),
            "a sealed i64 should not open as text, got: {refused:?}"
        );
        assert!(
            keys_requested(&calls) > before,
            "the refusal should come after a key request"
        );
    }
}

/// One row of the table `accounts`.
#[derive(Debug, Clone, PartialEq, Encrypt, Decrypt, Zeroize)]
struct Account {
    email: String,
    age: i32,
}

/// Ada, who is 36.
fn ada() -> Account {
    Account {
        email: "ada@example.com".to_owned(),
        age: 36,
    }
}

/// The declaration of a row of `accounts`.
macro_rules! accounts {
    () => {
        record()
            .path(label(segment!("accounts")))
            .field(
                "email",
                ciphertext()
                    .of::<String>()
                    .index(equality())
                    .path(label(segment!("email"))),
            )
            .field(
                "age",
                ciphertext()
                    .of::<i32>()
                    .index(ope::<i32>())
                    .path(label(segment!("age"))),
            )
    };
}

/// The output of the field `email`.
type Email = Encrypted<String, HList![EqualityTerm]>;

/// The output of the field `age`.
type Age = Encrypted<i32, HList![OpeTerm<i32>]>;

/// The output of a row of `accounts`: the segment `accounts` once, around
/// the map of the two fields.
type AccountOutput = UnderContext<HNil, Map<HList![Entry<Email>, Entry<Age>]>>;

/// The EQL values of a row: one for each field.
#[derive(Debug, Default)]
struct Row {
    email: Option<TextEq>,
    age: Option<IntegerOrd>,
}

/// A visitor that builds the EQL value of each field of a row.
struct RowVisitor;

impl Visitor<SealedValue> for RowVisitor {
    type Value = Row;
    type Error = OutputError;

    fn map<READER>(self, entries: READER) -> Result<Row, OutputError>
    where
        READER: MapReader<SealedValue>,
    {
        entries.read_entries(Row::default())
    }
}

impl EntryVisitor<SealedValue> for Row {
    type Error = OutputError;

    fn entry<READER>(self, key: &str, node: READER) -> Result<Self, OutputError>
    where
        READER: Reader<SealedValue>,
    {
        match key {
            "email" => Ok(Self {
                email: Some(node.read(TextEqVisitor::<String>::new())?),
                ..self
            }),
            "age" => Ok(Self {
                age: Some(node.read(IntegerOrdVisitor::<i32>::new())?),
                ..self
            }),
            _ => Ok(self),
        }
    }
}

/// The output of one field, with the segment that the record states taken
/// off its path.
fn in_the_record<CIPHERTEXT, TERMS>(
    output: Encrypted<CIPHERTEXT, TERMS>,
) -> Encrypted<CIPHERTEXT, TERMS> {
    let (ciphertext, path, terms, labels) = output.into_parts();
    let own = path.into_segments().split_off(1);
    Encrypted::from_parts(ciphertext, Path::from_segments(own), terms, labels)
}

/// The output of a row, built from the output of each field.
fn row_output(email: Email, age: Age) -> AccountOutput {
    let accounts = Path::from_texts(["accounts"]).expect("`accounts` is a segment");
    UnderContext::new(
        accounts,
        HNil,
        Map::new(list![
            Entry::new("email", in_the_record(email)),
            Entry::new("age", in_the_record(age)),
        ]),
    )
}

/// The table and the column of `i`.
fn column_of<STORED>(stored: &STORED) -> (String, String)
where
    STORED: serde::Serialize,
{
    let json = serde_json::to_value(stored).expect("an EQL value is JSON");
    let name = |key: &str| json["i"][key].as_str().expect("a name").to_owned();
    (name("t"), name("c"))
}

mod given_a_record_with_a_text_field_and_an_integer_field {
    use super::*;

    #[tokio::test]
    async fn each_field_is_built_into_its_eql_type_and_the_record_opens_again() {
        let (cipher, _) = common::cipher().await;
        let keyset = cipher.default_keyset();
        let output: AccountOutput = accounts!()
            .encrypt(ada(), &keyset)
            .typed()
            .await
            .expect("the declaration should seal the row");

        let row = output
            .read(RowVisitor)
            .expect("each field should be built into its EQL type");
        let email = row.email.expect("the row should have an `email`");
        let age = row.age.expect("the row should have an `age`");

        assert_eq!(
            column_of(&email),
            ("accounts".to_owned(), "email".to_owned()),
            "the `i` of the email should be the path of the record, then the path of the field"
        );
        assert_eq!(
            column_of(&age),
            ("accounts".to_owned(), "age".to_owned()),
            "the `i` of the age should be the path of the record, then the path of the field"
        );

        let older_email: TextEq = ada()
            .email
            .encrypt_into_with_context(
                &keyset,
                Identifier::for_column("accounts", "email").expect("a column"),
            )
            .await
            .expect("the older target should seal the email");
        let older_age: IntegerOrd = ada()
            .age
            .encrypt_into_with_context(
                &keyset,
                Identifier::for_column("accounts", "age").expect("a column"),
            )
            .await
            .expect("the older target should seal the age");
        assert_eq!(
            email.hm, older_email.hm,
            "the email should have the `hm` of the older target"
        );
        assert_eq!(
            age.op, older_age.op,
            "the age should have the `op` of the older target"
        );

        let email: Email = email.into_output().expect("the output of the email");
        let age: Age = age.into_output().expect("the output of the age");
        let opened: Account = accounts!()
            .decrypt_typed(row_output(email, age), &cipher)
            .await
            .expect("the declaration of the record should open the row");

        assert_eq!(
            opened,
            ada(),
            "the row should open to the value that it sealed"
        );
    }
}

mod given_a_field_of_an_i64_read_by_the_visitor_of_an_integer_eq {
    use eql_bindings::v4::integer::{IntegerEq, IntegerEqVisitor};
    use stack_encrypt::SealedValueError;

    use super::*;

    /// A visitor is given the sealed value, not its plaintext. So the
    /// compiler does not check that the field is an `i32`. The way back
    /// refuses the value, before any key request: a sealed `i64` does not
    /// have the length of an `i32`.
    #[tokio::test]
    async fn builds_an_integer_eq_that_the_way_back_refuses_before_any_key_request() {
        let (cipher, calls) = common::cipher().await;
        let output: LedgerOutput<HList![EqualityTerm]> = record()
            .path(label(segment!("ledger")))
            .field(
                "balance",
                ciphertext()
                    .of::<i64>()
                    .index(equality())
                    .path(label(segment!("balance"))),
            )
            .encrypt(Ledger { balance: i64::MAX }, &cipher.default_keyset())
            .typed()
            .await
            .expect("the declaration should seal the row");

        let stored: IntegerEq = output
            .read(BalanceVisitor::<IntegerEqVisitor<i32>>(PhantomData))
            .expect("the visitor does not read the plaintext of the field")
            .expect("the row should have a `balance`");
        let before = keys_requested(&calls);
        let refused: Result<Encrypted<i32, HList![EqualityTerm]>, _> = stored.into_output();

        assert!(
            matches!(
                refused,
                Err(OutputError::SealedValue(
                    SealedValueError::PlaintextLength { .. }
                ))
            ),
            "the sealed value of an i64 should be refused as an i32, got: {:?}",
            refused.err()
        );
        assert_eq!(
            keys_requested(&calls),
            before,
            "the refusal should come before any key request"
        );
    }
}

mod given_a_field_with_an_ope_term_over_an_i64_read_by_the_visitor_of_an_integer_ord {
    use stack_encrypt::output::Term;

    use super::*;

    /// An `IntegerOrd` stores an OPE term over an `i32`. The visitor reads
    /// the type of each term. So it refuses an OPE term over an `i64` when
    /// the value is built.
    #[tokio::test]
    async fn is_refused_when_it_is_built() {
        let (cipher, _) = common::cipher().await;
        let output: LedgerOutput<HList![OpeTerm<i64>]> = record()
            .path(label(segment!("ledger")))
            .field(
                "balance",
                ciphertext()
                    .of::<i64>()
                    .index(ope::<i64>())
                    .path(label(segment!("balance"))),
            )
            .encrypt(Ledger { balance: 7 }, &cipher.default_keyset())
            .typed()
            .await
            .expect("the declaration should seal the row");

        let refused = output.read(BalanceVisitor::<IntegerOrdVisitor<i32>>(PhantomData));

        assert!(
            matches!(
                refused,
                Err(OutputError::TermNotStored { key }) if key == <OpeTerm<i64> as Term>::KEY
            ),
            "an OPE term over an i64 should not be stored in an IntegerOrd, got: {:?}",
            refused.err()
        );
    }
}
