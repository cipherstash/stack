//! The typed output of a record and of a sequence.
//!
//! `record().field(..)` returns a `Map` with one `Entry` for each field, in
//! the order of the declaration, in an `UnderContext`. `sequence().each(..)`
//! returns a `Vec`. A labelled path segment or a label that a record states
//! is stored once, in the `UnderContext` around the map. No value inside has
//! a copy. A record that states nothing has an empty path and no label
//! there. A visitor is still given every label and the full path of each
//! value.
//!
//! The typed route and the tree route seal each value under the same key
//! descriptor and the same AAD. So a scalar sealed by one route opens by the
//! other.

mod common;

use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex};

use common::{counting_cipher, recording_cipher, RecordingSource, SentDescriptors};
use recipher_aead::plaintext::{AnySink, Physical};
use stack_encrypt::context::{given, label, TenantId, UniqueId};
use stack_encrypt::decrypt::DecryptionDeclaration as _;
use stack_encrypt::encrypt::{
    ciphertext, equality, matching, ope, ore, ore_block, record, sequence, Declaration as _,
    EncryptionDeclaration as _, MatchIndex, RecordDeclaration as _,
};
use stack_encrypt::error::refusal::{Reason, Step};
use stack_encrypt::index::{EqualityTerm, MatchTerms, OpeTerm, OreBlockTerm, OreTerm};
use stack_encrypt::output::{
    Ciphertext, Encrypted, Entry, EntryVisitor, Get, HCons, HList, HNil, IntoLeaf, Label, Map,
    MapReader, OutputVisitor, OutputsReader, Path, Reader, SequenceReader, Term, UnderContext,
    UnsupportedShape, Visitor,
};
use stack_encrypt::{
    segment, CipherText, Decrypt, Encrypt, Error, SealedValue, StackCipher, StackCipherText,
};
use zeroize::Zeroize;

/// A cipher over a key source that records each key request.
type Cipher = StackCipher<RecordingSource>;

#[derive(Debug, Clone, PartialEq, Encrypt, Decrypt, Zeroize)]
struct User {
    email: String,
    name: Option<String>,
    tags: Vec<String>,
}

fn ada() -> User {
    User {
        email: "ada@example.com".to_owned(),
        name: Some("Ada".to_owned()),
        tags: vec!["admin".to_owned(), "staff".to_owned()],
    }
}

fn grace() -> User {
    User {
        email: "grace@example.com".to_owned(),
        name: None,
        tags: Vec::new(),
    }
}

/// The number of requests for the keys of a decryption.
fn retrieve_calls(sent: &Arc<Mutex<SentDescriptors>>) -> usize {
    sent.lock().expect("the lock").retrieve.len()
}

/// The users record: a labelled path and a labelled tenant that the caller
/// gives, both stated on the record.
macro_rules! user {
    () => {
        record()
            .path(label(segment!("users")))
            .partition(label(given::<TenantId<u64>>()))
            .field(
                "email",
                ciphertext().of::<String>().path(label(segment!("email"))),
            )
            .field(
                "name",
                ciphertext()
                    .of::<Option<String>>()
                    .path(label(segment!("name"))),
            )
            .field(
                "tags",
                sequence().each(ciphertext().of::<String>().path(label(segment!("tags")))),
            )
    };
}

/// Many rows of users.
macro_rules! users {
    () => {
        sequence().each(user!())
    };
}

/// One text of a field, with the path segment that it states.
type Text = Encrypted<String>;

/// One text of a field that may be null.
type TextOrNull = Encrypted<Option<String>>;

/// The output of one user: the path `users` and the tenant once, around the
/// map of the three fields.
type UserOutput = UnderContext<
    HList![TenantId<u64>],
    Map<HList![Entry<Text>, Entry<TextOrNull>, Entry<Vec<Text>>]>,
>;

/// The output of a record of two fields that states nothing: an empty path
/// and no label, around the map.
type TwoFields = UnderContext<HNil, Map<HList![Entry<Text>, Entry<TextOrNull>]>>;

/// The output of many rows of users.
type UsersOutput = Vec<UserOutput>;

/// The map of the output of a record that states nothing.
fn map_of<ENTRIES>(output: UnderContext<HNil, Map<ENTRIES>>) -> Map<ENTRIES> {
    let (_, HNil, map) = output.into_parts();
    map
}

/// The entries of the output of a record that states nothing.
fn entries_of<ENTRIES>(output: UnderContext<HNil, Map<ENTRIES>>) -> ENTRIES {
    map_of(output).into_entries()
}

/// `map` as the output of a record that states nothing: an empty path and
/// no label, around the map.
fn stating_nothing<ENTRIES>(map: Map<ENTRIES>) -> UnderContext<HNil, Map<ENTRIES>> {
    UnderContext::new(Path::default(), HNil, map)
}

/// Ada and Grace, of tenant 42.
async fn rows(cipher: &Cipher) -> UsersOutput {
    users!()
        .encrypt(vec![ada(), grace()], &cipher.default_keyset())
        .typed()
        .with_partition(TenantId(42))
        .await
        .expect("the typed call should seal the rows")
}

mod given_a_record {
    use super::*;

    #[tokio::test]
    async fn stores_what_the_record_states_once_around_its_map() {
        let (cipher, _) = recording_cipher().await;

        let user: UserOutput = user!()
            .encrypt(ada(), &cipher.default_keyset())
            .typed()
            .with_partition(TenantId(42))
            .await
            .expect("the typed call should seal the record");

        let tenant: &TenantId<u64> = user.labels().get();
        assert_eq!(
            tenant,
            &TenantId(42),
            "the tenant should be stored around the record"
        );
        assert_eq!(
            user.path().segments(),
            ["users"],
            "the path of the record should be stored around it"
        );
    }

    #[tokio::test]
    async fn has_one_entry_for_each_field_in_the_order_of_the_declaration() {
        let (cipher, _) = recording_cipher().await;

        let user: UserOutput = user!()
            .encrypt(ada(), &cipher.default_keyset())
            .typed()
            .with_partition(TenantId(42))
            .await
            .expect("the typed call should seal the record");

        let (_, _, map) = user.into_parts();
        let HCons(email, HCons(name, HCons(tags, HNil))) = map.into_entries();
        assert_eq!(
            (email.key(), name.key(), tags.key()),
            ("email", "name", "tags"),
            "the entries should be in the order of the declaration"
        );
        assert_eq!(
            email.value().path().segments(),
            ["email"],
            "a field should store only its own segment"
        );
        assert_eq!(
            tags.value().len(),
            2,
            "the tags should have one value for each tag"
        );
    }

    #[tokio::test]
    async fn that_states_no_label_stores_an_empty_path_and_no_label() {
        let (cipher, _) = recording_cipher().await;

        let user: TwoFields = record()
            .path(segment!("users"))
            .field("email", ciphertext().of::<String>().path(segment!("email")))
            .field(
                "name",
                ciphertext().of::<Option<String>>().path(segment!("name")),
            )
            .encrypt(ada_without_tags(), &cipher.default_keyset())
            .typed()
            .await
            .expect("the typed call should seal the record");

        assert!(
            user.path().is_empty(),
            "no segment should be stored around the record"
        );
        let HCons(email, HCons(_name, HNil)) = entries_of(user);
        assert!(
            email.value().path().is_empty(),
            "no segment should be stored on a field"
        );
    }

    #[tokio::test]
    async fn opens_to_the_sealed_value() {
        let (cipher, _) = recording_cipher().await;
        let user = user!()
            .encrypt(ada(), &cipher.default_keyset())
            .typed()
            .with_partition(TenantId(42))
            .await
            .expect("the typed call should seal the record");

        let opened: User = user!()
            .decrypt_typed(user, &cipher)
            .expect(TenantId(42u64))
            .await
            .expect("the declaration should open its output");

        assert_eq!(opened, ada(), "the record should open to the sealed value");
    }

    #[tokio::test]
    async fn refuses_another_expected_tenant_before_any_key_request() {
        let (cipher, sent) = recording_cipher().await;
        let user = user!()
            .encrypt(ada(), &cipher.default_keyset())
            .typed()
            .with_partition(TenantId(42))
            .await
            .expect("the typed call should seal the record");

        let refused: Result<User, _> = user!()
            .decrypt_typed(user, &cipher)
            .expect(TenantId(7u64))
            .await;

        assert!(
            matches!(refused, Err(Error::ContextMismatch { .. })),
            "another tenant than expected should be refused, got: {refused:?}"
        );
        assert_eq!(retrieve_calls(&sent), 0, "no key should be requested");
    }

    #[tokio::test]
    async fn refuses_another_stored_path_before_any_key_request() {
        let (cipher, sent) = recording_cipher().await;
        let user = user!()
            .encrypt(ada(), &cipher.default_keyset())
            .typed()
            .with_partition(TenantId(42))
            .await
            .expect("the typed call should seal the record");
        let (_, labels, map) = user.into_parts();
        let admins = Path::from_texts(["admins"]).expect("`admins` should be a segment");
        let moved = UnderContext::new(admins, labels, map);

        let refused: Result<User, _> = user!()
            .decrypt_typed(moved, &cipher)
            .expect(TenantId(42u64))
            .await;

        assert!(
            matches!(refused, Err(Error::ContextMismatch { .. })),
            "a record stored under another path should be refused, got: {refused:?}"
        );
        assert_eq!(retrieve_calls(&sent), 0, "no key should be requested");
    }
}

#[derive(Debug, Clone, PartialEq, Encrypt, Decrypt, Zeroize)]
struct NameAndEmail {
    email: String,
    name: Option<String>,
}

fn ada_without_tags() -> NameAndEmail {
    NameAndEmail {
        email: "ada@example.com".to_owned(),
        name: Some("Ada".to_owned()),
    }
}

/// A record whose two fields are both under the path `pii`. With the path
/// of the record, both have the context `(users, pii)`.
macro_rules! one_context {
    () => {
        record()
            .path(segment!("users"))
            .field("email", ciphertext().of::<String>().path(segment!("pii")))
            .field(
                "name",
                ciphertext().of::<Option<String>>().path(segment!("pii")),
            )
    };
}

/// A record whose two fields are both named `email`.
macro_rules! named_twice {
    () => {
        record()
            .path(segment!("users"))
            .field("email", ciphertext().of::<String>().path(segment!("email")))
            .field(
                "email",
                ciphertext().of::<Option<String>>().path(segment!("name")),
            )
    };
}

/// The output of Ada under a record of two fields that is accepted. It has
/// the type of the output of `one_context!()` and of `named_twice!()`.
async fn two_fields(cipher: &Cipher) -> TwoFields {
    record()
        .path(segment!("users"))
        .field("email", ciphertext().of::<String>().path(segment!("email")))
        .field(
            "name",
            ciphertext().of::<Option<String>>().path(segment!("name")),
        )
        .encrypt(ada_without_tags(), &cipher.default_keyset())
        .typed()
        .await
        .expect("the typed call should seal the record")
}

mod given_two_fields_of_one_context {
    use super::*;

    #[tokio::test]
    async fn a_typed_sequence_of_the_records_refuses_them_before_any_key_request() {
        let (cipher, sent) = recording_cipher().await;

        let refused = sequence()
            .each(one_context!())
            .encrypt(vec![ada_without_tags()], &cipher.default_keyset())
            .typed()
            .await
            .err();

        assert_eq!(
            plan_refusal(refused),
            Some((Reason::SharedIdentity, Some("name".to_owned()))),
            "the second field of the shared context should be refused"
        );
        assert_eq!(requests(&sent), (0, 0), "no key should be requested");
    }

    #[tokio::test]
    async fn decrypt_typed_refuses_the_record_before_any_key_request() {
        let (cipher, sent) = recording_cipher().await;
        let stored = two_fields(&cipher).await;
        let before = requests(&sent);

        let refused = one_context!()
            .decrypt_typed::<NameAndEmail, _>(stored, &cipher)
            .await
            .err();

        assert_eq!(
            plan_refusal(refused),
            Some((Reason::SharedIdentity, Some("name".to_owned()))),
            "the second field of the shared context should be refused"
        );
        assert_eq!(requests(&sent), before, "no key should be requested");
    }
}

mod given_two_fields_of_one_name {
    use super::*;

    #[tokio::test]
    async fn decrypt_typed_refuses_the_record_before_any_key_request() {
        let (cipher, sent) = recording_cipher().await;
        let stored = two_fields(&cipher).await;
        let before = requests(&sent);

        let refused = named_twice!()
            .decrypt_typed::<NameAndEmail, _>(stored, &cipher)
            .await
            .err();

        assert_eq!(
            plan_refusal(refused),
            Some((Reason::DuplicateField, Some("email".to_owned()))),
            "the second field of the name should be refused"
        );
        assert_eq!(requests(&sent), before, "no key should be requested");
    }

    #[tokio::test]
    async fn a_typed_sequence_of_the_records_refuses_each_row_before_any_key_request() {
        // No row can fill both fields of one name, so the walk of the row
        // refuses it before the record is folded.
        let (cipher, sent) = recording_cipher().await;

        let refused = sequence()
            .each(named_twice!())
            .encrypt(vec![ada_without_tags()], &cipher.default_keyset())
            .typed()
            .await
            .err();

        assert_eq!(
            refusal(refused).map(|(reason, _)| reason),
            Some(Reason::UnknownField),
            "the row should be refused for its field that the record does not name"
        );
        assert_eq!(requests(&sent), (0, 0), "no key should be requested");
    }
}

mod given_a_field_from_the_record_of_another_tenant {
    use super::*;

    /// The record of Ada, of tenant 42, with the email of the record of
    /// Ada for tenant 7. Someone who can write the stored rows can do this.
    async fn moved(cipher: &Cipher) -> UserOutput {
        let of = |tenant| async move {
            user!()
                .encrypt(ada(), &cipher.default_keyset())
                .typed()
                .with_partition(TenantId(tenant))
                .await
                .expect("the typed call should seal the record")
        };
        let (path, labels, map) = of(42).await.into_parts();
        let (_, _, other) = of(7).await.into_parts();
        let HCons(_, rest) = map.into_entries();
        let HCons(email, _) = other.into_entries();
        UnderContext::new(path, labels, Map::new(HCons(email, rest)))
    }

    #[tokio::test]
    async fn does_not_open() {
        let (cipher, _) = recording_cipher().await;
        let moved = moved(&cipher).await;

        let refused: Result<User, _> = user!()
            .decrypt_typed(moved, &cipher)
            .expect(TenantId(42u64))
            .await;

        assert!(
            matches!(refused, Err(Error::Aead)),
            "a field of the record of another tenant should not open, got: {refused:?}"
        );
    }
}

mod given_a_record_with_a_given_tenant_that_is_not_a_label {
    use super::*;

    macro_rules! user_of_a_given_tenant {
        () => {
            sequence().each(
                record()
                    .path(segment!("users"))
                    .partition(given::<TenantId<u64>>())
                    .field("email", ciphertext().of::<String>().path(segment!("email")))
                    .field(
                        "name",
                        ciphertext().of::<Option<String>>().path(segment!("name")),
                    ),
            )
        };
    }

    #[tokio::test]
    async fn stores_no_label_and_opens_with_the_tenant_of_the_call() {
        let (cipher, _) = recording_cipher().await;

        let rows: Vec<TwoFields> = user_of_a_given_tenant!()
            .encrypt(vec![ada_without_tags()], &cipher.default_keyset())
            .typed()
            .with_partition(TenantId(42))
            .await
            .expect("the typed call should seal the rows");
        let opened: Vec<NameAndEmail> = user_of_a_given_tenant!()
            .decrypt_typed(rows, &cipher)
            .with_partition(TenantId(42))
            .await
            .expect("the declaration should open its rows with the tenant of the call");

        assert_eq!(
            opened,
            [ada_without_tags()],
            "the rows should open to the sealed values"
        );
    }

    #[tokio::test]
    async fn does_not_open_with_another_tenant() {
        let (cipher, _) = recording_cipher().await;
        let rows = user_of_a_given_tenant!()
            .encrypt(vec![ada_without_tags()], &cipher.default_keyset())
            .typed()
            .with_partition(TenantId(42))
            .await
            .expect("the typed call should seal the rows");

        let refused: Result<Vec<NameAndEmail>, _> = user_of_a_given_tenant!()
            .decrypt_typed(rows, &cipher)
            .with_partition(TenantId(7))
            .await;

        assert!(
            matches!(refused, Err(Error::Aead)),
            "the rows should not open with another tenant, got: {refused:?}"
        );
    }
}

mod given_a_record_with_a_declared_tenant {
    use super::*;

    macro_rules! of_tenant {
        ($tenant:expr) => {
            record()
                .path(segment!("users"))
                .partition(label(TenantId($tenant)))
                .field("email", ciphertext().of::<String>().path(segment!("email")))
                .field(
                    "name",
                    ciphertext().of::<Option<String>>().path(segment!("name")),
                )
        };
    }

    #[tokio::test]
    async fn refuses_an_output_of_another_tenant_before_any_key_request() {
        let (cipher, sent) = recording_cipher().await;
        let user = of_tenant!(42u64)
            .encrypt(ada_without_tags(), &cipher.default_keyset())
            .typed()
            .await
            .expect("the typed call should seal the record");

        let refused: Result<NameAndEmail, _> = of_tenant!(7u64).decrypt_typed(user, &cipher).await;

        assert!(
            matches!(refused, Err(Error::ContextMismatch { .. })),
            "the output of another tenant should be refused, got: {refused:?}"
        );
        assert_eq!(retrieve_calls(&sent), 0, "no key should be requested");
    }
}

mod given_a_sequence_of_records {
    use super::*;

    #[tokio::test]
    async fn returns_one_output_for_each_row() {
        let (cipher, _) = recording_cipher().await;

        let rows: UsersOutput = rows(&cipher).await;

        assert_eq!(rows.len(), 2, "each row should have its own output");
        let tenant: &TenantId<u64> = rows[1].labels().get();
        assert_eq!(
            tenant,
            &TenantId(42),
            "each row should store the given tenant once"
        );
    }

    #[tokio::test]
    async fn opens_every_row() {
        let (cipher, _) = recording_cipher().await;
        let rows = rows(&cipher).await;

        let opened: Vec<User> = users!()
            .decrypt_typed(rows, &cipher)
            .expect(TenantId(42u64))
            .await
            .expect("the declaration should open its rows");

        assert_eq!(
            opened,
            [ada(), grace()],
            "the rows should open to the sealed values"
        );
    }

    #[tokio::test]
    async fn opens_no_row() {
        let (cipher, _) = recording_cipher().await;
        let rows: UsersOutput = users!()
            .encrypt(Vec::<User>::new(), &cipher.default_keyset())
            .typed()
            .with_partition(TenantId(42))
            .await
            .expect("the typed call should seal no row");

        let opened: Vec<User> = users!()
            .decrypt_typed(rows, &cipher)
            .expect(TenantId(42u64))
            .await
            .expect("the declaration should open no row");

        assert!(opened.is_empty(), "no row should open to no user");
    }
}

/// A visitor that reads the path, each label and each term of the field
/// `field` of the row `row`, as an EQL type stores them.
struct FieldOfRow {
    row: usize,
    field: &'static str,
}

impl Visitor<SealedValue> for FieldOfRow {
    type Value = Parts;
    type Error = UnsupportedShape;

    fn sequence<READER: SequenceReader<SealedValue>>(
        self,
        mut rows: READER,
    ) -> Result<Parts, UnsupportedShape> {
        let row = std::iter::from_fn(|| rows.next())
            .nth(self.row)
            .ok_or(UnsupportedShape)?;
        row.read(OneField(self.field))
    }
}

/// Reads one field of a record.
struct OneField(&'static str);

impl Visitor<SealedValue> for OneField {
    type Value = Parts;
    type Error = UnsupportedShape;

    fn map<READER: MapReader<SealedValue>>(
        self,
        entries: READER,
    ) -> Result<Parts, UnsupportedShape> {
        entries
            .read_entries(Pick(self.0, None))?
            .1
            .ok_or(UnsupportedShape)
    }

    fn encrypted<READER: OutputsReader<SealedValue>>(
        self,
        outputs: READER,
    ) -> Result<Parts, UnsupportedShape> {
        outputs.read_outputs(Parts::default())
    }
}

/// Picks the entry with a key.
struct Pick(&'static str, Option<Parts>);

impl EntryVisitor<SealedValue> for Pick {
    type Error = UnsupportedShape;

    fn entry<READER: Reader<SealedValue>>(
        self,
        key: &str,
        node: READER,
    ) -> Result<Self, UnsupportedShape> {
        match key == self.0 {
            true => Ok(Pick(self.0, Some(node.read(OneField(self.0))?))),
            false => Ok(self),
        }
    }
}

/// The path, each label and each term of one value.
#[derive(Debug, Default, PartialEq)]
struct Parts {
    path: Vec<String>,
    /// Each label: its key, and its value as JSON.
    labels: Vec<(&'static str, String)>,
    /// Each term: its Rust type, and its bytes.
    terms: Vec<(&'static str, Vec<u8>)>,
}

/// The key that the tree route writes a kind of term under, and the bytes
/// of a term. A term has neither of its own, so these tests name them for
/// each kind.
trait TreeTerm: Term + Into<Vec<u8>> {
    const TREE_KEY: &'static str;
}

impl TreeTerm for EqualityTerm {
    const TREE_KEY: &'static str = "eq";
}

impl TreeTerm for MatchTerms<MatchIndex> {
    const TREE_KEY: &'static str = "match";
}

impl TreeTerm for OreTerm<u32> {
    const TREE_KEY: &'static str = "ore";
}

impl TreeTerm for OpeTerm<u32> {
    const TREE_KEY: &'static str = "ope";
}

impl TreeTerm for OreBlockTerm<u32> {
    const TREE_KEY: &'static str = "ore_block";
}

/// The bytes of a term of a kind of these tests, found with a downcast.
fn bytes_of<TERM: Term>(term: TERM) -> Vec<u8> {
    let term = match term.downcast::<EqualityTerm>() {
        Ok(term) => return term.into(),
        Err(term) => term,
    };
    let term = match term.downcast::<MatchTerms<MatchIndex>>() {
        Ok(term) => return term.into(),
        Err(term) => term,
    };
    let term = match term.downcast::<OreTerm<u32>>() {
        Ok(term) => return term.into(),
        Err(term) => term,
    };
    let term = match term.downcast::<OpeTerm<u32>>() {
        Ok(term) => return term.into(),
        Err(term) => term,
    };
    match term.downcast::<OreBlockTerm<u32>>() {
        Ok(term) => term.into(),
        Err(term) => panic!(
            "a term of a kind that these tests do not have: {}",
            std::any::type_name_of_val(&term)
        ),
    }
}

impl OutputVisitor<SealedValue> for Parts {
    type Error = UnsupportedShape;

    fn ciphertext(self, _: SealedValue) -> Result<Self, UnsupportedShape> {
        Ok(self)
    }

    fn path(self, path: Path) -> Result<Self, UnsupportedShape> {
        let path = path
            .segments()
            .iter()
            .map(|segment| segment.as_str().to_owned());
        Ok(Self {
            path: path.collect(),
            ..self
        })
    }

    fn label<LABEL: Label>(mut self, label: &LABEL) -> Result<Self, UnsupportedShape> {
        let value = serde_json::to_string(label.value()).map_err(|_| UnsupportedShape)?;
        self.labels.push((LABEL::KEY, value));
        Ok(self)
    }

    fn term<TERM: Term>(mut self, term: TERM) -> Result<Self, UnsupportedShape> {
        self.terms
            .push((std::any::type_name::<TERM>(), bytes_of(term)));
        Ok(self)
    }
}

mod given_a_visitor {
    use super::*;

    #[tokio::test]
    async fn is_given_every_label_and_the_full_path_of_one_field_of_one_row() {
        let (cipher, _) = recording_cipher().await;

        let read = rows(&cipher).await.read(FieldOfRow {
            row: 1,
            field: "email",
        });

        assert_eq!(
            read,
            Ok(Parts {
                path: vec!["users".to_owned(), "email".to_owned()],
                labels: vec![("tenant_id", "42".to_owned())],
                terms: Vec::new(),
            }),
            "the email should have the path of the record, then its own, and the tenant"
        );
    }

    #[tokio::test]
    async fn is_given_the_labels_from_outside_first() {
        let (cipher, _) = recording_cipher().await;
        let user = record()
            .path(segment!("users"))
            .bind(label(UniqueId(7u64)))
            .field(
                "email",
                ciphertext()
                    .of::<String>()
                    .path(segment!("email"))
                    .partition(label(TenantId(42u64))),
            )
            .field(
                "name",
                ciphertext().of::<Option<String>>().path(segment!("name")),
            )
            .encrypt(ada_without_tags(), &cipher.default_keyset())
            .typed()
            .await
            .expect("the typed call should seal the record");

        let read = vec![user].read(FieldOfRow {
            row: 0,
            field: "email",
        });

        assert_eq!(
            read,
            Ok(Parts {
                path: Vec::new(),
                labels: vec![
                    ("unique_id", "7".to_owned()),
                    ("tenant_id", "42".to_owned())
                ],
                terms: Vec::new(),
            }),
            "the bind of the record should come before the partition of the field"
        );
    }
}

/// The path of each sealed value of an output, in the order of the
/// declaration. It is written for every leaf type, so it names none.
#[derive(Debug, Default, PartialEq)]
struct PathOfEachValue(Vec<Vec<String>>);

impl<LEAF> Visitor<LEAF> for PathOfEachValue {
    type Value = Self;
    type Error = UnsupportedShape;

    fn encrypted<READER: OutputsReader<LEAF>>(
        mut self,
        outputs: READER,
    ) -> Result<Self, UnsupportedShape> {
        let PathOfOneValue(path) = outputs.read_outputs(PathOfOneValue::default())?;
        self.0.push(path);
        Ok(self)
    }

    fn sequence<READER: SequenceReader<LEAF>>(
        self,
        mut elements: READER,
    ) -> Result<Self, UnsupportedShape> {
        std::iter::from_fn(|| elements.next()).try_fold(self, |paths, element| element.read(paths))
    }

    fn map<READER: MapReader<LEAF>>(self, entries: READER) -> Result<Self, UnsupportedShape> {
        entries.read_entries(self)
    }
}

impl<LEAF> EntryVisitor<LEAF> for PathOfEachValue {
    type Error = UnsupportedShape;

    fn entry<READER: Reader<LEAF>>(self, _: &str, node: READER) -> Result<Self, UnsupportedShape> {
        node.read(self)
    }
}

/// The path of one sealed value.
#[derive(Default)]
struct PathOfOneValue(Vec<String>);

impl<LEAF> OutputVisitor<LEAF> for PathOfOneValue {
    type Error = UnsupportedShape;

    fn ciphertext(self, _: LEAF) -> Result<Self, UnsupportedShape> {
        Ok(self)
    }

    fn path(self, path: Path) -> Result<Self, UnsupportedShape> {
        let path = path
            .segments()
            .iter()
            .map(|segment| segment.as_str().to_owned());
        Ok(Self(path.collect()))
    }

    fn label<LABEL: Label>(self, _: &LABEL) -> Result<Self, UnsupportedShape> {
        Ok(self)
    }

    fn term<TERM: Term>(self, _: TERM) -> Result<Self, UnsupportedShape> {
        Ok(self)
    }
}

mod given_a_visitor_written_for_every_leaf_type {
    use super::*;

    #[tokio::test]
    async fn reads_a_record_with_no_leaf_type_named() {
        let (cipher, _) = recording_cipher().await;
        let user: UserOutput = user!()
            .encrypt(ada(), &cipher.default_keyset())
            .typed()
            .with_partition(TenantId(42))
            .await
            .expect("the typed call should seal the record");

        let read = user.read(PathOfEachValue::default());

        let path = |segments: [&str; 2]| segments.map(str::to_owned).to_vec();
        assert_eq!(
            read,
            Ok(PathOfEachValue(vec![
                path(["users", "email"]),
                path(["users", "name"]),
                path(["users", "tags"]),
                path(["users", "tags"]),
            ])),
            "the visitor should be given the full path of each value, in order"
        );
    }
}

#[derive(Debug, Clone, PartialEq, Encrypt, Decrypt, Zeroize)]
struct Person {
    email: String,
    age: Option<i32>,
}

/// A record of a text and a number that can be null.
macro_rules! person {
    () => {
        record()
            .path(segment!("people"))
            .field("email", ciphertext().of::<String>().path(segment!("email")))
            .field(
                "age",
                ciphertext().of::<Option<i32>>().path(segment!("age")),
            )
    };
}

/// The output of a person: a field of each plaintext.
type PersonOutput = UnderContext<HNil, Map<HList![Entry<Text>, Entry<Encrypted<Option<i32>>>]>>;

/// The sealed leaf of each value of an output, in the order of the
/// declaration.
#[derive(Default)]
struct Leaves(Vec<SealedValue>);

impl Visitor<SealedValue> for Leaves {
    type Value = Vec<SealedValue>;
    type Error = UnsupportedShape;

    fn map<READER: MapReader<SealedValue>>(
        self,
        entries: READER,
    ) -> Result<Vec<SealedValue>, UnsupportedShape> {
        entries.read_entries(self).map(|Leaves(leaves)| leaves)
    }

    fn encrypted<READER: OutputsReader<SealedValue>>(
        self,
        outputs: READER,
    ) -> Result<Vec<SealedValue>, UnsupportedShape> {
        outputs.read_outputs(self).map(|Leaves(leaves)| leaves)
    }
}

impl EntryVisitor<SealedValue> for Leaves {
    type Error = UnsupportedShape;

    fn entry<READER: Reader<SealedValue>>(
        mut self,
        _: &str,
        node: READER,
    ) -> Result<Self, UnsupportedShape> {
        self.0.extend(node.read(Leaves::default())?);
        Ok(self)
    }
}

impl OutputVisitor<SealedValue> for Leaves {
    type Error = UnsupportedShape;

    fn ciphertext(mut self, leaf: SealedValue) -> Result<Self, UnsupportedShape> {
        self.0.push(leaf);
        Ok(self)
    }

    fn path(self, _: Path) -> Result<Self, UnsupportedShape> {
        Ok(self)
    }

    fn label<LABEL: Label>(self, _: &LABEL) -> Result<Self, UnsupportedShape> {
        Ok(self)
    }

    fn term<TERM: Term>(self, _: TERM) -> Result<Self, UnsupportedShape> {
        Ok(self)
    }
}

mod given_a_record_of_fields_of_different_plaintexts {
    use super::*;

    #[tokio::test]
    async fn gives_a_visitor_the_leaf_of_each_field_in_order() {
        let (cipher, _) = recording_cipher().await;
        let ada = Person {
            email: "ada@example.com".to_owned(),
            age: Some(36),
        };
        let person: PersonOutput = person!()
            .encrypt(ada.clone(), &cipher.default_keyset())
            .typed()
            .await
            .expect("the typed call should seal the record");

        let leaves = person
            .read(Leaves::default())
            .expect("the visitor should read the record");

        // The record made again from the leaves opens: so the visitor was
        // given the leaf of each field, in order.
        let Ok([email, age]) = <[SealedValue; 2]>::try_from(leaves) else {
            panic!("the visitor should be given one leaf for each field");
        };
        let email = Ciphertext::try_from_leaf(email).expect("the first leaf should be a text");
        let age = Ciphertext::try_from_leaf(age).expect("the second leaf should be a number");
        let again: PersonOutput = UnderContext::new(
            Path::default(),
            HNil,
            Map::new(HCons(
                Entry::new(
                    "email",
                    Encrypted::from_parts(email, Path::default(), HNil, HNil),
                ),
                HCons(
                    Entry::new(
                        "age",
                        Encrypted::from_parts(age, Path::default(), HNil, HNil),
                    ),
                    HNil,
                ),
            )),
        );
        let opened: Person = person!()
            .decrypt_typed(again, &cipher)
            .await
            .expect("the record made again from the leaves should open");
        assert_eq!(opened, ada, "each field should open to its value");
    }
}

mod given_the_two_routes {
    use super::*;

    #[tokio::test]
    async fn seal_under_the_same_contexts() {
        let (cipher, _) = recording_cipher().await;
        let keyset = cipher.default_keyset();

        let tree = users!()
            .encrypt(vec![ada(), grace()], &keyset)
            .with_partition(TenantId(42))
            .pending()
            .context();
        let typed = users!()
            .encrypt(vec![ada(), grace()], &keyset)
            .typed()
            .with_partition(TenantId(42))
            .pending()
            .context();

        assert_eq!(tree, typed, "the two routes should seal under one context");
    }

    #[tokio::test]
    async fn request_keys_under_the_same_descriptors() {
        let (tree_cipher, tree_sent) = recording_cipher().await;
        let (typed_cipher, typed_sent) = recording_cipher().await;

        let tree = users!()
            .encrypt(vec![ada(), grace()], &tree_cipher.default_keyset())
            .with_partition(TenantId(42))
            .await
            .expect("the tree route should seal the rows");
        let _: Vec<User> = users!()
            .decrypt(tree, &tree_cipher)
            .await
            .expect("the tree route should open the rows");
        let typed = rows(&typed_cipher).await;
        let _: Vec<User> = users!()
            .decrypt_typed(typed, &typed_cipher)
            .expect(TenantId(42u64))
            .await
            .expect("the typed route should open the rows");

        let tree = tree_sent.lock().expect("the lock").clone();
        let typed = typed_sent.lock().expect("the lock").clone();
        assert_eq!(
            typed.generated(),
            tree.generated(),
            "the two routes should generate keys under the same descriptors"
        );
        assert_eq!(
            typed.retrieved(),
            tree.retrieved(),
            "the two routes should retrieve keys under the same descriptors"
        );
    }

    #[tokio::test]
    async fn send_the_same_number_of_key_requests() {
        let (cipher, generates, retrieves) = counting_cipher().await;
        let keyset = cipher.default_keyset();
        let many: Vec<User> = (0..200).map(|_| ada()).collect();

        let tree = users!()
            .encrypt(many.clone(), &keyset)
            .with_partition(TenantId(42))
            .await
            .expect("the tree route should seal the rows");
        let _: Vec<User> = users!()
            .decrypt(tree, &cipher)
            .await
            .expect("the tree route should open the rows");
        let by_the_tree = (
            generates.load(Ordering::SeqCst),
            retrieves.load(Ordering::SeqCst),
        );

        let typed = users!()
            .encrypt(many, &keyset)
            .typed()
            .with_partition(TenantId(42))
            .await
            .expect("the typed route should seal the rows");
        let _: Vec<User> = users!()
            .decrypt_typed(typed, &cipher)
            .expect(TenantId(42u64))
            .await
            .expect("the typed route should open the rows");
        let both = (
            generates.load(Ordering::SeqCst),
            retrieves.load(Ordering::SeqCst),
        );

        assert_eq!(
            by_the_tree,
            (1, 1),
            "the tree route should send one request each way"
        );
        assert_eq!(
            (both.0 - by_the_tree.0, both.1 - by_the_tree.1),
            by_the_tree,
            "the typed route should send as many requests as the tree route"
        );
    }

    #[tokio::test]
    async fn open_a_typed_scalar_by_the_tree_route() {
        let (cipher, _) = recording_cipher().await;
        let keyset = cipher.default_keyset();
        let typed = rows(&cipher).await;
        let tree = users!()
            .encrypt(vec![grace(), grace()], &keyset)
            .with_partition(TenantId(42))
            .await
            .expect("the tree route should seal the rows");

        let (_, _, map) = typed.into_iter().next().expect("a row").into_parts();
        let HCons(email, _) = map.into_entries();
        let (scalar, _, _, _) = email.into_parts().1.into_parts();
        let opened: Vec<User> = users!()
            .decrypt(with_the_email(tree, scalar.into_leaf()), &cipher)
            .await
            .expect("the tree route should open the typed scalar");

        assert_eq!(
            opened[0].email, "ada@example.com",
            "the typed scalar should open to its value"
        );
    }

    /// The rows of the tree route, with the email of the first row
    /// replaced by `scalar`.
    fn with_the_email(
        tree: stack_encrypt::StackCipherText,
        scalar: SealedValue,
    ) -> stack_encrypt::StackCipherText {
        let CipherText::Sequence(mut rows) = tree else {
            panic!("a sequence stores a sequence");
        };
        let CipherText::Map(fields) = &mut rows[0] else {
            panic!("a record stores a map");
        };
        let (_, email) = fields
            .iter_mut()
            .find(|(key, _)| key == "email")
            .expect("the email");
        let CipherText::Map(outputs) = email else {
            panic!("a ciphertext stores a map");
        };
        let (_, sealed) = outputs
            .iter_mut()
            .find(|(key, _)| key == "c")
            .expect("the scalar");
        *sealed = CipherText::Single(scalar);
        CipherText::Sequence(rows)
    }
}

mod given_a_sequence_of_scalars {
    use super::*;

    /// The tags of a user: each tag stores the labelled segment `tags`.
    macro_rules! tags {
        () => {
            sequence().each(ciphertext().of::<String>().path(label(segment!("tags"))))
        };
    }

    fn some_tags() -> Vec<String> {
        vec!["admin".to_owned(), "staff".to_owned(), "ops".to_owned()]
    }

    #[tokio::test]
    async fn returns_one_output_for_each_element() {
        let (cipher, _) = recording_cipher().await;

        let tags: Vec<Text> = tags!()
            .encrypt(some_tags(), &cipher.default_keyset())
            .typed()
            .await
            .expect("the typed call should seal the tags");

        assert_eq!(tags.len(), 3, "each tag should have its own output");
        assert!(
            tags.iter().all(|tag| tag.path().segments() == ["tags"]),
            "each tag should store its own labelled segment"
        );
    }

    #[tokio::test]
    async fn opens_every_element() {
        let (cipher, _) = recording_cipher().await;
        let tags = tags!()
            .encrypt(some_tags(), &cipher.default_keyset())
            .typed()
            .await
            .expect("the typed call should seal the tags");

        let opened: Vec<String> = tags!()
            .decrypt_typed(tags, &cipher)
            .await
            .expect("the declaration should open its tags");

        assert_eq!(
            opened,
            some_tags(),
            "the tags should open to the sealed values"
        );
    }

    #[tokio::test]
    async fn opens_no_element() {
        let (cipher, _) = recording_cipher().await;
        let tags: Vec<Text> = tags!()
            .encrypt(Vec::<String>::new(), &cipher.default_keyset())
            .typed()
            .await
            .expect("the typed call should seal no tag");

        let opened: Vec<String> = tags!()
            .decrypt_typed(tags, &cipher)
            .await
            .expect("the declaration should open no tag");

        assert!(opened.is_empty(), "no tag should open to no tag");
    }

    #[tokio::test]
    async fn sends_as_many_key_requests_as_the_tree_route() {
        let (cipher, generates, retrieves) = counting_cipher().await;
        let keyset = cipher.default_keyset();
        let many: Vec<String> = (0..200).map(|n| n.to_string()).collect();

        let tree = tags!()
            .encrypt(many.clone(), &keyset)
            .await
            .expect("the tree route should seal the tags");
        let _: Vec<String> = tags!()
            .decrypt(tree, &cipher)
            .await
            .expect("the tree route should open the tags");
        let by_the_tree = (
            generates.load(Ordering::SeqCst),
            retrieves.load(Ordering::SeqCst),
        );

        let typed = tags!()
            .encrypt(many, &keyset)
            .typed()
            .await
            .expect("the typed route should seal the tags");
        let _: Vec<String> = tags!()
            .decrypt_typed(typed, &cipher)
            .await
            .expect("the typed route should open the tags");
        let both = (
            generates.load(Ordering::SeqCst),
            retrieves.load(Ordering::SeqCst),
        );

        assert_eq!(
            by_the_tree,
            (1, 1),
            "the tree route should send one request each way"
        );
        assert_eq!(
            (both.0 - by_the_tree.0, both.1 - by_the_tree.1),
            by_the_tree,
            "the typed route should send as many requests as the tree route"
        );
    }
}

#[derive(Debug, Clone, PartialEq, Encrypt, Decrypt, Zeroize)]
struct Member {
    email: String,
    age: u32,
}

fn lovelace() -> Member {
    Member {
        email: "ada@example.com".to_owned(),
        age: 36,
    }
}

/// The members record: an equality index on the email, and an order index
/// on the age.
macro_rules! member {
    () => {
        record()
            .path(label(segment!("members")))
            .partition(label(given::<TenantId<u64>>()))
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
                    .of::<u32>()
                    .index(ore::<u32>())
                    .path(label(segment!("age"))),
            )
    };
}

/// The output of one member: each entry lists the term of its index. The
/// age is never null, so its order term is not an `Option`.
type MemberOutput = UnderContext<
    HList![TenantId<u64>],
    Map<
        HList![
            Entry<Encrypted<String, HList![EqualityTerm]>>,
            Entry<Encrypted<u32, HList![OreTerm<u32>]>>
        ],
    >,
>;

/// The bytes of the term under `key` of the field `field` of a record that
/// the tree route stored.
fn term_of_field(stored: &StackCipherText, field: &str, key: &str) -> Vec<u8> {
    let CipherText::Map(fields) = stored else {
        panic!("a record stores a map");
    };
    let outputs = fields
        .iter()
        .find_map(|(name, outputs)| (name == field).then_some(outputs))
        .unwrap_or_else(|| panic!("expected the field `{field}`"));
    let CipherText::Map(outputs) = outputs else {
        panic!("a ciphertext with an index stores a map");
    };
    match outputs.iter().find(|(name, _)| name == key) {
        Some((_, CipherText::Term(term))) => term.as_bytes().to_vec(),
        other => panic!("expected a term under `{key}`, got: {other:?}"),
    }
}

mod given_a_record_with_indexed_fields {
    use super::*;

    /// Lovelace, of tenant 42, by the typed route.
    async fn typed(cipher: &Cipher) -> MemberOutput {
        member!()
            .encrypt(lovelace(), &cipher.default_keyset())
            .typed()
            .with_partition(TenantId(42))
            .await
            .expect("the typed call should seal the record")
    }

    /// Lovelace, of tenant 42, by the tree route.
    async fn tree(cipher: &Cipher) -> StackCipherText {
        member!()
            .encrypt(lovelace(), &cipher.default_keyset())
            .with_partition(TenantId(42))
            .await
            .expect("the tree route should seal the record")
    }

    #[tokio::test]
    async fn lists_the_term_of_each_field_with_the_bytes_of_the_tree_route() {
        let (cipher, _) = recording_cipher().await;
        let tree = tree(&cipher).await;

        let (_, _, map) = typed(&cipher).await.into_parts();

        let HCons(email, HCons(age, HNil)) = map.into_entries();
        let (_, _, HCons(equality, HNil), _) = email.into_parts().1.into_parts();
        let (_, _, HCons(order, HNil), _) = age.into_parts().1.into_parts();
        assert_eq!(
            Vec::from(equality),
            term_of_field(&tree, "email", EqualityTerm::TREE_KEY),
            "the equality term of the email should be the tree's"
        );
        assert_eq!(
            Vec::from(order),
            term_of_field(&tree, "age", OreTerm::<u32>::TREE_KEY),
            "the order term of the age should be the tree's"
        );
    }

    #[tokio::test]
    async fn gives_a_visitor_the_term_with_the_labels_and_the_full_path() {
        let (cipher, _) = recording_cipher().await;
        let tree = tree(&cipher).await;

        let read = vec![typed(&cipher).await].read(FieldOfRow {
            row: 0,
            field: "email",
        });

        assert_eq!(
            read,
            Ok(Parts {
                path: vec!["members".to_owned(), "email".to_owned()],
                labels: vec![("tenant_id", "42".to_owned())],
                terms: vec![(
                    std::any::type_name::<EqualityTerm>(),
                    term_of_field(&tree, "email", EqualityTerm::TREE_KEY),
                )],
            }),
            "the email should have the full path, the tenant of the record, and its term"
        );
    }

    #[tokio::test]
    async fn opens_to_the_sealed_value() {
        let (cipher, _) = recording_cipher().await;
        let member = typed(&cipher).await;

        let opened: Member = member!()
            .decrypt_typed(member, &cipher)
            .expect(TenantId(42u64))
            .await
            .expect("the declaration should open its output");

        assert_eq!(
            opened,
            lovelace(),
            "the record should open to the sealed value"
        );
    }
}

/// A row with an email, and a number that may be null.
#[derive(Debug, Clone, PartialEq, Encrypt, Decrypt, Zeroize)]
struct NumberRow {
    email: String,
    value: Option<u32>,
}

/// A row with an email, and a text that may be null.
#[derive(Debug, Clone, PartialEq, Encrypt, Decrypt, Zeroize)]
struct TextRow {
    email: String,
    value: Option<String>,
}

/// The keys of the outputs of the field `field` of a record that the tree
/// route stored.
fn output_keys_of_field(stored: &StackCipherText, field: &str) -> Vec<String> {
    let CipherText::Map(fields) = stored else {
        panic!("a record stores a map");
    };
    let outputs = fields
        .iter()
        .find_map(|(name, outputs)| (name == field).then_some(outputs))
        .unwrap_or_else(|| panic!("expected the field `{field}`"));
    let CipherText::Map(outputs) = outputs else {
        panic!("a ciphertext with an index stores a map");
    };
    outputs.iter().map(|(key, _)| key.clone()).collect()
}

/// The record that the tree route stored, with the sealed scalar of the
/// field `field` replaced by `scalar`.
fn with_the_scalar_of(
    stored: StackCipherText,
    field: &str,
    scalar: SealedValue,
) -> StackCipherText {
    let CipherText::Map(mut fields) = stored else {
        panic!("a record stores a map");
    };
    let (_, outputs) = fields
        .iter_mut()
        .find(|(name, _)| name == field)
        .unwrap_or_else(|| panic!("expected the field `{field}`"));
    let CipherText::Map(outputs) = outputs else {
        panic!("a ciphertext with an index stores a map");
    };
    let (_, sealed) = outputs
        .iter_mut()
        .find(|(key, _)| key == "c")
        .expect("a ciphertext should store its scalar under `c`");
    *sealed = CipherText::Single(scalar);
    CipherText::Map(fields)
}

/// The reason and the location of a refusal of the input.
fn refusal(refused: Option<Error>) -> Option<(Reason, Vec<Step>)> {
    match refused {
        Some(Error::Input(refusal)) => Some((
            refusal
                .reason()
                .expect("a refusal of the input should have a reason"),
            refusal
                .location()
                .map(|location| location.steps().to_vec())
                .unwrap_or_default(),
        )),
        _ => None,
    }
}

/// The reason of a refusal of the declaration, and the field it names.
fn plan_refusal(refused: Option<Error>) -> Option<(Reason, Option<String>)> {
    match refused {
        Some(Error::Input(refusal)) => Some((
            refusal
                .reason()
                .expect("a refusal of the declaration should have a reason"),
            refusal.field().map(str::to_owned),
        )),
        _ => None,
    }
}

/// The steps to the field `name` of a record.
fn at_field(name: &str) -> Vec<Step> {
    vec![Step::Key(String::from(name))]
}

/// The number of key requests of each kind: to generate, and to retrieve.
fn requests(sent: &Arc<Mutex<SentDescriptors>>) -> (usize, usize) {
    let sent = sent.lock().expect("the lock");
    (sent.generate.len(), sent.retrieve.len())
}

/// The length of the stored bytes of a sealed scalar.
fn sealed_len<P>(scalar: Ciphertext<P, SealedValue>) -> usize {
    scalar.into_leaf().to_bytes().len()
}

/// A row of an email, and a value of the plaintext `P` with one index,
/// whose term is a `T`.
type WithAnIndex<P, T> =
    UnderContext<HNil, Map<HList![Entry<Text>, Entry<Encrypted<P, HList![T]>>]>>;

/// A number that may be null, with an order index.
type NumberOrNull = Encrypted<Option<u32>, HList![Option<OreTerm<u32>>]>;

/// A text that may be null, with a match index.
type NotesOrNull = Encrypted<Option<String>, HList![Option<MatchTerms<MatchIndex>>]>;

/// The output of a `NotedRow`.
type NotedOutput =
    UnderContext<HNil, Map<HList![Entry<Text>, Entry<NumberOrNull>, Entry<NotesOrNull>]>>;

/// A row with an email, a number that may be null, and a text that may be
/// null.
#[derive(Debug, Clone, PartialEq, Encrypt, Decrypt, Zeroize)]
struct NotedRow {
    email: String,
    value: Option<u32>,
    notes: Option<String>,
}

/// The plaintext states `Option`, so the field takes a null. The typed
/// route seals the null as the tree route does. An order index or a match
/// index derives no term for the null. So its term in the typed output is
/// `None`, and the tree route stores none. An equality index derives its
/// term for the null.
mod given_a_null_under_a_plaintext_that_can_be_null {
    use super::*;

    /// A test that seals a row with a null under `$index` by each route,
    /// and opens the typed output by each route. `$term` is the type of
    /// the term of the index for a value that is present.
    macro_rules! seals_and_opens_the_null {
        ($test:ident, $row:ident, $plaintext:ty, $index:expr, $term:ty) => {
            #[tokio::test]
            async fn $test() {
                let (cipher, sent) = recording_cipher().await;
                let keyset = cipher.default_keyset();
                let people = || {
                    record()
                        .path(segment!("people"))
                        .field("email", ciphertext().of::<String>().path(segment!("email")))
                        .field(
                            "value",
                            ciphertext()
                                .of::<Option<$plaintext>>()
                                .index($index)
                                .path(segment!("value")),
                        )
                };
                let row = $row {
                    email: "ada@example.com".to_owned(),
                    value: None,
                };

                let typed: WithAnIndex<Option<$plaintext>, Option<$term>> = people()
                    .encrypt(row.clone(), &keyset)
                    .typed()
                    .await
                    .expect("the typed route should seal the null");
                assert_eq!(
                    requests(&sent),
                    (1, 0),
                    "the typed route should request one key"
                );
                let tree = people()
                    .encrypt(row.clone(), &keyset)
                    .await
                    .expect("the tree route should seal the null");
                assert_eq!(
                    requests(&sent),
                    (2, 0),
                    "the tree route should request one key"
                );

                let typed = map_of(typed);
                let HCons(_, HCons(value, HNil)) = typed.entries();
                let term: &Option<$term> = value.value().term();
                assert!(
                    term.is_none(),
                    "the null should have no term, got: {term:?}"
                );
                let keys = output_keys_of_field(&tree, "value");
                assert!(
                    !keys.iter().any(|key| key == <$term as TreeTerm>::TREE_KEY),
                    "the tree route should store no term for the null, got: {keys:?}"
                );

                // The typed output, taken apart to copy the sealed scalar of
                // the field, and made again.
                let HCons(email, HCons(value, HNil)) = typed.into_entries();
                let (key, value) = value.into_parts();
                let (scalar, path, terms, labels) = value.into_parts();
                let leaf = scalar.into_leaf();
                let copy = SealedValue::from_bytes(&leaf.to_bytes())
                    .expect("the bytes of a sealed scalar should read back");
                let scalar = Ciphertext::try_from_leaf(leaf)
                    .expect("the sealed scalar should be a leaf of its plaintext");
                let value = Encrypted::from_parts(scalar, path, terms, labels);
                let typed =
                    stating_nothing(Map::new(HCons(email, HCons(Entry::new(key, value), HNil))));

                let by_the_tree: $row = people()
                    .decrypt(with_the_scalar_of(tree, "value", copy), &cipher)
                    .await
                    .expect("the tree route should open the typed scalar of the null");
                assert_eq!(
                    requests(&sent),
                    (2, 1),
                    "the tree route should request one key"
                );
                let opened: $row = people()
                    .decrypt_typed(typed, &cipher)
                    .await
                    .expect("the typed route should open the null");
                assert_eq!(
                    requests(&sent),
                    (2, 2),
                    "the typed route should request one key"
                );

                assert_eq!(
                    opened, row,
                    "the typed route should open the row with the null"
                );
                assert_eq!(
                    by_the_tree, row,
                    "the tree route should open the typed null"
                );
            }
        };
    }

    seals_and_opens_the_null!(
        seals_and_opens_the_null_of_a_field_with_an_ore_index,
        NumberRow,
        u32,
        ore::<u32>(),
        OreTerm<u32>
    );

    seals_and_opens_the_null!(
        seals_and_opens_the_null_of_a_field_with_an_ope_index,
        NumberRow,
        u32,
        ope::<u32>(),
        OpeTerm<u32>
    );

    seals_and_opens_the_null!(
        seals_and_opens_the_null_of_a_field_with_a_block_ore_index,
        NumberRow,
        u32,
        ore_block::<u32>(),
        OreBlockTerm<u32>
    );

    seals_and_opens_the_null!(
        seals_and_opens_the_null_of_a_field_with_a_match_index,
        TextRow,
        String,
        matching(),
        MatchTerms<MatchIndex>
    );

    /// Ada, with a number and a text, then Grace, with a null in each.
    macro_rules! noted {
        () => {
            sequence().each(
                record()
                    .path(segment!("people"))
                    .field("email", ciphertext().of::<String>().path(segment!("email")))
                    .field(
                        "value",
                        ciphertext()
                            .of::<Option<u32>>()
                            .index(ore::<u32>())
                            .path(segment!("value")),
                    )
                    .field(
                        "notes",
                        ciphertext()
                            .of::<Option<String>>()
                            .index(matching())
                            .path(segment!("notes")),
                    ),
            )
        };
    }

    fn ada_and_grace() -> Vec<NotedRow> {
        vec![
            NotedRow {
                email: "ada@example.com".to_owned(),
                value: Some(36),
                notes: Some("ada lovelace".to_owned()),
            },
            NotedRow {
                email: "grace@example.com".to_owned(),
                value: None,
                notes: None,
            },
        ]
    }

    /// The Rust types of the terms that a visitor is given for the field
    /// `field` of the row `row`.
    async fn term_types(cipher: &Cipher, row: usize, field: &'static str) -> Vec<&'static str> {
        let typed = noted!()
            .encrypt(ada_and_grace(), &cipher.default_keyset())
            .typed()
            .await
            .expect("the typed route should seal the rows");
        let parts = typed
            .read(FieldOfRow { row, field })
            .expect("a visitor should read the field");
        parts.terms.into_iter().map(|(term, _)| term).collect()
    }

    #[tokio::test]
    async fn gives_a_visitor_no_term_call_for_the_null() {
        let (cipher, _) = recording_cipher().await;

        assert_eq!(
            term_types(&cipher, 0, "value").await,
            [std::any::type_name::<OreTerm<u32>>()],
            "the visitor should be given the order term of the number"
        );
        assert_eq!(
            term_types(&cipher, 0, "notes").await,
            [std::any::type_name::<MatchTerms<MatchIndex>>()],
            "the visitor should be given the match terms of the text"
        );
        assert_eq!(
            term_types(&cipher, 1, "value").await,
            Vec::<&str>::new(),
            "the visitor should be given no term for the null number"
        );
        assert_eq!(
            term_types(&cipher, 1, "notes").await,
            Vec::<&str>::new(),
            "the visitor should be given no term for the null text"
        );
    }

    #[tokio::test]
    async fn opens_each_row_with_its_nulls() {
        let (cipher, _) = recording_cipher().await;
        let typed: Vec<NotedOutput> = noted!()
            .encrypt(ada_and_grace(), &cipher.default_keyset())
            .typed()
            .await
            .expect("the typed route should seal the rows");

        let opened: Vec<NotedRow> = noted!()
            .decrypt_typed(typed, &cipher)
            .await
            .expect("the typed route should open the rows");

        assert_eq!(
            opened,
            ada_and_grace(),
            "the rows should open with their nulls"
        );
    }

    /// A field that is present has its term, with the bytes of the tree
    /// route.
    #[tokio::test]
    async fn lists_the_match_terms_of_a_text_that_is_present() {
        let (cipher, _) = recording_cipher().await;
        let keyset = cipher.default_keyset();
        let people = || {
            record()
                .path(segment!("people"))
                .field("email", ciphertext().of::<String>().path(segment!("email")))
                .field(
                    "value",
                    ciphertext()
                        .of::<Option<String>>()
                        .index(matching())
                        .path(segment!("value")),
                )
        };
        let row = TextRow {
            email: "ada@example.com".to_owned(),
            value: Some("ada lovelace".to_owned()),
        };

        let typed: WithAnIndex<Option<String>, Option<MatchTerms<MatchIndex>>> = people()
            .encrypt(row.clone(), &keyset)
            .typed()
            .await
            .expect("the typed route should seal the text");
        let tree = people()
            .encrypt(row, &keyset)
            .await
            .expect("the tree route should seal the text");

        let HCons(_, HCons(value, HNil)) = entries_of(typed);
        let (_, _, HCons(terms, HNil), _) = value.into_parts().1.into_parts();
        let terms = terms.expect("a text that is present should have match terms");
        assert_eq!(
            Vec::from(terms),
            term_of_field(&tree, "value", MatchTerms::<MatchIndex>::TREE_KEY),
            "the match terms should be the tree's"
        );
    }

    /// An equality index derives a term for the null, as the tree route
    /// does. The term is not an `Option`.
    #[tokio::test]
    async fn lists_the_equality_term_of_the_null() {
        let (cipher, _) = recording_cipher().await;
        let keyset = cipher.default_keyset();
        let people = || {
            record()
                .path(segment!("people"))
                .field("email", ciphertext().of::<String>().path(segment!("email")))
                .field(
                    "value",
                    ciphertext()
                        .of::<Option<String>>()
                        .index(equality())
                        .path(segment!("value")),
                )
        };
        let row = TextRow {
            email: "ada@example.com".to_owned(),
            value: None,
        };

        let typed: WithAnIndex<Option<String>, EqualityTerm> = people()
            .encrypt(row.clone(), &keyset)
            .typed()
            .await
            .expect("the typed route should seal the null");
        let tree = people()
            .encrypt(row.clone(), &keyset)
            .await
            .expect("the tree route should seal the null");

        let HCons(email, HCons(value, HNil)) = entries_of(typed);
        let (key, value) = value.into_parts();
        let (scalar, path, HCons(term, HNil), labels) = value.into_parts();
        assert_eq!(
            Vec::from(term.clone()),
            term_of_field(&tree, "value", EqualityTerm::TREE_KEY),
            "the equality term of the null should be the tree's"
        );
        let value = Encrypted::from_parts(scalar, path, HCons(term, HNil), labels);
        let opened: TextRow = people()
            .decrypt_typed(
                stating_nothing(Map::new(HCons(email, HCons(Entry::new(key, value), HNil)))),
                &cipher,
            )
            .await
            .expect("the typed route should open the null");
        assert_eq!(opened, row, "the null should open as None");
    }

    #[tokio::test]
    async fn seals_and_opens_the_null_of_a_field_with_no_index() {
        let (cipher, sent) = recording_cipher().await;
        let people = || {
            record()
                .path(segment!("people"))
                .field("email", ciphertext().of::<String>().path(segment!("email")))
                .field(
                    "value",
                    ciphertext().of::<Option<String>>().path(segment!("value")),
                )
        };
        let row = TextRow {
            email: "ada@example.com".to_owned(),
            value: None,
        };

        let typed: TwoFields = people()
            .encrypt(row.clone(), &cipher.default_keyset())
            .typed()
            .await
            .expect("the typed route should seal the null");
        let opened: TextRow = people()
            .decrypt_typed(typed, &cipher)
            .await
            .expect("the typed route should open the null");

        assert_eq!(opened, row, "the null should open as None");
        assert_eq!(requests(&sent), (1, 1), "each way should request one key");
    }

    /// A test that seals a sequence of a value and a null under `$index`,
    /// and opens it.
    macro_rules! seals_and_opens_a_null_element {
        ($test:ident, $plaintext:ty, $present:expr, $index:expr, $term:ty) => {
            #[tokio::test]
            async fn $test() {
                let (cipher, _) = recording_cipher().await;
                let values = || {
                    sequence().each(
                        ciphertext()
                            .of::<Option<$plaintext>>()
                            .index($index)
                            .path(segment!("values")),
                    )
                };
                let given: Vec<Option<$plaintext>> = vec![Some($present), None];

                let typed: Vec<Encrypted<Option<$plaintext>, HList![Option<$term>]>> = values()
                    .encrypt(given.clone(), &cipher.default_keyset())
                    .typed()
                    .await
                    .expect("the typed route should seal the sequence");
                let has_a_term: Vec<bool> = typed
                    .iter()
                    .map(|value| value.term::<Option<$term>, _>().is_some())
                    .collect();
                let opened: Vec<Option<$plaintext>> = values()
                    .decrypt_typed(typed, &cipher)
                    .await
                    .expect("the typed route should open the sequence");

                assert_eq!(
                    has_a_term,
                    [true, false],
                    "the value should have a term, and the null none"
                );
                assert_eq!(opened, given, "the sequence should open with its null");
            }
        };
    }

    seals_and_opens_a_null_element!(
        seals_and_opens_a_null_element_with_an_order_index,
        u32,
        36,
        ore::<u32>(),
        OreTerm<u32>
    );

    seals_and_opens_a_null_element!(
        seals_and_opens_a_null_element_with_a_match_index,
        String,
        "ada lovelace".to_owned(),
        matching(),
        MatchTerms<MatchIndex>
    );

    /// Each row of a sequence of records has its own term, or none.
    #[tokio::test]
    async fn gives_each_row_of_a_sequence_its_own_term() {
        let (cipher, _) = recording_cipher().await;
        let keyset = cipher.default_keyset();
        let rows = || {
            sequence().each(
                record()
                    .path(segment!("people"))
                    .field("email", ciphertext().of::<String>().path(segment!("email")))
                    .field(
                        "value",
                        ciphertext()
                            .of::<Option<u32>>()
                            .index(ore::<u32>())
                            .path(segment!("value")),
                    ),
            )
        };
        let people = vec![
            NumberRow {
                email: "ada@example.com".to_owned(),
                value: Some(36),
            },
            NumberRow {
                email: "grace@example.com".to_owned(),
                value: None,
            },
        ];

        let typed: Vec<WithAnIndex<Option<u32>, Option<OreTerm<u32>>>> = rows()
            .encrypt(people.clone(), &keyset)
            .typed()
            .await
            .expect("the typed route should seal the rows");

        let typed: Vec<_> = typed.into_iter().map(map_of).collect();
        let has_a_term: Vec<bool> = typed
            .iter()
            .map(|row| {
                let HCons(_, HCons(value, HNil)) = row.entries();
                let term: &Option<OreTerm<u32>> = value.value().term();
                term.is_some()
            })
            .collect();
        assert_eq!(
            has_a_term,
            [true, false],
            "the number should have a term, and the null none"
        );
        let typed: Vec<_> = typed.into_iter().map(stating_nothing).collect();
        let opened: Vec<NumberRow> = rows()
            .decrypt_typed(typed, &cipher)
            .await
            .expect("the typed route should open the rows");
        assert_eq!(opened, people, "the rows should open to the sealed values");
    }
}

/// The plaintext is not an `Option`, so the field takes no null. Each
/// route refuses the null with `Reason::FieldType`, at the field, before
/// any key request. The compiler cannot refuse it: the value of a field is
/// checked when the code runs.
mod given_a_null_under_a_plaintext_that_is_never_null {
    use super::*;

    /// A test that gives a null to the field `value`, declared as `$value`,
    /// by each route.
    macro_rules! refuses_the_null {
        ($test:ident, $row:ident, $value:expr) => {
            #[tokio::test]
            async fn $test() {
                let (cipher, sent) = recording_cipher().await;
                let keyset = cipher.default_keyset();
                let people = || {
                    record()
                        .path(segment!("people"))
                        .field("email", ciphertext().of::<String>().path(segment!("email")))
                        .field("value", $value)
                };
                let row = || $row {
                    email: "ada@example.com".to_owned(),
                    value: None,
                };

                let by_the_typed_route = people().encrypt(row(), &keyset).typed().await.err();
                let by_the_tree = people().encrypt(row(), &keyset).await.err();

                assert_eq!(
                    refusal(by_the_typed_route),
                    Some((Reason::FieldType, at_field("value"))),
                    "the typed route should refuse the null at the field"
                );
                assert_eq!(
                    refusal(by_the_tree),
                    Some((Reason::FieldType, at_field("value"))),
                    "the tree route should refuse the null at the field"
                );
                assert_eq!(requests(&sent), (0, 0), "no key should be requested");
            }
        };
    }

    refuses_the_null!(
        refuses_the_null_of_a_field_with_an_order_index,
        NumberRow,
        ciphertext()
            .of::<u32>()
            .index(ore::<u32>())
            .path(segment!("value"))
    );

    refuses_the_null!(
        refuses_the_null_of_a_field_with_a_match_index,
        TextRow,
        ciphertext()
            .of::<String>()
            .index(matching())
            .path(segment!("value"))
    );

    refuses_the_null!(
        refuses_the_null_of_a_field_with_an_equality_index,
        TextRow,
        ciphertext()
            .of::<String>()
            .index(equality())
            .path(segment!("value"))
    );

    refuses_the_null!(
        refuses_the_null_of_a_field_with_no_index,
        TextRow,
        ciphertext().of::<String>().path(segment!("value"))
    );

    #[tokio::test]
    async fn refuses_a_null_element_of_a_sequence() {
        let (cipher, sent) = recording_cipher().await;
        let ages = sequence().each(
            ciphertext()
                .of::<u32>()
                .index(ore::<u32>())
                .path(segment!("ages")),
        );

        let refused = ages
            .encrypt(vec![Some(36u32), None], &cipher.default_keyset())
            .typed()
            .await
            .err();

        assert_eq!(
            refusal(refused).map(|(reason, _)| reason),
            Some(Reason::FieldType),
            "the typed route should refuse the null element"
        );
        assert_eq!(requests(&sent), (0, 0), "no key should be requested");
    }
}

/// A value as a host walks it. A host walks its null as the scalar
/// `(None, Physical::Null)`, and not as a call to `null()`.
#[derive(Clone, Copy)]
enum HostValue {
    Null,
    Number(u32),
    Text(&'static str),
}

impl recipher_aead::Encrypt for HostValue {
    fn visit<S: AnySink>(self, sink: S) -> Result<S::Ok, S::Error> {
        match self {
            Self::Null => sink.scalar(None, Physical::Null),
            Self::Number(number) => number.visit(sink),
            Self::Text(text) => text.visit(sink),
        }
    }
}

/// A null of a host is the plain null, as the null of text is.
impl recipher_aead::plaintext::EncryptNull for HostValue {}

/// A record walks each field by reference.
impl recipher_aead::Encrypt for &HostValue {
    fn visit<S: AnySink>(self, sink: S) -> Result<S::Ok, S::Error> {
        (*self).visit(sink)
    }
}

/// A row as a host walks it.
#[derive(Encrypt)]
struct HostRow {
    email: String,
    value: HostValue,
}

fn host_row(value: HostValue) -> HostRow {
    HostRow {
        email: "ada@example.com".to_owned(),
        value,
    }
}

/// Where the plaintext is an `Option`, a host's null is sealed as the
/// null of the stated kind, with no order or match term. It is refused
/// where the plaintext is never null.
mod given_a_null_that_a_host_walks_as_a_scalar {
    use super::*;

    /// The people record, with the field `value` declared as `$value`.
    macro_rules! people {
        ($value:expr) => {
            record()
                .path(segment!("people"))
                .field("email", ciphertext().of::<String>().path(segment!("email")))
                .field("value", $value)
        };
    }

    #[tokio::test]
    async fn seals_the_null_of_a_number_with_no_order_term() {
        let (cipher, _) = recording_cipher().await;
        let keyset = cipher.default_keyset();
        let value = || {
            ciphertext()
                .of::<Option<u32>>()
                .index(ore::<u32>())
                .path(segment!("value"))
        };

        let typed: WithAnIndex<Option<u32>, Option<OreTerm<u32>>> = people!(value())
            .encrypt(host_row(HostValue::Null), &keyset)
            .typed()
            .await
            .expect("the typed route should seal the null of the host");
        let null: WithAnIndex<Option<u32>, Option<OreTerm<u32>>> = people!(value())
            .encrypt(
                NumberRow {
                    email: "ada@example.com".to_owned(),
                    value: None,
                },
                &keyset,
            )
            .typed()
            .await
            .expect("the typed route should seal the null of a u32");
        let number: WithAnIndex<Option<u32>, Option<OreTerm<u32>>> = people!(value())
            .encrypt(host_row(HostValue::Number(7)), &keyset)
            .typed()
            .await
            .expect("the typed route should seal the number of the host");

        let HCons(_, HCons(typed, HNil)) = entries_of(typed);
        assert!(
            typed.value().term::<Option<OreTerm<u32>>, _>().is_none(),
            "the null of the host should have no order term"
        );
        let HCons(_, HCons(number, HNil)) = entries_of(number);
        assert!(
            number.value().term::<Option<OreTerm<u32>>, _>().is_some(),
            "the number of the host should have an order term"
        );
        let length = |entry: Entry<NumberOrNull>| sealed_len(entry.into_parts().1.into_parts().0);
        let HCons(_, HCons(null, HNil)) = entries_of(null);
        let null_len = length(null);
        assert_eq!(
            length(typed),
            null_len,
            "the null of the host should be sealed as the null of a u32"
        );

        let opened: NumberRow = people!(value())
            .decrypt_typed(
                people!(value())
                    .encrypt(host_row(HostValue::Null), &keyset)
                    .typed()
                    .await
                    .expect("the typed route should seal the null of the host"),
                &cipher,
            )
            .await
            .expect("the typed route should open the null of the host");
        assert_eq!(
            opened.value, None,
            "the null of the host should open as None"
        );
    }

    #[tokio::test]
    async fn seals_the_null_of_a_text_with_no_match_terms() {
        let (cipher, _) = recording_cipher().await;
        let value = || {
            ciphertext()
                .of::<Option<String>>()
                .index(matching())
                .path(segment!("value"))
        };

        let typed: WithAnIndex<Option<String>, Option<MatchTerms<MatchIndex>>> = people!(value())
            .encrypt(host_row(HostValue::Null), &cipher.default_keyset())
            .typed()
            .await
            .expect("the typed route should seal the null of the host");

        let typed = map_of(typed);
        let HCons(_, HCons(entry, HNil)) = typed.entries();
        assert!(
            entry
                .value()
                .term::<Option<MatchTerms<MatchIndex>>, _>()
                .is_none(),
            "the null of the host should have no match terms"
        );
        let opened: TextRow = people!(value())
            .decrypt_typed(stating_nothing(typed), &cipher)
            .await
            .expect("the typed route should open the null of the host");
        assert_eq!(
            opened.value, None,
            "the null of the host should open as None"
        );
    }

    #[tokio::test]
    async fn gives_the_null_the_equality_term_of_the_null_of_its_kind() {
        let (cipher, _) = recording_cipher().await;
        let keyset = cipher.default_keyset();
        let value = || {
            ciphertext()
                .of::<Option<String>>()
                .index(equality())
                .path(segment!("value"))
        };
        let term = |row: WithAnIndex<Option<String>, EqualityTerm>| {
            let HCons(_, HCons(entry, HNil)) = entries_of(row);
            let (_, _, HCons(term, HNil), _) = entry.into_parts().1.into_parts();
            Vec::from(term)
        };

        let of_the_host = people!(value())
            .encrypt(host_row(HostValue::Null), &keyset)
            .typed()
            .await
            .expect("the typed route should seal the null of the host");
        let of_a_text = people!(value())
            .encrypt(
                TextRow {
                    email: "ada@example.com".to_owned(),
                    value: None,
                },
                &keyset,
            )
            .typed()
            .await
            .expect("the typed route should seal the null of a text");

        assert_eq!(
            term(of_the_host),
            term(of_a_text),
            "the null of the host should have the equality term of the null of a text"
        );
    }

    /// A test that gives the null of a host to the field `value`, declared
    /// as `$value`, by the typed route.
    macro_rules! refuses_the_null_of_the_host {
        ($test:ident, $value:expr) => {
            #[tokio::test]
            async fn $test() {
                let (cipher, sent) = recording_cipher().await;

                let refused = people!($value)
                    .encrypt(host_row(HostValue::Null), &cipher.default_keyset())
                    .typed()
                    .await
                    .err();

                assert_eq!(
                    refusal(refused),
                    Some((Reason::FieldType, at_field("value"))),
                    "the null of the host should be refused at the field"
                );
                assert_eq!(requests(&sent), (0, 0), "no key should be requested");
            }
        };
    }

    refuses_the_null_of_the_host!(
        refuses_the_null_where_a_number_is_never_null,
        ciphertext()
            .of::<u32>()
            .index(ore::<u32>())
            .path(segment!("value"))
    );

    refuses_the_null_of_the_host!(
        refuses_the_null_where_a_text_is_never_null,
        ciphertext()
            .of::<String>()
            .index(matching())
            .path(segment!("value"))
    );

    #[tokio::test]
    async fn seals_a_null_element_of_a_sequence_with_no_order_term() {
        let (cipher, _) = recording_cipher().await;
        let values = || {
            sequence().each(
                ciphertext()
                    .of::<Option<u32>>()
                    .index(ore::<u32>())
                    .path(segment!("values")),
            )
        };

        let typed: Vec<NumberOrNull> = values()
            .encrypt(
                vec![HostValue::Number(7), HostValue::Null],
                &cipher.default_keyset(),
            )
            .typed()
            .await
            .expect("the typed route should seal the values of the host");
        let has_a_term: Vec<bool> = typed
            .iter()
            .map(|value| value.term::<Option<OreTerm<u32>>, _>().is_some())
            .collect();
        let opened: Vec<Option<u32>> = values()
            .decrypt_typed(typed, &cipher)
            .await
            .expect("the typed route should open the values of the host");

        assert_eq!(
            has_a_term,
            [true, false],
            "the number should have an order term, and the null none"
        );
        assert_eq!(opened, [Some(7), None], "the null should open as None");
    }

    #[tokio::test]
    async fn refuses_a_null_element_where_the_plaintext_is_never_null() {
        let (cipher, sent) = recording_cipher().await;
        let values = sequence().each(
            ciphertext()
                .of::<String>()
                .index(matching())
                .path(segment!("values")),
        );

        let refused = values
            .encrypt(
                vec![HostValue::Text("ada"), HostValue::Null],
                &cipher.default_keyset(),
            )
            .typed()
            .await
            .err();

        assert_eq!(
            refusal(refused).map(|(reason, _)| reason),
            Some(Reason::FieldType),
            "the null of the host should be refused"
        );
        assert_eq!(requests(&sent), (0, 0), "no key should be requested");
    }
}

#[derive(Debug, Clone, PartialEq, Encrypt, Decrypt, Zeroize)]
struct Lists {
    tags: Vec<String>,
    notes: Vec<String>,
}

/// Lists with no element: the record has no scalar.
fn no_lists() -> Lists {
    Lists {
        tags: Vec::new(),
        notes: Vec::new(),
    }
}

/// A record of two lists, with the tenant `$tenant` fixed in the
/// declaration.
macro_rules! lists_of_tenant {
    ($tenant:expr) => {
        record()
            .path(segment!("users"))
            .partition(label(TenantId($tenant)))
            .field(
                "tags",
                sequence().each(ciphertext().of::<String>().path(segment!("tags"))),
            )
            .field(
                "notes",
                sequence().each(ciphertext().of::<String>().path(segment!("notes"))),
            )
    };
}

/// A record of two lists, with a labelled tenant that the caller gives.
macro_rules! lists {
    () => {
        record()
            .path(segment!("users"))
            .partition(label(given::<TenantId<u64>>()))
            .field(
                "tags",
                sequence().each(ciphertext().of::<String>().path(segment!("tags"))),
            )
            .field(
                "notes",
                sequence().each(ciphertext().of::<String>().path(segment!("notes"))),
            )
    };
}

/// A record of two lists, under the labelled path `$path`.
macro_rules! lists_at {
    ($path:literal) => {
        record()
            .path(label(segment!($path)))
            .field(
                "tags",
                sequence().each(ciphertext().of::<String>().path(label(segment!("tags")))),
            )
            .field(
                "notes",
                sequence().each(ciphertext().of::<String>().path(label(segment!("notes")))),
            )
    };
}

/// A record whose every field is an empty sequence has no scalar to check
/// its labels. The record checks what it stores around itself, once,
/// before its fields are folded.
///
/// The tree route stores no label for such a record, so it opens each of
/// these records.
mod given_a_record_whose_every_field_is_an_empty_sequence {
    use super::*;

    #[tokio::test]
    async fn opens_under_its_own_declaration() {
        let (cipher, _) = recording_cipher().await;
        let lists = lists_of_tenant!(42u64)
            .encrypt(no_lists(), &cipher.default_keyset())
            .typed()
            .await
            .expect("the typed call should seal the record");

        let opened: Lists = lists_of_tenant!(42u64)
            .decrypt_typed(lists, &cipher)
            .await
            .expect("the declaration should open its own record");

        assert_eq!(opened, no_lists(), "the record should open to empty lists");
    }

    #[tokio::test]
    async fn refuses_the_tenant_of_another_declaration_before_any_key_request() {
        let (cipher, sent) = recording_cipher().await;
        let of_tenant_7 = lists_of_tenant!(7u64)
            .encrypt(no_lists(), &cipher.default_keyset())
            .typed()
            .await
            .expect("the typed call should seal the record");

        let refused: Result<Lists, _> = lists_of_tenant!(42u64)
            .decrypt_typed(of_tenant_7, &cipher)
            .await;

        assert!(
            matches!(refused, Err(Error::ContextMismatch { .. })),
            "the record of tenant 7 should be refused, got: {refused:?}"
        );
        assert_eq!(retrieve_calls(&sent), 0, "no key should be requested");
    }

    #[tokio::test]
    async fn refuses_a_tenant_that_the_caller_does_not_expect_before_any_key_request() {
        let (cipher, sent) = recording_cipher().await;
        let of_tenant_7 = lists!()
            .encrypt(no_lists(), &cipher.default_keyset())
            .typed()
            .with_partition(TenantId(7u64))
            .await
            .expect("the typed call should seal the record");

        let refused: Result<Lists, _> = lists!()
            .decrypt_typed(of_tenant_7, &cipher)
            .expect(TenantId(42u64))
            .await;

        assert!(
            matches!(refused, Err(Error::ContextMismatch { .. })),
            "the record of tenant 7 is not the tenant 42 that the caller expects, got: {refused:?}"
        );
        assert_eq!(retrieve_calls(&sent), 0, "no key should be requested");
    }

    #[tokio::test]
    async fn refuses_another_stored_path_before_any_key_request() {
        let (cipher, sent) = recording_cipher().await;
        let of_users = lists_at!("users")
            .encrypt(no_lists(), &cipher.default_keyset())
            .typed()
            .await
            .expect("the typed call should seal the record");

        let refused: Result<Lists, _> = lists_at!("admins").decrypt_typed(of_users, &cipher).await;

        assert!(
            matches!(refused, Err(Error::ContextMismatch { .. })),
            "the record stored under `users` should be refused under `admins`, got: {refused:?}"
        );
        assert_eq!(retrieve_calls(&sent), 0, "no key should be requested");
    }

    /// Each row of a sequence is a record. The check runs for each row.
    #[tokio::test]
    async fn refuses_one_row_of_a_tenant_that_the_caller_does_not_expect() {
        let (cipher, sent) = recording_cipher().await;
        let keyset = cipher.default_keyset();
        let rows = |tenant: u64| {
            let keyset = keyset.clone();
            async move {
                sequence()
                    .each(lists!())
                    .encrypt(vec![no_lists(), no_lists()], &keyset)
                    .typed()
                    .with_partition(TenantId(tenant))
                    .await
                    .expect("the typed call should seal the rows")
            }
        };
        let mut mixed = rows(42).await;
        let of_tenant_7 = rows(7).await;
        mixed[1] = of_tenant_7
            .into_iter()
            .next()
            .expect("the rows of tenant 7 should have a first row");

        let refused: Result<Vec<Lists>, _> = sequence()
            .each(lists!())
            .decrypt_typed(mixed, &cipher)
            .expect(TenantId(42u64))
            .await;

        assert!(
            matches!(refused, Err(Error::ContextMismatch { .. })),
            "the row of tenant 7 should be refused, got: {refused:?}"
        );
        assert_eq!(retrieve_calls(&sent), 0, "no key should be requested");
    }
}

/// The record of [`two_fields`]: no path segment of the record or of a
/// field is a label. So its output stores no path.
macro_rules! unlabelled_record {
    () => {
        record()
            .path(segment!("users"))
            .field("email", ciphertext().of::<String>().path(segment!("email")))
            .field(
                "name",
                ciphertext().of::<Option<String>>().path(segment!("name")),
            )
    };
}

mod given_a_record_that_labels_no_path_segment {
    use super::*;

    /// The stored path with `segments`, outermost first.
    fn stored_path<const N: usize>(segments: [&'static str; N]) -> Path {
        Path::from_texts(segments).expect("each test segment should follow the rule")
    }

    /// The output of Ada with the path `users` stored around the record, as
    /// a record that labels the segment stores it.
    async fn with_a_path_around(cipher: &Cipher) -> TwoFields {
        let (_, HNil, map) = two_fields(cipher).await.into_parts();
        UnderContext::new(stored_path(["users"]), HNil, map)
    }

    #[tokio::test]
    async fn opens_an_output_with_no_stored_path() {
        let (cipher, _) = recording_cipher().await;
        let stored = two_fields(&cipher).await;

        let opened: NameAndEmail = unlabelled_record!()
            .decrypt_typed(stored, &cipher)
            .await
            .expect("the declaration should open its own output");

        assert_eq!(
            opened,
            ada_without_tags(),
            "the record should open to the sealed value"
        );
    }

    #[tokio::test]
    async fn refuses_a_path_stored_around_the_record_before_any_key_request() {
        let (cipher, sent) = recording_cipher().await;
        let stored = with_a_path_around(&cipher).await;

        let refused: Result<NameAndEmail, _> =
            unlabelled_record!().decrypt_typed(stored, &cipher).await;

        assert!(
            matches!(refused, Err(Error::ContextMismatch { .. })),
            "a path around the record that the declaration does not label should be refused, got: {refused:?}"
        );
        assert_eq!(retrieve_calls(&sent), 0, "no key should be requested");
    }

    #[tokio::test]
    async fn refuses_a_path_stored_with_a_field_before_any_key_request() {
        let (cipher, sent) = recording_cipher().await;
        let HCons(email, rest) = entries_of(two_fields(&cipher).await);
        let (key, email) = email.into_parts();
        let (scalar, _, terms, labels) = email.into_parts();
        let email = Encrypted::from_parts(scalar, stored_path(["users", "email"]), terms, labels);
        let stored = stating_nothing(Map::new(HCons(Entry::new(key, email), rest)));

        let refused: Result<NameAndEmail, _> =
            unlabelled_record!().decrypt_typed(stored, &cipher).await;

        assert!(
            matches!(refused, Err(Error::ContextMismatch { .. })),
            "a path of a field that the declaration does not label should be refused, got: {refused:?}"
        );
        assert_eq!(retrieve_calls(&sent), 0, "no key should be requested");
    }

    #[tokio::test]
    async fn a_typed_sequence_of_the_records_refuses_a_row_with_a_stored_path_before_any_key_request(
    ) {
        let (cipher, sent) = recording_cipher().await;
        let mut rows = sequence()
            .each(unlabelled_record!())
            .encrypt(
                vec![ada_without_tags(), ada_without_tags()],
                &cipher.default_keyset(),
            )
            .typed()
            .await
            .expect("the typed call should seal the rows");
        rows[1] = with_a_path_around(&cipher).await;

        let refused: Result<Vec<NameAndEmail>, _> = sequence()
            .each(unlabelled_record!())
            .decrypt_typed(rows, &cipher)
            .await;

        assert!(
            matches!(refused, Err(Error::ContextMismatch { .. })),
            "a row with a path that the declaration does not label should be refused, got: {refused:?}"
        );
        assert_eq!(retrieve_calls(&sent), 0, "no key should be requested");
    }
}
