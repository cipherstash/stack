//! A record in a dynamic declaration, beside the static record.
//!
//! | Static declaration | The data |
//! |---|---|
//! | `record().path(..).field(..)` | `{ "record": { "path": [..], "fields": [..] } }` |
//! | `.partition(label(given::<TenantId<u64>>()))` | `"partition": { "label": { "given": "tenant_id" } }` |
//! | `.bind(from_field::<UniqueId<u64>>("id"))` | `"bind": { "field": "id" }` |
//!
//! Each test gives the two the same values, on the typed route. The two give
//! the same context, the same outputs, and the same errors. The data is read
//! from a frame, as a language SDK sends it, and from JSON.
//!
//! The data has the typed route only. `given_a_call_that_is_not_typed` shows
//! that the other route refuses it.
#![cfg(feature = "dynamic")]

mod common;

use std::collections::BTreeMap;
use std::sync::Mutex;

use common::{recording_cipher, RecordingSource, SentDescriptors};
use stack_encrypt::context::{from_field, given, label, TenantId, UniqueId};
use stack_encrypt::decrypt::DecryptionDeclaration as _;
use stack_encrypt::dynamic::frame::{self, OwnedFrame};
use stack_encrypt::dynamic::{
    DynamicDeclaration, DynamicEncrypted, DynamicGivenValues, DynamicOutput, GivenError, ValueKind,
};
use stack_encrypt::encrypt::{
    ciphertext, equality, ore, passthrough, record, sequence, Declaration,
    EncryptionDeclaration as _, RecordDeclaration as _,
};
use stack_encrypt::error::refusal::{Reason, Step};
use stack_encrypt::index::{EqualityTerm, OreTerm};
use stack_encrypt::output::{
    self, Ciphertext, CiphertextOfKind, Encrypted, Entry, EntryVisitor, HCons, HList, HNil,
    IntoLeaf as _, Label, Map, MapReader, OutputVisitor, OutputsReader, Path, PathSegment, Reader,
    SequenceReader, Term, Tree, UnderContext, UnsupportedShape, Visitor,
};
use stack_encrypt::{
    segment, CipherText, Decrypt, Encrypt, Error, NonEmpty, SealedValue, StackCipher,
};
use vitaminc_protected::Controlled as _;
use zeroize::Zeroize;

/// A cipher over a key source that records each key request.
type Cipher = StackCipher<RecordingSource>;

#[derive(Debug, Clone, PartialEq, Encrypt, Decrypt, Zeroize)]
struct User {
    id: u64,
    email: String,
    tags: Vec<String>,
}

fn ada() -> User {
    User {
        id: 7,
        email: "ada@example.com".to_owned(),
        tags: vec!["admin".to_owned(), "staff".to_owned()],
    }
}

fn grace() -> User {
    User {
        id: 8,
        email: "grace@example.com".to_owned(),
        tags: Vec::new(),
    }
}

/// A record with the fields of a [`User`] and the partition `$partition`.
macro_rules! user {
    ($partition:expr) => {
        record()
            .path(label(segment!("users")))
            .partition($partition)
            .field("id", passthrough().of::<u64>())
            .field(
                "email",
                ciphertext()
                    .of::<String>()
                    .index(equality())
                    .index(ore::<String>())
                    .path(label(segment!("email"))),
            )
            .field(
                "tags",
                sequence().each(ciphertext().of::<String>().path(label(segment!("tags")))),
            )
    };
}

/// [`user`] with a labelled tenant that the caller gives.
macro_rules! tenant_user {
    () => {
        user!(label(given::<TenantId<u64>>()))
    };
}

/// A record with the fields of a [`User`]. The bind is a label of the record.
/// The caller gives the tenant, and it is not a label.
macro_rules! bound_user {
    () => {
        record()
            .path(segment!("users"))
            .partition(given::<TenantId<u64>>())
            .bind(label(UniqueId(9u64)))
            .field("id", passthrough().of::<u64>())
            .field("email", ciphertext().of::<String>().path(segment!("email")))
            .field(
                "tags",
                sequence().each(ciphertext().of::<String>().path(segment!("tags"))),
            )
    };
}

/// A record whose one field with an email has a tenant and a labelled bind of
/// its own.
macro_rules! user_with_an_id_on_a_field {
    () => {
        record()
            .path(segment!("users"))
            .field("id", passthrough().of::<u64>())
            .field(
                "email",
                ciphertext()
                    .of::<String>()
                    .path(segment!("email"))
                    .partition(label(TenantId(42u64)))
                    .bind(label(UniqueId(9u64))),
            )
            .field(
                "tags",
                sequence().each(ciphertext().of::<String>().path(segment!("tags"))),
            )
    };
}

/// A note of a tenant. The record of it can read each ID from a field.
#[derive(Debug, Clone, PartialEq, Encrypt, Decrypt, Zeroize)]
struct Note {
    tenant: u64,
    id: u32,
    body: String,
}

/// The note `id` of the tenant 42.
fn note(id: u32) -> Note {
    Note {
        tenant: 42,
        id,
        body: "the body".to_owned(),
    }
}

/// A record with the fields of a [`Note`], and the components in the list.
macro_rules! note {
    ($($component:ident($value:expr)),*) => {
        record()
            .path(segment!("notes"))
            $(.$component($value))*
            .field("tenant", passthrough().of::<u64>())
            .field("id", passthrough().of::<u32>())
            .field("body", ciphertext().of::<String>().path(segment!("body")))
    };
}

/// A bind that is read from the field `id`.
macro_rules! from_the_id {
    () => {
        from_field::<UniqueId<u32>>("id")
    };
}

/// A partition that is read from the field `tenant`.
macro_rules! from_the_tenant {
    () => {
        from_field::<TenantId<u64>>("tenant")
    };
}

/// The data of `in_rust`, read from a frame. Its JSON gives the same data.
fn data<D>(in_rust: D) -> DynamicDeclaration
where
    D: Declaration,
{
    let data = DynamicDeclaration::from_declaration(in_rust).expect("it has a form as data");
    let bytes = frame::serde::to_vec(&data).expect("the data is written to a frame");
    let json = serde_json::to_string(&data).expect("the data is written as JSON");
    let from_a_frame: DynamicDeclaration =
        frame::serde::from_slice(bytes.risky_ref()).expect("the frame is read back");
    assert_eq!(
        serde_json::from_str(&json).ok().as_ref(),
        Some(&from_a_frame),
        "the JSON and the frame should be the same data"
    );
    from_a_frame
}

fn values(data: &str) -> DynamicGivenValues {
    serde_json::from_str(data).expect("the data has the values of a call")
}

fn tenant_42() -> DynamicGivenValues {
    values(r#"{ "partition": { "tenant_id": 42 } }"#)
}

fn frame_of(value: impl Encrypt) -> OwnedFrame {
    OwnedFrame::of(value).expect("the value has a frame")
}

/// What the key service was asked for since the last call of this function.
fn asked(sent: &Mutex<SentDescriptors>) -> (Vec<Vec<String>>, Vec<Vec<String>>) {
    let mut sent = sent.lock().expect("the lock");
    (
        std::mem::take(&mut sent.generate),
        std::mem::take(&mut sent.retrieve),
    )
}

/// Checks that no key was asked for since the last call of [`asked`].
fn assert_no_key_request(sent: &Mutex<SentDescriptors>) {
    assert_eq!(
        asked(sent),
        (Vec::new(), Vec::new()),
        "the call should be refused before any key request"
    );
}

/// The typed output of a record that has no entry and stores no label.
fn no_entry() -> DynamicOutput {
    Tree::UnderContext(UnderContext::new(
        Path::default(),
        Vec::new(),
        Box::new(Tree::Map(Vec::new())),
    ))
}

/// The error of `result`, as its `Debug` text. The text has the reason, the
/// field, the row, and the location of a refusal.
fn error<T>(result: Result<T, Error>) -> String {
    match result {
        Err(error) => format!("{error:?}"),
        Ok(_) => panic!("the call should be refused"),
    }
}

/// The refusal of the values of the call, if it is one.
fn given_error<T>(result: Result<T, Error>) -> Option<GivenError> {
    match result {
        Err(Error::Other(inside)) => inside.downcast_ref().cloned(),
        _ => None,
    }
}

/// The reason and the field of the refusal of the input, if it is one.
fn reason<T>(result: Result<T, Error>) -> Option<(Option<Reason>, Option<String>)> {
    match result {
        Err(Error::Input(refusal)) => Some((refusal.reason(), refusal.field().map(str::to_owned))),
        _ => None,
    }
}

/// What a visitor is given for each value of a typed output: one line, with
/// the steps to the value. It has no sealed bytes.
#[derive(Clone, Copy)]
struct Lines;

impl Visitor<SealedValue> for Lines {
    type Value = Vec<String>;
    type Error = UnsupportedShape;

    fn encrypted<READER>(self, outputs: READER) -> Result<Vec<String>, UnsupportedShape>
    where
        READER: OutputsReader<SealedValue>,
    {
        Ok(vec![outputs.read_outputs(Line(String::new()))?.0])
    }

    fn sequence<READER>(self, mut items: READER) -> Result<Vec<String>, UnsupportedShape>
    where
        READER: SequenceReader<SealedValue>,
    {
        let mut lines = Vec::new();
        while let Some(item) = items.next() {
            lines.push(item.read(self)?);
        }
        let lines = lines.into_iter().enumerate();
        Ok(lines
            .flat_map(|(place, lines)| under(&place.to_string(), lines))
            .collect())
    }

    fn map<READER>(self, entries: READER) -> Result<Vec<String>, UnsupportedShape>
    where
        READER: MapReader<SealedValue>,
    {
        Ok(entries.read_entries(Fields(Vec::new()))?.0)
    }

    fn passthrough<VALUE>(self, value: VALUE) -> Result<Vec<String>, UnsupportedShape>
    where
        VALUE: Encrypt,
    {
        let value = OwnedFrame::of(value).map_err(|_| UnsupportedShape)?;
        Ok(vec![format!("clear {:?}", value.frame().as_bytes())])
    }
}

fn under(step: &str, lines: Vec<String>) -> Vec<String> {
    lines.iter().map(|line| format!("{step}/{line}")).collect()
}

struct Fields(Vec<String>);

impl EntryVisitor<SealedValue> for Fields {
    type Error = UnsupportedShape;

    fn entry<READER>(mut self, key: &str, node: READER) -> Result<Self, UnsupportedShape>
    where
        READER: Reader<SealedValue>,
    {
        self.0.extend(under(key, node.read(Lines)?));
        Ok(self)
    }
}

struct Line(String);

impl OutputVisitor<SealedValue> for Line {
    type Error = UnsupportedShape;

    fn ciphertext(mut self, _: SealedValue) -> Result<Self, UnsupportedShape> {
        self.0.push_str("sealed");
        Ok(self)
    }

    fn path(mut self, path: Path) -> Result<Self, UnsupportedShape> {
        let segments: Vec<&str> = path.segments().iter().map(PathSegment::as_str).collect();
        self.0.push_str(&format!(" at {}", segments.join(".")));
        Ok(self)
    }

    fn label<LABEL>(mut self, label: &LABEL) -> Result<Self, UnsupportedShape>
    where
        LABEL: Label,
    {
        let value = rmp_serde::to_vec(label.value()).map_err(|_| UnsupportedShape)?;
        self.0.push_str(&format!(" {}={value:?}", LABEL::KEY));
        Ok(self)
    }

    fn term<TERM>(mut self, term: TERM) -> Result<Self, UnsupportedShape>
    where
        TERM: Term,
    {
        self.0.push_str(&format!(" {}", described(term)));
        Ok(self)
    }
}

/// Two fields follow the rule of a static record: they are refused when they
/// have one name, or one whole context.
mod given_two_fields {
    use serde_json::json;

    use super::*;

    /// Whether the static record `$in_rust` runs, and whether the data reads
    /// from JSON and from a frame.
    macro_rules! taken {
        ($in_rust:expr, $fields:tt) => {{
            let (cipher, _) = recording_cipher().await;
            let value = BTreeMap::from([("email", "ada@example.com"), ("backup", "ada@x.com")]);
            let encrypted = $in_rust.encrypt(value, &cipher.default_keyset()).await;
            let data = json!({ "record": { "path": ["users"], "fields": $fields } });
            let bytes = frame::serde::to_vec(&data).expect("the data has a frame");
            (
                encrypted.is_ok(),
                serde_json::from_value::<DynamicDeclaration>(data).is_ok(),
                frame::serde::from_slice::<DynamicDeclaration>(bytes.risky_ref()).is_ok(),
            )
        }};
    }

    const TAKEN: (bool, bool, bool) = (true, true, true);
    const REFUSED: (bool, bool, bool) = (false, false, false);

    #[tokio::test]
    async fn both_sides_refuse_one_path_with_no_other_component() {
        let one_context = taken!(
            record()
                .path(segment!("users"))
                .field("email", ciphertext().path(segment!("email")))
                .field("backup", ciphertext().path(segment!("email"))),
            [
                { "name": "email", "declaration": { "ciphertext": { "path": ["email"] } } },
                { "name": "backup", "declaration": { "ciphertext": { "path": ["email"] } } },
            ]
        );

        assert_eq!(one_context, REFUSED, "the two fields have one context");
    }

    #[tokio::test]
    async fn both_sides_take_one_path_with_two_binds() {
        let two_contexts = taken!(
            record()
                .path(segment!("users"))
                .field("email", ciphertext().path(segment!("email")).bind(UniqueId(1u64)))
                .field("backup", ciphertext().path(segment!("email")).bind(UniqueId(2u64))),
            [
                { "name": "email", "declaration": { "ciphertext": {
                    "path": ["email"], "bind": { "unique_id": 1 },
                } } },
                { "name": "backup", "declaration": { "ciphertext": {
                    "path": ["email"], "bind": { "unique_id": 2 },
                } } },
            ]
        );

        assert_eq!(two_contexts, TAKEN, "the two binds give two contexts");
    }

    #[tokio::test]
    async fn both_sides_refuse_one_path_with_one_bind() {
        let one_context = taken!(
            record()
                .path(segment!("users"))
                .field("email", ciphertext().path(segment!("email")).bind(UniqueId(1u64)))
                .field("backup", ciphertext().path(segment!("email")).bind(UniqueId(1u64))),
            [
                { "name": "email", "declaration": { "ciphertext": {
                    "path": ["email"], "bind": { "unique_id": 1 },
                } } },
                { "name": "backup", "declaration": { "ciphertext": {
                    "path": ["email"], "bind": { "unique_id": 1 },
                } } },
            ]
        );

        assert_eq!(one_context, REFUSED, "the two fields have one context");
    }

    #[tokio::test]
    async fn both_sides_refuse_one_name_with_the_same_error() {
        let (cipher, sent) = recording_cipher().await;
        let keyset = cipher.default_keyset();
        let twice = || {
            record()
                .path(segment!("users"))
                .field("email", ciphertext().of::<String>().path(segment!("email")))
                .field(
                    "email",
                    ciphertext().of::<String>().path(segment!("backup")),
                )
        };
        // The data of this record does not read back. So it is not read here.
        let data = || DynamicDeclaration::from_declaration(twice()).expect("it has data");
        let value = || BTreeMap::from([("email", "ada@example.com")]);

        let of_rust = error(twice().encrypt(value(), &keyset).typed().await);
        let of_data = error(data().encrypt(value(), &keyset).typed().await);

        assert_eq!(of_data, of_rust, "the two should be refused for one reason");
        assert!(of_rust.contains("DuplicateField"), "got: {of_rust}");
        assert!(
            serde_json::to_string(&data()).is_err() && frame::serde::to_vec(&data()).is_err(),
            "data that does not read back should not be written"
        );
        assert_no_key_request(&sent);
    }
}

mod given_the_same_value {
    use super::*;

    /// `$call` with each method in the list.
    macro_rules! call {
        ($call:expr, [$($method:ident($value:expr)),*]) => { $call$(.$method($value))* };
    }

    /// Checks that a visitor is given the same lines from the typed output of
    /// a static record and of its data, and that the data opens its output.
    macro_rules! assert_one_typed_output {
        ($in_rust:expr, encrypt: $($rest:tt)*) => {
            assert_one_typed_output!(ada() => User, $in_rust, encrypt: $($rest)*)
        };
        (
            $value:expr => $plaintext:ty,
            $in_rust:expr,
            encrypt: $encrypt:tt and $data_encrypt:tt,
            decrypt: $decrypt:tt and $data_decrypt:tt $(,)?
        ) => {{
            let (cipher, sent) = recording_cipher().await;
            let keyset = cipher.default_keyset();

            let of_rust = call!($in_rust.encrypt($value, &keyset).typed(), $encrypt)
                .await
                .expect("the static record should encrypt");
            let asked_by_rust = asked(&sent);
            let of_data = call!(
                data($in_rust).encrypt(frame_of($value), &keyset).typed(),
                $data_encrypt
            )
            .await
            .expect("the data should encrypt");

            assert_eq!(asked(&sent), asked_by_rust, "the descriptors should agree");
            let lines = of_rust.clone().read(Lines).expect("a visitor reads it");
            assert_eq!(
                of_data.clone().read(Lines),
                Ok(lines.clone()),
                "a visitor should be given the same values"
            );

            let by_rust: Result<$plaintext, _> =
                call!($in_rust.decrypt_typed(of_rust, &cipher), $decrypt).await;
            let asked_by_rust = asked(&sent);
            let by_data: Result<$plaintext, _> = call!(
                data($in_rust).decrypt_typed(of_data.clone(), &cipher),
                $data_decrypt
            )
            .await;

            assert_eq!(by_rust.ok(), Some($value), "Rust should open its output");
            assert_eq!(by_data.ok(), Some($value), "the data should open its output");
            assert_eq!(asked(&sent), asked_by_rust, "the key requests should agree");
            of_data
        }};
    }

    /// What a record stores around its map, and the entries of the map.
    fn parts(
        output: DynamicOutput,
    ) -> (Vec<String>, Vec<&'static str>, Vec<(String, DynamicOutput)>) {
        let Tree::UnderContext(under) = output else {
            panic!("a record should be under its context");
        };
        let (path, labels, inside) = under.into_parts();
        let Tree::Map(entries) = *inside else {
            panic!("a record should be a map");
        };
        (
            path.segments()
                .iter()
                .map(|segment| segment.as_str().to_owned())
                .collect(),
            labels.iter().map(|label| label.key()).collect(),
            entries,
        )
    }

    /// The keys of the labels that the value `output` stores itself.
    fn own_labels(output: &DynamicOutput) -> Vec<&'static str> {
        match output {
            Tree::Value(value) => {
                let (_, _, _, labels) = value.clone().into_parts();
                labels.iter().map(|label| label.key()).collect()
            }
            other => panic!("expected one encrypted value, got: {other:?}"),
        }
    }

    #[tokio::test]
    async fn the_typed_outputs_agree_with_a_labelled_tenant_from_the_caller() {
        let output = assert_one_typed_output!(
            tenant_user!(),
            encrypt: [with_partition(TenantId(42))] and [with_given(tenant_42())],
            decrypt: [expect(TenantId(42u64))] and [expect(TenantId(42u64))],
        );

        let (path, labels, entries) = parts(output);
        assert_eq!(path, ["users"], "the path of the record is stored once");
        assert_eq!(labels, ["tenant_id"], "the tenant is stored once");
        let names: Vec<_> = entries.iter().map(|(name, _)| name.as_str()).collect();
        assert_eq!(names, ["id", "email", "tags"], "in the order of the data");
        assert!(
            matches!(entries[0].1, Tree::Passthrough(_)),
            "a field in the clear should be a passthrough in the map"
        );
        assert!(
            own_labels(&entries[1].1).is_empty(),
            "a field should not store the label of its record"
        );
    }

    #[tokio::test]
    async fn the_typed_outputs_agree_with_a_tenant_from_the_caller_and_a_labelled_bind() {
        let output = assert_one_typed_output!(
            bound_user!(),
            encrypt: [with_partition(TenantId(42))] and [with_given(tenant_42())],
            decrypt: [with_partition(TenantId(42))] and [with_given(tenant_42())],
        );

        let (path, labels, _) = parts(output);
        assert!(path.is_empty(), "the path of the record is not a label");
        assert_eq!(labels, ["unique_id"], "only the bind is a label");
    }

    #[tokio::test]
    async fn the_typed_outputs_agree_with_a_stated_tenant() {
        let output = assert_one_typed_output!(
            user!(TenantId(42u64)),
            encrypt: [] and [],
            decrypt: [] and [],
        );

        let (_, labels, _) = parts(output);
        assert!(labels.is_empty(), "the tenant is not a label");
    }

    #[tokio::test]
    async fn the_typed_outputs_agree_with_a_bind_from_a_field() {
        let output = assert_one_typed_output!(
            note(7) => Note,
            note!(bind(from_the_id!())),
            encrypt: [] and [],
            decrypt: [] and [],
        );

        let (_, labels, entries) = parts(output);
        assert!(labels.is_empty(), "the bind is not a label");
        let names: Vec<_> = entries.iter().map(|(name, _)| name.as_str()).collect();
        assert_eq!(names, ["tenant", "id", "body"], "each field has its entry");
    }

    #[tokio::test]
    async fn the_typed_outputs_agree_with_a_labelled_bind_from_a_field() {
        let output = assert_one_typed_output!(
            note(7) => Note,
            note!(bind(label(from_the_id!()))),
            encrypt: [] and [],
            decrypt: [] and [],
        );

        let (_, labels, _) = parts(output);
        assert_eq!(labels, ["unique_id"], "the record stores the bind once");
    }

    #[tokio::test]
    async fn the_typed_outputs_agree_with_a_given_tenant_and_a_bind_from_a_field() {
        let _ = assert_one_typed_output!(
            note(7) => Note,
            note!(partition(given::<TenantId<u64>>()), bind(from_the_id!())),
            encrypt: [with_partition(TenantId(42))] and [with_given(tenant_42())],
            decrypt: [with_partition(TenantId(42))] and [with_given(tenant_42())],
        );
    }

    #[tokio::test]
    async fn the_typed_outputs_agree_with_a_tenant_and_a_bind_from_two_fields() {
        let output = assert_one_typed_output!(
            note(7) => Note,
            note!(partition(label(from_the_tenant!())), bind(from_the_id!())),
            encrypt: [] and [],
            decrypt: [expect(TenantId(42u64))] and [expect(TenantId(42u64))],
        );

        let (_, labels, _) = parts(output);
        assert_eq!(labels, ["tenant_id"], "only the tenant is a label");
    }

    #[tokio::test]
    async fn the_typed_outputs_agree_with_a_tenant_from_a_field_that_is_not_a_label() {
        let output = assert_one_typed_output!(
            note(7) => Note,
            note!(partition(from_the_tenant!())),
            encrypt: [] and [],
            decrypt: [expect(TenantId(42u64))] and [expect(TenantId(42u64))],
        );

        let (_, labels, _) = parts(output);
        assert!(labels.is_empty(), "the tenant is not a label");
    }

    #[tokio::test]
    async fn the_typed_outputs_agree_with_components_on_a_field() {
        let output = assert_one_typed_output!(
            user_with_an_id_on_a_field!(),
            encrypt: [] and [],
            decrypt: [] and [],
        );

        let (_, labels, entries) = parts(output);
        assert!(labels.is_empty(), "the record states no label");
        assert_eq!(
            own_labels(&entries[1].1),
            ["tenant_id", "unique_id"],
            "the field should store the labels that it states"
        );
    }
}

/// The value of a partition or a bind is a field of the record.
mod given_a_value_from_a_field {
    use super::*;

    /// The typed output of a [`Note`] with no label.
    type Of<BODY> = HList![
        Entry<output::Passthrough<u64>>,
        Entry<output::Passthrough<u32>>,
        Entry<BODY>,
    ];
    type NoteOutput = UnderContext<HNil, Map<Of<Encrypted<String>>>>;

    /// The sealed body of the output of the static record.
    fn body_of_rust(output: NoteOutput) -> SealedValue {
        let (_, _, map) = output.into_parts();
        let HCons(_, HCons(_, HCons(body, HNil))) = map.into_entries();
        let (_, body) = body.into_parts();
        body.into_parts().0.into_leaf()
    }

    /// The output of the static record of `note`, with the sealed `body`.
    fn in_rust(note: Note, body: SealedValue) -> NoteOutput {
        let body = Ciphertext::try_from_leaf(body).expect("the body is text");
        let body = Encrypted::from_parts(body, Path::default(), HNil, HNil);
        let entries = HCons(
            Entry::new("tenant", output::Passthrough::new(note.tenant)),
            HCons(
                Entry::new("id", output::Passthrough::new(note.id)),
                HCons(Entry::new("body", body), HNil),
            ),
        );
        UnderContext::new(Path::default(), HNil, Map::new(entries))
    }

    /// `output` with `change` made to the entry `name` of its map.
    fn with_entry(
        output: DynamicOutput,
        name: &str,
        change: impl FnOnce(DynamicOutput) -> DynamicOutput,
    ) -> DynamicOutput {
        let Tree::UnderContext(under) = output else {
            panic!("a record should be under its context");
        };
        let (path, labels, inside) = under.into_parts();
        let Tree::Map(mut entries) = *inside else {
            panic!("a record should be a map");
        };
        let place = entries.iter().position(|(key, _)| key == name);
        let (_, entry) = &mut entries[place.expect("the entry is there")];
        *entry = change(entry.clone());
        Tree::UnderContext(UnderContext::new(
            path,
            labels,
            Box::new(Tree::Map(entries)),
        ))
    }

    /// The sealed body of the output of the data.
    fn body_of_data(output: DynamicOutput) -> SealedValue {
        let mut body = None;
        let _ = with_entry(output, "body", |entry| {
            body = Some(entry.clone());
            entry
        });
        let Some(Tree::Value(body)) = body else {
            panic!("the body should be one encrypted value");
        };
        body.into_parts().0.into_leaf()
    }

    /// The output of the data, with the sealed `body`.
    fn in_data(output: DynamicOutput, body: SealedValue) -> DynamicOutput {
        let body =
            CiphertextOfKind::try_from_leaf(body, ValueKind::String).expect("the body is text");
        let body = DynamicEncrypted::from_parts(body, Path::default(), Vec::new(), Vec::new());
        with_entry(output, "body", |_| Tree::Value(body))
    }

    /// The typed output of `note` from the data of `in_rust`.
    async fn sealed(cipher: &Cipher, in_rust: impl Declaration, note: Note) -> DynamicOutput {
        data(in_rust)
            .encrypt(note, &cipher.default_keyset())
            .typed()
            .await
            .expect("the record has each value")
    }

    /// A value in the clear, as an entry of the output of the data.
    fn clear(value: impl Encrypt) -> DynamicOutput {
        Tree::Passthrough(common::passthrough(value))
    }

    #[tokio::test]
    async fn each_opens_what_the_other_encrypted() {
        let (cipher, _) = recording_cipher().await;
        let bound = || note!(bind(from_the_id!()));
        let of_rust: NoteOutput = bound()
            .encrypt(note(7), &cipher.default_keyset())
            .typed()
            .await
            .expect("the static record should encrypt");
        let of_data = sealed(&cipher, bound(), note(7)).await;

        let to_data = in_data(of_data.clone(), body_of_rust(of_rust));
        let to_rust = in_rust(note(7), body_of_data(of_data));
        let by_data: Result<Note, _> = data(bound()).decrypt_typed(to_data, &cipher).await;
        let by_rust: Result<Note, _> = bound().decrypt_typed(to_rust, &cipher).await;

        assert_eq!(by_data.ok(), Some(note(7)), "the data should open it");
        assert_eq!(by_rust.ok(), Some(note(7)), "Rust should open it");
    }

    #[tokio::test]
    async fn is_the_context_of_the_same_value_from_the_caller() {
        let (cipher, sent) = recording_cipher().await;
        let keyset = cipher.default_keyset();

        let _ = sealed(&cipher, note!(bind(from_the_id!())), note(7)).await;
        let from_the_field = asked(&sent);
        let _ = note!(bind(given::<UniqueId<u32>>()))
            .encrypt(note(7), &keyset)
            .typed()
            .with_bind(UniqueId(7u32))
            .await
            .expect("the static record should encrypt");
        let of_a_u32 = asked(&sent);
        let _ = note!(bind(given::<UniqueId<u64>>()))
            .encrypt(note(7), &keyset)
            .typed()
            .with_bind(UniqueId(7u64))
            .await
            .expect("the static record should encrypt");
        let of_a_u64 = asked(&sent);

        assert_eq!(from_the_field, of_a_u32, "the field states a `uint32`");
        assert_ne!(
            from_the_field, of_a_u64,
            "a `uint64` of the same number should be another context"
        );
    }

    #[tokio::test]
    async fn each_row_of_a_sequence_takes_its_own_value() {
        let (cipher, sent) = recording_cipher().await;
        let keyset = cipher.default_keyset();
        let notes = || sequence().each(note!(bind(from_the_id!())));
        let rows = || vec![note(7), note(8)];

        let of_rust = notes()
            .encrypt(rows(), &keyset)
            .typed()
            .await
            .expect("the static declaration should encrypt");
        let asked_by_rust = asked(&sent);
        let of_data = data(notes())
            .encrypt(frame_of(rows()), &keyset)
            .typed()
            .await
            .expect("the data should encrypt");

        let (generated, retrieved) = asked(&sent);
        assert_eq!(
            (&generated, &retrieved),
            (&asked_by_rust.0, &asked_by_rust.1),
            "the key requests should agree"
        );
        assert!(
            matches!(generated.as_slice(), [rows] if rows.len() == 2 && rows[0] != rows[1]),
            "one request should have a descriptor for each row, got: {generated:?}"
        );
        assert_eq!(
            of_data.clone().read(Lines),
            of_rust.read(Lines),
            "a visitor should be given the same values"
        );
        let opened: Result<Vec<Note>, _> = data(notes()).decrypt_typed(of_data, &cipher).await;
        assert_eq!(opened.ok(), Some(rows()), "each row should open");
    }

    #[tokio::test]
    async fn a_row_of_another_tenant_is_refused_before_any_key_request() {
        let (cipher, sent) = recording_cipher().await;
        let notes = || data(sequence().each(note!(partition(label(from_the_tenant!())))));
        let of_another_tenant = Note {
            tenant: 43,
            ..note(8)
        };
        let rows = notes()
            .encrypt(vec![note(7), of_another_tenant], &cipher.default_keyset())
            .typed()
            .await
            .expect("each row has its tenant");
        let _ = asked(&sent);

        let opened: Result<Vec<Note>, _> = notes()
            .decrypt_typed(rows, &cipher)
            .expect(TenantId(42u64))
            .await;

        assert!(
            matches!(opened, Err(Error::ContextMismatch { .. })),
            "the second row is of the tenant 43, got: {opened:?}"
        );
        assert_no_key_request(&sent);
    }

    #[tokio::test]
    async fn encryption_takes_no_value_from_the_caller() {
        let (cipher, sent) = recording_cipher().await;
        let keyset = cipher.default_keyset();
        let both = || {
            data(note!(
                partition(label(from_the_tenant!())),
                bind(from_the_id!())
            ))
        };
        let row = || values(r#"{ "bind": { "unique_id": 7 } }"#);

        for (given, key) in [(tenant_42(), "tenant_id"), (row(), "unique_id")] {
            let encrypted = both()
                .encrypt(note(7), &keyset)
                .typed()
                .with_given(given)
                .await;

            assert_eq!(
                given_error(encrypted),
                Some(GivenError::ExtraValue(key)),
                "the field has the value"
            );
        }
        assert_no_key_request(&sent);
    }

    #[tokio::test]
    async fn a_bind_takes_no_value_and_no_expected_value_at_decryption() {
        let (cipher, sent) = recording_cipher().await;

        for (case, bound) in [
            ("a bind", data(note!(bind(from_the_id!())))),
            ("a labelled bind", data(note!(bind(label(from_the_id!()))))),
        ] {
            let stored = bound
                .clone()
                .encrypt(note(7), &cipher.default_keyset())
                .typed()
                .await
                .expect("the record has the bind");
            let _ = asked(&sent);

            let expected: Result<Note, _> = bound
                .clone()
                .decrypt_typed(stored.clone(), &cipher)
                .expect(UniqueId(7u32))
                .await;
            let given: Result<Note, _> = bound
                .decrypt_typed(stored, &cipher)
                .with_given(values(r#"{ "bind": { "unique_id": 7 } }"#))
                .await;

            let extra = Some(GivenError::ExtraValue("unique_id"));
            assert_eq!(given_error(expected), extra, "{case}, with an `expect`");
            assert_eq!(given_error(given), extra, "{case}, with a value");
            assert_no_key_request(&sent);
        }
    }

    #[tokio::test]
    async fn a_partition_needs_the_tenant_of_the_record_at_decryption() {
        let (cipher, sent) = recording_cipher().await;

        for (case, partitioned) in [
            ("a partition", data(note!(partition(from_the_tenant!())))),
            (
                "a labelled partition",
                data(note!(partition(label(from_the_tenant!())))),
            ),
        ] {
            let stored = partitioned
                .clone()
                .encrypt(note(7), &cipher.default_keyset())
                .typed()
                .await
                .expect("the record has the tenant");
            let _ = asked(&sent);

            let not_expected: Result<Note, _> = partitioned
                .clone()
                .decrypt_typed(stored.clone(), &cipher)
                .await;
            let another: Result<Note, _> = partitioned
                .clone()
                .decrypt_typed(stored.clone(), &cipher)
                .expect(TenantId(43u64))
                .await;
            let given: Result<Note, _> = partitioned
                .decrypt_typed(stored, &cipher)
                .with_given(tenant_42())
                .expect(TenantId(42u64))
                .await;

            assert_eq!(
                given_error(not_expected),
                Some(GivenError::NoValue("tenant_id")),
                "{case}, with no `expect`"
            );
            assert!(
                matches!(another, Err(Error::ContextMismatch { .. })),
                "{case}, with another tenant, got: {another:?}"
            );
            assert_eq!(
                given_error(given),
                Some(GivenError::ExtraValue("tenant_id")),
                "{case}, with a value"
            );
            assert_no_key_request(&sent);
        }
    }

    #[tokio::test]
    async fn a_changed_field_does_not_open() {
        let (cipher, _) = recording_cipher().await;
        let bound = || note!(bind(from_the_id!()));
        let stored = sealed(&cipher, bound(), note(7)).await;
        let changed = with_entry(stored, "id", |_| clear(8u32));

        let opened: Result<Note, _> = data(bound()).decrypt_typed(changed, &cipher).await;

        assert!(
            matches!(opened, Err(Error::Aead)),
            "the body is sealed for the note 7, got: {opened:?}"
        );
    }

    #[tokio::test]
    async fn a_field_that_differs_from_its_label_is_refused_before_any_key_request() {
        let (cipher, sent) = recording_cipher().await;
        let bound = || note!(bind(label(from_the_id!())));
        let stored = sealed(&cipher, bound(), note(7)).await;
        let changed = with_entry(stored, "id", |_| clear(8u32));
        let _ = asked(&sent);

        let opened: Result<Note, _> = data(bound()).decrypt_typed(changed, &cipher).await;

        assert!(
            matches!(opened, Err(Error::ContextMismatch { .. })),
            "the label is of the note 7, got: {opened:?}"
        );
        assert_no_key_request(&sent);
    }

    #[tokio::test]
    async fn a_field_with_no_value_of_the_type_is_refused_before_any_key_request() {
        let (cipher, sent) = recording_cipher().await;
        let bound = || note!(bind(from_the_id!()));
        let stored = sealed(&cipher, bound(), note(7)).await;
        let of_text = with_entry(stored.clone(), "id", |_| clear("7"));
        let body = body_of_data(stored.clone());
        let not_clear = with_entry(stored, "id", |_| {
            let body =
                CiphertextOfKind::try_from_leaf(body, ValueKind::String).expect("the body is text");
            Tree::Value(DynamicEncrypted::from_parts(
                body,
                Path::default(),
                Vec::new(),
                Vec::new(),
            ))
        });
        let _ = asked(&sent);

        for (stored, why) in [
            (of_text, Reason::FieldType),
            (not_clear, Reason::NotPassthrough),
        ] {
            let opened: Result<Note, _> = data(bound()).decrypt_typed(stored, &cipher).await;

            assert_eq!(
                reason(opened),
                Some((Some(why), Some("id".to_owned()))),
                "the field should be named"
            );
        }
        assert_no_key_request(&sent);
    }

    /// The data says `string` or `bytes` for the field. An ID is never empty,
    /// so the record refuses an empty one.
    mod of_an_id_that_is_not_an_integer {
        use super::*;

        /// The record of a row with an id of the type `$id`, and the
        /// components in the list.
        macro_rules! rows {
            ($id:ty; $($component:ident($value:expr)),*) => {
                record()
                    .path(segment!("rows"))
                    $(.$component($value))*
                    .field("id", passthrough().of::<$id>())
                    .field("body", ciphertext().of::<String>().path(segment!("body")))
            };
        }

        /// The typed output `$output` of a row in Rust, with the sealed value
        /// `$sealed` for its body. Gives its own sealed body too.
        macro_rules! with_body {
            ($output:expr, $sealed:expr) => {{
                let (path, labels, map) = $output.into_parts();
                let HCons(id, HCons(body, HNil)) = map.into_entries();
                let own = body.into_parts().1.into_parts().0.into_leaf();
                let sealed: SealedValue = $sealed;
                let body = Ciphertext::<String, _>::try_from_leaf(sealed).expect("it is text");
                let body = Encrypted::from_parts(body, Path::default(), HNil, HNil);
                let entries = HCons(id, HCons(Entry::new("body", body), HNil));
                (own, UnderContext::new(path, labels, Map::new(entries)))
            }};
        }

        /// The tests for an ID of the type `NonEmpty<$inside>`, whose kind is
        /// `$kind`.
        macro_rules! tests_of_an_id {
            ($module:ident, $inside:ty, $kind:literal, $id:expr, $another:expr) => {
                mod $module {
                    use super::*;

                    type Id = NonEmpty<$inside>;

                    #[derive(Debug, Clone, PartialEq, Encrypt, Decrypt, Zeroize)]
                    struct Row {
                        id: $inside,
                        body: String,
                    }

                    fn row(id: $inside) -> Row {
                        Row {
                            id,
                            body: "the body".to_owned(),
                        }
                    }

                    fn of(id: $inside) -> Id {
                        NonEmpty::new(id).expect("the id is not empty")
                    }

                    fn bound() -> DynamicDeclaration {
                        data(rows!(Id; bind(from_field::<UniqueId<Id>>("id"))))
                    }

                    #[test]
                    fn is_the_data_of_the_static_record() {
                        let written = serde_json::to_value(bound()).expect("it has a JSON form");

                        assert_eq!(
                            written,
                            serde_json::json!({ "record": {
                                "path": ["rows"],
                                "bind": { "field": "id" },
                                "fields": [
                                    { "name": "id", "declaration": { "passthrough": {
                                        "plaintext": { "kind": $kind },
                                    } } },
                                    { "name": "body", "declaration": { "ciphertext": {
                                        "path": ["body"], "plaintext": { "kind": "string" },
                                    } } },
                                ],
                            } }),
                            "the data has the kind, and no word for `NonEmpty`"
                        );
                    }

                    /// The static record reads another type than its field
                    /// states, so it is refused. The data has one kind for
                    /// both types, so the data runs.
                    #[tokio::test]
                    async fn is_the_data_of_a_record_whose_field_states_the_type_inside() {
                        let (cipher, sent) = recording_cipher().await;
                        let keyset = cipher.default_keyset();
                        let in_rust = || rows!($inside; bind(from_field::<UniqueId<Id>>("id")));

                        assert_eq!(data(in_rust()), bound(), "one kind, so one data");
                        assert_eq!(
                            reason(in_rust().encrypt(row($id), &keyset).typed().await),
                            Some((Some(Reason::FieldType), Some("id".to_owned()))),
                            "the static record should be refused"
                        );
                        assert_no_key_request(&sent);
                        data(in_rust())
                            .encrypt(row($id), &keyset)
                            .typed()
                            .await
                            .expect("the record as data should encrypt");
                    }

                    /// Checks that the data and the static record `$in_rust`
                    /// give one context and one output to a visitor.
                    macro_rules! assert_one_output {
                        ($in_rust:expr) => {{
                            let (cipher, sent) = recording_cipher().await;
                            let keyset = cipher.default_keyset();
                            let of_rust = $in_rust
                                .encrypt(row($id), &keyset)
                                .typed()
                                .await
                                .expect("the static record should encrypt");
                            let asked_by_rust = asked(&sent);
                            let of_data = data($in_rust)
                                .encrypt(frame_of(row($id)), &keyset)
                                .typed()
                                .await
                                .expect("the data should encrypt");

                            assert_eq!(asked(&sent), asked_by_rust, "one key context");
                            assert_eq!(
                                of_data.read(Lines),
                                of_rust.read(Lines),
                                "a visitor should be given the same values"
                            );
                        }};
                    }

                    #[tokio::test]
                    async fn has_the_context_and_the_output_of_the_static_record() {
                        assert_one_output!(rows!(Id; bind(from_field::<UniqueId<Id>>("id"))));
                        assert_one_output!(
                            rows!(Id; bind(label(from_field::<UniqueId<Id>>("id"))))
                        );
                        assert_one_output!(rows!(Id; partition(from_field::<TenantId<Id>>("id"))));
                        assert_one_output!(
                            rows!(Id; partition(label(from_field::<TenantId<Id>>("id"))))
                        );
                    }

                    #[tokio::test]
                    async fn each_opens_what_the_other_encrypted() {
                        let (cipher, _) = recording_cipher().await;
                        let keyset = cipher.default_keyset();
                        let in_rust = || rows!(Id; bind(from_field::<UniqueId<Id>>("id")));
                        let of_data = bound()
                            .encrypt(row($id), &keyset)
                            .typed()
                            .await
                            .expect("the data should encrypt");
                        let of_rust = in_rust()
                            .encrypt(row($id), &keyset)
                            .typed()
                            .await
                            .expect("the static record should encrypt");

                        let (body_of_rust, to_rust) =
                            with_body!(of_rust, body_of_data(of_data.clone()));
                        let to_data = in_data(of_data, body_of_rust);
                        let by_rust: Result<Row, _> =
                            in_rust().decrypt_typed(to_rust, &cipher).await;
                        let by_data: Result<Row, _> =
                            bound().decrypt_typed(to_data, &cipher).await;

                        assert_eq!(by_rust.ok(), Some(row($id)), "Rust should open it");
                        assert_eq!(by_data.ok(), Some(row($id)), "the data should open it");
                    }

                    #[tokio::test]
                    async fn an_empty_id_is_refused_before_any_key_request() {
                        let (cipher, sent) = recording_cipher().await;
                        let stored = bound()
                            .encrypt(row($id), &cipher.default_keyset())
                            .typed()
                            .await
                            .expect("the row has its id");
                        let stored = with_entry(stored, "id", |_| clear(<$inside>::new()));
                        let _ = asked(&sent);

                        let encrypted = bound()
                            .encrypt(row(<$inside>::new()), &cipher.default_keyset())
                            .typed()
                            .await;
                        let opened: Result<Row, _> =
                            bound().decrypt_typed(stored, &cipher).await;

                        let refused = Some((Some(Reason::FieldType), Some("id".to_owned())));
                        assert_eq!(reason(encrypted), refused, "at encryption");
                        assert_eq!(reason(opened), refused, "at decryption");
                        assert_no_key_request(&sent);
                    }

                    #[tokio::test]
                    async fn a_changed_id_does_not_open() {
                        let (cipher, sent) = recording_cipher().await;
                        let labelled =
                            || data(rows!(Id; bind(label(from_field::<UniqueId<Id>>("id")))));
                        let changed = |stored| with_entry(stored, "id", |_| clear($another));
                        let plain = changed(sealed_row(&cipher, bound()).await);
                        let with_a_label = changed(sealed_row(&cipher, labelled()).await);
                        let _ = asked(&sent);

                        let refused: Result<Row, _> =
                            labelled().decrypt_typed(with_a_label, &cipher).await;
                        assert!(
                            matches!(refused, Err(Error::ContextMismatch { .. })),
                            "the label has the first id, got: {refused:?}"
                        );
                        assert_no_key_request(&sent);

                        let refused: Result<Row, _> = bound().decrypt_typed(plain, &cipher).await;
                        assert!(
                            matches!(refused, Err(Error::Aead)),
                            "the body is sealed for the first id, got: {refused:?}"
                        );
                    }

                    /// The typed output of the row with the first id.
                    async fn sealed_row(
                        cipher: &Cipher,
                        rows: DynamicDeclaration,
                    ) -> DynamicOutput {
                        rows.encrypt(row($id), &cipher.default_keyset())
                            .typed()
                            .await
                            .expect("the row has its id")
                    }

                    #[tokio::test]
                    async fn a_partition_needs_the_tenant_of_the_record_at_decryption() {
                        let (cipher, sent) = recording_cipher().await;
                        for rows in [
                            data(rows!(Id; partition(from_field::<TenantId<Id>>("id")))),
                            data(rows!(Id; partition(label(from_field::<TenantId<Id>>("id"))))),
                        ] {
                            let stored = sealed_row(&cipher, rows.clone()).await;
                            let _ = asked(&sent);
                            let not_expected: Result<Row, _> =
                                rows.clone().decrypt_typed(stored.clone(), &cipher).await;
                            let another: Result<Row, _> = rows
                                .clone()
                                .decrypt_typed(stored.clone(), &cipher)
                                .expect(TenantId(of($another)))
                                .await;
                            assert_eq!(
                                given_error(not_expected),
                                Some(GivenError::NoValue("tenant_id")),
                                "a call with no `expect`"
                            );
                            assert!(
                                matches!(another, Err(Error::ContextMismatch { .. })),
                                "the call expects another tenant, got: {another:?}"
                            );
                            assert_no_key_request(&sent);

                            let opened: Result<Row, _> = rows
                                .decrypt_typed(stored, &cipher)
                                .expect(TenantId(of($id)))
                                .await;
                            assert_eq!(opened.ok(), Some(row($id)), "the expected tenant");
                        }
                    }
                }
            };
        }

        tests_of_an_id!(
            of_text,
            String,
            "string",
            "ada".to_owned(),
            "grace".to_owned()
        );
        tests_of_an_id!(of_bytes, Vec<u8>, "bytes", vec![0u8, 7], vec![0u8, 8]);
    }

    mod with_a_frame_of_another_type {
        use super::*;

        /// Why a call is refused.
        #[derive(Debug, PartialEq)]
        enum Why {
            /// The value is not of the stated kind.
            OpenedType(&'static str),
            /// The component that was found differs from the one expected.
            ContextMismatch(String),
            /// The field cannot be read as the stated type.
            FieldType(String),
        }

        fn why<T>(result: Result<T, Error>) -> Why
        where
            T: std::fmt::Debug,
        {
            match result {
                Err(Error::OpenedType { expected }) => Why::OpenedType(expected),
                Err(Error::ContextMismatch { stored }) => {
                    Why::ContextMismatch(stored.as_str().to_owned())
                }
                Err(Error::Input(refusal)) if refusal.reason() == Some(Reason::FieldType) => {
                    Why::FieldType(refusal.field().unwrap_or_default().to_owned())
                }
                other => panic!("no case of these tests gives: {other:?}"),
            }
        }

        fn mismatch(found: &str) -> Why {
            Why::ContextMismatch(found.to_owned())
        }

        /// A record with the fields of a [`User`], and a bind. Its `id` states
        /// a `uint64`.
        macro_rules! user_bound_by {
            ($bind:expr) => {
                record()
                    .path(segment!("users"))
                    .bind($bind)
                    .field("id", passthrough().of::<u64>())
                    .field("email", ciphertext().of::<String>().path(segment!("email")))
                    .field(
                        "tags",
                        sequence().each(ciphertext().of::<String>().path(segment!("tags"))),
                    )
            };
        }

        fn bound() -> DynamicDeclaration {
            data(user_bound_by!(from_field::<UniqueId<u64>>("id")))
        }

        fn labelled_bound() -> DynamicDeclaration {
            data(user_bound_by!(label(from_field::<UniqueId<u64>>("id"))))
        }

        fn partitioned() -> DynamicDeclaration {
            data(note!(partition(from_the_tenant!())))
        }

        fn labelled_partitioned() -> DynamicDeclaration {
            data(note!(partition(label(from_the_tenant!()))))
        }

        /// Why the user 7 is refused when its `id` is `id`. Checks that no key
        /// is requested.
        async fn with_id(users: DynamicDeclaration, id: impl Encrypt) -> Why {
            let (cipher, sent) = recording_cipher().await;
            let stored = users
                .clone()
                .encrypt(ada(), &cipher.default_keyset())
                .typed()
                .await
                .expect("the record has the bind");
            let changed = with_entry(stored, "id", |_| clear(id));
            let _ = asked(&sent);

            let opened: Result<User, _> = users.decrypt_typed(changed, &cipher).await;

            assert_no_key_request(&sent);
            why(opened)
        }

        /// Why a note of the tenant 42 is refused when its `tenant` is
        /// `tenant`, and the call expects `expected`. Checks that no key is
        /// requested.
        async fn with_tenant(
            notes: DynamicDeclaration,
            tenant: impl Encrypt,
            expected: u64,
        ) -> Why {
            let (cipher, sent) = recording_cipher().await;
            let stored = notes
                .clone()
                .encrypt(note(7), &cipher.default_keyset())
                .typed()
                .await
                .expect("the record has the tenant");
            let changed = with_entry(stored, "tenant", |_| clear(tenant));
            let _ = asked(&sent);

            let opened: Result<Note, _> = notes
                .decrypt_typed(changed, &cipher)
                .expect(TenantId(expected))
                .await;

            assert_no_key_request(&sent);
            why(opened)
        }

        #[tokio::test]
        async fn refuses_the_same_number_in_another_width() {
            let refused = Why::OpenedType("uint64");

            assert_eq!(with_id(bound(), 7u32).await, refused);
            assert_eq!(with_id(labelled_bound(), 7u32).await, refused);
            assert_eq!(with_tenant(partitioned(), 42u32, 42).await, refused);
            assert_eq!(
                with_tenant(labelled_partitioned(), 42u32, 42).await,
                refused
            );
        }

        /// A label is compared before the width is checked.
        #[tokio::test]
        async fn refuses_another_bind_in_another_width() {
            assert_eq!(
                with_id(bound(), 8u32).await,
                Why::OpenedType("uint64"),
                "nothing says that the bind was 7"
            );
            assert_eq!(
                with_id(labelled_bound(), 8u32).await,
                mismatch("unique_id/7u64"),
                "the label is 7"
            );
        }

        /// The expected tenant is compared before the width is checked.
        #[tokio::test]
        async fn refuses_another_tenant_in_another_width() {
            for notes in [partitioned(), labelled_partitioned()] {
                assert_eq!(
                    with_tenant(notes, 43u32, 42).await,
                    mismatch("tenant_id/43u64"),
                    "the call expects the tenant 42"
                );
            }
        }

        #[tokio::test]
        async fn refuses_a_row_that_was_changed_to_the_expected_tenant() {
            assert_eq!(
                with_tenant(partitioned(), 43u32, 43).await,
                Why::OpenedType("uint64"),
                "nothing says that the tenant was 42"
            );
            assert_eq!(
                with_tenant(labelled_partitioned(), 43u32, 43).await,
                mismatch("tenant_id/42u64"),
                "the label is 42"
            );
        }

        #[tokio::test]
        async fn refuses_text() {
            let refused = |field: &str| Why::FieldType(field.to_owned());

            assert_eq!(with_id(bound(), "7").await, refused("id"));
            assert_eq!(with_id(labelled_bound(), "7").await, refused("id"));
            assert_eq!(
                with_tenant(partitioned(), "42", 42).await,
                refused("tenant")
            );
            assert_eq!(
                with_tenant(labelled_partitioned(), "42", 42).await,
                refused("tenant")
            );
        }

        #[tokio::test]
        async fn one_changed_row_stops_the_key_request_for_every_row() {
            let (cipher, sent) = recording_cipher().await;
            let users = || data(sequence().each(user_bound_by!(from_field::<UniqueId<u64>>("id"))));
            let output = users()
                .encrypt(vec![ada(), grace()], &cipher.default_keyset())
                .typed()
                .await
                .expect("each row has its bind");
            let Tree::Sequence(mut rows) = output else {
                panic!("the output should be a sequence");
            };
            let last = rows.pop().expect("there are two rows");
            rows.push(with_entry(last, "id", |_| clear(8u32)));
            let _ = asked(&sent);

            let opened: Result<Vec<User>, _> =
                users().decrypt_typed(Tree::Sequence(rows), &cipher).await;

            assert_eq!(why(opened), Why::OpenedType("uint64"));
            assert_no_key_request(&sent);
        }
    }

    mod in_a_sequence {
        use super::*;

        /// The typed output of `rows`.
        async fn encrypted(
            cipher: &Cipher,
            notes: &DynamicDeclaration,
            rows: Vec<Note>,
        ) -> DynamicOutput {
            notes
                .clone()
                .encrypt(rows, &cipher.default_keyset())
                .typed()
                .await
                .expect("each row has its values")
        }

        /// An empty sequence has no row whose tenant can be compared.
        #[tokio::test]
        async fn a_partition_needs_an_expected_tenant_with_no_row_and_with_one() {
            let (cipher, sent) = recording_cipher().await;

            for notes in [
                data(sequence().each(note!(partition(from_the_tenant!())))),
                data(sequence().each(note!(partition(label(from_the_tenant!()))))),
            ] {
                for rows in [Vec::new(), vec![note(7)]] {
                    let stored = encrypted(&cipher, &notes, rows.clone()).await;
                    let _ = asked(&sent);

                    let not_expected: Result<Vec<Note>, _> =
                        notes.clone().decrypt_typed(stored.clone(), &cipher).await;

                    assert_eq!(
                        given_error(not_expected),
                        Some(GivenError::NoValue("tenant_id")),
                        "{} rows, with no `expect`",
                        rows.len()
                    );
                    assert_no_key_request(&sent);

                    let expected: Result<Vec<Note>, _> = notes
                        .clone()
                        .decrypt_typed(stored, &cipher)
                        .expect(TenantId(42u64))
                        .await;

                    assert_eq!(expected.ok(), Some(rows), "the call expects the tenant");
                }
            }
        }

        #[tokio::test]
        async fn a_bind_needs_no_expected_value_with_no_row_and_with_one() {
            let (cipher, _) = recording_cipher().await;

            for notes in [
                data(sequence().each(note!(bind(from_the_id!())))),
                data(sequence().each(note!(bind(label(from_the_id!()))))),
            ] {
                for rows in [Vec::new(), vec![note(7)]] {
                    let stored = encrypted(&cipher, &notes, rows.clone()).await;

                    let opened: Result<Vec<Note>, _> =
                        notes.clone().decrypt_typed(stored, &cipher).await;

                    assert_eq!(opened.ok(), Some(rows), "each row has its own bind");
                }
            }
        }
    }
}

mod given_a_batch_of_records {
    use super::*;

    fn rows() -> Vec<User> {
        vec![ada(), grace()]
    }

    #[tokio::test]
    async fn the_data_opens_the_typed_output_of_each_row() {
        let (cipher, sent) = recording_cipher().await;
        let keyset = cipher.default_keyset();
        let users = || data(sequence().each(tenant_user!()));

        let of_rust = sequence()
            .each(tenant_user!())
            .encrypt(rows(), &keyset)
            .typed()
            .with_partition(TenantId(42))
            .await
            .expect("the static declaration should encrypt");
        let asked_by_rust = asked(&sent);
        let of_data = users()
            .encrypt(frame_of(rows()), &keyset)
            .typed()
            .with_given(tenant_42())
            .await
            .expect("the data should encrypt");

        assert_eq!(asked(&sent), asked_by_rust, "one request for every row");
        assert_eq!(
            of_data.clone().read(Lines),
            of_rust.read(Lines),
            "a visitor should be given the same values"
        );
        let opened: Result<Vec<User>, _> = users()
            .decrypt_typed(of_data, &cipher)
            .expect(TenantId(42u64))
            .await;
        assert_eq!(opened.ok(), Some(rows()), "the data should open each row");
    }

    #[tokio::test]
    async fn refuses_a_call_that_does_not_fit_with_no_row() {
        let (cipher, sent) = recording_cipher().await;
        let keyset = cipher.default_keyset();
        let users = || data(sequence().each(tenant_user!()));
        let none = || Tree::Sequence(Vec::new());

        let no_tenant = users().encrypt(Vec::<User>::new(), &keyset).typed().await;
        let not_expected: Result<Vec<User>, _> = users().decrypt_typed(none(), &cipher).await;
        let no_plaintext: Result<Vec<User>, _> =
            data(sequence().each(record().path(segment!("users")).passthrough("id")))
                .decrypt_typed(none(), &cipher)
                .await;

        let missing = Some(GivenError::NoValue("tenant_id"));
        assert_eq!(given_error(no_tenant), missing, "the tenant is needed");
        assert_eq!(given_error(not_expected), missing, "the label is expected");
        assert_eq!(
            reason(no_plaintext),
            Some((Some(Reason::NoPlaintext), Some("id".to_owned()))),
            "the record has no typed output"
        );
        assert_no_key_request(&sent);
    }
}

mod given_a_value_that_the_record_does_not_take {
    use super::*;

    fn no_tags() -> OwnedFrame {
        frame_of(Vec::<String>::new())
    }

    fn email() -> OwnedFrame {
        frame_of("ada@example.com")
    }

    /// Each value that both sides refuse, as the entries of a map.
    fn bad() -> [(&'static str, Vec<(&'static str, OwnedFrame)>); 7] {
        let id = || frame_of(7u64);
        [
            ("no entry", vec![]),
            ("no email", vec![("id", id()), ("tags", no_tags())]),
            (
                "an unknown entry",
                vec![
                    ("id", id()),
                    ("email", email()),
                    ("tags", no_tags()),
                    ("x", id()),
                ],
            ),
            (
                "a list in an email",
                vec![("id", id()), ("email", no_tags()), ("tags", no_tags())],
            ),
            (
                "an email that is not text",
                vec![("id", id()), ("email", id()), ("tags", no_tags())],
            ),
            (
                "an ID that is not a `u64`",
                vec![("id", email()), ("email", email()), ("tags", no_tags())],
            ),
            (
                "a tag that is a list",
                vec![
                    ("id", id()),
                    ("email", email()),
                    ("tags", frame_of(vec![frame_of("a"), no_tags()])),
                ],
            ),
        ]
    }

    /// The case `place` of [`bad`], as one map.
    fn value(place: usize) -> BTreeMap<&'static str, OwnedFrame> {
        let (_, entries) = bad().into_iter().nth(place).expect("the case is there");
        entries.into_iter().collect()
    }

    #[tokio::test]
    async fn the_two_give_the_same_error() {
        let (cipher, sent) = recording_cipher().await;
        let keyset = cipher.default_keyset();
        let in_rust = || user!(TenantId(42u64));

        for (place, (case, _)) in bad().into_iter().enumerate() {
            let of_rust = error(in_rust().encrypt(value(place), &keyset).typed().await);
            let of_data = error(data(in_rust()).encrypt(value(place), &keyset).typed().await);
            let as_a_frame = error(
                data(in_rust())
                    .encrypt(frame_of(value(place)), &keyset)
                    .typed()
                    .await,
            );

            assert_eq!(of_data, of_rust, "{case}");
            assert_eq!(as_a_frame, of_rust, "{case}, as one frame");
        }
        assert_no_key_request(&sent);
    }

    #[tokio::test]
    async fn the_two_name_the_row_the_field_and_the_element() {
        let (cipher, _) = recording_cipher().await;
        let keyset = cipher.default_keyset();
        let in_rust = || sequence().each(user!(TenantId(42u64)));
        let good = || {
            let id = frame_of(7u64);
            frame_of(BTreeMap::from([
                ("id", id),
                ("email", email()),
                ("tags", no_tags()),
            ]))
        };

        for (place, (case, _)) in bad().into_iter().enumerate() {
            // The type of a frame says no shape, so the static sequence takes
            // rows of maps.
            let of_rust = error(in_rust().encrypt(vec![value(place)], &keyset).typed().await);
            let of_data = error(
                data(in_rust())
                    .encrypt(vec![value(place)], &keyset)
                    .typed()
                    .await,
            );
            assert_eq!(of_data, of_rust, "{case}");
        }

        let rows = frame_of(vec![good(), frame_of(value(6))]);
        let refused = data(in_rust()).encrypt(rows, &keyset).typed().await;
        let Err(Error::Input(refusal)) = refused else {
            panic!("a tag that is a list should be refused");
        };
        assert_eq!(refusal.row(), Some(1), "the second row has the tag");
        assert_eq!(
            refusal.location().map(|location| location.steps().to_vec()),
            Some(vec![Step::Key("tags".to_owned()), Step::Index(1)]),
            "the field should come first, then the element"
        );
    }

    #[tokio::test]
    async fn the_data_refuses_a_value_that_is_not_a_map() {
        let (cipher, _) = recording_cipher().await;

        // The static declaration does not compile with these values.
        for value in [email(), no_tags(), OwnedFrame::null()] {
            let refused = data(user!(TenantId(42u64)))
                .encrypt(value, &cipher.default_keyset())
                .typed()
                .await;

            assert_eq!(
                reason(refused),
                Some((Some(Reason::NotAnObject), None)),
                "the value has no field to name"
            );
        }
    }
}

mod given_a_typed_output_that_does_not_fit {
    use super::*;

    async fn typed(cipher: &Cipher, tenant: u64) -> DynamicOutput {
        data(tenant_user!())
            .encrypt(ada(), &cipher.default_keyset())
            .typed()
            .with_given(values(&format!(
                r#"{{ "partition": {{ "tenant_id": {tenant} }} }}"#
            )))
            .await
            .expect("the data should encrypt")
    }

    /// `output`, with `change` made to the entries of its map.
    fn with_entries(
        output: DynamicOutput,
        change: impl FnOnce(&mut Vec<(String, DynamicOutput)>),
    ) -> DynamicOutput {
        let Tree::UnderContext(under) = output else {
            panic!("a record should be under its context");
        };
        let (path, labels, inside) = under.into_parts();
        let Tree::Map(mut entries) = *inside else {
            panic!("a record should be a map");
        };
        change(&mut entries);
        Tree::UnderContext(UnderContext::new(
            path,
            labels,
            Box::new(Tree::Map(entries)),
        ))
    }

    async fn open(cipher: &Cipher, output: DynamicOutput) -> Result<User, Error> {
        data(tenant_user!())
            .decrypt_typed(output, cipher)
            .expect(TenantId(42u64))
            .await
    }

    #[tokio::test]
    async fn refuses_a_map_that_lacks_or_adds_or_repeats_an_entry() {
        let (cipher, sent) = recording_cipher().await;
        /// Changes the entries of a typed output.
        type Change = fn(&mut Vec<(String, DynamicOutput)>);
        let cases: [(&str, Change); 4] = [
            ("no email", |entries| drop(entries.remove(1))),
            ("no entry", Vec::clear),
            ("an unknown entry", |entries| {
                entries.push(("x".to_owned(), entries[0].1.clone()));
            }),
            ("an email twice", |entries| {
                entries.push(entries[1].clone());
            }),
        ];

        for (case, change) in cases {
            let output = with_entries(typed(&cipher, 42).await, change);
            let _ = asked(&sent);

            let refused = open(&cipher, output).await;

            assert!(
                matches!(refused, Err(Error::OpenedType { .. })),
                "{case} should be refused as another type, got: {refused:?}"
            );
            assert_no_key_request(&sent);
        }
    }

    #[tokio::test]
    async fn takes_the_entries_in_any_order() {
        let (cipher, _) = recording_cipher().await;
        let output = with_entries(typed(&cipher, 42).await, |entries| entries.reverse());

        assert_eq!(
            open(&cipher, output).await.ok(),
            Some(ada()),
            "the order of the entries should not matter"
        );
    }

    #[tokio::test]
    async fn refuses_a_tree_that_is_not_a_record() {
        let (cipher, sent) = recording_cipher().await;
        let output = typed(&cipher, 42).await;
        let Tree::UnderContext(under) = output else {
            panic!("a record should be under its context");
        };
        let (path, labels, map) = under.into_parts();
        let around_no_map = UnderContext::new(path, labels, Box::new(Tree::Sequence(Vec::new())));
        let _ = asked(&sent);

        for tree in [
            *map,
            Tree::UnderContext(around_no_map),
            Tree::Sequence(Vec::new()),
        ] {
            assert_eq!(
                reason(open(&cipher, tree).await),
                Some((Some(Reason::NotAnObject), None)),
                "a record is a map under its context"
            );
        }
        assert_no_key_request(&sent);
    }

    /// The output of each side is its own type. So each side seals and opens
    /// its own, with the same change.
    #[tokio::test]
    async fn the_two_give_the_same_error_for_another_tenant() {
        let (cipher, sent) = recording_cipher().await;
        let of_rust = tenant_user!()
            .encrypt(ada(), &cipher.default_keyset())
            .typed()
            .with_partition(TenantId(43))
            .await
            .expect("the static record should encrypt");
        let of_data = typed(&cipher, 43).await;
        let _ = asked(&sent);

        let by_rust: Result<User, _> = tenant_user!()
            .decrypt_typed(of_rust, &cipher)
            .expect(TenantId(42u64))
            .await;
        let by_data = open(&cipher, of_data).await;

        assert_eq!(
            error(by_data),
            error(by_rust),
            "the label should be refused"
        );
        assert_no_key_request(&sent);
    }

    #[tokio::test]
    async fn does_not_open_a_field_of_another_tenant() {
        let (cipher, _) = recording_cipher().await;
        let mut email = None;
        let _ = with_entries(typed(&cipher, 43).await, |entries| {
            email = Some(entries.remove(1));
        });
        let moved = with_entries(typed(&cipher, 42).await, |entries| {
            entries[1] = email.expect("the other record has an email");
        });

        let opened = open(&cipher, moved).await;

        // The field stores no label, so its AAD has the tenant of the record.
        assert!(
            matches!(opened, Err(Error::Aead)),
            "the field is sealed for another tenant, got: {opened:?}"
        );
    }

    #[tokio::test]
    async fn refuses_a_field_in_the_clear_of_another_kind() {
        let (cipher, _) = recording_cipher().await;
        let text = common::passthrough("7");
        let output = with_entries(typed(&cipher, 42).await, |entries| {
            entries[0].1 = Tree::Passthrough(text);
        });

        let opened: Result<OwnedFrame, _> = data(tenant_user!())
            .decrypt_typed(output, &cipher)
            .expect(TenantId(42u64))
            .await;

        assert!(
            matches!(opened, Err(Error::OpenedType { expected: "uint64" })),
            "the field states a `uint64`"
        );
    }
}

mod given_a_record_with_no_typed_output {
    use super::*;

    #[tokio::test]
    async fn refuses_each_typed_call_and_names_the_field() {
        let (cipher, sent) = recording_cipher().await;
        let email = || ciphertext().of::<String>().path(segment!("email"));
        let users = || record().path(segment!("users")).field("email", email());
        for (case, declaration) in [
            ("a passthrough", data(users().passthrough("x"))),
            (
                "a sequence of passthroughs",
                data(users().field("x", sequence().each(passthrough()))),
            ),
            (
                "a ciphertext",
                data(users().field("x", ciphertext().path(segment!("x")))),
            ),
        ] {
            let value = BTreeMap::from([
                ("email", frame_of("ada@example.com")),
                ("x", frame_of(Vec::<u64>::new())),
            ]);
            let value = match case {
                "a ciphertext" => BTreeMap::from([("email", frame_of("a")), ("x", frame_of(7u64))]),
                _ => value,
            };
            let encrypted = declaration
                .clone()
                .encrypt(value, &cipher.default_keyset())
                .typed()
                .await;
            let opened: Result<OwnedFrame, _> =
                declaration.decrypt_typed(no_entry(), &cipher).await;

            let no_plaintext = Some((Some(Reason::NoPlaintext), Some("x".to_owned())));
            assert_eq!(reason(encrypted), no_plaintext, "{case}, at encryption");
            assert_eq!(reason(opened), no_plaintext, "{case}, at decryption");
        }
        assert_no_key_request(&sent);
    }
}

mod given_values_that_do_not_fit_the_record {
    use super::*;

    #[tokio::test]
    async fn refuses_a_missing_value_and_an_extra_one() {
        let (cipher, sent) = recording_cipher().await;
        let keyset = cipher.default_keyset();
        let both = || values(r#"{ "partition": { "tenant_id": 42 }, "bind": { "unique_id": 9 } }"#);

        let missing = data(tenant_user!()).encrypt(ada(), &keyset).typed().await;
        let extra = data(bound_user!())
            .encrypt(ada(), &keyset)
            .typed()
            .with_given(both())
            .await;
        // The label is of a field, and the record has none. A static call
        // with this `expect` does not compile.
        let of_a_field: Result<User, _> = data(user_with_an_id_on_a_field!())
            .decrypt_typed(no_entry(), &cipher)
            .expect(TenantId(42u64))
            .await;

        assert_eq!(given_error(missing), Some(GivenError::NoValue("tenant_id")));
        assert_eq!(
            given_error(extra),
            Some(GivenError::ExtraValue("unique_id"))
        );
        assert_eq!(
            given_error(of_a_field),
            Some(GivenError::ExtraValue("tenant_id"))
        );
        assert_no_key_request(&sent);
    }

    #[tokio::test]
    async fn refuses_a_typed_decrypt_call_that_does_not_expect_a_given_label() {
        let (cipher, sent) = recording_cipher().await;
        let stored = data(tenant_user!())
            .encrypt(ada(), &cipher.default_keyset())
            .typed()
            .with_given(tenant_42())
            .await
            .expect("the data should encrypt");
        let _ = asked(&sent);

        let opened: Result<User, _> = data(tenant_user!()).decrypt_typed(stored, &cipher).await;

        assert_eq!(given_error(opened), Some(GivenError::NoValue("tenant_id")));
        assert_no_key_request(&sent);
    }
}

/// `encrypt` with no `typed()`, and `decrypt`.
mod given_a_call_that_is_not_typed {
    use super::*;

    #[tokio::test]
    async fn refuses_a_record_before_any_key_request() {
        let (cipher, sent) = recording_cipher().await;
        let keyset = cipher.default_keyset();
        let user = || user!(TenantId(42u64));
        let users = || data(sequence().each(user()));
        let of_rust = user()
            .encrypt(ada(), &keyset)
            .await
            .expect("the static record should encrypt");
        let _ = asked(&sent);

        let encrypted = [
            ("a record", data(user()).encrypt(ada(), &keyset).await),
            ("a row", users().encrypt(vec![ada()], &keyset).await),
            ("no row", users().encrypt(Vec::<User>::new(), &keyset).await),
        ];
        let one: Result<User, _> = data(user()).decrypt(of_rust, &cipher).await;
        let row: Result<Vec<User>, _> = users()
            .decrypt(
                CipherText::Sequence(vec![CipherText::Map(Vec::new())]),
                &cipher,
            )
            .await;
        let no_row: Result<Vec<User>, _> = users()
            .decrypt(CipherText::Sequence(Vec::new()), &cipher)
            .await;

        let refused = Some((Some(Reason::Refused), None));
        for (case, result) in encrypted {
            assert_eq!(reason(result), refused, "{case}, at encryption");
        }
        assert_eq!(reason(one), refused, "a record, at decryption");
        assert_eq!(reason(row), refused, "a row, at decryption");
        assert_eq!(reason(no_row), refused, "no row, at decryption");
        assert_no_key_request(&sent);
    }
}

/// A term, with the name of its real type. The visitor gets the real type
/// with `downcast`, from the output of a static declaration and from the
/// dynamic output.
fn described<TERM>(term: TERM) -> String
where
    TERM: Term,
{
    let term = match term.downcast::<EqualityTerm>() {
        Ok(term) => return format!("EqualityTerm={:?}", term.as_bytes()),
        Err(term) => term,
    };
    match term.downcast::<OreTerm<String>>() {
        Ok(term) => format!("OreTerm<String>={:?}", term.as_bytes()),
        Err(term) => format!("unnamed {}", std::any::type_name_of_val(&term)),
    }
}
