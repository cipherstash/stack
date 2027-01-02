//! A record, as data: [`DynamicRecord`].
//!
//! Each typed fold here checks the values of the call. Then it runs the typed
//! fold of a static record. A static record has its fields as a chain of
//! types. This record has them as a list, so each step of the chain is a step
//! of a loop.
//!
//! The record has the typed route only. The tree route refuses it: see
//! [`no_tree_route`].

pub(super) mod field_declaration;

use std::collections::{BTreeMap, HashMap};

use recipher_aead::decrypt::Either;
use recipher_aead::output::{HNil, Tree, UnderContext};
use recipher_aead::plaintext::Sink as _;
use recipher_aead::{Encrypt, Node, OwnedFrame, Plaintext, Unencryptable};
#[cfg(feature = "test-support")]
use serde::ser::Error as _;
use serde::Deserialize;
#[cfg(feature = "test-support")]
use serde::{Serialize, Serializer};
use vitaminc_protected::OpaqueDebug;

use crate::__private::PrivateTrait;
use crate::cipher::CipherRef;
use crate::context::{
    passthrough_field, FieldValue, FieldValues, OuterContext, TenantId, UniqueId,
};
use crate::dynamic::declaration::adapters::path::Paths;
use crate::dynamic::declaration::adapters::Components;
use crate::dynamic::declaration::child_sink::{DynamicChild, Staged, StagedRecord};
use crate::dynamic::declaration::context::from_field::{DynamicFromField, MaybeFromField};
#[cfg(feature = "test-support")]
use crate::dynamic::declaration::context::given::{Bind, Partition};
use crate::dynamic::declaration::context::label::MaybeLabelled;
#[cfg(feature = "test-support")]
use crate::dynamic::declaration::NotDynamic;
use crate::dynamic::declaration::{Call, DynamicDeclaration};
use crate::dynamic::serde::{not_null, StrictMap};
use crate::dynamic::{DynamicLabel, DynamicOutput, DynamicPassthrough, DynamicValue};
use crate::encrypt::child_sink::ChildStep;
use crate::encrypt::record::{
    stage_record, DeclaredRecord, FieldNotStaged, FieldSlot, FoldedFields, RecordEncryptFold,
    RecordFields, RecordSink,
};
use crate::encrypt::traits::StageError;
use crate::encrypt::{
    fold_decrypt_record_output, fold_encrypt_record_output, no_field_under, Declaration,
    DecryptOutputFold as _, EnclosingContext, FoldedEntries, RecordDecryptOutputFold,
    RecordEncryptOutputFold, RecordOutput,
};
use crate::error::refusal::{self, Reason};
use crate::output::Path as StoredPath;
use crate::{Error, KeysetCipher, Pending, StackCipherText};
use field_declaration::FieldError;

/// A value with named fields, as data. Each field has a declaration of its
/// own.
///
/// ```json
/// { "record": {
///     "path": ["users"],
///     "partition": { "label": { "given": "tenant_id" } },
///     "fields": [
///       { "name": "id", "declaration": { "passthrough": { "plaintext": { "kind": "uint64" } } } },
///       { "name": "email", "declaration": { "ciphertext": {
///           "path": ["email"], "plaintext": { "kind": "string" }, "index": ["equality"]
///       } } }
///     ]
/// } }
/// ```
///
/// | Key | Needed | What it is |
/// |---|---|---|
/// | `path` | Yes | The path of the record, as a list of segments. It goes before the path of each field |
/// | `partition` | No | The partition of every field: its value, `given`, or the name of a field |
/// | `bind` | No | The bind of every field: its value, `given`, or the name of a field |
/// | `fields` | Yes | A list of one or more fields, in the order of the [`field`](crate::encrypt::RecordDeclaration::field) calls of a static record |
///
/// Each field is a map with two keys, and both are needed:
///
/// | Key | What it is |
/// |---|---|
/// | `name` | The name of the field in the value |
/// | `declaration` | The [`DynamicDeclaration`] of the field |
///
/// It is the data of [`record()`](crate::encrypt::record()), and runs the
/// code of it. So it gives each field the same context, and the same
/// outputs. The path, the partition, and the bind have the forms that a
/// [`DynamicCiphertext`](crate::dynamic::DynamicCiphertext) has. Each can be a label.
/// The partition and the bind can be `given`. The caller then gives the value
/// once, for every field: see
/// [`DynamicGivenValues`](crate::dynamic::DynamicGivenValues).
///
/// # A value that the record reads from a field
///
/// The partition and the bind can each be the value of a passthrough field of
/// the record. The data then has the name of the field:
///
/// ```json
/// { "record": {
///     "path": ["users"],
///     "partition": { "label": { "field": "tenant" } },
///     "bind": { "field": "id" },
///     "fields": [
///       { "name": "tenant", "declaration": { "passthrough": { "plaintext": { "kind": "uint64" } } } },
///       { "name": "id", "declaration": { "passthrough": { "plaintext": { "kind": "uint64" } } } },
///       { "name": "email", "declaration": { "ciphertext": {
///           "path": ["email"], "plaintext": { "kind": "string" }
///       } } }
///     ]
/// } }
/// ```
///
/// | The data | In a static declaration |
/// |---|---|
/// | `"partition": { "field": "tenant" }` | `.partition(from_field::<TenantId<u64>>("tenant"))` |
/// | `"partition": { "label": { "field": "tenant" } }` | `.partition(label(from_field::<TenantId<u64>>("tenant")))` |
/// | `"bind": { "field": "id" }` | `.bind(from_field::<UniqueId<u64>>("id"))` |
/// | `"bind": { "label": { "field": "id" } }` | `.bind(label(from_field::<UniqueId<u64>>("id")))` |
///
/// A partition is a tenant ID. A bind is a unique ID. The plaintext of the
/// field gives the type of the value. Each record of a sequence reads its own
/// fields.
///
/// | The plaintext of the field | The bind |
/// |---|---|
/// | An integer, such as `uint32` | `UniqueId<u32>` |
/// | `string` | `UniqueId<NonEmpty<String>>` |
/// | `bytes` | `UniqueId<NonEmpty<Vec<u8>>>` |
///
/// An ID is never empty. So a row with an empty text or empty bytes there is
/// refused with the reason `field_type`, before any key request.
///
/// The value comes from the plaintext at encryption, and from the typed output
/// at decryption. So `with_given` takes no value for it.
///
/// At decryption, the tenant comes from the typed output, and not from the
/// caller. So the caller must say the tenant that it expects, with
/// [`expect`](crate::decrypt::TypedDecryptCall::expect). Without it, a call
/// would open a record of any tenant. A partition needs the `expect` with a
/// label and without one.
///
/// Two calls are refused before any key request:
///
/// - A call with no `expect` is refused with
///   [`GivenError::NoValue`](crate::dynamic::GivenError::NoValue), returned as
///   [`Error::Other`]. So is such a call for a sequence of records, when the
///   sequence is empty too.
/// - A call that expects another tenant than the record has is refused with
///   [`Error::ContextMismatch`].
///
/// A bind takes no `expect`. Each record has its own value, so there is no one
/// value to expect.
///
/// A passthrough field is not encrypted and not authenticated.
/// [`from_field`](crate::context::from_field()) says what a value that is read
/// from one protects.
///
/// # The fields that a record takes
///
/// The rules are the rules of a static record. serde refuses data that breaks
/// one:
///
/// - a record has a field;
/// - a field is not a record, or a sequence of records;
/// - two fields do not have one name;
/// - two ciphertext fields do not have one context: the same path,
///   partition, and bind;
/// - the path of a field is a label when the path of the record is one, and
///   only then;
/// - the partition and the bind of a field are not `given`. The record takes
///   the `given` ones;
/// - a field has no partition and no bind of its own when the record has a
///   partition;
/// - a field has no bind of its own when the record has a bind;
/// - a partition or a bind reads its value from a field of the record. That
///   field is a passthrough that states its plaintext. The plaintext is an
///   integer, text, or bytes. It is never null. A field of a record reads no
///   value from a field.
///
/// A passthrough field has no context. So it goes into any record.
///
/// # The typed output
///
/// A record as data has the typed route only. Encrypt it with
/// [`typed`](crate::encrypt::EncryptCall::typed), and decrypt it with
/// [`decrypt_typed`](crate::decrypt::DecryptionDeclaration::decrypt_typed).
/// An `encrypt` call with no `typed()`, and a `decrypt` call, are refused with
/// the reason `refused`. So is such a call for a sequence of records.
///
/// The typed output is a [`Tree::UnderContext`] over a [`Tree::Map`]. The map
/// has the output of each field under its name. The labelled path and the
/// labels of the record are around the map, once.
///
/// Each field must state its plaintext, a passthrough field included. If one
/// does not, a typed call is refused with the reason `no_plaintext`.
///
/// To open a typed output, the map must have one entry for each field, in any
/// order. Another map is refused with
/// [`Error::OpenedType`]. Each refusal is before
/// any key request.
///
/// # Examples
///
/// ```
/// use stack_encrypt::decrypt::DecryptionDeclaration as _;
/// use stack_encrypt::dynamic::{DynamicDeclaration, DynamicGivenValues};
/// use stack_encrypt::encrypt::EncryptionDeclaration as _;
/// use stack_encrypt::{Decrypt, Encrypt, StackCipher};
/// use vitaminc_protected::OpaqueDebug;
/// use zeroize::Zeroize;
///
/// #[derive(Encrypt, Decrypt, Zeroize, OpaqueDebug)]
/// struct User {
///     email: String,
///     name: String,
/// }
///
/// # tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap().block_on(async {
/// // `with_detected_credentials` reads the credentials from the environment,
/// // or from the profile that `npx stash auth login` writes.
/// # #[cfg(feature = "http")]
/// # async fn with_zerokms() -> Result<(), stack_encrypt::Error> {
/// let cipher = StackCipher::with_detected_credentials().await?;
/// # drop(cipher); Ok(()) }
/// # let cipher = StackCipher::builder().kms(stack_encrypt::kms::FakeDataKeySource::new()).init().await?;
/// let users: DynamicDeclaration = serde_json::from_str(
///     r#"{ "record": {
///         "path": ["users"],
///         "partition": { "given": "tenant_id" },
///         "fields": [
///             { "name": "email", "declaration": { "ciphertext": {
///                 "path": ["email"], "plaintext": { "kind": "string" }
///             } } },
///             { "name": "name", "declaration": { "ciphertext": {
///                 "path": ["name"], "plaintext": { "kind": "string" }
///             } } }
///         ]
///     } }"#,
/// )?;
/// let tenant: DynamicGivenValues =
///     serde_json::from_str(r#"{ "partition": { "tenant_id": 42 } }"#)?;
/// let ada = User {
///     email: "ada@example.com".into(),
///     name: "Ada".into(),
/// };
///
/// let encrypted = users
///     .clone()
///     .encrypt(ada, &cipher.default_keyset())
///     .typed()
///     .with_given(tenant.clone())
///     .await?;
/// let opened: User = users
///     .decrypt_typed(encrypted, &cipher)
///     .with_given(tenant)
///     .await?;
///
/// assert_eq!(opened.email, "ada@example.com");
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// # }).unwrap();
/// ```
///
/// Bind each row of a batch to its own ID:
///
/// ```
/// use stack_encrypt::decrypt::DecryptionDeclaration as _;
/// use stack_encrypt::dynamic::DynamicDeclaration;
/// use stack_encrypt::encrypt::EncryptionDeclaration as _;
/// use stack_encrypt::{Decrypt, Encrypt, StackCipher};
/// use vitaminc_protected::OpaqueDebug;
/// use zeroize::Zeroize;
///
/// #[derive(Encrypt, Decrypt, Zeroize, OpaqueDebug)]
/// struct User {
///     id: u64,
///     email: String,
/// }
///
/// # tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap().block_on(async {
/// // `with_detected_credentials` reads the credentials from the environment,
/// // or from the profile that `npx stash auth login` writes.
/// # #[cfg(feature = "http")]
/// # async fn with_zerokms() -> Result<(), stack_encrypt::Error> {
/// let cipher = StackCipher::with_detected_credentials().await?;
/// # drop(cipher); Ok(()) }
/// # let cipher = StackCipher::builder().kms(stack_encrypt::kms::FakeDataKeySource::new()).init().await?;
/// let users: DynamicDeclaration = serde_json::from_str(
///     r#"{ "sequence": { "each": { "record": {
///         "path": ["users"],
///         "bind": { "field": "id" },
///         "fields": [
///             { "name": "id", "declaration": { "passthrough": {
///                 "plaintext": { "kind": "uint64" }
///             } } },
///             { "name": "email", "declaration": { "ciphertext": {
///                 "path": ["email"], "plaintext": { "kind": "string" }
///             } } }
///         ]
///     } } } }"#,
/// )?;
/// let rows = vec![
///     User { id: 7, email: "ada@example.com".into() },
///     User { id: 8, email: "grace@example.com".into() },
/// ];
///
/// let encrypted = users
///     .clone()
///     .encrypt(rows, &cipher.default_keyset())
///     .typed()
///     .await?;
/// let opened: Vec<User> = users.decrypt_typed(encrypted, &cipher).await?;
///
/// assert_eq!(opened[1].email, "grace@example.com");
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// # }).unwrap();
/// ```
#[derive(Clone, PartialEq, Eq, OpaqueDebug, Deserialize)]
#[serde(try_from = "StrictMap<RecordData>")]
pub struct DynamicRecord {
    #[non_sensitive]
    components: Components,
    /// The fields, in the order of the data.
    #[non_sensitive]
    fields: Vec<DynamicField>,
}

/// One field of a [`DynamicRecord`].
#[derive(Clone, PartialEq, Eq, OpaqueDebug, Deserialize)]
#[cfg_attr(feature = "test-support", derive(Serialize))]
#[serde(from = "StrictMap<FieldData>")]
struct DynamicField {
    #[non_sensitive]
    name: String,
    #[non_sensitive]
    declaration: DynamicDeclaration,
}

/// The data of a [`DynamicField`], as it is read.
#[derive(Deserialize)]
#[serde(
    deny_unknown_fields,
    expecting = "a map with the keys `name` and `declaration`"
)]
struct FieldData {
    name: String,
    declaration: DynamicDeclaration,
}

impl From<StrictMap<FieldData>> for DynamicField {
    fn from(StrictMap(FieldData { name, declaration }): StrictMap<FieldData>) -> Self {
        Self { name, declaration }
    }
}

impl DynamicField {
    /// The passthrough of this field, or `None` when the field is not one.
    fn passthrough(&self) -> Option<&DynamicPassthrough> {
        match &self.declaration {
            DynamicDeclaration::Passthrough(data) => Some(data),
            DynamicDeclaration::Ciphertext(_)
            | DynamicDeclaration::Sequence(_)
            | DynamicDeclaration::Record(_) => None,
        }
    }
}

/// The value of the passthrough field `name` of `fields`, for a partition or a
/// bind that reads it. The plaintext that the field states gives the type of
/// the value.
///
/// # Errors
///
/// - `field_missing` and `not_passthrough`, as a static record is refused for
///   them ([`passthrough_field`]);
/// - [`RecordError::NoType`] when the field states no plaintext. A static
///   field always has a type;
/// - [`RecordError::NotAnId`] when a tenant ID or a unique ID cannot have that
///   plaintext.
fn value_from(fields: &[DynamicField], name: String) -> Result<DynamicFromField, RecordError> {
    let passthroughs = fields
        .iter()
        .map(|field| (field.name.as_str(), field.passthrough()));
    let Some(plaintext) = passthrough_field(&name, passthroughs)?.stated_plaintext() else {
        return Err(RecordError::NoType(name));
    };
    DynamicFromField::of(name.clone(), plaintext).ok_or(RecordError::NotAnId(name))
}

/// The data of a [`DynamicRecord`] as it is read. Each field is checked
/// alone. The fields are not checked against each other or against the
/// record. A value that is read from a field has the name of the field only.
#[derive(Deserialize)]
#[serde(
    deny_unknown_fields,
    expecting = "a map with the keys `path` and `fields`, and the optional keys `partition` and `bind`"
)]
struct RecordData {
    path: MaybeLabelled<Paths>,
    #[serde(default, deserialize_with = "not_null")]
    partition: Option<MaybeLabelled<MaybeFromField<TenantId<DynamicValue>>>>,
    #[serde(default, deserialize_with = "not_null")]
    bind: Option<MaybeLabelled<MaybeFromField<UniqueId<DynamicValue>>>>,
    fields: Vec<DynamicField>,
}

/// The data of a [`DynamicRecord`] as it is written.
#[cfg(feature = "test-support")]
#[derive(Serialize)]
struct RecordRef<'a> {
    path: &'a MaybeLabelled<Paths>,
    #[serde(skip_serializing_if = "Option::is_none")]
    partition: &'a Option<Partition>,
    #[serde(skip_serializing_if = "Option::is_none")]
    bind: &'a Option<Bind>,
    fields: &'a [DynamicField],
}

/// Why the data of a record is refused when it is read.
#[derive(Debug, thiserror::Error)]
pub enum RecordError {
    /// The list of fields is empty.
    #[error("a record needs at least one field")]
    NoField,
    /// The record does not take the field.
    #[error("the field `{name}` of the record is refused: {why}")]
    Field {
        /// The name of the field.
        name: String,
        /// The rule that the field breaks.
        #[source]
        why: FieldError,
    },
    /// The record reads a partition or a bind from a field that states no
    /// plaintext.
    #[error(
        "the field `{0}` states no plaintext, so the record cannot read a partition or a bind \
         from it"
    )]
    NoType(String),
    /// The record reads a partition or a bind from a field of another
    /// plaintext than an ID has.
    #[error(
        "the record cannot read a partition or a bind from the field `{0}`: the value is an \
         integer, text, or bytes, and is never null"
    )]
    NotAnId(String),
    /// Two fields have one name or one context, or the record reads a value
    /// from a field that is not there or is not a passthrough. It is the
    /// refusal that a static record gives when it runs.
    #[error(transparent)]
    Fields(#[from] refusal::Error),
}

/// Checks the rules that a static record has.
impl TryFrom<StrictMap<RecordData>> for DynamicRecord {
    type Error = RecordError;

    fn try_from(StrictMap(data): StrictMap<RecordData>) -> Result<Self, RecordError> {
        let RecordData {
            path,
            partition,
            bind,
            fields,
        } = data;
        if fields.is_empty() {
            return Err(RecordError::NoField);
        }
        let typed = |name| value_from(&fields, name);
        let partition = partition
            .map(|partition| partition.try_map(|value| value.with_its_type(typed)))
            .transpose()?;
        let bind = bind
            .map(|bind| bind.try_map(|value| value.with_its_type(typed)))
            .transpose()?;
        let record = Self {
            components: Components {
                path,
                partition,
                bind,
            },
            fields,
        };
        record.fields.iter().try_for_each(|field| {
            field
                .declaration
                .check_in(&record.components)
                .map_err(|why| RecordError::Field {
                    name: field.name.clone(),
                    why,
                })
        })?;
        record.declared().check_fields()?;
        Ok(record)
    }
}

/// A static record can have two fields of one name or of one context. It is
/// refused when it runs, and its data would not read back. So the data is not
/// written.
#[cfg(feature = "test-support")]
impl Serialize for DynamicRecord {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        self.declared().check_fields().map_err(S::Error::custom)?;
        let Components {
            path,
            partition,
            bind,
        } = &self.components;
        RecordRef {
            path,
            partition,
            bind,
            fields: &self.fields,
        }
        .serialize(serializer)
    }
}

/// What the writer of a static declaration calls.
#[cfg(feature = "test-support")]
impl DynamicRecord {
    /// The data of a record with the components in `outer`, and no field.
    /// [`with_field`](Self::with_field) adds each field.
    pub(crate) fn with_no_field(outer: &OuterContext) -> Result<Self, NotDynamic> {
        Ok(Self {
            components: Components::from_outer(outer)?,
            fields: Vec::new(),
        })
    }

    /// This data with the field `name`, after its other fields.
    pub(super) fn with_field(mut self, name: String, declaration: DynamicDeclaration) -> Self {
        self.fields.push(DynamicField { name, declaration });
        self
    }

    /// This data with `change` made to its components.
    ///
    /// # Errors
    ///
    /// The refusal of `change`.
    pub(super) fn with_components(
        self,
        change: impl FnOnce(Components) -> Result<Components, NotDynamic>,
    ) -> Result<Self, NotDynamic> {
        Ok(Self {
            components: change(self.components)?,
            ..self
        })
    }

    /// Whether this data has a field.
    pub(super) fn has_a_field(&self) -> bool {
        !self.fields.is_empty()
    }

    /// Whether each value that this record reads from a field is the value
    /// that the reader of the data gives for that field.
    pub(super) fn has_each_field_that_it_reads(&self) -> bool {
        let Components {
            partition, bind, ..
        } = &self.components;
        let partition = partition.as_ref().and_then(MaybeLabelled::read_field);
        let bind = bind.as_ref().and_then(MaybeLabelled::read_field);
        partition.into_iter().chain(bind).all(|value| {
            let read = value_from(&self.fields, value.name().to_owned());
            read.is_ok_and(|read| read == *value)
        })
    }
}

impl DynamicRecord {
    /// The components of the context of this data.
    pub(super) fn components(&self) -> &Components {
        &self.components
    }

    /// Checks that each field has a typed output. If one has none, a static
    /// record has no typed output.
    ///
    /// # Errors
    ///
    /// `no_plaintext`, with the name of the first field that states no
    /// plaintext.
    pub(super) fn has_a_typed_output(&self) -> Result<(), refusal::Error> {
        self.fields.iter().try_for_each(|field| {
            field
                .declaration
                .has_a_typed_output_in_a_record()
                .map_err(|refused| refused.in_field(&field.name))
        })
    }

    /// Checks the values of `call`, in `outer`, with no value to encrypt or
    /// decrypt. The record takes every value that the caller gives. A field
    /// takes none.
    ///
    /// # Errors
    ///
    /// - the refusal of [`no_tree_route`] when the call is not typed;
    /// - a [`GivenError`](crate::dynamic::GivenError) when the values do not fit this
    ///   data;
    /// - a [`GivenError`](crate::dynamic::GivenError) when a typed decrypt call has
    ///   no `expect` for a `given` label, or for a partition that is read from
    ///   a field;
    /// - `no_plaintext` when the call is typed and a field states no
    ///   plaintext.
    ///
    /// The value that the record reads from a field is not compared here. The
    /// fold has the fields, and compares it there.
    pub(super) fn check_call(&self, outer: &OuterContext, call: Call) -> Result<(), Error> {
        match call {
            Call::Tree => return Err(no_tree_route()),
            Call::TypedEncryption => self.has_a_typed_output()?,
            Call::TypedDecryption => {
                self.has_a_typed_output()?;
                self.components.expects_each_needed_value(outer)?;
            }
        }
        Ok(self.components.check_values(outer)?)
    }

    /// This record, when the values of `call` in `outer` fit it.
    ///
    /// # Errors
    ///
    /// The errors of [`check_call`](Self::check_call).
    fn checked(self, outer: &OuterContext, call: Call) -> Result<Self, Error> {
        self.check_call(outer, call).map(|()| self)
    }

    /// The sink of a static record.
    pub(super) fn sink(&self) -> RecordSink<'_, Self> {
        RecordSink::new(self)
    }

    /// What the walk of `value` stages, as a static record stages it.
    pub(super) fn stage<V>(&self, value: V) -> Result<StagedRecord, StageError>
    where
        V: Encrypt,
    {
        stage_record(self, value, |value, sink| value.visit(sink.checked()))
    }

    /// The typed output of every field, as a static record makes it.
    pub(super) fn fold_encrypt_output<'a, K>(
        self,
        staged: StagedRecord,
        cipher: &'a KeysetCipher<'_, K>,
        enclosing: EnclosingContext<HNil, HNil, ((), ())>,
    ) -> Pending<'a, UnderContext<Vec<DynamicLabel>, Box<DynamicOutput>>, K>
    where
        K: 'static,
    {
        match self.checked(&enclosing.context, Call::TypedEncryption) {
            Ok(record) => {
                fold_encrypt_record_output(record, staged, cipher, enclosing, |entries| {
                    Box::new(Tree::Map(entries))
                })
            }
            Err(refused) => Pending::failed(cipher, refused),
        }
    }

    /// Opens the typed output of every field, as a static record does.
    ///
    /// The returned `Pending` fails with `not_an_object` when `stored` is not
    /// around a map.
    pub(super) fn fold_decrypt_output<'a, K>(
        self,
        stored: UnderContext<Vec<DynamicLabel>, Box<DynamicOutput>>,
        cipher: CipherRef<'a, K>,
        outer: OuterContext,
    ) -> Pending<'a, Node<Plaintext>, K>
    where
        K: 'a,
    {
        let (path, labels, inside) = stored.into_parts();
        let Tree::Map(entries) = *inside else {
            return Pending::failed(
                cipher,
                refusal::Error::bad_record(Reason::NotAnObject).into(),
            );
        };
        match self.checked(&outer, Call::TypedDecryption) {
            Ok(record) => {
                fold_decrypt_record_output(record, (path, labels, entries), cipher, outer)
            }
            Err(refused) => Pending::failed(cipher, refused),
        }
    }

    /// The output of each field, taken out of `entries`, in the order of the
    /// declaration. The type of a static output has one entry for each field,
    /// in that order. A list says its entries only when the code runs.
    ///
    /// # Errors
    ///
    /// [`Error::OpenedType`] when `entries` lacks a field, has an entry that
    /// no field names, or has the name of a field twice.
    fn output_of_each_field(
        &self,
        entries: Vec<(String, DynamicOutput)>,
    ) -> Result<Vec<DynamicOutput>, Error> {
        let another_shape = || Error::OpenedType {
            expected: "a record with one entry for each field of the declaration",
        };
        if entries.len() != self.fields.len() {
            return Err(another_shape());
        }
        // No two fields have one name. There are as many entries as fields.
        // So when each field has an entry, no entry is left over.
        let mut entries: HashMap<_, _> = entries.into_iter().collect();
        self.fields
            .iter()
            .map(|field| entries.remove(&field.name).ok_or_else(another_shape))
            .collect()
    }
}

/// The refusal of a record as data on the tree route. An `encrypt` call with
/// no `typed()` takes that route, and so does a `decrypt` call. The route
/// makes or opens a [`StackCipherText`]. A record as data has no such form.
pub(super) fn no_tree_route() -> Error {
    refusal::Error::bad_plan(Reason::Refused).into()
}

impl PrivateTrait for DynamicRecord {}

/// The data says which components the caller gives only when the code runs.
/// So the lists of the given types are empty.
impl Declaration for DynamicRecord {
    type GivenPartitions = ();
    type GivenBinds = ();

    #[cfg(feature = "test-support")]
    fn to_dynamic(self, _: OuterContext) -> Result<DynamicDeclaration, NotDynamic> {
        Ok(DynamicDeclaration::Record(self))
    }
}

/// Each field of the list. The labels of the record are not here. Only the
/// tree route reads them, and it refuses this record.
impl RecordFields for DynamicRecord {
    fn declared(&self) -> DeclaredRecord {
        self.fields
            .iter()
            .fold(DeclaredRecord::empty(), |declared, field| {
                let context = field.declaration.field_context(OuterContext::empty());
                declared.with_field(&field.name, context)
            })
    }
}

/// The walk of a static record, for a list of fields. The components are the
/// record before its first field.
impl RecordEncryptFold for DynamicRecord {
    /// The place of each field that the walk gave, under the position of the
    /// field in the data.
    type Slots = BTreeMap<usize, FieldSlot<Staged>>;
    type Staged = StagedRecord;
    type Entry<'s> = DynamicChild<'s, ChildStep<'s>>;

    /// The chain of a static record is read from its last field. So the list
    /// is too.
    fn entry<'s>(
        &'s self,
        slots: &'s mut Self::Slots,
        key: &str,
    ) -> Result<Self::Entry<'s>, Unencryptable> {
        let mut fields = self.fields.iter().enumerate().rev();
        match fields.find(|(_, field)| field.name == key) {
            Some((place, field)) => {
                let slot = slots.entry(place).or_default();
                DynamicChild::of_field(slot, &field.name, &field.declaration)
            }
            None => self
                .components
                .entry(&mut (), key)
                .map(|nothing| match nothing {}),
        }
    }

    fn staged(&self, mut slots: Self::Slots) -> Result<StagedRecord, FieldNotStaged<'_>> {
        self.fields
            .iter()
            .enumerate()
            .map(|(place, field)| {
                let slot = slots.remove(&place).unwrap_or_default();
                slot.staged(&field.name)
            })
            .collect::<Result<_, _>>()
            .map(StagedRecord)
    }

    /// The tree route refuses the record. So this step has no field to fold.
    fn fold_encrypt_fields<'a, K>(
        self,
        _: StagedRecord,
        _: &'a KeysetCipher<'_, K>,
        _: OuterContext,
        _: FieldValues<'_>,
    ) -> Result<FoldedFields<'a, StackCipherText, K>, Error>
    where
        K: 'static,
    {
        Err(no_tree_route())
    }
}

/// The staged value of a field, when it is a passthrough field. A record reads
/// a partition or a bind from it.
fn staged_in_the_clear(staged: &Staged) -> Option<FieldValue<'_>> {
    let Either::Right(Either::Left(Either::Left(frame) | Either::Right(frame))) = staged else {
        return None;
    };
    let frame: &OwnedFrame = frame;
    Some(FieldValue::Staged(frame))
}

/// The value of `field` in its typed output, when it is a passthrough field. A
/// record reads a partition or a bind from it. The output can have another
/// shape than the field declares. It then has no frame.
fn output_in_the_clear<'r>(
    field: &DynamicField,
    output: &'r DynamicOutput,
) -> Option<FieldValue<'r>> {
    let frame = match output {
        Tree::Passthrough(frame) => Some(frame),
        _ => None,
    };
    field.passthrough().map(|_| FieldValue::Frame(frame))
}

/// The typed output of a record in the data, as lists.
impl RecordOutput for DynamicRecord {
    type Path = StoredPath;
    type Labels = Vec<DynamicLabel>;
    type Entries = Vec<(String, DynamicOutput)>;
}

/// The typed step of encryption of a static record, for a list of fields.
impl RecordEncryptOutputFold<((), ())> for DynamicRecord {
    fn fold_encrypt_entries<'a, SOURCE>(
        self,
        StagedRecord(staged): StagedRecord,
        cipher: &'a KeysetCipher<'_, SOURCE>,
        enclosing: EnclosingContext<HNil, HNil, ((), ())>,
        fields: FieldValues<'_>,
    ) -> Result<FoldedEntries<'a, Self::Path, Self::Labels, Self::Entries, SOURCE>, Error>
    where
        SOURCE: 'static,
    {
        let values = self
            .fields
            .iter()
            .zip(&staged)
            .fold(fields, |values, (field, staged)| {
                values.with_field(&field.name, staged_in_the_clear(staged))
            });
        let stated = self.components.enclosing_of_a_field(enclosing, &values)?;
        let start = FoldedEntries::starting_with(stated, Vec::new(), cipher);
        let fields = self.fields.into_iter().zip(staged);
        Ok(fields.fold(start, |folded, (field, staged)| {
            let DynamicField { name, declaration } = field;
            let push = move |mut entries: Self::Entries, output| {
                entries.push((name, output));
                entries
            };
            folded.encrypt_field(declaration, staged, cipher, push)
        }))
    }
}

/// The typed step of decryption of a static record, for a list of fields.
impl RecordDecryptOutputFold for DynamicRecord {
    /// The data says which labels are `given` only when the code runs. So the
    /// fold checks that the call has an `expect` for each one.
    type Expected = HNil;

    fn fold_decrypt_entries<'a, SOURCE>(
        self,
        entries: Self::Entries,
        cipher: CipherRef<'a, SOURCE>,
        outer: OuterContext,
        fields: FieldValues<'_>,
    ) -> Result<FoldedFields<'a, Node<Plaintext>, SOURCE>, Error>
    where
        SOURCE: 'a,
    {
        let outputs = self.output_of_each_field(entries)?;
        let values = self
            .fields
            .iter()
            .zip(&outputs)
            .fold(fields, |values, (field, output)| {
                values.with_field(&field.name, output_in_the_clear(field, output))
            });
        let start = no_field_under(self.components, outer, &values)?;
        let fields = self.fields.into_iter().zip(outputs);
        Ok(fields.fold(start, |folded, (field, output)| {
            let outer = folded.outer.clone();
            let opened = field
                .declaration
                .fold_decrypt_output(output, cipher.clone(), outer);
            folded.with_field(&field.name, opened)
        }))
    }
}

#[cfg(test)]
mod tests {
    use recipher_aead::plaintext::{MapSink as _, TakesMap as _};
    use serde_json::json;
    use vitaminc_protected::Controlled as _;

    use super::*;

    /// What the reader of JSON and the reader of a frame each give for the
    /// record `data`.
    fn read(data: serde_json::Value) -> [Result<DynamicRecord, String>; 2] {
        let frame = recipher_frame::serde::to_vec(&data).expect("the data has a frame");
        [
            serde_json::from_value(data).map_err(|refused| refused.to_string()),
            recipher_frame::serde::from_slice(frame.risky_ref())
                .map_err(|refused| refused.to_string()),
        ]
    }

    /// The record `data`, from a frame.
    fn record(data: serde_json::Value) -> DynamicRecord {
        let [_, from_a_frame] = read(data);
        from_a_frame.expect("the data is a record")
    }

    /// A ciphertext field `name`, with its name as its path.
    fn ciphertext_field(name: &str) -> serde_json::Value {
        json!({ "name": name, "declaration": { "ciphertext": { "path": [name] } } })
    }

    /// The fields `email` and `id`.
    fn users() -> DynamicRecord {
        record(json!({ "path": ["users"], "fields": [
            ciphertext_field("email"),
            { "name": "id", "declaration": "passthrough" },
        ] }))
    }

    mod given_data_that_breaks_a_rule {
        use super::*;

        /// Checks that each reader refuses a record with the components
        /// `record` and `fields`, and that JSON gives the message `why`. A
        /// frame does not print the message of a value.
        fn assert_refused(record: serde_json::Value, fields: serde_json::Value, why: &str) {
            let mut data = record;
            data["path"] = match data.get("path") {
                Some(path) => path.clone(),
                None => json!(["users"]),
            };
            data["fields"] = fields;

            let [from_json, from_a_frame] = read(data.clone());

            assert!(
                from_json
                    .as_ref()
                    .is_err_and(|refused| refused.contains(why)),
                "{data} should be refused with `{why}`, got: {from_json:?}"
            );
            assert!(
                from_a_frame.is_err(),
                "{data} should be refused from a frame, got: {from_a_frame:?}"
            );
        }

        /// The field `email`, with the components `more` beside its path.
        fn email(more: serde_json::Value) -> serde_json::Value {
            let mut field = ciphertext_field("email");
            let data = field["declaration"]["ciphertext"]
                .as_object_mut()
                .expect("a ciphertext is a map");
            data.extend(more.as_object().expect("the components are a map").clone());
            json!([field])
        }

        #[test]
        fn refuses_a_record_with_no_field() {
            assert_refused(json!({}), json!([]), "a record needs at least one field");
        }

        #[test]
        fn refuses_two_fields_of_one_name() {
            assert_refused(
                json!({}),
                json!([
                    { "name": "id", "declaration": "passthrough" },
                    { "name": "id", "declaration": "passthrough" },
                ]),
                "a field is named twice (field \"id\")",
            );
        }

        /// Many ciphertext fields, each with a name and a path of its own.
        fn many_fields() -> Vec<serde_json::Value> {
            (0..2_000)
                .map(|place| ciphertext_field(&format!("field_{place}")))
                .collect()
        }

        #[test]
        fn reads_a_record_with_many_fields() {
            let [from_json, from_a_frame] =
                read(json!({ "path": ["users"], "fields": many_fields() }));

            for read in [from_json, from_a_frame] {
                assert_eq!(
                    read.map(|record| record.fields.len()),
                    Ok(2_000),
                    "each field should be read"
                );
            }
        }

        #[test]
        fn refuses_a_name_that_repeats_among_many_fields() {
            let mut fields = many_fields();
            fields.push(json!({ "name": "field_1000", "declaration": "passthrough" }));

            assert_refused(
                json!({}),
                json!(fields),
                "a field is named twice (field \"field_1000\")",
            );
        }

        #[test]
        fn refuses_a_context_that_repeats_among_many_fields() {
            let mut fields = many_fields();
            let mut backup = ciphertext_field("field_1000");
            backup["name"] = json!("backup");
            fields.push(backup);

            assert_refused(
                json!({}),
                json!(fields),
                "two fields are keyed under one identity (field \"backup\")",
            );
        }

        #[test]
        fn refuses_a_field_that_is_a_record_at_any_depth() {
            let inside = json!({ "record": {
                "path": ["address"],
                "fields": [ciphertext_field("city")],
            } });
            let why = "a record is not a field of a record";

            for declaration in [inside.clone(), json!({ "sequence": { "each": inside } })] {
                assert_refused(
                    json!({}),
                    json!([{ "name": "address", "declaration": declaration }]),
                    why,
                );
            }
        }

        #[test]
        fn refuses_a_given_component_of_a_field() {
            let why = "a field of a record has no `given` value of its own";

            for more in [
                json!({ "partition": { "given": "tenant_id" } }),
                json!({ "partition": { "label": { "given": "tenant_id" } } }),
                json!({ "bind": { "given": "unique_id" } }),
                json!({ "bind": { "label": { "given": "unique_id" } } }),
            ] {
                assert_refused(json!({}), email(more), why);
            }
        }

        #[test]
        fn refuses_a_path_that_is_a_label_on_one_side_alone() {
            let why = "a path is a label as a whole, or not at all";

            assert_refused(
                json!({}),
                email(json!({ "path": { "label": ["email"] } })),
                why,
            );
            assert_refused(
                json!({ "path": { "label": ["users"] } }),
                email(json!({})),
                why,
            );
        }

        #[test]
        fn refuses_a_component_that_the_record_and_the_field_state() {
            let partition = || json!({ "partition": { "tenant_id": 42 } });
            let bind = || json!({ "bind": { "unique_id": 9 } });
            let given = || json!({ "partition": { "label": { "given": "tenant_id" } } });
            let (of_a_partition, of_a_bind) = (
                "the field does not take the partition of its record",
                "the field does not take the bind of its record",
            );

            assert_refused(partition(), email(partition()), of_a_partition);
            assert_refused(given(), email(partition()), of_a_partition);
            assert_refused(partition(), email(bind()), of_a_partition);
            assert_refused(bind(), email(bind()), of_a_bind);
        }

        /// The fields `tenant`, `id`, and `email`, with the declaration
        /// `id` for the second.
        fn with_an_id(id: serde_json::Value) -> serde_json::Value {
            json!([
                { "name": "tenant", "declaration": { "passthrough": {
                    "plaintext": { "kind": "uint64" },
                } } },
                { "name": "id", "declaration": id },
                ciphertext_field("email"),
            ])
        }

        /// Checks that each reader refuses a partition and a bind that read
        /// the field `name` of `fields`, each with a label and without one.
        fn assert_not_read(name: &str, fields: serde_json::Value, why: &str) {
            let value = json!({ "field": name });
            for more in [
                json!({ "partition": value }),
                json!({ "partition": { "label": value } }),
                json!({ "bind": value }),
                json!({ "bind": { "label": value } }),
            ] {
                assert_refused(more, fields.clone(), why);
            }
        }

        #[test]
        fn refuses_a_value_from_a_field_that_is_missing() {
            assert_not_read(
                "row",
                with_an_id(json!("passthrough")),
                "a field the plan names is missing (field \"row\")",
            );
        }

        #[test]
        fn refuses_a_value_from_a_field_that_is_not_a_passthrough() {
            let clear = json!({ "passthrough": { "plaintext": { "kind": "uint64" } } });
            for id in [
                json!({ "ciphertext": { "path": ["id"], "plaintext": { "kind": "uint64" } } }),
                json!({ "sequence": { "each": clear } }),
            ] {
                assert_not_read("id", with_an_id(id), "(field \"id\")");
            }
        }

        #[test]
        fn refuses_a_value_from_a_field_that_is_a_record() {
            let inside = json!({ "record": {
                "path": ["id"],
                "fields": [ciphertext_field("city")],
            } });

            assert_not_read("id", with_an_id(inside), "(field \"id\")");
        }

        #[test]
        fn refuses_a_value_from_a_field_that_states_no_plaintext() {
            assert_not_read(
                "id",
                with_an_id(json!("passthrough")),
                "the field `id` states no plaintext",
            );
        }

        #[test]
        fn refuses_a_value_from_a_field_of_a_plaintext_that_is_no_id() {
            for plaintext in [
                json!({ "kind": "bool" }),
                json!({ "kind": "float64" }),
                json!({ "kind": "uuid" }),
                json!({ "kind": "uint64", "nullable": true }),
                json!({ "kind": "string", "nullable": true }),
                json!({ "kind": "bytes", "nullable": true }),
            ] {
                assert_not_read(
                    "id",
                    with_an_id(json!({ "passthrough": { "plaintext": plaintext } })),
                    "the value is an integer, text, or bytes, and is never null",
                );
            }
        }

        #[test]
        fn refuses_a_field_that_reads_a_value_from_a_field() {
            for more in [
                json!({ "partition": { "field": "id" } }),
                json!({ "bind": { "label": { "field": "id" } } }),
            ] {
                assert_refused(json!({}), email(more), "unknown key `field`");
            }
        }

        #[test]
        fn refuses_a_component_of_a_field_beside_one_that_is_read() {
            let id = json!({ "passthrough": { "plaintext": { "kind": "uint64" } } });
            let mut fields = with_an_id(id);
            fields[2] = email(json!({ "bind": { "unique_id": 9 } }))[0].take();

            assert_refused(
                json!({ "bind": { "field": "id" } }),
                fields,
                "the field does not take the bind of its record",
            );
        }

        #[test]
        fn takes_a_value_from_a_field_in_any_order_of_the_fields() {
            let id = || json!({ "passthrough": { "plaintext": { "kind": "uint32" } } });
            let fields = with_an_id(id());
            let mut reversed = fields.as_array().expect("a list").clone();
            reversed.reverse();

            for fields in [fields, json!(reversed)] {
                let read = read(json!({
                    "path": ["users"],
                    "partition": { "label": { "field": "tenant" } },
                    "bind": { "field": "id" },
                    "fields": fields,
                }));

                assert!(
                    read.iter().all(Result::is_ok),
                    "the record should find each field, got: {read:?}"
                );
            }
        }

        #[test]
        fn names_the_field() {
            assert_refused(
                json!({}),
                email(json!({ "bind": { "given": "unique_id" } })),
                "the field `email` of the record is refused",
            );
        }

        #[test]
        fn takes_a_partition_on_a_field_and_a_bind_on_the_record() {
            let read = read(json!({
                "path": ["users"],
                "bind": { "unique_id": 9 },
                "fields": email(json!({ "partition": { "tenant_id": 42 } })),
            }));

            assert!(
                read.iter().all(Result::is_ok),
                "the bind goes after the partition of the field, got: {read:?}"
            );
        }

        #[test]
        fn takes_a_field_in_the_clear_in_any_record() {
            let read = read(json!({
                "path": { "label": ["users"] },
                "partition": { "tenant_id": 42 },
                "bind": { "unique_id": 9 },
                "fields": [{ "name": "id", "declaration": "passthrough" }],
            }));

            assert!(
                read.iter().all(Result::is_ok),
                "a field in the clear has no context, got: {read:?}"
            );
        }
    }

    mod given_the_places_of_the_fields {
        use super::*;

        #[test]
        fn refuses_an_entry_as_a_static_record_does() {
            let users = users();
            let mut slots = BTreeMap::new();

            let first = users
                .entry(&mut slots, "email")
                .map(|entry| "ada@example.com".visit(entry).is_ok());
            let second = users.entry(&mut slots, "email").err();
            let unknown = users.entry(&mut slots, "name").err();

            assert_eq!(first, Ok(true), "a field should take one entry");
            assert_eq!(
                second,
                Some(Unencryptable::DuplicateKey),
                "a field should refuse a second entry"
            );
            assert_eq!(
                unknown,
                Some(Unencryptable::UnknownKey),
                "a name with no field should be refused"
            );
            assert!(
                users.staged(slots).is_err(),
                "the field `id` has nothing staged"
            );
        }

        #[test]
        fn gives_what_is_staged_in_the_order_of_the_data() {
            let users = users();
            let mut entries = users.sink().map(None).expect("a record takes a map");

            let id = entries.entry("id").map(|entry| 7u64.visit(entry).is_ok());
            let email = entries
                .entry("email")
                .map(|entry| "ada@example.com".visit(entry).is_ok());

            assert!(
                matches!((id, email), (Ok(true), Ok(true))),
                "both are taken"
            );
            let Ok(StagedRecord(staged)) = entries.end() else {
                panic!("each field is staged");
            };
            assert!(
                matches!(
                    staged.as_slice(),
                    [
                        recipher_aead::decrypt::Either::Left(_),
                        recipher_aead::decrypt::Either::Right(_)
                    ]
                ),
                "the ciphertext is the first field of the data"
            );
        }
    }

    mod given_a_value_of_each_field {
        use super::*;

        #[test]
        fn finds_the_values_in_the_clear() {
            let users = users();
            let value = std::collections::BTreeMap::from([
                ("email", OwnedFrame::of("ada@example.com").expect("a frame")),
                ("id", OwnedFrame::of(7u64).expect("a frame")),
            ]);

            let Ok(StagedRecord(staged)) = users.stage(value) else {
                panic!("the record takes the value");
            };
            let clear: Vec<_> = staged
                .iter()
                .map(|staged| {
                    let value = staged_in_the_clear(staged);
                    let fields = FieldValues::none().with_field("id", value);
                    fields.value_of::<u64>("id").ok()
                })
                .collect();

            assert_eq!(clear, [None, Some(7)], "only `id` is in the clear");
        }
    }

    mod given_the_entries_of_a_typed_output {
        use super::*;

        fn clear(byte: u8) -> DynamicOutput {
            Tree::Passthrough(crate::PassthroughFrame(vec![byte]))
        }

        fn entries<const N: usize>(names: [(&str, u8); N]) -> Vec<(String, DynamicOutput)> {
            names
                .map(|(name, byte)| (name.to_owned(), clear(byte)))
                .to_vec()
        }

        #[test]
        fn gives_each_output_in_the_order_of_the_data() {
            let outputs = users().output_of_each_field(entries([("id", 2), ("email", 1)]));

            let bytes: Vec<u8> = outputs
                .expect("there is an entry for each field")
                .into_iter()
                .filter_map(|output| match output {
                    Tree::Passthrough(frame) => frame.0.first().copied(),
                    _ => None,
                })
                .collect();
            assert_eq!(bytes, [1, 2], "the order of the entries should not matter");
        }

        #[test]
        fn refuses_another_list_of_names() {
            for names in [
                entries([("email", 1)]),
                entries([("email", 1), ("id", 2), ("name", 3)]),
                entries([("email", 1), ("id", 2), ("id", 3)]),
                entries([("email", 1), ("name", 2)]),
                Vec::new(),
            ] {
                let refused = users().output_of_each_field(names.clone());

                assert!(
                    matches!(refused, Err(Error::OpenedType { .. })),
                    "{names:?} should be refused, got: {refused:?}"
                );
            }
        }
    }

    mod given_fields_that_state_no_plaintext {
        use super::*;

        #[test]
        fn names_the_first_one() {
            let refused = users().has_a_typed_output().err();

            assert_eq!(
                refused.map(|refused| (refused.reason(), refused.field().map(str::to_owned))),
                Some((Some(Reason::NoPlaintext), Some("email".to_owned()))),
                "the first field should be named"
            );
        }
    }
}
