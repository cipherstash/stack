//! A static declaration, written as a dynamic declaration.
//!
//! This module needs the `test-support` feature. Tests use it to
//! compare a static declaration with the data that a language adapter sends.
//! An application only reads the data.
//!
//! Each adapter adds its own to an `OuterContext` and asks the declaration
//! inside it, as the adapters do for encryption. A `ciphertext()` then
//! reads the context back. Text is a path. A pair is a partition or a
//! bind.

use std::any::TypeId;

use serde::ser::Error as _;
use serde::{Serialize, Serializer};

use super::adapters::index::DynamicIndex;
use super::adapters::path::Paths;
use super::adapters::Components;
use super::context::from_field::DynamicFromField;
use super::context::given::MaybeGiven;
use super::context::label::MaybeLabelled;
use super::operations::ciphertext::DynamicCiphertext;
use super::operations::passthrough::PassthroughData;
use super::operations::sequence::DynamicSequence;
use super::record::DynamicRecord;
use super::{DynamicDeclaration, DynamicValue, OperationName, PathError};
use crate::context::bind::unique_id_value;
use crate::context::partition::tenant_id_value;
use crate::context::{Label, Labelled, OuterContext, TenantId, UniqueId};
use crate::encrypt::{Bind, Declaration, Each, Partition, Passthrough, Path, WithField};
use crate::ContextPiece;

/// Why a static declaration has no form as a dynamic declaration.
///
/// This error needs the `test-support` feature, and is for tests.
///
/// No variant is for the value of a partition or a bind. The data takes
/// an integer of each width, text, bytes, and a list of those. A value
/// whose context has another part, such as the unit context `()` in a
/// tuple, is refused when the data is written: see [`DynamicValue`].
///
/// [`DynamicValue`]: super::DynamicValue
#[derive(Debug, thiserror::Error)]
pub enum NotDynamic {
    /// The path of the declaration has no segment, or one of its segments
    /// breaks the rule of a segment. The data would not read back.
    /// [`segment!`](crate::segment) refuses such text when the program
    /// compiles, so only a segment made without the macro is refused here.
    #[error("the path has no form as data: {0}")]
    Path(#[source] PathError),
    /// The data has no form for this kind of declaration yet.
    #[error("this kind of declaration has no form as data yet")]
    Kind,
}

impl DynamicDeclaration {
    /// The data for `declaration`. Each `given` partition or bind of it is
    /// `given` in the data.
    ///
    /// This function needs the `test-support` feature, and is for tests. The
    /// `Serialize` of a declaration needs that feature too.
    ///
    /// # Errors
    ///
    /// A [`NotDynamic`] when the declaration has no form as data. The
    /// value of a partition or a bind is not checked here. Writing the
    /// data checks it.
    ///
    /// # Examples
    ///
    /// A static declaration is written as the data that
    /// [`DynamicDeclaration`] is read from:
    ///
    /// ```
    /// use stack_encrypt::context::TenantId;
    /// use stack_encrypt::dynamic::DynamicDeclaration;
    /// use stack_encrypt::encrypt::{ciphertext, Declaration as _};
    /// use stack_encrypt::segment;
    ///
    /// let email = ciphertext()
    ///     .path(segment!("users"))
    ///     .path(segment!("email"))
    ///     .partition(TenantId(42u64));
    /// let data = DynamicDeclaration::from_declaration(email)?;
    ///
    /// assert_eq!(
    ///     serde_json::to_string(&data)?,
    ///     r#"{"ciphertext":{"path":["users","email"],"partition":{"tenant_id":42}}}"#,
    /// );
    /// # Ok::<(), Box<dyn std::error::Error>>(())
    /// ```
    pub fn from_declaration<D>(declaration: D) -> Result<Self, NotDynamic>
    where
        D: Declaration,
    {
        declaration
            .to_dynamic(OuterContext::empty())?
            .with_whole_records()
    }
}

/// The steps of the writer.
impl DynamicDeclaration {
    /// This data, with `change` made to the components of its context.
    ///
    /// # Errors
    ///
    /// The refusal of `change`, and [`NotDynamic::Kind`] for a passthrough or
    /// a sequence.
    fn map_components(
        self,
        change: impl FnOnce(Components) -> Result<Components, NotDynamic>,
    ) -> Result<Self, NotDynamic> {
        match self {
            Self::Ciphertext(data) => data.with_components(change).map(Self::Ciphertext),
            Self::Record(data) => data.with_components(change).map(Self::Record),
            Self::Passthrough(_) | Self::Sequence(_) => Err(NotDynamic::Kind),
        }
    }

    /// This record with the field `name`, after its other fields. A static
    /// record with a field is written so.
    ///
    /// # Errors
    ///
    /// [`NotDynamic::Kind`] when this data is not a record.
    pub(crate) fn with_field(self, name: &str, field: Self) -> Result<Self, NotDynamic> {
        match self {
            Self::Record(data) => Ok(Self::Record(data.with_field(name.to_owned(), field))),
            Self::Ciphertext(_) | Self::Passthrough(_) | Self::Sequence(_) => Err(NotDynamic::Kind),
        }
    }

    /// This data, when each record in it is whole. A static record with no
    /// field encrypts nothing, so it has no data. A static record can read a
    /// value from a field that is not there, or as a type that the field does
    /// not state. Such a record is refused when it runs. Its data would not
    /// read back as the same record.
    ///
    /// Two such records have data, because the data has one kind for both
    /// types:
    ///
    /// - The field states a `String`, and the record reads a
    ///   `NonEmpty<String>` from it. The kind is `string`.
    /// - The field states a `Vec<u8>`, and the record reads a
    ///   `NonEmpty<Vec<u8>>` from it. The kind is `bytes`.
    ///
    /// So each of these records runs as data.
    ///
    /// # Errors
    ///
    /// [`NotDynamic::Kind`] when a record has no field, or does not have the
    /// field that it reads a value from.
    fn with_whole_records(self) -> Result<Self, NotDynamic> {
        match self.has_whole_records() {
            true => Ok(self),
            false => Err(NotDynamic::Kind),
        }
    }

    fn has_whole_records(&self) -> bool {
        match self {
            Self::Ciphertext(_) | Self::Passthrough(_) => true,
            Self::Sequence(data) => data.each().has_whole_records(),
            Self::Record(data) => data.has_a_field() && data.has_each_field_that_it_reads(),
        }
    }

    /// This record with a partition that it reads from `field`: the name of
    /// the field, and the Rust type of the value. It is a label when
    /// `labelled`. A static record with a `from_field` partition is written
    /// so.
    ///
    /// # Errors
    ///
    /// [`NotDynamic::Kind`] when this data is not a record, or when the data
    /// has no form for the type.
    pub(crate) fn with_partition_from_a_field(
        self,
        field: (&str, TypeId),
        labelled: bool,
    ) -> Result<Self, NotDynamic> {
        let partition = from_a_field(field, labelled)?;
        self.map_record(|components| Components {
            partition: Some(partition),
            ..components
        })
    }

    /// This record with a bind that it reads from `field`. See
    /// [`with_partition_from_a_field`](Self::with_partition_from_a_field).
    ///
    /// # Errors
    ///
    /// The errors of that function.
    pub(crate) fn with_bind_from_a_field(
        self,
        field: (&str, TypeId),
        labelled: bool,
    ) -> Result<Self, NotDynamic> {
        let bind = from_a_field(field, labelled)?;
        self.map_record(|components| Components {
            bind: Some(bind),
            ..components
        })
    }

    /// This record, with `change` made to the components of its context.
    ///
    /// # Errors
    ///
    /// [`NotDynamic::Kind`] when this data is not a record.
    fn map_record(self, change: impl FnOnce(Components) -> Components) -> Result<Self, NotDynamic> {
        match self {
            Self::Record(data) => data
                .with_components(|components| Ok(change(components)))
                .map(Self::Record),
            Self::Ciphertext(_) | Self::Passthrough(_) | Self::Sequence(_) => Err(NotDynamic::Kind),
        }
    }

    /// This data with `index` after its other indexes. A static declaration
    /// with an index is written so.
    ///
    /// # Errors
    ///
    /// [`NotDynamic::Kind`] when the data takes no such index. Only a
    /// ciphertext takes one. The compiler checks the rules of the indexes on
    /// a static declaration, so its ciphertext takes each one.
    pub(crate) fn with_index(self, index: DynamicIndex) -> Result<Self, NotDynamic> {
        match self {
            Self::Ciphertext(data) => data
                .with_index(index)
                .map(Self::Ciphertext)
                .map_err(|_| NotDynamic::Kind),
            Self::Passthrough(_) | Self::Sequence(_) | Self::Record(_) => Err(NotDynamic::Kind),
        }
    }

    /// This data with a partition of the kind `name` that the caller gives.
    /// It is a label when `labelled`. A static declaration with a `given`
    /// partition is written so.
    ///
    /// # Errors
    ///
    /// [`NotDynamic::Kind`] when the data has no such kind of partition.
    pub(crate) fn with_given_partition(
        self,
        name: &str,
        labelled: bool,
    ) -> Result<Self, NotDynamic> {
        self.map_components(|components| components.with_given_partition(name, labelled))
    }

    /// This data with a bind of the kind `name` that the caller gives. See
    /// [`with_given_partition`](Self::with_given_partition).
    ///
    /// # Errors
    ///
    /// [`NotDynamic::Kind`] when the data has no such kind of bind.
    pub(crate) fn with_given_bind(self, name: &str, labelled: bool) -> Result<Self, NotDynamic> {
        self.map_components(|components| components.with_given_bind(name, labelled))
    }
}

/// The components of a static declaration, as data.
impl Components {
    /// The data of the components in `outer`: what the adapters of a
    /// declaration added. A path is text. A partition or a bind is read by
    /// the file of its kind. Each of them is a label when `outer` has a
    /// label under its key.
    pub(super) fn from_outer(outer: &OuterContext) -> Result<Self, NotDynamic> {
        let labels = outer.labels();
        let is_a_label = |key: &str| labels.iter().any(|(found, _)| *found == key);
        let mut segments = Vec::new();
        let mut partition = None;
        let mut bind = None;
        for piece in outer.declared() {
            if let ContextPiece::Text(segment) = piece {
                segments.push(segment.to_string());
            } else if let Some(value) = tenant_id_value(piece) {
                partition = Some(TenantId(value_of(value)?));
            } else if let Some(value) = unique_id_value(piece) {
                bind = Some(UniqueId(value_of(value)?));
            } else {
                return Err(NotDynamic::Kind);
            }
        }
        // Each segment comes from a `PathSegment` or from the data, and
        // both follow the rule of a segment. Only a segment made without
        // `segment!` can break it. Its data would not read back.
        let path = Paths::try_from(segments).map_err(NotDynamic::Path)?;
        Ok(Self {
            path: MaybeLabelled::new(path, is_a_label(<Labelled<Paths> as Label>::KEY)),
            partition: partition.map(|partition| {
                MaybeLabelled::new(
                    MaybeGiven::Stated(partition),
                    is_a_label(<Labelled<TenantId<DynamicValue>> as Label>::KEY),
                )
            }),
            bind: bind.map(|bind| {
                MaybeLabelled::new(
                    MaybeGiven::Stated(bind),
                    is_a_label(<Labelled<UniqueId<DynamicValue>> as Label>::KEY),
                )
            }),
        })
    }

    /// These components with a partition of the kind `name` that the caller
    /// gives. It is a label when `labelled`.
    ///
    /// # Errors
    ///
    /// [`NotDynamic::Kind`] when the data has no such kind of partition.
    pub(super) fn with_given_partition(
        self,
        name: &str,
        labelled: bool,
    ) -> Result<Self, NotDynamic> {
        let given = MaybeGiven::of_kind(name).ok_or(NotDynamic::Kind)?;
        let partition = Some(MaybeLabelled::new(given, labelled));
        Ok(Self { partition, ..self })
    }

    /// These components with a bind of the kind `name` that the caller
    /// gives. See [`with_given_partition`](Self::with_given_partition).
    pub(super) fn with_given_bind(self, name: &str, labelled: bool) -> Result<Self, NotDynamic> {
        let given = MaybeGiven::of_kind(name).ok_or(NotDynamic::Kind)?;
        let bind = Some(MaybeLabelled::new(given, labelled));
        Ok(Self { bind, ..self })
    }
}

/// A component that a record reads from a field: the name of the field, and
/// the Rust type of the value.
///
/// # Errors
///
/// [`NotDynamic::Kind`] when the data has no form for the type.
fn from_a_field<P>(
    (name, value): (&str, TypeId),
    labelled: bool,
) -> Result<MaybeLabelled<MaybeGiven<P>>, NotDynamic> {
    DynamicFromField::of_type(name, value)
        .map(|field| MaybeLabelled::new(MaybeGiven::FromField(field), labelled))
        .ok_or(NotDynamic::Kind)
}

/// The value of a partition or a bind, as data.
///
/// A value with no form as data, such as a tuple with the unit context in
/// it, is taken here. Writing it is refused: see [`DynamicValue`].
///
/// # Errors
///
/// [`NotDynamic::Kind`] when `piece` is empty.
fn value_of(piece: &ContextPiece<'static>) -> Result<DynamicValue, NotDynamic> {
    DynamicValue::new(piece).ok_or(NotDynamic::Kind)
}

/// An operation that is a map of its name to its data, as serde writes it.
#[derive(Serialize)]
#[serde(rename_all = "snake_case")]
enum OperationRef<'a> {
    Ciphertext(&'a DynamicCiphertext),
    Passthrough(PassthroughData),
    Sequence(&'a DynamicSequence),
    Record(&'a DynamicRecord),
}

impl Serialize for DynamicDeclaration {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        let data = match self {
            Self::Ciphertext(data) => OperationRef::Ciphertext(data),
            Self::Passthrough(data) => match data.data() {
                Some(data) => OperationRef::Passthrough(data),
                None => return OperationName::Passthrough.serialize(serializer),
            },
            Self::Sequence(data) => OperationRef::Sequence(data),
            Self::Record(data) => OperationRef::Record(data),
        };
        data.serialize(serializer)
    }
}

/// `declaration` as data, written by `serializer`.
fn serialize_as_data<D, S>(declaration: &D, serializer: S) -> Result<S::Ok, S::Error>
where
    D: Declaration + Clone,
    S: Serializer,
{
    DynamicDeclaration::from_declaration(declaration.clone())
        .map_err(S::Error::custom)?
        .serialize(serializer)
}

impl<T> Serialize for Passthrough<T> {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serialize_as_data(self, serializer)
    }
}

impl<D> Serialize for Each<D>
where
    Self: Declaration + Clone,
{
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serialize_as_data(self, serializer)
    }
}

/// A record with two fields of one name, or of one context, is not written:
/// its data would not read back.
impl<A, D> Serialize for WithField<A, D>
where
    Self: Declaration + Clone,
{
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serialize_as_data(self, serializer)
    }
}

impl<A, P> Serialize for Path<A, P>
where
    Self: Declaration + Clone,
{
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serialize_as_data(self, serializer)
    }
}

impl<A, P> Serialize for Partition<A, P>
where
    Self: Declaration + Clone,
{
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serialize_as_data(self, serializer)
    }
}

impl<A, B> Serialize for Bind<A, B>
where
    Self: Declaration + Clone,
{
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serialize_as_data(self, serializer)
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;
    use crate::context::{from_field, given, label, SegmentError, TenantId, UniqueId};
    use crate::encrypt::{
        ciphertext, downcase, equality, json_tree, matching, ope, ore, ore_block, passthrough,
        record, sequence, RecordDeclaration as _,
    };
    use crate::{segment, ContextPiece, NonEmpty};

    /// The data of a passthrough that states no plaintext.
    fn in_the_clear() -> DynamicDeclaration {
        DynamicDeclaration::from_declaration(passthrough()).expect("a passthrough has data")
    }

    mod given_a_declaration_in_rust {
        use super::*;

        #[test]
        fn is_written_with_each_kind_under_its_name() {
            let in_rust = ciphertext()
                .path(segment!("users"))
                .path(segment!("email"))
                .partition(TenantId(42u64))
                .bind(UniqueId(9u64));

            assert_eq!(
                serde_json::to_value(in_rust).ok(),
                Some(json!({ "ciphertext": {
                    "path": ["users", "email"],
                    "partition": { "tenant_id": 42 },
                    "bind": { "unique_id": 9 },
                } })),
                "the data should have the paths, the partition and the bind"
            );
        }

        #[test]
        fn is_written_with_each_label_under_the_key_label() {
            let in_rust = ciphertext()
                .path(label(segment!("users")))
                .path(label(segment!("email")))
                .partition(label(TenantId(42u64)))
                .bind(label(UniqueId(9u64)));

            assert_eq!(
                serde_json::to_value(in_rust).ok(),
                Some(json!({ "ciphertext": {
                    "path": { "label": ["users", "email"] },
                    "partition": { "label": { "tenant_id": 42 } },
                    "bind": { "label": { "unique_id": 9 } },
                } })),
                "each label should be the same data under `label`"
            );
        }

        #[test]
        fn is_written_with_a_label_for_the_bind_alone() {
            let in_rust = ciphertext()
                .path(segment!("users"))
                .partition(TenantId(42u64))
                .bind(label(UniqueId(9u64)));

            assert_eq!(
                serde_json::to_value(in_rust).ok(),
                Some(json!({ "ciphertext": {
                    "path": ["users"],
                    "partition": { "tenant_id": 42 },
                    "bind": { "label": { "unique_id": 9 } },
                } })),
                "only the bind should be under `label`"
            );
        }

        #[test]
        fn has_data_with_an_integer_of_each_width() {
            let users = || ciphertext().path(segment!("users"));
            let declarations = [
                DynamicDeclaration::from_declaration(users().partition(TenantId(7u8))),
                DynamicDeclaration::from_declaration(users().partition(TenantId(7u16))),
                DynamicDeclaration::from_declaration(users().partition(TenantId(7u128))),
                DynamicDeclaration::from_declaration(users().partition(TenantId(-7i8))),
                DynamicDeclaration::from_declaration(users().partition(TenantId(-7i16))),
                DynamicDeclaration::from_declaration(users().partition(TenantId(-7i128))),
                DynamicDeclaration::from_declaration(users().bind(UniqueId(7u8))),
                DynamicDeclaration::from_declaration(users().bind(label(UniqueId(7u128)))),
            ];

            for declaration in declarations {
                assert!(
                    declaration.is_ok(),
                    "an integer of each width should have a form as data, got: {declaration:?}"
                );
            }
        }

        #[test]
        fn leaves_out_a_partition_and_a_bind_that_it_does_not_have() {
            let in_rust = ciphertext().path(segment!("users"));

            assert_eq!(
                serde_json::to_value(in_rust).ok(),
                Some(json!({ "ciphertext": { "path": ["users"] } })),
                "the data should have the path alone"
            );
        }

        #[test]
        fn is_written_as_the_text_passthrough_for_a_value_in_the_clear() {
            assert_eq!(
                serde_json::to_value(passthrough()).ok(),
                Some(json!("passthrough")),
                "a passthrough should be the text `passthrough`"
            );
        }

        #[test]
        fn is_written_with_the_stated_plaintext_of_a_value_in_the_clear() {
            let id = passthrough().of::<Option<u64>>();

            assert_eq!(
                serde_json::to_value(id).ok(),
                Some(json!({ "passthrough": {
                    "plaintext": { "kind": "uint64", "nullable": true },
                } })),
                "the data should have the kind, and that it can be null"
            );
            assert_written_and_read_back(id);
            assert_written_and_read_back(passthrough().of::<String>());
        }

        #[test]
        fn is_written_as_a_sequence_with_the_data_of_an_element() {
            let tags = sequence().each(
                ciphertext()
                    .of::<String>()
                    .index(equality())
                    .path(segment!("tags"))
                    .partition(given::<TenantId<u64>>()),
            );

            assert_eq!(
                serde_json::to_value(tags).ok(),
                Some(json!({ "sequence": { "each": { "ciphertext": {
                    "path": ["tags"],
                    "partition": { "given": "tenant_id" },
                    "plaintext": { "kind": "string" },
                    "index": ["equality"],
                } } } })),
                "the data of an element should be under `each`"
            );
            assert_written_and_read_back(tags);
        }

        #[test]
        fn is_written_as_a_record_with_the_data_of_each_field() {
            let users = record()
                .path(segment!("app"))
                .path(segment!("users"))
                .partition(label(given::<TenantId<u64>>()))
                .bind(UniqueId(9u64))
                .passthrough("any")
                .field("id", passthrough().of::<u64>())
                .field(
                    "email",
                    ciphertext()
                        .of::<String>()
                        .index(equality())
                        .path(segment!("email")),
                );

            assert_eq!(
                serde_json::to_value(users).ok(),
                Some(json!({ "record": {
                    "path": ["app", "users"],
                    "partition": { "label": { "given": "tenant_id" } },
                    "bind": { "unique_id": 9 },
                    "fields": [
                        { "name": "any", "declaration": "passthrough" },
                        { "name": "id", "declaration": {
                            "passthrough": { "plaintext": { "kind": "uint64" } },
                        } },
                        { "name": "email", "declaration": { "ciphertext": {
                            "path": ["email"],
                            "plaintext": { "kind": "string" },
                            "index": ["equality"],
                        } } },
                    ],
                } })),
                "the fields should be in the order of the calls"
            );
            assert_written_and_read_back(users);
            assert_written_and_read_back(sequence().each(users));
        }

        #[test]
        fn is_written_with_the_name_of_each_field_that_it_reads() {
            let users = record()
                .path(segment!("users"))
                .partition(label(from_field::<TenantId<u32>>("tenant")))
                .bind(from_field::<UniqueId<u64>>("id"))
                .field("id", passthrough().of::<u64>())
                .field("tenant", passthrough().of::<u32>());

            assert_eq!(
                serde_json::to_value(users).ok(),
                Some(json!({ "record": {
                    "path": ["users"],
                    "partition": { "label": { "field": "tenant" } },
                    "bind": { "field": "id" },
                    "fields": [
                        { "name": "id", "declaration": {
                            "passthrough": { "plaintext": { "kind": "uint64" } },
                        } },
                        { "name": "tenant", "declaration": {
                            "passthrough": { "plaintext": { "kind": "uint32" } },
                        } },
                    ],
                } })),
                "the data should have the name of each field, and no type"
            );
            assert_written_and_read_back(users);
            assert_written_and_read_back(sequence().each(users));
        }

        #[test]
        fn is_written_with_the_components_that_a_field_states() {
            let users = record()
                .path(label(segment!("users")))
                .bind(label(UniqueId(9u64)))
                .field(
                    "tags",
                    sequence().each(
                        ciphertext()
                            .path(label(segment!("tags")))
                            .partition(label(TenantId(42u64))),
                    ),
                );

            assert_eq!(
                serde_json::to_value(users).ok(),
                Some(json!({ "record": {
                    "path": { "label": ["users"] },
                    "bind": { "label": { "unique_id": 9 } },
                    "fields": [{ "name": "tags", "declaration": { "sequence": { "each": {
                        "ciphertext": {
                            "path": { "label": ["tags"] },
                            "partition": { "label": { "tenant_id": 42 } },
                        },
                    } } } }],
                } })),
                "the components of the record should not be on the field"
            );
            assert_written_and_read_back(users);
        }

        #[test]
        fn is_written_and_read_back_with_a_sequence_in_a_sequence() {
            assert_written_and_read_back(
                sequence().each(sequence().each(passthrough().of::<u64>())),
            );
        }

        #[test]
        fn is_written_and_read_back_with_an_index() {
            let in_rust = ciphertext()
                .index(equality())
                .path(segment!("users"))
                .path(segment!("email"));

            assert_written_and_read_back(in_rust);
        }

        #[test]
        fn is_written_and_read_back_with_an_order_index() {
            let in_rust = ciphertext()
                .index(ore::<u32>())
                .path(segment!("users"))
                .path(segment!("age"));

            assert_written_and_read_back(in_rust);
        }

        #[test]
        fn is_written_with_each_index_in_the_order_of_the_calls() {
            let in_rust = ciphertext()
                .of::<Option<String>>()
                .index(ope::<String>())
                .index(
                    matching()
                        .with_filter(downcase())
                        .with_bloom_filter(6, 2048)
                        .with_expected_tokens(20),
                )
                .index(equality())
                .path(segment!("users"))
                .partition(TenantId(42u64))
                .bind(UniqueId(9u64));

            assert_eq!(
                serde_json::to_value(&in_rust).ok(),
                Some(json!({ "ciphertext": {
                    "path": ["users"],
                    "partition": { "tenant_id": 42 },
                    "bind": { "unique_id": 9 },
                    "plaintext": { "kind": "string", "nullable": true },
                    "index": [
                        { "ope": "string" },
                        { "matching": {
                            "filters": ["downcase"],
                            "bloom_filter": { "k": 6, "m": 2048 },
                            "expected_tokens": 20,
                        } },
                        "equality",
                    ],
                } })),
                "the data should have each index, with its kind and its options"
            );
            assert_written_and_read_back(in_rust);
        }

        #[test]
        fn is_written_with_an_order_index_of_each_scheme() {
            fn index<D>(in_rust: D) -> Option<serde_json::Value>
            where
                D: Declaration + Serialize,
            {
                let data = serde_json::to_value(in_rust).ok()?;
                Some(data["ciphertext"]["index"].clone())
            }
            let age = segment!("age");

            assert_eq!(
                [
                    index(ciphertext().index(ore::<u32>()).path(age)),
                    index(ciphertext().index(ope::<i64>()).path(age)),
                    index(ciphertext().index(ore_block::<f64>()).path(age)),
                ],
                [
                    Some(json!([{ "ore": "uint32" }])),
                    Some(json!([{ "ope": "int64" }])),
                    Some(json!([{ "ore_block": "float64" }])),
                ],
                "each scheme should be written under its name, with its own kind"
            );
        }

        #[test]
        #[ignore = "a JSON tree has no form as data yet"]
        fn is_written_and_read_back_with_a_json_tree() {
            let in_rust = json_tree()
                .path(segment!("users"))
                .path(segment!("profile"));

            assert_written_and_read_back(in_rust);
        }

        /// `in_rust` has data. Its JSON is the JSON of the data, and the
        /// JSON reads back as the same data.
        fn assert_written_and_read_back<D: Declaration + Serialize>(in_rust: D) {
            let as_json =
                serde_json::to_string(&in_rust).expect("the declaration should be written as JSON");
            let data = DynamicDeclaration::from_declaration(in_rust)
                .expect("the declaration should have data");
            let read_back = serde_json::from_str::<DynamicDeclaration>(&as_json)
                .expect("the JSON should be read back as data");

            assert_eq!(
                serde_json::to_string(&data).ok(),
                Some(as_json),
                "the JSON of the declaration should be the JSON of its data"
            );
            assert_eq!(
                read_back, data,
                "the JSON should read back as the data of the declaration"
            );
        }
    }

    mod given_a_declaration_with_no_form_as_data {
        use super::*;

        #[test]
        fn says_that_a_sequence_of_an_element_with_no_data_has_none() {
            let documents = sequence().each(json_tree().path(segment!("users")));

            let refused = DynamicDeclaration::from_declaration(documents).err();

            assert!(
                matches!(refused, Some(NotDynamic::Kind)),
                "expected `NotDynamic::Kind`, got: {refused:?}"
            );
        }

        #[test]
        fn says_that_a_record_with_no_data_has_none() {
            let users = || record().path(segment!("users"));
            let refusals = [
                (
                    "no path",
                    NotDynamic::Path(PathError::NoSegment),
                    DynamicDeclaration::from_declaration(record()),
                ),
                (
                    "no field",
                    NotDynamic::Kind,
                    DynamicDeclaration::from_declaration(users()),
                ),
                (
                    "a batch of records with no field",
                    NotDynamic::Kind,
                    DynamicDeclaration::from_declaration(sequence().each(users())),
                ),
                (
                    "a field with no data",
                    NotDynamic::Kind,
                    DynamicDeclaration::from_declaration(
                        users().field("profile", json_tree().path(segment!("profile"))),
                    ),
                ),
                (
                    "a bind from a field that is missing",
                    NotDynamic::Kind,
                    DynamicDeclaration::from_declaration(
                        users()
                            .bind(from_field::<UniqueId<u64>>("row"))
                            .field("id", passthrough().of::<u64>()),
                    ),
                ),
                (
                    "a bind from a field that states no plaintext",
                    NotDynamic::Kind,
                    DynamicDeclaration::from_declaration(
                        users()
                            .bind(from_field::<UniqueId<u64>>("id"))
                            .passthrough("id"),
                    ),
                ),
                (
                    "a labelled partition from a field of another type",
                    NotDynamic::Kind,
                    DynamicDeclaration::from_declaration(
                        users()
                            .partition(label(from_field::<TenantId<u32>>("id")))
                            .field("id", passthrough().of::<u64>()),
                    ),
                ),
                (
                    "a batch of records with a bind from a field that is encrypted",
                    NotDynamic::Kind,
                    DynamicDeclaration::from_declaration(
                        sequence().each(
                            users()
                                .bind(from_field::<UniqueId<u64>>("id"))
                                .field("id", ciphertext().of::<u64>().path(segment!("id"))),
                        ),
                    ),
                ),
            ];

            for (case, why, refused) in refusals {
                assert_eq!(
                    refused.err().map(|refused| refused.to_string()),
                    Some(why.to_string()),
                    "{case} should be refused with its own reason"
                );
            }
        }

        #[test]
        fn is_not_written_when_two_fields_have_one_context() {
            let users = record()
                .path(segment!("users"))
                .field("email", ciphertext().path(segment!("email")))
                .field("backup", ciphertext().path(segment!("email")));

            let refused = serde_json::to_string(&users).err().map(|e| e.to_string());

            assert!(
                refused.as_deref().is_some_and(|why| why.contains("backup")),
                "the second field should be named, got: {refused:?}"
            );
            assert!(
                recipher_frame::serde::to_vec(&users).is_err(),
                "a frame should not be written"
            );
        }

        #[test]
        fn says_that_a_ciphertext_with_no_path_has_none() {
            let refused = DynamicDeclaration::from_declaration(ciphertext()).err();

            assert!(
                matches!(refused, Some(NotDynamic::Path(PathError::NoSegment))),
                "expected `NotDynamic::Path` with no segment, got: {refused:?}"
            );
        }

        #[test]
        fn says_that_a_segment_that_breaks_the_rule_has_none() {
            // `segment!` refuses this text when the program compiles. A
            // segment made without the macro is the only way to get here.
            let email = crate::context::PathSegment::unchecked("email ");
            let in_rust = ciphertext().path(segment!("users")).path(email);

            let refused = DynamicDeclaration::from_declaration(in_rust).err();

            assert!(
                matches!(
                    refused,
                    Some(NotDynamic::Path(PathError::Segment {
                        index: 1,
                        why: SegmentError::LeadingOrTrailingWhitespace
                    }))
                ),
                "expected `NotDynamic::Path` for the second segment, got: {refused:?}"
            );
        }

        #[test]
        fn names_the_rule_of_the_path_in_the_message() {
            let email = crate::context::PathSegment::unchecked("email ");
            let in_rust = ciphertext().path(segment!("users")).path(email);
            let refusals = [
                DynamicDeclaration::from_declaration(ciphertext()).err(),
                DynamicDeclaration::from_declaration(in_rust).err(),
            ];

            assert_eq!(
                refusals.map(|refused| refused.map(|refused| refused.to_string())),
                [
                    Some(
                        "the path has no form as data: a path needs at least one segment"
                            .to_owned()
                    ),
                    Some(
                        "the path has no form as data: segment 1 of the path is refused: \
                         a path segment begins or ends with whitespace"
                            .to_owned()
                    ),
                ],
                "the message should name the rule that the path breaks"
            );
        }

        #[test]
        fn is_not_written_with_a_value_that_has_a_part_with_no_form_as_data() {
            // The unit context has no form in a frame or in JSON. A
            // partition that is not a label takes it in a list.
            let value = ContextPiece::List(vec![ContextPiece::U64(7), ContextPiece::Unit]);
            let value = NonEmpty::new(value).expect("the list has an integer in it");
            let in_rust = ciphertext()
                .path(segment!("users"))
                .partition(TenantId(value));

            let data = DynamicDeclaration::from_declaration(in_rust.clone());
            let as_json = serde_json::to_string(&in_rust).err().map(|e| e.to_string());
            // A frame does not print the message of the value.
            let as_a_frame = recipher_frame::serde::to_vec(&in_rust).err();

            assert!(
                data.is_ok(),
                "the declaration should have data, and only writing it should fail, got: {data:?}"
            );
            assert!(
                as_json.as_deref().is_some_and(|refused| refused
                    .contains("this value of a partition or a bind has no form as data")),
                "the declaration should not be written as JSON, got: {as_json:?}"
            );
            assert!(
                as_a_frame.is_some(),
                "the declaration should not be written to a frame"
            );
        }

        #[test]
        fn says_that_the_term_of_an_index_alone_has_none() {
            let in_rust = equality().path(segment!("users"));

            let refused = DynamicDeclaration::from_declaration(in_rust).err();

            assert!(
                matches!(refused, Some(NotDynamic::Kind)),
                "expected `NotDynamic::Kind`, got: {refused:?}"
            );
        }

        // The refusal is the behaviour until a JSON tree has a form as data.
        // `is_written_and_read_back_with_a_json_tree` is the test of that
        // form.
        #[test]
        fn says_that_a_json_tree_has_none_yet() {
            let in_rust = json_tree()
                .path(segment!("users"))
                .path(segment!("profile"));

            let refused = DynamicDeclaration::from_declaration(in_rust.clone()).err();
            let as_json = serde_json::to_string(&in_rust).err().map(|e| e.to_string());

            assert!(
                matches!(refused, Some(NotDynamic::Kind)),
                "expected `NotDynamic::Kind`, got: {refused:?}"
            );
            assert_eq!(
                as_json.as_deref(),
                Some("this kind of declaration has no form as data yet"),
                "the declaration of a JSON tree should not be written as JSON"
            );
        }

        #[test]
        fn is_an_error_of_the_serializer() {
            let refused = serde_json::to_string(&equality().path(segment!("users"))).err();

            assert!(
                refused.is_some(),
                "a declaration with no form as data should not be written"
            );
        }
    }

    mod given_a_declaration_that_takes_values_from_the_caller {
        use vitaminc_protected::Controlled as _;

        use super::*;

        #[test]
        fn is_written_with_the_name_of_each_kind_under_given() {
            let in_rust = ciphertext()
                .path(segment!("users"))
                .partition(given::<TenantId<u64>>())
                .bind(given::<UniqueId<u128>>());

            assert_eq!(
                serde_json::to_value(in_rust).ok(),
                Some(json!({ "ciphertext": {
                    "path": ["users"],
                    "partition": { "given": "tenant_id" },
                    "bind": { "given": "unique_id" },
                } })),
                "each given component should be written as its kind"
            );
        }

        #[test]
        fn is_written_with_a_given_label_under_label() {
            let in_rust = ciphertext()
                .of::<String>()
                .index(equality())
                .path(label(segment!("users")))
                .partition(label(given::<TenantId<u64>>()))
                .bind(label(given::<UniqueId<u128>>()));

            assert_eq!(
                serde_json::to_value(in_rust).ok(),
                Some(json!({ "ciphertext": {
                    "path": { "label": ["users"] },
                    "partition": { "label": { "given": "tenant_id" } },
                    "bind": { "label": { "given": "unique_id" } },
                    "plaintext": { "kind": "string" },
                    "index": ["equality"],
                } })),
                "a given label should be under `label`, beside the rest of the data"
            );
        }

        #[test]
        fn is_written_with_a_stated_value_beside_a_given_one() {
            let users = || ciphertext().path(segment!("users"));

            assert_eq!(
                [
                    serde_json::to_value(
                        users()
                            .partition(TenantId(42u64))
                            .bind(given::<UniqueId<u64>>())
                    )
                    .ok(),
                    serde_json::to_value(
                        users()
                            .partition(given::<TenantId<u64>>())
                            .bind(label(UniqueId(9u64)))
                    )
                    .ok(),
                ],
                [
                    Some(json!({ "ciphertext": {
                        "path": ["users"],
                        "partition": { "tenant_id": 42 },
                        "bind": { "given": "unique_id" },
                    } })),
                    Some(json!({ "ciphertext": {
                        "path": ["users"],
                        "partition": { "given": "tenant_id" },
                        "bind": { "label": { "unique_id": 9 } },
                    } })),
                ],
                "only the component of the caller should be `given`"
            );
        }

        #[test]
        fn reads_back_as_the_same_data() {
            let in_rust = ciphertext()
                .path(segment!("users"))
                .partition(label(given::<TenantId<u64>>()))
                .bind(given::<UniqueId<u64>>());
            let as_json = serde_json::to_string(&in_rust).expect("the declaration is written");
            let as_a_frame =
                recipher_frame::serde::to_vec(&in_rust).expect("the declaration is written");
            let data = DynamicDeclaration::from_declaration(in_rust)
                .expect("the declaration has a form as data");

            assert_eq!(
                serde_json::from_str(&as_json).ok(),
                Some(data.clone()),
                "the JSON should read back as the data of the declaration"
            );
            assert_eq!(
                recipher_frame::serde::from_slice(as_a_frame.risky_ref()).ok(),
                Some(data),
                "the frame should read back as the data of the declaration"
            );
        }

        #[test]
        fn is_the_data_of_its_data() {
            let data = DynamicDeclaration::from_declaration(
                ciphertext()
                    .index(equality())
                    .path(segment!("users"))
                    .partition(label(given::<TenantId<u64>>()))
                    .bind(given::<UniqueId<u64>>()),
            )
            .expect("the declaration has a form as data");

            assert_eq!(
                DynamicDeclaration::from_declaration(data.clone()).ok(),
                Some(data),
                "the data of the data should keep each `given` component"
            );
        }

        #[test]
        fn has_no_data_for_a_kind_that_the_data_does_not_have() {
            let users = || {
                DynamicDeclaration::from_declaration(ciphertext().path(segment!("users")))
                    .expect("the declaration has a form as data")
            };

            for refused in [
                users().with_given_partition("unique_id", false),
                users().with_given_bind("tenant_id", true),
                in_the_clear().with_given_partition("tenant_id", false),
                DynamicDeclaration::from_declaration(sequence().each(users()))
                    .expect("a sequence has data")
                    .with_given_partition("tenant_id", false),
            ] {
                assert!(
                    matches!(refused, Err(NotDynamic::Kind)),
                    "expected `NotDynamic::Kind`, got: {refused:?}"
                );
            }
        }

        #[test]
        fn has_no_data_with_no_path() {
            // The compiler takes no partition on a `ciphertext()` with no
            // path, so this declaration is made of the adapter itself.
            let in_rust = Partition(ciphertext(), given::<TenantId<u64>>());

            let refused = DynamicDeclaration::from_declaration(in_rust).err();

            assert!(
                matches!(refused, Some(NotDynamic::Path(PathError::NoSegment))),
                "expected `NotDynamic::Path` with no segment, got: {refused:?}"
            );
        }
    }
}
