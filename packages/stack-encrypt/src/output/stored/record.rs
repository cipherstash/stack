//! The items that the code of a stored record names.
//!
//! A stored record is a struct with `#[stash(record = User, path = ..)]`.
//! Each encrypted field of it stores the encrypted form of the plaintext
//! field of the same name. The type of an encrypted field is a stored
//! struct, such as `Email`. A passthrough field stores its plaintext field
//! in the clear.
//!
//! The declaration of a stored record is a record with the path of the
//! struct. Each encrypted field of that record is the declaration of its
//! stored struct, with one segment.
//!
//! The segment of a field is written on the field. It is the text of
//! `#[stash(path = "..")]` on the field, or the name of the field. The
//! `path` of the stored struct is only checked, with [`takes_field_name`].
//!
//! The derive names the items here through `__private::record`. None of
//! them is part of the API.

use core::marker::PhantomData;

use recipher_aead::output::Encrypted as AnyEncrypted;
use recipher_aead::plaintext::Sink as _;
use recipher_aead::{Decrypt, Encrypt, FieldOf};

use super::{DeclaredComponents, IndexedOf, SegmentOf, StoredStruct, TermsOf, TranscodeError};
use crate::context::{PathSegment, TenantId, UniqueId};
use crate::encrypt::record::{LabelsToExpect, RecordOfAnOnlyField};
use crate::encrypt::{IntoStoredPath, OnlyField, PathLabels};
use crate::output::{Encrypted, HNil, Map, Path, UnderContext, Visitor};
use crate::SealedValue;

/// The type of the field of `PLAINTEXT` of the key `KEY`, as [`FieldOf`]
/// states it.
pub type PlaintextFieldType<PLAINTEXT, const KEY: u64> = <PLAINTEXT as FieldOf<KEY>>::Type;

/// Compiles when the plaintext `PLAINTEXT` has a field of the key `KEY`.
/// The derive names it for each field of a stored record, at the name of
/// the field.
pub fn check_plaintext_field<PLAINTEXT, const KEY: u64>()
where
    PLAINTEXT: FieldOf<KEY>,
{
}

/// Refuses a stored record with no field for a field of its plaintext.
///
/// `record` is the name of the stored record. `fields` is the name of each
/// of its fields. `plaintext` is its plaintext struct, as the program
/// writes it. `plaintext_fields` is the
/// [`NamedFields::NAMES`](recipher_aead::NamedFields::NAMES) of that
/// struct.
///
/// The derive of a stored record calls it in a `const` item. A panic in a
/// `const` item is an error when the program compiles. The message names
/// the first plaintext field that the record has no field for.
///
/// # Panics
///
/// It panics when a name of `plaintext_fields` is not in `fields`. The
/// panic is at the caller, so the error points at the `const` item of the
/// derive.
#[track_caller]
// A panic in a `const` item is how a `const fn` refuses its input when the
// program compiles. The derive calls this only in a `const` item.
#[allow(clippy::panic)]
pub const fn check_record_fields(
    record: &str,
    fields: &[&str],
    plaintext: &str,
    plaintext_fields: &[&str],
) {
    let mut at = 0;
    while at < plaintext_fields.len() {
        let name = plaintext_fields[at];
        if !has_name(fields, name) {
            let message = ConstText::new()
                .push("the stored record `")
                .push(record)
                .push("` has no field `")
                .push(name)
                .push("` of its plaintext `")
                .push(plaintext)
                .push("`. A stored record has a field for each field of its plaintext. Add the field `")
                .push(name)
                .push("`, with a stored struct as its type or `#[stash(passthrough)]`");
            panic!("{}", message.as_str());
        }
        at += 1;
    }
}

/// True when `names` has `name`.
const fn has_name(names: &[&str], name: &str) -> bool {
    let mut at = 0;
    while at < names.len() {
        if same_text(names[at], name) {
            return true;
        }
        at += 1;
    }
    false
}

/// True when `one` and `other` are the same text.
const fn same_text(one: &str, other: &str) -> bool {
    let (one, other) = (one.as_bytes(), other.as_bytes());
    if one.len() != other.len() {
        return false;
    }
    let mut at = 0;
    while at < one.len() {
        if one[at] != other[at] {
            return false;
        }
        at += 1;
    }
    true
}

/// The text of a message, built in a `const fn`.
///
/// A panic in a `const` item takes one `&str`, and formats nothing else. So
/// [`check_record_fields`] builds its message here, piece by piece. The
/// text keeps its first [`CAPACITY`](Self::CAPACITY) bytes.
struct ConstText {
    /// The bytes of the text, then zeros.
    bytes: [u8; ConstText::CAPACITY],
    /// The number of bytes of the text.
    len: usize,
}

impl ConstText {
    /// The most bytes that a text keeps.
    const CAPACITY: usize = 1024;

    /// An empty text.
    const fn new() -> Self {
        Self {
            bytes: [0; Self::CAPACITY],
            len: 0,
        }
    }

    /// The text with `piece` after it, up to [`CAPACITY`](Self::CAPACITY)
    /// bytes.
    const fn push(mut self, piece: &str) -> Self {
        let piece = piece.as_bytes();
        let mut at = 0;
        while at < piece.len() && self.len < Self::CAPACITY {
            self.bytes[self.len] = piece[at];
            self.len += 1;
            at += 1;
        }
        self
    }

    /// The text, up to its last whole character.
    const fn as_str(&self) -> &str {
        let (text, _) = self.bytes.split_at(self.len);
        match core::str::from_utf8(text) {
            Ok(text) => text,
            Err(error) => {
                let (whole, _) = text.split_at(error.valid_up_to());
                match core::str::from_utf8(whole) {
                    Ok(whole) => whole,
                    Err(_) => "",
                }
            }
        }
    }
}

/// Compiles when the stored struct `FIELD` is the type of an encrypted
/// field of a stored record, for the plaintext field type
/// `FIELDPLAINTEXT`. `FIELD` lists the plaintext `FIELDPLAINTEXT`, and its
/// fields give a declaration. The derive names it for each encrypted
/// field, at the type of the field.
pub fn check_stored_field<FIELD, FIELDPLAINTEXT>()
where
    FIELD: StoredStruct<FIELDPLAINTEXT>,
    FIELD::Components: DeclaredComponents<FIELDPLAINTEXT>,
{
}

/// True when the field `name` may take its name as its segment: when `own`
/// is `None`, or when `own` is `name`.
///
/// `own` is the [`StoredStruct::SEGMENT`] of the type of the field. The
/// derive of a stored record calls it in a `const` item for each encrypted
/// field with no `path` attribute.
pub const fn takes_field_name(own: Option<&'static str>, name: &str) -> bool {
    match own {
        None => true,
        Some(own) => same_text(own, name),
    }
}

/// The ciphertext of the plaintext field type `FIELDPLAINTEXT`, with the
/// index of each term of the stored struct `STORED`. The derive of a stored
/// record calls it for each encrypted field. The field adds its segment.
pub fn declaration_of<STORED, FIELDPLAINTEXT>() -> IndexedOf<STORED, FIELDPLAINTEXT>
where
    STORED: StoredStruct<FIELDPLAINTEXT>,
    STORED::Components: DeclaredComponents<FIELDPLAINTEXT>,
{
    <STORED::Components as DeclaredComponents<FIELDPLAINTEXT>>::indexed_ciphertext()
}

/// `segment` as a segment of the declaration of the stored struct `STORED`:
/// a label when `STORED` stores the path. The derive of a stored record
/// calls it for the segment of the record and for the segment of each
/// encrypted field.
pub fn segment_of<STORED, FIELDPLAINTEXT>(segment: PathSegment) -> SegmentOf<STORED, FIELDPLAINTEXT>
where
    STORED: StoredStruct<FIELDPLAINTEXT>,
    STORED::Components: DeclaredComponents<FIELDPLAINTEXT>,
{
    <STORED::Components as DeclaredComponents<FIELDPLAINTEXT>>::segment(segment)
}

/// The field `field` of `record`, alone, with no bound. The derive of a
/// stored record calls it in each field reference.
///
/// The declaration of the record adds the same field with
/// [`RecordDeclaration::field`](crate::encrypt::RecordDeclaration::field).
/// That method has the bounds on the field that
/// [`only`](crate::encrypt::RecordDeclaration::only) has. So a field
/// that does not fit its record is refused there, once.
/// [`check_only_field_record`] checks the record.
pub fn only_field<RECORD, FIELD>(record: RECORD, field: FIELD) -> OnlyField<RECORD, FIELD> {
    OnlyField(record, field, LabelsToExpect::none())
}

/// Compiles when `RECORD` has a record of a field alone: a record before
/// its fields. The derive of a stored record checks the record part of its
/// field references with it, in one `const` item.
pub fn check_only_field_record<RECORD>()
where
    RECORD: RecordOfAnOnlyField,
{
}

/// The output of a stored struct as a field of a record, as its visitor
/// reads it: with the labels `LABELS` of the record.
pub type FieldOutputOf<STORED, FIELDPLAINTEXT, LABELS> =
    Encrypted<FIELDPLAINTEXT, TermsOf<STORED, FIELDPLAINTEXT>, LABELS>;

/// A plaintext field that a passthrough field of the type `VALUE` stores:
/// a field of the type `VALUE`.
///
/// The trait carries the message for a passthrough field whose type is not
/// the type of its plaintext field. A plain type check gave "expected
/// `PhantomData<u64>`, found `PhantomData<String>`".
#[diagnostic::on_unimplemented(
    message = "a passthrough field of the type `{VALUE}` does not store a plaintext field of the type `{Self}`",
    label = "the plaintext field of this name is a `{Self}`",
    note = "a passthrough field stores the plaintext field of the same name and the same type, with no encryption"
)]
pub trait PassthroughOf<VALUE> {}

impl<VALUE> PassthroughOf<VALUE> for VALUE {}

/// Compiles when a passthrough field of the type `VALUE` stores the
/// plaintext field of the type `FIELD`.
pub fn check_passthrough<FIELD, VALUE>()
where
    FIELD: PassthroughOf<VALUE>,
{
}

/// The type of a field that a partition or a bind of the kind `KIND` reads:
/// the type of the value of the kind. `u64` is the value of
/// `UniqueId<u64>`.
///
/// The trait carries the message for a field of another type, such as a
/// `u32` field for a `UniqueId<u64>`. A plain type check gave "mismatched
/// types", and a help that puts `.expect(..)` on the derive for a field
/// that may be null.
#[diagnostic::on_unimplemented(
    message = "the field is a `{Self}`, and `{KIND}` reads a field of the type of its value",
    label = "this field is a `{Self}`",
    note = "give the field the type of the value of `{KIND}`. A field that may be null has no value when it is `None`"
)]
pub trait ValueOfKind<KIND> {}

impl<VALUE> ValueOfKind<TenantId<VALUE>> for VALUE {}

impl<VALUE> ValueOfKind<UniqueId<VALUE>> for VALUE {}

/// Compiles when `FIELD` is the type of the value of a partition or a bind
/// of the kind `KIND`.
pub fn check_field_read<FIELD, KIND>()
where
    FIELD: ValueOfKind<KIND>,
{
}

/// The visitor of the entry of the passthrough field `field`, of the type
/// `VALUE`. The derive of a stored record reads the entry of each
/// passthrough field with one.
///
/// The typed output gives the value as its own type, so the walk of the
/// value builds the `VALUE` with no frame. The compile-time check of
/// [`check_passthrough`] makes the two types one. Each other shape of the
/// entry is refused as [`TranscodeError::NotOneValue`].
pub struct PassthroughVisitor<VALUE> {
    /// The name of the field, such as `id`.
    field: &'static str,
    /// The type of the value.
    value: PhantomData<fn() -> VALUE>,
}

impl<VALUE> PassthroughVisitor<VALUE> {
    /// The visitor of the entry of the passthrough field `field`.
    pub fn new(field: &'static str) -> Self {
        Self {
            field,
            value: PhantomData,
        }
    }
}

impl<VALUE> Visitor<SealedValue> for PassthroughVisitor<VALUE>
where
    VALUE: Decrypt,
{
    type Value = VALUE;
    type Error = TranscodeError;

    /// Walks `value` into the sink of `VALUE`.
    ///
    /// # Errors
    ///
    /// [`TranscodeError::PassthroughRefused`] when the walk does not build
    /// a `VALUE`.
    fn passthrough<WALKED>(self, value: WALKED) -> Result<VALUE, TranscodeError>
    where
        WALKED: Encrypt,
    {
        value
            .visit(VALUE::sink().checked())
            .map_err(|_| TranscodeError::PassthroughRefused { field: self.field })
    }
}

/// The path and the labels of a stored record, on the way back.
///
/// The output of each encrypted field has the path of the record, then its
/// own segment, and the labels of the record. The record stores its path
/// and its labels once, around its map. So each field gives them up:
///
/// - [`first`](Self::first) takes the first encrypted field. Its labels
///   are the labels of the record;
/// - [`take`](Self::take) takes each later encrypted field. It drops the
///   labels of the field, and compares them with nothing.
///
/// Both check that the path of the field begins with the path of the
/// record, and take that path off.
///
/// Each field of a stored record keeps a copy of each label of the record.
/// The record is opened under the labels of its first field. A later field
/// sealed under other labels does not open: the AEAD refuses it with
/// [`Error::Aead`](crate::Error::Aead). That error names no field. The
/// encryption is the check, so a moved field tells a reader nothing.
pub struct RecordParts<LABELS> {
    /// The path that the record stores: its segment when it is a label,
    /// and an empty path when it is not.
    path: Path,
    /// The labels of the first encrypted field.
    labels: LABELS,
}

impl<LABELS> RecordParts<LABELS> {
    /// Takes the parts of a record off `output`, the output of its first
    /// encrypted field `field`. Gives the parts, and the output with no
    /// path of the record and no labels. The record has the segment
    /// `segment`, and stores it when it is a label.
    ///
    /// # Errors
    ///
    /// [`TranscodeError::PathOutsideRecord`] when the path of the output
    /// does not begin with the path of the record.
    pub fn first<SEGMENT, CIPHERTEXT, TERMS>(
        segment: SEGMENT,
        field: &'static str,
        output: AnyEncrypted<CIPHERTEXT, TERMS, LABELS>,
    ) -> Result<(Self, AnyEncrypted<CIPHERTEXT, TERMS, HNil>), TranscodeError>
    where
        SEGMENT: PathLabels,
        SEGMENT::Segments: IntoStoredPath,
    {
        let path = Path::from_segments(segment.labelled_segments().into_stored_segments());
        let (ciphertext, own, terms, labels) = output.into_parts();
        let parts = Self { path, labels };
        let own = parts.own_path(own, field)?;
        Ok((
            parts,
            AnyEncrypted::from_parts(ciphertext, own, terms, HNil),
        ))
    }

    /// The output of the encrypted field `field`, without the path and the
    /// labels of the record. The labels of the field are dropped. The record
    /// has the labels of its first field.
    ///
    /// # Errors
    ///
    /// [`TranscodeError::PathOutsideRecord`] when the path of the output
    /// does not begin with the path of the record.
    pub fn take<CIPHERTEXT, TERMS>(
        &self,
        field: &'static str,
        output: AnyEncrypted<CIPHERTEXT, TERMS, LABELS>,
    ) -> Result<AnyEncrypted<CIPHERTEXT, TERMS, HNil>, TranscodeError> {
        let (ciphertext, path, terms, _labels) = output.into_parts();
        let own = self.own_path(path, field)?;
        Ok(AnyEncrypted::from_parts(ciphertext, own, terms, HNil))
    }

    /// The output of the record. It is the map of `entries` under the path
    /// and the labels of the record.
    pub fn into_output<ENTRIES>(self, entries: ENTRIES) -> UnderContext<LABELS, Map<ENTRIES>> {
        UnderContext::new(self.path, self.labels, Map::new(entries))
    }

    /// `path`, the path of the field `field`, without the path of the
    /// record.
    ///
    /// # Errors
    ///
    /// [`TranscodeError::PathOutsideRecord`] when `path` does not begin with
    /// the path of the record.
    fn own_path(&self, path: Path, field: &'static str) -> Result<Path, TranscodeError> {
        let record = self.path.segments();
        let mut segments = path.into_segments();
        if !segments.starts_with(record) {
            return Err(TranscodeError::PathOutsideRecord { field });
        }
        Ok(Path::from_segments(segments.split_off(record.len())))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::context::{label, Labelled};
    use crate::output::{list, HList, PathSegment as StoredSegment};
    use crate::segment;

    /// A label of the tests, as a list of one.
    type Labels = HList![u8];

    /// The output of one field with `path` and `labels`.
    fn output(path: &[&'static str], labels: Labels) -> AnyEncrypted<u8, HNil, Labels> {
        let path = Path::from_segments(
            path.iter()
                .map(|text| StoredSegment::from_static(text))
                .collect(),
        );
        AnyEncrypted::from_parts(7u8, path, HNil, labels)
    }

    /// The labelled segment `users`.
    fn users() -> Labelled<PathSegment> {
        label(segment!("users"))
    }

    mod given_a_record_with_a_labelled_path {
        use super::*;

        #[test]
        fn takes_the_path_and_the_labels_of_the_record_off_each_field() {
            let (record, email) =
                RecordParts::first(users(), "email", output(&["users", "email"], list![1u8]))
                    .expect("the path of the field begins with the path of the record");
            let name = record
                .take("name", output(&["users", "name"], list![1u8]))
                .expect("the second field has the labels of the first");

            assert_eq!(
                email.path().segments(),
                [StoredSegment::from_static("email")],
                "the first field should keep only its own segment"
            );
            assert_eq!(
                name.path().segments(),
                [StoredSegment::from_static("name")],
                "a later field should keep only its own segment"
            );
            let whole = record.into_output(HNil);
            assert_eq!(
                whole.path().segments(),
                [StoredSegment::from_static("users")],
                "the record should store its own path"
            );
        }

        #[test]
        fn refuses_a_first_field_outside_the_path_of_the_record() {
            let refused =
                RecordParts::first(users(), "email", output(&["notes", "email"], list![1u8]));

            assert!(
                matches!(
                    refused,
                    Err(TranscodeError::PathOutsideRecord { field: "email" })
                ),
                "a field of another record should be refused"
            );
        }

        #[test]
        fn refuses_a_later_field_outside_the_path_of_the_record() {
            let (record, _) =
                RecordParts::first(users(), "email", output(&["users", "email"], list![1u8]))
                    .expect("the first field is in the record");
            let refused = record.take("name", output(&["notes", "name"], list![1u8]));

            assert!(
                matches!(
                    refused,
                    Err(TranscodeError::PathOutsideRecord { field: "name" })
                ),
                "a field of another record should be refused"
            );
        }

        #[test]
        fn keeps_the_labels_of_the_first_field_and_drops_those_of_a_later_one() {
            let (record, _) =
                RecordParts::first(users(), "email", output(&["users", "email"], list![1u8]))
                    .expect("the first field gives the labels");
            record
                .take("name", output(&["users", "name"], list![2u8]))
                .expect("the labels of a later field should not be compared");

            let whole = record.into_output(HNil);
            assert_eq!(
                whole.labels(),
                &list![1u8],
                "the record should have the labels of its first field"
            );
        }
    }

    mod given_a_record_whose_path_is_not_a_label {
        use super::*;

        #[test]
        fn stores_no_path_and_takes_nothing_off_a_field() {
            let (record, email) =
                RecordParts::first(segment!("users"), "email", output(&[], list![1u8]))
                    .expect("a field with no path is in a record with no stored path");

            assert!(email.path().is_empty(), "the field should have no path");
            let whole = record.into_output(HNil);
            assert!(whole.path().is_empty(), "the record should store no path");
        }
    }

    mod given_the_entry_of_a_passthrough_field {
        use super::*;
        use crate::output::{Passthrough as PassthroughOutput, Reader};

        #[test]
        fn reads_the_value_as_its_own_type() {
            let read = PassthroughOutput::new(7u64).read(PassthroughVisitor::<u64>::new("id"));

            assert_eq!(read.ok(), Some(7), "the visitor should read the `u64`");
        }

        #[test]
        fn reads_a_null_into_an_option() {
            let read = PassthroughOutput::new(None::<u64>)
                .read(PassthroughVisitor::<Option<u64>>::new("id"));

            assert_eq!(read.ok(), Some(None), "the visitor should read the null");
        }

        #[test]
        fn refuses_a_value_of_another_type_with_the_name_of_the_field() {
            let read =
                PassthroughOutput::new("Ada".to_owned()).read(PassthroughVisitor::<u64>::new("id"));

            assert!(
                matches!(
                    read,
                    Err(TranscodeError::PassthroughRefused { field: "id" })
                ),
                "a String should not be read as a u64, got: {read:?}"
            );
        }

        #[test]
        fn refuses_an_entry_that_is_not_a_value_in_the_clear() {
            let read =
                Vec::<PassthroughOutput<u64>>::new().read(PassthroughVisitor::<u64>::new("id"));

            assert!(
                matches!(read, Err(TranscodeError::NotOneValue)),
                "a sequence should be refused as the entry of a passthrough field, got: {read:?}"
            );
        }
    }

    mod given_the_fields_of_a_record {
        use super::*;

        #[test]
        fn takes_a_record_with_a_field_for_each_plaintext_field() {
            check_record_fields(
                "EncryptedUser",
                &["id", "email", "age"],
                "User",
                &["email", "age", "id"],
            );
        }

        #[test]
        #[should_panic(
            expected = "the stored record `EncryptedUser` has no field `age` of its plaintext \
                        `User`. A stored record has a field for each field of its plaintext. Add \
                        the field `age`, with a stored struct as its type or \
                        `#[stash(passthrough)]`"
        )]
        fn refuses_a_record_with_no_field_for_a_plaintext_field() {
            check_record_fields(
                "EncryptedUser",
                &["id", "email"],
                "User",
                &["id", "email", "age"],
            );
        }

        #[test]
        fn keeps_the_first_bytes_of_a_long_text_up_to_a_whole_character() {
            let long = "é".repeat(ConstText::CAPACITY);
            let text = ConstText::new().push("a").push(&long);

            assert_eq!(
                text.as_str().len(),
                ConstText::CAPACITY - 1,
                "the text should end at the last whole character that fits"
            );
            assert!(
                text.as_str().starts_with("aé"),
                "the text should keep its first pieces"
            );
        }
    }

    mod given_the_segment_of_a_field_type {
        use super::*;

        #[test]
        fn a_type_with_no_segment_takes_any_field_name() {
            assert!(
                takes_field_name(None, "user_note"),
                "a type with no path should take the name of the field"
            );
        }

        #[test]
        fn a_type_takes_a_field_name_equal_to_its_segment() {
            assert!(
                takes_field_name(Some("notes"), "notes"),
                "a field named as the path of its type should take its name"
            );
        }

        #[test]
        fn a_type_refuses_a_field_name_of_another_text() {
            for name in ["user_note", "note", "notes_", "Notes", ""] {
                assert!(
                    !takes_field_name(Some("notes"), name),
                    "the field name `{name}` should not take the place of the path `notes`"
                );
            }
        }
    }
}
