//! What a record declares, read from the declaration before a value is
//! walked or a stored record is opened: [`DeclaredRecord`]. Its checks
//! refuse a record before any key is requested.

use crate::context::{named, value_in};
use crate::encrypt::outputs::FieldNodes;
use crate::error::refusal::{self, Reason};
use crate::{CipherText, ContextPiece, Error, PassthroughFrame, StackCipherText};

/// What a record declares: each field, and the keys of the labels of the
/// record. [`RecordFields::declared`](super::field::RecordFields::declared)
/// reads it from the declaration.
///
/// `DeclaredRecord` is `pub` because a method of the public trait
/// `RecordFields` returns it. The module `declared` is private. So code
/// outside this crate cannot name `DeclaredRecord`.
pub struct DeclaredRecord {
    /// Each field, in the order of the declaration.
    fields: Vec<DeclaredField>,
    /// The key of each label of the record, in the order of the
    /// declaration.
    ///
    /// A label of the record is a labelled partition or a labelled bind
    /// that the record declares before its first field. The record gives
    /// that partition or bind to every field. So each ciphertext field
    /// stores a copy of the label, and decryption compares the copies.
    ///
    /// A labelled partition or bind that one field declares is not here.
    /// That label belongs to the field alone. Another field can declare a
    /// label with the same key and another value. A labelled path is not
    /// here either, because the path of each field ends with its own
    /// segment.
    ///
    /// Here, `label_keys` is `["tenant_id"]` for `on_the_record`, and empty
    /// for `on_each_field`:
    ///
    /// ```
    /// use stack_encrypt::context::{label, TenantId, UniqueId};
    /// use stack_encrypt::encrypt::{ciphertext, record};
    /// use stack_encrypt::encrypt::{Declaration as _, RecordDeclaration as _};
    /// use stack_encrypt::segment;
    ///
    /// // The record declares the label. Both fields store a copy, and the
    /// // copies must be equal:
    /// // `{email: {c, tenant_id: 42}, name: {c, tenant_id: 42}}`.
    /// let on_the_record = record()
    ///     .path(segment!("users"))
    ///     .partition(label(TenantId(42u64)))
    ///     .field("email", ciphertext().path(segment!("email")))
    ///     .field("name", ciphertext().path(segment!("name")));
    ///
    /// // Each field declares a label of its own, with another value. The two
    /// // values are not compared:
    /// // `{email: {c, unique_id: 1}, name: {c, unique_id: 2}}`.
    /// let on_each_field = record()
    ///     .path(segment!("users"))
    ///     .field(
    ///         "email",
    ///         ciphertext().path(segment!("email")).bind(label(UniqueId(1u64))),
    ///     )
    ///     .field(
    ///         "name",
    ///         ciphertext().path(segment!("name")).bind(label(UniqueId(2u64))),
    ///     );
    /// # let _ = (on_the_record, on_each_field);
    /// ```
    label_keys: Vec<&'static str>,
}

/// One field of a record: its name, and the context of its ciphertext.
struct DeclaredField {
    /// The name of the field.
    name: &'static str,
    /// `None` for a field in the clear. Such a field has no ciphertext, and
    /// stores no copy of a label.
    context: Option<ContextPiece<'static>>,
}

impl DeclaredRecord {
    /// A record with no field and no label: the paths of a record.
    pub(crate) fn empty() -> Self {
        Self {
            fields: Vec::new(),
            label_keys: Vec::new(),
        }
    }

    /// This record with one more label, after the others. `key` is `None`
    /// for a partition or a bind that is not a label.
    pub(crate) fn with_label(mut self, key: Option<&'static str>) -> Self {
        self.label_keys.extend(key);
        self
    }

    /// This record with one more field, after the others. `context` is
    /// `None` for a field in the clear.
    pub(crate) fn with_field(
        mut self,
        name: &'static str,
        context: Option<ContextPiece<'static>>,
    ) -> Self {
        self.fields.push(DeclaredField { name, context });
        self
    }

    /// The name of each field, in the order of the declaration.
    pub(crate) fn field_names(&self) -> impl Iterator<Item = &'static str> + '_ {
        self.fields.iter().map(|field| field.name)
    }

    /// Refuse a record whose fields repeat a name, or that has two
    /// ciphertext fields of one context.
    ///
    /// The components of a record are the same for each field. So two
    /// fields have one context when the components that each field has are
    /// the same. A sealed value of one field would then open as the value
    /// of the other.
    ///
    /// # Errors
    ///
    /// - `duplicate_field` when two fields have one name. It names the
    ///   second field.
    /// - `shared_identity` when two ciphertext fields have one context. It
    ///   names the second field.
    pub(crate) fn check_fields(&self) -> Result<(), Error> {
        let earlier = |place: usize| self.fields[..place].iter();
        let named_twice = self
            .fields
            .iter()
            .enumerate()
            .find(|(place, field)| earlier(*place).any(|other| other.name == field.name));
        if let Some((_, field)) = named_twice {
            return Err(refusal::Error::bad_plan(Reason::DuplicateField)
                .in_field(field.name)
                .into_crate());
        }
        let one_context = self.fields.iter().enumerate().find(|(place, field)| {
            field.context.is_some() && earlier(*place).any(|other| other.context == field.context)
        });
        match one_context {
            Some((_, field)) => Err(refusal::Error::bad_plan(Reason::SharedIdentity)
                .in_field(field.name)
                .into_crate()),
            None => Ok(()),
        }
    }

    /// Refuse the stored record `stored` when two copies of one label of
    /// this record differ. The check reads the stored record, takes nothing
    /// out of it, and requests no key.
    ///
    /// A partition or a bind of a record is the partition or the bind of
    /// every field. So each ciphertext field stores a copy of each label of
    /// the record. A field that is a `sequence()` stores a copy in each
    /// element. A field in the clear stores none. A label that one field
    /// declares is not compared: see the field `label_keys`.
    ///
    /// The copies are compared as values, not as bytes. A copy whose bytes
    /// are not the value of a label is left out. The field that reads that
    /// copy refuses it with `not_label`.
    ///
    /// # Errors
    ///
    /// [`Error::ContextMismatch`] when two copies of one label have two
    /// values. The error has the first copy that differs from the first
    /// copy that is read as a value.
    ///
    /// The copies are read in the order of the declaration. A field in the
    /// clear, a field with no copy, and a copy that is not a value are
    /// skipped. So the copy that the others must equal is not always the
    /// copy of the first field.
    pub(crate) fn check_label_copies(&self, stored: &StackCipherText) -> Result<(), Error> {
        // A record with no label has no copies. Most records have none, so
        // the stored record is not read for them.
        if self.label_keys.is_empty() {
            return Ok(());
        }
        let copies = LabelCopies::read(stored, self.ciphertext_fields(), &self.label_keys);
        self.label_keys
            .iter()
            .try_for_each(|&key| copies.check_agree(key))
    }

    /// The name of each ciphertext field, in the order of the declaration.
    fn ciphertext_fields(&self) -> impl Iterator<Item = &'static str> + '_ {
        self.fields
            .iter()
            .filter(|field| field.context.is_some())
            .map(|field| field.name)
    }
}

/// The copies of the labels of a record that a stored record has. A copy
/// is a label node in the outputs of a ciphertext field, under the key of
/// a label of the record. The copies borrow the stored record.
struct LabelCopies<'e> {
    /// Each copy, in the order that it was read.
    copies: Vec<LabelCopy<'e>>,
}

/// One copy of a label of a record, in a stored record.
struct LabelCopy<'e> {
    /// The key of the label, such as `tenant_id`.
    key: &'static str,
    /// The frame of the value of the label, as the stored record has it.
    frame: &'e PassthroughFrame,
}

impl<'e> LabelCopies<'e> {
    /// The copies of each of `keys` in the fields `names` of `stored`. The
    /// fields are read in the order of `names`.
    fn read(
        stored: &'e StackCipherText,
        names: impl Iterator<Item = &'static str>,
        keys: &[&'static str],
    ) -> Self {
        let copies = names
            .flat_map(|name| FieldNodes::of(stored, name))
            .filter_map(|(node_key, node)| {
                let key = *keys.iter().find(|key| **key == node_key)?;
                match node {
                    CipherText::Label(frame) => Some(LabelCopy { key, frame }),
                    _ => None,
                }
            })
            .collect();
        Self { copies }
    }

    /// Refuse two copies of the label `key` that have two values. A copy
    /// whose bytes are not the value of a label is left out.
    ///
    /// # Errors
    ///
    /// [`Error::ContextMismatch`]. The error has the first copy that
    /// differs from the first copy that is read as a value.
    fn check_agree(&self, key: &'static str) -> Result<(), Error> {
        let mut values = self
            .copies
            .iter()
            .filter(|copy| copy.key == key)
            .filter_map(|copy| value_in(copy.frame));
        let Some(first) = values.next() else {
            return Ok(());
        };
        match values.find(|value| *value != first) {
            Some(other) => Err(Error::context_mismatch(&named::pair(key, other))),
            None => Ok(()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::context::frame_of;
    use crate::{Descriptor, IntoContext};

    /// A record with the label `tenant_id` and the ciphertext fields
    /// `email`, `name`, and `phone`, in that order. `notes` is in the clear.
    fn declared() -> DeclaredRecord {
        DeclaredRecord::empty()
            .with_label(Some("tenant_id"))
            .with_field("email", Some(1_u64.into_context()))
            .with_field("notes", None)
            .with_field("name", Some(2_u64.into_context()))
            .with_field("phone", Some(3_u64.into_context()))
    }

    /// A copy of the label: a label node with the frame of `value`.
    fn copy(value: u64) -> StackCipherText {
        let frame = frame_of(&value.into_context()).expect("an integer has a frame");
        CipherText::Label(frame)
    }

    /// The outputs of one field: each node under its key, in order.
    fn outputs<const N: usize>(nodes: [(&str, StackCipherText); N]) -> StackCipherText {
        let nodes = nodes.into_iter().map(|(key, node)| (key.to_owned(), node));
        CipherText::Map(nodes.collect())
    }

    /// The error that names the copy `value` of `tenant_id`.
    fn differs(value: u64) -> Error {
        Error::ContextMismatch {
            stored: Descriptor::from_piece(&named::pair("tenant_id", value.into_context())),
        }
    }

    /// The descriptor of an error that the copies of a label differ.
    fn stored(result: Result<(), Error>) -> Option<Descriptor> {
        match result {
            Err(Error::ContextMismatch { stored }) => Some(stored),
            _ => None,
        }
    }

    #[test]
    fn names_the_first_copy_that_differs_from_the_first() {
        let record = outputs([
            ("email", outputs([("tenant_id", copy(7))])),
            ("name", outputs([("tenant_id", copy(7))])),
            ("phone", outputs([("tenant_id", copy(8))])),
        ]);

        assert_eq!(
            stored(declared().check_label_copies(&record)),
            stored(Err(differs(8))),
            "the copy of `phone` should be the one that differs"
        );
    }

    #[test]
    fn reads_no_copy_under_a_key_that_is_not_a_label_of_the_record() {
        let record = outputs([
            (
                "email",
                outputs([("tenant_id", copy(7)), ("unique_id", copy(1))]),
            ),
            (
                "name",
                outputs([("tenant_id", copy(7)), ("unique_id", copy(2))]),
            ),
        ]);

        assert!(
            declared().check_label_copies(&record).is_ok(),
            "a label of a field's own should not be compared"
        );
    }

    #[test]
    fn reads_no_node_that_is_not_a_label_node() {
        let not_a_label = match copy(8) {
            CipherText::Label(frame) => CipherText::Passthrough(frame),
            other => other,
        };
        let record = outputs([
            ("email", outputs([("tenant_id", copy(7))])),
            ("name", outputs([("tenant_id", not_a_label)])),
        ]);

        assert!(
            declared().check_label_copies(&record).is_ok(),
            "only a label node should be a copy"
        );
    }

    #[test]
    fn reads_no_copy_in_a_field_in_the_clear() {
        let record = outputs([
            ("email", outputs([("tenant_id", copy(7))])),
            ("notes", outputs([("tenant_id", copy(8))])),
        ]);

        assert!(
            declared().check_label_copies(&record).is_ok(),
            "a field in the clear should store no copy"
        );
    }

    #[test]
    fn skips_a_copy_that_is_not_the_value_of_a_label() {
        let record = outputs([
            (
                "email",
                outputs([("tenant_id", CipherText::Label(PassthroughFrame(vec![0xff])))]),
            ),
            ("name", outputs([("tenant_id", copy(7))])),
            ("phone", outputs([("tenant_id", copy(8))])),
        ]);

        assert_eq!(
            stored(declared().check_label_copies(&record)),
            stored(Err(differs(8))),
            "the first copy that is a value should be the one that the others equal"
        );
    }

    #[test]
    fn compares_the_copies_of_each_entry_of_a_field_that_is_twice_in_the_record() {
        let record = outputs([
            ("email", outputs([("tenant_id", copy(7))])),
            ("email", outputs([("tenant_id", copy(8))])),
        ]);

        assert_eq!(
            stored(declared().check_label_copies(&record)),
            stored(Err(differs(8))),
            "the copies should be compared before the repeated field is refused"
        );
    }

    #[test]
    fn has_no_copies_to_compare_without_a_label() {
        let record = outputs([
            ("email", outputs([("tenant_id", copy(7))])),
            ("name", outputs([("tenant_id", copy(8))])),
        ]);
        let declared = DeclaredRecord::empty()
            .with_label(None)
            .with_field("email", Some(1_u64.into_context()))
            .with_field("name", Some(2_u64.into_context()));

        assert!(
            declared.check_label_copies(&record).is_ok(),
            "a partition that is not a label should not be compared"
        );
    }
}
