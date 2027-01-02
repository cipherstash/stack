//! What a record declares, read from the declaration before a value is
//! walked or a stored record is opened: [`DeclaredRecord`]. Its checks
//! refuse a record before any key is requested.

use std::collections::{HashMap, HashSet};

use crate::context::{named, value_in};
use crate::encrypt::outputs::FieldNodes;
use crate::error::refusal::{self, Reason};
use crate::{CipherText, Context, ContextPiece, Error, PassthroughFrame, StackCipherText};

/// The most fields that a record can have for
/// [`DeclaredRecord::check_fields`] to compare each pair of them.
///
/// The check runs for each row of a sequence, and most records have few
/// fields. Comparing pairs is faster for them, and a hash of each field is
/// faster for a record with many. Both were timed in a release build. With 80
/// fields, pairs took no longer than hashes. With 100 fields, they took
/// longer.
const MOST_FIELDS_BY_PAIRS: usize = 80;

/// What a record declares: each field, and the keys of the labels of the
/// record. [`RecordFields::declared`](super::with_field::RecordFields::declared)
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
    name: String,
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
    pub(crate) fn with_field(mut self, name: &str, context: Option<ContextPiece<'static>>) -> Self {
        self.fields.push(DeclaredField {
            name: name.to_owned(),
            context,
        });
        self
    }

    /// The name of each field, in the order of the declaration.
    pub(crate) fn field_names(&self) -> impl Iterator<Item = &str> + '_ {
        self.fields.iter().map(|field| field.name.as_str())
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
    pub(crate) fn check_fields(&self) -> Result<(), refusal::Error> {
        let repeat = match self.is_small() {
            true => self.repeat_by_pairs(),
            false => self.repeat_by_hash(),
        };
        match repeat {
            Some((reason, name)) => Err(refusal::Error::bad_plan(reason).in_field(name)),
            None => Ok(()),
        }
    }

    /// Whether this record has so few fields that comparing each pair costs
    /// less than a hash of each field.
    fn is_small(&self) -> bool {
        self.fields.len() <= MOST_FIELDS_BY_PAIRS
    }

    /// The refusal that [`check_fields`](Self::check_fields) gives, and the
    /// name of the field. Each field is compared with each earlier one, with
    /// no allocation.
    fn repeat_by_pairs(&self) -> Option<(Reason, &str)> {
        let earlier = |place: usize| self.fields[..place].iter();
        let named_twice = self
            .fields
            .iter()
            .enumerate()
            .find(|(place, field)| earlier(*place).any(|other| other.name == field.name));
        if let Some((_, field)) = named_twice {
            return Some((Reason::DuplicateField, &field.name));
        }
        self.fields
            .iter()
            .enumerate()
            .find(|(place, field)| {
                field.context.is_some()
                    && earlier(*place).any(|other| other.context == field.context)
            })
            .map(|(_, field)| (Reason::SharedIdentity, field.name.as_str()))
    }

    /// The same answer as [`repeat_by_pairs`](Self::repeat_by_pairs). Each
    /// name and each context is looked up by its hash.
    fn repeat_by_hash(&self) -> Option<(Reason, &str)> {
        let mut names = HashSet::new();
        let named_twice = self
            .fields
            .iter()
            .find(|field| !names.insert(field.name.as_str()));
        if let Some(field) = named_twice {
            return Some((Reason::DuplicateField, &field.name));
        }
        let mut contexts = EarlierContexts::default();
        self.fields
            .iter()
            .find(|field| {
                field
                    .context
                    .as_ref()
                    .is_some_and(|context| contexts.has_or_takes(context))
            })
            .map(|field| (Reason::SharedIdentity, field.name.as_str()))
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
    fn ciphertext_fields(&self) -> impl Iterator<Item = &str> + '_ {
        self.fields
            .iter()
            .filter(|field| field.context.is_some())
            .map(|field| field.name.as_str())
    }
}

/// The contexts of the fields that were read, each under its encoded bytes.
///
/// A [`ContextPiece`] has no hash, so its encoded bytes are the key. Two
/// equal contexts have the same bytes. So a context is compared only with
/// the contexts under its own bytes, not with each earlier one.
#[derive(Default)]
struct EarlierContexts<'f>(HashMap<Context<'static>, Vec<&'f ContextPiece<'static>>>);

impl<'f> EarlierContexts<'f> {
    /// Whether an earlier field has `context`. If none has, `context` is
    /// added.
    fn has_or_takes(&mut self, context: &'f ContextPiece<'static>) -> bool {
        let same_bytes = self.0.entry(context.clone().encode()).or_default();
        let found = same_bytes.contains(&context);
        if !found {
            same_bytes.push(context);
        }
        found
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
        names: impl Iterator<Item = &'e str>,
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
    use proptest::prelude::*;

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
    fn refuses_two_fields_of_one_name_that_the_program_made() {
        let names = ["email", "id", "email"].map(str::to_owned);
        let declared = names
            .iter()
            .fold(DeclaredRecord::empty(), |declared, name| {
                declared.with_field(name, None)
            });

        let refused = declared
            .check_fields()
            .err()
            .map(|refused| (refused.reason(), refused.field().map(str::to_owned)));

        assert_eq!(
            refused,
            Some((Some(Reason::DuplicateField), Some(String::from("email")))),
            "the second field of the name should be refused"
        );
    }

    #[test]
    fn names_the_first_field_that_has_the_context_of_an_earlier_one() {
        let declared = [
            ("email", Some(1_u64)),
            ("notes", None),
            ("name", Some(2)),
            ("id", None),
            ("phone", Some(2)),
            ("backup", Some(1)),
        ]
        .into_iter()
        .fold(DeclaredRecord::empty(), |declared, (name, context)| {
            declared.with_field(name, context.map(IntoContext::into_context))
        });

        let refused = declared
            .check_fields()
            .err()
            .map(|refused| (refused.reason(), refused.field().map(str::to_owned)));

        assert_eq!(
            refused,
            Some((Some(Reason::SharedIdentity), Some(String::from("phone")))),
            "the first repeat in the order of the declaration should be named"
        );
    }

    /// `count` ciphertext fields, each with a name and a context of its own.
    fn fields(count: usize) -> DeclaredRecord {
        (0..count).fold(DeclaredRecord::empty(), |declared, place| {
            let context = (place as u64).into_context();
            declared.with_field(&format!("field_{place}"), Some(context))
        })
    }

    /// Checks that a record with `count` fields is taken, and that a repeat
    /// in its last field is refused.
    fn assert_finds_a_repeat_in_the_last_of(count: usize) {
        let refused = |declared: DeclaredRecord| {
            declared
                .check_fields()
                .err()
                .map(|refused| (refused.reason(), refused.field().map(str::to_owned)))
        };
        let before = || fields(count - 1);

        assert_eq!(
            refused(fields(count)),
            None,
            "{count} fields with no repeat should be taken"
        );
        assert_eq!(
            refused(before().with_field("field_1", None)),
            Some((Some(Reason::DuplicateField), Some("field_1".to_owned()))),
            "the repeated name among {count} fields should be refused"
        );
        assert_eq!(
            refused(before().with_field("backup", Some(1_u64.into_context()))),
            Some((Some(Reason::SharedIdentity), Some("backup".to_owned()))),
            "the repeated context among {count} fields should be refused"
        );
    }

    #[test]
    fn compares_pairs_up_to_the_most_fields() {
        assert!(
            fields(MOST_FIELDS_BY_PAIRS).is_small(),
            "the most fields should be compared by pairs"
        );
        assert_finds_a_repeat_in_the_last_of(MOST_FIELDS_BY_PAIRS);
    }

    #[test]
    fn looks_up_hashes_above_the_most_fields() {
        assert!(
            !fields(MOST_FIELDS_BY_PAIRS + 1).is_small(),
            "one more field should be looked up by its hash"
        );
        assert_finds_a_repeat_in_the_last_of(MOST_FIELDS_BY_PAIRS + 1);
    }

    /// The context of a field, from a few that often repeat. `None` is a
    /// field in the clear. The `Encoded` one has the same bytes as the first
    /// one. The two are not equal.
    fn context() -> impl Strategy<Value = Option<ContextPiece<'static>>> {
        let encoded =
            ContextPiece::Encoded(1_u64.into_context().encode().as_bytes().to_vec().into());
        proptest::sample::select(vec![
            Some(1_u64.into_context()),
            Some(2_u64.into_context()),
            Some(1_u32.into_context()),
            Some("email".into_context()),
            Some(("email", 1_u64).into_context()),
            Some(encoded),
            None,
        ])
    }

    proptest! {
        /// Take any fields, with names and contexts that can repeat. The
        /// comparison of pairs and the lookup by hash give the same reason
        /// and the same field.
        #[test]
        fn pairs_and_hashes_give_the_same_answer(
            fields in proptest::collection::vec((0..12_u8, context()), 0..10),
        ) {
            let declared = fields
                .into_iter()
                .enumerate()
                .fold(DeclaredRecord::empty(), |declared, (place, (name, context))| {
                    // Half of the names are the field's own. So some lists
                    // repeat a context and no name.
                    let name = match name {
                        0..6 => format!("shared_{name}"),
                        _ => format!("own_{place}"),
                    };
                    declared.with_field(&name, context)
                });

            prop_assert_eq!(declared.repeat_by_pairs(), declared.repeat_by_hash());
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
