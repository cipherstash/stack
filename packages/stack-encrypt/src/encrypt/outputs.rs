//! The outputs of one value, in a stack ciphertext.
//!
//! A `ciphertext()`, a `passthrough()`, and an index each encrypt one
//! value into a map: each node under its output key. Each of them writes
//! one output. On decryption, a `ciphertext()` and a `passthrough()` each
//! split the output that they open from the map. An output that neither
//! opens is dropped, such as a term.
//!
//! The keys are the ones that a record described as data uses: `c` for the
//! ciphertext, `passthrough` for a value in the clear, and the key of an
//! index for its term, such as `eq`. The refusals are
//! the ones that such a record reports too.
//!
//! A record takes the outputs of each field out of a stored record. It
//! reads the stored record as a [`StoredRecord`] first, and takes the
//! fields out only once the copies of its labels agree: a
//! [`CheckedRecord`].
//!
//! Each of them takes the stored value by value, and splits it. Nothing
//! is taken out of a value that the caller still holds.

use crate::encrypt::record::DeclaredRecord;
use crate::error::refusal::{self, Reason};
use crate::{CipherText, Error, PassthroughFrame, StackCipherText};

/// The key of a value's ciphertext.
pub(crate) const CIPHERTEXT: &str = "c";
/// The key of a value that is kept in the clear.
pub(crate) const PASSTHROUGH: &str = "passthrough";

/// The entries of a map of outputs, or of a stored record: each node
/// under its key, in order.
type Entries = Vec<(String, StackCipherText)>;

/// One output: the sealed value, under `c`.
pub(crate) fn ciphertext(sealed: StackCipherText) -> StackCipherText {
    one(CIPHERTEXT, sealed)
}

/// One output: a value in the clear, under `passthrough`.
pub(crate) fn passthrough(frame: PassthroughFrame) -> StackCipherText {
    one(PASSTHROUGH, CipherText::Passthrough(frame))
}

/// One output: a term, under `output_key`, the output key of its index
/// ([`IndexSpec::output_key`](crate::target::IndexSpec::output_key)).
pub(crate) fn term(output_key: &str, bytes: Vec<u8>) -> StackCipherText {
    one(output_key, term_node(bytes))
}

/// One output: the terms of the two bounds of a range, under
/// `output_key`, the output key of their index. The node is a sequence of
/// two terms: the term of the low bound, then the term of the high bound. A
/// query of `op::Between` writes it.
pub(crate) fn range(output_key: &str, low: Vec<u8>, high: Vec<u8>) -> StackCipherText {
    one(
        output_key,
        CipherText::Sequence(vec![term_node(low), term_node(high)]),
    )
}

/// No output: an empty map. A null has no order term, so an order index
/// writes this for a null. Joined to the outputs of a ciphertext, it adds
/// nothing.
pub(crate) fn nothing() -> StackCipherText {
    CipherText::Map(Vec::new())
}

/// A term node: the bytes of one term.
fn term_node(bytes: Vec<u8>) -> StackCipherText {
    CipherText::Term(crate::Term::new(bytes))
}

/// The bytes of the term under `key` in `outputs`, a map of outputs. `None`
/// when the map has no term under `key`, or `outputs` is not a map.
pub(crate) fn term_bytes<'o>(outputs: &'o StackCipherText, key: &str) -> Option<&'o [u8]> {
    match outputs {
        CipherText::Map(nodes) => nodes.iter().find_map(|(name, node)| match node {
            CipherText::Term(term) if name == key => Some(term.as_bytes()),
            _ => None,
        }),
        _ => None,
    }
}

/// `outputs` with one more node for each label: the frame of its value,
/// under its key.
///
/// `outputs` is a map of the outputs of one `ciphertext()`. A
/// `ciphertext()` returns a map, so another value is returned as it is.
pub(crate) fn with_labels(
    outputs: StackCipherText,
    labels: Vec<(&'static str, PassthroughFrame)>,
) -> StackCipherText {
    match outputs {
        CipherText::Map(mut nodes) => {
            nodes.extend(label_nodes(labels));
            CipherText::Map(nodes)
        }
        other => other,
    }
}

/// One node for each label, then `outputs`: the frame of the value of each
/// label, under its key. A query writes the labels of its context before
/// its term.
///
/// `outputs` is a map of the outputs of one query. A query returns a map,
/// so another value is returned as it is.
pub(crate) fn after_labels(
    labels: Vec<(&'static str, PassthroughFrame)>,
    outputs: StackCipherText,
) -> StackCipherText {
    match outputs {
        CipherText::Map(nodes) => CipherText::Map(label_nodes(labels).chain(nodes).collect()),
        other => other,
    }
}

/// The node of each label: the frame of its value, under its key.
fn label_nodes(
    labels: Vec<(&'static str, PassthroughFrame)>,
) -> impl Iterator<Item = (String, StackCipherText)> {
    labels
        .into_iter()
        .map(|(key, frame)| (key.to_owned(), CipherText::Label(frame)))
}

/// A map of one output: `node`, under `output_key`.
fn one(output_key: &str, node: StackCipherText) -> StackCipherText {
    CipherText::Map(vec![(output_key.to_owned(), node)])
}

/// The outputs of `first`, then the outputs of `second`, as one map.
///
/// # Errors
///
/// An internal error when either side is not a map. A ciphertext and an
/// index each return a map, so that is a bug in this crate.
pub(crate) fn join(
    first: StackCipherText,
    second: StackCipherText,
) -> Result<StackCipherText, Error> {
    match (first, second) {
        (CipherText::Map(mut outputs), CipherText::Map(more)) => {
            outputs.extend(more);
            Ok(CipherText::Map(outputs))
        }
        _ => Err(refusal::Error::Internal.into()),
    }
}

/// The sealed value of `encrypted`, the one node under `c`, and the
/// other outputs: the copies of the labels that it was sealed with.
///
/// # Errors
///
/// - `outputs_not_map` when `encrypted` is not a map;
/// - `no_ciphertext_node` when no node is under `c`;
/// - `repeated_key` when more than one node is.
pub(crate) fn split_ciphertext(
    encrypted: StackCipherText,
) -> Result<(StackCipherText, StoredLabels), Error> {
    split_node(encrypted, CIPHERTEXT, Reason::NoCiphertextNode)
        .map(|(sealed, others)| (sealed, StoredLabels(others)))
        .map_err(refused)
}

/// The bytes of the term under `key` of `encrypted`, and the other
/// outputs: the copies of the labels. The bytes are `None` when no node is
/// under `key`. A JSON tree writes the stored tree as a term under `json`,
/// and writes none for an absent value.
///
/// A JSON tree writes only labels for an absent value. So another node
/// there is from another declaration, such as `ciphertext()`.
///
/// # Errors
///
/// - `outputs_not_map` when `encrypted` is not a map;
/// - `repeated_key` when more than one node is under `key`;
/// - `not_json_document` when the node under `key` is not a term;
/// - `not_json_document` when no node is under `key`, if a node that is not
///   a label is there.
pub(crate) fn split_term(
    encrypted: StackCipherText,
    key: &str,
) -> Result<(Option<Vec<u8>>, StoredLabels), Error> {
    let CipherText::Map(entries) = encrypted else {
        return Err(refused(Reason::OutputsNotMap));
    };
    match split_entry(entries, key).map_err(refused)? {
        (None, others)
            if others
                .iter()
                .all(|(_, node)| matches!(node, CipherText::Label(_))) =>
        {
            Ok((None, StoredLabels(others)))
        }
        (None, _) => Err(refused(Reason::NotJsonDocument)),
        (Some(CipherText::Term(term)), others) => {
            Ok((Some(term.into_bytes()), StoredLabels(others)))
        }
        (Some(_), _) => Err(refused(Reason::NotJsonDocument)),
    }
}

/// The value in the clear of `encrypted`: the frame of the one node under
/// `passthrough`. The other outputs are dropped.
///
/// # Errors
///
/// - `outputs_not_map` when `encrypted` is not a map;
/// - `no_passthrough_node` when no node is under `passthrough`;
/// - `repeated_key` when more than one node is;
/// - `not_passthrough` when the node is not a value in the clear.
pub(crate) fn into_passthrough(encrypted: StackCipherText) -> Result<PassthroughFrame, Error> {
    match split_node(encrypted, PASSTHROUGH, Reason::NoPassthroughNode).map_err(refused)? {
        (CipherText::Passthrough(frame), _) => Ok(frame),
        _ => Err(refused(Reason::NotPassthrough)),
    }
}

/// The frame under `passthrough` in `encrypted`, read in place. A record
/// reads a partition or a bind from a stored passthrough field with it.
///
/// # Errors
///
/// The reason of the refusal, as for [`into_passthrough`].
pub(crate) fn passthrough_in(encrypted: &StackCipherText) -> Result<&PassthroughFrame, Reason> {
    let CipherText::Map(entries) = encrypted else {
        return Err(Reason::OutputsNotMap);
    };
    let mut under_key = entries
        .iter()
        .filter(|(key, _)| key == PASSTHROUGH)
        .map(|(_, node)| node);
    match (under_key.next(), under_key.next()) {
        (None, _) => Err(Reason::NoPassthroughNode),
        (Some(_), Some(_)) => Err(Reason::RepeatedKey),
        (Some(CipherText::Passthrough(frame)), None) => Ok(frame),
        (Some(_), None) => Err(Reason::NotPassthrough),
    }
}

/// The elements of an encrypted sequence, in order.
///
/// # Errors
///
/// `not_an_array` when the encrypted value is not a sequence.
pub(crate) fn into_elements(encrypted: StackCipherText) -> Result<Vec<StackCipherText>, Error> {
    match encrypted {
        CipherText::Sequence(elements) => Ok(elements),
        _ => Err(refused(Reason::NotAnArray)),
    }
}

/// The outputs of a ciphertext other than its sealed value: the copies of
/// the labels that it was sealed with, each under its key.
///
/// [`split_ciphertext`] makes it.
pub(crate) struct StoredLabels(Entries);

impl StoredLabels {
    /// The frame of the one label under `key`.
    ///
    /// It is read by reference, because a ciphertext reads each of its
    /// labels from the same outputs, one after another.
    ///
    /// # Errors
    ///
    /// The reason of the refusal:
    ///
    /// - `no_label_node` when no node is under `key`;
    /// - `repeated_key` when more than one node is;
    /// - `not_label` when the node is not a label.
    pub(crate) fn frame(&self, key: &str) -> Result<&PassthroughFrame, Reason> {
        let mut under_key = self
            .0
            .iter()
            .filter(|(name, _)| name == key)
            .map(|(_, node)| node);
        match (under_key.next(), under_key.next()) {
            (None, _) => Err(Reason::NoLabelNode),
            (Some(_), Some(_)) => Err(Reason::RepeatedKey),
            (Some(CipherText::Label(frame)), None) => Ok(frame),
            (Some(_), None) => Err(Reason::NotLabel),
        }
    }
}

#[cfg(test)]
impl From<Entries> for StoredLabels {
    fn from(entries: Entries) -> Self {
        Self(entries)
    }
}

/// Each node in the outputs of one field of a stored record, with its
/// key. The nodes are borrowed, so the record is not changed.
///
/// The outputs of a ciphertext field are a map. A field that is a
/// `sequence()` has a map in each element. A sequence of sequences is read
/// to its last level. A map in the outputs is one node: the nodes in it
/// are not read. The nodes come in the order of the stored record.
pub(crate) struct FieldNodes<'e> {
    /// The outputs that are still to be read. The next one is the last.
    pending: Vec<&'e StackCipherText>,
    /// The rest of the map that is being read.
    nodes: std::slice::Iter<'e, (String, StackCipherText)>,
}

impl<'e> FieldNodes<'e> {
    /// The nodes of the field `name` of `stored`.
    ///
    /// A stored value that is not a map, or that lacks the field, has no
    /// nodes. A record does not open a field that it lacks.
    /// [`CheckedRecord::into_fields`] refuses a value that is not a map.
    ///
    /// A stored record with the field twice has the nodes of each entry, in
    /// order. [`CheckedRecord::into_fields`] refuses that record later,
    /// with `repeated_key`. The copies of the labels are compared first. So
    /// when two of them differ, the record is refused with
    /// [`Error::ContextMismatch`] instead.
    pub(crate) fn of(stored: &'e StackCipherText, name: &str) -> Self {
        let pending = match stored {
            CipherText::Map(fields) => fields
                .iter()
                .rev()
                .filter(|(field, _)| field == name)
                .map(|(_, outputs)| outputs)
                .collect(),
            _ => Vec::new(),
        };
        Self {
            pending,
            nodes: [].iter(),
        }
    }
}

impl<'e> Iterator for FieldNodes<'e> {
    type Item = (&'e str, &'e StackCipherText);

    fn next(&mut self) -> Option<Self::Item> {
        loop {
            if let Some((key, node)) = self.nodes.next() {
                return Some((key, node));
            }
            match self.pending.pop()? {
                CipherText::Map(nodes) => self.nodes = nodes.iter(),
                CipherText::Sequence(elements) => self.pending.extend(elements.iter().rev()),
                _ => {}
            }
        }
    }
}

/// A stored record, before the copies of the labels of the record are
/// compared. No field can be taken out of it.
pub(crate) struct StoredRecord(StackCipherText);

/// A stored record whose copies of each label of the record agree.
///
/// Only [`StoredRecord::check_label_copies`] makes one. The fields of a
/// record come out of this type, and out of no other. So no field is
/// opened before the copies are compared.
pub(crate) struct CheckedRecord(StackCipherText);

/// The outputs of each field of a record, in the order of the declaration.
/// A field that the stored record lacks has `None`.
///
/// It is `pub` because a method of the public trait `RecordDecryptFold`
/// takes it. The module `outputs` is visible only in this crate. So code
/// outside this crate cannot name `StoredFields`.
pub struct StoredFields(Vec<Option<StackCipherText>>);

impl StoredRecord {
    /// `stored`, as a record reads it.
    pub(crate) fn new(stored: StackCipherText) -> Self {
        Self(stored)
    }

    /// This stored record, once the copies of each label of `declared`
    /// agree.
    ///
    /// # Errors
    ///
    /// [`Error::ContextMismatch`] when two copies of one label have two
    /// values. See [`DeclaredRecord::check_label_copies`].
    pub(crate) fn check_label_copies(
        self,
        declared: &DeclaredRecord,
    ) -> Result<CheckedRecord, Error> {
        declared
            .check_label_copies(&self.0)
            .map(|()| CheckedRecord(self.0))
    }
}

impl CheckedRecord {
    /// The outputs of each field of `declared`, taken out of this record.
    /// An entry that no field of `declared` names is dropped.
    ///
    /// # Errors
    ///
    /// - `not_an_object` when the stored value is not a map.
    /// - `repeated_key` when the map has the name of a field twice.
    pub(crate) fn into_fields(self, declared: &DeclaredRecord) -> Result<StoredFields, Error> {
        let CipherText::Map(entries) = self.0 else {
            return Err(refused(Reason::NotAnObject));
        };
        declared
            .field_names()
            .try_fold((Vec::new(), entries), |(mut fields, entries), name| {
                let (outputs, others) = split_entry(entries, name)?;
                fields.push(outputs);
                Ok((fields, others))
            })
            .map(|(fields, _)| StoredFields(fields))
            .map_err(refused)
    }
}

impl StoredFields {
    /// The outputs of each field but the last, and the outputs of the last
    /// field. A record with no field gives `None` for the last.
    pub(crate) fn split_last(mut self) -> (Self, Option<StackCipherText>) {
        let last = self.0.pop().flatten();
        (self, last)
    }
}

/// The one node under `key` of the map `encrypted`, and the other entries
/// of the map. `missing` is the refusal when no node is under `key`.
fn split_node(
    encrypted: StackCipherText,
    key: &str,
    missing: Reason,
) -> Result<(StackCipherText, Entries), Reason> {
    let CipherText::Map(entries) = encrypted else {
        return Err(Reason::OutputsNotMap);
    };
    match split_entry(entries, key)? {
        (Some(node), others) => Ok((node, others)),
        (None, _) => Err(missing),
    }
}

/// The one node under `key` in `entries`, or `None` when no entry has the
/// key, and the other entries, in order.
///
/// # Errors
///
/// `repeated_key` when two entries have the key.
fn split_entry(entries: Entries, key: &str) -> Result<(Option<StackCipherText>, Entries), Reason> {
    let (under_key, others): (Vec<_>, Vec<_>) =
        entries.into_iter().partition(|(name, _)| name == key);
    let mut under_key = under_key.into_iter().map(|(_, node)| node);
    match (under_key.next(), under_key.next()) {
        (node, None) => Ok((node, others)),
        (_, Some(_)) => Err(Reason::RepeatedKey),
    }
}

/// A refusal of the caller's encrypted value.
fn refused(reason: Reason) -> Error {
    refusal::Error::bad_record(reason).into()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A node that a test can tell from another: a value in the clear with
    /// the one byte `byte`.
    fn node(byte: u8) -> StackCipherText {
        CipherText::Passthrough(PassthroughFrame(vec![byte]))
    }

    /// The byte of a node that [`node`] made.
    fn byte(node: &StackCipherText) -> Option<u8> {
        match node {
            CipherText::Passthrough(frame) => frame.0.first().copied(),
            _ => None,
        }
    }

    /// A map of `entries`, in order.
    fn map<const N: usize>(entries: [(&str, StackCipherText); N]) -> StackCipherText {
        CipherText::Map(
            entries
                .into_iter()
                .map(|(key, node)| (key.to_owned(), node))
                .collect(),
        )
    }

    /// Each key of `encrypted` with the byte of its node, in order.
    fn entries(encrypted: &StackCipherText) -> Vec<(&str, Option<u8>)> {
        match encrypted {
            CipherText::Map(entries) => entries
                .iter()
                .map(|(key, node)| (key.as_str(), byte(node)))
                .collect(),
            other => panic!("expected a map of outputs, got: {other:?}"),
        }
    }

    /// The reason of a refusal of the caller's input.
    fn reason<T>(result: &Result<T, Error>) -> Option<Reason> {
        match result {
            Err(Error::Input(refusal)) => refusal.reason(),
            _ => None,
        }
    }

    /// Whether `result` is the internal error.
    fn is_internal<T>(result: &Result<T, Error>) -> bool {
        match result {
            Err(Error::Other(error)) => matches!(
                error.downcast_ref::<refusal::Error>(),
                Some(refusal::Error::Internal)
            ),
            _ => false,
        }
    }

    mod given_an_encrypted_record {
        use super::*;

        /// A declaration of the fields `names`, in the clear, with no label.
        fn declared(names: &[&'static str]) -> DeclaredRecord {
            names
                .iter()
                .fold(DeclaredRecord::empty(), |declared, name| {
                    declared.with_field(name, None)
                })
        }

        /// The byte of the outputs of each field of `names`, taken out of
        /// `record`.
        fn fields_of(
            record: StackCipherText,
            names: &[&'static str],
        ) -> Result<Vec<Option<u8>>, Error> {
            let declared = declared(names);
            StoredRecord::new(record)
                .check_label_copies(&declared)?
                .into_fields(&declared)
                .map(|fields| {
                    fields
                        .0
                        .iter()
                        .map(|outputs| outputs.as_ref().and_then(byte))
                        .collect()
                })
        }

        #[test]
        fn takes_the_outputs_of_each_field_in_the_order_of_the_declaration() {
            let record = map([("email", node(1)), ("id", node(2))]);

            assert_eq!(
                fields_of(record, &["id", "email"]).ok(),
                Some(vec![Some(2), Some(1)]),
                "each field should have the node under its name"
            );
        }

        #[test]
        fn has_no_outputs_for_a_field_that_the_record_lacks() {
            let record = map([("email", node(1))]);

            assert_eq!(
                fields_of(record, &["email", "id"]).ok(),
                Some(vec![Some(1), None]),
                "a field that the record lacks should have no outputs, and not be an error"
            );
        }

        #[test]
        fn drops_an_entry_that_no_field_names() {
            let record = map([("other", node(9)), ("other", node(8)), ("id", node(2))]);

            assert_eq!(
                fields_of(record, &["id"]).ok(),
                Some(vec![Some(2)]),
                "an entry that no field names should be dropped, even when it is repeated"
            );
        }

        #[test]
        fn refuses_a_record_with_a_field_twice() {
            let record = map([("id", node(1)), ("id", node(2))]);

            assert_eq!(
                reason(&fields_of(record, &["id"])),
                Some(Reason::RepeatedKey),
                "a field that is in the record twice should be refused"
            );
        }

        #[test]
        fn refuses_a_value_that_is_not_a_map() {
            assert_eq!(
                reason(&fields_of(node(1), &["id"])),
                Some(Reason::NotAnObject),
                "an encrypted value that is not a map should be refused"
            );
        }
    }

    mod given_the_outputs_of_the_fields_of_a_record {
        use super::*;

        #[test]
        fn splits_off_the_outputs_of_the_last_field() {
            let fields = StoredFields(vec![Some(node(1)), None, Some(node(3))]);

            let (before, last) = fields.split_last();

            assert_eq!(
                last.as_ref().and_then(byte),
                Some(3),
                "the last field should be split off"
            );
            assert_eq!(
                before
                    .0
                    .iter()
                    .map(|outputs| outputs.as_ref().and_then(byte))
                    .collect::<Vec<_>>(),
                [Some(1), None],
                "the other fields should stay, in order"
            );
        }

        #[test]
        fn has_no_outputs_for_the_last_field_of_none() {
            let (_, last) = StoredFields(Vec::new()).split_last();

            assert!(
                last.is_none(),
                "a record with no field should have no last field"
            );
        }
    }

    mod given_an_encrypted_sequence {
        use super::*;

        #[test]
        fn gives_the_elements_in_order() {
            let encrypted = CipherText::Sequence(vec![node(1), node(2)]);

            let elements = into_elements(encrypted).expect("a sequence has elements");

            assert_eq!(
                elements.iter().map(byte).collect::<Vec<_>>(),
                [Some(1), Some(2)],
                "the elements should come in the order of the sequence"
            );
        }

        #[test]
        fn gives_no_element_for_a_sequence_with_none() {
            let elements = into_elements(CipherText::Sequence(Vec::new()))
                .expect("an empty sequence is a sequence");

            assert!(elements.is_empty(), "an empty sequence has no element");
        }

        #[test]
        fn refuses_a_value_that_is_not_a_sequence() {
            let elements = into_elements(map([("c", node(1))])).map(|_| ());

            assert_eq!(
                reason(&elements),
                Some(Reason::NotAnArray),
                "a map should be refused as not an array, got: {elements:?}"
            );
        }
    }

    mod given_one_output {
        use super::*;

        #[test]
        fn puts_a_sealed_value_under_c() {
            let output = ciphertext(node(1));

            assert_eq!(
                entries(&output),
                [("c", Some(1))],
                "the sealed value should be the one node, under `c`"
            );
        }

        #[test]
        fn puts_a_value_in_the_clear_under_passthrough() {
            let output = passthrough(PassthroughFrame(vec![2]));

            assert_eq!(
                entries(&output),
                [("passthrough", Some(2))],
                "the frame should be the one node, under `passthrough`"
            );
        }
    }

    mod given_the_outputs_of_two_sides {
        use super::*;

        #[test]
        fn joins_the_first_outputs_then_the_second() {
            let first = map([("c", node(1)), ("a", node(2))]);
            let second = map([("passthrough", node(3))]);

            let joined = join(first, second).expect("two maps should join");

            assert_eq!(
                entries(&joined),
                [("c", Some(1)), ("a", Some(2)), ("passthrough", Some(3))],
                "the outputs should be in the order of the two sides"
            );
        }

        #[test]
        fn keeps_a_key_that_both_sides_have() {
            let joined = join(map([("c", node(1))]), map([("c", node(2))]));

            assert_eq!(
                entries(&joined.expect("two maps should join")),
                [("c", Some(1)), ("c", Some(2))],
                "joining should drop no output"
            );
        }

        #[test]
        fn is_an_internal_error_when_the_first_side_is_not_a_map() {
            let joined = join(node(1), map([])).map(|_| ());

            assert!(
                is_internal(&joined),
                "expected the internal error, got: {joined:?}"
            );
        }

        #[test]
        fn is_an_internal_error_when_the_second_side_is_not_a_map() {
            let joined = join(map([]), node(1)).map(|_| ());

            assert!(
                is_internal(&joined),
                "expected the internal error, got: {joined:?}"
            );
        }
    }

    mod given_a_map_with_a_ciphertext {
        use super::*;

        #[test]
        fn splits_off_the_node_under_c() {
            let encrypted = map([("passthrough", node(1)), ("c", node(2))]);

            let (sealed, _) = split_ciphertext(encrypted).expect("the node should be split off");

            assert_eq!(
                byte(&sealed),
                Some(2),
                "the node under `c` should be the sealed value"
            );
        }

        #[test]
        fn keeps_the_other_outputs_as_its_labels() {
            let encrypted = map([("a", node(1)), ("c", node(2)), ("b", node(3))]);

            let (_, labels) = split_ciphertext(encrypted).expect("the node should be split off");

            assert_eq!(
                labels
                    .0
                    .iter()
                    .map(|(key, node)| (key.as_str(), byte(node)))
                    .collect::<Vec<_>>(),
                [("a", Some(1)), ("b", Some(3))],
                "every output but the one under `c` should be kept, in order"
            );
        }
    }

    mod given_no_ciphertext {
        use super::*;

        #[test]
        fn refuses_a_value_that_is_not_a_map() {
            let split = split_ciphertext(node(1)).map(|_| ());

            assert_eq!(
                reason(&split),
                Some(Reason::OutputsNotMap),
                "a value that is not a map should be refused, got: {split:?}"
            );
        }

        #[test]
        fn refuses_a_map_with_no_node_under_c() {
            let split = split_ciphertext(map([("passthrough", node(1))])).map(|_| ());

            assert_eq!(
                reason(&split),
                Some(Reason::NoCiphertextNode),
                "a map with no `c` should be refused, got: {split:?}"
            );
        }

        #[test]
        fn refuses_a_map_with_two_nodes_under_c() {
            let split = split_ciphertext(map([("c", node(1)), ("c", node(2))])).map(|_| ());

            assert_eq!(
                reason(&split),
                Some(Reason::RepeatedKey),
                "a map with two `c` nodes should be refused, got: {split:?}"
            );
        }
    }

    mod given_labels {
        use super::*;

        /// A node of a map of outputs, as a test compares it: its variant,
        /// and every byte of its frame.
        #[derive(Debug, PartialEq)]
        enum Shown<'a> {
            Label(&'a [u8]),
            Passthrough(&'a [u8]),
            Other,
        }

        /// Each key of `encrypted`, with its node as [`Shown`], in order.
        fn shown(encrypted: &StackCipherText) -> Vec<(&str, Shown<'_>)> {
            match encrypted {
                CipherText::Map(entries) => entries
                    .iter()
                    .map(|(key, node)| {
                        let node = match node {
                            CipherText::Label(frame) => Shown::Label(&frame.0),
                            CipherText::Passthrough(frame) => Shown::Passthrough(&frame.0),
                            _ => Shown::Other,
                        };
                        (key.as_str(), node)
                    })
                    .collect(),
                other => panic!("expected a map of outputs, got: {other:?}"),
            }
        }

        #[test]
        fn adds_a_label_node_for_each_one_after_the_outputs() {
            let outputs = map([("c", node(1))]);
            let two = vec![
                ("tenant_id", PassthroughFrame(vec![2])),
                ("unique_id", PassthroughFrame(vec![3])),
            ];

            let with = with_labels(outputs, two);

            assert_eq!(
                shown(&with),
                [
                    ("c", Shown::Passthrough(&[1])),
                    ("tenant_id", Shown::Label(&[2])),
                    ("unique_id", Shown::Label(&[3])),
                ],
                "the outputs should be as they were, then each label should be a label node under its key, in order"
            );
        }

        #[test]
        fn puts_a_label_node_for_each_one_before_the_outputs() {
            let outputs = map([("eq", node(1))]);
            let path = vec![("path", PassthroughFrame(vec![2]))];

            let after = after_labels(path, outputs);

            assert_eq!(
                shown(&after),
                [
                    ("path", Shown::Label(&[2])),
                    ("eq", Shown::Passthrough(&[1])),
                ],
                "the label should be a label node under its key, then the node under `eq` should be the node that the outputs had"
            );
        }

        #[test]
        fn puts_nothing_before_the_outputs_with_no_label() {
            let after = after_labels(Vec::new(), map([("eq", node(1))]));

            assert_eq!(
                shown(&after),
                [("eq", Shown::Passthrough(&[1]))],
                "the outputs should be as they were"
            );
        }

        #[test]
        fn adds_nothing_with_no_label() {
            let with = with_labels(map([("c", node(1))]), Vec::new());

            assert_eq!(
                shown(&with),
                [("c", Shown::Passthrough(&[1]))],
                "the outputs should be as they were"
            );
        }
    }

    mod given_the_labels_of_a_ciphertext {
        use super::*;

        /// A label node that a test can tell from another.
        fn label_node(byte: u8) -> StackCipherText {
            CipherText::Label(PassthroughFrame(vec![byte]))
        }

        /// The stored labels `entries`, in order.
        fn labels<const N: usize>(entries: [(&str, StackCipherText); N]) -> StoredLabels {
            StoredLabels(
                entries
                    .into_iter()
                    .map(|(key, node)| (key.to_owned(), node))
                    .collect(),
            )
        }

        /// The byte of a frame that was read.
        fn read_byte(read: Result<&PassthroughFrame, Reason>) -> Option<u8> {
            read.ok().and_then(|frame| frame.0.first().copied())
        }

        #[test]
        fn reads_the_frame_of_the_label_under_its_key() {
            let stored = labels([("unique_id", label_node(2))]);

            assert_eq!(
                read_byte(stored.frame("unique_id")),
                Some(2),
                "the frame of the label should be read"
            );
        }

        #[test]
        fn reads_each_label_of_the_same_outputs() {
            let stored = labels([("tenant_id", label_node(2)), ("unique_id", label_node(3))]);

            assert_eq!(
                (
                    read_byte(stored.frame("unique_id")),
                    read_byte(stored.frame("tenant_id"))
                ),
                (Some(3), Some(2)),
                "each label should be read from the outputs, in any order"
            );
        }

        #[test]
        fn refuses_outputs_with_no_node_under_the_key() {
            assert_eq!(
                labels([]).frame("unique_id").err(),
                Some(Reason::NoLabelNode),
                "outputs with no label under the key should be refused"
            );
        }

        #[test]
        fn refuses_a_node_that_is_not_a_label() {
            assert_eq!(
                labels([("unique_id", node(1))]).frame("unique_id").err(),
                Some(Reason::NotLabel),
                "a value in the clear under the key of a label should be refused"
            );
        }

        #[test]
        fn refuses_two_nodes_under_the_key() {
            let stored = labels([("unique_id", label_node(1)), ("unique_id", label_node(2))]);

            assert_eq!(
                stored.frame("unique_id").err(),
                Some(Reason::RepeatedKey),
                "two labels under one key should be refused"
            );
        }
    }

    mod given_the_nodes_of_a_field {
        use super::*;

        /// A label node that a test can tell from another.
        fn label_node(byte: u8) -> StackCipherText {
            CipherText::Label(PassthroughFrame(vec![byte]))
        }

        /// The key of each node of the field `name`, with its byte. A node
        /// that is not a frame has no byte.
        fn nodes<'e>(record: &'e StackCipherText, name: &str) -> Vec<(&'e str, Option<u8>)> {
            FieldNodes::of(record, name)
                .map(|(key, node)| match node {
                    CipherText::Label(frame) | CipherText::Passthrough(frame) => {
                        (key, frame.0.first().copied())
                    }
                    _ => (key, None),
                })
                .collect()
        }

        #[test]
        fn reads_each_node_of_the_outputs_of_a_ciphertext() {
            let record = map([("email", map([("c", node(1)), ("tenant_id", label_node(2))]))]);

            assert_eq!(
                nodes(&record, "email"),
                [("c", Some(1)), ("tenant_id", Some(2))],
                "each node of the field should be read, in order"
            );
        }

        #[test]
        fn reads_each_element_of_a_sequence_in_order() {
            let element = |byte| map([("tenant_id", label_node(byte))]);
            let record = map([(
                "tags",
                CipherText::Sequence(vec![
                    element(2),
                    CipherText::Sequence(vec![element(3), element(4)]),
                    element(5),
                ]),
            )]);

            assert_eq!(
                nodes(&record, "tags"),
                [
                    ("tenant_id", Some(2)),
                    ("tenant_id", Some(3)),
                    ("tenant_id", Some(4)),
                    ("tenant_id", Some(5)),
                ],
                "each element, at each level, should be read in order"
            );
        }

        #[test]
        fn reads_a_map_in_the_outputs_as_one_node() {
            let record = map([("email", map([("c", map([("tenant_id", label_node(4))]))]))]);

            assert_eq!(
                nodes(&record, "email"),
                [("c", None)],
                "the nodes in a map in the outputs should not be read"
            );
        }

        #[test]
        fn reads_each_entry_of_a_repeated_field_in_order() {
            let record = map([
                ("email", map([("tenant_id", label_node(2))])),
                ("email", map([("tenant_id", label_node(3))])),
            ]);

            assert_eq!(
                nodes(&record, "email"),
                [("tenant_id", Some(2)), ("tenant_id", Some(3))],
                "each entry of the field should be read, in order"
            );
        }

        #[test]
        fn reads_only_the_field_that_it_is_given() {
            let record = map([
                ("email", map([("tenant_id", label_node(2))])),
                ("name", map([("tenant_id", label_node(3))])),
            ]);

            assert_eq!(
                nodes(&record, "name"),
                [("tenant_id", Some(3))],
                "the nodes of another field should not be read"
            );
        }

        #[test]
        fn reads_nothing_from_outputs_that_are_not_a_map_or_a_sequence() {
            let record = map([("email", label_node(2))]);

            assert_eq!(
                nodes(&record, "email"),
                [],
                "a node in place of the outputs has no nodes in it"
            );
        }

        #[test]
        fn reads_nothing_from_a_value_that_is_not_a_map() {
            assert_eq!(
                nodes(&label_node(1), "email"),
                [],
                "a value that is not a record has no field"
            );
        }
    }

    mod given_an_encrypted_value_with_a_value_in_the_clear {
        use super::*;

        /// The byte of the frame that was given.
        fn taken_byte(taken: &Result<PassthroughFrame, Error>) -> Option<u8> {
            taken
                .as_ref()
                .ok()
                .and_then(|frame| frame.0.first().copied())
        }

        #[test]
        fn gives_the_frame_under_passthrough() {
            let encrypted = map([("c", node(1)), ("passthrough", node(2))]);

            let taken = into_passthrough(encrypted);

            assert_eq!(
                taken_byte(&taken),
                Some(2),
                "the frame under `passthrough` should be given, got: {taken:?}"
            );
        }

        #[test]
        fn refuses_a_value_that_is_not_a_map() {
            let encrypted = node(1);

            let taken = into_passthrough(encrypted).map(|_| ());

            assert_eq!(
                reason(&taken),
                Some(Reason::OutputsNotMap),
                "a value that is not a map should be refused, got: {taken:?}"
            );
        }

        #[test]
        fn refuses_a_map_with_no_node_under_passthrough() {
            let encrypted = map([("c", node(1))]);

            let taken = into_passthrough(encrypted).map(|_| ());

            assert_eq!(
                reason(&taken),
                Some(Reason::NoPassthroughNode),
                "a map with no `passthrough` should be refused, got: {taken:?}"
            );
        }

        #[test]
        fn refuses_a_map_with_two_nodes_under_passthrough() {
            let encrypted = map([("passthrough", node(1)), ("passthrough", node(2))]);

            let taken = into_passthrough(encrypted).map(|_| ());

            assert_eq!(
                reason(&taken),
                Some(Reason::RepeatedKey),
                "a map with two `passthrough` nodes should be refused, got: {taken:?}"
            );
        }

        #[test]
        fn refuses_a_node_that_is_not_a_value_in_the_clear() {
            let encrypted = map([("passthrough", map([("c", node(1))]))]);

            let taken = into_passthrough(encrypted).map(|_| ());

            assert_eq!(
                reason(&taken),
                Some(Reason::NotPassthrough),
                "a map under `passthrough` should be refused, got: {taken:?}"
            );
        }
    }
}
