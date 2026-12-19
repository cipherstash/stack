//! The outputs of one value, in a stack ciphertext.
//!
//! A `ciphertext()` and a `passthrough()` each encrypt one value into a
//! map: each node under its output key. Each of them writes one output. On
//! decryption, each of them takes the output that it opens out of the map.
//! An output that neither takes is ignored.
//!
//! The keys are the ones that a record described as data uses: `c` for the
//! ciphertext, and `passthrough` for a value in the clear. The refusals are
//! the ones that such a record reports too.
//!
//! A record takes the outputs of each field out of a stored record. It
//! reads the stored record as a [`StoredRecord`] first, and takes a field
//! out only once the copies of its labels agree: a [`CheckedRecord`].

use crate::encrypt::record::DeclaredRecord;
use crate::error::refusal::{self, Reason};
use crate::{CipherText, Error, PassthroughFrame, StackCipherText};

/// The key of a value's ciphertext.
const CIPHERTEXT: &str = "c";
/// The key of a value that is kept in the clear.
const PASSTHROUGH: &str = "passthrough";

/// One output: the sealed value, under `c`.
pub(crate) fn ciphertext(sealed: StackCipherText) -> StackCipherText {
    one(CIPHERTEXT, sealed)
}

/// One output: a value in the clear, under `passthrough`.
pub(crate) fn passthrough(frame: PassthroughFrame) -> StackCipherText {
    one(PASSTHROUGH, CipherText::Passthrough(frame))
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
            nodes.extend(
                labels
                    .into_iter()
                    .map(|(key, frame)| (key.to_owned(), CipherText::Label(frame))),
            );
            CipherText::Map(nodes)
        }
        other => other,
    }
}

/// A map of one output.
fn one(key: &str, node: StackCipherText) -> StackCipherText {
    CipherText::Map(vec![(key.to_owned(), node)])
}

/// The outputs of `first`, then the outputs of `second`, as one map.
///
/// # Errors
///
/// An internal error when either side is not a map. Each side of a `zip`
/// returns a map, so that is a bug in this crate.
pub(crate) fn join(
    first: StackCipherText,
    second: StackCipherText,
) -> Result<StackCipherText, Error> {
    match (first, second) {
        (CipherText::Map(mut outputs), CipherText::Map(more)) => {
            outputs.extend(more);
            Ok(CipherText::Map(outputs))
        }
        _ => Err(refusal::Error::Internal.into_crate()),
    }
}

/// Take the sealed value out of `encrypted`: the one node under `c`.
///
/// # Errors
///
/// - `outputs_not_map` when `encrypted` is not a map;
/// - `no_ciphertext_node` when no node is under `c`;
/// - `repeated_key` when more than one node is.
pub(crate) fn take_ciphertext(encrypted: &mut StackCipherText) -> Result<StackCipherText, Error> {
    take(encrypted, CIPHERTEXT, Reason::NoCiphertextNode)
}

/// Take the value in the clear out of `encrypted`: the frame of the one
/// node under `passthrough`.
///
/// # Errors
///
/// - `outputs_not_map` when `encrypted` is not a map;
/// - `no_passthrough_node` when no node is under `passthrough`;
/// - `repeated_key` when more than one node is;
/// - `not_passthrough` when the node is not a value in the clear. The
///   node is taken out of `encrypted` then.
pub(crate) fn take_passthrough(encrypted: &mut StackCipherText) -> Result<PassthroughFrame, Error> {
    match take(encrypted, PASSTHROUGH, Reason::NoPassthroughNode)? {
        CipherText::Passthrough(frame) => Ok(frame),
        _ => Err(refused(Reason::NotPassthrough)),
    }
}

/// Take the label under `key` out of `encrypted`: the frame of the one
/// label node under that key.
///
/// # Errors
///
/// The reason of the refusal:
///
/// - `outputs_not_map` when `encrypted` is not a map;
/// - `no_label_node` when no node is under `key`;
/// - `repeated_key` when more than one node is;
/// - `not_label` when the node is not a label. The node is taken out of
///   `encrypted` then.
pub(crate) fn take_label(
    encrypted: &mut StackCipherText,
    key: &str,
) -> Result<PassthroughFrame, Reason> {
    match take_node(encrypted, key, Reason::NoLabelNode)? {
        CipherText::Label(frame) => Ok(frame),
        _ => Err(Reason::NotLabel),
    }
}

/// Each node in the outputs of one field of a stored record, with its
/// key. The nodes are borrowed, so nothing is taken out of the record.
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
    /// nodes. A record does not open a field that it lacks. The fold of the
    /// record refuses a value that is not a map.
    ///
    /// A stored record with the field twice has the nodes of each entry, in
    /// order. [`CheckedRecord::take_field`] refuses that record later, with
    /// `repeated_key`. The copies of the labels are compared first. So when
    /// two of them differ, the record is refused with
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
/// compared. A record cannot take a field out of it.
pub(crate) struct StoredRecord<'e>(&'e mut StackCipherText);

/// A stored record whose copies of each label of the record agree.
///
/// Only [`StoredRecord::check_label_copies`] makes one. A record takes
/// its fields out of this type, and out of no other. So no field is
/// opened before the copies are compared.
///
/// It is public only because a method of `RecordDecryptFold` takes it.
/// This module is visible only in this crate, so no code outside this
/// crate can name it.
pub struct CheckedRecord<'e>(&'e mut StackCipherText);

impl<'e> StoredRecord<'e> {
    /// `stored`, as a record reads it.
    pub(crate) fn new(stored: &'e mut StackCipherText) -> Self {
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
    ) -> Result<CheckedRecord<'e>, Error> {
        declared.check_label_copies(self.0)?;
        Ok(CheckedRecord(self.0))
    }
}

impl CheckedRecord<'_> {
    /// Take the outputs of the field `name` out of the stored record.
    ///
    /// A record with no entry of that name gives `None`. The record then
    /// does not open that field.
    ///
    /// # Errors
    ///
    /// - `not_an_object` when the stored value is not a map.
    /// - `repeated_key` when the map has the name twice.
    pub(crate) fn take_field(&mut self, name: &str) -> Result<Option<StackCipherText>, Error> {
        let CipherText::Map(fields) = &mut *self.0 else {
            return Err(refused(Reason::NotAnObject));
        };
        let place = place_of(fields, name).map_err(refused)?;
        Ok(place.map(|place| fields.remove(place).1))
    }
}

/// Take the elements out of an encrypted sequence, in order.
///
/// # Errors
///
/// `not_an_array` when the encrypted value is not a sequence.
pub(crate) fn take_elements(
    encrypted: &mut StackCipherText,
) -> Result<Vec<StackCipherText>, Error> {
    match encrypted {
        CipherText::Sequence(elements) => Ok(std::mem::take(elements)),
        _ => Err(refused(Reason::NotAnArray)),
    }
}

/// Take the one node under `key` out of `encrypted`. `missing` is the
/// refusal when no node is under `key`.
fn take(
    encrypted: &mut StackCipherText,
    key: &str,
    missing: Reason,
) -> Result<StackCipherText, Error> {
    take_node(encrypted, key, missing).map_err(refused)
}

/// [`take`], with the reason of a refusal and not the error.
fn take_node(
    encrypted: &mut StackCipherText,
    key: &str,
    missing: Reason,
) -> Result<StackCipherText, Reason> {
    let CipherText::Map(outputs) = encrypted else {
        return Err(Reason::OutputsNotMap);
    };
    match place_of(outputs, key)? {
        Some(place) => Ok(outputs.remove(place).1),
        None => Err(missing),
    }
}

/// The place of the one entry under `key`, or `None` when no entry has it.
///
/// # Errors
///
/// `repeated_key` when two entries have the key.
fn place_of(entries: &[(String, StackCipherText)], key: &str) -> Result<Option<usize>, Reason> {
    let mut places = entries
        .iter()
        .enumerate()
        .filter(|(_, (name, _))| name == key)
        .map(|(place, _)| place);
    match (places.next(), places.next()) {
        (place, None) => Ok(place),
        (_, Some(_)) => Err(Reason::RepeatedKey),
    }
}

/// A refusal of the caller's encrypted value.
fn refused(reason: Reason) -> Error {
    refusal::Error::bad_record(reason).into_crate()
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

        /// Take the field `name` out of `record`. The record has no label.
        fn take_field(
            record: &mut StackCipherText,
            name: &str,
        ) -> Result<Option<StackCipherText>, Error> {
            StoredRecord::new(record)
                .check_label_copies(&DeclaredRecord::empty())?
                .take_field(name)
        }

        #[test]
        fn takes_the_outputs_of_a_field_out() {
            let mut record = map([("email", node(1)), ("id", node(2))]);

            let field = take_field(&mut record, "id");

            assert_eq!(
                field.ok().flatten().as_ref().and_then(byte),
                Some(2),
                "the node under the name of the field should be taken"
            );
            assert_eq!(
                entries(&record),
                [("email", Some(1))],
                "the other field should stay in the record"
            );
        }

        #[test]
        fn takes_nothing_for_a_field_that_the_record_lacks() {
            let mut record = map([("email", node(1))]);

            let field = take_field(&mut record, "id");

            assert!(
                matches!(field, Ok(None)),
                "a field that the record lacks should be no field, and not an error"
            );
        }

        #[test]
        fn refuses_a_record_with_the_field_twice() {
            let mut record = map([("id", node(1)), ("id", node(2))]);

            let field = take_field(&mut record, "id");

            assert_eq!(
                reason(&field),
                Some(Reason::RepeatedKey),
                "a field that is in the record twice should be refused"
            );
        }

        #[test]
        fn refuses_a_value_that_is_not_a_map() {
            let mut not_a_map = node(1);

            let field = take_field(&mut not_a_map, "id");

            assert_eq!(
                reason(&field),
                Some(Reason::NotAnObject),
                "an encrypted value that is not a map should be refused"
            );
        }
    }

    mod given_an_encrypted_sequence {
        use super::*;

        #[test]
        fn takes_the_elements_out_in_order() {
            let mut encrypted = CipherText::Sequence(vec![node(1), node(2)]);

            let taken = take_elements(&mut encrypted).expect("a sequence has elements to take");

            assert_eq!(
                taken.iter().map(byte).collect::<Vec<_>>(),
                [Some(1), Some(2)],
                "the elements should come out in the order of the sequence"
            );
        }

        #[test]
        fn takes_no_element_out_of_a_sequence_with_none() {
            let mut encrypted = CipherText::Sequence(Vec::new());

            let taken = take_elements(&mut encrypted).expect("an empty sequence is a sequence");

            assert!(taken.is_empty(), "an empty sequence has no element");
        }

        #[test]
        fn refuses_a_value_that_is_not_a_sequence() {
            let mut encrypted = map([("c", node(1))]);

            let taken = take_elements(&mut encrypted).map(|_| ());

            assert_eq!(
                reason(&taken),
                Some(Reason::NotAnArray),
                "a map should be refused as not an array, got: {taken:?}"
            );
        }

        #[test]
        fn takes_nothing_from_a_value_that_it_refuses() {
            let mut encrypted = map([("c", node(1))]);

            let taken = take_elements(&mut encrypted).map(|_| ());

            assert!(taken.is_err(), "a map should be refused");
            assert_eq!(
                entries(&encrypted),
                [("c", Some(1))],
                "a refused value should keep its nodes"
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
        fn takes_the_node_under_c() {
            let mut encrypted = map([("passthrough", node(1)), ("c", node(2))]);

            let taken = take_ciphertext(&mut encrypted).expect("the node should be taken");

            assert_eq!(byte(&taken), Some(2), "the node under `c` should be taken");
        }

        #[test]
        fn leaves_the_other_outputs() {
            let mut encrypted = map([("a", node(1)), ("c", node(2)), ("b", node(3))]);

            let _ = take_ciphertext(&mut encrypted);

            assert_eq!(
                entries(&encrypted),
                [("a", Some(1)), ("b", Some(3))],
                "only the node under `c` should be taken"
            );
        }
    }

    mod given_no_ciphertext_to_take {
        use super::*;

        #[test]
        fn refuses_a_value_that_is_not_a_map() {
            let mut encrypted = node(1);

            let taken = take_ciphertext(&mut encrypted).map(|_| ());

            assert_eq!(
                reason(&taken),
                Some(Reason::OutputsNotMap),
                "a value that is not a map should be refused, got: {taken:?}"
            );
        }

        #[test]
        fn refuses_a_map_with_no_node_under_c() {
            let mut encrypted = map([("passthrough", node(1))]);

            let taken = take_ciphertext(&mut encrypted).map(|_| ());

            assert_eq!(
                reason(&taken),
                Some(Reason::NoCiphertextNode),
                "a map with no `c` should be refused, got: {taken:?}"
            );
        }

        #[test]
        fn refuses_a_map_with_two_nodes_under_c() {
            let mut encrypted = map([("c", node(1)), ("c", node(2))]);

            let taken = take_ciphertext(&mut encrypted).map(|_| ());

            assert_eq!(
                reason(&taken),
                Some(Reason::RepeatedKey),
                "a map with two `c` nodes should be refused, got: {taken:?}"
            );
        }

        #[test]
        fn takes_nothing_from_a_map_that_it_refuses() {
            let mut encrypted = map([("c", node(1)), ("c", node(2))]);

            let _ = take_ciphertext(&mut encrypted);

            assert_eq!(
                entries(&encrypted),
                [("c", Some(1)), ("c", Some(2))],
                "a refused map should be as it was"
            );
        }
    }

    mod given_labels {
        use super::*;

        /// Each key of `encrypted`, with the byte of its node when the
        /// node is a label.
        fn labels(encrypted: &StackCipherText) -> Vec<(&str, Option<u8>)> {
            match encrypted {
                CipherText::Map(entries) => entries
                    .iter()
                    .map(|(key, node)| match node {
                        CipherText::Label(frame) => (key.as_str(), frame.0.first().copied()),
                        _ => (key.as_str(), None),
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
                labels(&with),
                [("c", None), ("tenant_id", Some(2)), ("unique_id", Some(3))],
                "each label should be a label node under its key, in order"
            );
        }

        #[test]
        fn adds_nothing_with_no_label() {
            let with = with_labels(map([("c", node(1))]), Vec::new());

            assert_eq!(
                entries(&with),
                [("c", Some(1))],
                "the outputs should be as they were"
            );
        }
    }

    mod given_an_encrypted_value_with_a_label {
        use super::*;

        /// A label node that a test can tell from another.
        fn label_node(byte: u8) -> StackCipherText {
            CipherText::Label(PassthroughFrame(vec![byte]))
        }

        #[test]
        fn takes_the_frame_of_the_label_under_its_key() {
            let mut encrypted = map([("c", node(1)), ("unique_id", label_node(2))]);

            let taken = take_label(&mut encrypted, "unique_id");

            assert_eq!(
                taken.ok().and_then(|frame| frame.0.first().copied()),
                Some(2),
                "the frame of the label should be taken"
            );
        }

        #[test]
        fn leaves_the_other_outputs() {
            let mut encrypted = map([
                ("c", node(1)),
                ("tenant_id", label_node(2)),
                ("unique_id", label_node(3)),
            ]);

            let _ = take_label(&mut encrypted, "unique_id");

            let keys: Vec<&str> = match &encrypted {
                CipherText::Map(entries) => entries.iter().map(|(key, _)| key.as_str()).collect(),
                _ => Vec::new(),
            };
            assert_eq!(
                keys,
                ["c", "tenant_id"],
                "only the label under the key should be taken"
            );
        }

        #[test]
        fn refuses_a_map_with_no_node_under_the_key() {
            let mut encrypted = map([("c", node(1))]);

            assert_eq!(
                take_label(&mut encrypted, "unique_id").err(),
                Some(Reason::NoLabelNode),
                "a map with no label under the key should be refused"
            );
        }

        #[test]
        fn refuses_a_node_that_is_not_a_label() {
            let mut encrypted = map([("unique_id", node(1))]);

            assert_eq!(
                take_label(&mut encrypted, "unique_id").err(),
                Some(Reason::NotLabel),
                "a value in the clear under the key of a label should be refused"
            );
        }

        #[test]
        fn refuses_two_nodes_under_the_key() {
            let mut encrypted = map([("unique_id", label_node(1)), ("unique_id", label_node(2))]);

            assert_eq!(
                take_label(&mut encrypted, "unique_id").err(),
                Some(Reason::RepeatedKey),
                "two labels under one key should be refused"
            );
        }

        #[test]
        fn refuses_a_value_that_is_not_a_map() {
            let mut encrypted = label_node(1);

            assert_eq!(
                take_label(&mut encrypted, "unique_id").err(),
                Some(Reason::OutputsNotMap),
                "a value that is not a map should be refused"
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

        /// The byte of the frame that was taken.
        fn taken_byte(taken: &Result<PassthroughFrame, Error>) -> Option<u8> {
            taken
                .as_ref()
                .ok()
                .and_then(|frame| frame.0.first().copied())
        }

        #[test]
        fn takes_the_frame_under_passthrough() {
            let mut encrypted = map([("c", node(1)), ("passthrough", node(2))]);

            let taken = take_passthrough(&mut encrypted);

            assert_eq!(
                taken_byte(&taken),
                Some(2),
                "the frame under `passthrough` should be taken, got: {taken:?}"
            );
        }

        #[test]
        fn leaves_the_other_outputs() {
            let mut encrypted = map([("c", node(1)), ("passthrough", node(2))]);

            let _ = take_passthrough(&mut encrypted);

            assert_eq!(
                entries(&encrypted),
                [("c", Some(1))],
                "only the node under `passthrough` should be taken"
            );
        }

        #[test]
        fn refuses_a_value_that_is_not_a_map() {
            let mut encrypted = node(1);

            let taken = take_passthrough(&mut encrypted).map(|_| ());

            assert_eq!(
                reason(&taken),
                Some(Reason::OutputsNotMap),
                "a value that is not a map should be refused, got: {taken:?}"
            );
        }

        #[test]
        fn refuses_a_map_with_no_node_under_passthrough() {
            let mut encrypted = map([("c", node(1))]);

            let taken = take_passthrough(&mut encrypted).map(|_| ());

            assert_eq!(
                reason(&taken),
                Some(Reason::NoPassthroughNode),
                "a map with no `passthrough` should be refused, got: {taken:?}"
            );
        }

        #[test]
        fn refuses_a_map_with_two_nodes_under_passthrough() {
            let mut encrypted = map([("passthrough", node(1)), ("passthrough", node(2))]);

            let taken = take_passthrough(&mut encrypted).map(|_| ());

            assert_eq!(
                reason(&taken),
                Some(Reason::RepeatedKey),
                "a map with two `passthrough` nodes should be refused, got: {taken:?}"
            );
        }

        #[test]
        fn refuses_a_node_that_is_not_a_value_in_the_clear() {
            let mut encrypted = map([("passthrough", map([("c", node(1))]))]);

            let taken = take_passthrough(&mut encrypted).map(|_| ());

            assert_eq!(
                reason(&taken),
                Some(Reason::NotPassthrough),
                "a map under `passthrough` should be refused, got: {taken:?}"
            );
        }
    }
}
