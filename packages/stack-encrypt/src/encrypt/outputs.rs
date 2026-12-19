//! The outputs of one value, in a stack ciphertext.
//!
//! A `ciphertext()`, a `passthrough()`, and an index each encrypt one
//! value into a map: each node under its output key. Each of them writes
//! one output. On decryption, a `ciphertext()` and a `passthrough()` each
//! take the output that they open out of the map. An output that neither
//! takes is ignored, such as a term.
//!
//! The keys are the ones that a record described as data uses: `c` for the
//! ciphertext, `passthrough` for a value in the clear, and the key of an
//! index for its term, such as `eq`. The refusals are
//! the ones that such a record reports too.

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

/// One output: a term, under `key`, the key of its index
/// ([`IndexSpec::key`](crate::target::IndexSpec::key)).
pub(crate) fn term(key: &str, bytes: Vec<u8>) -> StackCipherText {
    one(key, CipherText::Term(crate::Term::new(bytes)))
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

/// The outputs of a null that is not stored: the empty map.
///
/// A null of text, of bytes, or of a JSON document is not stored, because
/// its sealed form would be shorter than a sealed value. A `ciphertext()`
/// and an index then write no output, and no label. The record leaves out
/// the field. An element of a sequence keeps its place with this empty
/// map, and a `ciphertext()` opens the element as a null.
pub(crate) fn nothing() -> StackCipherText {
    CipherText::Map(Vec::new())
}

/// Whether `outputs` is the empty map: the outputs of a null that is not
/// stored, for a `ciphertext()`.
pub(crate) fn is_nothing(outputs: &StackCipherText) -> bool {
    matches!(outputs, CipherText::Map(nodes) if nodes.is_empty())
}

/// A map of one output.
fn one(key: &str, node: StackCipherText) -> StackCipherText {
    CipherText::Map(vec![(key.to_owned(), node)])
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

/// Add each copy of a label under one of `keys` in the field `name` of an
/// encrypted record to `copies`, with its key. Nothing is taken out of
/// the record.
///
/// A copy is a label node in the outputs of a ciphertext. The outputs are
/// the map of the field, or the map of each element of a sequence field.
/// A sequence of sequences is read to its last level. A record with no
/// entry `name`, or that is not a map, adds nothing. A record does not
/// open a field that it lacks. The fold of the record refuses a value that
/// is not a map.
pub(crate) fn label_copies<'e>(
    encrypted: &'e StackCipherText,
    name: &str,
    keys: &[&'static str],
    copies: &mut Vec<(&'static str, &'e PassthroughFrame)>,
) {
    let CipherText::Map(fields) = encrypted else {
        return;
    };
    let of_the_field = fields.iter().filter(|(field, _)| field == name);
    for (_, outputs) in of_the_field {
        copies_in(outputs, keys, copies);
    }
}

/// Add each label node under one of `keys` in `outputs` to `copies`.
/// `outputs` is the map of one ciphertext, or a sequence of them.
fn copies_in<'e>(
    outputs: &'e StackCipherText,
    keys: &[&'static str],
    copies: &mut Vec<(&'static str, &'e PassthroughFrame)>,
) {
    match outputs {
        CipherText::Map(nodes) => {
            for (name, node) in nodes {
                let key = keys.iter().find(|key| **key == name.as_str());
                if let (Some(key), CipherText::Label(frame)) = (key, node) {
                    copies.push((key, frame));
                }
            }
        }
        CipherText::Sequence(elements) => {
            for element in elements {
                copies_in(element, keys, copies);
            }
        }
        _ => {}
    }
}

/// Take the outputs of the field `name` out of an encrypted record.
///
/// A record with no entry of that name gives `None`. The record then does
/// not open that field.
///
/// # Errors
///
/// - `not_an_object` when the encrypted value is not a map.
/// - `repeated_key` when the map has the name twice.
pub(crate) fn take_field(
    encrypted: &mut StackCipherText,
    name: &str,
) -> Result<Option<StackCipherText>, Error> {
    let CipherText::Map(fields) = encrypted else {
        return Err(refused(Reason::NotAnObject));
    };
    let place = place_of(fields, name).map_err(refused)?;
    Ok(place.map(|place| fields.remove(place).1))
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
        fn puts_a_label_node_for_each_one_before_the_outputs() {
            let outputs = map([("eq", node(1))]);
            let path = vec![("path", PassthroughFrame(vec![2]))];

            let after = after_labels(path, outputs);

            assert_eq!(
                labels(&after),
                [("path", Some(2)), ("eq", None)],
                "the label should be a label node under its key, before the outputs"
            );
        }

        #[test]
        fn puts_nothing_before_the_outputs_with_no_label() {
            let after = after_labels(Vec::new(), map([("eq", node(1))]));

            assert_eq!(
                entries(&after),
                [("eq", Some(1))],
                "the outputs should be as they were"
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

    mod given_the_copies_of_a_label_in_a_record {
        use super::*;

        /// A label node that a test can tell from another.
        fn label_node(byte: u8) -> StackCipherText {
            CipherText::Label(PassthroughFrame(vec![byte]))
        }

        /// The key and the byte of each copy in the field `name`.
        fn copies(record: &StackCipherText, name: &str) -> Vec<(&'static str, Option<u8>)> {
            let mut copies = Vec::new();
            label_copies(record, name, &["tenant_id"], &mut copies);
            copies
                .into_iter()
                .map(|(key, frame)| (key, frame.0.first().copied()))
                .collect()
        }

        #[test]
        fn reads_the_copy_in_the_outputs_of_a_ciphertext() {
            let record = map([("email", map([("c", node(1)), ("tenant_id", label_node(2))]))]);

            assert_eq!(
                copies(&record, "email"),
                [("tenant_id", Some(2))],
                "the label node of the field should be its copy"
            );
        }

        #[test]
        fn reads_the_copy_in_each_element_of_a_sequence() {
            let element = |byte| map([("c", node(1)), ("tenant_id", label_node(byte))]);
            let record = map([(
                "tags",
                CipherText::Sequence(vec![element(2), CipherText::Sequence(vec![element(3)])]),
            )]);

            assert_eq!(
                copies(&record, "tags"),
                [("tenant_id", Some(2)), ("tenant_id", Some(3))],
                "each element, at each level, should have its copy read"
            );
        }

        #[test]
        fn reads_no_other_key_and_no_node_that_is_not_a_label() {
            let record = map([(
                "email",
                map([
                    ("unique_id", label_node(2)),
                    ("tenant_id", node(3)),
                    ("c", map([("tenant_id", label_node(4))])),
                ]),
            )]);

            assert_eq!(
                copies(&record, "email"),
                [],
                "only a label node under a key of the record, in the outputs, is a copy"
            );
        }

        #[test]
        fn reads_only_the_field_that_it_is_given() {
            let record = map([
                ("email", map([("tenant_id", label_node(2))])),
                ("name", map([("tenant_id", label_node(3))])),
            ]);

            assert_eq!(
                copies(&record, "name"),
                [("tenant_id", Some(3))],
                "the copy of another field should not be read"
            );
        }

        #[test]
        fn reads_nothing_from_a_value_that_is_not_a_map() {
            assert_eq!(
                copies(&label_node(1), "email"),
                [],
                "a value that is not a record has no field"
            );
        }

        #[test]
        fn takes_nothing_out_of_the_record() {
            let record = map([("email", map([("tenant_id", label_node(2))]))]);

            let _ = copies(&record, "email");

            assert_eq!(
                entries(&record),
                [("email", None)],
                "the record should keep its field"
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
