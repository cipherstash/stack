//! The outputs of one value, in a stack ciphertext.
//!
//! A declaration encrypts one value into a map: each node under its output
//! key. An operation writes one output. On decryption, each operation takes
//! the output that it opens out of the map. An output that no operation
//! takes is ignored.
//!
//! The keys are the ones that a record described as data uses: `c` for the
//! ciphertext, and `passthrough` for a value in the clear. The refusals are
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

/// A map of one output.
fn one(key: &str, node: StackCipherText) -> StackCipherText {
    CipherText::Map(vec![(key.to_owned(), node)])
}

/// The outputs of `first`, then the outputs of `second`, as one map.
///
/// # Errors
///
/// An internal error when either side is not a map. Every operation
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
    let CipherText::Map(outputs) = encrypted else {
        return Err(refused(Reason::OutputsNotMap));
    };
    let mut places = outputs
        .iter()
        .enumerate()
        .filter(|(_, (name, _))| name == CIPHERTEXT)
        .map(|(place, _)| place);
    match (places.next(), places.next()) {
        (Some(place), None) => Ok(outputs.remove(place).1),
        (Some(_), Some(_)) => Err(refused(Reason::RepeatedKey)),
        (None, _) => Err(refused(Reason::NoCiphertextNode)),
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
}
