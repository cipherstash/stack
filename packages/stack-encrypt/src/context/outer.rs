//! The [`OuterContext`]: the accumulator of the fold of a declaration.

use crate::context::GivenParts;
use crate::error::refusal;
use crate::{ContextPiece, Error, LabelError};

/// The accumulator of the fold of a declaration: the parts of a context
/// that the adapters outside a declaration have added.
///
/// The declaration is the only source of the parts. Nothing builds a
/// context apart from it:
///
/// 1. [`encrypt`](crate::encrypt::EncryptionDeclaration::encrypt) and
///    [`decrypt`](crate::decrypt::DecryptionDeclaration::decrypt) start a fold
///    with an empty accumulator.
/// 2. Each adapter adds its own part, and hands the accumulator to the
///    declaration inside it.
/// 3. An operation reads the context that it needs from the accumulator.
///
/// The operation that needs a context is the innermost declaration. The
/// parts are in the adapters around it. So the accumulator is handed
/// inward, as [`Iterator::fold`] hands its accumulator to the iterator
/// inside an adapter.
///
/// It differs from the accumulator of [`Iterator::fold`] in two ways:
///
/// - It is not the result of the fold. The result is the
///   [`Pending`](crate::Pending) that the operation returns.
/// - A [`zip`](crate::encrypt::Declaration::zip) hands a copy to each
///   side. So each operation gets the parts of the adapters around it.
///
/// A fold collects the parts of two contexts:
///
/// | Context | What is derived under it |
/// |---|---|
/// | The term context | A search term |
/// | The ciphertext context | The key and the AAD of a ciphertext |
///
/// | Part | The term context | The ciphertext context |
/// |---|---|---|
/// | A path | Yes | Yes |
/// | A partition | Yes | Yes |
/// | A bind | No | Yes |
///
/// The types of a declaration allow one order only: one or more paths,
/// then at most one partition, then at most one bind. So each context is
/// in that order.
///
/// A path is text. A partition or a bind is a pair of its name and its
/// value, such as `(tenant_id, 42)`. The first one is always a path.
///
/// So text is always a path. A pair is always a partition or a bind. No
/// two declarations that differ give the same context.
///
/// It also has the values that the caller gave for the
/// [`given`](crate::context::given()) parts. An adapter with a given part
/// takes its value from here.
///
/// Only this crate makes an `OuterContext`, or adds a part to one. So
/// only those two calls can start a fold of a declaration.
#[derive(Clone)]
pub struct OuterContext {
    /// The parts of the term context. The part that was declared last is
    /// first.
    term: Vec<ContextPiece<'static>>,
    /// The parts of the ciphertext context, in the same order.
    ciphertext: Vec<ContextPiece<'static>>,
    /// The partitions that the caller gave, in the order of the
    /// declaration. An adapter takes the last one.
    given_partitions: Vec<ContextPiece<'static>>,
    /// The binds that the caller gave, in the same order.
    given_binds: Vec<ContextPiece<'static>>,
    /// Why no operation may run under this outer context, if one may not.
    refusal: Option<Refusal>,
}

/// Why no operation may run under an outer context.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Refusal {
    /// A value that the caller gave is empty.
    EmptyPart,
    /// A path segment is not plain text. `segment!` refuses such a
    /// segment when the program compiles. So this segment was not made by
    /// that macro.
    PathNotPlain(LabelError),
    /// An adapter found no value for its given part. The types of a call
    /// do not allow that, so it is a bug in this crate.
    MissingValue,
}

impl OuterContext {
    /// No part in either context, and no value from the caller.
    pub(crate) fn empty() -> Self {
        Self {
            term: Vec::new(),
            ciphertext: Vec::new(),
            given_partitions: Vec::new(),
            given_binds: Vec::new(),
            refusal: None,
        }
    }

    /// This outer context with the partitions that the caller gave.
    pub(crate) fn with_given_partitions(mut self, given: GivenParts) -> Self {
        self.refuse_if_empty(&given);
        self.given_partitions = given.pieces;
        self
    }

    /// This outer context with the binds that the caller gave.
    pub(crate) fn with_given_binds(mut self, given: GivenParts) -> Self {
        self.refuse_if_empty(&given);
        self.given_binds = given.pieces;
        self
    }

    fn refuse_if_empty(&mut self, given: &GivenParts) {
        if given.empty {
            self.refusal = self.refusal.or(Some(Refusal::EmptyPart));
        }
    }

    /// Take the partition that the caller gave for the adapter that runs
    /// now.
    ///
    /// The adapter of the partition that was declared last runs first. So
    /// it takes the last value.
    pub(crate) fn take_given_partition(&mut self) -> ContextPiece<'static> {
        let taken = self.given_partitions.pop();
        self.taken(taken)
    }

    /// Take the bind that the caller gave for the adapter that runs now.
    pub(crate) fn take_given_bind(&mut self) -> ContextPiece<'static> {
        let taken = self.given_binds.pop();
        self.taken(taken)
    }

    /// Refuse every operation: a path segment is not plain text, and
    /// `why` says how.
    pub(crate) fn refuse_path(&mut self, why: LabelError) {
        self.refusal = self.refusal.or(Some(Refusal::PathNotPlain(why)));
    }

    /// The value that was taken. With no value, this outer context refuses
    /// every operation, and the part is the unit context.
    fn taken(&mut self, value: Option<ContextPiece<'static>>) -> ContextPiece<'static> {
        value.unwrap_or_else(|| {
            self.refusal = self.refusal.or(Some(Refusal::MissingValue));
            ContextPiece::Unit
        })
    }

    /// Refuse to run an operation under this outer context, if it must be
    /// refused. An operation calls this before it makes a key request.
    ///
    /// # Errors
    ///
    /// - [`PlanError::EmptyPart`](crate::plan::PlanError::EmptyPart) when a
    ///   value that the caller gave is empty;
    /// - [`PlanError::ContextLabel`](crate::plan::PlanError::ContextLabel)
    ///   when a path segment is not plain text;
    /// - an internal error when an adapter found no value for its given
    ///   part.
    pub(crate) fn check(&self) -> Result<(), Error> {
        match self.refusal {
            None => Ok(()),
            Some(Refusal::EmptyPart) => Err(crate::plan::PlanError::EmptyPart.into()),
            Some(Refusal::PathNotPlain(why)) => {
                Err(crate::plan::PlanError::ContextLabel(why).into())
            }
            Some(Refusal::MissingValue) => Err(refusal::Error::Internal.into_crate()),
        }
    }

    /// This outer context with `path` before every part that it has.
    ///
    /// The outer adapter of a chain is the one that was declared last, and
    /// it runs first. So each adapter puts its part before the parts that it
    /// is handed. The parts are then in the order they were declared.
    pub(crate) fn preceded_by_path(mut self, path: ContextPiece<'static>) -> Self {
        self.term.push(path.clone());
        self.ciphertext.push(path);
        self
    }

    /// This outer context with `partition` before every part that it has.
    ///
    /// A partition is a part of both contexts, as a path is.
    pub(crate) fn preceded_by_partition(self, partition: ContextPiece<'static>) -> Self {
        self.preceded_by_path(partition)
    }

    /// This outer context with `bind` before every part that the
    /// ciphertext context has.
    ///
    /// A term is never derived under a bind. So the term context does not
    /// get this part.
    pub(crate) fn preceded_by_bind(mut self, bind: ContextPiece<'static>) -> Self {
        self.ciphertext.push(bind);
        self
    }

    /// The context of a ciphertext, or `None` when it has no part.
    pub(crate) fn ciphertext(&self) -> Option<ContextPiece<'static>> {
        tree(&self.ciphertext)
    }
}

/// The parts as one context: the first part that was declared, and each
/// later part nested after it. Three parts give `((a, b), c)`.
fn tree(parts: &[ContextPiece<'static>]) -> Option<ContextPiece<'static>> {
    parts
        .iter()
        .rev()
        .cloned()
        .reduce(|context, part| ContextPiece::List(vec![context, part]))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tests::{pair, text, with_paths};

    mod given_no_part {
        use super::*;

        #[test]
        fn has_no_ciphertext_context() {
            assert_eq!(
                OuterContext::empty().ciphertext(),
                None,
                "a context with no part should not be a context"
            );
        }
    }

    mod given_one_path {
        use super::*;

        #[test]
        fn is_that_path() {
            assert_eq!(
                with_paths(["users"]).ciphertext(),
                Some(text("users")),
                "one path should be the whole context"
            );
        }
    }

    mod given_two_paths {
        use super::*;

        #[test]
        fn is_the_first_path_then_the_second() {
            assert_eq!(
                with_paths(["users", "email"]).ciphertext(),
                Some(pair(text("users"), text("email"))),
                "the ciphertext context should be `(users, email)`"
            );
        }
    }

    mod given_three_paths {
        use super::*;

        #[test]
        fn nests_each_later_path_after_the_earlier_ones() {
            assert_eq!(
                with_paths(["teams", "users", "email"]).ciphertext(),
                Some(pair(pair(text("teams"), text("users")), text("email"))),
                "the ciphertext context should be `((teams, users), email)`"
            );
        }
    }

    mod given_a_partition_after_a_path {
        use super::*;

        /// The outer context of `.path(users).partition(tenant)`. The
        /// partition was declared last, so its adapter adds it first.
        fn scenario() -> OuterContext {
            OuterContext::empty()
                .preceded_by_partition(text("tenant"))
                .preceded_by_path(text("users"))
        }

        #[test]
        fn is_in_the_ciphertext_context_after_the_path() {
            assert_eq!(
                scenario().ciphertext(),
                Some(pair(text("users"), text("tenant"))),
                "the ciphertext context should be `(users, tenant)`"
            );
        }

        #[test]
        fn is_in_the_term_context_after_the_path() {
            assert_eq!(
                tree(&scenario().term),
                Some(pair(text("users"), text("tenant"))),
                "the term context should be `(users, tenant)`"
            );
        }
    }

    mod given_a_bind_after_a_partition {
        use super::*;

        /// The outer context of `.path(users).partition(tenant).bind(record)`.
        fn scenario() -> OuterContext {
            OuterContext::empty()
                .preceded_by_bind(text("record"))
                .preceded_by_partition(text("tenant"))
                .preceded_by_path(text("users"))
        }

        #[test]
        fn is_last_in_the_ciphertext_context() {
            assert_eq!(
                scenario().ciphertext(),
                Some(pair(pair(text("users"), text("tenant")), text("record"))),
                "the ciphertext context should be `((users, tenant), record)`"
            );
        }

        #[test]
        fn is_not_in_the_term_context() {
            assert_eq!(
                tree(&scenario().term),
                Some(pair(text("users"), text("tenant"))),
                "a term should never be derived under a bind"
            );
        }
    }

    mod given_a_bind_alone {
        use super::*;

        #[test]
        fn is_the_whole_ciphertext_context() {
            let outer = OuterContext::empty().preceded_by_bind(text("record"));

            assert_eq!(
                outer.ciphertext(),
                Some(text("record")),
                "a bind alone should be the context of a ciphertext"
            );
        }

        #[test]
        fn leaves_the_term_context_with_no_part() {
            let outer = OuterContext::empty().preceded_by_bind(text("record"));

            assert_eq!(
                tree(&outer.term),
                None,
                "a bind should add no part to the term context"
            );
        }
    }

    mod given_two_binds {
        use super::*;

        #[test]
        fn keeps_them_in_the_order_of_the_calls() {
            // `.bind(first).bind(second)`: the second adapter runs first.
            let outer = OuterContext::empty()
                .preceded_by_bind(text("second"))
                .preceded_by_bind(text("first"));

            assert_eq!(
                outer.ciphertext(),
                Some(pair(text("first"), text("second"))),
                "the ciphertext context should be `(first, second)`"
            );
        }
    }

    /// The values `values`, as the caller gives them: in the order of the
    /// declaration.
    fn given<const N: usize>(values: [&'static str; N]) -> GivenParts {
        GivenParts {
            pieces: values.into_iter().map(text).collect(),
            empty: values.iter().any(|value| value.is_empty()),
        }
    }

    mod given_two_partitions_from_the_caller {
        use super::*;

        #[test]
        fn hands_the_last_one_to_the_adapter_that_runs_first() {
            let mut outer = OuterContext::empty().with_given_partitions(given(["eu", "tenant"]));

            // The adapter of the partition that was declared last runs
            // first.
            let last_declared = outer.take_given_partition();
            let first_declared = outer.take_given_partition();

            assert_eq!(
                (first_declared, last_declared),
                (text("eu"), text("tenant")),
                "each adapter should take the value of its own partition"
            );
        }

        #[test]
        fn passes_the_check_when_every_value_is_taken() {
            let mut outer = OuterContext::empty().with_given_partitions(given(["eu", "tenant"]));

            let _ = outer.take_given_partition();
            let _ = outer.take_given_partition();

            assert!(outer.check().is_ok(), "nothing should be refused");
        }

        #[test]
        fn keeps_the_binds_apart() {
            let mut outer = OuterContext::empty()
                .with_given_partitions(given(["tenant"]))
                .with_given_binds(given(["record"]));

            assert_eq!(
                (outer.take_given_bind(), outer.take_given_partition()),
                (text("record"), text("tenant")),
                "a bind should not take the value of a partition"
            );
        }
    }

    mod given_an_empty_value_from_the_caller {
        use super::*;

        #[test]
        fn refuses_an_empty_partition() {
            let outer = OuterContext::empty().with_given_partitions(given([""]));

            let refused = outer.check().err();

            assert!(
                matches!(
                    refused,
                    Some(Error::Plan(crate::plan::PlanError::EmptyPart))
                ),
                "expected `PlanError::EmptyPart`, got: {refused:?}"
            );
        }

        #[test]
        fn refuses_an_empty_bind() {
            let outer = OuterContext::empty().with_given_binds(given(["record", ""]));

            let refused = outer.check().err();

            assert!(
                matches!(
                    refused,
                    Some(Error::Plan(crate::plan::PlanError::EmptyPart))
                ),
                "expected `PlanError::EmptyPart`, got: {refused:?}"
            );
        }
    }

    mod given_a_path_segment_that_is_not_plain {
        use super::*;

        #[test]
        fn refuses_with_the_reason() {
            let mut outer = OuterContext::empty();

            outer.refuse_path(LabelError::Separator { index: 0 });

            let refused = outer.check().err();
            assert!(
                matches!(
                    refused,
                    Some(Error::Plan(crate::plan::PlanError::ContextLabel(
                        LabelError::Separator { index: 0 }
                    )))
                ),
                "expected `PlanError::ContextLabel`, got: {refused:?}"
            );
        }

        #[test]
        fn keeps_the_first_refusal() {
            let mut outer = OuterContext::empty().with_given_partitions(given([""]));

            outer.refuse_path(LabelError::Separator { index: 0 });

            let refused = outer.check().err();
            assert!(
                matches!(
                    refused,
                    Some(Error::Plan(crate::plan::PlanError::EmptyPart))
                ),
                "expected the first refusal, `PlanError::EmptyPart`, got: {refused:?}"
            );
        }
    }

    mod given_no_value_for_a_given_part {
        use super::*;

        #[test]
        fn is_an_internal_error() {
            let mut outer = OuterContext::empty();

            let _ = outer.take_given_partition();

            let internal = match outer.check() {
                Err(Error::Other(error)) => matches!(
                    error.downcast_ref::<refusal::Error>(),
                    Some(refusal::Error::Internal)
                ),
                _ => false,
            };
            assert!(internal, "a missing value should be the internal error");
        }
    }
}
