//! The [`OuterContext`]: the accumulator of the fold of a declaration.

use crate::ContextPiece;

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
/// The types of a declaration allow the parts in one order only: the
/// paths, then the partitions, then the binds. So the parts of each
/// context are in that order.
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
}

impl OuterContext {
    /// No part in either context.
    pub(crate) fn empty() -> Self {
        Self {
            term: Vec::new(),
            ciphertext: Vec::new(),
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
}
