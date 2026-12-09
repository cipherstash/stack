//! The [`OuterContext`]: the accumulator of the fold of a declaration.

use crate::ContextPiece;

/// The accumulator of the fold of a declaration: the parts of a context
/// that the adapters outside a declaration have added.
///
/// The declaration is the only source of the parts. Nothing builds a
/// context apart from it:
///
/// 1. [`encrypt`](crate::encrypt::EncryptDeclaration::encrypt) and
///    [`decrypt`](crate::decrypt::DecryptDeclaration::decrypt) start a fold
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
/// A path is a part of both contexts.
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
}
