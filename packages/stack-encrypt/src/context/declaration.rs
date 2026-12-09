//! The [`DeclarationContext`] that an adapter hands to the declaration
//! inside it.

use crate::ContextPiece;

/// The two contexts that a declaration runs under.
///
/// | Context | What is derived under it |
/// |---|---|
/// | The term context | A search term |
/// | The ciphertext context | The key and the AAD of a ciphertext |
///
/// [`encrypt`](crate::encrypt::EncryptDeclaration::encrypt) and
/// [`decrypt`](crate::decrypt::DecryptDeclaration::decrypt) start with no
/// part in either one. Each adapter adds its own part, and hands the result
/// to the declaration inside it. An operation then reads the context it
/// needs.
///
/// A path is a part of both contexts.
///
/// Only this crate makes a `DeclarationContext`, or adds a part to one. So
/// only those two calls can start a fold of a declaration.
#[derive(Clone)]
pub struct DeclarationContext {
    /// The parts of the term context. The part that was declared last is
    /// first.
    term: Vec<ContextPiece<'static>>,
    /// The parts of the ciphertext context, in the same order.
    ciphertext: Vec<ContextPiece<'static>>,
}

impl DeclarationContext {
    /// No part in either context.
    pub(crate) fn empty() -> Self {
        Self {
            term: Vec::new(),
            ciphertext: Vec::new(),
        }
    }

    /// These contexts with `path` before every part that they have.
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
                DeclarationContext::empty().ciphertext(),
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
