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
/// [`Encryptable::encrypt`](crate::encrypt::Encryptable::encrypt) starts with no
/// part in either one. Each adapter adds its own part, and hands the result
/// to the declaration inside it. An operation then reads the context it
/// needs.
///
/// A path is a part of both contexts.
///
/// Only this crate makes a `DeclarationContext`. So only
/// [`Encryptable::encrypt`](crate::encrypt::Encryptable::encrypt) can start
/// [`Declaration::finish`](crate::encrypt::Declaration::finish).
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

    /// The context of a term, or `None` when it has no part.
    ///
    /// No operation derives a term yet, so only the tests read it.
    #[cfg(test)]
    pub(crate) fn term(&self) -> Option<ContextPiece<'static>> {
        tree(&self.term)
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

    /// A context part of text.
    fn text(part: &'static str) -> ContextPiece<'static> {
        ContextPiece::Text(part.into())
    }

    /// The context `(first, second)`.
    fn pair(first: ContextPiece<'static>, second: ContextPiece<'static>) -> ContextPiece<'static> {
        ContextPiece::List(vec![first, second])
    }

    /// The contexts of a declaration with `paths`, in the order of the
    /// calls. The adapter of the last call runs first, so the last path
    /// is added first.
    fn with_paths<const N: usize>(paths: [&'static str; N]) -> DeclarationContext {
        paths
            .into_iter()
            .rev()
            .fold(DeclarationContext::empty(), |context, path| {
                context.preceded_by_path(text(path))
            })
    }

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

        #[test]
        fn has_no_term_context() {
            assert_eq!(
                DeclarationContext::empty().term(),
                None,
                "a context with no part should not be a context"
            );
        }
    }

    mod given_one_path {
        use super::*;

        #[test]
        fn is_that_path_in_the_ciphertext_context() {
            assert_eq!(
                with_paths(["users"]).ciphertext(),
                Some(text("users")),
                "one path should be the whole context"
            );
        }

        #[test]
        fn is_that_path_in_the_term_context() {
            assert_eq!(
                with_paths(["users"]).term(),
                Some(text("users")),
                "a path should be a part of the term context too"
            );
        }
    }

    mod given_two_paths {
        use super::*;

        #[test]
        fn is_the_first_path_then_the_second() {
            let context = with_paths(["users", "email"]);

            let expected = Some(pair(text("users"), text("email")));
            assert_eq!(
                context.ciphertext(),
                expected,
                "the ciphertext context should be `(users, email)`"
            );
            assert_eq!(
                context.term(),
                expected,
                "the term context should be `(users, email)`"
            );
        }
    }

    mod given_three_paths {
        use super::*;

        #[test]
        fn nests_each_later_path_after_the_earlier_ones() {
            let context = with_paths(["teams", "users", "email"]);

            let expected = Some(pair(pair(text("teams"), text("users")), text("email")));
            assert_eq!(
                context.ciphertext(),
                expected,
                "the ciphertext context should be `((teams, users), email)`"
            );
            assert_eq!(
                context.term(),
                expected,
                "the term context should be `((teams, users), email)`"
            );
        }
    }
}
