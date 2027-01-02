//! The typed output of a dynamic declaration.
//!
//! A static declaration is written in code. Its types are known when the
//! code is compiled. A dynamic declaration is read from data when the code
//! runs: a [`DynamicDeclaration`](crate::dynamic::DynamicDeclaration).
//!
//! A dynamic declaration returns the same typed output structs as a static
//! declaration. They are [`Encrypted`],
//! [`UnderContext`](crate::output::UnderContext), and
//! [`Map`](crate::output::Map), in a [`Tree`] for the shape. Only the parts
//! that a type names in a static declaration are filled when the code
//! runs:
//!
//! - The value is a [`CiphertextOfKind`], with the kind that the data
//!   states.
//! - Each term is a [`DynamicTerm`], with one variant for each kind. A
//!   visitor is given the real type of the term, such as `EqualityTerm` or
//!   `OreTerm<String>`. The terms are in the order of the indexes in the
//!   data. A null has no order term and no match terms, so the list has none
//!   for it.
//! - Each label is a [`DynamicLabel`]. A visitor is given a
//!   `TenantId<DynamicValue>` or a `UniqueId<DynamicValue>`, with the key
//!   of its kind. The value of the label serializes as the value of the
//!   same label of a static declaration does.
//!
//! So one [`Visitor`](crate::output::Visitor) reads the output of a static
//! declaration and the dynamic output of the same declaration. It builds
//! the same stored value from each, apart from the sealed bytes.
//!
//! Match terms under a [`MatchConfig`](crate::index::MatchConfig) are the
//! exception. The dynamic output gives match terms as
//! `MatchTerms<MatchIndex>`, under any options. A static declaration gives
//! that type for `matching()`, so the two agree there. For
//! `matching().under::<C>()`, a static declaration gives `MatchTerms<C>`.
//! So a visitor that takes `MatchTerms<C>` refuses the match terms of the
//! dynamic output.

mod kinds;

use recipher_aead::output::{CiphertextOfKind, Encrypted, Path, PathSegment, Tree};

pub use kinds::{DynamicLabel, DynamicTerm, OrderTerms};

use crate::encrypt::{IntoStoredPath, LabelContexts};
use crate::{ContextPiece, SealedValue};

/// One value of the dynamic output: its sealed value with its kind, its
/// labelled path, its terms, and its labels. Each list is filled when the
/// code runs.
///
/// A `DynamicDeclaration` makes it for each value that it seals. A visitor
/// reads it as it reads the [`Encrypted`] of a static declaration. The kind
/// of the value is in a [`CiphertextOfKind`], so a visitor can check it, or
/// convert it to the [`Ciphertext`](crate::output::Ciphertext) of a Rust
/// type.
pub type DynamicEncrypted =
    Encrypted<CiphertextOfKind<SealedValue>, Vec<DynamicTerm>, Vec<DynamicLabel>>;

/// The typed output of a dynamic declaration: a [`Tree`] of the typed
/// output structs.
///
/// `DynamicDeclaration::encrypt(..).typed()` returns it, and
/// `decrypt_typed` opens it. A binding that reads its declarations from
/// data uses it. The binding gives it to the visitor that it gives the
/// output of a static declaration. For the data
/// `{ "ciphertext": { "path": ["email"], "plaintext": { "kind": "string" } } }`,
/// the output is a `Tree::Value` with a ciphertext of the kind `string`, an
/// empty path, no term, and no label.
pub type DynamicOutput = Tree<CiphertextOfKind<SealedValue>, Vec<DynamicTerm>, Vec<DynamicLabel>>;

/// Decryption reads the labels of the dynamic output with the checks of
/// the typed route.
impl LabelContexts for Vec<DynamicLabel> {
    fn into_contexts(self) -> Vec<(&'static str, ContextPiece<'static>)> {
        self.into_iter().map(DynamicLabel::into_context).collect()
    }
}

/// The labelled path of a record in the data. It is a [`Path`] already: the
/// reader checked each segment.
impl IntoStoredPath for Path {
    fn into_stored_segments(self) -> Vec<PathSegment> {
        self.into_segments()
    }
}
