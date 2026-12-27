//! The typed output of a dynamic declaration.
//!
//! A static declaration is written in code. Its types are known when the
//! code is compiled. A dynamic declaration is read from data when the code
//! runs: a [`DynamicDeclaration`](crate::dynamic::DynamicDeclaration).
//!
//! The lists of the dynamic output are filled when the code runs. Each
//! term is a [`DynamicTerm`], with one variant for each kind. A visitor is
//! given the real type of the term, such as `EqualityTerm` or
//! `OreTerm<String>`. Each label is a [`DynamicLabel`]. A visitor is given
//! a `TenantId<DynamicValue>` or a `UniqueId<DynamicValue>`, with the key
//! of its kind.

mod kinds;

pub use kinds::{DynamicLabel, DynamicTerm, OrderTerms};

use crate::encrypt::LabelContexts;
use crate::ContextPiece;

/// Decryption reads the labels of the dynamic output with the checks of
/// the typed route.
impl LabelContexts for Vec<DynamicLabel> {
    fn into_contexts(self) -> Vec<(&'static str, ContextPiece<'static>)> {
        self.into_iter().map(DynamicLabel::into_context).collect()
    }
}
