//! The [`IntoDeclaration`] trait: the first argument of
//! [`encrypt_with`](crate::KeysetCipher::encrypt_with) and
//! [`decrypt_with`](crate::StackCipher::decrypt_with).

use crate::__private::PrivateTrait;
use crate::encrypt::{Declaration, DeclaredOutput};
use crate::output::HNil;
#[cfg(doc)]
use crate::output::{stored::FieldReference, NoCiphertext};
#[cfg(doc)]
use crate::query::{DeclaredQuery, FieldQuery, Satisfies};
use crate::SealedValue;

/// The first argument of [`encrypt_with`](crate::KeysetCipher::encrypt_with)
/// and [`decrypt_with`](crate::StackCipher::decrypt_with): the declaration
/// that the call folds, and the leaf of its output. `STORED` is the stored
/// type of the call, and `PLAINTEXT` its plaintext.
///
/// A value and a query build their stored type in different ways. So the
/// declaration can depend on the stored type, and this trait takes it as a
/// parameter. A query struct has one declaration for each plaintext of its
/// query. So the declaration can depend on the plaintext too.
/// `PLAINTEXT` is the value that `encrypt_with` takes, or the plaintext
/// that `decrypt_with` gives.
///
/// | First argument | Declaration | Leaf |
/// |---|---|---|
/// | A declaration with a typed output | Itself, for every stored type and plaintext | [`SealedValue`] |
/// | A [`FieldReference`] | The declaration of its field alone, for every stored type and plaintext | [`SealedValue`] |
/// | The query of a field reference, [`FieldQuery`] | The declaration that the query struct `STORED` states for the owned type of `PLAINTEXT` ([`DeclaredQuery`]) | [`NoCiphertext`] |
///
/// For a query, the stored type of the field names the query struct of
/// the operator ([`Satisfies`]). So the compiler finds `STORED` from the
/// one impl of `Satisfies`, with no type on the `let`. `decrypt_with`
/// takes a first argument with the leaf [`SealedValue`] only.
///
/// Only this crate implements the trait.
#[diagnostic::on_unimplemented(
    message = "the first argument of this call has no declaration for the plaintext of this call",
    label = "a declaration with a typed output, a field reference, or the query of a field reference",
    note = "the stored type of a field names the query struct of an operator, with an impl of `Satisfies`",
    note = "a query struct states each plaintext of its query, with an impl of `DeclaredQuery`: a borrow, such as a `&str`, takes the impl of its owned type"
)]
pub trait IntoDeclaration<STORED, PLAINTEXT>: PrivateTrait {
    /// The leaf of the typed output: the sealed value, or no ciphertext.
    type Leaf;

    /// The declaration that the call folds for `STORED`.
    type Declaration: Declaration + DeclaredOutput<HNil, HNil>;

    /// The declaration that the call folds for `STORED`.
    fn into_declaration(self) -> Self::Declaration;
}

/// A declaration with a typed output gives itself, for any stored type
/// that its output builds. The leaf is [`SealedValue`]. A visitor of that
/// leaf reads an output with no ciphertext too, such as the output of a
/// `json_tree()` that states its document.
impl<DECLARATION, STORED, PLAINTEXT> IntoDeclaration<STORED, PLAINTEXT> for DECLARATION
where
    DECLARATION: Declaration + DeclaredOutput<HNil, HNil>,
{
    type Leaf = SealedValue;
    type Declaration = DECLARATION;

    fn into_declaration(self) -> DECLARATION {
        self
    }
}
