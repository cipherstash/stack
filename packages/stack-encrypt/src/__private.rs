//! The names that the code of `#[derive(EncryptTarget)]`,
//! `#[derive(DecryptSource)]` and `predicate!` uses. Not part of the API.
//!
//! The derive names each item here, and nowhere else in this crate. So when
//! an item moves to another module, only its line here changes.

pub use crate::context::display::type_name;
pub use crate::context::{
    AcceptsContext, Bind, CallerContext, CheckedInput, DeclaredContext, DeclaredScopes, NoBind,
    NoScope, OptionalContext, Parts, RequiredContext, Scope, StoredParts,
};
/// The inputs of a `#[stash(context_field)]` record: the context it stores
/// on encrypt, and the check it runs on decrypt.
///
/// `StoredContext` and `ExpectedContext` are not part of the API. Only the
/// derives and the EQL types name them, and a caller passes a `NonEmpty<T>`
/// or nothing. They are public only because the derives emit code in other
/// crates that names them. The definitions are hidden too.
#[doc(hidden)]
pub use crate::context::{ExpectedContext, StoredContext};
pub use crate::field_reference::json::predicate_checks;
pub use crate::field_reference::json::{
    ArrayElements, DeclaredPath, DocumentPaths, ElementArray, ElementMember, EqualityPath,
    JsonPathType, JsonScalarType, OrderedPath,
};
pub use crate::field_reference::{Place, QueryField, Root, ScopeInput, Takes, TakesAny};
pub use crate::index::json::{seal_field, seal_field_owned, JsonOptions, JsonQueries};
pub use crate::index::TermError;
pub use crate::target::{
    check_indexes, passthrough, Borrowed, DecryptField, DecryptSource, Decryptable, Decryption,
    EncryptTarget, Encryption, IndexSpec, Owned, Zeroize,
};
pub use stack_encrypt_derive::segment_with_crate;

pub use crate::{nonempty, Contexts, Error, FieldReference, Protected, SuppliedContext};
