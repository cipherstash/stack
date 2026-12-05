//! The names that the code of `#[derive(EncryptTarget)]`,
//! `#[derive(DecryptSource)]` and `predicate!` uses. Not part of the API.
//!
//! The derive names each item here, and nowhere else in this crate. So when
//! an item moves to another module, only its line here changes.

pub use crate::contexts::type_name;
pub use crate::field_reference::json::predicate_checks;
pub use crate::field_reference::json::{
    ArrayElements, DeclaredPath, DocumentPaths, ElementArray, ElementMember, EqualityPath,
    JsonPathType, JsonScalarType, OrderedPath,
};
pub use crate::field_reference::{Place, QueryField, Root, ScopeInput, Takes, TakesAny};
pub use crate::json::{seal_field, seal_field_owned, JsonOptions, JsonQueries};
pub use crate::sem::TermError;
pub use crate::target::{
    check_indexes, passthrough, AcceptsContext, Bind, Borrowed, CallerContext, CheckedInput,
    DeclaredContext, DeclaredScopes, DecryptField, DecryptSource, Decryptable, Decryption,
    EncryptTarget, Encryption, ExpectedContext, IndexSpec, NoBind, NoScope, OptionalContext, Owned,
    Parts, RequiredContext, Scope, StoredContext, StoredParts, Zeroize,
};
pub use crate::{nonempty, Contexts, Error, FieldReference, Protected, SuppliedContext};
