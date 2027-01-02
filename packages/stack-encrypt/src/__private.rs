//! What is not part of the API. This module has two things:
//!
//! - The names that the code of `#[derive(EncryptTarget)]`,
//!   `#[derive(DecryptSource)]`, `#[derive(QueryTarget)]`, and `predicate!`
//!   uses. The derive names each item here, and nowhere else in this
//!   crate. So when an item moves to another module, only its line here
//!   changes.
//! - `PrivateTrait`, the trait that only this crate implements. Code
//!   outside the crate cannot name it.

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

pub use crate::{nonempty, Contexts, Error, FieldReference, Protected, SuppliedContext};

/// The check of each plaintext of a stored struct: a scalar type, or an
/// `Option` of one.
pub use crate::output::stored::check_stored_plaintext;
/// The names that the code of a stored struct uses: a struct with
/// `#[stash(error = E)]`. `#[derive(EncryptTarget)]` writes its visitor,
/// its `Transcode` impl, and its way back, the `IntoOutput` impl.
pub use crate::output::stored::{
    AddComponent, ComponentOf, EncryptedFrom, KindOf, LabelsFromStored, LabelsOf, NoComponents,
    Offer, OutputComponents, SameLabels, StoredStruct, TakesComponent, TermsOf, VisitorError,
};
pub use crate::output::{
    AsValueKind, Ciphertext, Encrypted, IntoOutput, Label, OutputVisitor, OutputsReader, Path,
    Term, Transcode, UnsupportedShape, Visitor,
};
pub use crate::SealedValue;

/// The names that the `Declared` impl of a stored struct uses. Some of them
/// have the names of other items of this module, such as `Path`. So they
/// have a module of their own.
pub mod declared {
    pub use crate::context::{from_field, given, label, FromField, Given, Labelled, PathSegment};
    pub use crate::encrypt::{Bind, Declaration, Partition, Path};
    pub use crate::output::stored::{
        check_declared, Declared, DeclaredComponents, IndexedOf, SegmentOf,
    };
    pub use crate::segment;
}

/// The names that the code of a stored record uses: a struct with
/// `#[stash(record = User)]`. `#[derive(EncryptTarget)]` writes its
/// declaration, its visitor, its `Transcode` impl, and its way back, the
/// `IntoOutput` impl.
pub mod record {
    pub use recipher_aead::{field_key, NamedFields};

    pub use crate::encrypt::{
        passthrough, record, OnlyField, Passthrough, Record, RecordDeclaration, WithField,
    };
    pub use crate::output;
    pub use crate::output::stored::record::{
        check_field_read, check_only_field_record, check_passthrough, check_plaintext_field,
        check_record_fields, check_stored_field, declaration_of, only_field, segment_of,
        takes_field_name, FieldOutputOf, PassthroughVisitor, PlaintextFieldType, RecordParts,
    };
    pub use crate::output::stored::{DeclaredOutputOf, FieldReference, TranscodeError};
    pub use crate::output::{Entry, EntryVisitor, HCons, HNil, MapReader, Reader, SequenceReader};
    pub use crate::Encrypt;

    use crate::encrypt::RecordOutput;
    use crate::output::stored::Declared;

    /// The labels that the stored record `STORED` stores around its map,
    /// for the plaintext `PLAINTEXT`.
    pub type RecordLabelsOf<STORED, PLAINTEXT> =
        <<STORED as Declared<PLAINTEXT>>::Declaration as RecordOutput>::Labels;
}

/// The names that the code of a query struct uses: a struct that derives
/// `QueryTarget`. The derive writes its `Satisfies` impls, its
/// `DeclaredQuery` impls, its visitor, and its `Transcode` impl. It also
/// uses the names of a stored struct above, such as `EncryptedFrom`.
pub mod query {
    pub use crate::encrypt::{Declaration, DeclaredOutput, Encrypts, Queries};
    pub use crate::index::RangeQuery;
    pub use crate::output::stored::{TermKind, TranscodeError};
    pub use crate::output::{EncryptedQuery, HCons, HNil, NoCiphertext};
    pub use crate::query::{check_query_field, DeclaredQuery, QueryTermList, Satisfies};
}

pub(crate) use only_this_crate::PrivateTrait;

/// What only this crate can implement.
///
/// This module is private. `PrivateTrait` is exported from it to this
/// crate only. So code outside the crate cannot name the trait, although
/// the module around this one is public.
mod only_this_crate {
    use crate::NonEmpty;

    /// A trait that only this crate implements.
    ///
    /// Code outside the crate cannot name this trait. A public trait that
    /// has it as a supertrait cannot be implemented outside the crate.
    ///
    /// A type of this crate implements this trait in its own file.
    ///
    /// # The parameter
    ///
    /// Most traits use `PrivateTrait` with no parameter. A trait that this
    /// crate implements for every type of some kind uses a parameter of its
    /// own, as [`GivenValues`](crate::context::GivenValues) does. An impl
    /// for every type of some kind also covers the types of other crates.
    /// With a parameter of its own, that impl gives those types nothing
    /// that another trait accepts.
    pub trait PrivateTrait<For = ()> {}

    // The types of other crates that can be a part of a context.

    /// A value that is proven non-empty.
    impl<T> PrivateTrait for NonEmpty<T> {}

    /// An integer is never empty.
    macro_rules! integers {
        ($($integer:ty),*) => {$(
            impl PrivateTrait for $integer {}
        )*};
    }

    integers!(u8, u16, u32, u64, u128, i8, i16, i32, i64, i128);
}
