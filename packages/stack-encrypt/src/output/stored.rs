//! What a stored struct needs from the type of each of its fields.
//!
//! A stored struct is the form that a program writes for one encrypted
//! value, such as one column of a row. The derive `EncryptTarget` writes
//! both ways of it. The way in is a visitor that builds the struct from a
//! typed output. The way back is an `IntoOutput` impl, for
//! `decrypt_typed`.
//!
//! An *encrypted component* is one of the things an output has: the sealed
//! value, the path, one term, or one label. It is not a component of an
//! encryption context, such as the one [`given`](crate::context::given)
//! names.
//!
//! The type of each field says which encrypted component it stores, as a
//! field type tells serde how to read it. A field needs no attribute for
//! its component. Its type implements [`EncryptedFrom<T>`](EncryptedFrom)
//! for each plaintext `T` of the struct, and names the component as
//! [`EncryptedFrom::Component`]:
//!
//! | Encrypted component | The field takes | The engine type |
//! |---|---|---|
//! | [`SealedValue`] | the sealed value. One field only. | `SealedValue` |
//! | [`Path`] | the labelled path. At most one field. | `Path` |
//! | a term | one term, in the order of the terms | [`EqualityTerm`], [`OreTerm<T>`], [`OpeTerm<T>`], [`OreBlockTerm<T>`], [`MatchTerms<C>`] |
//! | a label | one label of its own kind | `TenantId<V>`, `UniqueId<V>` |
//! | a type that implements [`StoredLabels`] | every label, of any kind | none |
//!
//! The engine types store themselves. So a struct of those types needs no
//! type of its own. A crate that stores a component in another form
//! implements [`EncryptedFrom`] for its own field type, and names the
//! engine type as its component. An EQL type that stores a term as hex is
//! one.
//!
//! A field that stores no component of the output takes a default. A
//! version field is one: `#[stash(default = Self::VERSION)]`.
//!
//! The compiler checks the fields of each plaintext. These do not compile:
//!
//! - a field whose type stores no component;
//! - a second field for the sealed value or the path;
//! - a struct with no field for the sealed value;
//! - a field for every label beside a field for one label.
//!
//! The struct names its error with `#[stash(error = E)]`. Name
//! [`TranscodeError`], the error of this module, or a type of your own. The
//! code that the derive writes builds each refusal through
//! [`VisitorError`], so it never names a variant of `E`. `E` also converts
//! the error of each field's [`EncryptedFrom`] impl.
//!
//! A struct with `#[stash(path = ..)]` also has a declaration: the
//! declaration that encrypts each of its plaintexts into the struct. The
//! derive writes it as a [`Declared`] impl, from the attributes on the
//! struct and from the encrypted components of the fields. Each term field
//! adds the index of its term.
//! [`KeysetCipher::encrypt_stored`](crate::KeysetCipher::encrypt_stored)
//! and [`StackCipher::decrypt_stored`](crate::StackCipher::decrypt_stored)
//! encrypt and decrypt such a struct in one call. A `Vec` of such structs
//! has a declaration too, for a `Vec` of plaintexts.
//!
//! Only the sealed value is authenticated. The path, the terms, and the
//! labels are stored in the clear, beside it.
//!
//! The derive writes two ways to build a struct from an output.
//! `output.transcode::<Name>()` is checked: an output of another plaintext,
//! or with its terms in another order, does not compile.
//!
//! `output.read(NameVisitor::<T>::new())` takes an output of any type. Its
//! visitor makes no check of the plaintext. The visitor stores each term in
//! the field of its kind.
//!
//! The visitor gives a second term of one kind to the next field of that
//! kind, and a label the same way. So two `TenantId<u64>` fields take the
//! two tenants of an output, in the order of the fields. The visitor
//! refuses a term or a label that no field takes. Either no field stores
//! its kind, or each field of its kind already has one.
//!
//! Two later checks find a sealed value of another plaintext.
//! `into_output` checks the width of the sealed value for a plaintext of a
//! fixed width, before any key request. Decryption checks the opened value,
//! after the key request.
//!
//! Neither check refuses a plaintext with the same sealed form. A `String`
//! and an `Option<String>` that is not a null have one sealed form. So the
//! output of a `String`, read with the visitor for `Option<String>`, opens
//! as `Some`.
//!
//! [`EqualityTerm`]: crate::index::EqualityTerm
//! [`OreTerm<T>`]: crate::index::OreTerm
//! [`OpeTerm<T>`]: crate::index::OpeTerm
//! [`OreBlockTerm<T>`]: crate::index::OreBlockTerm
//! [`MatchTerms<C>`]: crate::index::MatchTerms
//!
//! # Example
//!
//! A field type that stores an equality term as text, in hex, and a stored
//! struct with a field of that type:
//!
//! ```
//! use stack_encrypt::index::EqualityTerm;
//! use stack_encrypt::output::stored::{EncryptedFrom, TranscodeError};
//! use stack_encrypt::target::EncryptTarget;
//! use stack_encrypt::SealedValue;
//!
//! /// An equality term as 64 hex digits.
//! #[derive(Debug, PartialEq)]
//! struct HexTerm(String);
//!
//! /// Hex that is not an equality term.
//! #[derive(Debug, PartialEq, thiserror::Error)]
//! #[error("the text is not the hex of an equality term")]
//! struct NotATerm;
//!
//! /// A struct that names `TranscodeError` converts the error of the field.
//! impl From<NotATerm> for TranscodeError {
//!     fn from(error: NotATerm) -> Self {
//!         TranscodeError::field(error)
//!     }
//! }
//!
//! /// An email as a row stores it, with its term in hex.
//! #[derive(EncryptTarget)]
//! #[stash(plaintext = String, error = TranscodeError)]
//! struct EmailRow {
//!     #[stash(default = Self::VERSION)]
//!     version: u8,
//!     sealed: SealedValue,
//!     hm: HexTerm,
//! }
//!
//! impl EmailRow {
//!     /// The version of each stored email.
//!     const VERSION: u8 = 1;
//! }
//!
//! /// A hex term stores the equality term of every plaintext.
//! impl<T> EncryptedFrom<T> for HexTerm {
//!     type Component = EqualityTerm;
//!     type Error = NotATerm;
//!
//!     fn from_component(term: EqualityTerm) -> Result<Self, NotATerm> {
//!         Ok(HexTerm(term.as_bytes().iter().map(|byte| format!("{byte:02x}")).collect()))
//!     }
//!
//!     fn try_into_component(self) -> Result<EqualityTerm, NotATerm> {
//!         let bytes = (0..self.0.len())
//!             .step_by(2)
//!             .map(|at| self.0.get(at..at + 2).and_then(|hex| u8::from_str_radix(hex, 16).ok()))
//!             .collect::<Option<Vec<u8>>>()
//!             .ok_or(NotATerm)?;
//!         EqualityTerm::try_from(bytes.as_slice()).map_err(|_| NotATerm)
//!     }
//! }
//!
//! let term = EqualityTerm::from_bytes([7; 32]);
//! let stored = <HexTerm as EncryptedFrom<String>>::from_component(term.clone())?;
//! assert_eq!(stored.0.len(), 64, "the term should be stored as 64 hex digits");
//! assert_eq!(
//!     <HexTerm as EncryptedFrom<String>>::try_into_component(stored)?,
//!     term,
//!     "the hex should read back as the term"
//! );
//!
//! let short = HexTerm("0707".to_owned());
//! assert_eq!(
//!     <HexTerm as EncryptedFrom<String>>::try_into_component(short),
//!     Err(NotATerm),
//!     "two bytes should not read back as an equality term"
//! );
//! # Ok::<(), NotATerm>(())
//! ```

mod components;
mod error;
mod field_reference;
mod query;
#[doc(hidden)]
pub mod record;

use core::convert::Infallible;

pub use error::TranscodeError;
pub use field_reference::{FieldQuery, FieldReference, IntoDeclaration};
#[doc(hidden)]
pub use query::{check_query_field, QueryKind, QueryTermList};

#[doc(hidden)]
pub use components::{
    check_declared, check_stored_plaintext, AddComponent, CiphertextKind, Collected, ComponentOf,
    ComponentsSoFar, DeclaredComponents, EncryptedComponent, FromStored, IndexedOf, KindOf,
    LabelKind, LabelsFromStored, LabelsKind, LabelsOf, Listed, Missing, NoComponents, Nothing,
    NothingKind, Offer, OutputComponents, PathKind, SameLabels, SegmentOf, StoredStruct,
    TakesComponent, TermIndex, TermIndexes, TermKind, TermsOf,
};

use crate::__private::PrivateTrait;
use crate::decrypt::{DecryptFold, ExpectedOf};
use crate::encrypt::{sequence, Declaration, DeclaredOutput, Each, ElementDeclaration, Encrypts};
#[cfg(doc)]
use crate::output::Path;
use crate::output::{
    DeserializeLabel, HNil, IntoOutput, Label, Transcode, UnsupportedShape, Visitor,
};
#[cfg(doc)]
use crate::SealedValue;
use crate::SealedValueError;

/// A field type of a stored struct that is encrypted from a plaintext of
/// the type `PLAINTEXT`, as one encrypted component of its output.
///
/// A path and a label also implement this trait. Neither is encrypted. Each
/// is a component of the output of an encrypted `PLAINTEXT`.
///
/// A field type whose `Component` is `Nothing` is no component of the
/// output. The visitor builds the field with `from_component(Nothing)`. The
/// way back takes `Nothing` from `try_into_component` and drops it. The
/// schema version of an EQL type is one: its `from_component` returns its
/// default. A field with `#[stash(default = ..)]` needs no impl of this
/// trait.
///
/// The derive `EncryptTarget` reads the component of each field from this
/// trait, so a field needs no attribute for it.
/// [`EncryptedFrom::Component`] is the engine type of the component, such
/// as [`SealedValue`] for the sealed value or
/// [`EqualityTerm`](crate::index::EqualityTerm) for an equality term. The
/// visitor gives the field its component with `from_component`. The way
/// back takes the component out again with `try_into_component`.
///
/// `PLAINTEXT` is a plaintext of the struct, such as `String`. Most field
/// types store their component for every plaintext. An order term stores
/// its component for its own plaintext only: an order index has no term
/// for a null. So `OreBlockTerm<String>` stores a component of a `String`,
/// and not of an `Option<String>`. Match terms, `MatchTerms<C>`, store a
/// component of a `String` only.
///
/// The engine types store themselves. A crate that stores a component in
/// another form implements this trait for its own type. See the
/// [module docs](self) for the encrypted components, and for an example.
#[diagnostic::on_unimplemented(
    message = "`{Self}` does not store a component of an encrypted `{PLAINTEXT}`",
    label = "this field stores no component of the output",
    note = "the type of a field says which encrypted component it stores: `SealedValue` the sealed value, `Path` the labelled path, a term such as `EqualityTerm` one term, a label such as `TenantId<u64>` one label, and a type that implements `StoredLabels` every label",
    note = "a field that stores no component of the output takes a default, such as `#[stash(default = Self::VERSION)]` on a version field",
    note = "an order term, such as `OreBlockTerm<T>`, has no term for a null: it stores a component of the plaintext `T` only"
)]
pub trait EncryptedFrom<PLAINTEXT>: Sized {
    /// The engine type of the encrypted component that the field stores,
    /// such as [`SealedValue`].
    type Component: EncryptedComponent;

    /// Why the field cannot store its component, or cannot give it back.
    /// The error of the struct converts it.
    type Error;

    /// The field that stores `component`.
    ///
    /// # Errors
    ///
    /// The error of the field type when it cannot store the component, such
    /// as a path of three segments in a field that stores two.
    fn from_component(component: Self::Component) -> Result<Self, Self::Error>;

    /// The component that this field stores.
    ///
    /// # Errors
    ///
    /// The error of the field type when what it stores is not a value of
    /// its component, such as text that is not base64.
    fn try_into_component(self) -> Result<Self::Component, Self::Error>;
}

/// A stored struct that one declaration encrypts a `PLAINTEXT` into, and
/// decrypts a `PLAINTEXT` from.
///
/// `#[derive(EncryptTarget)]` writes one impl for each
/// `#[stash(plaintext = PLAINTEXT)]` of a stored struct with
/// `#[stash(path = ..)]`. The declaration is a static declaration: its
/// type is the type that the same declaration written by hand has. The
/// derive builds it from the attributes on the struct and from the types
/// of the fields:
///
/// - the plaintext, with `ciphertext().of::<PLAINTEXT>()`;
/// - one index for each field whose encrypted component is a term, in the
///   order of the fields, such as `equality()` for an [`EqualityTerm`],
///   and `matching().under::<C>()` for a `MatchTerms<C>`;
/// - the segment of `path`, as a label when a field stores the [`Path`];
/// - the partition and the bind of `partition(..)` and `bind(..)`.
///
/// `path` takes one segment, because a path has one segment for each node.
/// A stored struct with a `path`, encrypted alone, has no parent in its
/// context. A value under a parent is a field of a record, and the record
/// states the segment of the parent. As the type of a field of a stored
/// record, the struct is under the segment of the record. The field states
/// its own segment.
///
/// The derive checks, when the program compiles, that the struct stores
/// the typed output of its declaration. A labelled partition with no field
/// for its label does not compile. Nor does a field of a label with no
/// labelled partition or bind of its kind.
///
/// A struct with no `path` gets no impl. An EQL type alone is such a
/// struct: it has no table and no column.
///
/// The derive writes the impls of this trait. `stack_encrypt` has a hidden
/// impl of this trait for every type. The plaintext of that impl is a type
/// that has no value. So two forms do not compile:
///
/// - a generic impl written by hand, such as
///   `impl<P> Declared<P> for Note`. The impl overlaps the hidden impl.
/// - `Note::declaration()`, even for a struct with one plaintext. Two impls
///   apply to the call, and the call does not name the plaintext.
///
/// Two calls use the impl, and name neither the trait nor the declaration:
///
/// - [`KeysetCipher::encrypt_stored`](crate::KeysetCipher::encrypt_stored)
///   encrypts a `PLAINTEXT` into the struct that the `let` names;
/// - [`StackCipher::decrypt_stored`](crate::StackCipher::decrypt_stored)
///   decrypts the struct into the `PLAINTEXT` that the `let` names.
///
/// Code that composes the declaration with others names the plaintext in
/// the call: `<Note as Declared<String>>::declaration()`. The two calls
/// send the same key requests as that declaration on the typed route.
///
/// [`EqualityTerm`]: crate::index::EqualityTerm
///
/// # Example
///
/// A note of a tenant. The caller gives the tenant and the ID of the note
/// at each call. The note stores both as labels. The note stores its path
/// too, so the segment of the path is a label.
///
/// ```
/// use stack_encrypt::context::{TenantId, UniqueId};
/// use stack_encrypt::index::EqualityTerm;
/// use stack_encrypt::output::stored::TranscodeError;
/// use stack_encrypt::output::Path;
/// use stack_encrypt::target::EncryptTarget;
/// use stack_encrypt::{SealedValue, StackCipher};
///
/// /// A note as a row stores it.
/// #[derive(EncryptTarget)]
/// #[stash(plaintext = String, error = TranscodeError)]
/// #[stash(path = "notes", partition(label, TenantId<u64>), bind(label, UniqueId<u64>))]
/// struct Note {
///     #[stash(default = Self::VERSION)]
///     version: u8,
///     path: Path,
///     sealed: SealedValue,
///     hm: EqualityTerm,
///     tenant: TenantId<u64>,
///     id: UniqueId<u64>,
/// }
///
/// impl Note {
///     /// The version of each stored note.
///     const VERSION: u8 = 1;
/// }
///
/// # tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap().block_on(async {
/// // `with_detected_credentials` reads the credentials from the environment,
/// // or from the profile that `npx stash auth login` writes.
/// # #[cfg(feature = "http")]
/// # async fn with_zerokms() -> Result<(), stack_encrypt::Error> {
/// let cipher = StackCipher::with_detected_credentials().await?;
/// # drop(cipher); Ok(()) }
/// # let cipher = StackCipher::builder().kms(stack_encrypt::kms::FakeDataKeySource::new()).init().await?;
/// // The call runs the declaration written by hand as
/// // `ciphertext().of::<String>().index(equality())`, then
/// // `.path(label(segment!("notes")))`, then
/// // `.partition(label(given::<TenantId<u64>>()))`, then
/// // `.bind(label(given::<UniqueId<u64>>()))`.
/// let note: Note = cipher
///     .default_keyset()
///     .encrypt_stored(String::from("call Ada"))
///     .with_partition(TenantId(42u64))
///     .with_bind(UniqueId(7u64))
///     .await?;
/// assert_eq!(note.tenant, TenantId(42), "the note should store the tenant");
/// assert_eq!(note.id, UniqueId(7), "the note should store its ID");
/// assert_eq!(note.path, Path::from_texts(["notes"])?, "the note should store its path");
///
/// // Later, the program reads the note back and opens it. Each label is
/// // checked against what the caller expects.
/// let text: String = cipher
///     .decrypt_stored(note)
///     .expect(TenantId(42u64))
///     .expect(UniqueId(7u64))
///     .await?;
/// assert_eq!(text, "call Ada", "the note should open to the text");
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// # }).unwrap();
/// ```
#[diagnostic::on_unimplemented(
    message = "`{Self}` is not encrypted from a `{PLAINTEXT}`",
    label = "`{Self}` is not a stored struct with a path and `#[stash(plaintext = {PLAINTEXT})]`",
    note = "`#[derive(EncryptTarget)]` writes one impl for each `#[stash(plaintext = ..)]` on a stored struct with `#[stash(path = ..)]`, such as a `String` and not a `&str`",
    note = "a `Vec` of stored structs is encrypted from a `Vec` of plaintexts",
    note = "an EQL type alone has no table and no column, so it has no impl"
)]
pub trait Declared<PLAINTEXT>: Sized {
    /// The declaration that encrypts a `PLAINTEXT` into this struct, and
    /// decrypts a `PLAINTEXT` from it. Its typed output is the output that
    /// the struct is built from.
    type Declaration: Declaration + DeclaredOutput<HNil, HNil>;

    /// The declaration of this struct, for the plaintext `PLAINTEXT`.
    fn declaration() -> Self::Declaration;
}

/// A stored type with `OPERAND` as the query struct of the operator `OP`.
///
/// The impl states a pair and nothing else, as `PartialEq<str> for String`
/// does. A column of EQL's `TextEq` is compared with `=` through a
/// `TextEqQuery`. So `TextEq` has `Satisfies<op::Eq, TextEqQuery>`. How the
/// query struct is built is its own [`DeclaredQuery`] impl.
///
/// A call of [`encrypt_with`](crate::KeysetCipher::encrypt_with) with the
/// query of a field reads the stored type of the field. The compiler then
/// finds the query struct from the one impl of this trait for that type
/// and operator. So the call needs no type on the `let`. A stored type
/// with two query structs for one operator needs the type on each `let`.
///
/// The query struct states the plaintext of its query ([`DeclaredQuery`]).
/// The value given to the call picks that impl.
///
/// `#[derive(QueryTarget)]` on the query struct writes this impl for each
/// pair of `#[stash(satisfies(OP = Stored))]`.
pub trait Satisfies<OP, OPERAND> {}

/// The declaration of the query that builds this query struct from a
/// `PLAINTEXT`, with the declaration `FIELD` of a field, for the operator
/// `OP`.
///
/// A stored struct states its declaration with [`Declared`]. A query struct
/// has no path of its own, so it takes the declaration of the field that
/// it queries. The query has the path and the partition of the field.
///
/// `PLAINTEXT` is the plaintext of the query, and not of the field. A
/// query of an email takes a `String`. A query of `op::Between` on an age
/// takes a pair of two bounds, `(u32, u32)`. The query struct has one impl
/// for each plaintext that it is encrypted from.
///
/// [`encrypt_with`](crate::KeysetCipher::encrypt_with) picks the impl
/// from the value that it is given. A borrow picks the impl of its owned
/// type, as a field reference's query takes it
/// ([`QueryInput`](crate::field_reference::QueryInput)). So a `&str`
/// picks the impl for a `String`.
///
/// The declaration chooses the terms that the query derives. It encrypts
/// a `PLAINTEXT`. A query struct with one term field takes the query of
/// the field for `OP`: `field.query::<OP>()`. The output of the
/// declaration is an [`EncryptedQuery`](crate::output::EncryptedQuery).
/// The struct is built from that output with its [`Transcode`] impl, with
/// the leaf [`NoCiphertext`](crate::output::NoCiphertext).
///
/// `#[derive(QueryTarget)]` writes this impl for each operator of
/// `#[stash(satisfies(..))]` and each `#[stash(plaintext = ..)]`, and the
/// `Transcode` impl.
pub trait DeclaredQuery<FIELD, OP, PLAINTEXT>: Sized {
    /// The declaration of the query that builds this struct.
    type Declaration: Declaration + DeclaredOutput<HNil, HNil> + Encrypts<PLAINTEXT>;

    /// The declaration of the query of `field` that builds this struct.
    fn declaration(field: FIELD) -> Self::Declaration;
}

// The type aliases of the stored calls. Each name has one meaning.

/// The typed output of `DECLARATION`.
pub(crate) type TypedOutputOf<DECLARATION> = <DECLARATION as DeclaredOutput<HNil, HNil>>::Output;

/// The typed output of the declaration of `STORED`, as [`Declared`] states
/// it for the plaintext `PLAINTEXT`.
///
/// It is public for the code that the derive writes, and hidden from the
/// docs: no program names it itself.
#[doc(hidden)]
pub type DeclaredOutputOf<STORED, PLAINTEXT> =
    <<STORED as Declared<PLAINTEXT>>::Declaration as DeclaredOutput<HNil, HNil>>::Output;

/// The declaration of the stored value `STORED`, as [`Declared`] states
/// it for the plaintext `PLAINTEXT`.
pub(crate) type StoredDeclarationOf<STORED, PLAINTEXT> =
    <STORED as Declared<PLAINTEXT>>::Declaration;

/// The labels that a decrypt call of `STORED` expects, before any
/// `expect`.
pub(crate) type StoredExpectedOf<STORED, PLAINTEXT> =
    ExpectedOf<StoredDeclarationOf<STORED, PLAINTEXT>>;

/// The given partitions that decryption under `DECLARATION` takes again:
/// the ones that are not labels.
pub(crate) type DecryptPartitionsOf<DECLARATION> = <DECLARATION as DecryptFold>::DecryptPartitions;

/// The given binds that decryption under `DECLARATION` takes again: the
/// ones that are not labels.
pub(crate) type DecryptBindsOf<DECLARATION> = <DECLARATION as DecryptFold>::DecryptBinds;

/// The error of the visitor that builds `STORED` from `OUTPUT`, with the
/// leaf `LEAF`.
pub(crate) type VisitorErrorOf<STORED, LEAF, OUTPUT> =
    <<STORED as Transcode<LEAF, OUTPUT>>::Visitor as Visitor<LEAF>>::Error;

/// The error of `STORED` when it does not give back `OUTPUT`.
pub(crate) type IntoOutputErrorOf<STORED, OUTPUT> = <STORED as IntoOutput<OUTPUT>>::Error;

/// The plaintext of a hidden [`Declared`] impl that every type has.
///
/// No value has this type. So the impl is never called.
///
/// With the impl, the compiler does not infer the plaintext of a call of
/// [`decrypt_stored`](crate::StackCipher::decrypt_stored) from the struct.
/// The plaintext type is not inferred until the `let` names it, even for a
/// struct with one plaintext. So the compiler prints the message of the
/// bound that a call lacks, such as a missing `expect`. Without the impl,
/// the compiler prints only that the call is not a future.
#[doc(hidden)]
pub enum NoPlaintext {}

/// The declaration of the hidden [`Declared`] impl for [`NoPlaintext`].
/// Nothing encrypts or decrypts through it.
#[doc(hidden)]
#[derive(Debug, Clone, Copy)]
pub struct NoDeclaration;

impl PrivateTrait for NoDeclaration {}

/// The declaration takes nothing from the caller.
impl Declaration for NoDeclaration {
    type GivenPartitions = ();
    type GivenBinds = ();
}

/// The output has no value, as the plaintext has none.
impl DeclaredOutput<HNil, HNil> for NoDeclaration {
    type Output = NoPlaintext;
}

/// Every type is declared for the plaintext that has no value.
impl<STORED> Declared<NoPlaintext> for STORED {
    type Declaration = NoDeclaration;

    fn declaration() -> NoDeclaration {
        NoDeclaration
    }
}

/// A batch: a `Vec` of stored structs, encrypted from a `Vec` of
/// plaintexts. Each element of the `Vec` is one stored value, under one
/// declaration.
///
/// A value that the caller gives is given to every element: a partition
/// and a bind alike. So a batch with `.with_bind(UniqueId(7u64))` binds
/// every element to the ID 7, and each element opens only with that ID.
///
/// A bind that is the same for the whole batch is such a value. A unique
/// ID of each element is not. A stored record reads such an ID from a
/// field of its plaintext, with `bind(UniqueId<u64> = field(id))`. Then
/// each record of the batch is bound to its own ID.
///
/// Encryption makes one request to generate the keys of the whole batch.
/// Decryption makes one request to retrieve the keys for each keyset that
/// the elements were sealed under.
///
/// `recipher_aead` builds the `Vec` from its outputs, and gives the
/// outputs back, through the `Transcode` and `IntoOutput` impls of `Vec`.
impl<PLAINTEXT, STORED> Declared<Vec<PLAINTEXT>> for Vec<STORED>
where
    STORED: Declared<PLAINTEXT>,
    STORED::Declaration: ElementDeclaration + Clone,
{
    type Declaration = Each<STORED::Declaration>;

    fn declaration() -> Self::Declaration {
        sequence().each(STORED::declaration())
    }
}

/// A field type that stores every label of one encrypted value, of any
/// kind, under its key.
///
/// The visitor starts from `Default::default()` and adds each label of the
/// output with `with_label`. The way back reads each label of the output's
/// type with `label`. A struct with such a field is built from an output
/// with any labels. An EQL type implements it for its map of labels,
/// stored as `"l": {"tenant_id": 42}`.
///
/// The type names itself as its encrypted component:
/// `impl<T> EncryptedFrom<T> for JsonLabels` with
/// `type Component = JsonLabels`.
///
/// ```
/// use std::collections::BTreeMap;
///
/// use stack_encrypt::context::{TenantId, UniqueId};
/// use stack_encrypt::output::stored::{EncryptedFrom, StoredLabels};
/// use stack_encrypt::output::{DeserializeLabel, Label};
///
/// /// Each label as the JSON of its value, under its key.
/// #[derive(Default)]
/// struct JsonLabels(BTreeMap<&'static str, String>);
///
/// impl StoredLabels for JsonLabels {
///     type Error = String;
///
///     fn with_label<LABEL>(mut self, label: &LABEL) -> Result<Self, String>
///     where
///         LABEL: Label,
///     {
///         let json = serde_json::to_string(label.value()).map_err(|error| error.to_string())?;
///         match self.0.insert(LABEL::KEY, json) {
///             Some(_) => Err(format!("two labels under `{}`", LABEL::KEY)),
///             None => Ok(self),
///         }
///     }
///
///     fn label<LABEL>(&self) -> Result<LABEL, String>
///     where
///         LABEL: DeserializeLabel,
///     {
///         let json = self.0.get(LABEL::KEY).ok_or(format!("no label under `{}`", LABEL::KEY))?;
///         LABEL::deserialize_label(&mut serde_json::Deserializer::from_str(json))
///             .map_err(|error| error.to_string())
///     }
/// }
///
/// /// The labels are their own component, for every plaintext.
/// impl<T> EncryptedFrom<T> for JsonLabels {
///     type Component = JsonLabels;
///     type Error = String;
///
///     fn from_component(labels: JsonLabels) -> Result<Self, String> {
///         Ok(labels)
///     }
///
///     fn try_into_component(self) -> Result<JsonLabels, String> {
///         Ok(self)
///     }
/// }
///
/// let labels = JsonLabels::default().with_label(&TenantId(42u64))?;
/// assert_eq!(labels.0.get("tenant_id").map(String::as_str), Some("42"), "the tenant should be stored");
/// assert_eq!(labels.label::<TenantId<u64>>()?, TenantId(42), "the tenant should read back");
/// assert!(labels.label::<UniqueId<u64>>().is_err(), "a label that is not stored should be refused");
/// assert!(labels.with_label(&TenantId(7u64)).is_err(), "a second tenant should be refused");
/// # Ok::<(), String>(())
/// ```
pub trait StoredLabels: Sized + Default {
    /// Why the field cannot store a label, or cannot give it back.
    type Error;

    /// This field with `label` added under its key.
    ///
    /// # Errors
    ///
    /// The error of the field type when it cannot store the label, such
    /// as a second label of one key.
    fn with_label<LABEL>(self, label: &LABEL) -> Result<Self, Self::Error>
    where
        LABEL: Label;

    /// The label of the kind `LABEL` that this field stores.
    ///
    /// # Errors
    ///
    /// The error of the field type when it stores no label of that kind,
    /// or one whose value is not a value of `LABEL`.
    fn label<LABEL>(&self) -> Result<LABEL, Self::Error>
    where
        LABEL: DeserializeLabel;
}

/// The value of a label is not a value of the type of the field that
/// stores its kind, such as `-1` for a `TenantId<u64>`.
///
/// A field of one label reads the label of its key through the JSON of
/// its value, not through its type. So a label of a dynamic declaration,
/// whose value is a `DynamicValue`, is read as a `TenantId<u64>` too. A
/// value that is not a value of the field's type is refused with this
/// error. The error that a stored struct names converts it, through
/// [`VisitorError`]. It names the key of the label, such as `tenant_id`,
/// and not its value.
///
/// ```
/// use stack_encrypt::output::stored::LabelValueError;
///
/// let error = LabelValueError::new("tenant_id");
/// assert_eq!(error.key(), "tenant_id", "the error should name the kind of label");
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("the label `{key}` is not a value of the type of the field that stores it")]
pub struct LabelValueError {
    key: &'static str,
}

impl LabelValueError {
    /// The error for a label whose key is `key`, such as `tenant_id`.
    pub fn new(key: &'static str) -> Self {
        Self { key }
    }

    /// The key of the label, such as `tenant_id`.
    pub fn key(&self) -> &'static str {
        self.key
    }
}

/// The error of a stored struct: the refusals that the code of the derive
/// builds.
///
/// A struct names its error with `#[stash(error = E)]`. The visitor and
/// the way back return it. The code that the derive writes builds each
/// refusal with a method of this trait, so it never names a variant of
/// `E`. Each method is called for one refusal, such as an output with a
/// kind of term that no field stores.
///
/// The error also converts each error that the engine gives: a refused
/// shape, a refused label, and a refused sealed value. An engine type that
/// stores itself cannot fail, and gives [`Infallible`]. The error of a
/// field type of another crate, such as an EQL identifier, needs a `From`
/// impl too.
///
/// [`TranscodeError`] implements this trait, so a struct can name it and
/// write no error type. Implement it for a type of your own when the
/// refusals must fit an error that a crate already has:
///
/// ```
/// use core::convert::Infallible;
///
/// use stack_encrypt::output::stored::{LabelValueError, VisitorError};
/// use stack_encrypt::output::UnsupportedShape;
/// use stack_encrypt::SealedValueError;
///
/// /// Why a stored value is not built.
/// #[derive(Debug, PartialEq)]
/// enum StoredError {
///     /// A component that the struct stores is missing.
///     Missing(&'static str),
///     /// A component that the struct does not store.
///     NotStored(&'static str),
///     /// Any other refusal.
///     Refused(String),
/// }
///
/// impl VisitorError for StoredError {
///     fn path_missing() -> Self { Self::Missing("path") }
///     fn path_not_stored() -> Self { Self::NotStored("path") }
///     fn ciphertext_missing() -> Self { Self::Missing("ciphertext") }
///     fn term_missing(field: &'static str) -> Self { Self::Missing(field) }
///     fn term_not_stored(term: &'static str) -> Self { Self::NotStored(term) }
///     fn label_missing(key: &'static str) -> Self { Self::Missing(key) }
///     fn label_not_stored(key: &'static str) -> Self { Self::NotStored(key) }
/// }
///
/// impl From<UnsupportedShape> for StoredError {
///     fn from(error: UnsupportedShape) -> Self { Self::Refused(error.to_string()) }
/// }
/// impl From<Infallible> for StoredError {
///     fn from(never: Infallible) -> Self { match never {} }
/// }
/// impl From<LabelValueError> for StoredError {
///     fn from(error: LabelValueError) -> Self { Self::Refused(error.to_string()) }
/// }
/// impl From<SealedValueError> for StoredError {
///     fn from(error: SealedValueError) -> Self { Self::Refused(error.to_string()) }
/// }
///
/// assert_eq!(StoredError::term_missing("hm"), StoredError::Missing("hm"), "the field should be named");
/// ```
pub trait VisitorError:
    From<UnsupportedShape> + From<Infallible> + From<LabelValueError> + From<SealedValueError>
{
    /// The struct stores a path, and the output has none.
    fn path_missing() -> Self;

    /// The output has a labelled path. The struct has no field for it.
    fn path_not_stored() -> Self;

    /// The struct stores a sealed value, and the output has none.
    fn ciphertext_missing() -> Self;

    /// The output has no term for the field named `field`.
    fn term_missing(field: &'static str) -> Self;

    /// No field takes a term of the output. `term` is the Rust type of the
    /// term, from [`std::any::type_name`]. Either no field stores its kind,
    /// or each field of its kind already has a term.
    fn term_not_stored(term: &'static str) -> Self;

    /// The output has no label whose key is `key` for a field of the
    /// struct.
    ///
    /// A struct with two fields of one kind of label gets this refusal from
    /// an output with one label of that kind. The first field takes the
    /// label, and the second field gets none.
    fn label_missing(key: &'static str) -> Self;

    /// No field takes the label of the output whose key is `key`. Either
    /// no field stores its kind, or each field of its kind already has a
    /// label.
    fn label_not_stored(key: &'static str) -> Self;
}
