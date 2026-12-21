//! The declaration of each built-in target, and the conversions between a
//! target and what its declaration stores.
//!
//! Each built-in target has one declaration. The path of the declaration
//! comes from the caller: one to four segments, each a
//! `label(given::<PathSegment>())`. The type `Segments` says how many:
//!
//! | Target | Declaration, before the path | What it stores |
//! |---|---|---|
//! | [`StackCipherText`] | `ciphertext()` | `c`, then `path` |
//! | [`EqualityTerm`] | `equality()` | `eq` |
//! | [`MatchTerms<O>`] | `matching()` with the options of `O`: [`MatchConfig::options`] and [`MatchConfig::expected_tokens`] | `match` |
//! | [`OreTerm<T>`] | `ore::<T>()` | `ore` |
//! | [`OpeTerm<T>`] | `ope::<T>()` | `ope` |
//! | [`OreBlockTerm<T>`] | `ore_block::<T>()` | `ore_block` |
//! | [`Encrypted<Terms>`] | `ciphertext()` with the index of each term | `c`, `path`, then each term |
//! | [`JsonDocument`] | `json_tree()` | `json`, then `path` |
//! | `Option<T>` | The declaration of `T` | Nothing for a `None` |
//! | `Vec<T>` | `sequence().each(..)` of the declaration of `T` | A sequence |
//!
//! The options of a [`JsonDocument`] are the default options, as for the
//! older target. [`DeclaredJsonTarget`] takes other options.
//!
//! A [`JsonDocument`] is not encrypted from an `Option`, because a `None`
//! stores no document. An `Option<JsonDocument>` takes an `Option`.
//!
//! For one keyset, value, and context, a target from its declaration has
//! the key descriptor and the AAD of the older target. Each term has the
//! bytes of the older term. A block ORE term has a random nonce, so it
//! orders as the older term does.
//!
//! The older context is the path, nested from the left. So
//! `(users, email)` is the path `("users", "email")`.
//! `nonempty!("a").with("b").with("c")` is the path `("a", "b", "c")`.
//! A [`Label`](crate::context::Label) of two segments is a path too. A
//! label of three or four segments is one flat list, not a path.
//!
//! An older context with no path stays on the older traits. That is an
//! integer, a scope, a bind, more than four parts, or text that breaks
//! the rule of [`PathSegment`].
//!
//! These targets and sources stay on the older traits too:
//!
//! - [`SealedValue`](crate::SealedValue). Its context is optional, so it
//!   is not a path.
//! - A `Vec` of `Option`s. No declaration stores nothing for an element.
//! - The JSON targets that read a part of a stored document:
//!   [`JsonExtracted`](crate::index::json::JsonExtracted),
//!   [`JsonChild`](crate::index::json::JsonChild), and
//!   [`JsonSubtree`](crate::index::json::JsonSubtree).
//! - The sources that only the older traits take. [`MatchTerms`] takes
//!   any `AsRef<str>` there, such as a `Box<str>`. Its declaration takes a
//!   `String`, a `&str`, or a `&String`.
//!
//! A target is built from the stored value with
//! [`from_stored`](DeclaredTarget::from_stored). The path is a label of the
//! stored value. The target has no place for it. So the target drops
//! it, and [`into_stored`](DeclaredSource::into_stored) takes it back from
//! the caller.
//!
//! `from_stored` refuses a stored value that its declaration does not
//! store. The refusal is an [`Error::Input`] with the [`Reason`] of the
//! node, or an [`Error::Term`] with the cause in the bytes of a term. It
//! is never [`Error::OpenedType`]: no ciphertext is opened.
//!
//! The traits here are hidden. The older traits stay until the
//! [`EncryptTarget`](super::EncryptTarget) and
//! [`DecryptSource`](super::DecryptSource) traits take a declaration.

use std::collections::BTreeMap;
use std::marker::PhantomData;

use recipher_aead::EncryptMap;
use stack_kms::MaybeSend;
use zeroize::Zeroize;

use crate::__private::PrivateTrait;
use crate::cipher::CipherRef;
use crate::context::{given, label, AtMostFour, Given, GivenSegments, Labelled, PathSegment, PATH};
use crate::decrypt::{DecryptionDeclaration, Decrypts};
use crate::encrypt::adapters::EachIndexAlone;
use crate::encrypt::operations::{stored_bytes, stored_document};
use crate::encrypt::{
    outputs, Ciphertext, Each, ElementDeclaration, EncryptionDeclaration, Encrypts,
    IndexDeclaration, Indexed, OrderIndex, OrderValue, Path,
};
use crate::error::refusal::{self, Reason};
use crate::index::json::{JsonDocument, JsonOptions, JsonPlaintext, JsonTree};
use crate::index::{
    EqualityTerm, MatchConfig, MatchIndex, MatchTerms, OpeTerm, OreBlockTerm, OreTerm,
    TermBytesError, TermError,
};
use crate::target::{Encrypted, Equality, IndexSpec, Ope, Ore, OreBlock};
use crate::{
    AsJson, CipherText, Decrypt, Error, KeysetCipher, PassthroughFrame, Pending, StackCipherText,
};

/// A path segment that the caller gives: a label, stored under `path`.
type CallerSegment = Labelled<Given<PathSegment>>;

/// The path that a built-in target takes from the caller: one to four
/// segments. The list has one [`PathSegment`] for each segment, as
/// [`GivenSegments`] does.
///
/// Only this crate implements this trait.
#[doc(hidden)]
pub trait CallerPath: AtMostFour + 'static {
    /// The declaration `D` under this path.
    type On<D>;

    /// `declaration` under this path: one segment from the caller for each
    /// slot of the list.
    fn on<D>(declaration: D) -> Self::On<D>;
}

impl CallerPath for (PathSegment, ()) {
    type On<D> = Path<D, CallerSegment>;

    fn on<D>(declaration: D) -> Self::On<D> {
        Path(declaration, label(given()))
    }
}

/// `CallerPath` for a list of two to four segments: the path of the
/// shorter list, then one more segment.
macro_rules! longer_caller_paths {
    ($($shorter:ty),+ $(,)?) => {$(
        impl CallerPath for (PathSegment, $shorter) {
            type On<D> = Path<<$shorter as CallerPath>::On<D>, CallerSegment>;

            fn on<D>(declaration: D) -> Self::On<D> {
                Path(<$shorter>::on(declaration), label(given()))
            }
        }
    )+};
}

longer_caller_paths!(
    (PathSegment, ()),
    (PathSegment, (PathSegment, ())),
    (PathSegment, (PathSegment, (PathSegment, ()))),
);

/// The parameter of [`PrivateTrait`] for [`DeclaredTarget`].
///
/// Each impl of the marker has the bounds of its impl of the trait. So no
/// crate can implement the trait for another source, or for a target that
/// this crate names.
#[doc(hidden)]
pub struct AsDeclaredTarget<S, Segments>(PhantomData<fn() -> (S, Segments)>);

/// The parameter of [`PrivateTrait`] for [`DeclaredSource`].
///
/// Each impl of the marker has the bounds of its impl of the trait, as for
/// [`AsDeclaredTarget`].
#[doc(hidden)]
pub struct AsDeclaredSource<P, Segments>(PhantomData<fn() -> (P, Segments)>);

/// A built-in target, encrypted from an `S` by its declaration. The path
/// of the declaration comes from the caller, as the list `Segments` says.
///
/// The swap of the older traits renames this trait to
/// [`EncryptTarget`](super::EncryptTarget). Only this crate implements this
/// trait.
#[doc(hidden)]
pub trait DeclaredTarget<S, Segments>:
    Sized + 'static + PrivateTrait<AsDeclaredTarget<S, Segments>>
where
    Segments: CallerPath,
{
    /// The declaration of this target. For an `Option<T>`, it is the
    /// declaration of `T`: a `None` does not reach it.
    type Declaration: EncryptionDeclaration<GivenPartitions = (), GivenBinds = (), GivenPaths = Segments>
        + 'static;

    /// What the declaration stores. An `Option<T>` stores an `Option` of
    /// it.
    type Stored;

    /// The declaration of this target.
    fn declaration() -> Self::Declaration;

    /// This target, built from what its declaration stored.
    ///
    /// # Errors
    ///
    /// An [`Error::Input`] when the declaration does not store `stored`.
    /// Its reason is one of these:
    ///
    /// - [`Reason::OutputsNotMap`] when `stored` is not a map;
    /// - [`Reason::RepeatedKey`] when a key is in it twice;
    /// - [`Reason::NoCiphertextNode`], [`Reason::NoLabelNode`], or
    ///   [`Reason::NoTermNode`] when a node that the declaration stores is
    ///   missing;
    /// - [`Reason::NotLabel`] when the node under `path` is not a label;
    /// - [`Reason::ExtraNode`] for a node that the declaration does not
    ///   store;
    /// - [`Reason::NotAnArray`] when a `Vec` is not a sequence;
    /// - [`Reason::NotJsonDocument`] when a JSON document is not the text
    ///   of a stored document.
    ///
    /// An [`Error::Term`] with [`TermError::Bytes`] when the bytes of a
    /// term are not a term of its type. No ciphertext is opened, so the
    /// error is never [`Error::OpenedType`] or [`Error::Aead`].
    fn from_stored(stored: Self::Stored) -> Result<Self, Error>;

    /// `source`, encrypted by the declaration of this target under `path`,
    /// as this target.
    ///
    /// The call makes at most one key request: a key for each ciphertext. An
    /// `Option<T>` of `None` stores nothing, and requests no key. The
    /// `Pending` fails with [`Error::PathSegment`], before any key is
    /// requested, when a segment of `path` breaks the rule of a segment.
    fn encrypt_declared<'a, K, V>(
        source: S,
        keyset: &'a KeysetCipher<'_, K>,
        path: V,
    ) -> Pending<'a, Self, K>
    where
        K: 'static,
        V: GivenSegments<Segments>;
}

/// A built-in target that contains a ciphertext, decrypted into a `P` by its
/// declaration. The path of the declaration comes from the caller, as the
/// list `Segments` says.
///
/// The swap of the older traits renames this trait to
/// [`DecryptSource`](super::DecryptSource). Only this crate implements
/// this trait.
#[doc(hidden)]
pub trait DeclaredSource<P, Segments>:
    Sized + 'static + PrivateTrait<AsDeclaredSource<P, Segments>>
where
    Segments: CallerPath,
{
    /// The declaration of this target. For an `Option<T>`, it is the
    /// declaration of `T`: a `None` does not reach it.
    type Declaration: DecryptionDeclaration<DecryptPartitions = (), DecryptBinds = (), GivenPaths = Segments>
        + 'static;

    /// What the declaration stores. An `Option<T>` stores an `Option` of
    /// it.
    type Stored;

    /// The declaration of this target.
    fn declaration() -> Self::Declaration;

    /// What the declaration of this target stores for it, under `path`.
    ///
    /// # Errors
    ///
    /// An internal error when the label of `path` has no frame. Text always
    /// has one, so no call reaches it.
    fn into_stored<V>(self, path: V) -> Result<Self::Stored, Error>
    where
        V: GivenSegments<Segments> + Clone;

    /// This target, decrypted by its declaration under `path`.
    ///
    /// The call makes at most one key request: a key for each ciphertext. An
    /// `Option<T>` of `None` decrypts to `None`, and requests no key. The
    /// `Pending` fails with [`Error::PathSegment`], before any key is
    /// requested, when a segment of `path` breaks the rule of a segment.
    fn decrypt_declared<'a, K, V>(
        self,
        cipher: impl Into<CipherRef<'a, K>>,
        path: V,
    ) -> Pending<'a, P, K>
    where
        K: 'a,
        V: GivenSegments<Segments> + Clone;
}

// =============================================================================
// What a declaration stores
// =============================================================================

/// The outputs of a value that the declaration of a built-in target
/// stored, apart.
#[doc(hidden)]
#[derive(Default)]
pub struct StoredOutputs {
    /// The sealed value under `c`, when there is one.
    ciphertext: Option<StackCipherText>,
    /// The frame of the label under `path`, when there is one.
    path: Option<PassthroughFrame>,
    /// The bytes of each term, under the key of its index. A map, so that
    /// a key is found without a scan of the keys before it.
    terms: BTreeMap<String, Vec<u8>>,
}

impl StoredOutputs {
    /// The outputs of `stored`.
    ///
    /// # Errors
    ///
    /// - `outputs_not_map` when `stored` is not a map;
    /// - the refusals of [`with`](Self::with).
    fn read(stored: StackCipherText) -> Result<Self, Error> {
        let CipherText::Map(entries) = stored else {
            return Err(refused(Reason::OutputsNotMap));
        };
        entries
            .into_iter()
            .try_fold(Self::default(), |outputs, (key, node)| {
                outputs.with(key, node)
            })
    }

    /// These outputs, with `node` under `key`.
    ///
    /// # Errors
    ///
    /// - `repeated_key` when these outputs have a node under `key`;
    /// - `not_label` when the node under `path` is not a label;
    /// - `extra_node` when the node under `c` is not a sealed value, or
    ///   another node is not a term.
    fn with(mut self, key: String, node: StackCipherText) -> Result<Self, Error> {
        if self.has_a_node_under(&key) {
            return Err(refused(Reason::RepeatedKey));
        }
        match node {
            CipherText::Single(_) if key == outputs::CIPHERTEXT => self.ciphertext = Some(node),
            CipherText::Label(frame) if key == PATH => self.path = Some(frame),
            _ if key == PATH => return Err(refused(Reason::NotLabel)),
            CipherText::Term(term) if key != outputs::CIPHERTEXT => {
                let _ = self.terms.insert(key, term.into_bytes());
            }
            _ => return Err(refused(Reason::ExtraNode)),
        }
        Ok(self)
    }

    /// Whether these outputs have a node under `key`.
    fn has_a_node_under(&self, key: &str) -> bool {
        match key {
            outputs::CIPHERTEXT => self.ciphertext.is_some(),
            PATH => self.path.is_some(),
            _ => self.terms.contains_key(key),
        }
    }

    /// The bytes of the term under `key`, and the outputs without it.
    ///
    /// # Errors
    ///
    /// `no_term_node` when no term is under `key`.
    fn without_term(mut self, key: &str) -> Result<(Vec<u8>, Self), Error> {
        let bytes = self
            .terms
            .remove(key)
            .ok_or_else(|| refused(Reason::NoTermNode))?;
        Ok((bytes, self))
    }

    /// The sealed value, when these outputs are a sealed value and its
    /// path, and nothing else.
    ///
    /// # Errors
    ///
    /// - `no_ciphertext_node` when no sealed value is under `c`;
    /// - the refusals of [`into_path_alone`](Self::into_path_alone).
    fn into_ciphertext(self) -> Result<StackCipherText, Error> {
        let Self {
            ciphertext,
            path,
            terms,
        } = self;
        let ciphertext = ciphertext.ok_or_else(|| refused(Reason::NoCiphertextNode))?;
        let rest = Self {
            ciphertext: None,
            path,
            terms,
        };
        rest.into_path_alone().map(|()| ciphertext)
    }

    /// Nothing, when these outputs are the label of a path alone.
    ///
    /// # Errors
    ///
    /// - `no_label_node` when no label is under `path`;
    /// - the refusals of [`into_nothing`](Self::into_nothing).
    fn into_path_alone(self) -> Result<(), Error> {
        let Self {
            ciphertext,
            path,
            terms,
        } = self;
        let rest = Self {
            ciphertext,
            path: None,
            terms,
        };
        match path {
            Some(_) => rest.into_nothing(),
            None => Err(refused(Reason::NoLabelNode)),
        }
    }

    /// Nothing, when these outputs have no output.
    ///
    /// # Errors
    ///
    /// `extra_node` when they have one: a node that the declaration does
    /// not store.
    fn into_nothing(self) -> Result<(), Error> {
        let nothing = self.ciphertext.is_none() && self.path.is_none() && self.terms.is_empty();
        nothing
            .then_some(())
            .ok_or_else(|| refused(Reason::ExtraNode))
    }
}

/// The refusal of a stored value that the declaration of a built-in target
/// does not store, for `reason`.
fn refused(reason: Reason) -> Error {
    refusal::Error::bad_record(reason).into()
}

/// The map that a ciphertext with a path stores: `ciphertext` under `c`,
/// then the label of `path` under `path`.
fn stored_with_path<Segments, V>(
    ciphertext: StackCipherText,
    path: V,
) -> Result<Vec<(String, StackCipherText)>, Error>
where
    V: GivenSegments<Segments>,
{
    let frame = path.into_path().into_label_frame()?;
    Ok(vec![
        (outputs::CIPHERTEXT.to_owned(), ciphertext),
        (PATH.to_owned(), CipherText::Label(frame)),
    ])
}

// =============================================================================
// The terms
// =============================================================================

/// The parameter of [`PrivateTrait`] for [`DeclaredTerm`].
#[doc(hidden)]
pub enum OfATerm {}

/// The parameter of [`PrivateTrait`] for [`DeclaredTerms`].
#[doc(hidden)]
pub enum OfTerms {}

/// A term that the declaration of a built-in target stores: the term of
/// one index.
///
/// Only this crate implements this trait.
#[doc(hidden)]
pub trait DeclaredTerm: Sized + 'static + PrivateTrait<OfATerm> {
    /// The index that derives this term.
    type Index: IndexDeclaration;

    /// The index that derives this term.
    fn index() -> Self::Index;

    /// The term in `bytes`.
    ///
    /// # Errors
    ///
    /// The cause when `bytes` are not a term of this type.
    fn from_term_bytes(bytes: Vec<u8>) -> Result<Self, TermBytesError>;

    /// The bytes of this term.
    fn into_term_bytes(self) -> Vec<u8>;
}

/// The key of the term `T` in a stored value.
fn key_of<T: DeclaredTerm>() -> &'static str {
    T::index().spec().output_key()
}

impl PrivateTrait<OfATerm> for EqualityTerm {}

impl DeclaredTerm for EqualityTerm {
    type Index = Equality;

    fn index() -> Equality {
        crate::encrypt::equality()
    }

    fn from_term_bytes(bytes: Vec<u8>) -> Result<Self, TermBytesError> {
        Self::try_from(bytes.as_slice())
    }

    fn into_term_bytes(self) -> Vec<u8> {
        self.into()
    }
}

impl<O: MatchConfig> PrivateTrait<OfATerm> for MatchTerms<O> {}

impl<O: MatchConfig + 'static> DeclaredTerm for MatchTerms<O> {
    type Index = MatchIndex;

    /// The match index under the options of `O`, with the prior of `O`
    /// when it has one.
    fn index() -> MatchIndex {
        let index = crate::encrypt::matching().with_options(O::options());
        match O::expected_tokens() {
            Some(tokens) => index.with_expected_tokens(tokens),
            None => index,
        }
    }

    fn from_term_bytes(bytes: Vec<u8>) -> Result<Self, TermBytesError> {
        Self::from_bytes(&bytes)
    }

    fn into_term_bytes(self) -> Vec<u8> {
        self.into()
    }
}

/// `DeclaredTerm` for an order term: the term of the order index of its
/// scheme, over its type.
macro_rules! declared_order_terms {
    ($($term:ident => $scheme:ident, $index:ident;)+) => {$(
        impl<T: OrderValue> PrivateTrait<OfATerm> for $term<T> {}

        impl<T> DeclaredTerm for $term<T>
        where
            T: OrderValue<Declared = T>,
        {
            type Index = OrderIndex<$scheme, T>;

            fn index() -> OrderIndex<$scheme, T> {
                crate::encrypt::$index::<T>()
            }

            fn from_term_bytes(bytes: Vec<u8>) -> Result<Self, TermBytesError> {
                Self::from_bytes(bytes)
            }

            fn into_term_bytes(self) -> Vec<u8> {
                self.to_bytes()
            }
        }
    )+};
}

declared_order_terms! {
    OreTerm => Ore, ore;
    OpeTerm => Ope, ope;
    OreBlockTerm => OreBlock, ore_block;
}

/// The terms that the declaration of an [`Encrypted<Terms>`] stores beside
/// its ciphertext: one term, or a tuple of two or three.
///
/// Only this crate implements this trait.
#[doc(hidden)]
pub trait DeclaredTerms: Sized + 'static + PrivateTrait<OfTerms> {
    /// The declaration `D` with the index of each term, in order.
    type On<D>;

    /// `declaration` with the index of each term, in order.
    fn on<D>(declaration: D) -> Self::On<D>;

    /// These terms, taken from `outputs`, and the outputs that are left.
    ///
    /// # Errors
    ///
    /// The refusals of [`term_taken_from`], for each term in order.
    fn taken_from(outputs: StoredOutputs) -> Result<(Self, StoredOutputs), Error>;

    /// `outputs`, then the key and the bytes of each term, in order.
    fn after(self, outputs: Vec<(String, StackCipherText)>) -> Vec<(String, StackCipherText)>;
}

/// `outputs`, then `term` under its key.
fn with_term<T: DeclaredTerm>(
    mut outputs: Vec<(String, StackCipherText)>,
    term: T,
) -> Vec<(String, StackCipherText)> {
    outputs.push((
        key_of::<T>().to_owned(),
        CipherText::Term(crate::Term::new(term.into_term_bytes())),
    ));
    outputs
}

/// `T`, taken from `outputs`, and the outputs without it.
///
/// # Errors
///
/// - `no_term_node` when no term is under the key of `T`;
/// - [`TermError::Bytes`] with the cause when the bytes are not a `T`.
fn term_taken_from<T: DeclaredTerm>(outputs: StoredOutputs) -> Result<(T, StoredOutputs), Error> {
    let (bytes, outputs) = outputs.without_term(key_of::<T>())?;
    let term = T::from_term_bytes(bytes).map_err(TermError::Bytes)?;
    Ok((term, outputs))
}

/// `DeclaredTerms` for one term.
macro_rules! one_declared_term {
    ($($term:ty $(, $param:ident: $bound:path)?;)+) => {$(
        impl<$($param: $bound)?> PrivateTrait<OfTerms> for $term {}

        impl<$($param: $bound)?> DeclaredTerms for $term
        where
            Self: DeclaredTerm,
        {
            type On<D> = Indexed<D, <Self as DeclaredTerm>::Index>;

            fn on<D>(declaration: D) -> Self::On<D> {
                Indexed(declaration, Self::index())
            }

            fn taken_from(outputs: StoredOutputs) -> Result<(Self, StoredOutputs), Error> {
                term_taken_from(outputs)
            }

            fn after(self, outputs: Vec<(String, StackCipherText)>) -> Vec<(String, StackCipherText)> {
                with_term(outputs, self)
            }
        }
    )+};
}

one_declared_term! {
    EqualityTerm;
    MatchTerms<O>, O: MatchConfig;
    OreTerm<T>, T: OrderValue;
    OpeTerm<T>, T: OrderValue;
    OreBlockTerm<T>, T: OrderValue;
}

impl<A, B> PrivateTrait<OfTerms> for (A, B) {}

impl<A, B> DeclaredTerms for (A, B)
where
    A: DeclaredTerm,
    B: DeclaredTerm,
{
    type On<D> = Indexed<Indexed<D, A::Index>, B::Index>;

    fn on<D>(declaration: D) -> Self::On<D> {
        Indexed(Indexed(declaration, A::index()), B::index())
    }

    fn taken_from(outputs: StoredOutputs) -> Result<(Self, StoredOutputs), Error> {
        let (a, outputs) = term_taken_from::<A>(outputs)?;
        let (b, outputs) = term_taken_from::<B>(outputs)?;
        Ok(((a, b), outputs))
    }

    fn after(self, outputs: Vec<(String, StackCipherText)>) -> Vec<(String, StackCipherText)> {
        let (a, b) = self;
        with_term(with_term(outputs, a), b)
    }
}

impl<A, B, C> PrivateTrait<OfTerms> for (A, B, C) {}

impl<A, B, C> DeclaredTerms for (A, B, C)
where
    A: DeclaredTerm,
    B: DeclaredTerm,
    C: DeclaredTerm,
{
    type On<D> = Indexed<Indexed<Indexed<D, A::Index>, B::Index>, C::Index>;

    fn on<D>(declaration: D) -> Self::On<D> {
        Indexed(
            Indexed(Indexed(declaration, A::index()), B::index()),
            C::index(),
        )
    }

    fn taken_from(outputs: StoredOutputs) -> Result<(Self, StoredOutputs), Error> {
        let (a, outputs) = term_taken_from::<A>(outputs)?;
        let (b, outputs) = term_taken_from::<B>(outputs)?;
        let (c, outputs) = term_taken_from::<C>(outputs)?;
        Ok(((a, b, c), outputs))
    }

    fn after(self, outputs: Vec<(String, StackCipherText)>) -> Vec<(String, StackCipherText)> {
        let (a, b, c) = self;
        with_term(with_term(with_term(outputs, a), b), c)
    }
}

// =============================================================================
// The run of a declaration
// =============================================================================

/// `source`, encrypted by the declaration of `T` under `path`, as a `T`.
fn encrypted<'a, T, S, Segments, K, V>(
    source: S,
    keyset: &'a KeysetCipher<'_, K>,
    path: V,
) -> Pending<'a, T, K>
where
    T: DeclaredTarget<S, Segments, Stored = StackCipherText> + 'a,
    T::Declaration: Encrypts<S>,
    Segments: CallerPath,
    K: 'static,
    V: GivenSegments<Segments>,
{
    encrypted_by(T::declaration(), source, keyset, path)
}

/// `source`, encrypted by `declaration` under `path`, as a `T`.
/// `declaration` is a declaration of `T`.
fn encrypted_by<'a, T, S, Segments, K, V>(
    declaration: T::Declaration,
    source: S,
    keyset: &'a KeysetCipher<'_, K>,
    path: V,
) -> Pending<'a, T, K>
where
    T: DeclaredTarget<S, Segments, Stored = StackCipherText> + 'a,
    T::Declaration: Encrypts<S>,
    Segments: CallerPath,
    K: 'static,
    V: GivenSegments<Segments>,
{
    // A function pointer, and not the method: the type of the method
    // names `S`, and `S` may not live as long as the call.
    let from_stored: fn(StackCipherText) -> Result<T, Error> = T::from_stored;
    declaration
        .encrypt(source, keyset)
        .with_path(path)
        .pending()
        .try_map(from_stored)
}

/// `source`, decrypted by the declaration of `T` under `path`.
fn decrypted<'a, T, P, Segments, K, V>(
    source: T,
    cipher: CipherRef<'a, K>,
    path: V,
) -> Pending<'a, P, K>
where
    T: DeclaredSource<P, Segments, Stored = StackCipherText>,
    T::Declaration: Decrypts<P>,
    P: Decrypt + Zeroize + 'a,
    Segments: CallerPath,
    K: 'a,
    V: GivenSegments<Segments> + Clone,
{
    match source.into_stored(path.clone()) {
        Ok(stored) => T::declaration()
            .decrypt(stored, cipher)
            .expect_path(path)
            .pending(),
        Err(error) => Pending::failed(cipher, error),
    }
}

/// Nothing, when each segment of `path` follows the rule of a segment.
/// The call of a `None` checks the path, as the call of a value does.
fn checked<Segments, V>(path: V) -> Result<(), Error>
where
    V: GivenSegments<Segments>,
{
    path.into_path().check()
}

// =============================================================================
// The targets
// =============================================================================

impl<S, Segments> PrivateTrait<AsDeclaredTarget<S, Segments>> for StackCipherText
where
    Segments: CallerPath,
    Segments::On<Ciphertext>: EncryptionDeclaration<GivenPartitions = (), GivenBinds = (), GivenPaths = Segments>
        + Encrypts<S>,
{
}

/// A ciphertext: `ciphertext()`, under the path from the caller.
impl<S, Segments> DeclaredTarget<S, Segments> for StackCipherText
where
    Segments: CallerPath,
    Segments::On<Ciphertext>: EncryptionDeclaration<GivenPartitions = (), GivenBinds = (), GivenPaths = Segments>
        + Encrypts<S>,
{
    type Declaration = Segments::On<Ciphertext>;
    type Stored = StackCipherText;

    fn declaration() -> Self::Declaration {
        Segments::on(crate::encrypt::ciphertext())
    }

    /// The sealed value under `c`. The label of the path is dropped.
    fn from_stored(stored: StackCipherText) -> Result<Self, Error> {
        StoredOutputs::read(stored)?.into_ciphertext()
    }

    fn encrypt_declared<'a, K, V>(
        source: S,
        keyset: &'a KeysetCipher<'_, K>,
        path: V,
    ) -> Pending<'a, Self, K>
    where
        K: 'static,
        V: GivenSegments<Segments>,
    {
        encrypted(source, keyset, path)
    }
}

impl<P, Segments> PrivateTrait<AsDeclaredSource<P, Segments>> for StackCipherText
where
    P: Decrypt + Zeroize + 'static,
    Segments: CallerPath,
    Segments::On<Ciphertext>: DecryptionDeclaration<DecryptPartitions = (), DecryptBinds = (), GivenPaths = Segments>
        + Decrypts<P>,
{
}

/// A ciphertext opens into what `ciphertext()` opens into.
impl<P, Segments> DeclaredSource<P, Segments> for StackCipherText
where
    P: Decrypt + Zeroize + 'static,
    Segments: CallerPath,
    Segments::On<Ciphertext>: DecryptionDeclaration<DecryptPartitions = (), DecryptBinds = (), GivenPaths = Segments>
        + Decrypts<P>,
{
    type Declaration = Segments::On<Ciphertext>;
    type Stored = StackCipherText;

    fn declaration() -> Self::Declaration {
        Segments::on(crate::encrypt::ciphertext())
    }

    /// The ciphertext under `c`, then the label of `path`.
    fn into_stored<V>(self, path: V) -> Result<StackCipherText, Error>
    where
        V: GivenSegments<Segments> + Clone,
    {
        stored_with_path(self, path).map(CipherText::Map)
    }

    fn decrypt_declared<'a, K, V>(
        self,
        cipher: impl Into<CipherRef<'a, K>>,
        path: V,
    ) -> Pending<'a, P, K>
    where
        K: 'a,
        V: GivenSegments<Segments> + Clone,
    {
        decrypted(self, cipher.into(), path)
    }
}

/// A term alone: its index, under the path from the caller. The index
/// writes its term, and no label.
macro_rules! declared_term_targets {
    ($($term:ty $(, $param:ident: $bound:path)?;)+) => {$(
        impl<S, Segments $(, $param: $bound)?> PrivateTrait<AsDeclaredTarget<S, Segments>> for $term
        where
            Self: DeclaredTerm,
            Segments: CallerPath,
            Segments::On<<Self as DeclaredTerm>::Index>: EncryptionDeclaration<
                    GivenPartitions = (),
                    GivenBinds = (),
                    GivenPaths = Segments,
                > + Encrypts<S>,
        {
        }

        impl<S, Segments $(, $param: $bound)?> DeclaredTarget<S, Segments> for $term
        where
            Self: DeclaredTerm,
            Segments: CallerPath,
            Segments::On<<Self as DeclaredTerm>::Index>: EncryptionDeclaration<
                    GivenPartitions = (),
                    GivenBinds = (),
                    GivenPaths = Segments,
                > + Encrypts<S>,
        {
            type Declaration = Segments::On<<Self as DeclaredTerm>::Index>;
            type Stored = StackCipherText;

            fn declaration() -> Self::Declaration {
                Segments::on(<Self as DeclaredTerm>::index())
            }

            /// The term, when it is the one output.
            fn from_stored(stored: StackCipherText) -> Result<Self, Error> {
                let (term, rest) = term_taken_from::<Self>(StoredOutputs::read(stored)?)?;
                rest.into_nothing().map(|()| term)
            }

            fn encrypt_declared<'a, K, V>(
                source: S,
                keyset: &'a KeysetCipher<'_, K>,
                path: V,
            ) -> Pending<'a, Self, K>
            where
                K: 'static,
                V: GivenSegments<Segments>,
            {
                encrypted(source, keyset, path)
            }
        }

        /// What the index of the term stores: the term under its key.
        impl<$($param: $bound)?> From<$term> for StackCipherText
        where
            $term: DeclaredTerm,
        {
            fn from(term: $term) -> Self {
                CipherText::Map(with_term(Vec::new(), term))
            }
        }
    )+};
}

declared_term_targets! {
    EqualityTerm;
    MatchTerms<O>, O: MatchConfig;
    OreTerm<T>, T: OrderValue;
    OpeTerm<T>, T: OrderValue;
    OreBlockTerm<T>, T: OrderValue;
}

impl<S, Segments, Terms> PrivateTrait<AsDeclaredTarget<S, Segments>> for Encrypted<Terms>
where
    Terms: DeclaredTerms,
    Terms::On<Ciphertext>: EachIndexAlone,
    Segments: CallerPath,
    Segments::On<Terms::On<Ciphertext>>: EncryptionDeclaration<GivenPartitions = (), GivenBinds = (), GivenPaths = Segments>
        + Encrypts<S>,
{
}

/// A ciphertext with the index of each term, under the path from the
/// caller. Two indexes that answer one operator do not compile.
impl<S, Segments, Terms> DeclaredTarget<S, Segments> for Encrypted<Terms>
where
    Terms: DeclaredTerms,
    Terms::On<Ciphertext>: EachIndexAlone,
    Segments: CallerPath,
    Segments::On<Terms::On<Ciphertext>>: EncryptionDeclaration<GivenPartitions = (), GivenBinds = (), GivenPaths = Segments>
        + Encrypts<S>,
{
    type Declaration = Segments::On<Terms::On<Ciphertext>>;
    type Stored = StackCipherText;

    fn declaration() -> Self::Declaration {
        Segments::on(Terms::on(crate::encrypt::ciphertext()))
    }

    /// The sealed value under `c`, and each term under its key. The label
    /// of the path is dropped.
    fn from_stored(stored: StackCipherText) -> Result<Self, Error> {
        let (terms, rest) = Terms::taken_from(StoredOutputs::read(stored)?)?;
        let ciphertext = rest.into_ciphertext()?;
        Ok(Encrypted { ciphertext, terms })
    }

    fn encrypt_declared<'a, K, V>(
        source: S,
        keyset: &'a KeysetCipher<'_, K>,
        path: V,
    ) -> Pending<'a, Self, K>
    where
        K: 'static,
        V: GivenSegments<Segments>,
    {
        encrypted(source, keyset, path)
    }
}

impl<P, Segments, Terms> PrivateTrait<AsDeclaredSource<P, Segments>> for Encrypted<Terms>
where
    P: Decrypt + Zeroize + 'static,
    Terms: DeclaredTerms,
    Terms::On<Ciphertext>: EachIndexAlone,
    Segments: CallerPath,
    Segments::On<Terms::On<Ciphertext>>: DecryptionDeclaration<DecryptPartitions = (), DecryptBinds = (), GivenPaths = Segments>
        + Decrypts<P>,
{
}

/// A ciphertext with terms opens into what its ciphertext opens into. The
/// terms are not read.
impl<P, Segments, Terms> DeclaredSource<P, Segments> for Encrypted<Terms>
where
    P: Decrypt + Zeroize + 'static,
    Terms: DeclaredTerms,
    Terms::On<Ciphertext>: EachIndexAlone,
    Segments: CallerPath,
    Segments::On<Terms::On<Ciphertext>>: DecryptionDeclaration<DecryptPartitions = (), DecryptBinds = (), GivenPaths = Segments>
        + Decrypts<P>,
{
    type Declaration = Segments::On<Terms::On<Ciphertext>>;
    type Stored = StackCipherText;

    fn declaration() -> Self::Declaration {
        Segments::on(Terms::on(crate::encrypt::ciphertext()))
    }

    /// The ciphertext under `c`, the label of `path`, then each term.
    fn into_stored<V>(self, path: V) -> Result<StackCipherText, Error>
    where
        V: GivenSegments<Segments> + Clone,
    {
        let Encrypted { ciphertext, terms } = self;
        stored_with_path(ciphertext, path).map(|outputs| CipherText::Map(terms.after(outputs)))
    }

    fn decrypt_declared<'a, K, V>(
        self,
        cipher: impl Into<CipherRef<'a, K>>,
        path: V,
    ) -> Pending<'a, P, K>
    where
        K: 'a,
        V: GivenSegments<Segments> + Clone,
    {
        decrypted(self, cipher.into(), path)
    }
}

// =============================================================================
// The JSON document
// =============================================================================

/// The parameter of [`PrivateTrait`] for [`DeclaredJsonTarget`].
#[doc(hidden)]
pub struct AsDeclaredJsonTarget<S, Segments>(PhantomData<fn() -> (S, Segments)>);

/// The parameter of [`PrivateTrait`] for a source that is always a JSON
/// document: a `serde_json::Value`, a [`JsonPlaintext`], or an [`AsJson`].
///
/// A [`JsonDocument`] is encrypted only from such a source. An `Option` is
/// not one: a `None` stores no document.
#[doc(hidden)]
pub struct AsDocument;

impl PrivateTrait<AsDocument> for serde_json::Value {}

impl PrivateTrait<AsDocument> for JsonPlaintext {}

impl<M: EncryptMap> PrivateTrait<AsDocument> for AsJson<M> {}

/// A built-in target that stores a JSON document, encrypted under the
/// options of the JSON index. [`DeclaredTarget`] encrypts it under the
/// default options, as the older target does.
///
/// The swap of the older traits takes the place of
/// [`JsonTarget`](crate::index::json::JsonTarget). Only this crate
/// implements this trait.
#[doc(hidden)]
pub trait DeclaredJsonTarget<S, Segments>:
    DeclaredTarget<S, Segments> + PrivateTrait<AsDeclaredJsonTarget<S, Segments>>
where
    Segments: CallerPath,
{
    /// The declaration of this target under `options`.
    fn json_declaration(options: JsonOptions) -> Self::Declaration;

    /// `source`, encrypted by the declaration of this target under
    /// `options` and `path`, as this target.
    ///
    /// The call makes the key requests of
    /// [`encrypt_declared`](DeclaredTarget::encrypt_declared), and fails
    /// as it does.
    fn encrypt_json_declared<'a, K, V>(
        source: S,
        keyset: &'a KeysetCipher<'_, K>,
        path: V,
        options: JsonOptions,
    ) -> Pending<'a, Self, K>
    where
        K: 'static,
        V: GivenSegments<Segments>;
}

impl<S, Segments> PrivateTrait<AsDeclaredTarget<S, Segments>> for JsonDocument
where
    S: PrivateTrait<AsDocument>,
    Segments: CallerPath,
    Segments::On<JsonTree>: EncryptionDeclaration<GivenPartitions = (), GivenBinds = (), GivenPaths = Segments>
        + Encrypts<S>,
{
}

/// A JSON document: `json_tree()` under the default options, under the
/// path from the caller. The source is a document, never an `Option`.
impl<S, Segments> DeclaredTarget<S, Segments> for JsonDocument
where
    S: PrivateTrait<AsDocument>,
    Segments: CallerPath,
    Segments::On<JsonTree>: EncryptionDeclaration<GivenPartitions = (), GivenBinds = (), GivenPaths = Segments>
        + Encrypts<S>,
{
    type Declaration = Segments::On<JsonTree>;
    type Stored = StackCipherText;

    fn declaration() -> Self::Declaration {
        Segments::on(crate::encrypt::json_tree())
    }

    /// The stored document under `json`. The label of the path is dropped.
    fn from_stored(stored: StackCipherText) -> Result<Self, Error> {
        let (bytes, rest) =
            StoredOutputs::read(stored)?.without_term(IndexSpec::JSON_OUTPUT_KEY)?;
        rest.into_path_alone()?;
        stored_document(&bytes)
    }

    fn encrypt_declared<'a, K, V>(
        source: S,
        keyset: &'a KeysetCipher<'_, K>,
        path: V,
    ) -> Pending<'a, Self, K>
    where
        K: 'static,
        V: GivenSegments<Segments>,
    {
        encrypted(source, keyset, path)
    }
}

impl<S, Segments> PrivateTrait<AsDeclaredJsonTarget<S, Segments>> for JsonDocument
where
    Segments: CallerPath,
    Self:
        DeclaredTarget<S, Segments, Declaration = Segments::On<JsonTree>, Stored = StackCipherText>,
    Segments::On<JsonTree>: Encrypts<S>,
{
}

/// A JSON document under the options of the caller.
impl<S, Segments> DeclaredJsonTarget<S, Segments> for JsonDocument
where
    Segments: CallerPath,
    Self:
        DeclaredTarget<S, Segments, Declaration = Segments::On<JsonTree>, Stored = StackCipherText>,
    Segments::On<JsonTree>: Encrypts<S>,
{
    fn json_declaration(options: JsonOptions) -> Segments::On<JsonTree> {
        Segments::on(crate::encrypt::json_tree().with_options(options))
    }

    fn encrypt_json_declared<'a, K, V>(
        source: S,
        keyset: &'a KeysetCipher<'_, K>,
        path: V,
        options: JsonOptions,
    ) -> Pending<'a, Self, K>
    where
        K: 'static,
        V: GivenSegments<Segments>,
    {
        encrypted_by(Self::json_declaration(options), source, keyset, path)
    }
}

impl<P, Segments> PrivateTrait<AsDeclaredSource<P, Segments>> for JsonDocument
where
    P: Decrypt + Zeroize + 'static,
    Segments: CallerPath,
    Segments::On<JsonTree>: DecryptionDeclaration<DecryptPartitions = (), DecryptBinds = (), GivenPaths = Segments>
        + Decrypts<P>,
{
}

/// A JSON document opens into a `JsonPlaintext` or a `String`, through
/// `json_tree()`. The options do not change how it opens.
impl<P, Segments> DeclaredSource<P, Segments> for JsonDocument
where
    P: Decrypt + Zeroize + 'static,
    Segments: CallerPath,
    Segments::On<JsonTree>: DecryptionDeclaration<DecryptPartitions = (), DecryptBinds = (), GivenPaths = Segments>
        + Decrypts<P>,
{
    type Declaration = Segments::On<JsonTree>;
    type Stored = StackCipherText;

    fn declaration() -> Self::Declaration {
        Segments::on(crate::encrypt::json_tree())
    }

    /// The stored document under `json`, then the label of `path`.
    ///
    /// # Errors
    ///
    /// An internal error when the label of `path` has no frame, or the
    /// document cannot be written. Neither is reached.
    fn into_stored<V>(self, path: V) -> Result<StackCipherText, Error>
    where
        V: GivenSegments<Segments> + Clone,
    {
        let frame = path.into_path().into_label_frame()?;
        let bytes = stored_bytes(&self)?;
        Ok(CipherText::Map(vec![
            (
                IndexSpec::JSON_OUTPUT_KEY.to_owned(),
                CipherText::Term(crate::Term::new(bytes)),
            ),
            (PATH.to_owned(), CipherText::Label(frame)),
        ]))
    }

    fn decrypt_declared<'a, K, V>(
        self,
        cipher: impl Into<CipherRef<'a, K>>,
        path: V,
    ) -> Pending<'a, P, K>
    where
        K: 'a,
        V: GivenSegments<Segments> + Clone,
    {
        decrypted(self, cipher.into(), path)
    }
}

impl<S, T, Segments> PrivateTrait<AsDeclaredTarget<Option<S>, Segments>> for Option<T>
where
    T: DeclaredTarget<S, Segments, Stored = StackCipherText> + MaybeSend,
    Segments: CallerPath,
{
}

/// An `Option<T>`: the declaration of `T`. A `None` stores nothing, and
/// requests no key.
impl<S, T, Segments> DeclaredTarget<Option<S>, Segments> for Option<T>
where
    T: DeclaredTarget<S, Segments, Stored = StackCipherText> + MaybeSend,
    Segments: CallerPath,
{
    type Declaration = T::Declaration;
    type Stored = Option<StackCipherText>;

    fn declaration() -> Self::Declaration {
        T::declaration()
    }

    fn from_stored(stored: Option<StackCipherText>) -> Result<Self, Error> {
        stored.map(T::from_stored).transpose()
    }

    fn encrypt_declared<'a, K, V>(
        source: Option<S>,
        keyset: &'a KeysetCipher<'_, K>,
        path: V,
    ) -> Pending<'a, Self, K>
    where
        K: 'static,
        V: GivenSegments<Segments>,
    {
        match source {
            Some(source) => T::encrypt_declared(source, keyset, path).map(Some),
            None => Pending::ready(keyset, checked(path).map(|()| None)),
        }
    }
}

impl<S, T, Segments> PrivateTrait<AsDeclaredJsonTarget<Option<S>, Segments>> for Option<T>
where
    T: DeclaredJsonTarget<S, Segments, Stored = StackCipherText> + MaybeSend,
    Segments: CallerPath,
{
}

/// A nullable JSON document under the options of the caller. A `None`
/// stores nothing, and requests no key.
impl<S, T, Segments> DeclaredJsonTarget<Option<S>, Segments> for Option<T>
where
    T: DeclaredJsonTarget<S, Segments, Stored = StackCipherText> + MaybeSend,
    Segments: CallerPath,
{
    fn json_declaration(options: JsonOptions) -> T::Declaration {
        T::json_declaration(options)
    }

    fn encrypt_json_declared<'a, K, V>(
        source: Option<S>,
        keyset: &'a KeysetCipher<'_, K>,
        path: V,
        options: JsonOptions,
    ) -> Pending<'a, Self, K>
    where
        K: 'static,
        V: GivenSegments<Segments>,
    {
        match source {
            Some(source) => T::encrypt_json_declared(source, keyset, path, options).map(Some),
            None => Pending::ready(keyset, checked(path).map(|()| None)),
        }
    }
}

impl<P, T, Segments> PrivateTrait<AsDeclaredSource<Option<P>, Segments>> for Option<T>
where
    P: Zeroize + MaybeSend + 'static,
    T: DeclaredSource<P, Segments, Stored = StackCipherText>,
    Segments: CallerPath,
{
}

/// An `Option<T>` opens as `T` opens. A `None` opens to `None`, and
/// requests no key.
impl<P, T, Segments> DeclaredSource<Option<P>, Segments> for Option<T>
where
    P: Zeroize + MaybeSend + 'static,
    T: DeclaredSource<P, Segments, Stored = StackCipherText>,
    Segments: CallerPath,
{
    type Declaration = T::Declaration;
    type Stored = Option<StackCipherText>;

    fn declaration() -> Self::Declaration {
        T::declaration()
    }

    fn into_stored<V>(self, path: V) -> Result<Option<StackCipherText>, Error>
    where
        V: GivenSegments<Segments> + Clone,
    {
        self.map(|source| source.into_stored(path)).transpose()
    }

    fn decrypt_declared<'a, K, V>(
        self,
        cipher: impl Into<CipherRef<'a, K>>,
        path: V,
    ) -> Pending<'a, Option<P>, K>
    where
        K: 'a,
        V: GivenSegments<Segments> + Clone,
    {
        match self {
            Some(source) => source.decrypt_declared(cipher, path).map(Some).wiping(),
            None => Pending::ready(cipher, checked(path).map(|()| None)),
        }
    }
}

impl<S, T, Segments> PrivateTrait<AsDeclaredTarget<Vec<S>, Segments>> for Vec<T>
where
    T: DeclaredTarget<S, Segments, Stored = StackCipherText>,
    T::Declaration: ElementDeclaration + Clone,
    Each<T::Declaration>: EncryptionDeclaration<GivenPartitions = (), GivenBinds = (), GivenPaths = Segments>
        + Encrypts<Vec<S>>,
    Segments: CallerPath,
{
}

/// A `Vec<T>`: `sequence().each(..)` of the declaration of `T`. Each
/// element is sealed by that declaration, and the batch makes one key
/// request.
impl<S, T, Segments> DeclaredTarget<Vec<S>, Segments> for Vec<T>
where
    T: DeclaredTarget<S, Segments, Stored = StackCipherText>,
    T::Declaration: ElementDeclaration + Clone,
    Each<T::Declaration>: EncryptionDeclaration<GivenPartitions = (), GivenBinds = (), GivenPaths = Segments>
        + Encrypts<Vec<S>>,
    Segments: CallerPath,
{
    type Declaration = Each<T::Declaration>;
    type Stored = StackCipherText;

    fn declaration() -> Self::Declaration {
        crate::encrypt::sequence().each(T::declaration())
    }

    /// Each element, from what the declaration of `T` stored for it.
    ///
    /// The refusal of a stored value that is not a sequence is
    /// `not_an_array`.
    fn from_stored(stored: StackCipherText) -> Result<Self, Error> {
        match stored {
            CipherText::Sequence(elements) => elements.into_iter().map(T::from_stored).collect(),
            _ => Err(refused(Reason::NotAnArray)),
        }
    }

    fn encrypt_declared<'a, K, V>(
        source: Vec<S>,
        keyset: &'a KeysetCipher<'_, K>,
        path: V,
    ) -> Pending<'a, Self, K>
    where
        K: 'static,
        V: GivenSegments<Segments>,
    {
        encrypted(source, keyset, path)
    }
}

impl<P, T, Segments> PrivateTrait<AsDeclaredSource<Vec<P>, Segments>> for Vec<T>
where
    P: Zeroize + 'static,
    T: DeclaredSource<P, Segments, Stored = StackCipherText>,
    T::Declaration: ElementDeclaration + Clone,
    Each<T::Declaration>: DecryptionDeclaration<DecryptPartitions = (), DecryptBinds = (), GivenPaths = Segments>
        + Decrypts<Vec<P>>,
    Vec<P>: Decrypt,
    Segments: CallerPath,
{
}

/// A `Vec<T>` opens each element as `T` opens.
impl<P, T, Segments> DeclaredSource<Vec<P>, Segments> for Vec<T>
where
    P: Zeroize + 'static,
    T: DeclaredSource<P, Segments, Stored = StackCipherText>,
    T::Declaration: ElementDeclaration + Clone,
    Each<T::Declaration>: DecryptionDeclaration<DecryptPartitions = (), DecryptBinds = (), GivenPaths = Segments>
        + Decrypts<Vec<P>>,
    Vec<P>: Decrypt,
    Segments: CallerPath,
{
    type Declaration = Each<T::Declaration>;
    type Stored = StackCipherText;

    fn declaration() -> Self::Declaration {
        crate::encrypt::sequence().each(T::declaration())
    }

    /// A sequence of what the declaration of `T` stores for each element.
    fn into_stored<V>(self, path: V) -> Result<StackCipherText, Error>
    where
        V: GivenSegments<Segments> + Clone,
    {
        self.into_iter()
            .map(|element| element.into_stored(path.clone()))
            .collect::<Result<_, _>>()
            .map(CipherText::Sequence)
    }

    fn decrypt_declared<'a, K, V>(
        self,
        cipher: impl Into<CipherRef<'a, K>>,
        path: V,
    ) -> Pending<'a, Vec<P>, K>
    where
        K: 'a,
        V: GivenSegments<Segments> + Clone,
    {
        decrypted(self, cipher.into(), path)
    }
}
