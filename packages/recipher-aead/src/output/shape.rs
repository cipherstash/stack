//! The shapes of an output: one encrypted value, a record, and the context
//! that a declaration states once on a record or a sequence. A sequence is
//! a `Vec`.

use super::hlist::{Get, HNil};
use super::path::Path;

/// One encrypted value: one ciphertext, with its labelled path, its terms,
/// and its labels.
///
/// A sealed email with its equality term and its tenant label is an
/// example. The engine makes one for each value that a declaration
/// encrypts. A [`Visitor`](crate::output::Visitor) reads it, and builds the
/// stored form, such as an EQL value.
///
/// - `CIPHERTEXT` is the plaintext as the cipher sealed it. Its type can
///   record the type of the plaintext too. A visitor of the leaf type of
///   `CIPHERTEXT` reads an `Encrypted` when `CIPHERTEXT` implements
///   [`IntoLeaf`]. A value with no ciphertext of its own has
///   [`NoCiphertext`](crate::output::NoCiphertext) here. A visitor of any
///   leaf type reads it, and is given no ciphertext.
/// - `TERMS` is the list of its terms: a [`TermList`](crate::output::TermList).
/// - `LABELS` is the list of its labels: a [`LabelList`](crate::output::LabelList).
///
/// Each term and each label is its own type. The two lists are empty by
/// default, so `Encrypted<CIPHERTEXT>` is a value with no term and no label.
///
/// The path and the labels here are what the declaration states on this
/// value. What a declaration states on an enclosing record or sequence is
/// not here: it is in the [`UnderContext`] around that record or sequence.
/// A visitor is given both.
///
/// The labels and the path are not encrypted, and nothing here
/// authenticates them. A term can have sealed parts of its own: see
/// [`Term`](crate::output::Term).
///
/// The lists can be [`HList!`](crate::output::HList) types, known when the
/// code is compiled:
///
/// ```
/// use recipher_aead::output::{list, Encrypted, HList, Label, Path, PathSegment, Term};
///
/// #[derive(Debug, PartialEq)]
/// struct TenantId(u64);
///
/// impl Label for TenantId {
///     const KEY: &'static str = "tenant_id";
///     type Value = u64;
///
///     fn value(&self) -> &u64 {
///         &self.0
///     }
/// }
///
/// #[derive(Debug, PartialEq)]
/// struct EqualityTerm(Vec<u8>);
///
/// impl Term for EqualityTerm {}
///
/// const EMAIL: PathSegment = PathSegment::from_static("email");
///
/// let email: Encrypted<&str, HList![EqualityTerm], HList![TenantId]> = Encrypted::from_parts(
///     "ciphertext",
///     Path::from_segments(vec![EMAIL]),
///     list![EqualityTerm(vec![7])],
///     list![TenantId(42)],
/// );
///
/// let tenant: &TenantId = email.label();
/// let term: &EqualityTerm = email.term();
/// assert_eq!(tenant, &TenantId(42), "the label should be found by its type");
/// assert_eq!(term, &EqualityTerm(vec![7]), "the term should be found by its type");
/// assert_eq!(email.path().segments(), ["email"], "the path should be the segments of this value");
/// ```
///
/// The lists can also be a `Vec` of a [`MaybeTerm`](crate::output::MaybeTerm)
/// type and a `Vec` of an [`AnyLabel`](crate::output::AnyLabel) type, filled
/// when the code runs. A language binding with a dynamic declaration, one
/// that it reads from data when it runs, uses these:
///
/// ```
/// use recipher_aead::output::{AnyLabel, Encrypted, Label, MaybeTerm, OutputVisitor, Path, Term};
///
/// struct TenantId(u64);
///
/// impl Label for TenantId {
///     const KEY: &'static str = "tenant_id";
///     type Value = u64;
///
///     fn value(&self) -> &u64 {
///         &self.0
///     }
/// }
///
/// struct EqualityTerm(Vec<u8>);
///
/// impl Term for EqualityTerm {}
///
/// /// Every kind of term that the binding knows.
/// enum DynamicTerm {
///     Equality(EqualityTerm),
/// }
///
/// impl MaybeTerm for DynamicTerm {
///     fn read_term<LEAF, VISITOR: OutputVisitor<LEAF>>(
///         self,
///         visitor: VISITOR,
///     ) -> Result<VISITOR, VISITOR::Error> {
///         match self {
///             Self::Equality(term) => visitor.term(term),
///         }
///     }
/// }
///
/// /// Every kind of label that the binding knows.
/// enum DynamicLabel {
///     TenantId(TenantId),
/// }
///
/// impl AnyLabel for DynamicLabel {
///     fn read_label<LEAF, VISITOR: OutputVisitor<LEAF>>(
///         &self,
///         visitor: VISITOR,
///     ) -> Result<VISITOR, VISITOR::Error> {
///         match self {
///             Self::TenantId(label) => visitor.label(label),
///         }
///     }
/// }
///
/// // The path, the terms, and the labels come from data read when the
/// // program runs.
/// let path = Path::from_texts(["email"]).expect("the segment follows the rule");
/// let email: Encrypted<&str, Vec<DynamicTerm>, Vec<DynamicLabel>> = Encrypted::from_parts(
///     "ciphertext",
///     path,
///     vec![DynamicTerm::Equality(EqualityTerm(vec![7]))],
///     vec![DynamicLabel::TenantId(TenantId(42))],
/// );
/// assert_eq!(email.path().segments(), ["email"], "the path should be the segments of this value");
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Encrypted<CIPHERTEXT, TERMS = HNil, LABELS = HNil> {
    ciphertext: CIPHERTEXT,
    path: Path,
    terms: TERMS,
    labels: LABELS,
}

impl<CIPHERTEXT, TERMS, LABELS> Encrypted<CIPHERTEXT, TERMS, LABELS> {
    /// Returns the encrypted value of these parts: its ciphertext, its
    /// labelled path, its terms, and its labels.
    ///
    /// The engine that seals the value makes one.
    pub fn from_parts(ciphertext: CIPHERTEXT, path: Path, terms: TERMS, labels: LABELS) -> Self {
        Self {
            ciphertext,
            path,
            terms,
            labels,
        }
    }

    /// Returns the ciphertext, the labelled path, the terms, and the
    /// labels.
    pub fn into_parts(self) -> (CIPHERTEXT, Path, TERMS, LABELS) {
        (self.ciphertext, self.path, self.terms, self.labels)
    }

    /// Returns the labelled path that the declaration states on this value.
    ///
    /// The segments of an enclosing [`UnderContext`] are not here.
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Returns the label of the kind `LABEL`.
    ///
    /// Write the kind as the type of the result:
    /// `let tenant: &TenantId = email.label();`. The labels of an enclosing
    /// [`UnderContext`] are not here.
    pub fn label<LABEL, PLACE>(&self) -> &LABEL
    where
        LABELS: Get<LABEL, PLACE>,
    {
        self.labels.get()
    }

    /// Returns the term of the kind `TERM`.
    ///
    /// Write the kind as the type of the result:
    /// `let term: &EqualityTerm = email.term();`.
    pub fn term<TERM, PLACE>(&self) -> &TERM
    where
        TERMS: Get<TERM, PLACE>,
    {
        self.terms.get()
    }
}

/// A stored ciphertext that gives its leaf: the sealed bytes of one value,
/// without the type of its plaintext.
///
/// The ciphertext type of an [`Encrypted`] value can record its plaintext
/// type: a sealed `String` for an email, or a sealed `u32` for an age. The
/// compiler then checks a stored type against the declaration. A visitor
/// needs none of that. It is given the leaf, so one visitor reads the email
/// and the age of the same record.
///
/// The leaf is an associated type, so a ciphertext type has one leaf type.
/// A ciphertext that is already a leaf is its own leaf.
///
/// ```
/// use std::marker::PhantomData;
///
/// use recipher_aead::output::IntoLeaf;
///
/// /// The sealed bytes of one value, as a cipher writes them.
/// #[derive(Debug, PartialEq)]
/// struct Sealed(Vec<u8>);
///
/// /// A sealed value whose plaintext is a `PLAINTEXT`.
/// struct Typed<PLAINTEXT>(Sealed, PhantomData<PLAINTEXT>);
///
/// impl<PLAINTEXT> IntoLeaf for Typed<PLAINTEXT> {
///     type Leaf = Sealed;
///
///     fn into_leaf(self) -> Sealed {
///         self.0
///     }
/// }
///
/// let email: Typed<String> = Typed(Sealed(vec![1, 2]), PhantomData);
/// assert_eq!(email.into_leaf(), Sealed(vec![1, 2]), "the leaf should be the sealed bytes");
/// ```
pub trait IntoLeaf {
    /// The type of the leaf, such as the sealed value of an engine.
    type Leaf;

    /// Returns the leaf, without the type of the plaintext.
    fn into_leaf(self) -> Self::Leaf;
}

/// A record or a sequence, with the context that the declaration states on
/// it once: its labels and its labelled path segments.
///
/// The context here is the part of the encryption context that applies to
/// every encrypted value inside. The tenant of a list of rows and the
/// segment `users` are an example. An `UnderContext` stores the context
/// once. No value inside the record or the sequence has a copy.
///
/// A [`Visitor`](crate::output::Visitor) has no method for an
/// `UnderContext`. The [`OutputVisitor`](crate::output::OutputVisitor) of
/// each encrypted value inside is given this context before the value's own
/// labels and path. So a visitor cannot tell where a label is stored.
///
/// The labels and the path are not encrypted, and nothing here
/// authenticates them.
///
/// ```
/// use recipher_aead::output::{list, Encrypted, HList, Label, Path, PathSegment, UnderContext};
///
/// #[derive(Debug, PartialEq)]
/// struct TenantId(u64);
///
/// impl Label for TenantId {
///     const KEY: &'static str = "tenant_id";
///     type Value = u64;
///
///     fn value(&self) -> &u64 {
///         &self.0
///     }
/// }
///
/// const USERS: PathSegment = PathSegment::from_static("users");
///
/// // Two rows of one table, for one tenant. The tenant and `users` are
/// // stored once.
/// let rows: UnderContext<HList![TenantId], Vec<Encrypted<&str>>> = UnderContext::new(
///     Path::from_segments(vec![USERS]),
///     list![TenantId(42)],
///     vec![Encrypted::from_parts("first", Path::empty(), list![], list![]),
///          Encrypted::from_parts("second", Path::empty(), list![], list![])],
/// );
///
/// assert_eq!(rows.path().segments(), ["users"], "the path should be stated once");
/// assert_eq!(rows.labels(), &list![TenantId(42)], "the tenant should be stated once");
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnderContext<LABELS, INNER> {
    path: Path,
    labels: LABELS,
    inner: INNER,
}

impl<LABELS, INNER> UnderContext<LABELS, INNER> {
    /// Returns `inner` with this context: the labelled path segments and
    /// the labels. `inner` is a record or a sequence.
    pub fn new(path: Path, labels: LABELS, inner: INNER) -> Self {
        Self {
            path,
            labels,
            inner,
        }
    }

    /// Returns the labelled path segments of this context.
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Returns the labels of this context.
    pub fn labels(&self) -> &LABELS {
        &self.labels
    }

    /// Returns the labelled path segments, the labels, and the record or
    /// sequence inside.
    ///
    /// A value taken out of the record or sequence has only what is stated
    /// on that value. The path and the labels of this context are not in
    /// it.
    pub fn into_parts(self) -> (Path, LABELS, INNER) {
        (self.path, self.labels, self.inner)
    }
}

/// A record: one [`Entry`] for each field, in the order of the declaration.
///
/// One row of a `users` table, with an email and a list of tags, is an
/// example. `ENTRIES` is a list of entries: `HList![Entry<Email>,
/// Entry<Tags>]`. The value of each entry is a shape, so a record can have a
/// record or a sequence in it.
///
/// ```
/// use recipher_aead::output::{list, Encrypted, Entry, HList, Map, Path};
///
/// type Email = Encrypted<&'static str>;
/// type Tags = Vec<Encrypted<&'static str>>;
///
/// let user: Map<HList![Entry<Email>, Entry<Tags>]> = Map::new(list![
///     Entry::new("email", Encrypted::from_parts("ada", Path::empty(), list![], list![])),
///     Entry::new("tags", Vec::new()),
/// ]);
///
/// let entries = user.into_entries();
/// assert_eq!(entries.0.key(), "email", "the fields should be in the order of the record");
/// assert_eq!((entries.1).0.key(), "tags", "the fields should be in the order of the record");
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Map<ENTRIES> {
    entries: ENTRIES,
}

impl<ENTRIES> Map<ENTRIES> {
    /// Returns the record of these entries.
    pub fn new(entries: ENTRIES) -> Self {
        Self { entries }
    }

    /// Returns the entries.
    pub fn entries(&self) -> &ENTRIES {
        &self.entries
    }

    /// Returns the entries, owned.
    pub fn into_entries(self) -> ENTRIES {
        self.entries
    }
}

/// One field of a [`Map`]: its key and its value.
///
/// The key is the name of the field, such as `email`. An
/// [`EntryVisitor`](crate::output::EntryVisitor) is given it as the key of
/// the entry. The key is not a labelled path segment.
///
/// ```
/// use recipher_aead::output::{list, Encrypted, Entry, Path};
///
/// let entry = Entry::new("email", Encrypted::from_parts("ada", Path::empty(), list![], list![]));
/// assert_eq!(entry.key(), "email", "the entry should have its key");
/// let (_, value) = entry.into_parts();
/// assert!(value.path().is_empty(), "the key should not be a path segment of the value");
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entry<VALUE> {
    key: &'static str,
    value: VALUE,
}

impl<VALUE> Entry<VALUE> {
    /// Returns the field named `key`, with this value.
    pub fn new(key: &'static str, value: VALUE) -> Self {
        Self { key, value }
    }

    /// Returns the key.
    pub fn key(&self) -> &'static str {
        self.key
    }

    /// Returns the value.
    pub fn value(&self) -> &VALUE {
        &self.value
    }

    /// Returns the key and the value.
    pub fn into_parts(self) -> (&'static str, VALUE) {
        (self.key, self.value)
    }
}

/// A value in the clear, as its own type: a field that a declaration
/// stores with no encryption, such as the `id` of a record.
///
/// It is the typed output of a passthrough that states its plaintext. A
/// record with such a field has an `Entry<Passthrough<u64>>` for it. A
/// [`Visitor`](crate::output::Visitor) is given the value through
/// [`Visitor::passthrough`](crate::output::Visitor::passthrough), as it is.
/// No frame is written or parsed.
///
/// The value is not encrypted, and nothing authenticates it.
///
/// ```
/// use recipher_aead::output::Passthrough;
///
/// let id = Passthrough::new(7u64);
/// assert_eq!(id.into_value(), 7, "the output should hold the value as it is");
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Passthrough<T>(T);

impl<T> Passthrough<T> {
    /// Returns the output of `value`.
    pub fn new(value: T) -> Self {
        Self(value)
    }

    /// Returns the value.
    pub fn into_value(self) -> T {
        self.0
    }

    /// Returns a reference to the value.
    pub fn value(&self) -> &T {
        &self.0
    }
}
