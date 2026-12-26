//! The typed shapes of an output: one value, a record, and what a
//! declaration states around a record or a sequence. A sequence is a `Vec`.

use super::hlist::{Get, HNil};

/// One sealed value, with its labelled path segments, its terms, and its
/// labels.
///
/// - `Leaf` is the sealed value, as the cipher writes it.
/// - `Terms` is the list of its terms: a [`TermList`](crate::output::TermList).
/// - `Labels` is the list of its labels: a [`LabelList`](crate::output::LabelList).
///
/// Each term and each label is its own type. The two lists are empty by
/// default, so `Encrypted<Leaf>` is a value with no term and no label.
///
/// The path and the labels here are what the declaration states on this
/// value. What a declaration states on a record or a sequence around the
/// value is not here. It is in the [`Under`] around that record or sequence.
/// A [`Visitor`](crate::output::Visitor) is given both.
///
/// The terms, the labels, and the path are not encrypted, and nothing here
/// authenticates them.
///
/// ```
/// use recipher_aead::output::{list, Encrypted, HList, HNil, Label, Term};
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
/// impl Term for EqualityTerm {
///     const KEY: &'static str = "eq";
///
///     fn into_bytes(self) -> Vec<u8> {
///         self.0
///     }
/// }
///
/// let stored: Encrypted<&str, HList![EqualityTerm], HList![TenantId]> = Encrypted::from_parts(
///     "sealed bytes",
///     vec!["email".to_owned()],
///     list![EqualityTerm(vec![7])],
///     list![TenantId(42)],
/// );
///
/// let tenant: &TenantId = stored.label();
/// let term: &EqualityTerm = stored.term();
/// assert_eq!(tenant, &TenantId(42), "the label should be found by its type");
/// assert_eq!(term, &EqualityTerm(vec![7]), "the term should be found by its type");
/// assert_eq!(stored.path(), ["email"], "the path should be the segments of this value");
///
/// let plain: Encrypted<&str> = Encrypted::from_parts("sealed bytes", Vec::new(), HNil, HNil);
/// assert_eq!(plain.path(), [] as [&str; 0], "a value with no labelled segment should have no path");
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Encrypted<Leaf, Terms = HNil, Labels = HNil> {
    sealed: Leaf,
    path: Vec<String>,
    terms: Terms,
    labels: Labels,
}

impl<Leaf, Terms, Labels> Encrypted<Leaf, Terms, Labels> {
    /// A value made of its sealed leaf, its labelled path segments, its
    /// terms, and its labels.
    ///
    /// The crate that seals the value makes one. A path segment is given in
    /// the order of the path, outermost first.
    pub fn from_parts(sealed: Leaf, path: Vec<String>, terms: Terms, labels: Labels) -> Self {
        Self {
            sealed,
            path,
            terms,
            labels,
        }
    }

    /// Returns the sealed leaf, the labelled path segments, the terms, and
    /// the labels.
    pub fn into_parts(self) -> (Leaf, Vec<String>, Terms, Labels) {
        (self.sealed, self.path, self.terms, self.labels)
    }

    /// Returns the labelled path segments of this value, outermost first.
    ///
    /// The segments of an [`Under`] around the value are not here.
    pub fn path(&self) -> &[String] {
        &self.path
    }

    /// Returns the label of the kind `L`.
    ///
    /// Write the kind as the type of the result:
    /// `let tenant: &TenantId = stored.label();`. The labels of an [`Under`]
    /// around the value are not here.
    pub fn label<L, I>(&self) -> &L
    where
        Labels: Get<L, I>,
    {
        self.labels.get()
    }

    /// Returns the term of the kind `T`.
    ///
    /// Write the kind as the type of the result:
    /// `let term: &EqualityTerm = stored.term();`.
    pub fn term<T, I>(&self) -> &T
    where
        Terms: Get<T, I>,
    {
        self.terms.get()
    }
}

/// What a declaration states on a record or a sequence: its labels, and its
/// labelled path segments.
///
/// An `Under` stores them once, and its place is around the record or the
/// sequence. Every value inside is under them. A [`Visitor`](crate::output::Visitor) is given
/// them with each value inside, before the value's own. A visitor has no
/// method for an `Under`. A visitor cannot tell where a label is stored.
///
/// The labels and the path are not encrypted, and nothing here
/// authenticates them.
///
/// ```
/// use recipher_aead::output::{list, Encrypted, HList, Label, Under};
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
/// // Two rows of one table, for one tenant. The tenant and `users` are
/// // stored once.
/// let rows: Under<HList![TenantId], Vec<Encrypted<&str>>> = Under::new(
///     vec!["users".to_owned()],
///     list![TenantId(42)],
///     vec![Encrypted::from_parts("first", Vec::new(), list![], list![]),
///          Encrypted::from_parts("second", Vec::new(), list![], list![])],
/// );
///
/// assert_eq!(rows.path(), ["users"], "the path should be stated once");
/// assert_eq!(rows.labels(), &list![TenantId(42)], "the tenant should be stated once");
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Under<Labels, Inner> {
    path: Vec<String>,
    labels: Labels,
    inner: Inner,
}

impl<Labels, Inner> Under<Labels, Inner> {
    /// What is stated around `inner`: the labelled path segments, outermost
    /// first, and the labels.
    pub fn new(path: Vec<String>, labels: Labels, inner: Inner) -> Self {
        Self {
            path,
            labels,
            inner,
        }
    }

    /// Returns the labelled path segments stated here, outermost first.
    pub fn path(&self) -> &[String] {
        &self.path
    }

    /// Returns the labels stated here.
    pub fn labels(&self) -> &Labels {
        &self.labels
    }

    /// Returns the labelled path segments, the labels, and what is inside.
    ///
    /// A value taken out of what is inside has only what is stated on it.
    /// The path and the labels stated here stay with this `Under`.
    pub fn into_parts(self) -> (Vec<String>, Labels, Inner) {
        (self.path, self.labels, self.inner)
    }
}

/// A record: one [`Entry`] for each field, in the order of the declaration.
///
/// `Entries` is a list of entries: `HList![Entry<A>, Entry<B>]`. The value
/// of each entry is a typed shape, so a record can have a record or a
/// sequence in it.
///
/// ```
/// use recipher_aead::output::{list, Encrypted, Entry, HList, Map};
///
/// type Email = Encrypted<&'static str>;
/// type Tags = Vec<Encrypted<&'static str>>;
///
/// let user: Map<HList![Entry<Email>, Entry<Tags>]> = Map::new(list![
///     Entry::new("email", Encrypted::from_parts("ada", Vec::new(), list![], list![])),
///     Entry::new("tags", Vec::new()),
/// ]);
///
/// let entries = user.into_entries();
/// assert_eq!(entries.0.key(), "email", "the fields should be in the order of the record");
/// assert_eq!((entries.1).0.key(), "tags", "the fields should be in the order of the record");
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Map<Entries> {
    entries: Entries,
}

impl<Entries> Map<Entries> {
    /// A record of these entries.
    pub fn new(entries: Entries) -> Self {
        Self { entries }
    }

    /// Returns the entries.
    pub fn entries(&self) -> &Entries {
        &self.entries
    }

    /// Returns the entries, owned.
    pub fn into_entries(self) -> Entries {
        self.entries
    }
}

/// One field of a [`Map`]: its key and its value.
///
/// The key is the name of the field. A visitor is given it as the key of
/// the entry. The key is not a labelled path segment.
///
/// ```
/// use recipher_aead::output::{list, Encrypted, Entry};
///
/// let entry = Entry::new("email", Encrypted::from_parts("ada", Vec::new(), list![], list![]));
/// assert_eq!(entry.key(), "email", "the entry should have its key");
/// let (_, value) = entry.into_parts();
/// assert_eq!(value.path(), [] as [&str; 0], "the value should have its own path");
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entry<V> {
    key: &'static str,
    value: V,
}

impl<V> Entry<V> {
    /// The field named `key`, with this value.
    pub fn new(key: &'static str, value: V) -> Self {
        Self { key, value }
    }

    /// Returns the key.
    pub fn key(&self) -> &'static str {
        self.key
    }

    /// Returns the value.
    pub fn value(&self) -> &V {
        &self.value
    }

    /// Returns the key and the value.
    pub fn into_parts(self) -> (&'static str, V) {
        (self.key, self.value)
    }
}
