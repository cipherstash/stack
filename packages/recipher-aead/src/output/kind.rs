//! A kind of label and a kind of term, and the lists of them that one
//! output has.

use std::any::Any;

use serde::Serialize;

use super::hlist::{HCons, HNil};
use super::visitor::OutputVisitor;

/// A kind of label: a part of a context that is stored in the clear with an
/// output, such as a tenant.
///
/// Each kind is its own type. A new kind is one impl of this trait. This
/// crate names no kind. A label is not encrypted and not
/// authenticated. A visitor decides how a label is stored: it is given the
/// label as its own type, and it picks the encoding of the value.
///
/// ```
/// use recipher_aead::output::Label;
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
/// let label = TenantId(42);
/// let json = serde_json::to_string(label.value()).expect("a number writes as JSON");
/// assert_eq!((TenantId::KEY, json.as_str()), ("tenant_id", "42"), "the label should give its key and value");
/// ```
pub trait Label {
    /// The name of this kind of label, such as `tenant_id`.
    const KEY: &'static str;

    /// The type of the value of this kind of label.
    type Value: Serialize + ?Sized;

    /// Returns the value of the label.
    fn value(&self) -> &Self::Value;
}

/// A kind of term: bytes that an index derives from a value, so that a
/// query can find it.
///
/// Each kind is its own type. A new kind is one impl of this trait. This
/// crate names no kind. A term is not encrypted and not authenticated.
///
/// A visitor reads a term in one of two ways:
///
/// - A visitor that stores a kind it names calls [`downcast`](Term::downcast)
///   to that kind. The visitor then has the real type, and every method of
///   it.
/// - A visitor that names no kind, such as a language binding, writes any
///   term as its [`KEY`](Term::KEY) and its bytes, from
///   [`into_bytes`](Term::into_bytes).
///
/// A kind is `'static`, so that [`downcast`](Term::downcast) can compare
/// it with another kind.
///
/// ```
/// use recipher_aead::output::Term;
///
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
/// assert_eq!(EqualityTerm(vec![1, 2]).into_bytes(), [1, 2], "the term should give its bytes");
/// ```
pub trait Term: Sized + 'static {
    /// The name of this kind of term, such as `eq`.
    const KEY: &'static str;

    /// Returns the bytes of the term.
    fn into_bytes(self) -> Vec<u8>;

    /// Returns this term as the kind `X` when it is of the kind `X`.
    /// Otherwise gives the term back unchanged, so the caller can try
    /// another kind or refuse it.
    ///
    /// A kind with a type parameter is a different kind for each
    /// parameter. So `MatchTerms<A>` is not `MatchTerms<B>`.
    ///
    /// # Errors
    ///
    /// Returns the term itself when it is not of the kind `X`.
    ///
    /// ```
    /// use recipher_aead::output::{list, Encrypted, HList, Label, OutputVisitor, OutputsReader, Reader, Term, Visitor};
    ///
    /// /// A kind of term with a method of its own.
    /// struct MatchTerm(Vec<u16>);
    ///
    /// impl MatchTerm {
    ///     fn positions(&self) -> &[u16] {
    ///         &self.0
    ///     }
    /// }
    ///
    /// impl Term for MatchTerm {
    ///     const KEY: &'static str = "match";
    ///
    ///     fn into_bytes(self) -> Vec<u8> {
    ///         self.0.iter().flat_map(|position| position.to_be_bytes()).collect()
    ///     }
    /// }
    ///
    /// #[derive(Debug, PartialEq)]
    /// enum Refused {
    ///     Shape,
    ///     NotAMatchTerm(&'static str),
    /// }
    ///
    /// impl From<recipher_aead::output::UnsupportedShape> for Refused {
    ///     fn from(_: recipher_aead::output::UnsupportedShape) -> Self {
    ///         Refused::Shape
    ///     }
    /// }
    ///
    /// /// Stores the positions of a match term, and refuses any other term.
    /// struct Positions;
    ///
    /// impl Visitor<&'static str> for Positions {
    ///     type Value = Vec<u16>;
    ///     type Error = Refused;
    ///
    ///     fn encrypted<R: OutputsReader<&'static str>>(self, outputs: R) -> Result<Vec<u16>, Refused> {
    ///         Ok(outputs.read_outputs(Found(Vec::new()))?.0)
    ///     }
    /// }
    ///
    /// struct Found(Vec<u16>);
    ///
    /// impl OutputVisitor<&'static str> for Found {
    ///     type Error = Refused;
    ///
    ///     fn sealed(self, _: &'static str) -> Result<Self, Refused> {
    ///         Ok(self)
    ///     }
    ///     fn path(self, _: Vec<String>) -> Result<Self, Refused> {
    ///         Ok(self)
    ///     }
    ///     fn label<L: Label>(self, _: &L) -> Result<Self, Refused> {
    ///         Ok(self)
    ///     }
    ///     fn term<T: Term>(self, term: T) -> Result<Self, Refused> {
    ///         // The real type: `positions` is a method of `MatchTerm`.
    ///         let matching = term.downcast::<MatchTerm>().map_err(|_| Refused::NotAMatchTerm(T::KEY))?;
    ///         Ok(Found(matching.positions().to_vec()))
    ///     }
    /// }
    ///
    /// let stored: Encrypted<&str, HList![MatchTerm], HList![]> =
    ///     Encrypted::from_parts("sealed", Vec::new(), list![MatchTerm(vec![3, 9])], list![]);
    /// assert_eq!(stored.read(Positions), Ok(vec![3, 9]), "the visitor should read the positions");
    /// ```
    fn downcast<X: Term>(self) -> Result<X, Self> {
        let mut found: Option<X> = None;
        match (&mut found as &mut dyn Any).downcast_mut::<Option<Self>>() {
            // `found` is not an `Option<Self>`, so `Self` is not `X`.
            None => Err(self),
            Some(same) => {
                // `Self` is `X`: the term goes into `found`, as an `X`.
                *same = Some(self);
                match found {
                    Some(term) => Ok(term),
                    // `found` was set on the line above, through `same`.
                    // Rust cannot see that the two are one place, so it
                    // asks for this branch. The branch cannot be reached.
                    None => unreachable!("the term was put in `found` above"),
                }
            }
        }
    }
}

/// The terms of one output: a list of kinds known when the code is
/// compiled, or a `Vec` that is filled when the code runs.
///
/// A list of kinds is an [`HList!`](crate::output::HList) of [`Term`]
/// types. A `Vec` has items of an [`AnyTerm`] type. A visitor is given each
/// term in the order of the list, and the same calls for either list.
///
/// ```
/// use recipher_aead::output::{list, HList, Term, TermList};
///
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
/// fn has_terms<Ts: TermList>(_: &Ts) {}
///
/// let terms: HList![EqualityTerm] = list![EqualityTerm(vec![1])];
/// has_terms(&terms);
/// ```
pub trait TermList {
    /// Gives `visitor` each term, in the order of the list.
    ///
    /// # Errors
    ///
    /// Returns the first error that the visitor returns. No later term is
    /// given to the visitor.
    fn read_terms<Leaf, V: OutputVisitor<Leaf>>(self, visitor: V) -> Result<V, V::Error>;
}

impl TermList for HNil {
    fn read_terms<Leaf, V: OutputVisitor<Leaf>>(self, visitor: V) -> Result<V, V::Error> {
        Ok(visitor)
    }
}

impl<T: Term, Rest: TermList> TermList for HCons<T, Rest> {
    fn read_terms<Leaf, V: OutputVisitor<Leaf>>(self, visitor: V) -> Result<V, V::Error> {
        self.1.read_terms(visitor.term(self.0)?)
    }
}

impl<T: AnyTerm> TermList for Vec<T> {
    fn read_terms<Leaf, V: OutputVisitor<Leaf>>(self, visitor: V) -> Result<V, V::Error> {
        self.into_iter()
            .try_fold(visitor, |visitor, term| term.read_term(visitor))
    }
}

/// A term whose kind is known only when the code runs.
///
/// The crate that has the kinds implements it for an enum with one variant
/// for each kind. Each variant gives the visitor the term of its own kind,
/// so the visitor is given the same type as from a list of kinds.
///
/// ```
/// use recipher_aead::output::{AnyTerm, OutputVisitor, Term};
///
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
/// enum DynamicTerm {
///     Equality(EqualityTerm),
/// }
///
/// impl AnyTerm for DynamicTerm {
///     fn read_term<Leaf, V: OutputVisitor<Leaf>>(self, visitor: V) -> Result<V, V::Error> {
///         match self {
///             Self::Equality(term) => visitor.term(term),
///         }
///     }
/// }
/// # let _ = DynamicTerm::Equality(EqualityTerm(Vec::new()));
/// ```
pub trait AnyTerm {
    /// Gives `visitor` this term, as its own kind.
    ///
    /// # Errors
    ///
    /// Returns the error that the visitor returns.
    fn read_term<Leaf, V: OutputVisitor<Leaf>>(self, visitor: V) -> Result<V, V::Error>;
}

/// The labels of one output, or of an [`Under`](crate::output::Under).
///
/// The labels can be a list of kinds known when the code is compiled. They
/// can also be a `Vec` that is filled when the code runs.
///
/// A list of kinds is an [`HList!`](crate::output::HList) of [`Label`]
/// types. A `Vec` has items of an [`AnyLabel`] type. A visitor is given each
/// label in the order of the list, and the same calls for either list.
///
/// A label is borrowed, because one label of an `Under` is over many
/// outputs.
///
/// ```
/// use recipher_aead::output::{list, HList, Label, LabelList};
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
/// fn has_labels<Ls: LabelList>(_: &Ls) {}
///
/// let labels: HList![TenantId] = list![TenantId(42)];
/// has_labels(&labels);
/// ```
pub trait LabelList {
    /// Gives `visitor` each label, in the order of the list.
    ///
    /// # Errors
    ///
    /// Returns the first error that the visitor returns. No later label is
    /// given to the visitor.
    fn read_labels<Leaf, V: OutputVisitor<Leaf>>(&self, visitor: V) -> Result<V, V::Error>;
}

impl LabelList for HNil {
    fn read_labels<Leaf, V: OutputVisitor<Leaf>>(&self, visitor: V) -> Result<V, V::Error> {
        Ok(visitor)
    }
}

impl<L: Label, Rest: LabelList> LabelList for HCons<L, Rest> {
    fn read_labels<Leaf, V: OutputVisitor<Leaf>>(&self, visitor: V) -> Result<V, V::Error> {
        self.1.read_labels(visitor.label(&self.0)?)
    }
}

impl<L: AnyLabel> LabelList for Vec<L> {
    fn read_labels<Leaf, V: OutputVisitor<Leaf>>(&self, visitor: V) -> Result<V, V::Error> {
        self.iter()
            .try_fold(visitor, |visitor, label| label.read_label(visitor))
    }
}

/// A label whose kind is known only when the code runs.
///
/// The crate that has the kinds implements it for an enum with one variant
/// for each kind. Each variant gives the visitor the label of its own kind,
/// so the visitor is given the same type as from a list of kinds.
///
/// ```
/// use recipher_aead::output::{AnyLabel, Label, OutputVisitor};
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
/// enum DynamicLabel {
///     TenantId(TenantId),
/// }
///
/// impl AnyLabel for DynamicLabel {
///     fn read_label<Leaf, V: OutputVisitor<Leaf>>(&self, visitor: V) -> Result<V, V::Error> {
///         match self {
///             Self::TenantId(label) => visitor.label(label),
///         }
///     }
/// }
/// # let _ = DynamicLabel::TenantId(TenantId(42));
/// ```
pub trait AnyLabel {
    /// Gives `visitor` this label, as its own kind.
    ///
    /// # Errors
    ///
    /// Returns the error that the visitor returns.
    fn read_label<Leaf, V: OutputVisitor<Leaf>>(&self, visitor: V) -> Result<V, V::Error>;
}
