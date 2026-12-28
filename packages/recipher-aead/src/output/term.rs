//! Terms: the kinds of term, and the lists of terms that one encrypted value
//! has.
//!
//! A term is bytes that an index derives from a plaintext, so that a query
//! can find the row. An equality index derives an equality term from an
//! email, for example. The engine gives each encrypted value its list of
//! terms, and an [`OutputVisitor`] is given each term in turn.

use std::any::Any;

use super::hlist::{HCons, HNil};
use super::visitor::OutputVisitor;

/// A kind of term: bytes that an index derives from a plaintext, so that a
/// query can find the row.
///
/// An equality term of an email is an example. Each kind is its own type.
/// A new kind is one impl of this trait. This crate names no kind: the
/// engine names them. A term is not encrypted and not authenticated.
///
/// An [`OutputVisitor`] reads a term in one of two ways:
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
/// Every `Term` is also a [`MaybeTerm`], so it can be an item of either
/// kind of [`TermList`].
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

    /// Returns this term as `KIND` when the term is of the kind `KIND`.
    /// Otherwise gives the term back unchanged, so the caller can try
    /// another kind or refuse it.
    ///
    /// A kind with a type parameter is a different kind for each
    /// parameter. So `MatchTerms<A>` is not `MatchTerms<B>`.
    ///
    /// # Errors
    ///
    /// Returns the term itself when it is not of the kind `KIND`.
    ///
    /// ```
    /// use recipher_aead::output::{
    ///     list, Encrypted, HList, IntoLeaf, Label, OutputVisitor, OutputsReader, Path, Reader, Term,
    ///     UnsupportedShape, Visitor,
    /// };
    ///
    /// /// The sealed bytes of one value. It is its own leaf.
    /// #[derive(Debug, PartialEq)]
    /// struct Sealed(&'static str);
    ///
    /// impl IntoLeaf for Sealed {
    ///     type Leaf = Sealed;
    ///
    ///     fn into_leaf(self) -> Sealed {
    ///         self
    ///     }
    /// }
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
    /// impl From<UnsupportedShape> for Refused {
    ///     fn from(_: UnsupportedShape) -> Self {
    ///         Refused::Shape
    ///     }
    /// }
    ///
    /// /// Stores the positions of a match term, and refuses any other term.
    /// struct Positions;
    ///
    /// impl Visitor<Sealed> for Positions {
    ///     type Value = Vec<u16>;
    ///     type Error = Refused;
    ///
    ///     fn encrypted<READER: OutputsReader<Sealed>>(self, reader: READER) -> Result<Vec<u16>, Refused> {
    ///         Ok(reader.read_outputs(Found(Vec::new()))?.0)
    ///     }
    /// }
    ///
    /// struct Found(Vec<u16>);
    ///
    /// impl OutputVisitor<Sealed> for Found {
    ///     type Error = Refused;
    ///
    ///     fn ciphertext(self, _: Sealed) -> Result<Self, Refused> {
    ///         Ok(self)
    ///     }
    ///     fn path(self, _: Path) -> Result<Self, Refused> {
    ///         Ok(self)
    ///     }
    ///     fn label<LABEL: Label>(self, _: &LABEL) -> Result<Self, Refused> {
    ///         Ok(self)
    ///     }
    ///     fn term<TERM: Term>(self, term: TERM) -> Result<Self, Refused> {
    ///         // The real type: `positions` is a method of `MatchTerm`.
    ///         let matching = term.downcast::<MatchTerm>().map_err(|_| Refused::NotAMatchTerm(TERM::KEY))?;
    ///         Ok(Found(matching.positions().to_vec()))
    ///     }
    /// }
    ///
    /// let email: Encrypted<Sealed, HList![MatchTerm], HList![]> =
    ///     Encrypted::from_parts(Sealed("ciphertext"), Path::empty(), list![MatchTerm(vec![3, 9])], list![]);
    /// assert_eq!(email.read(Positions), Ok(vec![3, 9]), "the visitor should read the positions");
    /// ```
    fn downcast<KIND: Term>(self) -> Result<KIND, Self> {
        let mut found: Option<KIND> = None;
        match (&mut found as &mut dyn Any).downcast_mut::<Option<Self>>() {
            // `found` is not an `Option<Self>`, so `Self` is not `KIND`.
            None => Err(self),
            Some(same) => {
                // `Self` is `KIND`: the term goes into `found`, as a `KIND`.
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

/// The terms of one encrypted value: a list of kinds known as the code is
/// compiled, or a `Vec` filled when the code runs.
///
/// Either list has items of a [`MaybeTerm`] type: a [`Term`] type, an
/// `Option` of one, or an enum of kinds. An [`OutputVisitor`] is given each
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
/// fn has_terms<TERMS: TermList>(_: &TERMS) {}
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
    fn read_terms<LEAF, VISITOR: OutputVisitor<LEAF>>(
        self,
        visitor: VISITOR,
    ) -> Result<VISITOR, VISITOR::Error>;
}

impl TermList for HNil {
    fn read_terms<LEAF, VISITOR: OutputVisitor<LEAF>>(
        self,
        visitor: VISITOR,
    ) -> Result<VISITOR, VISITOR::Error> {
        Ok(visitor)
    }
}

impl<TERM: MaybeTerm, REST: TermList> TermList for HCons<TERM, REST> {
    fn read_terms<LEAF, VISITOR: OutputVisitor<LEAF>>(
        self,
        visitor: VISITOR,
    ) -> Result<VISITOR, VISITOR::Error> {
        self.1.read_terms(self.0.read_term(visitor)?)
    }
}

impl<TERM: MaybeTerm> TermList for Vec<TERM> {
    fn read_terms<LEAF, VISITOR: OutputVisitor<LEAF>>(
        self,
        visitor: VISITOR,
    ) -> Result<VISITOR, VISITOR::Error> {
        self.into_iter()
            .try_fold(visitor, |visitor, term| term.read_term(visitor))
    }
}

/// One item of a list of terms: a term, an `Option` of a term, or a term
/// whose kind is chosen when the code runs.
///
/// An index can derive no term for some plaintexts. An order index derives
/// no term for a null, for example. Its item in the list is an `Option` of
/// its kind, so the type of the list is the same for every plaintext. An
/// [`OutputVisitor`] is given the term of `Some`, as its own kind. It is
/// given nothing for `None`.
///
/// [`Encrypted::term`](crate::output::Encrypted::term) finds the item by its
/// type, so a caller names the `Option`.
///
/// ```
/// use recipher_aead::output::{list, Encrypted, HList, Path, Term};
///
/// struct OrderTerm(Vec<u8>);
///
/// impl Term for OrderTerm {
///     const KEY: &'static str = "ore";
///
///     fn into_bytes(self) -> Vec<u8> {
///         self.0
///     }
/// }
///
/// let birthday: Encrypted<&str, HList![Option<OrderTerm>], HList![]> =
///     Encrypted::from_parts("ciphertext", Path::empty(), list![None], list![]);
/// let order: &Option<OrderTerm> = birthday.term();
/// assert!(order.is_none(), "a null should have no order term");
/// ```
///
/// A term whose kind is chosen when the code runs is an enum. The crate
/// that has the kinds implements this trait for the enum, with one variant
/// for each kind. Each variant gives the visitor the term of its own kind, so the
/// visitor is given the same type as from a list of kinds. A `Vec` of the
/// enum is a [`TermList`].
///
/// ```
/// use recipher_aead::output::{MaybeTerm, OutputVisitor, Term, TermList};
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
/// fn has_terms<TERMS: TermList>(_: &TERMS) {}
///
/// has_terms(&vec![DynamicTerm::Equality(EqualityTerm(vec![1]))]);
/// ```
pub trait MaybeTerm {
    /// Gives `visitor` the term, as its own kind, when there is one.
    /// Otherwise returns `visitor` unchanged.
    ///
    /// # Errors
    ///
    /// Returns the error that the visitor returns.
    fn read_term<LEAF, VISITOR: OutputVisitor<LEAF>>(
        self,
        visitor: VISITOR,
    ) -> Result<VISITOR, VISITOR::Error>;
}

impl<TERM: Term> MaybeTerm for TERM {
    fn read_term<LEAF, VISITOR: OutputVisitor<LEAF>>(
        self,
        visitor: VISITOR,
    ) -> Result<VISITOR, VISITOR::Error> {
        visitor.term(self)
    }
}

impl<TERM: Term> MaybeTerm for Option<TERM> {
    fn read_term<LEAF, VISITOR: OutputVisitor<LEAF>>(
        self,
        visitor: VISITOR,
    ) -> Result<VISITOR, VISITOR::Error> {
        match self {
            Some(term) => visitor.term(term),
            None => Ok(visitor),
        }
    }
}
