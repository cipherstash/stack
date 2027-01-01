//! The output of a query: a path and a list of terms, with no ciphertext.
//!
//! A query of an email sends the equality term of the email that it looks
//! for. The engine derives the term under the path of the column, such as
//! `users` and `email`. An [`EncryptedQuery`] is that output. A stored type
//! of a query, such as the operand of an EQL query, is built from it with a
//! visitor.

use super::hlist::{Get, HNil};
use super::path::Path;
use super::read::{OutputsReader, Reader};
use super::term::TermList;
use super::visitor::{OutputVisitor, Visitor};

/// The leaf of an output that has no ciphertext, such as [`EncryptedQuery`].
///
/// A visitor names the type of the leaf that it reads. The visitor of a
/// query names this type. The type has no value, so no reader can call
/// [`OutputVisitor::ciphertext`] with one. The body of that method in a
/// visitor of a query is `match leaf {}`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NoCiphertext {}

/// The output of a query: the labelled path, and the terms that the
/// engine derives.
///
/// A query of the email `ada@example.com` in the column `users.email` is
/// an example. The output of that query has the path `users`, `email`, and
/// the equality term of the email. The engine derives each term under the
/// context of the column, as it derives the term that it stores. A query
/// has nothing to decrypt, so the output has no ciphertext and no label.
///
/// A stored type of a query, such as the operand of an EQL query, stores
/// the path of the column as its identifier. So the output has the path.
///
/// - `TERMS` is the list of the terms: a [`TermList`], in the order that
///   the query derives them.
///
/// A [`Visitor`] of the leaf [`NoCiphertext`] reads it. The visitor is
/// given the path, then each term. So a stored type of a query names its
/// output with [`Transcode`](crate::output::Transcode), and is built with
/// [`Reader::transcode`].
///
/// The path and the terms are not encrypted, and nothing here
/// authenticates them.
///
/// ```
/// use recipher_aead::output::{
///     list, EncryptedQuery, HList, Label, NoCiphertext, OutputVisitor, OutputsReader, Path,
///     PathSegment, Reader, Term, UnsupportedShape, Visitor,
/// };
///
/// #[derive(Debug, PartialEq)]
/// struct EqualityTerm(Vec<u8>);
///
/// impl Term for EqualityTerm {}
///
/// /// Writes the path and each term of a query as one line.
/// struct Line;
///
/// impl Visitor<NoCiphertext> for Line {
///     type Value = String;
///     type Error = UnsupportedShape;
///
///     fn encrypted<READER: OutputsReader<NoCiphertext>>(self, reader: READER) -> Result<String, UnsupportedShape> {
///         Ok(reader.read_outputs(Parts(String::new()))?.0)
///     }
/// }
///
/// struct Parts(String);
///
/// impl OutputVisitor<NoCiphertext> for Parts {
///     type Error = UnsupportedShape;
///
///     fn ciphertext(self, leaf: NoCiphertext) -> Result<Self, UnsupportedShape> {
///         match leaf {}
///     }
///     fn path(mut self, path: Path) -> Result<Self, UnsupportedShape> {
///         let segments: Vec<&str> = path.segments().iter().map(PathSegment::as_str).collect();
///         self.0.push_str(&segments.join("."));
///         Ok(self)
///     }
///     fn label<LABEL: Label>(self, _: &LABEL) -> Result<Self, UnsupportedShape> {
///         Err(UnsupportedShape)
///     }
///     fn term<TERM: Term>(mut self, term: TERM) -> Result<Self, UnsupportedShape> {
///         // The line stores an equality term, and no other kind.
///         let equality = term.downcast::<EqualityTerm>().map_err(|_| UnsupportedShape)?;
///         self.0.push_str(&format!(" eq={:?}", equality.0));
///         Ok(self)
///     }
/// }
///
/// const USERS: PathSegment = PathSegment::from_static("users");
/// const EMAIL: PathSegment = PathSegment::from_static("email");
///
/// let query: EncryptedQuery<HList![EqualityTerm]> =
///     EncryptedQuery::from_parts(Path::from_segments(vec![USERS, EMAIL]), list![EqualityTerm(vec![7])]);
///
/// let term: &EqualityTerm = query.term();
/// assert_eq!(term, &EqualityTerm(vec![7]), "the term should be found by its type");
/// assert_eq!(query.read(Line), Ok("users.email eq=[7]".to_owned()), "the visitor should be given the path, then the term");
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EncryptedQuery<TERMS = HNil> {
    path: Path,
    terms: TERMS,
}

impl<TERMS> EncryptedQuery<TERMS> {
    /// Returns the output of a query of these parts: its labelled path and
    /// its terms.
    ///
    /// The engine that derives the terms makes one.
    pub fn from_parts(path: Path, terms: TERMS) -> Self {
        Self { path, terms }
    }

    /// Returns the labelled path and the terms.
    pub fn into_parts(self) -> (Path, TERMS) {
        (self.path, self.terms)
    }

    /// Returns the labelled path of the query.
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Returns the term of the kind `TERM`.
    ///
    /// Write the kind as the type of the result:
    /// `let term: &EqualityTerm = query.term();`. The compiler infers
    /// `PLACE`, the place of the term in the list. A caller never writes it.
    pub fn term<TERM, PLACE>(&self) -> &TERM
    where
        TERMS: Get<TERM, PLACE>,
    {
        self.terms.get()
    }
}

/// The visitor is given the path, when it has a segment, and then each
/// term. A query output has no ciphertext and no label, so neither method
/// is called.
impl<TERMS: TermList> OutputsReader<NoCiphertext> for EncryptedQuery<TERMS> {
    fn read_outputs<VISITOR: OutputVisitor<NoCiphertext>>(
        self,
        visitor: VISITOR,
    ) -> Result<VISITOR, VISITOR::Error> {
        let (path, terms) = self.into_parts();
        let visitor = if path.is_empty() {
            visitor
        } else {
            visitor.path(path)?
        };
        terms.read_terms(visitor)
    }
}

/// A query output is a whole output. A visitor reads it in
/// [`Visitor::encrypted`], as it reads one encrypted value.
impl<TERMS: TermList> Reader<NoCiphertext> for EncryptedQuery<TERMS> {
    fn read<VISITOR: Visitor<NoCiphertext>>(
        self,
        visitor: VISITOR,
    ) -> Result<VISITOR::Value, VISITOR::Error> {
        visitor.encrypted(self)
    }
}
