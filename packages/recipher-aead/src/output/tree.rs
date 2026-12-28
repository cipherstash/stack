//! [`Tree`]: an output whose shape is read when the code runs.

use super::shape::{Encrypted, UnderContext};
use crate::frame::PassthroughFrame;

/// An output whose shape is read when the code runs, such as the output of
/// a declaration that a program reads from JSON.
///
/// A typed output states its shape in its type: a [`Map`](super::Map) of
/// two entries, or a `Vec` of encrypted values. A `Tree` states the same
/// shapes as variants. These lists are filled when the code runs:
///
/// - the elements of a sequence;
/// - the entries of a map, each with its key as a `String`;
/// - the terms of each value, a `Vec` of a [`MaybeTerm`](super::MaybeTerm)
///   type;
/// - the labels of each value, and of each `UnderContext` variant, a `Vec`
///   of an [`AnyLabel`](super::AnyLabel) type.
///
/// An engine makes a `Tree` when it encrypts a dynamic declaration. A
/// program reads such a declaration from data when it runs. The program
/// stores the tree with a [`Visitor`](super::Visitor), as it stores a typed
/// output. The visitor is given the same calls, the same labels, and the
/// same full path for each value. So one visitor stores both.
///
/// A tree can be inside a typed shape, such as a `Vec` of trees. Each tree
/// is read under the context of the typed shapes that enclose it.
///
/// ```
/// use recipher_aead::frame::PassthroughFrame;
/// use recipher_aead::plaintext::Sink as _;
/// use recipher_aead::{Decrypt as _, Encrypt, OwnedFrame};
/// use recipher_aead::output::{
///     AnyLabel, Encrypted, EntryVisitor, IntoLeaf, Label, MapReader, MaybeTerm, OutputVisitor,
///     OutputsReader, Path, PathSegment, Reader, Term, Tree, UnderContext, UnsupportedShape,
///     Visitor,
/// };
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
/// /// The kinds of label that the data has.
/// enum AnyKind {
///     TenantId(TenantId),
/// }
///
/// impl AnyLabel for AnyKind {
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
/// /// The data has no kind of term.
/// enum NoTerm {}
///
/// impl MaybeTerm for NoTerm {
///     fn read_term<LEAF, VISITOR: OutputVisitor<LEAF>>(self, _: VISITOR) -> Result<VISITOR, VISITOR::Error> {
///         match self {}
///     }
/// }
///
/// /// The leaf: the sealed bytes of one value, as text.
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
/// /// A tree with no term, whose labels are filled when the code runs.
/// type Output = Tree<Sealed, Vec<NoTerm>, Vec<AnyKind>>;
///
/// /// Each field of a record, as one line.
/// struct Lines;
///
/// impl Visitor<Sealed> for Lines {
///     type Value = Vec<String>;
///     type Error = UnsupportedShape;
///
///     fn encrypted<READER: OutputsReader<Sealed>>(self, outputs: READER) -> Result<Vec<String>, UnsupportedShape> {
///         Ok(vec![outputs.read_outputs(Line(String::new()))?.0])
///     }
///
///     fn map<READER: MapReader<Sealed>>(self, entries: READER) -> Result<Vec<String>, UnsupportedShape> {
///         Ok(entries.read_entries(Each(Vec::new()))?.0)
///     }
///
///     /// The tree gives the frame of the value. Its walk reads the `u64`.
///     fn passthrough<VALUE>(self, value: VALUE) -> Result<Vec<String>, UnsupportedShape>
///     where
///         VALUE: Encrypt,
///     {
///         let id = value.visit(u64::sink().checked()).map_err(|_| UnsupportedShape)?;
///         Ok(vec![format!("in the clear {id}")])
///     }
/// }
///
/// struct Each(Vec<String>);
///
/// impl EntryVisitor<Sealed> for Each {
///     type Error = UnsupportedShape;
///
///     fn entry<READER: Reader<Sealed>>(mut self, key: &str, field: READER) -> Result<Self, UnsupportedShape> {
///         for line in field.read(Lines)? {
///             self.0.push(format!("{key}: {line}"));
///         }
///         Ok(self)
///     }
/// }
///
/// struct Line(String);
///
/// impl OutputVisitor<Sealed> for Line {
///     type Error = UnsupportedShape;
///
///     fn ciphertext(mut self, ciphertext: Sealed) -> Result<Self, UnsupportedShape> {
///         self.0.push_str(ciphertext.0);
///         Ok(self)
///     }
///     fn path(mut self, path: Path) -> Result<Self, UnsupportedShape> {
///         let segments: Vec<&str> = path.segments().iter().map(PathSegment::as_str).collect();
///         self.0.push_str(&format!(" at {}", segments.join(".")));
///         Ok(self)
///     }
///     fn label<LABEL: Label>(mut self, label: &LABEL) -> Result<Self, UnsupportedShape> {
///         let value = serde_json::to_string(label.value()).map_err(|_| UnsupportedShape)?;
///         self.0.push_str(&format!(" {}={value}", LABEL::KEY));
///         Ok(self)
///     }
///     fn term<TERM: Term>(self, _: TERM) -> Result<Self, UnsupportedShape> {
///         Ok(self)
///     }
/// }
///
/// let path = |text: &'static str| Path::from_texts([text]).expect("the text should be a segment");
/// let id = OwnedFrame::of(7u64).expect("a u64 should have a frame");
///
/// // One row of `users`, for tenant 42. The data states the tenant and
/// // `users` once, over the map. The `id` of the row is in the clear.
/// let row: Output = Tree::UnderContext(UnderContext::new(
///     path("users"),
///     vec![AnyKind::TenantId(TenantId(42))],
///     Box::new(Tree::Map(vec![
///         ("email".to_owned(), Tree::Value(Encrypted::from_parts(Sealed("ada"), path("email"), Vec::new(), Vec::new()))),
///         ("id".to_owned(), Tree::Passthrough(PassthroughFrame(id.frame().as_bytes().to_vec()))),
///     ])),
/// ));
///
/// assert_eq!(
///     row.read(Lines),
///     Ok(vec!["email: ada at users.email tenant_id=42".to_owned(), "id: in the clear 7".to_owned()]),
///     "the email should have the tenant and the full path, and the id its value",
/// );
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Tree<CIPHERTEXT, TERMS, LABELS> {
    /// One encrypted value, such as an email.
    Value(Encrypted<CIPHERTEXT, TERMS, LABELS>),
    /// A sequence, such as the rows of a table.
    Sequence(Vec<Self>),
    /// A record, such as one row: the key and the shape of each field, in
    /// the order of the declaration.
    Map(Vec<(String, Self)>),
    /// A record or a sequence, with the context that the declaration states
    /// on it once: its labels and its labelled path segments.
    UnderContext(UnderContext<LABELS, Box<Self>>),
    /// A value in the clear, as its frame, such as the `id` of a row. It is
    /// not encrypted, and nothing authenticates it.
    Passthrough(PassthroughFrame),
}
