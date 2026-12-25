//! An EQL value built from the outputs of a declaration.
//!
//! A declaration of Stack Encrypt returns its outputs as a map: each node
//! under its key. A visitor reads that map, and builds the EQL value. The
//! identifier `i` comes from the label of the declaration's path, so the
//! caller does not give the table and the column. Each other label is
//! stored in `l`.

use stack_encrypt::sealed::{label_value, MapReader, Reader, Transcode, Visitor};
use stack_encrypt::{ContextPiece, Error, NonEmpty, PassthroughFrame};

use super::{codec, CiphertextVisitor, EqualityVisitor};
use crate::v4::terms::{Ciphertext, Hmac256};
use crate::v4::text::TextEq;
use crate::v4::{Labels, SchemaVersion};
use crate::Identifier;

/// The key of the sealed value in the outputs of a declaration.
const CIPHERTEXT: &str = "c";
/// The key of the label of the path.
const PATH: &str = "path";
/// The key of the term of the equality index.
const EQUALITY: &str = "eq";

/// Builds a [`TextEq`] from the outputs of a declaration.
///
/// [`TextEq::visitor`] returns it. So [`Reader::transcode`] builds a
/// `TextEq` from the outputs by type alone. The declaration has an
/// equality index, and a path of two segments, each one a label: the
/// table, then the column.
///
/// | Output | In the `TextEq` |
/// |---|---|
/// | `c`, the sealed value | `c`: the prefix `stack-encrypt:1:`, then the sealed value in base64 |
/// | `path`, the label of the path | `i`: the first segment is the table, and the second is the column |
/// | `eq`, the equality term | `hm`: the term in hex |
/// | A label under another key, such as `tenant_id` | `l`: the frame of the label under its key, in base64 |
///
/// `v` is the current version of EQL v4. The encodings of `c` and `hm` are
/// the ones that `TextEq` has from the older target. So a value has the
/// same `v`, `i`, and `hm` from either one. A declaration with no label
/// but its path gives a `TextEq` with no `l`. Its JSON is the JSON of the
/// older target.
///
/// A labelled partition or bind writes a label, such as `tenant_id` or
/// `unique_id`. Each label is stored in [`l`](Labels), with the bytes that
/// the declaration wrote. A node under another key that is not a label is
/// skipped, such as the term of another index. The declaration of a column
/// can give more than a `TextEq` stores.
///
/// # Errors
///
/// - [`Error::UnsupportedShape`] when the outputs are not a map. A map
///   with no node under `c`, `path`, or `eq` is refused the same way. So
///   is a map with two nodes under one of those keys. A path that is not
///   a label writes no node. So a declaration with no
///   [`label`](stack_encrypt::context::label()) on its path is refused
///   too.
/// - [`Error::UnsupportedShape`] when a node is not of the kind that its
///   key needs. That is a sealed value under `c`, a label under `path`,
///   and a term under `eq`. A path label that does not have exactly two
///   segments of text is refused the same way.
/// - [`Error::Other`] with an [`IdentifierError`](super::IdentifierError)
///   when [`Identifier::for_column`] refuses the table or the column. A
///   name longer than 63 bytes is refused.
/// - [`Error::Other`] when the term under `eq` does not have the length of
///   an equality term.
/// - [`Error::UnsupportedShape`] when a map has two labels under one key.
#[cfg_attr(not(doctest), doc = include_str!("text_eq_visitor_example.md"))]
pub struct TextEqVisitor;

impl Visitor for TextEqVisitor {
    type Value = TextEq;

    fn map<R: MapReader>(self, mut outputs: R) -> Result<TextEq, Error> {
        std::iter::from_fn(|| outputs.next())
            .try_fold(TextEqParts::default(), |parts, (key, node)| {
                parts.with_node(&key, node)
            })?
            .into_text_eq()
    }
}

/// A `TextEq` is built from the outputs of a declaration by a
/// [`TextEqVisitor`]. So `outputs.transcode::<TextEq>()` builds one. The
/// docs of the visitor have an example.
impl Transcode for TextEq {
    type Visitor = TextEqVisitor;

    fn visitor() -> TextEqVisitor {
        TextEqVisitor
    }
}

/// The parts of a `TextEq` that are read so far.
#[derive(Default)]
struct TextEqParts {
    c: OneNode<Ciphertext>,
    i: OneNode<Identifier>,
    hm: OneNode<Hmac256>,
    l: Labels,
}

impl TextEqParts {
    /// These parts, with the node under `key` read into its part. A label
    /// under another key is read into `l`. Any other node under another key
    /// is skipped.
    fn with_node<N: Reader>(self, key: &str, node: N) -> Result<Self, Error> {
        match key {
            CIPHERTEXT => Ok(Self {
                c: self.c.read(node, CiphertextVisitor)?,
                ..self
            }),
            PATH => Ok(Self {
                i: self.i.read(node, PathVisitor)?,
                ..self
            }),
            EQUALITY => Ok(Self {
                hm: self.hm.read(node, EqualityVisitor)?,
                ..self
            }),
            _ => Ok(Self {
                l: self.l.with_node(key, node)?,
                ..self
            }),
        }
    }

    /// The `TextEq` of these parts.
    ///
    /// # Errors
    ///
    /// [`Error::UnsupportedShape`] when a part has no node.
    fn into_text_eq(self) -> Result<TextEq, Error> {
        Ok(TextEq {
            v: SchemaVersion::CURRENT,
            i: self.i.into_value()?,
            c: self.c.into_value()?,
            hm: self.hm.into_value()?,
            l: self.l,
        })
    }
}

/// The value of the one node under a key, once the node is read.
struct OneNode<T>(Option<T>);

impl<T> Default for OneNode<T> {
    fn default() -> Self {
        Self(None)
    }
}

impl<T> OneNode<T> {
    /// The value of `node`, read by `visitor`.
    ///
    /// # Errors
    ///
    /// [`Error::UnsupportedShape`] when a node under the key was read
    /// already. Otherwise, the error of the visitor.
    fn read<N: Reader, V: Visitor<Value = T>>(self, node: N, visitor: V) -> Result<Self, Error> {
        match self.0 {
            Some(_) => Err(Error::UnsupportedShape),
            None => node.read(visitor).map(|value| Self(Some(value))),
        }
    }

    /// The value that was read.
    ///
    /// # Errors
    ///
    /// [`Error::UnsupportedShape`] when no node under the key was read.
    fn into_value(self) -> Result<T, Error> {
        self.0.ok_or(Error::UnsupportedShape)
    }
}

/// Builds the identifier of a column from the label of a path of two
/// segments: the table, then the column.
struct PathVisitor;

impl Visitor for PathVisitor {
    type Value = Identifier;

    fn label(self, frame: PassthroughFrame) -> Result<Identifier, Error> {
        let Some(ContextPiece::List(segments)) = label_value(&frame) else {
            return Err(Error::UnsupportedShape);
        };
        let Ok([ContextPiece::Text(table), ContextPiece::Text(column)]) =
            <[ContextPiece<'static>; 2]>::try_from(segments)
        else {
            return Err(Error::UnsupportedShape);
        };
        Identifier::for_column(table.into_owned(), column.into_owned())
            .map(NonEmpty::into_inner)
            .map_err(codec)
    }
}
