//! An EQL value built from the outputs of a declaration.
//!
//! A declaration of Stack Encrypt returns its outputs as a map: each node
//! under its key. A visitor reads that map, and builds the EQL value. The
//! identifier `i` comes from the label of the declaration's path, so the
//! caller does not give the table and the column. Each other label is
//! stored in `l`.

use stack_encrypt::sealed::{label_frame, label_value, MapReader, Reader, Transcode, Visitor};
use stack_encrypt::{ContextPiece, Error, NonEmpty, PassthroughFrame, Term};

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
///
/// # The way back
///
/// A `TextEq` is a [`Reader`] too. It gives back the outputs of the
/// declaration, with each label of `l`. So the same declaration opens it,
/// as the example shows. The declaration compares each label with its own
/// path, partition, and bind. A `TextEq` for another column or another
/// tenant is refused before any key is requested.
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

/// A `TextEq` gives a visitor the outputs that its declaration wrote. So
/// the declaration opens it: `email.decrypt(stored.transcode()?, &cipher)`.
/// The docs of [`TextEqVisitor`] have an example.
///
/// The visitor is given a map of the nodes, in the order that the
/// declaration writes them:
///
/// | Output | From the `TextEq` |
/// |---|---|
/// | `c`, the sealed value | `c`, read as a [`Ciphertext`] reads it |
/// | `path`, the label of the path | `i`: a list of two segments of text, the table, then the column |
/// | Each label of [`l`](crate::v4::Labels), such as `tenant_id` | The frame of the label, under its key, in the order of the keys |
/// | `eq`, the equality term | `hm`: the bytes that the hex encodes |
///
/// `v` is not given. A node is read only when the visitor reads its entry.
/// A declaration writes the label of a partition, `tenant_id`, before the
/// label of a bind, `unique_id`. That is the order of the keys too.
///
/// `stored.transcode::<StackCipherText>()` gives back the outputs of the
/// declaration. `transcode::<TextEq>()` builds the same `TextEq` from
/// them.
///
/// The reader does not check `i`, or a label. The declaration compares
/// each label with its own path, partition, and bind when it decrypts. A
/// label that differs is refused with [`Error::ContextMismatch`], before
/// any key is requested. A frame in `l` that is not the frame of a label
/// value is refused with [`Error::Input`], also before any key is
/// requested. A label that the declaration does not name is not read.
///
/// A `c` sealed for another column fails to open, with [`Error::Aead`].
///
/// [`Ciphertext`]: crate::v4::terms::Ciphertext
/// [`StackCipherText`]: stack_encrypt::StackCipherText
///
/// # Errors
///
/// [`Error::UnsupportedShape`] when `l` has a label under `c`, `path`, or
/// `eq`. The visitor is given no node.
///
/// A node that cannot be read gives its error when the visitor reads it:
///
/// - [`Error::Other`] when `c` does not start with `stack-encrypt:1:` or
///   `rc:1:`. A body that is not base64, or not a sealed value, is refused
///   the same way. These are the errors of a [`Ciphertext`].
/// - [`Error::Other`] when `hm` is not hex.
impl Reader for TextEq {
    fn read<V: Visitor>(self, visitor: V) -> Result<V::Value, Error> {
        visitor.map(TextEqOutputs::try_from(self)?)
    }
}

/// The outputs of a stored `TextEq`, as a reader of a map: `c`, `path`,
/// each label of `l`, then `eq`.
struct TextEqOutputs(std::vec::IntoIter<(String, TextEqOutput)>);

impl TryFrom<TextEq> for TextEqOutputs {
    type Error = Error;

    /// The outputs of `stored`.
    ///
    /// # Errors
    ///
    /// [`Error::UnsupportedShape`] when `l` has a label under `c`, `path`,
    /// or `eq`.
    fn try_from(stored: TextEq) -> Result<Self, Error> {
        if stored
            .l
            .keys()
            .any(|key| [CIPHERTEXT, PATH, EQUALITY].contains(&key))
        {
            return Err(Error::UnsupportedShape);
        }
        let labels = stored
            .l
            .into_frames()
            .map(|(key, frame)| (key, TextEqOutput::Label(frame)));
        let outputs: Vec<_> = [
            (CIPHERTEXT.to_owned(), TextEqOutput::Ciphertext(stored.c)),
            (PATH.to_owned(), TextEqOutput::Path(stored.i)),
        ]
        .into_iter()
        .chain(labels)
        .chain([(EQUALITY.to_owned(), TextEqOutput::Equality(stored.hm))])
        .collect();
        Ok(Self(outputs.into_iter()))
    }
}

impl MapReader for TextEqOutputs {
    type Item = TextEqOutput;

    fn next(&mut self) -> Option<(String, TextEqOutput)> {
        self.0.next()
    }

    fn remaining(&self) -> usize {
        self.0.len()
    }
}

/// One output of a stored `TextEq`, as the node that the declaration
/// wrote.
enum TextEqOutput {
    /// The sealed value that `c` encodes.
    Ciphertext(Ciphertext),
    /// The label of the path, from `i`.
    Path(Identifier),
    /// A label from `l`: the frame of its value.
    Label(PassthroughFrame),
    /// The equality term, from `hm`.
    Equality(Hmac256),
}

impl Reader for TextEqOutput {
    fn read<V: Visitor>(self, visitor: V) -> Result<V::Value, Error> {
        match self {
            Self::Ciphertext(c) => c.read(visitor),
            Self::Path(i) => visitor.label(label_frame(ContextPiece::List(vec![
                ContextPiece::Text(i.t.into()),
                ContextPiece::Text(i.c.into()),
            ]))?),
            Self::Label(frame) => visitor.label(frame),
            Self::Equality(hm) => visitor.term(Term::new(hex::decode(hm.0).map_err(codec)?)),
        }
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
