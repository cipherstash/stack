//! The [`json_tree()`] operation: a JSON document, sealed as the JSON
//! tree.

use recipher_aead::plaintext::__private::discard_one;
use recipher_aead::plaintext::{
    FixedType, Float, Int, Location, Logical, MapSink, MaybeNull, NeverNull, Physical, SeqSink,
    Sink, TakesMap, TakesNull, TakesPassthrough, TakesScalar, TakesSeq,
};
use recipher_aead::{EncryptError, EncryptMap, EncryptSink, Plaintext, Refusal, Unencryptable};
use serde_json::{Map, Number, Value};
use vitaminc_protected::{Controlled as _, Protected};

use crate::__private::PrivateTrait;
use crate::cipher::{walk_opened, CipherRef};
use crate::context::{IntoPath, OuterContext};
use crate::decrypt::{DecryptFold, Decrypts, OpenedInto, WalkOpened};
use crate::encrypt::traits::StageError;
use crate::encrypt::{
    outputs, BindDeclaration, Declaration, DeclaredOutput, DecryptOutputFold, EnclosingContext,
    EncryptFold, EncryptOutputFold, Encrypts, IntoStoredPath, LabelContexts, Nullness,
    PartitionDeclaration, Path, PathDeclaration, PathLabelling, TakesNullness, WalkError,
};
use crate::error::refusal::{self, Reason};
use crate::index::json::{
    insert_member, nests_within, open_document_under, push_element, seal_pending, to_wiped_text,
    wipe_value, JsonDocument, JsonOptions, JsonPlaintext, JsonTree, PlainJson, MAX_DEPTH,
};
use crate::index::TermError;
use crate::kms::MaybeSend;
use crate::output::{list, EncryptedTerms, HCons, HList, HNil, NoCiphertext};
use crate::target::IndexSpec;
use crate::{
    AsJson, ContextPiece, EmptyError, Error, KeysetCipher, Node, NonEmpty, PassthroughFrame,
    Pending, StackCipherText, Unspecified,
};

/// Seal a JSON document as the JSON tree.
///
/// The JSON tree is the form of a document that can be searched: the EQL
/// type `JsonSearch`. Each node of the document is one entry, with a
/// ciphertext of its own and a selector. A selector is a keyed hash of the
/// path of the node. The tree also stores a selector set: what a query of
/// containment compares. The docs of the module
/// [`json`](crate::index::json) say how the tree is laid out.
///
/// The declaration that it returns, a [`JsonTree`], has the default
/// options. The root is sealed. No path is ordered. The methods of
/// `JsonTree` change them.
///
/// It encrypts a `serde_json::Value`, and decrypts into one:
///
/// ```
/// # async fn example() -> Result<(), stack_encrypt::Error> {
/// use serde_json::json;
/// use stack_encrypt::decrypt::DecryptionDeclaration as _;
/// use stack_encrypt::encrypt::{json_tree, Declaration as _, EncryptionDeclaration as _};
/// use stack_encrypt::{segment, StackCipher};
///
/// // `with_detected_credentials` reads the credentials from the environment,
/// // or from the profile that `npx stash auth login` writes.
/// # #[cfg(feature = "http")]
/// # async fn with_zerokms() -> Result<(), stack_encrypt::Error> {
/// let cipher = StackCipher::with_detected_credentials().await?;
/// # drop(cipher); Ok(()) }
/// # let cipher = StackCipher::builder().kms(stack_encrypt::kms::FakeDataKeySource::new()).init().await?;
/// let keyset = cipher.default_keyset();
///
/// let profile = json_tree()
///     .path(segment!("customers"))
///     .path(segment!("profile"));
///
/// let document = json!({"name": "Ada", "age": 35});
/// let stored = profile.clone().encrypt(document, &keyset).await?;
///
/// let opened: serde_json::Value = profile.decrypt(stored, &cipher).await?;
/// assert_eq!(opened["name"], "Ada");
/// # Ok(())
/// # }
/// # tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap().block_on(example()).unwrap();
/// ```
///
/// A `serde_json::Value` that the call returns is not wiped when it is
/// dropped. Decrypt into a [`JsonPlaintext`] for a document that is wiped
/// on drop. [Decryption](#decryption) says more.
///
/// # What is stored
///
/// The output has an entry under the key `json`, the key of
/// [`IndexSpec::Json`]. The value of that entry is the whole stored tree, a
/// [`JsonDocument`], as JSON text. In that text, the entries of the tree
/// are under the key `sv`. The selector set is under the key `q`.
///
/// Each [label](crate::context::label()) of the context adds an entry after
/// `json`, as for [`ciphertext()`](crate::encrypt::ciphertext()). That is
/// `path` for a labelled path, and an entry for each labelled partition or
/// bind. Decryption refuses a stored value that lacks a label that the
/// declaration names.
///
/// An absent value has no `json` entry. The entries of its labels are still
/// written.
///
/// The older code stores the same tree for the same keyset, context,
/// options, and document.
///
/// One data key is requested for each document. Every entry is sealed
/// under it.
///
/// The selectors, the tags, and the order terms are derived under the
/// context of a term: the paths and the partitions of the declaration.
/// The data key and the entries are sealed under the context of the
/// ciphertext: the paths, the partitions, and the bind. So a bind is in the
/// context of the entries only. A query under the paths and the partitions
/// finds a document that is bound to its row.
///
/// # The typed output
///
/// A declaration that states its document with [`of`](JsonTree::of) has a
/// typed output, an [`EncryptedTerms`]. The output has no ciphertext of its
/// own. Its one term is the stored tree, a [`JsonDocument`]. The output
/// keeps the labelled path and the labels, as the output of a ciphertext
/// does. A declaration with no `of` has no typed output.
///
/// A declaration of an `Option` has the term `Option<JsonDocument>`. An
/// absent value gives the term `None`, beside the labelled path and the
/// labels.
///
/// # The value
///
/// | The value | How it is read |
/// |---|---|
/// | A `serde_json::Value` given to the call | Moved in, and read in place. It is not written to JSON text first. It is wiped as a `JsonPlaintext` is |
/// | A [`JsonPlaintext`] given to the call | Read in place, as a `serde_json::Value` is |
/// | A struct that derives `Encrypt`, or a map, inside [`AsJson`] | Walked into the document: each field is a member, each sequence an array, and each `String` a JSON string |
/// | An `Option` of one of the types above, given to the call | `Some` is the value inside. `None` is an absent value |
/// | A struct or a map in a field of a record, an element of a sequence, or a member of a struct | Walked into the document, as inside `AsJson`. It needs no `AsJson` there |
/// | A `JsonPlaintext` in a field of a record, a member of a struct or a map, or an element | The document that it contains, nested where it is. The source checks its JSON text, then the sink parses the text into the document. Each copy of the text is wiped |
///
/// At the top of a call, a struct or a map that is not inside `AsJson`
/// does not compile. The compiler says to wrap it.
///
/// A `String` is never read as JSON text. Under a field, these values are
/// refused with [`Reason::FieldType`]:
///
/// - text at the root of a field, or of an element of a sequence: give a
///   `JsonPlaintext` instead;
/// - a scalar that JSON has no kind for, such as a date, a timestamp, a
///   decimal, a UUID, or bytes;
/// - a float that is not finite, and an integer outside the range of 64
///   bits;
/// - a value in the clear.
///
/// These values are refused for reasons of their own:
///
/// - JavaScript's `undefined`, from a language binding, with
///   [`Reason::Undefined`]: JSON has no `undefined`.
/// - A document that nests deeper than 127 levels.
///   [A document that nests too deep](#a-document-that-nests-too-deep)
///   lists its errors.
/// - A struct or a map that drops the sink of a member or an element, with
///   [`Reason::Unframeable`]. The member would be lost, or each later
///   element would move up one place.
///
/// The refusal names the location of the field, and not a location in the
/// document: a key of a document is part of the value.
///
/// The root of the document refuses three more cases, with the errors of
/// the older code as the cause. Each is a
/// [`refusal::Error::IndexRefused`] that names the location of the document:
///
/// - A `serde_json::Value` or a `JsonPlaintext` given to the call that
///   nests too deep, with [`TermError::JsonTooDeep`].
/// - A leaf at an ordered path that has no order, with
///   [`TermError::Normalize`]. An example is text with a code point that
///   Unicode does not assign.
/// - An ordered path that names an array position, with
///   [`TermError::JsonOrderingAtPosition`]. An absent value is refused for
///   it too.
///
/// No key is requested for a refused value, even on a keyset that is not
/// loaded yet.
///
/// # A document that nests too deep
///
/// A document nests at most 127 levels of arrays and objects. A deeper
/// document is refused before any key is requested. The error depends on
/// how the value gives the document:
///
/// | The value | The error | The location that the error names |
/// |---|---|---|
/// | A `serde_json::Value` or a `JsonPlaintext` given to the call | [`refusal::Error::IndexRefused`], with [`TermError::JsonTooDeep`]. It is read in place, so the sink does not walk it | None: the root of the call |
/// | A `JsonPlaintext` of more than 127 levels anywhere else: in a field of a record, an element of a sequence, or a struct or a map | [`refusal::Error::SourceFailed`], with [`Reason::SourceFailed`]. The `JsonPlaintext` refuses itself before the sink reads it | None, and no row |
/// | A `JsonPlaintext` of 127 levels or fewer inside a struct or a map, with more than 127 levels in all | [`refusal::Error::Source`], with [`Reason::Unframeable`] | The field, and the row of a sequence |
/// | A struct, a map, or a map of frames | [`refusal::Error::Source`], with [`Reason::Unframeable`]. The walk stops at the 128th level | The field, and the row of a sequence |
///
/// # A value that nests deep
///
/// The walk stops at the depth limit of a document. A value of one of
/// these kinds does not use up the stack in this declaration, however deep
/// it is:
///
/// - a `serde_json::Value` or a `JsonPlaintext` given to the call: it is
///   read in place, with a depth check that stops at the limit. Its wipe
///   has no recursion;
/// - a `JsonPlaintext` anywhere else: it is one scalar, with the same
///   depth check and wipe;
/// - a value of a type with a fixed depth, such as a struct that derives
///   `Encrypt` and does not contain itself;
/// - a frame, and a value from a language binding: each has a depth limit
///   of its own.
///
/// A value of a recursive type of your own is not one of them. An example
/// is a struct that has a `Vec` of itself. When the walk stops, the rest
/// of the value is wiped through its own walk. So is a whole value that is
/// refused before the walk. That wipe calls itself once for each level, so
/// a value deep enough uses up the stack.
///
/// Limit the depth of such a value before you encrypt it. The drop of the
/// value calls itself once for each level too.
///
/// # An absent value and a JSON `null`
///
/// An absent value is a `None`, or a null from a language binding. It
/// stores no document at the top of a call, at the root of a field, or at
/// the root of an element. The output has no `json` entry. No key is
/// requested.
///
/// A declaration that states a document that is not an `Option`, with
/// [`of`](JsonTree::of), takes no absent value. At the top of a call, a
/// `None` does not compile. In a field or an element, an absent value is
/// refused with [`Reason::FieldType`], before any key request.
///
/// The older code stores nothing for an absent value too. EQL stores a
/// database NULL. So an absent value is not sealed, unlike the null of a
/// `ciphertext()`.
///
/// Decryption reads a stored value as absent when it has no `json` entry
/// and every entry of it is a label. A stored value with no `json` entry
/// and any other entry is refused with [`Reason::NotJsonDocument`]. So the
/// output of a `ciphertext()` is refused, not read as absent.
///
/// A JSON `null` is a value of a document. A `serde_json::Value::Null`
/// given to the call is a document. So is a `JsonPlaintext` that contains
/// the JSON `null`. It is stored under `json` with a key of its own, as
/// every document is. A JSON `null` inside a document is sealed
/// with the document.
///
/// # Decryption
///
/// The declaration that encrypted a document decrypts the whole document.
/// It gives the JSON text of the document. So it decrypts into one of
/// these types:
///
/// | The type | What it is |
/// |---|---|
/// | `serde_json::Value` | The document, parsed from the text. It is not wiped when it is dropped |
/// | [`JsonPlaintext`] | The document, parsed from the text. It is wiped when it is dropped |
/// | `String` | The text |
///
/// The text is parsed by the rules of
/// [`parse_text`](crate::index::json::parse_text), with its depth limit.
/// No second copy of the text is made. The text is wiped.
///
/// An absent value decrypts into `None`. So a value that can be absent
/// decrypts into an `Option` of one of these types. A stored value with no
/// `json` entry decrypts into `None` only when every entry of it is a
/// label. [An absent value and a JSON `null`](#an-absent-value-and-a-json-null)
/// says when it is refused. Without the `Option`,
/// the decrypt fails with [`Error::OpenedType`]. A document that is the
/// JSON `null` decrypts into the JSON `null`, and into `Some` of it in an
/// `Option`. A struct does not decrypt from a document yet.
///
/// # What it takes
///
/// The JSON tree takes a path, a partition, and a bind, in that order, as a
/// ciphertext does. It needs a path before it can run. It can be a field of
/// a record, and the declaration of each element of a sequence. It takes
/// no index beside it:
///
/// ```compile_fail
/// use stack_encrypt::encrypt::{equality, json_tree, Declaration as _};
///
/// let profile = json_tree().index(equality());
/// ```
///
/// The older API has a function of its own with a similar name,
/// [`target::json_document`](crate::target::json_document). It is not this
/// declaration.
pub fn json_tree() -> JsonTree {
    JsonTree::new()
}

impl<T> PrivateTrait for JsonTree<T> {}

/// A JSON tree takes no value from the caller of its own.
impl<T> Declaration for JsonTree<T> {
    type GivenPartitions = ();
    type GivenBinds = ();
}

/// A JSON tree takes a path, as a ciphertext does.
impl<T> PathDeclaration for JsonTree<T> {}

/// The first segment of a path can be a label, or not.
impl<T, Segment> PathLabelling<Segment> for JsonTree<T> {}

/// A JSON tree takes a partition after its path.
impl<T, P> PartitionDeclaration for Path<JsonTree<T>, P> where P: IntoPath {}

/// A JSON tree takes a bind after its path. The bind is in the context of
/// the entries only.
impl<T, P> BindDeclaration for Path<JsonTree<T>, P> where P: IntoPath {}

/// What the walk of a JSON document stages: the document, wiped on drop,
/// or no document for a null at the root.
///
/// Only the sink of a JSON document makes one.
pub struct DocumentStaged(Option<Protected<PlainJson>>);

/// One node of a JSON document, with what is under it, wiped on drop.
///
/// Only the sink of a JSON document makes one.
#[doc(hidden)]
pub struct DocumentNode(Protected<PlainJson>);

impl DocumentNode {
    /// The node of `value`. The sink has just built `value`.
    fn new(value: Value) -> Self {
        Self(PlainJson::protect(value))
    }
}

/// What a sink of a JSON document does with the node that it builds.
///
/// The sink of the root stages the node. The sink of a child puts it into
/// its parent. Only this crate implements the trait.
#[doc(hidden)]
pub trait Put: Sized {
    /// What the sink returns.
    type Ok;

    /// The node `node`, put in its place.
    ///
    /// # Errors
    ///
    /// The refusal of the whole document, at the root.
    fn put(self, node: DocumentNode) -> Result<Self::Ok, WalkError>;

    /// A node for the text `text`.
    ///
    /// # Errors
    ///
    /// A refusal for `wrong_type` when the text has no node here.
    fn text(self, text: &str) -> Result<Self::Ok, WalkError>;

    /// A node for a null.
    ///
    /// # Errors
    ///
    /// The refusal of the options of the document, at the root.
    fn null(self) -> Result<Self::Ok, WalkError>;
}

/// The root of a document, under the options of its declaration.
///
/// Its null is no document at all. Text at the root is refused: a `String`
/// is not a document. Its text is not read as JSON text. A
/// [`JsonPlaintext`] gives the sink its JSON text with
/// [`json_text`](TakesScalar::json_text) instead.
///
/// The root refuses the whole document, once it is built, for each reason
/// that its terms would refuse it for ([`JsonOptions::check_document`]).
/// That refusal stops the walk. So the error names the location of the
/// document, and no key is requested for it. A null is refused for
/// options that the document cannot use, whatever the value.
///
/// A declaration of a document that is never absent refuses a null at the
/// root, with `wrong_type`. The root of a field of that declaration
/// refuses it too.
#[doc(hidden)]
pub struct Root<'o> {
    options: &'o JsonOptions,
    /// Whether the declaration takes an absent value.
    nullable: bool,
}

impl Put for Root<'_> {
    type Ok = DocumentStaged;

    fn put(self, DocumentNode(node): DocumentNode) -> Result<DocumentStaged, WalkError> {
        self.options
            .check_document(node.risky_ref().value())
            .map_err(TermError::into_walk_error)?;
        Ok(DocumentStaged(Some(node)))
    }

    fn text(self, _: &str) -> Result<DocumentStaged, WalkError> {
        Err(refused(Unencryptable::WrongType))
    }

    fn null(self) -> Result<DocumentStaged, WalkError> {
        self.options.check().map_err(TermError::into_walk_error)?;
        if !self.nullable {
            return Err(refused(Unencryptable::WrongType));
        }
        Ok(DocumentStaged(None))
    }
}

/// A child of an array or an object: an element, or a member under its key.
///
/// Text in it is a JSON string. A null in it is a JSON `null`.
#[doc(hidden)]
pub struct Slot<'p> {
    /// The array or the object that the child goes into.
    parent: &'p mut Container,
    /// The key of a member. `None` for an element.
    key: Option<Protected<String>>,
}

impl Put for Slot<'_> {
    type Ok = ();

    fn put(self, DocumentNode(node): DocumentNode) -> Result<(), WalkError> {
        let Container {
            node: DocumentNode(parent),
            open,
            ..
        } = self.parent;
        *open = false;
        // The map checked the key when it opened the entry.
        match self.key {
            Some(key) => insert_member(parent, key, node),
            None => push_element(parent, node),
        }
        Ok(())
    }

    fn text(self, text: &str) -> Result<(), WalkError> {
        self.put(DocumentNode::new(Value::String(text.to_owned())))
    }

    fn null(self) -> Result<(), WalkError> {
        self.put(DocumentNode::new(Value::Null))
    }
}

/// The sink of a JSON document: of its root, or of one node in it.
///
/// It builds the document from the walk of a value. A field is a member.
/// A sequence is an array. Each scalar is a JSON scalar. A `JsonPlaintext`
/// is the document that it contains, nested where it is. The document is
/// built inside a `Protected`, so a document that is refused part of the
/// way is wiped.
///
/// The sink takes every shape. So `checked()` returns the sink itself.
pub struct DocumentSink<P> {
    put: P,
    /// How many arrays and objects the node of this sink is under.
    depth: usize,
}

impl<'o> DocumentSink<Root<'o>> {
    /// The sink of the root of a document under `options`. The root takes a
    /// null when `nullable` is true.
    fn new(options: &'o JsonOptions, nullable: bool) -> Self {
        Self {
            put: Root { options, nullable },
            depth: 0,
        }
    }
}

/// The refusal of a value for `reason`. The location is added by each field
/// and each element on the way out, so the location in the document is not in
/// it: a key of a document is part of the value.
fn refused(reason: Unencryptable) -> WalkError {
    EncryptError::Shape(Refusal::new(reason, Location::new(Vec::new())))
}

/// The JSON number of an integer, or `None` outside the range of 64 bits.
fn integer(value: Int) -> Option<Number> {
    match value {
        Int::I8(value) => Some(value.into()),
        Int::I16(value) => Some(value.into()),
        Int::I32(value) => Some(value.into()),
        Int::I64(value) => Some(value.into()),
        Int::I128(value) => i64::try_from(value)
            .map(Number::from)
            .or_else(|_| u64::try_from(value).map(Number::from))
            .ok(),
        Int::U8(value) => Some(value.into()),
        Int::U16(value) => Some(value.into()),
        Int::U32(value) => Some(value.into()),
        Int::U64(value) => Some(value.into()),
        Int::U128(value) => u64::try_from(value).map(Number::from).ok(),
    }
}

/// The JSON number of a float, or `None` for a float that is not finite.
fn float(value: Float) -> Option<Number> {
    match value {
        Float::F32(value) => Number::from_f64(f64::from(value)),
        Float::F64(value) => Number::from_f64(value),
    }
}

impl<P: Put> Sink for DocumentSink<P> {
    type Ok = P::Ok;
    type Error = WalkError;
    type Checked = Self;

    fn checked(self) -> Self {
        self
    }
}

impl<P: Put> TakesScalar for DocumentSink<P> {
    fn scalar(self, ty: Option<Logical>, value: Physical<'_>) -> Result<P::Ok, WalkError> {
        match ty {
            None => {}
            // JSON has no `undefined`.
            Some(Logical::Undefined) => return Err(refused(Unencryptable::Undefined)),
            // A logical type, such as a date, has no kind in JSON.
            Some(_) => return Err(refused(Unencryptable::WrongType)),
        }
        let wrong_type = || refused(Unencryptable::WrongType);
        let node = match value {
            Physical::Null => return self.put.null(),
            Physical::Text(text) => return self.put.text(text),
            Physical::Bool(value) => Value::Bool(value),
            Physical::Int(value) => Value::Number(integer(value).ok_or_else(wrong_type)?),
            Physical::Float(value) => Value::Number(float(value).ok_or_else(wrong_type)?),
            Physical::Bytes(_) => return Err(wrong_type()),
        };
        self.put.put(DocumentNode::new(node))
    }

    /// The JSON text of a [`JsonPlaintext`]: parsed into the document that
    /// it contains, and put where the sink is. The source checked the text,
    /// and wipes it.
    ///
    /// The document is refused with [`Unencryptable::TooDeep`] when it
    /// nests deeper here than a document can.
    fn json_text(self, text: &str) -> Result<P::Ok, WalkError> {
        let node = PlainJson::parse(text.as_bytes())
            .map(Protected::new)
            .ok_or_else(|| refused(Unencryptable::WrongType))?;
        // A sink is at most `MAX_DEPTH` deep: only a container above that
        // depth hands out a child.
        if !nests_within(node.risky_ref().value(), MAX_DEPTH - self.depth) {
            return Err(refused(Unencryptable::TooDeep));
        }
        self.put.put(DocumentNode(node))
    }
}

impl<P: Put> TakesNull for DocumentSink<P> {
    fn null(self) -> Result<P::Ok, WalkError> {
        self.put.null()
    }

    fn typed_null(self, _: FixedType) -> Result<P::Ok, WalkError> {
        self.put.null()
    }
}

/// The most elements that an array reserves room for when it starts. The
/// length that a walk gives comes from the value, so it is not trusted for
/// an allocation. A longer array grows as its elements arrive.
const RESERVED_ELEMENTS: usize = 1024;

impl<P: Put> DocumentSink<P> {
    /// The sink of an empty container, in the place of this sink. `empty`
    /// makes the container, after the depth is checked.
    ///
    /// # Errors
    ///
    /// [`Unencryptable::TooDeep`] when the container would be the 128th
    /// nested one: a document nests at most [`MAX_DEPTH`] levels. So the
    /// walk of a value of any depth stops here, before the container is
    /// allocated. The source can still use up the stack after this. A value
    /// of a recursive type wipes the rest of itself through its own walk,
    /// one call for each level.
    fn container(self, empty: impl FnOnce() -> Value) -> Result<ContainerSink<P>, WalkError> {
        if self.depth >= MAX_DEPTH {
            return Err(refused(Unencryptable::TooDeep));
        }
        Ok(ContainerSink {
            container: Container {
                node: DocumentNode::new(empty()),
                depth: self.depth,
                open: false,
            },
            put: self.put,
        })
    }
}

impl<P: Put> TakesSeq for DocumentSink<P> {
    type Seq = ContainerSink<P>;

    /// The array reserves room for at most [`RESERVED_ELEMENTS`] elements,
    /// whatever `len` says.
    fn seq(self, len: Option<usize>) -> Result<ContainerSink<P>, WalkError> {
        let reserved = len.unwrap_or(0).min(RESERVED_ELEMENTS);
        self.container(|| Value::Array(Vec::with_capacity(reserved)))
    }
}

impl<P: Put> TakesMap for DocumentSink<P> {
    type Map = ContainerSink<P>;

    /// The object reserves no room: the length is not used.
    fn map(self, _: Option<usize>) -> Result<ContainerSink<P>, WalkError> {
        self.container(|| Value::Object(Map::new()))
    }
}

/// A JSON document has no value in the clear: every node is sealed.
impl<P: Put> TakesPassthrough for DocumentSink<P> {
    type Passthrough = Self;

    fn passthrough(self) -> Result<Self, WalkError> {
        Err(refused(Unencryptable::WrongType))
    }
}

/// An array or an object of a JSON document, while its children are put
/// into it.
struct Container {
    /// The array or the object, inside a `Protected`.
    node: DocumentNode,
    /// How many arrays and objects the container is under.
    depth: usize,
    /// A child was handed a sink that has put no node yet.
    open: bool,
}

impl Container {
    /// The sink of the next child, under `key` for a member.
    ///
    /// # Errors
    ///
    /// [`Unencryptable::DroppedChild`] when the child before it put no
    /// node: its sink was dropped.
    fn child(
        &mut self,
        key: Option<Protected<String>>,
    ) -> Result<DocumentSink<Slot<'_>>, WalkError> {
        self.settled()?;
        self.open = true;
        Ok(DocumentSink {
            depth: self.depth + 1,
            put: Slot { parent: self, key },
        })
    }

    /// # Errors
    ///
    /// [`Unencryptable::DroppedChild`] when a child was handed a sink and
    /// put no node. An object would lose the member. An array would put
    /// each later element one place too early.
    fn settled(&self) -> Result<(), WalkError> {
        if self.open {
            return Err(refused(Unencryptable::DroppedChild));
        }
        Ok(())
    }
}

/// The sink of an array or an object of a JSON document.
///
/// It keeps the container inside a `Protected`, and gives each child a
/// sink that puts the child into it. When the container ends, it is put in
/// its own location. Each child must put a node before the next child, and
/// before the end.
pub struct ContainerSink<P> {
    container: Container,
    put: P,
}

impl<P: Put> SeqSink for ContainerSink<P> {
    type Ok = P::Ok;
    type Error = WalkError;
    type Element<'s>
        = DocumentSink<Slot<'s>>
    where
        Self: 's;

    fn element(&mut self) -> Result<DocumentSink<Slot<'_>>, WalkError> {
        self.container.child(None)
    }

    fn end(self) -> Result<P::Ok, WalkError> {
        self.container.settled()?;
        self.put.put(self.container.node)
    }
}

impl<P: Put> MapSink for ContainerSink<P> {
    type Ok = P::Ok;
    type Error = WalkError;
    type Entry<'s>
        = DocumentSink<Slot<'s>>
    where
        Self: 's;

    fn entry(&mut self, key: &str) -> Result<DocumentSink<Slot<'_>>, WalkError> {
        self.container.settled()?;
        let repeated = matches!(
            self.container.node.0.risky_ref().value(),
            Value::Object(members) if members.contains_key(key)
        );
        if repeated {
            return Err(refused(Unencryptable::DuplicateKey));
        }
        self.container.child(Some(Protected::new(key.to_owned())))
    }

    fn end(self) -> Result<P::Ok, WalkError> {
        self.container.settled()?;
        self.put.put(self.container.node)
    }
}

/// The parameter of [`PrivateTrait`] for a [`DocumentValue`].
#[doc(hidden)]
pub struct AsDocumentValue;

/// The parameter of [`PrivateTrait`] for a [`DocumentText`].
#[doc(hidden)]
pub struct AsDocumentText;

/// The value of a JSON document at the top of a call. It is a
/// `serde_json::Value`, a [`JsonPlaintext`], a struct or a map inside
/// [`AsJson`], or an `Option` of one of them.
///
/// The text of the trait is the compiler's message for a value of another
/// type. Only this crate implements this trait: its supertrait
/// `PrivateTrait` is sealed.
#[doc(hidden)]
#[diagnostic::on_unimplemented(
    message = "a JSON tree encrypts a `serde_json::Value`, a `JsonPlaintext`, or a value inside `AsJson`, not a `{Self}`",
    label = "this declaration seals a JSON document",
    note = "give a `serde_json::Value`, or a `JsonPlaintext`: each is read in place",
    note = "wrap a struct that derives `Encrypt`, or a map, in `AsJson`: `AsJson(value)`. It is walked into the document",
    note = "an `Option` of one of these is taken too. `None` stores no document"
)]
pub trait DocumentValue: PrivateTrait<AsDocumentValue> {
    /// Whether the value can be absent: [`MaybeNull`] for an `Option`, and
    /// [`NeverNull`] otherwise.
    type Null: Nullness;

    /// The document, staged by the sink of `root`.
    ///
    /// # Errors
    ///
    /// The refusal of the walk of a struct or a map, or of the document
    /// ([`Root`]).
    fn into_staged(self, root: Root<'_>) -> Result<DocumentStaged, WalkError>;

    /// Wipe the value, for a call that is refused before the value is
    /// staged.
    fn discard(self);
}

impl PrivateTrait<AsDocumentValue> for Value {}

/// A document moves in, and is read in place. It is not written to JSON
/// text. It is wiped when the staged document is dropped.
impl DocumentValue for Value {
    type Null = NeverNull;

    fn into_staged(self, root: Root<'_>) -> Result<DocumentStaged, WalkError> {
        root.put(DocumentNode::new(self))
    }

    fn discard(self) {
        drop(DocumentNode::new(self));
    }
}

impl PrivateTrait<AsDocumentValue> for JsonPlaintext {}

/// A parsed document moves in, and is read in place, as a
/// `serde_json::Value` is.
impl DocumentValue for JsonPlaintext {
    type Null = NeverNull;

    fn into_staged(self, root: Root<'_>) -> Result<DocumentStaged, WalkError> {
        self.into_value().into_staged(root)
    }

    fn discard(self) {
        discard_one(self);
    }
}

impl<M: EncryptMap> PrivateTrait<AsDocumentValue> for AsJson<M> {}

/// A struct or a map is walked into the document.
impl<M: EncryptMap> DocumentValue for AsJson<M> {
    type Null = NeverNull;

    fn into_staged(self, root: Root<'_>) -> Result<DocumentStaged, WalkError> {
        self.0.visit_map(DocumentSink {
            put: root,
            depth: 0,
        })
    }

    fn discard(self) {
        discard_one(self.0);
    }
}

impl<T: DocumentValue> PrivateTrait<AsDocumentValue> for Option<T> {}

/// `Some` is the value inside. `None` is an absent value: it stages no
/// document, as a null at the root of a field does.
impl<T: DocumentValue> DocumentValue for Option<T> {
    type Null = MaybeNull;

    fn into_staged(self, root: Root<'_>) -> Result<DocumentStaged, WalkError> {
        match self {
            Some(value) => value.into_staged(root),
            None => root.null(),
        }
    }

    fn discard(self) {
        if let Some(value) = self {
            value.discard();
        }
    }
}

/// A JSON tree that states no document takes a [`DocumentValue`].
impl<V: DocumentValue> Encrypts<V> for JsonTree {
    fn stage(&self, value: V) -> Result<DocumentStaged, StageError> {
        self.stage_document(value)
    }
}

/// A JSON tree of the document `T` takes a `T`.
impl<T: DocumentValue> Encrypts<T> for JsonTree<T> {
    fn stage(&self, value: T) -> Result<DocumentStaged, StageError> {
        self.stage_document(value)
    }
}

/// A JSON tree of a document that can be absent takes the document too,
/// as a ciphertext of an `Option` takes a value.
impl<T: DocumentValue> Encrypts<T> for JsonTree<Option<T>> {
    fn stage(&self, value: T) -> Result<DocumentStaged, StageError> {
        self.stage_document(value)
    }
}

impl<T> JsonTree<T> {
    /// The staged document of `value`.
    ///
    /// Options that the document cannot use are refused first, before the
    /// walk. The value is then not walked into the sink of the document.
    /// It is wiped instead, as a walk wipes it.
    ///
    /// The root of the document refuses the options too. That is the
    /// refusal of a document in a record: the stage of the record walks
    /// the value into the sink of the document.
    fn stage_document<V: DocumentValue>(&self, value: V) -> Result<DocumentStaged, StageError> {
        match self.options().check() {
            Err(refused) => {
                value.discard();
                Err(StageError::of_declaration(refusal::Error::IndexRefused {
                    location: Location::default(),
                    row: None,
                    cause: refused,
                }))
            }
            Ok(()) => value.into_staged(self.root()).map_err(StageError::of),
        }
    }

    /// The root of a document of this declaration.
    fn root(&self) -> Root<'_> {
        Root {
            options: self.options(),
            nullable: self.nullable(),
        }
    }

    /// The stored document of `document`. Its terms are derived under
    /// `term`. Its entries are sealed under `stored`. A null has no
    /// document, so it requests no key.
    fn seal_document<'a, K>(
        &self,
        document: Option<Protected<PlainJson>>,
        cipher: &'a KeysetCipher<'_, K>,
        term: ContextPiece<'static>,
        stored: ContextPiece<'static>,
    ) -> Pending<'a, Option<JsonDocument>, K>
    where
        K: 'static,
    {
        let Some(document) = document else {
            return Pending::ready(cipher, Ok(None));
        };
        let contexts = NonEmpty::new(term.clone())
            .and_then(|term| NonEmpty::new(stored.clone()).map(|stored| (term, stored)));
        let (term_context, stored_context) = match contexts {
            Ok(contexts) => contexts,
            Err(error) => return Pending::failed(cipher, Error::Other(Box::new(error))),
        };
        seal_pending(
            document,
            self.options(),
            cipher,
            term_context,
            stored_context,
        )
        .under_context(term, stored)
        .map(Some)
    }
}

impl<T> EncryptFold for JsonTree<T> {
    type StagedPlaintext = DocumentStaged;
    type Sink<'s>
        = DocumentSink<Root<'s>>
    where
        T: 's;

    fn sink(&self) -> DocumentSink<Root<'_>> {
        DocumentSink::new(self.options(), self.nullable())
    }

    /// The document under the key `json`, then a node for each label. A
    /// null has no document, so it has no `json` node and requests no key.
    fn fold_encrypt<'a, K>(
        self,
        staged: DocumentStaged,
        cipher: &'a KeysetCipher<'_, K>,
        outer: OuterContext,
    ) -> Pending<'a, StackCipherText, K>
    where
        K: 'static,
    {
        let DocumentStaged(document) = staged;
        // The context is checked first, so a declaration is refused for its
        // context whatever its value.
        let under = match Under::new(&outer) {
            Ok(under) => under,
            Err(error) => return Pending::failed(cipher, error),
        };
        let Under {
            term,
            stored,
            labels,
        } = under;
        self.seal_document(document, cipher, term, stored)
            .try_map(move |document| {
                let node = match document {
                    Some(document) => {
                        outputs::term(IndexSpec::JSON_OUTPUT_KEY, stored_bytes(&document)?)
                    }
                    None => outputs::nothing(),
                };
                Ok(outputs::with_labels(node, labels))
            })
    }
}

/// The JSON text of a stored document: what the `json` node contains.
///
/// # Errors
///
/// An internal error when the document cannot be written. A stored
/// document has no plaintext. It is always written.
fn stored_bytes(document: &JsonDocument) -> Result<Vec<u8>, Error> {
    serde_json::to_vec(document).map_err(|_| refusal::Error::Internal.into())
}

/// The stored document of the bytes of a `json` node.
///
/// # Errors
///
/// `not_json_document` when the bytes are not the JSON text of a stored
/// document.
fn stored_document(bytes: &[u8]) -> Result<JsonDocument, Error> {
    serde_json::from_slice(bytes)
        .map_err(|_| refusal::Error::bad_record(Reason::NotJsonDocument).into())
}

/// The contexts of a JSON document, from the outer context.
///
/// Sealing and opening both read them here. So the two use the same
/// contexts.
struct Under {
    /// The context of the selectors, the tags, and the order terms: the
    /// paths and the partitions.
    term: ContextPiece<'static>,
    /// The context of the data key and the entries: the paths, the
    /// partitions, and the bind.
    stored: ContextPiece<'static>,
    /// The node of each label of the context, with its key.
    labels: Vec<(&'static str, PassthroughFrame)>,
}

impl Under {
    /// # Errors
    ///
    /// - The refusal of [`OuterContext::check`].
    /// - An `EmptyError` when the context has no component. A declaration
    ///   that can run has a component in it.
    /// - `label_kind` when the value of a label has no frame.
    fn new(outer: &OuterContext) -> Result<Self, Error> {
        let term = outer.checked_term()?;
        // The context of a ciphertext has the components of the context of
        // a term, and the bind. So it has a component here.
        let stored = outer
            .ciphertext()
            .ok_or_else(|| Error::Other(Box::new(EmptyError)))?;
        let labels = outer.label_frames()?;
        Ok(Self {
            term,
            stored,
            labels,
        })
    }
}

/// The type that a JSON tree decrypts into: a type built from the JSON
/// text of the document, or an `Option` of one.
///
/// The text of the trait is the compiler's message for another type. Only
/// this crate implements this trait: its supertrait `PrivateTrait` is
/// sealed.
#[doc(hidden)]
#[diagnostic::on_unimplemented(
    message = "a JSON tree decrypts into a `serde_json::Value`, a `JsonPlaintext`, or a `String`, not a `{Self}`",
    label = "this declaration opens a JSON document",
    note = "the declaration gives the JSON text of the document: a `serde_json::Value` and a `JsonPlaintext` parse it, and a `String` is the text",
    note = "a `JsonPlaintext` is wiped when it is dropped. A `serde_json::Value` is not",
    note = "an absent value decrypts into `None`: use an `Option` of one of these types"
)]
pub trait DocumentText: PrivateTrait<AsDocumentText> + Sized {
    /// How the opened text becomes this type.
    #[doc(hidden)]
    type Opened: OpenedInto<Self> + 'static;

    /// Whether the type takes an absent document: [`MaybeNull`] for an
    /// `Option`, and [`NeverNull`] otherwise.
    #[doc(hidden)]
    type Null: Nullness;
}

impl PrivateTrait<AsDocumentText> for Value {}

impl PrivateTrait<AsDocumentText> for JsonPlaintext {}

impl PrivateTrait<AsDocumentText> for String {}

impl PrivateTrait<AsDocumentText> for Option<Value> {}

impl PrivateTrait<AsDocumentText> for Option<JsonPlaintext> {}

impl PrivateTrait<AsDocumentText> for Option<String> {}

impl DocumentText for Value {
    type Opened = ParseOpened;
    type Null = NeverNull;
}

impl DocumentText for JsonPlaintext {
    type Opened = WalkOpened;
    type Null = NeverNull;
}

impl DocumentText for String {
    type Opened = WalkOpened;
    type Null = NeverNull;
}

impl DocumentText for Option<Value> {
    type Opened = ParseOpened;
    type Null = MaybeNull;
}

impl DocumentText for Option<JsonPlaintext> {
    type Opened = WalkOpened;
    type Null = MaybeNull;
}

impl DocumentText for Option<String> {
    type Opened = WalkOpened;
    type Null = MaybeNull;
}

/// The opened text, parsed into a `serde_json::Value`.
///
/// The text is parsed as a [`JsonPlaintext`] parses it, in place. The
/// document is then moved out of the `JsonPlaintext`, with no copy.
#[doc(hidden)]
pub struct ParseOpened;

impl OpenedInto<Value> for ParseOpened {
    fn read(opened: Node<Plaintext>) -> Result<Value, Error> {
        walk_opened::<JsonPlaintext>(opened).map(JsonPlaintext::into_value)
    }

    fn wipe(value: &mut Value) {
        wipe_value(value);
    }
}

impl OpenedInto<Option<Value>> for ParseOpened {
    fn read(opened: Node<Plaintext>) -> Result<Option<Value>, Error> {
        walk_opened::<Option<JsonPlaintext>>(opened)
            .map(|document| document.map(JsonPlaintext::into_value))
    }

    fn wipe(value: &mut Option<Value>) {
        if let Some(value) = value {
            wipe_value(value);
        }
    }
}

/// A JSON tree that states no document decrypts into a [`DocumentText`].
impl<X: DocumentText> Decrypts<X> for JsonTree {
    type Opened = X::Opened;
}

/// A document that `json_tree().of::<T>()` states: a document, or one
/// `Option` of one. Only this crate implements this trait.
#[doc(hidden)]
#[diagnostic::on_unimplemented(
    message = "a JSON tree does not state the document `{Self}`",
    label = "neither a document nor one `Option` of one",
    note = "`of` takes a `serde_json::Value`, a `JsonPlaintext`, a value inside `AsJson`, or one `Option` of one",
    note = "wrap a struct that derives `Encrypt`, or a map, in `AsJson`: `of::<AsJson<T>>()`",
    note = "a document is present or absent: state it with at most one `Option`"
)]
pub trait StatedDocument: DocumentValue {}

/// A JSON tree of a stated document decrypts into a [`DocumentText`] that
/// takes its nullness. A document that can be absent opens only into an
/// `Option`. A document that is never absent opens into an `Option` too.
///
/// There is one impl for each document type, and none for any `T`. An impl
/// for any `T` would match `JsonTree` with no stated document too. The
/// compiler would then not name the bound that a type fails, such as
/// `DocumentText`.
///
/// The macro writes the impl of [`StatedDocument`] for each document type
/// too, so the types that `of` takes are the types that decrypt.
macro_rules! decrypts_a_stated_document {
    ($($document:ty $(where $m:ident: $bound:path)?),+ $(,)?) => {$(
        impl<$($m: $bound)?> StatedDocument for $document {}

        impl<$($m,)? X> Decrypts<X> for JsonTree<$document>
        where
            $($m: $bound,)?
            X: DocumentText,
            X::Null: TakesNullness<<$document as DocumentValue>::Null>,
        {
            type Opened = X::Opened;
        }
    )+};
}

decrypts_a_stated_document!(
    Value,
    JsonPlaintext,
    AsJson<M> where M: EncryptMap,
    Option<Value>,
    Option<JsonPlaintext>,
    Option<AsJson<M>> where M: EncryptMap,
);

impl<T> DecryptFold for JsonTree<T> {
    type DecryptPartitions = ();
    type DecryptBinds = ();

    /// The document under the key `json`, opened as the older code opens
    /// it. The opened document is given as one scalar: its JSON text. A
    /// stored value with no `json` node is a null when every node of it is
    /// a label. A stored value with no `json` node and any other node is
    /// refused.
    fn fold_decrypt<'a, K>(
        self,
        encrypted: StackCipherText,
        cipher: CipherRef<'a, K>,
        outer: OuterContext,
    ) -> Pending<'a, Node<Plaintext>, K>
    where
        K: 'a,
    {
        let opening = outputs::split_term(encrypted, IndexSpec::JSON_OUTPUT_KEY).and_then(
            |(node, labels)| {
                let outer = outer.with_labels_read(labels);
                Under::new(&outer).map(|under| (node, under))
            },
        );
        match opening {
            Ok((bytes, under)) => match bytes.as_deref().map(stored_document).transpose() {
                Ok(document) => open_leaf(document, cipher, under),
                Err(error) => Pending::failed(cipher, error),
            },
            Err(error) => Pending::failed(cipher, error),
        }
    }
}

/// The leaf of `document`, opened under `under`: its JSON text. An absent
/// document is a null, and requests no key.
fn open_leaf<'a, K>(
    document: Option<JsonDocument>,
    cipher: CipherRef<'a, K>,
    under: Under,
) -> Pending<'a, Node<Plaintext>, K>
where
    K: 'a,
{
    let Some(document) = document else {
        return Pending::ready(cipher, null_leaf());
    };
    let Under { term, stored, .. } = under;
    open_document_under(document, cipher, term.clone(), stored.clone())
        .under_context(term, stored)
        .try_map(text_leaf)
}

/// The typed output of a JSON document: the stored tree as the one term,
/// with no ciphertext of its own. A document that can be absent has an
/// `Option` of the tree. Only a declaration that states its document has a
/// typed output.
#[diagnostic::do_not_recommend]
impl<T, PATH, LABELS> DeclaredOutput<PATH, LABELS> for JsonTree<T>
where
    T: DocumentValue,
{
    type Output = EncryptedTerms<HList![<T::Null as Nullness>::Item<JsonDocument>], LABELS>;
}

/// A JSON document seals under the same contexts as on the tree route.
/// Each adapter has taken its given value, so the lists of the given values
/// are empty.
#[diagnostic::do_not_recommend]
impl<T, PATH, LABELS> EncryptOutputFold<PATH, LABELS, ((), ())> for JsonTree<T>
where
    T: DocumentValue,
    PATH: IntoStoredPath,
    LABELS: MaybeSend,
{
    fn fold_encrypt_output<'a, K>(
        self,
        staged: DocumentStaged,
        cipher: &'a KeysetCipher<'_, K>,
        enclosing: EnclosingContext<PATH, LABELS, ((), ())>,
    ) -> Pending<'a, Self::Output, K>
    where
        K: 'static,
        Self::Output: MaybeSend + 'a,
    {
        let EnclosingContext {
            context,
            path,
            labels,
            ..
        } = enclosing;
        let DocumentStaged(document) = staged;
        // The context is checked first, as on the tree route.
        let Under { term, stored, .. } = match Under::new(&context) {
            Ok(under) => under,
            Err(error) => return Pending::failed(cipher, error),
        };
        let path = path.into_stored_path();
        self.seal_document(document, cipher, term, stored)
            .try_map(move |document| {
                // The root of the sink took a null only when `T` can be
                // absent. A null for a `T` that cannot is a fault of the
                // engine.
                let item = <T::Null as Nullness>::item(document)
                    .ok_or_else(|| Error::from(refusal::Error::Internal))?;
                Ok(EncryptedTerms::from_parts(
                    NoCiphertext,
                    path,
                    list![item],
                    labels,
                ))
            })
    }
}

/// A JSON document reads its labels from the types of the output, with
/// the checks that the tree route makes on the stored copies.
#[diagnostic::do_not_recommend]
impl<T, PATH, LABELS> DecryptOutputFold<PATH, LABELS> for JsonTree<T>
where
    T: DocumentValue,
    LABELS: LabelContexts,
{
    type Expected = HNil;

    fn fold_decrypt_output<'a, K>(
        self,
        stored: Self::Output,
        cipher: CipherRef<'a, K>,
        outer: OuterContext,
    ) -> Pending<'a, Node<Plaintext>, K>
    where
        K: 'a,
    {
        let (NoCiphertext, path, HCons(item, HNil), labels) = stored.into_parts();
        let outer = outer.with_typed_labels_read(path, labels.into_contexts());
        match Under::new(&outer) {
            Ok(under) => open_leaf(<T::Null as Nullness>::term(item), cipher, under),
            Err(error) => Pending::failed(cipher, error),
        }
    }
}

/// The leaf of the JSON text of `document`: what a decrypt reads, as one
/// text scalar. The text is wiped when the leaf is written. The document is
/// wiped when it is dropped.
fn text_leaf(document: JsonPlaintext) -> Result<Node<Plaintext>, Error> {
    let text =
        to_wiped_text(document.value()).map_err(|_| Error::from(refusal::Error::Internal))?;
    let text = std::str::from_utf8(&text).map_err(|_| Error::from(refusal::Error::Internal))?;
    EncryptSink::<Unspecified>::new()
        .scalar(None, Physical::Text(text))
        .map_err(|_| refusal::Error::Internal.into())
}

/// The leaf of a null: what a decrypt reads for a stored null.
fn null_leaf() -> Result<Node<Plaintext>, Error> {
    EncryptSink::<Unspecified>::new()
        .null()
        .map_err(|_| refusal::Error::Internal.into())
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use recipher_aead::plaintext::{AnySink, Logical, TimeUnit};
    use serde_json::json;

    use super::*;
    use crate::{Encrypt, EncryptNull};

    /// What the sink of the root builds from a value: the document, or
    /// nothing for a null.
    type Built = Result<Option<Value>, WalkError>;

    /// The default options of a document, for the sinks of the tests.
    static OPTIONS: std::sync::LazyLock<JsonOptions> =
        std::sync::LazyLock::new(JsonOptions::default);

    /// The sink of the root of a document under the default options. The
    /// root takes a null, as the root of a declaration with no stated
    /// document.
    fn root() -> DocumentSink<Root<'static>> {
        DocumentSink::new(&OPTIONS, true)
    }

    /// The document that the sink of the root builds from `value`.
    fn built(value: impl Encrypt) -> Built {
        value.visit(root()).map(staged)
    }

    /// The document in `staged`, unwrapped for the test to compare.
    fn staged(DocumentStaged(document): DocumentStaged) -> Option<Value> {
        document.map(|document| document.risky_unwrap().into_value())
    }

    /// The reason of a refusal of the walk. `None` for a document, and for
    /// an error that is not a refusal.
    fn reason<T>(result: Result<T, WalkError>) -> Option<Unencryptable> {
        match result {
            Err(EncryptError::Shape(refusal)) => Some(refusal.reason()),
            _ => None,
        }
    }

    /// The sink of an object at the root. Each test gives its children to
    /// it.
    fn object() -> ContainerSink<Root<'static>> {
        root().map(Some(1)).expect("the root should take an object")
    }

    /// The sink of an array at the root.
    fn array() -> ContainerSink<Root<'static>> {
        root().seq(Some(1)).expect("the root should take an array")
    }

    /// The reason that the member `v` of an object refuses `give` for.
    fn refused_member(
        give: impl FnOnce(DocumentSink<Slot<'_>>) -> Result<(), WalkError>,
    ) -> Option<Unencryptable> {
        let mut document = object();
        reason(document.entry("v").and_then(give))
    }

    /// The document `{"v": value}`.
    fn member(value: impl Encrypt) -> Built {
        built(BTreeMap::from([("v", value)]))
    }

    /// The array nested `levels` deep: `[[..[1]..]]`, or `1` for no level.
    fn nested_value(levels: usize) -> Value {
        (0..levels).fold(json!(1), |inner, _| Value::Array(vec![inner]))
    }

    /// Objects nested `levels` deep, built by a walk that recurses once for
    /// each level: `{"a": {"a": .. 1 ..}}`. Its depth is known only when
    /// the code runs, as for a type that contains itself.
    struct Nested(usize);

    impl Encrypt for Nested {
        fn visit<S: AnySink>(self, sink: S) -> Result<S::Ok, S::Error> {
            match self.0 {
                0 => sink.scalar(None, Physical::Int(Int::U8(1))),
                _ => self.visit_map(sink),
            }
        }
    }

    impl EncryptNull for Nested {}

    impl EncryptMap for Nested {
        fn visit_map<S: TakesMap>(self, sink: S) -> Result<S::Ok, S::Error> {
            let mut map = sink.map(Some(1))?;
            Nested(self.0.saturating_sub(1)).visit(map.entry("a")?)?;
            map.end()
        }
    }

    mod given_a_scalar_at_the_root {
        use super::*;

        #[test]
        fn refuses_text_even_when_it_is_json_text() {
            for text in [r#"{"a": [1, "b"]}"#, "123", "not JSON"] {
                assert_eq!(
                    reason(root().scalar(None, Physical::Text(text))),
                    Some(Unencryptable::WrongType),
                    "text at the root should be refused, not read as JSON text: {text}"
                );
            }
        }

        #[test]
        fn stages_no_document_for_a_null() {
            assert_eq!(
                (built(None::<String>).ok(), built(None::<u32>).ok()),
                (Some(None), Some(None)),
                "a null or a typed null at the root should stage no document"
            );
        }

        #[test]
        fn takes_a_number_and_a_bool_as_the_document() {
            assert_eq!(
                (built(7u16).ok(), built(true).ok()),
                (Some(Some(json!(7))), Some(Some(json!(true)))),
                "a number or a bool at the root should be the document"
            );
        }
    }

    mod given_the_json_text_of_a_parsed_document {
        use super::*;

        #[test]
        fn parses_the_text_into_the_document_at_the_root() {
            assert_eq!(
                root().json_text(r#"{"a": [1, "b"]}"#).map(staged).ok(),
                Some(Some(json!({"a": [1, "b"]}))),
                "the JSON text should be the document"
            );
        }

        #[test]
        fn refuses_text_that_is_not_json_text() {
            assert_eq!(
                reason(root().json_text("not JSON")),
                Some(Unencryptable::WrongType),
                "text that is not JSON text should be refused"
            );
        }

        #[test]
        fn nests_the_document_where_it_is() {
            let inner = || JsonPlaintext::from(json!({"a": 1}));

            assert_eq!(
                (
                    member(inner()).ok(),
                    built(BTreeMap::from([("v", vec![inner(), inner()])])).ok(),
                    built(BTreeMap::from([("v", Some(inner()))])).ok(),
                ),
                (
                    Some(Some(json!({"v": {"a": 1}}))),
                    Some(Some(json!({"v": [{"a": 1}, {"a": 1}]}))),
                    Some(Some(json!({"v": {"a": 1}}))),
                ),
                "a parsed document should be nested as the document, not as a string"
            );
        }

        #[test]
        fn nests_a_document_that_is_text_as_a_string() {
            assert_eq!(
                member(JsonPlaintext::from(json!("123"))).ok(),
                Some(Some(json!({"v": "123"}))),
                "a parsed document that is a string should stay a string"
            );
        }

        #[test]
        fn refuses_a_document_that_nests_too_deep_where_it_is() {
            let at_the_limit = member(JsonPlaintext::from(nested_value(MAX_DEPTH - 1)));
            let past_it = member(JsonPlaintext::from(nested_value(MAX_DEPTH)));

            assert_eq!(
                (at_the_limit.is_ok(), reason(past_it)),
                (true, Some(Unencryptable::TooDeep)),
                "a document under one level should nest at most one level less"
            );
        }
    }

    mod given_a_scalar_in_a_document {
        use super::*;

        #[test]
        fn writes_text_as_a_string() {
            assert_eq!(
                (member("{}").ok(), member("123").ok()),
                (
                    Some(Some(json!({"v": "{}"}))),
                    Some(Some(json!({"v": "123"})))
                ),
                "text inside a document should be a JSON string, not JSON text"
            );
        }

        #[test]
        fn writes_a_null_as_null() {
            assert_eq!(
                member(None::<u32>).ok(),
                Some(Some(json!({"v": null}))),
                "a null inside a document should be a JSON null"
            );
        }

        #[test]
        fn writes_each_integer_in_the_range_of_64_bits() {
            assert_eq!(
                (
                    member(i64::MIN).ok(),
                    member(u64::MAX).ok(),
                    member(i128::from(i64::MIN)).ok(),
                    member(u128::from(u64::MAX)).ok(),
                    member(-1i128).ok(),
                ),
                (
                    Some(Some(json!({"v": i64::MIN}))),
                    Some(Some(json!({"v": u64::MAX}))),
                    Some(Some(json!({"v": i64::MIN}))),
                    Some(Some(json!({"v": u64::MAX}))),
                    Some(Some(json!({"v": -1}))),
                ),
                "an integer in the range of 64 bits should be a JSON number"
            );
        }

        #[test]
        fn refuses_an_integer_outside_the_range_of_64_bits() {
            assert_eq!(
                (
                    reason(member(i128::from(i64::MIN) - 1)),
                    reason(member(u128::from(u64::MAX) + 1))
                ),
                (
                    Some(Unencryptable::WrongType),
                    Some(Unencryptable::WrongType)
                ),
                "an integer outside the range of 64 bits should be refused"
            );
        }

        #[test]
        fn writes_a_finite_float() {
            assert_eq!(
                (member(2.5f64).ok(), member(0.5f32).ok()),
                (Some(Some(json!({"v": 2.5}))), Some(Some(json!({"v": 0.5})))),
                "a finite float should be a JSON number"
            );
        }

        #[test]
        fn refuses_a_float_that_is_not_finite() {
            assert_eq!(
                (
                    reason(member(f64::NAN)),
                    reason(member(f64::INFINITY)),
                    reason(member(f32::NEG_INFINITY))
                ),
                (
                    Some(Unencryptable::WrongType),
                    Some(Unencryptable::WrongType),
                    Some(Unencryptable::WrongType)
                ),
                "a float that is not finite should be refused"
            );
        }

        #[test]
        fn refuses_bytes() {
            assert_eq!(
                refused_member(|entry| entry.scalar(None, Physical::Bytes(b"\x00"))),
                Some(Unencryptable::WrongType),
                "bytes should be refused: JSON has no bytes"
            );
        }

        #[test]
        fn refuses_a_scalar_with_a_logical_type() {
            for ty in [
                Logical::Date,
                Logical::Timestamp(TimeUnit::Micros),
                Logical::Uuid,
            ] {
                assert_eq!(
                    refused_member(|entry| entry.scalar(Some(ty), Physical::Int(Int::I32(0)))),
                    Some(Unencryptable::WrongType),
                    "a scalar of the logical type {ty:?} should be refused"
                );
            }
        }

        #[test]
        fn refuses_undefined_as_undefined() {
            assert_eq!(
                refused_member(|entry| entry.scalar(Some(Logical::Undefined), Physical::Null)),
                Some(Unencryptable::Undefined),
                "`undefined` should be refused for itself: JSON has no `undefined`"
            );
        }

        #[test]
        fn refuses_a_value_in_the_clear() {
            assert_eq!(
                refused_member(|entry| entry.passthrough().map(drop)),
                Some(Unencryptable::WrongType),
                "a value in the clear should be refused: every node is sealed"
            );
        }
    }

    mod given_a_container {
        use super::*;

        #[test]
        fn builds_nested_arrays_and_objects() {
            assert_eq!(
                built(BTreeMap::from([("a", vec![vec![1u16, 2], vec![]])])).ok(),
                Some(Some(json!({"a": [[1, 2], []]}))),
                "each sequence should be an array, and each map an object"
            );
        }

        #[test]
        fn refuses_a_key_that_the_object_has_already() {
            let mut document = object();
            let first = document
                .entry("a")
                .and_then(|entry| entry.scalar(None, Physical::Bool(true)));

            assert_eq!(
                (first.is_ok(), reason(document.entry("a"))),
                (true, Some(Unencryptable::DuplicateKey)),
                "a key given twice should be refused"
            );
        }

        #[test]
        fn refuses_a_member_whose_sink_was_dropped() {
            let mut at_the_next = object();
            let mut at_the_end = object();
            drop(at_the_next.entry("a"));
            drop(at_the_end.entry("a"));

            assert_eq!(
                (
                    reason(at_the_next.entry("b")),
                    reason(MapSink::end(at_the_end))
                ),
                (
                    Some(Unencryptable::DroppedChild),
                    Some(Unencryptable::DroppedChild)
                ),
                "a member with no value should be refused at the next member and at the end"
            );
        }

        #[test]
        fn refuses_an_element_whose_sink_was_dropped() {
            let mut at_the_next = array();
            let mut at_the_end = array();
            drop(at_the_next.element());
            drop(at_the_end.element());

            assert_eq!(
                (
                    reason(at_the_next.element()),
                    reason(SeqSink::end(at_the_end))
                ),
                (
                    Some(Unencryptable::DroppedChild),
                    Some(Unencryptable::DroppedChild)
                ),
                "an element with no value should be refused, so no later element moves up"
            );
        }

        #[test]
        fn takes_containers_nested_as_deep_as_a_document_can() {
            let expected = (0..MAX_DEPTH).fold(json!(1), |inner, _| json!({"a": inner}));

            assert_eq!(
                built(Nested(MAX_DEPTH)).ok(),
                Some(Some(expected)),
                "a document of {MAX_DEPTH} levels should be taken whole"
            );
        }

        #[test]
        fn refuses_a_container_one_level_deeper_in_the_walk() {
            assert_eq!(
                (
                    reason(built(Nested(MAX_DEPTH + 1))),
                    reason(built(Nested(100_000)))
                ),
                (Some(Unencryptable::TooDeep), Some(Unencryptable::TooDeep)),
                "a container past {MAX_DEPTH} levels should stop the walk, however deep the value"
            );
        }
    }

    mod given_a_parsed_document {
        use super::*;

        #[test]
        fn moves_the_document_in_as_it_is() {
            assert_eq!(
                JsonPlaintext::from(json!({"a": 1}))
                    .into_staged(Root {
                        options: &OPTIONS,
                        nullable: true,
                    })
                    .map(staged)
                    .ok(),
                Some(Some(json!({"a": 1}))),
                "a parsed document should be staged as it is"
            );
        }
    }
}
