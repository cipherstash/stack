//! The error of every call: [`Error`]. The refusals of a caller's input
//! are in [`refusal`].

#[cfg(test)]
mod codes;
#[cfg(feature = "dynamic")]
pub(crate) mod found;
pub mod refusal;

use std::sync::Arc;

use recipher_aead::Unspecified;
use uuid::Uuid;

use crate::{ContextPiece, Descriptor};

/// Errors from sealing or opening a [`StackCipherText`](crate::StackCipherText).
///
/// Every variant has a `stack_encrypt::` miette code, or forwards the code
/// of the error it carries ([`Kms`](Self::Kms), [`Term`](Self::Term),
/// [`Plan`](Self::Plan)); its structured fields are its
/// [`ErrorPayload`](crate::ErrorPayload). No message carries a context's
/// descriptor or another library's text (see the rule on
/// [`ErrorPayload`](crate::ErrorPayload)).
#[derive(Debug, thiserror::Error, miette::Diagnostic)]
#[non_exhaustive]
pub enum Error {
    /// A ZeroKMS data-key or keyset operation failed. Transparent: the
    /// message, code and help are the [`stack_kms::Error`]'s, so a caller
    /// across a binding sees `stack_kms::keyset_not_found` itself.
    #[error(transparent)]
    #[diagnostic(transparent)]
    Kms(#[from] stack_kms::Error),
    /// AEAD sealing/opening failed, or the ciphertext tree is malformed. On
    /// decrypt this is the expected outcome for a wrong key, wrong AAD, or
    /// tampered ciphertext. A ciphertext that opens but holds a value of
    /// another type is [`OpenedType`](Self::OpenedType), not this.
    #[error("AEAD operation failed (wrong key, AAD mismatch, or malformed ciphertext)")]
    #[diagnostic(
        code(stack_encrypt::aead),
        help("Open the value under the context it was sealed with. If the context is right, the ciphertext is damaged or was altered.")
    )]
    Aead,
    /// A ciphertext opened, so every leaf in it is authentic and unaltered,
    /// but it holds a value of another type or shape than the one it was
    /// opened as: text opened as an integer, an integer too wide for the
    /// target, a map without a field the target needs. The value was sealed
    /// as another type or shape, or arrived as part of one, and is not
    /// tampered with.
    ///
    /// A container's membership and order are not authenticated, by design:
    /// a stored sequence is a set of rows and a stored map a row's columns,
    /// and a database returns rows in any order and a query selects some
    /// columns, not all. So a map missing a field, or a sequence of another
    /// length, is a shape the target refuses, not a failed authentication.
    ///
    /// `expected` names what the target reads (a vitaminc kind such as
    /// `i32`, or the Rust type). The message never names what the value
    /// held, and never a map key.
    #[error("the ciphertext opened, but it does not hold a value of the type {expected}")]
    #[diagnostic(
        code(stack_encrypt::opened_type),
        help("Open the value as the type it was sealed as. The ciphertext is authentic: it was sealed as another type, not altered.")
    )]
    OpenedType { expected: &'static str },
    /// The database answered a JSON index read with an entry other than
    /// the one the read asked for: `->` returned the entry of another path,
    /// or the sealed root in place of a node, or a subtree walk returned a
    /// row that is not where the walk's key says its rows are (a node of
    /// another path, a row out of its place in the document, a row whose
    /// parent is not among the rows, rows that stop before a node's
    /// subtree is complete, one entry returned twice, or rows of two
    /// documents). Refused by the client, which
    /// derived the path's selector itself; see
    /// [`JsonSelector::open`](crate::index::json::JsonSelector::open) and
    /// [`JsonSubtreeKey::open`](crate::index::json::JsonSubtreeKey::open).
    ///
    /// Not [`Aead`](Self::Aead): every entry may be genuine, sealed in
    /// this column and this row. Not [`OpenedType`](Self::OpenedType)
    /// either: the entry is not of an unexpected shape, it is the answer to
    /// another question. A database that answers the query it was sent
    /// never returns one, so this says the rows were tampered with or the
    /// query that produced them was not the one the key or selector keyed.
    ///
    /// Which row a value belongs to is not checked: an entry from another
    /// row of the same column at the same path, returned with that row's
    /// header, opens. A value is bound to its row only when its context
    /// names the row. A row binding protects the ciphertext; selectors and
    /// terms still derive under the query scopes alone.
    ///
    /// `expected` names what the read expected, never what the entry held.
    #[error("the database returned a JSON index entry other than {expected}")]
    #[diagnostic(
        code(stack_encrypt::json_wrong_entry),
        help("The entry opened, but it is not the one the query asked for. A database that answers the query it was sent never returns one: check that the rows came from the query the selector or subtree key was derived for, and treat them as tampered with if they did.")
    )]
    JsonWrongEntry { expected: &'static str },
    /// A JSON subtree read with a wildcard found an array longer than the
    /// bound the wildcard was expanded to: the probe the read sent for the
    /// element at `bound` named a node. The read fails rather than return
    /// part of the answer; see
    /// [`KeysetCipher::json_subtree_key_with_bound`](crate::KeysetCipher::json_subtree_key_with_bound).
    ///
    /// Names the bound and nothing of the path, whose key names can be
    /// customer data.
    #[error("a JSON array at the wildcard is longer than the read's bound of {bound}")]
    #[diagnostic(
        code(stack_encrypt::json_wildcard_truncated),
        help("A wildcard read expands to the positions below its bound and fails when an array is longer, so it never returns part of the answer. Derive the key with a larger bound (`json_subtree_key_with_bound`), or read the array itself.")
    )]
    JsonWildcardTruncated { bound: u32 },
    /// A JSON entry that `->` or `json_tree_children` returned did not
    /// decrypt on its own.
    ///
    /// An entry decrypts alone only if it is a scalar, an empty container,
    /// or the sealed root. A container with children is sealed over
    /// its children's ciphertexts, and neither query returns those. So one
    /// of two things happened:
    ///
    /// - The path or the child is a container with children. Read it with
    ///   a subtree read
    ///   ([`KeysetCipher::json_subtree_key`](crate::KeysetCipher::json_subtree_key)).
    /// - The entry was altered, or encrypted under another key or column.
    ///
    /// Your app cannot tell which before the entry decrypts, so this error
    /// names both.
    #[error("the JSON index entry at the path did not open on its own")]
    #[diagnostic(
        code(stack_encrypt::json_not_a_leaf),
        help("If the path names an object or an array with members, read it with a subtree read (`json_subtree_key`). `->` and `json_tree_children` return one entry for a node, and a container's entry is sealed over its children. If the path names a scalar, the entry was altered, or encrypted under another key or column.")
    )]
    JsonNotALeaf,
    /// ZeroKMS returned a different number of keys than were requested.
    #[error("expected {expected} data keys from ZeroKMS but received {received}")]
    #[diagnostic(code(stack_encrypt::key_count_mismatch))]
    KeyCountMismatch { expected: usize, received: usize },
    /// A context rendered to a descriptor longer than ZeroKMS can bind
    /// ([`Descriptor::MAX_LEN`]). Raised before any request is sent, so no
    /// key is minted or retrieved for the batch.
    #[error(
        "context renders to a {len}-byte ZeroKMS descriptor; the limit is {} bytes",
        Descriptor::MAX_LEN
    )]
    #[diagnostic(
        code(stack_encrypt::descriptor_too_long),
        help(
            "ZeroKMS binds a descriptor of at most {} bytes. Shorten the context: fewer parts, shorter labels, or an id in place of a long name.",
            Descriptor::MAX_LEN
        )
    )]
    DescriptorTooLong { len: usize },
    /// A path segment that the caller gave breaks the rule of a segment.
    /// Raised before any key is requested.
    ///
    /// The caller gives a segment with
    /// [`with_path`](crate::encrypt::EncryptCall::with_path) or
    /// [`expect_path`](crate::decrypt::DecryptCall::expect_path).
    /// `index` is the position of the segment in what the caller gave,
    /// counted from 0. `why` is the rule that it breaks. The message does
    /// not quote the text.
    #[error("segment {index} of the path is refused: {why}")]
    #[diagnostic(
        code(stack_encrypt::path_segment),
        help("A path segment is text that is not empty, with no control character and no whitespace at its start or end. The first segment that the call gives is segment 0.")
    )]
    PathSegment {
        index: usize,
        why: crate::context::SegmentError,
    },
    /// Building a ZeroKMS client failed: a credential or the client key is
    /// missing or malformed, or `CS_ZEROKMS_HOST` cannot be used.
    ///
    /// Boxed rather than naming `stack_encrypt::kms::StackKmsBuilderError` directly:
    /// that type only exists with `http`, and a variant whose presence tracks
    /// a feature is not additive — feature unification elsewhere in the graph
    /// would then change this enum's shape under a downstream match.
    ///
    /// The box holds whatever built it: this crate fills it with
    /// `StackKmsBuilderError`, whose message obeys the rule on
    /// [`ErrorPayload`](crate::ErrorPayload), and so may be shown here.
    ///
    /// Its payload is the builder error's (the variable at fault, say). Its
    /// code stays this one; the builder error's own is on the source.
    #[error("could not build a ZeroKMS client: {0}")]
    #[diagnostic(
        code(stack_encrypt::config),
        help("The message says which setting failed. Check the auth strategy and key provider you named, and `CS_ZEROKMS_HOST` if it is set. `with_detected_credentials` reads `CS_WORKSPACE_CRN`, `CS_CLIENT_ID`, `CS_CLIENT_KEY` and `CS_CLIENT_ACCESS_KEY`, or the login `stash auth login` saved.")
    )]
    Config(#[source] Box<dyn std::error::Error + Send + Sync + 'static>),
    /// An index term failed to derive.
    #[error(transparent)]
    #[diagnostic(transparent)]
    Term(#[from] crate::index::TermError),
    /// A third-party [`EncryptTarget`](crate::target::EncryptTarget) /
    /// [`DecryptSource`](crate::target::DecryptSource) implementation failed
    /// for a reason of its own.
    ///
    /// Its message is the implementation's, shown as given: an
    /// implementation that fills this slot writes its message under the
    /// rule on [`ErrorPayload`](crate::ErrorPayload), naming what it refused
    /// and never a byte of the value or the ciphertext.
    #[error(transparent)]
    #[diagnostic(code(stack_encrypt::other))]
    Other(Box<dyn std::error::Error + Send + Sync + 'static>),
    /// The caller's input was refused before any key was requested: a
    /// field marker's JSON query whose input has the wrong shape (an
    /// `elements` path with no wildcard, a predicate the grammar does not
    /// read), or a data plan's source that does not fit the plan, run
    /// through `dynamic::Planned`.
    ///
    /// The refusal is the dynamic interface's own
    /// ([`refusal::Error`]), and it shows through:
    /// its message, its code (`stack_encrypt::dynamic_source`,
    /// `stack_encrypt::dynamic_predicate` and the rest) and its payload
    /// (`reason`, and `field`, `construct` and `at` where it has them) are
    /// the ones the dynamic interface reports. It is always the caller's
    /// input at fault, never the engine.
    #[error(transparent)]
    #[diagnostic(transparent)]
    Input(Box<crate::error::refusal::Error>),
    /// A [`Visitor`](crate::sealed::Visitor) was handed
    /// an encrypted output shape its destination does not accept: a scalar
    /// destination offered a sequence, say. Raised by the visitor's default
    /// methods, so a destination only has to describe the shapes it stores.
    /// Never a data error: the output was produced correctly, the
    /// destination just has nowhere to put it.
    #[error("destination does not support this encrypted output shape")]
    #[diagnostic(code(stack_encrypt::unsupported_shape))]
    UnsupportedShape,
    /// A stored context, or a label of a stored value, differs from the
    /// context that the value is opened under. Refused before any key is
    /// retrieved.
    ///
    /// Three things return it:
    ///
    /// - a record that stores its context (`#[stash(context_field)]`),
    ///   opened with an expected context that differs from the stored one;
    /// - a label of a stored value that differs from the declaration, or
    ///   from what the caller expects with
    ///   [`expect`](crate::decrypt::DecryptCall::expect) or
    ///   [`expect_path`](crate::decrypt::DecryptCall::expect_path);
    /// - two copies of one label of a stored record that differ. A field
    ///   was then moved from a record of another tenant or row.
    ///
    /// `stored` is the stored context's descriptor, rendered as ZeroKMS
    /// would log it, for a caller in this process. The message gives only
    /// its length and number of parts: a stored context can be built from
    /// a record field, so its descriptor can be customer data.
    #[error(
        "stored context ({} bytes in {} parts) does not match the expected context",
        stored.len(),
        descriptor_parts(stored)
    )]
    #[diagnostic(
        code(stack_encrypt::context_mismatch),
        help("The value was stored under another context than the one it is opened with, or a stored record has fields of two contexts. Open the value with the context it was stored under, and check where each field of a stored record came from.")
    )]
    ContextMismatch { stored: Descriptor },
    /// A [`Pending`](crate::Pending) fulfilment's requests and
    /// responses did not line up: it drew more responses — or a different
    /// kind — than its requests asked for, or left some of them unconsumed.
    /// Always a composition bug in an `EncryptTarget`/`DecryptSource`
    /// implementation, never a data error.
    #[error("a pending fulfilment's responses did not match its requests")]
    #[diagnostic(code(stack_encrypt::response_shape))]
    ResponseShape,
    /// [`Pending`](crate::Pending)s confined to different keysets were
    /// merged (`zip` / `all`): one built through a [`KeysetCipher`](crate::KeysetCipher) for one
    /// keyset, the other for another. A row belongs to one tenant; an
    /// assembly that spans two is a composition bug, caught before any
    /// I/O. (Opening leaves from several keysets in one batch is allowed —
    /// through the [`StackCipher`](crate::StackCipher), which is confined to none.)
    ///
    /// The keyset is the *whole* merge rule: two pendings built through two
    /// different [`StackCipher`](crate::StackCipher) values merge freely as long as they agree
    /// on a keyset, because a keyset id is global and a cipher only holds a
    /// keyset ZeroKMS resolved for its client. (Before the multi-keyset
    /// `StackCipher` there was a `CipherMismatch` variant here, raised on
    /// pointer equality of the two ciphers; it tested object identity
    /// rather than client identity, and so refused two ciphers over the
    /// same client and the same keyset.)
    #[error("merged pendings were confined to different keysets ({left} and {right})")]
    #[diagnostic(
        code(stack_encrypt::keyset_mismatch),
        help("Build every part of one record or batch through the same keyset.")
    )]
    KeysetMismatch { left: Uuid, right: Uuid },
    /// A keyset a decryption needed could not be loaded. Opening a JSON
    /// document whose root is open derives the root's token under the index
    /// key of the keyset the document was sealed under, and the cipher could
    /// not load that keyset; `source` is the load's own error. Only the
    /// documents under that keyset fail: the rest of the batch they were
    /// opened in settles.
    #[error("keyset {keyset_id} could not be loaded")]
    #[diagnostic(
        code(stack_encrypt::keyset_load),
        help("The source says why the load failed. Check that this client is authorised for the keyset the document was sealed under.")
    )]
    KeysetLoad {
        keyset_id: Uuid,
        #[source]
        source: Arc<Error>,
    },
    /// A leaf sealed under one keyset was handed to a [`KeysetCipher`](crate::KeysetCipher) for
    /// another. The handle's keyset is a constraint the caller asked for —
    /// a request handler for one tenant must not open another tenant's row
    /// — so this is refused before any key is retrieved. To open leaves
    /// from any keyset, decrypt through the [`StackCipher`](crate::StackCipher).
    #[error("leaf was sealed under keyset {found}, not the handle's keyset {expected}")]
    #[diagnostic(
        code(stack_encrypt::foreign_keyset),
        help(
            "Decrypt through the client, not a keyset-bound cipher, to open rows from any keyset."
        )
    )]
    ForeignKeyset { expected: Uuid, found: Uuid },
    /// A data key was requested through a [`StackCipher`](crate::StackCipher) rather than a
    /// [`KeysetCipher`](crate::KeysetCipher): a [`Request::generate_data_key`] needs a keyset
    /// to mint under, and only a pending built through a keyset has one. Always a
    /// composition bug in a hand-written `EncryptTarget`, caught before any
    /// I/O.
    ///
    /// [`Request::generate_data_key`]: crate::cipher::Request::generate_data_key
    #[error("a data key was requested with no keyset to mint it under")]
    #[diagnostic(
        code(stack_encrypt::no_keyset),
        help("Encrypt through a keyset cipher: `default_keyset()` or `keyset(..)` on the client.")
    )]
    NoKeyset,
    /// A [`DecryptField`](crate::target::DecryptField) implementation
    /// declared its type [`DECRYPTABLE`](crate::target::Decryptable::DECRYPTABLE)
    /// but passed the field over. Always a bug in a third-party
    /// `DecryptField`, never a data error.
    #[error("a field declared decryptable was not opened by its DecryptField implementation")]
    #[diagnostic(code(stack_encrypt::not_opened))]
    NotOpened,
    /// A [plan](crate::plan) was refused: it did not validate when it was
    /// parsed, or the value, record or query it was run with does not match
    /// it. A refusal is raised before any key is requested.
    #[error(transparent)]
    #[diagnostic(transparent)]
    Plan(#[from] crate::plan::PlanError),
    /// An [`OpaqueBlob`](crate::OpaqueBlob) could not be written as a
    /// storage blob, or an authenticated ciphertext did not hold one its
    /// type reads. Transparent: the message, code and help are the
    /// [`BlobError`](crate::BlobError)'s, one per class of refusal. On
    /// decrypt it is raised only after the leaf authenticated, so it never
    /// stands in for [`Aead`](Self::Aead): the ciphertext is genuine and
    /// holds a blob of another version, shape or type.
    #[error(transparent)]
    #[diagnostic(transparent)]
    Blob(#[from] crate::BlobError),
}

/// How many separator-delimited parts a descriptor has: what an error about
/// a context says of it in place of the descriptor itself.
fn descriptor_parts(descriptor: &Descriptor) -> usize {
    descriptor.as_str().split(Descriptor::SEPARATOR).count()
}

impl crate::ErrorPayload for Error {
    fn payload(&self) -> serde_json::Map<String, serde_json::Value> {
        use crate::diagnostic::payload;
        match self {
            Self::Kms(error) => error.payload(),
            Self::Term(error) => error.payload(),
            Self::Plan(error) => error.payload(),
            Self::Blob(error) => error.payload(),
            Self::KeyCountMismatch { expected, received } => payload([
                ("expected", (*expected).into()),
                ("received", (*received).into()),
            ]),
            Self::OpenedType { expected } | Self::JsonWrongEntry { expected } => {
                payload([("expected", (*expected).into())])
            }
            Self::JsonWildcardTruncated { bound } => payload([("bound", (*bound).into())]),
            Self::DescriptorTooLong { len } => payload([
                ("len", (*len).into()),
                ("limit", Descriptor::MAX_LEN.into()),
            ]),
            Self::PathSegment { index, why } => {
                payload([("index", (*index).into()), ("rule", why.rule_name().into())])
            }
            Self::ContextMismatch { stored } => payload([
                ("stored_len", stored.len().into()),
                ("stored_parts", descriptor_parts(stored).into()),
            ]),
            Self::KeysetMismatch { left, right } => payload([
                ("left", left.to_string().into()),
                ("right", right.to_string().into()),
            ]),
            Self::KeysetLoad { keyset_id, source } => {
                let mut fields = payload([("keyset_id", keyset_id.to_string().into())]);
                fields.extend(source.payload());
                fields
            }
            Self::ForeignKeyset { expected, found } => payload([
                ("expected", expected.to_string().into()),
                ("found", found.to_string().into()),
            ]),
            #[cfg(feature = "http")]
            Self::Config(error) => error
                .downcast_ref::<stack_kms::StackKmsBuilderError>()
                .map(crate::ErrorPayload::payload)
                .unwrap_or_default(),
            #[cfg(not(feature = "http"))]
            Self::Config(_) => serde_json::Map::new(),
            Self::Input(refusal) => refusal.payload(),
            Self::Aead
            | Self::JsonNotALeaf
            | Self::Other(_)
            | Self::UnsupportedShape
            | Self::ResponseShape
            | Self::NoKeyset
            | Self::NotOpened => serde_json::Map::new(),
        }
    }
}

#[cfg(feature = "http")]
impl From<stack_kms::StackKmsBuilderError> for Error {
    fn from(error: stack_kms::StackKmsBuilderError) -> Self {
        Error::Config(Box::new(error))
    }
}

impl From<Unspecified> for Error {
    fn from(_: Unspecified) -> Self {
        Error::Aead
    }
}

impl Error {
    /// The error for a stored context that differs from the context that
    /// a value is opened under. `stored` is what was read: a whole stored
    /// context, or one label under its name.
    ///
    /// The error has the descriptor of `stored`. Its message gives only
    /// the length of the descriptor and the number of its parts.
    pub(crate) fn context_mismatch(stored: &ContextPiece<'_>) -> Self {
        Self::ContextMismatch {
            stored: Descriptor::from_piece(stored),
        }
    }
}

/// A text that is not a JSON path is a term error, as it is when an
/// accessor's path is parsed: a caller building a JSON index's options
/// (`JsonOptions::ordering`) can `?` it.
impl From<crate::index::json::JsonPathError> for Error {
    fn from(error: crate::index::json::JsonPathError) -> Self {
        Error::Term(error.into())
    }
}
