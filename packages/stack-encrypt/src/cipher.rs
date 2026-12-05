//! Implementation of [`StackCipher`]. For usage, start at the crate docs; this
//! module documents the internals.
//!
//! `StackCipher` belongs to one ZeroKMS client; a [`KeysetCipher`] — the
//! cipher bound to one of that client's keysets — seals values whose
//! per-leaf keys are ZeroKMS data keys, minted under that keyset, rather
//! than one fixed key. The value side is vitaminc's: a value describes
//! itself once ([`Encrypt`]), vitaminc plans it into a tree of pending
//! leaves, each with its tagged plaintext and the AAD its place derives,
//! and a bytes-only [`Cipher`] seals and opens one leaf at a time. The
//! result is a ciphertext tree ([`StackCipherText`], the analog of
//! `AesCipherText`) whose leaves ([`SealedValue`]) each carry the ZeroKMS
//! metadata for their own data key — the keyset it was minted under
//! included, which is why decrypting needs no keyset named and lives on the
//! client's `StackCipher`.
//!
//! ## Batching the key fetch
//!
//! Data-key generation/retrieval is an async ZeroKMS round-trip, and each
//! leaf needs its own key, so the keys are fetched for the whole tree
//! before any leaf is sealed or opened. The AES work stays in vitaminc's
//! synchronous walk:
//!
//! * **Encrypt** — [`PendingStackCipherText::plan`] walks the value into
//!   vitaminc's pending tree and does no I/O. A single
//!   [`PendingStackCipherText::into_pending`] (or the [`KeysetCipher::encrypt_tree`]
//!   convenience) then batches **one** `generate_keys` call for the whole
//!   tree, under the handle's keyset, and seals every leaf through
//!   `MintedKeys`, the sealing half of this crate's [`Cipher`], one key per
//!   leaf in walk order.
//! * **Decrypt** — [`StackCipher::decrypt`] batches **one** `retrieve_keys`
//!   call per keyset the leaves were sealed under and zips each key onto
//!   its leaf. vitaminc's [`decrypt`](vitaminc_aead::decrypt) then opens
//!   every leaf through `BoundKeys`, the opening half, and walks the opened
//!   tree into the value's [`Decrypt`] sink.
//!
//! Neither half is vitaminc's `AsyncCipher`. Its `seal_many` batches the
//! leaves of one document, but a ZeroKMS request names the descriptor of
//! the context the whole tree is sealed under, which a leaf's derived AAD
//! does not carry, and the target layer merges the key requests of many
//! documents (the fields of a record, the rows of a column) into one call
//! (RFC 0002). So the fetch is the target layer's
//! [`Pending`](crate::target::Pending), and the cipher vitaminc drives is
//! the synchronous one.
//!
//! ## AAD derivation
//!
//! vitaminc derives each leaf's AAD from the caller's, on both sides, with
//! the same domain-separated derivations every vitaminc cipher gets, so the
//! container *shape* is authenticated:
//!
//! * sequence elements are sealed under [`Context::for_sequence_element`];
//! * map values under [`Context::for_map_entry`] of their cleartext key (so
//!   swapping or renaming keys fails decryption);
//! * empty sequences/maps under [`Context::for_empty_sequence`] /
//!   [`Context::for_empty_map`], each sealing an *empty* plaintext,
//!   verified as empty on open. An absent value (`None`) is a null leaf like
//!   any other scalar.
//!
//! This crate binds its own envelope on top of that, per leaf (below).
//!
//! ## Leaf crypto and wire format
//!
//! Each leaf ([`SealedValue`]) stores the ZeroKMS keyset id, `iv` and key
//! `tag` — enough to retrieve the data key — plus a vitaminc
//! [`LocalCipherText`] sealed under that key by
//! [`vitaminc_aead::aes::Aes256Cipher`] (AES-256-GCM via vitaminc's backend:
//! `aws-lc-rs` on native, RustCrypto on wasm32; vitaminc's own random nonce
//! and versioned leaf layout). The leaf AAD is the labelled derivation
//! `leaf_aad` (private):
//! `PAE("stack-encrypt/leaf", version, keyset_id, derived_aad, tag)`, with
//! [`SealedValue::FORMAT_VERSION`] — the version byte that prefixes the
//! leaf's frozen byte encoding ([`SealedValue::to_bytes`]) — and the keyset
//! id bound under the tag, so a stored leaf relabelled with a different
//! version byte fails verification instead of selecting different parsing
//! rules, and one re-pointed at another keyset fails instead of asking that
//! keyset for a key it never minted. The `tag` is always bound, so the
//! ciphertext is cryptographically tied to its ZeroKMS data key (key
//! binding); a caller AAD (e.g. a [`ContextTag`](vitaminc_aead::ContextTag))
//! adds a further binding layer.
//! Every data key is requested under a ZeroKMS **descriptor**: the context
//! the tree is sealed under, rendered as a string by
//! [`Descriptor`]. ZeroKMS HMACs the descriptor into the
//! key `tag` and demands the same descriptor to re-derive the key, so the
//! binding the leaf AAD makes locally is enforced at ZeroKMS as well, and
//! the descriptor is what ZeroKMS logs per retrieval. The lock context on
//! each request is empty.
//!
//! This is a fresh framing and is intentionally **not** byte-compatible with
//! `cipherstash-client`'s `EncryptedRecord` AAD (a raw `descriptor || tag`
//! concatenation). A compatibility module can be added later to read existing
//! records as customers of `cipherstash-client` migrate.

use std::cell::RefCell;
use std::num::NonZeroUsize;
use std::sync::{Arc, Mutex, OnceLock, PoisonError};
use std::time::Duration;

use serde::{Deserialize, Serialize};
use stack_kms::{DataKey, DataKeyWithTag, IdentifiedBy};
#[cfg(feature = "http")]
use stack_kms::{EnvKeyProvider, KeyProvider, StackKms, StackKmsBuilder};
#[cfg(all(feature = "http", not(target_arch = "wasm32")))]
use stack_kms::{FallbackKeyProvider, ProfileKeyProvider};
use uuid::Uuid;
use vitaminc_aead::aes::{Aes256Cipher, Key as AesKey};
use vitaminc_aead::seal::seal_all;
use vitaminc_aead::{
    Cipher, CipherText, Context, DecodeError, Decrypt, DecryptError, Encrypt, IntoAad, IntoContext,
    LocalCipherText, Node, Pending, Unspecified,
};
use vitaminc_protected::Protected;

use crate::credential::KeySource;
use crate::keyset::{KeysetCache, KeysetCipher, KeysetState, Lookup, Selected, DEFAULT_NAME_TTL};
use crate::Descriptor;

/// The recursive ciphertext container produced by [`StackCipher`]: vitaminc's
/// ciphertext tree ([`Node`]) over [`SealedValue`] leaves. Its shape
/// mirrors the encrypted plaintext: a scalar, `None` included, yields
/// `Single`, a `Vec` yields `Sequence` (or `EmptySequence`), a `HashMap` or
/// struct yields `Map` (or `EmptyMap`). Map keys are stored in the clear but
/// bound into their value's AAD. A passthrough subtree travels in the clear
/// as a [`PassthroughFrame`](vitaminc_aead::PassthroughFrame): the subtree's
/// frame bytes.
pub type StackCipherText = Node<SealedValue>;

/// Errors from sealing or opening a [`StackCipherText`].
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
    /// [`JsonSelector::open`](crate::json::JsonSelector::open) and
    /// [`JsonSubtreeKey::open`](crate::json::JsonSubtreeKey::open).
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
    Term(#[from] crate::sem::TermError),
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
    /// ([`refusal::Error`](crate::refusal::Error)), and it shows through:
    /// its message, its code (`stack_encrypt::dynamic_source`,
    /// `stack_encrypt::dynamic_predicate` and the rest) and its payload
    /// (`reason`, and `field`, `construct` and `at` where it has them) are
    /// the ones the dynamic interface reports. It is always the caller's
    /// input at fault, never the engine.
    #[error(transparent)]
    #[diagnostic(transparent)]
    Input(Box<crate::refusal::Error>),
    /// A [`transcode::Visitor`](crate::target::transcode::Visitor) was handed
    /// an encrypted output shape its destination does not accept: a scalar
    /// destination offered a sequence, say. Raised by the visitor's default
    /// methods, so a destination only has to describe the shapes it stores.
    /// Never a data error: the output was produced correctly, the
    /// destination just has nowhere to put it.
    #[error("destination does not support this encrypted output shape")]
    #[diagnostic(code(stack_encrypt::unsupported_shape))]
    UnsupportedShape,
    /// A record carrying its context in storage (`#[stash(context_field)]`)
    /// was opened with an expected context that differs from the stored
    /// one. Refused before any key is retrieved.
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
        help("The record was stored under another context than the one it is opened with. Open it with the context it was stored under.")
    )]
    ContextMismatch { stored: Descriptor },
    /// A [`Pending`](crate::target::Pending) fulfilment's requests and
    /// responses did not line up: it drew more responses — or a different
    /// kind — than its requests asked for, or left some of them unconsumed.
    /// Always a composition bug in an `EncryptTarget`/`DecryptSource`
    /// implementation, never a data error.
    #[error("a pending fulfilment's responses did not match its requests")]
    #[diagnostic(code(stack_encrypt::response_shape))]
    ResponseShape,
    /// [`Pending`](crate::target::Pending)s confined to different keysets were
    /// merged (`zip` / `all`): one built through a [`KeysetCipher`] for one
    /// keyset, the other for another. A row belongs to one tenant; an
    /// assembly that spans two is a composition bug, caught before any
    /// I/O. (Opening leaves from several keysets in one batch is allowed —
    /// through the [`StackCipher`], which is confined to none.)
    ///
    /// The keyset is the *whole* merge rule: two pendings built through two
    /// different [`StackCipher`] values merge freely as long as they agree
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
    /// A leaf sealed under one keyset was handed to a [`KeysetCipher`] for
    /// another. The handle's keyset is a constraint the caller asked for —
    /// a request handler for one tenant must not open another tenant's row
    /// — so this is refused before any key is retrieved. To open leaves
    /// from any keyset, decrypt through the [`StackCipher`].
    #[error("leaf was sealed under keyset {found}, not the handle's keyset {expected}")]
    #[diagnostic(
        code(stack_encrypt::foreign_keyset),
        help(
            "Decrypt through the client, not a keyset-bound cipher, to open rows from any keyset."
        )
    )]
    ForeignKeyset { expected: Uuid, found: Uuid },
    /// A data key was requested through a [`StackCipher`] rather than a
    /// [`KeysetCipher`]: a [`Request::generate_data_key`] needs a keyset
    /// to mint under, and only a pending built through a keyset has one. Always a
    /// composition bug in a hand-written `EncryptTarget`, caught before any
    /// I/O.
    ///
    /// [`Request::generate_data_key`]: crate::target::Request::generate_data_key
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

/// A text that is not a JSON path is a term error, as it is when an
/// accessor's path is parsed: a caller building a JSON index's options
/// (`JsonOptions::ordering`) can `?` it.
impl From<crate::json::JsonPathError> for Error {
    fn from(error: crate::json::JsonPathError) -> Self {
        Error::Term(error.into())
    }
}

/// The CipherStash cipher, for one client: a ZeroKMS client (a
/// [`DataKeySource`](stack_kms::DataKeySource) — production: [`kms::StackKms`](crate::kms::StackKms); tests:
/// `stack_encrypt::kms::FakeDataKeySource`) and the keysets that client uses.
///
/// Per-leaf keying is deliberate: every value access requires its own data-key
/// retrieval, so individual value accesses are visible (and auditable) as
/// ZeroKMS key-retrieval events.
///
/// # Keysets
///
/// Sealing values, sealing records and deriving index terms all happen
/// under a keyset, and a client may use many — one per tenant, say. So
/// those operations bind to a [`KeysetCipher`], the cipher bound to one
/// keyset: [`default_keyset`](Self::default_keyset) for the client's
/// default — the keyset a ZeroKMS administrator set for this client —
/// [`keyset`](Self::keyset) for any other, by id or by name. Keysets load lazily, through a bounded
/// least-recently-used cache: the first selection of a keyset is one
/// ZeroKMS round trip (its index key, which
/// [Searchable Encrypted Metadata](crate::sem) terms are derived from),
/// and every later one is a lookup. A backend that cannot supply an index
/// key is not a Stack Encrypt backend; plain AEAD with no indexing is what
/// `vitaminc` alone provides.
///
/// Decrypting is not bound to a keyset: a sealed leaf carries the id of the
/// keyset it was sealed under, and retrieving its data key needs nothing
/// more than that and the client. So [`decrypt`](Self::decrypt) lives here
/// and opens leaves from any keyset the client is authorised for, in one
/// batch. The same method on a [`KeysetCipher`] adds a constraint: it
/// refuses a leaf from any other keyset before any key is retrieved.
///
/// # Construction
///
// `with_detected_credentials()` builds the ZeroKMS client from the
// environment, so it exists only with `http`; the builder path below works in
// either shape.
#[cfg_attr(
    feature = "http",
    doc = r#"[`with_detected_credentials`](Self::with_detected_credentials)
reads the credentials from the environment, or from the CLI's login if the
variables are not set:

```no_run
# async fn example() -> Result<(), stack_encrypt::Error> {
use stack_encrypt::StackCipher;

let cipher = StackCipher::with_detected_credentials().await?;
# Ok(())
# }
```

To name the credentials yourself, or to set other options, use
[`builder`](Self::builder):"#
)]
#[cfg_attr(
    not(feature = "http"),
    doc = "Build with [`builder`](Self::builder), over an explicit data-key source:"
)]
///
/// ```
/// # async fn example() -> Result<(), stack_encrypt::Error> {
/// use stack_encrypt::StackCipher;
/// use stack_encrypt::kms::FakeDataKeySource;
///
/// let cipher = StackCipher::builder()
///     .kms(FakeDataKeySource::new())
///     .init()
///     .await?;
/// # Ok(())
/// # }
/// # tokio_test_block_on(example()).unwrap();
/// # fn tokio_test_block_on<F: std::future::Future>(f: F) -> F::Output {
/// #     tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap().block_on(f)
/// # }
/// ```
///
/// This example passes `FakeDataKeySource`, the in-memory source for tests.
/// Do not use it for real data.
#[cfg_attr(
    feature = "http",
    doc = "Without `.kms(..)`, [`init`](StackCipherBuilder::init) uses ZeroKMS."
)]
///
/// Construction is async because it resolves the client's default keyset
/// and loads its index key — one ZeroKMS round-trip, paid once, so a
/// misconfigured client fails here rather than on first use.
///
/// A key source that takes a credential with each call cannot make that
/// round trip at startup, because no call has brought one yet. `init` then
/// makes no request, and each keyset is loaded by the first call on it
/// that is awaited, with that call's credential. The default keyset is
/// loaded the same way. See [`init`](StackCipherBuilder::init),
/// and [`Pending::with_credential`](crate::Pending::with_credential) for a
/// call made with a credential. Such a key source has no other way to
/// make a call: see [`KeySource`].
pub struct StackCipher<K> {
    kms: K,
    /// The client's default keyset, set once by its load: by `init`, or by
    /// the first call on the default keyset when `init` had no credential
    /// to load it with. It is never evicted. Not the caller's to choose:
    /// see [`StackCipher::default_keyset`].
    default: OnceLock<Arc<KeysetState>>,
    /// Held across the load of the default keyset, so that callers that
    /// arrive together make one load between them: the first loads, and
    /// the rest find it loaded. A load that fails, or a caller that stops
    /// waiting for it, leaves the cipher as it was for the next caller.
    loading: futures::lock::Mutex<()>,
    /// Every keyset this cipher has selected, least recently used first
    /// out. See [`StackCipher::keyset`]. It is there from the start, so a
    /// keyset selected by id or by name is loaded without the default
    /// keyset. Once the default keyset is loaded the cache holds it too,
    /// apart from the bound.
    keysets: Mutex<KeysetCache>,
    /// Where the JSON index draws its permutations from (a document's stored
    /// order, the order a query's selectors are sent in): fresh entropy per
    /// document or query, outside tests.
    json_randomness: crate::json::Randomness,
}

impl<K> StackCipher<K> {
    fn keysets(&self) -> std::sync::MutexGuard<'_, KeysetCache> {
        // The cache holds no invariant a panic mid-update could break (an
        // insert is two map writes, and a stale name entry only points at
        // a still-valid state), so a poisoned lock is recovered, not
        // propagated.
        self.keysets.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

#[cfg(feature = "http")]
impl StackCipher<StackKms<stack_auth::AutoStrategy>> {
    /// Build a cipher with credentials read from the environment, or from
    /// the CLI's login if the variables are not set.
    ///
    /// This is the only way to build a cipher that reads credentials you did
    /// not name. It reads both of the credentials that ZeroKMS needs:
    ///
    /// - **The token.** [`stack_auth::AutoStrategy`] uses
    ///   `CS_CLIENT_ACCESS_KEY` with `CS_WORKSPACE_CRN`. If
    ///   `CS_CLIENT_ACCESS_KEY` is not set, it uses the login that
    ///   `npx stash auth login` saved.
    /// - **The client key.** `CS_CLIENT_ID` and `CS_CLIENT_KEY`. If they are
    ///   not set, the `secretkey.json` that `npx stash auth login` saved, for
    ///   the workspace `CS_WORKSPACE_CRN` names, or else the CLI's current
    ///   workspace. On wasm32 there is no profile, so only the variables are
    ///   read.
    ///
    /// The CLI saves its login in `~/.cipherstash`, unless `CS_CONFIG_PATH`
    /// names another directory. So on a developer machine, logging in with
    /// the CLI is enough. In CI, set the four variables.
    ///
    /// Use it where the environment is the program's own to configure. Where
    /// it is not, name the credentials with
    /// [`StackCipherBuilder::auth_strategy`] and
    /// [`StackCipherBuilder::key_provider`]. That builder also takes the
    /// other options, such as
    /// [`keyset_cache_size`](StackCipherBuilder::keyset_cache_size). On a
    /// native target, this builds the same cipher as
    /// `with_detected_credentials`:
    ///
    /// ```no_run
    /// # async fn example() -> Result<(), Box<dyn std::error::Error>> {
    /// use stack_auth::AutoStrategy;
    /// use stack_encrypt::StackCipher;
    /// use stack_encrypt::kms::{EnvKeyProvider, FallbackKeyProvider, ProfileKeyProvider};
    ///
    /// let cipher = StackCipher::builder()
    ///     .auth_strategy(AutoStrategy::detect()?)
    ///     .key_provider(FallbackKeyProvider::new(
    ///         EnvKeyProvider,
    ///         ProfileKeyProvider::for_detected_workspace(),
    ///     ))
    ///     .init()
    ///     .await?;
    /// # Ok(())
    /// # }
    /// ```
    ///
    /// `ProfileKeyProvider` exists on native targets only. On wasm32 there is
    /// no profile, so the same cipher is `.key_provider(EnvKeyProvider)`.
    ///
    /// Both forms take the ZeroKMS endpoint from `CS_ZEROKMS_HOST` if it is
    /// set. To choose it in code, see
    /// [`auth_strategy`](StackCipherBuilder::auth_strategy).
    ///
    /// The cipher uses the client's default keyset.
    ///
    /// # Errors
    ///
    /// - [`Error::Config`] if no token or no client key is configured, or if
    ///   `CS_WORKSPACE_CRN` is not a CRN.
    /// - [`Error::Kms`] if ZeroKMS refuses the request that loads the default
    ///   keyset.
    pub async fn with_detected_credentials() -> Result<Self, Error> {
        let kms = StackKmsBuilder::auto()?
            .with_key_provider(client_key_provider())
            .build()
            .await?;
        StackCipher::builder().kms(kms).init().await
    }
}

impl StackCipher<NoKms> {
    /// Start building a cipher: name its data-key source, and set its
    /// options.
    ///
    /// A convenience alias for [`StackCipherBuilder::new`], which is the
    /// canonical entry point. This one is anchored on `StackCipher<NoKms>`
    /// purely so `StackCipher::builder()` names a single concrete `K` and
    /// resolves without a type annotation; `StackCipher<NoKms>` is never
    /// constructed.
    pub fn builder() -> StackCipherBuilder {
        StackCipherBuilder::new()
    }
}

/// Opaque: the default keyset's identity (`None` until it is loaded) and
/// the data-key source's type name, and nothing else. A cipher reaches the
/// whole keyset cache — every
/// loaded keyset's index-key PRF — and, through its backend, the client key
/// and access token; none of that is printable, and a `Debug` that walked
/// the cache would also take its lock.
impl<K> std::fmt::Debug for StackCipher<K> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let default = self.default.get();
        f.debug_struct("StackCipher")
            .field("default_keyset_id", &default.map(|default| default.id))
            .field(
                "default_keyset_name",
                &default.and_then(|default| default.name.as_deref()),
            )
            .field("kms", &std::any::type_name::<K>())
            .finish_non_exhaustive()
    }
}

impl<K> StackCipher<K> {
    /// The underlying data-key source.
    pub fn kms(&self) -> &K {
        &self.kms
    }

    /// Where this cipher draws the JSON index's permutations from.
    pub(crate) fn json_randomness(&self) -> &crate::json::Randomness {
        &self.json_randomness
    }
}

impl<K> StackCipher<K> {
    /// The cipher bound to the client's default keyset: the one a ZeroKMS
    /// administrator set for this client, which is what naming no keyset
    /// resolves to.
    ///
    /// Always that keyset, whatever else the cipher has selected — the
    /// default is the workspace's statement about this client, not a
    /// preference a caller can override. To work under another keyset,
    /// select it with [`keyset`](Self::keyset).
    ///
    /// This makes no request and cannot fail.
    /// [`init`](StackCipherBuilder::init) loads the default keyset, so the
    /// handle is on a loaded keyset.
    ///
    /// The exception is a key source that takes a credential with each
    /// call, such as one over a `stack_auth::OidcFederationStrategy` built
    /// with `credential_per_call`. `init` has no credential to load the
    /// keyset with, so it loads nothing. This method still returns the
    /// handle. The first call on it that is awaited loads the keyset, with
    /// one request to ZeroKMS, made with the credential of that call
    /// ([`Pending::with_credential`](crate::Pending::with_credential)).
    /// See [`KeysetCipher`] for what the handle offers before the keyset
    /// is loaded.
    pub fn default_keyset(&self) -> KeysetCipher<'_, K> {
        KeysetCipher::selected(self, Selected::Default)
    }

    /// The cipher bound to a keyset, by id or by name.
    ///
    /// This makes no request and cannot fail. A keyset this cipher has not
    /// seen (or has evicted) is loaded from ZeroKMS by the first call on
    /// the handle that is awaited: its id resolved and its index key
    /// fetched, and cached. Every later call finds it loaded. The handle
    /// keeps that keyset loaded for as long as it is held, so a request
    /// handler that selects its tenant's keyset once pays once within the
    /// request.
    ///
    /// ```
    /// # async fn example() -> Result<(), stack_encrypt::Error> {
    /// use stack_encrypt::{nonempty, StackCipher};
    /// use stack_encrypt::kms::IdentifiedBy;
    ///
    /// // With no `.kms(..)`, the cipher uses ZeroKMS. It reads credentials from
    /// // the environment, or from the profile that `npx stash auth login` writes.
    /// let cipher = StackCipher::builder()
    /// #     .kms(stack_encrypt::kms::FakeDataKeySource::new())
    ///     .init()
    ///     .await?;
    /// let tenant = cipher.keyset(IdentifiedBy::Name("acme".to_string().into()));
    /// let sealed = tenant.encrypt_tree("hello".to_string(), nonempty!("greeting")).await?;
    /// # Ok(())
    /// # }
    /// # tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap().block_on(example()).unwrap();
    /// ```
    ///
    /// A keyset ZeroKMS does not know, or has disabled, is
    /// [`Error::Kms`], from the call that loads it. The name-to-id
    /// resolution is ZeroKMS's: a keyset selected by name reports the
    /// resolved id from [`KeysetCipher::keyset_id`], and a name the cipher
    /// resolved earlier is trusted for a bounded window
    /// ([`keyset_name_ttl`](StackCipherBuilder::keyset_name_ttl)) before it
    /// is asked again — ZeroKMS allows renames, and a running process
    /// notices one within that window. A keyset selected by id is never
    /// asked for twice.
    ///
    /// The cache belongs to the cipher, and a call that finds the keyset in
    /// the cache does not ask ZeroKMS for it. So with a per-user auth
    /// strategy, such as `stack_auth::OidcFederationStrategy`, the ZeroKMS
    /// log shows the load of a keyset once, under the caller that needed
    /// it first. Access does not differ between users: ZeroKMS grants a
    /// keyset to a client, and a cipher has one client.
    pub fn keyset(&self, keyset: impl Into<IdentifiedBy>) -> KeysetCipher<'_, K> {
        KeysetCipher::selected(self, Selected::By(keyset.into()))
    }

    /// The loaded state of the default keyset, or `None` if no call has
    /// loaded it yet.
    pub(crate) fn loaded_default(&self) -> Option<&Arc<KeysetState>> {
        self.default.get()
    }

    /// The loaded state of the keyset `keyset`, or `None` if the cipher
    /// has to ask ZeroKMS for it: the keyset is not in the cache, or its
    /// name is past the window it is trusted for.
    pub(crate) fn loaded_keyset(&self, keyset: &IdentifiedBy) -> Option<Arc<KeysetState>> {
        match self.keysets().get(keyset) {
            Lookup::Hit(state) => Some(state),
            // The ticket is not used: the call that loads the keyset takes
            // its own.
            Lookup::Stale(_) | Lookup::Miss(_) => None,
        }
    }
}

impl<K> StackCipher<K> {
    /// The loaded state of the default keyset. If no call has loaded it
    /// yet, this call loads it, as `identity`.
    pub(crate) async fn default_state<I>(&self, identity: &I) -> Result<&Arc<KeysetState>, Error>
    where
        K: KeySource<I>,
    {
        if let Some(default) = self.default.get() {
            return Ok(default);
        }
        let _loading = self.loading.lock().await;
        // A caller that held the lock first may have loaded it.
        if let Some(default) = self.default.get() {
            return Ok(default);
        }
        // Boxed: see `keyset_state`.
        let default = Box::pin(load_default_keyset(&self.kms, identity)).await?;
        // The cache holds it from here on, so a selection of its id finds
        // the default keyset and does not load it again.
        self.keysets().hold_default(Arc::clone(&default));
        Ok(self.default.get_or_init(|| default))
    }

    /// The loaded state of the keyset `selected`: the default keyset's, or
    /// that of a keyset selected by id or by name. A keyset that is not
    /// loaded is loaded here, as `identity`.
    pub(crate) async fn selected_state<I>(
        &self,
        selected: &Selected,
        identity: &I,
    ) -> Result<Arc<KeysetState>, Error>
    where
        K: KeySource<I>,
    {
        match selected {
            Selected::Default => Ok(Arc::clone(self.default_state(identity).await?)),
            Selected::By(keyset) => self.keyset_state_for(keyset.clone(), identity).await,
        }
    }

    /// The loaded state of the keyset `keyset`, by id or by name: from the
    /// cache, or loaded from ZeroKMS and cached on a miss. What the first
    /// call on a handle from [`keyset`](Self::keyset) settles through.
    async fn keyset_state_for<I>(
        &self,
        keyset: IdentifiedBy,
        identity: &I,
    ) -> Result<Arc<KeysetState>, Error>
    where
        K: KeySource<I>,
    {
        // Bound first, so the cache's lock is released before the await.
        let lookup = self.keysets().get(&keyset);
        let resolution = match lookup {
            Lookup::Hit(state) => return Ok(state),
            // A name past its window: the keyset is still loaded, but
            // whether the name still means it is ZeroKMS's to say.
            Lookup::Stale(resolution) | Lookup::Miss(resolution) => resolution,
        };
        // Loaded outside the lock: a round trip must not hold up every other
        // selection. Two selections racing on the same miss load twice; the
        // cache keeps both keysets by id, and the name follows the later
        // lookup whichever answer lands first — and so does this caller,
        // who is handed the answer that won, not the one that lost.
        let asked_name = match &keyset {
            IdentifiedBy::Name(name) => Some(name.to_string()),
            IdentifiedBy::Uuid(_) => None,
        };
        // Boxed: see `keyset_state`.
        let state = match Box::pin(load_keyset(&self.kms, keyset, identity)).await {
            Ok(state) => state,
            Err(error) => {
                // ZeroKMS's own answer that no keyset has this name is an
                // answer about the name, and the cache orders it like one:
                // the binding an earlier lookup made goes, and an earlier
                // positive answer still in flight cannot bind the name after
                // it. A lookup that got no answer (transport, auth) says
                // nothing about the name and leaves the cache as it was.
                if let (Some(name), true) = (&asked_name, is_keyset_not_found(&error)) {
                    self.keysets().forget(name, resolution);
                }
                return Err(error);
            }
        };
        Ok(self.keysets().insert(state, resolution))
    }

    /// The loaded state of the keyset `id`: from the cache, or loaded from
    /// ZeroKMS and cached on a miss, as [`keyset`](Self::keyset) selects a
    /// keyset by id. What a keyset request settles to
    /// ([`Request::load_keyset`](crate::target::Request)). A load is made
    /// as `identity`, the one of the pending that asked.
    pub(crate) async fn keyset_state<I>(
        &self,
        id: Uuid,
        identity: &I,
    ) -> Result<Arc<KeysetState>, Error>
    where
        K: KeySource<I>,
    {
        // Bound first, so the cache's lock is released before the await.
        let lookup = self.keysets().get(&IdentifiedBy::Uuid(id));
        let resolution = match lookup {
            Lookup::Hit(state) => return Ok(state),
            Lookup::Stale(resolution) | Lookup::Miss(resolution) => resolution,
        };
        // Boxed: this runs after a batch's data keys have been through the
        // stack, and a future is built on the stack and moved with every
        // byte it does not initialise (see `dispatch`).
        let state = Box::pin(load_keyset(&self.kms, IdentifiedBy::Uuid(id), identity)).await?;
        // Asked by id, ZeroKMS answers for that id. A source that answers for
        // another would have the document walked under another keyset's PRF,
        // and cached under an id no later lookup asks for.
        if state.id != id {
            return Err(Error::KeysetMismatch {
                left: id,
                right: state.id,
            });
        }
        Ok(self.keysets().insert(state, resolution))
    }
}

/// Resolve a keyset at ZeroKMS and build the state the cipher holds for it:
/// its resolved id, the name it was selected by (a selection by id has
/// none), and the PRF keyed by its index key. The one round trip a keyset
/// costs, shared by eager loading at
/// [`init`](StackCipherBuilder::init) and lazy loading in
/// [`StackCipher::keyset`] so both hold a keyset in exactly the same shape.
/// ZeroKMS answered a load with "no such keyset" — as opposed to not
/// answering at all.
fn is_keyset_not_found(error: &Error) -> bool {
    matches!(
        error,
        Error::Kms(stack_kms::Error::LoadKeyset(
            stack_kms::LoadKeysetError::KeysetNotFound(_)
        ))
    )
}

async fn load_keyset<K: KeySource<I>, I>(
    kms: &K,
    keyset: IdentifiedBy,
    identity: &I,
) -> Result<Arc<KeysetState>, Error> {
    let name = match &keyset {
        IdentifiedBy::Name(name) => Some(name.to_string()),
        IdentifiedBy::Uuid(_) => None,
    };
    let (id, index_key) = crate::credential::load_index_key(kms, identity, Some(keyset)).await?;
    Ok(keyset_state_of(id, name, &index_key))
}

/// The state the cipher holds for a loaded keyset: its id, the name it was
/// selected by, and the PRF keyed by its index key. One construction for
/// every way a keyset is loaded.
fn keyset_state_of(
    id: Uuid,
    name: Option<String>,
    index_key: &stack_kms::IndexKey,
) -> Arc<KeysetState> {
    Arc::new(KeysetState {
        id,
        name,
        prf: hmac_prf_from_index_key(index_key),
    })
}

/// The client's own default keyset — the one a ZeroKMS administrator set for
/// this client — asked for by naming nothing. Loaded once: by
/// [`init`](StackCipherBuilder::init) as the key source's own identity, or
/// by the first call on the default keyset, with that call's credential,
/// when `init` had none. It is not the caller's to choose, so there is no id or
/// name to carry.
async fn load_default_keyset<K: KeySource<I>, I>(
    kms: &K,
    identity: &I,
) -> Result<Arc<KeysetState>, Error> {
    let (id, index_key) = crate::credential::load_index_key(kms, identity, None).await?;
    Ok(keyset_state_of(id, None, &index_key))
}

/// The state of a [`StackCipherBuilder`] that has not been given a data-key
/// source. The builder has no `init` in this state: name the source first,
/// with [`kms`](StackCipherBuilder::kms) or, with the `http` feature,
/// `auth_strategy`.
pub struct NoKms;

/// The state of a [`StackCipherBuilder`] after
/// [`kms`](StackCipherBuilder::kms): `K` is the key source the cipher will
/// make its key requests through.
pub struct WithKeySource<K> {
    key_source: K,
}

/// The state of a [`StackCipherBuilder`] after
/// [`auth_strategy`](StackCipherBuilder::auth_strategy).
///
/// `C` is the auth strategy. `P` is the key provider. `P` is `()` until
/// [`key_provider`](StackCipherBuilder::key_provider) names one.
#[cfg(feature = "http")]
pub struct WithAuthStrategy<C, P = ()> {
    strategy: C,
    key_provider: P,
}

/// Returns the client key provider for
/// [`StackCipher::with_detected_credentials`].
///
/// The provider reads `CS_CLIENT_ID` and `CS_CLIENT_KEY` first. If they are
/// not set, the provider reads `secretkey.json` in the profile directory.
/// The workspace is the one `CS_WORKSPACE_CRN` names if that variable is
/// set, and the CLI's current workspace otherwise.
#[cfg(all(feature = "http", not(target_arch = "wasm32")))]
fn client_key_provider() -> FallbackKeyProvider<EnvKeyProvider, ProfileKeyProvider> {
    FallbackKeyProvider::new(EnvKeyProvider, ProfileKeyProvider::for_detected_workspace())
}

/// wasm32 has no filesystem, so no profile: the environment is the only source.
#[cfg(all(feature = "http", target_arch = "wasm32"))]
fn client_key_provider() -> EnvKeyProvider {
    EnvKeyProvider
}

/// Builder for a [`StackCipher`]. Start with [`StackCipherBuilder::new`] (or
/// its alias [`StackCipher::builder`]).
pub struct StackCipherBuilder<K = NoKms> {
    kms: K,
    cache_size: NonZeroUsize,
    name_ttl: Duration,
    #[cfg(feature = "test-support")]
    json_seed: Option<Protected<[u8; 32]>>,
}

impl StackCipherBuilder<NoKms> {
    /// Start building a cipher: name its data-key source, and set its
    /// options.
    ///
    /// The `K = NoKms` type default makes this resolve without a type
    /// annotation whether or not the `http` feature is on.
    pub fn new() -> Self {
        Self {
            kms: NoKms,
            cache_size: KeysetCache::DEFAULT_CAPACITY,
            name_ttl: DEFAULT_NAME_TTL,
            #[cfg(feature = "test-support")]
            json_seed: None,
        }
    }
}

impl Default for StackCipherBuilder<NoKms> {
    fn default() -> Self {
        Self::new()
    }
}

impl<K> StackCipherBuilder<K> {
    /// How many keysets beyond the default the cipher keeps loaded
    /// (default 1024). A process serving more tenants than this reloads a
    /// keyset's index key from ZeroKMS when it comes back into use; nothing
    /// stored depends on the cache, so the bound only trades memory for
    /// round trips. See [`StackCipher::keyset`].
    pub fn keyset_cache_size(mut self, size: NonZeroUsize) -> Self {
        self.cache_size = size;
        self
    }

    /// How long a keyset selected by name is trusted to still be the keyset
    /// that name resolved to (default five minutes, [`DEFAULT_NAME_TTL`]).
    /// ZeroKMS allows a keyset to be renamed; within the window a rename is
    /// invisible to a running process, after it the next selection by that
    /// name asks ZeroKMS again. `Duration::ZERO` makes every selection by
    /// name a round trip; selection by id is never affected. See
    /// [`StackCipher::keyset`].
    ///
    /// [`DEFAULT_NAME_TTL`]: crate::keyset::DEFAULT_NAME_TTL
    pub fn keyset_name_ttl(mut self, ttl: Duration) -> Self {
        self.name_ttl = ttl;
        self
    }

    /// Test support: draw every permutation the JSON index needs (the
    /// stored order of each document it seals, its objects' member
    /// ordinals, the order each query's selectors are sent in) from one
    /// generator started at `seed`,
    /// so that a run sealing the same documents in the same sequence draws
    /// the same permutations and a fixture can pin them. Paired with the
    /// deterministic key source (`kms::DeterministicSource`).
    ///
    /// Never for data: the permutations are drawn from the operating
    /// system's entropy so that they say nothing, and one that follows from
    /// a known seed hides nothing of a document's shape.
    #[cfg(feature = "test-support")]
    pub fn json_seed(mut self, seed: [u8; 32]) -> Self {
        self.json_seed = Some(Protected::new(seed));
        self
    }
}

impl StackCipherBuilder<NoKms> {
    /// Use the data-key source `kms`.
    ///
    /// Pass a [`kms::StackKms`](crate::kms::StackKms) that you built yourself
    /// to choose the transport settings, such as the timeouts or the ZeroKMS
    /// endpoint. Build one with `stack_encrypt::kms::StackKmsBuilder`, or
    /// with your host's own transport. To choose only the auth strategy and
    /// the client key, use `auth_strategy` (with the `http` feature). Tests
    /// pass a `stack_encrypt::kms::FakeDataKeySource` here.
    pub fn kms<K>(self, kms: K) -> StackCipherBuilder<WithKeySource<K>> {
        self.with_state(WithKeySource { key_source: kms })
    }

    /// This builder's options, in the state `state`.
    fn with_state<S>(self, state: S) -> StackCipherBuilder<S> {
        StackCipherBuilder {
            kms: state,
            cache_size: self.cache_size,
            name_ttl: self.name_ttl,
            #[cfg(feature = "test-support")]
            json_seed: self.json_seed,
        }
    }

    /// Get ZeroKMS tokens from `strategy`.
    ///
    /// Pass any strategy here. For example:
    ///
    /// - An [`OidcFederationStrategy`](stack_auth::OidcFederationStrategy)
    ///   exchanges the JWT of a user signed in to your application for a
    ///   CipherStash token. ZeroKMS then receives each request as that user.
    /// - An `AccessKeyStrategy` uses an access key that your program has.
    /// - An `AuthStrategyFn` calls a function of your own.
    ///
    /// A ZeroKMS client also needs a client key, and the strategy does not
    /// choose one. Call [`key_provider`](StackCipherBuilder::key_provider)
    /// next to say where the client key comes from. The builder has no
    /// `init` until you do.
    ///
    /// To choose the transport settings as well, such as the timeouts or the
    /// ZeroKMS endpoint, build the [`StackKms`] yourself and pass it to
    /// [`kms`](Self::kms).
    ///
    /// # When the cipher makes requests
    ///
    /// `init` loads the index key of the default keyset, with one request to
    /// ZeroKMS. That request needs a token, so call `init` where the
    /// strategy can return one. Some strategies return the token of the user
    /// who made the current request. Call `init` for such a strategy while
    /// your program handles a request.
    ///
    /// A strategy that takes a credential with each call does not need
    /// that. An
    /// [`OidcFederationStrategy`](stack_auth::OidcFederationStrategy) built
    /// with `credential_per_call` is one. For such a strategy, `init` makes
    /// no request, so call `init` at startup. Then attach each caller's
    /// credential to the call
    /// ([`Pending::with_credential`](crate::Pending::with_credential)). A
    /// call without one does not compile. The first call on a keyset that
    /// is awaited loads that keyset, with the credential of that call. The
    /// default keyset is loaded the same way.
    ///
    /// After `init`, the cipher asks the strategy for a token on every
    /// ZeroKMS request. ZeroKMS therefore receives each data key request as
    /// the user that the strategy returns a token for.
    ///
    /// Index keys are different. `init` loads the default keyset's index key
    /// once, with the token of the user who called `init`. The cipher uses
    /// that key for every later user. The first user to select another
    /// keyset loads that keyset's index key, and the cipher keeps it. See
    /// [`StackCipher::keyset`].
    ///
    /// So the ZeroKMS log shows each data key request under its own user,
    /// and the load of a keyset's index key once, under the user that
    /// needed it first. Query terms are derived locally from that key and
    /// make no request. Which keysets can be used does not differ between
    /// users: ZeroKMS grants a keyset to a client, and a cipher has one
    /// client.
    ///
    /// # Example
    ///
    /// This example encrypts and decrypts as the user signed in to your
    /// application, with
    /// [OIDC federation](stack_auth::OidcFederationStrategy).
    ///
    /// ```no_run
    /// use stack_auth::{AuthError, OidcFederationStrategy, OidcProviderFn, SecretToken};
    /// use stack_encrypt::kms::EnvKeyProvider;
    /// use stack_encrypt::StackCipher;
    ///
    /// # async fn example() -> Result<(), Box<dyn std::error::Error>> {
    /// let provider = OidcProviderFn::new(|| async {
    ///     // Return the JWT of the user who made the current request. Get it
    ///     // from your identity provider's SDK, or from the request.
    ///     Ok::<_, AuthError>(SecretToken::new("header.payload.signature".to_string()))
    /// });
    /// // The workspace is `CS_WORKSPACE_CRN`, or the CLI's current workspace.
    /// let strategy = OidcFederationStrategy::with_detected_workspace(provider)?;
    ///
    /// // Run this while your program handles a request. `init` asks the
    /// // provider for the JWT of that request's user.
    /// let cipher = StackCipher::builder()
    ///     .auth_strategy(strategy)
    ///     .key_provider(EnvKeyProvider)
    ///     .init()
    ///     .await?;
    /// # Ok(())
    /// # }
    /// ```
    #[cfg(feature = "http")]
    pub fn auth_strategy<C>(self, strategy: C) -> StackCipherBuilder<WithAuthStrategy<C>>
    where
        C: stack_auth::AuthStrategyBounds,
    {
        self.with_state(WithAuthStrategy {
            strategy,
            key_provider: (),
        })
    }
}

#[cfg(feature = "http")]
impl<C> StackCipherBuilder<WithAuthStrategy<C>> {
    /// Load the client key from `provider`.
    ///
    /// ZeroKMS needs a client key as well as a token. After
    /// [`auth_strategy`](StackCipherBuilder::auth_strategy), the builder
    /// only reads a client key from the source you name here. The providers
    /// are in [`kms`](crate::kms):
    ///
    /// - `EnvKeyProvider` reads `CS_CLIENT_ID` and `CS_CLIENT_KEY`.
    /// - `ProfileKeyProvider` reads the key that `npx stash auth login`
    ///   saved. `ProfileKeyProvider` exists on native targets only.
    /// - `StaticKeyProvider` wraps a `ClientKey` that your program already
    ///   has.
    /// - `FallbackKeyProvider` tries one provider, then another.
    ///
    /// The client key must belong to the workspace that the strategy's
    /// tokens are for.
    ///
    /// The builder still reads one setting from the environment: the
    /// ZeroKMS endpoint, from `CS_ZEROKMS_HOST`, if it is set. Each request
    /// sends the token to that endpoint. The client key stays in your
    /// program. To choose the endpoint in code, build a [`StackKms`] with
    /// [`with_base_url`](crate::kms::StackKmsBuilder::with_base_url) and pass
    /// it to [`kms`](StackCipherBuilder::kms).
    pub fn key_provider<P: KeyProvider>(
        self,
        provider: P,
    ) -> StackCipherBuilder<WithAuthStrategy<C, P>> {
        StackCipherBuilder {
            kms: WithAuthStrategy {
                strategy: self.kms.strategy,
                key_provider: provider,
            },
            cache_size: self.cache_size,
            name_ttl: self.name_ttl,
            #[cfg(feature = "test-support")]
            json_seed: self.json_seed,
        }
    }
}

#[cfg(feature = "http")]
impl<C, P> StackCipherBuilder<WithAuthStrategy<C, P>>
where
    C: stack_auth::AuthStrategyBounds,
    P: KeyProvider,
{
    /// Build a ZeroKMS client from the
    /// [auth strategy](StackCipherBuilder::auth_strategy) and the
    /// [key provider](StackCipherBuilder::key_provider), then resolve the
    /// default keyset and load its index key.
    ///
    /// # Errors
    ///
    /// - [`Error::Config`] if the key provider cannot load a client key, or
    ///   if `CS_ZEROKMS_HOST` is set to a URL that cannot be used.
    /// - [`Error::Kms`] if the strategy cannot return a token, or if ZeroKMS
    ///   refuses the request that loads the default keyset. A strategy that
    ///   takes a credential with each call makes no request here: see
    ///   [`init`](StackCipherBuilder::init) on a key source.
    ///
    /// `I` is never written: it follows from the strategy. See
    /// [`KeySource`].
    pub async fn init<I>(self) -> Result<StackCipher<StackKms<C>>, Error>
    where
        StackKms<C>: KeySource<I>,
    {
        let WithAuthStrategy {
            strategy,
            key_provider,
        } = self.kms;
        let kms = StackKmsBuilder::new(strategy)
            .with_key_provider(key_provider)
            .build()
            .await?;
        StackCipherBuilder {
            kms: WithKeySource { key_source: kms },
            cache_size: self.cache_size,
            name_ttl: self.name_ttl,
            #[cfg(feature = "test-support")]
            json_seed: self.json_seed,
        }
        .init()
        .await
    }
}

impl<K> StackCipherBuilder<K> {
    /// The randomness the cipher's JSON index draws from: the seeded stream
    /// under `test-support` when one was given, entropy otherwise.
    fn json_randomness(&self) -> crate::json::Randomness {
        #[cfg(feature = "test-support")]
        if let Some(seed) = &self.json_seed {
            return crate::json::Randomness::seeded(seed.clone());
        }
        crate::json::Randomness::from_entropy()
    }
}

impl<K> StackCipherBuilder<WithKeySource<K>> {
    /// Build the cipher, and load the index key of the client's default
    /// keyset. The load is one request to ZeroKMS. Every other keyset loads
    /// when it is first selected.
    ///
    /// The request is made as the key source's own identity, so it checks
    /// the credentials too: a wrong access key fails here, at startup.
    ///
    /// `I` is never written: it follows from the key source. See
    /// [`KeySource`].
    ///
    /// # A key source that takes a credential with each call
    ///
    /// Some key sources have no identity of their own, because every call
    /// brings a credential
    /// ([`CredentialKeySource`](stack_kms::CredentialKeySource)). One over a
    /// `stack_auth::OidcFederationStrategy` built with
    /// `credential_per_call` is an example: a web server that works as its
    /// signed-in users has no user when it starts.
    ///
    /// For such a key source, `init` makes no request and returns the
    /// cipher. The first call on the default keyset that is awaited loads
    /// it, with the credential of that call
    /// ([`with_credential`](crate::Pending::with_credential)). A call on a
    /// keyset selected by id or by name loads that keyset only. Callers
    /// that arrive together make one load of the default keyset between
    /// them. A load that fails
    /// leaves the cipher as it was, and the next call tries again.
    ///
    /// So for such a key source, `init` does not check the credentials or
    /// the default keyset. A mistake in the configuration shows up on the
    /// first call. A program that holds a credential at startup can run
    /// the check then: await
    /// `cipher.default_keyset().keyset_id().with_credential(credential)`.
    ///
    /// # Errors
    ///
    /// [`Error::Kms`] if the default keyset cannot be loaded. A key source
    /// that takes a credential with each call loads nothing, so it does
    /// not return this error.
    pub async fn init<I>(self) -> Result<StackCipher<K>, Error>
    where
        K: KeySource<I>,
    {
        let cipher = self.build();
        // With no identity to load the default keyset as, the first call
        // that brings a credential loads it.
        if let Some(identity) = K::identity_at_init() {
            let _ = cipher.default_state(&identity).await?;
        }
        Ok(cipher)
    }
}

impl<K> StackCipherBuilder<WithKeySource<K>> {
    /// The cipher, with no keyset loaded.
    fn build(self) -> StackCipher<K> {
        let json_randomness = self.json_randomness();
        StackCipher {
            kms: self.kms.key_source,
            default: OnceLock::new(),
            loading: futures::lock::Mutex::new(()),
            keysets: Mutex::new(KeysetCache::new(self.cache_size, self.name_ttl)),
            json_randomness,
        }
    }
}

/// Build the local HMAC-SHA256 PRF from a per-keyset
/// [`IndexKey`](crate::kms::IndexKey), wiping the intermediate stack copy of the
/// raw key bytes.
fn hmac_prf_from_index_key(index_key: &stack_kms::IndexKey) -> vitaminc_hmac::HmacSha256Prf {
    use zeroize::Zeroize;

    // `[u8; 32]` is `Copy`: the move into `Protected` leaves this stack copy
    // behind, so wipe it before returning.
    let mut key = *index_key.key();
    let prf = <vitaminc_hmac::HmacSha256Prf as vitaminc_prf::PrfKeyInit>::new(Protected::new(key));
    key.zeroize();
    prf
}

impl<K> KeysetCipher<'_, K> {
    /// Encrypt a value into a tree of individually sealed leaves.
    ///
    /// For one opaque scalar use
    /// [`Self::encrypt`] or [`Self::encrypt_with_context`].
    ///
    /// Encrypt a value, binding `context`, and seal it against fresh ZeroKMS
    /// data keys in a single batched `generate_keys` call under this keyset.
    /// Every key is requested under the [`Descriptor`] of `context`.
    ///
    /// Returns a [`Pending`](crate::Pending): await it, or first attach
    /// [audit metadata](crate::Pending::audit) for the key request. A value
    /// that cannot be planned fails when awaited, before any request.
    pub fn encrypt_tree<'a, T, A>(
        &self,
        value: T,
        context: A,
    ) -> crate::target::Pending<'_, StackCipherText, K>
    where
        T: Encrypt,
        A: IntoContext<'a>,
    {
        let context = context.into_context();
        match PendingStackCipherText::plan(value, context.clone()) {
            Ok(pending) => pending.into_pending(self, context),
            Err(error) => crate::target::Pending::failed(self, error),
        }
    }

    /// Decrypt a tree of individually sealed leaves.
    ///
    /// Like [`StackCipher::decrypt`], constrained to this keyset: a leaf sealed
    /// under any other is [`Error::ForeignKeyset`], refused before any key
    /// is retrieved.
    ///
    /// # Audit metadata
    ///
    /// ZeroKMS logs every key request with the identity that made it. To
    /// provide additional context for the audit log, call `.audit(..)`
    /// before you await the result. `.audit(..)` takes an
    /// [`AuditMetadata`](crate::AuditMetadata): facts about the call, such
    /// as its purpose or a request id.
    ///
    /// ```
    /// use stack_encrypt::{AuditMetadata, Controlled, Protected, StackCipher};
    ///
    /// # tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap().block_on(async {
    /// // With no `.kms(..)`, the cipher uses ZeroKMS. It reads credentials from
    /// // the environment, or from the profile that `npx stash auth login` writes.
    /// let cipher = StackCipher::builder()
    /// #     .kms(stack_encrypt::kms::FakeDataKeySource::new())
    ///     .init()
    ///     .await?;
    /// let keyset = cipher.default_keyset();
    /// let stored = keyset.encrypt_tree(String::from("alice"), "users/name").await?;
    ///
    /// let name: Protected<String> = keyset
    ///     .decrypt_tree(stored, "users/name")
    ///     .audit(AuditMetadata::new().with("purpose", "profile page"))
    ///     .await?;
    /// assert_eq!(name.risky_ref(), "alice");
    /// # Ok::<(), stack_encrypt::Error>(())
    /// # }).unwrap();
    /// ```
    ///
    /// ZeroKMS records the facts as given and does not verify them. The
    /// decrypt does not need them. The facts can differ from those sent
    /// with the encrypt. ZeroKMS writes the facts to its logs, so do not
    /// send plaintext or secrets.
    pub fn decrypt_tree<'s, 'a, T, A>(
        &'s self,
        ciphertext: StackCipherText,
        context: A,
    ) -> crate::target::Pending<'s, T, K>
    where
        T: Decrypt + 's,
        A: IntoContext<'a>,
    {
        decrypt_through(self.into(), ciphertext, context)
    }
}

/// `decrypt`, for either cipher: retrieve every leaf's data key under
/// `aad`'s descriptor, bind them onto the ciphertext, and open it into `T`
/// under the same `aad`. The work is the same through both — one
/// descriptor, one pending, one settle — and the cipher is the whole
/// difference: a [`KeysetCipher`] constrains the leaves to its keyset, a
/// [`StackCipher`] constrains nothing.
///
/// One `aad` goes to both halves, and that is the point: every leaf's AAD
/// is a derivation of the descriptor its key was minted under —
/// `for_sequence_element`, `for_map_entry`, `for_leaf` — and that
/// derivation is the library's to compute, never the caller's to supply.
pub(crate) fn decrypt_through<'s, 'a, T, K: 's>(
    cipher_ref: crate::target::CipherRef<'s, K>,
    ciphertext: StackCipherText,
    aad: impl IntoContext<'a>,
) -> crate::target::Pending<'s, T, K>
where
    T: Decrypt + 's,
{
    let context = aad.into_context().into_owned();
    crate::target::bind_pending(cipher_ref, ciphertext, Descriptor::of(context.clone()))
        .try_map(move |keyed| open_keyed(keyed, context))
}

impl<K> StackCipher<K> {
    /// Decrypt a [`StackCipherText`] into `T`, authenticating against
    /// `context`.
    ///
    /// One batched `retrieve_keys` call per keyset the leaves were sealed
    /// under, every key under the [`Descriptor`] of `context`, then vitaminc
    /// opens every leaf under the AAD it derives from the *same* `context` and
    /// walks the result into `T`'s [`Decrypt`] sink — exactly as
    /// `vitaminc_aead::decrypt` does over an `Aes256Cipher`. One context in,
    /// and every leaf's AAD derived from it; there is no form of this call
    /// that takes two.
    ///
    /// Not bound to a keyset: each leaf carries the id of the keyset it was
    /// sealed under, and this opens leaves from any keyset the client is
    /// authorised for. To insist on one keyset, decrypt through its
    /// [`KeysetCipher::decrypt_tree`] instead. For an owned scalar
    /// [`Ciphertext`](crate::Ciphertext), use [`DecryptFrom`](crate::DecryptFrom):
    /// `i32::decrypt_from(ciphertext, &cipher)`.
    ///
    /// # Fan-out
    ///
    /// The retrieve calls are one per *distinct keyset* among the leaves,
    /// issued in sequence, and the keyset ids come from the ciphertext —
    /// so their number is the input's to decide, up to the keysets this
    /// client can retrieve from (ZeroKMS refuses a retrieve whose tag it
    /// did not mint, and the first refusal ends the batch). A ciphertext
    /// assembled from many tenants' leaves costs a round trip per tenant to
    /// open here, whoever assembled it. A service opening rows it does not
    /// trust — one tenant's data at a time — should hold that tenant's
    /// [`KeysetCipher::decrypt_tree`], which is one round trip at most and refuses
    /// a foreign leaf before any.
    ///
    /// # Audit metadata
    ///
    /// ZeroKMS logs every key request with the identity that made it. To
    /// provide additional context for the audit log, call `.audit(..)`
    /// before you await the result. `.audit(..)` takes an
    /// [`AuditMetadata`](crate::AuditMetadata): facts about the call, such
    /// as its purpose or a request id.
    ///
    /// ```
    /// use stack_encrypt::{AuditMetadata, Controlled, Protected, StackCipher};
    ///
    /// # tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap().block_on(async {
    /// // With no `.kms(..)`, the cipher uses ZeroKMS. It reads credentials from
    /// // the environment, or from the profile that `npx stash auth login` writes.
    /// let cipher = StackCipher::builder()
    /// #     .kms(stack_encrypt::kms::FakeDataKeySource::new())
    ///     .init()
    ///     .await?;
    /// let keyset = cipher.default_keyset();
    /// let stored = keyset.encrypt_tree(String::from("alice"), "users/name").await?;
    ///
    /// let name: Protected<String> = cipher
    ///     .decrypt(stored, "users/name")
    ///     .audit(AuditMetadata::new().with("purpose", "profile page"))
    ///     .await?;
    /// assert_eq!(name.risky_ref(), "alice");
    /// # Ok::<(), stack_encrypt::Error>(())
    /// # }).unwrap();
    /// ```
    ///
    /// ZeroKMS records the facts as given and does not verify them. The
    /// decrypt does not need them. The facts can differ from those sent
    /// with the encrypt. ZeroKMS writes the facts to its logs, so do not
    /// send plaintext or secrets.
    ///
    /// This call makes one key request for each keyset the leaves were sealed
    /// under. Each request is sent with the same facts.
    pub fn decrypt<'s, 'a, T, A>(
        &'s self,
        ciphertext: StackCipherText,
        context: A,
    ) -> crate::target::Pending<'s, T, K>
    where
        T: Decrypt + 's,
        A: IntoContext<'a>,
    {
        decrypt_through(self.into(), ciphertext, context)
    }
}

/// A single sealed leaf: the ZeroKMS metadata needed to retrieve its data key
/// (`iv`, `tag`) plus the vitaminc `LocalCipherText` sealed under that key.
///
/// This is the only byte-format commitment the crate makes for *ciphertext* —
/// the container tree ([`StackCipherText`]) has no canonical encoding, so
/// callers that persist or transmit ciphertext serialise leaves and rebuild
/// the tree around them. Index terms are a separate commitment with their own
/// frozen encodings (see the
/// [index-term encodings](crate::sem#byte-encodings)).
///
/// # Frozen byte encoding
///
/// [`to_bytes`](Self::to_bytes) / [`from_bytes`](Self::from_bytes) are the
/// canonical encoding — the one storage format every consumer (this crate,
/// the language bindings, anything reading a database column) agrees on.
/// The v1 layout:
///
/// | offset          | field              | size            | value |
/// |-----------------|--------------------|-----------------|-------|
/// | 0               | envelope version   | 1               | [`FORMAT_VERSION`](Self::FORMAT_VERSION) (`0x01`) |
/// | 1               | keyset id          | 16              | the ZeroKMS keyset the data key was minted under, raw UUID bytes |
/// | 17              | ZeroKMS `iv`       | 16              | identifies the data key for retrieval |
/// | 33              | `tag_len`          | 2               | length of `tag`, `u16` little-endian |
/// | 35              | ZeroKMS key `tag`  | `tag_len`       | required to retrieve the key |
/// | 35 + `tag_len`  | local ciphertext   | rest of buffer  | the vitaminc `LocalCipherText` |
///
/// The keyset id is what lets a leaf be opened without the caller saying
/// which keyset it belongs to: retrieving the data key needs the keyset,
/// and the leaf is self-describing so that a leaf lifted from a tree — what
/// a database column holds — is too.
///
/// The local ciphertext is itself a framed value — vitaminc's leaf wire
/// format, versioned and owned by vitaminc — so the full stored byte string
/// nests two framings, each led by its own version byte:
///
/// ```text
/// ┌─ envelope (stack-encrypt, this table) ──────────────────────────────────────────────┐
/// │ version ‖ keyset_id ‖ iv ‖ tag_len ‖ tag ‖ ┌─ local ciphertext (vitaminc) ───────────┐ │
/// │   0x01                                     │ version ‖ nonce ‖ ciphertext ‖ gcm_tag  │ │
/// │                                            └─────────────────────────────────────────┘ │
/// └─────────────────────────────────────────────────────────────────────────────────────┘
/// ```
///
/// Both version bytes and the keyset id are authenticated under the one GCM
/// tag, each bound by the layer that owns its framing: the envelope version
/// and the keyset id through this crate's leaf-AAD derivation,
/// `PAE("stack-encrypt/leaf", version, keyset_id, derived_aad, tag)`, and
/// the inner version through vitaminc's `Context::for_leaf`, applied inside
/// `Aes256Cipher` to the AAD this crate hands it. Relabel either version
/// byte, or re-point the leaf at another keyset, in storage and the leaf
/// fails authentication rather than parsing under the wrong rules. Parsing
/// is structural only — nothing about a decoded leaf is trusted until it
/// decrypts.
///
/// The `serde` `Serialize`/`Deserialize` derives and
/// [`into_parts`](Self::into_parts) / [`from_parts`](Self::from_parts)
/// remain for callers that manage their own storage format; they carry the
/// same fields, but their wire form is the serialiser's, not a commitment
/// of this crate.
#[derive(Debug, Serialize, Deserialize)]
#[serde(try_from = "SealedValueRepr")]
pub struct SealedValue {
    /// The keyset the data key was minted under; retrieval names it.
    keyset_id: Uuid,
    /// ZeroKMS IV: identifies the data key for retrieval.
    iv: stack_kms::Iv,
    /// ZeroKMS key tag: required to retrieve the key, and bound into the
    /// leaf's AAD so the ciphertext is tied to its data key.
    tag: Vec<u8>,
    /// The leaf sealed by [`vitaminc_aead::aes::Aes256Cipher`] under the data
    /// key: `version ‖ nonce ‖ ciphertext ‖ gcm_tag`.
    ciphertext: LocalCipherText,
}

/// A [`SealedValue`] byte encoding failed to encode or decode. Purely
/// structural — a leaf that *decodes* has proven nothing about integrity
/// (that is the AEAD open's job); a leaf that fails here was never a valid
/// v1 encoding at all.
#[derive(Debug, PartialEq, Eq, thiserror::Error, miette::Diagnostic)]
#[non_exhaustive]
pub enum LeafBytesError {
    /// The leading version byte is not one this build knows how to parse.
    /// (A version this build *does* know, stamped on bytes sealed under a
    /// different version, passes here and fails authentication instead —
    /// the version byte is bound into the leaf AAD.)
    #[error("unknown sealed-leaf format version {0}")]
    #[diagnostic(
        code(stack_encrypt::leaf_version),
        help("The value was sealed by a newer build of stack-encrypt, or the bytes are not a sealed value.")
    )]
    UnknownVersion(u8),
    /// The buffer ends before the fixed-width fields, or before the key tag
    /// the `tag_len` field promises.
    #[error("sealed-leaf bytes are truncated")]
    #[diagnostic(code(stack_encrypt::leaf_truncated))]
    Truncated,
    /// The key tag does not fit the format's `u16` length field. Every
    /// construction site rejects an oversized tag — [`SealedValue::from_parts`]
    /// and `serde` deserialisation with this error, and the seal path (where a
    /// custom [`DataKeySource`](stack_kms::DataKeySource) could return one; real ZeroKMS tags are tens
    /// of bytes) by failing the encrypt — so a live `SealedValue` always
    /// encodes.
    #[error("key tag of {0} bytes exceeds the format's u16 length field")]
    #[diagnostic(code(stack_encrypt::leaf_tag_too_long))]
    TagTooLong(usize),
}

impl crate::ErrorPayload for LeafBytesError {
    fn payload(&self) -> serde_json::Map<String, serde_json::Value> {
        use crate::diagnostic::payload;
        match self {
            Self::UnknownVersion(version) => payload([("version", (*version).into())]),
            Self::TagTooLong(len) => payload([("len", (*len).into())]),
            Self::Truncated => serde_json::Map::new(),
        }
    }
}

impl SealedValue {
    /// The version byte prefixing the frozen byte encoding
    /// ([`to_bytes`](Self::to_bytes)). Also bound into every leaf's AAD (the
    /// private `leaf_aad` derivation): bumping it re-keys authentication, so
    /// old leaves can never be relabelled as the new version (nor new as
    /// old).
    pub const FORMAT_VERSION: u8 = 1;

    /// Encode into the frozen v1 byte layout — see the type-level docs for
    /// the format. The inverse of [`from_bytes`](Self::from_bytes).
    ///
    /// Infallible: every way of building a `SealedValue` rejects a tag too
    /// long for the `u16` length field ([`LeafBytesError::TagTooLong`]), so a
    /// value that exists always encodes.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(self.encoded_len());
        self.write_fields(|bytes| out.extend_from_slice(bytes));
        out
    }

    /// How many bytes [`to_bytes`](Self::to_bytes) returns. The sum cannot
    /// overflow. The tag is at most `u16::MAX` bytes. The ciphertext is one
    /// allocation, so it is at most `isize::MAX` bytes.
    fn encoded_len(&self) -> usize {
        1 + 16 + self.iv.len() + 2 + self.tag.len() + self.ciphertext.as_ref().len()
    }

    /// Hand each field of the frozen v1 byte layout to `write`, in order.
    /// [`to_bytes`](Self::to_bytes) and the transport codec both write
    /// through this, so the two cannot differ.
    fn write_fields(&self, mut write: impl FnMut(&[u8])) {
        // Exact by the `tag_fits_length_field` check every construction site
        // applies — `from_parts`, serde deserialisation, and the seal path
        // (which guards against a `DataKeySource` returning an oversized tag).
        // The saturating fallback is unreachable, and asserted so in tests.
        let tag_len = u16::try_from(self.tag.len()).unwrap_or(u16::MAX);
        debug_assert_eq!(usize::from(tag_len), self.tag.len());
        write(&[Self::FORMAT_VERSION]);
        write(self.keyset_id.as_bytes());
        write(&self.iv);
        write(&tag_len.to_le_bytes());
        write(&self.tag);
        write(self.ciphertext.as_ref());
    }

    /// Decode the frozen v1 byte layout — the inverse of
    /// [`to_bytes`](Self::to_bytes). Structural only: a decoded leaf is
    /// untrusted bytes until it decrypts.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, LeafBytesError> {
        const IV_LEN: usize = 16;

        let (&version, rest) = bytes.split_first().ok_or(LeafBytesError::Truncated)?;
        if version != Self::FORMAT_VERSION {
            return Err(LeafBytesError::UnknownVersion(version));
        }
        if rest.len() < 16 + IV_LEN + 2 {
            return Err(LeafBytesError::Truncated);
        }
        let (keyset_bytes, rest) = rest.split_at(16);
        let keyset_id = Uuid::from_slice(keyset_bytes).map_err(|_| LeafBytesError::Truncated)?;
        let (iv_bytes, rest) = rest.split_at(IV_LEN);
        let mut iv: stack_kms::Iv = [0; IV_LEN];
        iv.copy_from_slice(iv_bytes);
        let (tag_len_bytes, rest) = rest.split_at(2);
        let tag_len = usize::from(u16::from_le_bytes([tag_len_bytes[0], tag_len_bytes[1]]));
        if rest.len() < tag_len {
            return Err(LeafBytesError::Truncated);
        }
        let (tag, ciphertext) = rest.split_at(tag_len);
        Ok(Self {
            keyset_id,
            iv,
            tag: tag.to_vec(),
            ciphertext: LocalCipherText::from(ciphertext.to_vec()),
        })
    }

    /// The one invariant that makes [`to_bytes`](Self::to_bytes) infallible:
    /// the key tag must fit the format's `u16` length field.
    fn tag_fits_length_field(tag: &[u8]) -> Result<(), LeafBytesError> {
        if tag.len() > usize::from(u16::MAX) {
            return Err(LeafBytesError::TagTooLong(tag.len()));
        }
        Ok(())
    }

    /// Rebuild a leaf from its persisted parts — the inverse of
    /// [`into_parts`](Self::into_parts).
    ///
    /// Fails with [`LeafBytesError::TagTooLong`] if `tag` does not fit the
    /// byte format's `u16` length field. Structural only: nothing about the
    /// parts is trusted until the leaf decrypts.
    pub fn from_parts(
        keyset_id: Uuid,
        iv: stack_kms::Iv,
        tag: Vec<u8>,
        ciphertext: Vec<u8>,
    ) -> Result<Self, LeafBytesError> {
        Self::tag_fits_length_field(&tag)?;
        Ok(Self {
            keyset_id,
            iv,
            tag,
            ciphertext: LocalCipherText::from(ciphertext),
        })
    }

    /// Decompose into `(keyset_id, iv, tag, ciphertext)` for persistence.
    pub fn into_parts(self) -> (Uuid, stack_kms::Iv, Vec<u8>, Vec<u8>) {
        (
            self.keyset_id,
            self.iv,
            self.tag,
            self.ciphertext.into_inner().to_vec(),
        )
    }

    /// The keyset this leaf's data key was minted under, and so the one it
    /// is retrieved from. Authenticated: a leaf re-pointed at another
    /// keyset fails to open.
    pub fn keyset_id(&self) -> Uuid {
        self.keyset_id
    }

    /// The ZeroKMS IV identifying this leaf's data key.
    pub fn iv(&self) -> &stack_kms::Iv {
        &self.iv
    }

    /// The ZeroKMS key tag.
    pub fn tag(&self) -> &[u8] {
        &self.tag
    }

    /// The sealed bytes (`version ‖ nonce ‖ ciphertext ‖ gcm_tag`).
    pub fn ciphertext(&self) -> &[u8] {
        self.ciphertext.as_ref()
    }
}

impl Clone for SealedValue {
    fn clone(&self) -> Self {
        Self {
            keyset_id: self.keyset_id,
            iv: self.iv,
            tag: self.tag.clone(),
            ciphertext: LocalCipherText::from(self.ciphertext.as_ref().to_vec()),
        }
    }
}

/// The transport codec writes a sealed value as its frozen v1 byte layout,
/// the bytes [`SealedValue::to_bytes`] returns, straight into its output.
/// So a tree of sealed values is encoded as it is, with no second tree of
/// byte strings. To read one back, give [`SealedValue::from_bytes`] to
/// [`decode_ciphertext_with`](recipher_frame::decode_ciphertext_with) as the
/// leaf reader.
impl recipher_frame::EncodeLeaf for SealedValue {
    fn leaf_len(&self) -> usize {
        self.encoded_len()
    }

    fn write_leaf(&self, out: &mut recipher_frame::LeafWriter<'_>) {
        self.write_fields(|bytes| out.write(bytes));
    }
}

/// [`SealedValue::from_bytes`] as a std conversion — the same decoder, for
/// callers who prefer the std trait.
impl TryFrom<&[u8]> for SealedValue {
    type Error = LeafBytesError;

    fn try_from(bytes: &[u8]) -> Result<Self, Self::Error> {
        Self::from_bytes(bytes)
    }
}

/// Deserialisation shadow for [`SealedValue`]: `serde` bypasses
/// [`SealedValue::from_parts`], so the tag-length invariant
/// [`to_bytes`](SealedValue::to_bytes) relies on is re-checked here. Same
/// field names as the derive, so the wire form is unchanged.
#[derive(Deserialize)]
#[serde(rename = "SealedValue")]
struct SealedValueRepr {
    keyset_id: Uuid,
    iv: stack_kms::Iv,
    tag: Vec<u8>,
    ciphertext: LocalCipherText,
}

impl TryFrom<SealedValueRepr> for SealedValue {
    type Error = LeafBytesError;

    fn try_from(repr: SealedValueRepr) -> Result<Self, Self::Error> {
        let SealedValueRepr {
            keyset_id,
            iv,
            tag,
            ciphertext,
        } = repr;
        Self::tag_fits_length_field(&tag)?;
        Ok(Self {
            keyset_id,
            iv,
            tag,
            ciphertext,
        })
    }
}

/// A leaf with its retrieved data key bound alongside. Produced by
/// [`bind_keys`] once the batched `retrieve_keys` call has returned; opened
/// by [`BoundKeys`] under the AAD vitaminc's walk derives for its place.
pub(crate) struct KeyedLeaf {
    leaf: SealedValue,
    key: DataKey,
}

/// [`StackCipherText`] with a [`DataKey`] zipped onto every keyed leaf.
pub(crate) type KeyedCipherText = Node<KeyedLeaf>;

/// Zip retrieved keys onto the tree in the same depth-first order the
/// target layer requested them (`retrieve_requests`), so each leaf carries
/// its own key and opening it makes no assumption about the order vitaminc
/// visits leaves in.
pub(crate) fn bind_keys(
    ciphertext: StackCipherText,
    keys: &mut impl Iterator<Item = DataKey>,
) -> Result<KeyedCipherText, Unspecified> {
    fn bind(
        leaf: SealedValue,
        keys: &mut impl Iterator<Item = DataKey>,
    ) -> Result<KeyedLeaf, Unspecified> {
        let key = keys.next().ok_or(Unspecified)?;
        Ok(KeyedLeaf { leaf, key })
    }

    match ciphertext {
        CipherText::Single(leaf) => Ok(CipherText::Single(bind(leaf, keys)?)),
        CipherText::EmptySequence(leaf) => Ok(CipherText::EmptySequence(bind(leaf, keys)?)),
        CipherText::EmptyMap(leaf) => Ok(CipherText::EmptyMap(bind(leaf, keys)?)),
        CipherText::Sequence(items) => {
            let mut out = Vec::with_capacity(items.len());
            for item in items {
                out.push(bind_keys(item, keys)?);
            }
            Ok(CipherText::Sequence(out))
        }
        CipherText::Map(entries) => {
            let mut out = Vec::with_capacity(entries.len());
            for (k, v) in entries {
                out.push((k, bind_keys(v, keys)?));
            }
            Ok(CipherText::Map(out))
        }
        CipherText::Passthrough(value) => Ok(CipherText::Passthrough(value)),
    }
}

// =============================================================================
// Pending tree — planned synchronously, sealed asynchronously
// =============================================================================

/// A value planned for sealing: vitaminc's tree of pending leaves, each
/// holding its tagged plaintext and the AAD its place in the value derives,
/// with no ZeroKMS I/O done yet. [`into_pending`](Self::into_pending)
/// turns it into a [`StackCipherText`].
///
/// [`plan`](Self::plan) walks the value once, through vitaminc's
/// `EncryptSink`, which owns every container rule (element and entry AAD,
/// the empty markers, duplicate keys, a container with nothing sealed in
/// it). This crate decides only where each leaf's key comes from.
pub struct PendingStackCipherText(Node<Pending>);

impl PendingStackCipherText {
    /// Plan `value` for sealing under `context`. No key is requested.
    ///
    /// A value vitaminc refuses to encrypt as given (a map with a repeated
    /// key, a container whose every child is a passthrough, a nesting deeper
    /// than the transport carries) is [`Error::Aead`], as it is when the
    /// value is sealed in one step.
    pub fn plan<'a, P: Encrypt>(value: P, context: impl IntoAad<'a>) -> Result<Self, Error> {
        vitaminc_aead::plan::<_, Unspecified, _>(value, context)
            .map(Self)
            .map_err(|_| Error::Aead)
    }

    /// Number of leaves that need a ZeroKMS data key: every leaf, the empty
    /// markers included; a passthrough needs none.
    pub(crate) fn key_count(&self) -> usize {
        fn count(node: &Node<Pending>) -> usize {
            match node {
                CipherText::Single(_) | CipherText::EmptySequence(_) | CipherText::EmptyMap(_) => 1,
                CipherText::Sequence(items) => items.iter().map(count).sum(),
                CipherText::Map(entries) => entries.iter().map(|(_, v)| count(v)).sum(),
                CipherText::Passthrough(_) => 0,
            }
        }
        count(&self.0)
    }

    /// Seal the whole tree. The result is a
    /// [`Pending`](crate::target::Pending). Awaiting it generates one data
    /// key for each keyed leaf, then seals every leaf. All the keys come
    /// from one batched ZeroKMS call, under the [`Descriptor`] of `context`.
    /// A tree that has only passthrough leaves makes no call.
    ///
    /// `context` is the context the tree was planned under — the value passed to
    /// [`plan`](Self::plan), in the same shape (see the
    /// [descriptor docs](crate::descriptor)). The tree itself only carries
    /// the *derived* per-leaf AADs, so the root is named here; nothing can
    /// check that the two agree, which is why [`KeysetCipher::encrypt_tree`], which
    /// does both steps from one value, is the form to prefer.
    ///
    /// Await the result. To send audit metadata with the key request, call
    /// [`.audit(..)`](crate::Pending::audit) on the result first.
    ///
    /// A caller can have *several* trees that were planned independently,
    /// such as one for each record field in a language binding. Merge them
    /// with [`Pending::zip`](crate::target::Pending::zip) or
    /// [`Pending::all`](crate::target::Pending::all). The whole assembly
    /// then seals in **one** batched `generate_keys` call.
    ///
    /// This method settles through [`seal_pending`](crate::target), the
    /// request carrier of the target layer. `encrypt_into_with_context`
    /// into a `StackCipherText` settles through it too. So a tree is sealed
    /// in one way, through one path to ZeroKMS.
    ///
    /// **Context contract.** The cipher-directed path deliberately accepts
    /// *any* AAD, including none at all (`()`) — it mirrors
    /// `Aes256Cipher`, where AAD-less sealing is a legitimate AEAD use,
    /// opened symmetrically by [`StackCipher::decrypt`]. But a tree that
    /// will be opened through the target layer's
    /// [`DecryptSource`](crate::target::DecryptSource) — a per-field record
    /// assembly in an FFI front-end, say — is bound by that layer's rule: it
    /// opens only under a [`NonEmpty`](crate::NonEmpty) context, so seal
    /// under one here (a `NonEmpty<T>` is an [`IntoContext`] like any other, and
    /// encodes exactly as `T` does) or the ciphertext can never be read that
    /// way.
    pub fn into_pending<'c, 'a, K>(
        self,
        cipher: &'a KeysetCipher<'_, K>,
        context: impl IntoContext<'c>,
    ) -> crate::target::Pending<'a, StackCipherText, K> {
        let context = context.into_context();
        crate::target::seal_pending(cipher, self, Descriptor::from_piece(&context))
            .under_context(context.clone().into_owned(), context.into_owned())
    }

    /// Seal under `keyset_id`, drawing one key per leaf from `keys` in
    /// vitaminc's walk order. A leaf with no key left is refused.
    pub(crate) fn seal_with(
        self,
        keyset_id: Uuid,
        mut keys: impl Iterator<Item = DataKeyWithTag>,
    ) -> Result<StackCipherText, Unspecified> {
        let minted = MintedKeys {
            keyset_id,
            keys: RefCell::new(&mut keys),
        };
        seal_all(&minted, self.0).map_err(|_| Unspecified)
    }
}

// =============================================================================
// Leaf crypto
// =============================================================================

/// Build the per-leaf vitaminc cipher from a ZeroKMS data key.
///
/// Each leaf has its own data key, so each leaf gets its own
/// [`Aes256Cipher`] (and with it a fresh random nonce — the ZeroKMS IV is a
/// key identifier only, never reused as a nonce).
fn leaf_cipher(key: &DataKey) -> Result<Aes256Cipher, Unspecified> {
    // `Key::from` moves the 32 bytes straight into a `Protected`; the source
    // `DataKey` is wiped on its own drop.
    Aes256Cipher::new(&AesKey::from(*key.key()))
}

/// Derives the effective AAD every leaf is sealed against — and opened
/// under — binding the caller's derived AAD, the ZeroKMS key `tag`, the
/// keyset the key was minted under, and the [`SealedValue::FORMAT_VERSION`]
/// byte that prefixes the leaf's frozen byte encoding.
///
/// The labelled five-piece PAE can never collide with a caller's own
/// composite AAD (a tuple encodes with no leading domain label) or with
/// vitaminc's internal derivations (different labels). Binding the format
/// version and the keyset id under the tag is what makes those bytes in
/// [`SealedValue::to_bytes`] more than parse hints: bytes relabelled with a
/// different version fail verification instead of selecting different
/// parsing and derivation rules — mirroring vitaminc's `Context::for_leaf`,
/// which binds the *inner* [`LocalCipherText`] wire version the same way —
/// and a leaf re-pointed at another keyset fails verification instead of
/// asking that keyset for a key it never minted.
///
/// The domain label deliberately carries no `/v1` suffix: the version is a
/// *parameter* here, not part of the label.
///
/// # Breaking change
///
/// This derivation has changed twice while the crate is `publish = false`
/// (an unlabelled `PAE(aad, tag)` tuple; then a four-piece labelled form
/// without the keyset id), each time without a version bump, because only
/// dev-persisted data existed. A leaf sealed under an earlier form fails
/// authentication in `open_leaf` with a plain AEAD error, indistinguishable
/// from tampering; re-encrypt anything that matters.
fn leaf_aad(aad: &Context<'_>, keyset_id: Uuid, tag: &[u8]) -> Context<'static> {
    const LEAF_AAD_DOMAIN: &[u8] = b"stack-encrypt/leaf";
    Context::pae(&[
        LEAF_AAD_DOMAIN,
        &[SealedValue::FORMAT_VERSION],
        keyset_id.as_bytes(),
        aad.as_bytes(),
        tag,
    ])
}

/// Seal one leaf's tagged plaintext under a freshly generated data key.
///
/// The AAD is the [`leaf_aad`] derivation of the AAD vitaminc derived for
/// the leaf's place, the keyset the key was minted under, and the key
/// `tag` — `tag` is always bound, so the leaf is cryptographically tied to
/// its ZeroKMS data key.
fn seal_leaf(
    plaintext: Protected<Vec<u8>>,
    aad: &Context<'_>,
    keyset_id: Uuid,
    key: DataKeyWithTag,
) -> Result<SealedValue, Unspecified> {
    // The `DataKeySource` is caller-supplied, so the key tag is not trusted
    // to fit the frozen byte format's `u16` length field: an oversized tag
    // must fail here — the last construction site — or `to_bytes` would emit
    // a length field that no longer frames the tag and `from_bytes` would
    // stop inverting it.
    SealedValue::tag_fits_length_field(&key.tag).map_err(|_| Unspecified)?;
    let iv = key.key.iv;
    let cipher = leaf_cipher(&key.key)?;
    let ciphertext = cipher.seal(plaintext, &leaf_aad(aad, keyset_id, &key.tag))?;
    Ok(SealedValue {
        keyset_id,
        iv,
        tag: key.tag,
        ciphertext,
    })
}

/// Open one keyed leaf under `aad`, returning its tagged plaintext.
fn open_leaf(keyed: KeyedLeaf, aad: &Context<'_>) -> Result<Protected<Vec<u8>>, Unspecified> {
    let KeyedLeaf { leaf, key } = keyed;
    let cipher = leaf_cipher(&key)?;
    cipher.open(leaf.ciphertext, &leaf_aad(aad, leaf.keyset_id, &leaf.tag))
}

// =============================================================================
// The vitaminc ciphers: one leaf at a time, keys already in hand
// =============================================================================

/// The sealing half of this crate's vitaminc [`Cipher`]: seals each leaf
/// under the next of a batch of data keys ZeroKMS has already generated,
/// in the order vitaminc's [`seal_all`] visits the leaves.
///
/// The batch is fetched before the walk, in one `generate_keys` call per
/// pending (see [`PendingStackCipherText::into_pending`]), so the walk itself is
/// synchronous. A leaf for which no key is left is refused.
struct MintedKeys<'k, I> {
    keyset_id: Uuid,
    keys: RefCell<&'k mut I>,
}

impl<I: Iterator<Item = DataKeyWithTag>> Cipher for MintedKeys<'_, I> {
    type Leaf = SealedValue;
    type Error = Unspecified;

    fn seal(
        &self,
        plaintext: Protected<Vec<u8>>,
        aad: &Context<'_>,
    ) -> Result<SealedValue, Unspecified> {
        let key = self.keys.borrow_mut().next().ok_or(Unspecified)?;
        seal_leaf(plaintext, aad, self.keyset_id, key)
    }

    /// Opening goes through [`BoundKeys`], whose leaves carry their
    /// retrieved keys. A minted key is never used to open.
    fn open(&self, _: SealedValue, _: &Context<'_>) -> Result<Protected<Vec<u8>>, Unspecified> {
        Err(Unspecified)
    }
}

/// The opening half of this crate's vitaminc [`Cipher`]: opens a leaf
/// whose retrieved data key [`bind_keys`] has already bound to it, under
/// the AAD vitaminc's walk derives for the leaf's place. vitaminc then
/// checks the empty markers and the container rules and hands each
/// scalar to the sink, so the decrypt side has one definition of the
/// per-node AAD, shared with every other vitaminc cipher.
pub(crate) struct BoundKeys;

impl Cipher for BoundKeys {
    type Leaf = KeyedLeaf;
    type Error = Unspecified;

    /// Sealing goes through [`MintedKeys`]: a leaf is sealed under a key
    /// generated for it, never one retrieved for another leaf.
    fn seal(&self, _: Protected<Vec<u8>>, _: &Context<'_>) -> Result<KeyedLeaf, Unspecified> {
        Err(Unspecified)
    }

    fn open(&self, leaf: KeyedLeaf, aad: &Context<'_>) -> Result<Protected<Vec<u8>>, Unspecified> {
        open_leaf(leaf, aad)
    }
}

/// Open a key-bound tree into `T` under `aad`. A wrong key or AAD, a
/// tampered leaf or marker, and a malformed tree are [`Error::Aead`]. A tree
/// that opens but holds a value that is not a `T` is [`Error::OpenedType`]:
/// every leaf authenticated, so it was sealed as another type, not altered.
///
/// Each leaf authenticates on its own, under its context and its place's
/// AAD (a map entry's key). Which entries a map holds and the order of a
/// sequence are deliberately not authenticated: stored values map to rows
/// and columns that a database returns in any order and a query selects in
/// part. A refusal of a container's shape is therefore `OpenedType` like any
/// other, not `Aead`. Authenticating membership may suit other uses later;
/// it is not what this crate does.
pub(crate) fn open_keyed<'a, T: Decrypt>(
    keyed: KeyedCipherText,
    aad: impl IntoAad<'a>,
) -> Result<T, Error> {
    vitaminc_aead::decrypt(&BoundKeys, keyed, aad).map_err(opened_error::<T>)
}

/// What a failed open is to the caller. Only the sink's refusal is told
/// apart, and only by the type it wanted: the `DecodeError` itself can name
/// a map key, which is not repeated.
fn opened_error<T>(error: DecryptError<DecodeError, Unspecified>) -> Error {
    match error {
        DecryptError::Sink(DecodeError::Expected(expected)) => Error::OpenedType { expected },
        DecryptError::Sink(_) => Error::OpenedType {
            expected: std::any::type_name::<T>(),
        },
        _ => Error::Aead,
    }
}

/// Tests of the credentials each `init` uses. None of them reaches the
/// network: each stops before or at the first ZeroKMS request.
///
/// Every test that reads the `CS_*` variables sets them through `temp_env`.
/// `temp_env` runs such tests one at a time and restores the variables
/// afterwards. `CS_CONFIG_PATH` names an empty temporary directory, so the
/// developer's own profile is never read.
#[cfg(test)]
#[cfg(all(feature = "http", not(target_arch = "wasm32")))]
mod credential_tests {
    use super::*;
    use stack_auth::{AuthError, AuthStrategyFn, ServiceToken};
    use stack_kms::{ClientKey, KeyProviderError, StaticKeyProvider};
    use std::future::Future;
    use std::sync::atomic::{AtomicUsize, Ordering};

    /// An empty temporary profile directory, removed when dropped.
    struct TempDir(std::path::PathBuf);

    impl TempDir {
        fn new() -> Self {
            let dir = std::env::temp_dir().join(format!("stack-encrypt-{}", Uuid::new_v4()));
            std::fs::create_dir_all(&dir).unwrap();
            Self(dir)
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn the_temp_profile_directory_is_removed_when_dropped() {
        let dir = TempDir::new();
        let path = dir.0.clone();
        assert!(path.exists(), "the profile directory was not created");

        drop(dir);

        assert!(!path.exists(), "temp profile directory was left behind");
    }

    /// Runs `future` to completion with the given `CS_CLIENT_ID`,
    /// `CS_CLIENT_KEY`, and `CS_WORKSPACE_CRN`. The profile directory is
    /// empty. Every other variable the credential lookup reads is unset.
    fn run_with_env<F: Future>(
        client_id_and_key: Option<&str>,
        workspace_crn: Option<&str>,
        future: impl FnOnce() -> F,
    ) -> F::Output {
        let profile = TempDir::new();
        temp_env::with_vars(
            [
                ("CS_CLIENT_ID", client_id_and_key),
                ("CS_CLIENT_KEY", client_id_and_key),
                ("CS_WORKSPACE_CRN", workspace_crn),
                ("CS_CONFIG_PATH", profile.0.to_str()),
                ("CS_CLIENT_ACCESS_KEY", None),
                ("CS_ZEROKMS_HOST", None),
                ("CS_VITUR_HOST", None),
            ],
            || {
                tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                    .unwrap()
                    .block_on(future())
            },
        )
    }

    type RefusingStrategy = AuthStrategyFn<
        Box<dyn Fn() -> std::future::Ready<Result<ServiceToken, AuthError>> + Send + Sync>,
    >;

    /// A strategy that never has a token, and counts how often it is asked
    /// for one. A cipher built from it stops at its first ZeroKMS request.
    fn refusing() -> (Arc<AtomicUsize>, RefusingStrategy) {
        let asked = Arc::new(AtomicUsize::new(0));
        let counter = Arc::clone(&asked);
        let strategy = AuthStrategyFn::new(Box::new(move || {
            counter.fetch_add(1, Ordering::SeqCst);
            std::future::ready(Err(AuthError::NotAuthenticated(
                stack_auth::NotAuthenticated,
            )))
        }) as Box<dyn Fn() -> _ + Send + Sync>);
        (asked, strategy)
    }

    /// A key provider that has no key, and counts how often it is asked for
    /// one.
    struct NoKey(Arc<AtomicUsize>);

    impl KeyProvider for NoKey {
        async fn client_key(&self) -> Result<ClientKey, KeyProviderError> {
            self.0.fetch_add(1, Ordering::SeqCst);
            Err(KeyProviderError::NotConfigured(
                "no key in this test".into(),
            ))
        }
    }

    /// The builder error inside an [`Error::Config`].
    fn builder_error(error: &Error) -> &stack_kms::StackKmsBuilderError {
        match error {
            Error::Config(source) => source
                .downcast_ref::<stack_kms::StackKmsBuilderError>()
                .unwrap_or_else(|| panic!("expected a StackKmsBuilderError, got: {source:?}")),
            other => panic!("expected Error::Config, got: {other:?}"),
        }
    }

    fn is_the_strategys_refusal(result: &Result<(), Error>) -> bool {
        matches!(
            result,
            Err(Error::Kms(stack_kms::Error::Auth(
                AuthError::NotAuthenticated(_)
            )))
        )
    }

    mod auth_strategy {
        use super::*;

        #[test]
        fn init_is_send() {
            fn assert_send<T: Send>(_: &T) {}
            let (_asked, strategy) = refusing();
            let init = StackCipher::builder()
                .auth_strategy(strategy)
                .key_provider(StaticKeyProvider::new(ClientKey::generate_for_test()))
                .init();
            assert_send(&init);
        }

        #[test]
        fn the_given_strategy_makes_the_first_request() {
            let (asked, strategy) = refusing();
            let provider = StaticKeyProvider::new(ClientKey::generate_for_test());

            let result = run_with_env(None, None, || {
                StackCipher::builder()
                    .auth_strategy(strategy)
                    .key_provider(provider)
                    .init()
            })
            .map(|_| ());

            assert!(
                is_the_strategys_refusal(&result),
                "the strategy's refusal must be returned, got: {result:?}"
            );
            assert_eq!(
                asked.load(Ordering::SeqCst),
                1,
                "the request that loads the default keyset asks for one token"
            );
        }

        #[test]
        fn the_client_key_in_the_environment_is_not_read() {
            // Reading these values would fail `init` with `Error::Config`.
            let (_asked, strategy) = refusing();
            let provider = StaticKeyProvider::new(ClientKey::generate_for_test());

            let result = run_with_env(Some("not-a-client-key"), None, || {
                StackCipher::builder()
                    .auth_strategy(strategy)
                    .key_provider(provider)
                    .init()
            })
            .map(|_| ());

            assert!(
                is_the_strategys_refusal(&result),
                "only the given provider's key must be used, got: {result:?}"
            );
        }

        #[test]
        fn a_provider_with_no_key_is_a_config_error_before_any_token() {
            let (asked, strategy) = refusing();
            let key_asked = Arc::new(AtomicUsize::new(0));
            let provider = NoKey(Arc::clone(&key_asked));

            let error = run_with_env(None, None, || {
                StackCipher::builder()
                    .auth_strategy(strategy)
                    .key_provider(provider)
                    .init()
            })
            .map(|_| ())
            .unwrap_err();

            assert!(
                matches!(
                    builder_error(&error),
                    stack_kms::StackKmsBuilderError::KeyProvider(KeyProviderError::NotConfigured(
                        _
                    ))
                ),
                "the provider's error must be returned, got: {error:?}"
            );
            assert_eq!(
                key_asked.load(Ordering::SeqCst),
                1,
                "the provider is asked once"
            );
            assert_eq!(
                asked.load(Ordering::SeqCst),
                0,
                "no token is asked for without a client key"
            );
        }

        #[test]
        fn the_builder_settings_are_kept() {
            let (_asked, strategy) = refusing();

            let size = NonZeroUsize::new(7).unwrap();
            let name_ttl = Duration::from_secs(11);

            let builder = StackCipher::builder()
                .keyset_cache_size(size)
                .keyset_name_ttl(name_ttl)
                .auth_strategy(strategy)
                .key_provider(StaticKeyProvider::new(ClientKey::generate_for_test()));

            assert_eq!(builder.cache_size, size, "the cache size must be kept");
            assert_eq!(builder.name_ttl, name_ttl, "the name TTL must be kept");
        }
    }

    mod auth_strategy_that_takes_a_credential {
        use super::*;
        use stack_auth::{CredentialAuthStrategy, SecretToken};

        /// What a [`TakesCredential`] strategy was asked for.
        #[derive(Default)]
        struct Asks {
            with_credential: Mutex<Vec<String>>,
        }

        impl Asks {
            fn with_credential(&self) -> Vec<String> {
                self.with_credential.lock().unwrap().clone()
            }
        }

        /// A strategy with no credential of its own: each call brings one,
        /// and there is no way to ask it for a token without one. It
        /// records every ask. It never has a token, so a cipher built from
        /// it stops at its first ZeroKMS request.
        struct TakesCredential(Arc<Asks>);

        impl stack_auth::StrategyKind for &TakesCredential {
            type Kind = stack_auth::CredentialPerCall;
        }

        impl CredentialAuthStrategy for &TakesCredential {
            async fn get_token_with_credential(
                self,
                credential: SecretToken,
            ) -> Result<ServiceToken, AuthError> {
                self.0
                    .with_credential
                    .lock()
                    .unwrap()
                    .push(credential.as_str().to_string());
                Err(AuthError::NotAuthenticated(stack_auth::NotAuthenticated))
            }
        }

        fn takes_credential() -> (Arc<Asks>, TakesCredential) {
            let asks = Arc::new(Asks::default());
            (Arc::clone(&asks), TakesCredential(asks))
        }

        /// A key provider that has a key, and counts how often it is asked
        /// for one.
        struct HasKey(Arc<AtomicUsize>);

        impl KeyProvider for HasKey {
            async fn client_key(&self) -> Result<ClientKey, KeyProviderError> {
                self.0.fetch_add(1, Ordering::SeqCst);
                Ok(ClientKey::generate_for_test())
            }
        }

        #[test]
        fn init_returns_a_cipher_that_has_loaded_no_keyset() {
            let (asks, strategy) = takes_credential();
            let key_asked = Arc::new(AtomicUsize::new(0));
            let provider = HasKey(Arc::clone(&key_asked));

            let cipher = run_with_env(None, None, || {
                StackCipher::builder()
                    .auth_strategy(strategy)
                    .key_provider(provider)
                    .init()
            })
            .expect("init needs no token from a strategy that has none of its own");

            assert!(
                format!("{cipher:?}").contains("default_keyset_id: None"),
                "no keyset is loaded yet, got: {cipher:?}"
            );
            assert_eq!(
                key_asked.load(Ordering::SeqCst),
                1,
                "the provider is asked once"
            );
            assert!(
                asks.with_credential().is_empty(),
                "init has no credential, so it asks for no token"
            );
        }

        #[test]
        fn the_first_credential_is_the_one_the_strategy_is_asked_with() {
            let (asks, strategy) = takes_credential();
            let provider = StaticKeyProvider::new(ClientKey::generate_for_test());

            let (result, debug) = run_with_env(None, None, || async move {
                let cipher = StackCipher::builder()
                    .auth_strategy(strategy)
                    .key_provider(provider)
                    .init()
                    .await
                    .expect("init needs no token from a strategy that has none of its own");
                let result = cipher
                    .default_keyset()
                    .keyset_id()
                    .with_credential(SecretToken::new("alice.jwt"))
                    .await
                    .map(|_| ());
                (result, format!("{cipher:?}"))
            });

            assert!(
                is_the_strategys_refusal(&result),
                "the strategy's refusal must be returned, got: {result:?}"
            );
            assert_eq!(
                asks.with_credential(),
                ["alice.jwt"],
                "the default keyset is loaded with the credential given"
            );
            assert!(
                debug.contains("default_keyset_id: None"),
                "a refused load leaves the default keyset unloaded, got: {debug}"
            );
        }
    }

    mod with_detected_credentials {
        use super::*;

        #[test]
        fn given_no_credentials_is_not_authenticated() {
            let error = run_with_env(None, None, StackCipher::with_detected_credentials)
                .map(|_| ())
                .unwrap_err();

            assert!(
                matches!(
                    builder_error(&error),
                    stack_kms::StackKmsBuilderError::Auth(AuthError::NotAuthenticated(_))
                ),
                "no access key and no session is detected, got: {error:?}"
            );
        }

        #[test]
        fn given_an_unparseable_cs_workspace_crn_is_invalid_crn() {
            let error = run_with_env(
                None,
                Some("not-a-crn"),
                StackCipher::with_detected_credentials,
            )
            .map(|_| ())
            .unwrap_err();

            assert!(
                matches!(
                    builder_error(&error),
                    stack_kms::StackKmsBuilderError::Auth(AuthError::InvalidCrn(_))
                ),
                "an unparseable CRN is reported, not ignored, got: {error:?}"
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A failed open is `Aead` unless the leaves authenticated and only the
    /// sink refused: then it is `OpenedType`, naming the kind the sink
    /// wanted, or the target type when the refusal names no kind (and never
    /// the map key a refusal can carry).
    #[test]
    fn only_a_sink_refusal_is_told_apart_from_aead() {
        let opened = |error| opened_error::<u32>(error);
        assert!(matches!(
            opened(DecryptError::Sink(DecodeError::Expected("i32"))),
            Error::OpenedType { expected: "i32" }
        ));
        for refusal in [
            DecodeError::MissingField("age"),
            DecodeError::unknown_key("ssn"),
            DecodeError::duplicate_key("ssn"),
        ] {
            assert!(matches!(
                opened(DecryptError::Sink(refusal)),
                Error::OpenedType { expected: "u32" }
            ));
        }
        for failure in [
            DecryptError::Cipher(Unspecified),
            DecryptError::Auth,
            DecryptError::Malformed,
        ] {
            assert!(matches!(opened(failure), Error::Aead));
        }
    }

    /// Through a real open: a leaf of another kind, and a container whose
    /// shape the target refuses, are both `OpenedType`. Membership and order
    /// are not authenticated, by design (see `open_keyed`), so a container
    /// the target cannot read is a shape mismatch, not tampering.
    #[tokio::test]
    async fn a_leaf_or_a_container_of_another_shape_is_opened_type() {
        let cipher = StackCipher::builder()
            .kms(stack_kms::FakeDataKeySource::new())
            .init()
            .await
            .unwrap();
        let keyset = cipher.default_keyset();
        let leaf = keyset.encrypt_tree(7u32, "users/age").await.unwrap();
        let opened: Result<String, _> = cipher.decrypt(leaf, "users/age").await;
        assert!(
            matches!(opened, Err(Error::OpenedType { .. })),
            "{opened:?}"
        );
        let seq = keyset
            .encrypt_tree(vec![7u32, 8], "users/age")
            .await
            .unwrap();
        let opened: Result<u32, _> = cipher.decrypt(seq, "users/age").await;
        assert!(
            matches!(opened, Err(Error::OpenedType { .. })),
            "{opened:?}"
        );
    }

    /// A cipher's `Debug` — and a keyset handle's — names the keyset and the
    /// source's type and stops there: the cache behind a cipher holds every
    /// loaded keyset's index key, a handle carries its keyset's, and the
    /// backend holds the credentials.
    #[tokio::test]
    async fn debug_shows_the_keyset_and_the_source_type_only() {
        let cipher = StackCipher::builder()
            .kms(stack_kms::FakeDataKeySource::new())
            .init()
            .await
            .unwrap();
        let keyset = cipher.default_keyset();
        let keyset_id = keyset.keyset_id().await.unwrap().to_string();

        for (debug, type_name) in [
            (format!("{cipher:?}"), "StackCipher {"),
            (format!("{keyset:?}"), "KeysetCipher {"),
        ] {
            assert!(debug.starts_with(type_name), "{debug}");
            assert!(debug.contains(&keyset_id), "{debug}");
            assert!(debug.contains("FakeDataKeySource"), "{debug}");
            assert!(debug.ends_with(", .. }"), "non-exhaustive: {debug}");
        }
    }

    /// Each half of the cipher does one thing: a minted key never opens a
    /// leaf, and a key bound to a leaf for opening never seals one.
    #[test]
    fn each_half_of_the_cipher_refuses_the_other_halfs_work() {
        let leaf =
            SealedValue::from_parts(Uuid::nil(), [0; 16], vec![1; 4], vec![2; 32]).expect("a leaf");
        let mut keys = std::iter::empty::<DataKeyWithTag>();
        let minted = MintedKeys {
            keyset_id: Uuid::nil(),
            keys: RefCell::new(&mut keys),
        };
        let aad = Context::from_encoded(b"aad");
        assert!(minted.open(leaf, &aad).is_err(), "a minted key never opens");
        assert!(
            minted.seal(Protected::new(vec![1]), &aad).is_err(),
            "and seals nothing once the batch is spent"
        );
        assert!(
            BoundKeys.seal(Protected::new(vec![1]), &aad).is_err(),
            "a bound key never seals"
        );
    }

    /// Byte-level pin for the [`leaf_aad`] derivation. This is part of the
    /// frozen leaf format: a change to the domain label, the version byte,
    /// the keyset id's place, the piece order, or the PAE framing makes
    /// every stored leaf fail authentication, so it must be deliberate —
    /// and, once anything is stored, must come with a
    /// [`SealedValue::FORMAT_VERSION`] bump, which this pin forces into view.
    #[test]
    fn leaf_aad_bytes_are_pinned() {
        let keyset = Uuid::from_bytes(*b"keyset-fixture16");
        let aad = leaf_aad(&Context::from_encoded(b"caller-aad"), keyset, b"key-tag");
        let hex: String = aad.as_bytes().iter().map(|b| format!("{b:02x}")).collect();
        // PAE: LE64 count (5) ‖ per piece LE64 length ‖ piece, the pieces
        // being "stack-encrypt/leaf", [FORMAT_VERSION], the keyset id's 16
        // bytes, the caller AAD, and the key tag.
        assert_eq!(
            hex,
            "05000000000000001200000000000000737461636b2d656e63727970742f6c65616601000000000000000110000000000000006b65797365742d6669787475726531360a0000000000000063616c6c65722d61616407000000000000006b65792d746167"
        );
    }
}
