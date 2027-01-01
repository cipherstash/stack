//! Searchable Encrypted Metadata (SEM) term types.
//!
//! Index terms are stored alongside a
//! [`StackCipherText`](crate::StackCipherText) so encrypted values can be
//! queried without decryption. Each term type implements
//! [`EncryptTarget`](crate::EncryptTarget), so the usual entry point is
//! target-directed:
//!
//! ```text
//! let term: EqualityTerm = value.encrypt_into_with_context(&cipher, nonempty!("users").with("email")).await?;
//! ```
//!
//! * [`EqualityTerm`] — a PRF of the whole value; exact-match queries.
//! * [`MatchTerms`] — the value is tokenized locally, each token is PRF'd, and
//!   the outputs fold into Bloom-filter bit positions; full-text match
//!   queries. Tokenizer/filter parameters are a *type-level* config
//!   ([`MatchConfig`]) so write-time and query-time terms agree by
//!   construction.
//! * [`OreTerm`] / [`OpeTerm`] — CLLW order-revealing / order-preserving
//!   ciphertexts produced *inside the PRF visitor* from a per-context key
//!   derived through the PRF; range queries. A `Between` query sends both
//!   bounds' terms as one [`RangeQuery`].
//!
//! Every term type here is built on exactly one thing the cipher exposes
//! publicly — its PRF ([`KeysetCipher::with_prf`], keyed by the index key of the
//! keyset the handle is bound to). These core implementations own term
//! generation; downstream storage types can wrap the supported operations or
//! consume their native output with a visitor (see [`target`](crate::target)).
//! Terms bind to a keyset the way sealed values do: a term derived through
//! one tenant's [`KeysetCipher`] compares only against terms derived through
//! the same keyset.
//!
//! A term that your app stores comes from a target. A term does not have
//! to share its ciphertext's context. A type that needs the two under one
//! context ties them together. A derived record does it for its fields.
//! An [`Encrypted`](crate::target::Encrypted) does it too. A bare term
//! target, such as [`EqualityTerm`], takes the context you give it and
//! seals no ciphertext.
//!
//! A query must be built in the same domain as the stored term it
//! searches. The field's reference does this, such as
//! `EncryptedUser::EMAIL.eq(..)` or `EncryptedUser::NAME.matches(..)`: it
//! supplies the field's index, options, and context. A query target run on
//! its own, such as [`matching_query`](crate::target::matching_query), takes
//! its context from you, so pass the stored term's context. Not all query
//! terms are the same as the stored terms. With
//! [`MatchOptions::short_words`] on, a bare [`MatchTerms`] is a stored
//! filter, not a query.
//!
//! A target, and a field query's `.encrypt(&keyset)`, each return a
//! [`Pending`]. A term needs no data key. Under the local HMAC backend, the
//! pending makes no request, so it settles without a ZeroKMS call. A
//! backend that derives terms at ZeroKMS settles the term through the same
//! pending.
//!
//! # PRF backends, visitors, and the 2-party future
//!
//! The PRF backend produces **blocks**; a [`PrfVisitor`] shapes blocks into
//! the term (`EqualityVisitor`, `BloomVisitor`, `OreVisitor`, `OpeVisitor` —
//! all private). The shaping is pure and synchronous by construction: only block
//! production can involve I/O, so a visitor never knows which side of a
//! round-trip it runs on. All pure work — option validation, tokenization —
//! happens *before* the PRF is invoked.
//!
//! The backend today is the local
//! [`HmacSha256Prf`] — keyed by the
//! deterministic per-keyset [`IndexKey`](crate::kms::IndexKey) from
//! [`kms::IndexKeySource`](crate::kms::IndexKeySource), loaded when the keyset is selected — so
//! every derivation completes with no I/O and an [`EncryptTarget`](crate::EncryptTarget) term
//! carries **no requests** in its [`Pending`]. That is the backend's
//! property, not the API's: the term is a `Pending` either way. The next
//! ZeroKMS release adds 2-party PRF generation; under
//! that backend a term's `encrypt_from` pushes a PRF *request* instead and
//! runs the **same visitor** over the blocks the server returns — the shaping
//! code does not change, and terms then share the one batched ZeroKMS call
//! with the record's data keys. This is also why ORE/OPE *keys* are derived
//! through the PRF (from the field context, never the plaintext): under a
//! 2-party backend, per-field key derivation becomes a visible, auditable
//! ZeroKMS event while plaintext stays local.
//!
//! # Determinism and domain separation
//!
//! Index terms are deterministic by design — the same value under the same
//! context always yields the same term, which is what makes them queryable
//! (and is the usual SEM leakage trade-off: equal values are visibly equal).
//! Every term kind derives under its own PAE-encoded domain, bound to the
//! caller's context, so the same value indexed as an equality term, a match
//! token, or an ORE key can never produce colliding PRF outputs.
//!
//! # What a match index reveals
//!
//! A stored [`MatchTerms`] is a set of Bloom-filter bit positions, `k` per
//! token, under a key the server does not hold. Someone holding the column
//! sees, per row, which bits are set and how many: the fill tracks the number
//! of distinct tokens, and so the text's approximate length. Tokens are
//! deterministic per column, so the same token sets the same bits in every
//! row, and bits that recur together across rows can be clustered into
//! tokens and their frequency counted; a query shows which bits it asks for
//! and which rows hold them. A value that cuts no token stores the empty
//! filter, which shows that it is empty, separator-only or too short for
//! any token.
//!
//! With [`MatchOptions::short_words`] on, a stored value's filter gains one
//! token for each short word. A short word is shorter than one n-gram, and
//! at least 2 characters long. The word token is the whole word, derived
//! under the same PRF in a domain of its own. The token sets the same `k`
//! positions in the same filter, and matches by the same containment rule.
//!
//! The word token is unique to the word. Someone who clusters tokens across
//! rows can tell the rows that contain the word "Ng" from the rows that
//! contain "Nguyen". Without the option, they see only the trigram `" ng"`
//! that both share. No bigram of a longer word is indexed.
//!
//! A query sends its word tokens only when its whole text is shorter than
//! one n-gram, such as "Ng" under trigrams. A longer query, such as "Mike
//! Ng", sends its n-grams alone, as it does with the option off.
//!
//! This is a fresh (v2) term format: PRF inputs are framed with vitaminc's PAE
//! context encoding, so terms are intentionally **not** byte-compatible with
//! `cipherstash-client`'s existing `IndexTerm` values.
//!
//! # Byte encodings
//!
//! Terms cross the wasm/FFI boundary into other languages, so each term kind
//! commits to one frozen **transport** encoding — the bytes a language
//! binding decodes:
//!
//! * [`EqualityTerm`] — the 32 PRF bytes as-is
//!   ([`as_bytes`](EqualityTerm::as_bytes) /
//!   [`to_bytes`](EqualityTerm::to_bytes) /
//!   [`from_bytes`](EqualityTerm::from_bytes)).
//! * [`MatchTerms`] — the sorted, de-duplicated bit positions, each a
//!   little-endian `u16` ([`to_bytes`](MatchTerms::to_bytes) /
//!   [`from_bytes`](MatchTerms::from_bytes)).
//! * [`OreTerm`] / [`OpeTerm`] — the raw CLLW ciphertext bytes, unframed
//!   ([`as_bytes`](OreTerm::as_bytes) / [`to_bytes`](OreTerm::to_bytes) /
//!   [`from_bytes`](OreTerm::from_bytes)).
//! * [`OreBlockTerm`] — the serialised ore-rs ciphertext, header first
//!   ([`as_bytes`](OreBlockTerm::as_bytes) /
//!   [`from_bytes`](OreBlockTerm::from_bytes)).
//!
//! Every kind decodes through `TryFrom<&[u8]>` as well, failing with a
//! [`TermBytesError`]; [`EqualityTerm`] additionally keeps an infallible
//! [`from_bytes`](EqualityTerm::from_bytes) over a `[u8; 32]`. The three
//! order terms keep the buffer they decode, so their `from_bytes` takes it
//! by value (`TryFrom<Vec<u8>>` too) and copies nothing; `TryFrom<&[u8]>`
//! copies once. `as_bytes` exists only where the term *is* a contiguous
//! buffer (equality and the order terms); a [`MatchTerms`] is canonically a
//! position list, so it has none.
//!
//! The order terms are also serde types: lowercase hex in a human-readable
//! format such as JSON, the raw bytes in a binary one, through
//! [`serdect`](https://docs.rs/serdect), whose hex is constant-time.
//! Deserializing decodes through `from_bytes`, so it refuses what
//! `from_bytes` refuses, and its errors carry no byte of the term.
//!
//! For equality and ORE/OPE the transport bytes are also the stored form,
//! and they share the *shape* of the v1 / `cipherstash-client` encodings — a
//! 32-byte HMAC for equality, raw CLLW bytes for ORE/OPE, the same bytes EQL
//! hex-encodes into its `hm` / `oc` / `op` fields with its hex and JSON
//! framing sitting *above* them. A match term is the exception: what is
//! stored and queried is the position list
//! ([`positions`](MatchTerms::positions)), which maps to an integer-array
//! column (EQL sends `bf` as a JSON integer array) — no column holds the
//! `u16` byte string, which is stack-encrypt's own shape and exists so a
//! binding can carry the term across the boundary without inventing a
//! framing.
//!
//! The **values are not comparable**: as noted above the derivations differ,
//! and stack-encrypt has no EQL integration of its own. A term compares only
//! against terms produced by the same stack-encrypt keyset — never against a
//! row `cipherstash-client` or EQL v1 wrote. What the shared shape buys is a
//! decoder: a language binding reading these bytes needs no framing of its
//! own. There is deliberately no version byte or framing here: a term is an
//! opaque comparand and its derivation is already versioned by the PAE domain
//! labels above. The pins in `tests/term_bytes.rs` and
//! `tests/frozen_bytes.rs` hold both the derivations and the encodings in
//! place: a binding depends on the transport bytes, so they are frozen even
//! where no column holds them.

pub mod json;
pub(crate) mod matching;
pub(crate) mod query;

#[cfg(feature = "dynamic")]
pub(crate) use matching::match_limit;
pub(crate) use matching::match_query;
#[cfg(feature = "dynamic")]
pub(crate) use matching::MatchOption;
#[allow(deprecated)]
pub use matching::MatchTerm;
pub(crate) use matching::Side;
pub use matching::Tokenizer;
pub use matching::{
    downcase, short_words, DefaultBloomFilter, DefaultTokenizer, MatchIndex, MatchIndexUnder,
    MatchVerifier, NoExpectedTokens, NoFilter, TokenFilter, WithBloomFilter, WithExpectedTokens,
    WithFilter, WithTokenizer,
};
pub use matching::{DefaultMatch, MatchConfig, MatchOptions, MatchQuery, MatchTerms, QueryTokens};

use std::fmt;
use std::marker::PhantomData;

// Re-exported because they appear in this module's public signatures
// ([`OreTerm::inner`], [`OpeTerm::new`], ...): a caller can name
// the ciphertext types without depending on `clww-ore` directly.
use clww_ore::{ClwwOpe, ClwwOre};
pub use clww_ore::{OpeClww8VariableV1, OreClww8VariableV1};
use recipher_aead::Encrypt;
use recipher_aead::EncryptRef;
use recipher_normalize::{terms, NormalizeError, Normalized};
use vitaminc_hmac::HmacSha256Prf;
use vitaminc_ore::{
    OrderEncrypt, OrderError, OrderKeyInit, OrderPlaintext, OrderScheme, OrderTarget, Orderable,
    SchemeVisitor, Target as _,
};
use vitaminc_prf::{Context, IntoPrfContext, PrfError, PrfValue, PrfVisitor, PrfVisitorError};
use vitaminc_protected::NonEmpty;
use vitaminc_protected::Protected;

use stack_kms::MaybeSend;

use crate::target::core::Term;
use crate::target::{DecryptField, Decryptable, Decryption};
use crate::{Error, KeysetCipher, Pending};

// The version suffix (`/v1`, `/v2`) versions the *derivation* (domain +
// input framing), not the crate. Any change to the bytes a term derives from must bump it: a changed
// derivation under an unchanged domain makes every existing term silently
// unfindable, with no error to notice. The byte-level pins in
// `tests/term_bytes.rs` are what force that bump to be deliberate.

/// PAE domain for equality (exact-match) terms.
///
/// `v2`: the PRF input is the value's `recipher-normalize` encoding under
/// its domain, where `v1` was the value's own PRF encoding.
const EQUALITY_DOMAIN: &[u8] = b"stack-encrypt/sem/equality/v2";
/// PAE domain for ORE key derivation.
///
/// `v2`: the key keys clww-ore's vitaminc ORE scheme, which encrypts the
/// value's `vitaminc-ore` order encoding at its [`Orderable`] target, where
/// `v1` keyed clww-ore's own per-type encryption.
const ORE_KEY_DOMAIN: &[u8] = b"stack-encrypt/sem/ore-key/v2";
/// PAE domain for OPE key derivation (distinct from ORE: OPE ciphertexts are
/// encrypt-only, so the two schemes must never share a key). `v2` as for
/// [`ORE_KEY_DOMAIN`].
const OPE_KEY_DOMAIN: &[u8] = b"stack-encrypt/sem/ope-key/v2";
/// PAE domain for block ORE key derivation, distinct from both CLLW
/// domains so no two schemes share a key. One key per index: ore-rs derives
/// the 6-bit scheme's key and the chained scheme's from it under labels of
/// its own, and binds the scheme, the target and the context into each
/// term's salt.
const ORE_BLOCK_KEY_DOMAIN: &[u8] = b"stack-encrypt/sem/ore-block-key/v1";

/// Errors from SEM term generation.
#[derive(Debug, thiserror::Error, miette::Diagnostic)]
#[non_exhaustive]
pub enum TermError {
    /// The PRF backend failed (for a remote 2-party backend this includes
    /// transport errors). The backend's error is the
    /// [`source`](std::error::Error::source), not part of this message: it
    /// is another library's text.
    #[error("PRF failed")]
    #[diagnostic(code(stack_encrypt::prf_failed))]
    Prf(#[source] Box<dyn std::error::Error + Send + Sync + 'static>),
    /// CLLW ORE/OPE encryption failed. (`clww_ore::Error` is deliberately
    /// contentless, so its message is fixed text.)
    #[error("ORE/OPE encryption failed: {0}")]
    #[diagnostic(code(stack_encrypt::ore_failed))]
    Ore(#[from] clww_ore::Error),
    /// Block ORE ([`OreBlockTerm`]) orders text whose fold is at most 1023
    /// bytes, and bytes of at most 1023: the chained engine's 1024-byte
    /// ceiling, less the one marker byte `vitaminc-ore` puts in front of a
    /// variable-width value. The ceiling bounds what one value costs: a term
    /// of 1023 bytes is already about 34 KB.
    #[error(
        "the value is too long for a block ORE term: it is longer than 1023 bytes, text counted by its fold"
    )]
    #[diagnostic(
        code(stack_encrypt::ore_block_too_long),
        help("Block ORE orders text and bytes of at most 1023 bytes, counted after text is folded. Order a shorter prefix of the value, or index the column with OPE.")
    )]
    OreBlockTooLong,
    /// Text whose order encoding ends in NUL has no block ORE term: the
    /// chained scheme pads text with NUL bytes to its length bucket, so
    /// `"a\0"` would encrypt the same as `"a"`. PostgreSQL `text` cannot
    /// hold NUL.
    #[error("text that ends in NUL has no block ORE term")]
    #[diagnostic(
        code(stack_encrypt::ore_block_trailing_nul),
        help("Block ORE pads text with NUL bytes, so text that ends in NUL would order as the text without it. Remove the trailing NUL characters before encrypting.")
    )]
    OreBlockTrailingNul,
    /// Block ORE encryption failed in the scheme: its key or its
    /// randomness. The scheme's error is the
    /// [`source`](std::error::Error::source); it names no part of the value.
    #[error("block ORE encryption failed")]
    #[diagnostic(code(stack_encrypt::ore_block_failed))]
    OreBlock(#[source] Box<dyn std::error::Error + Send + Sync + 'static>),
    /// The supplied [`MatchOptions`] are invalid.
    #[error("invalid match options: {0}")]
    #[diagnostic(code(stack_encrypt::invalid_match_options))]
    InvalidOptions(&'static str),
    /// A match query's text produced no tokens under the index's tokenizer:
    /// empty or separator-only text, or (for n-grams, as in the v1 match
    /// indexer) text shorter than the n-gram length. A query with no tokens
    /// would match every row, so a query refuses it when it is encrypted,
    /// before a term exists. A *stored* value with no tokens is
    /// not refused: it is stored as the empty filter, which no query
    /// matches, so a short or empty value is a valid thing to hold in a
    /// match column. The empty filter shows that the value cut no token
    /// (see [what a match index reveals](crate::index#what-a-match-index-reveals)).
    #[error(
        "the query's text produces no match tokens (empty, separator-only, or shorter than the n-gram length)"
    )]
    #[diagnostic(
        code(stack_encrypt::empty_term_text),
        help("A match query needs text with at least one token: a query with none would match every row, and one shorter than the n-gram length could match none. Query on longer text, or leave the match condition out.")
    )]
    EmptyTermText,
    /// The value is not one scalar an equality term is defined for: a
    /// boolean, a container, or a value of a logical type vitaminc gives no
    /// equality domain. Equality derives over one scalar, in the domain
    /// `recipher-normalize` gives its kind (every integer width one domain,
    /// both float widths one, text, bytes, the dates, timestamps, decimals
    /// and uuids that opt in, and a null); there is no term for anything
    /// else.
    #[error("no equality term is defined for this value")]
    #[diagnostic(
        code(stack_encrypt::no_equality_term),
        help("An equality term is defined for one integer, float, text, bytes, date, timestamp, decimal, uuid or null value, not for a boolean or a container.")
    )]
    NoEqualityTerm,
    /// The value is not one scalar that has an order term, such as a
    /// boolean, an 8-bit integer, bytes, a uuid, or a null. The
    /// [`Orderable`] types have order terms: an integer of 16 bits or
    /// wider, a float, text, a date, a timestamp, and a decimal.
    #[error("no order term is defined for this value")]
    #[diagnostic(
        code(stack_encrypt::no_order_term),
        help("An order term is defined for one integer of 16 bits or wider, float, text, date, timestamp or decimal value. It is not defined for a boolean, an 8-bit integer, bytes, a uuid or a null.")
    )]
    NoOrderTerm,
    /// The value cannot be normalized for its term: text with a code point
    /// unassigned in Unicode 16 (an equality or match term), or a value not
    /// valid for its logical type. The reason is vitaminc's, and names no
    /// part of the value.
    #[error("the value cannot be normalized for its term: {0}")]
    #[diagnostic(code(stack_encrypt::term_normalize))]
    Normalize(#[from] NormalizeError),
    /// Term bytes do not decode under the term kind's frozen encoding — see
    /// [`TermBytesError`].
    #[error(transparent)]
    #[diagnostic(transparent)]
    Bytes(#[from] TermBytesError),
    /// A JSON accessor's path is not one the JSON index addresses — see
    /// [`JsonPathError`](crate::index::json::JsonPathError).
    #[error(transparent)]
    #[diagnostic(transparent)]
    JsonPath(#[from] crate::index::json::JsonPathError),
    /// A JSON document nests deeper than the JSON index walks.
    #[error("the JSON document nests too deep for the JSON index")]
    #[diagnostic(
        code(stack_encrypt::json_too_deep),
        help("The JSON index takes a document at most 127 levels deep, the depth its sealed root parses back. Flatten the document, or store it as a ciphertext without the index.")
    )]
    JsonTooDeep,
    /// A JSON array or object has more children than the JSON index
    /// numbers, or a path names an array position past the last one it
    /// numbers: 2³¹ − 1, PostgreSQL's `integer`.
    #[error("a JSON array is too wide for the JSON index")]
    #[diagnostic(
        code(stack_encrypt::json_too_wide),
        help("The JSON index numbers at most 2147483647 children under one node, so no stored document has an element past position 2147483647. Split the array, or ask for a position below that.")
    )]
    JsonTooWide,
    /// A subtree read's wildcards would expand to more tokens than one read
    /// sends: a wildcard expands to its bound plus one tokens under each node
    /// it sits below, so nested wildcards multiply.
    #[error("a JSON subtree read expands to too many tokens")]
    #[diagnostic(
        code(stack_encrypt::json_wildcard_too_wide),
        help("A read sends at most 8192 tokens. Lower the wildcard bound (`json_subtree_key_with_bound`), use fewer nested wildcards, or read the array itself.")
    )]
    JsonWildcardTooWide,
    /// An ordering at a JSON path was asked with a value that is neither a
    /// number nor a string, the only leaves the index orders.
    #[error("an ordering at a JSON path takes a number or a string")]
    #[diagnostic(
        code(stack_encrypt::json_leaf_not_ordered),
        help("The JSON index derives an ordering term for number and string leaves only. Ask for a boolean or a null with equality at the path: a field reference's path query, `at().age().eq(v)` or `at().age().is_null()`, or the dynamic interface's `eq_at`.")
    )]
    JsonLeafNotOrdered,
    /// An ordering was asked at a JSON path the index does not order: no
    /// stored leaf there carries an ordering term, so the comparison would
    /// match no row.
    #[error("the JSON index orders no leaf at this path")]
    #[diagnostic(
        code(stack_encrypt::json_path_not_ordered),
        help("A leaf carries an ordering term only at a path the index's `ordered` option covers (`$.age`, or `$.orders[*].total` for every element). Declare the path on the index, and re-encrypt the documents stored before it was, then order at it.")
    )]
    JsonPathNotOrdered,
    /// An ordered path, or an ordering asked at a path, names an array
    /// position. An ordering compares the leaf `->` extracts by the path's
    /// selector, and a selector reads every position as the wildcard, so
    /// `->` returns an unspecified element at the path whatever position
    /// was named: the comparison would be against another element's leaf,
    /// or against one with no term.
    #[error("an ordering at a JSON path cannot name an array position")]
    #[diagnostic(
        code(stack_encrypt::json_ordering_at_position),
        help("Write `[*]` where an ordered path, or the path an ordering asks at, crosses an array: `$.orders[*].total`, not `$.orders[2].total`. The comparison extracts one element at the path, by selector, never the one a position names.")
    )]
    JsonOrderingAtPosition,
    #[error("equality at a JSON path takes a scalar")]
    #[diagnostic(
        code(stack_encrypt::json_value_not_scalar),
        help("Equality at a path (a field reference's `at().age().eq(v)`, or the dynamic interface's `eq_at`) compares one value: a string, a number, a boolean or a null. To ask whether the value at a path holds an object or an array, query containment (`contains(doc)`, or `contains`) with the document that holds it there.")
    )]
    JsonValueNotScalar,
    /// A JSON query was given a NaN or an infinity, which no JSON number
    /// is: no stored document holds one, and JSON has no way to write one.
    /// Refused before any key is requested, where a conversion to JSON would
    /// otherwise turn it into `null` and match the documents holding `null`.
    #[error("a JSON query takes no NaN or infinity")]
    #[diagnostic(
        code(stack_encrypt::json_number_not_finite),
        help("A JSON number is finite. Ask for a JSON `null` with a path's `is_null()`, or with `()` as the value of a query of `op::AtPath<op::Eq>`: `(\"$.left_at\", ())`.")
    )]
    JsonNumberNotFinite,
}

impl crate::ErrorPayload for TermError {
    fn payload(&self) -> serde_json::Map<String, serde_json::Value> {
        match self {
            Self::Bytes(error) => error.payload(),
            Self::JsonPath(error) => error.payload(),
            Self::Prf(_)
            | Self::Ore(_)
            | Self::OreBlockTooLong
            | Self::OreBlockTrailingNul
            | Self::OreBlock(_)
            | Self::InvalidOptions(_)
            | Self::EmptyTermText
            | Self::NoEqualityTerm
            | Self::NoOrderTerm
            | Self::Normalize(_)
            | Self::JsonTooDeep
            | Self::JsonTooWide
            | Self::JsonWildcardTooWide
            | Self::JsonLeafNotOrdered
            | Self::JsonPathNotOrdered
            | Self::JsonOrderingAtPosition
            | Self::JsonValueNotScalar
            | Self::JsonNumberNotFinite => serde_json::Map::new(),
        }
    }
}

/// A term's frozen byte encoding failed to decode (see the
/// [module docs](self#byte-encodings)). Purely structural — a term that
/// *decodes* has proven nothing about being a genuine term derived under any
/// particular keyset; bytes that fail here were never a valid encoding of
/// that term kind at all.
///
/// Kept separate from the rest of [`TermError`] (which it converts into) so
/// decoding has an error a caller can compare: the generation variants carry
/// boxed and opaque sources that are not [`PartialEq`].
///
/// No message carries a byte of the term: lengths and the filter size only.
#[derive(Debug, PartialEq, Eq, thiserror::Error, miette::Diagnostic)]
#[non_exhaustive]
pub enum TermBytesError {
    /// Equality-term bytes are not the 32 PRF bytes.
    #[error("equality-term bytes must be exactly 32 bytes, got {0}")]
    #[diagnostic(code(stack_encrypt::equality_term_length))]
    WrongEqualityTermLength(usize),
    /// Match-term bytes are not a whole number of little-endian `u16`
    /// positions.
    #[error("match-term bytes must be little-endian u16 positions, got an odd length of {0}")]
    #[diagnostic(code(stack_encrypt::match_term_length))]
    OddMatchTermsLength(usize),
    /// A decoded position lies outside the Bloom filter the term's
    /// [`MatchConfig`] fixes. Genuine positions are always masked into
    /// `0..m`, so an out-of-range one means the bytes were not written by
    /// this encoding — a wrong-endian decoder, most often, which would
    /// otherwise decode cleanly and then silently never match.
    ///
    /// `position` is kept for a caller in this process; the message leaves
    /// it out, since it is a value read from the term's bytes.
    #[error("a match position is outside the {filter_size}-bit filter")]
    #[diagnostic(
        code(stack_encrypt::match_position_out_of_range),
        help("The bytes were not written by this match-term encoding: check they are little-endian, and decoded under the same match options they were derived with.")
    )]
    MatchPositionOutOfRange {
        /// The offending position.
        position: u16,
        /// The filter size (`m`) the [`MatchConfig`] fixes.
        filter_size: u32,
    },
    /// The buffer's length is not one this CLLW ciphertext shape can have.
    /// (The length is all there is to report: `clww_ore::Error` is
    /// deliberately contentless, so its message would say strictly less.)
    #[error("{0} bytes do not fit this CLLW ciphertext shape")]
    #[diagnostic(code(stack_encrypt::cllw_ciphertext_length))]
    MalformedCllwCiphertext(usize),
    /// The bytes are not a block ORE ciphertext ore-rs's comparator reads:
    /// neither the 6-bit scheme's header and length nor the chained
    /// scheme's. The length is all there is to report.
    #[error("{0} bytes are not a block ORE ciphertext")]
    #[diagnostic(code(stack_encrypt::ore_block_ciphertext_shape))]
    MalformedOreBlockCiphertext(usize),
}

impl crate::ErrorPayload for TermBytesError {
    fn payload(&self) -> serde_json::Map<String, serde_json::Value> {
        use crate::diagnostic::payload;
        match self {
            Self::WrongEqualityTermLength(len)
            | Self::OddMatchTermsLength(len)
            | Self::MalformedCllwCiphertext(len)
            | Self::MalformedOreBlockCiphertext(len) => payload([("len", (*len).into())]),
            Self::MatchPositionOutOfRange { filter_size, .. } => {
                payload([("filter_size", (*filter_size).into())])
            }
        }
    }
}

impl TermError {
    pub(crate) fn from_prf<E>(err: PrfError<E>) -> Self
    where
        E: std::error::Error + Send + Sync + 'static,
    {
        Self::Prf(Box::new(err))
    }
}

// =============================================================================
// Equality
// =============================================================================

/// An equality (exact-match) index term: one block of a pseudorandom
/// function (PRF) over the value's normalized bytes. The same value under
/// the same context always yields the same term, at write time and at
/// query time.
///
/// The value is one scalar. `recipher-normalize` normalizes it before the
/// PRF reads it:
///
/// - Every integer width of one number is one term, so `34u32` and `34i64`
///   match. Both float widths of one number are one term too.
/// - Text is compared in Unicode 16 NFC.
/// - A date, timestamp, decimal, or uuid derives in a domain of its own.
/// - Every null shares one term.
///
/// A boolean or a container has no term ([`TermError::NoEqualityTerm`]).
/// Text with a code point unassigned in Unicode 16 is refused
/// ([`TermError::Normalize`]).
///
/// Terms are pseudorandom under the index key; they are stored server-side and
/// are not secret key material.
///
/// `Debug` shows the length of the term and none of its bytes. Two equal
/// values have the same term, so a log of terms would show which values are
/// equal.
#[derive(Clone, PartialEq, Eq, Hash)]
pub struct EqualityTerm([u8; 32]);

impl EqualityTerm {
    /// Rebuild a term from stored bytes — the inverse of
    /// [`into_bytes`](Self::into_bytes), for terms persisted server-side.
    /// Infallible: the width is in the type. For a slice of unknown length
    /// use `TryFrom<&[u8]>`.
    pub fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    /// Owned copy of [`as_bytes`](Self::as_bytes) — the same `to_bytes` every
    /// other term kind offers (see the [module docs](self#byte-encodings)).
    pub fn to_bytes(&self) -> Vec<u8> {
        self.0.to_vec()
    }

    pub fn into_bytes(self) -> [u8; 32] {
        self.0
    }
}

/// Decode a slice of unknown length — the fallible counterpart of
/// [`EqualityTerm::from_bytes`], and the same `TryFrom<&[u8]>` every other
/// term kind offers.
impl TryFrom<&[u8]> for EqualityTerm {
    type Error = TermBytesError;

    fn try_from(bytes: &[u8]) -> Result<Self, Self::Error> {
        <[u8; 32]>::try_from(bytes)
            .map(Self)
            .map_err(|_| TermBytesError::WrongEqualityTermLength(bytes.len()))
    }
}

impl From<EqualityTerm> for Vec<u8> {
    fn from(term: EqualityTerm) -> Self {
        term.0.to_vec()
    }
}

/// The length only: a log of terms would show which values are equal.
impl fmt::Debug for EqualityTerm {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EqualityTerm")
            .field("len", &self.0.len())
            .finish()
    }
}

/// The term of [`equality()`](crate::encrypt::equality()) in a typed
/// output. The key is `eq`, the key that a stored tree writes it under.
/// The bytes are the 32 PRF bytes.
///
/// A caller of an `EqualityTerm` value gets the inherent
/// [`into_bytes`](EqualityTerm::into_bytes), an array of 32 bytes, and
/// not this method.
impl crate::output::Term for EqualityTerm {
    const KEY: &'static str = "eq";

    fn into_bytes(self) -> Vec<u8> {
        self.into()
    }
}

/// The frozen byte encoding — the 32 PRF bytes as-is (see the
/// [module docs](self#byte-encodings)).
impl AsRef<[u8]> for EqualityTerm {
    fn as_ref(&self) -> &[u8] {
        &self.0
    }
}

/// A [`PrfVisitor`] that wraps one PRF block as an [`EqualityTerm`].
struct EqualityVisitor;

impl<P: Send + 'static> PrfVisitor<[u8; 32], P> for EqualityVisitor {
    type Value = EqualityTerm;

    fn visit_block(self, block: [u8; 32]) -> Result<Self::Value, PrfVisitorError> {
        Ok(EqualityTerm(block))
    }
}

/// Derive an equality term. Synchronous: the local HMAC backend does no I/O,
/// and the visitor does all the shaping (see the module docs — under a
/// deferred backend the same visitor runs after the round-trip instead).
/// `context` is the encoding of a [`NonEmpty`] — every caller holds one —
/// so there is nothing left to validate here.
///
/// The value is normalized first, by `recipher-normalize`'s [`terms`] sink:
/// it must be one scalar with an equality domain, and the PRF derives over
/// that scalar's [`Normalized`] bytes under its domain. So every integer
/// width of one number is one term, both float widths of one number are
/// one term, and text is compared in Unicode 16 NFC: `café` written with a
/// precomposed `é` and with `e` and a combining accent is one term.
fn equality<T>(
    prf: &HmacSha256Prf,
    value: T,
    context: Context<'_>,
) -> Result<EqualityTerm, TermError>
where
    T: Encrypt,
{
    equality_of_normalized(prf, normalized(value)?, context)
}

/// The equality term of a scalar already normalized: the PRF over its
/// bytes, under its `recipher-normalize` domain and the PAE-framed
/// `[EQUALITY_DOMAIN, context]`. [`equality`], the equality index of a
/// declaration, and the `dynamic` path all end here. The last two
/// normalize the scalar first.
pub(crate) fn equality_of_normalized(
    prf: &HmacSha256Prf,
    normalized: Normalized,
    context: Context<'_>,
) -> Result<EqualityTerm, TermError> {
    let context = Context::pae(&[EQUALITY_DOMAIN, context.as_bytes()]);
    normalized
        .prf_visit_with_context(prf, context, EqualityVisitor)
        .into_result()
        .map_err(TermError::from_prf)
}

/// The one [`Normalized`] scalar of a value, as `recipher-normalize`'s
/// [`terms`] sink derives it: [`TermError::NoEqualityTerm`] unless the value
/// is one scalar with an equality domain, and [`TermError::Normalize`] for a
/// scalar the sink refuses (text with a code point unassigned in Unicode 16,
/// a value not valid for its logical type).
pub(crate) fn normalized<T: Encrypt>(value: T) -> Result<Normalized, TermError> {
    let mut terms = terms(value).map_err(|error| match error.term() {
        Some(refused) => TermError::Normalize(refused.error()),
        // A shape refusal or a source failure: not one scalar the sink could
        // read, so there is no term.
        None => TermError::NoEqualityTerm,
    })?;
    match (terms.pop(), terms.is_empty()) {
        // One term, and at the root: the value is that scalar. A container
        // with one indexable scalar inside is not a scalar, and a boolean
        // produces no term at all. A null, typed or plain, has one
        // (`vitaminc-normalize` 0.8): every null of a context is one term,
        // so an absent value sealed as a null can be stored beside its term
        // and found by it (#1298).
        (Some(term), true) if term.location.steps().is_empty() => Ok(term.normalized),
        _ => Err(TermError::NoEqualityTerm),
    }
}

/// An equality term of any [`Encrypt`] source that is one scalar with an
/// equality domain (see [`equality`]). Under the local HMAC backend,
/// derived during the synchronous build — the returned [`Pending`] carries
/// no requests.
impl<'c, S, K, T> Term<S, K, NonEmpty<T>> for EqualityTerm
where
    S: Encrypt,
    T: IntoPrfContext<'c>,
{
    // Derived locally: no data key, no descriptor.

    fn encrypt_from<'a>(
        source: S,
        cipher: &'a KeysetCipher<'_, K>,
        context: NonEmpty<T>,
    ) -> Pending<'a, Self, K>
    where
        Self: 'a,
    {
        let context = context.into_prf_context().into_owned();
        match cipher.loaded_state() {
            Some(keyset) => {
                let term = equality(&keyset.prf, source, context).map_err(Error::from);
                Pending::ready(cipher, term)
            }
            // Normalized now, so the source is read and wiped during the
            // build. The PRF runs when the pending has loaded the keyset.
            None => match normalized(source) {
                Ok(normalized) => cipher.deferred(move |keyset| {
                    equality_of_normalized(&keyset.prf, normalized, context).map_err(Error::from)
                }),
                Err(error) => Pending::ready(cipher, Err(error.into())),
            },
        }
    }
}

/// The query term of [`op::Between`](crate::op::Between): the index's
/// terms for both bounds, as one value. Inclusive at both ends.
///
/// One query derives both bounds under one context, and the term stays
/// one value in SQL, so no statement can pair the low bound of one query
/// with the high bound of another, or bind them the
/// wrong way round. `T` is the index's term: `OreTerm<u32>` for a range
/// over an ORE index of `u32`, `OpeTerm<i64>` over an OPE index. The
/// bounds are read with [`lo`](Self::lo) and [`hi`](Self::hi), each the
/// term the index would send for that value alone, which is how a query
/// domain that carries a range serialises it.
///
/// It comes only from a field query: a range is never stored. Both ends
/// are inclusive, and a range whose low bound is above its high bound is
/// not refused: as SQL's `BETWEEN`, it matches nothing.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RangeQuery<T> {
    lo: T,
    hi: T,
}

impl<T> RangeQuery<T> {
    /// The range `lo..=hi`, from the index's terms for its bounds.
    pub(crate) fn new(lo: T, hi: T) -> Self {
        Self { lo, hi }
    }

    /// The term of the low bound, inclusive.
    pub fn lo(&self) -> &T {
        &self.lo
    }

    /// The term of the high bound, inclusive.
    pub fn hi(&self) -> &T {
        &self.hi
    }

    /// The two bounds' terms, low then high.
    pub fn into_bounds(self) -> (T, T) {
        (self.lo, self.hi)
    }
}

// =============================================================================
// ORE / OPE
// =============================================================================

// The plaintext types an order term is derived over are vitaminc-ore's
// `Orderable` types: each has an order target of its own, which vitaminc-ore
// names, and this crate names none. The crate root re-exports the trait and
// documents its table (`crate::Orderable`).

/// The order target `T` is encoded as: the one vitaminc-ore gives it.
pub(crate) fn target_of<T: Orderable>() -> OrderTarget {
    <T::Target as Default>::default().runtime()
}

/// Why clww-ore produced no order term, as a [`TermError`]: the value's
/// encoding refused it, or the scheme failed. `clww_ore::Error` carries
/// nothing, so a scheme failure is that one value whichever way it
/// arrives. A scalar of an [`Orderable`] type is never a container and
/// never unsupported by a CLLW scheme, so those refusals cannot occur;
/// they read as a scheme failure rather than a panic.
pub(crate) fn order_error(error: OrderError<clww_ore::Error>) -> TermError {
    match error {
        OrderError::Term(error) => TermError::Normalize(error),
        _ => TermError::Ore(clww_ore::Error),
    }
}

/// An order-revealing (CLLW ORE) index term for a source value of type `T`:
/// clww-ore's encryption of the value's `vitaminc-ore` order encoding at
/// `T`'s [`Orderable`] target. Comparisons order like the plaintexts, within
/// one index.
///
/// The type parameter is the *source* type: `OreTerm<u64>` in a record type
/// declares "this field is the ORE term of a `u64`". Every source type's
/// term is the same ciphertext type, [`OreClww8VariableV1`].
///
/// `Debug` shows the length of the term and none of its bytes. A log of
/// terms would show the order of their values.
pub struct OreTerm<T: Orderable>(OreClww8VariableV1, PhantomData<fn() -> T>);

/// An order-preserving (CLLW OPE) index term for a source value of type `T`
/// (see [`OreTerm`]): [`OpeClww8VariableV1`], which compares with plain
/// lexicographic byte order.
///
/// `Debug` shows the length of the term and none of its bytes. A log of
/// terms would show the order of their values.
pub struct OpeTerm<T: Orderable>(OpeClww8VariableV1, PhantomData<fn() -> T>);

/// Index terms are one-way: decryption passes over them. `Decryptable` and
/// `DecryptField` say so, which is how a derived record finds its ciphertext
/// field among them without being told.
macro_rules! index_term {
    ($ty:ty $(, $param:ident: $bound:path)?) => {
        impl<$($param: $bound)?> Decryptable for $ty {
            const DECRYPTABLE: bool = false;
        }
        impl<P, Ctx $(, $param: $bound)?> DecryptField<P, Ctx> for $ty {
            fn decryption_field<K: 'static>(self, _: Ctx) -> Option<Decryption<P, K>> {
                None
            }
        }
    };
}

index_term!(EqualityTerm);
index_term!(MatchTerms<O>, O: MatchConfig);
index_term!(OreTerm<T>, T: Orderable);
index_term!(OpeTerm<T>, T: Orderable);
index_term!(OreBlockTerm<T>, T: Orderable);

macro_rules! term_wrapper {
    ($name:ident, $key:literal, $inner:ty, $well_formed:expr) => {
        impl<T: Orderable> $name<T> {
            /// Wrap an already-generated CLLW ciphertext.
            pub fn new(output: $inner) -> Self {
                Self(output, PhantomData)
            }

            /// The wrapped CLLW ciphertext.
            pub fn inner(&self) -> &$inner {
                &self.0
            }

            /// Unwrap into the CLLW ciphertext.
            pub fn into_inner(self) -> $inner {
                self.0
            }

            /// Decode a term from its frozen byte encoding — the raw CLLW
            /// ciphertext bytes, the inverse of [`as_bytes`](Self::as_bytes)
            /// — for terms persisted server-side. Takes the buffer and keeps
            /// it, copying nothing. Structural only (the length, and an OPE
            /// term's leading carry); the caller asserts the bytes were
            /// generated for this source type `T` and under the same
            /// context.
            pub fn from_bytes(bytes: Vec<u8>) -> Result<Self, TermBytesError> {
                let len = bytes.len();
                if !$well_formed(&bytes) {
                    return Err(TermBytesError::MalformedCllwCiphertext(len));
                }
                <$inner>::from_bytes(bytes)
                    .map(Self::new)
                    .map_err(|_| TermBytesError::MalformedCllwCiphertext(len))
            }

            /// The frozen byte encoding: the raw CLLW ciphertext bytes,
            /// unframed — the same *shape* the EQL layer hex-encodes, but
            /// not comparable with rows it wrote (see the
            /// [module docs](self#byte-encodings)).
            pub fn as_bytes(&self) -> &[u8] {
                self.0.as_ref()
            }

            /// Owned copy of [`as_bytes`](Self::as_bytes).
            pub fn to_bytes(&self) -> Vec<u8> {
                self.0.as_ref().to_vec()
            }
        }

        /// The inherent `from_bytes` as a std conversion — the same decoder.
        impl<T: Orderable> TryFrom<Vec<u8>> for $name<T> {
            type Error = TermBytesError;

            fn try_from(bytes: Vec<u8>) -> Result<Self, Self::Error> {
                Self::from_bytes(bytes)
            }
        }

        /// The inherent `from_bytes` over a copy of `bytes`.
        impl<T: Orderable> TryFrom<&[u8]> for $name<T> {
            type Error = TermBytesError;

            fn try_from(bytes: &[u8]) -> Result<Self, Self::Error> {
                Self::from_bytes(bytes.to_vec())
            }
        }

        /// The frozen byte encoding — the same bytes as the inherent
        /// `as_bytes`.
        impl<T: Orderable> AsRef<[u8]> for $name<T> {
            fn as_ref(&self) -> &[u8] {
                self.0.as_ref()
            }
        }

        term_serde!($name);

        /// The term of an order index of `T` in a typed output. The bytes
        /// are [`as_bytes`](Self::as_bytes).
        ///
        #[doc = concat!("The key is `", $key, "`, the key that a stored tree writes it under.")]
        ///
        /// A visitor names `T` to get this type with
        /// [`downcast`](crate::output::Term::downcast). The term of each
        /// `T` is a kind of its own.
        impl<T: Orderable + 'static> crate::output::Term for $name<T> {
            const KEY: &'static str = $key;

            fn into_bytes(self) -> Vec<u8> {
                self.to_bytes()
            }
        }

        /// The length only: a log of terms would show the order of their
        /// values.
        impl<T: Orderable> fmt::Debug for $name<T> {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.debug_struct(stringify!($name))
                    .field("len", &self.as_bytes().len())
                    .finish()
            }
        }

        impl<T: Orderable> Clone for $name<T> {
            fn clone(&self) -> Self {
                Self::new(self.0.clone())
            }
        }

        impl<T: Orderable> PartialEq for $name<T> {
            fn eq(&self, other: &Self) -> bool {
                self.0 == other.0
            }
        }

        impl<T: Orderable> Eq for $name<T> {}

        impl<T: Orderable> PartialOrd for $name<T> {
            fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
                Some(self.cmp(other))
            }
        }

        /// The scheme's comparison of two terms of one index. Terms of
        /// different indexes compare as noise: keep an index's terms
        /// together.
        impl<T: Orderable> Ord for $name<T> {
            fn cmp(&self, other: &Self) -> std::cmp::Ordering {
                self.0.cmp(&other.0)
            }
        }
    };
}

/// The serde impls of an order term `$name<T>` with `as_bytes` and an
/// owning `from_bytes`: lowercase hex in a human-readable format, the raw
/// bytes in a binary one, both through `serdect` (constant-time hex).
/// Deserializing refuses what `from_bytes` refuses; its errors name a
/// length or the encoding, never a byte of the term.
macro_rules! term_serde {
    ($name:ident) => {
        impl<T: Orderable> serde::Serialize for $name<T> {
            fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
                serdect::slice::serialize_hex_lower_or_bin(&self.as_bytes(), serializer)
            }
        }

        impl<'de, T: Orderable> serde::Deserialize<'de> for $name<T> {
            fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
                let bytes = serdect::slice::deserialize_hex_or_bin_vec(deserializer)?;
                Self::from_bytes(bytes).map_err(serde::de::Error::custom)
            }
        }
    };
}

term_wrapper!(OreTerm, "ore", OreClww8VariableV1, |_: &[u8]| true);
// An OPE term leads with the carry out of its top byte, 0 or 1. clww-ore's
// comparator refuses any other, and its `from_bytes` does not check it.
term_wrapper!(OpeTerm, "ope", OpeClww8VariableV1, |bytes: &[u8]| matches!(
    bytes.first(),
    Some(0 | 1)
));

/// A block ORE index term for a source value of type `T`: ore-rs's 6-bit
/// block ORE encryption of the value's `vitaminc-ore` order encoding at
/// `T`'s [`Orderable`] target, the scheme EQL v4's `_ord_ore` domains
/// store (`ob`). Comparisons order like the plaintexts, within one index.
///
/// ore-rs's one scheme, `BlockOre`, routes the target to one of its two
/// 6-bit engines when the space is opened:
///
/// - **`OreAes128Bit6`** for a target of at most ten bytes: the integers to
///   64 bits, floats (as the `f64` they widen to) and dates (four bytes).
///   Wire header `02 02`, then the block count; one block per six bits of
///   the encoding, so an `i32` or a date is six blocks and an `i64` eleven.
/// - **`OreAes128Bit6Chained`** for text, bytes, the 128-bit integers,
///   timestamps (twelve bytes) and decimals (fourteen). Wire header `02 03`,
///   the block count, then the padding policy. Text is padded with NUL
///   bytes to a power of two of at least 16 bytes, so a term reveals its
///   text's length bucket rather than its length; nothing else is padded. Text and bytes of more than 1023 bytes
///   are refused ([`TermError::OreBlockTooLong`]), and text that ends in
///   NUL ([`TermError::OreBlockTrailingNul`]).
///
/// A term is the whole ciphertext, left and right halves. The right half
/// carries a random nonce, so one value encrypts to different bytes each
/// time, and those terms compare equal. That is why equality here is the
/// scheme's comparison, not the bytes: `==` is "orders equal", and there
/// is no `Eq` or `Hash`, since two terms of different indexes, or a
/// malformed one, have no order at all.
///
/// The query term for every ordering operator is this same full
/// ciphertext, not its left half alone: EQL v4's comparator takes the
/// stored term's left half and the query's right half when a btree index
/// or `eql_v4.between` passes the stored value first.
///
/// Comparing two stored terms needs no key, as for any ORE: a full
/// ciphertext carries its deterministic left half, so anyone holding two
/// stored terms learns their order and, for the chained scheme, the length
/// of their common prefix in six-bit blocks.
///
/// `Debug` shows the length of the term and none of its bytes. A log of
/// terms would show the order of their values.
pub struct OreBlockTerm<T: Orderable>(ore_rs::Term, PhantomData<fn() -> T>);

/// The order of two block ORE ciphertexts, by the comparator of the scheme
/// their header names; `None` if either is not a well-formed ciphertext of
/// that scheme, if they name different schemes, or (chained) if they were
/// padded under different policies.
///
/// `BlockOre::compare` reads the header and compares with that engine's
/// comparator, `OreAes128Bit6` or `OreAes128Bit6Chained`. ore-rs's legacy
/// 8-bit engine (module `bit2`) is not used here.
fn ore_block_compare(a: &ore_rs::Term, b: &ore_rs::Term) -> Option<std::cmp::Ordering> {
    ore_rs::BlockOre::compare(a, b)
}

impl<T: Orderable> OreBlockTerm<T> {
    /// The term of a ciphertext that [`ore_block`] derived. The scheme
    /// made it, so it is well formed, and nothing checks it again.
    pub(crate) fn derived(term: ore_rs::Term) -> Self {
        Self(term, PhantomData)
    }

    /// Decode a term from its frozen byte encoding, the serialised ore-rs
    /// ciphertext, for terms persisted server-side. Takes the buffer and
    /// keeps it, copying nothing. Structural only: the bytes must be a
    /// well-formed 6-bit or chained block ORE ciphertext (header, block
    /// count, length, padding policy and symbols); the caller asserts they
    /// were generated for this source type `T` and under the same context.
    pub fn from_bytes(bytes: Vec<u8>) -> Result<Self, TermBytesError> {
        let term = ore_rs::Term::from_bytes(bytes);
        if ore_block_compare(&term, &term).is_none() {
            return Err(TermBytesError::MalformedOreBlockCiphertext(
                term.as_bytes().len(),
            ));
        }
        Ok(Self(term, PhantomData))
    }

    /// The frozen byte encoding: the serialised ore-rs ciphertext, header
    /// first, unframed. EQL v4 stores it hex-encoded as the one element of
    /// `ob`.
    pub fn as_bytes(&self) -> &[u8] {
        self.0.as_bytes()
    }

    /// Owned copy of [`as_bytes`](Self::as_bytes).
    pub fn to_bytes(&self) -> Vec<u8> {
        self.0.as_bytes().to_vec()
    }

    /// Unwrap into the serialised ciphertext.
    pub fn into_bytes(self) -> Vec<u8> {
        self.0.into_bytes()
    }

    /// The order of the two values, by the scheme's comparator. `None`
    /// for two terms made under different padding policies, which a
    /// decoded term can be; two terms of one index always compare. Terms
    /// of different indexes compare as noise: keep an index's terms
    /// together.
    pub fn compare(&self, other: &Self) -> Option<std::cmp::Ordering> {
        ore_block_compare(&self.0, &other.0)
    }
}

/// The inherent `from_bytes` as a std conversion — the same decoder.
impl<T: Orderable> TryFrom<Vec<u8>> for OreBlockTerm<T> {
    type Error = TermBytesError;

    fn try_from(bytes: Vec<u8>) -> Result<Self, Self::Error> {
        Self::from_bytes(bytes)
    }
}

/// The inherent `from_bytes` over a copy of `bytes`.
impl<T: Orderable> TryFrom<&[u8]> for OreBlockTerm<T> {
    type Error = TermBytesError;

    fn try_from(bytes: &[u8]) -> Result<Self, Self::Error> {
        Self::from_bytes(bytes.to_vec())
    }
}

term_serde!(OreBlockTerm);

/// The term of a block ORE index of `T` in a typed output. The key is
/// `ore_block`, the key that a stored tree writes it under. The bytes are
/// [`as_bytes`](OreBlockTerm::as_bytes).
///
/// A visitor names `T` to get this type with
/// [`downcast`](crate::output::Term::downcast). The term of each `T` is a
/// kind of its own.
///
/// A caller of an `OreBlockTerm` value gets the inherent
/// [`into_bytes`](OreBlockTerm::into_bytes), with the same bytes, and not
/// this method.
impl<T: Orderable + 'static> crate::output::Term for OreBlockTerm<T> {
    const KEY: &'static str = "ore_block";

    fn into_bytes(self) -> Vec<u8> {
        OreBlockTerm::into_bytes(self)
    }
}

/// The frozen byte encoding — the same bytes as the inherent `as_bytes`.
impl<T: Orderable> AsRef<[u8]> for OreBlockTerm<T> {
    fn as_ref(&self) -> &[u8] {
        self.0.as_bytes()
    }
}

/// The length only: a log of terms would show the order of their values.
impl<T: Orderable> fmt::Debug for OreBlockTerm<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OreBlockTerm")
            .field("len", &self.0.as_bytes().len())
            .finish()
    }
}

impl<T: Orderable> Clone for OreBlockTerm<T> {
    fn clone(&self) -> Self {
        Self(self.0.clone(), PhantomData)
    }
}

/// Two terms are equal when their values order equal. Their bytes
/// differ: each carries a random nonce.
impl<T: Orderable> PartialEq for OreBlockTerm<T> {
    fn eq(&self, other: &Self) -> bool {
        self.compare(other) == Some(std::cmp::Ordering::Equal)
    }
}

/// The scheme's comparison ([`OreBlockTerm::compare`]).
impl<T: Orderable> PartialOrd for OreBlockTerm<T> {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        self.compare(other)
    }
}

/// Key the order scheme `S` of one index from the PRF, under `domain` and
/// the index's context.
///
/// The PRF block keys the scheme inside Vitamin C's [`SchemeVisitor`] and
/// is wiped there: the block is copied into the scheme's key, which is wiped
/// when the scheme drops. The visitor holds no plaintext, so the value is
/// never passed to the PRF call, and a backend that derives the block later
/// keeps no copy of it. The caller then encrypts the value on the scheme, by
/// reference.
///
/// The column is opened with the value's target and the empty context:
/// the key is already this index's own, derived under the index's
/// descriptor, so there is nothing left for a context to separate. The
/// column's salt still binds the scheme and the target.
fn keyed<S>(prf: &HmacSha256Prf, domain: &[u8], context: &Context<'_>) -> Result<S, TermError>
where
    S: OrderKeyInit<Key = Protected<[u8; 32]>> + Send + 'static,
{
    let context_bytes = context.as_bytes();
    context_bytes
        .prf_visit_with_context(
            prf,
            Context::pae(&[domain, context_bytes]),
            SchemeVisitor::new(),
        )
        .into_result()
        .map_err(TermError::from_prf)
}

/// Why ore-rs produced no block ORE term, as a [`TermError`]: the value's
/// encoding refused it, the value is too long, text ends in NUL, or the
/// scheme failed. ore-rs's errors name no part of the value. A target the
/// scheme does not take cannot occur (`BlockOre` takes every target), and
/// reads as a scheme failure rather than a panic.
pub(crate) fn ore_block_error(error: OrderError<ore_rs::OreError>) -> TermError {
    use ore_rs::OreError;
    match error {
        OrderError::Term(error) => TermError::Normalize(error),
        OrderError::Backend(OreError::TooLong) => TermError::OreBlockTooLong,
        OrderError::Backend(OreError::TrailingNul) => TermError::OreBlockTrailingNul,
        OrderError::Backend(error) => TermError::OreBlock(Box::new(error)),
        other => TermError::OreBlock(other.to_string().into()),
    }
}

/// The order encoding of `value` as `target`. It needs no key, so a term
/// makes it first, before it keys its scheme, and a term whose keyset is
/// not loaded yet keeps it, not the value, until the keyset arrives.
/// vitaminc-ore holds it under `Protected`, which wipes it on drop. A value
/// handed over by value is wiped by the walk that reads it.
pub(crate) fn order_encoding<V: Encrypt, E>(
    target: OrderTarget,
    value: V,
) -> Result<OrderPlaintext, OrderError<E>> {
    match vitaminc_ore::order_terms(target, value) {
        Ok(mut terms) => terms
            .pop()
            .map(|term| term.normalized)
            .ok_or(OrderError::NotScalar),
        Err(error) => Err(match error.term() {
            Some(term) => OrderError::Term(term.error()),
            None => OrderError::NotScalar,
        }),
    }
}

/// An order term of `value`, which `derive` makes from the value's
/// encoding under the keyset's index key: during the build when the keyset
/// is loaded, and when the pending has loaded it otherwise. The encoding is
/// made first in both cases, so the value is read once, here, and not kept.
pub(crate) fn order_pending<'a, K, V, U, E>(
    cipher: &'a KeysetCipher<'_, K>,
    target: OrderTarget,
    value: V,
    context: Context<'static>,
    refused: fn(OrderError<E>) -> TermError,
    derive: DeriveOrder<U>,
) -> Pending<'a, U, K>
where
    V: Encrypt,
    U: MaybeSend + 'a,
{
    match order_encoding(target, value) {
        Ok(encoding) => cipher.term(move |prf| derive(prf, &encoding, context)),
        Err(error) => Pending::ready(cipher, Err(refused(error).into())),
    }
}

/// The derivation of an order term from an order encoding: [`ore`],
/// [`ope`], or [`ore_block`]. It takes the PRF of the keyset and the
/// context of the term. It returns the term in the form that the caller
/// keeps.
type DeriveOrder<U> = fn(&HmacSha256Prf, &OrderPlaintext, Context<'_>) -> Result<U, TermError>;

/// The ORE term of an order encoding, at the target it was made for: PRF
/// of the encoded context under a PAE-encoded `[domain, context]` framing,
/// the same framing every other term kind uses (see the module docs), so no
/// reimplementation of this derivation can collide with an equality or
/// match derivation. Only the context enters the PRF, never the plaintext,
/// whose encoding the keyed scheme encrypts. Deterministic, so write-time
/// and query-time terms agree; under a 2-party PRF backend this derivation
/// is a visible ZeroKMS event.
pub(crate) fn ore(
    prf: &HmacSha256Prf,
    encoding: &OrderPlaintext,
    context: Context<'_>,
) -> Result<OreClww8VariableV1, TermError> {
    let scheme: ClwwOre = keyed(prf, ORE_KEY_DOMAIN, &context)?;
    scheme
        .target(encoding.target())
        .encrypt_term(encoding)
        .map(vitaminc_ore::OrderTerm::into_raw)
        .map_err(order_error)
}

/// The OPE term of an order encoding, as [`ore`], under the OPE domain so
/// the two schemes never share a key. The JSON index derives a leaf's
/// ordering term through it, so a leaf's `op` is the term the scalar `Ope`
/// index stores for the same value.
pub(crate) fn ope(
    prf: &HmacSha256Prf,
    encoding: &OrderPlaintext,
    context: Context<'_>,
) -> Result<OpeClww8VariableV1, TermError> {
    let scheme: ClwwOpe = keyed(prf, OPE_KEY_DOMAIN, &context)?;
    scheme
        .target(encoding.target())
        .encrypt_term(encoding)
        .map(vitaminc_ore::OrderTerm::into_raw)
        .map_err(order_error)
}

/// The block ORE term of an order encoding, as [`ore`], under the block ORE
/// domain, so no CLLW scheme shares its key.
pub(crate) fn ore_block(
    prf: &HmacSha256Prf,
    encoding: &OrderPlaintext,
    context: Context<'_>,
) -> Result<ore_rs::Term, TermError> {
    let scheme: ore_rs::BlockOre = keyed(prf, ORE_BLOCK_KEY_DOMAIN, &context)?;
    scheme
        .target(encoding.target())
        .encrypt_term(encoding)
        .map(vitaminc_ore::OrderTerm::into_raw)
        .map_err(ore_block_error)
}

/// Whether block ORE takes `text` as order text: its order encoding (the
/// marker byte, then the fold, which a [`OreBlockTerm`] encrypts) must
/// exist, fit the chained scheme's 1024 bytes, and not end in NUL. These
/// are the refusals derivation makes, stated without a key, so a query is
/// refused at its boundary on both paths ([`query::order`]).
#[cfg(feature = "dynamic")]
pub(crate) fn ore_block_text(text: &str) -> Result<(), TermError> {
    let encoded = vitaminc_ore::text(text)?;
    ore_block_fits(vitaminc_protected::Controlled::risky_ref(&encoded))
}

/// Whether block ORE takes a text order encoding (the marker byte, then
/// the fold): the rule `ore_block_text` applies, over an encoding already
/// made.
pub(crate) fn ore_block_fits(encoded: &[u8]) -> Result<(), TermError> {
    if encoded.len() > ORE_BLOCK_MAX_BYTES {
        return Err(TermError::OreBlockTooLong);
    }
    if encoded.last() == Some(&0) {
        return Err(TermError::OreBlockTrailingNul);
    }
    Ok(())
}

/// Whether block ORE takes an order encoding: the rule of
/// [`ore_block_fits`] for text, and nothing to refuse for any other
/// target. The bytes are read in place, and not copied.
pub(crate) fn ore_block_takes(encoding: &OrderPlaintext) -> Result<(), TermError> {
    match encoding.target() {
        OrderTarget::Text => {
            ore_block_fits(vitaminc_protected::Controlled::risky_ref(encoding.bytes()))
        }
        _ => Ok(()),
    }
}

/// The longest text or bytes order encoding block ORE takes: ore-rs's
/// chained ceiling, 1024 bytes, which counts the marker byte `vitaminc-ore`
/// puts in front of the fold, so the fold itself is at most 1023.
const ORE_BLOCK_MAX_BYTES: usize = ore_rs::scheme::chained::DEFAULT_MAX_STR_BYTES.get();

/// The order terms of any [`Orderable`] source, by value or read in place.
/// Under the local HMAC backend each is derived during the synchronous
/// build when the keyset is loaded, and the returned [`Pending`] carries no
/// requests. A term derives no descriptor and requests no data key.
///
/// A value handed over by value is wiped by the walk that encodes it. A
/// value read in place stays with the caller, and is not copied. When the
/// keyset is not loaded yet, the pending keeps the value's order encoding
/// until it is, and wipes it.
macro_rules! order_term {
    ($($term:ident: $scheme:ident, $refused:ident, $wrap:expr;)+) => {$(
        impl<'c, S, K, T> Term<S, K, NonEmpty<T>> for $term<S>
        where
            S: Orderable,
            T: IntoPrfContext<'c>,
        {
            fn encrypt_from<'a>(
                source: S,
                cipher: &'a KeysetCipher<'_, K>,
                context: NonEmpty<T>,
            ) -> Pending<'a, Self, K>
            where
                Self: 'a,
            {
                let context = context.into_prf_context().into_owned();
                order_pending(cipher, target_of::<S>(), source, context, $refused, |prf, encoding, context| {
                    $scheme(prf, encoding, context).map($wrap)
                })
            }
        }

        impl<'c, S, K, T> Term<&S, K, NonEmpty<T>> for $term<S>
        where
            S: Orderable + EncryptRef,
            T: IntoPrfContext<'c>,
        {
            fn encrypt_from<'a>(
                source: &S,
                cipher: &'a KeysetCipher<'_, K>,
                context: NonEmpty<T>,
            ) -> Pending<'a, Self, K>
            where
                Self: 'a,
            {
                let context = context.into_prf_context().into_owned();
                order_pending(cipher, target_of::<S>(), source.lend(), context, $refused, |prf, encoding, context| {
                    $scheme(prf, encoding, context).map($wrap)
                })
            }
        }
    )+};
}
order_term! {
    OreTerm: ore, order_error, OreTerm::new;
    OpeTerm: ope, order_error, OpeTerm::new;
    OreBlockTerm: ore_block, ore_block_error, OreBlockTerm::derived;
}

// =============================================================================
// Term generation on the cipher
// =============================================================================

/// Term derivations that the `dynamic` path shares.
///
/// A term that your app stores comes from a target. That is a derived
/// record's field, an [`Encrypted`](crate::target::Encrypted), or a bare
/// term target such as [`EqualityTerm`] or [`MatchTerms`].
///
/// A query comes from the field's reference, such as
/// `EncryptedUser::EMAIL.eq(..)`. The reference builds it in the stored
/// term's domain. A query target run on its own, such as
/// [`matching_query`](crate::target::matching_query), also builds one, under
/// the context you pass. Not all query terms are the same as the stored
/// terms. A bare [`MatchTerms`] with [`MatchOptions::short_words`] on is a
/// stored filter, not a query.
impl<K> KeysetCipher<'_, K> {
    /// The equality term of one scalar that the caller has already
    /// normalized. The `dynamic` path walks a value to its one scalar and
    /// normalizes it there, with the `recipher_normalize::normalize` that
    /// the typed path's sink applies.
    #[cfg(feature = "dynamic")]
    pub(crate) fn equality_term_normalized<'c>(
        &self,
        normalized: Normalized,
        descriptor: NonEmpty<impl IntoPrfContext<'c>>,
    ) -> Pending<'_, EqualityTerm, K> {
        let context = descriptor.into_prf_context().into_owned();
        self.term(move |prf| equality_of_normalized(prf, normalized, context))
    }

    /// The term that `derive` makes with the keyset's index key: now when
    /// the keyset is loaded, or when the pending has loaded it. The pending
    /// keeps what `derive` holds until then, such as an order encoding or a
    /// normalized value, and both are wiped when they are dropped.
    ///
    /// Every equality term and every order term is derived here: the
    /// indexes of a declaration, the order term types through
    /// [`order_pending`], and the `dynamic` path.
    pub(crate) fn term<'s, U, D>(&'s self, derive: D) -> Pending<'s, U, K>
    where
        U: MaybeSend + 's,
        D: FnOnce(&HmacSha256Prf) -> Result<U, TermError> + MaybeSend + 's,
    {
        match self.loaded_state() {
            Some(keyset) => {
                let term = derive(&keyset.prf).map_err(Error::from);
                Pending::ready(self, term)
            }
            None => self.deferred(move |keyset| derive(&keyset.prf).map_err(Error::from)),
        }
    }
}

#[cfg(test)]
mod tests;

/// An order term of a value read in place, through a keyset that is not
/// loaded yet. The pending keeps the value's order encoding, and no borrow
/// of the value.
#[cfg(test)]
mod order_terms_before_the_keyset_loads {
    use stack_kms::{FakeCredentialKeySource, SecretToken};

    use super::*;
    use crate::{nonempty, StackCipher};

    async fn not_loaded() -> StackCipher<FakeCredentialKeySource> {
        StackCipher::builder()
            .kms(FakeCredentialKeySource::new())
            .init()
            .await
            .unwrap()
    }
    fn jwt() -> SecretToken {
        SecretToken::new("alice.jwt")
    }

    /// The term made before the load is the term made after it, for each of
    /// the three order schemes, and it still orders against another value's.
    #[tokio::test]
    async fn a_borrowed_value_has_the_term_a_loaded_keyset_derives() {
        let cipher = not_loaded().await;
        let keyset = cipher.default_keyset();
        let context = || nonempty!("readings").with("level");
        macro_rules! term {
            ($term:ty, $value:expr) => {
                <$term as Term<&_, _, _>>::encrypt_from($value, &keyset, context())
                    .with_credential(jwt())
                    .await
                    .unwrap()
            };
        }

        // Each first call is built while the keyset is not loaded.
        assert!(keyset.loaded_state().is_none());
        let before = <OreTerm<u32> as Term<&u32, _, _>>::encrypt_from(&7, &keyset, context());
        let ope_before = <OpeTerm<u32> as Term<&u32, _, _>>::encrypt_from(&7, &keyset, context());
        let block_before = <OreBlockTerm<String> as Term<&String, _, _>>::encrypt_from(
            &String::from("ada"),
            &keyset,
            context(),
        );
        let before = before.with_credential(jwt()).await.unwrap();
        let ope_before = ope_before.with_credential(jwt()).await.unwrap();
        let block_before = block_before.with_credential(jwt()).await.unwrap();

        assert!(
            keyset.loaded_state().is_some(),
            "the calls loaded the keyset"
        );
        assert_eq!(before.as_bytes(), term!(OreTerm<u32>, &7).as_bytes());
        assert_eq!(ope_before.as_bytes(), term!(OpeTerm<u32>, &7).as_bytes());
        let ada = String::from("ada");
        let bob = String::from("bob");
        assert_eq!(
            block_before.compare(&term!(OreBlockTerm<String>, &ada)),
            Some(std::cmp::Ordering::Equal)
        );
        assert_eq!(
            block_before.compare(&term!(OreBlockTerm<String>, &bob)),
            Some(std::cmp::Ordering::Less)
        );
    }

    /// A value with no order encoding is refused with the same error
    /// before the load as after it.
    #[tokio::test]
    async fn a_refused_value_reads_the_same_before_and_after_the_load() {
        // U+0378 is not assigned in Unicode 16.
        let unassigned = String::from("\u{378}");
        let context = || nonempty!("readings").with("level");

        let cipher = not_loaded().await;
        let keyset = cipher.default_keyset();
        assert!(keyset.loaded_state().is_none());
        let before = <OreBlockTerm<String> as Term<&String, _, _>>::encrypt_from(
            &unassigned,
            &keyset,
            context(),
        )
        .with_credential(jwt())
        .await
        .map(drop)
        .unwrap_err();

        // A term that is not refused loads the keyset.
        let _ = <OreTerm<u32> as Term<&u32, _, _>>::encrypt_from(&7, &keyset, context())
            .with_credential(jwt())
            .await
            .unwrap();
        assert!(keyset.loaded_state().is_some());
        let after = <OreBlockTerm<String> as Term<&String, _, _>>::encrypt_from(
            &unassigned,
            &keyset,
            context(),
        )
        .with_credential(jwt())
        .await
        .map(drop)
        .unwrap_err();
        assert_eq!(format!("{before:?}"), format!("{after:?}"));
        assert!(
            matches!(before, Error::Term(TermError::Normalize(_))),
            "{before:?}"
        );
    }
}
