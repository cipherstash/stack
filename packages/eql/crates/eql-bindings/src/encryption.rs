//! Opt-in Stack Encrypt support for [`TextEq`] and [`TextEqQuery`].
//!
//! The target declares its operations; Stack Encrypt invokes Vitamin C's
//! plaintext implementations. These adapters only encode encrypted outputs.
//! Equality compares text in Unicode 16 NFC, the normal form
//! `recipher-normalize` gives it, and folds no case: `café` written with a
//! precomposed `é` and with `e` and a combining accent is one value, `Café`
//! another. The stored identifier supplies context for ciphertext and terms.
//!
//! Order (the `op` term of the `Ord` and `OrdOpe` types) compares ADR-0002's
//! order key, which folds text's case and accents: `Café` and `cafe` are
//! neither `<` nor `>` each other, while `=` on a `TextOrd` column, which
//! reads the equality term, still tells them apart.
//!
//! This is a new producer profile, independent of existing cipherstash-client
//! ciphertext and terms, so it writes the `eql_v4` domains ([`crate::v4`]),
//! never `eql_v3` (ADR-0002).
//!
//! [`TextEq`]: crate::v4::text::TextEq
//! [`TextEqQuery`]: crate::v4::text::TextEqQuery
//!
//! # Example
//!
//! Enable the `stack-encrypt` feature on `eql-bindings`. Both targets accept
//! a [`String`] as plaintext and a [`NonEmpty<Identifier>`] as context.
//! [`Identifier::for_column`] validates the table and column. Pass the
//! identifier it returns to `encrypt_into_with_context`, and the output stores
//! it in `i`.
//! The output type selects the encryption operations: [`TextEq`] includes
//! ciphertext and an equality term, while [`TextEqQuery`] contains only the term.
//!
//! An [`Identifier`] is Stack Encrypt's [`Describe`]: its ZeroKMS descriptor is
//! the table and the column as two parts, rendered `users/email`, the same
//! context and descriptor as the two-segment [`stack_encrypt::Label`]. A
//! direct consumer of Stack Encrypt names its data with a `Label`; an EQL
//! consumer names it with an `Identifier`, and the two interoperate.
//!
//! This complete example runs locally without credentials. It uses real
//! encryption with `stack_kms::FakeDataKeySource`, whose keys exist only for
//! this process. Add `stack-encrypt`, `stack-kms` (with `default-features = false`
//! and `features = ["test-support"]`), and `tokio` (with `features = ["rt", "macros"]`)
//! to your example's dependencies.
//!
//! The code below is executed by `cargo test -p eql-encryption-tests --test
//! text_eq_example`. It is excluded from this crate's doctests so its optional
//! test key source and runtime remain in the separate encryption test crate.
#![doc = concat!("```rust,ignore\n", include_str!("encryption/example.rs"), "\n```")]
//!
//! For ZeroKMS, enable Stack Encrypt's `http` feature and replace the fake-key
//! builder with `StackCipher::new().await?`, using your configured CipherStash
//! credentials. The encryption and decryption calls are identical.
//!
#![cfg_attr(
    feature = "targets",
    doc = "A binding that holds no Rust type to name runs the same encryption by the type's *name* through [`targets`] (`targets` feature): the catalog-generated table of EQL types a data plan may name as a field target, and `encrypt` / `decrypt` / `query` dispatching on that name."
)]
#![cfg_attr(
    not(feature = "targets"),
    doc = "A binding that holds no Rust type to name runs the same encryption by the type's *name* through `targets`, with the `targets` feature: the catalog-generated table of EQL types a data plan may name as a field target, and `encrypt` / `decrypt` / `query` dispatching on that name."
)]
//!
//! Use the same table and column identifier for writes and queries.
//! `decrypt_from_with_context(stored, &keyset, column)` also checks that the
//! stored identifier matches the expected destination before retrieving keys.
//! `decrypt_from(stored, &keyset)` instead uses the stored identifier alone.
//!
//! # A `TextEq` from a declaration
//!
//! A declaration of Stack Encrypt says how a value is encrypted. Its path
//! is a label: the table, then the column. [`TextEq::visitor`] returns a
//! [`TextEqVisitor`]. That visitor builds a `TextEq` from the outputs of
//! the declaration, and takes `i` from the label of the path. Each other
//! label, such as the tenant of a labelled partition, is stored in `l`.
//!
//! `outputs.transcode::<TextEq>()` builds a `TextEq` with that visitor
//! ([`Reader::transcode`]). The docs of the visitor have an example.
//!
//! The same declaration opens the `TextEq`. A `TextEq` is a [`Reader`]. It
//! gives back the outputs of the declaration, with the label of the path
//! built from `i`, and each label of `l`. So `stored.transcode()` builds the [`StackCipherText`]
//! that the declaration decrypts: `email.decrypt(stored.transcode()?,
//! &cipher)`. The example of the visitor opens the `TextEq` that it built.
//!
//! The declaration compares each label with its own path, partition, and
//! bind, before any key is requested. A `TextEq` whose `i` names another
//! table or column is refused with [`Error::ContextMismatch`]. So is a
//! `TextEq` whose `l` names another tenant.
//!
//! [`TextEq::visitor`]: stack_encrypt::sealed::Transcode::visitor
//! [`Reader::transcode`]: stack_encrypt::sealed::Reader::transcode
//! [`Reader`]: stack_encrypt::sealed::Reader
//! [`Error::ContextMismatch`]: stack_encrypt::Error::ContextMismatch
//!
//! # Unsupported conversions
//!
//! Query terms cannot recover plaintext:
//! ```compile_fail
//! use eql_bindings::v4::text::TextEqQuery;
//! fn require<T: stack_encrypt::target::DecryptSource<String>>() {}
//! require::<TextEqQuery>();
//! ```
//! An encrypted EQL record is not a plaintext value:
//! ```compile_fail
//! use eql_bindings::v4::text::TextEq;
//! fn require<T: stack_encrypt::Encrypt>() {}
//! require::<TextEq>();
//! ```
//! The text domain accepts text, and requires a concrete column identifier:
//! ```compile_fail
//! use eql_bindings::v4::text::TextEq;
//! fn require<T: stack_encrypt::target::EncryptTarget<u32>>() {}
//! require::<TextEq>();
//! ```
//! ```compile_fail
//! use eql_bindings::v4::text::TextEq;
//! fn require<T: stack_encrypt::target::EncryptTarget<
//!     String,
//!     ContextInput = stack_encrypt::context::NoCallerContext,
//! >>() {}
//! require::<TextEq>();
//! ```

pub mod query;

mod declaration;
pub use declaration::TextEqVisitor;

// The by-name dispatch over the EQL v4 types (`targets` feature). A plain
// comment: a doc comment here would resolve the module's own links from
// this scope.
#[cfg(feature = "targets")]
pub mod targets;

// The EQL types as Stack Encrypt's resolver (`targets` feature).
#[cfg(feature = "targets")]
mod resolver;
#[cfg(feature = "targets")]
pub use resolver::EqlTargets;

use base64::{engine::general_purpose::STANDARD, Engine as _};
use stack_encrypt::context::{AeadContext, CallerContext, ContextFromField, RequiredContext};
use stack_encrypt::index::{
    EqualityTerm, MatchConfig, MatchOptions, MatchTerms, TermError, Tokenizer,
};
use stack_encrypt::sealed::{Reader, Transcode, Visitor};
use stack_encrypt::target::{self, DecryptSource, EncryptTarget, IndexSpec, Owned};
use stack_encrypt::{
    CipherText, ContextPiece, Decrypt, DecryptField, Decryptable, Decryption, Describe,
    Description, Encrypt, EncryptRef, Encryption, Error, IntoContext, MaybeEmpty, NonEmpty,
    SealedValue, StackCipherText, Term,
};
use zeroize::Zeroize;

use crate::{
    v3::terms::{BloomFilter, Ciphertext, Hmac256},
    v4::terms::QueryBloomFilter,
    Identifier,
};

// A `c` starts with a prefix that names the producer and the version of the
// format, so a legacy EQL ciphertext is never read as a native Stack Encrypt
// leaf. The body after it is base64 of the cipher's own SealedValue encoding,
// never a serialization of the plaintext.
//
// A reader takes both prefixes and gets the same leaf from each. A writer
// writes `stack-encrypt:1:`: a reader that knows only that prefix cannot open
// a value with `rc:1:`. The two differ in their first character, so at most
// one matches a given `c`.
const CIPHERTEXT_PREFIX: &str = "stack-encrypt:1:";
const CIPHERTEXT_PREFIXES_READ: [&str; 2] = ["rc:1:", CIPHERTEXT_PREFIX];

/// The base64 body of a stored `c`, or `None` when no prefix that a reader
/// takes starts it.
fn ciphertext_body(c: &str) -> Option<&str> {
    CIPHERTEXT_PREFIXES_READ
        .iter()
        .find_map(|prefix| c.strip_prefix(prefix))
}

fn codec(error: impl std::error::Error + Send + Sync + 'static) -> Error {
    Error::Other(Box::new(error))
}

impl Identifier {
    /// The most bytes that a PostgreSQL table or column name can have.
    ///
    /// PostgreSQL cuts a longer name to this length, and gives no error. So
    /// two long names that begin with the same 63 bytes would name one
    /// column, but be two different contexts.
    pub const MAX_NAME_BYTES: usize = 63;

    /// The identifier of `column` in `table`, for writes and queries.
    ///
    /// ```
    /// use eql_bindings::encryption::IdentifierError;
    /// use eql_bindings::Identifier;
    ///
    /// let email = Identifier::for_column("users", "email")?;
    /// assert_eq!(email.into_inner().c, "email");
    ///
    /// // A name longer than 63 bytes would be cut by PostgreSQL.
    /// let long = "a".repeat(64);
    /// assert_eq!(
    ///     Identifier::for_column("users", long),
    ///     Err(IdentifierError::ColumnTooLong { bytes: 64 })
    /// );
    /// # Ok::<(), IdentifierError>(())
    /// ```
    ///
    /// # Errors
    ///
    /// An [`IdentifierError`] when the table or the column name is empty,
    /// or longer than [`MAX_NAME_BYTES`](Self::MAX_NAME_BYTES). The length
    /// is counted in bytes of UTF-8, as PostgreSQL counts it, not in
    /// characters.
    pub fn for_column(
        table: impl Into<String>,
        column: impl Into<String>,
    ) -> Result<NonEmpty<Self>, IdentifierError> {
        let (t, c) = (table.into(), column.into());
        match (t.len(), c.len()) {
            (0, _) => Err(IdentifierError::EmptyTable),
            (_, 0) => Err(IdentifierError::EmptyColumn),
            (bytes, _) if bytes > Self::MAX_NAME_BYTES => {
                Err(IdentifierError::TableTooLong { bytes })
            }
            (_, bytes) if bytes > Self::MAX_NAME_BYTES => {
                Err(IdentifierError::ColumnTooLong { bytes })
            }
            _ => Ok(NonEmpty::new(Self { t, c })
                .expect("neither name is empty, so the identifier is not empty")),
        }
    }

    /// The column a two-segment label names, table then column, or `None`
    /// for a label of any other length. One reading of a label for the
    /// by-name dispatch (`targets::Identifier::from_label`) and the typed
    /// query of a field reference ([`query`]).
    pub(crate) fn column_of(label: &stack_encrypt::Label) -> Option<NonEmpty<Self>> {
        let mut segments = label.segments();
        let (Some(table), Some(column), None) = (segments.next(), segments.next(), segments.next())
        else {
            return None;
        };
        // A label segment is never empty. A segment longer than a
        // PostgreSQL name names no column.
        Self::for_column(table, column).ok()
    }
}

/// Why [`Identifier::for_column`] refused a table or a column name.
///
/// The message names the name that is refused, and its length in bytes. It
/// does not quote the name.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum IdentifierError {
    /// The table name is empty.
    #[error("the table name is empty")]
    EmptyTable,
    /// The column name is empty.
    #[error("the column name is empty")]
    EmptyColumn,
    /// The table name is longer than PostgreSQL's limit of 63 bytes.
    #[error(
        "the table name is {bytes} bytes long. PostgreSQL cuts a name longer than 63 bytes, \
         with no error"
    )]
    TableTooLong {
        /// The length of the table name, in bytes of UTF-8.
        bytes: usize,
    },
    /// The column name is longer than PostgreSQL's limit of 63 bytes.
    #[error(
        "the column name is {bytes} bytes long. PostgreSQL cuts a name longer than 63 bytes, \
         with no error"
    )]
    ColumnTooLong {
        /// The length of the column name, in bytes of UTF-8.
        bytes: usize,
    },
}

impl MaybeEmpty for Identifier {
    fn is_empty(&self) -> bool {
        self.t.is_empty() || self.c.is_empty()
    }
}
/// The identifier's descriptor is the table and the column, two parts: it
/// renders `users/email` in the ZeroKMS log, and a table or column that
/// contains `/` is escaped rather than read as two. The same two parts are the
/// context the ciphertext is sealed under and the equality term is derived
/// under ([`IntoContext`] below returns [`Describe::to_context`]), so the
/// descriptor ZeroKMS binds and the AAD never disagree. It is the same
/// context as the two-segment [`stack_encrypt::Label`] and as the pair a
/// `#[stash(struct = .., scope = "<table>")]` derive binds.
impl Describe for Identifier {
    fn describe(&self) -> Description {
        Description::text(self.t.as_str()).then_text(self.c.as_str())
    }
}

// One context view serves both derivations: vitaminc's `IntoAad` and
// `IntoPrfContext` are blankets over `IntoContext`, so the ciphertext AAD, the
// ZeroKMS descriptor and the equality term's PRF context all see the same
// (table, column) pair — the one `Describe` pushes.
impl<'a> IntoContext<'a> for Identifier {
    fn into_context(self) -> ContextPiece<'a> {
        self.to_context()
    }
}
/// A borrowed identifier is the same context, so a call can pass `&column`
/// and keep the identifier for the next call.
impl<'a> IntoContext<'a> for &'a Identifier {
    fn into_context(self) -> ContextPiece<'a> {
        self.to_context()
    }
}

/// An EQL type can be a field of a derived `struct = ..` record. The record
/// gives the field a context of its own: the record's scope, then the
/// field's name, such as `("members", "email")`. The EQL type stores that
/// pair in `i` as its column: table `members`, column `email`.
///
/// `i` holds those two declared names, and nothing a caller supplies. A
/// record can also list a scope or a binding, such as a tenant or a row ID.
/// They come after the column, as they do for a field of any other type.
/// The field's terms derive under the column and the scope. Its
/// ciphertext is sealed under the column, the scope and the binding. None
/// of that is stored in `i`, so the reader supplies the scope and the
/// binding again. The names of a record that holds this one as a field
/// come after the column as a scope does.
///
/// With no scope and no binding, the field writes the terms that the type
/// writes on its own under `Identifier::for_column("members", "email")`.
///
/// A scope or a field name that [`Identifier::for_column`] refuses, such as
/// one longer than 63 bytes, gives no column.
impl ContextFromField for Identifier {
    fn from_field(own: &ContextPiece<'_>) -> Option<NonEmpty<Self>> {
        let ContextPiece::List(parts) = own else {
            return None;
        };
        let [ContextPiece::Text(table), ContextPiece::Text(column)] = parts.as_slice() else {
            return None;
        };
        Self::for_column(table.as_ref(), column.as_ref()).ok()
    }
}

/// Builds the final EQL ciphertext string from a native sealed leaf: the
/// `stack-encrypt:1:` prefix, then the leaf in base64.
#[doc(hidden)]
pub struct CiphertextVisitor;
impl Visitor for CiphertextVisitor {
    type Value = Ciphertext;
    fn sealed(self, leaf: SealedValue) -> Result<Self::Value, Error> {
        let mut encoded = String::from(CIPHERTEXT_PREFIX);
        STANDARD.encode_string(leaf.to_bytes(), &mut encoded);
        Ok(Ciphertext(encoded))
    }
}
impl Transcode for Ciphertext {
    type Visitor = CiphertextVisitor;
    fn visitor() -> Self::Visitor {
        CiphertextVisitor
    }
}
/// Reads a `c` that starts with `rc:1:` or `stack-encrypt:1:`. Both give the
/// same leaf for the same body. Any other start is refused with the error
/// "unsupported EQL ciphertext producer or version", before the body is
/// decoded.
impl Reader for Ciphertext {
    fn read<V: Visitor>(self, visitor: V) -> Result<V::Value, Error> {
        let body = ciphertext_body(&self.0)
            .ok_or_else(|| Error::Other("unsupported EQL ciphertext producer or version".into()))?;
        let bytes = STANDARD.decode(body).map_err(codec)?;
        visitor.sealed(SealedValue::from_bytes(&bytes).map_err(codec)?)
    }
}

// The canonical ciphertext, read into EQL's `c`. The declaration requires the
// AEAD (authenticated encryption) half of the context, as Stack Encrypt's own
// `StackCipherText` does.
//
// The borrowed form reads the plaintext in place. The owned form is Stack
// Encrypt's own owned form of `StackCipherText`: it moves the value into the
// seal, and wipes it when the context is refused.
impl<S: Encrypt + EncryptRef + Zeroize> EncryptTarget<S> for Ciphertext {
    type ContextInput = RequiredContext<AeadContext>;
    fn encryption<'s, K: 'static>() -> Encryption<'s, S, Self, K, Self::ContextInput>
    where
        S: 's,
    {
        target::ciphertext().accepting().transcode()
    }
    fn owned_encryption<'s, K: 'static>() -> Encryption<'s, S, Self, K, Self::ContextInput, Owned>
    where
        S: 's,
    {
        <StackCipherText as EncryptTarget<S>>::owned_encryption().transcode()
    }
}

/// Reads a stored `c` back as the native sealed leaf it encodes. Public for
/// the encryption test crate, which opens the leaf with Stack Encrypt directly
/// to prove the two decryption paths agree; not part of the supported API.
#[doc(hidden)]
pub struct NativeCiphertextVisitor;
impl Visitor for NativeCiphertextVisitor {
    type Value = StackCipherText;
    fn sealed(self, leaf: SealedValue) -> Result<Self::Value, Error> {
        Ok(CipherText::Single(leaf))
    }
}
impl<P: Decrypt + Zeroize + Send + 'static> DecryptSource<P> for Ciphertext {
    type ContextInput = RequiredContext<AeadContext>;
    fn decryption<K: 'static>(self, context: Self::ContextInput) -> Decryption<P, K> {
        match self.read(NativeCiphertextVisitor) {
            Ok(native) => target::open(native, context.into_inner()),
            Err(error) => Decryption::failed(error),
        }
    }
}
impl Decryptable for Ciphertext {
    const DECRYPTABLE: bool = true;
}
impl<P: Zeroize, Ctx> DecryptField<P, Ctx> for Ciphertext
where
    Self: DecryptSource<P>,
    Ctx: Into<<Self as DecryptSource<P>>::ContextInput>,
{
    fn decryption_field<K: 'static>(self, context: Ctx) -> Option<Decryption<P, K>> {
        Some(DecryptSource::decryption(self, context.into()))
    }
}

/// Builds EQL's hex equality term from the native HMAC output.
#[doc(hidden)]
pub struct EqualityVisitor;
impl Visitor for EqualityVisitor {
    type Value = Hmac256;
    fn equality(self, term: EqualityTerm) -> Result<Self::Value, Error> {
        Ok(hmac256(&term))
    }
    /// The term node under `eq` in the outputs of a declaration. Its bytes
    /// are the bytes of an equality term. A node of another length is
    /// refused with a `TermBytesError`.
    fn term(self, term: Term) -> Result<Self::Value, Error> {
        EqualityTerm::try_from(term.as_bytes())
            .map(|term| hmac256(&term))
            .map_err(codec)
    }
}

/// EQL's `hm` for an equality term: the HMAC, hex encoded. One encoding for
/// stored values and query twins alike.
fn hmac256(term: &EqualityTerm) -> Hmac256 {
    Hmac256(hex::encode(term.as_bytes()))
}
impl Transcode for Hmac256 {
    type Visitor = EqualityVisitor;
    fn visitor() -> Self::Visitor {
        EqualityVisitor
    }
}
impl<S: Encrypt + EncryptRef + Zeroize> EncryptTarget<S> for Hmac256 {
    type ContextInput = RequiredContext<CallerContext>;
    fn encryption<'s, K: 'static>() -> Encryption<'s, S, Self, K, Self::ContextInput>
    where
        S: 's,
    {
        target::equality().accepting().transcode()
    }
    /// The equality index: a type holding an `hm` answers `op::Eq`
    /// through it.
    fn indexes() -> Vec<IndexSpec> {
        vec![IndexSpec::Equality]
    }
}
impl Decryptable for Hmac256 {
    const DECRYPTABLE: bool = false;
}
impl<P, Ctx> DecryptField<P, Ctx> for Hmac256 {
    fn decryption_field<K: 'static>(self, _: Ctx) -> Option<Decryption<P, K>> {
        None
    }
}

/// The match configuration of EQL v4's match types (`TextMatch`,
/// `TextSearch`, `TextSearchOre`): 3-grams of the lower-cased text, plus each
/// two-letter word whole as one more token (Stack Encrypt's
/// `MatchOptions::short_words`), `k = 6` positions per token in a 2048-bit
/// filter.
///
/// The short-word tokens are what make a two-letter surname searchable: "Ng"
/// cuts no 3-gram, so without them it would be no `TextMatch` value at all,
/// and the query "ng" would be refused. With them, "Ng" stores one token.
/// `@@` with the query "ng" finds the rows that contain the word "Ng", such
/// as "Ng", "Mike Ng", and "Ng, Mike". The query does not find "Nguyen".
///
/// A query asks for its word token only when the whole query is one
/// two-letter word. A query of three characters or more asks for its
/// 3-grams alone ([`QueryBloomFilter`]). So "Mike Ng" finds "Mike Ng" and
/// "Mike Nguyen", and "san fr" finds "San Francisco".
///
/// What it reveals: one more token per two-letter word, in every stored
/// value that contains one. The token uses the same PRF in a domain of its
/// own, the same filter, and the same containment rule. The token is unique
/// to the word. Someone who clusters tokens across rows can tell "Ng" from
/// "Nguyen". Without the word token, they see only the trigram `" ng"` that
/// both share.
///
/// [`QueryBloomFilter`]: crate::v4::terms::QueryBloomFilter
///
/// Pinned here rather than taken from Stack Encrypt's default, because it is
/// part of the stored format: a stored filter and a query filter agree only
/// when both were built under the same values, and nothing in the payload
/// records them. Changing any of them is a new domain or payload version,
/// never an edit in place. Every position is below 2048, so it fits a
/// `smallint`.
///
/// A filter is a set of bits, so `@@` can return rows that do not contain the
/// query (false positives) and never misses one that does. 2048 bits keeps
/// that rate low for text of a few hundred characters; re-check matches
/// after decrypting where it matters.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct EqlMatch;
impl MatchConfig for EqlMatch {
    fn options() -> MatchOptions {
        MatchOptions {
            tokenizer: Tokenizer::Ngram { length: 3 },
            downcase: true,
            short_words: true,
            k: 6,
            m: 2048,
        }
    }
}

/// Builds EQL's bloom filter, the set bit positions as `smallint`s, from the
/// native match terms built under [`EqlMatch`]: the stored filter of
/// `TextMatch`, `TextSearch` and `TextSearchOre`. Every stored filter and
/// every query filter is built under
/// [`EqlMatch`], so they agree on every token a query keeps. A query can
/// keep fewer tokens than the same text stores. A query's filter is a
/// [`QueryBloomFilter`] ([`QueryMatchVisitor`]). Matching
/// cipherstash-client's parameters is not a goal, because cipherstash-client
/// never writes an `eql_v4` column.
///
/// Some text cuts no token: empty text, text of separators only, or text
/// shorter than a 3-gram with no two-letter word, such as one letter. Such
/// text is stored as the empty filter, as Stack Encrypt stores it, in every
/// type. No `@@` query finds an empty filter, because a query's filter is
/// never empty. This crate refuses a query of such text
/// ([`QueryMatchVisitor`]), and EQL v4's SQL raises on a query operand
/// whose `bf` is empty.
#[doc(hidden)]
pub struct MatchVisitor;
impl Visitor for MatchVisitor {
    type Value = BloomFilter;
    fn matching<O: MatchConfig>(self, terms: MatchTerms<O>) -> Result<Self::Value, Error> {
        bloom_filter(terms.positions())
    }
}

/// EQL's `bf` for a filter's set positions, each as a `smallint`. One
/// encoding for stored values and query twins alike.
fn bloom_filter(positions: &[u16]) -> Result<BloomFilter, Error> {
    positions
        .iter()
        .map(|&position| {
            i16::try_from(position).map_err(|_| {
                Error::Other(
                    "a match position does not fit a smallint; EQL's bloom filter stores \
                     filters of at most 32768 bits"
                        .into(),
                )
            })
        })
        .collect::<Result<_, _>>()
        .map(BloomFilter)
}
impl Transcode for BloomFilter {
    type Visitor = MatchVisitor;
    fn visitor() -> Self::Visitor {
        MatchVisitor
    }
}
impl<S: AsRef<str> + Zeroize> EncryptTarget<S> for BloomFilter {
    type ContextInput = RequiredContext<CallerContext>;
    fn encryption<'s, K: 'static>() -> Encryption<'s, S, Self, K, Self::ContextInput>
    where
        S: 's,
    {
        // The type annotation names the match configuration. Inference fills
        // in the other type parameters of `matching`.
        let terms: Encryption<'s, S, MatchTerms<EqlMatch>, K, CallerContext> = target::matching();
        terms.accepting().transcode()
    }
    /// The match index under [`EqlMatch`]: a type holding a `bf` answers
    /// `op::Matches` through it.
    fn indexes() -> Vec<IndexSpec> {
        vec![IndexSpec::Match(EqlMatch::options())]
    }
}
impl Decryptable for BloomFilter {
    const DECRYPTABLE: bool = false;
}
impl<P, Ctx> DecryptField<P, Ctx> for BloomFilter {
    fn decryption_field<K: 'static>(self, _: Ctx) -> Option<Decryption<P, K>> {
        None
    }
}

/// Builds a query's filter from the tokens the query keeps (see
/// [`QueryBloomFilter`]). Text with no token is refused with
/// [`TermError::EmptyTermText`], so a query's filter is never empty: every
/// stored filter contains the empty filter.
#[doc(hidden)]
pub struct QueryMatchVisitor;
impl Visitor for QueryMatchVisitor {
    type Value = QueryBloomFilter;
    fn matching<O: MatchConfig>(self, terms: MatchTerms<O>) -> Result<Self::Value, Error> {
        if terms.positions().is_empty() {
            return Err(Error::Term(TermError::EmptyTermText));
        }
        bloom_filter(terms.positions()).map(QueryBloomFilter)
    }
}
impl Transcode for QueryBloomFilter {
    type Visitor = QueryMatchVisitor;
    fn visitor() -> Self::Visitor {
        QueryMatchVisitor
    }
}
impl<S: AsRef<str> + Zeroize> EncryptTarget<S> for QueryBloomFilter {
    type ContextInput = RequiredContext<CallerContext>;
    fn encryption<'s, K: 'static>() -> Encryption<'s, S, Self, K, Self::ContextInput>
    where
        S: 's,
    {
        // A query's tokens: its two-letter words only when the whole query is
        // one two-letter word. The annotation names the match configuration,
        // as for `BloomFilter`.
        let terms: Encryption<'s, S, MatchTerms<EqlMatch>, K, CallerContext> =
            target::matching_query();
        terms.accepting().transcode()
    }
    /// The match index under [`EqlMatch`], as for [`BloomFilter`]. A query
    /// twin with a `bf` is a query of that index.
    fn indexes() -> Vec<IndexSpec> {
        vec![IndexSpec::Match(EqlMatch::options())]
    }
}
impl Decryptable for QueryBloomFilter {
    const DECRYPTABLE: bool = false;
}
impl<P, Ctx> DecryptField<P, Ctx> for QueryBloomFilter {
    fn decryption_field<K: 'static>(self, _: Ctx) -> Option<Decryption<P, K>> {
        None
    }
}

#[cfg(test)]
mod tests {
    use stack_encrypt::{nonempty, Descriptor, Label};

    use super::*;

    /// The stored format: a change here strands every filter already stored
    /// under the old values, so it must arrive as a new domain or payload
    /// version, and this test makes that a deliberate edit.
    #[test]
    fn the_match_configuration_is_pinned() {
        let options = EqlMatch::options();
        assert!(matches!(options.tokenizer, Tokenizer::Ngram { length: 3 }));
        assert!(options.downcase);
        assert!(
            options.short_words,
            "the v4 match types index each two-letter word whole"
        );
        assert_eq!(options.k, 6);
        assert_eq!(options.m, 2048);
        assert!(
            options.m <= 1 << 15,
            "every position must fit EQL's smallint filter"
        );
    }

    fn id(t: &str, c: &str) -> Identifier {
        Identifier {
            t: t.into(),
            c: c.into(),
        }
    }

    mod given_a_table_and_a_column {
        use super::*;

        /// A name of `bytes` bytes.
        fn name(bytes: usize) -> String {
            "a".repeat(bytes)
        }

        #[test]
        fn takes_a_table_name_of_63_bytes() {
            let column = Identifier::for_column(name(63), "email").map(NonEmpty::into_inner);

            assert_eq!(column, Ok(id(&name(63), "email")));
        }

        #[test]
        fn takes_a_column_name_of_63_bytes() {
            let column = Identifier::for_column("users", name(63)).map(NonEmpty::into_inner);

            assert_eq!(column, Ok(id("users", &name(63))));
        }

        #[test]
        fn refuses_a_table_name_of_64_bytes() {
            assert_eq!(
                Identifier::for_column(name(64), "email"),
                Err(IdentifierError::TableTooLong { bytes: 64 })
            );
        }

        #[test]
        fn refuses_a_column_name_of_64_bytes() {
            assert_eq!(
                Identifier::for_column("users", name(64)),
                Err(IdentifierError::ColumnTooLong { bytes: 64 })
            );
        }

        #[test]
        fn counts_bytes_and_not_characters() {
            // `é` is two bytes in UTF-8. So 32 of them are 64 bytes, but
            // only 32 characters.
            let accents = "é".repeat(32);

            assert_eq!(
                Identifier::for_column("users", accents),
                Err(IdentifierError::ColumnTooLong { bytes: 64 })
            );
        }

        #[test]
        fn refuses_an_empty_table_name() {
            assert_eq!(
                Identifier::for_column("", "email"),
                Err(IdentifierError::EmptyTable)
            );
        }

        #[test]
        fn refuses_an_empty_column_name() {
            assert_eq!(
                Identifier::for_column("users", ""),
                Err(IdentifierError::EmptyColumn)
            );
        }

        #[test]
        fn names_the_rule_in_the_message() {
            let refused = Identifier::for_column("users", name(64))
                .expect_err("a column name of 64 bytes should be refused");

            assert_eq!(
                refused.to_string(),
                "the column name is 64 bytes long. PostgreSQL cuts a name longer than 63 bytes, \
                 with no error"
            );
        }

        #[test]
        fn refuses_a_label_whose_column_is_too_long_to_be_a_column() {
            let label = Label::new(["users".to_owned(), name(64)]).unwrap();

            assert_eq!(Identifier::column_of(&label), None);
        }
    }

    #[test]
    fn an_identifier_describes_as_table_slash_column() {
        let email = id("users", "email");
        assert_eq!(email.descriptor().as_str(), "users/email");
        assert_eq!(Descriptor::of(email.clone()).as_str(), "users/email");
        // Through `for_column`, the context the targets are sealed under.
        let column = Identifier::for_column("users", "email").unwrap();
        assert_eq!(Descriptor::of(column).as_str(), "users/email");
    }

    #[test]
    fn an_identifier_is_the_two_segment_label_and_the_derive_pair() {
        let email = id("users", "email");
        let label = Label::new(["users", "email"]).unwrap();
        assert_eq!(email.to_context(), label.to_context());
        assert_eq!(email.clone().into_context(), label.into_context());
        assert_eq!(
            email.into_context(),
            nonempty!("users").with("email").into_context()
        );
    }

    /// The body of a `c` that the Go SDK stored, from
    /// `tests/encryption/fixtures/stored_v4_rows_v1.json`: base64 of a
    /// sealed leaf.
    const STORED_BODY: &str = "AQAAAAAAAAAAAAAAAAAAAACaqBouRs68ubIb5N1OQbmcIABm7QQMIr1TNGIweTMmGzZsXGuC+7f6J8hofUigXNGM5QIXIEdBIW5IurSiSx5HzqZvnrotMr1+3KjlzthAMHIvvIE=";

    /// Reads a `c` into the bytes of the sealed leaf it holds.
    struct LeafBytes;
    impl Visitor for LeafBytes {
        type Value = Vec<u8>;
        fn sealed(self, leaf: SealedValue) -> Result<Self::Value, Error> {
            Ok(leaf.to_bytes())
        }
    }

    fn read_leaf(c: &str) -> Result<Vec<u8>, Error> {
        Ciphertext(c.to_owned()).read(LeafBytes)
    }

    #[test]
    fn a_body_under_the_old_prefix_reads_as_its_leaf() {
        let leaf = read_leaf(&format!("stack-encrypt:1:{STORED_BODY}")).unwrap();
        assert_eq!(leaf, STANDARD.decode(STORED_BODY).unwrap());
    }

    #[test]
    fn a_body_under_the_rc_prefix_reads_as_the_same_leaf() {
        let old = read_leaf(&format!("stack-encrypt:1:{STORED_BODY}")).unwrap();
        let new = read_leaf(&format!("rc:1:{STORED_BODY}")).unwrap();
        assert_eq!(new, old, "the prefix does not change the leaf");
    }

    #[test]
    fn a_new_value_is_written_with_the_old_prefix() {
        let leaf = SealedValue::from_bytes(&STANDARD.decode(STORED_BODY).unwrap()).unwrap();
        let Ciphertext(written) = CiphertextVisitor.sealed(leaf).unwrap();
        assert_eq!(
            written,
            format!("stack-encrypt:1:{STORED_BODY}"),
            "a reader released before `rc:1:` cannot open a value written with it"
        );
    }

    #[test]
    fn a_valid_body_under_another_prefix_is_refused_by_name() {
        for prefix in ["xx:1:", "rc:2:", "RC:1:", "rc:1", "stack-encrypt:2:", ""] {
            let error = read_leaf(&format!("{prefix}{STORED_BODY}")).unwrap_err();
            assert_eq!(
                error.to_string(),
                "unsupported EQL ciphertext producer or version",
                "prefix {prefix:?}"
            );
        }
    }

    #[test]
    fn a_body_under_the_rc_prefix_that_is_not_a_sealed_leaf_is_refused() {
        for body in [
            "",
            "~",
            "00000",
            "AAAA",
            "雪",
            // Both prefixes: the second is not base64.
            &format!("stack-encrypt:1:{STORED_BODY}"),
            &format!("rc:1:{STORED_BODY}"),
        ] {
            let error = read_leaf(&format!("rc:1:{body}")).unwrap_err();
            // The prefix is accepted, so the body is what is refused.
            assert_ne!(
                error.to_string(),
                "unsupported EQL ciphertext producer or version",
                "body {body:?}"
            );
        }
    }

    #[test]
    fn a_separator_in_a_name_is_escaped_never_a_third_part() {
        let odd = id("users/email", "x");
        assert_eq!(odd.descriptor().as_str(), "b64:dXNlcnMvZW1haWw=/x");
        assert_ne!(odd.descriptor(), id("users", "email").descriptor());
        assert_ne!(
            odd.descriptor(),
            Descriptor::of(nonempty!("users").with("email").with("x"))
        );
    }
}
