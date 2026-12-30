//! The match terms of the older match index: [`MatchOptions`],
//! [`MatchConfig`], [`MatchTerms`], [`MatchQuery`], [`QueryTokens`], and
//! the Bloom filter.

use std::fmt;
use std::marker::PhantomData;

use vitaminc_hmac::HmacSha256Prf;
use vitaminc_prf::{
    BlockVisitor, Context, IntoPrfContext, MapAccess, PrfValue, PrfVisitor, PrfVisitorError,
    SeqAccess,
};
use vitaminc_protected::NonEmpty;
use zeroize::Zeroizing;

#[cfg(feature = "dynamic")]
use stack_kms::MaybeSend;

use super::tokenize::{max_ngram_length, MAX_NGRAM_LENGTH};
use super::{tokenize, Side, TokenizedText, Tokenizer};
use crate::index::{TermBytesError, TermError};
use crate::target::core::Term;
use crate::{Error, KeysetCipher, Pending};

/// PAE domain for match (full-text) token terms.
///
/// `v2`: the text is tokenized in Unicode 16 NFC, where `v1` tokenized it as
/// written.
pub(super) const MATCH_DOMAIN: &[u8] = b"stack-encrypt/sem/match/v2";
/// PAE domain for a match index's short-word tokens
/// ([`MatchOptions::short_words`]). Distinct from [`MATCH_DOMAIN`] so a word
/// token and a tokenizer token of the same characters derive different PRF
/// blocks, under any tokenizer: `ng` as a word never sets the bits of `ng`
/// as a 2-gram.
pub(super) const MATCH_WORD_DOMAIN: &[u8] = b"stack-encrypt/sem/match/word/v1";

// =============================================================================
// Match
// =============================================================================

/// Options controlling match-term generation. The defaults mirror the existing
/// match indexer: 3-gram tokens, downcased, `k = 3` hash slices into an
/// `m = 256`-bit filter, no short-word tokens.
///
/// Every option is part of the index's identity: a stored filter and a query
/// filter agree only when both were cut under the same options. So a query
/// takes its options from the field it queries: a field reference from the
/// field's type, and a dynamic plan from the plan.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct MatchOptions {
    /// How text splits into tokens. [`Tokenizer::Ngram`] says which lengths
    /// an n-gram can have.
    pub tokenizer: Tokenizer,
    /// Lower-case the text before tokenization (case-insensitive matching).
    pub downcase: bool,
    /// Also index every short word whole, so a word too short to hold an
    /// n-gram can be searched: "Ng" under 3-grams. Off by default.
    ///
    /// With it on, every word of the normalized (and, with
    /// [`downcase`](Self::downcase), case-folded) text that is at least 2
    /// characters long and shorter than the n-gram length is one more
    /// token, the word itself, beside the n-grams of the whole text. Under
    /// the default 3-grams that is every two-letter word; under 4-grams,
    /// every word of 2 or 3. A one-letter word adds nothing, and a word as
    /// long as an n-gram is found by its n-grams as before. A word is a run
    /// of characters between the separators [`Tokenizer::Standard`] splits
    /// on (space, comma, semicolon, colon, exclamation mark), so "Ng, Mike"
    /// holds the word `ng`, and "Ng." or "Ng-Smith" does not (a full stop, a
    /// hyphen, a tab or a newline is part of a word); length is counted in
    /// characters of the case-folded text.
    ///
    /// The word token is PRF'd under a domain of its own, so it never
    /// derives the bits of an n-gram of the same characters, and folds into
    /// the same filter by the same `k` positions. A stored "Ng" is one
    /// token, not the empty filter. A stored "Mike Ng" contains its trigrams
    /// and `ng`.
    ///
    /// A query asks for its word tokens only when its whole text is shorter
    /// than one n-gram. Under trigrams, that is a query of one short word.
    /// Under longer n-grams it can be several words: under 6-grams, "Ng Wu"
    /// asks for both. A longer query asks for its n-grams alone, as it does
    /// with the option off.
    ///
    /// - "Ng" is accepted, and asks for the word token `ng`. The query finds
    ///   the rows that contain the word "Ng", such as "Ng" and "Mike Ng".
    ///   The query does not find "Nguyen".
    /// - "Mike Ng" asks for its trigrams alone. The query finds "Mike Ng"
    ///   and "Mike Nguyen", so a name typed in part still finds its row.
    /// - "Li Wu" also asks for its trigrams. Some of them span the space.
    /// - A query with no token at all, such as one letter, is refused
    ///   ([`TermError::EmptyTermText`]).
    ///
    /// A query's verify checks the same tokens the query asks for, so its
    /// filter and its verify agree.
    ///
    /// **What it reveals.** Each stored value gains one token for each short
    /// word it contains. The token uses the same PRF, the same filter, and
    /// the same containment rule. Only a word shorter than one n-gram gets a
    /// token, so no bigram of a longer word is indexed.
    ///
    /// The word token is unique to the word. Someone who clusters tokens
    /// across rows can tell the rows that contain the word "Ng" from the rows
    /// that contain "Nguyen", and count them. Without the option, they see
    /// only the trigram `" ng"` that both share. A query of short words alone
    /// shows which word tokens it asks for.
    ///
    /// It takes an n-gram tokenizer of length at least 3: the
    /// [`Standard`](Tokenizer::Standard) tokenizer already emits whole words,
    /// and under shorter n-grams no word is short enough. Either pairing is
    /// refused ([`TermError::InvalidOptions`]).
    pub short_words: bool,
    /// Number of bit positions derived per token, `3..=16` (the v1 match
    /// indexer's bounds; the upper bound is also the PRF block size — each
    /// position consumes 2 bytes of the 32-byte block).
    pub k: usize,
    /// Bloom filter size in bits. Must be a power of two in `[32, 65536]`
    /// (the v1 match indexer's bounds).
    pub m: u32,
}

impl Default for MatchOptions {
    fn default() -> Self {
        Self {
            tokenizer: Tokenizer::default(),
            downcase: true,
            short_words: false,
            k: 3,
            m: 256,
        }
    }
}

/// The option a refused set of [`MatchOptions`] breaks: what the record
/// plan's refusal names.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum MatchOption {
    /// [`MatchOptions::tokenizer`]: an n-gram length of 0, or one above
    /// [`MAX_NGRAM_LENGTH`].
    Tokenizer,
    /// [`MatchOptions::short_words`]: on, beside the standard tokenizer or
    /// n-grams shorter than 3.
    ShortWords,
    /// [`MatchOptions::k`]: outside `3..=16`.
    K,
    /// [`MatchOptions::m`]: not a power of two in `[32, 65536]`.
    M,
}

impl MatchOptions {
    pub(crate) fn validate(&self) -> Result<u16, TermError> {
        self.check()
            .map_err(|(_, message)| TermError::InvalidOptions(message))
    }

    /// The visitor that sets the positions of a token in the filter of
    /// these options, or why the index cannot use them.
    pub(super) fn bloom_visitor(&self) -> Result<BloomVisitor, TermError> {
        self.validate().map(|mask| BloomVisitor { k: self.k, mask })
    }

    /// The rules [`validate`](Self::validate) applies, with the option each
    /// refusal is about.
    // Bounds mirror the v1 match indexer (`cipherstash-core`'s
    // `bloom_filter`: K_MIN/K_MAX/M_MIN/M_MAX) so the same configuration
    // validates identically across the two stacks. The greatest n-gram length
    // is the exception: the v1 match indexer has no limit on it.
    pub(crate) fn check(&self) -> Result<u16, (MatchOption, &'static str)> {
        if let Tokenizer::Ngram { length: 0 } = self.tokenizer {
            return Err((MatchOption::Tokenizer, "n-gram length must be at least 1"));
        }
        if matches!(self.tokenizer, Tokenizer::Ngram { length } if length > MAX_NGRAM_LENGTH) {
            return Err((
                MatchOption::Tokenizer,
                concat!("n-gram length must be at most ", max_ngram_length!()),
            ));
        }
        if self.short_words {
            match self.tokenizer {
                Tokenizer::Standard => {
                    return Err((
                        MatchOption::ShortWords,
                        "short_words takes an n-gram tokenizer: the standard tokenizer already indexes whole words",
                    ))
                }
                Tokenizer::Ngram { length } if length < 3 => {
                    return Err((
                        MatchOption::ShortWords,
                        "short_words takes an n-gram length of at least 3: no word of two characters or more is shorter than the n-grams",
                    ))
                }
                Tokenizer::Ngram { .. } => {}
            }
        }
        if !(3..=16).contains(&self.k) {
            return Err((MatchOption::K, "k must be in 3..=16"));
        }
        if !self.m.is_power_of_two() || !(32..=65536).contains(&self.m) {
            return Err((MatchOption::M, "m must be a power of two in [32, 65536]"));
        }
        // For m = 65536 the mask is u16::MAX; positions always fit in u16.
        Ok((self.m - 1) as u16)
    }
}

/// Type-level match configuration: the [`MatchOptions`] a [`MatchTerms<Self>`]
/// is generated with. Define your own by implementing this on a marker type.
///
/// A field stored as `MatchTerms<O>` and a query made from that field's
/// reference use one configuration: the field's type names its match index,
/// [`Match<O>`](struct@crate::target::Match), through
/// [`Answers`](crate::op::Answers), and the query derives its filter through
/// that index.
///
/// You can also derive a filter directly: encrypt text into a
/// `MatchTerms<O>`, or run a `Match<O>` that you name. That filter uses
/// whatever configuration you give it. The filter matches a stored filter
/// only when that configuration is the field's.
///
/// A `MatchTerms<O>` target and `Match<O>`'s
/// [`operation`](crate::target::Index::operation) build a stored value's
/// filter. With [`MatchOptions::short_words`] on, build a query's filter
/// with [`matching_query`](crate::target::matching_query). That function
/// keeps the query's short words only when its whole text is shorter than
/// one n-gram.
///
/// A dynamic plan has one match index per field. The plan's stored
/// filter and its query both read that index's options.
///
/// A declaration names a configuration with
/// [`matching().under::<O>()`](crate::encrypt::MatchIndex::under). Its
/// terms are `MatchTerms<O>`. So a stored struct with a field of that type
/// adds that index to its declaration.
pub trait MatchConfig: Send + Sync + 'static {
    fn options() -> MatchOptions;

    /// The typical number of distinct tokens in a value this index stores:
    /// 20 for a name column, 200 for a notes column, counting a value's
    /// short-word tokens when [`MatchOptions::short_words`] is on (each sets
    /// `k` bits, as an n-gram does). A prior, used to size a query's
    /// fetch ([`Stats::declared`](crate::op::Stats::declared)) before the
    /// column's filters have been measured. It is not part of the index's
    /// identity and changes no term. `None`, the default, declares no
    /// prior.
    fn expected_tokens() -> Option<u32> {
        None
    }
}

/// The default [`MatchConfig`]: [`MatchOptions::default`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct DefaultMatch;

impl MatchConfig for DefaultMatch {
    fn options() -> MatchOptions {
        MatchOptions::default()
    }
}

/// The match (full-text) terms of a value: the set bit positions of a Bloom
/// filter over the PRF outputs of the value's tokens, generated under the
/// [`MatchConfig`] `O`. Positions are sorted and de-duplicated.
///
/// The name is plural because the value is a *set*: every token contributes
/// `k` positions, and a query matches when its positions are a subset of the
/// stored ones ([`contains`](Self::contains)). An equality or ORE term is one
/// comparand; this is many. (It was named `MatchTerm` in stack-encrypt 0.2.)
///
/// `Debug` shows the length of [`to_bytes`](Self::to_bytes) and none of the
/// positions. Values with tokens in common have positions in common. A log
/// of positions would show which values have tokens in common.
pub struct MatchTerms<O = DefaultMatch> {
    positions: Vec<u16>,
    _config: PhantomData<fn() -> O>,
}

/// Renamed to [`MatchTerms`]: the value is a set of terms, not one.
#[deprecated(since = "0.3.0", note = "renamed to `MatchTerms`")]
pub type MatchTerm<O = DefaultMatch> = MatchTerms<O>;

impl<O> MatchTerms<O> {
    /// Wrap positions that are already known to be in range — sorting and
    /// de-duplicating them into the canonical order. Private because nothing
    /// outside can know the range holds: the generator's positions are masked
    /// into `0..m` by construction, and every caller-supplied list goes
    /// through [`from_positions`](Self::from_positions) instead.
    pub(super) fn normalised(mut positions: Vec<u16>) -> Self {
        positions.sort_unstable();
        positions.dedup();
        Self {
            positions,
            _config: PhantomData,
        }
    }

    /// The transport byte encoding: each position as a little-endian `u16`,
    /// in the canonical order [`positions`](Self::positions) holds them
    /// (sorted ascending, no duplicates). See the
    /// [module docs](crate::index#byte-encodings) — what is stored and queried is the
    /// position list; this is the frozen form a language binding carries
    /// across the wasm/FFI boundary. The inverse of
    /// [`from_bytes`](Self::from_bytes).
    pub fn to_bytes(&self) -> Vec<u8> {
        self.positions
            .iter()
            .flat_map(|p| p.to_le_bytes())
            .collect()
    }

    /// The set Bloom-filter bit positions, sorted ascending, no duplicates.
    pub fn positions(&self) -> &[u16] {
        &self.positions
    }

    /// Unwrap into the stored positions.
    pub fn into_positions(self) -> Vec<u16> {
        self.positions
    }

    /// Whether this term's positions are a superset of `query`'s — the Bloom
    /// containment check used to evaluate a match query (with the usual Bloom
    /// false-positive rate; a query that generates tokens can never produce a
    /// false negative).
    ///
    /// An empty `query` returns `false`: containment of zero positions is
    /// vacuously true, which would turn an empty query into a match-every-row
    /// query. A field query already refuses to build such a query
    /// ([`TermError::EmptyTermText`]); this guards any other (e.g.
    /// deserialized) source of an empty one. The stored side is the other
    /// way round: a value with no tokens is stored as the empty filter, and
    /// holds no query's positions, so no query matches it.
    pub fn matches(&self, query: &MatchQuery<O>) -> bool {
        self.contains(query.filter())
    }

    /// Whether this term's positions are a superset of `other`'s, for two
    /// stored terms: `other` is a filter over a whole stored value, not a
    /// query. [`matches`](Self::matches) is the check for a query, and the
    /// only one that takes a [`MatchQuery`].
    ///
    /// An empty `other` returns `false`, as an empty query does.
    pub fn contains(&self, other: &MatchTerms<O>) -> bool {
        !other.positions.is_empty()
            && other
                .positions
                .iter()
                .all(|p| self.positions.binary_search(p).is_ok())
    }
}

/// Rebuilding a term needs the [`MatchConfig`]: it fixes the filter size `m`
/// every genuine position is below, and a position outside it is a decoding
/// bug rather than a term.
impl<O: MatchConfig> MatchTerms<O> {
    /// Rebuild a term from stored positions — the inverse of
    /// [`positions`](Self::positions) /
    /// [`into_positions`](Self::into_positions), for terms persisted
    /// server-side. Sorts and de-duplicates, so any ordering is accepted;
    /// the caller asserts (via `O`) that the positions were generated under
    /// the same [`MatchConfig`], and that much is checked: a position at or
    /// beyond `O`'s filter size `m` is rejected with
    /// [`TermBytesError::MatchPositionOutOfRange`].
    pub fn from_positions(positions: Vec<u16>) -> Result<Self, TermBytesError> {
        let filter_size = O::options().m;
        for &position in &positions {
            if u32::from(position) >= filter_size {
                return Err(TermBytesError::MatchPositionOutOfRange {
                    position,
                    filter_size,
                });
            }
        }
        Ok(Self::normalised(positions))
    }

    /// Decode the transport byte encoding — little-endian `u16` positions —
    /// the inverse of [`to_bytes`](Self::to_bytes). Like
    /// [`from_positions`](Self::from_positions), any ordering is accepted and
    /// normalised, and positions outside `O`'s filter are rejected: without
    /// that check a wrong-endian decoder on the other side of the FFI
    /// boundary would produce a term that decodes cleanly and then silently
    /// never matches. Rejects an odd-length buffer.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, TermBytesError> {
        if !bytes.len().is_multiple_of(2) {
            return Err(TermBytesError::OddMatchTermsLength(bytes.len()));
        }
        Self::from_positions(
            bytes
                .chunks_exact(2)
                .map(|pair| u16::from_le_bytes([pair[0], pair[1]]))
                .collect(),
        )
    }
}

/// [`MatchTerms::from_bytes`] as a std conversion — the same decoder.
impl<O: MatchConfig> TryFrom<&[u8]> for MatchTerms<O> {
    type Error = TermBytesError;

    fn try_from(bytes: &[u8]) -> Result<Self, Self::Error> {
        Self::from_bytes(bytes)
    }
}

/// The transport byte encoding, as [`MatchTerms::to_bytes`] gives it.
impl<O> From<MatchTerms<O>> for Vec<u8> {
    fn from(terms: MatchTerms<O>) -> Self {
        terms.to_bytes()
    }
}

/// The terms of a match index in a typed output. The key is `match`, the
/// key that a stored tree writes them under. The bytes are
/// [`to_bytes`](MatchTerms::to_bytes).
///
/// A visitor names `O` to get this type with
/// [`downcast`](crate::output::Term::downcast). The terms of
/// [`matching()`](crate::encrypt::matching()) are
/// `MatchTerms<MatchIndex>`. The terms of `matching().under::<C>()` are
/// `MatchTerms<C>`.
impl<O: 'static> crate::output::Term for MatchTerms<O> {
    const KEY: &'static str = "match";

    fn into_bytes(self) -> Vec<u8> {
        self.to_bytes()
    }
}

/// The length of [`to_bytes`](MatchTerms::to_bytes) only: a log of positions
/// would show which values have tokens in common.
impl<O> fmt::Debug for MatchTerms<O> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MatchTerms")
            .field("len", &(self.positions.len() * size_of::<u16>()))
            .finish()
    }
}

impl<O> Clone for MatchTerms<O> {
    fn clone(&self) -> Self {
        Self::normalised(self.positions.clone())
    }
}

impl<O> PartialEq for MatchTerms<O> {
    fn eq(&self, other: &Self) -> bool {
        self.positions == other.positions
    }
}

impl<O> Eq for MatchTerms<O> {}

/// The query term of a match index: a Bloom filter over the *query's*
/// tokens, where the stored [`MatchTerms`] is a filter over the whole
/// stored value's. A row matches when its stored filter holds every position of
/// the query's ([`MatchTerms::matches`]).
///
/// The two are different types because they are different things, even
/// where their bytes share an encoding: a query is never stored, and a
/// stored filter is never sent as a query. A
/// `MatchQuery` comes from a field query ([`op::Matches`](struct@crate::op::Matches)),
/// never from a target.
///
/// A Bloom filter can hold every bit of the query without the value holding
/// the query's text, so a match query is
/// [`Probabilistic`](crate::op::Probabilistic): it keeps the query's tokens,
/// as the index cut them, and [`verify`](crate::op::Probabilistic::verify)
/// checks a decrypted value against them. The tokens are plaintext: they
/// never leave the process, never appear in `Debug`, and are zeroized when
/// the query is dropped.
///
/// `Debug` shows the length of [`to_bytes`](Self::to_bytes), but none of
/// the positions. A log of positions would show which rows a query matched.
pub struct MatchQuery<O = DefaultMatch> {
    terms: MatchTerms<O>,
    tokens: QueryTokens,
}

impl<O> MatchQuery<O> {
    /// The query term of the filter `terms`, derived over the value whose
    /// tokens are `tokens`.
    pub(crate) fn new(terms: MatchTerms<O>, tokens: QueryTokens) -> Self {
        Self { terms, tokens }
    }

    /// The set positions of the query's filter, sorted ascending, no
    /// duplicates: what the server tests a stored filter for.
    pub fn positions(&self) -> &[u16] {
        self.terms.positions()
    }

    /// The transport byte encoding, as [`MatchTerms::to_bytes`].
    pub fn to_bytes(&self) -> Vec<u8> {
        self.terms.to_bytes()
    }

    /// The query's filter.
    pub(crate) fn filter(&self) -> &MatchTerms<O> {
        &self.terms
    }
}

/// A row is a real match when every token of the query is a token of the
/// value, cut by the index's own tokenizer and case folding. That is the
/// meaning a Bloom match approximates, so `verify` keeps every row the
/// filter would have kept had it no false positives: order and repetition
/// do not count, and a match is not a substring test.
impl<O: MatchConfig> crate::op::Probabilistic for MatchQuery<O> {
    type Plaintext = str;

    fn verify(&self, value: &str) -> bool {
        self.tokens.verify(value, &O::options())
    }

    /// `want` plus the false positives expected among the rows `stats`
    /// scans: the query sets `b` bits ([`positions`](Self::positions)), and
    /// a stored filter of fill `f` holds them all with probability `f^b`.
    /// The fill comes from the measured histogram in `stats`, or else from
    /// the configuration's
    /// [`expected_tokens`](MatchConfig::expected_tokens) prior; with
    /// neither, the answer is
    /// [`Limit::Unbounded`](crate::op::Limit::Unbounded).
    fn target_limit(&self, want: u64, stats: &crate::op::Stats) -> crate::op::Limit {
        match_limit(
            self.positions().len(),
            &O::options(),
            O::expected_tokens(),
            want,
            stats,
        )
    }
}

/// The length of the encoding only. The tokens are plaintext. A log of
/// positions would show which rows a query matched.
impl<O> fmt::Debug for MatchQuery<O> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MatchQuery")
            .field("len", &(self.terms.positions.len() * size_of::<u16>()))
            .finish_non_exhaustive()
    }
}

impl<O> Clone for MatchQuery<O> {
    fn clone(&self) -> Self {
        Self {
            terms: self.terms.clone(),
            tokens: self.tokens.clone(),
        }
    }
}

/// Two queries are equal when they send the same filter. This compares no
/// plaintext. Two query values can share a filter by chance, as a short
/// value under a small filter does, and those queries are equal here yet
/// verify differently: equal queries select the same rows, not the same
/// matches.
impl<O> PartialEq for MatchQuery<O> {
    fn eq(&self, other: &Self) -> bool {
        self.terms == other.terms
    }
}

impl<O> Eq for MatchQuery<O> {}

/// The query's tokens, as a match index cuts them from the query's value:
/// a match query's verifier, which a [`MatchQuery`] keeps to verify a row. Plaintext, so it is
/// zeroized on drop and has no `Debug`.
/// [`Supports::prepare`](crate::op::Supports::prepare) makes one; only a field
/// field query can join it to a filter
/// ([`Supports::query`](crate::op::Supports::query) takes a token no caller
/// can make), so one query's tokens never verify rows for another value's
/// filter.
#[derive(Clone, Default)]
pub struct QueryTokens(pub(super) Zeroizing<tokenize::Tokens>);

impl QueryTokens {
    /// The tokens a query of `text` keeps. `options` sets the tokenizer and
    /// the case folding. The query keeps its short words only when its whole
    /// text is shorter than one n-gram ([`Side::Query`]). The filter a query
    /// sends is built from the same tokens. So a query verifies a row by
    /// exactly the tokens it asks for.
    ///
    /// # Errors
    ///
    /// [`TermError::Normalize`] for text with no normal form.
    pub(crate) fn under(text: &str, options: &MatchOptions) -> Result<Self, TermError> {
        Ok(Self(Zeroizing::new(tokenize::tokens(
            text,
            options,
            Side::Query,
        )?)))
    }

    /// The tokens of a query's `text` under `options`, or why the query is
    /// refused: options the index cannot use
    /// ([`TermError::InvalidOptions`]), checked before the text is
    /// tokenised, or text that cuts no token ([`TermError::EmptyTermText`]),
    /// whose filter would match every row. The one rule for a match query:
    /// a field query and the `dynamic` path both apply it, so they cannot
    /// disagree on what they refuse. The stored side keeps token-less text
    /// as the empty filter instead.
    pub(crate) fn of_query(text: &str, options: &MatchOptions) -> Result<Self, TermError> {
        let _mask = options.validate()?;
        let tokens = Self::under(text, options)?;
        if tokens.0.is_empty() {
            return Err(TermError::EmptyTermText);
        }
        Ok(tokens)
    }

    /// Whether `value` holds every one of these tokens, cut under the same
    /// `options` the tokens were: what [`MatchQuery`]'s `verify` asks, with
    /// the options a value rather than a type, so a match index declared as
    /// data verifies by the same code. The value is split into tokens as it
    /// is stored, with every token of both kinds. Each kind is held by its
    /// own kind: a
    /// short-word token of the query must be a short word of the value. No
    /// tokens verify nothing, and a value the index cannot normalize holds
    /// no token of any query.
    pub(crate) fn verify(&self, value: &str, options: &MatchOptions) -> bool {
        let Ok(tokens) = tokenize::tokens(value, options, Side::Stored) else {
            return false;
        };
        let tokens = Zeroizing::new(tokens);
        !self.0.is_empty() && tokens.hold(&self.0)
    }
}

/// The fetch for `want` real matches of a match query whose filter sets
/// `bits` positions, under `options` and the index's `expected_tokens`
/// prior: what [`MatchQuery`]'s `target_limit` answers, with the options a
/// value rather than a type, so a match index declared as data sizes its
/// fetch by the same code.
pub(crate) fn match_limit(
    bits: usize,
    options: &MatchOptions,
    expected_tokens: Option<u32>,
    want: u64,
    stats: &crate::op::Stats,
) -> crate::op::Limit {
    let declared =
        expected_tokens.map(|tokens| crate::op::stats::expected_fill(tokens, options.k, options.m));
    let bits = u32::try_from(bits).unwrap_or(u32::MAX);
    stats.limit(want, stats.pass_rate(bits, options.m, declared))
}

/// A [`PrfVisitor`] that folds a sequence of per-token PRF blocks into
/// Bloom-filter bit positions: `k` little-endian 2-byte slices of each block,
/// masked to the filter size.
///
/// The PRF input for a match term is the *sequence* of tokens the text was
/// cut into (n-grams or words — see [`Tokenizer`]), and the backend evaluates
/// the PRF once per token. The resolved output therefore arrives as a
/// sequence of blocks, one per token, which is why this visitor implements
/// `visit_seq` rather than `visit_block`: it walks the per-token blocks and
/// turns each one into that token's `k` Bloom-filter bits.
pub(super) struct BloomVisitor {
    pub(super) k: usize,
    pub(super) mask: u16,
}

impl<P: Send + 'static> PrfVisitor<[u8; 32], P> for BloomVisitor {
    type Value = Vec<u16>;

    fn visit_seq(self, seq: SeqAccess<[u8; 32], P>) -> Result<Self::Value, PrfVisitorError> {
        // One node per token, in token order. Each node is the PRF output for
        // that token alone; `BlockVisitor` unwraps it to the raw 32-byte block.
        let mut positions: Vec<u16> = Vec::with_capacity(seq.len() * self.k);
        for node in seq {
            let block = node.visit(BlockVisitor)?;
            // A token sets `k` bits of the filter. The block is 32 bytes and
            // `k <= 16` (checked in `MatchOptions::validate`), so the `k`
            // 2-byte slices are disjoint; masking to `m - 1` maps each u16 into
            // the filter's `m` positions. The same token in a query text hits
            // the same `k` positions, which is what `MatchTerms::contains` tests.
            for i in 0..self.k {
                let chunk = [block[2 * i], block[2 * i + 1]];
                positions.push(u16::from_le_bytes(chunk) & self.mask);
            }
        }
        // The stored term is a set of positions: order and multiplicity carry
        // no information, and sorting makes `contains` a binary search.
        positions.sort_unstable();
        positions.dedup();
        Ok(positions)
    }

    // A map-shaped input is not a token stream.
    fn visit_map(self, _map: MapAccess<[u8; 32], P>) -> Result<Self::Value, PrfVisitorError> {
        Err(PrfVisitorError::UnexpectedShape)
    }
}

/// Derive the match term of `text` for `side` ([`Side`]): a stored value's
/// filter, or a query's.
///
/// Synchronous, as [`equality`](crate::index::equality) is. The text is
/// checked and tokenized before the PRF runs ([`TokenizedText`]). The
/// visitor then folds the PRF's blocks into positions. The tokenizer's
/// tokens derive under [`MATCH_DOMAIN`], and the short-word tokens under
/// [`MATCH_WORD_DOMAIN`]. Each is bound to `context`, and both set
/// positions in the one filter.
///
/// Some text has no token: empty text, text of separators only, or text
/// shorter than one n-gram with no short word.
///
/// - Stored, such text is the empty filter. No position is set. The PRF is
///   not called. No query matches it, since a query always has at least one
///   token.
/// - As a query, such text is refused ([`TermError::EmptyTermText`]),
///   because an empty filter would match every row. A field query refuses
///   it earlier, when the query is prepared. This check refuses it for
///   every other caller that builds a query's filter.
fn match_term<O>(
    prf: &HmacSha256Prf,
    text: &str,
    context: Context<'_>,
    options: MatchOptions,
    side: Side,
) -> Result<MatchTerms<O>, TermError> {
    let text = match side {
        Side::Stored => TokenizedText::for_storage(text, &options),
        Side::Query => TokenizedText::for_query(text, &options),
    }?;
    text.into_terms(prf, &context)
}

/// The Bloom positions of `tokens`, each PRF'd under the PAE-framed
/// `[domain, context]` and folded by [`BloomVisitor`]. No tokens is no
/// positions and no PRF call.
pub(super) fn bloom_positions(
    prf: &HmacSha256Prf,
    tokens: Vec<String>,
    domain: &[u8],
    context: &Context<'_>,
    k: usize,
    mask: u16,
) -> Result<Vec<u16>, TermError> {
    if tokens.is_empty() {
        return Ok(Vec::new());
    }
    tokens
        .prf_visit_with_context(
            prf,
            Context::pae(&[domain, context.as_bytes()]),
            BloomVisitor { k, mask },
        )
        .into_result()
        .map_err(TermError::from_prf)
}

/// The match term of `text` for `side`, through the keyset of `cipher`. The
/// term is derived now if the keyset is loaded, or else once it loads.
/// Under the local HMAC backend, the returned [`Pending`] carries no
/// requests.
///
/// Options that the index cannot use are refused here, before the keyset is
/// loaded. The returned [`Pending`] has then failed already. So a record
/// that it is part of sends no request for a data key.
fn match_pending<'a, K, O>(
    cipher: &'a KeysetCipher<'_, K>,
    text: &str,
    context: Context<'_>,
    options: MatchOptions,
    side: Side,
) -> Pending<'a, MatchTerms<O>, K>
where
    O: MatchConfig,
{
    if let Err(refused) = options.validate() {
        return Pending::failed(cipher, refused.into());
    }
    match cipher.loaded_state() {
        Some(keyset) => {
            let term = match_term(&keyset.prf, text, context, options, side).map_err(Error::from);
            Pending::ready(cipher, term)
        }
        None => match_deferred(cipher, text, context, options, side),
    }
}

/// The match term of `text`, through a keyset that is not loaded
/// yet. The pending keeps a copy of the text, wiped on drop, and derives
/// the term when it has loaded the keyset.
fn match_deferred<'a, K, O>(
    cipher: &'a KeysetCipher<'_, K>,
    text: &str,
    context: Context<'_>,
    options: MatchOptions,
    side: Side,
) -> Pending<'a, MatchTerms<O>, K>
where
    O: MatchConfig,
{
    let text = Zeroizing::new(text.to_owned());
    let context = context.into_owned();
    cipher.deferred(move |keyset| {
        match_term(&keyset.prf, &text, context, options, side).map_err(Error::from)
    })
}

/// The match term that a query of `source` sends, under `O`'s options. The
/// term is the filter of the tokens the query keeps ([`Side::Query`]). The
/// query's [`QueryTokens`] verify a row by the same tokens.
///
/// A field query of a match index derives this term, through
/// [`matching_query`](crate::target::matching_query). That function calls
/// this one as [`Term::encrypt_from`] is called. Text that keeps no token
/// is refused ([`TermError::EmptyTermText`]).
pub(crate) fn match_query<'a, 'c, K, O>(
    source: impl AsRef<str>,
    cipher: &'a KeysetCipher<'_, K>,
    context: NonEmpty<impl IntoPrfContext<'c>>,
) -> Pending<'a, MatchTerms<O>, K>
where
    O: MatchConfig,
{
    match_pending(
        cipher,
        source.as_ref(),
        context.into_prf_context(),
        O::options(),
        Side::Query,
    )
}

/// A match term of any text source, generated under `O`'s options. Under
/// the local HMAC backend, derived during the synchronous build — the
/// returned [`Pending`] carries no requests (tokenize makes the one
/// necessary copy of the text).
impl<'c, S, K, O, T> Term<S, K, NonEmpty<T>> for MatchTerms<O>
where
    S: AsRef<str>,
    O: MatchConfig,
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
        match_pending(
            cipher,
            source.as_ref(),
            context.into_prf_context(),
            O::options(),
            Side::Stored,
        )
    }
}

impl<K> KeysetCipher<'_, K> {
    /// The match filter of `text` under runtime options, for `side`, for the
    /// `dynamic` path. That path's plan carries a match index's options as
    /// data (an `IndexSpec::Match`). The path derives both stored and query
    /// filters.
    ///
    /// The typed API keeps the options on the type, so a stored field and
    /// its query cannot disagree. A binding reaches this method only through
    /// a plan that names the options for both.
    #[cfg(feature = "dynamic")]
    pub(crate) fn match_terms_under<'c, O>(
        &self,
        text: &str,
        descriptor: NonEmpty<impl IntoPrfContext<'c>>,
        options: MatchOptions,
        side: Side,
    ) -> Pending<'_, MatchTerms<O>, K>
    where
        O: MatchConfig + MaybeSend,
    {
        match_pending(self, text, descriptor.into_prf_context(), options, side)
    }
}

#[cfg(test)]
mod tests;
