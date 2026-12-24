//! [`TokenizedText`]: the tokens of one text, between the step that
//! tokenizes it and the step that derives its match terms.

use vitaminc_hmac::HmacSha256Prf;
use vitaminc_prf::Context;
use vitaminc_protected::OpaqueDebug;
use zeroize::Zeroizing;

use super::terms::{bloom_positions, MATCH_DOMAIN, MATCH_WORD_DOMAIN};
use super::{tokenize, MatchOptions, MatchTerms, MatchVerifier, QueryTokens, Side};
use crate::index::TermError;

/// The tokens of one text, ready to derive the match terms of the text.
///
/// A match index tokenizes a value before it asks for a key. So a value
/// that the index refuses costs no key request. The index derives the
/// terms later, when the keyset gives it the PRF
/// ([`into_terms`](Self::into_terms)). This type stores the tokens between
/// those two steps, with the options that they were tokenized under.
///
/// The tokens are plaintext. They are wiped on drop, and `Debug` shows
/// none of them.
#[derive(OpaqueDebug)]
pub(crate) struct TokenizedText {
    tokens: Zeroizing<tokenize::Tokens>,
    /// What the text was tokenized for: a value to store, or a query.
    side: Side,
    /// The options that the text was tokenized under. The filter and the
    /// verifier of a query read them.
    options: MatchOptions,
}

impl TokenizedText {
    /// The tokens of `text`, a value to store, under `options`: every token
    /// of both kinds ([`Side::Stored`]). Text with no token is stored as
    /// the empty filter, so it is not refused for that.
    ///
    /// # Errors
    ///
    /// [`TermError::InvalidOptions`] for options that the index cannot use.
    /// [`TermError::Normalize`] for text with no normal form. The options
    /// are checked first.
    pub(crate) fn for_storage(text: &str, options: &MatchOptions) -> Result<Self, TermError> {
        let _mask = options.validate()?;
        let tokens = Zeroizing::new(tokenize::tokens(text, options, Side::Stored)?);
        Ok(Self {
            tokens,
            side: Side::Stored,
            options: options.clone(),
        })
    }

    /// The tokens of `text`, a query, under `options` ([`Side::Query`]).
    ///
    /// The rules are those of every match query
    /// ([`QueryTokens::of_query`]). The field query of a match index and
    /// the `dynamic` path apply the same rules.
    ///
    /// # Errors
    ///
    /// [`TermError::InvalidOptions`] for options that the index cannot use.
    /// [`TermError::Normalize`] for text with no normal form.
    /// [`TermError::EmptyTermText`] for text with no token, because its
    /// filter would match every row. The errors come in this order.
    pub(crate) fn for_query(text: &str, options: &MatchOptions) -> Result<Self, TermError> {
        let QueryTokens(tokens) = QueryTokens::of_query(text, options)?;
        Ok(Self {
            tokens,
            side: Side::Query,
            options: options.clone(),
        })
    }

    /// The verifier of the rows that a query of this text finds: a copy of
    /// its tokens, with its options and `expected_tokens`. `None` for a
    /// value to store, whose tokens are not the tokens that a query of the
    /// same text sends.
    pub(crate) fn verifier(&self, expected_tokens: Option<u32>) -> Option<MatchVerifier> {
        (self.side == Side::Query).then(|| {
            MatchVerifier::new(
                QueryTokens(self.tokens.clone()),
                self.options.clone(),
                expected_tokens,
            )
        })
    }

    /// The match terms of the text, derived by `prf` under `context`. The
    /// tokenizer's tokens derive under [`MATCH_DOMAIN`], and the short-word
    /// tokens under [`MATCH_WORD_DOMAIN`]. Both set positions in the one
    /// filter. No tokens is the empty filter, and no PRF call.
    ///
    /// # Errors
    ///
    /// [`TermError::InvalidOptions`] for options that the index cannot use.
    /// Each constructor checked them already, so this error is not reached.
    /// The error of the PRF.
    pub(crate) fn into_terms<O>(
        self,
        prf: &HmacSha256Prf,
        context: &Context<'_>,
    ) -> Result<MatchTerms<O>, TermError> {
        let bloom = self.options.bloom_visitor()?;
        let mut tokens = self.tokens;
        // The PRF takes each list of tokens by value. It moves the buffer
        // of each `String` into a `Protected` that wipes it on drop. A list
        // that the PRF has not taken yet stays in `tokens`, in a wrapper
        // that wipes it on drop. So a failure deriving the tokenizer's
        // tokens does not free the short words unwiped.
        let mut positions = bloom_positions(
            prf,
            std::mem::take(&mut tokens.tokenizer),
            MATCH_DOMAIN,
            context,
            bloom.k,
            bloom.mask,
        )?;
        positions.extend(bloom_positions(
            prf,
            std::mem::take(&mut tokens.short_words),
            MATCH_WORD_DOMAIN,
            context,
            bloom.k,
            bloom.mask,
        )?);
        // Every position came out of the visitor masked to `m - 1`, so the
        // range check `from_positions` applies is already satisfied by
        // construction.
        Ok(MatchTerms::normalised(positions))
    }
}
