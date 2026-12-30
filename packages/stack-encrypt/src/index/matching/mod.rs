//! The match index: match terms, the filter of the tokens of text.
//!
//! [`matching()`] makes the match index of a declaration, a
//! [`MatchIndex`]. The methods of the index set its options.
//! [`downcase()`] and [`short_words()`] make its token filters. The module
//! docs of [`index`](crate::index) say what a match index reveals, and how
//! its terms are encoded.
//!
//! | File | What it has |
//! |---|---|
//! | `mod.rs` | [`matching()`], [`MatchIndex`] and its methods, and the token filters |
//! | `encrypt.rs` | The traits of [`encrypt`](crate::encrypt) for [`MatchIndex`]: its sink, what it stages, and its fold |
//! | `query.rs` | A query of the match index, and the verifier of the rows that it finds |
//! | `verifier.rs` | [`MatchVerifier`]: the check of a decrypted row that a query finds |
//! | `text.rs` | `TokenizedText`: the tokens of one text, before its terms are derived |
//! | `tokenize.rs` | [`Tokenizer`]: how text is split into tokens |
//! | `terms.rs` | The older match index: [`MatchOptions`], [`MatchConfig`], [`MatchTerms`], [`MatchQuery`], [`QueryTokens`], and the Bloom filter |

mod encrypt;
mod query;
mod terms;
mod text;
mod tokenize;
mod verifier;

#[doc(hidden)]
pub use encrypt::MatchText;
pub(crate) use terms::match_limit;
pub(crate) use terms::match_query;
#[cfg(feature = "dynamic")]
pub(crate) use terms::MatchOption;
#[allow(deprecated)]
pub use terms::MatchTerm;
pub use terms::{DefaultMatch, MatchConfig, MatchOptions, MatchQuery, MatchTerms, QueryTokens};
pub(crate) use text::TokenizedText;
pub(crate) use tokenize::max_ngram_length;
pub(crate) use tokenize::Side;
pub use tokenize::Tokenizer;
#[cfg(all(test, feature = "dynamic"))]
pub(crate) use tokenize::MAX_NGRAM_LENGTH;
pub use verifier::MatchVerifier;

/// The match index: the filter of the tokens of text, under the key
/// `match`. Each method sets one option, and returns the index:
///
/// ```
/// use stack_encrypt::encrypt::{ciphertext, downcase, matching, short_words, Declaration as _};
/// use stack_encrypt::index::Tokenizer;
/// use stack_encrypt::segment;
///
/// let index = matching() // the default options
///     .with_tokenizer(Tokenizer::Ngram { length: 4 })
///     .with_filter(downcase()) // a token filter
///     .with_filter(short_words()) // a token filter
///     .with_bloom_filter(6, 2048);
/// let name = ciphertext()
///     .index(index)
///     .path(segment!("users"))
///     .path(segment!("name"));
/// # let _ = name;
/// ```
///
/// `matching()` alone has the default options:
///
/// | Option | Default | Method |
/// |---|---|---|
/// | The tokenizer | 3-grams | [`with_tokenizer`](MatchIndex::with_tokenizer) |
/// | The token filters | None | [`with_filter`](MatchIndex::with_filter), with [`downcase()`] or [`short_words()`] |
/// | The Bloom filter | 3 positions for each token, in a filter of 256 positions | [`with_bloom_filter`](MatchIndex::with_bloom_filter) |
///
/// With no token filter, a query finds text only in the same case. These
/// options are not [`MatchOptions::default()`]. That default folds the
/// case. The index has no filter that the caller did not add. So
/// `matching().with_filter(downcase())` has the options of
/// `MatchOptions::default()`.
///
/// The stored terms and the queries of a declaration are derived under
/// the options of its index. They are the terms that the older match index
/// derives under the same options.
///
/// Making the index never fails. Options that the index cannot use are
/// refused when a value or a query is encrypted, before any key is
/// requested. The error is
/// [`TermError::InvalidOptions`](crate::index::TermError::InvalidOptions).
pub fn matching() -> MatchIndex {
    MatchIndex::under(MatchOptions {
        downcase: false,
        ..MatchOptions::default()
    })
}

/// The match index of a declaration. [`matching()`] makes one with the
/// default options, and each method returns it with one option changed.
///
/// The docs of [`matching()`] list the options and their defaults. The
/// docs of [`index`](crate::index) say what the terms reveal.
#[derive(Clone, Debug)]
pub struct MatchIndex {
    tokenizer: Tokenizer,
    /// The token filters, each one once, in the order that they were
    /// added. The order does not change the terms.
    filters: Vec<TokenFilter>,
    k: usize,
    m: u32,
    /// The prior of [`MatchVerifier::target_limit`].
    /// It changes no term.
    expected_tokens: Option<u32>,
}

impl MatchIndex {
    /// This index, with `tokenizer` to split text into tokens. The default
    /// is 3-grams: `Tokenizer::Ngram { length: 3 }`.
    ///
    #[doc = concat!("The length of an n-gram must be from 1 to ", max_ngram_length!(), ".")]
    /// Another length is refused when a value or a query is encrypted,
    /// before any key is requested.
    pub fn with_tokenizer(mut self, tokenizer: Tokenizer) -> Self {
        self.tokenizer = tokenizer;
        self
    }

    /// This index, with the token filter `filter` added. The index has no
    /// filter that this method did not add.
    ///
    /// Adding a filter that the index has already changes nothing. The
    /// order of the filters does not change the terms.
    pub fn with_filter(mut self, filter: TokenFilter) -> Self {
        if !self.filters.contains(&filter) {
            self.filters.push(filter);
        }
        self
    }

    /// This index, with `k` positions for each token, in a filter of `m`
    /// positions. The defaults are `k = 3` and `m = 256`.
    ///
    /// `k` must be from 3 to 16. `m` must be a power of 2 from 32 to 65536.
    /// Other values are refused when a value or a query is encrypted,
    /// before any key is requested.
    pub fn with_bloom_filter(mut self, k: usize, m: u32) -> Self {
        self.k = k;
        self.m = m;
        self
    }

    /// This index, with the number of distinct tokens that a stored value
    /// typically has, such as 20 for a column of names. That number is a
    /// prior: [`MatchVerifier::target_limit`]
    /// reads it when the filters of the column have not been measured.
    ///
    /// It changes no term. The index has no prior until this method gives
    /// it one.
    pub fn with_expected_tokens(mut self, tokens: u32) -> Self {
        self.expected_tokens = Some(tokens);
        self
    }

    /// This index, with every option of `options`. The prior of
    /// [`with_expected_tokens`](Self::with_expected_tokens) does not
    /// change.
    ///
    /// It is for code that has the options as a value, such as the options
    /// of a [`MatchConfig`].
    // Only the tests of this crate call it so far.
    #[cfg_attr(not(test), allow(dead_code))]
    pub(crate) fn with_options(self, options: MatchOptions) -> Self {
        Self {
            expected_tokens: self.expected_tokens,
            ..Self::under(options)
        }
    }

    /// The options of this index.
    pub(crate) fn options(&self) -> MatchOptions {
        MatchOptions {
            tokenizer: self.tokenizer,
            downcase: self.filters.contains(&downcase()),
            short_words: self.filters.contains(&short_words()),
            k: self.k,
            m: self.m,
        }
    }

    /// The prior of this index, if it has one.
    pub(crate) fn expected_tokens(&self) -> Option<u32> {
        self.expected_tokens
    }

    /// The index under `options`, with no prior.
    fn under(options: MatchOptions) -> Self {
        let filters = [
            (options.downcase, downcase()),
            (options.short_words, short_words()),
        ]
        .into_iter()
        .filter_map(|(on, filter)| on.then_some(filter))
        .collect();
        Self {
            tokenizer: options.tokenizer,
            filters,
            k: options.k,
            m: options.m,
            expected_tokens: None,
        }
    }
}

/// A token filter of the match index: a step that changes the tokens of
/// text, or adds to them. [`downcase()`] and [`short_words()`] make one,
/// and [`MatchIndex::with_filter`] adds it to an index.
///
/// Only this crate makes a new filter.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct TokenFilter(Filter);

/// The filter that a [`TokenFilter`] is. The enum is private, so only this
/// crate adds one.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
enum Filter {
    /// [`MatchOptions::downcase`].
    Downcase,
    /// [`MatchOptions::short_words`].
    ShortWords,
}

/// The token filter that folds text to lower case before it is
/// tokenized. With it, a query finds text in any case. It is the option
/// [`MatchOptions::downcase`].
pub const fn downcase() -> TokenFilter {
    TokenFilter(Filter::Downcase)
}

/// The token filter that adds each short word as a token of its own. It
/// is the option [`MatchOptions::short_words`].
///
/// A short word is at least 2 characters long, and shorter than one
/// n-gram, such as "Ng" under 3-grams. So a query can find it. The filter
/// takes n-grams of 3 or more. Beside [`Tokenizer::Standard`], or shorter
/// n-grams, the options are refused when a value or a query is encrypted.
pub const fn short_words() -> TokenFilter {
    TokenFilter(Filter::ShortWords)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Options that no method but `with_options` sets together.
    fn every_kind_of_options() -> Vec<MatchOptions> {
        vec![
            MatchOptions::default(),
            MatchOptions {
                downcase: false,
                ..MatchOptions::default()
            },
            MatchOptions {
                tokenizer: Tokenizer::Standard,
                downcase: false,
                short_words: false,
                k: 6,
                m: 1024,
            },
            MatchOptions {
                tokenizer: Tokenizer::Ngram { length: 4 },
                downcase: true,
                short_words: true,
                k: 16,
                m: 65536,
            },
            // Options that the index cannot use are kept as they are. The
            // walk refuses them.
            MatchOptions {
                m: 100,
                ..MatchOptions::default()
            },
        ]
    }

    #[test]
    fn takes_every_option_as_a_value_and_keeps_its_prior() {
        for options in every_kind_of_options() {
            let index = matching()
                .with_expected_tokens(20)
                .with_options(options.clone());

            assert_eq!(
                index.options(),
                options,
                "the index should have the options"
            );
            assert_eq!(
                index.expected_tokens(),
                Some(20),
                "the prior should not change"
            );
        }
    }

    #[test]
    fn has_no_token_filter_by_default() {
        assert_eq!(
            matching().options(),
            MatchOptions {
                downcase: false,
                ..MatchOptions::default()
            },
            "the default index should have no token filter"
        );
        assert_eq!(matching().expected_tokens(), None, "and no prior");
    }

    #[test]
    fn has_each_token_filter_once() {
        let index = matching()
            .with_filter(downcase())
            .with_filter(short_words())
            .with_filter(downcase());

        assert_eq!(
            index.filters,
            vec![downcase(), short_words()],
            "a filter added twice should be in the list once"
        );
    }

    #[test]
    fn each_method_sets_its_option() {
        let index = matching()
            .with_tokenizer(Tokenizer::Ngram { length: 4 })
            .with_filter(downcase())
            .with_filter(short_words())
            .with_bloom_filter(6, 2048)
            .with_expected_tokens(20);

        assert_eq!(
            index.options(),
            MatchOptions {
                tokenizer: Tokenizer::Ngram { length: 4 },
                downcase: true,
                short_words: true,
                k: 6,
                m: 2048,
            }
        );
        assert_eq!(index.expected_tokens(), Some(20));
    }
}
