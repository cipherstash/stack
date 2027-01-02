//! The match index: match terms, the filter of the tokens of text.
//!
//! [`matching()`] makes the match index of a declaration, a
//! [`MatchIndex`]. The methods of the index set its options, each one
//! once. The type of the index has the state of each option, so a second
//! call of a method does not compile. [`MatchIndex::under`] sets every
//! option from a [`MatchConfig`], as a [`MatchIndexUnder`]. The method
//! `under` is called on `matching()` alone.
//! [`downcase()`] and [`short_words()`] make its token filters. The module
//! docs of [`index`](crate::index) say what a match index reveals, and how
//! its terms are encoded.
//!
//! | File | What it has |
//! |---|---|
//! | `mod.rs` | [`matching()`], [`MatchIndex`] and its methods, [`MatchIndexUnder`], and the token filters |
//! | `state.rs` | The state of each option of a [`MatchIndex`], and the traits that the methods need of each state |
//! | `data.rs` | A [`MatchIndex`] as data, with the `dynamic` feature |
//! | `encrypt.rs` | The traits of [`encrypt`](crate::encrypt) for [`MatchIndex`] and [`MatchIndexUnder`]: the sink, what it stages, and the fold |
//! | `query.rs` | A query of the match index, and the verifier of the rows that it finds |
//! | `verifier.rs` | [`MatchVerifier`]: the check of a decrypted row that a query finds |
//! | `text.rs` | `TokenizedText`: the tokens of one text, before its terms are derived |
//! | `tokenize.rs` | [`Tokenizer`]: how text is split into tokens |
//! | `terms.rs` | The older match index: [`MatchOptions`], [`MatchConfig`], [`MatchTerms`], [`MatchQuery`], [`QueryTokens`], and the Bloom filter |

use std::fmt;
use std::marker::PhantomData;

#[cfg(feature = "dynamic")]
mod data;
mod encrypt;
mod query;
mod state;
mod terms;
mod text;
mod tokenize;
mod verifier;

#[cfg(feature = "dynamic")]
pub(crate) use encrypt::MatchStaged;
#[doc(hidden)]
pub use encrypt::MatchText;
pub use state::{
    DefaultBloomFilter, DefaultTokenizer, NoExpectedTokens, NoFilter, WithBloomFilter,
    WithExpectedTokens, WithFilter, WithTokenizer,
};
#[doc(hidden)]
pub use state::{NoOptionSet, TakesABloomFilter, TakesATokenizer, TakesExpectedTokens};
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
/// `match`. Each method sets one option and returns an index whose type
/// has the state of that option. Each method is called once, in any
/// order. A second call does not compile.
/// The method [`with_filter`](MatchIndex::with_filter) is called once for
/// each filter:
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
/// [`under`](MatchIndex::under) sets every option from a [`MatchConfig`]:
/// `matching().under::<C>()`. Its terms are `MatchTerms<C>`, so their type
/// names the options.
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
    MatchIndex {
        options: Options::under(MatchOptions {
            downcase: false,
            ..MatchOptions::default()
        }),
        state: PhantomData,
    }
}

/// The match index of a declaration. [`matching()`] makes one with the
/// default options. Each method takes the index and returns an index whose
/// type has the state of that option. So the options are written in one
/// chain. A result does not go back in a variable of the first type.
///
/// The docs of [`matching()`] list the options and their defaults. The
/// docs of [`index`](crate::index) say what the terms reveal.
///
/// # The state of each option
///
/// Each type parameter is the state of one option: as `matching()` starts
/// it, or set by its method. `MatchIndex` with no parameter is the index
/// that `matching()` returns. A method that sets an option takes the index
/// only while that option is in its first state. So each option is set
/// once. A second call does not compile.
///
/// | Parameter | Option | `matching()` | After the method |
/// |---|---|---|---|
/// | `TOKENIZER` | The tokenizer | [`DefaultTokenizer`] | [`WithTokenizer`], after [`with_tokenizer`](Self::with_tokenizer) |
/// | `FILTER` | The token filters | [`NoFilter`] | [`WithFilter`], after [`with_filter`](Self::with_filter) |
/// | `BLOOM` | The Bloom filter | [`DefaultBloomFilter`] | [`WithBloomFilter`], after [`with_bloom_filter`](Self::with_bloom_filter) |
/// | `EXPECTED` | The number of expected tokens | [`NoExpectedTokens`] | [`WithExpectedTokens`], after [`with_expected_tokens`](Self::with_expected_tokens) |
///
/// The method [`with_filter`](Self::with_filter) takes the index in every
/// state, because an index can have two filters.
/// The method [`under`](Self::under) takes the index only in the states of
/// `matching()`, because it sets every option.
///
/// ```compile_fail
/// use stack_encrypt::encrypt::matching;
/// use stack_encrypt::index::Tokenizer;
///
/// // The second tokenizer would replace the first.
/// let index = matching()
///     .with_tokenizer(Tokenizer::Standard)
///     .with_tokenizer(Tokenizer::Ngram { length: 4 });
/// ```
///
/// The terms of the index in every state are `MatchTerms<MatchIndex>`,
/// the terms of `matching()`. A function that takes an index in any state
/// names the four parameters:
///
/// ```
/// use stack_encrypt::encrypt::{ciphertext, downcase, matching, Declaration as _};
/// use stack_encrypt::index::{MatchIndex, Tokenizer};
/// use stack_encrypt::segment;
///
/// fn name<TOKENIZER, FILTER, BLOOM, EXPECTED>(index: MatchIndex<TOKENIZER, FILTER, BLOOM, EXPECTED>) {
///     let name = ciphertext().index(index).path(segment!("name"));
///     # let _ = name;
/// }
///
/// name(matching());
/// name(matching().with_filter(downcase()).with_tokenizer(Tokenizer::Standard));
/// ```
///
/// Two match indexes are equal when they have the same options and the same
/// prior. The order of the token filters changes no term, so it does not
/// count.
///
/// # As data
///
/// With the `dynamic` feature, the index is read with serde. The data has one
/// key for each method that sets an option. A missing key is the default of
/// [`matching()`].
///
/// The `Serialize` of the index is for tests. It needs the `test-support`
/// feature too. An option that has its default is not written.
///
/// | Key | Method | The data |
/// |---|---|---|
/// | `tokenizer` | [`with_tokenizer`](Self::with_tokenizer) | `"standard"`, or `{ "ngram": 4 }` |
/// | `filters` | [`with_filter`](Self::with_filter), once for each | A list of `"downcase"` and `"short_words"` |
/// | `bloom_filter` | [`with_bloom_filter`](Self::with_bloom_filter) | `{ "k": 6, "m": 2048 }` |
/// | `expected_tokens` | [`with_expected_tokens`](Self::with_expected_tokens) | A number |
///
/// Data is read into the index in the state in which every option is set:
/// `MatchIndex<WithTokenizer, WithFilter, WithBloomFilter,
/// WithExpectedTokens>`. A key or a filter with another name is refused
/// when the data is read. A null is refused too. Options that are not a
/// map are refused too.
/// Options that the index cannot use are refused when a value is encrypted,
/// as for an index made in Rust.
pub struct MatchIndex<
    TOKENIZER = DefaultTokenizer,
    FILTER = NoFilter,
    BLOOM = DefaultBloomFilter,
    EXPECTED = NoExpectedTokens,
>
// Each state is a type with no data. With these bounds, each impl and
// each function that names the index takes `'static` from its type. An
// index must be `'static`.
where
    TOKENIZER: 'static,
    FILTER: 'static,
    BLOOM: 'static,
    EXPECTED: 'static,
{
    options: Options,
    state: PhantomData<States<TOKENIZER, FILTER, BLOOM, EXPECTED>>,
}

/// The four states of a [`MatchIndex`], as the type of its marker. A
/// function type is `Send`, `Sync`, and `Copy`, whatever the states.
type States<TOKENIZER, FILTER, BLOOM, EXPECTED> = fn() -> (TOKENIZER, FILTER, BLOOM, EXPECTED);

/// The match index in the one state in which every option is set. An index
/// read from data has this type. The index under a [`MatchConfig`] has
/// it too. No method but `with_filter` takes it.
pub(crate) type FixedMatchIndex =
    MatchIndex<WithTokenizer, WithFilter, WithBloomFilter, WithExpectedTokens>;

/// The options of a match index and its prior. The methods of
/// [`MatchIndex`] set them, and so does the data of a dynamic declaration.
/// That data names its options when the code runs, so it cannot call a
/// method whose type depends on the data.
#[derive(Clone)]
struct Options {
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

impl Options {
    /// Every option of `options`, with no prior.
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

    /// These options, with `filter` added if they do not have it.
    fn with_filter(mut self, filter: TokenFilter) -> Self {
        if !self.filters.contains(&filter) {
            self.filters.push(filter);
        }
        self
    }

    /// These options as [`MatchOptions`], with no prior.
    fn match_options(&self) -> MatchOptions {
        MatchOptions {
            tokenizer: self.tokenizer,
            downcase: self.filters.contains(&downcase()),
            short_words: self.filters.contains(&short_words()),
            k: self.k,
            m: self.m,
        }
    }
}

/// The order of the token filters does not count.
impl PartialEq for Options {
    fn eq(&self, other: &Self) -> bool {
        self.match_options() == other.match_options()
            && self.expected_tokens == other.expected_tokens
    }
}

impl<TOKENIZER, FILTER, BLOOM, EXPECTED> MatchIndex<TOKENIZER, FILTER, BLOOM, EXPECTED> {
    /// This index, with `tokenizer` to split text into tokens. The default
    /// is 3-grams: `Tokenizer::Ngram { length: 3 }`.
    ///
    /// An index has one tokenizer, so this method is called once. A second
    /// call does not compile.
    ///
    #[doc = concat!("The length of an n-gram must be from 1 to ", max_ngram_length!(), ".")]
    /// Another length is refused when a value or a query is encrypted,
    /// before any key is requested.
    pub fn with_tokenizer(
        self,
        tokenizer: Tokenizer,
    ) -> MatchIndex<WithTokenizer, FILTER, BLOOM, EXPECTED>
    where
        TOKENIZER: TakesATokenizer,
    {
        MatchIndex {
            options: Options {
                tokenizer,
                ..self.options
            },
            state: PhantomData,
        }
    }

    /// This index, with the token filter `filter` added. The index has no
    /// filter that this method did not add.
    ///
    /// The method is called once for each filter. Adding a filter that the
    /// index has already changes nothing. The order of the filters does not
    /// change the terms.
    pub fn with_filter(
        self,
        filter: TokenFilter,
    ) -> MatchIndex<TOKENIZER, WithFilter, BLOOM, EXPECTED> {
        MatchIndex {
            options: self.options.with_filter(filter),
            state: PhantomData,
        }
    }

    /// This index, with `k` positions for each token, in a filter of `m`
    /// positions. The defaults are `k = 3` and `m = 256`.
    ///
    /// `k` must be from 3 to 16. `m` must be a power of 2 from 32 to 65536.
    /// Other values are refused when a value or a query is encrypted,
    /// before any key is requested.
    ///
    /// An index has one Bloom filter, so this method is called once. A
    /// second call does not compile.
    pub fn with_bloom_filter(
        self,
        k: usize,
        m: u32,
    ) -> MatchIndex<TOKENIZER, FILTER, WithBloomFilter, EXPECTED>
    where
        BLOOM: TakesABloomFilter,
    {
        MatchIndex {
            options: Options {
                k,
                m,
                ..self.options
            },
            state: PhantomData,
        }
    }

    /// This index, with the number of distinct tokens that a stored value
    /// typically has, such as 20 for a column of names. That number is a
    /// prior: [`MatchVerifier::target_limit`]
    /// reads it when the filters of the column have not been measured.
    ///
    /// It changes no term. The index has no prior until this method gives
    /// it one. An index has one prior, so this method is called once. A
    /// second call does not compile.
    pub fn with_expected_tokens(
        self,
        tokens: u32,
    ) -> MatchIndex<TOKENIZER, FILTER, BLOOM, WithExpectedTokens>
    where
        EXPECTED: TakesExpectedTokens,
    {
        MatchIndex {
            options: Options {
                expected_tokens: Some(tokens),
                ..self.options
            },
            state: PhantomData,
        }
    }

    /// The match index under the options of `C`, a [`MatchConfig`]. Its
    /// terms are `MatchTerms<C>`. So the type of a term names the options
    /// that cut it. A stored struct reads the index from that type.
    ///
    /// The index takes every option from `C::options()`, and its prior from
    /// `C::expected_tokens()`. So the method takes `matching()` alone. After
    /// another method, the call does not compile, as the options of `C`
    /// would replace the option of that method. The index that it returns
    /// has no method that changes an option.
    ///
    /// ```compile_fail
    /// use stack_encrypt::encrypt::{downcase, matching};
    /// use stack_encrypt::index::DefaultMatch;
    ///
    /// // The options of `DefaultMatch` would replace the filter.
    /// let index = matching().with_filter(downcase()).under::<DefaultMatch>();
    /// ```
    ///
    /// ```
    /// use stack_encrypt::encrypt::{ciphertext, matching, Declaration as _, EncryptionDeclaration as _};
    /// use stack_encrypt::index::{MatchConfig, MatchOptions, MatchTerms};
    /// use stack_encrypt::output::{Encrypted, HList};
    /// use stack_encrypt::{segment, StackCipher};
    ///
    /// /// The options of every name: 3-grams of the text, with the case folded.
    /// struct Names;
    ///
    /// impl MatchConfig for Names {
    ///     fn options() -> MatchOptions {
    ///         MatchOptions::default()
    ///     }
    /// }
    ///
    /// # tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap().block_on(async {
    /// // `with_detected_credentials` reads the credentials from the environment,
    /// // or from the profile that `npx stash auth login` writes.
    /// # #[cfg(feature = "http")]
    /// # async fn with_zerokms() -> Result<(), stack_encrypt::Error> {
    /// let cipher = StackCipher::with_detected_credentials().await?;
    /// # drop(cipher); Ok(()) }
    /// # let cipher = StackCipher::builder().kms(stack_encrypt::kms::FakeDataKeySource::new()).init().await?;
    /// let keyset = cipher.default_keyset();
    /// let name = ciphertext()
    ///     .of::<String>()
    ///     .index(matching().under::<Names>())
    ///     .path(segment!("users"))
    ///     .path(segment!("name"));
    ///
    /// // The type of the terms names `Names`.
    /// let stored: Encrypted<String, HList![MatchTerms<Names>]> =
    ///     name.encrypt("Ada Lovelace", &keyset).typed().await?;
    /// # let _ = stored;
    /// # Ok::<(), stack_encrypt::Error>(())
    /// # }).unwrap();
    /// ```
    ///
    /// Options of `C` that the index cannot use are refused when a value or
    /// a query is encrypted, before any key is requested.
    pub fn under<C>(self) -> MatchIndexUnder<C>
    where
        C: MatchConfig,
        (TOKENIZER, FILTER, BLOOM, EXPECTED): NoOptionSet,
    {
        MatchIndexUnder {
            index: MatchIndex {
                options: Options {
                    expected_tokens: C::expected_tokens(),
                    ..Options::under(C::options())
                },
                state: PhantomData,
            },
            config: PhantomData,
        }
    }

    /// This index, with the same options, in the state in which every
    /// option is set.
    #[cfg(feature = "dynamic")]
    pub(crate) fn into_fixed(self) -> FixedMatchIndex {
        MatchIndex {
            options: self.options,
            state: PhantomData,
        }
    }

    /// The options of this index.
    pub(crate) fn options(&self) -> MatchOptions {
        self.options.match_options()
    }

    /// The prior of this index, if it has one.
    pub(crate) fn expected_tokens(&self) -> Option<u32> {
        self.options.expected_tokens
    }
}

/// Written by hand, so that no state needs `Clone`.
impl<TOKENIZER, FILTER, BLOOM, EXPECTED> Clone for MatchIndex<TOKENIZER, FILTER, BLOOM, EXPECTED> {
    fn clone(&self) -> Self {
        Self {
            options: self.options.clone(),
            state: PhantomData,
        }
    }
}

/// Written by hand, so that no state needs `Debug`. The fields are those
/// of the options, as the derive shows them.
impl<TOKENIZER, FILTER, BLOOM, EXPECTED> fmt::Debug
    for MatchIndex<TOKENIZER, FILTER, BLOOM, EXPECTED>
{
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let Options {
            tokenizer,
            filters,
            k,
            m,
            expected_tokens,
        } = &self.options;
        f.debug_struct("MatchIndex")
            .field("tokenizer", tokenizer)
            .field("filters", filters)
            .field("k", k)
            .field("m", m)
            .field("expected_tokens", expected_tokens)
            .finish()
    }
}

/// Two indexes in any states are equal when they have the same options and
/// the same prior.
impl<TOKENIZER, FILTER, BLOOM, EXPECTED, TOKENIZER2, FILTER2, BLOOM2, EXPECTED2>
    PartialEq<MatchIndex<TOKENIZER2, FILTER2, BLOOM2, EXPECTED2>>
    for MatchIndex<TOKENIZER, FILTER, BLOOM, EXPECTED>
{
    fn eq(&self, other: &MatchIndex<TOKENIZER2, FILTER2, BLOOM2, EXPECTED2>) -> bool {
        self.options == other.options
    }
}

impl<TOKENIZER, FILTER, BLOOM, EXPECTED> Eq for MatchIndex<TOKENIZER, FILTER, BLOOM, EXPECTED> {}

/// The match index under the options of the [`MatchConfig`] `C`, from
/// [`matching().under::<C>()`](MatchIndex::under). Its terms are
/// `MatchTerms<C>`.
///
/// `C` fixes every option, so the index has no method that changes one.
/// Its prior is `C::expected_tokens()`. Its terms, its queries, and its
/// data are those of `matching()` with the options of `C` set by its
/// methods. Only the type of the terms differs.
pub struct MatchIndexUnder<C> {
    /// `matching()` with the options and the prior of `C`.
    index: FixedMatchIndex,
    config: PhantomData<fn() -> C>,
}

impl<C> Clone for MatchIndexUnder<C> {
    fn clone(&self) -> Self {
        Self {
            index: self.index.clone(),
            config: PhantomData,
        }
    }
}

/// Written by hand, so that `C` needs no `Debug`. The fields are those that
/// the derive shows.
impl<C> fmt::Debug for MatchIndexUnder<C> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MatchIndexUnder")
            .field("index", &self.index)
            .field("config", &self.config)
            .finish()
    }
}

/// A token filter of the match index: a step that changes the tokens of
/// text, or adds to them. [`downcase()`] and [`short_words()`] make one,
/// and [`MatchIndex::with_filter`] adds it to an index.
///
/// Only this crate makes a new filter.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct TokenFilter(Filter);

/// The name of each filter in the data of a dynamic declaration: the name of
/// the function that makes the filter.
#[cfg(feature = "dynamic")]
impl TokenFilter {
    /// The name of this filter: `downcase` or `short_words`.
    pub(crate) const fn name(self) -> &'static str {
        match self.0 {
            Filter::Downcase => "downcase",
            Filter::ShortWords => "short_words",
        }
    }

    /// The filter whose name is `name`.
    pub(crate) fn named(name: &str) -> Option<Self> {
        [downcase(), short_words()]
            .into_iter()
            .find(|filter| filter.name() == name)
    }
}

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

    /// Options that the methods do not set together.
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
    fn takes_every_option_as_a_value_with_no_prior() {
        for options in every_kind_of_options() {
            let taken = Options::under(options.clone());

            assert_eq!(
                taken.match_options(),
                options,
                "the options should be those of the value"
            );
            assert_eq!(taken.expected_tokens, None, "and there should be no prior");
        }
    }

    /// Options that no default has, and a prior.
    struct Configured;

    impl MatchConfig for Configured {
        fn options() -> MatchOptions {
            MatchOptions {
                tokenizer: Tokenizer::Standard,
                downcase: false,
                short_words: false,
                k: 6,
                m: 1024,
            }
        }

        fn expected_tokens() -> Option<u32> {
            Some(20)
        }
    }

    #[test]
    fn under_a_type_has_every_option_and_the_prior_of_the_type() {
        let index = matching().under::<Configured>().index;

        assert_eq!(
            index,
            matching()
                .with_tokenizer(Tokenizer::Standard)
                .with_bloom_filter(6, 1024)
                .with_expected_tokens(20),
            "the index should have the options and the prior of the type"
        );
    }

    /// `Configured` has no `Debug`. The index under it shows its options,
    /// and the name of the type.
    #[test]
    fn under_a_type_with_no_debug_shows_its_options() {
        let shown = format!("{:?}", matching().under::<Configured>());

        assert!(
            shown.starts_with("MatchIndexUnder { index: MatchIndex { tokenizer: Standard,")
                && shown.contains("Configured"),
            "the index should show its options and its type, got: {shown}"
        );
    }

    #[test]
    fn under_a_type_with_no_prior_has_no_prior() {
        let index = matching().under::<DefaultMatch>().index;

        assert_eq!(
            index.options(),
            DefaultMatch::options(),
            "the index should have the options of the type"
        );
        assert_eq!(index.expected_tokens(), None, "and no prior");
    }

    /// The data of the index under a type is the data of its `MatchIndex`.
    /// So the data names the options, and not the type.
    #[cfg(feature = "dynamic")]
    #[test]
    fn under_a_type_is_the_index_with_its_options_as_data() {
        use crate::dynamic::DynamicIndex;
        use crate::encrypt::IndexDeclaration as _;

        let under = matching().under::<Configured>();

        assert_eq!(
            under.to_dynamic_index(),
            Some(DynamicIndex::Matching(under.index.clone())),
            "the data should be the data of its `MatchIndex`"
        );
        assert_eq!(
            under.spec(),
            under.index.spec(),
            "the spec should be the spec of its `MatchIndex`"
        );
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
    fn is_equal_when_the_options_and_the_prior_are_equal() {
        let index = matching()
            .with_filter(downcase())
            .with_filter(short_words());

        assert_eq!(
            index,
            matching()
                .with_filter(short_words())
                .with_filter(downcase()),
            "the order of the filters should not count"
        );
        assert_ne!(index, matching(), "the filters should count");
        assert_ne!(
            index,
            index.clone().with_expected_tokens(20),
            "the prior should count"
        );
    }

    #[test]
    fn has_each_token_filter_once() {
        let index = matching()
            .with_filter(downcase())
            .with_filter(short_words())
            .with_filter(downcase());

        assert_eq!(
            index.options.filters,
            vec![downcase(), short_words()],
            "a filter added twice should be in the list once"
        );
    }

    #[test]
    fn a_state_is_copied_and_shown_by_its_name() {
        let state = WithTokenizer;
        let copy = state;

        assert_eq!(
            format!("{state:?}"),
            "WithTokenizer",
            "the state should show its name"
        );
        assert_eq!(
            format!("{copy:?}"),
            "WithTokenizer",
            "and so should its copy"
        );
    }

    #[cfg(feature = "dynamic")]
    #[test]
    fn each_token_filter_is_found_by_its_name() {
        for (filter, name) in [(downcase(), "downcase"), (short_words(), "short_words")] {
            assert_eq!(filter.name(), name, "the name of the function");
            assert_eq!(
                TokenFilter::named(name),
                Some(filter),
                "`{name}` should name its filter"
            );
        }
        assert_eq!(
            TokenFilter::named("upcase"),
            None,
            "another name should name no filter"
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
