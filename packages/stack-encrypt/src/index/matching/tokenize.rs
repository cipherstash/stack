//! Tokenization for match (full-text) index terms.
//!
//! Tokens are derived locally from the plaintext *before* any PRF is applied;
//! only the PRF outputs (Bloom-filter bit positions) leave the process.
//!
//! Semantics mirror the v1 match indexer (`cipherstash-client`'s
//! `encryption::text::Tokenizer`) so v2 match queries behave like existing
//! ones: n-grams yield nothing for text shorter than the gram length, and
//! `Standard` splits on the same separator set. The one deliberate divergence
//! is that empty tokens are dropped (v1 keeps the empty strings its separator
//! split produces, which only add noise bits to every filter).
//!
//! Beside the tokenizer's tokens, an n-gram index with
//! [`MatchOptions::short_words`] on cuts one more kind: each word too short to
//! hold an n-gram, whole. The two kinds are kept apart ([`Tokens`]) because
//! each is run through the PRF under a domain of its own.
//!
//! A stored value keeps both kinds. A query keeps its short words only when
//! its whole text is shorter than one n-gram ([`Side::Query`]). So "Ng" asks
//! for the word `ng`, and "Mike Ng" asks for its trigrams alone.

use std::collections::HashSet;

use recipher_normalize::NormalizeError;
use vitaminc_protected::Controlled;
use zeroize::{Zeroize, Zeroizing};

use super::MatchOptions;

/// The value of [`MAX_NGRAM_LENGTH`], as a literal. The docs and the
/// messages that name the limit are made with `concat!`, which takes no
/// constant. So a change to this one number changes all of them.
macro_rules! max_ngram_length {
    () => {
        16
    };
}
pub(crate) use max_ngram_length;

/// The greatest length of an n-gram, in characters.
///
/// The tokenizer copies each n-gram of a text into a string of its own. So
/// the memory and the time that a text takes grow with its length times the
/// length of an n-gram. An index can be declared as data, so the length of
/// its n-grams can come from outside the program. The limit keeps the cost
/// of a text in proportion to the length of the text.
pub(crate) const MAX_NGRAM_LENGTH: usize = max_ngram_length!();

/// How text is split into tokens before each token is run through the PRF.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Tokenizer {
    /// Sliding character n-grams of the given length over the whole text
    /// (whitespace included). Text shorter than `length` yields **no tokens**,
    /// exactly like the v1 match indexer — so a query shorter than the gram
    /// length is refused when it is encrypted
    /// ([`TermError::EmptyTermText`](crate::index::TermError::EmptyTermText))
    /// rather than silently never matching, and a stored value shorter than
    /// it is the empty filter, which no query matches. This is the default,
    /// matching the existing match indexer's 3-gram configuration.
    ///
    /// The n-grams are cut over the whole text, so a word shorter than
    /// `length` is only ever seen inside the n-grams that cross its edges:
    /// a query of a two-letter word cuts nothing under 3-grams. With
    /// [`MatchOptions::short_words`] on, each such word is also one token of
    /// its own.
    ///
    #[doc = concat!("`length` must be from 1 to ", max_ngram_length!(), ".")]
    /// Another length is refused when a value or a query is encrypted
    /// ([`TermError::InvalidOptions`](crate::index::TermError::InvalidOptions)).
    Ngram { length: usize },
    /// Split on the v1 match indexer's separator set — space, comma,
    /// semicolon, colon and exclamation mark — one token per run of
    /// non-separator characters.
    Standard,
}

/// The separators `Tokenizer::Standard` splits on, as in the v1 match
/// indexer's `process_standard`. The short-word filter splits words on the
/// same set (see [`Tokens::short_words`]).
const STANDARD_SEPARATORS: [char; 5] = [' ', ',', ';', ':', '!'];

/// The shortest word the short-word filter indexes, in characters. A
/// one-character word would be one of a few dozen tokens per alphabet, which
/// says more about a row than it finds.
const SHORTEST_WORD: usize = 2;

/// The tokens a match index cuts from one text, by kind. Each kind is run
/// through the PRF under a domain of its own, so a word token can never
/// derive the bits of an n-gram of the same characters.
///
/// Plaintext: the caller zeroizes it, through [`Zeroize`] (wrap it in
/// [`Zeroizing`]), or moves the strings on to something that does.
#[derive(Clone, Default)]
pub(crate) struct Tokens {
    /// The tokenizer's tokens: the n-grams of the whole text, or the words
    /// [`Tokenizer::Standard`] splits it into.
    pub(crate) tokenizer: Vec<String>,
    /// The short-word tokens, empty unless [`MatchOptions::short_words`] is
    /// on: every word of the text at least 2 characters long and shorter
    /// than the n-gram length, whole, in the order the text holds them.
    ///
    /// A word is a run of characters between the separators
    /// [`Tokenizer::Standard`] splits on (space, comma, semicolon, colon and
    /// exclamation mark), so a short word is exactly a token the standard
    /// tokenizer would cut, of that length: "Ng, Mike" holds the word `ng`.
    /// Length is counted in characters of the NFC text after case folding
    /// (the text the n-grams are cut from), so `李明` is a word of two, and
    /// `İz`, which folds to three characters, is not.
    pub(crate) short_words: Vec<String>,
}

/// What a text is split into tokens for: a value to store, or a query that
/// finds stored values.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Side {
    /// A value to store. The value keeps every token of both kinds, so a
    /// query of any run of its words finds it.
    Stored,
    /// A query. The query keeps the tokenizer's tokens, and its short words
    /// only when the tokenizer found none ([`Tokens::into_query`]).
    Query,
}

impl Tokens {
    /// The tokens a query keeps. If the tokenizer found no token, the query
    /// keeps every short word. Otherwise the query keeps the tokenizer's
    /// tokens alone, and the short words are wiped.
    ///
    /// So a query of short words alone, such as "Ng", asks for its word
    /// tokens. That query finds the rows that contain those words whole. A
    /// query with an n-gram, such as "Mike Ng", asks for its n-grams, as it
    /// does with the option off. That query finds every row that contains
    /// them: "Mike Nguyen" as well as "Mike Ng".
    ///
    /// The rule changes no stored filter, since every stored value keeps its
    /// word tokens. Every token a query keeps is also a token that its own
    /// text stores.
    fn into_query(mut self) -> Self {
        if !self.tokenizer.is_empty() {
            self.short_words.zeroize();
        }
        self
    }

    /// Whether no token of either kind was cut.
    pub(crate) fn is_empty(&self) -> bool {
        self.tokenizer.is_empty() && self.short_words.is_empty()
    }

    /// Whether `self` holds every token of `query`, kind by kind: what a
    /// match query's verifier asks of a row. A token of one kind never
    /// stands in for a token of the other.
    pub(crate) fn hold(&self, query: &Tokens) -> bool {
        fn holds(have: &[String], want: &[String]) -> bool {
            let have: HashSet<&str> = have.iter().map(String::as_str).collect();
            want.iter().all(|token| have.contains(token.as_str()))
        }
        holds(&self.tokenizer, &query.tokenizer) && holds(&self.short_words, &query.short_words)
    }
}

impl Zeroize for Tokens {
    fn zeroize(&mut self) {
        self.tokenizer.zeroize();
        self.short_words.zeroize();
    }
}

impl Default for Tokenizer {
    fn default() -> Self {
        Self::Ngram { length: 3 }
    }
}

/// Split `text` into tokens as a match index does: in Unicode 16 NFC, the
/// form `recipher-normalize` gives text, then [`tokenize`]d. So text written
/// with a precomposed `é` and with `e` and a combining accent cuts the same
/// tokens, as it derives one equality term. Text holding a code point
/// unassigned in Unicode 16 is refused, as equality refuses it: its NFC
/// form could change when the code point is assigned.
///
/// The tokens are for `side` ([`Side`]). A stored value keeps every token. A
/// query keeps its short words only when its whole text is shorter than one
/// n-gram.
///
/// The normalized copy is held in [`Protected`](vitaminc_protected::Protected)
/// and wiped on drop.
pub(crate) fn tokens(
    text: &str,
    options: &MatchOptions,
    side: Side,
) -> Result<Tokens, NormalizeError> {
    let normalized = recipher_normalize::text(text)?;
    // `text` returns the UTF-8 of a `str`, so this does not fail; a failure
    // would be a bug there, refused rather than tokenized.
    let normalized =
        std::str::from_utf8(normalized.risky_ref()).map_err(|_| NormalizeError::Invalid)?;
    let tokens = tokenize(normalized, options);
    Ok(match side {
        Side::Stored => tokens,
        Side::Query => tokens.into_query(),
    })
}

/// Split `text` into tokens under `options`' tokenizer, case folding and
/// short-word filter. `downcase` lower-cases the text first so matches are
/// case-insensitive.
///
/// May return no tokens (empty text, separator-only text, or text shorter
/// than the n-gram length that holds no short word). A stored value with
/// none is the empty filter; a query with none is refused before a term
/// exists, because its filter would match every row.
///
/// The tokenizer must be valid: an n-gram length of zero panics. Callers
/// validate the [`MatchOptions`] first.
///
/// An n-gram length of zero yields no tokens rather than panicking, so a
/// caller that tokenizes before validating the options (a query's verifier)
/// still reaches [`MatchOptions::validate`]'s refusal.
///
/// The text is plaintext, so the copies made on the way are zeroized when
/// they are dropped: the folded text ([`lowercase`]), its characters, which
/// are collected into a buffer sized up front, and each n-gram, which is
/// built at its final size. None reallocates, so no freed buffer holds
/// plaintext. A short word is copied out of the folded text at its final
/// size. The tokens returned are the caller's to zeroize.
///
/// [`MatchOptions::validate`]: super::MatchOptions
pub(crate) fn tokenize(text: &str, options: &MatchOptions) -> Tokens {
    let text = if options.downcase {
        lowercase(text)
    } else {
        Zeroizing::new(text.to_string())
    };
    let short_words = match options.tokenizer {
        Tokenizer::Ngram { length } if options.short_words => short_words(&text, length),
        // `MatchOptions::validate` refuses the option beside the standard
        // tokenizer, whose tokens already are the words.
        _ => Vec::new(),
    };
    Tokens {
        tokenizer: tokenizer_tokens(&text, options.tokenizer),
        short_words,
    }
}

/// `text` in lower case: exactly `str::to_lowercase`, which is what stored
/// tokens were cut from, in buffers that never grow.
///
/// `str::to_lowercase` writes into a buffer as long as its input, and grows
/// it when folding lengthens the text (`İ` folds to two characters, three
/// bytes for two). The buffer it frees on the way holds plaintext. So the
/// text is folded in two steps, neither of which grows:
///
/// 1. Each character is folded on its own into a buffer sized for the
///    result. `Σ` is left as it is: it folds to `σ` or to `ς` by where it
///    sits in its word, which one character cannot say.
/// 2. `str::to_lowercase` folds that, if it holds a `Σ`. Only `Σ` is left
///    to change, and both of its forms are as long as it is.
///
/// The second step finds every `Σ` where the first left it in its word:
/// folding a character changes neither whether it is a cased letter nor
/// whether it is skipped in looking for the end of a word.
fn lowercase(text: &str) -> Zeroizing<String> {
    let folded_len: usize = text.chars().map(folded_len).sum();
    let mut folded = Zeroizing::new(String::with_capacity(folded_len));
    let mut sigma = false;
    for c in text.chars() {
        if c == SIGMA {
            sigma = true;
            folded.push(c);
        } else {
            folded.extend(c.to_lowercase());
        }
    }
    if !sigma {
        return folded;
    }
    Zeroizing::new(folded.to_lowercase())
}

/// The capital sigma: the one character whose lower case depends on the
/// characters around it.
const SIGMA: char = 'Σ';

/// The length in bytes of `c` in lower case. `Σ` is as long as either of its
/// lower-case forms.
fn folded_len(c: char) -> usize {
    c.to_lowercase().map(char::len_utf8).sum()
}

/// Every word of `text` at least [`SHORTEST_WORD`] characters long and
/// shorter than `length`, whole, in order (see [`Tokens::short_words`]).
fn short_words(text: &str, length: usize) -> Vec<String> {
    words(text)
        .filter(|word| (SHORTEST_WORD..length).contains(&word.chars().count()))
        .map(str::to_string)
        .collect()
}

/// The words of `text`: the runs between [`STANDARD_SEPARATORS`], empty runs
/// dropped. The standard tokenizer's tokens and the short-word filter's
/// words are both these, so a short word is exactly a standard token.
fn words(text: &str) -> impl Iterator<Item = &str> {
    text.split(STANDARD_SEPARATORS)
        .filter(|word| !word.is_empty())
}

/// The tokens `tokenizer` cuts from `text`, already case folded.
fn tokenizer_tokens(text: &str, tokenizer: Tokenizer) -> Vec<String> {
    match tokenizer {
        Tokenizer::Standard => words(text).map(str::to_string).collect(),
        Tokenizer::Ngram { length } => {
            // `collect` would size the buffer from `Chars::size_hint`, about
            // a quarter of the text, and grow it, leaving plaintext in each
            // buffer it frees.
            let mut chars: Zeroizing<Vec<char>> =
                Zeroizing::new(Vec::with_capacity(text.chars().count()));
            chars.extend(text.chars());
            // As in the v1 indexer's `process_ngram`: shorter than one gram
            // means no tokens (never a partial or whole-text token, which
            // could not match any stored gram).
            if length == 0 || chars.len() < length {
                Vec::new()
            } else {
                chars.windows(length).map(gram).collect()
            }
        }
    }
}

/// One n-gram as a `String` allocated at its final size, so building it
/// leaves no reallocated copy behind.
fn gram(chars: &[char]) -> String {
    let mut gram = String::with_capacity(chars.iter().map(|c| c.len_utf8()).sum());
    gram.extend(chars);
    gram
}

#[cfg(test)]
mod tests;
