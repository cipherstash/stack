//! [`MatchVerifier`]: what checks a decrypted row that a query of the
//! match index finds.

use vitaminc_protected::OpaqueDebug;

use super::{match_limit, MatchOptions, QueryTokens};
use crate::op::{Limit, Stats};

/// What checks a decrypted row that a query of a match index finds. It
/// has the tokens of the query, the options of the index, and the size of
/// the filter that the query sent.
///
/// The stored filter of a row can contain every position of a query when
/// the row does not contain the text of the query. So the database can
/// return a row that does not match. [`verify`](Self::verify) drops such
/// a row. [`target_limit`](Self::target_limit) says how many rows to fetch
/// for a number of matches.
///
/// [`with_result_verifier`](crate::encrypt::EncryptCall::with_result_verifier)
/// gives one beside what the query sends. A verifier is never sent. It
/// has no bytes to send.
///
/// Its tokens are plaintext. They never leave the process. `Debug` shows
/// none of them. They are wiped on drop.
#[derive(OpaqueDebug)]
pub struct MatchVerifier {
    tokens: QueryTokens,
    options: MatchOptions,
    /// The prior of the index, if it has one.
    expected_tokens: Option<u32>,
    /// The number of positions in the filter that the query sent.
    sent_positions: usize,
}

impl MatchVerifier {
    /// The verifier of a query whose tokens are `tokens`, tokenized under
    /// `options`. [`with_sent_positions`](Self::with_sent_positions) gives
    /// it the size of the filter that the query sent.
    pub(crate) fn new(
        tokens: QueryTokens,
        options: MatchOptions,
        expected_tokens: Option<u32>,
    ) -> Self {
        Self {
            tokens,
            options,
            expected_tokens,
            sent_positions: 0,
        }
    }

    /// This verifier, for a query that sent a filter of `count` positions.
    pub(crate) fn with_sent_positions(mut self, count: usize) -> Self {
        self.sent_positions = count;
        self
    }

    /// Whether `value`, a decrypted row, really matches the query.
    ///
    /// A row matches when every token of the query is a token of the
    /// value, under the options of the index. That is the meaning that the
    /// filter approximates. So `verify` keeps every row that the filter
    /// would keep if it had no false positives. Order and repetition do
    /// not count. A match is not a substring test.
    ///
    /// It returns `false` for every other outcome, and never fails. The
    /// field query of a match index, and a query that is data, verify by
    /// the same rule.
    pub fn verify(&self, value: &str) -> bool {
        self.tokens.verify(value, &self.options)
    }

    /// How many rows to fetch so that `want` of them verify, at the
    /// confidence that `stats` names, when the table has that many
    /// matches.
    ///
    /// The limit is `want` plus the false positives expected among the rows
    /// that `stats` describes. The fill of a stored filter comes from the
    /// histogram in `stats`, or else from the prior of the index
    /// ([`MatchIndex::with_expected_tokens`](super::MatchIndex::with_expected_tokens)).
    /// With neither, the limit is [`Limit::Unbounded`].
    ///
    /// The limit is a probability, not a promise, as for
    /// [`Probabilistic::target_limit`](crate::op::Probabilistic::target_limit).
    pub fn target_limit(&self, want: u64, stats: &Stats) -> Limit {
        match_limit(
            self.sent_positions,
            &self.options,
            self.expected_tokens,
            want,
            stats,
        )
    }
}
