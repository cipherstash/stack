//! A query of the match index: the text that it takes, how it prepares
//! the query, and the verifier of the rows that it finds.

use zeroize::Zeroizing;

use super::encrypt::{MatchStaged, MatchText};
use super::{
    FixedMatchIndex, MatchConfig, MatchIndex, MatchIndexUnder, MatchOptions, MatchVerifier,
    TokenizedText,
};
use crate::__private::PrivateTrait;
use crate::encrypt::operations::{PreparesQuery, QueryOf, QueryStaged, TakesQuery};
use crate::encrypt::traits::StageError;
use crate::encrypt::{outputs, EncryptCall, EncryptFold};
use crate::error::refusal;
use crate::op::Matches;
use crate::target::IndexSpec;
use crate::{Error, Pending, StackCipherText};

impl<TOKENIZER, FILTER, BLOOM, EXPECTED, V> PrivateTrait<QueryOf<V>>
    for MatchIndex<TOKENIZER, FILTER, BLOOM, EXPECTED>
where
    V: MatchText,
{
}

/// A query of the match index takes text ([`MatchText`]). The query stores
/// the text as a `String`. The index answers the query itself.
///
/// The ciphertext of the match index states `String` or `Option<String>`,
/// or states no plaintext. So `PLAINTEXT` adds nothing to check.
impl<TOKENIZER, FILTER, BLOOM, EXPECTED, V, PLAINTEXT> TakesQuery<V, PLAINTEXT>
    for MatchIndex<TOKENIZER, FILTER, BLOOM, EXPECTED>
where
    V: MatchText,
{
    type Value = String;
    type Via = Self;

    fn via(&self) -> &Self {
        self
    }

    fn into_value(value: V) -> String {
        value.into_text()
    }
}

/// A query of the match index tokenizes its text under the options of the
/// index, as a query ([`TokenizedText::for_query`]). The rules of that
/// step are the rules of every match query. So the query refuses what the
/// field query of a match index refuses, with the same error, before any
/// key is requested. The text is wiped: the tokens are all that the query
/// needs. The query sends the filter of the tokens.
impl<TOKENIZER, FILTER, BLOOM, EXPECTED> PreparesQuery<Matches, String>
    for MatchIndex<TOKENIZER, FILTER, BLOOM, EXPECTED>
{
    fn prepare_query(&self, text: String) -> Result<QueryStaged<MatchStaged>, StageError> {
        let text = Zeroizing::new(text);
        Ok(match TokenizedText::for_query(&text, &self.options()) {
            Ok(tokens) => QueryStaged::Staged(MatchStaged::query(tokens, self.expected_tokens())),
            Err(refused) => QueryStaged::Refused(refused.into()),
        })
    }
}

impl<C, V: MatchText> PrivateTrait<QueryOf<V>> for MatchIndexUnder<C> {}

/// A query of its `MatchIndex`, with the options and the prior of
/// `C`.
impl<C, V, PLAINTEXT> TakesQuery<V, PLAINTEXT> for MatchIndexUnder<C>
where
    C: MatchConfig,
    V: MatchText,
{
    type Value = String;
    type Via = FixedMatchIndex;

    fn via(&self) -> &FixedMatchIndex {
        &self.index
    }

    fn into_value(value: V) -> String {
        value.into_text()
    }
}

/// As for `matching()`.
impl<C> PreparesQuery<Matches, String> for MatchIndexUnder<C>
where
    C: MatchConfig,
{
    fn prepare_query(&self, text: String) -> Result<QueryStaged<MatchStaged>, StageError> {
        self.index.prepare_query(text)
    }
}

/// `verifier`, with the size of the filter that the query sent.
///
/// `target_limit` needs the number of positions in the filter that the
/// query sent. Only `sent` has them, so the filter is read back from it.
///
/// # Errors
///
/// An internal error when `verifier` is `None`, or `sent` has no match
/// terms. A query of the match index has both, so that is a bug in this
/// crate.
fn result_verifier(
    sent: &StackCipherText,
    verifier: Option<MatchVerifier>,
) -> Result<MatchVerifier, Error> {
    let key = IndexSpec::Match(MatchOptions::default()).output_key();
    let positions = outputs::term_bytes(sent, key)
        .filter(|bytes| bytes.len().is_multiple_of(2))
        .map(|bytes| bytes.len() / 2);
    match (positions, verifier) {
        (Some(positions), Some(verifier)) => Ok(verifier.with_sent_positions(positions)),
        _ => Err(refusal::Error::Internal.into()),
    }
}

impl<'a, D, K> EncryptCall<'a, D, K, (), ()>
where
    D: EncryptFold<StagedPlaintext = QueryStaged<MatchStaged>>,
    K: 'static,
{
    /// This query of the match index, with a [`MatchVerifier`] that
    /// checks each row that the query finds.
    ///
    /// The method is optional. Without it, the call gives what the query
    /// sends, and nothing else. The stored filter is a Bloom filter, so the
    /// database can return a row that does not contain the text of the
    /// query. Use this method when each row must match exactly: decrypt
    /// each row, and keep the rows that
    /// [`verify`](MatchVerifier::verify) accepts.
    ///
    /// The first value is what the query sends, the same as without this
    /// method. The verifier has the tokens of the query. It sends nothing,
    /// and has no method that gives the tokens back. It wipes them when it
    /// is dropped.
    ///
    /// ```
    /// use stack_encrypt::decrypt::DecryptionDeclaration as _;
    /// use stack_encrypt::encrypt::{
    ///     ciphertext, downcase, matching, Declaration as _, EncryptionDeclaration as _,
    /// };
    /// use stack_encrypt::{op, segment, StackCipher};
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
    ///     .index(matching().with_filter(downcase()))
    ///     .path(segment!("users"))
    ///     .path(segment!("name"));
    ///
    /// // The index is `Clone` and not `Copy`. So each call but the last
    /// // clones the declaration.
    /// let stored = name.clone().encrypt("Ada Lovelace", &keyset).await?;
    /// let (sent, verifier) = name
    ///     .clone()
    ///     .query::<op::Matches>()
    ///     .encrypt("lovelace", &keyset)
    ///     .with_result_verifier()
    ///     .await?;
    ///
    /// // The database returns the rows whose stored filter has every
    /// // position of `sent`. Each row is then decrypted and verified.
    /// let opened: String = name.decrypt(stored, &cipher).await?;
    /// assert!(verifier.verify(&opened));
    /// # let _ = sent;
    /// # Ok::<(), stack_encrypt::Error>(())
    /// # }).unwrap();
    /// ```
    pub fn with_result_verifier(self) -> Pending<'a, (StackCipherText, MatchVerifier), K> {
        let verifier = self
            .staged
            .as_ref()
            .ok()
            .and_then(QueryStaged::staged)
            .and_then(MatchStaged::verifier);
        self.pending().try_map(move |sent| {
            let verifier = result_verifier(&sent, verifier)?;
            Ok((sent, verifier))
        })
    }
}
