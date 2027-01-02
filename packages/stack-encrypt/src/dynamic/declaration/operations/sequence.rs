//! A sequence, as data: [`DynamicSequence`].
//!
//! Each fold here checks the values of the call once. Then it runs the fold
//! of the static [`Each`].

use recipher_aead::output::HNil;
use recipher_aead::{Node, Plaintext};
use serde::Deserialize;
use vitaminc_protected::OpaqueDebug;

use crate::cipher::CipherRef;
use crate::context::OuterContext;
use crate::decrypt::DecryptFold as _;
use crate::dynamic::declaration::child_sink::{DynamicSequenceSink, StagedSequence};
use crate::dynamic::declaration::{Call, DynamicDeclaration};
use crate::dynamic::serde::StrictMap;
use crate::dynamic::DynamicOutput;
use crate::encrypt::{
    DecryptOutputFold as _, Each, EnclosingContext, EncryptFold as _, EncryptOutputFold as _,
};
use crate::kms::MaybeSend;
use crate::{Error, KeysetCipher, Pending, StackCipherText};

/// Many values in one call, as data. One declaration encrypts every element.
///
/// ```json
/// { "sequence": { "each": { "ciphertext": { "path": ["users", "tags"] } } } }
/// ```
///
/// | Key | Needed | What it is |
/// |---|---|---|
/// | `each` | Yes | The declaration of each element: a [`DynamicDeclaration`] |
///
/// It is the data of [`sequence().each(..)`](crate::encrypt::sequence()), and
/// runs the code of it. The declaration of an element can be a sequence or a
/// record too.
///
/// Each element is encrypted alone, as a single value. Nothing ties an
/// element to its position, or to the other elements. Anyone who can write
/// the encrypted values can reorder them, remove one, or repeat one, and
/// decryption reports no error. See
/// [`sequence()`](crate::encrypt::sequence()).
///
/// # The values of a call
///
/// `with_given` on the call gives the partition and the bind once, for every
/// element: see [`DynamicGivenValues`](crate::dynamic::DynamicGivenValues). The values
/// must fit the data when the sequence is empty too. A typed decrypt call that
/// needs an `expect` needs it for an empty sequence too. An `expect` that the
/// data does not take is refused for an empty sequence too.
///
/// # Examples
///
/// ```
/// use stack_encrypt::decrypt::DecryptionDeclaration as _;
/// use stack_encrypt::dynamic::DynamicDeclaration;
/// use stack_encrypt::encrypt::EncryptionDeclaration as _;
/// use stack_encrypt::StackCipher;
///
/// # tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap().block_on(async {
/// // `with_detected_credentials` reads the credentials from the environment,
/// // or from the profile that `npx stash auth login` writes.
/// # #[cfg(feature = "http")]
/// # async fn with_zerokms() -> Result<(), stack_encrypt::Error> {
/// let cipher = StackCipher::with_detected_credentials().await?;
/// # drop(cipher); Ok(()) }
/// # let cipher = StackCipher::builder().kms(stack_encrypt::kms::FakeDataKeySource::new()).init().await?;
/// let tags: DynamicDeclaration = serde_json::from_str(
///     r#"{ "sequence": { "each": { "ciphertext": { "path": ["users", "tags"] } } } }"#,
/// )
/// .expect("the data is a declaration");
///
/// let encrypted = tags
///     .clone()
///     .encrypt(vec!["admin", "staff"], &cipher.default_keyset())
///     .await?;
/// let opened: Vec<String> = tags.decrypt(encrypted, &cipher).await?;
///
/// assert_eq!(opened, ["admin", "staff"]);
/// # Ok::<(), stack_encrypt::Error>(())
/// # }).unwrap();
/// ```
#[derive(Clone, PartialEq, Eq, OpaqueDebug, Deserialize)]
#[cfg_attr(feature = "test-support", derive(serde::Serialize))]
#[serde(from = "StrictMap<SequenceData>")]
pub struct DynamicSequence {
    #[non_sensitive]
    each: Box<DynamicDeclaration>,
}

/// The data of a [`DynamicSequence`], as it is read.
#[derive(Deserialize)]
#[serde(deny_unknown_fields, expecting = "a map with the key `each`")]
struct SequenceData {
    each: DynamicDeclaration,
}

impl From<StrictMap<SequenceData>> for DynamicSequence {
    fn from(StrictMap(data): StrictMap<SequenceData>) -> Self {
        Self::of(data.each)
    }
}

impl DynamicSequence {
    /// The data of a sequence whose elements are declared by `each`.
    pub(crate) fn of(each: DynamicDeclaration) -> Self {
        Self {
            each: Box::new(each),
        }
    }

    /// The sink of the static sequence.
    pub(in crate::dynamic::declaration) fn sink(&self) -> DynamicSequenceSink<'_> {
        DynamicSequenceSink::over(&self.each)
    }

    /// The static sequence, when the values in `outer` fit the data.
    ///
    /// The fold of each element checks the values too, and an empty sequence
    /// has no element. So this check runs once for the sequence.
    ///
    /// # Errors
    ///
    /// The errors of [`check_call`](Self::check_call).
    fn checked(self, outer: &OuterContext, call: Call) -> Result<Each<DynamicDeclaration>, Error> {
        self.check_call(outer, call)?;
        Ok(Each(*self.each))
    }

    /// Checks the values of a call against the declaration of an element.
    ///
    /// # Errors
    ///
    /// The errors of [`DynamicDeclaration::check_call`].
    pub(in crate::dynamic::declaration) fn check_call(
        &self,
        outer: &OuterContext,
        call: Call,
    ) -> Result<(), Error> {
        self.each.check_call(outer, call)
    }

    /// The declaration of each element.
    pub(in crate::dynamic::declaration) fn each(&self) -> &DynamicDeclaration {
        &self.each
    }

    /// Seals every element, as the static sequence does.
    pub(in crate::dynamic::declaration) fn fold_encrypt<'a, K>(
        self,
        StagedSequence(staged): StagedSequence,
        cipher: &'a KeysetCipher<'_, K>,
        outer: OuterContext,
    ) -> Pending<'a, StackCipherText, K>
    where
        K: 'static,
    {
        match self.checked(&outer, Call::Tree) {
            Ok(each) => each.fold_encrypt(staged, cipher, outer),
            Err(refused) => Pending::failed(cipher, refused),
        }
    }

    /// Opens every element, as the static sequence does.
    pub(in crate::dynamic::declaration) fn fold_decrypt<'a, K>(
        self,
        encrypted: StackCipherText,
        cipher: CipherRef<'a, K>,
        outer: OuterContext,
    ) -> Pending<'a, Node<Plaintext>, K>
    where
        K: 'a,
    {
        match self.checked(&outer, Call::Tree) {
            Ok(each) => each.fold_decrypt(encrypted, cipher, outer),
            Err(refused) => Pending::failed(cipher, refused),
        }
    }

    /// The typed output of every element, as the static sequence makes it.
    pub(in crate::dynamic::declaration) fn fold_encrypt_output<'a, K>(
        self,
        StagedSequence(staged): StagedSequence,
        cipher: &'a KeysetCipher<'_, K>,
        enclosing: EnclosingContext<HNil, HNil, ((), ())>,
    ) -> Pending<'a, Vec<DynamicOutput>, K>
    where
        K: 'static,
        DynamicOutput: MaybeSend + 'a,
    {
        match self.checked(&enclosing.context, Call::TypedEncryption) {
            Ok(each) => each.fold_encrypt_output(staged, cipher, enclosing),
            Err(refused) => Pending::failed(cipher, refused),
        }
    }

    /// Opens the typed output of every element, as the static sequence does.
    pub(in crate::dynamic::declaration) fn fold_decrypt_output<'a, K>(
        self,
        stored: Vec<DynamicOutput>,
        cipher: CipherRef<'a, K>,
        outer: OuterContext,
    ) -> Pending<'a, Node<Plaintext>, K>
    where
        K: 'a,
    {
        match self.checked(&outer, Call::TypedDecryption) {
            Ok(each) => each.fold_decrypt_output(stored, cipher, outer),
            Err(refused) => Pending::failed(cipher, refused),
        }
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;
    use crate::context::TenantId;
    use crate::decrypt::DecryptionDeclaration as _;
    use crate::dynamic::{DynamicGivenValues, GivenError};
    use crate::encrypt::EncryptionDeclaration as _;
    use crate::error::refusal::Reason;
    use crate::tests::cipher;
    use crate::CipherText;

    fn read(data: serde_json::Value) -> DynamicDeclaration {
        serde_json::from_value(data).expect("the data is a declaration")
    }

    /// A sequence of a ciphertext whose tenant the caller gives.
    fn of_a_given_tenant() -> DynamicDeclaration {
        read(json!({ "sequence": { "each": { "ciphertext": {
            "path": ["tags"],
            "partition": { "given": "tenant_id" },
            "plaintext": { "kind": "string" },
        } } } }))
    }

    /// A sequence of a ciphertext whose labelled tenant the caller gives.
    fn of_a_given_label() -> DynamicDeclaration {
        read(json!({ "sequence": { "each": { "ciphertext": {
            "path": ["tags"],
            "partition": { "label": { "given": "tenant_id" } },
            "plaintext": { "kind": "string" },
        } } } }))
    }

    fn tenant_42() -> DynamicGivenValues {
        serde_json::from_value(json!({ "partition": { "tenant_id": 42 } }))
            .expect("the data has the values of a call")
    }

    /// The refusal of the values of the call, if it is one.
    fn why<T>(result: Result<T, Error>) -> Option<GivenError> {
        match result {
            Err(Error::Other(inside)) => inside.downcast_ref().cloned(),
            _ => None,
        }
    }

    /// The reason of the refusal of the input, if it is one.
    fn reason<T>(result: Result<T, Error>) -> Option<Reason> {
        match result {
            Err(Error::Input(refusal)) => refusal.reason(),
            _ => None,
        }
    }

    mod given_an_empty_sequence {
        use super::*;

        const MISSING: Option<GivenError> = Some(GivenError::NoValue("tenant_id"));

        #[tokio::test]
        async fn refuses_each_call_that_lacks_a_value() {
            let cipher = cipher().await;
            let keyset = cipher.default_keyset();
            let none = Vec::<String>::new;

            let encrypted = of_a_given_tenant().encrypt(none(), &keyset).await;
            let typed = of_a_given_tenant().encrypt(none(), &keyset).typed().await;
            let opened: Result<Vec<String>, _> = of_a_given_tenant()
                .decrypt(CipherText::Sequence(Vec::new()), &cipher)
                .await;
            let typed_opened: Result<Vec<String>, _> = of_a_given_tenant()
                .decrypt_typed(DynamicOutput::Sequence(Vec::new()), &cipher)
                .await;

            assert_eq!(why(encrypted), MISSING, "`encrypt` should be refused");
            assert_eq!(why(typed), MISSING, "`typed` should be refused");
            assert_eq!(why(opened), MISSING, "`decrypt` should be refused");
            assert_eq!(
                why(typed_opened),
                MISSING,
                "`decrypt_typed` should be refused"
            );
        }

        #[tokio::test]
        async fn refuses_a_typed_decrypt_call_that_does_not_expect_a_given_label() {
            let cipher = cipher().await;
            let none = || DynamicOutput::Sequence(Vec::new());

            let refused: Result<Vec<String>, _> =
                of_a_given_label().decrypt_typed(none(), &cipher).await;
            let opened: Result<Vec<String>, _> = of_a_given_label()
                .decrypt_typed(none(), &cipher)
                .expect(TenantId(42u64))
                .await;

            assert_eq!(why(refused), MISSING, "the label should be expected");
            assert_eq!(opened.ok(), Some(Vec::new()), "the sequence should open");
        }

        #[tokio::test]
        async fn refuses_a_value_that_no_component_takes() {
            let cipher = cipher().await;
            let extra = Some(GivenError::ExtraValue("tenant_id"));

            for each in [
                json!({ "ciphertext": { "path": ["tags"] } }),
                json!("passthrough"),
            ] {
                let refused = read(json!({ "sequence": { "each": each } }))
                    .encrypt(Vec::<String>::new(), &cipher.default_keyset())
                    .with_given(tenant_42())
                    .await;

                assert_eq!(why(refused), extra, "{each} takes no tenant");
            }
        }

        #[tokio::test]
        async fn refuses_a_typed_call_of_data_that_states_no_plaintext() {
            let cipher = cipher().await;
            let tags =
                || read(json!({ "sequence": { "each": { "ciphertext": { "path": ["tags"] } } } }));

            let encrypted = tags()
                .encrypt(Vec::<String>::new(), &cipher.default_keyset())
                .typed()
                .await;
            let opened: Result<Vec<String>, _> = tags()
                .decrypt_typed(DynamicOutput::Sequence(Vec::new()), &cipher)
                .await;

            assert_eq!(
                [reason(encrypted), reason(opened)],
                [Some(Reason::NoPlaintext), Some(Reason::NoPlaintext)],
                "data with no typed output should be refused with no element"
            );
        }

        #[tokio::test]
        async fn encrypts_and_decrypts_when_the_values_fit() {
            let cipher = cipher().await;

            let encrypted = of_a_given_tenant()
                .encrypt(Vec::<String>::new(), &cipher.default_keyset())
                .with_given(tenant_42())
                .await
                .expect("the values fit the data");
            let opened: Result<Vec<String>, _> = of_a_given_tenant()
                .decrypt(encrypted, &cipher)
                .with_given(tenant_42())
                .await;

            assert_eq!(opened.ok(), Some(Vec::new()), "the sequence should open");
        }
    }

    mod given_an_empty_sequence_in_a_sequence {
        use super::*;

        #[tokio::test]
        async fn refuses_a_call_that_lacks_a_value() {
            let cipher = cipher().await;
            let rows = DynamicDeclaration::Sequence(DynamicSequence::of(of_a_given_tenant()));

            for value in [Vec::new(), vec![Vec::<String>::new()]] {
                let refused = rows.clone().encrypt(value, &cipher.default_keyset()).await;

                assert_eq!(
                    why(refused),
                    Some(GivenError::NoValue("tenant_id")),
                    "a value should be missing at each depth"
                );
            }
        }
    }

    mod given_an_encrypted_value_that_is_not_a_sequence {
        use super::*;

        #[tokio::test]
        async fn refuses_it_as_not_an_array() {
            let cipher = cipher().await;
            let tags = || read(json!({ "sequence": { "each": "passthrough" } }));

            let opened: Result<Vec<String>, _> =
                tags().decrypt(CipherText::Map(Vec::new()), &cipher).await;
            let typed: Result<Vec<String>, _> = tags()
                .decrypt_typed(DynamicOutput::Map(Vec::new()), &cipher)
                .await;

            assert_eq!(
                [reason(opened), reason(typed)],
                [Some(Reason::NotAnArray), Some(Reason::NotAnArray)],
                "a map should not open as a sequence"
            );
        }
    }
}
