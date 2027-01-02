//! A value in the clear, as data: [`DynamicPassthrough`].

use recipher_aead::decrypt::Either;
use recipher_aead::frame::OwnedFrameSink;
use recipher_aead::{Node, OwnedFrame, Plaintext};
use serde::Deserialize;
use vitaminc_protected::OpaqueDebug;

use crate::cipher::CipherRef;
use crate::context::OuterContext;
use crate::decrypt::DecryptFold;
use crate::dynamic::declaration::context::given::with_no_component;
use crate::dynamic::declaration::stated_plaintext::DynamicPlaintext;
use crate::dynamic::serde::StrictMap;
use crate::encrypt::operations::{stated_plaintext_of, PassthroughSink};
use crate::encrypt::{outputs, passthrough, EncryptFold, StatedPlaintext, WalkError};
use crate::error::refusal::{self, Reason};
use crate::{KeysetCipher, Pending, StackCipherText};

/// A value that is kept in the clear, as data. It can state its plaintext.
///
/// | The data | In a static declaration |
/// |---|---|
/// | `"passthrough"` | `passthrough()` |
/// | `{ "passthrough": { "plaintext": { "kind": "uint64" } } }` | `passthrough().of::<u64>()` |
/// | `{ "passthrough": { "plaintext": { "kind": "uint64", "nullable": true } } }` | `passthrough().of::<Option<u64>>()` |
///
/// The plaintext has the form that a
/// [`DynamicCiphertext`](crate::dynamic::DynamicCiphertext) has: a kind by its name,
/// with `"nullable": true` when it can be null.
///
/// The value is **not encrypted and not authenticated**, with a plaintext
/// and without one. Anyone who can write the encrypted value can change it.
/// See [`passthrough()`](crate::encrypt::passthrough()).
///
/// # What a stated plaintext checks
///
/// Without a plaintext, a passthrough takes a value of any shape.
///
/// With one, it takes what
/// [`of::<T>()`](crate::encrypt::Passthrough::of) takes. At encryption it
/// refuses, before any key request:
///
/// - a value of another kind, with the reason `field_type`;
/// - a null, with the same reason, when the plaintext is never null;
/// - a sequence or a map, with the reason `not_a_scalar`.
///
/// At decryption, a value of another kind is refused with
/// [`Error::OpenedType`](crate::Error::OpenedType). The check says what kind
/// the value has. It does not say that nobody changed the value.
///
/// # Make one
///
/// Read a [`DynamicDeclaration`](crate::dynamic::DynamicDeclaration) from data:
///
/// ```
/// use stack_encrypt::dynamic::DynamicDeclaration;
///
/// let read: DynamicDeclaration = serde_json::from_str(
///     r#"{ "passthrough": { "plaintext": { "kind": "uint64" } } }"#,
/// )?;
///
/// assert!(matches!(read, DynamicDeclaration::Passthrough(_)));
/// # Ok::<(), serde_json::Error>(())
/// ```
#[derive(Clone, PartialEq, Eq, OpaqueDebug)]
pub struct DynamicPassthrough {
    #[non_sensitive]
    plaintext: Option<DynamicPlaintext>,
}

/// The data of a passthrough that states its plaintext. A passthrough that
/// states none is the text `"passthrough"`, and has no map.
#[derive(Deserialize)]
#[cfg_attr(feature = "test-support", derive(serde::Serialize))]
#[serde(
    deny_unknown_fields,
    expecting = "the text `\"passthrough\"` alone, or a map with the key `plaintext`"
)]
pub(in crate::dynamic::declaration) struct PassthroughData {
    plaintext: DynamicPlaintext,
}

impl From<StrictMap<PassthroughData>> for DynamicPassthrough {
    fn from(StrictMap(data): StrictMap<PassthroughData>) -> Self {
        Self {
            plaintext: Some(data.plaintext),
        }
    }
}

/// What the writer of a static declaration calls.
#[cfg(feature = "test-support")]
impl DynamicPassthrough {
    /// The map of this passthrough. `None` when it states no plaintext: it
    /// is then written as the text `"passthrough"`.
    pub(in crate::dynamic::declaration) fn data(&self) -> Option<PassthroughData> {
        self.plaintext
            .map(|plaintext| PassthroughData { plaintext })
    }
}

impl DynamicPassthrough {
    /// The data of a passthrough of `plaintext`.
    pub(crate) fn of(plaintext: StatedPlaintext) -> Self {
        Self {
            plaintext: DynamicPlaintext::of(plaintext),
        }
    }

    /// The plaintext that this data states. `None` when it states none.
    pub(in crate::dynamic::declaration) fn stated_plaintext(&self) -> Option<StatedPlaintext> {
        self.plaintext.map(DynamicPlaintext::stated)
    }

    /// Checks that a record with this field has a typed output. A static
    /// record has one only when its passthrough states a plaintext.
    ///
    /// # Errors
    ///
    /// `no_plaintext` when this data states no plaintext.
    pub(in crate::dynamic::declaration) fn has_a_typed_output_in_a_record(
        &self,
    ) -> Result<(), refusal::Error> {
        self.plaintext
            .map(drop)
            .ok_or_else(|| refusal::Error::bad_plan(Reason::NoPlaintext))
    }

    /// The sink of the static passthrough: of any value, or of the stated
    /// plaintext. Each returns the frame of the value.
    pub(in crate::dynamic::declaration) fn sink(
        &self,
    ) -> Either<OwnedFrameSink<WalkError>, PassthroughSink<OwnedFrame>> {
        match self.plaintext {
            None => Either::Left(EncryptFold::sink(&passthrough())),
            Some(plaintext) => Either::Right(PassthroughSink::new(plaintext.stated())),
        }
    }

    /// Keeps the frame that the sink returned, as a static passthrough does.
    pub(in crate::dynamic::declaration) fn fold_encrypt<'a, K>(
        self,
        (Either::Left(staged) | Either::Right(staged)): Either<OwnedFrame, OwnedFrame>,
        cipher: &'a KeysetCipher<'_, K>,
        outer: OuterContext,
    ) -> Pending<'a, StackCipherText, K>
    where
        K: 'static,
    {
        match with_no_component(outer) {
            Ok(outer) => passthrough().fold_encrypt(staged, cipher, outer),
            Err(refused) => Pending::failed(cipher, refused.into()),
        }
    }

    /// Reads the value back, as a static passthrough does. When the data
    /// states a plaintext, the value must be one that the sink of it takes.
    /// For a static declaration, the type that the caller decrypts into
    /// makes that check.
    pub(in crate::dynamic::declaration) fn fold_decrypt<'a, K>(
        self,
        encrypted: StackCipherText,
        cipher: CipherRef<'a, K>,
        outer: OuterContext,
    ) -> Pending<'a, Node<Plaintext>, K>
    where
        K: 'a,
    {
        match (with_no_component(outer), self.plaintext) {
            (Err(refused), _) => Pending::failed(cipher, refused.into()),
            (Ok(outer), None) => passthrough().fold_decrypt(encrypted, cipher, outer),
            (Ok(_), Some(plaintext)) => Pending::ready(
                cipher,
                outputs::into_passthrough(encrypted)
                    .and_then(|frame| stated_plaintext_of(&frame, plaintext.stated())),
            ),
        }
    }
}

#[cfg(test)]
mod tests {
    use recipher_aead::plaintext::{FixedType, Width};
    use serde_json::json;

    use super::*;
    use crate::decrypt::DecryptionDeclaration as _;
    use crate::dynamic::{DynamicDeclaration, DynamicOutput};
    use crate::encrypt::EncryptionDeclaration as _;
    use crate::kms::FakeDataKeySource;
    use crate::tests::cipher;
    use crate::{Encrypt, Error, StackCipher};

    /// The data of a passthrough of a `uint64`, and whether it can be null.
    fn of_a_u64(nullable: bool) -> DynamicDeclaration {
        serde_json::from_value(json!({ "passthrough": {
            "plaintext": { "kind": "uint64", "nullable": nullable },
        } }))
        .expect("the data is a declaration")
    }

    /// The data of a passthrough that states no plaintext.
    fn unstated() -> DynamicDeclaration {
        serde_json::from_value(json!("passthrough")).expect("the data is a declaration")
    }

    fn reason<T>(result: &Result<T, Error>) -> Option<Reason> {
        match result {
            Err(Error::Input(refusal)) => refusal.reason(),
            _ => None,
        }
    }

    /// `value` kept in the clear by `data`, on the tree route and on the
    /// typed route.
    async fn kept(
        data: DynamicDeclaration,
        value: impl Encrypt + Clone,
        cipher: &StackCipher<FakeDataKeySource>,
    ) -> (Result<StackCipherText, Error>, Result<DynamicOutput, Error>) {
        let keyset = cipher.default_keyset();
        let tree = data.clone().encrypt(value.clone(), &keyset).await;
        let typed = data.encrypt(value, &keyset).typed().await;
        (tree, typed)
    }

    mod given_a_record_with_the_field {
        use super::*;

        #[test]
        fn has_a_typed_output_when_it_states_a_plaintext() {
            let reason_of = |data: DynamicDeclaration| {
                let refused = data.has_a_typed_output_in_a_record().err()?;
                refused.reason()
            };

            assert_eq!(reason_of(of_a_u64(true)), None, "a stated plaintext");
            assert_eq!(
                reason_of(unstated()),
                Some(Reason::NoPlaintext),
                "a static record with no stated plaintext has no typed output"
            );
        }
    }

    mod given_a_record_that_reads_the_field {
        use super::*;

        #[test]
        fn says_the_plaintext_that_it_states() {
            let stated = |data| match data {
                DynamicDeclaration::Passthrough(data) => data.stated_plaintext(),
                _ => None,
            };

            assert_eq!(
                stated(of_a_u64(true)),
                Some(StatedPlaintext::of::<Option<u64>>()),
                "the kind, and whether it can be null"
            );
            assert_eq!(stated(unstated()), None, "no plaintext is stated");
        }
    }

    mod given_a_value_of_the_stated_plaintext {
        use super::*;

        #[tokio::test]
        async fn keeps_it_and_reads_it_back() {
            let cipher = cipher().await;

            let (tree, typed) = kept(of_a_u64(false), 7u64, &cipher).await;
            let tree: Result<u64, _> = of_a_u64(false)
                .decrypt(tree.expect("a `u64` should be taken"), &cipher)
                .await;
            let typed: Result<u64, _> = of_a_u64(false)
                .decrypt_typed(typed.expect("a `u64` should be taken"), &cipher)
                .await;

            assert_eq!(tree.ok(), Some(7), "the tree route should read it back");
            assert_eq!(typed.ok(), Some(7), "the typed route should read it back");
        }

        #[tokio::test]
        async fn keeps_a_null_when_the_plaintext_can_be_null() {
            let cipher = cipher().await;

            let (tree, typed) = kept(of_a_u64(true), None::<u64>, &cipher).await;
            let tree: Result<Option<u64>, _> = of_a_u64(true)
                .decrypt(tree.expect("a null should be taken"), &cipher)
                .await;
            let typed: Result<Option<u64>, _> = of_a_u64(true)
                .decrypt_typed(typed.expect("a null should be taken"), &cipher)
                .await;

            assert_eq!(tree.ok(), Some(None), "the tree route should read it back");
            assert_eq!(
                typed.ok(),
                Some(None),
                "the typed route should read it back"
            );
        }

        #[tokio::test]
        async fn reads_what_the_static_declaration_kept_and_the_reverse() {
            let cipher = cipher().await;
            let keyset = cipher.default_keyset();
            let in_rust = || passthrough().of::<Option<u64>>();

            for value in [Some(7u64), None] {
                let from_rust = in_rust()
                    .encrypt(value, &keyset)
                    .await
                    .expect("the static declaration should keep the value");
                let from_data = of_a_u64(true)
                    .encrypt(value, &keyset)
                    .await
                    .expect("the data should keep the value");

                let by_data: Result<Option<u64>, _> =
                    of_a_u64(true).decrypt(from_rust, &cipher).await;
                let by_rust: Result<Option<u64>, _> = in_rust().decrypt(from_data, &cipher).await;

                assert_eq!(by_data.ok(), Some(value), "the data should read {value:?}");
                assert_eq!(by_rust.ok(), Some(value), "Rust should read {value:?}");
            }
        }
    }

    mod given_a_value_of_another_plaintext {
        use super::*;

        /// The reasons for `value`, from the data, on the two routes.
        async fn refused(nullable: bool, value: impl Encrypt + Clone) -> [Option<Reason>; 2] {
            let cipher = cipher().await;
            let (tree, typed) = kept(of_a_u64(nullable), value, &cipher).await;
            [reason(&tree), reason(&typed)]
        }

        #[tokio::test]
        async fn refuses_to_keep_a_value_of_another_kind() {
            let of_another_kind = [Some(Reason::FieldType); 2];

            assert_eq!(refused(false, 7u32).await, of_another_kind, "a `u32`");
            assert_eq!(refused(false, "7").await, of_another_kind, "text");
            assert_eq!(
                refused(false, None::<u64>).await,
                of_another_kind,
                "a null, for a plaintext that is never null"
            );
            let null_of_an_i32 =
                OwnedFrame::typed_null(FixedType::plain(Width::I32).expect("a fixed type"));
            let frame = null_of_an_i32.frame();
            assert_eq!(
                refused(true, frame).await,
                of_another_kind,
                "a null of another type"
            );
        }

        #[tokio::test]
        async fn refuses_to_keep_a_list_as_not_a_scalar() {
            assert_eq!(
                refused(false, vec![7u64]).await,
                [Some(Reason::NotAScalar); 2],
                "a passthrough of a stated plaintext takes one scalar"
            );
        }

        #[tokio::test]
        async fn refuses_to_read_a_value_that_it_does_not_take() {
            let cipher = cipher().await;

            for value in [
                OwnedFrame::of(7u32),
                OwnedFrame::of(vec![7u64]),
                OwnedFrame::of(None::<u64>),
            ] {
                let value = value.expect("the value has a frame");
                let (tree, typed) = kept(unstated(), &value, &cipher).await;

                // An `OwnedFrame` is built from a value of every kind.
                let tree: Result<OwnedFrame, _> = of_a_u64(false)
                    .decrypt(tree.expect("it takes every value"), &cipher)
                    .await;
                let typed: Result<OwnedFrame, _> = of_a_u64(false)
                    .decrypt_typed(typed.expect("it takes every value"), &cipher)
                    .await;

                for (route, opened) in [("tree", tree), ("typed", typed)] {
                    assert!(
                        matches!(opened, Err(Error::OpenedType { expected: "uint64" })),
                        "the {route} route should refuse the value"
                    );
                }
            }
        }
    }

    mod given_bytes_that_are_not_a_frame {
        use super::*;
        use crate::PassthroughFrame;

        #[tokio::test]
        async fn refuses_them_with_and_without_a_plaintext() {
            let cipher = cipher().await;

            for data in [unstated(), of_a_u64(true)] {
                let encrypted = outputs::passthrough(PassthroughFrame(vec![0xff; 3]));

                let opened: Result<Option<u64>, _> = data.decrypt(encrypted, &cipher).await;

                assert_eq!(
                    reason(&opened),
                    Some(Reason::NotPassthrough),
                    "the bytes should be refused as not a value"
                );
            }
        }
    }
}
