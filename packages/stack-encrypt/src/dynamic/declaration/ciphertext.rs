//! A ciphertext and its context, as data: [`DynamicCiphertext`].

use recipher_aead::{Decrypt, Encrypt, Node, Plaintext};
use serde::{Deserialize, Serialize};
use vitaminc_protected::OpaqueDebug;
use zeroize::Zeroize;

use super::maybe_labelled::MaybeLabelled;
use super::path::Paths;
use super::plaintext::DynamicPlaintext;
use super::{DynamicDeclaration, DynamicValue, NotDynamic};

use crate::__private::PrivateTrait;
use crate::cipher::CipherRef;
use crate::context::bind::unique_id_value;
use crate::context::partition::tenant_id_value;
use crate::context::{Label, Labelled, OuterContext, TenantId, UniqueId};
use crate::decrypt::{DecryptFold, DecryptionDeclaration, Decrypts, WalkOpened};
use crate::dynamic::DynamicLabel;
use crate::encrypt::operations::CiphertextSink;
use crate::encrypt::traits::{stage_any_shape, StageError};
use crate::encrypt::{
    ciphertext, Bind, Ciphertext, Declaration, ElementDeclaration, EncryptFold,
    EncryptionDeclaration, Encrypts, Partition, Path, PathLabelling, StatedPlaintext, Unstated,
};
use crate::error::refusal::{self, Reason};
use crate::{ContextPiece, Error, KeysetCipher, Pending, StackCipherText};

/// A ciphertext and its context, as data.
///
/// ```json
/// {
///   "path": ["users", "email"],
///   "partition": { "tenant_id": 42 },
///   "bind": { "unique_id": 9 },
///   "plaintext": { "kind": "string" }
/// }
/// ```
///
/// | Key | Needed | What it is |
/// |---|---|---|
/// | `path` | Yes | One or more segments. A segment is text that is not empty, with no control character, and with no whitespace at its start or end |
/// | `partition` | No | A [`TenantId`], under its name `tenant_id` |
/// | `bind` | No | A [`UniqueId`], under its name `unique_id` |
/// | `plaintext` | No | The kind of the plaintext, and whether it can be null, as [`of`](crate::encrypt::Ciphertext::of) states it. A typed output needs it |
///
/// # The plaintext
///
/// The plaintext is a kind by its name, such as `uint32`, with
/// `"nullable": true` when it can be null:
/// `{ "kind": "uint32", "nullable": true }` is `of::<Option<u32>>()`. A
/// kind that no Rust type has is refused when the data is read: `uint8`,
/// `array`, `object`, and `json`.
///
/// A ciphertext that states its plaintext checks each value as
/// `of::<T>()` does, before any key request:
///
/// - a value of another kind is refused with the reason `field_type`;
/// - a null is refused with the same reason when the plaintext is never
///   null;
/// - the null of a host, the scalar `(None, Physical::Null)`, is sealed as
///   the null of the stated kind. For a fixed-width kind that is a typed
///   null, as long as a value.
///
/// Without a plaintext, the ciphertext takes a scalar of any kind, or a
/// null, as `ciphertext()` does. It has no typed output.
///
/// The partition and the bind are the types that a static declaration
/// takes. The value of each is a [`DynamicValue`]: text, bytes, an integer
/// of 8, 16, 32, 64, or 128 bits, or a list of those. A frame keeps the
/// width of an integer. JSON reads a number as a `u64`, or as an `i64` when
/// it is negative.
///
/// Each of the three can be a [label](crate::context::label()). A label
/// is the same data under the key `label`:
///
/// ```json
/// {
///   "path": { "label": ["users", "email"] },
///   "partition": { "label": { "tenant_id": 42 } },
///   "bind": { "label": { "unique_id": 9 } }
/// }
/// ```
///
/// | The data | In a static declaration |
/// |---|---|
/// | `{ "label": ["users", "email"] }` | `.path(label(segment!("users"))).path(label(segment!("email")))` |
/// | `{ "label": { "tenant_id": 42 } }` | `.partition(label(TenantId(42u64)))` |
/// | `{ "label": { "unique_id": 9 } }` | `.bind(label(UniqueId(9u64)))` |
///
/// A label in the data has its value, as every component of the data has
/// today. So at decryption the label of the encrypted value must be that
/// value.
#[derive(Clone, PartialEq, Eq, OpaqueDebug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DynamicCiphertext {
    #[non_sensitive]
    path: MaybeLabelled<Paths>,
    #[non_sensitive]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    partition: Option<MaybeLabelled<TenantId<DynamicValue>>>,
    #[non_sensitive]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    bind: Option<MaybeLabelled<UniqueId<DynamicValue>>>,
    #[non_sensitive]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    plaintext: Option<DynamicPlaintext>,
}

impl DynamicCiphertext {
    /// The data for a ciphertext of `plaintext` under the context in
    /// `outer`.
    ///
    /// `outer` has what the adapters of a declaration added. A path is
    /// text. A partition or a bind is read by the file of its kind. Each
    /// of them is a label when `outer` has a label under its key.
    pub(crate) fn from_outer(
        outer: &OuterContext,
        plaintext: StatedPlaintext,
    ) -> Result<Self, NotDynamic> {
        if outer.lacks_a_given_value() {
            return Err(NotDynamic::GivenValue);
        }
        let labels = outer.labels();
        let is_a_label = |key: &str| labels.iter().any(|(found, _)| *found == key);
        let mut segments = Vec::new();
        let mut partition = None;
        let mut bind = None;
        for piece in outer.declared() {
            if let ContextPiece::Text(segment) = piece {
                segments.push(segment.to_string());
            } else if let Some(value) = tenant_id_value(piece) {
                partition = Some(TenantId(value_of(value)?));
            } else if let Some(value) = unique_id_value(piece) {
                bind = Some(UniqueId(value_of(value)?));
            } else {
                return Err(NotDynamic::Kind);
            }
        }
        // Each segment comes from a `PathSegment` or from the data, and
        // both follow the rule of a segment. Only a segment made without
        // `segment!` can break it. Its data would not read back.
        let path = Paths::try_from(segments).map_err(NotDynamic::Path)?;
        Ok(Self {
            path: MaybeLabelled::new(path, is_a_label(<Labelled<Paths> as Label>::KEY)),
            partition: partition.map(|partition| {
                MaybeLabelled::new(
                    partition,
                    is_a_label(<Labelled<TenantId<DynamicValue>> as Label>::KEY),
                )
            }),
            bind: bind.map(|bind| {
                MaybeLabelled::new(
                    bind,
                    is_a_label(<Labelled<UniqueId<DynamicValue>> as Label>::KEY),
                )
            }),
            plaintext: DynamicPlaintext::of(plaintext),
        })
    }

    /// The plaintext that this data states, or the plaintext of
    /// `ciphertext()` when it states none.
    pub(super) fn stated_plaintext(&self) -> StatedPlaintext {
        self.plaintext
            .map_or(StatedPlaintext::of::<Unstated>(), DynamicPlaintext::stated)
    }

    /// The plaintext, the stored path, and the labels of a typed output of
    /// this data.
    ///
    /// The path is stored when it is labelled. The labels are the labelled
    /// partition, then the labelled bind, in the order of a static
    /// declaration. For the data
    /// `{ "path": { "label": ["users", "email"] }, "partition": { "label": { "tenant_id": 42 } } }`,
    /// the path is `users`, `email`. The one label is `TenantId(42)`.
    ///
    /// # Errors
    ///
    /// `no_plaintext` when this data states no plaintext. Only a stated
    /// plaintext gives a typed output.
    pub(super) fn output_parts(
        &self,
    ) -> Result<(DynamicPlaintext, crate::output::Path, Vec<DynamicLabel>), Error> {
        let plaintext = self.typed_plaintext()?;
        let path = match &self.path {
            MaybeLabelled::Label(Labelled(paths)) => paths.to_output_path()?,
            MaybeLabelled::Plain(_) => crate::output::Path::default(),
        };
        let partition = match &self.partition {
            Some(MaybeLabelled::Label(Labelled(partition))) => {
                Some(DynamicLabel::Tenant(partition.clone()))
            }
            _ => None,
        };
        let bind = match &self.bind {
            Some(MaybeLabelled::Label(Labelled(bind))) => Some(DynamicLabel::Unique(bind.clone())),
            _ => None,
        };
        Ok((plaintext, path, partition.into_iter().chain(bind).collect()))
    }

    /// The plaintext of a typed output of this data.
    ///
    /// # Errors
    ///
    /// `no_plaintext` when this data states no plaintext. Only a stated
    /// plaintext gives a typed output.
    pub(super) fn typed_plaintext(&self) -> Result<DynamicPlaintext, Error> {
        self.plaintext
            .ok_or_else(|| refusal::Error::bad_plan(Reason::NoPlaintext).into())
    }

    /// The ciphertext inside, and `outer` with the context of this data
    /// added.
    ///
    /// Each component is added by the adapter that adds it for a static
    /// declaration. The adapters run in the order that a static declaration
    /// allows. The bind is outside the partition. The partition is outside
    /// the paths. Encryption calls it, and so does decryption.
    pub(super) fn inside(self, outer: OuterContext) -> (Ciphertext, OuterContext) {
        let outer = match self.bind {
            Some(bind) => Bind((), bind).inside(outer).1,
            None => outer,
        };
        let outer = match self.partition {
            Some(partition) => Partition((), partition).inside(outer).1,
            None => outer,
        };
        Path(ciphertext(), self.path).inside(outer)
    }
}

/// The value of a partition or a bind, as data.
///
/// A value with no form as data, such as a tuple with the unit context in
/// it, is taken here. Writing it is refused: see [`DynamicValue`].
///
/// # Errors
///
/// [`NotDynamic::Kind`] when `piece` is empty.
fn value_of(piece: &ContextPiece<'static>) -> Result<DynamicValue, NotDynamic> {
    DynamicValue::new(piece).ok_or(NotDynamic::Kind)
}

impl PrivateTrait for DynamicCiphertext {}

/// The data has each of its values. So no call gives a value. The data has
/// no form for a [`given`](crate::context::given()) value.
///
/// The data of the data is the data: the same context, and the same stated
/// plaintext.
impl Declaration for DynamicCiphertext {
    type GivenPartitions = ();
    type GivenBinds = ();

    fn to_dynamic(self, outer: OuterContext) -> Result<DynamicDeclaration, NotDynamic> {
        let plaintext = self.stated_plaintext();
        let (_, outer) = self.inside(outer);
        DynamicCiphertext::from_outer(&outer, plaintext).map(DynamicDeclaration::Ciphertext)
    }
}

/// The steps of a [`ciphertext()`], under the context in the data.
impl EncryptFold for DynamicCiphertext {
    type StagedPlaintext = <Ciphertext as EncryptFold>::StagedPlaintext;
    type Sink<'s> = <Ciphertext as EncryptFold>::Sink<'s>;

    fn sink(&self) -> Self::Sink<'_> {
        CiphertextSink::of(self.stated_plaintext())
    }

    fn fold_encrypt<'a, K>(
        self,
        staged: Self::StagedPlaintext,
        cipher: &'a KeysetCipher<'_, K>,
        outer: OuterContext,
    ) -> Pending<'a, StackCipherText, K>
    where
        K: 'static,
    {
        let (inside, outer) = self.inside(outer);
        inside.fold_encrypt(staged, cipher, outer)
    }
}

/// The data opens a ciphertext as a [`ciphertext()`] does, under the context
/// in the data. When the data states a plaintext, the opened value must be
/// of that plaintext. Otherwise decryption fails with
/// [`Error::OpenedType`], as a static declaration fails to open into a type
/// of another kind.
impl DecryptFold for DynamicCiphertext {
    type DecryptPartitions = ();
    type DecryptBinds = ();

    fn fold_decrypt<'a, K>(
        self,
        encrypted: StackCipherText,
        cipher: CipherRef<'a, K>,
        outer: OuterContext,
    ) -> Pending<'a, Node<Plaintext>, K>
    where
        K: 'a,
    {
        let plaintext = self.stated_plaintext();
        let (inside, outer) = self.inside(outer);
        inside
            .fold_decrypt(encrypted, cipher, outer)
            .try_map(move |opened| plaintext.opened(opened))
    }
}

// The data does not take a path, a partition or a bind from a method of
// `Declaration`. The data has its whole context.

/// The data takes no path. So only
/// [`PathDeclaration`](crate::encrypt::PathDeclaration) refuses one.
impl<Segment> PathLabelling<Segment> for DynamicCiphertext {}

/// The data always has a path. So it can encrypt.
impl EncryptionDeclaration for DynamicCiphertext {}

/// The data can be the declaration of each element of a sequence.
impl ElementDeclaration for DynamicCiphertext {}

/// The data can decrypt too.
impl DecryptionDeclaration for DynamicCiphertext {}

/// The data takes a value of any shape. A value given to a dynamic
/// declaration has no type that says its shape, so the compiler checks nothing here. A
/// [`ciphertext()`] checks the value when the code runs. The ciphertext
/// takes a scalar or a null, and refuses any other shape.
impl<V> Encrypts<V> for DynamicCiphertext
where
    V: Encrypt,
{
    fn stage(&self, value: V) -> Result<Self::StagedPlaintext, StageError> {
        stage_any_shape(self, value)
    }
}

/// The data decrypts into any type for the compiler. The value is checked
/// against the type when the code runs.
impl<T> Decrypts<T> for DynamicCiphertext
where
    T: Decrypt + Zeroize,
{
    type Opened = WalkOpened;
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;
    use crate::tests::{cipher, pair, sealed_node, text, with_paths};
    use crate::Error;

    fn read(data: serde_json::Value) -> Result<DynamicCiphertext, String> {
        serde_json::from_value(data).map_err(|refused| refused.to_string())
    }

    mod given_data_with_a_path {
        use super::*;

        #[tokio::test]
        async fn encrypts_under_the_paths_in_order() {
            let cipher = cipher().await;
            let data = read(json!({ "path": ["users", "email"] })).expect("the data is read");

            let encrypted = data
                .encrypt(7u64, &cipher.default_keyset())
                .await
                .expect("the data should encrypt");

            let opened: Result<u64, _> = cipher
                .decrypt(sealed_node(encrypted), ("users", "email"))
                .await;
            assert_eq!(
                opened.ok(),
                Some(7),
                "the value should be encrypted under `(users, email)`"
            );
        }

        #[tokio::test]
        async fn encrypts_under_the_partition_then_the_bind() {
            let cipher = cipher().await;
            let data = read(json!({
                "path": ["users"],
                "partition": { "tenant_id": "acme" },
                "bind": { "unique_id": 9 },
            }))
            .expect("the data is read");

            let encrypted = data
                .encrypt(7u64, &cipher.default_keyset())
                .await
                .expect("the data should encrypt");

            let opened: Result<u64, _> = cipher
                .decrypt(
                    sealed_node(encrypted),
                    (("users", ("tenant_id", "acme")), ("unique_id", 9u64)),
                )
                .await;
            assert_eq!(
                opened.ok(),
                Some(7),
                "the context should be `((users, (tenant_id, acme)), (unique_id, 9))`"
            );
        }

        #[tokio::test]
        async fn decrypts_what_it_encrypted() {
            let cipher = cipher().await;
            let data = || {
                read(json!({ "path": ["users"], "bind": { "unique_id": 9 } }))
                    .expect("the data is read")
            };
            let encrypted = data()
                .encrypt(7u64, &cipher.default_keyset())
                .await
                .expect("the data should encrypt");

            let opened: Result<u64, _> = data().decrypt(encrypted, &cipher).await;

            assert_eq!(
                opened.ok(),
                Some(7),
                "the data should decrypt its own value"
            );
        }

        #[tokio::test]
        async fn does_not_decrypt_under_another_bind() {
            let cipher = cipher().await;
            let encrypted = read(json!({ "path": ["users"], "bind": { "unique_id": 9 } }))
                .expect("the data is read")
                .encrypt(7u64, &cipher.default_keyset())
                .await
                .expect("the data should encrypt");
            let other = read(json!({ "path": ["users"], "bind": { "unique_id": 10 } }))
                .expect("the data is read");

            let refused: Result<u64, _> = other.decrypt(encrypted, &cipher).await;

            assert!(
                matches!(refused, Err(Error::Aead)),
                "expected `Error::Aead` for another unique ID, got: {refused:?}"
            );
        }
    }

    mod given_a_partition_and_a_bind_as_data {
        use super::*;
        use crate::segment;

        #[test]
        fn is_the_data_of_a_declaration_in_rust_that_takes_them() {
            let partition: TenantId<DynamicValue> =
                serde_json::from_value(json!({ "tenant_id": "acme" })).expect("a partition");
            let bind: UniqueId<DynamicValue> =
                serde_json::from_value(json!({ "unique_id": 9 })).expect("a bind");
            let in_rust = ciphertext()
                .path(segment!("users"))
                .partition(partition)
                .bind(bind);

            assert_eq!(
                DynamicDeclaration::from_declaration(in_rust).ok(),
                read(json!({
                    "path": ["users"],
                    "partition": { "tenant_id": "acme" },
                    "bind": { "unique_id": 9 },
                }))
                .ok()
                .map(DynamicDeclaration::Ciphertext),
                "a static declaration should take a partition and a bind as data"
            );
        }
    }

    mod given_data_that_is_not_a_ciphertext {
        use super::*;

        #[test]
        fn refuses_data_with_no_path() {
            let refused = read(json!({ "partition": { "tenant_id": 42 } }));

            assert!(
                refused.is_err(),
                "a ciphertext with no path should be refused, got: {refused:?}"
            );
        }

        #[test]
        fn refuses_an_empty_list_of_paths() {
            let refused = read(json!({ "path": [] }));

            assert!(
                refused.is_err(),
                "an empty list of paths should be refused, got: {refused:?}"
            );
        }

        #[test]
        fn refuses_an_empty_segment() {
            let refused = read(json!({ "path": ["users", ""] }));

            assert!(
                refused.is_err(),
                "an empty segment should be refused, got: {refused:?}"
            );
        }

        #[test]
        fn refuses_a_key_that_it_does_not_know() {
            let refused = read(json!({ "path": ["users"], "scope": 42 }));

            assert!(
                refused.is_err(),
                "a key that is not `path`, `partition` or `bind` should be refused, got: {refused:?}"
            );
        }

        #[test]
        fn refuses_a_unique_id_as_the_partition() {
            let refused = read(json!({ "path": ["users"], "partition": { "unique_id": 9 } }));

            assert!(
                refused.is_err(),
                "a unique ID should not be a partition, got: {refused:?}"
            );
        }

        #[test]
        fn refuses_a_tenant_id_as_the_bind() {
            let refused = read(json!({ "path": ["users"], "bind": { "tenant_id": 42 } }));

            assert!(
                refused.is_err(),
                "a tenant ID should not be a bind, got: {refused:?}"
            );
        }

        #[test]
        fn refuses_a_kind_that_it_does_not_know() {
            let refused = read(json!({ "path": ["users"], "partition": { "region": "eu" } }));

            assert!(
                refused.is_err(),
                "a partition that is not a `tenant_id` should be refused, got: {refused:?}"
            );
        }

        #[test]
        fn refuses_an_empty_value() {
            let refused = read(json!({ "path": ["users"], "partition": { "tenant_id": "" } }));

            assert!(
                refused.is_err(),
                "an empty tenant ID should be refused, got: {refused:?}"
            );
        }
    }

    mod given_data_with_labels {
        use super::*;
        use crate::context::label;
        use crate::{segment, CipherText};

        fn labelled() -> DynamicCiphertext {
            read(json!({
                "path": { "label": ["users", "email"] },
                "partition": { "label": { "tenant_id": 42 } },
                "bind": { "label": { "unique_id": 9 } },
            }))
            .expect("the data is read")
        }

        /// The key of each output of `encrypted`, in order.
        fn keys(encrypted: &StackCipherText) -> Vec<&str> {
            match encrypted {
                CipherText::Map(outputs) => outputs.iter().map(|(key, _)| key.as_str()).collect(),
                other => panic!("expected a map of outputs, got: {other:?}"),
            }
        }

        #[tokio::test]
        async fn encrypts_to_the_ciphertext_and_one_node_for_each_label() {
            let cipher = cipher().await;

            let encrypted = labelled()
                .encrypt(7u64, &cipher.default_keyset())
                .await
                .expect("the data should encrypt");

            assert_eq!(
                keys(&encrypted),
                ["c", "path", "tenant_id", "unique_id"],
                "the labels should follow the ciphertext, in the order of the context"
            );
        }

        #[tokio::test]
        async fn encrypts_to_the_outputs_of_the_declaration_in_rust() {
            let cipher = cipher().await;
            let keyset = cipher.default_keyset();
            let in_rust = ciphertext()
                .path(label(segment!("users")))
                .path(label(segment!("email")))
                .partition(label(TenantId(42u64)))
                .bind(label(UniqueId(9u64)));

            let from_data = labelled()
                .encrypt(7u64, &keyset)
                .await
                .expect("the data should encrypt");
            let from_rust = in_rust
                .encrypt(7u64, &keyset)
                .await
                .expect("the static declaration should encrypt");

            // Each label node: its key, and the bytes of its frame.
            let labels = |encrypted: StackCipherText| match encrypted {
                CipherText::Map(outputs) => outputs
                    .into_iter()
                    .filter_map(|(key, node)| match node {
                        CipherText::Label(frame) => Some((key, frame.0)),
                        _ => None,
                    })
                    .collect::<Vec<_>>(),
                other => panic!("expected a map of outputs, got: {other:?}"),
            };
            assert_eq!(
                labels(from_data),
                labels(from_rust),
                "the data should write the label nodes that the static declaration writes"
            );
        }

        #[tokio::test]
        async fn encrypts_under_the_context_of_the_data_with_no_label() {
            let cipher = cipher().await;
            let plain = read(json!({
                "path": ["users", "email"],
                "partition": { "tenant_id": 42 },
                "bind": { "unique_id": 9 },
            }))
            .expect("the data is read");

            let mut encrypted = labelled()
                .encrypt(7u64, &cipher.default_keyset())
                .await
                .expect("the data should encrypt");
            if let CipherText::Map(outputs) = &mut encrypted {
                outputs.retain(|(key, _)| key == "c");
            }

            let opened: Result<u64, _> = plain.decrypt(encrypted, &cipher).await;
            assert_eq!(
                opened.ok(),
                Some(7),
                "a label should not change the context of the ciphertext"
            );
        }

        #[tokio::test]
        async fn decrypts_what_it_encrypted() {
            let cipher = cipher().await;
            let encrypted = labelled()
                .encrypt(7u64, &cipher.default_keyset())
                .await
                .expect("the data should encrypt");

            let opened: Result<u64, _> = labelled().decrypt(encrypted, &cipher).await;

            assert_eq!(
                opened.ok(),
                Some(7),
                "the data should decrypt what it encrypted with labels"
            );
        }

        #[tokio::test]
        async fn refuses_a_label_that_is_not_the_value_in_the_data() {
            let cipher = cipher().await;
            let encrypted = labelled()
                .encrypt(7u64, &cipher.default_keyset())
                .await
                .expect("the data should encrypt");
            let another = read(json!({
                "path": { "label": ["users", "email"] },
                "partition": { "label": { "tenant_id": 42 } },
                "bind": { "label": { "unique_id": 10 } },
            }))
            .expect("the data is read");

            let refused: Result<u64, _> = another.decrypt(encrypted, &cipher).await;

            assert!(
                matches!(refused, Err(Error::ContextMismatch { .. })),
                "expected `Error::ContextMismatch`, got: {refused:?}"
            );
        }

        #[tokio::test]
        async fn refuses_an_encrypted_value_that_does_not_have_the_label() {
            let cipher = cipher().await;
            let encrypted = read(json!({ "path": ["users"], "bind": { "unique_id": 9 } }))
                .expect("the data is read")
                .encrypt(7u64, &cipher.default_keyset())
                .await
                .expect("the data should encrypt");
            let with_a_label =
                read(json!({ "path": ["users"], "bind": { "label": { "unique_id": 9 } } }))
                    .expect("the data is read");

            let refused: Result<u64, _> = with_a_label.decrypt(encrypted, &cipher).await;

            assert!(
                matches!(refused, Err(Error::Input(_))),
                "a value with no label should be refused, got: {refused:?}"
            );
        }

        #[test]
        fn is_its_own_data() {
            let data = labelled();

            assert_eq!(
                data.clone().to_dynamic(OuterContext::empty()).ok(),
                Some(DynamicDeclaration::Ciphertext(data)),
                "the data of the data should be the data"
            );
        }

        #[test]
        fn is_its_own_data_with_its_plaintext() {
            let data = read(json!({
                "path": { "label": ["users"] },
                "partition": { "label": { "tenant_id": 42 } },
                "plaintext": { "kind": "uint32", "nullable": true },
            }))
            .expect("the data is read");

            let again = data.clone().to_dynamic(OuterContext::empty());

            assert_eq!(
                again.ok(),
                Some(DynamicDeclaration::Ciphertext(data)),
                "the data of the data should state the same plaintext"
            );
        }
    }

    mod given_an_outer_context {
        use super::*;
        use crate::dynamic::PathError;

        #[test]
        fn reads_a_label_of_the_outer_context_as_a_label() {
            let bind = pair(text("unique_id"), ContextPiece::U64(9));
            let outer = OuterContext::empty()
                .preceded_by_bind(Some(bind), Some("unique_id"))
                .preceded_by_partition(Some(pair(text("tenant_id"), text("acme"))), None)
                .preceded_by_path(text("users"));

            assert_eq!(
                DynamicCiphertext::from_outer(&outer, StatedPlaintext::of::<Unstated>()).ok(),
                read(json!({
                    "path": ["users"],
                    "partition": { "tenant_id": "acme" },
                    "bind": { "label": { "unique_id": 9 } },
                }))
                .ok(),
                "only the bind should be a label"
            );
        }

        #[test]
        fn reads_a_labelled_path_as_a_label() {
            let outer = OuterContext::empty()
                .preceded_by_path(text("email"))
                .with_its_last_path_labelled()
                .preceded_by_path(text("users"))
                .with_its_last_path_labelled();

            assert_eq!(
                DynamicCiphertext::from_outer(&outer, StatedPlaintext::of::<Unstated>()).ok(),
                read(json!({ "path": { "label": ["users", "email"] } })).ok(),
                "a path with a label should be a label as a whole"
            );
        }

        #[test]
        fn reads_each_text_as_a_path() {
            let data = DynamicCiphertext::from_outer(
                &with_paths(["users", "email"]),
                StatedPlaintext::of::<Unstated>(),
            )
            .ok();

            assert_eq!(
                data,
                read(json!({ "path": ["users", "email"] })).ok(),
                "two texts should be two paths"
            );
        }

        #[test]
        fn reads_a_pair_by_its_name() {
            let outer = OuterContext::empty()
                .preceded_by_bind(Some(pair(text("unique_id"), ContextPiece::U64(9))), None)
                .preceded_by_partition(Some(pair(text("tenant_id"), text("acme"))), None)
                .preceded_by_path(text("users"));

            assert_eq!(
                DynamicCiphertext::from_outer(&outer, StatedPlaintext::of::<Unstated>()).ok(),
                read(json!({
                    "path": ["users"],
                    "partition": { "tenant_id": "acme" },
                    "bind": { "unique_id": 9 },
                }))
                .ok(),
                "each pair should be the kind that its name says"
            );
        }

        #[test]
        fn has_no_data_with_no_path() {
            let refused = DynamicCiphertext::from_outer(
                &OuterContext::empty(),
                StatedPlaintext::of::<Unstated>(),
            )
            .err();

            assert!(
                matches!(refused, Some(NotDynamic::Path(PathError::NoSegment))),
                "expected `NotDynamic::Path` with no segment, got: {refused:?}"
            );
        }

        #[test]
        fn has_no_data_for_a_pair_with_a_name_that_it_does_not_know() {
            let outer = OuterContext::empty()
                .preceded_by_partition(Some(pair(text("region"), text("eu"))), None)
                .preceded_by_path(text("users"));

            let refused =
                DynamicCiphertext::from_outer(&outer, StatedPlaintext::of::<Unstated>()).err();

            assert!(
                matches!(refused, Some(NotDynamic::Kind)),
                "expected `NotDynamic::Kind`, got: {refused:?}"
            );
        }
    }
}
