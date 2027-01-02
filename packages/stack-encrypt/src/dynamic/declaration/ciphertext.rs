//! A ciphertext and its context, as data: [`DynamicCiphertext`].

use recipher_aead::plaintext::Tee;
use recipher_aead::{Decrypt, Encrypt, Node, Plaintext};
use serde::{Deserialize, Serialize};
use vitaminc_protected::OpaqueDebug;
use zeroize::Zeroize;

use super::given::{with_components, GivenError, MaybeGiven};
use super::index::{DynamicIndex, DynamicIndexes, IndexError, IndexSinks, StagedIndexes};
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
use crate::dynamic::serde::{not_null, StrictMap};
use crate::encrypt::operations::CiphertextSink;
use crate::encrypt::traits::{stage_any_shape, StageError};
use crate::encrypt::{
    ciphertext, outputs, Ciphertext, Declaration, ElementDeclaration, EncryptFold,
    EncryptionDeclaration, Encrypts, Path, PathLabelling, StatedPlaintext, Unstated,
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
///   "plaintext": { "kind": "string" },
///   "index": ["equality", { "ore": "string" }, "matching"]
/// }
/// ```
///
/// | Key | Needed | What it is |
/// |---|---|---|
/// | `path` | Yes | One or more segments. A segment is text that is not empty, with no control character, and with no whitespace at its start or end |
/// | `partition` | No | A [`TenantId`], under its name `tenant_id` |
/// | `bind` | No | A [`UniqueId`], under its name `unique_id` |
/// | `plaintext` | No | The kind of the plaintext, and whether it can be null, as [`of`](crate::encrypt::Ciphertext::of) states it. A typed output needs it |
/// | `index` | No | A list of indexes, in the order of the [`index`](crate::encrypt::Declaration::index) calls of a static declaration |
///
/// The data is a map. A list of the values, with no keys, is refused.
///
/// A key that is not needed is absent, or it has a value. A null is
/// refused. So a caller that sends `"partition": null` by mistake gets an
/// error. The value is not encrypted with no partition.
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
/// # The indexes
///
/// The name of an index is the name of the function that makes it in a
/// static declaration:
///
/// | The data | In a static declaration |
/// |---|---|
/// | `"equality"` | `equality()` |
/// | `"matching"` | `matching()`, which has no token filter |
/// | `{ "ore": "uint32" }` | `ore::<u32>()` |
/// | `{ "ope": "string" }` | `ope::<String>()` |
/// | `{ "ore_block": "date" }` | `ore_block::<Date>()` |
///
/// An order index names its own kind. The kind is not taken from
/// `plaintext`.
///
/// The options of a match index have the names of its methods. A key that is
/// missing is the default of `matching()`:
///
/// ```json
/// { "matching": {
///   "tokenizer": { "ngram": 4 },
///   "filters": ["downcase", "short_words"],
///   "bloom_filter": { "k": 6, "m": 2048 },
///   "expected_tokens": 20
/// } }
/// ```
///
/// Each index derives the term that it derives in a static declaration. The
/// term is under the path and the partition. The bind is never in its
/// context. A typed output has the terms in the order of the data.
///
/// The rules that the compiler checks on a static declaration are checked
/// when the data is read. serde refuses:
///
/// - two indexes that answer one operator, such as `equality` twice, or
///   `ore` beside `ope`;
/// - `equality` beside an order index of a kind that is not text;
/// - an order index over a kind that has no order index, such as `bool`;
/// - an index that does not take the stated plaintext, such as `matching`
///   for a `uint32`.
///
/// A static declaration with indexes is written as the same data:
///
/// ```
/// use stack_encrypt::dynamic::DynamicDeclaration;
/// use stack_encrypt::encrypt::{ciphertext, equality, ore, Declaration as _};
/// use stack_encrypt::segment;
///
/// let name: DynamicDeclaration = serde_json::from_str(
///     r#"{ "ciphertext": {
///         "path": ["name"],
///         "plaintext": { "kind": "string" },
///         "index": ["equality", { "ore": "string" }]
///     } }"#,
/// )?;
/// let in_rust = ciphertext()
///     .of::<String>()
///     .index(equality())
///     .index(ore::<String>())
///     .path(segment!("name"));
///
/// assert_eq!(serde_json::to_string(&name)?, serde_json::to_string(&in_rust)?);
/// # Ok::<(), serde_json::Error>(())
/// ```
///
/// # The partition and the bind
///
/// The partition and the bind are the types that a static declaration
/// takes. The value of each is a [`DynamicValue`]: text, bytes, an integer
/// of 8, 16, 32, 64, or 128 bits, or a list of those. A frame keeps the
/// width of an integer. JSON reads a number as a `u64`, or as an `i64` when
/// it is negative.
///
/// The data has the value of each. A ciphertext alone has no fields, so
/// neither value is read from a field, as
/// [`from_field`](crate::context::from_field()) is on a record.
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
/// A partition or a bind with its value in the data is the same at every
/// call. At decryption, a label in the encrypted value must be the value in
/// the data.
///
/// The partition and the bind can each be [`given`](crate::context::given())
/// too. The data then has the name of the kind in the place of the value:
///
/// | The data | In a static declaration |
/// |---|---|
/// | `"partition": { "given": "tenant_id" }` | `.partition(given::<TenantId<_>>())` |
/// | `"partition": { "label": { "given": "tenant_id" } }` | `.partition(label(given::<TenantId<_>>()))` |
/// | `"bind": { "given": "unique_id" }` | `.bind(given::<UniqueId<_>>())` |
/// | `"bind": { "label": { "given": "unique_id" } }` | `.bind(label(given::<UniqueId<_>>()))` |
///
/// The caller gives the value on the call, with `with_given`. The calls of
/// a [`DynamicDeclaration`] have that method, so run such data as
/// [`DynamicDeclaration::Ciphertext`]. See
/// [`DynamicGivenValues`](super::DynamicGivenValues).
#[derive(Clone, PartialEq, Eq, OpaqueDebug, Serialize, Deserialize)]
#[serde(try_from = "StrictMap<CiphertextData>")]
pub struct DynamicCiphertext {
    #[non_sensitive]
    path: MaybeLabelled<Paths>,
    #[non_sensitive]
    #[serde(skip_serializing_if = "Option::is_none")]
    partition: Option<MaybeLabelled<MaybeGiven<TenantId<DynamicValue>>>>,
    #[non_sensitive]
    #[serde(skip_serializing_if = "Option::is_none")]
    bind: Option<MaybeLabelled<MaybeGiven<UniqueId<DynamicValue>>>>,
    #[non_sensitive]
    #[serde(skip_serializing_if = "Option::is_none")]
    plaintext: Option<DynamicPlaintext>,
    #[non_sensitive]
    #[serde(skip_serializing_if = "DynamicIndexes::is_empty")]
    index: DynamicIndexes,
}

/// The data of a [`DynamicCiphertext`] as it is read. Each value is checked
/// alone. The indexes are not checked against each other or against the
/// plaintext.
#[derive(Deserialize)]
#[serde(
    deny_unknown_fields,
    expecting = "a map with the key `path`, and the optional keys `partition`, `bind`, `plaintext`, and `index`"
)]
struct CiphertextData {
    path: MaybeLabelled<Paths>,
    #[serde(default, deserialize_with = "not_null")]
    partition: Option<MaybeLabelled<MaybeGiven<TenantId<DynamicValue>>>>,
    #[serde(default, deserialize_with = "not_null")]
    bind: Option<MaybeLabelled<MaybeGiven<UniqueId<DynamicValue>>>>,
    #[serde(default, deserialize_with = "not_null")]
    plaintext: Option<DynamicPlaintext>,
    #[serde(default)]
    index: Vec<DynamicIndex>,
}

/// Checks the rules of the indexes that a static declaration has.
impl TryFrom<StrictMap<CiphertextData>> for DynamicCiphertext {
    type Error = IndexError;

    fn try_from(StrictMap(data): StrictMap<CiphertextData>) -> Result<Self, IndexError> {
        let CiphertextData {
            path,
            partition,
            bind,
            plaintext,
            index,
        } = data;
        Ok(Self {
            path,
            partition,
            bind,
            plaintext,
            index: DynamicIndexes::new(stated(plaintext), index)?,
        })
    }
}

/// The plaintext that `plaintext` states, or the plaintext of `ciphertext()`
/// when it is `None`.
fn stated(plaintext: Option<DynamicPlaintext>) -> StatedPlaintext {
    plaintext.map_or(StatedPlaintext::of::<Unstated>(), DynamicPlaintext::stated)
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
                    MaybeGiven::Stated(partition),
                    is_a_label(<Labelled<TenantId<DynamicValue>> as Label>::KEY),
                )
            }),
            bind: bind.map(|bind| {
                MaybeLabelled::new(
                    MaybeGiven::Stated(bind),
                    is_a_label(<Labelled<UniqueId<DynamicValue>> as Label>::KEY),
                )
            }),
            plaintext: DynamicPlaintext::of(plaintext),
            index: DynamicIndexes::default(),
        })
    }

    /// This data with `index` after its other indexes.
    ///
    /// # Errors
    ///
    /// The refusal of the data with that index, as when it is read.
    pub(super) fn with_index(self, index: DynamicIndex) -> Result<Self, IndexError> {
        let stated = self.stated_plaintext();
        Ok(Self {
            index: self.index.with(stated, index)?,
            ..self
        })
    }

    /// The plaintext that this data states, or the plaintext of
    /// `ciphertext()` when it states none.
    pub(super) fn stated_plaintext(&self) -> StatedPlaintext {
        stated(self.plaintext)
    }

    /// This data with a partition of the kind `name` that the caller gives.
    /// It is a label when `labelled`.
    ///
    /// # Errors
    ///
    /// [`NotDynamic::Kind`] when the data has no such kind of partition.
    pub(super) fn with_given_partition(
        self,
        name: &str,
        labelled: bool,
    ) -> Result<Self, NotDynamic> {
        let given = MaybeGiven::of_kind(name).ok_or(NotDynamic::Kind)?;
        let partition = Some(MaybeLabelled::new(given, labelled));
        Ok(Self { partition, ..self })
    }

    /// This data with a bind of the kind `name` that the caller gives. See
    /// [`with_given_partition`](Self::with_given_partition).
    pub(super) fn with_given_bind(self, name: &str, labelled: bool) -> Result<Self, NotDynamic> {
        let given = MaybeGiven::of_kind(name).ok_or(NotDynamic::Kind)?;
        let bind = Some(MaybeLabelled::new(given, labelled));
        Ok(Self { bind, ..self })
    }

    /// The path that a typed output of this data stores. It is the path of
    /// the data when that path is labelled. Otherwise it is an empty path.
    pub(super) fn output_path(&self) -> Result<crate::output::Path, Error> {
        match &self.path {
            MaybeLabelled::Label(Labelled(paths)) => Ok(paths.to_output_path()?),
            MaybeLabelled::Plain(_) => Ok(crate::output::Path::default()),
        }
    }

    /// Checks that a typed decrypt call expects each `given` label. `outer`
    /// has what the call expects.
    ///
    /// # Errors
    ///
    /// [`GivenError::NoValue`] for a `given` label with no `expect`.
    pub(super) fn expects_each_given_label(&self, outer: &OuterContext) -> Result<(), GivenError> {
        let partition = self.partition.as_ref().and_then(MaybeLabelled::given_label);
        let bind = self.bind.as_ref().and_then(MaybeLabelled::given_label);
        partition
            .into_iter()
            .chain(bind)
            .find(|key| !outer.expects(key))
            .map_or(Ok(()), |key| Err(GivenError::NoValue(key)))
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

    /// Checks the values of a call, in `outer`, with no value to encrypt or
    /// decrypt.
    ///
    /// # Errors
    ///
    /// A [`GivenError`] when the values do not fit this data.
    pub(super) fn check_values(&self, outer: &OuterContext) -> Result<(), Error> {
        self.clone()
            .inside(outer.clone())
            .map(drop)
            .map_err(Error::from)
    }

    /// The ciphertext inside, and `outer` with the context of this data
    /// added.
    ///
    /// Each component is added by the adapter that adds it for a static
    /// declaration. The adapters run in the order that a static declaration
    /// allows. The bind is outside the partition. The partition is outside
    /// the paths. Encryption calls it, and so does decryption.
    ///
    /// The indexes are not in what it returns. Decryption drops them, as a
    /// static declaration does. Encryption takes them from what the walk
    /// staged.
    ///
    /// # Errors
    ///
    /// A [`GivenError`] when the values of the call do not fit this data.
    pub(super) fn inside(
        self,
        outer: OuterContext,
    ) -> Result<(Ciphertext, OuterContext), GivenError> {
        with_components(outer, self.partition, self.bind)
            .map(|outer| Path(ciphertext(), self.path).inside(outer))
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

/// The data says which components the caller gives only when the code runs.
/// So the lists of the given types are empty.
///
/// The data of the data is the data. No adapter goes outside the data, so
/// there is no context to add to it.
impl Declaration for DynamicCiphertext {
    type GivenPartitions = ();
    type GivenBinds = ();

    fn to_dynamic(self, _: OuterContext) -> Result<DynamicDeclaration, NotDynamic> {
        Ok(DynamicDeclaration::Ciphertext(self))
    }
}

/// The steps of a [`ciphertext()`] with its indexes, under the context in the
/// data. The outputs are those of the ciphertext, then the term of each
/// index.
impl EncryptFold for DynamicCiphertext {
    type StagedPlaintext = (<Ciphertext as EncryptFold>::StagedPlaintext, StagedIndexes);
    type Sink<'s> = Tee<<Ciphertext as EncryptFold>::Sink<'s>, IndexSinks<'s>>;

    fn sink(&self) -> Self::Sink<'_> {
        Tee(
            CiphertextSink::of(self.stated_plaintext()),
            self.index.sinks(),
        )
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
        let (inside, outer) = match self.inside(outer) {
            Ok(parts) => parts,
            Err(refused) => return Pending::failed(cipher, refused.into()),
        };
        let (staged, indexes) = staged;
        // Every side folds under the same outer context, as in a static
        // declaration with an index.
        let terms = indexes.fold_encrypt(cipher, &outer);
        inside
            .fold_encrypt(staged, cipher, outer)
            .zip(terms)
            .try_map(|(first, terms)| terms.into_iter().try_fold(first, outputs::join))
    }
}

/// The data opens a ciphertext as a [`ciphertext()`] does, under the context
/// in the data. When the data states a plaintext, the opened value must be
/// of that plaintext. Otherwise decryption fails with
/// [`Error::OpenedType`], as a static declaration fails to open into a type
/// of another kind.
///
/// The indexes are not read, as a static declaration does not read them. So
/// a value with no term decrypts.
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
        let (inside, outer) = match self.inside(outer) {
            Ok(parts) => parts,
            Err(refused) => return Pending::failed(cipher, refused.into()),
        };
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
        fn refuses_an_index_that_is_not_in_a_list() {
            let refused = read(json!({ "path": ["users"], "index": "equality" }));

            assert!(
                refused.is_err(),
                "an index alone should be refused, got: {refused:?}"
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

    mod given_data_with_indexes {
        use super::*;
        use crate::encrypt::{equality, ore};
        use crate::{segment, CipherText};

        fn age() -> DynamicCiphertext {
            read(json!({
                "path": { "label": ["age"] },
                "partition": { "tenant_id": 42 },
                "bind": { "unique_id": 9 },
                "plaintext": { "kind": "uint32", "nullable": true },
                "index": [{ "ore": "uint32" }],
            }))
            .expect("the data is read")
        }

        /// The key of each output of `encrypted`, and the bytes of each term.
        fn outputs(encrypted: StackCipherText) -> Vec<(String, Option<Vec<u8>>)> {
            match encrypted {
                CipherText::Map(outputs) => outputs
                    .into_iter()
                    .map(|(key, node)| match node {
                        CipherText::Term(term) => (key, Some(term.into_bytes())),
                        _ => (key, None),
                    })
                    .collect(),
                other => panic!("expected a map of outputs, got: {other:?}"),
            }
        }

        #[tokio::test]
        async fn encrypts_to_the_tree_of_the_static_declaration() {
            let cipher = cipher().await;
            let keyset = cipher.default_keyset();
            let data = read(json!({
                "path": { "label": ["name"] },
                "partition": { "tenant_id": 42 },
                "bind": { "unique_id": 9 },
                "index": [{ "ore": "string" }, "equality"],
            }))
            .expect("the data is read");
            let in_rust = ciphertext()
                .index(ore::<String>())
                .index(equality())
                .path(crate::context::label(segment!("name")))
                .partition(TenantId(42u64))
                .bind(UniqueId(9u64));

            let from_data = data.encrypt("Ada", &keyset).await.expect("the data");
            let from_rust = in_rust.encrypt("Ada", &keyset).await.expect("in Rust");

            let from_data = outputs(from_data);
            let keys: Vec<&str> = from_data.iter().map(|(key, _)| key.as_str()).collect();
            assert_eq!(
                keys,
                ["c", "path", "ore", "eq"],
                "each term should follow the ciphertext, in the order of the data"
            );
            assert_eq!(
                from_data,
                outputs(from_rust),
                "the data should write the terms that the static declaration writes"
            );
        }

        #[tokio::test]
        async fn writes_no_order_term_for_a_null() {
            let cipher = cipher().await;

            let encrypted = age()
                .encrypt(None::<u32>, &cipher.default_keyset())
                .await
                .expect("the data should seal the null");

            let keys: Vec<String> = outputs(encrypted).into_iter().map(|(key, _)| key).collect();
            assert_eq!(keys, ["c", "path"], "a null should have no order term");
        }

        #[tokio::test]
        async fn decrypts_what_it_encrypted() {
            let cipher = cipher().await;
            let encrypted = age()
                .encrypt(36u32, &cipher.default_keyset())
                .await
                .expect("the data should encrypt");

            let opened: Result<Option<u32>, _> = age().decrypt(encrypted, &cipher).await;

            assert_eq!(
                opened.ok(),
                Some(Some(36)),
                "an index should not change how the value opens"
            );
        }

        #[tokio::test]
        async fn decrypts_a_value_with_no_term() {
            let cipher = cipher().await;
            let mut encrypted = age()
                .encrypt(36u32, &cipher.default_keyset())
                .await
                .expect("the data should encrypt");
            if let CipherText::Map(outputs) = &mut encrypted {
                outputs.retain(|(key, _)| key != "ore");
            }

            let opened: Result<Option<u32>, _> = age().decrypt(encrypted, &cipher).await;

            assert_eq!(
                opened.ok(),
                Some(Some(36)),
                "decryption should not need the term, as for a static declaration"
            );
        }

        #[test]
        fn is_its_own_data() {
            let data = age();

            assert_eq!(
                data.clone().to_dynamic(OuterContext::empty()).ok(),
                Some(DynamicDeclaration::Ciphertext(data)),
                "the data of the data should have the same indexes"
            );
        }

        #[test]
        fn refuses_an_index_that_does_not_take_the_plaintext() {
            let refused = read(json!({
                "path": ["age"],
                "plaintext": { "kind": "string" },
                "index": [{ "ore": "uint32" }],
            }));

            assert_eq!(
                refused.err().as_deref(),
                Some("the index `ore` does not take the plaintext `string`"),
                "the pair should be refused when the data is read"
            );
        }

        #[test]
        fn takes_an_empty_list_as_no_index() {
            let data = read(json!({ "path": ["age"], "index": [] })).expect("the data is read");

            assert_eq!(
                serde_json::to_value(data).ok(),
                Some(json!({ "path": ["age"] })),
                "a list with no index should be left out"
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
