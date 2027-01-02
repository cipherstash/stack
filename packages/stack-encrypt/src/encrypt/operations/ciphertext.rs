//! The [`ciphertext()`] operation.

use recipher_aead::output::{Encrypted, HNil, IntoLeaf};
use recipher_aead::plaintext::{
    AsValueKind, Checked, FixedType, Location, Logical, Physical, ScalarOrNullOnly, SealedNull,
    Sink, TakesNull, TakesScalar,
};
use recipher_aead::{
    Decrypt, EncryptError, EncryptSink, Plaintext, Refusal, ScalarOrNull, Unencryptable,
};
use zeroize::Zeroize;

use core::marker::PhantomData;

use crate::__private::PrivateTrait;
use crate::cipher::CipherRef;
use crate::context::OuterContext;
use crate::decrypt::{DecryptFold, Decrypts, WalkOpened};
use crate::encrypt::traits::StageError;
use crate::encrypt::{
    outputs, Declaration, DeclaredOutput, DecryptOutputFold, EnclosingContext, EncryptFold,
    EncryptOutputFold, Encrypts, IntoStoredPath, LabelContexts, OpensInto, PathDeclaration,
    PathLabelling, StatedKind, StatedPlaintext, Unstated, ValueOf, WalkError,
};
use crate::error::refusal;
use crate::kms::MaybeSend;
use crate::target::core::{open_plaintext_pending, seal_pending};
use crate::{
    CipherText, Context, ContextPiece, Descriptor, EmptyError, Error, IntoAad as _, KeysetCipher,
    Node, PassthroughFrame, Pending, SealedValue, StackCipherText, Unspecified,
};

/// Seal the value. [`ciphertext()`] returns it.
///
/// `T` is the plaintext that the declaration states. `ciphertext()` states
/// none, so its `T` is [`Unstated`]. `ciphertext().of::<u32>()` states a
/// `u32`.
pub struct Ciphertext<T = Unstated>(PhantomData<fn() -> T>);

impl<T> Clone for Ciphertext<T> {
    fn clone(&self) -> Self {
        *self
    }
}

impl<T> Copy for Ciphertext<T> {}

impl Ciphertext {
    /// The same ciphertext, with the plaintext `T`. `of::<u32>()` seals a
    /// `u32`, and never a null. `of::<Option<u32>>()` seals a `u32` or a
    /// null.
    ///
    /// `T` is the Rust type of one kind of value ([`AsValueKind`]). A kind with
    /// no Rust type, such as `uint8`, cannot be stated.
    ///
    /// A stated plaintext changes three things:
    ///
    /// - The compiler checks the value given to `encrypt` against `T`. A
    ///   value is taken when it is stored as `T`. A `&str` and a newtype
    ///   over a `String` are stored as a `String`. A literal with no suffix
    ///   takes the type `T`: `of::<i64>()` takes `7`.
    /// - The compiler checks the type that `decrypt` opens into.
    /// - The declaration has a typed output. Its sealed value is an
    ///   [`output::Ciphertext<T, SealedValue>`](crate::output::Ciphertext).
    ///   A declaration that states no plaintext has no typed output.
    ///
    /// The value of a field of a record, or of an element of a sequence,
    /// is checked when the code runs. A value of another kind is refused
    /// with the reason `field_type`, before any key request. So is a null
    /// for a `T` that is not an `Option`.
    ///
    /// The data of the declaration states the plaintext too, with the
    /// `dynamic` feature. The data of `of::<Option<u32>>()` has
    /// `"plaintext": { "kind": "uint32", "nullable": true }`. The data of
    /// `of::<NonEmpty<String>>()` has the kind `string`. That data does not
    /// say that an empty value is refused.
    ///
    /// # A plaintext that is never empty
    ///
    /// The value of a [`NonEmpty<String>`](crate::NonEmpty) or a
    /// `NonEmpty<Vec<u8>>` is never empty. The sealed form is the same as for
    /// the `String` or the `Vec<u8>` inside. So the sealed form does not say
    /// whether the value can be empty.
    ///
    /// | The call | An empty field or element |
    /// |---|---|
    /// | `encrypt`, typed or not | Refused with the reason `field_type`, before any key request |
    /// | `decrypt_typed` | Refused with [`Error::OpenedType`], after the value is opened. The type of the struct field can be a `String` |
    /// | `decrypt` | Not refused by the declaration. A `String` field is `""`. A `NonEmpty<String>` field refuses it |
    ///
    /// A derived stored record takes the plaintext of a field from the
    /// plaintext struct. So a field that is a `String` has no check, at
    /// encryption or at decryption. An encrypted field of a derived stored
    /// record cannot be a `NonEmpty`, because its plaintext must have
    /// [`Zeroize`]. Check such a value before the call, or write the
    /// declaration by hand. A passthrough field can be a `NonEmpty`.
    ///
    /// `NonEmpty` has no [`Zeroize`], with these results:
    ///
    /// - One value alone does not decrypt into a `NonEmpty<String>`. A call
    ///   that does so does not compile. Decrypt it as a field of a struct.
    /// - A struct that derives `Zeroize` needs `#[zeroize(skip)]` on a
    ///   `NonEmpty` field. Then `zeroize()` leaves the decrypted value in
    ///   memory.
    ///
    /// So for a secret, keep the field of the struct a `String`, and state
    /// `NonEmpty<String>` in the declaration. For an ID that is in the
    /// clear, a `NonEmpty<String>` field is fine.
    pub fn of<T: AsValueKind>(self) -> Ciphertext<T> {
        Ciphertext(PhantomData)
    }
}

/// Seal the value, under the ciphertext context of the declaration.
///
/// A ciphertext is one cell of a table. The value is one scalar, such as
/// text or a number, or a null. The output is the sealed value, under the
/// key `c`.
///
/// # A null
///
/// Every null is sealed, and requests a key, as a value does. So a key
/// request does not show whether a value is a null.
/// [`EncryptNull::SEALED_NULL`](crate::EncryptNull::SEALED_NULL) of the
/// type says how its null is sealed.
///
/// | The value | What is stored under `c` |
/// |---|---|
/// | `None::<u32>`, or the `None` of another fixed-width type | A typed null, as long as a value of the type |
/// | `None::<bool>`, `None::<String>`, or the `None` of bytes or a JSON document | The null leaf, one byte: as long as a bool, an empty text, or empty bytes |
///
/// A ciphertext takes no sequence, no map, and no value in the clear. To
/// encrypt a sequence, such as a `Vec`, use
/// [`sequence()`](crate::encrypt::sequence()). To encrypt a value with
/// named fields, use [`record()`](crate::encrypt::record()).
///
/// A value of another shape is refused in one of these locations:
///
/// | Where the value is | When it is refused |
/// |---|---|
/// | The value given to [`encrypt`](crate::encrypt::EncryptionDeclaration::encrypt) | When the program compiles |
/// | The value of a record's field | When the code runs. The error names the field |
/// | An element of a sequence | When the code runs. The error names the element, and the field of the sequence |
/// | A value given to a dynamic declaration | When the code runs |
///
/// A refusal when the code runs has the reason `not_a_scalar`. No key is
/// requested.
///
/// A ciphertext needs a context. So this declaration cannot run until an
/// adapter gives it one, such as
/// [`path`](crate::encrypt::Declaration::path).
///
/// A ciphertext cannot be searched. To search, give it an index before its
/// path, such as `ciphertext().index(equality())`. The term of the index
/// is written beside `c`, from the same walk of the value. See
/// [`index`](crate::encrypt::Declaration::index).
pub fn ciphertext() -> Ciphertext {
    Ciphertext(PhantomData)
}

impl<T> PrivateTrait for Ciphertext<T> {}

/// The data of a ciphertext states its plaintext, when the ciphertext
/// states one. A declaration read back from the data takes the same
/// values.
impl<T: StatedKind> Declaration for Ciphertext<T> {
    type GivenPartitions = ();
    type GivenBinds = ();

    #[cfg(all(feature = "dynamic", feature = "test-support"))]
    fn to_dynamic(
        self,
        outer: OuterContext,
    ) -> Result<crate::dynamic::DynamicDeclaration, crate::dynamic::NotDynamic> {
        crate::dynamic::DynamicCiphertext::from_outer(&outer, StatedPlaintext::of::<T>())
            .map(crate::dynamic::DynamicDeclaration::Ciphertext)
    }
}

/// The sink of a ciphertext. It returns the value that the ciphertext will
/// seal.
///
/// A ciphertext seals one scalar, or a null. So this sink takes a scalar
/// or a null, and no sequence or map. What it returns cannot contain more
/// than one value.
///
/// To encrypt a sequence, use [`sequence()`](crate::encrypt::sequence()).
/// To encrypt a value with named fields, use
/// [`record()`](crate::encrypt::record()).
///
/// The sink checks each value against the plaintext that the declaration
/// states. A static declaration states it in its type. A dynamic
/// declaration states it in its data.
pub struct CiphertextSink(StatedPlaintext);

#[cfg(feature = "dynamic")]
impl CiphertextSink {
    /// The sink of a ciphertext of `plaintext`.
    pub(crate) fn of(plaintext: StatedPlaintext) -> Self {
        Self(plaintext)
    }
}

/// What a ciphertext keeps from the walk of its value, until it seals it.
///
/// Only the sink of a ciphertext makes one, when the walk gives it a scalar
/// or a null. The plaintext in it is wiped when it is dropped.
pub struct CiphertextStaged(Plaintext);

impl CiphertextStaged {
    /// The plaintext of `leaf`, the node that the encrypting sink of
    /// `recipher-aead` wrote for one scalar or one null.
    ///
    /// That sink is the only code that writes the bytes of a leaf. The
    /// sink returns a tree. So this function takes the one plaintext out
    /// of the tree.
    fn from_leaf(leaf: Node<Plaintext>) -> Result<Self, WalkError> {
        match leaf {
            CipherText::Single(plaintext) => Ok(Self(plaintext)),
            // The encrypting sink writes a scalar or a null as one leaf.
            // Any other node is refused, so that no sequence or map is kept.
            _ => Err(not_a_scalar()),
        }
    }
}

/// The error for a value that is not a scalar or a null.
pub(crate) fn not_a_scalar() -> WalkError {
    EncryptError::Shape(Refusal::new(
        Unencryptable::NotAScalar,
        Location::new(Vec::new()),
    ))
}

/// The error for a scalar that an index does not take. An order index
/// gives it for a scalar that does not convert to the declared type. The
/// match index gives it for a scalar that is not text.
pub(crate) fn wrong_type() -> WalkError {
    EncryptError::Shape(Refusal::new(
        Unencryptable::WrongType,
        Location::new(Vec::new()),
    ))
}

/// A ciphertext takes a scalar or a null. `checked()` returns a sink that
/// accepts a value of every shape when the program compiles. When the code
/// runs, that sink refuses every other shape as not a scalar.
impl Sink for CiphertextSink {
    type Ok = CiphertextStaged;
    type Error = WalkError;
    type Checked = Checked<Self, ScalarOrNullOnly>;

    fn checked(self) -> Self::Checked {
        Checked::refusing(self, |_| not_a_scalar())
    }
}

/// A ciphertext of a stated type refuses a scalar of another kind, as
/// `wrong_type`. The compiler has refused it already, unless the value is
/// the value of a field or of an element.
///
/// A host walks its null as the scalar `(None, Physical::Null)`. A
/// ciphertext of a stated type takes it as a call to `null`.
impl TakesScalar for CiphertextSink {
    fn scalar(
        self,
        ty: Option<Logical>,
        value: Physical<'_>,
    ) -> Result<CiphertextStaged, WalkError> {
        if self.0.reads_as_null(ty, &value) {
            return self.null();
        }
        if !self.0.takes(ty, &value) {
            return Err(wrong_type());
        }
        EncryptSink::<Unspecified>::new()
            .scalar(ty, value)
            .and_then(CiphertextStaged::from_leaf)
    }
}

/// A ciphertext of a plaintext that is never a null refuses every null, as
/// `wrong_type`. A ciphertext of an `Option` of a stated type seals a null
/// with no type of its own as the null of the stated kind. So the null of
/// a fixed-width kind is as long as its value. The typed null of another
/// type is refused.
impl TakesNull for CiphertextSink {
    fn null(self) -> Result<CiphertextStaged, WalkError> {
        let sink = EncryptSink::<Unspecified>::new();
        match self.0.untyped_null() {
            Some(SealedNull::Plain) => sink.null(),
            Some(SealedNull::Typed(ty)) => sink.typed_null(ty),
            None => return Err(wrong_type()),
        }
        .and_then(CiphertextStaged::from_leaf)
    }

    fn typed_null(self, ty: FixedType) -> Result<CiphertextStaged, WalkError> {
        if !self.0.takes_typed_null(ty) {
            return Err(wrong_type());
        }
        EncryptSink::<Unspecified>::new()
            .typed_null(ty)
            .and_then(CiphertextStaged::from_leaf)
    }
}

impl<T: StatedKind> EncryptFold for Ciphertext<T> {
    /// The plaintext of the one scalar or null.
    type StagedPlaintext = CiphertextStaged;
    type Sink<'s> = CiphertextSink;

    fn sink(&self) -> CiphertextSink {
        CiphertextSink(StatedPlaintext::of::<T>())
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
        let CiphertextStaged(plaintext) = staged;
        Under::new(outer)
            .map(|under| {
                // Sealing takes a tree. A ciphertext gives it a tree of one
                // leaf.
                seal_pending(
                    cipher,
                    CipherText::Single(plaintext),
                    under.aad,
                    under.descriptor,
                )
                .under_context(under.context.clone(), under.context)
                .map(move |sealed| outputs::with_labels(outputs::ciphertext(sealed), under.labels))
            })
            .unwrap_or_else(|error| Pending::failed(cipher, error))
    }
}

/// A ciphertext encrypts one scalar, or an `Option` of one. The compiler
/// checks the walk of the value against a sink that takes a scalar and a
/// null, and nothing else.
// The compiler reports this impl's own bound, with the text of the trait,
// and does not go on to the bound inside it.
#[diagnostic::do_not_recommend]
impl<V> Encrypts<V> for Ciphertext
where
    V: ScalarOrNull,
{
    fn stage(&self, value: V) -> Result<CiphertextStaged, StageError> {
        value
            .visit_scalar_or_null(self.sink())
            .map_err(StageError::of)
    }
}

/// A ciphertext of a stated type `T` encrypts a value of `T`
/// ([`ValueOf`]). A ciphertext of `Option<T>` takes an `Option` too. The
/// type comes from the declaration, and never from the value.
impl<T, V> Encrypts<V> for Ciphertext<T>
where
    T: AsValueKind + StatedKind,
    V: ScalarOrNull + ValueOf<T>,
{
    fn stage(&self, value: V) -> Result<CiphertextStaged, StageError> {
        value
            .visit_scalar_or_null(self.sink())
            .map_err(StageError::of)
    }
}

/// A ciphertext decrypts into a type that is built from one scalar, or
/// into an `Option` of one.
// The compiler reports this impl's own bound, with the text of the trait,
// and does not go on to the bound inside it.
#[diagnostic::do_not_recommend]
impl<T> Decrypts<T> for Ciphertext
where
    T: Decrypt + Zeroize,
    T::Sink: TakesScalar,
{
    type Opened = WalkOpened;
}

/// A ciphertext of a stated type `T` decrypts into a type that is stored
/// as `T`, or into an `Option` of one ([`OpensInto`]). The type must have
/// [`Zeroize`]. So one value alone does not decrypt into a
/// [`NonEmpty`](crate::NonEmpty).
impl<T, X> Decrypts<X> for Ciphertext<T>
where
    T: AsValueKind,
    X: Decrypt + Zeroize + OpensInto<T>,
    X::Sink: TakesScalar,
{
    type Opened = WalkOpened;
}

impl<T: StatedKind> DecryptFold for Ciphertext<T> {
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
        outputs::split_ciphertext(encrypted)
            .and_then(|(sealed, labels)| {
                Under::new(outer.with_labels_read(labels)).map(|under| (sealed, under))
            })
            .map(|(sealed, under)| {
                open_plaintext_pending(cipher.clone(), sealed, under.aad, under.descriptor)
                    .under_context(under.context.clone(), under.context)
            })
            .unwrap_or_else(|error| Pending::failed(cipher, error))
    }
}

/// The typed output of one value: the sealed scalar, with the labelled
/// path segments and the labels of the enclosing context. A ciphertext has
/// no term. Only a ciphertext that states its plaintext has a typed output.
#[diagnostic::do_not_recommend]
impl<T: AsValueKind, PATH, LABELS> DeclaredOutput<PATH, LABELS> for Ciphertext<T> {
    type Output = Encrypted<crate::output::Ciphertext<T, SealedValue>, HNil, LABELS>;
}

/// A ciphertext seals under the same context as on the tree route. Each
/// adapter has taken its given value, so the lists of the given values are
/// empty.
#[diagnostic::do_not_recommend]
impl<T, PATH, LABELS> EncryptOutputFold<PATH, LABELS, ((), ())> for Ciphertext<T>
where
    T: AsValueKind + StatedKind,
    PATH: IntoStoredPath,
    LABELS: MaybeSend,
{
    fn fold_encrypt_output<'a, K>(
        self,
        staged: Self::StagedPlaintext,
        cipher: &'a KeysetCipher<'_, K>,
        enclosing: EnclosingContext<PATH, LABELS, ((), ())>,
    ) -> Pending<'a, Self::Output, K>
    where
        K: 'static,
        Self::Output: MaybeSend + 'a,
    {
        let EnclosingContext {
            context,
            path,
            labels,
            ..
        } = enclosing;
        let path = path.into_stored_path();
        self.seal_scalar(staged, cipher, context)
            .try_map(move |scalar| {
                // The sink took only a value of `T`, so the leaf has the
                // length of `T`. A refusal here is a fault of the engine.
                crate::output::Ciphertext::try_from_leaf(scalar)
                    .map(|scalar| Encrypted::from_parts(scalar, path, HNil, labels))
                    .map_err(|_| refusal::Error::Internal.into())
            })
    }
}

/// A ciphertext reads its labels from the types of the output, with the
/// checks that the tree route makes on the stored copies.
///
/// An empty value is refused when `T` is a [`NonEmpty`](crate::NonEmpty),
/// whatever type the value opens into. The tree route has no such check.
#[diagnostic::do_not_recommend]
impl<T: AsValueKind, PATH, LABELS> DecryptOutputFold<PATH, LABELS> for Ciphertext<T>
where
    LABELS: LabelContexts,
{
    type Expected = HNil;

    fn fold_decrypt_output<'a, K>(
        self,
        stored: Self::Output,
        cipher: CipherRef<'a, K>,
        outer: OuterContext,
    ) -> Pending<'a, Node<Plaintext>, K>
    where
        K: 'a,
    {
        let (sealed, path, HNil, labels) = stored.into_parts();
        self.open_scalar(
            sealed.into_leaf(),
            cipher,
            outer.with_typed_labels_read(path, labels.into_contexts()),
        )
        .try_map(|opened| StatedPlaintext::of::<T>().opened_not_empty(opened))
    }
}

/// The steps of the typed route that do not depend on the plaintext. The
/// typed routes of a static and of a dynamic declaration both call them.
/// So the two seal under the same descriptor and AAD, and make the same key
/// requests.
impl<T> Ciphertext<T> {
    /// The leaf that `staged` seals into, under the context of `outer`.
    ///
    /// # Errors
    ///
    /// The refusals of the context, before any key request. See `Under::new`.
    pub(crate) fn seal_scalar<'a, K>(
        self,
        staged: CiphertextStaged,
        cipher: &'a KeysetCipher<'_, K>,
        outer: OuterContext,
    ) -> Pending<'a, SealedValue, K>
    where
        K: 'static,
    {
        let CiphertextStaged(plaintext) = staged;
        Under::new(outer)
            .map(|under| {
                seal_pending(
                    cipher,
                    CipherText::Single(plaintext),
                    under.aad,
                    under.descriptor,
                )
                .under_context(under.context.clone(), under.context)
                .try_map(|sealed| match sealed {
                    CipherText::Single(scalar) => Ok(scalar),
                    // One plaintext seals into one leaf.
                    _ => Err(refusal::Error::Internal.into()),
                })
            })
            .unwrap_or_else(|error| Pending::failed(cipher, error))
    }

    /// The plaintext of `sealed`, opened under the context of `outer`.
    /// `outer` has each label of the typed output read already.
    ///
    /// # Errors
    ///
    /// The refusals of the context and of each label, before any key
    /// request. See `Under::new`.
    pub(crate) fn open_scalar<'a, K>(
        self,
        sealed: SealedValue,
        cipher: CipherRef<'a, K>,
        outer: OuterContext,
    ) -> Pending<'a, Node<Plaintext>, K>
    where
        K: 'a,
    {
        Under::new(outer)
            .map(|under| {
                open_plaintext_pending(
                    cipher.clone(),
                    CipherText::Single(sealed),
                    under.aad,
                    under.descriptor,
                )
                .under_context(under.context.clone(), under.context)
            })
            .unwrap_or_else(|error| Pending::failed(cipher, error))
    }
}

/// What a ciphertext is sealed and opened under.
///
/// Sealing and opening both read it from the outer context, here. So the
/// two use the same descriptor and the same AAD.
struct Under {
    /// The context of the ciphertext.
    context: ContextPiece<'static>,
    /// What the data keys are requested under.
    descriptor: Descriptor,
    /// What each leaf's AAD is derived from.
    aad: Context<'static>,
    /// The node of each label of the context, with its key.
    labels: Vec<(&'static str, PassthroughFrame)>,
}

impl Under {
    /// # Errors
    ///
    /// - An `EmptyError` when the ciphertext context has no component. A
    ///   declaration that can run has a component in it. So this refusal is for
    ///   an `OuterContext` that this crate made with no component.
    /// - [`Error::DescriptorTooLong`] when the descriptor of the context is
    ///   too long.
    /// - `label_kind` when the value of a label has no frame. No public
    ///   call reaches this refusal: the compiler refuses a label whose
    ///   value has no frame. See
    ///   [`OuterContext::label_frames`].
    fn new(outer: OuterContext) -> Result<Self, Error> {
        outer.check()?;
        let context = outer
            .ciphertext()
            .ok_or_else(|| Error::Other(Box::new(EmptyError)))?;
        let descriptor = Descriptor::from_piece(&context);
        descriptor.check()?;
        let aad = context.clone().into_aad().into_owned();
        let labels = outer.label_frames()?;
        Ok(Self {
            context,
            descriptor,
            aad,
            labels,
        })
    }
}

/// A ciphertext takes a path. A partition or a bind needs a path before
/// it, so a ciphertext with no path takes neither.
impl<T: StatedKind> PathDeclaration for Ciphertext<T> {}

/// The first segment of a path can be a label, or not.
impl<T: StatedKind, Segment> PathLabelling<Segment> for Ciphertext<T> {}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cipher::walk_opened;
    use crate::error::refusal::Reason;
    use crate::kms::FakeDataKeySource;
    use crate::tests::{cipher, with_paths};
    use crate::{Encrypt, StackCipher};

    // A declaration that can run has a component in its context, so no public
    // call reaches these cases. The tests call the steps themselves.

    /// The outer context of a declaration with the one path `users`.
    fn users() -> OuterContext {
        with_paths(["users"])
    }

    /// The value 7, sealed with `outer`.
    async fn seal(
        cipher: &StackCipher<FakeDataKeySource>,
        outer: OuterContext,
    ) -> Result<StackCipherText, Error> {
        let declaration = ciphertext();
        let staged = 7u64
            .visit(declaration.sink().checked())
            .expect("the walk should take the value");
        declaration
            .fold_encrypt(staged, &cipher.default_keyset(), outer)
            .await
    }

    mod given_a_walked_value {
        use super::*;

        #[tokio::test]
        async fn gives_one_output_under_c() {
            let cipher = cipher().await;

            let encrypted = seal(&cipher, users())
                .await
                .expect("the value should be sealed");

            let keys: Vec<&str> = match &encrypted {
                CipherText::Map(outputs) => outputs.iter().map(|(key, _)| key.as_str()).collect(),
                _ => Vec::new(),
            };
            assert_eq!(keys, ["c"], "the sealed value should be the one output");
        }

        #[tokio::test]
        async fn seals_under_the_ciphertext_context() {
            let cipher = cipher().await;

            let encrypted = seal(&cipher, users())
                .await
                .expect("the value should be sealed");

            let sealed = crate::tests::sealed_node(encrypted);
            let opened: Result<u64, _> = cipher.decrypt(sealed, "users").await;
            assert_eq!(
                opened.expect("`users` should open the ciphertext"),
                7,
                "the value should be sealed under the context it was handed"
            );
        }
    }

    mod given_a_context_with_labels {
        use recipher_aead::plaintext::Encrypt;
        use recipher_aead::{to_frame, OwnedFrame};

        use super::*;
        use crate::context::{label, IntoPath as _};
        use crate::context::{TenantId, UniqueId};
        use crate::encrypt::{Bind, Partition};
        use crate::segment;

        /// The frame that a Rust value has.
        fn frame_in_rust(value: impl Encrypt) -> Vec<u8> {
            let buffer = to_frame(value).expect("the value should have a frame");
            let frame = OwnedFrame::from_buffer(buffer).expect("the frame should be whole");
            frame.frame().as_bytes().to_vec()
        }

        /// The outer context of
        /// `.path(label(users)).path(label(email)).partition(label(TenantId(42))).bind(label(UniqueId(9)))`.
        /// The adapter of the last call runs first.
        fn labelled() -> OuterContext {
            let outer = Bind((), label(UniqueId(9u128)))
                .inside(OuterContext::empty())
                .1;
            let outer = Partition((), label(TenantId(42u64))).inside(outer).1;
            let outer = label(segment!("email")).preceding(outer);
            label(segment!("users")).preceding(outer)
        }

        /// Each output of `encrypted`: its key, and its frame when it is a
        /// label.
        fn outputs(encrypted: StackCipherText) -> Vec<(String, Option<Vec<u8>>)> {
            match encrypted {
                CipherText::Map(outputs) => outputs
                    .into_iter()
                    .map(|(key, node)| match node {
                        CipherText::Label(frame) => (key, Some(frame.0)),
                        _ => (key, None),
                    })
                    .collect(),
                other => panic!("expected a map of outputs, got: {other:?}"),
            }
        }

        #[tokio::test]
        async fn writes_one_node_for_each_label_after_the_ciphertext() {
            let cipher = cipher().await;

            let encrypted = seal(&cipher, labelled())
                .await
                .expect("the value should be sealed");

            assert_eq!(
                outputs(encrypted),
                [
                    ("c".to_owned(), None),
                    (
                        "path".to_owned(),
                        Some(frame_in_rust(vec!["users", "email"]))
                    ),
                    ("tenant_id".to_owned(), Some(frame_in_rust(42u64))),
                    ("unique_id".to_owned(), Some(frame_in_rust(9u128))),
                ],
                "each label should be a node with the frame of its value"
            );
        }

        #[tokio::test]
        async fn seals_under_the_context_that_it_has_with_no_label() {
            let cipher = cipher().await;
            let plain = Bind((), UniqueId(9u128)).inside(OuterContext::empty()).1;
            let plain = Partition((), TenantId(42u64)).inside(plain).1;
            let plain = segment!("email").preceding(plain);
            let plain = segment!("users").preceding(plain);
            let encrypted = seal(&cipher, labelled())
                .await
                .expect("the value should be sealed");

            let opened = ciphertext()
                .fold_decrypt(encrypted, (&cipher).into(), plain)
                .await
                .and_then(walk_opened::<u64>);

            assert_eq!(
                opened.ok(),
                Some(7),
                "a label should not change the context of the ciphertext"
            );
        }

        #[tokio::test]
        async fn refuses_a_label_with_a_value_that_has_no_frame() {
            let cipher = cipher().await;
            let outer = users().preceded_by_bind(Some(ContextPiece::Unit), Some("unique_id"));

            let refused = seal(&cipher, outer).await;

            let reason = match &refused {
                Err(Error::Input(refusal)) => refusal.reason(),
                _ => None,
            };
            assert_eq!(
                reason,
                Some(Reason::LabelKind),
                "a label with no frame should be refused, got: {refused:?}"
            );
        }
    }

    mod given_the_sink {
        use super::*;

        /// What the sink returns when it is given `value`.
        fn kept(value: impl Encrypt) -> Result<CiphertextStaged, WalkError> {
            value.visit(ciphertext().sink().checked())
        }

        #[test]
        fn keeps_one_plaintext_for_a_scalar() {
            assert!(
                matches!(kept(7u64), Ok(CiphertextStaged(_))),
                "the sink should take a scalar and keep one plaintext"
            );
        }

        #[test]
        fn keeps_one_plaintext_for_a_typed_null() {
            assert!(
                matches!(kept(Option::<u64>::None), Ok(CiphertextStaged(_))),
                "the sink should take a null and keep the plaintext of the null"
            );
        }

        #[test]
        fn keeps_one_plaintext_for_the_null_of_a_bool() {
            assert!(
                matches!(kept(Option::<bool>::None), Ok(CiphertextStaged(_))),
                "the sink should take a null and keep the plaintext of the null leaf"
            );
        }

        #[test]
        fn keeps_one_plaintext_for_a_null_of_text() {
            assert!(
                matches!(kept(Option::<String>::None), Ok(CiphertextStaged(_))),
                "the sink should take a null and keep the plaintext of the null leaf"
            );
        }

        #[test]
        fn refuses_a_sequence() {
            assert!(
                kept(vec![7u64, 8]).is_err(),
                "the sink should refuse a sequence"
            );
        }
    }

    mod given_a_null_of_text {
        use super::*;
        use crate::context::{label, IntoPath as _};
        use crate::segment;

        /// The outputs of `None::<String>`, folded under `outer`.
        async fn fold_none(
            cipher: &StackCipher<FakeDataKeySource>,
            outer: OuterContext,
        ) -> Result<StackCipherText, Error> {
            let declaration = ciphertext();
            let staged = None::<String>
                .visit(declaration.sink().checked())
                .expect("the walk should take the null");
            declaration
                .fold_encrypt(staged, &cipher.default_keyset(), outer)
                .await
        }

        #[tokio::test]
        async fn writes_the_sealed_null_and_the_label() {
            let cipher = cipher().await;
            let outer = label(segment!("users")).preceding(OuterContext::empty());

            let folded = fold_none(&cipher, outer)
                .await
                .expect("the null should fold");

            let keys: Vec<&str> = match &folded {
                CipherText::Map(outputs) => outputs.iter().map(|(key, _)| key.as_str()).collect(),
                _ => Vec::new(),
            };
            assert_eq!(
                keys,
                ["c", "path"],
                "a null of text should be sealed under `c`, with its label, got: {folded:?}"
            );
        }

        #[tokio::test]
        async fn is_refused_for_a_context_with_no_component() {
            let cipher = cipher().await;

            let refused = fold_none(&cipher, OuterContext::empty()).await.err();

            assert!(
                matches!(&refused, Some(Error::Other(error)) if error.is::<EmptyError>()),
                "a declaration should be refused for its context whatever its value, got: {refused:?}"
            );
        }

        #[tokio::test]
        async fn decrypts_into_none() {
            let cipher = cipher().await;
            let encrypted = fold_none(&cipher, users())
                .await
                .expect("the null should fold");

            let opened = ciphertext()
                .fold_decrypt(encrypted, (&cipher).into(), users())
                .await
                .and_then(walk_opened::<Option<String>>);

            assert_eq!(
                opened.ok(),
                Some(None),
                "the sealed null of text should decrypt into `None`"
            );
        }
    }

    mod given_a_context_with_no_component {
        use super::*;

        #[tokio::test]
        async fn refuses_to_seal() {
            let cipher = cipher().await;

            let refused = seal(&cipher, OuterContext::empty()).await.err();

            assert!(
                matches!(&refused, Some(Error::Other(error)) if error.is::<EmptyError>()),
                "expected an `EmptyError`, got: {refused:?}"
            );
        }

        #[tokio::test]
        async fn refuses_to_open() {
            let cipher = cipher().await;
            let encrypted = seal(&cipher, users())
                .await
                .expect("the value should be sealed");

            let refused = ciphertext()
                .fold_decrypt(encrypted, (&cipher).into(), OuterContext::empty())
                .await
                .err();

            assert!(
                matches!(&refused, Some(Error::Other(error)) if error.is::<EmptyError>()),
                "expected an `EmptyError`, got: {refused:?}"
            );
        }
    }

    mod given_an_encrypted_value {
        use super::*;

        #[tokio::test]
        async fn opens_the_value_that_was_sealed() {
            let cipher = cipher().await;
            let encrypted = seal(&cipher, users())
                .await
                .expect("the value should be sealed");

            let opened = ciphertext()
                .fold_decrypt(encrypted, (&cipher).into(), users())
                .await
                .expect("the same context should open the value");

            let value: Option<u64> = walk_opened(opened).ok();
            assert_eq!(
                value,
                Some(7),
                "the opened value should be the sealed value"
            );
        }

        #[tokio::test]
        async fn does_not_open_under_another_context() {
            let cipher = cipher().await;
            let encrypted = seal(&cipher, users())
                .await
                .expect("the value should be sealed");
            let teams = with_paths(["teams"]);

            let refused = ciphertext()
                .fold_decrypt(encrypted, (&cipher).into(), teams)
                .await
                .err();

            assert!(
                matches!(refused, Some(Error::Aead)),
                "expected `Error::Aead`, got: {refused:?}"
            );
        }
    }

    mod given_no_ciphertext_output {
        use super::*;

        #[tokio::test]
        async fn refuses_to_open() {
            let cipher = cipher().await;
            let encrypted = CipherText::Map(Vec::new());

            let refused = ciphertext()
                .fold_decrypt(encrypted, (&cipher).into(), users())
                .await
                .err();

            let reason = match &refused {
                Some(Error::Input(refusal)) => refusal.reason(),
                _ => None,
            };
            assert_eq!(
                reason,
                Some(Reason::NoCiphertextNode),
                "an encrypted value with no `c` should be refused, got: {refused:?}"
            );
        }
    }
}
