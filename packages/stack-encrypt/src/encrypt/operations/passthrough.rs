//! The [`passthrough()`] operation.

use core::marker::PhantomData;

use recipher_aead::frame::OwnedFrameSink;
use recipher_aead::output::HNil;
use recipher_aead::plaintext::{
    AsValueKind, Checked, FixedType, Logical, Physical, ScalarOrNullOnly, Sink, TakesNull,
    TakesScalar,
};
use recipher_aead::{Decrypt, Encrypt, EncryptSink, Node, OwnedFrame, Plaintext, ScalarOrNull};
use zeroize::Zeroize;

use super::ciphertext::{not_a_scalar, wrong_type};
use crate::__private::PrivateTrait;
use crate::cipher::{walk_opened, CipherRef};
use crate::context::OuterContext;
use crate::decrypt::{DecryptFold, DecryptionDeclaration, Decrypts, WalkOpened};
use crate::encrypt::traits::StageError;
use crate::encrypt::{
    outputs, Declaration, DeclaredOutput, DecryptOutputFold, EnclosingContext, EncryptFold,
    EncryptOutputFold, EncryptionDeclaration, Encrypts, OpensInto, PathLabelling, StatedPlaintext,
    Unstated, ValueOf, WalkError,
};
use crate::error::refusal::{self, Reason};
use crate::kms::MaybeSend;
use crate::output;
use crate::{Error, KeysetCipher, PassthroughFrame, Pending, StackCipherText, Unspecified};

/// Keep the value in the clear. [`passthrough()`] returns it.
///
/// `T` is the plaintext that the passthrough states. `passthrough()`
/// states none, so its `T` is [`Unstated`]. `passthrough().of::<u64>()`
/// states a `u64`.
///
/// The plaintext is a value in it too, so the sink and the data form read it
/// with no bound on `T`.
pub struct Passthrough<T = Unstated>(StatedPlaintext, PhantomData<fn() -> T>);

impl<T> Clone for Passthrough<T> {
    fn clone(&self) -> Self {
        *self
    }
}

impl<T> Copy for Passthrough<T> {}

impl Passthrough {
    /// The same passthrough, with the plaintext `T`. `of::<u64>()` keeps a
    /// `u64`, and never a null. `of::<Option<u64>>()` keeps a `u64` or a
    /// null.
    ///
    /// `T` is the Rust type of one kind of value ([`AsValueKind`]): a
    /// scalar, or an `Option` of one. A passthrough of a sequence or a
    /// struct states no plaintext.
    ///
    /// A stated plaintext changes three things:
    ///
    /// - The value is kept as a `T`, with no frame. The compiler checks the
    ///   value given to `encrypt` against `T`.
    /// - The value of a field of a record is checked when the code runs. A
    ///   value of another kind is refused with the reason `field_type`. So
    ///   is a null for a `T` that is not an `Option`. So is an empty value
    ///   for a [`NonEmpty<String>`](crate::NonEmpty) or a
    ///   `NonEmpty<Vec<u8>>`.
    /// - The declaration has a typed output: an
    ///   [`output::Passthrough<T>`](crate::output::Passthrough), the value
    ///   itself. A passthrough that states no plaintext has no typed
    ///   output.
    ///
    /// The data form of a passthrough has the stated plaintext:
    /// `{ "passthrough": { "plaintext": { "kind": "uint64" } } }`. A
    /// declaration read back from that data takes the same values. An empty
    /// value is the one exception: the data of `of::<NonEmpty<String>>()` has
    /// the kind `string`. That data does not say that an empty value is
    /// refused.
    ///
    /// The value is not encrypted and not authenticated, as with
    /// [`passthrough()`].
    ///
    /// # A plaintext that is never empty
    ///
    /// An ID in the clear can be a `NonEmpty<String>`, in the declaration and
    /// in the struct. A `NonEmpty` has no [`Zeroize`], with these results:
    ///
    /// - One value alone does not decrypt into a `NonEmpty<String>`. A call
    ///   that does so does not compile. Decrypt it as a field of a struct.
    /// - A struct that derives `Zeroize` needs `#[zeroize(skip)]` on a
    ///   `NonEmpty` field. Then `zeroize()` leaves the value in memory. So
    ///   do not use a `NonEmpty` field for a secret.
    ///
    /// The typed output has a `T`, so it is never empty. A decryption that is
    /// not typed reads the stored frame. The declaration does not check there
    /// that the value is not empty. A `NonEmpty<String>` field refuses an
    /// empty value. A `String` field takes one.
    pub fn of<T>(self) -> Passthrough<T>
    where
        T: AsValueKind,
    {
        Passthrough(StatedPlaintext::of::<T>(), PhantomData)
    }
}

/// Keep the value in the clear.
///
/// The output is the value's frame, under the key `passthrough`. It is
/// **not encrypted and not authenticated**. Nothing ties it to the
/// ciphertexts beside it. So anyone who can write the encrypted record can
/// change this value, and no check finds the change.
///
/// To keep a value readable and find a change to it, seal the value, and
/// give it an equality index for lookup.
///
/// This declaration has no context. So it takes no path, and it can run
/// as it is.
///
/// Decryption reads the value back from the frame. It requests no key,
/// and it checks nothing: the value is what the encrypted value has now.
///
/// A passthrough that states its plaintext with
/// [`of`](Passthrough::of) has a typed output.
pub fn passthrough() -> Passthrough {
    Passthrough(StatedPlaintext::of::<Unstated>(), PhantomData)
}

impl<T> PrivateTrait for Passthrough<T> {}

impl<T> Declaration for Passthrough<T> {
    type GivenPartitions = ();
    type GivenBinds = ();

    /// The data form of a passthrough, with its stated plaintext if it has
    /// one.
    #[cfg(all(feature = "dynamic", feature = "test-support"))]
    fn to_dynamic(
        self,
        _: crate::context::OuterContext,
    ) -> Result<crate::dynamic::DynamicDeclaration, crate::dynamic::NotDynamic> {
        Ok(crate::dynamic::DynamicDeclaration::Passthrough(
            crate::dynamic::DynamicPassthrough::of(self.0),
        ))
    }
}

/// A passthrough that states no plaintext stages the frame of the value.
/// The sink writes the frame and checks it, so the fold has a whole frame.
impl EncryptFold for Passthrough {
    type StagedPlaintext = OwnedFrame;
    type Sink<'s> = OwnedFrameSink<WalkError>;

    fn sink(&self) -> OwnedFrameSink<WalkError> {
        OwnedFrameSink::new()
    }

    fn fold_encrypt<'a, K>(
        self,
        staged: Self::StagedPlaintext,
        cipher: &'a KeysetCipher<'_, K>,
        _: OuterContext,
    ) -> Pending<'a, StackCipherText, K>
    where
        K: 'static,
    {
        Pending::ready(cipher, Ok(outputs::passthrough(frame_of_staged(staged))))
    }
}

/// A passthrough of a stated plaintext stages the value as a `T`. Its sink
/// builds the `T` from the walk, so no frame is written.
impl<T> EncryptFold for Passthrough<T>
where
    T: AsValueKind + Encrypt + Decrypt,
{
    type StagedPlaintext = T;
    type Sink<'s> = PassthroughSink<T>;

    fn sink(&self) -> PassthroughSink<T> {
        PassthroughSink::new(self.0)
    }

    /// The tree route stores a frame. So it writes the frame of the value,
    /// under the key `passthrough`.
    fn fold_encrypt<'a, K>(
        self,
        staged: T,
        cipher: &'a KeysetCipher<'_, K>,
        _: OuterContext,
    ) -> Pending<'a, StackCipherText, K>
    where
        K: 'static,
    {
        let frame = staged
            .visit(OwnedFrameSink::<WalkError>::new())
            .map(|staged| outputs::passthrough(frame_of_staged(staged)))
            .map_err(|error| StageError::of(error).into());
        Pending::ready(cipher, frame)
    }
}

/// The sink of a passthrough of a stated plaintext `T`. It returns the `T`
/// that the walk gives.
///
/// The sink checks each value against the plaintext that `T` states, as
/// the sink of a ciphertext does. Then the sink of `T` builds the value. A
/// value of another kind, or a null that `T` does not take, is refused
/// with the reason `field_type`. The sink takes a scalar or a null, and no
/// sequence or map.
pub struct PassthroughSink<T>(StatedPlaintext, PhantomData<fn() -> T>);

impl<T> PassthroughSink<T> {
    /// The sink of a passthrough of `plaintext`, which builds a `T`.
    pub(crate) fn new(plaintext: StatedPlaintext) -> Self {
        Self(plaintext, PhantomData)
    }
}

/// A passthrough of a stated plaintext takes a scalar or a null. `checked()`
/// returns a sink that refuses every other shape as not a scalar.
impl<T> Sink for PassthroughSink<T>
where
    T: Decrypt,
{
    type Ok = T;
    type Error = WalkError;
    type Checked = Checked<Self, ScalarOrNullOnly>;

    fn checked(self) -> Self::Checked {
        Checked::refusing(self, |_| not_a_scalar())
    }
}

impl<T> TakesScalar for PassthroughSink<T>
where
    T: Decrypt,
{
    fn scalar(self, ty: Option<Logical>, value: Physical<'_>) -> Result<T, WalkError> {
        if self.0.reads_as_null(ty, &value) {
            return self.null();
        }
        if !self.0.takes(ty, &value) {
            return Err(wrong_type());
        }
        T::sink()
            .checked()
            .scalar(ty, value)
            .map_err(|_| wrong_type())
    }
}

impl<T> TakesNull for PassthroughSink<T>
where
    T: Decrypt,
{
    fn null(self) -> Result<T, WalkError> {
        if self.0.untyped_null().is_none() {
            return Err(wrong_type());
        }
        T::sink().checked().null().map_err(|_| wrong_type())
    }

    fn typed_null(self, ty: FixedType) -> Result<T, WalkError> {
        if !self.0.takes_typed_null(ty) {
            return Err(wrong_type());
        }
        T::sink().checked().typed_null(ty).map_err(|_| wrong_type())
    }
}

/// The typed output of a passthrough of a stated plaintext `T` is the
/// value, with no labelled path and no label around it.
///
/// A record folds each field with empty lists of labelled segments and
/// labels. So a passthrough field of a record has an
/// `Entry<output::Passthrough<T>>`, such as the `id` of a stored record.
///
/// The impls take only empty lists. A passthrough takes no path, no
/// partition, and no bind, so no label is around one. The impls state the
/// same rule: a value in the clear has no place to store a label.
impl<T> DeclaredOutput<HNil, HNil> for Passthrough<T>
where
    T: AsValueKind,
{
    type Output = output::Passthrough<T>;
}

/// The typed fold gives the staged value as it is. It requests no key
/// and writes no frame.
impl<T> EncryptOutputFold<HNil, HNil, ((), ())> for Passthrough<T>
where
    T: AsValueKind + Encrypt + Decrypt,
{
    fn fold_encrypt_output<'a, K>(
        self,
        staged: T,
        cipher: &'a KeysetCipher<'_, K>,
        _: EnclosingContext<HNil, HNil, ((), ())>,
    ) -> Pending<'a, output::Passthrough<T>, K>
    where
        K: 'static,
        Self::Output: MaybeSend + 'a,
    {
        Pending::ready(cipher, Ok(output::Passthrough::new(staged)))
    }
}

/// The typed fold gives the value as the tree of plaintext that an opened
/// ciphertext is. No frame is parsed. A passthrough has no label, so a
/// call expects none for it.
impl<T> DecryptOutputFold<HNil, HNil> for Passthrough<T>
where
    T: AsValueKind + Encrypt + Decrypt,
{
    type Expected = HNil;

    fn fold_decrypt_output<'a, K>(
        self,
        stored: output::Passthrough<T>,
        cipher: CipherRef<'a, K>,
        _: OuterContext,
    ) -> Pending<'a, Node<Plaintext>, K>
    where
        K: 'a,
    {
        Pending::ready(cipher, plaintext_of_value(stored.into_value()))
    }
}

/// A passthrough takes no path. So only
/// [`PathDeclaration`](crate::encrypt::PathDeclaration) refuses one.
impl<T, Segment> PathLabelling<Segment> for Passthrough<T> {}

/// A passthrough has no context to need. So it can encrypt.
impl<T> EncryptionDeclaration for Passthrough<T> where Self: EncryptFold {}

/// A passthrough that states no plaintext takes a value of any shape.
impl<V> Encrypts<V> for Passthrough
where
    V: Encrypt,
{
    fn stage(&self, value: V) -> Result<OwnedFrame, StageError> {
        value.visit(self.sink()).map_err(StageError::of)
    }
}

/// A passthrough of a stated plaintext `T` takes a value of `T`
/// ([`ValueOf`]). A passthrough of `Option<T>` takes an `Option` too.
impl<T, V> Encrypts<V> for Passthrough<T>
where
    T: AsValueKind + Encrypt + Decrypt,
    V: ScalarOrNull + ValueOf<T>,
{
    fn stage(&self, value: V) -> Result<T, StageError> {
        value
            .visit_scalar_or_null(self.sink())
            .map_err(StageError::of)
    }
}

/// Read the value back from its frame, under the key `passthrough`.
///
/// No key is requested. The context is not used. The value is **not
/// authenticated**: it is what the encrypted value has now.
///
/// The value comes back as the tree of plaintext that an opened
/// ciphertext is. So the caller's type reads it as it reads an opened
/// value.
impl<T> DecryptFold for Passthrough<T> {
    type DecryptPartitions = ();
    type DecryptBinds = ();

    fn fold_decrypt<'a, K>(
        self,
        encrypted: StackCipherText,
        cipher: CipherRef<'a, K>,
        _: OuterContext,
    ) -> Pending<'a, Node<Plaintext>, K>
    where
        K: 'a,
    {
        let read = outputs::into_passthrough(encrypted).and_then(|frame| plaintext_of(&frame));
        Pending::ready(cipher, read)
    }
}

/// A passthrough has no context to need. So it can decrypt.
impl<T> DecryptionDeclaration for Passthrough<T> {}

/// A passthrough holds a value of any shape. So it decrypts into any
/// type, and the value is checked against the type when the code runs.
impl<T> Decrypts<T> for Passthrough
where
    T: Decrypt + Zeroize,
{
    type Opened = WalkOpened;
}

/// A passthrough of a stated type `T` decrypts into a type that is stored
/// as `T`, or into an `Option` of one ([`OpensInto`]). The type must have
/// [`Zeroize`]. So one value alone does not decrypt into a
/// [`NonEmpty`](crate::NonEmpty).
impl<T, X> Decrypts<X> for Passthrough<T>
where
    T: AsValueKind,
    X: Decrypt + Zeroize + OpensInto<T>,
{
    type Opened = WalkOpened;
}

/// The frame of a staged value.
fn frame_of_staged(staged: OwnedFrame) -> PassthroughFrame {
    PassthroughFrame(staged.frame().as_bytes().to_vec())
}

/// The refusal of bytes that are not the frame of one value.
fn not_a_value() -> Error {
    Error::from(refusal::Error::bad_record(Reason::NotPassthrough))
}

/// The value in `frame`, as a `V`. A record reads a partition or a bind
/// from a passthrough field with it.
///
/// # Errors
///
/// - `not_passthrough` when the bytes are not the frame of one value;
/// - [`Error::OpenedType`] when the value is not a `V`.
pub(crate) fn value_in_frame<V>(frame: &PassthroughFrame) -> Result<V, Error>
where
    V: Decrypt,
{
    plaintext_of(frame).and_then(walk_opened)
}

/// Read the value in `frame` into a tree of plaintext. A decrypted value
/// has that form.
///
/// # Errors
///
/// `not_passthrough` when the bytes are not the frame of one value that
/// the encrypting sink can keep. Nothing authenticates the bytes. So
/// anyone who can write the encrypted value can cause this refusal.
fn plaintext_of(frame: &PassthroughFrame) -> Result<Node<Plaintext>, Error> {
    let value = frame.parse().map_err(|_| not_a_value())?;
    plaintext_of_value(value)
}

/// Read the value in `frame`, as [`plaintext_of`] does, when a passthrough
/// of `plaintext` takes it. The sink that checks a value at encryption
/// checks it here.
///
/// # Errors
///
/// - `not_passthrough` when the bytes are not the frame of one value;
/// - [`Error::OpenedType`] when the sink refuses the value.
#[cfg(feature = "dynamic")]
pub(crate) fn stated_plaintext_of(
    frame: &PassthroughFrame,
    plaintext: StatedPlaintext,
) -> Result<Node<Plaintext>, Error> {
    let value = frame.parse().map_err(|_| not_a_value())?;
    let taken = value
        .visit(PassthroughSink::<OwnedFrame>::new(plaintext).checked())
        .map_err(|_| Error::OpenedType {
            expected: plaintext.name(),
        })?;
    plaintext_of_value(taken)
}

/// Walk `value` into a tree of plaintext. A decrypted value has that form.
///
/// A passthrough value can have any shape. So this function walks the
/// value into the encrypting sink of `recipher-aead`. That sink keeps a
/// value of every shape.
///
/// # Errors
///
/// `not_passthrough` when the encrypting sink refuses the value.
fn plaintext_of_value<VALUE>(value: VALUE) -> Result<Node<Plaintext>, Error>
where
    VALUE: Encrypt,
{
    let mut staged = None;
    value
        .visit(EncryptSink::<Unspecified, _>::into(&mut staged))
        .map_err(|_| not_a_value())?;
    staged.ok_or_else(not_a_value)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::kms::FakeDataKeySource;
    use crate::tests::{cipher, with_paths};
    use crate::{CipherText, StackCipher};

    /// The value 7, kept in the clear under `outer`.
    async fn keep(cipher: &StackCipher<FakeDataKeySource>, outer: OuterContext) -> StackCipherText {
        let declaration = passthrough();
        let staged = 7u64
            .visit(declaration.sink())
            .expect("the walk should take the value");
        declaration
            .fold_encrypt(staged, &cipher.default_keyset(), outer)
            .await
            .expect("a passthrough should finish")
    }

    /// Each output of `encrypted`: its key, and its frame when it is a value
    /// in the clear.
    fn entries(encrypted: StackCipherText) -> Vec<(String, Option<Vec<u8>>)> {
        match encrypted {
            CipherText::Map(outputs) => outputs
                .into_iter()
                .map(|(key, node)| match node {
                    CipherText::Passthrough(frame) => (key, Some(frame.0)),
                    _ => (key, None),
                })
                .collect(),
            other => panic!("expected a map of outputs, got: {other:?}"),
        }
    }

    /// The frame of the value 7.
    fn frame_of_seven() -> Vec<u8> {
        let buffer = recipher_aead::to_frame(7u64).expect("7 should have a frame");
        let frame = OwnedFrame::from_buffer(buffer).expect("the frame should be whole");
        frame.frame().as_bytes().to_vec()
    }

    mod given_a_walked_value {
        use super::*;

        #[tokio::test]
        async fn gives_the_frame_of_the_value_under_passthrough() {
            let cipher = cipher().await;

            let kept = keep(&cipher, OuterContext::empty()).await;

            assert_eq!(
                entries(kept),
                [("passthrough".to_owned(), Some(frame_of_seven()))],
                "the one output should be the frame of the value"
            );
        }

        #[tokio::test]
        async fn gives_the_same_output_under_any_contexts() {
            let cipher = cipher().await;
            let kept = keep(&cipher, with_paths(["users"])).await;

            assert_eq!(
                entries(kept),
                [("passthrough".to_owned(), Some(frame_of_seven()))],
                "a context should not change a value in the clear"
            );
        }
    }

    mod given_an_encrypted_value {
        use super::*;
        use crate::{Decrypt, Encrypt};

        /// The reason of a refusal of the caller's input.
        fn reason<T>(result: &Result<T, Error>) -> Option<Reason> {
            match result {
                Err(Error::Input(refusal)) => refusal.reason(),
                _ => None,
            }
        }

        /// What a passthrough reads back, after it kept `value`.
        async fn kept_then_read<V, T>(value: V) -> Result<T, Error>
        where
            V: Encrypt,
            T: Decrypt + zeroize::Zeroize,
        {
            let cipher = cipher().await;
            let encrypted = passthrough()
                .encrypt(value, &cipher.default_keyset())
                .await
                .expect("a passthrough should encrypt");
            passthrough().decrypt(encrypted, &cipher).await
        }

        #[tokio::test]
        async fn reads_an_integer_back() {
            let read: Result<u64, _> = kept_then_read(7u64).await;

            assert_eq!(read.ok(), Some(7), "the integer should be read back");
        }

        #[tokio::test]
        async fn reads_text_back() {
            let read: Result<String, _> = kept_then_read("ada").await;

            assert_eq!(
                read.ok().as_deref(),
                Some("ada"),
                "the text should be read back"
            );
        }

        #[tokio::test]
        async fn reads_a_list_back() {
            let read: Result<Vec<u16>, _> = kept_then_read(vec![1u16, 2, 3]).await;

            assert_eq!(
                read.ok(),
                Some(vec![1, 2, 3]),
                "the list should be read back"
            );
        }

        #[tokio::test]
        async fn reads_an_absent_value_back() {
            let read: Result<Option<u32>, _> = kept_then_read(None::<u32>).await;

            assert_eq!(
                read.ok(),
                Some(None),
                "an absent value of a fixed width should be read back as absent"
            );
        }

        #[tokio::test]
        async fn reads_a_present_value_of_an_optional_type_back() {
            let read: Result<Option<u32>, _> = kept_then_read(Some(9u32)).await;

            assert_eq!(
                read.ok(),
                Some(Some(9)),
                "a present value should be read back as present"
            );
        }

        #[tokio::test]
        async fn is_an_opened_type_error_for_another_type() {
            let read: Result<String, _> = kept_then_read(7u64).await;

            assert!(
                matches!(read, Err(Error::OpenedType { .. })),
                "expected `Error::OpenedType`, got: {read:?}"
            );
        }

        #[tokio::test]
        async fn reads_the_same_value_under_any_context() {
            let cipher = cipher().await;
            let encrypted = keep(&cipher, OuterContext::empty()).await;

            let read = passthrough()
                .fold_decrypt(encrypted, (&cipher).into(), with_paths(["users"]))
                .await
                .and_then(crate::cipher::walk_opened::<u64>);

            assert_eq!(
                read.ok(),
                Some(7),
                "a context should not change a value in the clear"
            );
        }

        #[tokio::test]
        async fn refuses_a_value_with_no_node_under_passthrough() {
            let cipher = cipher().await;
            let encrypted = CipherText::Map(Vec::new());

            let read: Result<u64, _> = passthrough().decrypt(encrypted, &cipher).await;

            assert_eq!(
                reason(&read),
                Some(Reason::NoPassthroughNode),
                "a value with no `passthrough` should be refused, got: {read:?}"
            );
        }

        #[tokio::test]
        async fn refuses_bytes_that_are_not_a_frame() {
            let cipher = cipher().await;
            let not_a_frame = CipherText::Passthrough(PassthroughFrame(vec![0xF0]));
            let encrypted = CipherText::Map(vec![("passthrough".to_owned(), not_a_frame)]);

            let read: Result<u64, _> = passthrough().decrypt(encrypted, &cipher).await;

            assert_eq!(
                reason(&read),
                Some(Reason::NotPassthrough),
                "bytes that are not a frame should be refused, got: {read:?}"
            );
        }

        #[tokio::test]
        async fn refuses_a_frame_that_is_cut_short() {
            let cipher = cipher().await;
            let mut frame = frame_of_seven();
            let _ = frame.pop();
            let cut = CipherText::Passthrough(PassthroughFrame(frame));
            let encrypted = CipherText::Map(vec![("passthrough".to_owned(), cut)]);

            let read: Result<u64, _> = passthrough().decrypt(encrypted, &cipher).await;

            assert_eq!(
                reason(&read),
                Some(Reason::NotPassthrough),
                "a frame that is cut short should be refused, got: {read:?}"
            );
        }
    }

    mod given_a_stated_plaintext {
        use std::collections::BTreeMap;

        use super::*;
        use crate::encrypt::{record, sequence, RecordDeclaration as _};
        use crate::segment;

        /// The reason of a refusal of the caller's input.
        fn reason<T>(result: &Result<T, Error>) -> Option<Reason> {
            match result {
                Err(Error::Input(refusal)) => refusal.reason(),
                _ => None,
            }
        }

        #[tokio::test]
        async fn gives_the_value_as_its_type_in_the_typed_output() {
            let cipher = cipher().await;

            let output = passthrough()
                .of::<u64>()
                .encrypt(7u64, &cipher.default_keyset())
                .typed()
                .await
                .expect("a passthrough should encrypt");

            let output: output::Passthrough<u64> = output;
            assert_eq!(output.into_value(), 7, "the output should be the value");
        }

        /// The typed encryption of a record with the one field `id`,
        /// declared as `$declaration`, for a plaintext whose `id` is `$id`.
        macro_rules! encrypt_id {
            ($declaration:expr, $id:expr) => {{
                let cipher = cipher().await;
                record()
                    .path(segment!("users"))
                    .field("id", $declaration)
                    .encrypt(BTreeMap::from([("id", $id)]), &cipher.default_keyset())
                    .typed()
                    .await
                    .map(drop)
            }};
        }

        #[cfg(feature = "dynamic")]
        #[test]
        fn is_written_as_data_that_states_the_plaintext() {
            use crate::dynamic::DynamicDeclaration;

            let of_a_u64 = DynamicDeclaration::from_declaration(passthrough().of::<u64>()).ok();
            let of_a_u32 = DynamicDeclaration::from_declaration(passthrough().of::<u32>()).ok();
            let unstated = DynamicDeclaration::from_declaration(passthrough()).ok();

            assert!(
                matches!(of_a_u64, Some(DynamicDeclaration::Passthrough(_))),
                "the data should be a passthrough, got: {of_a_u64:?}"
            );
            assert_ne!(of_a_u64, of_a_u32, "the data should state the plaintext");
            assert_ne!(
                of_a_u64, unstated,
                "a passthrough with no plaintext should be other data"
            );
        }

        #[tokio::test]
        async fn refuses_an_integer_of_another_kind_in_a_field() {
            let refused = encrypt_id!(passthrough().of::<u64>(), 7u32);

            assert_eq!(
                reason(&refused),
                Some(Reason::FieldType),
                "a u32 should be refused for a passthrough of a u64, got: {refused:?}"
            );
        }

        #[tokio::test]
        async fn refuses_the_typed_null_of_another_kind_in_a_field() {
            let refused = encrypt_id!(passthrough().of::<Option<u64>>(), None::<u32>);

            assert_eq!(
                reason(&refused),
                Some(Reason::FieldType),
                "the null of a u32 should be refused for an Option<u64>, got: {refused:?}"
            );
        }

        #[tokio::test]
        async fn refuses_the_typed_null_of_its_kind_for_a_plaintext_that_is_never_null() {
            let refused = encrypt_id!(passthrough().of::<u64>(), None::<u64>);

            assert_eq!(
                reason(&refused),
                Some(Reason::FieldType),
                "a null should be refused for a passthrough of a u64, got: {refused:?}"
            );
        }

        #[tokio::test]
        async fn takes_a_value_and_the_nulls_of_its_kind_in_a_field() {
            encrypt_id!(passthrough().of::<u64>(), 7u64)
                .expect("a u64 should be taken for a passthrough of a u64");
            encrypt_id!(passthrough().of::<Option<u64>>(), Some(7u64))
                .expect("a u64 should be taken for an Option<u64>");
            encrypt_id!(passthrough().of::<Option<u64>>(), None::<u64>)
                .expect("the null of a u64 should be taken for an Option<u64>");
            encrypt_id!(passthrough().of::<Option<u64>>(), None::<String>)
                .expect("a null with no type should be taken for an Option<u64>");
        }

        #[tokio::test]
        async fn refuses_a_sequence_or_a_map_in_a_field_as_not_a_scalar() {
            let sequence = encrypt_id!(passthrough().of::<u64>(), vec![7u64, 8]);
            let map = encrypt_id!(passthrough().of::<u64>(), BTreeMap::from([("value", 7u64)]));

            for refused in [sequence, map] {
                assert_eq!(
                    reason(&refused),
                    Some(Reason::NotAScalar),
                    "a passthrough of a u64 should refuse a value that is not a scalar, got: \
                     {refused:?}"
                );
            }
        }

        #[tokio::test]
        async fn keeps_each_element_of_a_sequence_as_its_type() {
            let cipher = cipher().await;
            let ids = || sequence().each(passthrough().of::<u64>());

            let output = ids()
                .encrypt(vec![7u64, 8], &cipher.default_keyset())
                .typed()
                .await
                .expect("a sequence of passthroughs should encrypt");
            let values: Vec<u64> = output
                .into_iter()
                .map(output::Passthrough::into_value)
                .collect();
            assert_eq!(values, [7, 8], "each element should be the value itself");

            let kept = ids()
                .encrypt(vec![7u64, 8], &cipher.default_keyset())
                .await
                .expect("a sequence of passthroughs should encrypt");
            let opened: Vec<u64> = ids()
                .decrypt(kept, &cipher)
                .await
                .expect("a sequence of passthroughs should decrypt");
            assert_eq!(opened, [7, 8], "each element should come back");
        }

        #[tokio::test]
        async fn refuses_an_element_of_another_kind_in_a_sequence() {
            let cipher = cipher().await;

            let refused = record()
                .path(segment!("users"))
                .field("ids", sequence().each(passthrough().of::<u64>()))
                .encrypt(
                    BTreeMap::from([("ids", vec![7u32, 8])]),
                    &cipher.default_keyset(),
                )
                .await;

            assert_eq!(
                reason(&refused),
                Some(Reason::FieldType),
                "a u32 element should be refused for a passthrough of a u64, got: {refused:?}"
            );
        }

        #[tokio::test]
        async fn refuses_a_field_value_of_another_kind() {
            let cipher = cipher().await;
            let user = BTreeMap::from([("id", "seven")]);

            let refused = record()
                .path(segment!("users"))
                .field("id", passthrough().of::<u64>())
                .encrypt(user, &cipher.default_keyset())
                .await;

            assert_eq!(
                reason(&refused),
                Some(Reason::FieldType),
                "text should be refused for a passthrough of a u64, got: {refused:?}"
            );
        }

        #[tokio::test]
        async fn refuses_a_null_field_for_a_plaintext_that_is_never_null() {
            let cipher = cipher().await;
            let user = BTreeMap::from([("id", None::<u64>)]);

            let refused = record()
                .path(segment!("users"))
                .field("id", passthrough().of::<u64>())
                .encrypt(user, &cipher.default_keyset())
                .await;

            assert_eq!(
                reason(&refused),
                Some(Reason::FieldType),
                "a null should be refused for a passthrough of a u64, got: {refused:?}"
            );
        }

        #[tokio::test]
        async fn decrypts_into_its_type() {
            let cipher = cipher().await;
            let declaration = passthrough().of::<u64>();
            let kept = declaration
                .encrypt(7u64, &cipher.default_keyset())
                .await
                .expect("a passthrough should encrypt");

            let id: u64 = declaration
                .decrypt(kept, &cipher)
                .await
                .expect("a passthrough of a u64 should decrypt into a u64");

            assert_eq!(id, 7, "the value should come back");
        }

        #[tokio::test]
        async fn keeps_the_frame_of_the_value_on_the_tree_route() {
            let cipher = cipher().await;

            let kept = passthrough()
                .of::<u64>()
                .encrypt(7u64, &cipher.default_keyset())
                .await
                .expect("a passthrough should encrypt");

            assert_eq!(
                entries(kept),
                [("passthrough".to_owned(), Some(frame_of_seven()))],
                "the tree should hold the frame of the value"
            );
        }
    }
}
