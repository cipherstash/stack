//! The [`ciphertext()`] operation.

use recipher_aead::plaintext::{
    Checked, FixedType, Logical, Path as PlacePath, Physical, ScalarOrNullOnly, Sink, TakesNull,
    TakesScalar,
};
use recipher_aead::{
    Decrypt, EncryptError, EncryptSink, Plaintext, Refusal, ScalarOrNull, Unencryptable,
};

use crate::__private::PrivateTrait;
use crate::cipher::CipherRef;
use crate::context::OuterContext;
use crate::decrypt::{DecryptFold, Decrypts};
use crate::encrypt::{
    outputs, Declaration, EncryptFold, EncryptOutput, Encrypts, PathDeclaration, PathLabelling,
    WalkError,
};
use crate::target::core::{open_plaintext_pending, seal_pending};
use crate::{
    CipherText, Context, ContextPiece, Descriptor, EmptyError, Error, IntoAad as _, KeysetCipher,
    Node, PassthroughFrame, Pending, StackCipherText, Unspecified,
};

/// Seal the value. [`ciphertext()`] returns it.
#[derive(Clone, Copy)]
pub struct Ciphertext;

/// Seal the value, under the ciphertext context of the declaration.
///
/// A ciphertext is one cell of a table. The value is one scalar, such as
/// text or a number, or a null. The output is the sealed value, under the
/// key `c`.
///
/// # A null
///
/// AES-GCM keeps the length of the plaintext. So a null is sealed only
/// when its sealed form is as long as a value of its type. The rule of
/// `recipher-aead` says which nulls those are
/// ([`Encrypt::SEALED_NULL`](crate::Encrypt::SEALED_NULL)):
///
/// | The value | What is stored | `encrypt` gives |
/// |---|---|---|
/// | `None::<u32>`, or the `None` of another fixed-width type | A typed null, as long as a value of the type | `Some` |
/// | `None::<bool>` | The null leaf, as short as a bool | `Some` |
/// | `None::<String>`, or the `None` of bytes or a JSON document | Nothing: no `c`, no term, and no label | `None` |
///
/// A value that is not an `Option` gives the outputs themselves, not an
/// `Option`. See [`Encrypts::Encrypted`].
///
/// A ciphertext takes no sequence, no map, and no value in the clear. To
/// encrypt a sequence, such as a `Vec`, use
/// [`sequence()`](crate::encrypt::sequence()). To encrypt a value with
/// named fields, use [`record()`](crate::encrypt::record()).
///
/// A value of another shape is refused in one of these places:
///
/// | Where the value is | When it is refused |
/// |---|---|
/// | The value given to [`encrypt`](crate::encrypt::EncryptionDeclaration::encrypt) | When the program compiles |
/// | The value of a record's field | When the code runs. The error names the field |
/// | An element of a sequence | When the code runs |
/// | A value given to a declaration that is data | When the code runs |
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
    Ciphertext
}

impl PrivateTrait for Ciphertext {}

impl Declaration for Ciphertext {
    type GivenPartitions = ();
    type GivenBinds = ();

    #[cfg(feature = "dynamic")]
    fn to_dynamic(
        self,
        outer: OuterContext,
    ) -> Result<crate::dynamic::DynamicDeclaration, crate::dynamic::NotDynamic> {
        crate::dynamic::DynamicCiphertext::from_outer(&outer)
            .map(crate::dynamic::DynamicDeclaration::Ciphertext)
    }
}

/// Where a ciphertext keeps the value that it will seal.
///
/// A ciphertext seals one scalar, or a null. So this sink has a place for
/// one plaintext, and no place for a sequence or a map. The type cannot
/// contain more than one value.
///
/// To encrypt a sequence, use [`sequence()`](crate::encrypt::sequence()).
/// To encrypt a value with named fields, use
/// [`record()`](crate::encrypt::record()).
pub struct CiphertextSink<'s>(&'s mut CiphertextStaged);

/// What a ciphertext keeps from the walk of its value, until it seals it.
///
/// The plaintext in it is wiped when it is dropped.
#[derive(Default)]
pub struct CiphertextStaged(Staged);

/// What the walk gave a ciphertext.
#[derive(Default)]
enum Staged {
    /// The walk has not given a value.
    #[default]
    Unread,
    /// A null that is not stored. Nothing is sealed for it.
    Omitted,
    /// The plaintext of one scalar, or of a null that is sealed.
    Plaintext(Plaintext),
}

impl CiphertextSink<'_> {
    /// Keep the plaintext of `leaf`, the node that the encrypting sink of
    /// `recipher-aead` wrote for one scalar or one null.
    ///
    /// That sink is the only code that writes the bytes of a leaf. The
    /// sink returns a tree. So this function takes the one plaintext out
    /// of the tree.
    fn keep(self, leaf: Result<Node<Plaintext>, WalkError>) -> Result<(), WalkError> {
        match leaf? {
            CipherText::Single(plaintext) => {
                self.0 .0 = Staged::Plaintext(plaintext);
                Ok(())
            }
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
        PlacePath::new(Vec::new()),
    ))
}

/// A ciphertext takes a scalar or a null. `checked()` returns a sink that
/// accepts a value of every shape when the program compiles. When the code
/// runs, that sink refuses every other shape as not a scalar.
impl Sink for CiphertextSink<'_> {
    type Ok = ();
    type Error = WalkError;
    type Checked = Checked<Self, ScalarOrNullOnly>;

    fn checked(self) -> Self::Checked {
        Checked::refusing(self, |_| not_a_scalar())
    }
}

impl TakesScalar for CiphertextSink<'_> {
    fn scalar(self, ty: Option<Logical>, value: Physical<'_>) -> Result<(), WalkError> {
        self.keep(EncryptSink::<Unspecified>::new().scalar(ty, value))
    }
}

impl TakesNull for CiphertextSink<'_> {
    fn null(self) -> Result<(), WalkError> {
        self.keep(EncryptSink::<Unspecified>::new().null())
    }

    /// Nothing is sealed for a null whose sealed form would show that it
    /// is a null.
    fn omitted_null(self) -> Result<(), WalkError> {
        self.0 .0 = Staged::Omitted;
        Ok(())
    }

    fn typed_null(self, ty: FixedType) -> Result<(), WalkError> {
        self.keep(EncryptSink::<Unspecified>::new().typed_null(ty))
    }
}

impl EncryptFold for Ciphertext {
    /// The plaintext of the one scalar or null, or that the walk gave a
    /// null that is not stored.
    type StagedPlaintext = CiphertextStaged;
    type Sink<'s> = CiphertextSink<'s>;

    fn sink<'s>(&'s self, staged: &'s mut Self::StagedPlaintext) -> Self::Sink<'s> {
        CiphertextSink(staged)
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
        let plaintext = match staged.0 {
            Staged::Plaintext(plaintext) => Some(plaintext),
            Staged::Omitted => None,
            Staged::Unread => return Pending::failed(cipher, Error::Aead),
        };
        // The context is checked for a null that is not stored too. So a
        // declaration is refused for the same reasons, whatever its value.
        let under = match Under::new(&outer) {
            Ok(under) => under,
            Err(error) => return Pending::failed(cipher, error),
        };
        let Some(plaintext) = plaintext else {
            // No `c`, and no label: the outputs of a value with nothing to
            // store. No key is requested, so the call names no context.
            return Pending::ready(cipher, Ok(outputs::nothing()));
        };
        // Sealing takes a tree. A ciphertext gives it a tree of one leaf.
        let tree = CipherText::Single(plaintext);
        seal_pending(cipher, tree, under.aad, under.descriptor)
            .under_context(under.context.clone(), under.context)
            .map(move |sealed| outputs::with_labels(outputs::ciphertext(sealed), under.labels))
    }

    fn is_omitted(staged: &Self::StagedPlaintext) -> bool {
        matches!(staged.0, Staged::Omitted)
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
    V::Nullable<StackCipherText>: EncryptOutput,
{
    /// The outputs for a value that is always present, and an `Option` of
    /// them for an `Option`. `None` is a null that is not stored.
    type Encrypted = V::Nullable<StackCipherText>;

    fn stage(&self, value: V, staged: &mut Self::StagedPlaintext) -> Result<(), WalkError> {
        value.visit_scalar_or_null(self.sink(staged)).map(drop)
    }
}

/// A ciphertext decrypts into a type that is built from one scalar, or
/// into an `Option` of one.
// The compiler reports this impl's own bound, with the text of the trait,
// and does not go on to the bound inside it.
#[diagnostic::do_not_recommend]
impl<T> Decrypts<T> for Ciphertext
where
    T: Decrypt,
    T::Sink: TakesScalar,
{
}

impl DecryptFold for Ciphertext {
    type DecryptPartitions = ();
    type DecryptBinds = ();

    fn fold_decrypt<'a, K>(
        self,
        encrypted: &mut StackCipherText,
        cipher: CipherRef<'a, K>,
        outer: OuterContext,
    ) -> Pending<'a, Node<Plaintext>, K>
    where
        K: 'a,
    {
        // A null that is not stored has no output. In a sequence, its
        // element has an empty map. The element opens as a null, and no
        // key is requested.
        if outputs::is_nothing(encrypted) {
            return Pending::ready(cipher, opened_null());
        }
        let sealed = match outputs::take_ciphertext(encrypted) {
            Ok(sealed) => sealed,
            Err(error) => return Pending::failed(cipher, error),
        };
        let under = match Under::new(&outer.with_labels_read(encrypted)) {
            Ok(under) => under,
            Err(error) => return Pending::failed(cipher, error),
        };
        open_plaintext_pending(cipher, sealed, under.aad, under.descriptor)
            .under_context(under.context.clone(), under.context)
    }
}

/// The opened plaintext of a null: the null leaf, as the encrypting sink
/// writes it.
fn opened_null() -> Result<Node<Plaintext>, Error> {
    EncryptSink::<Unspecified>::new()
        .null()
        .map_err(|_| crate::error::refusal::Error::Internal.into_crate())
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
    fn new(outer: &OuterContext) -> Result<Self, Error> {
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
impl PathDeclaration for Ciphertext {}

/// The first segment of a path can be a label, or not.
impl<Segment> PathLabelling<Segment> for Ciphertext {}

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
        let mut staged = CiphertextStaged::default();
        let walked = 7u64.visit(declaration.sink(&mut staged).checked()).is_ok();
        assert!(walked, "the walk should take the value");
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

            let mut encrypted = seal(&cipher, users())
                .await
                .expect("the value should be sealed");

            let sealed = outputs::take_ciphertext(&mut encrypted).expect("a node under `c`");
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
            let mut encrypted = seal(&cipher, labelled())
                .await
                .expect("the value should be sealed");

            let opened = ciphertext()
                .fold_decrypt(&mut encrypted, (&cipher).into(), plain)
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

        /// What the sink keeps when it is given `value`, and whether it
        /// took the value.
        fn kept(value: impl Encrypt) -> (bool, CiphertextStaged) {
            let declaration = ciphertext();
            let mut staged = CiphertextStaged::default();
            let taken = value.visit(declaration.sink(&mut staged).checked()).is_ok();
            (taken, staged)
        }

        #[test]
        fn keeps_one_plaintext_for_a_scalar() {
            let (taken, staged) = kept(7u64);

            assert!(taken, "the sink should take a scalar");
            assert!(
                matches!(staged.0, Staged::Plaintext(_)),
                "the sink should keep one plaintext"
            );
        }

        #[test]
        fn keeps_one_plaintext_for_a_typed_null() {
            let (taken, staged) = kept(Option::<u64>::None);

            assert!(taken, "the sink should take a null");
            assert!(
                matches!(staged.0, Staged::Plaintext(_)),
                "the sink should keep the plaintext of the null"
            );
        }

        #[test]
        fn keeps_one_plaintext_for_the_null_of_a_bool() {
            let (taken, staged) = kept(Option::<bool>::None);

            assert!(taken, "the sink should take a null");
            assert!(
                matches!(staged.0, Staged::Plaintext(_)),
                "the sink should keep the plaintext of the null leaf"
            );
        }

        #[test]
        fn keeps_no_plaintext_for_a_null_of_text() {
            let (taken, staged) = kept(Option::<String>::None);

            assert!(taken, "the sink should take a null");
            assert!(
                matches!(staged.0, Staged::Omitted),
                "the sink should keep no plaintext for a null that is not stored"
            );
            assert!(
                Ciphertext::is_omitted(&staged),
                "the staged value should say that the null is not stored"
            );
        }

        #[test]
        fn keeps_nothing_for_a_sequence() {
            let (taken, staged) = kept(vec![7u64, 8]);

            assert!(!taken, "the sink should refuse a sequence");
            assert!(
                matches!(staged.0, Staged::Unread),
                "the sink should keep no plaintext"
            );
        }
    }

    mod given_a_null_that_is_not_stored {
        use super::*;
        use crate::context::{label, IntoPath as _};
        use crate::segment;

        /// The outputs of `None::<String>`, folded under `outer`.
        async fn fold_none(
            cipher: &StackCipher<FakeDataKeySource>,
            outer: OuterContext,
        ) -> Result<StackCipherText, Error> {
            let declaration = ciphertext();
            let mut staged = CiphertextStaged::default();
            let walked = None::<String>
                .visit(declaration.sink(&mut staged).checked())
                .is_ok();
            assert!(walked, "the walk should take the null");
            declaration
                .fold_encrypt(staged, &cipher.default_keyset(), outer)
                .await
        }

        #[tokio::test]
        async fn writes_no_output_and_no_label() {
            let cipher = cipher().await;
            let outer = label(segment!("users")).preceding(OuterContext::empty());

            let folded = fold_none(&cipher, outer)
                .await
                .expect("the null should fold");

            assert!(
                outputs::is_nothing(&folded),
                "a null that is not stored should write no `c` and no label, got: {folded:?}"
            );
        }

        #[tokio::test]
        async fn is_still_refused_for_a_context_with_no_component() {
            let cipher = cipher().await;

            let refused = fold_none(&cipher, OuterContext::empty()).await.err();

            assert!(
                matches!(&refused, Some(Error::Other(error)) if error.is::<EmptyError>()),
                "a declaration should be refused for its context whatever its value, got: {refused:?}"
            );
        }

        #[tokio::test]
        async fn opens_no_output_as_a_null() {
            let cipher = cipher().await;
            let mut encrypted = outputs::nothing();

            let opened = ciphertext()
                .fold_decrypt(&mut encrypted, (&cipher).into(), users())
                .await
                .and_then(walk_opened::<Option<String>>);

            assert_eq!(
                opened.ok(),
                Some(None),
                "no output should open as a null, which an `Option` reads as `None`"
            );
        }
    }

    mod given_a_short_null_of_text_that_an_older_version_stored {
        use super::*;

        /// The outputs that an older version wrote for `None::<String>`.
        /// That version gave the null of text to `null`, and sealed the
        /// one-byte null leaf under `c`.
        async fn stored_by_an_older_version(
            cipher: &StackCipher<FakeDataKeySource>,
        ) -> StackCipherText {
            let declaration = ciphertext();
            let mut staged = CiphertextStaged::default();
            declaration
                .sink(&mut staged)
                .null()
                .expect("the sink should take the null leaf");
            declaration
                .fold_encrypt(staged, &cipher.default_keyset(), users())
                .await
                .expect("the null leaf should be sealed")
        }

        #[tokio::test]
        async fn still_decrypts_into_none() {
            let cipher = cipher().await;
            let mut encrypted = stored_by_an_older_version(&cipher).await;

            let opened = ciphertext()
                .fold_decrypt(&mut encrypted, (&cipher).into(), users())
                .await
                .and_then(walk_opened::<Option<String>>);

            assert_eq!(
                opened.ok(),
                Some(None),
                "a sealed null leaf of text should still decrypt into `None`"
            );
        }
    }

    mod given_no_walked_value {
        use super::*;

        #[tokio::test]
        async fn refuses_to_seal() {
            let cipher = cipher().await;

            let refused = ciphertext()
                .fold_encrypt(
                    CiphertextStaged::default(),
                    &cipher.default_keyset(),
                    users(),
                )
                .await
                .err();

            assert!(
                matches!(refused, Some(Error::Aead)),
                "expected `Error::Aead`, got: {refused:?}"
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
            let mut encrypted = seal(&cipher, users())
                .await
                .expect("the value should be sealed");

            let refused = ciphertext()
                .fold_decrypt(&mut encrypted, (&cipher).into(), OuterContext::empty())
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
            let mut encrypted = seal(&cipher, users())
                .await
                .expect("the value should be sealed");

            let opened = ciphertext()
                .fold_decrypt(&mut encrypted, (&cipher).into(), users())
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
            let mut encrypted = seal(&cipher, users())
                .await
                .expect("the value should be sealed");
            let teams = with_paths(["teams"]);

            let refused = ciphertext()
                .fold_decrypt(&mut encrypted, (&cipher).into(), teams)
                .await
                .err();

            assert!(
                matches!(refused, Some(Error::Aead)),
                "expected `Error::Aead`, got: {refused:?}"
            );
        }

        #[tokio::test]
        async fn takes_the_ciphertext_out_of_it() {
            let cipher = cipher().await;
            let mut encrypted = seal(&cipher, users())
                .await
                .expect("the value should be sealed");

            let _ = ciphertext().fold_decrypt(&mut encrypted, (&cipher).into(), users());

            assert!(
                matches!(&encrypted, CipherText::Map(outputs) if outputs.is_empty()),
                "the operation should take the output that it opens"
            );
        }
    }

    mod given_no_ciphertext_output {
        use super::*;

        #[tokio::test]
        async fn refuses_to_open() {
            let cipher = cipher().await;
            // Outputs with no `c` that are not empty: an empty map is the
            // outputs of a null that is not stored.
            let mut encrypted = outputs::term("eq", vec![1, 2, 3]);

            let refused = ciphertext()
                .fold_decrypt(&mut encrypted, (&cipher).into(), users())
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
