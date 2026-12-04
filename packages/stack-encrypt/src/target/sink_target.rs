//! SPIKE, not for merging. A target declared as a sink and a finishing
//! step, with no [`Encryption`](super::Encryption) and no combinator.
//!
//! Encrypting a value into a [`SinkTarget`] is two steps:
//!
//! 1. The value is walked once into the target's sink. The sink stages
//!    what the target needs: the plaintext tree to seal, the normalized
//!    scalar of a term. Nothing is sealed or keyed, and the sink holds no
//!    context.
//! 2. The target's finishing step is handed what the walk staged, the
//!    cipher and one context. It requests the keys, seals and keys, and
//!    builds the target.
//!
//! The three combinators a ciphertext with a term uses each have a form
//! here, as a type and not as a closure:
//!
//! | Combinator | Here |
//! |---|---|
//! | `a.zip(b)` | the pair `(A, B)`, whose sink is `Tee(a, b)` |
//! | `a.accepting::<C>()` | [`Accepting<A, C>`] |
//! | `.map(f)` | an impl that calls another target's two steps |
//! | `a.under(own)` | [`Under<A, O>`] |
//!
//! A record is a target too. Its sink is a map sink that hands each entry
//! to the sink of that field's target, and its finishing step runs each
//! field's finishing step. The tests have one, written by hand as a derive
//! would write it.
//!
//! One context for each target is still a rule the compiler checks. The
//! pair `(A, B)` is a target only when `A` and `B` name the same
//! [`SinkTarget::Context`], and its finishing step hands both the one
//! value it was handed.

use std::marker::PhantomData;

use vitaminc_aead::plaintext::Sink;
use vitaminc_aead::{
    Encrypt, EncryptError, EncryptSink, IntoAad as _, IntoContext as _, Node, Plaintext, Tee,
    Unspecified,
};
use vitaminc_normalize::{Term, Terms};

use super::core::seal_pending;
use super::index::Encrypted;
use super::{AeadContext, CallerContext, DeclaredContext, Pending};
use crate::sem::{EqualityTerm, TermError};
use crate::{Descriptor, Error, KeysetCipher, Label, NonEmpty, StackCipherText};

/// The one error type of the walk: every sink teed in it reports this.
pub(crate) type WalkError = EncryptError<Unspecified>;

/// A target that says how it is encrypted with a sink and a finishing
/// step.
pub(crate) trait SinkTarget: Sized + 'static {
    /// What one walk leaves. Nothing in it is sealed or keyed.
    type Staged: Default + 'static;
    /// The sink a value is walked into. It writes into a [`Staged`].
    ///
    /// [`Staged`]: Self::Staged
    type Sink<'s>: Sink<Error = WalkError>;
    /// The one context the finishing step is handed.
    type Context: Clone + 'static;

    /// The sink that stages a value in `staged`.
    fn sink(staged: &mut Self::Staged) -> Self::Sink<'_>;

    /// Request the keys, seal and key what the walk staged, and build the
    /// target, under `context`.
    fn finish<'a, K: 'static>(
        staged: Self::Staged,
        cipher: &'a KeysetCipher<'_, K>,
        context: Self::Context,
    ) -> Pending<'a, Self, K>;
}

/// Encrypt `source` into `T`: one walk into `T`'s sink, then `T`'s
/// finishing step under `context`.
pub(crate) fn encrypt_into<'a, T: SinkTarget, K: 'static>(
    cipher: &'a KeysetCipher<'_, K>,
    source: impl Encrypt,
    context: T::Context,
) -> Pending<'a, T, K> {
    let mut staged = T::Staged::default();
    // The sink borrows `staged`, so the walk ends before `staged` moves.
    let walked = source.visit(T::sink(&mut staged)).is_ok();
    match walked {
        true => T::finish(staged, cipher, context),
        false => Pending::failed(cipher, Error::Aead),
    }
}

/// The ciphertext alone: what [`ciphertext`](super::ciphertext) declares.
impl SinkTarget for StackCipherText {
    type Staged = Option<Node<Plaintext>>;
    type Sink<'s> = EncryptSink<&'s mut Option<Node<Plaintext>>, Unspecified>;
    type Context = AeadContext;

    fn sink(staged: &mut Self::Staged) -> Self::Sink<'_> {
        EncryptSink::into(staged)
    }

    fn finish<'a, K: 'static>(
        staged: Self::Staged,
        cipher: &'a KeysetCipher<'_, K>,
        context: AeadContext,
    ) -> Pending<'a, Self, K> {
        let Some(tree) = staged else {
            return Pending::failed(cipher, Error::Aead);
        };
        match context.sealable() {
            Ok(context) => {
                let context = context.into_context();
                let descriptor = Descriptor::from_piece(&context);
                let piece = context.clone().into_owned();
                let aad = context.into_aad().into_owned();
                seal_pending(cipher, tree, aad, descriptor).under_context(piece.clone(), piece)
            }
            Err(error) => Pending::failed(cipher, error),
        }
    }
}

/// The equality term alone: what [`equality`](super::equality) declares.
impl SinkTarget for EqualityTerm {
    type Staged = Vec<Term>;
    type Sink<'s> = Terms<'s, WalkError>;
    type Context = CallerContext;

    fn sink(staged: &mut Self::Staged) -> Self::Sink<'_> {
        Terms::new(staged)
    }

    fn finish<'a, K: 'static>(
        mut staged: Self::Staged,
        cipher: &'a KeysetCipher<'_, K>,
        context: CallerContext,
    ) -> Pending<'a, Self, K> {
        // One term, at the root: the value is one scalar with an equality
        // domain. The rule is `sem::normalized`'s.
        let normalized = match (staged.pop(), staged.is_empty()) {
            (Some(term), true) if term.path.steps().is_empty() => term.normalized,
            _ => return Pending::failed(cipher, Error::from(TermError::NoEqualityTerm)),
        };
        let (query, stored) = (context.query(), context.stored());
        match context.validated() {
            Ok(context) => cipher
                .equality_term_normalized(normalized, CallerContext::query_nonempty(context))
                .under_context(query, stored),
            Err(error) => Pending::failed(cipher, error),
        }
    }
}

/// Two targets from one walk, under one context: what `a.zip(b)` declares.
///
/// `B` must name `A`'s context. So a pair has no way to hand one side the
/// context it was handed and the other side something else.
impl<A, B> SinkTarget for (A, B)
where
    A: SinkTarget,
    B: SinkTarget<Context = A::Context>,
{
    type Staged = (A::Staged, B::Staged);
    type Sink<'s> = Tee<A::Sink<'s>, B::Sink<'s>>;
    type Context = A::Context;

    fn sink(staged: &mut Self::Staged) -> Self::Sink<'_> {
        Tee(A::sink(&mut staged.0), B::sink(&mut staged.1))
    }

    fn finish<'a, K: 'static>(
        staged: Self::Staged,
        cipher: &'a KeysetCipher<'_, K>,
        context: Self::Context,
    ) -> Pending<'a, Self, K> {
        A::finish(staged.0, cipher, context.clone()).zip(B::finish(staged.1, cipher, context))
    }
}

/// `T`, handed a context `C` that converts to the one `T` needs: what
/// `a.accepting::<C>()` declares.
pub(crate) struct Accepting<T, C>(pub(crate) T, PhantomData<fn(C)>);

impl<T, C> SinkTarget for Accepting<T, C>
where
    T: SinkTarget,
    C: Into<T::Context> + Clone + 'static,
{
    type Staged = T::Staged;
    type Sink<'s> = T::Sink<'s>;
    type Context = C;

    fn sink(staged: &mut Self::Staged) -> Self::Sink<'_> {
        T::sink(staged)
    }

    fn finish<'a, K: 'static>(
        staged: Self::Staged,
        cipher: &'a KeysetCipher<'_, K>,
        context: C,
    ) -> Pending<'a, Self, K> {
        T::finish(staged, cipher, context.into()).map(|target| Accepting(target, PhantomData))
    }
}

/// A context a target runs under, named by a type: a field's own context.
pub(crate) trait OwnContext: 'static {
    /// The context, which is the same on every call.
    fn own() -> NonEmpty<Label>;
}

/// `T` under the context `O` names, extended by the surrounding context:
/// what `a.under(own)` declares. A record names each field's context with
/// one of these.
pub(crate) struct Under<T, O>(pub(crate) T, PhantomData<fn(O)>);

impl<T, O> SinkTarget for Under<T, O>
where
    T: SinkTarget,
    T::Context: From<CallerContext>,
    O: OwnContext,
{
    type Staged = T::Staged;
    type Sink<'s> = T::Sink<'s>;
    type Context = DeclaredContext;

    fn sink(staged: &mut Self::Staged) -> Self::Sink<'_> {
        T::sink(staged)
    }

    fn finish<'a, K: 'static>(
        staged: Self::Staged,
        cipher: &'a KeysetCipher<'_, K>,
        context: DeclaredContext,
    ) -> Pending<'a, Self, K> {
        match context.checked_under(O::own()) {
            Ok(context) => {
                T::finish(staged, cipher, context.into()).map(|target| Under(target, PhantomData))
            }
            Err(error) => Pending::failed(cipher, error),
        }
    }
}

/// A ciphertext with its equality term: what
/// [`indexed`](super::indexed)`(Equality)` declares. The ciphertext takes
/// the AEAD half of the context its term takes.
type CiphertextAndEquality = (Accepting<StackCipherText, CallerContext>, EqualityTerm);

impl SinkTarget for Encrypted<EqualityTerm> {
    type Staged = <CiphertextAndEquality as SinkTarget>::Staged;
    type Sink<'s> = <CiphertextAndEquality as SinkTarget>::Sink<'s>;
    type Context = CallerContext;

    fn sink(staged: &mut Self::Staged) -> Self::Sink<'_> {
        CiphertextAndEquality::sink(staged)
    }

    fn finish<'a, K: 'static>(
        staged: Self::Staged,
        cipher: &'a KeysetCipher<'_, K>,
        context: CallerContext,
    ) -> Pending<'a, Self, K> {
        CiphertextAndEquality::finish(staged, cipher, context)
            .map(|(Accepting(ciphertext, _), terms)| Encrypted { ciphertext, terms })
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use crate::kms::FakeDataKeySource;
    use crate::target::{indexed, Borrowed, DecryptFrom as _, Equality};
    use crate::{nonempty, StackCipher};

    const EMAIL: &str = "ada@example.com";

    fn context() -> CallerContext {
        CallerContext::from(nonempty!("users").with("email"))
    }

    async fn a_cipher() -> StackCipher<FakeDataKeySource> {
        StackCipher::builder()
            .kms(FakeDataKeySource::new())
            .init()
            .await
            .expect("a cipher")
    }

    mod given_a_ciphertext_with_an_equality_term {
        use super::*;

        #[tokio::test]
        async fn the_term_is_the_combinators_term() {
            let cipher = a_cipher().await;
            let keyset = cipher.default_keyset();
            let email = String::from(EMAIL);

            let from_sink: Encrypted<EqualityTerm> = encrypt_into(&keyset, &email, context())
                .await
                .expect("the sink target encrypts");
            let from_combinators = keyset
                .run(
                    indexed::<String, _, Borrowed, _>(Equality),
                    &email,
                    context(),
                )
                .await
                .expect("the combinators encrypt");

            assert_eq!(
                from_sink.terms, from_combinators.terms,
                "the sink target's equality term should be the combinators' term"
            );
        }

        #[tokio::test]
        async fn each_way_makes_the_same_requests_under_the_same_contexts() {
            let cipher = a_cipher().await;
            let keyset = cipher.default_keyset();
            let email = String::from(EMAIL);

            let from_sink = encrypt_into::<Encrypted<EqualityTerm>, _>(&keyset, &email, context());
            let from_combinators = keyset.run(
                indexed::<String, _, Borrowed, _>(Equality),
                &email,
                context(),
            );

            assert_eq!(
                from_sink.key_count(),
                from_combinators.key_count(),
                "the sink target should ask for as many keys as the combinators"
            );
            assert_eq!(
                format!("{:?}", from_sink.context()),
                format!("{:?}", from_combinators.context()),
                "the sink target should report the contexts the combinators report"
            );
        }

        #[tokio::test]
        async fn todays_decrypt_opens_the_sink_targets_ciphertext() {
            let cipher = a_cipher().await;
            let keyset = cipher.default_keyset();
            let email = String::from(EMAIL);

            let sealed: Encrypted<EqualityTerm> = encrypt_into(&keyset, &email, context())
                .await
                .expect("the sink target encrypts");
            let opened = String::decrypt_from_with_context(sealed, &cipher, context())
                .await
                .expect("today's decrypt opens it");

            assert_eq!(opened, EMAIL, "the plaintext should come back unchanged");
        }

        #[tokio::test]
        async fn another_context_does_not_open_it() {
            let cipher = a_cipher().await;
            let keyset = cipher.default_keyset();
            let email = String::from(EMAIL);

            let sealed: Encrypted<EqualityTerm> = encrypt_into(&keyset, &email, context())
                .await
                .expect("the sink target encrypts");
            let other = CallerContext::from(nonempty!("users").with("name"));
            let opened = String::decrypt_from_with_context(sealed, &cipher, other).await;

            assert!(
                opened.is_err(),
                "a ciphertext sealed under users/email should not open under users/name"
            );
        }
    }

    mod given_a_value_that_counts_its_walks {
        use std::sync::atomic::{AtomicUsize, Ordering};
        use std::sync::Arc;

        use vitaminc_aead::plaintext::FixedType;
        use vitaminc_aead::EncryptRef;

        use super::*;

        /// A text value that counts how many times it is walked.
        struct Counted {
            text: String,
            walks: Arc<AtomicUsize>,
        }

        impl EncryptRef for Counted {
            const REF_DEPTH: Option<usize> = Some(0);
            const REF_FIXED: Option<FixedType> = None;

            fn visit_ref<S: Sink>(&self, sink: S) -> Result<S::Ok, S::Error> {
                self.walks.fetch_add(1, Ordering::SeqCst);
                self.text.as_str().visit(sink)
            }
        }

        impl Encrypt for Counted {
            fn visit<S: Sink>(self, sink: S) -> Result<S::Ok, S::Error> {
                self.visit_ref(sink)
            }
        }

        fn counted() -> (Counted, Arc<AtomicUsize>) {
            let walks = Arc::new(AtomicUsize::new(0));
            let value = Counted {
                text: String::from(EMAIL),
                walks: Arc::clone(&walks),
            };
            (value, walks)
        }

        #[tokio::test]
        async fn the_sink_target_walks_it_once() {
            let cipher = a_cipher().await;
            let keyset = cipher.default_keyset();
            let (value, walks) = counted();

            encrypt_into::<Encrypted<EqualityTerm>, _>(&keyset, value.lend(), context())
                .await
                .expect("the sink target encrypts");

            assert_eq!(
                walks.load(Ordering::SeqCst),
                1,
                "the ciphertext and the term should come from one walk"
            );
        }

        #[tokio::test]
        async fn the_combinators_walk_it_once_for_each_operation() {
            let cipher = a_cipher().await;
            let keyset = cipher.default_keyset();
            let (value, walks) = counted();

            keyset
                .run(
                    indexed::<Counted, _, Borrowed, _>(Equality),
                    &value,
                    context(),
                )
                .await
                .expect("the combinators encrypt");

            assert_eq!(
                walks.load(Ordering::SeqCst),
                2,
                "the ciphertext operation and the term operation should each walk the value"
            );
        }
    }

    mod given_a_record_of_two_fields {
        use std::collections::BTreeMap;

        use vitaminc_aead::frame::OwnedFrame;
        use vitaminc_aead::plaintext::{
            Error as _, FixedType, Logical, MapSink, Physical, SeqSink, SourceError,
        };
        use vitaminc_aead::shape::Root;
        use vitaminc_aead::typed::Either;
        use vitaminc_aead::EncryptRef;

        use super::*;
        use crate::target::ciphertext;
        use crate::Encryption;

        // ---------------------------------------------------------------
        // The plaintext, and the record it is encrypted into.
        // ---------------------------------------------------------------

        struct User {
            email: String,
            age: u32,
        }

        impl Encrypt for &User {
            fn visit<S: Sink>(self, sink: S) -> Result<S::Ok, S::Error> {
                let mut map = sink.map(Some(2))?;
                self.email.as_str().visit(map.entry("email")?)?;
                self.age.visit(map.entry("age")?)?;
                map.end()
            }
        }

        #[derive(Debug)]
        struct EncryptedUser {
            email: Encrypted<EqualityTerm>,
            age: StackCipherText,
        }

        // ---------------------------------------------------------------
        // What a derive would write for `EncryptedUser`, by hand.
        // ---------------------------------------------------------------

        struct UsersEmail;
        impl OwnContext for UsersEmail {
            fn own() -> NonEmpty<Label> {
                NonEmpty::from(Label::parse("users/email").expect("a label"))
            }
        }

        struct UsersAge;
        impl OwnContext for UsersAge {
            fn own() -> NonEmpty<Label> {
                NonEmpty::from(Label::parse("users/age").expect("a label"))
            }
        }

        type EmailField = Under<Encrypted<EqualityTerm>, UsersEmail>;
        type AgeField = Under<StackCipherText, UsersAge>;

        #[derive(Default)]
        struct StagedUser {
            email: <EmailField as SinkTarget>::Staged,
            age: <AgeField as SinkTarget>::Staged,
            saw_email: bool,
            saw_age: bool,
        }

        fn refused(why: &'static str) -> WalkError {
            WalkError::source(SourceError::msg(why))
        }

        /// The sink of the record: a map, and nothing else.
        struct UserSink<'s>(&'s mut StagedUser);

        impl<'s> Sink for UserSink<'s> {
            type Ok = ();
            type Error = WalkError;
            type Seq = NotASequence;
            type Map = UserFields<'s>;

            fn scalar(self, _: Option<Logical>, _: Physical<'_>) -> Result<(), WalkError> {
                Err(refused("a record is a map"))
            }

            fn typed_null(self, _: FixedType) -> Result<(), WalkError> {
                Err(refused("a record is a map"))
            }

            fn seq(self, _: Option<usize>) -> Result<NotASequence, WalkError> {
                Err(refused("a record is a map"))
            }

            fn map(self, _: Option<usize>) -> Result<UserFields<'s>, WalkError> {
                Ok(UserFields(self.0))
            }

            fn passthrough<P: ?Sized + EncryptRef>(self, _: &P) -> Result<(), WalkError> {
                Err(refused("a record is a map"))
            }
        }

        /// Never built. The `Sink` trait asks every sink to name a
        /// sequence type.
        enum NotASequence {}

        impl SeqSink for NotASequence {
            type Ok = ();
            type Error = WalkError;
            type Element<'s> = EncryptSink<Root, Unspecified>;

            fn element(&mut self) -> Result<Self::Element<'_>, WalkError> {
                match *self {}
            }

            fn end(self) -> Result<(), WalkError> {
                match self {}
            }
        }

        /// The fields of the record. Each entry goes to the sink of its
        /// field's target.
        struct UserFields<'s>(&'s mut StagedUser);

        impl MapSink for UserFields<'_> {
            type Ok = ();
            type Error = WalkError;
            type Entry<'e>
                = Either<<EmailField as SinkTarget>::Sink<'e>, <AgeField as SinkTarget>::Sink<'e>>
            where
                Self: 'e;

            fn entry(&mut self, key: &str) -> Result<Self::Entry<'_>, WalkError> {
                match key {
                    "email" if !self.0.saw_email => {
                        self.0.saw_email = true;
                        Ok(Either::Left(EmailField::sink(&mut self.0.email)))
                    }
                    "age" if !self.0.saw_age => {
                        self.0.saw_age = true;
                        Ok(Either::Right(AgeField::sink(&mut self.0.age)))
                    }
                    "email" | "age" => Err(refused("a field is given twice")),
                    _ => Err(refused("a field is not in the record")),
                }
            }

            fn end(self) -> Result<(), WalkError> {
                match self.0.saw_email && self.0.saw_age {
                    true => Ok(()),
                    false => Err(refused("a field of the record is missing")),
                }
            }
        }

        impl SinkTarget for EncryptedUser {
            type Staged = StagedUser;
            type Sink<'s> = UserSink<'s>;
            type Context = DeclaredContext;

            fn sink(staged: &mut StagedUser) -> UserSink<'_> {
                UserSink(staged)
            }

            fn finish<'a, K: 'static>(
                staged: StagedUser,
                cipher: &'a KeysetCipher<'_, K>,
                context: DeclaredContext,
            ) -> Pending<'a, Self, K> {
                EmailField::finish(staged.email, cipher, context.clone())
                    .zip(AgeField::finish(staged.age, cipher, context))
                    .map(|(Under(email, _), Under(age, _))| EncryptedUser { email, age })
            }
        }

        // ---------------------------------------------------------------
        // The same record, as the combinators declare it today.
        // ---------------------------------------------------------------

        fn the_combinators<'s, K: 'static>(
        ) -> Encryption<'s, User, (Encrypted<EqualityTerm>, StackCipherText), K, DeclaredContext>
        {
            indexed::<String, _, Borrowed, _>(Equality)
                .under(UsersEmail::own())
                .project(|user: &User| &user.email)
                .zip(
                    ciphertext::<u32, _, Borrowed>()
                        .under(UsersAge::own())
                        .project(|user: &User| &user.age),
                )
        }

        fn user() -> User {
            User {
                email: String::from(EMAIL),
                age: 36,
            }
        }

        /// The same record as a value from a language binding: a frame.
        fn a_frame() -> OwnedFrame {
            let fields = BTreeMap::from([
                ("email", OwnedFrame::of(EMAIL).expect("a frame")),
                ("age", OwnedFrame::of(36u32).expect("a frame")),
            ]);
            OwnedFrame::of(&fields).expect("a frame")
        }

        fn email_context() -> CallerContext {
            CallerContext::from(UsersEmail::own())
        }

        fn age_context() -> CallerContext {
            CallerContext::from(UsersAge::own())
        }

        #[tokio::test]
        async fn the_term_is_the_combinators_term() {
            let cipher = a_cipher().await;
            let keyset = cipher.default_keyset();
            let user = user();

            let record: EncryptedUser = encrypt_into(&keyset, &user, DeclaredContext::default())
                .await
                .expect("the record target encrypts");
            let (email, _) = keyset
                .run(the_combinators(), &user, DeclaredContext::default())
                .await
                .expect("the combinators encrypt");

            assert_eq!(
                record.email.terms, email.terms,
                "the record target's equality term should be the combinators' term"
            );
        }

        #[tokio::test]
        async fn each_way_makes_the_same_requests_under_the_same_contexts() {
            let cipher = a_cipher().await;
            let keyset = cipher.default_keyset();
            let user = user();

            let from_sink =
                encrypt_into::<EncryptedUser, _>(&keyset, &user, DeclaredContext::default());
            let from_combinators = keyset.run(the_combinators(), &user, DeclaredContext::default());

            assert_eq!(
                from_sink.key_count(),
                from_combinators.key_count(),
                "the record target should ask for as many keys as the combinators"
            );
            assert_eq!(
                format!("{:?}", from_sink.context()),
                format!("{:?}", from_combinators.context()),
                "the record target should report the contexts the combinators report"
            );
        }

        #[tokio::test]
        async fn todays_decrypt_opens_each_field_under_its_own_context() {
            let cipher = a_cipher().await;
            let keyset = cipher.default_keyset();

            let record: EncryptedUser = encrypt_into(&keyset, &user(), DeclaredContext::default())
                .await
                .expect("the record target encrypts");
            let email = String::decrypt_from_with_context(record.email, &cipher, email_context())
                .await
                .expect("the email opens under users/email");
            let age = u32::decrypt_from_with_context(record.age, &cipher, age_context())
                .await
                .expect("the age opens under users/age");

            assert_eq!(email, EMAIL, "the email should come back unchanged");
            assert_eq!(age, 36, "the age should come back unchanged");
        }

        #[tokio::test]
        async fn a_field_does_not_open_under_another_fields_context() {
            let cipher = a_cipher().await;
            let keyset = cipher.default_keyset();

            let record: EncryptedUser = encrypt_into(&keyset, &user(), DeclaredContext::default())
                .await
                .expect("the record target encrypts");
            let opened =
                String::decrypt_from_with_context(record.email, &cipher, age_context()).await;

            assert!(
                opened.is_err(),
                "the email, sealed under users/email, should not open under users/age"
            );
        }

        #[tokio::test]
        async fn a_frame_from_a_binding_goes_through_the_same_target() {
            let cipher = a_cipher().await;
            let keyset = cipher.default_keyset();

            let from_struct: EncryptedUser =
                encrypt_into(&keyset, &user(), DeclaredContext::default())
                    .await
                    .expect("the struct encrypts");
            let from_frame: EncryptedUser =
                encrypt_into(&keyset, a_frame(), DeclaredContext::default())
                    .await
                    .expect("the frame encrypts");

            assert_eq!(
                from_frame.email.terms, from_struct.email.terms,
                "a frame and a struct with the same fields should give the same term"
            );
            let age = u32::decrypt_from_with_context(from_frame.age, &cipher, age_context())
                .await
                .expect("the frame's age opens under users/age");
            assert_eq!(age, 36, "the frame's age should come back unchanged");
        }

        #[tokio::test]
        async fn a_frame_with_a_missing_or_an_unknown_field_is_refused() {
            let cipher = a_cipher().await;
            let keyset = cipher.default_keyset();
            let no_age = BTreeMap::from([("email", OwnedFrame::of(EMAIL).expect("a frame"))]);
            let no_age = OwnedFrame::of(&no_age).expect("a frame");
            let with_name = BTreeMap::from([
                ("email", OwnedFrame::of(EMAIL).expect("a frame")),
                ("age", OwnedFrame::of(36u32).expect("a frame")),
                ("name", OwnedFrame::of("Ada").expect("a frame")),
            ]);
            let with_name = OwnedFrame::of(&with_name).expect("a frame");

            let missing =
                encrypt_into::<EncryptedUser, _>(&keyset, &no_age, DeclaredContext::default())
                    .await;
            let unknown =
                encrypt_into::<EncryptedUser, _>(&keyset, &with_name, DeclaredContext::default())
                    .await;

            assert!(missing.is_err(), "a record with no age should be refused");
            assert!(
                unknown.is_err(),
                "a record with a field the target does not name should be refused"
            );
        }
    }

    mod given_a_value_that_is_not_one_scalar {
        use super::*;

        #[tokio::test]
        async fn the_equality_term_is_refused_as_the_combinators_refuse_it() {
            let cipher = a_cipher().await;
            let keyset = cipher.default_keyset();
            let list = vec![String::from("a"), String::from("b")];

            let from_sink =
                encrypt_into::<Encrypted<EqualityTerm>, _>(&keyset, &list, context()).await;
            let from_combinators = keyset
                .run(
                    indexed::<Vec<String>, _, Borrowed, _>(Equality),
                    &list,
                    context(),
                )
                .await;

            assert!(
                from_sink.is_err(),
                "a list has no equality term, so the sink target should refuse it"
            );
            assert!(
                from_combinators.is_err(),
                "a list has no equality term, so the combinators should refuse it"
            );
        }
    }
}
