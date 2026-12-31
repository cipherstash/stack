//! What a caller expects a label to be: [`Expectation`].

use recipher_aead::output::{Concat, HCons, HNil};

use crate::__private::PrivateTrait;
use crate::context::{Given, Labelled, OuterContext, TenantId, UniqueId};
use crate::decrypt::DecryptFold;
use crate::encrypt::{Bind, OutputLabels, Partition};
use crate::IntoContext;

/// A value that the caller expects a label of the declaration `D` to be.
/// [`DecryptCall::expect`](crate::decrypt::DecryptCall::expect) and
/// [`TypedDecryptCall::expect`](crate::decrypt::TypedDecryptCall::expect)
/// take it. A typed call must expect each label that the caller gave at
/// encryption. It must also expect the tenant of a partition that a record
/// reads from a field.
///
/// | Value | The declaration has |
/// |---|---|
/// | A [`TenantId`] | A labelled partition of that type, or a partition of that type that a record reads from a field |
/// | A [`UniqueId`] | A labelled bind of that type that a record does not read from a field |
/// | A tuple of two values | Each of the two |
///
/// A record compares a partition read from a field with the tenant in
/// `expect`, with a label or without one. A record compares a bind read
/// from a field with nothing that the caller gives. Each record has its
/// own value. So `expect` takes no value for that bind, labelled or not.
/// See [`from_field`](crate::context::from_field()).
///
/// Any other value for a partition or a bind that is not a label does not
/// compile. The encrypted value has no label to compare it with:
///
/// ```compile_fail
/// use stack_encrypt::context::UniqueId;
/// use stack_encrypt::decrypt::DecryptionDeclaration as _;
/// use stack_encrypt::encrypt::{ciphertext, Declaration as _};
/// use stack_encrypt::{segment, StackCipher, StackCipherText};
///
/// fn open<K>(encrypted: StackCipherText, cipher: &StackCipher<K>) {
///     let call = ciphertext()
///         .path(segment!("users"))
///         .bind(UniqueId(9u64))
///         .decrypt::<String, _>(encrypted, cipher)
///         .expect(UniqueId(9u64));
/// }
/// ```
///
/// Only this crate implements this trait.
#[diagnostic::on_unimplemented(
    message = "`{Self}` is not the value of a label of this declaration",
    label = "the declaration has no label of this type",
    note = "`expect` takes the value of a labelled partition or bind: a `TenantId` or a `UniqueId` of the type in the declaration",
    note = "say the label in the declaration: `.bind(label(given::<UniqueId<u128>>()))`"
)]
pub trait Expectation<D>: PrivateTrait<Expected> {
    /// The labels of the typed route that this value is the expectation
    /// of. A typed decrypt call takes them out of the list of the labels
    /// that it must expect.
    ///
    /// For a [`TenantId`] it is `HList![TenantId<T>]` when the caller gives
    /// the tenant at encryption. It is empty when the declaration has the
    /// value of the tenant, because the call compares the label with that
    /// value. A tuple has the labels of each of its two values.
    type Expected;

    /// `outer` with this value as one more that the caller expects.
    #[doc(hidden)]
    fn expected_in(self, outer: OuterContext) -> OuterContext;
}

/// The parameter of [`PrivateTrait`] for an [`Expectation`].
#[doc(hidden)]
pub struct Expected;

/// A declaration whose partition is a label with a value of the type
/// `V`. A decrypt call of it takes a `V` as an [`Expectation`].
#[diagnostic::on_unimplemented(
    message = "this declaration has no labelled partition of the type `{V}`",
    label = "`expect` has no label to compare this value with",
    note = "say the label in the declaration: `.partition(label(given::<TenantId<u64>>()))`",
    note = "the value in `expect` has the type of the label in the declaration"
)]
pub trait ExpectsPartition<V>: DecryptFold {
    /// The labels that a typed decrypt call must expect for this
    /// partition: the
    /// [`OutputLabels::Expected`]
    /// of the labelled partition.
    type Expected;
}

/// A declaration whose bind is a label with a value of the type `V`. A
/// decrypt call of it takes a `V` as an [`Expectation`].
#[diagnostic::on_unimplemented(
    message = "this declaration has no labelled bind of the type `{V}`",
    label = "`expect` has no label to compare this value with",
    note = "say the label in the declaration: `.bind(label(given::<UniqueId<u128>>()))`",
    note = "the value in `expect` has the type of the label in the declaration"
)]
pub trait ExpectsBind<V>: DecryptFold {
    /// The labels that a typed decrypt call must expect for this bind: the
    /// [`OutputLabels::Expected`]
    /// of the labelled bind.
    type Expected;
}

/// A labelled tenant ID with its value in the declaration.
impl<A, T> ExpectsPartition<TenantId<T>> for Partition<A, Labelled<TenantId<T>>>
where
    Partition<A, Labelled<TenantId<T>>>: DecryptFold,
{
    type Expected = <Labelled<TenantId<T>> as OutputLabels>::Expected;
}

/// A labelled tenant ID that the caller gives at encryption.
impl<A, T> ExpectsPartition<TenantId<T>> for Partition<A, Labelled<Given<TenantId<T>>>>
where
    Partition<A, Labelled<Given<TenantId<T>>>>: DecryptFold,
{
    type Expected = <Labelled<Given<TenantId<T>>> as OutputLabels>::Expected;
}

/// A bind is after the partition. So a declaration with a bind has the
/// labelled partition of the declaration inside it.
impl<A, B, V> ExpectsPartition<V> for Bind<A, B>
where
    Bind<A, B>: DecryptFold,
    A: ExpectsPartition<V>,
{
    type Expected = A::Expected;
}

/// A labelled unique ID with its value in the declaration.
impl<A, T> ExpectsBind<UniqueId<T>> for Bind<A, Labelled<UniqueId<T>>>
where
    Bind<A, Labelled<UniqueId<T>>>: DecryptFold,
{
    type Expected = <Labelled<UniqueId<T>> as OutputLabels>::Expected;
}

/// A labelled unique ID that the caller gives at encryption.
impl<A, T> ExpectsBind<UniqueId<T>> for Bind<A, Labelled<Given<UniqueId<T>>>>
where
    Bind<A, Labelled<Given<UniqueId<T>>>>: DecryptFold,
{
    type Expected = <Labelled<Given<UniqueId<T>>> as OutputLabels>::Expected;
}

impl<T> PrivateTrait<Expected> for TenantId<T> {}

/// The tenant ID that the labelled partition must be.
impl<D, T> Expectation<D> for TenantId<T>
where
    D: ExpectsPartition<TenantId<T>>,
    T: IntoContext<'static>,
{
    type Expected = <D as ExpectsPartition<TenantId<T>>>::Expected;

    fn expected_in(self, outer: OuterContext) -> OuterContext {
        outer.expecting(self.into_context())
    }
}

impl<T> PrivateTrait<Expected> for UniqueId<T> {}

/// The unique ID that the labelled bind must be.
impl<D, T> Expectation<D> for UniqueId<T>
where
    D: ExpectsBind<UniqueId<T>>,
    T: IntoContext<'static>,
{
    type Expected = <D as ExpectsBind<UniqueId<T>>>::Expected;

    fn expected_in(self, outer: OuterContext) -> OuterContext {
        outer.expecting(self.into_context())
    }
}

impl<First, Second> PrivateTrait<Expected> for (First, Second) {}

/// Two values that the caller expects. Both must hold.
impl<D, First, Second> Expectation<D> for (First, Second)
where
    First: Expectation<D>,
    Second: Expectation<D>,
    First::Expected: Concat<Second::Expected>,
{
    type Expected = <First::Expected as Concat<Second::Expected>>::Output;

    fn expected_in(self, outer: OuterContext) -> OuterContext {
        self.1.expected_in(self.0.expected_in(outer))
    }
}

impl PrivateTrait<Expected> for HNil {}

impl<LABEL, REST> PrivateTrait<Expected> for HCons<LABEL, REST> {}

/// A list of labels, with the labels `LABELS` taken out.
///
/// A typed decrypt call lists the labels that it must expect, as
/// `HList![TenantId<u64>, UniqueId<u128>]`.
/// [`expect`](crate::decrypt::TypedDecryptCall::expect) takes the labels of
/// its value out of that list. `expect(TenantId(42u64))` leaves
/// `HList![UniqueId<u128>]`.
///
/// `PLACES` says where each label is in the list. The compiler finds it,
/// so a caller never names it. A developer meets this trait only in an
/// error: a label that the call expects already is not in the list.
///
/// Only this crate implements this trait.
pub trait Without<LABELS, PLACES>: PrivateTrait<Expected> {
    /// The labels that are left.
    type Rest;
}

/// Taking out no label leaves the list as it is.
impl<LIST> Without<HNil, HNil> for LIST
where
    LIST: PrivateTrait<Expected>,
{
    type Rest = LIST;
}

/// Take out the first label, then the others.
impl<LIST, LABEL, LABELS, PLACE, PLACES> Without<HCons<LABEL, LABELS>, HCons<PLACE, PLACES>>
    for LIST
where
    LIST: WithoutLabel<LABEL, PLACE>,
    LIST::Rest: Without<LABELS, PLACES>,
{
    type Rest = <LIST::Rest as Without<LABELS, PLACES>>::Rest;
}

/// A list of labels, with the one label `LABEL` taken out. `PLACE` says
/// where it is, as for [`Without`].
///
/// Only this crate implements this trait.
#[diagnostic::on_unimplemented(
    message = "the call expects the label `{LABEL}` already",
    label = "`{LABEL}` is expected already",
    note = "call `expect` once for each label"
)]
pub trait WithoutLabel<LABEL, PLACE>: PrivateTrait<Expected> {
    /// The labels that are left.
    type Rest: PrivateTrait<Expected>;
}

impl<LABEL, TAIL> WithoutLabel<LABEL, place::Here> for HCons<LABEL, TAIL>
where
    TAIL: PrivateTrait<Expected>,
{
    type Rest = TAIL;
}

impl<HEAD, TAIL, LABEL, PLACE> WithoutLabel<LABEL, place::There<PLACE>> for HCons<HEAD, TAIL>
where
    TAIL: WithoutLabel<LABEL, PLACE>,
{
    type Rest = HCons<HEAD, TAIL::Rest>;
}

/// The place of a label in a list, as types. A caller never names them, so
/// they are public only in this private module.
mod place {
    use std::marker::PhantomData;

    /// The label is the first label of the list.
    pub struct Here;

    /// The label is at the place `PLACE` in the rest of the list.
    pub struct There<PLACE>(PhantomData<PLACE>);
}

/// A list of the labels that a typed decrypt call must expect, with none
/// left.
///
/// A [`TypedDecryptCall`](crate::decrypt::TypedDecryptCall) is awaited, or
/// made a [`Pending`](crate::Pending), only when its list has this trait.
/// `HNil` has it. A longer list has it only when each label in it is
/// [`ExpectedAlready`]. No label is. So a call does not compile until it
/// has [`expect`](crate::decrypt::TypedDecryptCall::expect) for each label
/// that the caller gave at encryption.
///
/// A partition that a record reads from a field needs `expect` too.
///
/// Only this crate implements this trait.
#[diagnostic::on_unimplemented(
    message = "the call does not expect each label that the caller gave at encryption",
    label = "the call must expect the labels `{Self}`",
    note = "call `.expect(..)` with the value that you expect for each label"
)]
pub trait NothingToExpect: PrivateTrait<Expected> {}

impl NothingToExpect for HNil {}

impl<LABEL, REST> NothingToExpect for HCons<LABEL, REST>
where
    LABEL: ExpectedAlready,
    REST: NothingToExpect,
{
}

/// A label that a typed decrypt call has expected already.
///
/// No type implements this trait. `expect` takes a label out of the list of
/// the labels that the call must expect. So a label that is still in the
/// list is not expected. A developer meets this trait in the error for a
/// call that lacks an `expect`, such as `.expect(TenantId(42u64))`. The
/// error names the label.
#[diagnostic::on_unimplemented(
    message = "the call does not expect the label `{Self}`: give the value that you expect with `.expect(..)`",
    label = "add `.expect(..)` with the `{Self}` that you expect",
    note = "each label that the caller gives at encryption is checked at decryption",
    note = "pass your own value to `expect`, such as the tenant of the caller, or the ID from the key column of the row",
    note = "the label is stored with the sealed value, so the stored label alone does not say who may read the value"
)]
pub trait ExpectedAlready: PrivateTrait<Expected> {}

#[cfg(test)]
mod tests {
    use crate::context::{given, label, TenantId, UniqueId};
    use crate::decrypt::DecryptionDeclaration as _;
    use crate::encrypt::{ciphertext, Declaration as _, EncryptionDeclaration as _};
    use crate::error::refusal::Reason;
    use crate::kms::FakeDataKeySource;
    use crate::tests::cipher;
    use crate::{segment, CipherText, Error, PassthroughFrame, StackCipher, StackCipherText};

    /// The reason of a refusal of the caller's input.
    fn reason<T>(result: &Result<T, Error>) -> Option<Reason> {
        match result {
            Err(Error::Input(refusal)) => refusal.reason(),
            _ => None,
        }
    }

    /// The nodes of `encrypted`, to change one.
    fn nodes(encrypted: &mut StackCipherText) -> &mut Vec<(String, StackCipherText)> {
        match encrypted {
            CipherText::Map(nodes) => nodes,
            other => panic!("expected a map of outputs, got: {other:?}"),
        }
    }

    mod given_a_partition_and_a_bind_that_are_labels {
        use super::*;

        /// The value 7, encrypted for the tenant 42 and the unique ID 9.
        /// Both are labels that the caller gives.
        async fn sealed(cipher: &StackCipher<FakeDataKeySource>) -> StackCipherText {
            ciphertext()
                .path(segment!("users"))
                .partition(label(given::<TenantId<u64>>()))
                .bind(label(given::<UniqueId<u128>>()))
                .encrypt(7u64, &cipher.default_keyset())
                .with_partition(TenantId(42u64))
                .with_bind(UniqueId(9u128))
                .await
                .expect("the declaration should encrypt")
        }

        /// A decrypt call of the same declaration into a `u64`.
        macro_rules! open {
            ($encrypted:expr, $cipher:expr) => {
                ciphertext()
                    .path(segment!("users"))
                    .partition(label(given::<TenantId<u64>>()))
                    .bind(label(given::<UniqueId<u128>>()))
                    .decrypt::<u64, _>($encrypted, $cipher)
            };
        }

        #[tokio::test]
        async fn decrypts_with_no_value_from_the_caller() {
            let cipher = cipher().await;
            let encrypted = sealed(&cipher).await;

            let opened = open!(encrypted, &cipher).await;

            assert_eq!(
                opened.ok(),
                Some(7),
                "the labels should give the partition and the bind"
            );
        }

        #[tokio::test]
        async fn decrypts_a_label_that_is_what_the_caller_expects() {
            let cipher = cipher().await;
            let encrypted = sealed(&cipher).await;

            let opened = open!(encrypted, &cipher).expect(UniqueId(9u128)).await;

            assert_eq!(
                opened.ok(),
                Some(7),
                "the value should decrypt when the label is the expected one"
            );
        }

        #[tokio::test]
        async fn refuses_a_bind_that_the_caller_does_not_expect() {
            let cipher = cipher().await;
            let encrypted = sealed(&cipher).await;

            let refused = open!(encrypted, &cipher).expect(UniqueId(8u128)).await;

            assert!(
                matches!(refused, Err(Error::ContextMismatch { .. })),
                "expected `Error::ContextMismatch`, got: {refused:?}"
            );
        }

        #[tokio::test]
        async fn refuses_a_partition_that_the_caller_does_not_expect() {
            let cipher = cipher().await;
            let encrypted = sealed(&cipher).await;

            let refused = open!(encrypted, &cipher).expect(TenantId(43u64)).await;

            assert!(
                matches!(refused, Err(Error::ContextMismatch { .. })),
                "expected `Error::ContextMismatch`, got: {refused:?}"
            );
        }

        #[tokio::test]
        async fn takes_two_expectations_as_a_tuple() {
            let cipher = cipher().await;

            let both = open!(sealed(&cipher).await, &cipher)
                .expect((TenantId(42u64), UniqueId(9u128)))
                .await;
            let one_differs = open!(sealed(&cipher).await, &cipher)
                .expect((TenantId(42u64), UniqueId(8u128)))
                .await;

            assert_eq!(both.ok(), Some(7), "both labels are the expected ones");
            assert!(
                matches!(one_differs, Err(Error::ContextMismatch { .. })),
                "expected `Error::ContextMismatch` when one differs, got: {one_differs:?}"
            );
        }

        #[tokio::test]
        async fn takes_two_expectations_in_two_calls() {
            let cipher = cipher().await;

            let both = open!(sealed(&cipher).await, &cipher)
                .expect(TenantId(42u64))
                .expect(UniqueId(9u128))
                .await;
            let one_differs = open!(sealed(&cipher).await, &cipher)
                .expect(TenantId(43u64))
                .expect(UniqueId(9u128))
                .await;

            assert_eq!(both.ok(), Some(7), "both labels are the expected ones");
            assert!(
                matches!(one_differs, Err(Error::ContextMismatch { .. })),
                "expected `Error::ContextMismatch` when one differs, got: {one_differs:?}"
            );
        }

        #[tokio::test]
        async fn does_not_decrypt_under_a_label_that_was_changed() {
            let cipher = cipher().await;
            let mut encrypted = sealed(&cipher).await;
            let other = ciphertext()
                .path(segment!("users"))
                .partition(label(TenantId(43u64)))
                .encrypt(7u64, &cipher.default_keyset())
                .await
                .expect("the other declaration should encrypt");
            // The label of the tenant 43 replaces the label of the tenant 42.
            let mut other = other;
            let label_of_43 = nodes(&mut other)
                .drain(..)
                .find(|(key, _)| key == "tenant_id")
                .expect("the other value has a tenant label");
            for node in nodes(&mut encrypted).iter_mut() {
                if node.0 == "tenant_id" {
                    *node = (
                        label_of_43.0.clone(),
                        CipherText::Label(match &label_of_43.1 {
                            CipherText::Label(frame) => PassthroughFrame(frame.0.clone()),
                            other => panic!("expected a label, got: {other:?}"),
                        }),
                    );
                }
            }

            let refused = open!(encrypted, &cipher).await;

            assert!(
                matches!(refused, Err(Error::Aead)),
                "a changed label gives another context, so expected `Error::Aead`, got: {refused:?}"
            );
        }

        #[tokio::test]
        async fn refuses_an_encrypted_value_with_no_label() {
            let cipher = cipher().await;
            let mut encrypted = sealed(&cipher).await;
            nodes(&mut encrypted).retain(|(key, _)| key != "unique_id");

            let refused = open!(encrypted, &cipher).await;

            assert_eq!(
                reason(&refused),
                Some(Reason::NoLabelNode),
                "a value with no label for the bind should be refused, got: {refused:?}"
            );
        }

        #[tokio::test]
        async fn refuses_a_node_under_the_key_that_is_not_a_label() {
            let cipher = cipher().await;
            let mut encrypted = sealed(&cipher).await;
            for node in nodes(&mut encrypted).iter_mut() {
                if node.0 == "unique_id" {
                    node.1 = CipherText::Passthrough(PassthroughFrame(vec![0x00]));
                }
            }

            let refused = open!(encrypted, &cipher).await;

            assert_eq!(
                reason(&refused),
                Some(Reason::NotLabel),
                "a value in the clear under the key should be refused, got: {refused:?}"
            );
        }
    }

    mod given_a_label_with_its_value_in_the_declaration {
        use super::*;

        #[tokio::test]
        async fn decrypts_the_value_of_the_same_declaration() {
            let cipher = cipher().await;
            let email = ciphertext()
                .path(segment!("users"))
                .bind(label(UniqueId(9u64)));
            let encrypted = email
                .encrypt(7u64, &cipher.default_keyset())
                .await
                .expect("the declaration should encrypt");

            let opened: Result<u64, _> = email.decrypt(encrypted, &cipher).await;

            assert_eq!(opened.ok(), Some(7), "the label is the declared value");
        }

        #[tokio::test]
        async fn refuses_a_label_that_is_not_the_declared_value() {
            let cipher = cipher().await;
            let encrypted = ciphertext()
                .path(segment!("users"))
                .bind(label(UniqueId(10u64)))
                .encrypt(7u64, &cipher.default_keyset())
                .await
                .expect("the declaration should encrypt");

            let refused: Result<u64, _> = ciphertext()
                .path(segment!("users"))
                .bind(label(UniqueId(9u64)))
                .decrypt(encrypted, &cipher)
                .await;

            assert!(
                matches!(refused, Err(Error::ContextMismatch { .. })),
                "the declared value is an expectation, so expected `Error::ContextMismatch`, got: {refused:?}"
            );
        }

        #[tokio::test]
        async fn refuses_a_value_that_was_encrypted_with_no_label() {
            let cipher = cipher().await;
            let encrypted = ciphertext()
                .path(segment!("users"))
                .bind(UniqueId(9u64))
                .encrypt(7u64, &cipher.default_keyset())
                .await
                .expect("the declaration should encrypt");

            let refused: Result<u64, _> = ciphertext()
                .path(segment!("users"))
                .bind(label(UniqueId(9u64)))
                .decrypt(encrypted, &cipher)
                .await;

            assert_eq!(
                reason(&refused),
                Some(Reason::NoLabelNode),
                "a value with no label should be refused, got: {refused:?}"
            );
        }
    }

    mod given_a_labelled_path {
        use super::*;

        /// The value 7, encrypted under the labelled path `users`, `email`.
        async fn sealed(cipher: &StackCipher<FakeDataKeySource>) -> StackCipherText {
            ciphertext()
                .path(label(segment!("users")))
                .path(label(segment!("email")))
                .encrypt(7u64, &cipher.default_keyset())
                .await
                .expect("the declaration should encrypt")
        }

        #[tokio::test]
        async fn decrypts_the_value_of_the_same_path() {
            let cipher = cipher().await;
            let encrypted = sealed(&cipher).await;

            let opened: Result<u64, _> = ciphertext()
                .path(label(segment!("users")))
                .path(label(segment!("email")))
                .decrypt(encrypted, &cipher)
                .await;

            assert_eq!(opened.ok(), Some(7), "the label is the declared path");
        }

        #[tokio::test]
        async fn refuses_a_label_with_another_segment() {
            let cipher = cipher().await;
            let encrypted = sealed(&cipher).await;

            let refused: Result<u64, _> = ciphertext()
                .path(label(segment!("users")))
                .path(label(segment!("name")))
                .decrypt(encrypted, &cipher)
                .await;

            assert!(
                matches!(refused, Err(Error::ContextMismatch { .. })),
                "expected `Error::ContextMismatch` for another path, got: {refused:?}"
            );
        }

        #[tokio::test]
        async fn refuses_a_label_with_more_segments_than_the_declaration() {
            let cipher = cipher().await;
            let encrypted = sealed(&cipher).await;

            let refused: Result<u64, _> = ciphertext()
                .path(label(segment!("email")))
                .decrypt(encrypted, &cipher)
                .await;

            assert!(
                matches!(refused, Err(Error::ContextMismatch { .. })),
                "expected `Error::ContextMismatch` for a longer label, got: {refused:?}"
            );
        }

        #[tokio::test]
        async fn refuses_a_label_with_fewer_segments_than_the_declaration() {
            let cipher = cipher().await;
            let encrypted = sealed(&cipher).await;

            let refused: Result<u64, _> = ciphertext()
                .path(label(segment!("app")))
                .path(label(segment!("users")))
                .path(label(segment!("email")))
                .decrypt(encrypted, &cipher)
                .await;

            assert!(
                matches!(refused, Err(Error::ContextMismatch { .. })),
                "expected `Error::ContextMismatch` for a shorter label, got: {refused:?}"
            );
        }

        #[tokio::test]
        async fn refuses_a_value_with_no_label_of_the_path() {
            let cipher = cipher().await;
            let encrypted = ciphertext()
                .path(segment!("users"))
                .path(segment!("email"))
                .encrypt(7u64, &cipher.default_keyset())
                .await
                .expect("the declaration should encrypt");

            let refused: Result<u64, _> = ciphertext()
                .path(label(segment!("users")))
                .path(label(segment!("email")))
                .decrypt(encrypted, &cipher)
                .await;

            assert_eq!(
                reason(&refused),
                Some(Reason::NoLabelNode),
                "a value with no label of the path should be refused, got: {refused:?}"
            );
        }
    }

    mod given_no_label_in_the_declaration {
        use super::*;

        #[tokio::test]
        async fn decrypts_a_value_that_has_labels() {
            let cipher = cipher().await;
            let encrypted = ciphertext()
                .path(label(segment!("users")))
                .partition(label(TenantId(42u64)))
                .encrypt(7u64, &cipher.default_keyset())
                .await
                .expect("the declaration should encrypt");

            let opened: Result<u64, _> = ciphertext()
                .path(segment!("users"))
                .partition(TenantId(42u64))
                .decrypt(encrypted, &cipher)
                .await;

            assert_eq!(
                opened.ok(),
                Some(7),
                "a declaration with no label should not read the labels"
            );
        }
    }
}
