//! The [`Bind`] adapter.

use recipher_aead::{Node, Plaintext};

use crate::__private::PrivateTrait;
use crate::cipher::CipherRef;
use crate::context::{AtMostFour, IntoBind, OuterContext};
use crate::decrypt::{DecryptFold, DecryptionDeclaration, Decrypts};
use crate::encrypt::traits::StageError;
use crate::encrypt::{Declaration, EncryptFold, EncryptionDeclaration, Encrypts, PathLabelling};
use crate::{KeysetCipher, Pending, StackCipherText};

/// A declaration with a bind. See [`Declaration::bind`].
#[derive(Clone, Copy)]
pub struct Bind<A, B>(pub(crate) A, pub(crate) B);

impl<A, B> Bind<A, B>
where
    B: IntoBind,
{
    /// The declaration inside, and `outer` with this adapter's bind
    /// added. Encryption and decryption both call it, so the two add the
    /// same component.
    pub(crate) fn inside(self, outer: OuterContext) -> (A, OuterContext) {
        let label = self.1.label();
        let declared = self.1.into_declared();
        (self.0, outer.preceded_by_bind(declared, label))
    }
}

impl<A, B> PrivateTrait for Bind<A, B> {}

impl<A, B> Declaration for Bind<A, B>
where
    A: Declaration,
    B: IntoBind,
    B::Given<A::GivenBinds>: AtMostFour,
{
    type GivenPartitions = A::GivenPartitions;
    type GivenBinds = B::Given<A::GivenBinds>;

    #[cfg(all(feature = "dynamic", feature = "test-support"))]
    fn to_dynamic(
        self,
        outer: OuterContext,
    ) -> Result<crate::dynamic::DynamicDeclaration, crate::dynamic::NotDynamic> {
        // The data has the name of a `given` bind in the place of its
        // value. So there is no value to add to `outer`.
        if let Some(name) = self.1.given_name() {
            let labelled = self.1.label().is_some();
            return self.0.to_dynamic(outer)?.with_given_bind(name, labelled);
        }
        if let Some(field) = self.1.field_to_read() {
            let labelled = self.1.label().is_some();
            return self
                .0
                .to_dynamic(outer)?
                .with_bind_from_a_field(field, labelled);
        }
        let (inside, outer) = self.inside(outer);
        inside.to_dynamic(outer)
    }
}

impl<A, B> EncryptFold for Bind<A, B>
where
    A: EncryptFold,
    B: IntoBind,
    B::Given<A::GivenBinds>: AtMostFour,
{
    type StagedPlaintext = A::StagedPlaintext;
    type Sink<'s>
        = A::Sink<'s>
    where
        Self: 's;

    fn sink(&self) -> Self::Sink<'_> {
        self.0.sink()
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

/// A bind changes the context only. So a declaration with a bind
/// encrypts what the declaration inside encrypts.
impl<A, B, V> Encrypts<V> for Bind<A, B>
where
    A: Encrypts<V>,
    B: IntoBind,
    B::Given<A::GivenBinds>: AtMostFour,
{
    fn stage(&self, value: V) -> Result<Self::StagedPlaintext, StageError> {
        self.0.stage(value)
    }
}

/// It decrypts into what the declaration inside decrypts into.
impl<A, B, T> Decrypts<T> for Bind<A, B>
where
    A: Decrypts<T>,
    B: IntoBind,
    B::Given<A::GivenBinds>: AtMostFour,
    B::GivenAtDecryption<A::DecryptBinds>: AtMostFour,
{
    type Opened = A::Opened;
}

impl<A, B> DecryptFold for Bind<A, B>
where
    A: DecryptFold,
    B: IntoBind,
    B::Given<A::GivenBinds>: AtMostFour,
    B::GivenAtDecryption<A::DecryptBinds>: AtMostFour,
{
    type DecryptPartitions = A::DecryptPartitions;
    type DecryptBinds = B::GivenAtDecryption<A::DecryptBinds>;

    fn fold_decrypt<'a, K>(
        self,
        encrypted: StackCipherText,
        cipher: CipherRef<'a, K>,
        outer: OuterContext,
    ) -> Pending<'a, Node<Plaintext>, K>
    where
        K: 'a,
    {
        let (inside, outer) = self.inside(outer);
        inside.fold_decrypt(encrypted, cipher, outer)
    }
}

// A `Bind` takes no path and no partition. So every bind is after every
// path and every partition.

/// A declaration that takes a bind, with [`bind`](Declaration::bind): a
/// declaration whose last call was a path or a partition.
///
/// A [record](crate::encrypt::record()) takes a bind after its paths and
/// its partition, and before its fields. It is the bind of every field of
/// the record.
///
/// This trait is the bound of that method. A declaration that does not
/// have it does not compile with `.bind(..)`, and the text of the trait
/// is what the compiler says.
#[diagnostic::on_unimplemented(
    message = "`{Self}` does not take a bind",
    note = "a bind goes after a path, and after the partition if there is one: `ciphertext().path(..).bind(..)`",
    note = "a declaration takes one bind, and a value in the clear takes none",
    note = "a record takes its bind after its paths and its partition, and before its fields",
    note = "a sequence takes no bind: the bind goes on the declaration inside `each(..)`"
)]
pub trait BindDeclaration: Declaration {}

// A `Bind` does not take a bind. A declaration has at most one. The only
// bind is a `UniqueId`. Each name is used once.

/// A `Bind` takes no path. So only
/// [`PathDeclaration`](crate::encrypt::PathDeclaration) refuses one.
impl<A, B, Segment> PathLabelling<Segment> for Bind<A, B>
where
    A: Declaration,
    B: IntoBind,
    B::Given<A::GivenBinds>: AtMostFour,
{
}

/// A bind is a component of the context of a ciphertext. So a declaration with
/// a bind can encrypt.
impl<A, B> EncryptionDeclaration for Bind<A, B>
where
    A: BindDeclaration + EncryptFold,
    B: IntoBind,
    B::Given<A::GivenBinds>: AtMostFour,
{
}

/// A declaration with a bind can decrypt too, when the declaration inside
/// has the decrypt step.
impl<A, B> DecryptionDeclaration for Bind<A, B>
where
    A: BindDeclaration + DecryptFold,
    B: IntoBind,
    B::Given<A::GivenBinds>: AtMostFour,
    B::GivenAtDecryption<A::DecryptBinds>: AtMostFour,
{
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::context::{TenantId, UniqueId};
    use crate::encrypt::ciphertext;
    use crate::tests::{cipher, open, pair, seal, sealed_node, text, with_paths};
    use crate::{nonempty, segment, Error};

    mod given_an_outer_context_with_no_component {
        use super::*;

        #[test]
        fn adds_its_bind_with_its_name() {
            let bind = Bind(ciphertext(), UniqueId(nonempty!("record-7")));

            let (_, outer) = bind.inside(OuterContext::empty());

            assert_eq!(
                outer.ciphertext(),
                Some(pair(text("unique_id"), text("record-7"))),
                "the bind should be the component `(unique_id, record-7)`"
            );
        }
    }

    mod given_an_outer_context_that_has_a_component {
        use super::*;

        #[test]
        fn puts_its_bind_after_a_path_whatever_the_order_of_the_calls() {
            let bind = Bind(ciphertext(), UniqueId(nonempty!("record-7")));

            let (_, outer) = bind.inside(with_paths(["users"]));

            assert_eq!(
                outer.ciphertext(),
                Some(pair(
                    text("users"),
                    pair(text("unique_id"), text("record-7"))
                )),
                "a bind should be after every path"
            );
        }
    }

    mod given_a_bind_over_a_path_and_a_partition {
        use super::*;

        #[tokio::test]
        async fn seals_under_the_path_then_the_partition_then_the_bind() {
            let cipher = cipher().await;
            let chained = ciphertext()
                .path(segment!("users"))
                .partition(TenantId(nonempty!("acme")))
                .bind(UniqueId(42u64));

            let encrypted = seal(&cipher, chained, OuterContext::empty()).await;

            let opened: Result<u64, _> = cipher
                .decrypt(
                    sealed_node(encrypted),
                    (("users", ("tenant_id", "acme")), ("unique_id", 42u64)),
                )
                .await;
            assert_eq!(
                opened.expect("the three components in order should open the ciphertext"),
                7,
                "the context should be `((users, (tenant_id, acme)), (unique_id, 42))`"
            );
        }
    }

    mod given_a_bind_over_a_path {
        use super::*;

        #[tokio::test]
        async fn seals_under_the_path_then_the_named_bind() {
            let cipher = cipher().await;
            let declaration = ciphertext().path(segment!("users")).bind(UniqueId(42u64));

            let encrypted = seal(&cipher, declaration, OuterContext::empty()).await;

            let opened: Result<u64, _> = cipher
                .decrypt(sealed_node(encrypted), ("users", ("unique_id", 42u64)))
                .await;
            assert_eq!(
                opened.expect("`(users, (unique_id, 42))` should open the ciphertext"),
                7,
                "the value should be sealed under `(users, (unique_id, 42))`"
            );
        }

        #[tokio::test]
        async fn does_not_seal_under_the_value_with_no_name() {
            let cipher = cipher().await;
            let declaration = ciphertext().path(segment!("users")).bind(UniqueId(42u64));

            let encrypted = seal(&cipher, declaration, OuterContext::empty()).await;

            let opened: Result<u64, _> = cipher
                .decrypt(sealed_node(encrypted), ("users", 42u64))
                .await;
            assert!(
                matches!(opened, Err(Error::Aead)),
                "`(users, 42)` should not open the ciphertext, got: {opened:?}"
            );
        }

        #[tokio::test]
        async fn does_not_open_as_a_partition_with_the_same_value() {
            let cipher = cipher().await;
            let users = || ciphertext().path(segment!("users"));
            let bound = users().bind(UniqueId(42u64));
            let partitioned = users().partition(TenantId(42u64));
            let encrypted = seal(&cipher, bound, OuterContext::empty()).await;

            let refused = open(&cipher, partitioned, encrypted, OuterContext::empty())
                .await
                .err();

            assert!(
                matches!(refused, Some(Error::Aead)),
                "a partition should not open a value of a bind, got: {refused:?}"
            );
        }
    }

    mod given_an_encrypted_value {
        use super::*;

        #[tokio::test]
        async fn opens_under_its_bind() {
            let cipher = cipher().await;
            let record = || ciphertext().path(segment!("users")).bind(UniqueId(42u64));
            let encrypted = seal(&cipher, record(), OuterContext::empty()).await;

            let opened = open(&cipher, record(), encrypted, OuterContext::empty()).await;

            assert_eq!(
                opened.expect("the bind that sealed the value should open it"),
                7,
                "the opened value should be the sealed value"
            );
        }

        #[tokio::test]
        async fn does_not_open_under_another_bind() {
            let cipher = cipher().await;
            let users = || ciphertext().path(segment!("users"));
            let record_42 = users().bind(UniqueId(42u64));
            let record_43 = users().bind(UniqueId(43u64));
            let encrypted = seal(&cipher, record_42, OuterContext::empty()).await;

            let refused = open(&cipher, record_43, encrypted, OuterContext::empty())
                .await
                .err();

            assert!(
                matches!(refused, Some(Error::Aead)),
                "expected `Error::Aead`, got: {refused:?}"
            );
        }
    }
}
