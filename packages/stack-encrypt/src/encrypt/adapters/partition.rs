//! The [`Partition`] adapter.

use recipher_aead::{Node, Plaintext};

use crate::__private::PrivateTrait;
use crate::cipher::CipherRef;
use crate::context::{AtMostFour, IntoPartition, OuterContext};
use crate::decrypt::{DecryptFold, DecryptionDeclaration, Decrypts};
use crate::encrypt::traits::StageError;
use crate::encrypt::{
    BindDeclaration, Declaration, EncryptFold, EncryptionDeclaration, Encrypts, PathLabelling,
};
use crate::{KeysetCipher, Pending, StackCipherText};

/// A declaration with a partition. See
/// [`Declaration::partition`].
#[derive(Clone, Copy)]
pub struct Partition<A, P>(pub(crate) A, pub(crate) P);

impl<A, P> Partition<A, P>
where
    P: IntoPartition,
{
    /// The declaration inside, and `outer` with this adapter's partition
    /// added. Encryption and decryption both call it, so the two add the
    /// same component.
    pub(crate) fn inside(self, outer: OuterContext) -> (A, OuterContext) {
        let label = self.1.label();
        let declared = self.1.into_declared();
        (self.0, outer.preceded_by_partition(declared, label))
    }
}

impl<A, P> PrivateTrait for Partition<A, P> {}

impl<A, P> Declaration for Partition<A, P>
where
    A: Declaration,
    P: IntoPartition,
    P::Given<A::GivenPartitions>: AtMostFour,
{
    type GivenPartitions = P::Given<A::GivenPartitions>;
    type GivenBinds = A::GivenBinds;

    #[cfg(all(feature = "dynamic", feature = "test-support"))]
    fn to_dynamic(
        self,
        outer: OuterContext,
    ) -> Result<crate::dynamic::DynamicDeclaration, crate::dynamic::NotDynamic> {
        // The data has the name of a `given` partition in the place of its
        // value. So there is no value to add to `outer`.
        if let Some(name) = self.1.given_name() {
            let labelled = self.1.label().is_some();
            return self
                .0
                .to_dynamic(outer)?
                .with_given_partition(name, labelled);
        }
        if let Some(field) = self.1.field_to_read() {
            let labelled = self.1.label().is_some();
            return self
                .0
                .to_dynamic(outer)?
                .with_partition_from_a_field(field, labelled);
        }
        let (inside, outer) = self.inside(outer);
        inside.to_dynamic(outer)
    }
}

impl<A, P> EncryptFold for Partition<A, P>
where
    A: EncryptFold,
    P: IntoPartition,
    P::Given<A::GivenPartitions>: AtMostFour,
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

/// A partition changes the context only. So a declaration with a partition
/// encrypts what the declaration inside encrypts.
impl<A, P, V> Encrypts<V> for Partition<A, P>
where
    A: Encrypts<V>,
    P: IntoPartition,
    P::Given<A::GivenPartitions>: AtMostFour,
{
    fn stage(&self, value: V) -> Result<Self::StagedPlaintext, StageError> {
        self.0.stage(value)
    }
}

/// It decrypts into what the declaration inside decrypts into.
impl<A, P, T> Decrypts<T> for Partition<A, P>
where
    A: Decrypts<T>,
    P: IntoPartition,
    P::Given<A::GivenPartitions>: AtMostFour,
    P::GivenAtDecryption<A::DecryptPartitions>: AtMostFour,
{
    type Opened = A::Opened;
}

impl<A, P> DecryptFold for Partition<A, P>
where
    A: DecryptFold,
    P: IntoPartition,
    P::Given<A::GivenPartitions>: AtMostFour,
    P::GivenAtDecryption<A::DecryptPartitions>: AtMostFour,
{
    type DecryptPartitions = P::GivenAtDecryption<A::DecryptPartitions>;
    type DecryptBinds = A::DecryptBinds;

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

/// A declaration that takes a partition, with
/// [`partition`](Declaration::partition): a declaration whose last call
/// was a path.
///
/// A [record](crate::encrypt::record()) takes a partition after its
/// paths, and before its bind and its fields. It is the partition of
/// every field of the record.
///
/// This trait is the bound of that method. A declaration that does not
/// have it does not compile with `.partition(..)`, and the text of the
/// trait is what the compiler says.
#[diagnostic::on_unimplemented(
    message = "`{Self}` does not take a partition",
    note = "a partition goes after a path and before a bind: `ciphertext().path(..).partition(..)`",
    note = "a declaration takes one partition, and a value in the clear takes none",
    note = "a record takes its partition after its paths, and before its bind and its fields",
    note = "a sequence takes no partition: the partition goes on the declaration inside `each(..)`"
)]
pub trait PartitionDeclaration: Declaration {}

// A `Partition` does not take a path. So every path is before the
// partition.
//
// A `Partition` does not take a partition. A declaration has at most
// one. The only partition is a `TenantId`. Each name is used once.

/// A `Partition` takes no path. So only
/// [`PathDeclaration`](crate::encrypt::PathDeclaration) refuses one.
impl<A, P, Segment> PathLabelling<Segment> for Partition<A, P>
where
    A: Declaration,
    P: IntoPartition,
    P::Given<A::GivenPartitions>: AtMostFour,
{
}

/// A bind can follow a partition, when the declaration inside takes a
/// bind.
impl<A, P> BindDeclaration for Partition<A, P>
where
    A: BindDeclaration,
    P: IntoPartition,
    P::Given<A::GivenPartitions>: AtMostFour,
{
}

/// A partition is a component of the context of a ciphertext and of a term. So
/// a declaration with a partition can encrypt.
impl<A, P> EncryptionDeclaration for Partition<A, P>
where
    A: PartitionDeclaration + EncryptFold,
    P: IntoPartition,
    P::Given<A::GivenPartitions>: AtMostFour,
{
}

/// A declaration with a partition can decrypt too, when the declaration
/// inside has the decrypt step.
impl<A, P> DecryptionDeclaration for Partition<A, P>
where
    A: PartitionDeclaration + DecryptFold,
    P: IntoPartition,
    P::Given<A::GivenPartitions>: AtMostFour,
    P::GivenAtDecryption<A::DecryptPartitions>: AtMostFour,
{
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::context::TenantId;
    use crate::encrypt::ciphertext;
    use crate::tests::{cipher, open, pair, seal, sealed_node, text, with_paths};
    use crate::{nonempty, segment, Error};

    mod given_an_outer_context_with_no_component {
        use super::*;

        #[test]
        fn adds_its_partition_with_its_name() {
            let partition = Partition(ciphertext(), TenantId(nonempty!("acme")));

            let (_, outer) = partition.inside(OuterContext::empty());

            assert_eq!(
                outer.ciphertext(),
                Some(pair(text("tenant_id"), text("acme"))),
                "the partition should be the component `(tenant_id, acme)`"
            );
        }
    }

    mod given_an_outer_context_that_has_a_component {
        use super::*;

        #[test]
        fn puts_its_partition_after_a_path_whatever_the_order_of_the_calls() {
            let partition = Partition(ciphertext(), TenantId(nonempty!("acme")));

            let (_, outer) = partition.inside(with_paths(["users"]));

            assert_eq!(
                outer.ciphertext(),
                Some(pair(text("users"), pair(text("tenant_id"), text("acme")))),
                "a partition should be after every path"
            );
        }

        #[test]
        fn puts_its_partition_before_a_bind_that_it_was_handed() {
            let partition = Partition(ciphertext(), TenantId(nonempty!("acme")));
            let bind = pair(text("unique_id"), text("record-7"));
            let handed = OuterContext::empty().preceded_by_bind(Some(bind.clone()), None);

            let (_, outer) = partition.inside(handed);

            assert_eq!(
                outer.ciphertext(),
                Some(pair(pair(text("tenant_id"), text("acme")), bind)),
                "a partition should be before every bind"
            );
        }
    }

    mod given_a_partition_over_a_path {
        use super::*;

        #[tokio::test]
        async fn seals_under_the_path_then_the_named_partition() {
            let cipher = cipher().await;
            let chained = ciphertext()
                .path(segment!("users"))
                .partition(TenantId(nonempty!("acme")));

            let encrypted = seal(&cipher, chained, OuterContext::empty()).await;

            let opened: Result<u64, _> = cipher
                .decrypt(sealed_node(encrypted), ("users", ("tenant_id", "acme")))
                .await;
            assert_eq!(
                opened.expect("`(users, (tenant_id, acme))` should open the ciphertext"),
                7,
                "the value should be sealed under `(users, (tenant_id, acme))`"
            );
        }

        #[tokio::test]
        async fn does_not_seal_under_the_value_with_no_name() {
            let cipher = cipher().await;
            let chained = ciphertext()
                .path(segment!("users"))
                .partition(TenantId(nonempty!("acme")));

            let encrypted = seal(&cipher, chained, OuterContext::empty()).await;

            let opened: Result<u64, _> = cipher
                .decrypt(sealed_node(encrypted), ("users", "acme"))
                .await;
            assert!(
                matches!(opened, Err(Error::Aead)),
                "`(users, acme)` should not open the ciphertext, got: {opened:?}"
            );
        }

        #[tokio::test]
        async fn does_not_open_as_a_path_with_the_same_text() {
            let cipher = cipher().await;
            let partitioned = ciphertext()
                .path(segment!("users"))
                .partition(TenantId(nonempty!("email")));
            let two_paths = ciphertext().path(segment!("users")).path(segment!("email"));
            let encrypted = seal(&cipher, partitioned, OuterContext::empty()).await;

            let refused = open(&cipher, two_paths, encrypted, OuterContext::empty())
                .await
                .err();

            assert!(
                matches!(refused, Some(Error::Aead)),
                "a path should not open a value of a partition, got: {refused:?}"
            );
        }

        #[tokio::test]
        async fn seals_under_an_integer_of_its_own_width() {
            let cipher = cipher().await;
            let declaration = ciphertext()
                .path(segment!("users"))
                .partition(TenantId(42u64));

            let encrypted = seal(&cipher, declaration, OuterContext::empty()).await;

            let other_width: Result<u64, _> = cipher
                .decrypt(sealed_node(encrypted), ("users", ("tenant_id", 42u32)))
                .await;
            assert!(
                matches!(other_width, Err(Error::Aead)),
                "a `u32` should not open a value sealed under a `u64`, got: {other_width:?}"
            );
        }
    }

    mod given_an_encrypted_value {
        use super::*;

        #[tokio::test]
        async fn opens_under_its_partition() {
            let cipher = cipher().await;
            let tenant = || {
                ciphertext()
                    .path(segment!("users"))
                    .partition(TenantId(nonempty!("acme")))
            };
            let encrypted = seal(&cipher, tenant(), OuterContext::empty()).await;

            let opened = open(&cipher, tenant(), encrypted, OuterContext::empty()).await;

            assert_eq!(
                opened.expect("the partition that sealed the value should open it"),
                7,
                "the opened value should be the sealed value"
            );
        }

        #[tokio::test]
        async fn does_not_open_under_another_partition() {
            let cipher = cipher().await;
            let users = || ciphertext().path(segment!("users"));
            let acme = users().partition(TenantId(nonempty!("acme")));
            let globex = users().partition(TenantId(nonempty!("globex")));
            let encrypted = seal(&cipher, acme, OuterContext::empty()).await;

            let refused = open(&cipher, globex, encrypted, OuterContext::empty())
                .await
                .err();

            assert!(
                matches!(refused, Some(Error::Aead)),
                "expected `Error::Aead`, got: {refused:?}"
            );
        }
    }
}
