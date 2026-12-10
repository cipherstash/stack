//! The [`Partition`] adapter.

use recipher_aead::{Node, Plaintext};

use crate::__private::PrivateTrait;
use crate::cipher::CipherRef;
use crate::context::{AtMostFour, IntoPartition, OuterContext};
use crate::decrypt::{DecryptFold, DecryptionDeclaration};
use crate::encrypt::{
    BindDeclaration, Declaration, EncryptFold, EncryptionDeclaration, PartitionDeclaration,
};
use crate::{KeysetCipher, Pending, StackCipherText};

/// A declaration with a partition. See
/// [`PartitionDeclaration::partition`].
#[derive(Clone, Copy)]
pub struct Partition<A, P>(pub(crate) A, pub(crate) P);

impl<A, P> Partition<A, P>
where
    P: IntoPartition,
{
    /// The declaration inside, and `outer` with this adapter's partition
    /// added. Encryption and decryption both call it, so the two add the
    /// same part.
    fn inside(self, mut outer: OuterContext) -> (A, OuterContext) {
        let partition = self.1.into_partition(&mut outer);
        (self.0, outer.preceded_by_partition(partition))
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

    fn sink<'s>(&'s self, staged: &'s mut Self::StagedPlaintext) -> Self::Sink<'s> {
        self.0.sink(staged)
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

impl<A, P> DecryptFold for Partition<A, P>
where
    A: DecryptFold,
    P: IntoPartition,
    P::Given<A::GivenPartitions>: AtMostFour,
{
    fn fold_decrypt<'a, K>(
        self,
        encrypted: &mut StackCipherText,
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

// A `Partition` does not take a path. So every path is before every
// partition.

/// A partition can follow a partition.
impl<A, P> PartitionDeclaration for Partition<A, P>
where
    A: PartitionDeclaration,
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

/// A partition is a part of the context of a ciphertext and of a term. So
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
{
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::encrypt::{ciphertext, PathDeclaration as _};
    use crate::tests::{cipher, open, pair, seal, sealed_node, text, with_paths};
    use crate::{nonempty, segment, Error};

    mod given_an_outer_context_with_no_part {
        use super::*;

        #[test]
        fn adds_its_partition() {
            let partition = Partition(ciphertext(), nonempty!("tenant-a"));

            let (_, outer) = partition.inside(OuterContext::empty());

            assert_eq!(
                outer.ciphertext(),
                Some(text("tenant-a")),
                "the partition should be the whole ciphertext context"
            );
        }
    }

    mod given_an_outer_context_that_has_a_part {
        use super::*;

        #[test]
        fn puts_its_partition_before_that_part() {
            let partition = Partition(ciphertext(), nonempty!("tenant-a"));

            let (_, outer) = partition.inside(with_paths(["later"]));

            assert_eq!(
                outer.ciphertext(),
                Some(pair(text("tenant-a"), text("later"))),
                "the adapter's partition should be before the part it was handed"
            );
        }
    }

    mod given_a_partition_over_a_path {
        use super::*;

        #[tokio::test]
        async fn seals_under_the_path_then_the_partition() {
            let cipher = cipher().await;
            let chained = ciphertext()
                .path(segment!("users"))
                .partition(nonempty!("tenant-a"));

            let encrypted = seal(&cipher, chained, OuterContext::empty()).await;

            let opened: Result<u64, _> = cipher
                .decrypt(sealed_node(encrypted), ("users", "tenant-a"))
                .await;
            assert_eq!(
                opened.expect("`(users, tenant-a)` should open the ciphertext"),
                7,
                "the value should be sealed under `(users, tenant-a)`"
            );
        }
    }

    mod given_two_partitions {
        use super::*;

        #[tokio::test]
        async fn seals_under_them_in_the_order_of_the_calls() {
            let cipher = cipher().await;
            let chained = ciphertext().partition(7u64).partition(9u64);

            let encrypted = seal(&cipher, chained, OuterContext::empty()).await;

            let opened: Result<u64, _> = cipher.decrypt(sealed_node(encrypted), (7u64, 9u64)).await;
            assert_eq!(
                opened.expect("`(7, 9)` should open the ciphertext"),
                7,
                "the value should be sealed under `(7, 9)`"
            );
        }

        #[tokio::test]
        async fn does_not_open_in_the_other_order() {
            let cipher = cipher().await;
            let sealed = ciphertext().partition(7u64).partition(9u64);
            let other_order = ciphertext().partition(9u64).partition(7u64);
            let encrypted = seal(&cipher, sealed, OuterContext::empty()).await;

            let refused = open(&cipher, other_order, encrypted, OuterContext::empty())
                .await
                .err();

            assert!(
                matches!(refused, Some(Error::Aead)),
                "expected `Error::Aead`, got: {refused:?}"
            );
        }
    }

    mod given_a_value_to_encrypt {
        use super::*;

        #[tokio::test]
        async fn seals_under_its_partition() {
            let cipher = cipher().await;
            let declaration = ciphertext().partition(nonempty!("tenant-a"));

            let encrypted = seal(&cipher, declaration, OuterContext::empty()).await;

            let opened: Result<u64, _> = cipher.decrypt(sealed_node(encrypted), "tenant-a").await;
            assert_eq!(
                opened.expect("`tenant-a` should open the ciphertext"),
                7,
                "the value should be sealed under the partition"
            );
        }

        #[tokio::test]
        async fn seals_under_an_integer_of_its_own_width() {
            let cipher = cipher().await;
            let declaration = ciphertext().partition(42u64);

            let encrypted = seal(&cipher, declaration, OuterContext::empty()).await;

            let other_width: Result<u64, _> = cipher.decrypt(sealed_node(encrypted), 42u32).await;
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
            let tenant = || ciphertext().partition(nonempty!("tenant-a"));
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
            let tenant_a = ciphertext().partition(nonempty!("tenant-a"));
            let tenant_b = ciphertext().partition(nonempty!("tenant-b"));
            let encrypted = seal(&cipher, tenant_a, OuterContext::empty()).await;

            let refused = open(&cipher, tenant_b, encrypted, OuterContext::empty())
                .await
                .err();

            assert!(
                matches!(refused, Some(Error::Aead)),
                "expected `Error::Aead`, got: {refused:?}"
            );
        }
    }
}
