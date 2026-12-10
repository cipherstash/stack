//! The [`Bind`] adapter.

use recipher_aead::{Node, Plaintext};

use crate::__private::PrivateTrait;
use crate::cipher::CipherRef;
use crate::context::{AtMostFour, IntoBind, OuterContext};
use crate::decrypt::{DecryptFold, DecryptionDeclaration};
use crate::encrypt::{BindDeclaration, Declaration, EncryptFold, EncryptionDeclaration};
use crate::{KeysetCipher, Pending, StackCipherText};

/// A declaration with a bind. See [`BindDeclaration::bind`].
#[derive(Clone, Copy)]
pub struct Bind<A, B>(pub(crate) A, pub(crate) B);

impl<A, B> Bind<A, B>
where
    B: IntoBind,
{
    /// The declaration inside, and `outer` with this adapter's bind
    /// added. Encryption and decryption both call it, so the two add the
    /// same part.
    fn inside(self, mut outer: OuterContext) -> (A, OuterContext) {
        let bind = self.1.into_bind(&mut outer);
        (self.0, outer.preceded_by_bind(bind))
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

impl<A, B> DecryptFold for Bind<A, B>
where
    A: DecryptFold,
    B: IntoBind,
    B::Given<A::GivenBinds>: AtMostFour,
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

// A `Bind` takes no path and no partition. So every bind is after every
// path and every partition.

/// A bind can follow a bind.
impl<A, B> BindDeclaration for Bind<A, B>
where
    A: BindDeclaration,
    B: IntoBind,
    B::Given<A::GivenBinds>: AtMostFour,
{
}

/// A bind is a part of the context of a ciphertext. So a declaration with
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
{
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::encrypt::{ciphertext, PartitionDeclaration as _, PathDeclaration as _};
    use crate::tests::{cipher, open, pair, seal, sealed_node, text, with_paths};
    use crate::{nonempty, segment, Error};

    mod given_an_outer_context_with_no_part {
        use super::*;

        #[test]
        fn adds_its_bind() {
            let bind = Bind(ciphertext(), nonempty!("record-7"));

            let (_, outer) = bind.inside(OuterContext::empty());

            assert_eq!(
                outer.ciphertext(),
                Some(text("record-7")),
                "the bind should be the whole ciphertext context"
            );
        }
    }

    mod given_an_outer_context_that_has_a_part {
        use super::*;

        #[test]
        fn puts_its_bind_before_that_part() {
            let bind = Bind(ciphertext(), nonempty!("record-7"));

            let (_, outer) = bind.inside(with_paths(["later"]));

            assert_eq!(
                outer.ciphertext(),
                Some(pair(text("record-7"), text("later"))),
                "the adapter's bind should be before the part it was handed"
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
                .partition(nonempty!("tenant-a"))
                .bind(42u64);

            let encrypted = seal(&cipher, chained, OuterContext::empty()).await;

            let opened: Result<u64, _> = cipher
                .decrypt(sealed_node(encrypted), (("users", "tenant-a"), 42u64))
                .await;
            assert_eq!(
                opened.expect("`((users, tenant-a), 42)` should open the ciphertext"),
                7,
                "the value should be sealed under `((users, tenant-a), 42)`"
            );
        }
    }

    mod given_two_binds {
        use super::*;

        #[tokio::test]
        async fn seals_under_them_in_the_order_of_the_calls() {
            let cipher = cipher().await;
            let chained = ciphertext().bind(7u64).bind(9u64);

            let encrypted = seal(&cipher, chained, OuterContext::empty()).await;

            let opened: Result<u64, _> = cipher.decrypt(sealed_node(encrypted), (7u64, 9u64)).await;
            assert_eq!(
                opened.expect("`(7, 9)` should open the ciphertext"),
                7,
                "the value should be sealed under `(7, 9)`"
            );
        }
    }

    mod given_a_bind_alone {
        use super::*;

        #[tokio::test]
        async fn seals_under_that_bind() {
            let cipher = cipher().await;
            let declaration = ciphertext().bind(42u64);

            let encrypted = seal(&cipher, declaration, OuterContext::empty()).await;

            let opened: Result<u64, _> = cipher.decrypt(sealed_node(encrypted), 42u64).await;
            assert_eq!(
                opened.expect("the bind alone should open the ciphertext"),
                7,
                "a bind alone should be the context of a ciphertext"
            );
        }
    }

    mod given_an_encrypted_value {
        use super::*;

        #[tokio::test]
        async fn opens_under_its_bind() {
            let cipher = cipher().await;
            let record = || ciphertext().bind(42u64);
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
            let record_42 = ciphertext().bind(42u64);
            let record_43 = ciphertext().bind(43u64);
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
