//! A value staged for encryption.
//!
//! [`Pending`] is a value that has been walked and not yet sealed: a tree
//! of plaintext leaves. [`EncryptSink`](crate::EncryptSink) builds one, and
//! [`Pending::seal`] seals it with anything that implements [`SealLeaf`].
//!
//! It is a type of its own, and not a [`CipherText`](crate::CipherText)
//! with a plaintext leaf, so that code written for a ciphertext cannot be
//! handed one. It cannot be built by hand or read: only the sink makes one,
//! and only [`seal`](Pending::seal) takes it apart.
use core::fmt;

use vitaminc_protected::Protected;

use crate::seal::{leaves, map_under, Cipher, Node, Unsealed};
use crate::Context;

/// A value staged for encryption: a tree of plaintext leaves, with nothing
/// sealed. It holds no context. A leaf's context comes from its place in
/// the tree, and [`seal`](Self::seal) derives it.
///
/// Dropping it wipes every leaf's buffer.
pub struct Pending(Unsealed);

impl Pending {
    pub(crate) fn new(tree: Unsealed) -> Self {
        Self(tree)
    }

    /// How many leaves [`seal`](Self::seal) will seal: every scalar and
    /// every empty-container marker. A passthrough is not a leaf.
    pub fn leaf_count(&self) -> usize {
        leaves(&self.0).len()
    }

    /// Seal every leaf with `with`, which is given the leaf's plaintext
    /// and the context its place derives under `context`. Leaves are sealed
    /// in walk order, the order [`leaves`] lists the sealed tree in.
    ///
    /// # Errors
    ///
    /// The first error `with` returns. No partial tree is returned, and the
    /// leaves not yet sealed are wiped.
    pub fn seal<S: SealLeaf>(
        self,
        context: &Context<'_>,
        mut with: S,
    ) -> Result<Node<S::Leaf>, S::Error> {
        map_under(self.0, context, &mut |plaintext, context| {
            with.seal_leaf(plaintext, context)
        })
    }
}

/// Shows that it is a pending value and how many leaves it has. It shows
/// no plaintext and no map key.
impl fmt::Debug for Pending {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Pending")
            .field("leaves", &self.leaf_count())
            .finish_non_exhaustive()
    }
}

/// Seals the leaves of a [`Pending`], one at a time.
///
/// `seal_leaf` takes `&mut self`, so an implementation can use up state as
/// it goes: the next of a batch of data keys, say. A [`Cipher`] seals
/// through a shared reference, so `&cipher` implements this trait.
///
/// The obligations are those of [`Cipher::seal`]: authenticate `context`
/// and the complete plaintext, keep the exact plaintext bytes, and wipe any
/// plaintext moved out of its `Protected` wrapper.
pub trait SealLeaf {
    /// The sealed leaf.
    type Leaf;
    /// Why a leaf was not sealed.
    type Error;

    /// Consume and seal one leaf under `context`.
    ///
    /// # Errors
    ///
    /// Return an error if randomness, key access, or encryption fails. The
    /// plaintext is consumed on failure too.
    fn seal_leaf(
        &mut self,
        plaintext: Protected<Vec<u8>>,
        context: &Context<'_>,
    ) -> Result<Self::Leaf, Self::Error>;
}

/// A sealer that is lent: one sealer for several pending values, the
/// fields of a record, say.
impl<S: SealLeaf + ?Sized> SealLeaf for &mut S {
    type Leaf = S::Leaf;
    type Error = S::Error;

    fn seal_leaf(
        &mut self,
        plaintext: Protected<Vec<u8>>,
        context: &Context<'_>,
    ) -> Result<S::Leaf, S::Error> {
        (**self).seal_leaf(plaintext, context)
    }
}

/// Any cipher seals a pending value.
impl<C: Cipher> SealLeaf for &C {
    type Leaf = C::Leaf;
    type Error = C::Error;

    fn seal_leaf(
        &mut self,
        plaintext: Protected<Vec<u8>>,
        context: &Context<'_>,
    ) -> Result<C::Leaf, C::Error> {
        self.seal(plaintext, context)
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use std::collections::BTreeMap;

    use super::*;
    use crate::seal::mock::{Leaf, Mock, Refused};
    use crate::seal::{leaves_with_aad, seal_all};
    use crate::shape::Root;
    use crate::{plan, Encrypt, EncryptSink, IntoAad};

    fn sample() -> BTreeMap<&'static str, Vec<Option<u32>>> {
        BTreeMap::from([("a", vec![Some(1), None]), ("b", vec![])])
    }

    fn pending_of<P: Encrypt>(value: P) -> Pending {
        value
            .visit(EncryptSink::<Root, Refused>::new())
            .expect("walks")
    }

    /// A sealer that uses up a list of numbers, one for each leaf.
    struct Numbered(Vec<u8>);

    impl SealLeaf for Numbered {
        type Leaf = u8;
        type Error = &'static str;

        fn seal_leaf(&mut self, _: Protected<Vec<u8>>, _: &Context<'_>) -> Result<u8, Self::Error> {
            self.0.pop().ok_or("no number left")
        }
    }

    mod given_a_value_with_containers {
        use super::*;

        #[test]
        fn sealing_gives_each_leaf_the_context_the_old_path_gave_it() {
            let context = "ctx".into_aad();

            let sealed = pending_of(sample()).seal(&context, &Mock).expect("seals");

            let old = seal_all(&Mock, plan::<_, Refused, _>(sample(), "ctx").expect("plans"))
                .expect("seals");
            let leaves = |node| -> Vec<Leaf> {
                leaves_with_aad(node, &context)
                    .into_iter()
                    .map(|(leaf, _)| leaf)
                    .collect()
            };
            assert_eq!(
                leaves(sealed),
                leaves(old),
                "the plaintext and the context of every leaf are the same"
            );
        }

        #[test]
        fn the_leaf_count_is_the_number_of_leaves_sealed() {
            let pending = pending_of(sample());

            let count = pending.leaf_count();
            let sealed = pending.seal(&"ctx".into_aad(), &Mock).expect("seals");

            assert_eq!(count, 3, "two elements of `a`, and the marker of `b`");
            assert_eq!(
                leaves(&sealed).len(),
                count,
                "the sealed tree has a leaf for each one counted"
            );
        }

        #[test]
        fn a_sealer_with_state_is_called_once_for_each_leaf() {
            let mut sealer = Numbered(vec![3, 2, 1]);

            let sealed = pending_of(sample()).seal(&"ctx".into_aad(), &mut sealer);

            assert!(sealed.is_ok(), "three numbers seal three leaves");
            assert!(sealer.0.is_empty(), "every number was used");
        }

        #[test]
        fn a_sealer_that_runs_out_fails_the_whole_value() {
            let sealed = pending_of(sample()).seal(&"ctx".into_aad(), Numbered(vec![1]));

            assert_eq!(
                sealed.err(),
                Some("no number left"),
                "no partial tree is returned"
            );
        }

        #[test]
        fn debug_shows_the_leaf_count_and_nothing_of_the_value() {
            let debug = format!("{:?}", pending_of(sample()));

            assert_eq!(debug, "Pending { leaves: 3, .. }", "no key and no plaintext");
        }
    }
}
