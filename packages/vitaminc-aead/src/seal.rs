//! Sealing and opening leaves: the cipher traits, and the traversals that
//! take a tree apart into leaves and put it back together.
//!
//! A cipher does two things, seal one leaf and open one leaf. Everything
//! about containers (element and entry AAD, the empty markers, duplicate
//! keys, what counts as sealed) lives in
//! [`EncryptSink`](crate::EncryptSink) and [`walk`](crate::walk()), so a
//! second cipher cannot diverge on it.
//!
//! [`Cipher`] is synchronous, and it is the only cipher trait. A caller
//! whose keys come from something that has to be awaited (a remote key
//! provider, a KMS) fetches the keys first and then seals or opens here,
//! with the keys in hand. The walk itself is never awaited: encryption
//! walks the value into a tree of [`Plaintext`] leaves first, and
//! decryption opens every leaf before the sink sees anything.
//!
//! The trait is re-exported from the crate root.

use std::collections::HashSet;

use vitaminc_protected::Protected;

use crate::{CipherText, Context};

pub use crate::container::Node;

/// A leaf that is not sealed: its tagged plaintext, or an empty buffer for
/// an empty-container marker. Dropping it wipes its buffer.
///
/// A `Node<Plaintext>` is a value staged for encryption:
/// [`EncryptSink`](crate::EncryptSink) builds one, and [`Node::seal`] seals
/// it. Opening a sealed value gives one too.
pub type Plaintext = Protected<Vec<u8>>;

/// A leaf after opening. It is a [`Plaintext`], under its earlier name.
pub type Opened = Plaintext;

/// Seal and open one leaf, synchronously.
///
/// The `aad` is the caller-visible context for the leaf's position. The
/// cipher binds the wire version into it itself
/// ([`Context::for_leaf`]) at the AEAD boundary.
/// Map keys refine the context; sequence indices and lengths do not. The
/// tree traversal does not authenticate passthrough data or establish whole-
/// document integrity. Implementations must authenticate the supplied context
/// and the complete leaf plaintext, and enforce their algorithm's nonce policy.
pub trait Cipher {
    /// The sealed leaf.
    type Leaf;
    /// Kept opaque: see [`Unspecified`](crate::Unspecified).
    type Error;

    /// Consume and encrypt one leaf, authenticating `aad` without encrypting it.
    ///
    /// Preserve the exact plaintext bytes, including tags and padding. Empty
    /// plaintext is valid: it authenticates an empty-container marker. Include
    /// the nonce and tag needed by [`open`](Self::open) in the returned leaf;
    /// for [`LocalCipherText`](crate::LocalCipherText), bind its wire version
    /// using [`Context::for_leaf`]. Follow the algorithm's per-key nonce policy
    /// and usage limits even across repeated calls with the same input.
    ///
    /// # Errors
    ///
    /// Return an error if randomness, key access, or encryption fails. The
    /// input is consumed on failure too. Any temporary plaintext moved out of
    /// its `Protected` wrapper must be wiped by the implementation.
    fn seal(
        &self,
        plaintext: Protected<Vec<u8>>,
        aad: &Context<'_>,
    ) -> Result<Self::Leaf, Self::Error>;

    /// Consume a leaf and return its exact original plaintext after authentication.
    ///
    /// Authenticate the entire leaf with the same effective AAD as sealing.
    /// Do not return plaintext before tag verification succeeds. Scalar decoding
    /// belongs to the traversal, so return the original tags and padding too.
    ///
    /// # Errors
    ///
    /// Reject malformed or unsupported leaves, wrong keys, wrong AAD, and invalid
    /// tags, as well as backend failures. Do not expose unauthenticated plaintext
    /// through an error; wipe temporary decrypted bytes on failure.
    fn open(&self, leaf: Self::Leaf, aad: &Context<'_>) -> Result<Protected<Vec<u8>>, Self::Error>;
}

/// Seals the leaves of a value staged for encryption, one at a time.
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
        plaintext: Plaintext,
        context: &Context<'_>,
    ) -> Result<Self::Leaf, Self::Error>;
}

/// A sealer that is lent: one sealer for several values, the fields of a
/// record, say.
impl<S: SealLeaf + ?Sized> SealLeaf for &mut S {
    type Leaf = S::Leaf;
    type Error = S::Error;

    fn seal_leaf(
        &mut self,
        plaintext: Plaintext,
        context: &Context<'_>,
    ) -> Result<S::Leaf, S::Error> {
        (**self).seal_leaf(plaintext, context)
    }
}

/// Any cipher seals a staged value.
impl<C: Cipher> SealLeaf for &C {
    type Leaf = C::Leaf;
    type Error = C::Error;

    fn seal_leaf(
        &mut self,
        plaintext: Plaintext,
        context: &Context<'_>,
    ) -> Result<C::Leaf, C::Error> {
        self.seal(plaintext, context)
    }
}

impl<L> Node<L> {
    /// How many leaves the tree has: every scalar and every
    /// empty-container marker. A passthrough is not a leaf.
    pub fn leaf_count(&self) -> usize {
        leaves(self).len()
    }
}

impl Node<Plaintext> {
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
        map_under(self, context, &mut |plaintext, context| {
            with.seal_leaf(plaintext, context)
        })
    }
}

/// Open every leaf, one at a time.
///
/// The tree's structure is checked before any leaf is opened, so a
/// malformed tree costs no cipher calls. A cipher's failure is returned as
/// it is: for an AEAD that is wrong key, wrong AAD or tampering, for a
/// remote provider it may also be an outage, and the cipher's error type
/// says which. A leaf count mismatch is a cipher bug.
pub fn open_all<'a, C: Cipher>(
    cipher: &C,
    node: Node<C::Leaf>,
    aad: &Context<'a>,
) -> Result<Node<Opened>, OpenError<C::Error>> {
    open_with(node, aad, |leaf, aad| cipher.open(leaf, aad))
}

/// Why opening failed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum OpenError<E> {
    /// The cipher refused a leaf.
    #[error("cipher failed: {0}")]
    Cipher(E),
    /// The tree breaks a container rule: a container with nothing sealed
    /// in it, a repeated map key, or a passthrough that is not a frame.
    #[error("malformed ciphertext")]
    Malformed,
}

/// The container rules `EncryptSink` enforced, checked on the sealed tree
/// so a malformed one is refused before any leaf is opened. `walk`
/// checks them again, since it accepts opened trees from anywhere.
fn check_shape<L, E>(node: &Node<L>) -> Result<(), OpenError<E>> {
    let sealed_any = |mut nodes: core::slice::Iter<'_, Node<L>>| {
        nodes.any(|n| !matches!(n, CipherText::Passthrough(_)))
    };
    match node {
        CipherText::Sequence(items) => {
            if !sealed_any(items.iter()) {
                return Err(OpenError::Malformed);
            }
            items.iter().try_for_each(check_shape)
        }
        CipherText::Map(entries) => {
            let mut seen = HashSet::new();
            if !entries.iter().all(|(k, _)| seen.insert(k.as_str()))
                || !entries
                    .iter()
                    .any(|(_, n)| !matches!(n, CipherText::Passthrough(_)))
            {
                return Err(OpenError::Malformed);
            }
            entries.iter().try_for_each(|(_, n)| check_shape(n))
        }
        CipherText::Passthrough(frame) => {
            frame.parse().map(|_| ()).map_err(|_| OpenError::Malformed)
        }
        CipherText::Single(_) | CipherText::EmptySequence(_) | CipherText::EmptyMap(_) => Ok(()),
    }
}

/// Every leaf of a tree mapped through `leaf`, which is given the AAD the
/// leaf's place derives under `aad`. Leaves are visited in walk order.
///
/// This is the one place a leaf's AAD is derived from its place. Sealing
/// and opening both come here.
pub(crate) fn map_under<L, M, E>(
    node: Node<L>,
    aad: &Context<'_>,
    leaf: &mut impl FnMut(L, &Context<'_>) -> Result<M, E>,
) -> Result<Node<M>, E> {
    Ok(match node {
        CipherText::Single(l) => CipherText::Single(leaf(l, aad)?),
        CipherText::Sequence(items) => {
            let element_aad = aad.for_sequence_element();
            CipherText::Sequence(
                items
                    .into_iter()
                    .map(|n| map_under(n, &element_aad, leaf))
                    .collect::<Result<_, _>>()?,
            )
        }
        CipherText::EmptySequence(l) => {
            CipherText::EmptySequence(leaf(l, &aad.for_empty_sequence())?)
        }
        CipherText::Map(entries) => CipherText::Map(
            entries
                .into_iter()
                .map(|(k, n)| {
                    let node = map_under(n, &aad.for_map_entry(&k), leaf)?;
                    Ok((k, node))
                })
                .collect::<Result<_, _>>()?,
        ),
        CipherText::EmptyMap(l) => CipherText::EmptyMap(leaf(l, &aad.for_empty_map())?),
        CipherText::Passthrough(p) => CipherText::Passthrough(p),
    })
}

/// Open every leaf of a sealed value with `open`, which is given the leaf
/// and the AAD its place derives under `aad`. The tree's structure is
/// checked before any leaf is opened. Leaves are opened in walk order, the
/// order [`leaves`] lists them in.
///
/// # Errors
///
/// [`OpenError::Malformed`] for a tree that breaks a container rule, or the
/// first error `open` returns, as [`OpenError::Cipher`].
pub fn open_with<L, E>(
    node: Node<L>,
    aad: &Context<'_>,
    mut open: impl FnMut(L, &Context<'_>) -> Result<Opened, E>,
) -> Result<Node<Opened>, OpenError<E>> {
    check_shape(&node)?;
    map_under(node, aad, &mut open).map_err(OpenError::Cipher)
}

/// Every leaf of a tree, in walk order: the order [`Node::seal`] and
/// [`open_with`] visit them in. A passthrough is not a leaf.
pub fn leaves<L>(node: &Node<L>) -> Vec<&L> {
    fn collect<'n, L>(node: &'n Node<L>, out: &mut Vec<&'n L>) {
        match node {
            CipherText::Single(leaf)
            | CipherText::EmptySequence(leaf)
            | CipherText::EmptyMap(leaf) => out.push(leaf),
            CipherText::Sequence(items) => items.iter().for_each(|n| collect(n, out)),
            CipherText::Map(entries) => entries.iter().for_each(|(_, n)| collect(n, out)),
            CipherText::Passthrough(_) => {}
        }
    }
    let mut out = Vec::new();
    collect(node, &mut out);
    out
}

/// Every leaf of a tree, in walk order, with the AAD its position derives.
/// For tests and for ciphers that inspect a plan.
pub fn leaves_with_aad<L>(node: Node<L>, aad: &Context<'_>) -> Vec<(L, Context<'static>)> {
    let mut out = Vec::new();
    let walked = map_under(node, aad, &mut |leaf, aad| {
        out.push((leaf, aad.clone().into_owned()));
        Ok::<_, core::convert::Infallible>(())
    });
    match walked {
        Ok(_) => out,
        Err(never) => match never {},
    }
}

/// A cipher that stores the plaintext and AAD in the clear, for tests of
/// the traversals and the sink. Opening checks the AAD matches.
#[cfg(test)]
pub(crate) mod mock {
    use super::*;

    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct Leaf {
        pub aad: Vec<u8>,
        pub plaintext: Vec<u8>,
    }

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct Refused;

    #[derive(Default)]
    pub struct Mock;

    impl Cipher for Mock {
        type Leaf = Leaf;
        type Error = Refused;

        fn seal(&self, plaintext: Protected<Vec<u8>>, aad: &Context<'_>) -> Result<Leaf, Refused> {
            Ok(Leaf {
                aad: aad.as_bytes().to_vec(),
                plaintext: vitaminc_protected::Controlled::risky_unwrap(plaintext),
            })
        }

        fn open(&self, leaf: Leaf, aad: &Context<'_>) -> Result<Protected<Vec<u8>>, Refused> {
            if leaf.aad != aad.as_bytes() {
                return Err(Refused);
            }
            Ok(Protected::new(leaf.plaintext))
        }
    }

}

#[cfg(test)]
mod tests {
    use super::mock::{Leaf, Mock, Refused};
    use super::*;
    use crate::frame::PassthroughFrame;
    use crate::plaintext::record::record;
    use crate::{decrypt_into, encrypt, plan, walk, EncryptError, IntoAad};
    use std::collections::BTreeMap;
    use vitaminc_protected::Controlled;

    fn sample() -> BTreeMap<&'static str, Vec<Option<u32>>> {
        let mut m = BTreeMap::new();
        m.insert("a", vec![Some(1), None, Some(3)]);
        m.insert("b", vec![]);
        m.insert("c", vec![Some(4)]);
        m
    }

    #[test]
    fn leaves_come_out_in_walk_order_with_their_own_aad() {
        let planned = plan::<_, Refused>(sample()).expect("plans");
        let leaves = leaves_with_aad(planned, &"ctx".into_aad());
        // a: three elements, b: one empty marker, c: one element.
        assert_eq!(leaves.len(), 5);
        let a = "ctx".into_aad().for_map_entry("a").for_sequence_element();
        assert_eq!(leaves[0].1, a);
        assert_eq!(leaves[1].1, a);
        assert_eq!(leaves[2].1, a);
        assert_eq!(
            leaves[3].1,
            "ctx".into_aad().for_map_entry("b").for_empty_sequence()
        );
        assert_eq!(
            leaves[4].1,
            "ctx".into_aad().for_map_entry("c").for_sequence_element()
        );
        // The marker is empty; the absent `u32` is a typed null, as long
        // as the `u32` leaves beside it.
        assert!(leaves[3].0.risky_ref().is_empty());
        assert_eq!(leaves[1].0.risky_ref(), &[0x15, 0x06, 0, 0, 0]);
        assert_eq!(leaves[0].0.risky_ref().len(), 5);
        // And the plan's AAD is what the sealed leaf is bound under.
        let sealed = encrypt(sample(), &Mock, "ctx").expect("encrypts");
        let sealed = leaves_with_aad(sealed, &"ctx".into_aad());
        assert!(sealed.iter().all(|(leaf, aad)| leaf.aad == aad.as_bytes()));
    }

    #[test]
    fn open_then_walk_is_the_original() {
        let sealed = encrypt(sample(), &Mock, "ctx").expect("encrypts");
        let opened = open_all(&Mock, sealed, &"ctx".into_aad()).expect("opens");
        let mut log = Vec::new();
        walk(opened, crate::plaintext::record::Record(&mut log)).expect("walks");
        assert_eq!(log, record(sample()).expect("records"));
    }

    #[test]
    fn a_wrong_aad_fails_to_open() {
        let sealed = encrypt(sample(), &Mock, "ctx").expect("encrypts");
        assert_eq!(
            open_all(&Mock, sealed, &"other".into_aad()).err(),
            Some(OpenError::Cipher(Refused))
        );
    }

    /// Counts opens, so a test can see that a malformed tree costs none.
    struct Counting(core::cell::Cell<usize>);

    impl Cipher for Counting {
        type Leaf = Leaf;
        type Error = Refused;
        fn seal(&self, plaintext: Protected<Vec<u8>>, aad: &Context<'_>) -> Result<Leaf, Refused> {
            Mock.seal(plaintext, aad)
        }
        fn open(&self, leaf: Leaf, aad: &Context<'_>) -> Result<Protected<Vec<u8>>, Refused> {
            self.0.set(self.0.get() + 1);
            Mock.open(leaf, aad)
        }
    }

    #[test]
    fn a_malformed_tree_is_refused_before_any_leaf_is_opened() {
        let leaf = || match encrypt(1u16, &Mock, "ctx").expect("encrypts") {
            CipherText::Single(leaf) => leaf,
            _ => unreachable!(),
        };
        let passthrough = || CipherText::Passthrough(PassthroughFrame(vec![0x00]));
        let malformed: [Node<Leaf>; 5] = [
            CipherText::Map(vec![
                ("k".into(), CipherText::Single(leaf())),
                ("k".into(), CipherText::Single(leaf())),
            ]),
            CipherText::Sequence(vec![passthrough(), passthrough()]),
            CipherText::Sequence(vec![]),
            CipherText::Sequence(vec![
                CipherText::Single(leaf()),
                CipherText::Passthrough(PassthroughFrame(vec![0xEF])),
            ]),
            // A map whose value is a sequence with nothing sealed in it.
            CipherText::Map(vec![
                ("a".into(), CipherText::Single(leaf())),
                ("b".into(), CipherText::Sequence(vec![passthrough()])),
            ]),
        ];
        for node in malformed {
            let cipher = Counting(core::cell::Cell::new(0));
            assert_eq!(
                open_all(&cipher, node, &"ctx".into_aad()).err(),
                Some(OpenError::Malformed)
            );
            assert_eq!(cipher.0.get(), 0);
        }
    }

    #[test]
    fn open_errors_say_what_failed() {
        assert_eq!(
            OpenError::<&str>::Cipher("down").to_string(),
            "cipher failed: down"
        );
        assert_eq!(
            OpenError::<&str>::Malformed.to_string(),
            "malformed ciphertext"
        );
        fn is_error<E: core::error::Error>(_: &E) {}
        is_error(&OpenError::<&str>::Malformed);
    }

    /// A cipher whose key provider is down.
    struct Down;

    impl Cipher for Down {
        type Leaf = Leaf;
        type Error = &'static str;

        fn seal(&self, _: Protected<Vec<u8>>, _: &Context<'_>) -> Result<Leaf, &'static str> {
            Err("key provider unavailable")
        }

        fn open(&self, _: Leaf, _: &Context<'_>) -> Result<Protected<Vec<u8>>, &'static str> {
            Err("kms unavailable")
        }
    }

    #[test]
    fn a_provider_error_on_open_is_not_reported_as_tampering() {
        let sealed = encrypt(34u32, &Mock, ()).expect("encrypts");
        let mut log = Vec::new();
        assert!(matches!(
            decrypt_into(
                &Down,
                sealed,
                (),
                crate::plaintext::record::Record(&mut log)
            ),
            Err(crate::DecryptError::Cipher("kms unavailable"))
        ));
    }

    #[test]
    fn a_cipher_failure_fails_the_document() {
        assert!(matches!(
            encrypt(34u32, &Down, ()),
            Err(EncryptError::Cipher("key provider unavailable"))
        ));
    }

    /// A sealer that uses up a list of numbers, one for each leaf.
    struct Numbered(Vec<u8>);

    impl SealLeaf for Numbered {
        type Leaf = u8;
        type Error = &'static str;

        fn seal_leaf(&mut self, _: Plaintext, _: &Context<'_>) -> Result<u8, Self::Error> {
            self.0.pop().ok_or("no number left")
        }
    }

    mod given_a_value_staged_for_encryption {
        use super::*;

        fn staged() -> Node<Plaintext> {
            plan::<_, Refused>(sample()).expect("walks")
        }

        #[test]
        fn the_leaf_count_is_the_number_of_leaves_sealed() {
            let staged = staged();

            let count = staged.leaf_count();
            let sealed = staged.seal(&"ctx".into_aad(), &Mock).expect("seals");

            assert_eq!(count, 5, "four elements, and the marker of `b`");
            assert_eq!(
                sealed.leaf_count(),
                count,
                "the sealed tree has a leaf for each one counted"
            );
        }

        #[test]
        fn a_sealer_with_state_is_called_once_for_each_leaf() {
            let mut sealer = Numbered(vec![5, 4, 3, 2, 1]);

            let sealed = staged().seal(&"ctx".into_aad(), &mut sealer);

            assert!(sealed.is_ok(), "five numbers seal five leaves");
            assert!(sealer.0.is_empty(), "every number was used");
        }

        #[test]
        fn a_sealer_that_runs_out_fails_the_whole_value() {
            let sealed = staged().seal(&"ctx".into_aad(), Numbered(vec![1]));

            assert_eq!(
                sealed.err(),
                Some("no number left"),
                "no partial tree is returned"
            );
        }
    }
}
