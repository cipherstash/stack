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
//! plans a tree of [`Pending`] leaves first, and decryption opens every
//! leaf before the sink sees anything.
//!
//! The trait is re-exported from the crate root.

use std::collections::HashSet;

use vitaminc_protected::Protected;

use crate::{CipherText, Context};

pub use crate::container::Node;

/// A leaf the walk has planned but nobody has sealed: its tagged plaintext
/// and the AAD derived for its place in the tree.
pub struct Pending {
    /// Owned tagged scalar bytes, or an empty buffer for an empty-container marker.
    /// Dropping this wrapper wipes its buffer.
    pub plaintext: Protected<Vec<u8>>,
    /// Owned tree context before the cipher adds its leaf wire version.
    pub aad: Context<'static>,
}

/// A leaf after opening: its tagged plaintext.
pub type Opened = Protected<Vec<u8>>;

/// The tree inside a [`Pending`](crate::pending::Pending): every leaf is
/// its tagged plaintext, or an empty buffer for an empty-container marker.
/// Outside this crate a plaintext tree is only ever a `Pending`.
pub(crate) type Unsealed = Node<Protected<Vec<u8>>>;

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

/// A cipher returned a different number of leaves than it was given.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum LeafCount {
    /// Fewer results than the planned tree requires.
    #[error("too few leaves")]
    TooFew,
    /// Results remain after every planned position has been filled.
    #[error("too many leaves")]
    TooMany,
}

/// Seal every pending leaf, one at a time.
pub fn seal_all<C: Cipher>(
    cipher: &C,
    node: Node<Pending>,
) -> Result<Node<C::Leaf>, SealError<C::Error>> {
    let mut pending = Vec::new();
    let shape = split(node, &mut pending);
    let leaves = pending
        .into_iter()
        .map(|p| cipher.seal(p.plaintext, &p.aad))
        .collect::<Result<Vec<_>, _>>()
        .map_err(SealError::Cipher)?;
    fill(shape, leaves).map_err(SealError::Count)
}

/// Why sealing failed.
///
/// A cipher's own error is printed in the message rather than chained as
/// the `source()`, so a cipher error type need not implement `Error`.
#[derive(Debug, thiserror::Error)]
pub enum SealError<E> {
    /// A leaf operation or batch failed; no completed tree is returned.
    #[error("cipher failed: {0}")]
    Cipher(E),
    /// A batch violated the one-result-per-input contract.
    #[error("cipher returned {0}")]
    Count(LeafCount),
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
    /// The cipher returned the wrong number of leaves.
    #[error("cipher returned {0}")]
    Count(LeafCount),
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

/// A tree's shape with its leaves taken out, in walk order.
fn split<L>(node: Node<L>, leaves: &mut Vec<L>) -> Node<()> {
    match node {
        CipherText::Single(leaf) => {
            leaves.push(leaf);
            CipherText::Single(())
        }
        CipherText::Sequence(items) => {
            CipherText::Sequence(items.into_iter().map(|n| split(n, leaves)).collect())
        }
        CipherText::EmptySequence(leaf) => {
            leaves.push(leaf);
            CipherText::EmptySequence(())
        }
        CipherText::Map(entries) => CipherText::Map(
            entries
                .into_iter()
                .map(|(k, n)| (k, split(n, leaves)))
                .collect(),
        ),
        CipherText::EmptyMap(leaf) => {
            leaves.push(leaf);
            CipherText::EmptyMap(())
        }
        CipherText::Passthrough(p) => CipherText::Passthrough(p),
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

/// Every leaf of a tree, in walk order: the order
/// [`Pending::seal`](crate::pending::Pending::seal) and [`open_with`] visit
/// them in. A passthrough is not a leaf.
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

/// A tree's shape with its leaves taken out, each paired with the AAD its
/// position derives.
fn split_with_aad<L>(
    node: Node<L>,
    aad: &Context<'_>,
    leaves: &mut Vec<(L, Context<'static>)>,
) -> Node<()> {
    let split = map_under(node, aad, &mut |leaf, aad| {
        leaves.push((leaf, aad.clone().into_owned()));
        Ok::<_, core::convert::Infallible>(())
    });
    match split {
        Ok(shape) => shape,
        Err(never) => match never {},
    }
}

/// SPIKE, kept for one caller: see `encrypt_sink::Under`. Give every leaf
/// the AAD its place derives under `aad`.
pub(crate) fn place(node: Unsealed, aad: &Context<'_>) -> Node<Pending> {
    let placed = map_under(node, aad, &mut |plaintext, aad| {
        Ok::<_, core::convert::Infallible>(Pending {
            plaintext,
            aad: aad.clone().into_owned(),
        })
    });
    match placed {
        Ok(node) => node,
        Err(never) => match never {},
    }
}

/// Put leaves back into a shape, in walk order.
fn fill<L>(shape: Node<()>, leaves: Vec<L>) -> Result<Node<L>, LeafCount> {
    let mut leaves = leaves.into_iter();
    let node = fill_from(shape, &mut leaves).ok_or(LeafCount::TooFew)?;
    if leaves.next().is_some() {
        return Err(LeafCount::TooMany);
    }
    Ok(node)
}

fn fill_from<L>(shape: Node<()>, leaves: &mut impl Iterator<Item = L>) -> Option<Node<L>> {
    Some(match shape {
        CipherText::Single(()) => CipherText::Single(leaves.next()?),
        CipherText::Sequence(items) => CipherText::Sequence(
            items
                .into_iter()
                .map(|n| fill_from(n, leaves))
                .collect::<Option<_>>()?,
        ),
        CipherText::EmptySequence(()) => CipherText::EmptySequence(leaves.next()?),
        CipherText::Map(entries) => CipherText::Map(
            entries
                .into_iter()
                .map(|(k, n)| fill_from(n, leaves).map(|n| (k, n)))
                .collect::<Option<_>>()?,
        ),
        CipherText::EmptyMap(()) => CipherText::EmptyMap(leaves.next()?),
        CipherText::Passthrough(p) => CipherText::Passthrough(p),
    })
}

/// Every leaf of a tree, in walk order, with the AAD its position derives.
/// For tests and for ciphers that inspect a plan.
pub fn leaves_with_aad<L>(node: Node<L>, aad: &Context<'_>) -> Vec<(L, Context<'static>)> {
    let mut out = Vec::new();
    split_with_aad(node, aad, &mut out);
    out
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
        let planned = plan::<_, Refused, _>(sample(), "ctx").expect("plans");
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
        assert!(leaves[3].0.plaintext.risky_ref().is_empty());
        assert_eq!(leaves[1].0.plaintext.risky_ref(), &[0x15, 0x06, 0, 0, 0]);
        assert_eq!(leaves[0].0.plaintext.risky_ref().len(), 5);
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
    fn seal_and_open_errors_say_what_failed() {
        assert_eq!(LeafCount::TooFew.to_string(), "too few leaves");
        assert_eq!(LeafCount::TooMany.to_string(), "too many leaves");
        assert_eq!(
            SealError::<&str>::Cipher("down").to_string(),
            "cipher failed: down"
        );
        assert_eq!(
            SealError::<&str>::Count(LeafCount::TooMany).to_string(),
            "cipher returned too many leaves"
        );
        assert_eq!(
            OpenError::<&str>::Cipher("down").to_string(),
            "cipher failed: down"
        );
        assert_eq!(
            OpenError::<&str>::Malformed.to_string(),
            "malformed ciphertext"
        );
        assert_eq!(
            OpenError::<&str>::Count(LeafCount::TooFew).to_string(),
            "cipher returned too few leaves"
        );
        fn is_error<E: core::error::Error>(_: &E) {}
        is_error(&SealError::<&str>::Cipher("down"));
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
}
