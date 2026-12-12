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
//! provider, a KMS) fetches the keys first, then seals or opens here with
//! the keys in hand. The walk is never awaited. Encryption first walks the
//! value into a tree of [`Plaintext`] leaves. Decryption opens every leaf
//! before the sink sees any of them.
//!
//! [`Node::seal`] seals a staged value and [`open_with`] opens a sealed
//! one. Each takes a closure that seals or opens one leaf. Both derive a
//! leaf's AAD from its place in one function, so the two cannot disagree.
//!
//! The trait is re-exported from the crate root.

pub(crate) mod node;

use std::collections::HashSet;

use vitaminc_protected::Protected;

use crate::frame::PassthroughFrame;
use crate::{CipherText, Context};

/// A ciphertext tree whose passthrough subtrees are frames.
pub type Node<L> = CipherText<L, PassthroughFrame>;

/// A leaf that is not sealed: its tagged plaintext, or an empty buffer for
/// an empty-container marker. Dropping it wipes its buffer.
///
/// A `Node<Plaintext>` is a value staged for encryption:
/// [`EncryptSink`](crate::EncryptSink) builds one, and [`Node::seal`] seals
/// it. Opening a sealed value with [`open_with`] gives one too.
pub type Plaintext = Protected<Vec<u8>>;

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
    /// the nonce and tag needed by [`open`](Self::open) in the returned leaf.
    /// A leaf with a version byte binds it into the AAD with
    /// [`Context::for_leaf`]. Follow the algorithm's per-key nonce policy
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

impl<L> Node<L> {
    /// How many leaves the tree has: every scalar and every
    /// empty-container marker. A passthrough and a term are not leaves.
    pub fn leaf_count(&self) -> usize {
        leaves(self).len()
    }
}

impl Node<Plaintext> {
    /// Seal every leaf with `seal`. `seal` is given the leaf's plaintext
    /// and the context its place derives under `context`. Leaves are sealed in
    /// walk order, the order [`leaves`] lists the sealed tree in.
    ///
    /// With one cipher for the whole value, `seal` is
    /// `|plaintext, context| cipher.seal(plaintext, context)`. A caller
    /// with a key for each leaf takes the next key in `seal`.
    ///
    /// # Errors
    ///
    /// The first error `seal` returns. No partial tree is returned, and the
    /// leaves not yet sealed are wiped.
    pub fn seal<L, E>(
        self,
        context: &Context<'_>,
        mut seal: impl FnMut(Plaintext, &Context<'_>) -> Result<L, E>,
    ) -> Result<Node<L>, E> {
        map_under(self, context, &mut seal)
    }
}

/// Why opening failed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum OpenError<E> {
    /// The cipher refused a leaf.
    #[error("cipher failed: {0}")]
    Cipher(E),
    /// The tree breaks a container rule: a container with nothing sealed
    /// in it, a repeated map key, a passthrough that is not a frame, or a
    /// term that is not an entry of a map.
    #[error("malformed ciphertext")]
    Malformed,
}

/// A tree that breaks a container rule: what [`check_shape`] refuses.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("malformed ciphertext")]
pub struct Malformed;

impl<E> From<Malformed> for OpenError<E> {
    fn from(_: Malformed) -> Self {
        Self::Malformed
    }
}

/// Check the container rules of a sealed tree, without opening a leaf.
///
/// The rules are the ones `EncryptSink` enforced. [`open_with`] makes this
/// check before it opens a leaf. A caller that pays for each leaf before
/// it opens one, such as a request for each leaf's key, calls this first.
/// `walk` checks the rules again, since it accepts opened trees from
/// anywhere.
///
/// A term counts as nothing sealed, and is checked only as an entry of a
/// map: one at the root or as an element of a sequence is malformed.
///
/// # Errors
///
/// [`Malformed`] for a tree that breaks one of these rules:
///
/// - a container has something sealed in it;
/// - the keys of a map are distinct;
/// - a passthrough is a frame;
/// - a term is an entry of a map.
pub fn check_shape<L>(node: &Node<L>) -> Result<(), Malformed> {
    match node {
        CipherText::Sequence(items) => {
            if !sealed_any(items.iter()) {
                return Err(Malformed);
            }
            items.iter().try_for_each(check_shape)
        }
        CipherText::Map(entries) => {
            let mut seen = HashSet::new();
            if !entries.iter().all(|(k, _)| seen.insert(k.as_str()))
                || !sealed_any(entries.iter().map(|(_, n)| n))
            {
                return Err(Malformed);
            }
            entries.iter().try_for_each(|(_, n)| match n {
                CipherText::Term(_) => Ok(()),
                CipherText::Label(frame) => frame.parse().map(|_| ()).map_err(|_| Malformed),
                other => check_shape(other),
            })
        }
        CipherText::Passthrough(frame) => frame.parse().map(|_| ()).map_err(|_| Malformed),
        CipherText::Term(_) | CipherText::Label(_) => Err(Malformed),
        CipherText::Single(_) | CipherText::EmptySequence(_) | CipherText::EmptyMap(_) => Ok(()),
    }
}

/// Whether any of `nodes` holds something sealed: a passthrough, a term
/// and a label do not.
pub(crate) fn sealed_any<'n, L: 'n>(mut nodes: impl Iterator<Item = &'n Node<L>>) -> bool {
    nodes.any(|n| {
        !matches!(
            n,
            CipherText::Passthrough(_) | CipherText::Term(_) | CipherText::Label(_)
        )
    })
}

/// Every leaf of a tree mapped through `leaf`. `leaf` is given the AAD
/// the leaf's place derives under `aad`. Leaves are visited in walk order. A
/// passthrough and a term are kept as they are.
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
        CipherText::Term(term) => CipherText::Term(term),
        CipherText::Label(label) => CipherText::Label(label),
    })
}

/// Open every leaf of a sealed value with `open`. `open` is given the
/// leaf and the AAD its place derives under `aad`. The tree's structure is
/// checked before any leaf is opened, so a malformed tree costs no call to
/// `open`. Leaves are opened in walk order, the order [`leaves`] lists
/// them in.
///
/// A failure of `open` is returned as it is. For an AEAD it is a wrong
/// key, a wrong AAD or tampering. For a remote provider it may also be an
/// outage. The error type of `open` says which.
///
/// # Errors
///
/// [`OpenError::Malformed`] for a tree that breaks a container rule, or the
/// first error `open` returns, as [`OpenError::Cipher`].
pub fn open_with<L, E>(
    node: Node<L>,
    aad: &Context<'_>,
    mut open: impl FnMut(L, &Context<'_>) -> Result<Plaintext, E>,
) -> Result<Node<Plaintext>, OpenError<E>> {
    check_shape(&node)?;
    map_under(node, aad, &mut open).map_err(OpenError::Cipher)
}

/// Every leaf of a tree, in walk order: the order [`Node::seal`] and
/// [`open_with`] visit them in. A passthrough and a term are not leaves.
pub fn leaves<L>(node: &Node<L>) -> Vec<&L> {
    fn collect<'n, L>(node: &'n Node<L>, out: &mut Vec<&'n L>) {
        match node {
            CipherText::Single(leaf)
            | CipherText::EmptySequence(leaf)
            | CipherText::EmptyMap(leaf) => out.push(leaf),
            CipherText::Sequence(items) => items.iter().for_each(|n| collect(n, out)),
            CipherText::Map(entries) => entries.iter().for_each(|(_, n)| collect(n, out)),
            CipherText::Passthrough(_) | CipherText::Term(_) | CipherText::Label(_) => {}
        }
    }
    let mut out = Vec::new();
    collect(node, &mut out);
    out
}

/// Every leaf of a tree, in walk order, with the AAD its place derives.
/// For this crate's tests.
#[cfg(test)]
pub(crate) fn leaves_with_aad<L>(node: Node<L>, aad: &Context<'_>) -> Vec<(L, Context<'static>)> {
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
mod tests;
