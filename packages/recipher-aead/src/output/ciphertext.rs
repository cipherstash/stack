//! [`Ciphertext<T, LEAF>`]: the sealed leaf of a typed output, with the
//! type of its plaintext, and [`SealedLeaf`], what the leaf says without
//! its key.

use core::marker::PhantomData;

use vitaminc_protected::OpaqueDebug;

use super::IntoLeaf;
use crate::plaintext::{AsValueKind, ValueKind};

/// The length of the plain null leaf: its tag, [`NULL`](crate::leaf::tags::NULL),
/// alone.
const PLAIN_NULL_LEN: usize = 1;

/// A sealed leaf that says how long it was before it was sealed, read
/// without its key.
///
/// The leaf type decides the structure of the sealed bytes and the cipher
/// that sealed them. So only the leaf type can find the sealed leaf in
/// its bytes. Only the leaf type can say whether the sealed length gives
/// the length of the leaf.
pub trait SealedLeaf {
    /// Why the leaf cannot be read, or is not a leaf of a value of a kind.
    type Error;

    /// The length of the leaf before it was sealed, read without the key.
    ///
    /// Returns `Ok(None)` when the length of the sealed bytes does not give
    /// that length. A scheme that pads its plaintext returns `None`, and so
    /// does any other scheme whose sealed length does not give the length
    /// of the leaf. Returns an error when the bytes are not a leaf that
    /// this build can read, such as a leaf of an unknown version.
    ///
    /// # Errors
    ///
    /// The error of the leaf type for bytes that it cannot read.
    fn unsealed_len(&self) -> Result<Option<usize>, Self::Error>;

    /// The error for a leaf of `len` bytes before it was sealed, when no
    /// value of `kind` seals to a leaf of that length.
    fn length_error(kind: ValueKind, len: usize) -> Self::Error;
}

/// The sealed leaf of one value, with `T`, the type of its plaintext.
///
/// A typed output stores a `Ciphertext<T, LEAF>` as its ciphertext, in an
/// [`Encrypted`](super::Encrypted). `T` is the stated plaintext, such as
/// `i32`, or `Option<i32>` for a plaintext that can be null. The output
/// names `T`, so the compiler can check that a stored type and a
/// declaration agree.
///
/// `LEAF` is a [`SealedLeaf`]. The leaf type decides the structure of the
/// sealed bytes and the cipher. Another cipher or another structure is
/// another leaf type, or another version of one.
///
/// A `Ciphertext` is one sealed leaf. A [`CipherText`](crate::CipherText)
/// is a tree of sealed leaves, in the shape of the value that was sealed.
///
/// `stack-encrypt` has the leaf type `SealedValue`. Its example is in the
/// module docs of `stack_encrypt::output`, under "Reading a stored value
/// back". A value is encrypted, written as bytes, read back with
/// `Ciphertext::try_from`, and decrypted.
///
/// # What a `Ciphertext` checks
///
/// [`try_from`](TryFrom::try_from) reads stored bytes, and
/// [`try_from_leaf`](Self::try_from_leaf) takes a leaf that is read
/// already. Each checks what it can read without the key:
///
/// - the leaf is a leaf that this build can read, as the leaf type says;
/// - every value of a fixed-width kind seals to a leaf of one length
///   ([`ValueKind::fixed_leaf_len`]). A leaf of another length is not a
///   leaf of a value of `T`. So an `i64` is refused as an `i32`.
///
/// The second check runs only when the leaf type can tell the length of
/// the leaf before it was sealed ([`SealedLeaf::unsealed_len`]). The null
/// of an `Option` of a fixed-width kind seals to the same length as a
/// value. An `Option` also takes the plain null leaf, one byte long. A
/// declaration that states no plaintext seals some nulls that way, and
/// those values still open as `None`.
///
/// Neither checks the type of the plaintext itself. That type is sealed,
/// so only decryption can read it. A `u32` and an `i32` seal to leaves of
/// the same length, so a `u32` is taken as an `i32` here. Text and bytes
/// have no fixed length, so a leaf of text is taken as bytes. Decryption
/// then checks the opened value against the type that it opens into.
///
/// `Debug` names the type, with `T`, and prints the leaf. A leaf hides
/// its sealed bytes in its own `Debug`.
#[derive(OpaqueDebug)]
pub struct Ciphertext<T, LEAF> {
    #[non_sensitive]
    leaf: LEAF,
    plaintext: PhantomData<fn() -> T>,
}

impl<T: AsValueKind, LEAF: SealedLeaf> Ciphertext<T, LEAF> {
    /// `leaf`, as the sealed leaf of a plaintext of the type `T`. An error
    /// when the leaf is not a leaf of a value of `T`.
    ///
    /// See [What a `Ciphertext` checks](Self#what-a-ciphertext-checks).
    ///
    /// # Errors
    ///
    /// The error of [`SealedLeaf::unsealed_len`] when the leaf cannot be
    /// read. The error of [`SealedLeaf::length_error`] when no value of
    /// `T` seals to a leaf of its length.
    pub fn try_from_leaf(leaf: LEAF) -> Result<Self, LEAF::Error> {
        if let (Some(len), Some(expected)) = (leaf.unsealed_len()?, T::KIND.fixed_leaf_len()) {
            let plain_null = T::NULLABLE && len == PLAIN_NULL_LEN;
            if len != expected && !plain_null {
                return Err(LEAF::length_error(T::KIND, len));
            }
        }
        Ok(Self {
            leaf,
            plaintext: PhantomData,
        })
    }
}

/// A visitor is given the sealed leaf, without the type of its plaintext.
/// So one visitor reads the output of a `String` and the output of a `u32`.
impl<T, LEAF> IntoLeaf for Ciphertext<T, LEAF> {
    type Leaf = LEAF;

    fn into_leaf(self) -> LEAF {
        self.leaf
    }
}

/// Read a sealed leaf from its stored bytes, as the sealed leaf of a
/// plaintext of the type `T`.
///
/// See [What a `Ciphertext` checks](Ciphertext#what-a-ciphertext-checks).
impl<'a, T, LEAF> TryFrom<&'a [u8]> for Ciphertext<T, LEAF>
where
    T: AsValueKind,
    LEAF: SealedLeaf + TryFrom<&'a [u8], Error = <LEAF as SealedLeaf>::Error>,
{
    type Error = <LEAF as SealedLeaf>::Error;

    fn try_from(bytes: &'a [u8]) -> Result<Self, Self::Error> {
        Self::try_from_leaf(LEAF::try_from(bytes)?)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A test leaf whose bytes are the leaf before it was sealed. No
    /// encryption takes place.
    #[derive(Debug, PartialEq)]
    struct Leaf(Vec<u8>);

    /// A test leaf of a scheme that pads, so its length says nothing.
    #[derive(Debug, PartialEq)]
    struct PaddedLeaf(Vec<u8>);

    #[derive(Debug, PartialEq)]
    enum LeafError {
        Empty,
        Length { kind: ValueKind, len: usize },
    }

    impl SealedLeaf for Leaf {
        type Error = LeafError;

        fn unsealed_len(&self) -> Result<Option<usize>, LeafError> {
            match self.0.len() {
                0 => Err(LeafError::Empty),
                len => Ok(Some(len)),
            }
        }

        fn length_error(kind: ValueKind, len: usize) -> LeafError {
            LeafError::Length { kind, len }
        }
    }

    impl SealedLeaf for PaddedLeaf {
        type Error = LeafError;

        fn unsealed_len(&self) -> Result<Option<usize>, LeafError> {
            Ok(None)
        }

        fn length_error(kind: ValueKind, len: usize) -> LeafError {
            LeafError::Length { kind, len }
        }
    }

    impl TryFrom<&[u8]> for Leaf {
        type Error = LeafError;

        fn try_from(bytes: &[u8]) -> Result<Self, LeafError> {
            Ok(Leaf(bytes.to_vec()))
        }
    }

    mod given_a_leaf_of_the_length_of_the_kind {
        use super::*;

        #[test]
        fn gives_the_leaf_back_as_it_went_in() {
            let ciphertext = Ciphertext::<Option<i32>, _>::try_from_leaf(Leaf(vec![7; 5]))
                .expect("five bytes should be a leaf of an i32");
            assert_eq!(
                ciphertext.into_leaf(),
                Leaf(vec![7; 5]),
                "the leaf should come back as it went in"
            );
        }

        #[test]
        fn takes_a_leaf_of_any_length_for_a_kind_of_no_fixed_width() {
            for len in [1, 2, 300] {
                assert!(
                    Ciphertext::<String, _>::try_from_leaf(Leaf(vec![0; len])).is_ok(),
                    "a leaf of {len} bytes should be taken as text"
                );
            }
        }

        #[test]
        fn shows_the_debug_of_its_leaf() {
            let ciphertext = Ciphertext::<i32, _>::try_from_leaf(Leaf(vec![7; 5]))
                .expect("five bytes should be a leaf of an i32");
            let shown = format!("{ciphertext:?}");
            assert!(
                shown.contains("leaf: Leaf("),
                "the Debug should show the Debug of the leaf: {shown}"
            );
            assert!(
                shown.contains("Ciphertext<i32,"),
                "the Debug should name the type and its plaintext: {shown}"
            );
        }
    }

    mod given_a_leaf_of_another_length {
        use super::*;

        #[test]
        fn is_refused_with_the_error_of_the_leaf() {
            let refused = Ciphertext::<i32, _>::try_from_leaf(Leaf(vec![7; 9])).err();
            assert_eq!(
                refused,
                Some(LeafError::Length {
                    kind: ValueKind::Int32,
                    len: 9,
                }),
                "the leaf of an i64 should not be taken as an i32"
            );
        }
    }

    mod given_the_plain_null {
        use super::*;

        #[test]
        fn is_taken_for_an_option_and_refused_for_a_value_that_is_never_null() {
            assert!(
                Ciphertext::<Option<i32>, _>::try_from_leaf(Leaf(vec![0])).is_ok(),
                "the plain null should be taken for an Option<i32>"
            );
            assert_eq!(
                Ciphertext::<i32, _>::try_from_leaf(Leaf(vec![0])).err(),
                Some(LeafError::Length {
                    kind: ValueKind::Int32,
                    len: 1,
                }),
                "the plain null should be refused for an i32"
            );
        }
    }

    mod given_a_leaf_that_cannot_tell_its_length {
        use super::*;

        #[test]
        fn takes_the_leaf_with_no_length_check() {
            for len in [1, 5, 9] {
                assert!(
                    Ciphertext::<i32, _>::try_from_leaf(PaddedLeaf(vec![0; len])).is_ok(),
                    "a padded leaf of {len} bytes should be taken, because its length says nothing"
                );
            }
        }
    }

    mod given_bytes_that_are_not_a_leaf {
        use super::*;

        #[test]
        fn is_refused_with_the_error_of_the_leaf() {
            let refused = Ciphertext::<String, Leaf>::try_from(&[][..]).err();
            assert_eq!(
                refused,
                Some(LeafError::Empty),
                "bytes that are no leaf should be refused by the leaf type"
            );
        }
    }
}
