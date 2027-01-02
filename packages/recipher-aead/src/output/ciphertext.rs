//! The ciphertext of an output, and what its leaf says without the key.
//!
//! - [`Ciphertext<T, LEAF>`] is a sealed leaf with the type of its
//!   plaintext.
//! - [`CiphertextOfKind`] is a sealed leaf with the kind of its plaintext as
//!   a value.
//! - [`SealedLeaf`] is what the leaf says without its key.
//! - [`NoCiphertext`] is the marker of an output with no ciphertext of its
//!   own.

use core::marker::PhantomData;

use vitaminc_protected::OpaqueDebug;

use super::IntoLeaf;
use crate::plaintext::{AsValueKind, ValueKind};

/// The marker of an output that has no ciphertext of its own: an index
/// that stores the value in its term, or a query.
///
/// A JSON document that an index stores as a tree is an example. Each node
/// of the tree is sealed, inside the one term of the output. So the
/// [`Encrypted`](super::Encrypted) value of that document has
/// `NoCiphertext` as its ciphertext, and the tree as its term.
///
/// A visitor of any leaf type reads an `Encrypted` of `NoCiphertext`. The
/// reader does not call [`OutputVisitor::ciphertext`](super::OutputVisitor::ciphertext)
/// for it. So one visitor reads a record with a sealed email and a JSON
/// document. `NoCiphertext` does not implement [`IntoLeaf`], so it is
/// never read as the leaf of a value.
///
/// `NoCiphertext` is also the leaf type of the visitor of a query, an
/// [`EncryptedQuery`](super::EncryptedQuery). No reader gives a visitor a
/// value of it.
///
/// ```
/// use recipher_aead::output::{
///     list, Encrypted, HList, IntoLeaf, Label, NoCiphertext, OutputVisitor, OutputsReader, Path,
///     PathSegment, Reader, Term, UnsupportedShape, Visitor,
/// };
///
/// /// The sealed bytes of one value. It is its own leaf.
/// struct Sealed(&'static str);
///
/// impl IntoLeaf for Sealed {
///     type Leaf = Sealed;
///
///     fn into_leaf(self) -> Sealed {
///         self
///     }
/// }
///
/// /// A term with sealed parts: each node of a document, sealed.
/// struct DocumentTree(Vec<&'static str>);
///
/// impl Term for DocumentTree {}
///
/// /// Writes what the visitor is given as one line.
/// struct Line;
///
/// impl Visitor<Sealed> for Line {
///     type Value = String;
///     type Error = UnsupportedShape;
///
///     fn encrypted<READER: OutputsReader<Sealed>>(self, reader: READER) -> Result<String, UnsupportedShape> {
///         Ok(reader.read_outputs(Parts(String::new()))?.0)
///     }
/// }
///
/// struct Parts(String);
///
/// impl OutputVisitor<Sealed> for Parts {
///     type Error = UnsupportedShape;
///
///     fn ciphertext(mut self, ciphertext: Sealed) -> Result<Self, UnsupportedShape> {
///         self.0.push_str(&format!("c={} ", ciphertext.0));
///         Ok(self)
///     }
///     fn path(mut self, path: Path) -> Result<Self, UnsupportedShape> {
///         let segments: Vec<&str> = path.segments().iter().map(PathSegment::as_str).collect();
///         self.0.push_str(&segments.join("."));
///         Ok(self)
///     }
///     fn label<LABEL: Label>(self, _: &LABEL) -> Result<Self, UnsupportedShape> {
///         Ok(self)
///     }
///     fn term<TERM: Term>(mut self, term: TERM) -> Result<Self, UnsupportedShape> {
///         let tree = term.downcast::<DocumentTree>().map_err(|_| UnsupportedShape)?;
///         self.0.push_str(&format!(" nodes={}", tree.0.len()));
///         Ok(self)
///     }
/// }
///
/// const PROFILE: PathSegment = PathSegment::from_static("profile");
///
/// let profile: Encrypted<NoCiphertext, HList![DocumentTree], HList![]> = Encrypted::from_parts(
///     NoCiphertext,
///     Path::from_segments(vec![PROFILE]),
///     list![DocumentTree(vec!["root", "name"])],
///     list![],
/// );
/// assert_eq!(profile.read(Line), Ok("profile nodes=2".to_owned()), "the visitor should not be given a ciphertext");
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NoCiphertext;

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

/// A copy of the leaf, with the same plaintext type. A host copies an
/// output to store it in two places, or to keep it after a visitor reads
/// it.
impl<T, LEAF> Clone for Ciphertext<T, LEAF>
where
    LEAF: Clone,
{
    fn clone(&self) -> Self {
        Self {
            leaf: self.leaf.clone(),
            plaintext: PhantomData,
        }
    }
}

/// Two ciphertexts of one plaintext type are equal when their sealed
/// leaves are equal.
///
/// A sealed leaf is stored in the clear, so the comparison does not need
/// constant time. Equal ciphertexts are equal stored bytes. The comparison
/// never says whether two plaintexts are equal: two encryptions of one
/// plaintext give different leaves.
impl<T, LEAF> PartialEq for Ciphertext<T, LEAF>
where
    LEAF: PartialEq,
{
    fn eq(&self, other: &Self) -> bool {
        self.leaf == other.leaf
    }
}

impl<T, LEAF> Eq for Ciphertext<T, LEAF> where LEAF: Eq {}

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
        check_leaf_len(&leaf, T::KIND, T::NULLABLE)?;
        Ok(Self {
            leaf,
            plaintext: PhantomData,
        })
    }
}

/// Checks the length of `leaf` before it was sealed against `kind`. See
/// [What a `Ciphertext` checks](Ciphertext#what-a-ciphertext-checks).
/// `nullable` says whether the plaintext can be null, as for an `Option`.
fn check_leaf_len<LEAF>(leaf: &LEAF, kind: ValueKind, nullable: bool) -> Result<(), LEAF::Error>
where
    LEAF: SealedLeaf,
{
    if let (Some(len), Some(expected)) = (leaf.unsealed_len()?, kind.fixed_leaf_len()) {
        let plain_null = nullable && len == PLAIN_NULL_LEN;
        if len != expected && !plain_null {
            return Err(LEAF::length_error(kind, len));
        }
    }
    Ok(())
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

/// The sealed leaf of one value, with the kind of its plaintext as a value.
/// It is the [`Ciphertext`] of an output whose types are read when the code
/// runs.
///
/// A [`Ciphertext<T, LEAF>`](Ciphertext) states its plaintext in its type.
/// A program that reads a declaration from JSON has no Rust type for the
/// plaintext, such as a `uint32` that can be null. So it
/// stores a `CiphertextOfKind`, with the kind `uint32` and the fact that it
/// can be null.
///
/// The engine that encrypts such a declaration makes one, with
/// [`try_from_leaf`](Self::try_from_leaf) or
/// [`try_from_nullable_leaf`](Self::try_from_nullable_leaf). Each makes the
/// checks that [`Ciphertext::try_from_leaf`] makes, with the same code. A
/// typed `Ciphertext` converts to one with [`From`], with no check. A
/// program turns one back into a typed `Ciphertext` with
/// [`into_typed`](Self::into_typed).
///
/// A visitor is given the leaf, as from a typed `Ciphertext`
/// ([`IntoLeaf`]). So one visitor reads both.
///
/// ```
/// use recipher_aead::output::{Ciphertext, CiphertextOfKind, IntoLeaf, SealedLeaf};
/// use recipher_aead::plaintext::ValueKind;
///
/// /// A leaf whose bytes are the leaf before it was sealed. A real leaf
/// /// type, such as `SealedValue` in `stack-encrypt`, is sealed.
/// #[derive(Debug, PartialEq)]
/// struct Leaf(Vec<u8>);
///
/// impl SealedLeaf for Leaf {
///     type Error = String;
///
///     fn unsealed_len(&self) -> Result<Option<usize>, String> {
///         Ok(Some(self.0.len()))
///     }
///
///     fn length_error(kind: ValueKind, len: usize) -> String {
///         format!("a leaf of {len} bytes is not a leaf of a value of `{kind}`")
///     }
/// }
///
/// // A `uint32` seals to a leaf of five bytes: its tag and four bytes.
/// let age = CiphertextOfKind::try_from_nullable_leaf(Leaf(vec![0; 5]), ValueKind::UInt32)
///     .expect("five bytes should be a leaf of a uint32");
/// assert_eq!(age.kind(), ValueKind::UInt32, "the kind should be the one that was given");
/// assert!(age.is_nullable(), "the plaintext should be able to be null");
///
/// // The kind and the nullness match `Option<u32>`, so it turns back
/// // into a typed `Ciphertext`.
/// let typed: Ciphertext<Option<u32>, Leaf> = age.into_typed().expect("the kinds should match");
/// assert_eq!(typed.into_leaf(), Leaf(vec![0; 5]), "the leaf should come back as it went in");
///
/// // A leaf of nine bytes is the leaf of a 64-bit value.
/// let refused = CiphertextOfKind::try_from_leaf(Leaf(vec![0; 9]), ValueKind::UInt32).err();
/// assert_eq!(
///     refused.as_deref(),
///     Some("a leaf of 9 bytes is not a leaf of a value of `uint32`"),
///     "the leaf of a 64-bit value should be refused as a uint32",
/// );
/// ```
///
/// `Debug` prints the kind, whether it can be null, and the leaf. A leaf
/// hides its sealed bytes in its own `Debug`.
#[derive(Clone, PartialEq, Eq, OpaqueDebug)]
pub struct CiphertextOfKind<LEAF> {
    #[non_sensitive]
    leaf: LEAF,
    #[non_sensitive]
    kind: ValueKind,
    #[non_sensitive]
    nullable: bool,
}

impl<LEAF> CiphertextOfKind<LEAF>
where
    LEAF: SealedLeaf,
{
    /// `leaf`, as the sealed leaf of a value of `kind` that is never null.
    /// The checks are those of [`Ciphertext::try_from_leaf`] for a type of
    /// `kind`, such as `u32` for [`ValueKind::UInt32`].
    ///
    /// # Errors
    ///
    /// The error of [`SealedLeaf::unsealed_len`] when the leaf cannot be
    /// read. The error of [`SealedLeaf::length_error`] when no value of
    /// `kind` seals to a leaf of its length.
    pub fn try_from_leaf(leaf: LEAF, kind: ValueKind) -> Result<Self, LEAF::Error> {
        Self::checked(leaf, kind, false)
    }

    /// `leaf`, as the sealed leaf of a value of `kind` or a null. The
    /// checks are those of [`Ciphertext::try_from_leaf`] for an `Option` of
    /// a type of `kind`, such as `Option<u32>` for [`ValueKind::UInt32`].
    ///
    /// # Errors
    ///
    /// As for [`try_from_leaf`](Self::try_from_leaf). The plain null leaf,
    /// one byte long, is taken here.
    pub fn try_from_nullable_leaf(leaf: LEAF, kind: ValueKind) -> Result<Self, LEAF::Error> {
        Self::checked(leaf, kind, true)
    }

    fn checked(leaf: LEAF, kind: ValueKind, nullable: bool) -> Result<Self, LEAF::Error> {
        check_leaf_len(&leaf, kind, nullable)?;
        Ok(Self {
            leaf,
            kind,
            nullable,
        })
    }
}

impl<LEAF> CiphertextOfKind<LEAF> {
    /// The kind of the plaintext, such as [`ValueKind::UInt32`].
    pub fn kind(&self) -> ValueKind {
        self.kind
    }

    /// Whether the plaintext can be null, as for an `Option`.
    pub fn is_nullable(&self) -> bool {
        self.nullable
    }

    /// This ciphertext as a [`Ciphertext<T, LEAF>`](Ciphertext), when `T`
    /// states the same plaintext: the same kind, and `Option` exactly when
    /// this plaintext can be null. `u32` and `Option<u32>` are two
    /// plaintexts.
    ///
    /// The leaf is not checked again. The checks for the kind ran when
    /// this ciphertext was made.
    ///
    /// # Errors
    ///
    /// This ciphertext, as it was, when `T` states another plaintext.
    pub fn into_typed<T>(self) -> Result<Ciphertext<T, LEAF>, Self>
    where
        T: AsValueKind,
    {
        if self.kind == T::KIND && self.nullable == T::NULLABLE {
            Ok(Ciphertext {
                leaf: self.leaf,
                plaintext: PhantomData,
            })
        } else {
            Err(self)
        }
    }
}

/// A typed `Ciphertext` has passed the checks for the kind of `T`. So the
/// conversion makes none.
impl<T, LEAF> From<Ciphertext<T, LEAF>> for CiphertextOfKind<LEAF>
where
    T: AsValueKind,
{
    fn from(ciphertext: Ciphertext<T, LEAF>) -> Self {
        Self {
            leaf: ciphertext.leaf,
            kind: T::KIND,
            nullable: T::NULLABLE,
        }
    }
}

/// A visitor is given the sealed leaf, as from a typed `Ciphertext`.
impl<LEAF> IntoLeaf for CiphertextOfKind<LEAF> {
    type Leaf = LEAF;

    fn into_leaf(self) -> LEAF {
        self.leaf
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A test leaf whose bytes are the leaf before it was sealed. No
    /// encryption takes place.
    #[derive(Clone, Debug, PartialEq, Eq)]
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
        fn is_equal_to_its_copy_and_not_to_another_leaf() {
            let ciphertext = Ciphertext::<i32, _>::try_from_leaf(Leaf(vec![7; 5]))
                .expect("five bytes should be a leaf of an i32");
            let other = Ciphertext::<i32, _>::try_from_leaf(Leaf(vec![8; 5]))
                .expect("five bytes should be a leaf of an i32");

            assert_eq!(
                ciphertext.clone(),
                ciphertext,
                "a copy should be equal to the ciphertext"
            );
            assert_ne!(
                ciphertext, other,
                "a ciphertext of another leaf should not be equal"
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

    mod given_a_kind_as_a_value {
        use super::*;

        #[test]
        fn makes_the_checks_of_the_type_of_the_kind() {
            for len in [1, 5, 9] {
                assert_eq!(
                    CiphertextOfKind::try_from_leaf(Leaf(vec![0; len]), ValueKind::Int32).err(),
                    Ciphertext::<i32, _>::try_from_leaf(Leaf(vec![0; len])).err(),
                    "a leaf of {len} bytes should be refused as the kind exactly when it is refused as the type"
                );
                assert_eq!(
                    CiphertextOfKind::try_from_nullable_leaf(Leaf(vec![0; len]), ValueKind::Int32)
                        .err(),
                    Ciphertext::<Option<i32>, _>::try_from_leaf(Leaf(vec![0; len])).err(),
                    "a leaf of {len} bytes should be refused as a kind that can be null exactly when it is refused as the Option"
                );
            }
        }

        #[test]
        fn is_equal_to_its_copy_and_not_to_another_kind() {
            let int32 = CiphertextOfKind::try_from_leaf(Leaf(vec![7; 5]), ValueKind::Int32)
                .expect("five bytes should be a leaf of an int32");
            let uint32 = CiphertextOfKind::try_from_leaf(Leaf(vec![7; 5]), ValueKind::UInt32)
                .expect("five bytes should be a leaf of a uint32");

            assert_eq!(int32.clone(), int32, "a copy should be equal");
            assert_ne!(
                int32, uint32,
                "the same leaf as another kind should not be equal"
            );
        }

        #[test]
        fn refuses_bytes_that_are_not_a_leaf_with_the_error_of_the_leaf() {
            assert_eq!(
                CiphertextOfKind::try_from_leaf(Leaf(Vec::new()), ValueKind::Int32).err(),
                Some(LeafError::Empty),
                "bytes that are no leaf should be refused by the leaf type"
            );
        }

        #[test]
        fn returns_the_kind_and_whether_it_can_be_null() {
            let never = CiphertextOfKind::try_from_leaf(Leaf(vec![0; 5]), ValueKind::Int32)
                .expect("five bytes should be a leaf of an int32");
            let nullable =
                CiphertextOfKind::try_from_nullable_leaf(Leaf(vec![0; 5]), ValueKind::Int32)
                    .expect("five bytes should be a leaf of an int32");

            assert_eq!(
                never.kind(),
                ValueKind::Int32,
                "the kind should be the one given"
            );
            assert!(
                !never.is_nullable(),
                "a leaf of a value should not be nullable"
            );
            assert!(nullable.is_nullable(), "a nullable leaf should be nullable");
        }

        #[test]
        fn turns_into_the_type_of_the_same_plaintext_only() {
            let int32 = || {
                CiphertextOfKind::try_from_leaf(Leaf(vec![7; 5]), ValueKind::Int32)
                    .expect("five bytes should be a leaf of an int32")
            };

            let typed = int32().into_typed::<i32>().ok().map(IntoLeaf::into_leaf);
            assert_eq!(
                typed,
                Some(Leaf(vec![7; 5])),
                "an int32 should turn into a Ciphertext of i32 with its leaf"
            );
            assert!(
                int32().into_typed::<u32>().is_err(),
                "an int32 should not turn into a Ciphertext of u32"
            );
            assert!(
                int32().into_typed::<Option<i32>>().is_err(),
                "a plaintext that is never null should not turn into a Ciphertext of an Option"
            );
        }

        #[test]
        fn a_typed_ciphertext_converts_with_its_kind() {
            let typed = Ciphertext::<Option<u16>, _>::try_from_leaf(Leaf(vec![0; 3]))
                .expect("three bytes should be a leaf of a u16");

            let of_kind = CiphertextOfKind::from(typed);

            assert_eq!(
                of_kind.kind(),
                ValueKind::UInt16,
                "the kind should be the kind of u16"
            );
            assert!(
                of_kind.is_nullable(),
                "an Option should convert as nullable"
            );
            assert_eq!(
                of_kind.into_leaf(),
                Leaf(vec![0; 3]),
                "the leaf should come back as it went in"
            );
        }

        #[test]
        fn shows_the_kind_and_the_debug_of_its_leaf() {
            let of_kind = CiphertextOfKind::try_from_leaf(Leaf(vec![7; 5]), ValueKind::Int32)
                .expect("five bytes should be a leaf of an int32");
            let shown = format!("{of_kind:?}");
            assert!(
                shown.contains("leaf: Leaf("),
                "the Debug should show the leaf: {shown}"
            );
            assert!(
                shown.contains("kind: Int32"),
                "the Debug should show the kind: {shown}"
            );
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
