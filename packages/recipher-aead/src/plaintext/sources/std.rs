//! Rust types as [`Encrypt`] sources.
//!
//! Byte strings (`Vec<u8>`, `[u8; N]`, `&[u8]`, `String`, `&str`) are byte
//! and text leaves, as they were for 0.5's `Encrypt` trait. For the same reason
//! as then, `u8` on its own is not a source: if it were, the generic `Vec<T>`
//! sequence impl would overlap the `Vec<u8>` byte leaf. An 8-bit value from
//! a host still arrives as [`Int::U8`](crate::plaintext::Int::U8); a Rust caller that needs one uses
//! [`Raw`].

use std::collections::{BTreeMap, HashMap};

use vitaminc_protected::{Controlled, OpaqueDebug, Protected, ProtectedRef};
use zeroize::Zeroize;

use crate::plaintext::kinds::{FixedType, Float, Logical, Physical};
use crate::plaintext::sealed::Sealed;
use crate::plaintext::{
    depth, visit_seq, AnySink, Encrypt, EncryptMap, EncryptNull, EncryptRef, EncryptSeq, MapSink,
    Scalar, ScalarOrNull, SealedNull, SeqSink, Sink, TakesMap, TakesNull, TakesPassthrough,
    TakesScalar, TakesSeq, Transparent, ValueKind,
};

macro_rules! int {
    ($($ty:ty => $kind:ident),* $(,)?) => {
        $(
            impl Encrypt for $ty {
                const DEPTH: Option<usize> = depth::SCALAR;
                fn visit<S: AnySink>(self, sink: S) -> Result<S::Ok, S::Error> {
                    self.visit_scalar(sink)
                }
            }

            impl EncryptNull for $ty {
                const SEALED_NULL: Option<SealedNull> = ValueKind::$kind.sealed_null();
            }

            impl Scalar for $ty {
                fn visit_scalar<S: TakesScalar>(self, sink: S) -> Result<S::Ok, S::Error> {
                    sink.scalar(None, Physical::Int(self.into()))
                }
            }

            impl Encrypt for &$ty {
                const DEPTH: Option<usize> = depth::SCALAR;
                fn visit<S: AnySink>(self, sink: S) -> Result<S::Ok, S::Error> {
                    self.visit_scalar(sink)
                }
            }

            impl Scalar for &$ty {
                fn visit_scalar<S: TakesScalar>(self, sink: S) -> Result<S::Ok, S::Error> {
                    (*self).visit_scalar(sink)
                }
            }
        )*
    };
}

int! {
    i8 => Int8, i16 => Int16, i32 => Int32, i64 => Int64, i128 => Int128,
    u16 => UInt16, u32 => UInt32, u64 => UInt64, u128 => UInt128,
}

impl Encrypt for bool {
    const DEPTH: Option<usize> = depth::SCALAR;
    fn visit<S: AnySink>(self, sink: S) -> Result<S::Ok, S::Error> {
        self.visit_scalar(sink)
    }
}

impl EncryptNull for bool {
    const SEALED_NULL: Option<SealedNull> = ValueKind::Bool.sealed_null();
}

impl Scalar for bool {
    fn visit_scalar<S: TakesScalar>(self, sink: S) -> Result<S::Ok, S::Error> {
        sink.scalar(None, Physical::Bool(self))
    }
}

impl Encrypt for f32 {
    const DEPTH: Option<usize> = depth::SCALAR;
    fn visit<S: AnySink>(self, sink: S) -> Result<S::Ok, S::Error> {
        self.visit_scalar(sink)
    }
}

impl EncryptNull for f32 {
    const SEALED_NULL: Option<SealedNull> = ValueKind::Float32.sealed_null();
}

impl Scalar for f32 {
    fn visit_scalar<S: TakesScalar>(self, sink: S) -> Result<S::Ok, S::Error> {
        sink.scalar(None, Physical::Float(Float::F32(self)))
    }
}

impl Encrypt for f64 {
    const DEPTH: Option<usize> = depth::SCALAR;
    fn visit<S: AnySink>(self, sink: S) -> Result<S::Ok, S::Error> {
        self.visit_scalar(sink)
    }
}

impl EncryptNull for f64 {
    const SEALED_NULL: Option<SealedNull> = ValueKind::Float64.sealed_null();
}

impl Scalar for f64 {
    fn visit_scalar<S: TakesScalar>(self, sink: S) -> Result<S::Ok, S::Error> {
        sink.scalar(None, Physical::Float(Float::F64(self)))
    }
}

/// A borrowed copy scalar is the same scalar, so a borrowed container of
/// them (`&Vec<u32>`, `&[bool]`, `&Option<f64>`) is a source too.
macro_rules! by_ref {
    ($($ty:ty),* $(,)?) => {
        $(
            impl Encrypt for &$ty {
                const DEPTH: Option<usize> = depth::SCALAR;
                fn visit<S: AnySink>(self, sink: S) -> Result<S::Ok, S::Error> {
                    self.visit_scalar(sink)
                }
            }

            impl Scalar for &$ty {
                fn visit_scalar<S: TakesScalar>(self, sink: S) -> Result<S::Ok, S::Error> {
                    (*self).visit_scalar(sink)
                }
            }
        )*
    };
}

by_ref!(bool, f32, f64);

/// A `str` is text. Only its borrow is a source. The borrow takes this
/// answer.
impl EncryptNull for str {
    const SEALED_NULL: Option<SealedNull> = ValueKind::String.sealed_null();
}

impl Encrypt for &str {
    const DEPTH: Option<usize> = depth::SCALAR;
    fn visit<S: AnySink>(self, sink: S) -> Result<S::Ok, S::Error> {
        self.visit_scalar(sink)
    }
}

impl Scalar for &str {
    fn visit_scalar<S: TakesScalar>(self, sink: S) -> Result<S::Ok, S::Error> {
        sink.scalar(None, Physical::Text(self))
    }
}

/// An owned byte or text leaf wraps itself before the sink sees it, as 0.5's
/// `Encrypt` impl did, and walks as a borrow of the wrapped value.
/// So a bare leaf that a container moved out, or that a caller handed over
/// bare, still has its buffer wiped when the walk is done with it.
impl Encrypt for String {
    const DEPTH: Option<usize> = depth::SCALAR;
    fn visit<S: AnySink>(self, sink: S) -> Result<S::Ok, S::Error> {
        self.visit_scalar(sink)
    }
}

impl EncryptNull for String {
    const SEALED_NULL: Option<SealedNull> = ValueKind::String.sealed_null();
}

impl Scalar for String {
    fn visit_scalar<S: TakesScalar>(self, sink: S) -> Result<S::Ok, S::Error> {
        Protected::new(self).visit_scalar(sink)
    }
}

impl Encrypt for &String {
    const DEPTH: Option<usize> = depth::SCALAR;
    fn visit<S: AnySink>(self, sink: S) -> Result<S::Ok, S::Error> {
        self.visit_scalar(sink)
    }
}

impl Scalar for &String {
    fn visit_scalar<S: TakesScalar>(self, sink: S) -> Result<S::Ok, S::Error> {
        sink.scalar(None, Physical::Text(self))
    }
}

/// A `[u8]` is bytes. Only its borrow is a source. The borrow takes this
/// answer.
impl EncryptNull for [u8] {
    const SEALED_NULL: Option<SealedNull> = ValueKind::Bytes.sealed_null();
}

impl Encrypt for &[u8] {
    const DEPTH: Option<usize> = depth::SCALAR;
    fn visit<S: AnySink>(self, sink: S) -> Result<S::Ok, S::Error> {
        self.visit_scalar(sink)
    }
}

impl Scalar for &[u8] {
    fn visit_scalar<S: TakesScalar>(self, sink: S) -> Result<S::Ok, S::Error> {
        sink.scalar(None, Physical::Bytes(self))
    }
}

/// `Vec<u8>` is a byte leaf, not a sequence of `u8` elements: the same
/// shape `String` describes, and the shape `Vec<u8>` will read back.
impl Encrypt for Vec<u8> {
    const DEPTH: Option<usize> = depth::SCALAR;
    fn visit<S: AnySink>(self, sink: S) -> Result<S::Ok, S::Error> {
        self.visit_scalar(sink)
    }
}

impl EncryptNull for Vec<u8> {
    const SEALED_NULL: Option<SealedNull> = ValueKind::Bytes.sealed_null();
}

impl Scalar for Vec<u8> {
    fn visit_scalar<S: TakesScalar>(self, sink: S) -> Result<S::Ok, S::Error> {
        Protected::new(self).visit_scalar(sink)
    }
}

impl<const N: usize> Encrypt for [u8; N] {
    const DEPTH: Option<usize> = depth::SCALAR;
    fn visit<S: AnySink>(self, sink: S) -> Result<S::Ok, S::Error> {
        self.visit_scalar(sink)
    }
}

impl<const N: usize> EncryptNull for [u8; N] {
    const SEALED_NULL: Option<SealedNull> = ValueKind::Bytes.sealed_null();
}

impl<const N: usize> Scalar for [u8; N] {
    fn visit_scalar<S: TakesScalar>(self, sink: S) -> Result<S::Ok, S::Error> {
        Protected::new(self).visit_scalar(sink)
    }
}

/// Borrowed byte leaves: the caller owns the buffer and its wiping.
impl Encrypt for &Vec<u8> {
    const DEPTH: Option<usize> = depth::SCALAR;
    fn visit<S: AnySink>(self, sink: S) -> Result<S::Ok, S::Error> {
        self.visit_scalar(sink)
    }
}

impl Scalar for &Vec<u8> {
    fn visit_scalar<S: TakesScalar>(self, sink: S) -> Result<S::Ok, S::Error> {
        sink.scalar(None, Physical::Bytes(self))
    }
}

impl<const N: usize> Encrypt for &[u8; N] {
    const DEPTH: Option<usize> = depth::SCALAR;
    fn visit<S: AnySink>(self, sink: S) -> Result<S::Ok, S::Error> {
        self.visit_scalar(sink)
    }
}

impl<const N: usize> Scalar for &[u8; N] {
    fn visit_scalar<S: TakesScalar>(self, sink: S) -> Result<S::Ok, S::Error> {
        sink.scalar(None, Physical::Bytes(self))
    }
}

/// A byte string borrowed from anywhere, for callers holding a slice whose
/// element type would otherwise read as a sequence.
/// `Debug` is redacted, as for every plaintext scalar.
#[derive(Clone, Copy, OpaqueDebug)]
pub struct Bytes<'a>(pub &'a [u8]);

impl Encrypt for Bytes<'_> {
    const DEPTH: Option<usize> = depth::SCALAR;
    fn visit<S: AnySink>(self, sink: S) -> Result<S::Ok, S::Error> {
        self.visit_scalar(sink)
    }
}

impl EncryptNull for Bytes<'_> {
    const SEALED_NULL: Option<SealedNull> = ValueKind::Bytes.sealed_null();
}

impl Scalar for Bytes<'_> {
    fn visit_scalar<S: TakesScalar>(self, sink: S) -> Result<S::Ok, S::Error> {
        sink.scalar(None, Physical::Bytes(self.0))
    }
}

impl Encrypt for &Bytes<'_> {
    const DEPTH: Option<usize> = depth::SCALAR;
    fn visit<S: AnySink>(self, sink: S) -> Result<S::Ok, S::Error> {
        self.visit_scalar(sink)
    }
}

impl Scalar for &Bytes<'_> {
    fn visit_scalar<S: TakesScalar>(self, sink: S) -> Result<S::Ok, S::Error> {
        (*self).visit_scalar(sink)
    }
}

/// Any scalar, as given: a logical type and a physical value.
///
/// `Debug` is redacted, as for every plaintext scalar.
#[derive(Clone, Copy, OpaqueDebug)]
pub struct Raw<'a>(pub Option<Logical>, pub Physical<'a>);

impl Encrypt for Raw<'_> {
    const DEPTH: Option<usize> = depth::SCALAR;
    fn visit<S: AnySink>(self, sink: S) -> Result<S::Ok, S::Error> {
        self.visit_scalar(sink)
    }
}

impl EncryptNull for Raw<'_> {}

impl Scalar for Raw<'_> {
    fn visit_scalar<S: TakesScalar>(self, sink: S) -> Result<S::Ok, S::Error> {
        sink.scalar(self.0, self.1)
    }
}

impl Encrypt for &Raw<'_> {
    const DEPTH: Option<usize> = depth::SCALAR;
    fn visit<S: AnySink>(self, sink: S) -> Result<S::Ok, S::Error> {
        self.visit_scalar(sink)
    }
}

impl Scalar for &Raw<'_> {
    fn visit_scalar<S: TakesScalar>(self, sink: S) -> Result<S::Ok, S::Error> {
        (*self).visit_scalar(sink)
    }
}

/// Check that the `DEPTH` of each [`Scalar`] type agrees, so the trait can
/// never sit on a type that says it is a container. The check is a named
/// `const`, so `cargo check` reports a disagreement where the impl is.
macro_rules! scalar {
    ($($ty:ty),* $(,)?) => {
        $(
            const _: () = assert!(
                depth::is_scalar(<$ty as Encrypt>::DEPTH),
                "a `Scalar` type's walk must be exactly one leaf",
            );
        )*
    };
}

// Every leaf source above, owned and borrowed. `u8` is not a source, so
// it is not here either; see the module docs.
scalar! {
    bool, &bool, f32, &f32, f64, &f64,
    i8, &i8, i16, &i16, i32, &i32, i64, &i64, i128, &i128,
    u16, &u16, u32, &u32, u64, &u64, u128, &u128,
    &str, String, &String,
    &[u8], Vec<u8>, &Vec<u8>,
    Bytes<'_>, &Bytes<'_>, Raw<'_>, &Raw<'_>,
}

// A byte array of any length is one byte leaf. Its `DEPTH` is
// `depth::SCALAR` for every `N`; the agreement check for a generic impl
// is in the tests, at a concrete length.

/// A borrow of a borrowed source is the same source. This is what a
/// derived struct with a borrowed field (`&'a str`, `&'a [u8]`,
/// `Option<&'a str>`) needs when it is walked by reference, as it is from
/// inside a `Protected`: each field is then visited as `&&'a str`.
impl<T: ?Sized + EncryptRef> Encrypt for &&T {
    const DEPTH: Option<usize> = T::REF_DEPTH;
    fn visit<S: AnySink>(self, sink: S) -> Result<S::Ok, S::Error> {
        (**self).visit_ref(sink)
    }
}

/// A borrow of a borrow wraps the borrow. So `&&T` has the shape of `&T`:
/// the blanket impls over [`Transparent`] make `&&T` a [`Scalar`] when `&T`
/// is one.
// Not `impl Scalar for &&T`. That impl and the blanket impl of `Scalar`
// over `Transparent` do not compile together (E0119). A crate downstream
// may implement `Transparent` for `&&Local`, because `&` is a fundamental
// type. Both impls would then apply to `&&Local`.
impl<'b, T: ?Sized + EncryptRef> Transparent for &&'b T {
    type Inner = &'b T;
    fn __with_inner<R>(self, walk: impl FnOnce(&'b T) -> R) -> R {
        walk(self)
    }
}

/// `None` is a null. There is no separate "absent" in the data model: a
/// Rust `None` and a host null mean the same thing.
///
/// A `Some` walks exactly as its value would: `Some(42i32)` is the same as
/// `42i32`, `Some(vec![1u8, 2])` is one bytes leaf, and
/// `Some(vec![1i32, 2])` is a sequence of two int leaves.
///
/// A `None` is always one null, whatever `T` is.
/// [`SEALED_NULL`](EncryptNull::SEALED_NULL) of `T` says which:
///
/// - For an int, a float, a date, a timestamp, a decimal, or a UUID, it is a
///   typed null. The encrypting sink pads it to the length of a `Some`. So
///   the length does not show which values are absent.
/// - For a bool, it is the plain null, the same leaf as a host null. The
///   plain null is as short as a bool's leaf.
/// - For text, bytes and a container, it is an omitted null
///   ([`TakesNull::omitted_null`]). A sealed null of these types would be
///   shorter than a value. So a sink that decides what is stored, such as
///   a declaration of `stack-encrypt`, stores nothing for it. The
///   encrypting sink of this crate seals it as the plain null, the form
///   that it has always had.
///
/// An `Option<Option<T>>` has `T`'s null too, so its two `None`s seal
/// alike, as they always have.
///
/// An `Option<T>` is not a [`Scalar`], even when `T` is: its walk is one
/// leaf, but a caller that bounds on `Scalar` asks for a value that is
/// present. That caller decides for itself how to seal an absent value.
///
/// # Examples
///
/// Each leaf below is reported as its tag and its length in bytes, through
/// an [`Equatable`](vitaminc_protected::Equatable) that can be compared but
/// not read, so no example ever looks at a plaintext.
///
/// ```
/// use std::convert::Infallible;
/// use recipher_aead::{plan, tags, CipherText, Encrypt, EncryptError};
/// use vitaminc_protected::{Controlled, Equatable, Protected};
///
/// /// A leaf's tag and its length in bytes.
/// type Shape = Equatable<Protected<[u8; 2]>>;
///
/// fn shape(tag: u8, len: u8) -> Shape {
///     Equatable::new([tag, len])
/// }
///
/// /// The shape of the one leaf `value` plans.
/// fn leaf<P: Encrypt>(value: P) -> Result<Shape, EncryptError<Infallible>> {
///     match plan::<_, Infallible>(value)? {
///         CipherText::Single(leaf) => Ok(leaf
///             .map(|bytes| [bytes[0], u8::try_from(bytes.len()).expect("short")])
///             .into()),
///         _ => panic!("not one leaf"),
///     }
/// }
///
/// // `Option<i32>`: an `i32` is an int leaf, the tag and four bytes. A
/// // `Some` is the same leaf, and a `None` is a typed null padded to the
/// // same five bytes.
/// assert!(leaf(42i32)? == shape(tags::INT32, 5));
/// assert!(leaf(Some(42i32))? == shape(tags::INT32, 5));
/// assert!(leaf(None::<i32>)? == shape(tags::TYPED_NULL, 5));
///
/// // `Option<String>` and `Option<Vec<u8>>`: a `String` or a `Vec<u8>` is
/// // a text or bytes leaf, the tag and the bytes, and so is a `Some`. A
/// // `None` is an omitted null. This sink plans it as the one-byte plain
/// // null; there is no width to hide.
/// assert!(leaf(String::from("hi"))? == shape(tags::STRING, 3));
/// assert!(leaf(Some(String::from("hi")))? == shape(tags::STRING, 3));
/// assert!(leaf(vec![1u8, 2])? == shape(tags::BYTES, 3));
/// assert!(leaf(Some(vec![1u8, 2]))? == shape(tags::BYTES, 3));
/// assert!(leaf(None::<String>)? == shape(tags::NULL, 1));
/// assert!(leaf(None::<Vec<u8>>)? == shape(tags::NULL, 1));
///
/// // `Option<Vec<i32>>`: a `Some` is a sequence with one int leaf per
/// // element, two here, and a `None` is still the one plain null leaf.
/// let some = plan::<_, Infallible>(Some(vec![1i32, 2]))?;
/// let CipherText::Sequence(elements) = some else { panic!("not a sequence") };
/// assert_eq!(elements.len(), 2);
/// assert!(elements.iter().all(|element| matches!(element, CipherText::Single(_))));
/// assert!(leaf(None::<Vec<i32>>)? == shape(tags::NULL, 1));
///
/// // `Option<Option<i32>>`: both `None`s are the `i32` typed null.
/// assert!(leaf(None::<Option<i32>>)? == shape(tags::TYPED_NULL, 5));
/// assert!(leaf(Some(None::<i32>))? == shape(tags::TYPED_NULL, 5));
/// # Ok::<(), EncryptError<Infallible>>(())
/// ```
impl<T: Encrypt> Encrypt for Option<T> {
    const DEPTH: Option<usize> = T::DEPTH;
    fn visit<S: AnySink>(self, sink: S) -> Result<S::Ok, S::Error> {
        match self {
            Some(v) => v.visit(sink),
            None => null::<T, S>(sink),
        }
    }
}

/// An `Option<T>` has the null of `T`, so its two `None`s seal alike.
impl<T: EncryptNull> EncryptNull for Option<T> {
    const SEALED_NULL: Option<SealedNull> = T::SEALED_NULL;
}

impl<T: EncryptRef> Encrypt for &Option<T> {
    const DEPTH: Option<usize> = T::REF_DEPTH;
    fn visit<S: AnySink>(self, sink: S) -> Result<S::Ok, S::Error> {
        match self {
            Some(v) => v.visit_ref(sink),
            None => null_of(T::SEALED_NULL, sink),
        }
    }
}

/// The null an absent `T` walks as: the null that `T::SEALED_NULL` says.
fn null<T: Encrypt, S: TakesNull>(sink: S) -> Result<S::Ok, S::Error> {
    null_of(T::SEALED_NULL, sink)
}

/// The null that `sealed` names: a typed null or the plain null. `None`
/// says that no null of the type can be sealed. The null is then omitted.
fn null_of<S: TakesNull>(sealed: Option<SealedNull>, sink: S) -> Result<S::Ok, S::Error> {
    match sealed {
        Some(SealedNull::Typed(ty)) => sink.typed_null(ty),
        Some(SealedNull::Plain) => sink.null(),
        None => sink.omitted_null(),
    }
}

// Each impl of `Sealed` below has the type and the bounds of the impl of
// `ScalarOrNull` after it. Another crate cannot name `Sealed`, so another
// crate cannot implement `ScalarOrNull`. See `plaintext::sealed`.
impl<T: Scalar> Sealed for T {}

/// A scalar that is present is a scalar or a null.
impl<T: Scalar> ScalarOrNull for T {
    type Nullable<U> = U;
    fn visit_scalar_or_null<S: TakesScalar + TakesNull>(self, sink: S) -> Result<S::Ok, S::Error> {
        self.visit_scalar(sink)
    }
}

impl<T: Scalar> Sealed for Option<T> {}

/// An `Option` of a scalar is a scalar or a null. Its `None` is the null
/// that an `Option<T>` always walks as: typed if `T` is fixed width.
impl<T: Scalar> ScalarOrNull for Option<T> {
    type Nullable<U> = Option<U>;
    fn visit_scalar_or_null<S: TakesScalar + TakesNull>(self, sink: S) -> Result<S::Ok, S::Error> {
        match self {
            Some(value) => value.visit_scalar(sink),
            None => null::<T, S>(sink),
        }
    }
}

impl<'a, T> Sealed for &'a Option<T>
where
    T: EncryptRef,
    &'a T: Scalar,
{
}

/// An `Option` of a scalar by reference is a scalar or a null too, as it
/// is an [`Encrypt`]. Its `None` is the same null.
impl<'a, T> ScalarOrNull for &'a Option<T>
where
    T: EncryptRef,
    &'a T: Scalar,
{
    type Nullable<U> = Option<U>;
    fn visit_scalar_or_null<S: TakesScalar + TakesNull>(self, sink: S) -> Result<S::Ok, S::Error> {
        match self {
            Some(value) => value.visit_scalar(sink),
            None => null_of(T::SEALED_NULL, sink),
        }
    }
}

/// A protected value walks as a borrow of what it wraps, so nothing leaves
/// the wrapper during the walk, and everything in it, visited or not, is
/// zeroized when the wrapper drops at the end of it.
impl<T: Zeroize + EncryptRef> Encrypt for Protected<T> {
    const DEPTH: Option<usize> = T::REF_DEPTH;
    fn visit<S: AnySink>(self, sink: S) -> Result<S::Ok, S::Error> {
        self.risky_ref().visit_ref(sink)
        // `self` drops here and zeroizes the whole value.
    }
}

/// A protected value has the null of what it wraps.
impl<T: Zeroize + EncryptNull> EncryptNull for Protected<T> {
    const SEALED_NULL: Option<SealedNull> = T::SEALED_NULL;
}

/// A protected scalar is the scalar it wraps, walked as a borrow.
impl<T: Zeroize + EncryptRef> Scalar for Protected<T>
where
    for<'a> &'a T: Scalar,
{
    fn visit_scalar<S: TakesScalar>(self, sink: S) -> Result<S::Ok, S::Error> {
        self.risky_ref().visit_scalar(sink)
        // `self` drops here and zeroizes the whole value.
    }
}

/// A borrowed protected value is the same borrow; the caller's wrapper
/// does the wiping.
impl<T: Zeroize + EncryptRef> Encrypt for &Protected<T> {
    const DEPTH: Option<usize> = T::REF_DEPTH;
    fn visit<S: AnySink>(self, sink: S) -> Result<S::Ok, S::Error> {
        self.risky_ref().visit_ref(sink)
    }
}

impl<'a, T: Zeroize + EncryptRef> Scalar for &'a Protected<T>
where
    &'a T: Scalar,
{
    fn visit_scalar<S: TakesScalar>(self, sink: S) -> Result<S::Ok, S::Error> {
        self.risky_ref().visit_scalar(sink)
    }
}

/// A protected borrow ([`AsProtectedRef`](vitaminc_protected::AsProtectedRef))
/// walks as the borrow it wraps, exactly as `&Protected<T>` does: the
/// same depth, fixed type and visit, so a fixed-width `None` behind it is
/// still a typed null. Nothing is cloned or copied out, and the walk wipes
/// nothing, whether it finishes or not. Wiping is up to whatever owns the
/// borrowed value: a `Protected`, `Equatable`, `Exportable` or `Locked`
/// owner wipes it when it drops, and so does a `Buffer`.
///
/// Which owners lend one is up to `vitaminc-protected`. A `Usage` does not,
/// so a scoped value is never encrypted without a `risky_ref` call. A
/// `Locked` does: sealing then copies its plaintext into the leaf's
/// `Protected<Vec<u8>>`, which is wiped but is not locked memory, as any
/// consumer of the borrow does with the value it reads.
///
/// `T` may be unsized. `ProtectedRef<'_, str>` is a text leaf and
/// `ProtectedRef<'_, [u8]>` a byte leaf. A `Protected<String>` lends a
/// `ProtectedRef<String>`, which seals as text, as does the
/// `ProtectedRef<str>` that [`as_deref`](ProtectedRef::as_deref) narrows
/// it to. To seal its bytes instead, narrow it with
/// [`as_ref_of`](ProtectedRef::as_ref_of) to `[u8]`; a string sealed as
/// bytes reads back only as bytes, never as a `String`. A bare `str` lends
/// nothing, because nothing wipes it.
impl<T: ?Sized + EncryptRef> Encrypt for ProtectedRef<'_, T> {
    const DEPTH: Option<usize> = T::REF_DEPTH;
    fn visit<S: AnySink>(self, sink: S) -> Result<S::Ok, S::Error> {
        self.risky_ref().visit_ref(sink)
    }
}

/// A protected borrow has the null of what it borrows.
impl<T: ?Sized + EncryptNull> EncryptNull for ProtectedRef<'_, T> {
    const SEALED_NULL: Option<SealedNull> = T::SEALED_NULL;
}

/// A protected borrow of a scalar is that scalar.
impl<'a, T: ?Sized + EncryptRef> Scalar for ProtectedRef<'a, T>
where
    &'a T: Scalar,
{
    fn visit_scalar<S: TakesScalar>(self, sink: S) -> Result<S::Ok, S::Error> {
        self.risky_ref().visit_scalar(sink)
    }
}

/// A borrowed protected borrow is the same borrow. A derived struct with a
/// `ProtectedRef` field, or an `&Option<ProtectedRef<_>>`, walks it this way.
impl<T: ?Sized + EncryptRef> Encrypt for &ProtectedRef<'_, T> {
    const DEPTH: Option<usize> = T::REF_DEPTH;
    fn visit<S: AnySink>(self, sink: S) -> Result<S::Ok, S::Error> {
        // `ProtectedRef` is not `Copy`, so walk the borrow it wraps, which
        // is what the owned impl does.
        self.risky_ref().visit_ref(sink)
    }
}

impl<'a, T: ?Sized + EncryptRef> Scalar for &ProtectedRef<'a, T>
where
    &'a T: Scalar,
{
    fn visit_scalar<S: TakesScalar>(self, sink: S) -> Result<S::Ok, S::Error> {
        self.risky_ref().visit_scalar(sink)
    }
}

// A wrapper that only protects a value has the shape of the value inside
// it. The impls below give each protected form the shape traits of what it
// wraps, by value and by reference. `Scalar` is above, with each `Encrypt`.
//
// A protected scalar is already a `ScalarOrNull`, through the impl for
// every `Scalar`. So the protected forms need an impl of `ScalarOrNull` for
// an `Option` only. A general impl for `Protected<T>` would conflict with
// the impl for every `Scalar`.

impl<T> Sealed for Protected<Option<T>>
where
    T: Zeroize + EncryptRef,
    for<'a> &'a T: Scalar,
{
}

/// A protected `Option` of a scalar is a scalar or a null, as the `Option`
/// is. The walk reads the `Option` by reference, and the wrapper wipes the
/// value when it drops.
impl<T> ScalarOrNull for Protected<Option<T>>
where
    T: Zeroize + EncryptRef,
    for<'a> &'a T: Scalar,
{
    type Nullable<U> = Option<U>;
    fn visit_scalar_or_null<S: TakesScalar + TakesNull>(self, sink: S) -> Result<S::Ok, S::Error> {
        self.risky_ref().visit_scalar_or_null(sink)
        // `self` drops here and zeroizes the whole value.
    }
}

impl<'a, T> Sealed for &'a Protected<Option<T>>
where
    T: Zeroize + EncryptRef,
    &'a T: Scalar,
{
}

impl<'a, T> ScalarOrNull for &'a Protected<Option<T>>
where
    T: Zeroize + EncryptRef,
    &'a T: Scalar,
{
    type Nullable<U> = Option<U>;
    fn visit_scalar_or_null<S: TakesScalar + TakesNull>(self, sink: S) -> Result<S::Ok, S::Error> {
        self.risky_ref().visit_scalar_or_null(sink)
    }
}

impl<'a, T> Sealed for ProtectedRef<'a, Option<T>>
where
    T: EncryptRef,
    &'a T: Scalar,
{
}

impl<'a, T> ScalarOrNull for ProtectedRef<'a, Option<T>>
where
    T: EncryptRef,
    &'a T: Scalar,
{
    type Nullable<U> = Option<U>;
    fn visit_scalar_or_null<S: TakesScalar + TakesNull>(self, sink: S) -> Result<S::Ok, S::Error> {
        self.risky_ref().visit_scalar_or_null(sink)
    }
}

impl<'a, T> Sealed for &ProtectedRef<'a, Option<T>>
where
    T: EncryptRef,
    &'a T: Scalar,
{
}

impl<'a, T> ScalarOrNull for &ProtectedRef<'a, Option<T>>
where
    T: EncryptRef,
    &'a T: Scalar,
{
    type Nullable<U> = Option<U>;
    fn visit_scalar_or_null<S: TakesScalar + TakesNull>(self, sink: S) -> Result<S::Ok, S::Error> {
        self.risky_ref().visit_scalar_or_null(sink)
    }
}

/// A protected map, such as a protected struct with named fields, is a
/// map. The walk reads the map by reference, and the wrapper wipes the
/// value when it drops.
impl<T> EncryptMap for Protected<T>
where
    T: Zeroize + EncryptRef,
    for<'a> &'a T: EncryptMap,
{
    fn visit_map<S: TakesMap>(self, sink: S) -> Result<S::Ok, S::Error> {
        self.risky_ref().visit_map(sink)
        // `self` drops here and zeroizes the whole value.
    }
}

impl<'a, T> EncryptMap for &'a Protected<T>
where
    T: Zeroize + EncryptRef,
    &'a T: EncryptMap,
{
    fn visit_map<S: TakesMap>(self, sink: S) -> Result<S::Ok, S::Error> {
        self.risky_ref().visit_map(sink)
    }
}

impl<'a, T> EncryptMap for ProtectedRef<'a, T>
where
    T: ?Sized + EncryptRef,
    &'a T: EncryptMap,
{
    fn visit_map<S: TakesMap>(self, sink: S) -> Result<S::Ok, S::Error> {
        self.risky_ref().visit_map(sink)
    }
}

impl<'a, T> EncryptMap for &ProtectedRef<'a, T>
where
    T: ?Sized + EncryptRef,
    &'a T: EncryptMap,
{
    fn visit_map<S: TakesMap>(self, sink: S) -> Result<S::Ok, S::Error> {
        self.risky_ref().visit_map(sink)
    }
}

/// A sequence inside a `Protected` is still a sequence. Encryption reads
/// the sequence by reference. The `Protected` wipes the value when the
/// `Protected` is dropped.
impl<T> EncryptSeq for Protected<T>
where
    T: Zeroize + EncryptRef,
    for<'a> &'a T: EncryptSeq,
{
    fn visit_seq<S: TakesSeq>(self, sink: S) -> Result<S::Ok, S::Error> {
        self.risky_ref().visit_seq(sink)
        // Dropping `self` here wipes the whole value.
    }
}

impl<'a, T> EncryptSeq for &'a Protected<T>
where
    T: Zeroize + EncryptRef,
    &'a T: EncryptSeq,
{
    fn visit_seq<S: TakesSeq>(self, sink: S) -> Result<S::Ok, S::Error> {
        self.risky_ref().visit_seq(sink)
    }
}

impl<'a, T> EncryptSeq for ProtectedRef<'a, T>
where
    T: ?Sized + EncryptRef,
    &'a T: EncryptSeq,
{
    fn visit_seq<S: TakesSeq>(self, sink: S) -> Result<S::Ok, S::Error> {
        self.risky_ref().visit_seq(sink)
    }
}

impl<'a, T> EncryptSeq for &ProtectedRef<'a, T>
where
    T: ?Sized + EncryptRef,
    &'a T: EncryptSeq,
{
    fn visit_seq<S: TakesSeq>(self, sink: S) -> Result<S::Ok, S::Error> {
        self.risky_ref().visit_seq(sink)
    }
}

/// An owned sequence walks with [`visit_seq`], as every sequence does. The
/// walk takes the elements out one at a time. When the walk fails, the
/// elements that it did not reach go to a sink that discards them before
/// they drop. So every owned scalar among them is wiped, as a walk that
/// ends well wipes it. Inside a `Protected`, a sequence is walked as a
/// borrow instead. The `Protected` zeroizes the whole sequence.
impl<T: Encrypt> Encrypt for Vec<T> {
    const DEPTH: Option<usize> = depth::container(T::DEPTH);
    fn visit<S: AnySink>(self, sink: S) -> Result<S::Ok, S::Error> {
        self.visit_seq(sink)
    }
}

// Bounded on `T`, so that it does not overlap the impl for `Vec<u8>`.
impl<T: EncryptNull> EncryptNull for Vec<T> {}

impl<T: Encrypt> EncryptSeq for Vec<T> {
    fn visit_seq<S: TakesSeq>(self, sink: S) -> Result<S::Ok, S::Error> {
        let len = Some(self.len());
        visit_seq(sink, len, self)
    }
}

/// Walk `value` into a sink that keeps nothing, so every owned leaf in it
/// wraps itself and is wiped as it drops, the way a completed walk would
/// have wiped it. For a source that has to give up part way: a derived
/// struct walks the fields it has not reached through here when an entry
/// fails, as a bare `Vec<T>` does its leftover elements.
#[doc(hidden)]
pub fn discard_one<P: Encrypt>(value: P) {
    // `Discard` never fails, and a source error is no longer anyone's
    // concern once the walk has already failed.
    let _ = value.visit(Discard::<Discarded>::new());
}

/// A sink that takes every shape and keeps nothing. Walking a value into it
/// runs the value's own wiping without sending its contents anywhere.
///
/// `E` is the error type of the walk. A sink that ignores a subtree, such
/// as a passthrough beside a sink that keeps it, hands out a `Discard` with
/// its own error type.
pub struct Discard<E>(core::marker::PhantomData<fn() -> E>);

impl<E> Discard<E> {
    /// A sink that keeps nothing. `E` is the error type of the walk.
    pub fn new() -> Self {
        Self(core::marker::PhantomData)
    }
}

impl<E> Default for Discard<E> {
    fn default() -> Self {
        Self::new()
    }
}

/// The error of the walk in [`discard_one`]. A [`Discard`] never fails on
/// its own; this only carries a source's error.
struct Discarded;

impl crate::plaintext::Error for Discarded {
    fn source(_: crate::plaintext::SourceError) -> Self {
        Discarded
    }
}

impl<E: crate::plaintext::Error> Sink for Discard<E> {
    type Ok = ();
    type Error = E;
    type Checked = Self;

    fn checked(self) -> Self {
        self
    }
}

impl<E: crate::plaintext::Error> TakesScalar for Discard<E> {
    fn scalar(self, _: Option<Logical>, _: Physical<'_>) -> Result<(), E> {
        Ok(())
    }
}

impl<E: crate::plaintext::Error> TakesNull for Discard<E> {
    fn null(self) -> Result<(), E> {
        Ok(())
    }

    fn omitted_null(self) -> Result<(), E> {
        Ok(())
    }

    fn typed_null(self, _: FixedType) -> Result<(), E> {
        Ok(())
    }
}

impl<E: crate::plaintext::Error> TakesSeq for Discard<E> {
    type Seq = Self;

    fn seq(self, _: Option<usize>) -> Result<Self, E> {
        Ok(self)
    }
}

impl<E: crate::plaintext::Error> TakesMap for Discard<E> {
    type Map = Self;

    fn map(self, _: Option<usize>) -> Result<Self, E> {
        Ok(self)
    }
}

impl<E: crate::plaintext::Error> TakesPassthrough for Discard<E> {
    type Passthrough = Self;

    fn passthrough(self) -> Result<Self, E> {
        Ok(self)
    }
}

impl<E: crate::plaintext::Error> SeqSink for Discard<E> {
    type Ok = ();
    type Error = E;
    type Element<'s>
        = Self
    where
        Self: 's;

    fn element(&mut self) -> Result<Self, E> {
        Ok(Self::new())
    }

    fn end(self) -> Result<(), E> {
        Ok(())
    }
}

impl<E: crate::plaintext::Error> MapSink for Discard<E> {
    type Ok = ();
    type Error = E;
    type Entry<'s>
        = Self
    where
        Self: 's;

    fn entry(&mut self, _: &str) -> Result<Self, E> {
        Ok(Self::new())
    }

    fn end(self) -> Result<(), E> {
        Ok(())
    }
}

impl<T: EncryptRef> Encrypt for &Vec<T> {
    const DEPTH: Option<usize> = depth::container(T::REF_DEPTH);
    fn visit<S: AnySink>(self, sink: S) -> Result<S::Ok, S::Error> {
        self.visit_seq(sink)
    }
}

impl<T: EncryptRef> EncryptSeq for &Vec<T> {
    fn visit_seq<S: TakesSeq>(self, sink: S) -> Result<S::Ok, S::Error> {
        visit_seq(sink, Some(self.len()), self.iter().map(EncryptRef::lend))
    }
}

/// A slice of any other source is a sequence. Bounded on `T`, so that it
/// does not overlap the impl for `[u8]`.
impl<T: EncryptNull> EncryptNull for [T] {}

impl<T: EncryptRef> Encrypt for &[T] {
    const DEPTH: Option<usize> = depth::container(T::REF_DEPTH);
    fn visit<S: AnySink>(self, sink: S) -> Result<S::Ok, S::Error> {
        self.visit_seq(sink)
    }
}

impl<T: EncryptRef> EncryptSeq for &[T] {
    fn visit_seq<S: TakesSeq>(self, sink: S) -> Result<S::Ok, S::Error> {
        visit_seq(sink, Some(self.len()), self.iter().map(EncryptRef::lend))
    }
}

/// An iterator as a sequence, so that a caller can encrypt the items of an
/// iterator with no `Vec` in between.
///
/// `Seq` takes a value that has `into_iter`: an iterator, or a collection.
/// Each item is one element of the sequence, in the order of the iterator.
/// The sequence ends at the first `None` of the iterator, as `collect`
/// does. An item is any [`Encrypt`] source. The walk of a `Seq` gives each sink
/// the same elements as the walk of a `Vec` of the same items. So the
/// stored form is the same, and the sink of a `Vec` reads it back.
///
/// ```
/// use recipher_aead::{DecodeError, Decrypt, EncryptSeq, Seq};
///
/// let rows = [" ada ", " grace "];
///
/// // The trimmed rows, as a sequence, with no `collect` first.
/// let names = Seq(rows.iter().map(|row| row.trim()));
///
/// assert_eq!(names.visit_seq(Vec::<String>::sink())?, ["ada", "grace"]);
/// # Ok::<(), DecodeError>(())
/// ```
///
/// A value is not a sequence because it has `into_iter`. A `Vec<u8>` is a
/// byte string. An `Option` and a map have `into_iter` too. So the caller
/// names `Seq`, and a bare iterator is not a sequence:
///
/// ```compile_fail,E0277
/// use recipher_aead::EncryptSeq;
///
/// fn seals_a_sequence<V: EncryptSeq>(_: V) {}
/// seals_a_sequence(["ada", "grace"].into_iter());
/// ```
///
/// A `Seq` is a sequence and nothing else: not a [`Scalar`], a
/// [`ScalarOrNull`], or an [`EncryptMap`].
///
/// # The length
///
/// The walk opens the sequence with no length: `None`. The `size_hint` of
/// an iterator is only a hint. A hint can be wrong. A sink that is given a
/// wrong length can refuse the sequence, as the frame writer does.
///
/// With no length, a sink reserves no room ahead. The sink then refuses
/// nothing for the length.
///
/// # A walk that stops part way
///
/// A `Seq` walks with [`visit_seq`], as a `Vec` does, so the two fail in
/// the same way. When the walk fails, the walk still draws every item that
/// is left, up to the first `None` of the iterator. The walk gives each of
/// those items to a sink that discards it. So every owned scalar among them
/// is wiped, as the walk of an owned `Vec` wipes them. The walk therefore
/// draws every item up to the first `None` before it returns, whether the
/// walk ends or stops. An iterator that reads rows from a store reads all
/// of them.
///
/// The walk never draws an item after the first `None`. The contract of
/// [`Iterator::next`] lets an iterator give items again after a `None`.
/// Those items stay in the iterator. The walk does not wipe them.
///
/// `Debug` prints no item.
#[derive(OpaqueDebug)]
pub struct Seq<I>(pub I);

/// A `Seq` is a sequence, as a `Vec` is. The depth of a `Seq` is one more
/// than the depth of an item. A `Seq` has no null type.
impl<I> Encrypt for Seq<I>
where
    I: IntoIterator,
    I::Item: Encrypt,
{
    const DEPTH: Option<usize> = depth::container(<I::Item as Encrypt>::DEPTH);
    fn visit<S: AnySink>(self, sink: S) -> Result<S::Ok, S::Error> {
        self.visit_seq(sink)
    }
}

impl<I> EncryptNull for Seq<I> {}

impl<I> EncryptSeq for Seq<I>
where
    I: IntoIterator,
    I::Item: Encrypt,
{
    fn visit_seq<S: TakesSeq>(self, sink: S) -> Result<S::Ok, S::Error> {
        visit_seq(sink, None, self.0)
    }
}

/// One impl covers compile-time keys (`&'static str`) and runtime keys
/// (`String`), as 0.5's `Encrypt` impl did.
impl<K: AsRef<str>, V: Encrypt> Encrypt for HashMap<K, V> {
    const DEPTH: Option<usize> = depth::container(V::DEPTH);
    fn visit<S: AnySink>(self, sink: S) -> Result<S::Ok, S::Error> {
        self.visit_map(sink)
    }
}

impl<K, V> EncryptNull for HashMap<K, V> {}

impl<K: AsRef<str>, V: Encrypt> EncryptMap for HashMap<K, V> {
    fn visit_map<S: TakesMap>(self, sink: S) -> Result<S::Ok, S::Error> {
        let mut map = sink.map(Some(self.len()))?;
        for (key, value) in self {
            value.visit(map.entry(key.as_ref())?)?;
        }
        map.end()
    }
}

impl<K: AsRef<str>, V: Encrypt> Encrypt for BTreeMap<K, V> {
    const DEPTH: Option<usize> = depth::container(V::DEPTH);
    fn visit<S: AnySink>(self, sink: S) -> Result<S::Ok, S::Error> {
        self.visit_map(sink)
    }
}

impl<K, V> EncryptNull for BTreeMap<K, V> {}

impl<K: AsRef<str>, V: Encrypt> EncryptMap for BTreeMap<K, V> {
    fn visit_map<S: TakesMap>(self, sink: S) -> Result<S::Ok, S::Error> {
        let mut map = sink.map(Some(self.len()))?;
        for (key, value) in self {
            value.visit(map.entry(key.as_ref())?)?;
        }
        map.end()
    }
}

impl<K: AsRef<str>, V: EncryptRef> Encrypt for &HashMap<K, V> {
    const DEPTH: Option<usize> = depth::container(V::REF_DEPTH);
    fn visit<S: AnySink>(self, sink: S) -> Result<S::Ok, S::Error> {
        self.visit_map(sink)
    }
}

impl<K: AsRef<str>, V: EncryptRef> EncryptMap for &HashMap<K, V> {
    fn visit_map<S: TakesMap>(self, sink: S) -> Result<S::Ok, S::Error> {
        let mut map = sink.map(Some(self.len()))?;
        for (key, value) in self {
            value.visit_ref(map.entry(key.as_ref())?)?;
        }
        map.end()
    }
}

impl<K: AsRef<str>, V: EncryptRef> Encrypt for &BTreeMap<K, V> {
    const DEPTH: Option<usize> = depth::container(V::REF_DEPTH);
    fn visit<S: AnySink>(self, sink: S) -> Result<S::Ok, S::Error> {
        self.visit_map(sink)
    }
}

impl<K: AsRef<str>, V: EncryptRef> EncryptMap for &BTreeMap<K, V> {
    fn visit_map<S: TakesMap>(self, sink: S) -> Result<S::Ok, S::Error> {
        let mut map = sink.map(Some(self.len()))?;
        for (key, value) in self {
            value.visit_ref(map.entry(key.as_ref())?)?;
        }
        map.end()
    }
}

// The jiff and rust_decimal types are logical types over an int. Each
// source says which, and the int it stands for.

#[cfg(feature = "jiff")]
#[cfg_attr(docsrs, doc(cfg(feature = "jiff")))]
mod jiff_sources {
    use super::*;
    use crate::plaintext::kinds::{jiff as conv, Int, TimeUnit};
    use crate::plaintext::{Error, SourceError};
    use ::jiff::{civil::Date, Timestamp};

    impl Encrypt for Date {
        const DEPTH: Option<usize> = depth::SCALAR;
        fn visit<S: AnySink>(self, sink: S) -> Result<S::Ok, S::Error> {
            self.visit_scalar(sink)
        }
    }

    impl EncryptNull for Date {
        const SEALED_NULL: Option<SealedNull> = ValueKind::Date.sealed_null();
    }

    impl Scalar for Date {
        fn visit_scalar<S: TakesScalar>(self, sink: S) -> Result<S::Ok, S::Error> {
            sink.scalar(
                Some(Logical::Date),
                Physical::Int(Int::I32(conv::date_days(self))),
            )
        }
    }

    /// Stored as nanoseconds, the unit of the `TIMESTAMP` tag. An instant
    /// outside the wire's range, which jiff 1.0.0 can make (see
    /// [`timestamp_nanos`](conv::timestamp_nanos)), stops the walk; a
    /// [`Timestamp`](crate::Timestamp) field refuses it when the value is
    /// built instead.
    impl Encrypt for Timestamp {
        const DEPTH: Option<usize> = depth::SCALAR;
        fn visit<S: AnySink>(self, sink: S) -> Result<S::Ok, S::Error> {
            self.visit_scalar(sink)
        }
    }

    impl EncryptNull for Timestamp {
        const SEALED_NULL: Option<SealedNull> = ValueKind::Timestamp.sealed_null();
    }

    impl Scalar for Timestamp {
        fn visit_scalar<S: TakesScalar>(self, sink: S) -> Result<S::Ok, S::Error> {
            let nanos = conv::timestamp_nanos(self).ok_or_else(|| {
                S::Error::source(SourceError::msg("a timestamp outside jiff's range"))
            })?;
            sink.scalar(
                Some(Logical::Timestamp(TimeUnit::Nanos)),
                Physical::Int(Int::I128(nanos)),
            )
        }
    }

    impl Encrypt for &Date {
        const DEPTH: Option<usize> = depth::SCALAR;
        fn visit<S: AnySink>(self, sink: S) -> Result<S::Ok, S::Error> {
            self.visit_scalar(sink)
        }
    }

    impl Scalar for &Date {
        fn visit_scalar<S: TakesScalar>(self, sink: S) -> Result<S::Ok, S::Error> {
            (*self).visit_scalar(sink)
        }
    }

    impl Encrypt for &Timestamp {
        const DEPTH: Option<usize> = depth::SCALAR;
        fn visit<S: AnySink>(self, sink: S) -> Result<S::Ok, S::Error> {
            self.visit_scalar(sink)
        }
    }

    impl Scalar for &Timestamp {
        fn visit_scalar<S: TakesScalar>(self, sink: S) -> Result<S::Ok, S::Error> {
            (*self).visit_scalar(sink)
        }
    }

    scalar!(Date, &Date, Timestamp, &Timestamp);
}

#[cfg(feature = "rust_decimal")]
#[cfg_attr(docsrs, doc(cfg(feature = "rust_decimal")))]
impl Encrypt for rust_decimal::Decimal {
    const DEPTH: Option<usize> = depth::SCALAR;
    /// Every scale shares the one typed null: the scale is in the payload.
    fn visit<S: AnySink>(self, sink: S) -> Result<S::Ok, S::Error> {
        self.visit_scalar(sink)
    }
}

#[cfg(feature = "rust_decimal")]
#[cfg_attr(docsrs, doc(cfg(feature = "rust_decimal")))]
impl EncryptNull for rust_decimal::Decimal {
    const SEALED_NULL: Option<SealedNull> = ValueKind::Decimal.sealed_null();
}

#[cfg(feature = "rust_decimal")]
#[cfg_attr(docsrs, doc(cfg(feature = "rust_decimal")))]
impl Scalar for rust_decimal::Decimal {
    fn visit_scalar<S: TakesScalar>(self, sink: S) -> Result<S::Ok, S::Error> {
        let (scale, mantissa) = crate::plaintext::kinds::decimal::parts(self);
        sink.scalar(
            Some(Logical::Decimal { scale }),
            Physical::Int(crate::plaintext::kinds::Int::I128(mantissa)),
        )
    }
}

#[cfg(feature = "rust_decimal")]
#[cfg_attr(docsrs, doc(cfg(feature = "rust_decimal")))]
impl Encrypt for &rust_decimal::Decimal {
    const DEPTH: Option<usize> = depth::SCALAR;
    fn visit<S: AnySink>(self, sink: S) -> Result<S::Ok, S::Error> {
        self.visit_scalar(sink)
    }
}

#[cfg(feature = "rust_decimal")]
#[cfg_attr(docsrs, doc(cfg(feature = "rust_decimal")))]
impl Scalar for &rust_decimal::Decimal {
    fn visit_scalar<S: TakesScalar>(self, sink: S) -> Result<S::Ok, S::Error> {
        (*self).visit_scalar(sink)
    }
}

#[cfg(feature = "rust_decimal")]
const _: () = assert!(depth::is_scalar(<rust_decimal::Decimal as Encrypt>::DEPTH));

#[cfg(feature = "uuid")]
#[cfg_attr(docsrs, doc(cfg(feature = "uuid")))]
impl Encrypt for uuid::Uuid {
    const DEPTH: Option<usize> = depth::SCALAR;
    /// Sixteen bytes under the uuid type: the one bytes leaf whose width is
    /// fixed.
    fn visit<S: AnySink>(self, sink: S) -> Result<S::Ok, S::Error> {
        self.visit_scalar(sink)
    }
}

#[cfg(feature = "uuid")]
#[cfg_attr(docsrs, doc(cfg(feature = "uuid")))]
impl EncryptNull for uuid::Uuid {
    const SEALED_NULL: Option<SealedNull> = ValueKind::Uuid.sealed_null();
}

#[cfg(feature = "uuid")]
#[cfg_attr(docsrs, doc(cfg(feature = "uuid")))]
impl Scalar for uuid::Uuid {
    fn visit_scalar<S: TakesScalar>(self, sink: S) -> Result<S::Ok, S::Error> {
        sink.scalar(Some(Logical::Uuid), Physical::Bytes(self.as_bytes()))
    }
}

#[cfg(feature = "uuid")]
#[cfg_attr(docsrs, doc(cfg(feature = "uuid")))]
impl Encrypt for &uuid::Uuid {
    const DEPTH: Option<usize> = depth::SCALAR;
    fn visit<S: AnySink>(self, sink: S) -> Result<S::Ok, S::Error> {
        self.visit_scalar(sink)
    }
}

#[cfg(feature = "uuid")]
#[cfg_attr(docsrs, doc(cfg(feature = "uuid")))]
impl Scalar for &uuid::Uuid {
    fn visit_scalar<S: TakesScalar>(self, sink: S) -> Result<S::Ok, S::Error> {
        (*self).visit_scalar(sink)
    }
}

#[cfg(feature = "uuid")]
const _: () = assert!(depth::is_scalar(<uuid::Uuid as Encrypt>::DEPTH));

#[cfg(test)]
mod tests;
