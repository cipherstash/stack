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

use crate::plaintext::kinds::{FixedType, Float, Logical, Physical, Width};
use crate::plaintext::{depth, visit_seq, Encrypt, EncryptRef, MapSink, Scalar, SeqSink, Sink};

macro_rules! int {
    ($($ty:ty => $width:ident),* $(,)?) => {
        $(
            impl Encrypt for $ty {
                const DEPTH: Option<usize> = depth::SCALAR;
                const FIXED: Option<FixedType> = FixedType::plain(Width::$width);
                fn visit<S: Sink>(self, sink: S) -> Result<S::Ok, S::Error> {
                    sink.scalar(None, Physical::Int(self.into()))
                }
            }

            impl Encrypt for &$ty {
                const DEPTH: Option<usize> = depth::SCALAR;
                const FIXED: Option<FixedType> = <$ty as Encrypt>::FIXED;
                fn visit<S: Sink>(self, sink: S) -> Result<S::Ok, S::Error> {
                    (*self).visit(sink)
                }
            }
        )*
    };
}

int! {
    i8 => I8, i16 => I16, i32 => I32, i64 => I64, i128 => I128,
    u16 => U16, u32 => U32, u64 => U64, u128 => U128,
}

impl Encrypt for bool {
    const DEPTH: Option<usize> = depth::SCALAR;
    fn visit<S: Sink>(self, sink: S) -> Result<S::Ok, S::Error> {
        sink.scalar(None, Physical::Bool(self))
    }
}

impl Encrypt for f32 {
    const DEPTH: Option<usize> = depth::SCALAR;
    const FIXED: Option<FixedType> = FixedType::plain(Width::F32);
    fn visit<S: Sink>(self, sink: S) -> Result<S::Ok, S::Error> {
        sink.scalar(None, Physical::Float(Float::F32(self)))
    }
}

impl Encrypt for f64 {
    const DEPTH: Option<usize> = depth::SCALAR;
    const FIXED: Option<FixedType> = FixedType::plain(Width::F64);
    fn visit<S: Sink>(self, sink: S) -> Result<S::Ok, S::Error> {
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
                const FIXED: Option<FixedType> = <$ty as Encrypt>::FIXED;
                fn visit<S: Sink>(self, sink: S) -> Result<S::Ok, S::Error> {
                    (*self).visit(sink)
                }
            }
        )*
    };
}

by_ref!(bool, f32, f64);

impl Encrypt for &str {
    const DEPTH: Option<usize> = depth::SCALAR;
    fn visit<S: Sink>(self, sink: S) -> Result<S::Ok, S::Error> {
        sink.scalar(None, Physical::Text(self))
    }
}

/// An owned byte or text leaf wraps itself before the sink sees it, as 0.5's
/// `Encrypt` impl did, and walks as a borrow of the wrapped value.
/// So a bare leaf that a container moved out, or that a caller handed over
/// bare, still has its buffer wiped when the walk is done with it.
impl Encrypt for String {
    const DEPTH: Option<usize> = depth::SCALAR;
    fn visit<S: Sink>(self, sink: S) -> Result<S::Ok, S::Error> {
        Protected::new(self).visit(sink)
    }
}

impl Encrypt for &String {
    const DEPTH: Option<usize> = depth::SCALAR;
    fn visit<S: Sink>(self, sink: S) -> Result<S::Ok, S::Error> {
        sink.scalar(None, Physical::Text(self))
    }
}

impl Encrypt for &[u8] {
    const DEPTH: Option<usize> = depth::SCALAR;
    fn visit<S: Sink>(self, sink: S) -> Result<S::Ok, S::Error> {
        sink.scalar(None, Physical::Bytes(self))
    }
}

/// `Vec<u8>` is a byte leaf, not a sequence of `u8` elements: the same
/// shape `String` describes, and the shape `Vec<u8>` will read back.
impl Encrypt for Vec<u8> {
    const DEPTH: Option<usize> = depth::SCALAR;
    fn visit<S: Sink>(self, sink: S) -> Result<S::Ok, S::Error> {
        Protected::new(self).visit(sink)
    }
}

impl<const N: usize> Encrypt for [u8; N] {
    const DEPTH: Option<usize> = depth::SCALAR;
    fn visit<S: Sink>(self, sink: S) -> Result<S::Ok, S::Error> {
        Protected::new(self).visit(sink)
    }
}

/// Borrowed byte leaves: the caller owns the buffer and its wiping.
impl Encrypt for &Vec<u8> {
    const DEPTH: Option<usize> = depth::SCALAR;
    fn visit<S: Sink>(self, sink: S) -> Result<S::Ok, S::Error> {
        sink.scalar(None, Physical::Bytes(self))
    }
}

impl<const N: usize> Encrypt for &[u8; N] {
    const DEPTH: Option<usize> = depth::SCALAR;
    fn visit<S: Sink>(self, sink: S) -> Result<S::Ok, S::Error> {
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
    fn visit<S: Sink>(self, sink: S) -> Result<S::Ok, S::Error> {
        sink.scalar(None, Physical::Bytes(self.0))
    }
}

impl Encrypt for &Bytes<'_> {
    const DEPTH: Option<usize> = depth::SCALAR;
    fn visit<S: Sink>(self, sink: S) -> Result<S::Ok, S::Error> {
        (*self).visit(sink)
    }
}

/// Any scalar, as given: a logical type and a physical value.
///
/// `Debug` is redacted, as for every plaintext scalar.
#[derive(Clone, Copy, OpaqueDebug)]
pub struct Raw<'a>(pub Option<Logical>, pub Physical<'a>);

impl Encrypt for Raw<'_> {
    const DEPTH: Option<usize> = depth::SCALAR;
    fn visit<S: Sink>(self, sink: S) -> Result<S::Ok, S::Error> {
        sink.scalar(self.0, self.1)
    }
}

impl Encrypt for &Raw<'_> {
    const DEPTH: Option<usize> = depth::SCALAR;
    fn visit<S: Sink>(self, sink: S) -> Result<S::Ok, S::Error> {
        (*self).visit(sink)
    }
}

/// Mark each type as a [`Scalar`], and check that its `DEPTH` agrees, so
/// the marker can never sit on a container. The check is a named `const`,
/// so `cargo check` reports a disagreement where the impl is.
macro_rules! scalar {
    ($($ty:ty),* $(,)?) => {
        $(
            impl Scalar for $ty {}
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

/// A byte array of any length is one byte leaf. Its `DEPTH` is
/// [`depth::SCALAR`] for every `N`; the agreement check for a generic impl
/// is in the tests, at a concrete length.
impl<const N: usize> Scalar for [u8; N] {}
impl<const N: usize> Scalar for &[u8; N] {}

/// A borrow of a borrowed source is the same source. This is what a
/// derived struct with a borrowed field (`&'a str`, `&'a [u8]`,
/// `Option<&'a str>`) needs when it is walked by reference, as it is from
/// inside a `Protected`: each field is then visited as `&&'a str`.
impl<T: ?Sized + EncryptRef> Encrypt for &&T {
    const DEPTH: Option<usize> = T::REF_DEPTH;
    const FIXED: Option<FixedType> = T::REF_FIXED;
    fn visit<S: Sink>(self, sink: S) -> Result<S::Ok, S::Error> {
        (**self).visit_ref(sink)
    }
}

impl<'b, T: ?Sized + EncryptRef> Scalar for &&'b T where &'b T: Scalar {}

/// `None` is a null. There is no separate "absent" in the data model: a
/// Rust `None` and a host null mean the same thing.
///
/// A `Some` walks exactly as its value would: `Some(42i32)` is the same as
/// `42i32`, `Some(vec![1u8, 2])` is one bytes leaf, and
/// `Some(vec![1i32, 2])` is a sequence of two int leaves.
///
/// A `None` is always one leaf, whatever `T` is. When `T` has a
/// [`FIXED`](Encrypt::FIXED) type (an int, a float, a date, a timestamp,
/// a decimal, a uuid), that leaf is a typed null, which the encrypting
/// sink pads to the length of a `Some`, to prevent differentiating between
/// an absent value and a present value.
///
/// Otherwise (text, bytes, a bool, a container) it is the plain
/// null, the same leaf as a host null. An `Option<Option<T>>` has `T`'s
/// type too, so its two `None`s seal alike, as they always have.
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
///     match plan::<_, Infallible, _>(value, "aad")? {
///         CipherText::Single(leaf) => Ok(leaf
///             .plaintext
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
/// // `None` is the one-byte plain null; there is no width to hide.
/// assert!(leaf(String::from("hi"))? == shape(tags::STRING, 3));
/// assert!(leaf(Some(String::from("hi")))? == shape(tags::STRING, 3));
/// assert!(leaf(vec![1u8, 2])? == shape(tags::BYTES, 3));
/// assert!(leaf(Some(vec![1u8, 2]))? == shape(tags::BYTES, 3));
/// assert!(leaf(None::<String>)? == shape(tags::NULL, 1));
/// assert!(leaf(None::<Vec<u8>>)? == shape(tags::NULL, 1));
///
/// // `Option<Vec<i32>>`: a `Some` is a sequence with one int leaf per
/// // element, two here, and a `None` is still the one plain null leaf.
/// let some = plan::<_, Infallible, _>(Some(vec![1i32, 2]), "aad")?;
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
    const FIXED: Option<FixedType> = T::FIXED;
    fn visit<S: Sink>(self, sink: S) -> Result<S::Ok, S::Error> {
        match self {
            Some(v) => v.visit(sink),
            None => null::<T, S>(sink),
        }
    }
}

impl<T: EncryptRef> Encrypt for &Option<T> {
    const DEPTH: Option<usize> = T::REF_DEPTH;
    const FIXED: Option<FixedType> = T::REF_FIXED;
    fn visit<S: Sink>(self, sink: S) -> Result<S::Ok, S::Error> {
        match self {
            Some(v) => v.visit_ref(sink),
            None => null_of(T::REF_FIXED, sink),
        }
    }
}

/// The null an absent `T` walks as: typed if `T` is fixed width.
fn null<T: Encrypt, S: Sink>(sink: S) -> Result<S::Ok, S::Error> {
    null_of(T::FIXED, sink)
}

/// The null of a value whose fixed type is `fixed`.
fn null_of<S: Sink>(fixed: Option<FixedType>, sink: S) -> Result<S::Ok, S::Error> {
    match fixed {
        Some(ty) => sink.typed_null(ty),
        None => sink.scalar(None, Physical::Null),
    }
}

/// A protected value walks as a borrow of what it wraps, so nothing leaves
/// the wrapper during the walk, and everything in it, visited or not, is
/// zeroized when the wrapper drops at the end of it.
impl<T: Zeroize + EncryptRef> Encrypt for Protected<T> {
    const DEPTH: Option<usize> = T::REF_DEPTH;
    const FIXED: Option<FixedType> = T::REF_FIXED;
    fn visit<S: Sink>(self, sink: S) -> Result<S::Ok, S::Error> {
        self.risky_ref().visit_ref(sink)
        // `self` drops here and zeroizes the whole value.
    }
}

/// A protected scalar is the scalar it wraps, walked as a borrow.
impl<T: Zeroize + EncryptRef> Scalar for Protected<T> where for<'a> &'a T: Scalar {}

/// A borrowed protected value is the same borrow; the caller's wrapper
/// does the wiping.
impl<T: Zeroize + EncryptRef> Encrypt for &Protected<T> {
    const DEPTH: Option<usize> = T::REF_DEPTH;
    const FIXED: Option<FixedType> = T::REF_FIXED;
    fn visit<S: Sink>(self, sink: S) -> Result<S::Ok, S::Error> {
        self.risky_ref().visit_ref(sink)
    }
}

impl<'a, T: Zeroize + EncryptRef> Scalar for &'a Protected<T> where &'a T: Scalar {}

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
    const FIXED: Option<FixedType> = T::REF_FIXED;
    fn visit<S: Sink>(self, sink: S) -> Result<S::Ok, S::Error> {
        self.risky_ref().visit_ref(sink)
    }
}

/// A protected borrow of a scalar is that scalar.
impl<'a, T: ?Sized + EncryptRef> Scalar for ProtectedRef<'a, T> where &'a T: Scalar {}

/// A borrowed protected borrow is the same borrow. A derived struct with a
/// `ProtectedRef` field, or an `&Option<ProtectedRef<_>>`, walks it this way.
impl<T: ?Sized + EncryptRef> Encrypt for &ProtectedRef<'_, T> {
    const DEPTH: Option<usize> = T::REF_DEPTH;
    const FIXED: Option<FixedType> = T::REF_FIXED;
    fn visit<S: Sink>(self, sink: S) -> Result<S::Ok, S::Error> {
        // `ProtectedRef` is not `Copy`, so walk the borrow it wraps, which
        // is what the owned impl does.
        self.risky_ref().visit_ref(sink)
    }
}

impl<'a, T: ?Sized + EncryptRef> Scalar for &ProtectedRef<'a, T> where &'a T: Scalar {}

/// An owned sequence takes its elements out one at a time, so a walk that
/// stops part way never drops an unvisited element bare: the elements the
/// walk did not reach are walked into a sink that discards them before they
/// drop, which wipes every owned leaf among them the way a completed walk
/// would. (Inside a `Protected`, a sequence is walked as a borrow instead,
/// and is zeroized whole with its wrapper.)
impl<T: Encrypt> Encrypt for Vec<T> {
    const DEPTH: Option<usize> = depth::container(T::DEPTH);
    fn visit<S: Sink>(mut self, sink: S) -> Result<S::Ok, S::Error> {
        let result = visit_popping(sink, &mut self);
        discard(self);
        result
    }
}

/// Walk `items` in order, popping each element only once its sink exists,
/// so on an error every element not yet visited is still in `items`.
fn visit_popping<S: Sink, T: Encrypt>(sink: S, items: &mut Vec<T>) -> Result<S::Ok, S::Error> {
    items.reverse();
    let mut seq = sink.seq(Some(items.len()))?;
    for _ in 0..items.len() {
        let element = seq.element()?;
        if let Some(item) = items.pop() {
            item.visit(element)?;
        }
    }
    seq.end()
}

/// Visit each of `items` into [`Discard`], so the owned leaves among them
/// wrap themselves and are wiped as they drop.
fn discard<T: Encrypt>(items: Vec<T>) {
    for item in items {
        discard_one(item);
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
    let _ = value.visit(Discard);
}

/// A sink that keeps nothing. Walking a value into it runs the value's own
/// wiping without sending its contents anywhere.
struct Discard;

/// [`Discard`] never fails on its own; this only carries a source's error.
struct Discarded;

impl crate::plaintext::Error for Discarded {
    fn source(_: crate::plaintext::SourceError) -> Self {
        Discarded
    }
}

impl Sink for Discard {
    type Ok = ();
    type Error = Discarded;
    type Seq = Discard;
    type Map = Discard;

    fn scalar(self, _: Option<Logical>, _: Physical<'_>) -> Result<(), Discarded> {
        Ok(())
    }

    fn typed_null(self, _: FixedType) -> Result<(), Discarded> {
        Ok(())
    }

    fn seq(self, _: Option<usize>) -> Result<Discard, Discarded> {
        Ok(Discard)
    }

    fn map(self, _: Option<usize>) -> Result<Discard, Discarded> {
        Ok(Discard)
    }

    /// Passthrough is cleartext by contract, so it is not walked.
    fn passthrough<P: ?Sized + EncryptRef>(self, _: &P) -> Result<(), Discarded> {
        Ok(())
    }
}

impl SeqSink for Discard {
    type Ok = ();
    type Error = Discarded;
    type Element<'s> = Discard;

    fn element(&mut self) -> Result<Discard, Discarded> {
        Ok(Discard)
    }

    fn end(self) -> Result<(), Discarded> {
        Ok(())
    }
}

impl MapSink for Discard {
    type Ok = ();
    type Error = Discarded;
    type Entry<'s> = Discard;

    fn entry(&mut self, _: &str) -> Result<Discard, Discarded> {
        Ok(Discard)
    }

    fn end(self) -> Result<(), Discarded> {
        Ok(())
    }
}

impl<T: EncryptRef> Encrypt for &Vec<T> {
    const DEPTH: Option<usize> = depth::container(T::REF_DEPTH);
    fn visit<S: Sink>(self, sink: S) -> Result<S::Ok, S::Error> {
        visit_seq(sink, Some(self.len()), self.iter().map(EncryptRef::lend))
    }
}

impl<T: EncryptRef> Encrypt for &[T] {
    const DEPTH: Option<usize> = depth::container(T::REF_DEPTH);
    fn visit<S: Sink>(self, sink: S) -> Result<S::Ok, S::Error> {
        visit_seq(sink, Some(self.len()), self.iter().map(EncryptRef::lend))
    }
}

/// One impl covers compile-time keys (`&'static str`) and runtime keys
/// (`String`), as 0.5's `Encrypt` impl did.
impl<K: AsRef<str>, V: Encrypt> Encrypt for HashMap<K, V> {
    const DEPTH: Option<usize> = depth::container(V::DEPTH);
    fn visit<S: Sink>(self, sink: S) -> Result<S::Ok, S::Error> {
        let mut map = sink.map(Some(self.len()))?;
        for (key, value) in self {
            value.visit(map.entry(key.as_ref())?)?;
        }
        map.end()
    }
}

impl<K: AsRef<str>, V: Encrypt> Encrypt for BTreeMap<K, V> {
    const DEPTH: Option<usize> = depth::container(V::DEPTH);
    fn visit<S: Sink>(self, sink: S) -> Result<S::Ok, S::Error> {
        let mut map = sink.map(Some(self.len()))?;
        for (key, value) in self {
            value.visit(map.entry(key.as_ref())?)?;
        }
        map.end()
    }
}

impl<K: AsRef<str>, V: EncryptRef> Encrypt for &HashMap<K, V> {
    const DEPTH: Option<usize> = depth::container(V::REF_DEPTH);
    fn visit<S: Sink>(self, sink: S) -> Result<S::Ok, S::Error> {
        let mut map = sink.map(Some(self.len()))?;
        for (key, value) in self {
            value.visit_ref(map.entry(key.as_ref())?)?;
        }
        map.end()
    }
}

impl<K: AsRef<str>, V: EncryptRef> Encrypt for &BTreeMap<K, V> {
    const DEPTH: Option<usize> = depth::container(V::REF_DEPTH);
    fn visit<S: Sink>(self, sink: S) -> Result<S::Ok, S::Error> {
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
        const FIXED: Option<FixedType> = FixedType::new(Some(Logical::Date), Width::I32);
        fn visit<S: Sink>(self, sink: S) -> Result<S::Ok, S::Error> {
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
        const FIXED: Option<FixedType> =
            FixedType::new(Some(Logical::Timestamp(TimeUnit::Nanos)), Width::I128);
        fn visit<S: Sink>(self, sink: S) -> Result<S::Ok, S::Error> {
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
        const FIXED: Option<FixedType> = Date::FIXED;
        fn visit<S: Sink>(self, sink: S) -> Result<S::Ok, S::Error> {
            (*self).visit(sink)
        }
    }

    impl Encrypt for &Timestamp {
        const DEPTH: Option<usize> = depth::SCALAR;
        const FIXED: Option<FixedType> = <Timestamp as Encrypt>::FIXED;
        fn visit<S: Sink>(self, sink: S) -> Result<S::Ok, S::Error> {
            (*self).visit(sink)
        }
    }

    scalar!(Date, &Date, Timestamp, &Timestamp);
}

#[cfg(feature = "rust_decimal")]
#[cfg_attr(docsrs, doc(cfg(feature = "rust_decimal")))]
impl Encrypt for rust_decimal::Decimal {
    const DEPTH: Option<usize> = depth::SCALAR;
    /// Every scale shares the one typed null: the scale is in the payload.
    const FIXED: Option<FixedType> =
        FixedType::new(Some(Logical::Decimal { scale: 0 }), Width::I128);
    fn visit<S: Sink>(self, sink: S) -> Result<S::Ok, S::Error> {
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
    const FIXED: Option<FixedType> = <rust_decimal::Decimal as Encrypt>::FIXED;
    fn visit<S: Sink>(self, sink: S) -> Result<S::Ok, S::Error> {
        (*self).visit(sink)
    }
}

#[cfg(feature = "rust_decimal")]
#[cfg_attr(docsrs, doc(cfg(feature = "rust_decimal")))]
impl Scalar for rust_decimal::Decimal {}
#[cfg(feature = "rust_decimal")]
#[cfg_attr(docsrs, doc(cfg(feature = "rust_decimal")))]
impl Scalar for &rust_decimal::Decimal {}
#[cfg(feature = "rust_decimal")]
const _: () = assert!(depth::is_scalar(<rust_decimal::Decimal as Encrypt>::DEPTH));

#[cfg(feature = "uuid")]
#[cfg_attr(docsrs, doc(cfg(feature = "uuid")))]
impl Encrypt for uuid::Uuid {
    const DEPTH: Option<usize> = depth::SCALAR;
    /// Sixteen bytes under the uuid type: the one bytes leaf whose width is
    /// fixed.
    const FIXED: Option<FixedType> = FixedType::new(Some(Logical::Uuid), Width::Bytes16);
    fn visit<S: Sink>(self, sink: S) -> Result<S::Ok, S::Error> {
        sink.scalar(Some(Logical::Uuid), Physical::Bytes(self.as_bytes()))
    }
}

#[cfg(feature = "uuid")]
#[cfg_attr(docsrs, doc(cfg(feature = "uuid")))]
impl Encrypt for &uuid::Uuid {
    const DEPTH: Option<usize> = depth::SCALAR;
    const FIXED: Option<FixedType> = <uuid::Uuid as Encrypt>::FIXED;
    fn visit<S: Sink>(self, sink: S) -> Result<S::Ok, S::Error> {
        (*self).visit(sink)
    }
}

#[cfg(feature = "uuid")]
#[cfg_attr(docsrs, doc(cfg(feature = "uuid")))]
impl Scalar for uuid::Uuid {}
#[cfg(feature = "uuid")]
#[cfg_attr(docsrs, doc(cfg(feature = "uuid")))]
impl Scalar for &uuid::Uuid {}
#[cfg(feature = "uuid")]
const _: () = assert!(depth::is_scalar(<uuid::Uuid as Encrypt>::DEPTH));

#[cfg(test)]
mod tests;
