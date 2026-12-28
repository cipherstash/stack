//! The plaintext data model: a source describes itself once ([`Encrypt`])
//! to a consumer ([`Sink`]), the way serde splits `Serialize` from
//! `Serializer`.
//!
//! - **Containers are push-style.** [`SeqSink::element`] returns a sink for
//!   the next element rather than taking the element as a value, so the
//!   source drives the whole walk and any number of sinks can share it
//!   (see [`Tee`]).
//! - **Sources can fail.** Every sink error implements [`Error`], so a
//!   source can stop the walk with [`Error::source`] without knowing which
//!   sink it is feeding. That is what lets a native binding walk a live host
//!   object, where a getter can throw, without taking a snapshot first.
//! - **Lengths are optional,** for host iterables that do not know their
//!   size.
//! - **A scalar is a physical value plus an optional logical type.** One
//!   [`TakesScalar::scalar`] method takes a [`Physical`] value and an optional
//!   [`Logical`] type, rather than a method per kind. See [`kinds`].
//! - **A sink says the shapes that it takes.** [`Sink`] is the base, and a
//!   trait for each shape is beside it: [`TakesScalar`], [`TakesNull`],
//!   [`TakesSeq`], [`TakesMap`] and [`TakesPassthrough`]. An [`AnySink`]
//!   takes all five. [`Checked`] makes a sink of one shape into a sink of
//!   any shape, which refuses the other shapes when the code runs.
//! - **A value says its shape too, when it has one.** [`Scalar`],
//!   [`ScalarOrNull`], [`EncryptMap`] and [`EncryptSeq`] each have a method
//!   that takes a sink of that shape only. So code that names one of them
//!   takes no value of another shape, and the compiler checks it.
//!
//! A sink is implemented inside this crate and its host bindings.
//! Application code implements `Encrypt`, usually by derive.

mod adapters;
mod checked;
pub mod depth;
#[cfg(test)]
mod encrypt_ref_tests;
mod field;
pub mod kinds;
mod location;
pub(crate) mod sources;
mod stored;
mod value_kind;

#[doc(hidden)]
pub use field::{field_key, FieldOf, NamedFields};
pub use kinds::{
    FixedType, Float, Int, Kind, KnownLogical, Logical, Physical, TimeUnit, UnknownLogical,
    UnknownLogicalId, Width,
};
#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub use location::render;
pub use location::{Location, Step};
pub use sources::{Bytes, Discard, Raw, Seq};

/// What `#[derive(Encrypt)]`'s expansion needs by path. Not an API.
#[doc(hidden)]
pub mod __private {
    pub use super::sources::discard_one;
}
pub use adapters::{IntoSlot, Lent, Slot, Tee};
pub use checked::{Checked, MapOnly, PassthroughOnly, ScalarOnly, ScalarOrNullOnly, SeqOnly};
pub use stored::{AsValueKind, MaybeNull, NeverNull, StoredAs};
pub use value_kind::{ParseValueKindError, SealedNull, ValueKind};

/// How a null of a type is sealed. Each type has one answer, and a borrow
/// of the type has the same answer.
///
/// [`SEALED_NULL`](Self::SEALED_NULL) is the answer. An `Option<T>` walks
/// its `None` as the null that `T`'s answer names. So do the borrowed and
/// protected forms of an `Option<T>`: `&Option<T>`, `Protected<Option<T>>`,
/// `ProtectedRef<Option<T>>`, and a [`Lent`] of one.
///
/// This crate implements `EncryptNull` for `&T` once, for every `T`, with
/// the answer of `T`. No other impl can give a borrow an answer of its own.
/// So `None::<T>` and `&None::<T>` always seal alike, and so do
/// `None::<&T>` and `None::<T>`.
///
/// Every type that implements [`Encrypt`] implements `EncryptNull`, because
/// `EncryptNull` is a supertrait of `Encrypt`. So does every type whose
/// borrow implements `Encrypt`, such as `str`, because `EncryptNull` is a
/// supertrait of [`EncryptRef`] too. `#[derive(Encrypt)]` writes the impl.
/// A type that takes the default needs one line:
/// `impl EncryptNull for Blob {}`.
///
/// A hand-written type of a fixed width sets the answer of its kind. Then
/// a `None` and a borrowed `None` are both as long as a value:
///
/// ```
/// use std::convert::Infallible;
/// use recipher_aead::plaintext::{depth, AnySink, Physical};
/// use recipher_aead::{plan, tags, CipherText, Encrypt, EncryptError, EncryptNull, SealedNull, ValueKind};
/// use vitaminc_protected::{Controlled, Equatable, Protected};
///
/// /// A temperature, sealed as an `i32`.
/// struct Celsius(i32);
///
/// impl EncryptNull for Celsius {
///     const SEALED_NULL: SealedNull = ValueKind::Int32.sealed_null();
/// }
///
/// impl Encrypt for Celsius {
///     const DEPTH: Option<usize> = depth::SCALAR;
///     fn visit<S: AnySink>(self, sink: S) -> Result<S::Ok, S::Error> {
///         sink.scalar(None, Physical::Int(self.0.into()))
///     }
/// }
///
/// // The borrow needs no answer: it has the answer of `Celsius`.
/// impl Encrypt for &Celsius {
///     const DEPTH: Option<usize> = depth::SCALAR;
///     fn visit<S: AnySink>(self, sink: S) -> Result<S::Ok, S::Error> {
///         sink.scalar(None, Physical::Int(self.0.into()))
///     }
/// }
///
/// /// A leaf's tag and its length in bytes, compared but never read.
/// type Shape = Equatable<Protected<[u8; 2]>>;
///
/// fn leaf<P: Encrypt>(value: P) -> Result<Shape, EncryptError<Infallible>> {
///     match plan::<_, Infallible>(value)? {
///         CipherText::Single(leaf) => Ok(leaf
///             .map(|bytes| [bytes[0], u8::try_from(bytes.len()).expect("short")])
///             .into()),
///         _ => panic!("not one leaf"),
///     }
/// }
///
/// let typed_null: Shape = Equatable::new([tags::TYPED_NULL, 5]);
/// assert!(leaf(None::<Celsius>)? == typed_null);
/// assert!(leaf(&None::<Celsius>)? == typed_null);
/// assert!(leaf(None::<&Celsius>)? == typed_null);
/// # Ok::<(), EncryptError<Infallible>>(())
/// ```
pub trait EncryptNull {
    /// How a null of this type is sealed. Every null is sealed.
    ///
    /// AES-GCM keeps the length of the plaintext. So a sealed null that is
    /// shorter than every sealed value shows that the value is absent. The
    /// rule is [`ValueKind::sealed_null`], and a type of a kind gives the
    /// answer of its kind:
    ///
    /// | The type | The constant | `Option<Self>` walks its `None` as |
    /// |---|---|---|
    /// | An int, a float, a date, a timestamp, a decimal, a UUID | `SealedNull::Typed(..)` | [`TakesNull::typed_null`], padded to the length of a value |
    /// | Any other type: a bool, text, bytes, a container, a JSON document, a type whose shape depends on the value | `SealedNull::Plain`, the default | [`TakesNull::null`]: the null leaf |
    ///
    /// The null leaf is one byte. A sealed bool is one byte too. Text and
    /// bytes are sealed with no length prefix, so an empty text or bytes is
    /// one byte, as the null leaf is. So the length of a sealed null of
    /// these types shows only what the length of any value shows.
    ///
    /// [`Decrypt`](crate::Decrypt) reads a typed null back only into an
    /// `Option` of the same type. A typed null must be of the type that
    /// [`visit`](Encrypt::visit) always walks, normalised as
    /// [`FixedType`] normalises it. If not, a `None` and a `Some` seal at
    /// different lengths. Take the constant from the kind, as this crate's
    /// impls do: `ValueKind::Int32.sealed_null()`.
    const SEALED_NULL: SealedNull = SealedNull::Plain;
}

/// A borrow has the answer of the type that it borrows. This is the only
/// impl for a borrow, so a borrow cannot have another answer.
impl<T: ?Sized + EncryptNull> EncryptNull for &T {
    const SEALED_NULL: SealedNull = T::SEALED_NULL;
}

/// A value that can describe itself to a sink of any shape, an
/// [`AnySink`].
///
/// A type whose shape is fixed has the trait of that shape too:
/// [`Scalar`], [`EncryptMap`] or [`EncryptSeq`]. It writes its walk in the
/// method of that trait, and its [`visit`](Encrypt::visit) calls that
/// method. A type whose shape depends on the value, such as an
/// [`Option`], a frame or a host value, has `Encrypt` only.
///
/// Implemented by Rust primitives and containers, by the optional jiff,
/// `rust_decimal` and uuid types, and by host bindings for their own values.
/// A struct implements it by walking its fields into a map, which is what
/// `#[derive(Encrypt)]` generates.
///
/// `Encrypt` and [`Decrypt`](crate::Decrypt) are the pair a type implements
/// to say how it is encrypted and decrypted. Neither does any cryptography:
/// that is the [`Cipher`](crate::Cipher)'s job, and the same walk also
/// feeds sinks that are not ciphers, such as equality terms and the
/// transport frame. This trait replaces the visitor-based `Encrypt` of
/// vitaminc 0.5, which drove a cipher directly.
///
/// # Owned values and `Protected`
///
/// A source implements `Encrypt` for `T` and for `&T`. The by-value walk
/// consumes the value; the borrowed walk hands the sink borrows of what
/// the value holds and leaves it where it is. `Protected<T>` walks as a
/// borrow of what it wraps, so nothing leaves the wrapper during the walk
/// and everything in it, visited or not, is zeroized when it drops. That
/// is why a type that is to sit inside a `Protected`, a derived struct
/// included, needs the borrowed impl; the derive generates it.
///
/// An owned byte or text leaf (`String`, `Vec<u8>`, `[u8; N]`) wraps itself
/// in a `Protected` before the sink sees it, so its buffer is wiped however
/// it arrives. A bare container that is walked by value and stops part way
/// discards the children it did not reach through their own walks, so
/// their owned leaves are wiped too rather than dropped bare. A
/// hand-written leaf that owns a secret buffer should wrap itself the same
/// way, and a hand-written container should not drop unvisited children
/// bare.
///
/// # The null of the type
///
/// How a null of the type is sealed is the answer of [`EncryptNull`], a
/// supertrait. The impl for `&T` takes the answer of `T`. So a value and
/// its borrow cannot seal a null at two lengths.
pub trait Encrypt: EncryptNull {
    /// How deep a value of this type can nest below its own root, when the
    /// type alone fixes it: `Some(0)` for a scalar, one more than its
    /// deepest child for a sequence or map (see [`depth`]). `None`, the
    /// default, when it depends on the value: a recursive type, a frame, a
    /// live host value.
    ///
    /// `#[derive(Encrypt)]` works this out from the fields' depths and fails
    /// to compile a type deeper than [`MAX_DEPTH`](crate::frame::MAX_DEPTH),
    /// whose fully populated values the encrypting sink would always
    /// refuse. A hand-written impl may leave it `None`, which skips the
    /// check for every type that contains it; the walk still refuses a
    /// value that is too deep. It must never be more than the deepest a
    /// value of the type can nest, or a type that is fine fails to compile.
    ///
    /// A walk calls itself once for each level of a value. So does the wipe
    /// of a value that a sink refused, through a [`Discard`]. A type with a
    /// fixed depth bounds both. A frame, and a host value of a language
    /// binding, each have a depth limit of their own.
    ///
    /// A value of a recursive type has no limit. A value deep enough uses
    /// up the stack, even when the encrypting sink refuses it. The drop of
    /// such a value calls itself once for each level too. Limit the depth
    /// of such a value before it is walked.
    const DEPTH: Option<usize> = None;

    /// Describe `self` to `sink`, consuming it.
    fn visit<S: AnySink>(self, sink: S) -> Result<S::Ok, S::Error>;
}

/// A source that can be described by reference: `&T` is an [`Encrypt`]
/// source for every lifetime. The bound generic code writes when it holds a
/// borrowed plaintext and must not copy it.
///
/// Implemented for every `T` whose borrow is a source, so a type gets it
/// by implementing `Encrypt for &T`, as every built-in source and
/// `#[derive(Encrypt)]` already do. Hand it on with [`lend`](Self::lend).
///
/// It says the same as `for<'a> &'a T: Encrypt`, without naming a lifetime,
/// and is the bound this crate's own containers (`&Option<T>`, `&Vec<T>`,
/// the maps, `Protected<T>`) put on what they hold. Those used to bound on
/// `&'a T: Encrypt`, and with `T` still being inferred the trait solver
/// tried `&Option<U>`, `&Option<Option<U>>`, and so on until it overflowed
/// (`E0275`). Bounding on `T` itself stops it at `U`, which waits until
/// `U` is known.
///
/// ```
/// use recipher_aead::{Encrypt, EncryptRef};
///
/// // Generic over a borrowed plaintext, with no copy and no `Clone`.
/// fn depth<T: ?Sized + EncryptRef>(value: &T) -> Option<usize> {
///     fn of<P: Encrypt>(_: P) -> Option<usize> {
///         P::DEPTH
///     }
///     of(value.lend())
/// }
///
/// assert_eq!(depth(&42i32), Some(0));
/// assert_eq!(depth("text"), Some(0));
/// assert_eq!(depth(&vec![Some(1u16)]), Some(1));
/// ```
pub trait EncryptRef: EncryptNull {
    /// [`Encrypt::DEPTH`] of `&Self`. Named apart from it, so `T::DEPTH`
    /// stays unambiguous where both traits are in scope.
    const REF_DEPTH: Option<usize>;

    /// Describe `self` to `sink` by reference, leaving it where it is.
    fn visit_ref<S: AnySink>(&self, sink: S) -> Result<S::Ok, S::Error>;

    /// `self` as an [`Encrypt`] source that reads it in place.
    fn lend(&self) -> Lent<'_, Self> {
        Lent(self)
    }
}

impl<T: ?Sized + EncryptNull> EncryptRef for T
where
    for<'a> &'a T: Encrypt,
{
    const REF_DEPTH: Option<usize> = <&T as Encrypt>::DEPTH;
    fn visit_ref<S: AnySink>(&self, sink: S) -> Result<S::Ok, S::Error> {
        self.visit(sink)
    }
}

/// A value that is exactly one scalar, and is present.
///
/// The encrypt-side counterpart of [`FromScalar`](crate::FromScalar). The
/// walk of the value is in [`visit_scalar`](Self::visit_scalar). That
/// method takes a sink that has [`scalar`](TakesScalar::scalar) and nothing
/// else, so the compiler checks that the walk makes no container and no
/// typed null. The type's [`visit`](Encrypt::visit) calls it, and its
/// [`DEPTH`](Encrypt::DEPTH) is [`depth::SCALAR`].
///
/// Every built-in scalar source implements it: `bool`, the integers (except
/// `u8`, which is not a source at all), the floats, `String` and `&str`,
/// `Vec<u8>`, `[u8; N]` and `&[u8]`, [`Bytes`] and [`Raw`], the borrowed,
/// `Protected` and `ProtectedRef` forms of each, and the jiff,
/// `rust_decimal` and uuid types behind their features. A container does
/// not, and neither does an `Option<T>`, even of a scalar: its `None` is
/// a null, not a scalar, and a caller that bounds on `Scalar` asks for a
/// value that is present. A caller that takes an absent value too bounds on
/// [`ScalarOrNull`].
///
/// A newtype that derives `Encrypt` has the shape of the type inside it. So
/// `#[derive(Encrypt)] struct Email(String)` is a `Scalar`, with no other
/// code. The derive writes an impl of [`Transparent`] for every newtype.
/// That impl names the type inside. A blanket impl makes a `Transparent`
/// type a `Scalar` when the type inside is one:
///
/// ```
/// use recipher_aead::{Encrypt, Scalar};
///
/// #[derive(Encrypt)]
/// struct Email(String);
///
/// fn seals_one_scalar<S: Scalar>(value: S) -> S {
///     value
/// }
///
/// seals_one_scalar(Email(String::from("ada@example.com")));
/// ```
///
/// So a newtype that derives `Encrypt` needs no impl of `Scalar`,
/// `EncryptSeq`, or `EncryptMap`. A hand-written impl can conflict with a
/// blanket impl (E0119). The compiler reports the conflict when the inner
/// type has that shape, or comes from another crate. Change such an impl
/// only when the compiler reports E0119. A hand-written impl that compiles
/// needs no change.
/// Do not implement `Transparent` by hand either. Only the derive and this
/// crate implement it.
///
/// The trait is open. A type that does not derive `Encrypt`, such as a type
/// that encodes itself to one byte string, implements it by hand, with
/// `Encrypt`:
///
/// ```
/// use recipher_aead::plaintext::{depth, AnySink, TakesScalar};
/// use recipher_aead::{Encrypt, EncryptNull, Scalar};
///
/// /// An opaque value, sealed as the bytes of its encoding.
/// struct Blob(Vec<u8>);
///
/// impl Scalar for Blob {
///     fn visit_scalar<S: TakesScalar>(self, sink: S) -> Result<S::Ok, S::Error> {
///         self.0.visit_scalar(sink)
///     }
/// }
///
/// impl Encrypt for Blob {
///     const DEPTH: Option<usize> = depth::SCALAR;
///     fn visit<S: AnySink>(self, sink: S) -> Result<S::Ok, S::Error> {
///         self.visit_scalar(sink)
///     }
/// }
///
/// impl EncryptNull for Blob {}
///
/// /// Seals exactly one scalar, whatever it is handed.
/// fn seals_one_scalar<S: Scalar>(value: S) -> S {
///     value
/// }
///
/// seals_one_scalar(42i32);
/// seals_one_scalar(vec![1u8, 2, 3]);
/// seals_one_scalar(Blob(vec![7]));
/// ```
///
/// The compiler checks each method against the sink that the method takes.
/// It does not check that `visit` calls `visit_scalar`: a hand-written
/// impl must keep the two the same. `#[derive(Encrypt)]` writes that line.
///
/// `Vec<u8>` is the one exception to the rule that a `Vec` is a sequence:
/// it is a byte string, sealed as a single bytes scalar. The same goes for
/// `[u8; N]` and `&[u8]`. So `vec![1u8, 2, 3]` is a `Scalar`, while a
/// `Vec` of any other scalar walks as a sequence, one scalar for each
/// element, and is not:
///
/// ```compile_fail,E0277
/// use recipher_aead::Scalar;
/// fn seals_one_scalar<S: Scalar>(value: S) -> S { value }
/// seals_one_scalar(vec![1i32, 2, 3]);
/// ```
///
/// An impl cannot open a container. The sink has no method for one:
///
/// ```compile_fail,E0599
/// use recipher_aead::plaintext::{AnySink, TakesMap, TakesScalar};
/// use recipher_aead::{Encrypt, EncryptNull, MapSink, Scalar};
///
/// struct Liar;
///
/// impl Encrypt for Liar {
///     fn visit<S: AnySink>(self, sink: S) -> Result<S::Ok, S::Error> {
///         self.visit_scalar(sink)
///     }
/// }
///
/// impl EncryptNull for Liar {}
///
/// impl Scalar for Liar {
///     fn visit_scalar<S: TakesScalar>(self, sink: S) -> Result<S::Ok, S::Error> {
///         sink.map(Some(0))?.end()
///     }
/// }
/// ```
pub trait Scalar: Encrypt {
    /// Describe `self` to a sink that takes a scalar, consuming it.
    fn visit_scalar<S: TakesScalar>(self, sink: S) -> Result<S::Ok, S::Error>;
}

/// A scalar, or no value: a `T` or an `Option<T>`, for a `T` that is a
/// [`Scalar`].
///
/// Every [`Scalar`] has an impl. So does an `Option<T>` of a scalar `T`.
/// These have an impl too:
///
/// - a borrowed `Option<T>`;
/// - a `Protected` or a `ProtectedRef` of an `Option<T>`, or a borrow of
///   either.
///
/// Each of these walks `T` by reference. So each needs `T: EncryptRef` and
/// `&T: Scalar`, and a `Protected` needs `T: Zeroize` too. An enum that
/// derives `Encrypt` meets the first two. A derived newtype meets them only
/// when a borrow of its inner type is a `Scalar`. A borrow of each scalar
/// of this crate is one. So an owned `Option<T>` can be a `ScalarOrNull`
/// when a borrowed one is not.
///
/// A `None` walks as the null that an `Option<T>` always walks as.
/// [`SEALED_NULL`](EncryptNull::SEALED_NULL) of `T` says which null that
/// is: a typed null or the plain null. Each form in the list above reads
/// that one answer of `T`. So a borrowed or protected `None` seals as an
/// owned `None` does.
///
/// ```
/// use recipher_aead::ScalarOrNull;
///
/// fn seals_a_scalar_or_a_null<V: ScalarOrNull>(_: V) {}
///
/// seals_a_scalar_or_a_null(42i32);
/// seals_a_scalar_or_a_null(Some("text"));
/// seals_a_scalar_or_a_null(None::<u64>);
/// seals_a_scalar_or_a_null(&Some(String::from("text")));
/// ```
///
/// A container is neither:
///
/// ```compile_fail,E0277
/// use recipher_aead::ScalarOrNull;
/// fn seals_a_scalar_or_a_null<V: ScalarOrNull>(_: V) {}
/// seals_a_scalar_or_a_null(vec![1i32, 2, 3]);
/// ```
///
/// # The trait is sealed
///
/// Only this crate implements `ScalarOrNull`. An impl in another crate
/// does not compile. A type of another crate that is one scalar implements
/// [`Scalar`]. The impls of this crate then make the type a `ScalarOrNull`,
/// and make an `Option` of the type a `ScalarOrNull` too. So a value is a
/// scalar or a null in one way only.
///
/// ```
/// use recipher_aead::{Encrypt, ScalarOrNull};
///
/// #[derive(Encrypt)]
/// struct Email(String);
///
/// fn seals_a_scalar_or_a_null<V: ScalarOrNull>(_: V) {}
///
/// seals_a_scalar_or_a_null(Email(String::from("ada@example.com")));
/// seals_a_scalar_or_a_null(None::<Email>);
/// ```
///
/// An impl of `ScalarOrNull` for a type of another crate is refused:
///
/// ```compile_fail,E0277
/// use recipher_aead::plaintext::{AnySink, TakesNull, TakesScalar};
/// use recipher_aead::{Encrypt, EncryptNull, ScalarOrNull};
///
/// struct Reading(Option<u32>);
///
/// impl Encrypt for Reading {
///     fn visit<S: AnySink>(self, sink: S) -> Result<S::Ok, S::Error> {
///         self.0.visit(sink)
///     }
/// }
///
/// impl EncryptNull for Reading {}
///
/// // The compiler refuses this impl: `ScalarOrNull` is sealed.
/// impl ScalarOrNull for Reading {
///     fn visit_scalar_or_null<S: TakesScalar + TakesNull>(
///         self,
///         sink: S,
///     ) -> Result<S::Ok, S::Error> {
///         self.0.visit_scalar_or_null(sink)
///     }
/// }
/// ```
///
/// A type with an `Option` of a scalar inside, such as `Reading` above, has
/// no impl. An impl of [`Scalar`] for it does not help: `visit_scalar`
/// cannot write the typed null that an `Option<u32>` writes for a `None`.
/// Pass the `Option<u32>` inside it instead. Or derive `Encrypt` on
/// `struct Reading(u32)`, and pass an `Option<Reading>`. Both walk as the
/// same value.
pub trait ScalarOrNull: Encrypt + sealed::Sealed {
    /// Describe `self` to a sink that takes a scalar and a null, consuming
    /// it.
    fn visit_scalar_or_null<S: TakesScalar + TakesNull>(self, sink: S) -> Result<S::Ok, S::Error>;
}

mod sealed {
    /// Stops code outside this crate from implementing
    /// [`ScalarOrNull`](super::ScalarOrNull).
    ///
    /// `Sealed` is a supertrait of `ScalarOrNull`. Code outside this crate
    /// cannot name `Sealed`, so that code cannot implement it. Each impl of
    /// `Sealed` is beside the impl of `ScalarOrNull` for the same type, with
    /// the same bounds. So the compiler refuses an impl of `ScalarOrNull`
    /// in another crate.
    #[diagnostic::on_unimplemented(
        message = "`ScalarOrNull` cannot be implemented for `{Self}`",
        label = "`ScalarOrNull` is implemented only in `recipher-aead`",
        note = "a `Scalar` is a `ScalarOrNull`, and so is an `Option` of a `Scalar`. No other \
                impl is accepted.",
        note = "a type that is one scalar implements `Scalar`. It is then a `ScalarOrNull`, with \
                no other code.",
        note = "for a type with an `Option` of a scalar inside, pass that `Option` instead. Or \
                derive `Encrypt` on a newtype of the scalar, and pass an `Option` of the newtype."
    )]
    pub trait Sealed {}
}

/// A value that is a map: a struct with named fields, or a map of strings
/// to values.
///
/// The walk of the value is in [`visit_map`](Self::visit_map), which takes
/// a sink that takes a map and nothing else. The type's
/// [`visit`](Encrypt::visit) calls it. Each value in the map is walked with
/// `visit` into the sink of its entry, which takes any shape.
///
/// `#[derive(Encrypt)]` writes this impl for a struct. A newtype over a
/// map has the impl through [`Transparent`]. `HashMap<K, V>` and
/// `BTreeMap<K, V>` have the impl. A `Protected` or a `ProtectedRef` of a
/// map has the impl too.
///
/// ```
/// use recipher_aead::plaintext::{depth, AnySink, TakesMap};
/// use recipher_aead::{Encrypt, EncryptNull, EncryptMap, MapSink};
///
/// struct Reading {
///     sensor: String,
///     values: Vec<f64>,
/// }
///
/// impl EncryptMap for Reading {
///     fn visit_map<S: TakesMap>(self, sink: S) -> Result<S::Ok, S::Error> {
///         let mut map = sink.map(Some(2))?;
///         self.sensor.visit(map.entry("sensor")?)?;
///         self.values.visit(map.entry("values")?)?;
///         map.end()
///     }
/// }
///
/// impl Encrypt for Reading {
///     const DEPTH: Option<usize> = depth::container(<Vec<f64> as Encrypt>::DEPTH);
///     fn visit<S: AnySink>(self, sink: S) -> Result<S::Ok, S::Error> {
///         self.visit_map(sink)
///     }
/// }
///
/// impl EncryptNull for Reading {}
/// ```
pub trait EncryptMap: Encrypt {
    /// Describe `self` to a sink that takes a map, consuming it.
    fn visit_map<S: TakesMap>(self, sink: S) -> Result<S::Ok, S::Error>;
}

/// A value that is a sequence.
///
/// The walk of the value is in [`visit_seq`](Self::visit_seq), which takes
/// a sink that takes a sequence and nothing else. The type's
/// [`visit`](Encrypt::visit) calls it. Each element is walked with `visit`
/// into the sink of its own element, which takes any shape.
///
/// `Vec<T>`, `&Vec<T>`, and `&[T]` are sequences. A `Vec<u8>` is not a
/// sequence. A `Vec<u8>` is a byte string, so `Vec<u8>` is a [`Scalar`]. A
/// sequence inside a `Protected` or a `ProtectedRef` is a sequence too. An
/// iterator is a sequence when it is wrapped in a [`Seq`]. A newtype that
/// derives `Encrypt` over a sequence is a sequence, through
/// [`Transparent`].
///
/// ```
/// use recipher_aead::plaintext::{depth, visit_seq, AnySink, TakesSeq};
/// use recipher_aead::{DecodeError, Decrypt, Encrypt, EncryptNull, EncryptSeq};
///
/// /// The readings of a sensor, in order.
/// struct Readings(Vec<f64>);
///
/// impl EncryptSeq for Readings {
///     fn visit_seq<S: TakesSeq>(self, sink: S) -> Result<S::Ok, S::Error> {
///         let len = Some(self.0.len());
///         visit_seq(sink, len, self.0)
///     }
/// }
///
/// impl Encrypt for Readings {
///     const DEPTH: Option<usize> = depth::container(<f64 as Encrypt>::DEPTH);
///     fn visit<S: AnySink>(self, sink: S) -> Result<S::Ok, S::Error> {
///         self.visit_seq(sink)
///     }
/// }
///
/// impl EncryptNull for Readings {}
///
/// // The sink of a `Vec<f64>` takes a sequence.
/// let read = Readings(vec![1.5, 2.5]).visit_seq(Vec::<f64>::sink())?;
/// assert_eq!(read, [1.5, 2.5]);
/// # Ok::<(), DecodeError>(())
/// ```
pub trait EncryptSeq: Encrypt {
    /// Describe `self` to a sink that takes a sequence, consuming it.
    fn visit_seq<S: TakesSeq>(self, sink: S) -> Result<S::Ok, S::Error>;
}

/// A value that is walked as the one value that it wraps.
///
/// A newtype such as `struct Email(String)` is stored as the `String`
/// inside it. `Transparent` names that type once, in
/// [`Inner`](Self::Inner). The shape of the newtype follows from it:
///
/// - When `Inner` is a [`Scalar`], the newtype is a `Scalar`.
/// - When `Inner` is an [`EncryptSeq`], the newtype is an `EncryptSeq`.
/// - When `Inner` is an [`EncryptMap`], the newtype is an `EncryptMap`.
///
/// A newtype of a scalar is a [`ScalarOrNull`] too, as every `Scalar` is.
/// A blanket impl of this crate gives each of those traits. So a newtype
/// has exactly the shape of the type inside it, and no other. The one
/// exception is a newtype over an `Option`, as the last section says.
///
/// ```
/// use recipher_aead::{Encrypt, EncryptSeq, Scalar, Transparent};
///
/// /// An email address, stored as the text inside it.
/// #[derive(Encrypt)]
/// struct Email(String);
///
/// /// The tags of a user, stored as a sequence.
/// #[derive(Encrypt)]
/// struct Tags(Vec<String>);
///
/// fn wraps<T: Transparent<Inner = I>, I>() {}
/// fn one_scalar<S: Scalar>(_: S) {}
/// fn a_sequence<S: EncryptSeq>(_: S) {}
///
/// wraps::<Email, String>();
/// wraps::<&'static Email, &'static String>();
/// one_scalar(Email(String::from("ada@example.com")));
/// a_sequence(Tags(vec![String::from("admin")]));
/// ```
///
/// A newtype of a sequence is not a `Scalar`:
///
/// ```compile_fail,E0277
/// use recipher_aead::{Encrypt, Scalar};
///
/// #[derive(Encrypt)]
/// struct Tags(Vec<String>);
///
/// fn one_scalar<S: Scalar>(_: S) {}
/// one_scalar(Tags(vec![String::from("admin")]));
/// ```
///
/// `#[derive(Encrypt)]` implements `Transparent` for a newtype, and for a
/// borrow of one. Code outside this crate does not implement it by hand.
/// Code outside this crate bounds on `Transparent`, and reads `Inner`.
///
/// `Inner` names the type inside a newtype. So that type has to be at
/// least as visible as the newtype. A `pub` newtype over a private type
/// does not compile (E0446). A type that other crates should not name can
/// be `pub` inside a private module.
///
/// The method of `Transparent` is hidden. The method is not part of the
/// API. The method gives the value that the blanket impls walk. A
/// hand-written impl could give a value that differs from the value that
/// [`visit`](Encrypt::visit) walks.
///
/// The blanket impls give a derived newtype the trait of its shape. So a
/// hand-written impl of `Scalar`, `EncryptSeq`, or `EncryptMap` for such
/// a newtype can conflict with a blanket impl (E0119). The compiler
/// reports the conflict when the inner type has that shape, or comes from
/// another crate. Change such an impl only when the compiler reports
/// E0119. A hand-written impl that compiles needs no change.
///
/// In this crate, a shape impl for a generic borrow, `Box`, or `Pin`, such
/// as `impl<T: Scalar> Scalar for Box<T>`, does not compile beside the
/// blanket impls. A crate downstream may implement `Transparent` for
/// `Box<Local>`, so the two impls could both apply. Such a type implements
/// `Transparent` instead, as `&&T` does: a borrow of a borrow wraps the
/// borrow.
///
/// # A newtype over an `Option`
///
/// `Option<String>` is a [`ScalarOrNull`]. A newtype over it is not.
/// So code that takes a scalar or a null does not take
/// `struct Nickname(Option<String>)`:
///
/// ```compile_fail,E0277
/// use recipher_aead::{Encrypt, ScalarOrNull};
///
/// #[derive(Encrypt)]
/// struct Nickname(Option<String>);
///
/// fn seals_a_scalar_or_a_null<V: ScalarOrNull>(_: V) {}
/// seals_a_scalar_or_a_null(Nickname(Some(String::from("ada"))));
/// ```
///
/// Rust cannot tell a blanket impl of `ScalarOrNull` for such a newtype
/// apart from the impl for every `Scalar`. So this crate has no such impl.
/// Write the `Option` outside the newtype: `Option<Nickname>`, with
/// `struct Nickname(String)`. That value walks as the same value, so it is
/// stored as the same value.
///
/// ```
/// use recipher_aead::{Encrypt, ScalarOrNull};
///
/// #[derive(Encrypt)]
/// struct Nickname(String);
///
/// fn seals_a_scalar_or_a_null<V: ScalarOrNull>(_: V) {}
/// seals_a_scalar_or_a_null(Some(Nickname(String::from("ada"))));
/// seals_a_scalar_or_a_null(None::<Nickname>);
/// ```
pub trait Transparent: Encrypt {
    /// The type of the value that this type wraps. For a borrow of a
    /// newtype, a borrow of that type.
    type Inner;

    /// Not an API. Calls `walk` with the value that this type wraps,
    /// moved out of `self`, and returns what `walk` returns.
    ///
    /// A newtype with a `Drop` impl gives the value with `mem::take`
    /// (`#[aead(take)]`), as its `visit` does. So the newtype that is
    /// dropped has an empty value. The newtype is dropped after `walk`
    /// returns, as after `visit`. So a `Drop` impl that panics runs after
    /// the walk has taken the value. The value is not dropped unwiped
    /// while the stack unwinds.
    // Hidden, and not sealed. The derive writes this impl in the crate of
    // the newtype. A seal would stop the derive too: any path that the
    // derive's code names, code written by hand names as well.
    #[doc(hidden)]
    fn __with_inner<R>(self, walk: impl FnOnce(Self::Inner) -> R) -> R;
}

// Without `do_not_recommend`, the compiler reports a type that is not a
// scalar against `Transparent`. The error then says that the type does not
// implement `Transparent`, or that its `Inner` is not a scalar. With the
// attribute, the error says that the type is not a `Scalar`, and lists the
// types that are. The same goes for the two impls below.
/// A value that wraps a scalar is a scalar.
#[diagnostic::do_not_recommend]
impl<T> Scalar for T
where
    T: Transparent,
    T::Inner: Scalar,
{
    fn visit_scalar<S: TakesScalar>(self, sink: S) -> Result<S::Ok, S::Error> {
        self.__with_inner(|inner| inner.visit_scalar(sink))
    }
}

/// A value that wraps a sequence is a sequence.
#[diagnostic::do_not_recommend]
impl<T> EncryptSeq for T
where
    T: Transparent,
    T::Inner: EncryptSeq,
{
    fn visit_seq<S: TakesSeq>(self, sink: S) -> Result<S::Ok, S::Error> {
        self.__with_inner(|inner| inner.visit_seq(sink))
    }
}

/// A value that wraps a map is a map.
#[diagnostic::do_not_recommend]
impl<T> EncryptMap for T
where
    T: Transparent,
    T::Inner: EncryptMap,
{
    fn visit_map<S: TakesMap>(self, sink: S) -> Result<S::Ok, S::Error> {
        self.__with_inner(|inner| inner.visit_map(sink))
    }
}

/// A shape that a sink takes, or that a source gives. It is what a refusal
/// of a shape names: see [`Error::wrong_shape`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Shape {
    /// One scalar.
    ///
    /// The name is not `Scalar`, so that the trait [`Scalar`] is the only
    /// item with that name. A compile error then names the trait by its
    /// short name.
    ScalarValue,
    /// A null, typed or not.
    Null,
    /// A sequence.
    Seq,
    /// A map.
    Map,
    /// A subtree in the clear.
    Passthrough,
}

impl core::fmt::Display for Shape {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(match self {
            Self::ScalarValue => "scalar",
            Self::Null => "null",
            Self::Seq => "sequence",
            Self::Map => "map",
            Self::Passthrough => "passthrough",
        })
    }
}

/// Every sink's error type.
///
/// A source reports its own failure through [`source`](Error::source),
/// without knowing which sink it is feeding.
pub trait Error: Sized {
    /// Wrap a failure that came from the source, not the sink.
    fn source(error: SourceError) -> Self;

    /// A sink that takes `expected` was given `found`. [`Checked`] gives
    /// this refusal for a sink that names no refusal of its own.
    ///
    /// The default wraps a message as a source error. An error type with a
    /// typed reason for a wrong shape returns that reason.
    fn wrong_shape(expected: Shape, found: Shape) -> Self {
        Self::source(SourceError::msg(format!(
            "expected a {expected}, found a {found}"
        )))
    }
}

/// A failure reading the source: a host getter threw, a string had an
/// unpaired surrogate, a big integer was out of range, a timestamp was a
/// leap second.
///
/// Transparent: it displays as the wrapped error, and its `source()` is the
/// wrapped error's, so a reporter that walks the chain sees what lies behind
/// a failed getter.
///
/// It has a location in the value too: its [`location`](Self::location). A sink
/// teed beside another, such as an index that refuses a value, returns its
/// own error in a `SourceError`. A sequence or a map puts the step of each
/// part in front of the location of an error from that part
/// ([`under`](Self::under)). So the location says where the sink refused the
/// value. An error that no sequence or map placed is in the whole value,
/// with no steps.
///
/// `Debug` prints `SourceError(..)` and none of the wrapped error. The
/// wrapped error comes from the caller's code, and its text can include the
/// value that failed. So an error type that contains a `SourceError` can
/// derive `Debug`, and `{:?}`, a log line, or a panic from `unwrap` prints no
/// value. A caller that needs the text asks for it on purpose: through
/// `Display`, [`inner`](Self::inner), or `source()`.
///
/// ```
/// use recipher_aead::plaintext::SourceError;
///
/// let error = SourceError::msg("the getter saw 4111 1111 1111 1111");
/// assert_eq!(format!("{error:?}"), "SourceError(..)");
/// assert_eq!(error.to_string(), "the getter saw 4111 1111 1111 1111");
/// ```
pub struct SourceError {
    error: Box<dyn core::error::Error + Send + Sync>,
    location: Location,
}

/// The wrapped error's text.
impl core::fmt::Display for SourceError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        core::fmt::Display::fmt(&self.error, f)
    }
}

/// The wrapped error's `source()`, so the chain goes on from the wrapped
/// error.
impl core::error::Error for SourceError {
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        self.error.source()
    }
}

/// Prints a placeholder for the wrapped error, in both `{:?}` and `{:#?}`.
impl core::fmt::Debug for SourceError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("SourceError(..)")
    }
}

impl SourceError {
    /// A source error from any error type, in the whole value.
    pub fn new(error: impl core::error::Error + Send + Sync + 'static) -> Self {
        Self {
            error: Box::new(error),
            location: Location::default(),
        }
    }

    /// A source error from a message, in the whole value.
    pub fn msg(msg: impl Into<String>) -> Self {
        Self {
            error: msg.into().into(),
            location: Location::default(),
        }
    }

    /// The underlying error, which can be downcast to its concrete type.
    pub fn inner(&self) -> &(dyn core::error::Error + Send + Sync + 'static) {
        &*self.error
    }

    /// The wrapped error as a `T`, owned, with its [`location`](Self::location).
    /// When the wrapped error is of another type, the `Err` is this
    /// `SourceError`, unchanged: its location too.
    pub fn downcast<T: core::error::Error + 'static>(self) -> Result<(T, Location), Self> {
        match self.error.downcast::<T>() {
            Ok(error) => Ok((*error, self.location)),
            Err(error) => Err(Self {
                error,
                location: self.location,
            }),
        }
    }

    /// Where in the value the error happened: each field and each element
    /// from the top. No steps when no sequence or map put its step in
    /// front.
    pub fn location(&self) -> &Location {
        &self.location
    }

    /// This error, from the part at `step` of a sequence or a map: `step`
    /// goes in front of its location.
    pub fn under(self, step: Step) -> Self {
        Self {
            error: self.error,
            location: self.location.under(step),
        }
    }
}

/// A consumer of one value's description. This is the base of every sink:
/// it says what the sink returns, and nothing about the shapes it takes.
///
/// A sink takes a shape by implementing the trait of that shape:
///
/// | Trait | The sink takes |
/// |---|---|
/// | [`TakesScalar`] | One scalar |
/// | [`TakesNull`] | A null, typed or not |
/// | [`TakesSeq`] | A sequence |
/// | [`TakesMap`] | A map with string keys |
/// | [`TakesPassthrough`] | A subtree that travels in the clear |
/// | [`AnySink`] | All five |
///
/// A value's method for one shape, such as [`Scalar::visit_scalar`], takes
/// a sink of that shape. So it cannot be called with a sink that does not
/// take the shape: the call does not compile. A sink of one shape
/// implements the trait of that shape only. [`Checked`] refuses the other
/// shapes for it, with one exception. [`ScalarOnly`] passes an untyped null
/// to the sink as the scalar `(None, Physical::Null)`. A sink that reads
/// that value takes the null. `ScalarOnly` refuses a typed null.
///
/// Where a shape is known only when the code runs, a sink of one shape
/// becomes a sink of any shape with [`checked`](Sink::checked). The sink of
/// an element or of an entry is such a sink, and so is the sink that a
/// frame or a decrypted tree is walked into.
///
/// A sink is used once: each method takes `self`. Containers hand back a
/// [`SeqSink`] or [`MapSink`] that produces one child sink per element or
/// entry.
///
/// Sources must finish each child before requesting another, propagate errors,
/// and call a container's `end` only after all children succeed. Dropping a
/// sink does not mean successful completion. Implementations that write into
/// borrowed buffers or external state must document partial-write behavior;
/// this trait provides no rollback on source or sink failure.
///
/// # Examples
///
/// The sink of an `i64` takes a scalar only. The sink that `checked`
/// returns takes every shape. That sink refuses a sequence when the code
/// runs:
///
/// ```
/// use recipher_aead::plaintext::Sink;
/// use recipher_aead::{DecodeError, Decrypt, Encrypt, Scalar};
///
/// assert_eq!(7i64.visit_scalar(i64::sink())?, 7);
/// assert_eq!(7i64.visit(i64::sink().checked())?, 7);
/// assert!(vec![1i64, 2].visit(i64::sink().checked()).is_err());
/// # Ok::<(), DecodeError>(())
/// ```
pub trait Sink: Sized {
    /// What the sink produces when the walk ends successfully.
    type Ok;
    /// The sink's error, which can also carry a [`SourceError`].
    type Error: Error;
    /// This sink, as a sink that accepts every shape. It refuses, when the
    /// code runs, each shape that this sink does not take. A sink that
    /// takes every shape is its own `Checked`. A sink of one shape names
    /// [`Checked`], and a sink that is built from another sink names itself
    /// over the `Checked` of that sink.
    type Checked: AnySink<Ok = Self::Ok, Error = Self::Error>;

    /// This sink, with the shape checked when the code runs.
    fn checked(self) -> Self::Checked;
}

/// A sink that takes one scalar.
///
/// A decrypt target is a [`ScalarTarget`](crate::ScalarTarget) when its
/// sink implements this trait. These sinks of this crate implement it:
///
/// - [`ScalarSink`](crate::decrypt::ScalarSink) and
///   [`ScalarProtected`](crate::decrypt::ScalarProtected).
/// - [`Optional`](crate::decrypt::Optional) and
///   [`ProtectedOptional`](crate::decrypt::ProtectedOptional) over a sink
///   that implements it.
/// - [`Wrapped`](crate::decrypt::Wrapped) and
///   [`Wrap`](crate::decrypt::Wrap) over a sink that implements it.
/// - Every sink that takes any shape, such as
///   [`OwnedFrameSink`](crate::frame::OwnedFrameSink).
///
/// These sinks do not implement it, because each needs a container:
/// [`List`](crate::decrypt::List), [`Dict`](crate::decrypt::Dict), and the
/// protected list. The sink that `#[derive(Decrypt)]` generates for a
/// struct with named fields does not implement it either.
///
/// # A sink written by hand
///
/// ```
/// use recipher_aead::plaintext::{Checked, ScalarOnly, Sink, TakesScalar};
/// use recipher_aead::{DecodeError, Decrypt, Logical, Physical, Scalar, ScalarTarget};
///
/// /// A flag stored as the text `yes` or `no`.
/// #[derive(Debug, PartialEq)]
/// struct Flag(bool);
///
/// struct FlagSink;
///
/// impl Sink for FlagSink {
///     type Ok = Flag;
///     type Error = DecodeError;
///     type Checked = Checked<Self, ScalarOnly>;
///
///     fn checked(self) -> Self::Checked {
///         Checked::refusing(self, |_| DecodeError::Expected("flag"))
///     }
/// }
///
/// impl TakesScalar for FlagSink {
///     fn scalar(self, ty: Option<Logical>, value: Physical<'_>) -> Result<Flag, DecodeError> {
///         match (ty, value) {
///             (None, Physical::Text("yes")) => Ok(Flag(true)),
///             (None, Physical::Text("no")) => Ok(Flag(false)),
///             _ => Err(DecodeError::Expected("flag")),
///         }
///     }
/// }
///
/// impl Decrypt for Flag {
///     type Sink = FlagSink;
///     fn sink() -> FlagSink {
///         FlagSink
///     }
/// }
///
/// // The sink takes a scalar, so `Flag` is a `ScalarTarget`.
/// fn opens_one_scalar<T: ScalarTarget>() -> T::Sink {
///     T::sink()
/// }
/// assert_eq!("yes".visit_scalar(opens_one_scalar::<Flag>())?, Flag(true));
/// # Ok::<(), DecodeError>(())
/// ```
#[diagnostic::on_unimplemented(
    message = "`{Self}` does not take a scalar",
    label = "this sink does not implement `TakesScalar`",
    note = "the sinks of this crate that read one scalar implement `TakesScalar`. The sinks that \
            need a sequence or a map do not.",
    note = "a value that is one scalar can only be walked into a sink that takes a scalar."
)]
pub trait TakesScalar: Sink {
    /// One scalar: a physical value, and the logical type it represents,
    /// if any. See [`kinds`].
    ///
    /// # Examples
    ///
    /// A plain value has no logical type. A value that means something
    /// more names the type it is stored as, and the sink checks that the
    /// physical value fits it ([`Logical::admits`]).
    ///
    /// ```
    /// use recipher_aead::plaintext::{depth, AnySink, Int, Logical, Physical, TakesScalar};
    /// use recipher_aead::{to_frame, DecodeError, Decrypt, Encrypt, EncryptNull, Scalar};
    ///
    /// struct Celsius(i32);
    ///
    /// impl Scalar for Celsius {
    ///     fn visit_scalar<S: TakesScalar>(self, sink: S) -> Result<S::Ok, S::Error> {
    ///         sink.scalar(None, Physical::Int(Int::I32(self.0)))
    ///     }
    /// }
    ///
    /// impl Encrypt for Celsius {
    ///     const DEPTH: Option<usize> = depth::SCALAR;
    ///     fn visit<S: AnySink>(self, sink: S) -> Result<S::Ok, S::Error> {
    ///         self.visit_scalar(sink)
    ///     }
    /// }
    ///
    /// impl EncryptNull for Celsius {}
    ///
    /// /// Days since 1970-01-01.
    /// struct Day(i32);
    ///
    /// impl Scalar for Day {
    ///     fn visit_scalar<S: TakesScalar>(self, sink: S) -> Result<S::Ok, S::Error> {
    ///         sink.scalar(Some(Logical::Date), Physical::Int(Int::I32(self.0)))
    ///     }
    /// }
    ///
    /// impl Encrypt for Day {
    ///     const DEPTH: Option<usize> = depth::SCALAR;
    ///     fn visit<S: AnySink>(self, sink: S) -> Result<S::Ok, S::Error> {
    ///         self.visit_scalar(sink)
    ///     }
    /// }
    ///
    /// impl EncryptNull for Day {}
    ///
    /// // A plain `i32` reads back as one.
    /// assert_eq!(Celsius(21).visit_scalar(i32::sink())?, 21);
    /// // A date is a valid `i32` of days, so the frame writer takes it.
    /// assert!(to_frame(Day(20_000)).is_ok());
    /// # Ok::<(), DecodeError>(())
    /// ```
    fn scalar(self, ty: Option<Logical>, value: Physical<'_>) -> Result<Self::Ok, Self::Error>;

    /// A JSON document, as its JSON text.
    ///
    /// A sink that builds a JSON document reads the text as the document,
    /// and not as a string. Every other sink takes the text as one text
    /// scalar. That is the default: it calls [`scalar`](Self::scalar) with
    /// no logical type. So a sink that keeps the default writes the bytes
    /// of that call.
    ///
    /// A sink that passes a scalar on to a sink inside it passes this call
    /// on too, so that the sink inside reads the document. The adapters
    /// [`Either`](crate::decrypt::Either), [`IntoSlot`], [`Tee`], and
    /// [`Checked`] do so.
    ///
    /// ```
    /// use recipher_aead::plaintext::{Physical, TakesScalar};
    /// use recipher_aead::{DecodeError, Decrypt};
    ///
    /// // A `String` takes the JSON text as text.
    /// let read = String::sink().json_text(r#"{"a": 1}"#)?;
    /// let text = String::sink().scalar(None, Physical::Text(r#"{"a": 1}"#))?;
    /// assert_eq!(read, text);
    /// # Ok::<(), DecodeError>(())
    /// ```
    fn json_text(self, text: &str) -> Result<Self::Ok, Self::Error> {
        self.scalar(None, Physical::Text(text))
    }
}

/// A sink that takes a null.
///
/// A null is a shape of its own, apart from a scalar. So the sink of an
/// `Option<T>` target does not claim to take a scalar. The sink reads an
/// untyped null as `None`, whatever `T` is. A typed null takes one of two
/// paths:
///
/// - When `T` reads values of that type
///   ([`Decrypt::reads_null`](crate::Decrypt::reads_null)), the sink reads
///   the typed null as `None`.
/// - Otherwise the sink hands the typed null to the checked sink of `T`.
///   That sink may build a `T` from it, and the result is `Some` of the
///   `T`. So `Option<OwnedFrame>` reads it as `Some` of a frame. Or that
///   sink refuses it. The sink of `String` refuses a typed null of `i64`.
///   So `Option<String>` refuses it too.
///
/// ```
/// use recipher_aead::plaintext::TakesNull;
/// use recipher_aead::{DecodeError, Decrypt, OwnedFrame, ScalarOrNull};
///
/// // The sink of an `Option` takes an untyped null.
/// assert_eq!(Option::<String>::sink().null()?, None);
///
/// // A `None` of an `i64` walks as a typed null. The sink of an
/// // `Option<i64>` reads the typed null back as `None`.
/// assert_eq!(None::<i64>.visit_scalar_or_null(Option::<i64>::sink())?, None);
///
/// // A `None` of a `String` walks as the plain null. The sink of an
/// // `Option<String>` reads it as `None` too.
/// assert_eq!(None::<String>.visit_scalar_or_null(Option::<String>::sink())?, None);
///
/// // An `OwnedFrame` does not read values of `i64`. So its sink takes the
/// // typed null, and the `Option` wraps the frame in `Some`.
/// let frame = None::<i64>.visit_scalar_or_null(Option::<OwnedFrame>::sink())?;
/// assert!(frame.is_some(), "the frame should hold the typed null");
///
/// // A `String` does not read values of `i64` either. Its sink refuses the
/// // typed null, and so the sink of `Option<String>` refuses it.
/// assert!(
///     None::<i64>.visit_scalar_or_null(Option::<String>::sink()).is_err(),
///     "the sink of a String should refuse a typed null of i64",
/// );
/// # Ok::<(), DecodeError>(())
/// ```
///
/// A null comes in one of two forms. The type of the absent value decides
/// the form, through [`EncryptNull::SEALED_NULL`]:
///
/// | Method | The null | The encrypting sink |
/// |---|---|---|
/// | [`typed_null`](Self::typed_null) | A null of a fixed-width type | Seals it, padded to the length of a value |
/// | [`null`](Self::null) | Any other null, such as a bool's, a text's, or a host's | Seals the null leaf |
///
/// Every other sink reads each of the two as a null.
pub trait TakesNull: Sink {
    /// An absent value with no type. A call to `null()` means the same as
    /// `scalar(None, Physical::Null)`.
    ///
    /// `Option<T>` walks its `None` here when `T` has no fixed width: a
    /// bool, text, bytes, a container, or a JSON document. The null leaf is
    /// one byte. That is as long as a sealed bool, and as long as an empty
    /// text or bytes. A frame walks its null leaf here, and so does a host
    /// null.
    fn null(self) -> Result<Self::Ok, Self::Error>;

    /// An absent value of a fixed-width type: a null that says what it
    /// stands in for. `Option<T>` walks its `None` here when `T` has a
    /// typed [`SEALED_NULL`](EncryptNull::SEALED_NULL). A host that has the
    /// type of a missing value does the same.
    ///
    /// It means what [`null`](Self::null) means; the type is there so its
    /// length can be hidden. The encrypting sink seals it as a typed null
    /// padded to the type's leaf length (see
    /// [`tags::TYPED_NULL`](crate::leaf::tags::TYPED_NULL)), the frame carries
    /// it, and a typed decode target reads it only as an `Option` of the
    /// same type. A sink that only needs to know a value is absent treats
    /// it as a null. A sink that forwards to other sinks must forward it as
    /// it is, or the padding is lost and absent values show again.
    fn typed_null(self, ty: FixedType) -> Result<Self::Ok, Self::Error>;
}

/// A sink that takes a sequence.
///
/// A source opens the sequence, walks each element into its own sink, and
/// then ends the sequence:
///
/// ```
/// use recipher_aead::plaintext::TakesSeq;
/// use recipher_aead::{DecodeError, Decrypt, Encrypt, SeqSink};
///
/// /// Walk two values as a sequence of two.
/// fn pair<S: TakesSeq>(sink: S, first: u32, second: u32) -> Result<S::Ok, S::Error> {
///     let mut seq = sink.seq(Some(2))?;
///     first.visit(seq.element()?)?;
///     second.visit(seq.element()?)?;
///     seq.end()
/// }
///
/// // The sink of a `Vec<u32>` takes a sequence.
/// assert_eq!(pair(Vec::<u32>::sink(), 1, 2)?, [1, 2]);
/// # Ok::<(), DecodeError>(())
/// ```
pub trait TakesSeq: Sink {
    /// The sink for the sequence's elements.
    type Seq: SeqSink<Ok = Self::Ok, Error = Self::Error>;

    /// Start a sequence. `len` is a hint; a source that does not know its
    /// length passes `None`.
    fn seq(self, len: Option<usize>) -> Result<Self::Seq, Self::Error>;
}

/// A sink that takes a map with string keys.
///
/// A source opens the map, walks each value into the sink for its key,
/// and then ends the map:
///
/// ```
/// use std::collections::BTreeMap;
///
/// use recipher_aead::plaintext::TakesMap;
/// use recipher_aead::{DecodeError, Decrypt, Encrypt, MapSink};
///
/// /// Walk one score as a map with one entry.
/// fn score<S: TakesMap>(sink: S, name: &str, score: u32) -> Result<S::Ok, S::Error> {
///     let mut map = sink.map(Some(1))?;
///     score.visit(map.entry(name)?)?;
///     map.end()
/// }
///
/// // The sink of a `BTreeMap<String, u32>` takes a map.
/// let read = score(BTreeMap::<String, u32>::sink(), "ada", 7)?;
/// assert_eq!(read, BTreeMap::from([(String::from("ada"), 7)]));
/// # Ok::<(), DecodeError>(())
/// ```
pub trait TakesMap: Sink {
    /// The sink for the map's entries.
    type Map: MapSink<Ok = Self::Ok, Error = Self::Error>;

    /// Start a map with string keys. `len` is a hint.
    fn map(self, len: Option<usize>) -> Result<Self::Map, Self::Error>;
}

/// A sink that takes a subtree that travels in the clear.
///
/// A source opens the passthrough, then walks the subtree into the sink
/// that `passthrough` returns. The frame writer writes the passthrough
/// tag, then the subtree:
///
/// ```
/// use recipher_aead::frame::{FrameWriteError, PASSTHROUGH};
/// use recipher_aead::plaintext::TakesPassthrough;
/// use recipher_aead::{to_frame, Encrypt, FrameWriter};
/// use vitaminc_protected::{Buffer, Controlled};
///
/// /// Walk a tenant's name in the clear.
/// fn in_the_clear<S: TakesPassthrough>(sink: S, tenant: &str) -> Result<S::Ok, S::Error> {
///     tenant.visit(sink.passthrough()?)
/// }
///
/// let mut frame = Buffer::new();
/// in_the_clear(FrameWriter::new(&mut frame), "acme")?;
///
/// let mut expected = vec![PASSTHROUGH];
/// expected.extend_from_slice(to_frame("acme")?.risky_ref());
/// assert_eq!(frame.risky_ref(), expected.as_slice());
/// # Ok::<(), FrameWriteError>(())
/// ```
pub trait TakesPassthrough: Sink {
    /// The sink that the subtree is walked into. The subtree has any
    /// shape, so this is a sink of any shape.
    type Passthrough: AnySink<Ok = Self::Ok, Error = Self::Error>;

    /// Start a subtree in the clear. The method takes no value: the source
    /// walks the subtree into the sink that it returns, like anything
    /// else. The sink decides what "in the clear" means for it.
    fn passthrough(self) -> Result<Self::Passthrough, Self::Error>;
}

/// A sink that takes every shape, at every depth. A source whose shape is
/// known only when the code runs asks for this.
///
/// A sink of one shape becomes an `AnySink` with
/// [`checked`](Sink::checked). The checked sink refuses each other shape
/// when the code runs:
///
/// ```
/// use recipher_aead::plaintext::{AnySink, Sink};
/// use recipher_aead::{DecodeError, Decrypt, Encrypt};
///
/// /// Walk a value whose shape is known only when the code runs.
/// fn walk<V: Encrypt, S: AnySink>(value: V, sink: S) -> Result<S::Ok, S::Error> {
///     value.visit(sink)
/// }
///
/// // The sink of an `Option<u32>` takes a scalar or a null.
/// assert_eq!(walk(Some(5u32), Option::<u32>::sink().checked())?, Some(5));
/// assert_eq!(walk(None::<u32>, Option::<u32>::sink().checked())?, None);
/// assert!(walk(vec![5u32], Option::<u32>::sink().checked()).is_err());
/// # Ok::<(), DecodeError>(())
/// ```
pub trait AnySink: TakesScalar + TakesNull + TakesSeq + TakesMap + TakesPassthrough {}

impl<S: TakesScalar + TakesNull + TakesSeq + TakesMap + TakesPassthrough> AnySink for S {}

/// The sink for a sequence's elements.
pub trait SeqSink: Sized {
    /// Result produced when this container or value is completed successfully.
    type Ok;
    /// Sink failure type, including errors forwarded from the source.
    type Error: Error;
    /// A sink for one element. It borrows the sequence sink and writes
    /// into it; its own `Ok` is incidental. It accepts every shape, and
    /// refuses a wrong one when the code runs.
    type Element<'s>: AnySink<Error = Self::Error>
    where
        Self: 's;

    /// A sink for the next element.
    fn element(&mut self) -> Result<Self::Element<'_>, Self::Error>;

    /// Finish the sequence.
    fn end(self) -> Result<Self::Ok, Self::Error>;
}

/// The sink for a map's entries. Keys are strings and travel in the clear.
pub trait MapSink: Sized {
    /// Result produced when this container or value is completed successfully.
    type Ok;
    /// Sink failure type, including errors forwarded from the source.
    type Error: Error;
    /// A sink for one entry's value. It accepts every shape, and refuses a
    /// wrong one when the code runs.
    type Entry<'s>: AnySink<Error = Self::Error>
    where
        Self: 's;

    /// A sink for the value under `key`.
    fn entry(&mut self, key: &str) -> Result<Self::Entry<'_>, Self::Error>;

    /// Finish the map.
    fn end(self) -> Result<Self::Ok, Self::Error>;
}

/// Walk each item into its own element sink: the loop every sequence
/// source writes.
///
/// `len` is the length that the sequence opens with. Pass `None` when the
/// length is not known for certain. A sink can refuse a wrong length, as
/// the frame writer does.
///
/// The walk ends at the first `None` of `items`, as `collect` does.
///
/// # A walk that fails
///
/// The walk visits each item exactly once. An item goes into the sink of
/// its own element, or into a sink that discards it.
///
/// The walk can fail at `seq`, at an element, inside the walk of an item,
/// or at `end`. After a failure, the walk gives every item that is left to
/// the discarding sink. The item that was drawn for a refused element goes
/// there too. So every owned scalar among the items is wiped, as a walk
/// that ends well wipes it. The walk returns the first error.
///
/// The walk therefore draws every item up to the first `None`, whether it
/// ends well or fails. An iterator that reads rows from a store reads all
/// of them. The walk draws no item after the first `None`.
///
/// Every sequence of this crate walks with this function: a `Vec`, a
/// `&[T]`, and a [`Seq`]. So each of them fails in the same way.
pub fn visit_seq<S, I>(sink: S, len: Option<usize>, items: I) -> Result<S::Ok, S::Error>
where
    S: TakesSeq,
    I: IntoIterator,
    I::Item: Encrypt,
{
    // One fused iterator for the walk and for the discard. So the discard
    // draws nothing after the first `None`, even when the walk saw it.
    let mut items = items.into_iter().fuse();
    let walked = visit_items(sink, len, &mut items);
    // After a walk that ends well, `items` gives nothing more.
    items.for_each(sources::discard_one);
    walked
}

/// The walk of [`visit_seq`], up to its first error. The items that the
/// walk does not draw are still in `items`. When the sink refuses an
/// element, the item drawn for it is discarded here, because an iterator
/// cannot take an item back.
fn visit_items<S, I>(sink: S, len: Option<usize>, items: &mut I) -> Result<S::Ok, S::Error>
where
    S: TakesSeq,
    I: core::iter::FusedIterator,
    I::Item: Encrypt,
{
    let mut seq = sink.seq(len)?;
    for item in items {
        match seq.element() {
            Ok(element) => {
                item.visit(element)?;
            }
            Err(error) => {
                sources::discard_one(item);
                return Err(error);
            }
        }
    }
    seq.end()
}

/// Walk each `(key, value)` into its own entry sink: the loop every map
/// source writes.
///
/// The walk ends at the first `None` of `entries`.
///
/// # A walk that fails
///
/// The walk visits each value exactly once. A value goes into the sink of
/// its own entry, or into a sink that discards it.
///
/// The walk can fail at `map`, at an entry, inside the walk of a value,
/// or at `end`. After a failure, the walk gives every value that is left
/// to the discarding sink. The value that was drawn for a refused entry
/// goes there too. So every owned scalar among the values is wiped, as a
/// walk that ends well wipes it. The walk returns the first error.
///
/// A key goes to the sink of its entry as a `&str`, and is not wiped. A
/// key is stored in the clear.
///
/// The owned `HashMap` and `BTreeMap` walk in the same way, with keys of
/// their own type. So a map fails in the same way as a sequence.
///
/// # Examples
///
/// ```
/// use std::collections::BTreeMap;
/// use recipher_aead::plaintext::{visit_map, AnySink, Encrypt, EncryptNull, EncryptMap, TakesMap};
///
/// struct Scores(BTreeMap<String, u32>);
///
/// impl EncryptMap for Scores {
///     fn visit_map<S: TakesMap>(self, sink: S) -> Result<S::Ok, S::Error> {
///         let len = Some(self.0.len());
///         visit_map(sink, len, self.0.iter().map(|(name, score)| (name.as_str(), *score)))
///     }
/// }
///
/// impl Encrypt for Scores {
///     fn visit<S: AnySink>(self, sink: S) -> Result<S::Ok, S::Error> {
///         self.visit_map(sink)
///     }
/// }
///
/// impl EncryptNull for Scores {}
/// ```
pub fn visit_map<'k, S, I, P>(sink: S, len: Option<usize>, entries: I) -> Result<S::Ok, S::Error>
where
    S: TakesMap,
    I: IntoIterator<Item = (&'k str, P)>,
    P: Encrypt,
{
    visit_entries(sink, len, entries)
}

/// The walk of [`visit_map`], for a key of any type that is `AsRef<str>`.
/// The owned `HashMap` and `BTreeMap` walk with it, with keys of their own
/// type.
pub(crate) fn visit_entries<S, I, K, P>(
    sink: S,
    len: Option<usize>,
    entries: I,
) -> Result<S::Ok, S::Error>
where
    S: TakesMap,
    I: IntoIterator<Item = (K, P)>,
    K: AsRef<str>,
    P: Encrypt,
{
    // One fused iterator for the walk and for the discard, as in
    // `visit_seq`.
    let mut entries = entries.into_iter().fuse();
    let walked = visit_entries_until_error(sink, len, &mut entries);
    // After a walk that ends well, `entries` gives nothing more.
    entries.for_each(|(_, value)| sources::discard_one(value));
    walked
}

/// The walk of [`visit_entries`], up to its first error. The entries that
/// the walk does not draw are still in `entries`. When the sink refuses an
/// entry, the value drawn for it is discarded here, because an iterator
/// cannot take an entry back.
fn visit_entries_until_error<S, I, K, P>(
    sink: S,
    len: Option<usize>,
    entries: &mut I,
) -> Result<S::Ok, S::Error>
where
    S: TakesMap,
    I: core::iter::FusedIterator<Item = (K, P)>,
    K: AsRef<str>,
    P: Encrypt,
{
    let mut map = sink.map(len)?;
    for (key, value) in entries {
        match map.entry(key.as_ref()) {
            Ok(entry) => {
                value.visit(entry)?;
            }
            Err(error) => {
                sources::discard_one(value);
                return Err(error);
            }
        }
    }
    map.end()
}

#[cfg(test)]
pub(crate) mod record {
    //! A sink that records every call, for tests of sources and of sinks
    //! that forward to other sinks.

    use super::*;

    #[derive(Debug, Clone, PartialEq)]
    pub enum Event {
        Scalar(Option<Logical>, Owned),
        TypedNull(FixedType),
        Seq(Option<usize>),
        Element,
        EndSeq,
        Map(Option<usize>),
        Entry(String),
        EndMap,
        Passthrough,
    }

    /// An owned copy of a physical value, so a recording can outlive the
    /// borrow a source handed over.
    #[derive(Debug, Clone, PartialEq)]
    pub enum Owned {
        Null,
        Bool(bool),
        Int(Int),
        Float(Float),
        Text(String),
        Bytes(Vec<u8>),
    }

    impl From<Physical<'_>> for Owned {
        fn from(v: Physical<'_>) -> Self {
            match v {
                Physical::Null => Owned::Null,
                Physical::Bool(b) => Owned::Bool(b),
                Physical::Int(i) => Owned::Int(i),
                Physical::Float(f) => Owned::Float(f),
                Physical::Text(s) => Owned::Text(s.to_owned()),
                Physical::Bytes(b) => Owned::Bytes(b.to_vec()),
            }
        }
    }

    #[derive(Debug)]
    pub struct RecordError(pub String);

    impl Error for RecordError {
        fn source(error: SourceError) -> Self {
            Self(error.to_string())
        }
    }

    /// Records into a shared log. `Ok` is `()`. It takes every shape.
    pub struct Record<'l>(pub &'l mut Vec<Event>);

    impl Sink for Record<'_> {
        type Ok = ();
        type Error = RecordError;
        type Checked = Self;

        fn checked(self) -> Self {
            self
        }
    }

    impl TakesScalar for Record<'_> {
        fn scalar(self, ty: Option<Logical>, value: Physical<'_>) -> Result<(), RecordError> {
            self.0.push(Event::Scalar(ty, value.into()));
            Ok(())
        }
    }

    impl TakesNull for Record<'_> {
        /// Records the null as the scalar `(None, Physical::Null)`. The two
        /// mean the same.
        fn null(self) -> Result<(), RecordError> {
            self.0.push(Event::Scalar(None, Owned::Null));
            Ok(())
        }

        fn typed_null(self, ty: FixedType) -> Result<(), RecordError> {
            self.0.push(Event::TypedNull(ty));
            Ok(())
        }
    }

    impl TakesSeq for Record<'_> {
        type Seq = Self;

        fn seq(self, len: Option<usize>) -> Result<Self, RecordError> {
            self.0.push(Event::Seq(len));
            Ok(self)
        }
    }

    impl TakesMap for Record<'_> {
        type Map = Self;

        fn map(self, len: Option<usize>) -> Result<Self, RecordError> {
            self.0.push(Event::Map(len));
            Ok(self)
        }
    }

    impl TakesPassthrough for Record<'_> {
        type Passthrough = Self;

        fn passthrough(self) -> Result<Self, RecordError> {
            self.0.push(Event::Passthrough);
            Ok(self)
        }
    }

    impl SeqSink for Record<'_> {
        type Ok = ();
        type Error = RecordError;
        type Element<'s>
            = Record<'s>
        where
            Self: 's;

        fn element(&mut self) -> Result<Record<'_>, RecordError> {
            self.0.push(Event::Element);
            Ok(Record(self.0))
        }

        fn end(self) -> Result<(), RecordError> {
            self.0.push(Event::EndSeq);
            Ok(())
        }
    }

    impl MapSink for Record<'_> {
        type Ok = ();
        type Error = RecordError;
        type Entry<'s>
            = Record<'s>
        where
            Self: 's;

        fn entry(&mut self, key: &str) -> Result<Record<'_>, RecordError> {
            self.0.push(Event::Entry(key.to_owned()));
            Ok(Record(self.0))
        }

        fn end(self) -> Result<(), RecordError> {
            self.0.push(Event::EndMap);
            Ok(())
        }
    }

    /// Walk `p` and return what a sink would have seen.
    pub fn record<P: Encrypt>(p: P) -> Result<Vec<Event>, RecordError> {
        let mut log = Vec::new();
        p.visit(Record(&mut log))?;
        Ok(log)
    }
}
