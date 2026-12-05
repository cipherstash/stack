//! Statically typed decryption as sinks.
//!
//! A type that can be decrypted names the [`Sink`] that builds it
//! ([`Decrypt`]). A scalar target is one function from a scalar, logical
//! plus physical, to the type, or `None` to refuse it ([`FromScalar`]);
//! every such type gets its sink for free. Containers push each child into
//! the parent through the child's own sink.
//!
//! Integer targets read the value, not the width: a `u32` accepts an `i8`
//! leaf holding 34 and refuses one holding -1. The width is a host-fidelity
//! hint. `Option<T>` reads null and `undefined` as `None` and defers
//! anything else to `T`. A typed null (see [`Sink::typed_null`]) is `None`
//! for an `Option<T>` whose `T` reads values of its type
//! ([`Decrypt::reads_null`]); any other target refuses it as the wrong
//! kind, and never reads it as a zero. `HashMap<String, T>` and `BTreeMap<String, T>`
//! read a map, each value through `T`'s sink.
//!
//! [`ScalarTarget`] is implemented for each target that is built from one
//! scalar. Those are the scalar targets and
//! [`OwnedFrame`](crate::OwnedFrame). An `Option`, a `Protected`, and a
//! derived newtype of a scalar target are also built from one scalar.
//!
//! Code that decrypts exactly one leaf bounds its target on `ScalarTarget`.
//! A target that needs a container then does not compile. No one implements
//! `ScalarTarget` directly: a target has it when its sink implements
//! [`TakesScalar`].
//!
//! `Protected<T>` is a target for every `T` that implements
//! [`DecryptProtected`]: any scalar target that can be wiped, and a
//! `Vec<T>` or `Option<T>` of such targets, nested to any depth. A
//! protected target is built inside its wrapper from the start, so a walk
//! that fails part way wipes whatever it had already decoded.
//!
//! A struct's sink is what `#[derive(Decrypt)]` generates, out of the
//! pieces here: a map sink with one slot per field, whose `entry` hands
//! back [`Either`] of the fields' own sinks ([`Forward`] for a sealed
//! field, [`Clear`] for a passthrough one). A newtype's sink is its inner
//! type's, [`Wrapped`] so the result is rewrapped. A field decoded before
//! a later entry is refused is dropped as an ordinary value, so a secret
//! field should be a `Protected<T>`, which wipes itself, whatever the
//! struct around it does.
//!
//! Nothing here knows whether the cipher was sync or async: the opened tree
//! is walked after every await has completed.
//!
//! [`Decrypt`] is re-exported from the crate root.

pub(crate) mod walk;

use core::marker::PhantomData;
use std::collections::{BTreeMap, HashMap};

use vitaminc_protected::{Controlled, Protected};
use zeroize::Zeroize;

use crate::plaintext::{
    EncryptRef, Error, FixedType, Float, Logical, MapSink, Physical, SeqSink, Sink, SourceError,
};
use crate::seal::{AsyncCipher, Cipher, Node};
use crate::IntoAad;
use walk::{decrypt_into, decrypt_into_async, DecryptError};

/// Derive [`Decrypt`] for a struct or a fieldless enum: the sink that builds
/// it. A struct reads a map keyed by field name; a fieldless enum reads an
/// int leaf holding the variant's discriminant. Takes the same
/// `#[aead(...)]` attributes as [`Encrypt`](macro@crate::Encrypt).
#[doc(inline)]
pub use vitaminc_aead_derive::Decrypt;

/// Why a typed target refused what it was given.
///
/// Non-exhaustive, so a target can add refusals without a breaking change.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum DecodeError {
    /// The ciphertext holds something other than the named kind.
    #[error("expected {0}")]
    Expected(&'static str),
    /// A map holds a key the target has no field for.
    #[error("unknown key {0:?}")]
    UnknownKey(String),
    /// A map holds the same key twice.
    #[error("duplicate key {0:?}")]
    DuplicateKey(String),
    /// A map is missing the named field.
    #[error("missing field {0:?}")]
    MissingField(&'static str),
    /// The source stopped the walk (only reachable through a passthrough).
    #[error("source failed: {0}")]
    Source(#[source] SourceError),
}

impl DecodeError {
    /// A map holds `key`, which the target has no field for.
    pub fn unknown_key(key: &str) -> Self {
        Self::UnknownKey(key.to_owned())
    }

    /// A map holds `key` twice.
    pub fn duplicate_key(key: &str) -> Self {
        Self::DuplicateKey(key.to_owned())
    }
}

impl Error for DecodeError {
    fn source(error: SourceError) -> Self {
        Self::Source(error)
    }
}

/// A type that can be decrypted: it names the sink that builds it.
pub trait Decrypt: Sized {
    /// Fresh single-use sink that validates and constructs one value of this type.
    type Sink: Sink<Ok = Self, Error = DecodeError>;

    /// Create an empty target. Implementations must refuse unsupported shapes
    /// and validate all required fields before returning a completed value.
    fn sink() -> Self::Sink;

    /// Whether an `Option<Self>` reads a typed null of `ty` as `None`: for
    /// a scalar target, whether it reads a value of `ty` (see
    /// [`FromScalar::FIXED`]), so a `None` reads back wherever a `Some`
    /// does, a widened field included. `false`, the default, for a target
    /// that is not a scalar, whose `Option` then refuses every typed null.
    fn reads_null(_: FixedType) -> bool {
        false
    }
}

/// Decrypt into `T`.
///
/// Opens all leaves, then builds an owned target through [`Decrypt::sink`].
/// Use `Protected<T>` for secret output whose partial values must be wiped.
///
/// # Errors
///
/// Returns authentication/backend failures, malformed-tree/leaf failures, or
/// [`DecodeError`] when `T` refuses the value. The ciphertext is consumed even
/// on failure. Partially decoded target values are dropped using their own
/// drop behavior; ordinary targets do not acquire zeroization automatically.
pub fn decrypt<'a, T, C, A>(
    cipher: &C,
    node: Node<C::Leaf>,
    aad: A,
) -> Result<T, DecryptError<DecodeError, C::Error>>
where
    T: Decrypt,
    C: Cipher,
    A: IntoAad<'a>,
{
    decrypt_into(cipher, node, aad, T::sink())
}

/// Decrypt into `T` through an async cipher. Gives the same result as
/// [`decrypt`] for the same ciphertext.
///
/// Reports the same categories of errors as [`decrypt`]. All opening awaits
/// finish before the target receives plaintext. Dropping the future drops its
/// owned state but does not guarantee cancellation of remote cipher work.
pub async fn decrypt_async<'a, T, C, A>(
    cipher: &C,
    node: Node<C::Leaf>,
    aad: A,
) -> Result<T, DecryptError<DecodeError, C::Error>>
where
    T: Decrypt,
    C: AsyncCipher,
    A: IntoAad<'a>,
{
    decrypt_into_async(cipher, node, aad, T::sink()).await
}

/// A type that decodes from one scalar.
///
/// # Examples
///
/// A target can accept a narrow domain without accepting every integer.
/// Implementing `FromScalar` supplies its [`Decrypt`] implementation.
///
/// ```
/// use vitaminc_aead::{Decrypt, Encrypt, FromScalar, Int, Logical, Physical};
/// #[derive(Debug, PartialEq)]
/// struct Percent(u8);
/// impl FromScalar for Percent {
///     const EXPECTED: &'static str = "percentage from 0 through 100";
///     fn from_scalar(ty: Option<Logical>, value: Physical<'_>) -> Option<Self> {
///         match (ty, value) {
///             (None, Physical::Int(n)) => {
///                 let n = u8::try_from(n.to_u128()?).ok()?;
///                 (n <= 100).then_some(Percent(n))
///             }
///             _ => None,
///         }
///     }
/// }
/// assert_eq!(42u32.visit(Percent::sink())?, Percent(42));
/// assert!(101u32.visit(Percent::sink()).is_err());
/// assert!(Percent::from_scalar(Some(Logical::Date), Physical::Int(Int::I32(42))).is_none());
/// # Ok::<(), vitaminc_aead::DecodeError>(())
/// ```
pub trait FromScalar: Sized {
    /// What the type is called in a refusal.
    const EXPECTED: &'static str;
    /// A fixed type whose typed null an `Option<Self>` reads as `None`
    /// even though `from_scalar` refuses that type's zero.
    ///
    /// An `Option<Self>` reads a typed null of any type whose zero
    /// `from_scalar` accepts ([`Width::zero`](crate::Width::zero)): every
    /// type it reads a value of, for the built-in targets, so a `u64`
    /// field reads a `u32` field's `None` as it reads its values. Only a
    /// target that refuses zero needs this, to read its own `None`: a
    /// fieldless enum with no variant at zero sets it to its
    /// [`Encrypt::FIXED`](crate::Encrypt::FIXED).
    const FIXED: Option<FixedType> = None;
    /// Convert a physical value with its logical annotation, or return `None`
    /// for a wrong kind, unsupported annotation, or out-of-range value.
    /// The result must own any data copied from the borrowed scalar.
    fn from_scalar(ty: Option<Logical>, value: Physical<'_>) -> Option<Self>;

    /// Decode straight into `Protected`: the seam `Protected<T>`'s target
    /// goes through. The default decodes, then wraps, which leaves no bare
    /// copy for a type that moves by pointer (`String`, `Vec<u8>`) and only
    /// a stack copy of a small scalar. A type that would otherwise pass
    /// through a bare temporary (`[u8; N]`) overrides it to build in place.
    fn from_scalar_protected(ty: Option<Logical>, value: Physical<'_>) -> Option<Protected<Self>>
    where
        Self: Zeroize,
    {
        Self::from_scalar(ty, value).map(Protected::new)
    }
}

/// The sink for any [`FromScalar`] type. Refuses containers and passthrough.
pub struct ScalarSink<T>(PhantomData<T>);

impl<T: FromScalar> Sink for ScalarSink<T> {
    type Ok = T;
    type Error = DecodeError;
    type Seq = Never<T>;
    type Map = Never<T>;

    fn scalar(self, ty: Option<Logical>, v: Physical<'_>) -> Result<T, DecodeError> {
        T::from_scalar(ty, v).ok_or(DecodeError::Expected(T::EXPECTED))
    }

    /// An absent value is not a value, whatever its type.
    fn typed_null(self, _: FixedType) -> Result<T, DecodeError> {
        Err(DecodeError::Expected(T::EXPECTED))
    }

    fn seq(self, _: Option<usize>) -> Result<Never<T>, DecodeError> {
        Err(DecodeError::Expected(T::EXPECTED))
    }

    fn map(self, _: Option<usize>) -> Result<Never<T>, DecodeError> {
        Err(DecodeError::Expected(T::EXPECTED))
    }

    fn passthrough<P: ?Sized + EncryptRef>(self, _: &P) -> Result<T, DecodeError> {
        Err(DecodeError::Expected(T::EXPECTED))
    }
}

impl<T: FromScalar> Decrypt for T {
    type Sink = ScalarSink<T>;
    fn sink() -> ScalarSink<T> {
        ScalarSink(PhantomData)
    }

    /// A typed null of `T::FIXED`, as written or as sealed (a timestamp's
    /// in nanoseconds, see [`sealed_null_type`](crate::leaf::sealed_null_type)),
    /// or of any type whose zero `T` reads.
    fn reads_null(ty: FixedType) -> bool {
        T::FIXED == Some(ty)
            || T::FIXED.map(crate::leaf::sealed_null_type) == Some(ty)
            || T::from_scalar(ty.logical(), ty.width().zero()).is_some()
    }
}

/// A decrypt target that is built from one scalar.
///
/// `ScalarTarget` is the decrypt-side counterpart of
/// [`Scalar`](crate::Scalar). A leaf is one encrypted scalar or one
/// encrypted null. A leaf is never a sequence or a map. So code that
/// decrypts exactly one leaf bounds its target on this trait. A target that
/// needs a sequence or a map then fails to compile.
///
/// With a bound on [`Decrypt`] alone, such a target would compile. The code
/// would then decrypt the leaf and return an error afterwards.
///
/// # How a target gets this trait
///
/// You cannot implement this trait yourself. A sink is the builder that a
/// target names in [`Decrypt::Sink`]. The decrypt code passes each decrypted
/// value to the sink, and the sink builds the target. A target is a
/// `ScalarTarget` when its sink implements [`TakesScalar`].
///
/// So these targets are `ScalarTarget`s with no code of their own:
///
/// - Every [`FromScalar`] type, such as `bool`, the fixed-width integers
///   except `u8`, the floats, `String`, `Vec<u8>`, and `[u8; N]`.
/// - The other `FromScalar` types of this crate: the date, timestamp,
///   decimal, and UUID values. The jiff, `rust_decimal`, and uuid types
///   behind their features are `FromScalar` types too.
/// - A fieldless enum that derives `Decrypt`, and any type of your own that
///   implements `FromScalar`.
/// - A newtype that derives `Decrypt` over a `ScalarTarget`, such as
///   `struct Email(String)`.
/// - `Option<T>` of a `ScalarTarget`. A null leaf builds `None`.
/// - `Protected<T>` of a `FromScalar` type that can be wiped, and
///   `Protected<Option<T>>` of such a type.
/// - [`OwnedFrame`](crate::OwnedFrame). One leaf always builds a frame of
///   one scalar.
///
/// These targets are not `ScalarTarget`s, because each needs a container:
///
/// - A `Vec<T>` other than `Vec<u8>`.
/// - A `HashMap` or a `BTreeMap`.
/// - A struct that derives `Decrypt` with named fields.
/// - A newtype or an `Option` of one of those.
///
/// ```
/// use vitaminc_aead::{Decrypt, Encrypt, OwnedFrame, ScalarTarget};
/// use vitaminc_protected::Protected;
///
/// /// Opens exactly one leaf.
/// fn opens_one_leaf<T: ScalarTarget>() -> T::Sink {
///     T::sink()
/// }
///
/// let _ = opens_one_leaf::<i64>();
/// let _ = opens_one_leaf::<Vec<u8>>();
/// let _ = opens_one_leaf::<Option<String>>();
/// let _ = opens_one_leaf::<Protected<String>>();
/// let _ = opens_one_leaf::<OwnedFrame>();
///
/// // A derived newtype of a scalar is a `ScalarTarget` with no extra code.
/// #[derive(Decrypt, Debug, PartialEq)]
/// struct Email(String);
///
/// let email = "ada@example.com".visit(opens_one_leaf::<Email>())?;
/// assert_eq!(email, Email(String::from("ada@example.com")));
/// # Ok::<(), vitaminc_aead::DecodeError>(())
/// ```
///
/// A `Vec<String>` needs a sequence, so it does not compile:
///
/// ```compile_fail,E0277
/// use vitaminc_aead::ScalarTarget;
/// fn opens_one_leaf<T: ScalarTarget>() {}
/// opens_one_leaf::<Vec<String>>();
/// ```
///
/// A target with a hand-written sink is a `ScalarTarget` when that sink
/// implements [`TakesScalar`].
#[diagnostic::on_unimplemented(
    message = "`{Self}` is not built from one scalar",
    label = "this decrypt target is not a `ScalarTarget`",
    note = "a scalar target is a `FromScalar` type, such as `String`, `i64`, or `Vec<u8>`. An \
            `Option` or a `Protected` of one is a scalar target too. So is a newtype that \
            derives `Decrypt` over one.",
    note = "a sequence, a map, and a struct with named fields each need a container. So none of \
            them is a scalar target.",
    note = "a target with a hand-written sink is a scalar target when that sink implements \
            `TakesScalar`."
)]
pub trait ScalarTarget: Decrypt + sealed::SinkTakesScalar {}

/// The only impl of [`ScalarTarget`]: for a target whose sink implements
/// [`TakesScalar`].
// `do_not_recommend` makes the compiler report a refused target against
// `ScalarTarget`, and name the target. Without the attribute, the compiler
// reports the bound on the sink, and names the sink.
#[diagnostic::do_not_recommend]
impl<T: Decrypt> ScalarTarget for T where T::Sink: TakesScalar {}

mod sealed {
    use super::{Decrypt, TakesScalar};

    /// Stops code outside this crate from implementing
    /// [`ScalarTarget`](super::ScalarTarget).
    ///
    /// The blanket impl of `ScalarTarget` does not stop that alone. Take a
    /// crate that defines a type and the sink of that type, where the sink
    /// does not implement `TakesScalar`. The compiler can prove that the
    /// blanket impl does not apply to that type. So the compiler accepts a
    /// second impl of `ScalarTarget` for the type. The sink that
    /// `#[derive(Decrypt)]` generates for a struct with named fields is such
    /// a sink.
    ///
    /// `SinkTakesScalar` is a supertrait of `ScalarTarget`. Code outside this
    /// module cannot name `SinkTakesScalar`, so that code cannot implement
    /// it. The only impl is for a target whose sink implements `TakesScalar`.
    /// So the compiler rejects the second impl of `ScalarTarget`.
    #[diagnostic::on_unimplemented(
        message = "`ScalarTarget` cannot be implemented for `{Self}`",
        label = "the sink of this target does not implement `TakesScalar`",
        note = "a target is a `ScalarTarget` when its sink, `Decrypt::Sink`, implements \
                `TakesScalar`. No other impl is accepted."
    )]
    pub trait SinkTakesScalar {}

    // `do_not_recommend` makes the compiler report a refused impl of
    // `ScalarTarget` against `SinkTakesScalar`. The message above then says
    // why the impl is refused.
    #[diagnostic::do_not_recommend]
    impl<T: Decrypt> SinkTakesScalar for T where T::Sink: TakesScalar {}
}

/// A sink that builds its value from one scalar.
///
/// A target is a [`ScalarTarget`] when its sink implements this trait. These
/// sinks of this crate implement it, because each reads a scalar:
///
/// - [`ScalarSink`] and [`ScalarProtected`].
/// - [`Optional`] and [`ProtectedOptional`] over a sink that implements it.
/// - [`Wrapped`] and [`Wrap`] over a sink that implements it.
/// - [`OwnedFrameSink`](crate::frame::OwnedFrameSink).
///
/// These sinks do not implement it, because each needs a container:
/// [`List`], [`Dict`], and the protected list. The sink that
/// `#[derive(Decrypt)]` generates for a struct with named fields does not
/// implement it either.
///
/// So a target whose sink is in the first list needs no extra code. The sink
/// of a derived newtype is [`Wrapped`] over the sink of the inner type. That
/// sink implements `TakesScalar` exactly when the inner sink does.
///
/// # A sink written by hand
///
/// Implement this trait only for a sink of your own whose
/// [`scalar`](Sink::scalar) method can succeed. The compiler does not check
/// that. A sink that implements this trait and returns an error for every
/// scalar still compiles. Decrypting into the target of that sink then fails
/// for every leaf.
///
/// ```
/// use vitaminc_aead::typed::{Never, TakesScalar};
/// use vitaminc_aead::{
///     DecodeError, Decrypt, Encrypt, EncryptRef, FixedType, Logical, Physical, ScalarTarget,
///     Sink,
/// };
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
///     type Seq = Never<Flag>;
///     type Map = Never<Flag>;
///
///     fn scalar(self, ty: Option<Logical>, value: Physical<'_>) -> Result<Flag, DecodeError> {
///         match (ty, value) {
///             (None, Physical::Text("yes")) => Ok(Flag(true)),
///             (None, Physical::Text("no")) => Ok(Flag(false)),
///             _ => Err(DecodeError::Expected("flag")),
///         }
///     }
///     fn typed_null(self, _: FixedType) -> Result<Flag, DecodeError> {
///         Err(DecodeError::Expected("flag"))
///     }
///     fn seq(self, _: Option<usize>) -> Result<Never<Flag>, DecodeError> {
///         Err(DecodeError::Expected("flag"))
///     }
///     fn map(self, _: Option<usize>) -> Result<Never<Flag>, DecodeError> {
///         Err(DecodeError::Expected("flag"))
///     }
///     fn passthrough<P: ?Sized + EncryptRef>(self, _: &P) -> Result<Flag, DecodeError> {
///         Err(DecodeError::Expected("flag"))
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
/// // The sink builds a `Flag` from one scalar, so `Flag` is a
/// // `ScalarTarget`.
/// impl TakesScalar for FlagSink {}
///
/// fn opens_one_leaf<T: ScalarTarget>() -> T::Sink {
///     T::sink()
/// }
/// assert_eq!("yes".visit(opens_one_leaf::<Flag>())?, Flag(true));
/// # Ok::<(), DecodeError>(())
/// ```
#[diagnostic::on_unimplemented(
    message = "`{Self}` does not build its value from one scalar",
    label = "this sink does not implement `TakesScalar`",
    note = "the sinks of this crate that read one scalar implement `TakesScalar`. The sinks that \
            need a sequence or a map do not.",
    note = "implement `TakesScalar` for a sink of your own only when its `scalar` method can \
            succeed."
)]
pub trait TakesScalar: Sink {}

impl<T: FromScalar> TakesScalar for ScalarSink<T> {}

/// A sink nothing is ever walked into: the element and entry type of a
/// container sink that hands out none, such as [`Never`] and the map sink
/// of a derived struct with no fields. Uninhabited, so it cannot be built.
pub enum Nothing {}

impl Sink for Nothing {
    type Ok = ();
    type Error = DecodeError;
    type Seq = Never<()>;
    type Map = Never<()>;

    fn scalar(self, _: Option<Logical>, _: Physical<'_>) -> Result<(), DecodeError> {
        match self {}
    }

    fn typed_null(self, _: FixedType) -> Result<(), DecodeError> {
        match self {}
    }

    fn seq(self, _: Option<usize>) -> Result<Never<()>, DecodeError> {
        match self {}
    }

    fn map(self, _: Option<usize>) -> Result<Never<()>, DecodeError> {
        match self {}
    }

    fn passthrough<P: ?Sized + EncryptRef>(self, _: &P) -> Result<(), DecodeError> {
        match self {}
    }
}

/// Container sinks for a target that has none. Never built.
pub enum Never<T> {
    #[doc(hidden)]
    _Never(core::convert::Infallible, PhantomData<T>),
}

impl<T> Never<T> {
    fn absurd<R>(&self) -> R {
        match *self {
            Never::_Never(never, _) => match never {},
        }
    }
}

impl<T> SeqSink for Never<T> {
    type Ok = T;
    type Error = DecodeError;
    type Element<'s>
        = Nothing
    where
        Self: 's;

    fn element(&mut self) -> Result<Nothing, DecodeError> {
        self.absurd()
    }

    fn end(self) -> Result<T, DecodeError> {
        self.absurd()
    }
}

impl<T> MapSink for Never<T> {
    type Ok = T;
    type Error = DecodeError;
    type Entry<'s>
        = Nothing
    where
        Self: 's;

    fn entry(&mut self, _: &str) -> Result<Nothing, DecodeError> {
        self.absurd()
    }

    fn end(self) -> Result<T, DecodeError> {
        self.absurd()
    }
}

macro_rules! int_target {
    ($($ty:ty),* $(,)?) => {
        $(
            impl FromScalar for $ty {
                const EXPECTED: &'static str = stringify!($ty);
                fn from_scalar(ty: Option<Logical>, v: Physical<'_>) -> Option<Self> {
                    match (ty, v) {
                        (None, Physical::Int(i)) => i
                            .to_i128()
                            .and_then(|v| Self::try_from(v).ok())
                            .or_else(|| i.to_u128().and_then(|v| Self::try_from(v).ok())),
                        _ => None,
                    }
                }
            }
        )*
    };
}

// `u8` is not a target for the same reason it is not a source: `Vec<u8>` is
// a byte leaf, and the generic `Vec<T>` sequence target must not overlap it.
int_target!(i8, i16, i32, i64, i128, u16, u32, u64, u128);

impl FromScalar for bool {
    const EXPECTED: &'static str = "bool";
    fn from_scalar(ty: Option<Logical>, v: Physical<'_>) -> Option<Self> {
        match (ty, v) {
            (None, Physical::Bool(b)) => Some(b),
            _ => None,
        }
    }
}

impl FromScalar for f32 {
    const EXPECTED: &'static str = "f32";
    fn from_scalar(ty: Option<Logical>, v: Physical<'_>) -> Option<Self> {
        match (ty, v) {
            (None, Physical::Float(Float::F32(f))) => Some(f),
            _ => None,
        }
    }
}

/// Widening from `f32` is exact, so an `f64` target accepts both widths.
impl FromScalar for f64 {
    const EXPECTED: &'static str = "f64";
    fn from_scalar(ty: Option<Logical>, v: Physical<'_>) -> Option<Self> {
        match (ty, v) {
            (None, Physical::Float(Float::F64(f))) => Some(f),
            (None, Physical::Float(Float::F32(f))) => Some(f.into()),
            _ => None,
        }
    }
}

impl FromScalar for String {
    const EXPECTED: &'static str = "string";
    fn from_scalar(ty: Option<Logical>, v: Physical<'_>) -> Option<Self> {
        match (ty, v) {
            (None, Physical::Text(s)) => Some(s.to_owned()),
            _ => None,
        }
    }
}

/// `Vec<u8>` is a byte leaf, as it is on the source side.
impl FromScalar for Vec<u8> {
    const EXPECTED: &'static str = "bytes";
    fn from_scalar(ty: Option<Logical>, v: Physical<'_>) -> Option<Self> {
        match (ty, v) {
            (None, Physical::Bytes(b)) => Some(b.to_vec()),
            _ => None,
        }
    }
}

impl<const N: usize> FromScalar for [u8; N] {
    const EXPECTED: &'static str = "byte array";
    fn from_scalar(ty: Option<Logical>, v: Physical<'_>) -> Option<Self> {
        match (ty, v) {
            (None, Physical::Bytes(b)) => b.try_into().ok(),
            _ => None,
        }
    }

    /// Built in place inside the wrapper, so the array never passes through a bare temporary.
    /// The wrapper holds the bytes inline, so a later move can still leave an unwiped copy on the stack.
    fn from_scalar_protected(ty: Option<Logical>, v: Physical<'_>) -> Option<Protected<Self>> {
        match (ty, v) {
            (None, Physical::Bytes(b)) if b.len() == N => {
                let mut out = Protected::new([0u8; N]);
                out.risky_inner_mut().copy_from_slice(b);
                Some(out)
            }
            _ => None,
        }
    }
}

#[cfg(feature = "jiff")]
#[cfg_attr(docsrs, doc(cfg(feature = "jiff")))]
mod jiff_targets {
    use super::*;
    use crate::plaintext::kinds::jiff as conv;
    use ::jiff::{civil::Date, Timestamp};

    /// Every date the wire admits: its range is jiff's.
    impl FromScalar for Date {
        const EXPECTED: &'static str = "date";
        fn from_scalar(ty: Option<Logical>, v: Physical<'_>) -> Option<Self> {
            match (ty, v) {
                (Some(Logical::Date), Physical::Int(days)) => conv::date(days),
                _ => None,
            }
        }
    }

    /// Any unit: a JavaScript `Date` in milliseconds decodes as well as a
    /// Rust timestamp in nanoseconds. Every instant the wire admits: its
    /// range is jiff's.
    impl FromScalar for Timestamp {
        const EXPECTED: &'static str = "timestamp";
        fn from_scalar(ty: Option<Logical>, v: Physical<'_>) -> Option<Self> {
            match (ty, v) {
                (Some(Logical::Timestamp(unit)), Physical::Int(count)) => {
                    conv::timestamp(unit, count)
                }
                _ => None,
            }
        }
    }
}

#[cfg(feature = "rust_decimal")]
#[cfg_attr(docsrs, doc(cfg(feature = "rust_decimal")))]
impl FromScalar for rust_decimal::Decimal {
    const EXPECTED: &'static str = "decimal";
    fn from_scalar(ty: Option<Logical>, v: Physical<'_>) -> Option<Self> {
        match (ty, v) {
            (Some(Logical::Decimal { scale }), Physical::Int(mantissa)) => {
                crate::plaintext::kinds::decimal::decimal(scale, mantissa)
            }
            _ => None,
        }
    }
}

#[cfg(feature = "uuid")]
#[cfg_attr(docsrs, doc(cfg(feature = "uuid")))]
impl FromScalar for uuid::Uuid {
    const EXPECTED: &'static str = "uuid";
    fn from_scalar(ty: Option<Logical>, v: Physical<'_>) -> Option<Self> {
        match (ty, v) {
            (Some(Logical::Uuid), Physical::Bytes(b)) => uuid::Uuid::from_slice(b).ok(),
            _ => None,
        }
    }
}

/// Somewhere a finished child goes.
pub trait Put<T> {
    /// Consume this output slot and store the completed child.
    /// This is an immediate write; a later sibling's failure does not undo it.
    fn put(self, value: T);
}

/// The next slot of a sequence.
pub struct Push<'s, T>(pub &'s mut Vec<T>);

impl<T> Put<T> for Push<'_, T> {
    fn put(self, value: T) {
        self.0.push(value);
    }
}

/// A map entry: the key it arrived under.
pub struct Insert<'s, M>(pub &'s mut M, pub String);

impl<T> Put<T> for Insert<'_, HashMap<String, T>> {
    fn put(self, value: T) {
        self.0.insert(self.1, value);
    }
}

impl<T> Put<T> for Insert<'_, BTreeMap<String, T>> {
    fn put(self, value: T) {
        self.0.insert(self.1, value);
    }
}

/// A single slot, such as a struct field.
pub struct Slot<'s, T>(pub &'s mut Option<T>);

impl<T> Put<T> for Slot<'_, T> {
    fn put(self, value: T) {
        *self.0 = Some(value);
    }
}

/// `T`'s own sink, with its result handed to `O` instead of returned.
/// This is how every container decodes a child: `Forward(T::sink(), slot)`.
pub struct Forward<T: Decrypt, O>(pub T::Sink, pub O);

impl<T: Decrypt, O: Put<T>> Sink for Forward<T, O> {
    type Ok = ();
    type Error = DecodeError;
    type Seq = ForwardEnd<T, <T::Sink as Sink>::Seq, O>;
    type Map = ForwardEnd<T, <T::Sink as Sink>::Map, O>;

    fn scalar(self, ty: Option<Logical>, v: Physical<'_>) -> Result<(), DecodeError> {
        self.1.put(self.0.scalar(ty, v)?);
        Ok(())
    }

    fn typed_null(self, ty: FixedType) -> Result<(), DecodeError> {
        self.1.put(self.0.typed_null(ty)?);
        Ok(())
    }

    fn seq(self, len: Option<usize>) -> Result<Self::Seq, DecodeError> {
        Ok(ForwardEnd(self.0.seq(len)?, self.1, PhantomData))
    }

    fn map(self, len: Option<usize>) -> Result<Self::Map, DecodeError> {
        Ok(ForwardEnd(self.0.map(len)?, self.1, PhantomData))
    }

    fn passthrough<P: ?Sized + EncryptRef>(self, value: &P) -> Result<(), DecodeError> {
        self.1.put(self.0.passthrough(value)?);
        Ok(())
    }
}

/// A container sink whose `end` hands its result to `O`.
pub struct ForwardEnd<T, Q, O>(Q, O, PhantomData<T>);

impl<T, Q: SeqSink<Ok = T, Error = DecodeError>, O: Put<T>> SeqSink for ForwardEnd<T, Q, O> {
    type Ok = ();
    type Error = DecodeError;
    type Element<'e>
        = Q::Element<'e>
    where
        Self: 'e;

    fn element(&mut self) -> Result<Self::Element<'_>, DecodeError> {
        self.0.element()
    }

    fn end(self) -> Result<(), DecodeError> {
        self.1.put(self.0.end()?);
        Ok(())
    }
}

impl<T, Q: MapSink<Ok = T, Error = DecodeError>, O: Put<T>> MapSink for ForwardEnd<T, Q, O> {
    type Ok = ();
    type Error = DecodeError;
    type Entry<'e>
        = Q::Entry<'e>
    where
        Self: 'e;

    fn entry(&mut self, key: &str) -> Result<Self::Entry<'_>, DecodeError> {
        self.0.entry(key)
    }

    fn end(self) -> Result<(), DecodeError> {
        self.1.put(self.0.end()?);
        Ok(())
    }
}

/// One of two sinks. The sink a derived struct hands out for an entry is
/// one of its fields' sinks, which have different types, so `entry`
/// returns them as a chain of `Either`s. The two sides share an error;
/// the result is whichever side ran, which nobody reads, since an entry
/// sink writes into its parent. The chain composes through containers:
/// the `Seq` of an `Either` is an `Either` of the two `Seq`s, and so on
/// down.
pub enum Either<L, R> {
    /// Use the left sink and preserve its result as `Left`.
    Left(L),
    /// Use the right sink and preserve its result as `Right`.
    Right(R),
}

impl<L: Sink, R: Sink<Error = L::Error>> Sink for Either<L, R> {
    type Ok = Either<L::Ok, R::Ok>;
    type Error = L::Error;
    type Seq = Either<L::Seq, R::Seq>;
    type Map = Either<L::Map, R::Map>;

    fn scalar(self, ty: Option<Logical>, v: Physical<'_>) -> Result<Self::Ok, Self::Error> {
        match self {
            Either::Left(l) => l.scalar(ty, v).map(Either::Left),
            Either::Right(r) => r.scalar(ty, v).map(Either::Right),
        }
    }

    fn typed_null(self, ty: FixedType) -> Result<Self::Ok, Self::Error> {
        match self {
            Either::Left(l) => l.typed_null(ty).map(Either::Left),
            Either::Right(r) => r.typed_null(ty).map(Either::Right),
        }
    }

    fn seq(self, len: Option<usize>) -> Result<Self::Seq, Self::Error> {
        match self {
            Either::Left(l) => l.seq(len).map(Either::Left),
            Either::Right(r) => r.seq(len).map(Either::Right),
        }
    }

    fn map(self, len: Option<usize>) -> Result<Self::Map, Self::Error> {
        match self {
            Either::Left(l) => l.map(len).map(Either::Left),
            Either::Right(r) => r.map(len).map(Either::Right),
        }
    }

    fn passthrough<P: ?Sized + EncryptRef>(self, value: &P) -> Result<Self::Ok, Self::Error> {
        match self {
            Either::Left(l) => l.passthrough(value).map(Either::Left),
            Either::Right(r) => r.passthrough(value).map(Either::Right),
        }
    }
}

impl<L: SeqSink, R: SeqSink<Error = L::Error>> SeqSink for Either<L, R> {
    type Ok = Either<L::Ok, R::Ok>;
    type Error = L::Error;
    type Element<'s>
        = Either<L::Element<'s>, R::Element<'s>>
    where
        Self: 's;

    fn element(&mut self) -> Result<Self::Element<'_>, Self::Error> {
        match self {
            Either::Left(l) => l.element().map(Either::Left),
            Either::Right(r) => r.element().map(Either::Right),
        }
    }

    fn end(self) -> Result<Self::Ok, Self::Error> {
        match self {
            Either::Left(l) => l.end().map(Either::Left),
            Either::Right(r) => r.end().map(Either::Right),
        }
    }
}

impl<L: MapSink, R: MapSink<Error = L::Error>> MapSink for Either<L, R> {
    type Ok = Either<L::Ok, R::Ok>;
    type Error = L::Error;
    type Entry<'s>
        = Either<L::Entry<'s>, R::Entry<'s>>
    where
        Self: 's;

    fn entry(&mut self, key: &str) -> Result<Self::Entry<'_>, Self::Error> {
        match self {
            Either::Left(l) => l.entry(key).map(Either::Left),
            Either::Right(r) => r.entry(key).map(Either::Right),
        }
    }

    fn end(self) -> Result<Self::Ok, Self::Error> {
        match self {
            Either::Left(l) => l.end().map(Either::Left),
            Either::Right(r) => r.end().map(Either::Right),
        }
    }
}

/// A passthrough target: `T` built from a subtree that travelled in the
/// clear, with the result handed to `O`. A derived struct uses it for a
/// `#[aead(passthrough)]` field. The subtree is walked into `T`'s own sink,
/// so it decodes exactly as a sealed `T` would; what it refuses is a
/// sealed value where a passthrough was expected, since the two are not
/// interchangeable. Nothing here is authenticated.
pub struct Clear<T: Decrypt, O>(O, PhantomData<T>);

impl<T: Decrypt, O: Put<T>> Clear<T, O> {
    /// Create a passthrough-only target that writes a successfully decoded `T` to `out`.
    pub fn new(out: O) -> Self {
        Self(out, PhantomData)
    }
}

impl<T: Decrypt, O: Put<T>> Sink for Clear<T, O> {
    type Ok = ();
    type Error = DecodeError;
    type Seq = Never<()>;
    type Map = Never<()>;

    fn scalar(self, _: Option<Logical>, _: Physical<'_>) -> Result<(), DecodeError> {
        Err(DecodeError::Expected("passthrough"))
    }

    fn typed_null(self, _: FixedType) -> Result<(), DecodeError> {
        Err(DecodeError::Expected("passthrough"))
    }

    fn seq(self, _: Option<usize>) -> Result<Never<()>, DecodeError> {
        Err(DecodeError::Expected("passthrough"))
    }

    fn map(self, _: Option<usize>) -> Result<Never<()>, DecodeError> {
        Err(DecodeError::Expected("passthrough"))
    }

    fn passthrough<P: ?Sized + EncryptRef>(self, value: &P) -> Result<(), DecodeError> {
        self.0.put(value.visit_ref(T::sink())?);
        Ok(())
    }
}

/// A conversion applied to a sink's result: what a newtype's sink does to
/// its inner type's result. Fallible, so a newtype whose conversion can
/// refuse a value (a length-checked string, say) is one `Rewrap` impl, with
/// the refusal reported as a [`DecodeError`].
pub trait Rewrap<T> {
    /// Owned value produced after conversion from the inner sink's result.
    type Output;
    /// Convert the decoded value, returning [`DecodeError`] if its invariants
    /// are not met. The input is consumed on both success and failure.
    fn rewrap(value: T) -> Result<Self::Output, DecodeError>;
}

/// `S` with its result passed through `W`. A derived newtype's sink is
/// `Wrapped<Inner::Sink, W>` for a `W` that rewraps the inner value.
pub struct Wrapped<S, W>(S, PhantomData<W>);

impl<S, W> Wrapped<S, W> {
    /// Wrap a sink so completed scalar or container output is converted by `W`.
    pub fn new(sink: S) -> Self {
        Self(sink, PhantomData)
    }
}

impl<S: Sink<Error = DecodeError>, W: Rewrap<S::Ok>> Sink for Wrapped<S, W> {
    type Ok = W::Output;
    type Error = DecodeError;
    type Seq = WrappedEnd<S::Seq, W>;
    type Map = WrappedEnd<S::Map, W>;

    fn scalar(self, ty: Option<Logical>, v: Physical<'_>) -> Result<W::Output, DecodeError> {
        self.0.scalar(ty, v).and_then(W::rewrap)
    }

    fn typed_null(self, ty: FixedType) -> Result<W::Output, DecodeError> {
        self.0.typed_null(ty).and_then(W::rewrap)
    }

    fn seq(self, len: Option<usize>) -> Result<Self::Seq, DecodeError> {
        Ok(WrappedEnd(self.0.seq(len)?, PhantomData))
    }

    fn map(self, len: Option<usize>) -> Result<Self::Map, DecodeError> {
        Ok(WrappedEnd(self.0.map(len)?, PhantomData))
    }

    fn passthrough<P: ?Sized + EncryptRef>(self, value: &P) -> Result<W::Output, DecodeError> {
        self.0.passthrough(value).and_then(W::rewrap)
    }
}

/// `Wrapped` passes a scalar to the inner sink and rewraps the result. So
/// `Wrapped` builds its value from one scalar exactly when the inner sink
/// does. That is why a derived newtype of a scalar target is a scalar
/// target.
impl<S: Sink<Error = DecodeError> + TakesScalar, W: Rewrap<S::Ok>> TakesScalar for Wrapped<S, W> {}

/// A container sink whose `end` passes its result through `W`.
pub struct WrappedEnd<Q, W>(Q, PhantomData<W>);

impl<Q: SeqSink<Error = DecodeError>, W: Rewrap<Q::Ok>> SeqSink for WrappedEnd<Q, W> {
    type Ok = W::Output;
    type Error = DecodeError;
    type Element<'e>
        = Q::Element<'e>
    where
        Self: 'e;

    fn element(&mut self) -> Result<Self::Element<'_>, DecodeError> {
        self.0.element()
    }

    fn end(self) -> Result<W::Output, DecodeError> {
        self.0.end().and_then(W::rewrap)
    }
}

impl<Q: MapSink<Error = DecodeError>, W: Rewrap<Q::Ok>> MapSink for WrappedEnd<Q, W> {
    type Ok = W::Output;
    type Error = DecodeError;
    type Entry<'e>
        = Q::Entry<'e>
    where
        Self: 'e;

    fn entry(&mut self, key: &str) -> Result<Self::Entry<'_>, DecodeError> {
        self.0.entry(key)
    }

    fn end(self) -> Result<W::Output, DecodeError> {
        self.0.end().and_then(W::rewrap)
    }
}

/// `Vec<T>`: a sequence, each element decoded by `T`'s sink.
pub struct List<T>(PhantomData<T>);

impl<T: Decrypt> Sink for List<T> {
    type Ok = Vec<T>;
    type Error = DecodeError;
    type Seq = ListSeq<T>;
    type Map = Never<Vec<T>>;

    fn scalar(self, _: Option<Logical>, _: Physical<'_>) -> Result<Vec<T>, DecodeError> {
        Err(DecodeError::Expected("sequence"))
    }

    fn typed_null(self, _: FixedType) -> Result<Vec<T>, DecodeError> {
        Err(DecodeError::Expected("sequence"))
    }

    fn seq(self, len: Option<usize>) -> Result<ListSeq<T>, DecodeError> {
        Ok(ListSeq(Vec::with_capacity(len.unwrap_or(0).min(1024))))
    }

    fn map(self, _: Option<usize>) -> Result<Never<Vec<T>>, DecodeError> {
        Err(DecodeError::Expected("sequence"))
    }

    fn passthrough<P: ?Sized + EncryptRef>(self, _: &P) -> Result<Vec<T>, DecodeError> {
        Err(DecodeError::Expected("sequence"))
    }
}

/// In-progress typed sequence produced by [`List`].
/// Each completed child is appended in order; errors drop collected values
/// according to their own drop behavior. Use protected targets for secrets.
pub struct ListSeq<T>(Vec<T>);

impl<T: Decrypt> SeqSink for ListSeq<T> {
    type Ok = Vec<T>;
    type Error = DecodeError;
    type Element<'s>
        = Forward<T, Push<'s, T>>
    where
        Self: 's;

    fn element(&mut self) -> Result<Self::Element<'_>, DecodeError> {
        Ok(Forward(T::sink(), Push(&mut self.0)))
    }

    fn end(self) -> Result<Vec<T>, DecodeError> {
        Ok(self.0)
    }
}

impl<T: Decrypt> Decrypt for Vec<T> {
    type Sink = List<T>;
    fn sink() -> List<T> {
        List(PhantomData)
    }
}

/// `HashMap<String, T>` and `BTreeMap<String, T>`: a map, each value
/// decoded by `T`'s sink. The walk has already refused repeated keys.
pub struct Dict<M>(PhantomData<M>);

/// The entries of a [`Dict`].
pub struct DictEntries<M>(M);

macro_rules! dict_target {
    ($($map:ident),*) => {
        $(
            impl<T: Decrypt> Sink for Dict<$map<String, T>> {
                type Ok = $map<String, T>;
                type Error = DecodeError;
                type Seq = Never<$map<String, T>>;
                type Map = DictEntries<$map<String, T>>;

                fn scalar(self, _: Option<Logical>, _: Physical<'_>) -> Result<Self::Ok, DecodeError> {
                    Err(DecodeError::Expected("map"))
                }

                fn typed_null(self, _: FixedType) -> Result<Self::Ok, DecodeError> {
                    Err(DecodeError::Expected("map"))
                }

                fn seq(self, _: Option<usize>) -> Result<Self::Seq, DecodeError> {
                    Err(DecodeError::Expected("map"))
                }

                fn map(self, _: Option<usize>) -> Result<Self::Map, DecodeError> {
                    Ok(DictEntries($map::new()))
                }

                fn passthrough<P: ?Sized + EncryptRef>(self, _: &P) -> Result<Self::Ok, DecodeError> {
                    Err(DecodeError::Expected("map"))
                }
            }

            impl<T: Decrypt> MapSink for DictEntries<$map<String, T>> {
                type Ok = $map<String, T>;
                type Error = DecodeError;
                type Entry<'s>
                    = Forward<T, Insert<'s, $map<String, T>>>
                where
                    Self: 's;

                fn entry(&mut self, key: &str) -> Result<Self::Entry<'_>, DecodeError> {
                    Ok(Forward(T::sink(), Insert(&mut self.0, key.to_owned())))
                }

                fn end(self) -> Result<Self::Ok, DecodeError> {
                    Ok(self.0)
                }
            }

            impl<T: Decrypt> Decrypt for $map<String, T> {
                type Sink = Dict<$map<String, T>>;
                fn sink() -> Self::Sink {
                    Dict(PhantomData)
                }
            }
        )*
    };
}

dict_target!(HashMap, BTreeMap);

/// `Option<T>`: null and `undefined` are `None`; anything else is `T`.
/// A typed null is `None` if `T` reads values of its type
/// ([`Decrypt::reads_null`]), and otherwise refused by `T`'s sink as the
/// wrong kind.
///
/// Since `None` is written as null, `Option<Option<T>>` cannot tell
/// `Some(None)` from `None`: both read back as `None`.
pub struct Optional<T: Decrypt>(T::Sink);

impl<T: Decrypt> Sink for Optional<T> {
    type Ok = Option<T>;
    type Error = DecodeError;
    type Seq = Some_<T, <T::Sink as Sink>::Seq>;
    type Map = Some_<T, <T::Sink as Sink>::Map>;

    fn scalar(self, ty: Option<Logical>, v: Physical<'_>) -> Result<Option<T>, DecodeError> {
        match (ty, v) {
            (None | Some(Logical::Undefined), Physical::Null) => Ok(None),
            _ => self.0.scalar(ty, v).map(Some),
        }
    }

    fn typed_null(self, ty: FixedType) -> Result<Option<T>, DecodeError> {
        if T::reads_null(ty) {
            return Ok(None);
        }
        self.0.typed_null(ty).map(Some)
    }

    fn seq(self, len: Option<usize>) -> Result<Self::Seq, DecodeError> {
        Ok(Some_(self.0.seq(len)?, PhantomData))
    }

    fn map(self, len: Option<usize>) -> Result<Self::Map, DecodeError> {
        Ok(Some_(self.0.map(len)?, PhantomData))
    }

    fn passthrough<P: ?Sized + EncryptRef>(self, value: &P) -> Result<Option<T>, DecodeError> {
        self.0.passthrough(value).map(Some)
    }
}

/// A container sink whose result is wrapped in `Some`.
pub struct Some_<T, Q>(Q, PhantomData<T>);

impl<T, Q: SeqSink<Ok = T, Error = DecodeError>> SeqSink for Some_<T, Q> {
    type Ok = Option<T>;
    type Error = DecodeError;
    type Element<'e>
        = Q::Element<'e>
    where
        Self: 'e;

    fn element(&mut self) -> Result<Self::Element<'_>, DecodeError> {
        self.0.element()
    }

    fn end(self) -> Result<Option<T>, DecodeError> {
        self.0.end().map(Some)
    }
}

impl<T, Q: MapSink<Ok = T, Error = DecodeError>> MapSink for Some_<T, Q> {
    type Ok = Option<T>;
    type Error = DecodeError;
    type Entry<'e>
        = Q::Entry<'e>
    where
        Self: 'e;

    fn entry(&mut self, key: &str) -> Result<Self::Entry<'_>, DecodeError> {
        self.0.entry(key)
    }

    fn end(self) -> Result<Option<T>, DecodeError> {
        self.0.end().map(Some)
    }
}

impl<T: Decrypt> Decrypt for Option<T> {
    type Sink = Optional<T>;
    fn sink() -> Optional<T> {
        Optional(T::sink())
    }

    fn reads_null(ty: FixedType) -> bool {
        T::reads_null(ty)
    }
}

/// A null builds `None`. Any other scalar builds `Some` of the value that
/// the sink of `T` builds.
impl<T: Decrypt> TakesScalar for Optional<T> where T::Sink: TakesScalar {}

/// A type that can be decrypted straight into `Protected<Self>`: it names
/// the sink that builds the wrapped value.
///
/// This is what makes `Protected<T>` a target. Scalars build in place
/// through [`FromScalar::from_scalar_protected`]; `Vec<T>` and `Option<T>`
/// build inside the wrapper from the first element, so a failure part way
/// wipes what was already decoded. A struct target opts in with its own
/// impl (the orphan rule lets the crate that defines the struct write it).
pub trait DecryptProtected: Decrypt + Zeroize {
    /// Sink that builds inside a protected wrapper and wipes partial values on failure.
    type ProtectedSink: Sink<Ok = Protected<Self>, Error = DecodeError>;
    /// Create the protected target. Implementations must keep partially decoded
    /// secrets protected throughout construction, including error paths.
    fn protected_sink() -> Self::ProtectedSink;
}

impl<T: DecryptProtected> Decrypt for Protected<T> {
    type Sink = T::ProtectedSink;
    fn sink() -> T::ProtectedSink {
        T::protected_sink()
    }

    fn reads_null(ty: FixedType) -> bool {
        T::reads_null(ty)
    }
}

/// Any scalar target that can be wiped, read into `Protected`. A heap
/// type (`String`, `Vec<u8>`) is copied once, into the wrapper's buffer.
/// An inline type (an integer, `[u8; N]`) moves by value, so a move can
/// leave an unwiped copy on the stack. The opened leaf's buffer is wiped
/// when it drops.
impl<T: FromScalar + Zeroize> DecryptProtected for T {
    type ProtectedSink = ScalarProtected<T>;
    fn protected_sink() -> ScalarProtected<T> {
        ScalarProtected(PhantomData)
    }
}

/// The sink for `Protected<T>` of a [`FromScalar`] type. Refuses
/// containers and passthrough, as [`ScalarSink`] does.
pub struct ScalarProtected<T>(PhantomData<T>);

impl<T: FromScalar + Zeroize> TakesScalar for ScalarProtected<T> {}

impl<T: FromScalar + Zeroize> Sink for ScalarProtected<T> {
    type Ok = Protected<T>;
    type Error = DecodeError;
    type Seq = Never<Protected<T>>;
    type Map = Never<Protected<T>>;

    fn scalar(self, ty: Option<Logical>, v: Physical<'_>) -> Result<Protected<T>, DecodeError> {
        T::from_scalar_protected(ty, v).ok_or(DecodeError::Expected(T::EXPECTED))
    }

    fn typed_null(self, _: FixedType) -> Result<Protected<T>, DecodeError> {
        Err(DecodeError::Expected(T::EXPECTED))
    }

    fn seq(self, _: Option<usize>) -> Result<Self::Seq, DecodeError> {
        Err(DecodeError::Expected(T::EXPECTED))
    }

    fn map(self, _: Option<usize>) -> Result<Self::Map, DecodeError> {
        Err(DecodeError::Expected(T::EXPECTED))
    }

    fn passthrough<P: ?Sized + EncryptRef>(self, _: &P) -> Result<Protected<T>, DecodeError> {
        Err(DecodeError::Expected(T::EXPECTED))
    }
}

/// `Protected<Vec<T>>`: a sequence built inside the wrapper, each element
/// decoded by `Protected<T>`'s sink, so nested containers are protected
/// too.
///
/// `T` needs [`DecryptProtected`], as `Vec<T>` needs [`Decrypt`]; neither
/// covers `u8`, so this does not overlap `Vec<u8>`, the byte leaf.
impl<T: DecryptProtected> DecryptProtected for Vec<T> {
    type ProtectedSink = ProtectedList<T>;
    fn protected_sink() -> ProtectedList<T> {
        ProtectedList(PhantomData)
    }
}

/// The sink for `Protected<Vec<T>>`.
pub struct ProtectedList<T>(PhantomData<T>);

impl<T: DecryptProtected> Sink for ProtectedList<T> {
    type Ok = Protected<Vec<T>>;
    type Error = DecodeError;
    type Seq = ProtectedListSeq<T>;
    type Map = Never<Protected<Vec<T>>>;

    fn scalar(self, _: Option<Logical>, _: Physical<'_>) -> Result<Self::Ok, DecodeError> {
        Err(DecodeError::Expected("sequence"))
    }

    fn typed_null(self, _: FixedType) -> Result<Self::Ok, DecodeError> {
        Err(DecodeError::Expected("sequence"))
    }

    fn seq(self, len: Option<usize>) -> Result<ProtectedListSeq<T>, DecodeError> {
        let items = Vec::with_capacity(len.unwrap_or(0).min(1024));
        Ok(ProtectedListSeq(Protected::new(items)))
    }

    fn map(self, _: Option<usize>) -> Result<Self::Map, DecodeError> {
        Err(DecodeError::Expected("sequence"))
    }

    fn passthrough<P: ?Sized + EncryptRef>(self, _: &P) -> Result<Self::Ok, DecodeError> {
        Err(DecodeError::Expected("sequence"))
    }
}

/// The elements of a [`ProtectedList`], kept inside the wrapper. Dropped
/// part way, it zeroizes every element decoded so far.
pub struct ProtectedListSeq<T: Zeroize>(Protected<Vec<T>>);

impl<T: DecryptProtected> SeqSink for ProtectedListSeq<T> {
    type Ok = Protected<Vec<T>>;
    type Error = DecodeError;
    type Element<'s>
        = Forward<Protected<T>, ProtectedPush<'s, T>>
    where
        Self: 's;

    fn element(&mut self) -> Result<Self::Element<'_>, DecodeError> {
        Ok(Forward(
            T::protected_sink(),
            ProtectedPush(self.0.risky_inner_mut()),
        ))
    }

    fn end(self) -> Result<Protected<Vec<T>>, DecodeError> {
        Ok(self.0)
    }
}

/// The next slot of a protected sequence. A full vector grows into a new
/// buffer and wipes the old one, since a `Vec` that regrows by itself
/// frees its old buffer with the elements' bytes still in it.
pub struct ProtectedPush<'s, T: Zeroize>(&'s mut Vec<T>);

impl<T: Zeroize> Put<Protected<T>> for ProtectedPush<'_, T> {
    fn put(self, value: Protected<T>) {
        if self.0.len() == self.0.capacity() {
            let mut grown = Vec::with_capacity(self.0.capacity().max(4) * 2);
            grown.append(self.0);
            // `append` moved the elements out; wipe the bytes they left.
            self.0.zeroize();
            *self.0 = grown;
        }
        self.0.push(value.risky_unwrap());
    }
}

/// `Protected<Option<T>>`: null and `undefined` are `None`; anything else
/// is built by `Protected<T>`'s sink and moved into the wrapper's `Some`.
impl<T: DecryptProtected> DecryptProtected for Option<T> {
    type ProtectedSink = ProtectedOptional<T>;
    fn protected_sink() -> ProtectedOptional<T> {
        ProtectedOptional(T::protected_sink())
    }
}

/// The sink for `Protected<Option<T>>`.
pub struct ProtectedOptional<T: DecryptProtected>(T::ProtectedSink);

/// A null builds a protected `None`. Any other scalar builds a protected
/// `Some` of the value that the protected sink of `T` builds.
impl<T: DecryptProtected> TakesScalar for ProtectedOptional<T> where T::ProtectedSink: TakesScalar {}

impl<T: DecryptProtected> Sink for ProtectedOptional<T> {
    type Ok = Protected<Option<T>>;
    type Error = DecodeError;
    type Seq = SomeProtected<T, <T::ProtectedSink as Sink>::Seq>;
    type Map = SomeProtected<T, <T::ProtectedSink as Sink>::Map>;

    fn scalar(self, ty: Option<Logical>, v: Physical<'_>) -> Result<Self::Ok, DecodeError> {
        match (ty, v) {
            (None | Some(Logical::Undefined), Physical::Null) => Ok(Protected::new(None)),
            _ => self.0.scalar(ty, v).map(some),
        }
    }

    fn typed_null(self, ty: FixedType) -> Result<Self::Ok, DecodeError> {
        if T::reads_null(ty) {
            return Ok(Protected::new(None));
        }
        self.0.typed_null(ty).map(some)
    }

    fn seq(self, len: Option<usize>) -> Result<Self::Seq, DecodeError> {
        Ok(SomeProtected(self.0.seq(len)?, PhantomData))
    }

    fn map(self, len: Option<usize>) -> Result<Self::Map, DecodeError> {
        Ok(SomeProtected(self.0.map(len)?, PhantomData))
    }

    fn passthrough<P: ?Sized + EncryptRef>(self, value: &P) -> Result<Self::Ok, DecodeError> {
        self.0.passthrough(value).map(some)
    }
}

/// Move a protected value into a protected `Some`.
fn some<T: Zeroize>(value: Protected<T>) -> Protected<Option<T>> {
    value.map(Some)
}

/// Any sink, with its result moved into `Protected` when it is done: the
/// simplest [`DecryptProtected`] sink for a struct target, as
/// `Wrap(MyStruct::sink())`.
///
/// The value is built bare and wrapped at the end, so a walk that fails
/// part way drops what it had built without wiping it. A target that holds
/// secrets in its own fields can do better by building each field inside
/// its own wrapper, as [`ProtectedList`] does.
pub struct Wrap<S>(pub S);

impl<S> Sink for Wrap<S>
where
    S: Sink<Error = DecodeError>,
    S::Ok: Zeroize,
{
    type Ok = Protected<S::Ok>;
    type Error = DecodeError;
    type Seq = WrapEnd<S::Seq>;
    type Map = WrapEnd<S::Map>;

    fn scalar(self, ty: Option<Logical>, v: Physical<'_>) -> Result<Self::Ok, DecodeError> {
        self.0.scalar(ty, v).map(Protected::new)
    }

    fn typed_null(self, ty: FixedType) -> Result<Self::Ok, DecodeError> {
        self.0.typed_null(ty).map(Protected::new)
    }

    fn seq(self, len: Option<usize>) -> Result<Self::Seq, DecodeError> {
        Ok(WrapEnd(self.0.seq(len)?))
    }

    fn map(self, len: Option<usize>) -> Result<Self::Map, DecodeError> {
        Ok(WrapEnd(self.0.map(len)?))
    }

    fn passthrough<P: ?Sized + EncryptRef>(self, value: &P) -> Result<Self::Ok, DecodeError> {
        self.0.passthrough(value).map(Protected::new)
    }
}

/// `Wrap` passes a scalar to the inner sink and moves the result into
/// `Protected`. So `Wrap` builds its value from one scalar exactly when the
/// inner sink does.
impl<S> TakesScalar for Wrap<S>
where
    S: Sink<Error = DecodeError> + TakesScalar,
    S::Ok: Zeroize,
{
}

/// A container sink whose result is moved into `Protected` at its end.
pub struct WrapEnd<Q>(Q);

impl<Q> SeqSink for WrapEnd<Q>
where
    Q: SeqSink<Error = DecodeError>,
    Q::Ok: Zeroize,
{
    type Ok = Protected<Q::Ok>;
    type Error = DecodeError;
    type Element<'e>
        = Q::Element<'e>
    where
        Self: 'e;

    fn element(&mut self) -> Result<Self::Element<'_>, DecodeError> {
        self.0.element()
    }

    fn end(self) -> Result<Self::Ok, DecodeError> {
        self.0.end().map(Protected::new)
    }
}

impl<Q> MapSink for WrapEnd<Q>
where
    Q: MapSink<Error = DecodeError>,
    Q::Ok: Zeroize,
{
    type Ok = Protected<Q::Ok>;
    type Error = DecodeError;
    type Entry<'e>
        = Q::Entry<'e>
    where
        Self: 'e;

    fn entry(&mut self, key: &str) -> Result<Self::Entry<'_>, DecodeError> {
        self.0.entry(key)
    }

    fn end(self) -> Result<Self::Ok, DecodeError> {
        self.0.end().map(Protected::new)
    }
}

/// A container sink whose protected result is moved into a protected
/// `Some`.
pub struct SomeProtected<T, Q>(Q, PhantomData<T>);

impl<T, Q> SeqSink for SomeProtected<T, Q>
where
    T: Zeroize,
    Q: SeqSink<Ok = Protected<T>, Error = DecodeError>,
{
    type Ok = Protected<Option<T>>;
    type Error = DecodeError;
    type Element<'e>
        = Q::Element<'e>
    where
        Self: 'e;

    fn element(&mut self) -> Result<Self::Element<'_>, DecodeError> {
        self.0.element()
    }

    fn end(self) -> Result<Protected<Option<T>>, DecodeError> {
        self.0.end().map(some)
    }
}

impl<T, Q> MapSink for SomeProtected<T, Q>
where
    T: Zeroize,
    Q: MapSink<Ok = Protected<T>, Error = DecodeError>,
{
    type Ok = Protected<Option<T>>;
    type Error = DecodeError;
    type Entry<'e>
        = Q::Entry<'e>
    where
        Self: 'e;

    fn entry(&mut self, key: &str) -> Result<Self::Entry<'_>, DecodeError> {
        self.0.entry(key)
    }

    fn end(self) -> Result<Protected<Option<T>>, DecodeError> {
        self.0.end().map(some)
    }
}

#[cfg(test)]
mod tests;
