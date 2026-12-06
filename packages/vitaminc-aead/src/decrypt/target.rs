use vitaminc_protected::{Controlled, Protected};
use zeroize::Zeroize;

use super::DecodeError;
use crate::plaintext::{FixedType, Float, Logical, Physical, Sink};

// Names that the docs in this file link to.
#[cfg(doc)]
use super::sinks::{
    Dict, List, Optional, ProtectedOptional, ScalarProtected, ScalarSink, Wrap, Wrapped,
};

/// Derive [`Decrypt`] for a struct or a fieldless enum: the sink that builds
/// it. A struct reads a map keyed by field name; a fieldless enum reads an
/// int leaf holding the variant's discriminant. Takes the same
/// `#[aead(...)]` attributes as [`Encrypt`](macro@crate::Encrypt).
#[doc(inline)]
pub use vitaminc_aead_derive::Decrypt;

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
/// use vitaminc_aead::decrypt::{Never, TakesScalar};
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
