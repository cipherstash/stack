//! [`Checked`]: a sink of one shape, as a sink that accepts every shape.

use core::marker::PhantomData;

use crate::decrypt::Never;
use crate::plaintext::{
    Error, FixedType, Logical, Physical, Shape, Sink, TakesMap, TakesNull, TakesPassthrough,
    TakesScalar, TakesSeq,
};

/// A sink of one shape, as a sink that accepts every shape. It hands the
/// shape that the sink takes to the sink, and refuses every other shape
/// when the code runs.
///
/// A sink of one shape names this type in [`Sink::Checked`]. The sink of an
/// element or of an entry accepts every shape, because the compiler does
/// not know the shape of each value there. So a container hands each child
/// to `checked()` of the sink that builds it.
///
/// `M` is a marker for the shape that the sink takes:
///
/// | Marker | The sink takes | It refuses |
/// |---|---|---|
/// | [`ScalarOnly`] | A scalar | A typed null, a sequence, a map, a subtree in the clear |
/// | [`ScalarOrNullOnly`] | A scalar or a null | A sequence, a map, a subtree in the clear |
/// | [`SeqOnly`] | A sequence | Every other shape |
/// | [`MapOnly`] | A map | Every other shape |
/// | [`PassthroughOnly`] | A subtree in the clear | Every other shape |
///
/// A sink that takes a scalar but not a null still receives an untyped
/// null. `Checked` passes the null to the sink as the scalar
/// `(None, Physical::Null)`. The two mean the same. [`ScalarOnly`]
/// refuses a typed null.
///
/// # The refusal
///
/// [`new`](Checked::new) refuses with [`Error::wrong_shape`].
/// [`refusing`](Checked::refusing) takes the refusal from the sink, for a
/// sink that has a reason of its own:
///
/// ```
/// use recipher_aead::plaintext::{Checked, ScalarOnly, Sink, TakesScalar, TakesSeq};
/// use recipher_aead::{DecodeError, Logical, Physical};
///
/// struct Flag;
///
/// impl Sink for Flag {
///     type Ok = bool;
///     type Error = DecodeError;
///     type Checked = Checked<Self, ScalarOnly>;
///
///     fn checked(self) -> Self::Checked {
///         Checked::refusing(self, |_| DecodeError::Expected("flag"))
///     }
/// }
///
/// impl TakesScalar for Flag {
///     fn scalar(self, _: Option<Logical>, value: Physical<'_>) -> Result<bool, DecodeError> {
///         match value {
///             Physical::Bool(flag) => Ok(flag),
///             _ => Err(DecodeError::Expected("flag")),
///         }
///     }
/// }
///
/// let refused = Flag.checked().seq(None);
/// assert!(matches!(refused, Err(DecodeError::Expected("flag"))));
/// ```
pub struct Checked<S: Sink, M> {
    sink: S,
    refuse: fn(Shape) -> S::Error,
    marker: PhantomData<M>,
}

/// The marker of a [`Checked`] sink that takes a scalar.
pub enum ScalarOnly {}
/// The marker of a [`Checked`] sink that takes a scalar or a null.
pub enum ScalarOrNullOnly {}
/// The marker of a [`Checked`] sink that takes a sequence.
pub enum SeqOnly {}
/// The marker of a [`Checked`] sink that takes a map.
pub enum MapOnly {}
/// The marker of a [`Checked`] sink that takes a subtree in the clear.
pub enum PassthroughOnly {}

impl<S: Sink, M> Checked<S, M> {
    /// `sink`, with `refuse` as the error for a shape that it does not
    /// take. `refuse` is given the shape that was found.
    pub fn refusing(sink: S, refuse: fn(Shape) -> S::Error) -> Self {
        Self {
            sink,
            refuse,
            marker: PhantomData,
        }
    }

    fn refused<T>(self, found: Shape) -> Result<T, S::Error> {
        Err((self.refuse)(found))
    }
}

macro_rules! checked {
    ($marker:ident, $expected:expr, [$($takes:ident),+]) => {
        impl<S: $($takes +)+ Sink> Checked<S, $marker> {
            /// `sink`, with [`Error::wrong_shape`] as the error for a shape
            /// that it does not take.
            pub fn new(sink: S) -> Self {
                Self::refusing(sink, |found| S::Error::wrong_shape($expected, found))
            }
        }

        impl<S: $($takes +)+ Sink> Sink for Checked<S, $marker> {
            type Ok = S::Ok;
            type Error = S::Error;
            type Checked = Self;

            fn checked(self) -> Self {
                self
            }
        }
    };
}

checked!(ScalarOnly, Shape::ScalarValue, [TakesScalar]);
checked!(
    ScalarOrNullOnly,
    Shape::ScalarValue,
    [TakesScalar, TakesNull]
);
checked!(SeqOnly, Shape::Seq, [TakesSeq]);
checked!(MapOnly, Shape::Map, [TakesMap]);
checked!(PassthroughOnly, Shape::Passthrough, [TakesPassthrough]);

macro_rules! refuses {
    (scalar: $marker:ident, [$($takes:ident),+]) => {
        impl<S: $($takes +)+ Sink> TakesScalar for Checked<S, $marker> {
            fn scalar(self, _: Option<Logical>, value: Physical<'_>) -> Result<S::Ok, S::Error> {
                self.refused(match value {
                    Physical::Null => Shape::Null,
                    _ => Shape::ScalarValue,
                })
            }
        }
    };
    (null: $marker:ident, [$($takes:ident),+]) => {
        impl<S: $($takes +)+ Sink> TakesNull for Checked<S, $marker> {
            fn null(self) -> Result<S::Ok, S::Error> {
                self.refused(Shape::Null)
            }

            fn omitted_null(self) -> Result<S::Ok, S::Error> {
                self.null()
            }

            fn typed_null(self, _: FixedType) -> Result<S::Ok, S::Error> {
                self.refused(Shape::Null)
            }
        }
    };
    (seq: $marker:ident, [$($takes:ident),+]) => {
        impl<S: $($takes +)+ Sink> TakesSeq for Checked<S, $marker> {
            type Seq = Never<S::Ok, S::Error>;

            fn seq(self, _: Option<usize>) -> Result<Self::Seq, S::Error> {
                self.refused(Shape::Seq)
            }
        }
    };
    (map: $marker:ident, [$($takes:ident),+]) => {
        impl<S: $($takes +)+ Sink> TakesMap for Checked<S, $marker> {
            type Map = Never<S::Ok, S::Error>;

            fn map(self, _: Option<usize>) -> Result<Self::Map, S::Error> {
                self.refused(Shape::Map)
            }
        }
    };
    (passthrough: $marker:ident, [$($takes:ident),+]) => {
        impl<S: $($takes +)+ Sink> TakesPassthrough for Checked<S, $marker> {
            type Passthrough = Never<S::Ok, S::Error>;

            fn passthrough(self) -> Result<Self::Passthrough, S::Error> {
                self.refused(Shape::Passthrough)
            }
        }
    };
    ($($shape:ident),+ : $marker:ident, $takes:tt) => {
        $(refuses!($shape: $marker, $takes);)+
    };
}

// A scalar. An untyped null goes to the sink as the scalar
// `(None, Physical::Null)`, so a sink that reads `Physical::Null` reads
// the null. `ScalarOnly` refuses a typed null.
impl<S: TakesScalar> TakesScalar for Checked<S, ScalarOnly> {
    fn scalar(self, ty: Option<Logical>, value: Physical<'_>) -> Result<S::Ok, S::Error> {
        self.sink.scalar(ty, value)
    }
}

impl<S: TakesScalar> TakesNull for Checked<S, ScalarOnly> {
    fn null(self) -> Result<S::Ok, S::Error> {
        self.sink.scalar(None, Physical::Null)
    }

    fn omitted_null(self) -> Result<S::Ok, S::Error> {
        self.null()
    }

    fn typed_null(self, _: FixedType) -> Result<S::Ok, S::Error> {
        self.refused(Shape::Null)
    }
}

refuses!(seq, map, passthrough: ScalarOnly, [TakesScalar]);

// A scalar or a null.
impl<S: TakesScalar + TakesNull> TakesScalar for Checked<S, ScalarOrNullOnly> {
    fn scalar(self, ty: Option<Logical>, value: Physical<'_>) -> Result<S::Ok, S::Error> {
        self.sink.scalar(ty, value)
    }
}

impl<S: TakesScalar + TakesNull> TakesNull for Checked<S, ScalarOrNullOnly> {
    fn null(self) -> Result<S::Ok, S::Error> {
        self.sink.null()
    }

    fn omitted_null(self) -> Result<S::Ok, S::Error> {
        self.sink.omitted_null()
    }

    fn typed_null(self, ty: FixedType) -> Result<S::Ok, S::Error> {
        self.sink.typed_null(ty)
    }
}

refuses!(seq, map, passthrough: ScalarOrNullOnly, [TakesScalar, TakesNull]);

// A sequence.
impl<S: TakesSeq> TakesSeq for Checked<S, SeqOnly> {
    type Seq = S::Seq;

    fn seq(self, len: Option<usize>) -> Result<S::Seq, S::Error> {
        self.sink.seq(len)
    }
}

refuses!(scalar, null, map, passthrough: SeqOnly, [TakesSeq]);

// A map.
impl<S: TakesMap> TakesMap for Checked<S, MapOnly> {
    type Map = S::Map;

    fn map(self, len: Option<usize>) -> Result<S::Map, S::Error> {
        self.sink.map(len)
    }
}

refuses!(scalar, null, seq, passthrough: MapOnly, [TakesMap]);

// A subtree in the clear.
impl<S: TakesPassthrough> TakesPassthrough for Checked<S, PassthroughOnly> {
    type Passthrough = S::Passthrough;

    fn passthrough(self) -> Result<S::Passthrough, S::Error> {
        self.sink.passthrough()
    }
}

refuses!(scalar, null, seq, map: PassthroughOnly, [TakesPassthrough]);
