use core::convert::Infallible;
use core::marker::PhantomData;

use crate::decrypt::DecodeError;
use crate::plaintext::{
    Error, FixedType, Logical, MapSink, Physical, SeqSink, Sink, TakesMap, TakesNull,
    TakesPassthrough, TakesScalar, TakesSeq,
};

/// A sink nothing is ever walked into: the element and entry type of a
/// container sink that hands out none, such as [`Never`] and the map sink
/// of a derived struct with no fields. Uninhabited, so it cannot be built.
///
/// `E` is the error type of the walk. A sink that decrypts leaves it as
/// [`DecodeError`]. A sink of another walk names its own:
///
/// ```
/// use core::convert::Infallible;
///
/// use recipher_aead::decrypt::Nothing;
/// use recipher_aead::plaintext::{MapSink, SourceError};
/// use recipher_aead::EncryptError;
///
/// type WalkError = EncryptError<Infallible>;
///
/// /// A map sink that takes no entry.
/// struct Empty;
///
/// impl MapSink for Empty {
///     type Ok = ();
///     type Error = WalkError;
///     type Entry<'s> = Nothing<WalkError>;
///
///     fn entry(&mut self, key: &str) -> Result<Nothing<WalkError>, WalkError> {
///         let refused = SourceError::msg(format!("no entry is taken: {key}"));
///         Err(EncryptError::Source(refused))
///     }
///
///     fn end(self) -> Result<(), WalkError> {
///         Ok(())
///     }
/// }
/// ```
pub enum Nothing<E = DecodeError> {
    #[doc(hidden)]
    _Nothing(Infallible, PhantomData<fn() -> E>),
}

impl<E> Nothing<E> {
    fn absurd<R>(&self) -> R {
        match *self {
            Nothing::_Nothing(never, _) => match never {},
        }
    }
}

impl<E> Sink for Nothing<E>
where
    E: Error,
{
    type Ok = ();
    type Error = E;
    type Checked = Self;

    fn checked(self) -> Self {
        self
    }
}

impl<E: Error> TakesScalar for Nothing<E> {
    fn scalar(self, _: Option<Logical>, _: Physical<'_>) -> Result<(), E> {
        self.absurd()
    }
}

impl<E: Error> TakesNull for Nothing<E> {
    fn null(self) -> Result<(), E> {
        self.absurd()
    }

    fn omitted_null(self) -> Result<(), E> {
        self.null()
    }

    fn typed_null(self, _: FixedType) -> Result<(), E> {
        self.absurd()
    }
}

impl<E: Error> TakesSeq for Nothing<E> {
    type Seq = Never<(), E>;

    fn seq(self, _: Option<usize>) -> Result<Never<(), E>, E> {
        self.absurd()
    }
}

impl<E: Error> TakesMap for Nothing<E> {
    type Map = Never<(), E>;

    fn map(self, _: Option<usize>) -> Result<Never<(), E>, E> {
        self.absurd()
    }
}

impl<E: Error> TakesPassthrough for Nothing<E> {
    type Passthrough = Self;

    fn passthrough(self) -> Result<Self, E> {
        self.absurd()
    }
}

/// Container sinks for a target that has none. Never built.
///
/// `E` is the error type of the walk, as for [`Nothing`].
pub enum Never<T, E = DecodeError> {
    #[doc(hidden)]
    _Never(Infallible, PhantomData<T>, PhantomData<fn() -> E>),
}

impl<T, E> Never<T, E> {
    fn absurd<R>(&self) -> R {
        match *self {
            Never::_Never(never, _, _) => match never {},
        }
    }
}

/// `Never` stands for a sink too: the sink of a shape that a
/// [`Checked`](crate::plaintext::Checked) sink refuses.
impl<T, E> Sink for Never<T, E>
where
    E: Error,
{
    type Ok = T;
    type Error = E;
    type Checked = Self;

    fn checked(self) -> Self {
        self
    }
}

impl<T, E: Error> TakesScalar for Never<T, E> {
    fn scalar(self, _: Option<Logical>, _: Physical<'_>) -> Result<T, E> {
        self.absurd()
    }
}

impl<T, E: Error> TakesNull for Never<T, E> {
    fn null(self) -> Result<T, E> {
        self.absurd()
    }

    fn omitted_null(self) -> Result<T, E> {
        self.null()
    }

    fn typed_null(self, _: FixedType) -> Result<T, E> {
        self.absurd()
    }
}

impl<T, E: Error> TakesSeq for Never<T, E> {
    type Seq = Self;

    fn seq(self, _: Option<usize>) -> Result<Self, E> {
        self.absurd()
    }
}

impl<T, E: Error> TakesMap for Never<T, E> {
    type Map = Self;

    fn map(self, _: Option<usize>) -> Result<Self, E> {
        self.absurd()
    }
}

impl<T, E: Error> TakesPassthrough for Never<T, E> {
    type Passthrough = Self;

    fn passthrough(self) -> Result<Self, E> {
        self.absurd()
    }
}

impl<T, E> SeqSink for Never<T, E>
where
    E: Error,
{
    type Ok = T;
    type Error = E;
    type Element<'s>
        = Nothing<E>
    where
        Self: 's;

    fn element(&mut self) -> Result<Nothing<E>, E> {
        self.absurd()
    }

    fn end(self) -> Result<T, E> {
        self.absurd()
    }
}

impl<T, E> MapSink for Never<T, E>
where
    E: Error,
{
    type Ok = T;
    type Error = E;
    type Entry<'s>
        = Nothing<E>
    where
        Self: 's;

    fn entry(&mut self, _: &str) -> Result<Nothing<E>, E> {
        self.absurd()
    }

    fn end(self) -> Result<T, E> {
        self.absurd()
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use crate::plaintext::{Checked, ScalarOnly, Shape, SourceError};
    use crate::EncryptError;

    /// An error type that is not the error of decryption.
    type Another = EncryptError<Infallible>;

    /// A sink that takes a scalar only. Its container sinks are never
    /// built. Their error is `E`.
    struct OneScalar<E>(PhantomData<fn() -> E>);

    impl<E> Sink for OneScalar<E>
    where
        E: Error,
    {
        type Ok = bool;
        type Error = E;
        type Checked = Checked<Self, ScalarOnly>;

        fn checked(self) -> Self::Checked {
            Checked::refusing(self, |found| {
                E::source(SourceError::msg(format!("a {found} is not a scalar")))
            })
        }
    }

    impl<E: Error> TakesScalar for OneScalar<E> {
        fn scalar(self, _: Option<Logical>, _: Physical<'_>) -> Result<bool, E> {
            Ok(true)
        }
    }

    mod given_the_default_error {
        use super::*;

        #[test]
        fn is_the_error_of_decryption() {
            fn error_of<S: Sink>() -> &'static str {
                core::any::type_name::<S::Error>()
            }

            assert_eq!(
                error_of::<Nothing>(),
                core::any::type_name::<DecodeError>(),
                "`Nothing` with no error named should report `DecodeError`"
            );
        }

        #[test]
        fn names_a_container_sink_of_a_decrypting_sink() {
            let refused = OneScalar::<DecodeError>(PhantomData).checked().seq(None);

            assert!(
                refused.is_err(),
                "the sink should refuse a sequence, and build no `Never`"
            );
        }
    }

    mod given_another_error {
        use super::*;

        #[test]
        fn names_a_container_sink_of_a_sink_with_that_error() {
            let refused = OneScalar::<Another>(PhantomData).checked().map(None);

            assert!(
                refused.is_err(),
                "the sink should refuse a map, and build no `Never`"
            );
        }

        #[test]
        fn walks_a_scalar_into_a_sink_with_that_error() {
            let taken = OneScalar::<Another>(PhantomData)
                .scalar(None, Physical::Bool(true))
                .unwrap();

            assert!(taken, "the sink should take the scalar");
        }

        #[test]
        fn says_which_shape_was_found() {
            let refused = OneScalar::<Another>(PhantomData).checked().map(None);

            let message = match refused {
                Err(EncryptError::Source(cause)) => Some(cause.to_string()),
                _ => None,
            };

            assert_eq!(
                message.as_deref(),
                Some(format!("a {} is not a scalar", Shape::Map).as_str()),
                "the refusal should be given the shape that was found"
            );
        }
    }
}
