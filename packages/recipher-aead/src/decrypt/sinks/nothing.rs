use core::convert::Infallible;
use core::marker::PhantomData;

use crate::decrypt::DecodeError;
use crate::plaintext::{EncryptRef, Error, FixedType, Logical, MapSink, Physical, SeqSink, Sink};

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
    type Seq = Never<(), E>;
    type Map = Never<(), E>;

    fn scalar(self, _: Option<Logical>, _: Physical<'_>) -> Result<(), E> {
        self.absurd()
    }

    fn typed_null(self, _: FixedType) -> Result<(), E> {
        self.absurd()
    }

    fn seq(self, _: Option<usize>) -> Result<Never<(), E>, E> {
        self.absurd()
    }

    fn map(self, _: Option<usize>) -> Result<Never<(), E>, E> {
        self.absurd()
    }

    fn passthrough<P: ?Sized + EncryptRef>(self, _: &P) -> Result<(), E> {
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
    use crate::plaintext::SourceError;
    use crate::EncryptError;

    /// An error type that is not the error of decryption.
    type Another = EncryptError<Infallible>;

    /// A sink that takes a scalar only. Its container sinks are never
    /// built. Their error is `E`.
    struct ScalarOnly<E>(PhantomData<fn() -> E>);

    impl<E> Sink for ScalarOnly<E>
    where
        E: Error,
    {
        type Ok = bool;
        type Error = E;
        type Seq = Never<bool, E>;
        type Map = Never<bool, E>;

        fn scalar(self, _: Option<Logical>, _: Physical<'_>) -> Result<bool, E> {
            Ok(true)
        }

        fn typed_null(self, _: FixedType) -> Result<bool, E> {
            Ok(false)
        }

        fn seq(self, _: Option<usize>) -> Result<Never<bool, E>, E> {
            Err(E::source(SourceError::msg("a sequence is not a scalar")))
        }

        fn map(self, _: Option<usize>) -> Result<Never<bool, E>, E> {
            Err(E::source(SourceError::msg("a map is not a scalar")))
        }

        fn passthrough<P: ?Sized + EncryptRef>(self, _: &P) -> Result<bool, E> {
            Ok(false)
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
            let refused = ScalarOnly::<DecodeError>(PhantomData).seq(None);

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
            let refused = ScalarOnly::<Another>(PhantomData).map(None);

            assert!(
                refused.is_err(),
                "the sink should refuse a map, and build no `Never`"
            );
        }

        #[test]
        fn walks_a_scalar_into_a_sink_with_that_error() {
            let taken = ScalarOnly::<Another>(PhantomData)
                .scalar(None, Physical::Bool(true))
                .unwrap();

            assert!(taken, "the sink should take the scalar");
        }
    }
}
