//! [`NonEmpty`] text and bytes, as the text or the bytes inside.
//!
//! The leaf and the frame of a `NonEmpty<String>` are the leaf and the
//! frame of its `String`. So a stored value reads back as either type. An
//! empty value does not read back as a `NonEmpty`.

use vitaminc_protected::NonEmpty;

use crate::decrypt::FromScalar;
use crate::plaintext::{
    depth, AnySink, Encrypt, EncryptNull, Logical, Physical, Scalar, SealedNull, TakesScalar,
};

macro_rules! non_empty {
    ($($ty:ty => $expected:literal),* $(,)?) => {$(
        /// The value inside walks. So an owned value is wiped when its
        /// walk ends, as a bare one is.
        impl Encrypt for NonEmpty<$ty> {
            const DEPTH: Option<usize> = depth::SCALAR;
            fn visit<S: AnySink>(self, sink: S) -> Result<S::Ok, S::Error> {
                self.visit_scalar(sink)
            }
        }

        impl EncryptNull for NonEmpty<$ty> {
            const SEALED_NULL: SealedNull = <$ty as EncryptNull>::SEALED_NULL;
        }

        impl Scalar for NonEmpty<$ty> {
            fn visit_scalar<S: TakesScalar>(self, sink: S) -> Result<S::Ok, S::Error> {
                self.into_inner().visit_scalar(sink)
            }
        }

        impl Encrypt for &NonEmpty<$ty> {
            const DEPTH: Option<usize> = depth::SCALAR;
            fn visit<S: AnySink>(self, sink: S) -> Result<S::Ok, S::Error> {
                self.visit_scalar(sink)
            }
        }

        impl Scalar for &NonEmpty<$ty> {
            fn visit_scalar<S: TakesScalar>(self, sink: S) -> Result<S::Ok, S::Error> {
                self.get().visit_scalar(sink)
            }
        }

        /// An empty value is refused.
        impl FromScalar for NonEmpty<$ty> {
            const EXPECTED: &'static str = $expected;
            fn from_scalar(ty: Option<Logical>, value: Physical<'_>) -> Option<Self> {
                <$ty>::from_scalar(ty, value).and_then(|value| Self::new(value).ok())
            }
        }
    )*};
}

non_empty!(
    String => "non-empty string",
    Vec<u8> => "non-empty bytes",
);

const _: () = assert!(
    depth::is_scalar(<NonEmpty<String> as Encrypt>::DEPTH)
        && depth::is_scalar(<&NonEmpty<String> as Encrypt>::DEPTH)
        && depth::is_scalar(<NonEmpty<Vec<u8>> as Encrypt>::DEPTH)
        && depth::is_scalar(<&NonEmpty<Vec<u8>> as Encrypt>::DEPTH)
);

#[cfg(test)]
mod tests {
    use super::*;
    use crate::plaintext::{AsValueKind, ValueKind};
    use crate::{Decrypt, OwnedFrame, Sink as _};

    /// The bytes of the frame of `value`.
    fn frame_of(value: impl Encrypt) -> Vec<u8> {
        let owned = OwnedFrame::of(value).expect("the value should have a frame");
        owned.frame().as_bytes().to_vec()
    }

    /// What a `T` reads from the frame of `value`, or the text of the
    /// refusal.
    fn read_back<T>(value: impl Encrypt) -> Result<T, String>
    where
        T: Decrypt,
    {
        let owned = OwnedFrame::of(value).expect("the value should have a frame");
        owned
            .frame()
            .visit(T::sink().checked())
            .map_err(|refused| refused.to_string())
    }

    fn text(value: &str) -> NonEmpty<String> {
        NonEmpty::new(value.to_owned()).expect("the text should not be empty")
    }

    fn bytes(value: &[u8]) -> NonEmpty<Vec<u8>> {
        NonEmpty::new(value.to_vec()).expect("the bytes should not be empty")
    }

    mod given_a_value {
        use super::*;

        // The borrows are the point: each one picks the impl for a borrow.
        #[allow(clippy::needless_borrows_for_generic_args)]
        #[test]
        fn has_the_frame_of_the_value_inside() {
            let plain = frame_of(String::from("acme"));
            assert_eq!(frame_of(text("acme")), plain, "owned text");
            assert_eq!(frame_of(&text("acme")), plain, "borrowed text");

            let plain = frame_of(vec![0u8, 7]);
            assert_eq!(frame_of(bytes(&[0, 7])), plain, "owned bytes");
            assert_eq!(frame_of(&bytes(&[0, 7])), plain, "borrowed bytes");
        }

        #[test]
        fn reads_back_as_either_type() {
            assert_eq!(read_back(text("acme")), Ok(text("acme")));
            assert_eq!(read_back(String::from("acme")), Ok(text("acme")));
            assert_eq!(read_back(text("acme")), Ok(String::from("acme")));

            assert_eq!(read_back(bytes(&[0, 7])), Ok(bytes(&[0, 7])));
            assert_eq!(read_back(vec![0u8, 7]), Ok(bytes(&[0, 7])));
            assert_eq!(read_back(bytes(&[0, 7])), Ok(vec![0u8, 7]));
        }

        #[test]
        fn has_the_kind_of_the_value_inside() {
            assert_eq!(<NonEmpty<String>>::KIND, ValueKind::String);
            assert_eq!(<NonEmpty<Vec<u8>>>::KIND, ValueKind::Bytes);
        }
    }

    mod given_a_value_that_is_not_one {
        use super::*;

        #[test]
        fn refuses_an_empty_value() {
            assert_eq!(
                read_back::<NonEmpty<String>>(String::new()),
                Err("expected non-empty string".to_owned())
            );
            assert_eq!(
                read_back::<NonEmpty<Vec<u8>>>(Vec::<u8>::new()),
                Err("expected non-empty bytes".to_owned())
            );
        }

        #[test]
        fn refuses_a_value_of_another_kind() {
            assert_eq!(
                read_back::<NonEmpty<String>>(vec![7u8]),
                Err("expected non-empty string".to_owned())
            );
            assert_eq!(
                read_back::<NonEmpty<Vec<u8>>>("acme"),
                Err("expected non-empty bytes".to_owned())
            );
        }
    }

    mod given_an_option {
        use super::*;

        #[test]
        fn has_the_null_of_the_value_inside() {
            assert_eq!(
                <NonEmpty<String> as EncryptNull>::SEALED_NULL,
                ValueKind::String.sealed_null()
            );
            assert_eq!(
                <NonEmpty<Vec<u8>> as EncryptNull>::SEALED_NULL,
                ValueKind::Bytes.sealed_null()
            );
            assert_eq!(
                frame_of(None::<NonEmpty<String>>),
                frame_of(None::<String>),
                "the null of text"
            );
            assert_eq!(
                frame_of(None::<NonEmpty<Vec<u8>>>),
                frame_of(None::<Vec<u8>>),
                "the null of bytes"
            );
        }

        #[test]
        fn reads_back_a_null_and_a_value_and_refuses_an_empty_value() {
            assert_eq!(read_back(None::<String>), Ok(None::<NonEmpty<String>>));
            assert_eq!(read_back(Some("acme")), Ok(Some(text("acme"))));
            assert_eq!(
                read_back::<Option<NonEmpty<String>>>(Some("")),
                Err("expected non-empty string".to_owned()),
                "an empty value is not a null"
            );
        }
    }
}
