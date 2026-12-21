//! How a refusal becomes the crate's error through `From`.

use super::{Error, Reason};

/// The refusal inside the crate's error, for an error that keeps one.
fn refusal_in(error: &crate::Error) -> Option<&Error> {
    match error {
        crate::Error::Input(refusal) => Some(refusal),
        crate::Error::Other(cause) => cause.downcast_ref::<Error>(),
        _ => None,
    }
}

#[test]
fn a_cipher_error_passes_through() {
    let error = crate::Error::from(Error::Cipher(crate::Error::Aead));
    assert!(matches!(error, crate::Error::Aead), "{error:?}");
}

#[test]
fn an_internal_refusal_is_other_and_never_input() {
    let error = crate::Error::from(Error::Internal);
    assert!(matches!(error, crate::Error::Other(_)), "{error:?}");
    assert!(
        matches!(refusal_in(&error), Some(Error::Internal)),
        "the error keeps the refusal: {error:?}"
    );
}

#[test]
fn a_refusal_of_the_input_is_input() {
    let error = crate::Error::from(Error::bad_record(Reason::NotPassthrough).in_field("email"));
    assert!(matches!(error, crate::Error::Input(_)), "{error:?}");
    let refusal = refusal_in(&error).expect("the error keeps the refusal");
    assert_eq!(refusal.reason(), Some(Reason::NotPassthrough));
    assert_eq!(refusal.field(), Some("email"));
}

#[cfg(feature = "dynamic")]
#[test]
fn a_target_resolvers_own_failure_is_other() {
    use crate::dynamic::TargetError;

    let failed = TargetError::Other(Box::new(std::io::Error::other("boom")));
    let error = crate::Error::from(Error::Target(failed));
    assert!(matches!(error, crate::Error::Other(_)), "{error:?}");
    assert!(
        matches!(
            refusal_in(&error),
            Some(Error::Target(TargetError::Other(_)))
        ),
        "the error keeps the refusal: {error:?}"
    );
}

#[cfg(feature = "dynamic")]
#[test]
fn a_target_that_the_plan_names_wrongly_is_input() {
    use crate::dynamic::TargetError;

    let unknown = TargetError::Unknown {
        name: "eql_v4_nothing".to_owned(),
    };
    let error = crate::Error::from(Error::Target(unknown));
    assert!(matches!(error, crate::Error::Input(_)), "{error:?}");
}
