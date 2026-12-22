//! `TakesScalar::json_text`: a JSON document, as its JSON text.
//!
//! A sink that keeps the default takes the text as one text scalar. Each
//! adapter that passes a scalar on to a sink inside it passes the call on
//! too, so that the sink inside reads the document.

use recipher_aead::decrypt::Either;
use recipher_aead::plaintext::{
    Checked, IntoSlot, ScalarOnly, ScalarOrNullOnly, Sink, TakesNull, TakesScalar, Tee,
};
use recipher_aead::{DecodeError, FixedType, Logical, Physical};

/// How a sink was given a value.
#[derive(Debug, PartialEq)]
enum Given {
    /// As the text of a JSON document.
    JsonText(String),
    /// As one text scalar.
    Text(String),
}

/// A sink that says how it was given a value: as a document, or as text.
struct ReadsJson;

impl Sink for ReadsJson {
    type Ok = Given;
    type Error = DecodeError;
    type Checked = Checked<Self, ScalarOrNullOnly>;

    fn checked(self) -> Self::Checked {
        Checked::<_, ScalarOrNullOnly>::new(self)
    }
}

impl TakesScalar for ReadsJson {
    fn scalar(self, _: Option<Logical>, value: Physical<'_>) -> Result<Given, DecodeError> {
        match value {
            Physical::Text(text) => Ok(Given::Text(text.to_owned())),
            _ => Err(DecodeError::Expected("text")),
        }
    }

    fn json_text(self, text: &str) -> Result<Given, DecodeError> {
        Ok(Given::JsonText(text.to_owned()))
    }
}

impl TakesNull for ReadsJson {
    fn null(self) -> Result<Given, DecodeError> {
        Err(DecodeError::Expected("text"))
    }

    fn typed_null(self, _: FixedType) -> Result<Given, DecodeError> {
        Err(DecodeError::Expected("text"))
    }
}

/// A sink that keeps the default of `json_text`.
struct ReadsText;

impl Sink for ReadsText {
    type Ok = Given;
    type Error = DecodeError;
    type Checked = Checked<Self, ScalarOnly>;

    fn checked(self) -> Self::Checked {
        Checked::<_, ScalarOnly>::new(self)
    }
}

impl TakesScalar for ReadsText {
    fn scalar(self, ty: Option<Logical>, value: Physical<'_>) -> Result<Given, DecodeError> {
        ReadsJson.scalar(ty, value)
    }
}

/// The JSON text that each test gives.
const DOCUMENT: &str = r#"{"a": 1}"#;

/// The value that a sink is given for the document.
fn document() -> Given {
    Given::JsonText(DOCUMENT.to_owned())
}

mod given_a_sink_that_keeps_the_default {
    use super::*;

    #[test]
    fn takes_the_text_as_a_text_scalar() {
        assert_eq!(
            ReadsText.json_text(DOCUMENT).ok(),
            Some(Given::Text(DOCUMENT.to_owned())),
            "the default should give the text to `scalar`"
        );
    }
}

mod given_an_adapter {
    use super::*;

    #[test]
    fn either_passes_the_document_to_the_side_that_runs() {
        let left = Either::<ReadsJson, ReadsJson>::Left(ReadsJson).json_text(DOCUMENT);
        let right = Either::<ReadsJson, ReadsJson>::Right(ReadsJson).json_text(DOCUMENT);

        assert!(
            matches!(left, Ok(Either::Left(ref given)) if *given == document())
                && matches!(right, Ok(Either::Right(ref given)) if *given == document()),
            "each side should read the document"
        );
    }

    #[test]
    fn into_slot_puts_the_document_in_its_place() {
        let mut slot = None;

        let put = IntoSlot::new(ReadsJson, &mut slot).json_text(DOCUMENT);

        assert_eq!(
            (put.is_ok(), slot),
            (true, Some(document())),
            "the sink inside should read the document"
        );
    }

    #[test]
    fn tee_passes_the_document_to_both_sides() {
        assert_eq!(
            Tee(ReadsJson, ReadsJson).json_text(DOCUMENT).ok(),
            Some((document(), document())),
            "both sides should read the document"
        );
    }

    #[test]
    fn a_checked_sink_passes_the_document_on() {
        assert_eq!(
            (
                Checked::<_, ScalarOnly>::new(ReadsJson)
                    .json_text(DOCUMENT)
                    .ok(),
                ReadsJson.checked().json_text(DOCUMENT).ok(),
            ),
            (Some(document()), Some(document())),
            "a checked sink that takes a scalar should give the sink the document"
        );
    }
}
