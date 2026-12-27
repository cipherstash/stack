//! The sink of one child of a container: [`ChildSink`] puts the step to
//! the child in front of the location of each refusal from it.
//!
//! A record makes a sink for each field, and a sequence a sink for each
//! element. Neither sink knows where it is in the value. So each
//! container wraps the sink of a child in a `ChildSink`, with the step to
//! that child. A refusal from the child, or from any sink below it, gets
//! one step at each `ChildSink` on its way out. The innermost step is added
//! first, so the location names each step from the root.
//!
//! A step is a field's declared name or an element's position. A step has
//! no part of the value. The location of an element is in the error only: a
//! sequence binds no position in what it seals.
//!
//! The step is added only when a refusal comes back. A field's name stays
//! a `&'static str` until then. So a value that is taken costs nothing
//! more.
//!
//! In this batch of records, each record has the field `tags`, a sequence
//! of ciphertexts. A list in a tag is not a scalar, so it is refused. The
//! row, the field, and the element each add a step. The first step of a
//! batch is the row, so the error names it as the row, apart from the
//! location:
//!
//! ```
//! use std::collections::BTreeMap;
//!
//! use stack_encrypt::encrypt::{
//!     ciphertext, record, sequence, Declaration as _, EncryptionDeclaration as _,
//!     RecordDeclaration as _,
//! };
//! use stack_encrypt::error::refusal::Step;
//! use stack_encrypt::{segment, Error, StackCipher};
//!
//! # tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap().block_on(async {
//! # #[cfg(feature = "http")]
//! # async fn with_zerokms() -> Result<(), stack_encrypt::Error> {
//! let cipher = StackCipher::with_detected_credentials().await?;
//! # drop(cipher); Ok(()) }
//! # let cipher = StackCipher::builder().kms(stack_encrypt::kms::FakeDataKeySource::new()).init().await?;
//! let keyset = cipher.default_keyset();
//! let users = sequence().each(
//!     record()
//!         .path(segment!("users"))
//!         .field("tags", sequence().each(ciphertext().path(segment!("tags")))),
//! );
//!
//! // Row 0 has a null tag, and a ciphertext takes a null. Row 1 has a list.
//! let rows = vec![
//!     BTreeMap::from([("tags", vec![None])]),
//!     BTreeMap::from([("tags", vec![Some(vec!["admin"])])]),
//! ];
//! let Err(Error::Input(refusal)) = users.encrypt(rows, &keyset).await else {
//!     panic!("a list in a tag should be refused");
//! };
//!
//! assert_eq!(refusal.row(), Some(1));
//! assert_eq!(
//!     refusal.location().map(|location| location.steps()),
//!     Some(&[Step::Key(String::from("tags")), Step::Index(0)][..])
//! );
//! # Ok::<(), stack_encrypt::Error>(())
//! # }).unwrap();
//! ```
//!
//! [`Error::location`](crate::error::refusal::Error::location) has an example of
//! one record, and the message that names the location.

use recipher_aead::plaintext::{
    AnySink, FixedType, Logical, MapSink, Physical, SeqSink, Sink, Step, TakesMap, TakesNull,
    TakesPassthrough, TakesScalar, TakesSeq,
};

use crate::encrypt::WalkError;

/// The step from a container to one child: a field, by its declared name,
/// or an element, by its position counted from 0.
#[derive(Clone, Copy)]
enum ChildStep {
    /// The field of a record with this name.
    Field(&'static str),
    /// The element of a sequence at this position.
    Element(usize),
}

impl From<ChildStep> for Step {
    fn from(step: ChildStep) -> Self {
        match step {
            ChildStep::Field(name) => Step::Key(name.to_owned()),
            ChildStep::Element(position) => Step::Index(position),
        }
    }
}

/// The sink of one child of a container, and the step to that child.
///
/// Each refusal from this sink, or from a sink below it, comes back with
/// the step in front of its location. A sequence or a map that this sink
/// opens is a `ChildSink` too, with the same step. So a refusal of an
/// element or an entry of the child gets the step on its way out.
///
/// A refusal of a sink is a refusal for a reason, or the error of an index
/// in a [`SourceError`](recipher_aead::plaintext::SourceError). Each gets
/// the step ([`EncryptError::under`](recipher_aead::EncryptError::under)).
/// A value's own error does not pass this sink, so it names no location. The
/// sink stores no part of the value.
pub struct ChildSink<S> {
    step: ChildStep,
    sink: S,
}

impl<S> ChildSink<S> {
    /// The sink `sink` of the field called `name`.
    pub(crate) fn of_field(name: &'static str, sink: S) -> Self {
        Self {
            step: ChildStep::Field(name),
            sink,
        }
    }

    /// The sink `sink` of the element at `position`, counted from 0.
    pub(crate) fn of_element(position: usize, sink: S) -> Self {
        Self {
            step: ChildStep::Element(position),
            sink,
        }
    }

    /// `result`, with `step` in front of the location of its refusal.
    fn placed<T>(step: ChildStep, result: Result<T, WalkError>) -> Result<T, WalkError> {
        result.map_err(|error| error.under(step.into()))
    }
}

/// `ChildSink` accepts a value of every shape, as the sink that it wraps
/// does. So `checked()` returns `ChildSink` itself.
impl<S> Sink for ChildSink<S>
where
    S: AnySink<Error = WalkError>,
{
    type Ok = S::Ok;
    type Error = WalkError;
    type Checked = Self;

    fn checked(self) -> Self {
        self
    }
}

impl<S> TakesScalar for ChildSink<S>
where
    S: AnySink<Error = WalkError>,
{
    fn scalar(self, ty: Option<Logical>, value: Physical<'_>) -> Result<S::Ok, WalkError> {
        Self::placed(self.step, self.sink.scalar(ty, value))
    }

    /// The JSON text goes to the sink inside, so that a sink of a JSON
    /// document reads the document.
    fn json_text(self, text: &str) -> Result<S::Ok, WalkError> {
        Self::placed(self.step, self.sink.json_text(text))
    }
}

impl<S> TakesNull for ChildSink<S>
where
    S: AnySink<Error = WalkError>,
{
    fn null(self) -> Result<S::Ok, WalkError> {
        Self::placed(self.step, self.sink.null())
    }

    fn typed_null(self, ty: FixedType) -> Result<S::Ok, WalkError> {
        Self::placed(self.step, self.sink.typed_null(ty))
    }
}

impl<S> TakesSeq for ChildSink<S>
where
    S: AnySink<Error = WalkError>,
{
    type Seq = ChildSink<S::Seq>;

    fn seq(self, len: Option<usize>) -> Result<ChildSink<S::Seq>, WalkError> {
        let step = self.step;
        Self::placed(step, self.sink.seq(len)).map(|sink| ChildSink { step, sink })
    }
}

impl<S> TakesMap for ChildSink<S>
where
    S: AnySink<Error = WalkError>,
{
    type Map = ChildSink<S::Map>;

    fn map(self, len: Option<usize>) -> Result<ChildSink<S::Map>, WalkError> {
        let step = self.step;
        Self::placed(step, self.sink.map(len)).map(|sink| ChildSink { step, sink })
    }
}

impl<S> TakesPassthrough for ChildSink<S>
where
    S: AnySink<Error = WalkError>,
{
    type Passthrough = ChildSink<S::Passthrough>;

    fn passthrough(self) -> Result<ChildSink<S::Passthrough>, WalkError> {
        let step = self.step;
        Self::placed(step, self.sink.passthrough()).map(|sink| ChildSink { step, sink })
    }
}

/// The elements of a sequence that the child opened. A refusal of an
/// element, or of the sequence's end, comes back under the step of the
/// child.
impl<S> SeqSink for ChildSink<S>
where
    S: SeqSink<Error = WalkError>,
{
    type Ok = S::Ok;
    type Error = WalkError;
    type Element<'e>
        = ChildSink<S::Element<'e>>
    where
        Self: 'e;

    fn element(&mut self) -> Result<ChildSink<S::Element<'_>>, WalkError> {
        let step = self.step;
        ChildSink::<S>::placed(step, self.sink.element()).map(|sink| ChildSink { step, sink })
    }

    fn end(self) -> Result<S::Ok, WalkError> {
        ChildSink::<S>::placed(self.step, self.sink.end())
    }
}

/// The entries of a map that the child opened. A refusal of an entry, or
/// of the map's end, comes back under the step of the child.
impl<S> MapSink for ChildSink<S>
where
    S: MapSink<Error = WalkError>,
{
    type Ok = S::Ok;
    type Error = WalkError;
    type Entry<'e>
        = ChildSink<S::Entry<'e>>
    where
        Self: 'e;

    fn entry(&mut self, key: &str) -> Result<ChildSink<S::Entry<'_>>, WalkError> {
        let step = self.step;
        ChildSink::<S>::placed(step, self.sink.entry(key)).map(|sink| ChildSink { step, sink })
    }

    fn end(self) -> Result<S::Ok, WalkError> {
        ChildSink::<S>::placed(self.step, self.sink.end())
    }
}

#[cfg(test)]
mod tests {
    use recipher_aead::plaintext::{Location, SourceError};
    use recipher_aead::{EncryptError, Refusal, Unencryptable};

    use super::*;
    use crate::encrypt::{ciphertext, sequence, Declaration as _, EncryptFold};
    use crate::{segment, Encrypt, EncryptNull};

    /// The reason and the steps of the refusal in `result`, if it is one.
    fn refusal_in<T>(result: Result<T, WalkError>) -> Option<(Unencryptable, Vec<Step>)> {
        match result {
            Err(EncryptError::Shape(refusal)) => {
                Some((refusal.reason(), refusal.location().steps().to_vec()))
            }
            _ => None,
        }
    }

    fn tags() -> Step {
        Step::Key(String::from("tags"))
    }

    mod given_a_refusal_of_the_child {
        use super::*;

        #[test]
        fn puts_the_step_of_a_field_in_front() {
            let sink = ChildSink::of_field("email", EncryptFold::sink(&ciphertext()).checked());

            assert_eq!(
                refusal_in(vec!["ada@example.com"].visit(sink)),
                Some((
                    Unencryptable::NotAScalar,
                    vec![Step::Key(String::from("email"))]
                )),
                "the refusal should name the field"
            );
        }

        #[test]
        fn puts_the_step_of_an_element_in_front() {
            let sink = ChildSink::of_element(3, EncryptFold::sink(&ciphertext()).checked());

            assert_eq!(
                refusal_in(vec!["admin"].visit(sink)),
                Some((Unencryptable::NotAScalar, vec![Step::Index(3)])),
                "the refusal should name the element"
            );
        }
    }

    mod given_nested_containers {
        use super::*;

        #[test]
        fn names_each_step_from_the_root() {
            let each = sequence().each(ciphertext().path(segment!("tags")));
            let sink = ChildSink::of_field("tags", EncryptFold::sink(&each).checked());

            assert_eq!(
                refusal_in(vec![vec!["admin"], vec!["staff"]].visit(sink)),
                Some((Unencryptable::NotAScalar, vec![tags(), Step::Index(0)])),
                "the field should come first, then the element"
            );
        }

        #[test]
        fn names_the_child_for_the_end_of_a_sequence_that_it_opened() {
            /// A sequence whose source drops the sink of its only element.
            struct DropsItsElement;

            impl Encrypt for DropsItsElement {
                fn visit<S: AnySink>(self, sink: S) -> Result<S::Ok, S::Error> {
                    let mut seq = sink.seq(Some(1))?;
                    drop(seq.element()?);
                    seq.end()
                }
            }

            impl EncryptNull for DropsItsElement {}

            let each = sequence().each(ciphertext().path(segment!("tags")));
            let sink = ChildSink::of_field("tags", EncryptFold::sink(&each).checked());

            assert_eq!(
                refusal_in(DropsItsElement.visit(sink)),
                Some((Unencryptable::DroppedChild, vec![tags(), Step::Index(0)])),
                "the dropped element should be named under the field"
            );
        }
    }

    mod given_an_error_with_no_place {
        use super::*;

        /// An index returns its error in a `SourceError`. The error gets
        /// the step, and its text does not change.
        #[test]
        fn places_the_error_of_an_index() {
            let placed = ChildSink::<()>::placed(
                ChildStep::Field("email"),
                Err::<(), _>(EncryptError::Source(SourceError::msg("the index refused"))),
            );

            let message = match placed {
                Err(EncryptError::Source(cause)) => {
                    Some((cause.to_string(), cause.location().steps().to_vec()))
                }
                _ => None,
            };
            assert_eq!(
                message,
                Some((
                    String::from("the index refused"),
                    vec![Step::Key(String::from("email"))]
                )),
                "the error should get the step of the field, and keep its text"
            );
        }

        #[test]
        fn keeps_a_value_that_is_taken() {
            let placed = ChildSink::<()>::placed(ChildStep::Element(0), Ok::<_, WalkError>(7));

            assert_eq!(placed.ok(), Some(7), "a value that is taken has no refusal");
        }

        #[test]
        fn adds_one_step_to_a_refusal_that_has_a_place() {
            let refused: WalkError =
                Refusal::new(Unencryptable::MissingKey, Location::new(vec![tags()])).into();

            assert_eq!(
                refusal_in(ChildSink::<()>::placed::<()>(
                    ChildStep::Field("profile"),
                    Err(refused)
                )),
                Some((
                    Unencryptable::MissingKey,
                    vec![Step::Key(String::from("profile")), tags()]
                )),
                "the step should go in front of the location that the refusal has"
            );
        }
    }
}
