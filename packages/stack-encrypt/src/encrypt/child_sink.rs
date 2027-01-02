//! The sink of one child of a container: [`ChildSink`] puts each refusal
//! from the child under the step to that child.
//!
//! A container is a record or a sequence. A child is a field of the record
//! or an element of the sequence.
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
//! The step is added only when a refusal comes back. A field's name is
//! borrowed from the declaration until then. So a step allocates nothing for
//! a value that is taken.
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
//!
//! # The location of a child
//!
//! A [`ChildStep`] is one step from a container to a field or an element.
//! The location of a child is its steps from the root. When a refusal comes
//! back from a child, its `ChildSink` puts the refusal under each step that
//! it has. The location of a child has one of two forms:
//!
//! | The location of the child | What it has | Who uses it |
//! |---|---|---|
//! | `ChildStep` | The step to the child. The sinks outside it add the other steps | A static declaration |
//! | `Steps` | The step to the child, and a borrow of the location of its container | A declaration that is read from data |
//!
//! Each container of a static declaration adds one `ChildSink` to the type
//! of the sink. The type of the declaration has a last level, so the type of
//! the sink has one too. A declaration that is read from data can have
//! itself inside it, so its type has no last level. Its sinks keep the steps
//! as data. So a child at any depth has one type.
//!
//! Only a child with a `ChildStep` can be put inside a container. A child
//! with `Steps` has no method for it, so no step that it has is replaced.

use recipher_aead::plaintext::{
    AnySink, FixedType, Logical, MapSink, Physical, SeqSink, Sink, Step, TakesMap, TakesNull,
    TakesPassthrough, TakesScalar, TakesSeq,
};

use crate::encrypt::WalkError;

/// The step from a container to one child: a field, by its declared name,
/// or an element, by its position counted from 0.
#[derive(Clone, Copy)]
pub enum ChildStep<'n> {
    /// The field of a record with this name.
    Field(&'n str),
    /// The element of a sequence at this position.
    Element(usize),
}

impl From<ChildStep<'_>> for Step {
    fn from(step: ChildStep<'_>) -> Self {
        match step {
            ChildStep::Field(name) => Step::Key(name.to_owned()),
            ChildStep::Element(position) => Step::Index(position),
        }
    }
}

/// Where a child is, as steps. A [`ChildSink`] puts each refusal under each
/// of these steps.
pub trait ChildLocation: Copy {
    /// The steps to this child, innermost first. The first is the step to
    /// the child. Each step after it is the step to the next container
    /// outside.
    fn steps(&self) -> impl Iterator<Item = ChildStep<'_>>;
}

/// One step. The sinks outside the child add the steps before it.
impl ChildLocation for ChildStep<'_> {
    fn steps(&self) -> impl Iterator<Item = ChildStep<'_>> {
        std::iter::once(*self)
    }
}

/// The step to a child, and the location of the container that the child is
/// in.
///
/// The container is itself a child, and no sink outside it adds its steps. A
/// child borrows the location of its container, so a step allocates nothing.
#[cfg(feature = "dynamic")]
#[derive(Clone, Copy)]
pub struct Steps<'o> {
    step: ChildStep<'o>,
    /// `None` when the container is not a child, or when a sink outside the
    /// child adds the steps before `step`.
    outer: Option<&'o Steps<'o>>,
}

#[cfg(feature = "dynamic")]
impl<'n, 'o> From<ChildStep<'n>> for Steps<'o>
where
    'n: 'o,
{
    fn from(step: ChildStep<'n>) -> Self {
        Self { step, outer: None }
    }
}

/// The step to the child, then the step to each container outside it.
#[cfg(feature = "dynamic")]
impl ChildLocation for Steps<'_> {
    fn steps(&self) -> impl Iterator<Item = ChildStep<'_>> {
        std::iter::successors(Some(self), |steps| steps.outer).map(|steps| steps.step)
    }
}

/// The sink of one child of a container, and the location of that child: the
/// step to it, unless `LOCATION` says more.
///
/// This sink puts each refusal under each step of the location of the child.
/// The refusal is from this sink or from a sink below it.
///
/// A sequence or a map that this sink opens is a `ChildSink` too, with the
/// same location. So a refusal of an element or an entry of the child gets
/// the location of the child on its way out.
///
/// A refusal of a sink is a refusal for a reason, or the error of an index
/// in a [`SourceError`](recipher_aead::plaintext::SourceError). Each gets
/// the location of the child
/// ([`EncryptError::under`](recipher_aead::EncryptError::under)).
/// A value's own error does not pass this sink, so it names no location. The
/// sink stores no part of the value.
pub struct ChildSink<S, LOCATION = ChildStep<'static>> {
    location: LOCATION,
    sink: S,
}

impl<'n, S> ChildSink<S, ChildStep<'n>> {
    /// The sink `sink` of the field called `name`.
    pub(crate) fn of_field(name: &'n str, sink: S) -> Self {
        Self {
            location: ChildStep::Field(name),
            sink,
        }
    }

    /// The sink `sink` of the element at `position`, counted from 0.
    pub(crate) fn of_element(position: usize, sink: S) -> Self {
        Self {
            location: ChildStep::Element(position),
            sink,
        }
    }

    /// This child, inside the container at `outer`.
    ///
    /// Only a child with one step has this method. So the location that it
    /// returns has every step of `outer`, and the step to the child.
    #[cfg(feature = "dynamic")]
    pub(crate) fn inside<'o>(self, outer: &'o Steps<'o>) -> ChildSink<S, Steps<'o>>
    where
        'n: 'o,
    {
        ChildSink {
            location: Steps {
                step: self.location,
                outer: Some(outer),
            },
            sink: self.sink,
        }
    }
}

impl<S, LOCATION> ChildSink<S, LOCATION>
where
    LOCATION: ChildLocation,
{
    /// The sink `sink` of the child at `location`.
    #[cfg(feature = "dynamic")]
    pub(crate) fn at(location: LOCATION, sink: S) -> Self {
        Self { location, sink }
    }

    /// This child, with the sink that `change` makes from its sink.
    #[cfg(feature = "dynamic")]
    pub(crate) fn over<SINK>(self, change: impl FnOnce(S) -> SINK) -> ChildSink<SINK, LOCATION> {
        ChildSink {
            location: self.location,
            sink: change(self.sink),
        }
    }

    /// This child, with its location as [`Steps`].
    #[cfg(feature = "dynamic")]
    pub(crate) fn with_steps<'o>(self) -> ChildSink<S, Steps<'o>>
    where
        LOCATION: Into<Steps<'o>>,
    {
        ChildSink {
            location: self.location.into(),
            sink: self.sink,
        }
    }

    /// `result`, with its error under each step of `location`.
    ///
    /// The error happened under each step. The innermost step is added
    /// first, so the location of the error names each step from the root.
    fn placed<T>(location: LOCATION, result: Result<T, WalkError>) -> Result<T, WalkError> {
        result.map_err(|error| {
            location
                .steps()
                .fold(error, |error, step| error.under(step.into()))
        })
    }
}

/// `ChildSink` accepts a value of every shape, as the sink that it wraps
/// does. So `checked()` returns `ChildSink` itself.
impl<S, LOCATION> Sink for ChildSink<S, LOCATION>
where
    LOCATION: ChildLocation,
    S: AnySink<Error = WalkError>,
{
    type Ok = S::Ok;
    type Error = WalkError;
    type Checked = Self;

    fn checked(self) -> Self {
        self
    }
}

impl<S, LOCATION> TakesScalar for ChildSink<S, LOCATION>
where
    LOCATION: ChildLocation,
    S: AnySink<Error = WalkError>,
{
    fn scalar(self, ty: Option<Logical>, value: Physical<'_>) -> Result<S::Ok, WalkError> {
        Self::placed(self.location, self.sink.scalar(ty, value))
    }

    /// The JSON text goes to the sink inside, so that a sink of a JSON
    /// document reads the document.
    fn json_text(self, text: &str) -> Result<S::Ok, WalkError> {
        Self::placed(self.location, self.sink.json_text(text))
    }
}

impl<S, LOCATION> TakesNull for ChildSink<S, LOCATION>
where
    LOCATION: ChildLocation,
    S: AnySink<Error = WalkError>,
{
    fn null(self) -> Result<S::Ok, WalkError> {
        Self::placed(self.location, self.sink.null())
    }

    fn typed_null(self, ty: FixedType) -> Result<S::Ok, WalkError> {
        Self::placed(self.location, self.sink.typed_null(ty))
    }
}

impl<S, LOCATION> TakesSeq for ChildSink<S, LOCATION>
where
    LOCATION: ChildLocation,
    S: AnySink<Error = WalkError>,
{
    type Seq = ChildSink<S::Seq, LOCATION>;

    fn seq(self, len: Option<usize>) -> Result<Self::Seq, WalkError> {
        let location = self.location;
        Self::placed(location, self.sink.seq(len)).map(|sink| ChildSink { location, sink })
    }
}

impl<S, LOCATION> TakesMap for ChildSink<S, LOCATION>
where
    LOCATION: ChildLocation,
    S: AnySink<Error = WalkError>,
{
    type Map = ChildSink<S::Map, LOCATION>;

    fn map(self, len: Option<usize>) -> Result<Self::Map, WalkError> {
        let location = self.location;
        Self::placed(location, self.sink.map(len)).map(|sink| ChildSink { location, sink })
    }
}

impl<S, LOCATION> TakesPassthrough for ChildSink<S, LOCATION>
where
    LOCATION: ChildLocation,
    S: AnySink<Error = WalkError>,
{
    type Passthrough = ChildSink<S::Passthrough, LOCATION>;

    fn passthrough(self) -> Result<Self::Passthrough, WalkError> {
        let location = self.location;
        Self::placed(location, self.sink.passthrough()).map(|sink| ChildSink { location, sink })
    }
}

impl<S, LOCATION> ChildSink<S, LOCATION>
where
    LOCATION: ChildLocation,
    S: SeqSink<Error = WalkError>,
{
    /// The sink of the next element of the sequence that the child opened,
    /// and the location of the child.
    pub(crate) fn next_child(&mut self) -> Result<(&LOCATION, S::Element<'_>), WalkError> {
        let Self { location, sink } = self;
        ChildSink::<S, LOCATION>::placed(*location, sink.element()).map(|sink| (&*location, sink))
    }
}

impl<S, LOCATION> ChildSink<S, LOCATION>
where
    LOCATION: ChildLocation,
    S: MapSink<Error = WalkError>,
{
    /// The sink of the entry `key` of the map that the child opened, and the
    /// location of the child.
    pub(crate) fn child_under(
        &mut self,
        key: &str,
    ) -> Result<(&LOCATION, S::Entry<'_>), WalkError> {
        let Self { location, sink } = self;
        ChildSink::<S, LOCATION>::placed(*location, sink.entry(key)).map(|sink| (&*location, sink))
    }
}

/// The elements of a sequence that the child opened. A refusal of an
/// element, or of the sequence's end, comes back under the location of the
/// child.
impl<S, LOCATION> SeqSink for ChildSink<S, LOCATION>
where
    LOCATION: ChildLocation,
    S: SeqSink<Error = WalkError>,
{
    type Ok = S::Ok;
    type Error = WalkError;
    type Element<'e>
        = ChildSink<S::Element<'e>, LOCATION>
    where
        Self: 'e;

    fn element(&mut self) -> Result<Self::Element<'_>, WalkError> {
        self.next_child()
            .map(|(&location, sink)| ChildSink { location, sink })
    }

    fn end(self) -> Result<S::Ok, WalkError> {
        ChildSink::<S, LOCATION>::placed(self.location, self.sink.end())
    }
}

/// The entries of a map that the child opened. A refusal of an entry, or
/// of the map's end, comes back under the location of the child.
impl<S, LOCATION> MapSink for ChildSink<S, LOCATION>
where
    LOCATION: ChildLocation,
    S: MapSink<Error = WalkError>,
{
    type Ok = S::Ok;
    type Error = WalkError;
    type Entry<'e>
        = ChildSink<S::Entry<'e>, LOCATION>
    where
        Self: 'e;

    fn entry(&mut self, key: &str) -> Result<Self::Entry<'_>, WalkError> {
        self.child_under(key)
            .map(|(&location, sink)| ChildSink { location, sink })
    }

    fn end(self) -> Result<S::Ok, WalkError> {
        ChildSink::<S, LOCATION>::placed(self.location, self.sink.end())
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
        fn puts_the_refusal_under_the_step_of_a_field() {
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
        fn puts_the_refusal_under_the_step_of_an_element() {
            let sink = ChildSink::of_element(3, EncryptFold::sink(&ciphertext()).checked());

            assert_eq!(
                refusal_in(vec!["admin"].visit(sink)),
                Some((Unencryptable::NotAScalar, vec![Step::Index(3)])),
                "the refusal should name the element"
            );
        }
    }

    mod given_a_name_that_the_program_made {
        use super::*;

        #[test]
        fn names_the_field() {
            let name = ["e", "mail"].concat();
            let sink = ChildSink::of_field(&name, EncryptFold::sink(&ciphertext()).checked());

            assert_eq!(
                refusal_in(vec!["ada@example.com"].visit(sink)),
                Some((Unencryptable::NotAScalar, vec![Step::Key(name.clone())])),
                "the refusal should name the field"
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
                "the step should be before the steps that the refusal has"
            );
        }
    }

    /// The location of a child, with its steps as data.
    #[cfg(feature = "dynamic")]
    mod given_the_steps_as_data {
        use super::*;
        use crate::encrypt::Ciphertext;

        /// The sink of a ciphertext at the element `position`.
        fn element(
            position: usize,
        ) -> ChildSink<<<Ciphertext as EncryptFold>::Sink<'static> as Sink>::Checked> {
            ChildSink::of_element(position, EncryptFold::sink(&ciphertext()).checked())
        }

        /// The steps of the refusal of a list by `sink`.
        fn steps_of_a_refusal<SINK>(sink: SINK) -> Option<Vec<Step>>
        where
            SINK: AnySink<Error = WalkError>,
        {
            refusal_in(vec!["a list"].visit(sink)).map(|(_, steps)| steps)
        }

        #[test]
        fn names_one_step_at_depth_1() {
            let location = Steps::from(ChildStep::Field("tags"));
            let refused: WalkError =
                Refusal::new(Unencryptable::NotAScalar, Location::new(Vec::new())).into();

            assert_eq!(
                refusal_in(ChildSink::<(), _>::placed::<()>(location, Err(refused))),
                Some((Unencryptable::NotAScalar, vec![tags()])),
                "the location of a child with no container should be its one step"
            );
        }

        #[test]
        fn names_the_container_before_the_child_at_depth_2() {
            let container = Steps::from(ChildStep::Field("tags"));

            assert_eq!(
                steps_of_a_refusal(element(3).inside(&container)),
                Some(vec![tags(), Step::Index(3)]),
                "the step to the container should be first"
            );
        }

        #[test]
        fn names_each_step_from_the_root_at_depth_3() {
            let root = Steps::from(ChildStep::Field("tags"));
            let container = element(1).inside(&root);

            assert_eq!(
                steps_of_a_refusal(element(2).inside(&container.location)),
                Some(vec![tags(), Step::Index(1), Step::Index(2)]),
                "the steps should be in order from the root"
            );
        }

        #[test]
        fn puts_a_refusal_that_has_a_location_under_each_step() {
            let container = Steps::from(ChildStep::Element(1));
            let child = element(2).inside(&container);
            let refused: WalkError =
                Refusal::new(Unencryptable::MissingKey, Location::new(vec![tags()])).into();

            assert_eq!(
                refusal_in(ChildSink::<(), _>::placed::<()>(
                    child.location,
                    Err(refused)
                )),
                Some((
                    Unencryptable::MissingKey,
                    vec![Step::Index(1), Step::Index(2), tags()]
                )),
                "the steps to the child should be before the steps of the refusal"
            );
        }
    }
}
