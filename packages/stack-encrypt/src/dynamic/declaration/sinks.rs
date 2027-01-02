//! The sinks of a sequence that is read from data.
//!
//! The static sinks of a [`sequence()`](crate::encrypt::sequence()) have
//! each rule: the place of each element, the location of a refusal, and the
//! refusal of an element that the source dropped. Each type here calls one
//! of them, and has no rule of its own.
//!
//! # Why these types exist
//!
//! A static sink has the sink of its child in its type. The type of a
//! static declaration has a last level, so the type of its sink has one too.
//! A [`DynamicDeclaration`] can have itself inside it, so it has no last
//! level. With the static types alone, each level adds a wrapper to the type
//! of the level above it. The compiler builds those types with no end, and
//! refuses the program (E0275).
//!
//! [`DynamicContainer::element`](SeqSink::element) stops it. It gives a
//! child of a child the type [`DynamicChild`], at each depth.
//!
//! The compiler makes that error for a value whose own type has no last
//! level, such as an [`OwnedFrame`](recipher_aead::OwnedFrame). It makes the
//! error in the crate that calls `encrypt` with the value, and not in this
//! crate. So a change here can compile in this crate and break each caller.
//! The tests give a frame to the data for that reason.

use recipher_aead::decrypt::Either;
use recipher_aead::frame::FrameWriter;
use recipher_aead::plaintext::{
    Checked, FixedType, IntoSlot, Logical, Physical, SeqOnly, SeqSink, Sink, TakesMap, TakesNull,
    TakesPassthrough, TakesScalar, TakesSeq,
};

use super::DynamicDeclaration;
use crate::encrypt::child_sink::{ChildLocation, ChildSink, ChildStep, Steps};
use crate::encrypt::operations::{not_a_sequence, SequenceElements, SequenceSink};
use crate::encrypt::{EncryptFold, WalkError};

/// What the walk of one value leaves for the data.
type Staged = <DynamicDeclaration as EncryptFold>::StagedPlaintext;

/// What the walk of a sequence leaves for the data: what the sink of each
/// element returned, in order.
///
/// It is a struct, so that [`Staged`] can have a list of itself in it.
pub struct StagedSequence(pub(super) Vec<Staged>);

/// The sink of a sequence that is read from data, over the static sink.
pub struct DynamicSequenceSink<'s>(SequenceSink<'s, DynamicDeclaration>);

impl<'s> DynamicSequenceSink<'s> {
    /// The sink of a sequence whose elements are declared by `each`.
    pub(super) fn over(each: &'s DynamicDeclaration) -> Self {
        Self(SequenceSink::over(each))
    }
}

impl Sink for DynamicSequenceSink<'_> {
    type Ok = StagedSequence;
    type Error = WalkError;
    type Checked = Checked<Self, SeqOnly>;

    fn checked(self) -> Self::Checked {
        Checked::refusing(self, not_a_sequence)
    }
}

impl<'s> TakesSeq for DynamicSequenceSink<'s> {
    type Seq = DynamicElements<'s>;

    fn seq(self, len: Option<usize>) -> Result<DynamicElements<'s>, WalkError> {
        self.0.seq(len).map(DynamicElements)
    }
}

/// The elements of a sequence that is read from data, over the static sink.
pub struct DynamicElements<'s>(SequenceElements<'s, DynamicDeclaration>);

impl SeqSink for DynamicElements<'_> {
    type Ok = StagedSequence;
    type Error = WalkError;
    /// An element has its one step. So it can be put inside a container.
    type Element<'e>
        = DynamicChild<'e, ChildStep<'static>>
    where
        Self: 'e;

    fn element(&mut self) -> Result<Self::Element<'_>, WalkError> {
        self.0
            .element()
            .map(|element| DynamicChild(element.over(Either::Right)))
    }

    fn end(self) -> Result<StagedSequence, WalkError> {
        self.0.end().map(StagedSequence)
    }
}

/// What a child can be: a node of a value in the clear, or an element that
/// has a declaration.
type Node<'e> = Either<
    FrameWriter<'e, WalkError>,
    IntoSlot<
        <<DynamicDeclaration as EncryptFold>::Sink<'e> as Sink>::Checked,
        &'e mut Option<Staged>,
    >,
>;

/// The sink of a child, at any depth. `LOCATION` is the location of the child:
/// see [`ChildSink`].
pub struct DynamicChild<'e, LOCATION>(ChildSink<Node<'e>, LOCATION>);

impl<'e, LOCATION> Sink for DynamicChild<'e, LOCATION>
where
    LOCATION: ChildLocation + Into<Steps<'e>>,
{
    type Ok = <Node<'e> as Sink>::Ok;
    type Error = WalkError;
    type Checked = Self;

    fn checked(self) -> Self {
        self
    }
}

impl<'e, LOCATION> TakesScalar for DynamicChild<'e, LOCATION>
where
    LOCATION: ChildLocation + Into<Steps<'e>>,
{
    fn scalar(self, ty: Option<Logical>, value: Physical<'_>) -> Result<Self::Ok, WalkError> {
        self.0.scalar(ty, value)
    }

    fn json_text(self, text: &str) -> Result<Self::Ok, WalkError> {
        self.0.json_text(text)
    }
}

impl<'e, LOCATION> TakesNull for DynamicChild<'e, LOCATION>
where
    LOCATION: ChildLocation + Into<Steps<'e>>,
{
    fn null(self) -> Result<Self::Ok, WalkError> {
        self.0.null()
    }

    fn typed_null(self, ty: FixedType) -> Result<Self::Ok, WalkError> {
        self.0.typed_null(ty)
    }
}

impl<'e, LOCATION> TakesSeq for DynamicChild<'e, LOCATION>
where
    LOCATION: ChildLocation + Into<Steps<'e>>,
{
    type Seq = DynamicContainer<'e>;

    fn seq(self, len: Option<usize>) -> Result<DynamicContainer<'e>, WalkError> {
        self.0
            .seq(len)
            .map(|elements| DynamicContainer(elements.with_steps()))
    }
}

/// Only a value in the clear has a map, so a map needs no type of its own.
impl<'e, LOCATION> TakesMap for DynamicChild<'e, LOCATION>
where
    LOCATION: ChildLocation + Into<Steps<'e>>,
{
    type Map = <ChildSink<Node<'e>, LOCATION> as TakesMap>::Map;

    fn map(self, len: Option<usize>) -> Result<Self::Map, WalkError> {
        self.0.map(len)
    }
}

impl<'e, LOCATION> TakesPassthrough for DynamicChild<'e, LOCATION>
where
    LOCATION: ChildLocation + Into<Steps<'e>>,
{
    type Passthrough = <ChildSink<Node<'e>, LOCATION> as TakesPassthrough>::Passthrough;

    fn passthrough(self) -> Result<Self::Passthrough, WalkError> {
        self.0.passthrough()
    }
}

/// The elements of a sequence that a [`DynamicChild`] opened.
pub struct DynamicContainer<'c>(ChildSink<<Node<'c> as TakesSeq>::Seq, Steps<'c>>);

impl<'c> SeqSink for DynamicContainer<'c> {
    type Ok = <Node<'c> as Sink>::Ok;
    type Error = WalkError;
    type Element<'e>
        = DynamicChild<'e, Steps<'e>>
    where
        Self: 'e;

    /// The sink of the next element, with the steps to it.
    ///
    /// A node of a value in the clear has no step of its own. So it is at
    /// the location of that value. An element of a sequence in the data has
    /// one step, and it goes inside the location of the sequence.
    ///
    /// A ciphertext, and a passthrough of a stated plaintext, open no
    /// sequence. The types of their elements have no value, so the `match`
    /// has no arm for them.
    fn element(&mut self) -> Result<Self::Element<'_>, WalkError> {
        let (container, child) = self.0.next_child()?;
        Ok(DynamicChild(match child {
            Either::Left(clear)
            | Either::Right(Either::Right(Either::Left(Either::Left(clear)))) => {
                ChildSink::at(*container, Either::Left(clear))
            }
            Either::Right(Either::Right(Either::Right(DynamicChild(element)))) => {
                element.inside(container)
            }
        }))
    }

    fn end(self) -> Result<Self::Ok, WalkError> {
        self.0.end()
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use proptest::prelude::*;
    use recipher_aead::plaintext::{AnySink, Step};
    use recipher_aead::{EncryptError, OwnedFrame, Unencryptable};

    use super::*;
    use crate::encrypt::{ciphertext, passthrough, sequence, Declaration};
    use crate::{segment, Encrypt, EncryptNull};

    /// The data of a sequence inside `depth` sequences in all, with `inside`
    /// as the declaration of the innermost element.
    fn nested<D>(depth: usize, inside: D) -> DynamicDeclaration
    where
        D: Declaration,
    {
        let inside = DynamicDeclaration::from_declaration(inside).expect("it has data");
        (0..depth).fold(inside, |each, _| {
            DynamicDeclaration::from_declaration(sequence().each(each)).expect("it has data")
        })
    }

    fn tag() -> impl Declaration {
        ciphertext().of::<String>().path(segment!("tags"))
    }

    fn frame(value: impl Encrypt) -> OwnedFrame {
        OwnedFrame::of(value).expect("the value has a frame")
    }

    /// What the walk of `value` leaves for `data`.
    fn walk(data: &DynamicDeclaration, value: impl Encrypt) -> Result<Staged, WalkError> {
        value.visit(data.sink().checked())
    }

    /// The reason and the steps of the refusal of `value`, if it is one.
    fn refusal(
        data: &DynamicDeclaration,
        value: impl Encrypt,
    ) -> Option<(Unencryptable, Vec<Step>)> {
        match walk(data, value) {
            Err(EncryptError::Shape(refusal)) => {
                Some((refusal.reason(), refusal.location().steps().to_vec()))
            }
            _ => None,
        }
    }

    mod given_a_frame {
        //! The type of a frame does not say how deep it is. So each test here
        //! needs one sink type for a child at any depth, to compile.
        use super::*;

        /// Lists inside lists, with `leaf` at `path`. Each list has the
        /// elements before its step of `path`, and they are accepted.
        fn with_a_leaf_at(path: &[usize], leaf: OwnedFrame) -> OwnedFrame {
            let Some((&step, below)) = path.split_first() else {
                return leaf;
            };
            let accepted = || match below.is_empty() {
                true => frame("ada"),
                false => frame(Vec::<String>::new()),
            };
            let elements = std::iter::repeat_with(accepted)
                .take(step)
                .chain([with_a_leaf_at(below, leaf)]);
            frame(elements.collect::<Vec<_>>())
        }

        proptest! {
            #[test]
            fn names_each_step_to_a_refused_value_at_any_depth(
                path in prop::collection::vec(0usize..4, 1..7),
            ) {
                let data = nested(path.len(), tag());

                prop_assert_eq!(
                    refusal(&data, with_a_leaf_at(&path, frame(7u64))),
                    Some((
                        Unencryptable::WrongType,
                        path.iter().copied().map(Step::Index).collect()
                    )),
                    "the steps should be the path to the value, from the root"
                );
            }

            #[test]
            fn takes_a_value_that_the_data_declares_at_any_depth(
                path in prop::collection::vec(0usize..4, 1..7),
            ) {
                let data = nested(path.len(), tag());

                prop_assert!(
                    walk(&data, with_a_leaf_at(&path, frame("grace"))).is_ok(),
                    "text at the depth of the ciphertext should be taken"
                );
            }
        }

        #[test]
        fn refuses_a_value_that_is_not_a_sequence_at_its_location() {
            let map = frame(BTreeMap::from([("k", "x")]));

            assert_eq!(
                refusal(&nested(2, tag()), frame(vec![frame(vec!["ada"]), map])),
                Some((Unencryptable::NotASequence, vec![Step::Index(1)])),
                "a map should be refused as an element that is a sequence"
            );
        }

        #[test]
        fn keeps_a_map_of_lists_as_a_value_in_the_clear() {
            let value = || BTreeMap::from([("tags", vec![vec!["ada"], vec![]])]);

            let staged = walk(&nested(2, passthrough()), frame(vec![vec![frame(value())]]));

            let Ok(Either::Right(Either::Right(StagedSequence(rows)))) = staged else {
                panic!("the value should be taken as a sequence");
            };
            let [Either::Right(Either::Right(StagedSequence(row)))] = rows.as_slice() else {
                panic!("the sequence should have one row");
            };
            let [Either::Right(Either::Left(Either::Left(kept)))] = row.as_slice() else {
                panic!("the row should have one value in the clear");
            };
            assert_eq!(
                kept.frame().as_bytes(),
                frame(value()).frame().as_bytes(),
                "the value should be kept as it is"
            );
        }
    }

    mod given_a_source_that_drops_the_sink_of_an_element {
        use super::*;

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

        #[test]
        fn refuses_it_at_its_location() {
            assert_eq!(
                refusal(&nested(1, tag()), DropsItsElement),
                Some((Unencryptable::DroppedChild, vec![Step::Index(0)])),
                "the element should be named"
            );
            assert_eq!(
                refusal(&nested(2, tag()), vec![DropsItsElement]),
                Some((
                    Unencryptable::DroppedChild,
                    vec![Step::Index(0), Step::Index(0)]
                )),
                "the row should be named before the element"
            );
        }
    }
}
