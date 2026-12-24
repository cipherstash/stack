//! A sink whose result goes into a place: [`IntoSlot`] and [`Slot`].
//!
//! A source walks the child of a container into the sink that
//! [`SeqSink::element`] or [`MapSink::entry`] returns, and drops what that
//! sink returns. So a child that keeps a value writes it into its
//! container, through the borrow that `element` or `entry` lends. An
//! `IntoSlot` is that one write: it forwards every call to the sink inside
//! it, and gives the sink's result to a [`Slot`].

use crate::plaintext::kinds::{FixedType, Logical, Physical};
use crate::plaintext::{
    MapSink, SeqSink, Sink, TakesMap, TakesNull, TakesPassthrough, TakesScalar, TakesSeq,
};

/// Where the result of a sink goes, when the sink finishes.
///
/// [`IntoSlot`] calls [`put`](Self::put) with the result of the sink
/// inside it. Its own result is what `put` returns.
///
/// | The slot | `put` | What `IntoSlot` returns |
/// |---|---|---|
/// | `&mut Option<T>`: the place of one child in a container | Writes `Some(value)` | `()` |
/// | A type that wraps the value | Wraps it | The wrapped value |
pub trait Slot<T> {
    /// What the sink returns once the value is in its place.
    type Ok;

    /// Put `value` in its place.
    fn put(self, value: T) -> Self::Ok;
}

/// The place of one child in its container.
impl<T> Slot<T> for &mut Option<T> {
    type Ok = ();

    fn put(self, value: T) {
        *self = Some(value);
    }
}

/// A sink whose result goes into a [`Slot`] when the sink finishes.
///
/// It forwards every call to the sink inside it. A sequence or a map that
/// it opens forwards each child too, and puts the result when it ends. A
/// subtree in the clear puts its result when the sink of the subtree
/// finishes. So the result is put once, when the sink finishes. A sink
/// that fails puts nothing.
///
/// A source can still fail after the sink has put its result. A
/// hand-written [`Encrypt::visit`](crate::Encrypt::visit) can give a
/// scalar to the sink, and then return an error of its own. The place
/// then holds the result, and the caller gets the error. A container owns
/// the place of each child, and a source that fails drops the container
/// without a call to `end`. So the places go with it.
///
/// A container uses it for each child that keeps a value. The container
/// owns a place for each child, and the child writes into it:
///
/// ```
/// use recipher_aead::frame::OwnedFrameSink;
/// use recipher_aead::plaintext::IntoSlot;
/// use recipher_aead::{DecodeError, Encrypt, OwnedFrame, ValueKind};
///
/// // The place that a container owns for one child.
/// let mut place: Option<OwnedFrame> = None;
///
/// // The child sink returns `()`. Its frame is in the place.
/// "alice".visit(IntoSlot::new(OwnedFrameSink::<DecodeError>::new(), &mut place))?;
///
/// let frame = place.expect("the walk put the frame in the place");
/// assert_eq!(frame.frame().kind(), Some(ValueKind::String));
/// # Ok::<(), DecodeError>(())
/// ```
pub struct IntoSlot<S, P> {
    sink: S,
    place: P,
}

impl<S, P> IntoSlot<S, P> {
    /// `sink`, whose result goes into `place`.
    pub fn new(sink: S, place: P) -> Self {
        Self { sink, place }
    }
}

/// An `IntoSlot` takes a shape when the sink inside it takes it.
impl<S, P> Sink for IntoSlot<S, P>
where
    S: Sink,
    P: Slot<S::Ok>,
{
    type Ok = P::Ok;
    type Error = S::Error;
    type Checked = IntoSlot<S::Checked, P>;

    fn checked(self) -> Self::Checked {
        IntoSlot::new(self.sink.checked(), self.place)
    }
}

impl<S, P> TakesScalar for IntoSlot<S, P>
where
    S: TakesScalar,
    P: Slot<S::Ok>,
{
    fn scalar(self, ty: Option<Logical>, value: Physical<'_>) -> Result<P::Ok, S::Error> {
        let IntoSlot { sink, place } = self;
        sink.scalar(ty, value).map(|ok| place.put(ok))
    }

    fn json_text(self, text: &str) -> Result<P::Ok, S::Error> {
        let IntoSlot { sink, place } = self;
        sink.json_text(text).map(|ok| place.put(ok))
    }
}

impl<S, P> TakesNull for IntoSlot<S, P>
where
    S: TakesNull,
    P: Slot<S::Ok>,
{
    fn null(self) -> Result<P::Ok, S::Error> {
        let IntoSlot { sink, place } = self;
        sink.null().map(|ok| place.put(ok))
    }

    fn typed_null(self, ty: FixedType) -> Result<P::Ok, S::Error> {
        let IntoSlot { sink, place } = self;
        sink.typed_null(ty).map(|ok| place.put(ok))
    }
}

/// The sequence puts its result in the place when it ends.
impl<S, P> TakesSeq for IntoSlot<S, P>
where
    S: TakesSeq,
    P: Slot<S::Ok>,
{
    type Seq = IntoSlot<S::Seq, P>;

    fn seq(self, len: Option<usize>) -> Result<Self::Seq, S::Error> {
        let IntoSlot { sink, place } = self;
        sink.seq(len).map(|seq| IntoSlot::new(seq, place))
    }
}

/// The map puts its result in the place when it ends.
impl<S, P> TakesMap for IntoSlot<S, P>
where
    S: TakesMap,
    P: Slot<S::Ok>,
{
    type Map = IntoSlot<S::Map, P>;

    fn map(self, len: Option<usize>) -> Result<Self::Map, S::Error> {
        let IntoSlot { sink, place } = self;
        sink.map(len).map(|map| IntoSlot::new(map, place))
    }
}

/// The sink of the subtree puts its result in the place when it finishes.
impl<S, P> TakesPassthrough for IntoSlot<S, P>
where
    S: TakesPassthrough,
    P: Slot<S::Ok>,
{
    type Passthrough = IntoSlot<S::Passthrough, P>;

    fn passthrough(self) -> Result<Self::Passthrough, S::Error> {
        let IntoSlot { sink, place } = self;
        sink.passthrough().map(|inner| IntoSlot::new(inner, place))
    }
}

/// Each element goes to the sequence inside. The result goes into the
/// place at the end.
impl<Q, P> SeqSink for IntoSlot<Q, P>
where
    Q: SeqSink,
    P: Slot<Q::Ok>,
{
    type Ok = P::Ok;
    type Error = Q::Error;
    type Element<'e>
        = Q::Element<'e>
    where
        Self: 'e;

    fn element(&mut self) -> Result<Self::Element<'_>, Q::Error> {
        self.sink.element()
    }

    fn end(self) -> Result<P::Ok, Q::Error> {
        let IntoSlot { sink, place } = self;
        sink.end().map(|ok| place.put(ok))
    }
}

/// Each entry goes to the map inside. The result goes into the place at
/// the end.
impl<M, P> MapSink for IntoSlot<M, P>
where
    M: MapSink,
    P: Slot<M::Ok>,
{
    type Ok = P::Ok;
    type Error = M::Error;
    type Entry<'e>
        = M::Entry<'e>
    where
        Self: 'e;

    fn entry(&mut self, key: &str) -> Result<Self::Entry<'_>, M::Error> {
        self.sink.entry(key)
    }

    fn end(self) -> Result<P::Ok, M::Error> {
        let IntoSlot { sink, place } = self;
        sink.end().map(|ok| place.put(ok))
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use super::*;
    use crate::decrypt::DecodeError;
    use crate::frame::OwnedFrameSink;
    use crate::plaintext::{AnySink, Encrypt, EncryptNull};
    use crate::{to_frame, OwnedFrame};

    /// The frame that `value` writes into the place of an `IntoSlot`, and
    /// what the walk returned.
    fn put(value: impl Encrypt) -> (Result<(), DecodeError>, Option<OwnedFrame>) {
        let mut place = None;
        let walked = value.visit(IntoSlot::new(OwnedFrameSink::new(), &mut place));
        (walked, place)
    }

    /// The bytes of the frame of `value`, as `to_frame` writes them.
    fn frame_of(value: impl Encrypt) -> Vec<u8> {
        let buffer = to_frame(value).expect("the value has a frame");
        OwnedFrame::from_buffer(buffer)
            .expect("the frame is whole")
            .frame()
            .as_bytes()
            .to_vec()
    }

    /// The bytes of the frame in `place`.
    fn bytes(place: Option<OwnedFrame>) -> Option<Vec<u8>> {
        place.map(|frame| frame.frame().as_bytes().to_vec())
    }

    /// A slot that wraps the value, and returns it.
    struct Wrapped;

    impl Slot<OwnedFrame> for Wrapped {
        type Ok = (OwnedFrame,);

        fn put(self, frame: OwnedFrame) -> (OwnedFrame,) {
            (frame,)
        }
    }

    /// A value in the clear: a passthrough of the sequence `[1, 2]`.
    struct InTheClear;

    impl Encrypt for InTheClear {
        fn visit<S: AnySink>(self, sink: S) -> Result<S::Ok, S::Error> {
            vec![1u16, 2].visit(sink.passthrough()?)
        }
    }

    impl EncryptNull for InTheClear {}

    /// A source that fails after it opens a sequence.
    struct Fails;

    impl Encrypt for Fails {
        fn visit<S: AnySink>(self, sink: S) -> Result<S::Ok, S::Error> {
            let mut seq = sink.seq(Some(2))?;
            1u16.visit(seq.element()?)?;
            Err(crate::plaintext::Error::source(
                crate::plaintext::SourceError::msg("the source failed"),
            ))
        }
    }

    impl EncryptNull for Fails {}

    #[test]
    fn puts_the_result_of_a_scalar() {
        let (walked, place) = put(7u64);

        assert!(walked.is_ok(), "the walk should succeed, got: {walked:?}");
        assert_eq!(bytes(place), Some(frame_of(7u64)));
    }

    #[test]
    fn puts_the_result_of_a_null() {
        let (walked, place) = put(None::<String>);

        assert!(walked.is_ok(), "the walk should succeed, got: {walked:?}");
        assert_eq!(bytes(place), Some(frame_of(None::<String>)));
    }

    #[test]
    fn puts_the_result_of_a_sequence_when_it_ends() {
        let (walked, place) = put(vec![1u16, 2, 3]);

        assert!(walked.is_ok(), "the walk should succeed, got: {walked:?}");
        assert_eq!(bytes(place), Some(frame_of(vec![1u16, 2, 3])));
    }

    #[test]
    fn puts_the_result_of_a_map_when_it_ends() {
        let map = BTreeMap::from([("a", 1u16), ("b", 2u16)]);

        let (walked, place) = put(map.clone());

        assert!(walked.is_ok(), "the walk should succeed, got: {walked:?}");
        assert_eq!(bytes(place), Some(frame_of(map)));
    }

    #[test]
    fn puts_the_result_of_a_subtree_in_the_clear() {
        let (walked, place) = put(InTheClear);

        assert!(walked.is_ok(), "the walk should succeed, got: {walked:?}");
        assert_eq!(bytes(place), Some(frame_of(InTheClear)));
    }

    #[test]
    fn puts_nothing_when_the_source_fails_before_the_sink_finishes() {
        let (walked, place) = put(Fails);

        assert!(walked.is_err(), "the walk should fail");
        assert!(
            place.is_none(),
            "a sink that does not finish should put nothing"
        );
    }

    #[test]
    fn returns_what_its_slot_returns() {
        let wrapped = 7u64.visit(IntoSlot::new(OwnedFrameSink::<DecodeError>::new(), Wrapped));

        let bytes = wrapped.map(|(frame,)| frame.frame().as_bytes().to_vec());
        assert_eq!(bytes.ok(), Some(frame_of(7u64)));
    }

    #[test]
    fn checked_puts_into_the_same_place() {
        let mut place = None;

        let walked =
            7u64.visit(IntoSlot::new(OwnedFrameSink::<DecodeError>::new(), &mut place).checked());

        assert!(walked.is_ok(), "the walk should succeed, got: {walked:?}");
        assert_eq!(bytes(place), Some(frame_of(7u64)));
    }
}
