use super::*;
use crate::frame::{FrameMap, FrameSeq};
use crate::plaintext::kinds::{MAX_DATE_DAYS, MAX_TIMESTAMP_NANOS};
use crate::plaintext::record::{record, Event, Owned};
use crate::plaintext::{
    AnySink, EncryptRef, Int, Raw, TakesMap, TakesScalar, TakesSeq, TimeUnit, ValueKind, Width,
};
use crate::EncryptNull;

/// A value of any shape, to walk into the frame's sinks.
#[derive(Clone)]
enum V {
    Null,
    Undefined,
    Bool(bool),
    I32(i32),
    U64(u64),
    F64(f64),
    Text(&'static str),
    Bytes(&'static [u8]),
    Raw(Raw<'static>),
    TypedNull(FixedType),
    Seq(Vec<V>),
    Map(Vec<(&'static str, V)>),
    Pass(Box<V>),
    /// A sequence whose second element sink is dropped unwritten.
    DropsAChild,
    /// A sequence holding a sequence with an element that is never
    /// ended, so its count is never written.
    Unended,
}

impl Encrypt for &V {
    fn visit<S: AnySink>(self, sink: S) -> Result<S::Ok, S::Error> {
        match self {
            V::Null => sink.scalar(None, Physical::Null),
            V::Undefined => sink.scalar(Some(Logical::Undefined), Physical::Null),
            V::Bool(b) => sink.scalar(None, Physical::Bool(*b)),
            V::I32(i) => sink.scalar(None, Physical::Int(Int::I32(*i))),
            V::U64(i) => sink.scalar(None, Physical::Int(Int::U64(*i))),
            V::F64(f) => (*f).visit(sink),
            V::Text(t) => sink.scalar(None, Physical::Text(t)),
            V::Bytes(b) => sink.scalar(None, Physical::Bytes(b)),
            V::Raw(raw) => raw.visit(sink),
            V::TypedNull(ty) => sink.typed_null(*ty),
            V::Seq(items) => {
                let mut seq = sink.seq(Some(items.len()))?;
                for item in items {
                    item.visit(seq.element()?)?;
                }
                seq.end()
            }
            V::Map(entries) => {
                let mut map = sink.map(Some(entries.len()))?;
                for (key, value) in entries {
                    value.visit(map.entry(key)?)?;
                }
                map.end()
            }
            V::Pass(inner) => inner.visit_ref(sink.passthrough()?),
            V::DropsAChild => {
                let mut seq = sink.seq(None)?;
                1u16.visit(seq.element()?)?;
                let _ = seq.element()?;
                seq.end()
            }
            V::Unended => {
                let mut seq = sink.seq(None)?;
                let mut inner = seq.element()?.seq(None)?;
                true.visit(inner.element()?)?;
                drop(inner);
                seq.end()
            }
        }
    }
}

impl Encrypt for V {
    fn visit<S: AnySink>(self, sink: S) -> Result<S::Ok, S::Error> {
        (&self).visit(sink)
    }
}

impl EncryptNull for V {}

fn frame(value: &V) -> OwnedFrame {
    OwnedFrame::of(value).expect("in the model")
}

fn bytes(value: &V) -> Vec<u8> {
    crate::to_frame(value).expect("frames").risky_ref().clone()
}

fn buffer(bytes: &[u8]) -> Buffer {
    let mut buffer = Buffer::new();
    buffer.extend_from_slice(bytes);
    buffer
}

fn opened(value: &V) -> Result<OwnedFrame, DecodeError> {
    value.visit(OwnedFrame::sink().checked())
}

fn fixed(ty: Option<Logical>, width: Width) -> FixedType {
    FixedType::new(ty, width).expect("a fixed-width type")
}

fn every_variant() -> V {
    V::Map(vec![
        ("n", V::Null),
        ("u", V::Undefined),
        ("b", V::Bool(true)),
        ("i32", V::I32(-3)),
        ("u64", V::U64(u64::MAX)),
        ("f64", V::F64(f64::NAN)),
        ("s", V::Text("alice")),
        ("bytes", V::Bytes(&[1, 2, 3])),
        (
            "list",
            V::Seq(vec![V::Text("a"), V::Pass(Box::new(V::Text("p")))]),
        ),
        ("empty", V::Seq(vec![])),
        ("none", V::Map(vec![])),
    ])
}

/// A typed null of each kind of fixed type, a logical type this build
/// does not know among them.
fn typed_nulls() -> Vec<FixedType> {
    vec![
        fixed(None, Width::I64),
        fixed(None, Width::F32),
        fixed(Some(Logical::Date), Width::I32),
        fixed(Some(Logical::Decimal { scale: 2 }), Width::I128),
        fixed(Some(Logical::Timestamp(TimeUnit::Micros)), Width::I64),
        fixed(Some(Logical::Uuid), Width::Bytes16),
        fixed(
            Some(Logical::from_wire(200, 0).expect("an unknown logical type")),
            Width::I32,
        ),
    ]
}

fn typed_null_bytes(ty: FixedType) -> Vec<u8> {
    let mut out = Vec::new();
    leaf::write_typed_null(ty, &mut out);
    out
}

/// A value's frame is the frame `to_frame` writes for it, byte for byte,
/// walks back as the value by reference and by value, and comes out of
/// `into_buffer` unchanged.
#[test]
fn a_frame_is_the_values_own_frame() {
    let value = every_variant();
    let owned = frame(&value);
    assert_eq!(owned.frame().as_bytes(), bytes(&value).as_slice());
    assert_eq!(
        record(&owned).expect("walks"),
        record(&value).expect("walks")
    );
    assert_eq!(
        record(frame(&value)).expect("walks by value"),
        record(&value).expect("walks")
    );
    assert_eq!(owned.into_buffer().risky_ref(), &bytes(&value));
}

/// `from_buffer` takes the buffer's bytes without a copy, keeps them
/// as they are, and refuses what is not one frame.
#[test]
fn from_buffer_moves_a_frame_and_refuses_anything_else() {
    let mut written = Buffer::new();
    FrameWriter::new(&mut written)
        .scalar(None, Physical::Text("alice"))
        .expect("writes");
    let at = written.risky_ref().as_ptr();
    let moved = OwnedFrame::from_buffer(written).expect("a frame");
    assert_eq!(moved.frame().as_bytes().as_ptr(), at, "moved, not copied");
    assert_eq!(moved.frame(), frame(&V::Text("alice")).frame());
    assert_eq!(moved.into_buffer().risky_ref().as_ptr(), at, "handed back");
    for refused in [&[][..], &[ARRAY, 1, 0, 0, 0], &[tags::NULL, tags::NULL]] {
        assert_eq!(
            OwnedFrame::from_buffer(buffer(refused)).err(),
            Some(FrameError)
        );
    }
}

/// A typed null is a plain null once written or opened: its padding
/// belongs to a sealed leaf. `typed_null` and `from_buffer` keep it.
#[test]
fn a_typed_null_is_kept_only_where_it_is_asked_for() {
    let null = OwnedFrame::null();
    assert_eq!(null.frame().as_bytes(), [tags::NULL]);
    assert!(null.frame().is_null());
    for ty in typed_nulls() {
        assert_eq!(frame(&V::TypedNull(ty)).frame(), null.frame(), "{ty:?}");
        let opened = opened(&V::TypedNull(ty)).expect("opens");
        assert_eq!(opened.frame(), null.frame(), "{ty:?} opened");

        let host = typed_null_bytes(ty);
        let kept = OwnedFrame::typed_null(ty);
        assert_eq!(kept.frame().as_bytes(), host.as_slice(), "{ty:?} kept");
        assert_eq!(record(&kept).expect("walks"), [Event::TypedNull(ty)]);
        let moved = OwnedFrame::from_buffer(buffer(&host)).expect("a frame");
        assert_eq!(moved.frame(), kept.frame(), "{ty:?} moved in as it is");
    }
}

/// A date, a decimal, a timestamp and a UUID keep their logical type
/// and its parameters, written or opened. So does a logical type this
/// build does not know, which has no kind.
#[test]
fn logical_types_are_kept_as_written() {
    let unknown = Logical::from_wire(200, 9).expect("an unknown logical type");
    let cases = [
        Raw(Some(Logical::Date), Physical::Int(Int::I32(19_782))),
        Raw(
            Some(Logical::Decimal { scale: 2 }),
            Physical::Int(Int::I64(150)),
        ),
        Raw(
            Some(Logical::Timestamp(TimeUnit::Micros)),
            Physical::Int(Int::I64(-2_000_000)),
        ),
        Raw(Some(Logical::Uuid), Physical::Bytes(&[7; 16])),
        Raw(Some(unknown), Physical::Int(Int::I32(1))),
    ];
    for raw in cases {
        let owned = OwnedFrame::of(raw).expect("in the model");
        assert_eq!(owned.frame().as_bytes(), bytes(&V::Raw(raw)).as_slice());
        let opened = opened(&V::Raw(raw)).expect("opens");
        assert_eq!(opened.frame(), owned.frame(), "{raw:?} opens as written");
    }
}

/// A scalar its logical type does not admit is refused, at the top, in
/// a container or inside a passthrough: by `of` as the writer refuses
/// it, and when opened as a decrypt target refuses a value.
#[test]
fn what_a_logical_type_does_not_admit_is_refused() {
    let refused = [
        Raw(Some(Logical::Uuid), Physical::Bytes(&[7; 15])),
        Raw(Some(Logical::Uuid), Physical::Text("0123456789abcdef")),
        Raw(
            Some(Logical::Date),
            Physical::Int(Int::I64(i64::from(MAX_DATE_DAYS) + 1)),
        ),
        Raw(
            Some(Logical::Timestamp(TimeUnit::Nanos)),
            Physical::Int(Int::I128(MAX_TIMESTAMP_NANOS + 1)),
        ),
        Raw(Some(Logical::Undefined), Physical::Bool(true)),
    ];
    for raw in refused {
        for value in [
            V::Raw(raw),
            V::Seq(vec![V::Raw(raw)]),
            V::Map(vec![("k", V::Raw(raw))]),
            V::Pass(Box::new(V::Raw(raw))),
        ] {
            assert!(
                matches!(OwnedFrame::of(&value), Err(FrameWriteError::Invalid)),
                "{raw:?}"
            );
            assert!(
                matches!(
                    opened(&value),
                    Err(DecodeError::Expected("a scalar its logical type admits"))
                ),
                "{raw:?} opened"
            );
        }
    }
}

/// The writer's refusals, as a decrypt target reports them: each is
/// the source of a `DecodeError::Source`, and a source's own failure is
/// that failure.
#[test]
fn a_write_refusal_is_a_decode_errors_source() {
    let cause = |error: &DecodeError| match error {
        DecodeError::Source(source) => source
            .inner()
            .downcast_ref::<FrameWriteError>()
            .map(ToString::to_string),
        _ => None,
    };
    for refusal in [
        FrameWriteError::TooDeep,
        FrameWriteError::DuplicateKey,
        FrameWriteError::Unwritten,
    ] {
        let message = refusal.to_string();
        assert_eq!(cause(&DecodeError::from(refusal)), Some(message));
    }
    let failed = DecodeError::from(FrameWriteError::Source(SourceError::msg("threw")));
    assert!(
        matches!(&failed, DecodeError::Source(source) if source.to_string() == "threw"),
        "{failed:?}"
    );
    assert_eq!(cause(&failed), None, "not wrapped twice");
}

/// A repeated key is refused, written or opened, and not named: the
/// writer finds it among the key ranges of the frame.
#[test]
fn a_repeated_key_is_refused() {
    let repeated = V::Map(vec![("k", V::Null), ("k", V::Null)]);
    let hidden = V::Pass(Box::new(V::Seq(vec![repeated.clone()])));
    for value in [&repeated, &hidden] {
        assert!(matches!(
            OwnedFrame::of(value),
            Err(FrameWriteError::DuplicateKey)
        ));
        assert!(matches!(
            opened(value),
            Err(DecodeError::Source(ref source))
                if matches!(
                    source.inner().downcast_ref::<FrameWriteError>(),
                    Some(FrameWriteError::DuplicateKey)
                )
        ));
    }
    let distinct = V::Map(vec![("j", V::Null), ("k", V::Null)]);
    assert!(OwnedFrame::of(&distinct).is_ok());
    assert!(opened(&distinct).is_ok());
}

/// An opened container checks the length it said it had.
#[test]
fn an_opened_container_holds_the_children_it_said_it_had() {
    struct Says(usize, bool);
    impl Encrypt for &Says {
        fn visit<S: AnySink>(self, sink: S) -> Result<S::Ok, S::Error> {
            if self.1 {
                let mut map = sink.map(Some(self.0))?;
                true.visit(map.entry("k")?)?;
                map.end()
            } else {
                let mut seq = sink.seq(Some(self.0))?;
                true.visit(seq.element()?)?;
                seq.end()
            }
        }
    }

    impl crate::EncryptNull for Says {}
    for map in [false, true] {
        assert!(Says(1, map).visit(OwnedFrame::sink().checked()).is_ok());
        assert!(matches!(
            Says(2, map).visit(OwnedFrame::sink().checked()),
            Err(DecodeError::Source(ref source))
                if matches!(
                    source.inner().downcast_ref::<FrameWriteError>(),
                    Some(FrameWriteError::CountMismatch)
                )
        ));
    }
}

/// A source that drops a child sink unwritten, leaves a container
/// unended, or nests too deep, is refused rather than kept as bytes
/// that are no frame.
#[test]
fn an_unfinished_value_is_refused() {
    let refused = |result: Result<OwnedFrame, DecodeError>, want: FrameWriteError| {
        matches!(
            result,
            Err(DecodeError::Source(ref source))
                if source.inner().downcast_ref::<FrameWriteError>().map(ToString::to_string)
                    == Some(want.to_string())
        )
    };
    assert!(matches!(
        OwnedFrame::of(&V::DropsAChild),
        Err(FrameWriteError::Unwritten)
    ));
    assert!(refused(opened(&V::DropsAChild), FrameWriteError::Unwritten));
    assert!(matches!(
        OwnedFrame::of(&V::Unended),
        Err(FrameWriteError::Unfinished)
    ));
    assert!(refused(opened(&V::Unended), FrameWriteError::Unfinished));
    let too_deep = (0..=crate::frame::MAX_DEPTH).fold(V::Null, |inner, _| V::Seq(vec![inner]));
    assert!(matches!(
        OwnedFrame::of(&too_deep),
        Err(FrameWriteError::TooDeep)
    ));
    assert!(refused(opened(&too_deep), FrameWriteError::TooDeep));
    let too_deep_map =
        (0..=crate::frame::MAX_DEPTH).fold(V::Null, |inner, _| V::Map(vec![("k", inner)]));
    assert!(refused(opened(&too_deep_map), FrameWriteError::TooDeep));
}

/// A source's own failure reaches the caller as the source's error.
#[test]
fn a_failing_source_is_refused_with_its_error() {
    struct Fails;
    impl Encrypt for &Fails {
        fn visit<S: AnySink>(self, _: S) -> Result<S::Ok, S::Error> {
            Err(S::Error::source(SourceError::msg("getter threw")))
        }
    }

    impl crate::EncryptNull for Fails {}
    struct HidesFails;
    impl Encrypt for &HidesFails {
        fn visit<S: AnySink>(self, sink: S) -> Result<S::Ok, S::Error> {
            Fails.visit_ref(sink.passthrough()?)
        }
    }

    impl crate::EncryptNull for HidesFails {}
    assert!(matches!(
        OwnedFrame::of(&Fails),
        Err(FrameWriteError::Source(ref source)) if source.to_string() == "getter threw"
    ));
    assert!(matches!(
        (&HidesFails).visit(OwnedFrame::sink().checked()),
        Err(DecodeError::Source(ref source)) if source.to_string() == "getter threw"
    ));
}

/// Every value opens to the frame it was written as, and a container
/// is written in one buffer: its children are never copied.
#[test]
fn opening_writes_the_frame_it_reads() {
    for value in [
        every_variant(),
        V::Text("x"),
        V::Null,
        V::I32(1),
        V::Pass(Box::new(V::Text("p"))),
        V::Seq(vec![V::Map(vec![("a", V::Seq(vec![V::I32(1)]))])]),
    ] {
        let opened = opened(&value).expect("opens");
        assert_eq!(opened.frame(), frame(&value).frame());
    }
}

/// The frame an `OwnedFrame` lends is its buffer, not a copy.
#[test]
fn the_frame_is_the_buffer() {
    let owned = frame(&V::Seq(vec![V::Text("a")]));
    let lent = owned.frame();
    assert_eq!(
        lent.as_bytes(),
        bytes(&V::Seq(vec![V::Text("a")])).as_slice()
    );
    let again = owned.frame();
    assert_eq!(lent.as_bytes().as_ptr(), again.as_bytes().as_ptr());
    assert_eq!(lent.kind(), Some(ValueKind::Array));
}

/// A zeroized frame is wiped and holds the plain null, so it is still
/// one frame: it reads, walks and seals as a null.
#[test]
fn a_zeroized_frame_holds_the_null() {
    let mut owned = frame(&V::Seq(vec![V::Pass(Box::new(V::Text("p")))]));
    owned.zeroize();
    assert_eq!(owned.frame().as_bytes(), [tags::NULL]);
    assert!(owned.frame().is_null());
    assert_eq!(
        record(&owned).expect("walks"),
        [Event::Scalar(None, Owned::Null)]
    );
    assert_eq!(owned.into_buffer().risky_ref(), &[tags::NULL]);
}

#[test]
fn debug_redacts_the_frame() {
    let shown = format!("{:?}", frame(&V::Text("secret")));
    assert!(shown.ends_with("OwnedFrame(\"***\")"), "{shown}");
    assert!(!shown.contains("secret"), "{shown}");
}

/// The sinks an opened container hands its children are frame writers
/// reporting the target's error, at the next depth down.
#[test]
fn an_opened_containers_children_write_into_it() {
    let mut seq = OwnedFrame::sink().seq(None).expect("opens");
    assert_eq!(seq.element().expect("a child").depth(), 1);
    let seq = SeqSink::end(seq).err();
    assert!(seq.is_some(), "the child was dropped unwritten");

    let mut map = OwnedFrame::sink().map(None).expect("opens");
    map.entry("k")
        .expect("a child")
        .scalar(None, Physical::Bool(true))
        .expect("writes");
    let opened = MapSink::end(map).expect("ends");
    assert_eq!(
        opened.frame(),
        frame(&V::Map(vec![("k", V::Bool(true))])).frame()
    );
    // The public writer's containers report the writer's own error.
    let mut out = Buffer::new();
    let _: FrameSeq<'_> = FrameWriter::new(&mut out).seq(None).expect("opens");
    let mut out = Buffer::new();
    let _: FrameMap<'_> = FrameWriter::new(&mut out).map(None).expect("opens");
}

/// The error of an encrypting walk. The sink reports it when it is part
/// of that walk.
type WalkError = crate::EncryptError<crate::Unspecified>;

/// What a sink that reports the error of an encrypting walk keeps from
/// `value`.
fn kept_by_a_walk(value: &V) -> Result<OwnedFrame, WalkError> {
    value.visit(OwnedFrameSink::<WalkError>::new())
}

/// The reason that an encrypting walk gives for `error`, when it is about
/// the shape of the value.
fn shape_reason(error: &WalkError) -> Option<crate::Unencryptable> {
    match error {
        crate::EncryptError::Shape(refusal) => Some(refusal.reason()),
        _ => None,
    }
}

/// With the error of another walk, the sink writes the frame that it
/// writes for a decrypt target.
#[test]
fn a_sink_of_another_walk_writes_the_same_frame() {
    let value = every_variant();

    let kept = kept_by_a_walk(&value).expect("the walk should keep the value");

    assert_eq!(kept.frame(), frame(&value).frame());
}

/// With the error of an encrypting walk, a writer's refusal is the reason
/// that the encrypting sink gives for the same value.
#[test]
fn a_sink_of_an_encrypting_walk_refuses_with_its_reasons() {
    let repeated = V::Map(vec![("k", V::Null), ("k", V::Null)]);

    assert_eq!(
        kept_by_a_walk(&V::DropsAChild)
            .err()
            .as_ref()
            .and_then(shape_reason),
        Some(crate::Unencryptable::DroppedChild),
        "a child sink dropped unwritten should be a dropped child"
    );
    assert_eq!(
        kept_by_a_walk(&repeated)
            .err()
            .as_ref()
            .and_then(shape_reason),
        Some(crate::Unencryptable::DuplicateKey),
        "a repeated key should be a duplicate key"
    );
}
