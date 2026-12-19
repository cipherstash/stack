use super::*;
use crate::plaintext::record::{record, Event, Owned};
use crate::plaintext::{
    visit_seq, AnySink, EncryptRef, Int, TakesMap, TakesPassthrough, TakesScalar, TakesSeq,
};
use crate::EncryptNull;
use std::collections::BTreeMap;

fn frame_of<P: Encrypt>(p: P) -> Vec<u8> {
    to_frame(p).expect("frames").risky_ref().to_vec()
}

#[test]
fn a_frame_round_trips_through_write_and_walk() {
    let mut value = BTreeMap::new();
    value.insert("name", vec![Some("Ada"), None]);
    value.insert("empty", vec![]);
    let bytes = frame_of(value.clone());
    let frame = Frame::parse(&bytes).expect("parses");
    // A frame has one null leaf. So the omitted null of `None::<&str>` comes
    // back as the plain null, and a reader of the frame decides by the kind
    // it declares.
    let walked: Vec<Event> = record(value)
        .expect("walks")
        .into_iter()
        .map(|event| match event {
            Event::OmittedNull => Event::Scalar(None, Owned::Null),
            event => event,
        })
        .collect();
    assert_eq!(record(frame).expect("walks"), walked);
    // A borrowed frame walks as the frame itself.
    let borrowed: &Frame<'_> = &frame;
    assert_eq!(
        record(borrowed).expect("walks"),
        record(frame).expect("walks")
    );
    // Writing the walk of a frame gives the same frame.
    assert_eq!(frame_of(frame), bytes);
}

#[test]
fn container_framing_is_tag_count_children() {
    assert_eq!(
        frame_of(vec![1u16, 2]),
        [ARRAY, 2, 0, 0, 0, 0x0F, 1, 0, 0x0F, 2, 0]
    );
    let mut map = BTreeMap::new();
    map.insert("k", true);
    assert_eq!(frame_of(map), [OBJECT, 1, 0, 0, 0, 1, 0, 0, 0, b'k', 0x03]);
}

/// A source that asks for a child sink and drops it unused.
#[derive(Clone)]
struct DropsAChild {
    map: bool,
}
/// Passthrough lends its value, so a test source walks by reference too.
impl Encrypt for &DropsAChild {
    fn visit<S: AnySink>(self, sink: S) -> Result<S::Ok, S::Error> {
        self.clone().visit(sink)
    }
}

impl Encrypt for DropsAChild {
    fn visit<S: AnySink>(self, sink: S) -> Result<S::Ok, S::Error> {
        if self.map {
            let mut map = sink.map(None)?;
            let _ = map.entry("a")?;
            1u16.visit(map.entry("b")?)?;
            map.end()
        } else {
            let mut seq = sink.seq(None)?;
            1u16.visit(seq.element()?)?;
            let _ = seq.element()?;
            seq.end()
        }
    }
}

impl EncryptNull for DropsAChild {}

/// A source that opens a passthrough in a child, then drops the sink of
/// the subtree without writing to it. With `nested`, the source opens a
/// second passthrough inside the first. The frame gets the passthrough
/// tags and no node after them.
#[derive(Clone)]
struct DropsAPassthrough {
    map: bool,
    nested: bool,
}
/// A passthrough walks its subtree by reference, so the test source
/// implements `Encrypt` for a reference too.
impl Encrypt for &DropsAPassthrough {
    fn visit<S: AnySink>(self, sink: S) -> Result<S::Ok, S::Error> {
        self.clone().visit(sink)
    }
}

impl Encrypt for DropsAPassthrough {
    fn visit<S: AnySink>(self, sink: S) -> Result<S::Ok, S::Error> {
        fn drop_it<S: AnySink>(sink: S, nested: bool) -> Result<(), S::Error> {
            let subtree = sink.passthrough()?;
            if nested {
                let _ = subtree.passthrough()?;
            }
            Ok(())
        }
        if self.map {
            let mut map = sink.map(None)?;
            drop_it(map.entry("a")?, self.nested)?;
            1u16.visit(map.entry("b")?)?;
            map.end()
        } else {
            let mut seq = sink.seq(None)?;
            1u16.visit(seq.element()?)?;
            drop_it(seq.element()?, self.nested)?;
            seq.end()
        }
    }
}

impl EncryptNull for DropsAPassthrough {}

#[test]
fn a_dropped_child_sink_is_refused_not_framed() {
    for map in [false, true] {
        assert!(matches!(
            to_frame(DropsAChild { map }),
            Err(FrameWriteError::Unwritten)
        ));
    }
    // A passthrough tag with no node after it is a dropped child too.
    for (map, nested) in [(false, false), (true, false), (false, true), (true, true)] {
        assert!(
            matches!(
                to_frame(DropsAPassthrough { map, nested }),
                Err(FrameWriteError::Unwritten)
            ),
            "a dropped passthrough sink should be refused as unwritten \
             (map: {map}, nested: {nested})"
        );
    }
    // And so a passthrough that drops one cannot be sealed into a
    // document that would never decrypt.
    struct Doc;
    impl Encrypt for Doc {
        fn visit<S: AnySink>(self, sink: S) -> Result<S::Ok, S::Error> {
            let mut seq = sink.seq(Some(2))?;
            1u16.visit(seq.element()?)?;
            DropsAChild { map: false }.visit_ref(seq.element()?.passthrough()?)?;
            seq.end()
        }
    }

    impl EncryptNull for Doc {}
    assert!(matches!(
        crate::plan::<_, ()>(Doc),
        Err(crate::EncryptError::Shape(_))
    ));
}

#[test]
fn a_parsed_frame_is_its_bytes() {
    let bytes = frame_of(vec![1u8, 2]);
    let frame = Frame::parse(&bytes).expect("parses");
    assert_eq!(frame.as_bytes(), &bytes[..]);
    assert_eq!(FrameError.to_string(), "malformed frame");
}

#[test]
fn passthrough_is_framed_in_the_clear() {
    struct Pass;
    impl Encrypt for Pass {
        fn visit<S: AnySink>(self, sink: S) -> Result<S::Ok, S::Error> {
            "public".visit_ref(sink.passthrough()?)
        }
    }

    impl EncryptNull for Pass {}
    let bytes = frame_of(Pass);
    assert_eq!(
        bytes,
        [
            PASSTHROUGH,
            0x0A,
            6,
            0,
            0,
            0,
            b'p',
            b'u',
            b'b',
            b'l',
            b'i',
            b'c'
        ]
    );
    assert_eq!(
        record(Frame::parse(&bytes).expect("parses")).expect("walks"),
        [
            Event::Passthrough,
            Event::Scalar(None, Owned::Text("public".into()))
        ]
    );
    let owned = PassthroughFrame(bytes.clone());
    assert_eq!(frame_of(owned.clone()), bytes);
    assert_eq!(frame_of(&owned), bytes);
}

#[test]
fn unknown_lengths_are_patched_in() {
    struct Unsized(Vec<u32>);
    impl Encrypt for Unsized {
        fn visit<S: AnySink>(self, sink: S) -> Result<S::Ok, S::Error> {
            visit_seq(sink, None, self.0)
        }
    }

    impl EncryptNull for Unsized {}
    assert_eq!(frame_of(Unsized(vec![1, 2, 3])), frame_of(vec![1u32, 2, 3]));
}

#[test]
fn a_wrong_length_hint_is_refused() {
    struct Lies;
    impl Encrypt for Lies {
        fn visit<S: AnySink>(self, sink: S) -> Result<S::Ok, S::Error> {
            visit_seq(sink, Some(5), vec![1u32])
        }
    }

    impl EncryptNull for Lies {}
    assert!(matches!(
        to_frame(Lies),
        Err(FrameWriteError::CountMismatch)
    ));
}

#[test]
fn duplicate_keys_are_refused_both_ways() {
    struct Dup;
    impl Encrypt for Dup {
        fn visit<S: AnySink>(self, sink: S) -> Result<S::Ok, S::Error> {
            let mut map = sink.map(None)?;
            1u32.visit(map.entry("k")?)?;
            2u32.visit(map.entry("k")?)?;
            map.end()
        }
    }

    impl EncryptNull for Dup {}
    assert!(matches!(to_frame(Dup), Err(FrameWriteError::DuplicateKey)));
    let bytes = [
        OBJECT, 2, 0, 0, 0, 1, 0, 0, 0, b'k', 0x00, 1, 0, 0, 0, b'k', 0x00,
    ];
    assert_eq!(Frame::parse(&bytes), Err(FrameError));
}

/// A repeat is found among the keys a map wrote, wherever it falls, and
/// only in the same map: a key that starts another, or the same key in
/// a nested map, is not one.
#[test]
fn a_repeated_key_is_found_apart_and_only_in_its_own_map() {
    struct Keys(&'static [&'static str]);
    impl Encrypt for Keys {
        fn visit<S: AnySink>(self, sink: S) -> Result<S::Ok, S::Error> {
            let mut map = sink.map(None)?;
            for key in self.0 {
                let mut inner = map.entry(key)?.map(None)?;
                1u32.visit(inner.entry(key)?)?;
                inner.end()?;
            }
            map.end()
        }
    }

    impl EncryptNull for Keys {}
    assert!(matches!(
        to_frame(Keys(&["b", "a", "c", "b"])),
        Err(FrameWriteError::DuplicateKey)
    ));
    assert!(to_frame(Keys(&["k", "kk", "", "a"])).is_ok());
    // An empty key is an empty range in the frame, and two are still
    // a repeat.
    assert!(matches!(
        to_frame(Keys(&["", "a", ""])),
        Err(FrameWriteError::DuplicateKey)
    ));
}

#[test]
fn malformed_frames_are_refused() {
    assert_eq!(Frame::parse(&[]), Err(FrameError));
    assert_eq!(Frame::parse(&[0x00, 0x00]), Err(FrameError));
    assert_eq!(Frame::parse(&[ARRAY, 1, 0, 0, 0]), Err(FrameError));
    assert_eq!(
        Frame::parse(&[OBJECT, 1, 0, 0, 0, 1, 0, 0, 0, 0xFF, 0x00]),
        Err(FrameError)
    );
    assert_eq!(Frame::parse(&[PASSTHROUGH]), Err(FrameError));
    assert_eq!(
        Frame::parse(&[0x0A, 2, 0, 0, 0, b'a']).err(),
        Some(FrameError)
    );
}

#[derive(Clone, Copy)]
enum Kind {
    Seq,
    Map,
    Pass,
}

/// `n` levels of one kind of container around an empty sequence, so
/// the innermost value is itself a container at depth `n`.
#[derive(Clone, Copy)]
struct Nest(Kind, usize);
/// Passthrough lends its value, so a test source walks by reference too.
impl Encrypt for &Nest {
    fn visit<S: AnySink>(self, sink: S) -> Result<S::Ok, S::Error> {
        (*self).visit(sink)
    }
}

impl Encrypt for Nest {
    fn visit<S: AnySink>(self, sink: S) -> Result<S::Ok, S::Error> {
        let Nest(kind, n) = self;
        if n == 0 {
            return sink.seq(Some(0))?.end();
        }
        let inner = Nest(kind, n - 1);
        match kind {
            Kind::Seq => {
                let mut seq = sink.seq(Some(1))?;
                inner.visit(seq.element()?)?;
                seq.end()
            }
            Kind::Map => {
                let mut map = sink.map(Some(1))?;
                inner.visit(map.entry("k")?)?;
                map.end()
            }
            Kind::Pass => inner.visit_ref(sink.passthrough()?),
        }
    }
}

impl EncryptNull for Nest {}

#[test]
fn depth_is_bounded_both_ways() {
    for kind in [Kind::Seq, Kind::Map, Kind::Pass] {
        // A container at exactly `MAX_DEPTH` is written and parsed.
        let bytes = frame_of(Nest(kind, MAX_DEPTH));
        assert!(Frame::parse(&bytes).is_ok());

        // One more level is refused by both.
        assert!(matches!(
            to_frame(Nest(kind, MAX_DEPTH + 1)),
            Err(FrameWriteError::TooDeep)
        ));
        let mut deeper = match kind {
            Kind::Seq => vec![ARRAY, 1, 0, 0, 0],
            Kind::Map => vec![OBJECT, 1, 0, 0, 0, 1, 0, 0, 0, b'k'],
            Kind::Pass => vec![PASSTHROUGH],
        };
        deeper.extend_from_slice(&bytes);
        assert_eq!(Frame::parse(&deeper), Err(FrameError));
    }

    struct Deep(usize);
    impl Encrypt for Deep {
        fn visit<S: AnySink>(self, sink: S) -> Result<S::Ok, S::Error> {
            if self.0 == 0 {
                return sink.scalar(None, Physical::Int(Int::U8(0)));
            }
            let mut seq = sink.seq(Some(1))?;
            Deep(self.0 - 1).visit(seq.element()?)?;
            seq.end()
        }
    }

    impl EncryptNull for Deep {}
    assert!(to_frame(Deep(MAX_DEPTH)).is_ok());
    assert!(matches!(
        to_frame(Deep(MAX_DEPTH + 1)),
        Err(FrameWriteError::TooDeep)
    ));
}

#[test]
fn parse_nested_takes_one_node_and_returns_the_rest() {
    let mut bytes = frame_of(vec![1u16, 2]);
    let trailing = frame_of("after");
    bytes.extend_from_slice(&trailing);

    // `parse` wants exactly one node; `parse_nested` hands back the rest.
    assert_eq!(Frame::parse(&bytes), Err(FrameError));
    let (frame, rest) = Frame::parse_nested(&bytes, 0).expect("parses the prefix");
    assert_eq!(frame.as_bytes(), &frame_of(vec![1u16, 2])[..]);
    assert_eq!(rest, &trailing[..]);

    // The rest is itself one node, and after it nothing is left.
    let (frame, rest) = Frame::parse_nested(rest, 0).expect("parses the rest");
    assert_eq!(frame.as_bytes(), &trailing[..]);
    assert!(rest.is_empty());

    // An empty buffer holds no node.
    assert_eq!(Frame::parse_nested(&[], 0), Err(FrameError));
}

#[test]
fn parse_nested_counts_the_carrier_in_the_depth_bound() {
    // A node at exactly `MAX_DEPTH` parses at depth 0, but not when its
    // carrier already nests it one level.
    let bytes = frame_of(Nest(Kind::Seq, MAX_DEPTH));
    assert!(Frame::parse_nested(&bytes, 0).is_ok());
    assert_eq!(Frame::parse_nested(&bytes, 1), Err(FrameError));
    // A scalar sits at the bound too.
    let scalar = frame_of(1u16);
    assert!(Frame::parse_nested(&scalar, MAX_DEPTH).is_ok());
    assert_eq!(Frame::parse_nested(&scalar, MAX_DEPTH + 1), Err(FrameError));
}

#[test]
fn a_writer_at_depth_counts_from_the_top() {
    let mut out = Buffer::new();
    let writer = FrameWriter::at_depth(&mut out, 7);
    assert_eq!(writer.depth(), 7);
    let mut seq = writer.seq(Some(1)).expect("seq");
    assert_eq!(seq.element().expect("element").depth(), 8);

    // A scalar fits at the bound, and not below it.
    let mut out = Buffer::new();
    assert!(FrameWriter::at_depth(&mut out, MAX_DEPTH)
        .scalar(None, Physical::Bool(true))
        .is_ok());
    assert!(matches!(
        FrameWriter::at_depth(&mut out, MAX_DEPTH + 1).scalar(None, Physical::Bool(true)),
        Err(FrameWriteError::TooDeep)
    ));
}

#[test]
fn a_frame_debugs_redacted_and_compares_by_value() {
    let bytes = frame_of("secret");
    let frame = Frame::parse(&bytes).expect("parses");
    let shown = format!("{frame:?}");
    assert!(
        shown.contains("***") && !shown.contains("secret"),
        "{shown}"
    );
    assert!(!shown.contains(&bytes.len().to_string()), "{shown}");
    let pass = format!("{:?}", PassthroughFrame(bytes.clone()));
    assert!(pass.contains("***") && !pass.contains("secret"), "{pass}");

    let same = bytes.clone();
    let other = frame_of("public");
    assert_eq!(frame, Frame::parse(&same).expect("parses"));
    assert_ne!(frame, Frame::parse(&other).expect("parses"));
    assert_eq!(PassthroughFrame(bytes.clone()), PassthroughFrame(same));
    assert_ne!(PassthroughFrame(bytes), PassthroughFrame(other));
}

fn typed_null(ty: FixedType) -> Vec<u8> {
    let mut out = Vec::new();
    leaf::write_typed_null(ty, &mut out);
    out
}

/// A passthrough of a value: a frame with a passthrough at its top.
struct Pass<T>(T);
impl<T: EncryptRef> Encrypt for Pass<T> {
    fn visit<S: AnySink>(self, sink: S) -> Result<S::Ok, S::Error> {
        self.0.visit_ref(sink.passthrough()?)
    }
}

impl<T: EncryptRef> EncryptNull for Pass<T> {}

/// A frame names its kind: a container's, a scalar's, or none for a
/// null, `undefined`, a passthrough or an unknown logical type.
#[test]
fn a_frame_names_its_kind() {
    use crate::plaintext::{Raw, Width};
    let date = FixedType::new(Some(Logical::Date), Width::I32).expect("fixed");
    let unknown = Logical::from_wire(200, 0).expect("an unknown logical type");
    let mut map = BTreeMap::new();
    map.insert("k", 1u16);
    let cases = [
        (frame_of(None::<&str>), None),
        (
            frame_of(Raw(Some(Logical::Undefined), Physical::Null)),
            None,
        ),
        (frame_of(true), Some(ValueKind::Bool)),
        (frame_of(1i32), Some(ValueKind::Int32)),
        (frame_of(1u64), Some(ValueKind::UInt64)),
        (frame_of(1.0f64), Some(ValueKind::Float64)),
        (frame_of("a"), Some(ValueKind::String)),
        (frame_of(vec!["a"]), Some(ValueKind::Array)),
        (frame_of(map), Some(ValueKind::Object)),
        (frame_of(Pass("p")), None),
        (
            frame_of(Raw(Some(unknown), Physical::Int(Int::I32(1)))),
            None,
        ),
        (typed_null(date), None),
    ];
    for (bytes, kind) in cases {
        let frame = Frame::parse(&bytes).expect("parses");
        assert_eq!(frame.kind(), kind, "{bytes:?}");
    }
}

/// Only a null, plain or typed, is a null; `undefined`, a scalar, a
/// container and a passthrough of a null are not.
#[test]
fn only_a_null_is_a_null() {
    use crate::plaintext::{Raw, Width};
    let parsed = |bytes: &[u8]| Frame::parse(bytes).expect("parses").is_null();
    assert!(parsed(&frame_of(None::<&str>)));
    assert!(parsed(&typed_null(
        FixedType::new(None, Width::I64).expect("fixed")
    )));
    for bytes in [
        frame_of(Raw(Some(Logical::Undefined), Physical::Null)),
        frame_of(false),
        frame_of(0u16),
        frame_of(""),
        frame_of(vec![None::<&str>]),
        frame_of(BTreeMap::<&str, u16>::new()),
        frame_of(Pass(None::<&str>)),
    ] {
        assert!(!parsed(&bytes), "{bytes:?}");
    }
}

/// A sequence's elements are borrowed from it, in order and as they
/// are, a typed null included; any other value has none.
#[test]
fn elements_are_the_childrens_frames_in_place() {
    use crate::plaintext::Width;
    let date = FixedType::new(Some(Logical::Date), Width::I32).expect("fixed");
    let mut seq = vec![ARRAY, 3, 0, 0, 0];
    seq.extend(frame_of("a"));
    seq.extend(typed_null(date));
    seq.extend(frame_of(vec![1i32]));
    let frame = Frame::parse(&seq).expect("parses");
    let elements = frame.elements().expect("a sequence");
    assert_eq!(elements.len(), 3);
    assert_eq!(elements.size_hint(), (3, Some(3)));
    let items: Vec<Frame<'_>> = elements.clone().collect();
    assert_eq!(items.len(), 3);
    assert_eq!(items[0].as_bytes(), &frame_of("a")[..]);
    assert_eq!(items[1].as_bytes(), &typed_null(date)[..]);
    assert!(items[1].is_null());
    assert_eq!(items[2].as_bytes(), &frame_of(vec![1i32])[..]);
    // Borrowed from the sequence, not copied.
    assert_eq!(items[0].as_bytes().as_ptr(), seq[5..].as_ptr());

    let mut rest = frame.elements().expect("a sequence");
    assert!(rest.next().is_some());
    assert_eq!(rest.len(), 2);
    assert!(rest.next().is_some());
    assert!(rest.next().is_some());
    assert_eq!(rest.len(), 0);
    assert!(rest.next().is_none());
    assert!(rest.next().is_none(), "stays done");

    let empty = frame_of(Vec::<u16>::new());
    let none = Frame::parse(&empty).expect("parses").elements();
    assert_eq!(none.map(|e| e.len()), Some(0));
    let mut map = BTreeMap::new();
    map.insert("k", "a");
    for other in [
        frame_of("a"),
        frame_of(map),
        frame_of(Pass(Vec::<u16>::new())),
    ] {
        assert!(Frame::parse(&other).expect("parses").elements().is_none());
    }
}

#[test]
fn elements_debug_shows_nothing_of_them() {
    let bytes = frame_of(vec!["secret"]);
    let frame = Frame::parse(&bytes).expect("parses");
    let shown = format!("{:?}", frame.elements().expect("a sequence"));
    assert!(
        shown.contains("***") && !shown.contains("secret"),
        "{shown}"
    );
}

/// A passthrough is found at any depth, and nowhere else.
#[test]
fn a_passthrough_is_found_at_any_depth() {
    struct Inside(bool);
    impl Encrypt for Inside {
        fn visit<S: AnySink>(self, sink: S) -> Result<S::Ok, S::Error> {
            if self.0 {
                let mut map = sink.map(Some(2))?;
                "a".visit(map.entry("a")?)?;
                Pass("p").visit(map.entry("p")?)?;
                map.end()
            } else {
                let mut seq = sink.seq(Some(2))?;
                None::<&str>.visit(seq.element()?)?;
                Pass(None::<&str>).visit(seq.element()?)?;
                seq.end()
            }
        }
    }

    impl EncryptNull for Inside {}
    let has = |bytes: Vec<u8>| Frame::parse(&bytes).expect("parses").has_passthrough();
    assert!(has(frame_of(Pass("p"))));
    assert!(has(frame_of(Inside(true))));
    assert!(has(frame_of(Inside(false))));
    let mut map = BTreeMap::new();
    map.insert("k", vec!["a"]);
    assert!(!has(frame_of("a")));
    assert!(!has(frame_of(map)));
    assert!(!has(frame_of(vec![vec![None::<&str>], vec![]])));
}

/// A passthrough below the bound is refused before its tag is written;
/// at the bound, its tag fits and the value inside it does not.
#[test]
fn a_passthrough_past_the_bound_writes_nothing() {
    let mut out = Buffer::new();
    assert!(matches!(
        FrameWriter::at_depth(&mut out, MAX_DEPTH + 1)
            .passthrough()
            .and_then(|sink| 1u16.visit(sink)),
        Err(FrameWriteError::TooDeep)
    ));
    assert!(out.is_empty());
    assert!(matches!(
        FrameWriter::at_depth(&mut out, MAX_DEPTH)
            .passthrough()
            .and_then(|sink| 1u16.visit(sink)),
        Err(FrameWriteError::TooDeep)
    ));
    assert_eq!(out.risky_ref().as_slice(), [PASSTHROUGH]);
    let mut out = Buffer::new();
    assert!(FrameWriter::at_depth(&mut out, MAX_DEPTH - 1)
        .passthrough()
        .and_then(|sink| 1u16.visit(sink))
        .is_ok());
}

#[test]
fn frame_write_errors_say_what_failed() {
    let cases = [
        (
            FrameWriteError::TooDeep,
            "value nests deeper than 128 levels",
        ),
        (
            FrameWriteError::TooLong,
            "text, bytes, a key or a count is too long for a u32",
        ),
        (
            FrameWriteError::Invalid,
            "value is not valid for its logical type",
        ),
        (
            FrameWriteError::CountMismatch,
            "container length does not match its children",
        ),
        (FrameWriteError::DuplicateKey, "duplicate key"),
        (
            FrameWriteError::Unwritten,
            "a child sink was dropped without a value",
        ),
        (FrameWriteError::Unfinished, "a container was never ended"),
        (
            FrameWriteError::Source(SourceError::msg("getter threw")),
            "source failed: getter threw",
        ),
    ];
    for (error, message) in cases {
        assert_eq!(error.to_string(), message);
    }
    fn is_error<E: core::error::Error>(_: &E) {}
    is_error(&FrameWriteError::TooDeep);
    use core::error::Error as _;
    let sourced = FrameWriteError::Source(SourceError::msg("getter threw"));
    assert_eq!(
        sourced.source().map(|cause| cause.to_string()),
        Some("getter threw".into())
    );
    assert!(FrameWriteError::TooDeep.source().is_none());
}
