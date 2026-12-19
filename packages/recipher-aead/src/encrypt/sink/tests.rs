use super::*;
use crate::encrypt::*;
use crate::frame::{FrameWriteError, MAX_DEPTH};
use crate::plaintext::{
    render, visit_seq, AnySink, Discard, EncryptRef, Int, Raw, TakesMap, TakesNull,
    TakesPassthrough, TakesScalar, TakesSeq,
};
use crate::seal::leaves_with_aad;
use crate::seal::mock::{Mock, Refused};
use crate::EncryptNull;
use crate::Tee;
use std::collections::BTreeMap;

#[test]
fn a_source_error_inside_a_passthrough_stays_a_source_error() {
    #[derive(Clone)]
    struct Throws;
    /// Passthrough lends its value, so a test source walks by reference too.
    impl Encrypt for &Throws {
        fn visit<S: AnySink>(self, sink: S) -> Result<S::Ok, S::Error> {
            self.clone().visit(sink)
        }
    }
    impl Encrypt for Throws {
        fn visit<S: AnySink>(self, _: S) -> Result<S::Ok, S::Error> {
            Err(S::Error::source(SourceError::new(core::fmt::Error)))
        }
    }

    impl EncryptNull for Throws {}
    struct Doc;
    impl Encrypt for Doc {
        fn visit<S: AnySink>(self, sink: S) -> Result<S::Ok, S::Error> {
            Throws.visit_ref(sink.passthrough()?)
        }
    }

    impl EncryptNull for Doc {}
    assert!(matches!(plan::<_, ()>(Doc), Err(EncryptError::Source(_))));
}

fn planned<P: Encrypt>(p: P) -> Result<Node<Plaintext>, EncryptError<Refused>> {
    plan(p)
}

/// Why a plan was refused and where, the path written out by
/// [`render`], or `None` if it was not refused for its shape.
fn refusal<T, E>(planned: Result<T, EncryptError<E>>) -> Option<(Unencryptable, String)> {
    match planned {
        Err(EncryptError::Shape(refusal)) => Some((refusal.reason(), render(refusal.path()))),
        _ => None,
    }
}

fn refused(reason: Unencryptable, at: &str) -> Option<(Unencryptable, String)> {
    Some((reason, at.to_owned()))
}

#[test]
fn a_scalar_is_one_tagged_leaf_under_the_bare_aad() {
    let node = planned(34u32).expect("plans");
    let leaves = leaves_with_aad(node, &"ctx".into_aad());
    assert_eq!(leaves.len(), 1);
    assert_eq!(leaves[0].0.risky_ref(), &[0x06, 34, 0, 0, 0]);
    assert_eq!(leaves[0].1, "ctx".into_aad());
}

#[test]
fn none_is_a_null_leaf_not_a_marker() {
    let node = planned(None::<String>).expect("plans");
    assert!(matches!(node, CipherText::Single(_)));
    let leaves = leaves_with_aad(node, &"ctx".into_aad());
    assert_eq!(leaves[0].0.risky_ref(), &[0x00]);
    assert_eq!(leaves[0].1, "ctx".into_aad());
}

#[test]
fn a_fixed_width_none_is_a_typed_null_as_long_as_a_some() {
    let node = planned(None::<u32>).expect("plans");
    assert!(matches!(node, CipherText::Single(_)));
    let leaves = leaves_with_aad(node, &"ctx".into_aad());
    assert_eq!(leaves[0].0.risky_ref(), &[0x15, 0x06, 0, 0, 0]);
    assert_eq!(leaves[0].1, "ctx".into_aad());
    let some = leaves_with_aad(planned(Some(34u32)).expect("plans"), &"ctx".into_aad());
    assert_eq!(some[0].0.risky_ref().len(), 5);
}

/// A timestamp and its typed null are sealed in nanoseconds, whatever
/// unit the source gives, so both are as long as a nanosecond leaf.
#[test]
fn a_timestamp_and_its_null_are_sealed_in_nanoseconds() {
    use crate::plaintext::{FixedType, Int, Logical, TimeUnit, Width};
    struct Millis(Option<i64>);
    impl Encrypt for Millis {
        fn visit<S: AnySink>(self, sink: S) -> Result<S::Ok, S::Error> {
            let ty = Logical::Timestamp(TimeUnit::Millis);
            match self.0 {
                Some(ms) => sink.scalar(Some(ty), Physical::Int(Int::I64(ms))),
                None => sink.typed_null(FixedType::new(Some(ty), Width::I64).expect("fixed")),
            }
        }
    }

    impl EncryptNull for Millis {}
    let leaf = |p: Millis| {
        let leaves = leaves_with_aad(planned(p).expect("plans"), &"ctx".into_aad());
        leaves[0].0.risky_ref().to_vec()
    };
    let mut some = vec![0x13];
    some.extend_from_slice(&0i64.to_le_bytes());
    some.extend_from_slice(&123_000_000u32.to_le_bytes());
    assert_eq!(leaf(Millis(Some(123))), some);
    let mut none = vec![0x15, 0x13];
    none.extend_from_slice(&[0; 11]);
    assert_eq!(leaf(Millis(None)), none);
}

#[test]
fn a_typed_null_too_deep_is_refused_like_a_scalar() {
    use crate::plaintext::{FixedType, Width};
    let sink = EncryptSink::<Refused, Root> {
        out: Root,
        depth: crate::frame::MAX_DEPTH + 1,
        _error: PhantomData,
    };
    let err = sink
        .typed_null(FixedType::plain(Width::I8).expect("fixed"))
        .expect_err("too deep");
    assert!(matches!(err, EncryptError::Shape(_)), "{err:?}");
}

#[test]
fn empty_containers_are_markers() {
    let node = planned(Vec::<u32>::new()).expect("plans");
    assert!(matches!(node, CipherText::EmptySequence(_)));
    let node = planned(BTreeMap::<&str, u32>::new()).expect("plans");
    assert!(matches!(node, CipherText::EmptyMap(_)));
}

#[test]
fn duplicate_keys_are_refused() {
    // The path names the entry under the repeated key.
    assert_eq!(
        refusal(planned(Dup)),
        refused(Unencryptable::DuplicateKey, ".k")
    );
}

#[test]
fn an_all_passthrough_container_is_refused() {
    struct Pass;
    impl Encrypt for Pass {
        fn visit<S: AnySink>(self, sink: S) -> Result<S::Ok, S::Error> {
            "public".visit_ref(sink.passthrough()?)
        }
    }

    impl EncryptNull for Pass {}
    assert_eq!(
        refusal(planned(vec![Pass])),
        refused(Unencryptable::SequenceHasNothingSealed, "")
    );
    let mut map = BTreeMap::new();
    map.insert("note", Pass);
    assert_eq!(
        refusal(planned(map)),
        refused(Unencryptable::MapHasNothingSealed, "")
    );
    // One sealed sibling is enough.
    struct Mixed;
    impl Encrypt for Mixed {
        fn visit<S: AnySink>(self, sink: S) -> Result<S::Ok, S::Error> {
            let mut seq = sink.seq(Some(2))?;
            Pass.visit(seq.element()?)?;
            1u32.visit(seq.element()?)?;
            seq.end()
        }
    }

    impl EncryptNull for Mixed {}
    let node = planned(Mixed).expect("plans");
    match node {
        CipherText::Sequence(items) => {
            assert!(
                matches!(items[0], CipherText::Passthrough(ref f) if f.0 == [0x0A, 6, 0, 0, 0, b'p', b'u', b'b', b'l', b'i', b'c'])
            );
            assert!(matches!(items[1], CipherText::Single(_)));
        }
        _ => panic!("expected a sequence"),
    }
}

#[test]
fn an_invalid_logical_value_is_refused() {
    let bad = Raw(Some(Logical::Uuid), Physical::Bytes(&[0; 3]));
    assert_eq!(
        refusal(planned(bad)),
        refused(Unencryptable::InvalidValue, "")
    );
}

#[test]
fn a_source_error_stops_the_walk() {
    struct Failing;
    impl Encrypt for Failing {
        fn visit<S: AnySink>(self, sink: S) -> Result<S::Ok, S::Error> {
            let mut seq = sink.seq(None)?;
            1u32.visit(seq.element()?)?;
            Err(S::Error::source(SourceError::msg("getter threw")))
        }
    }

    impl EncryptNull for Failing {}
    match encrypt(Failing, &Mock, ()) {
        Err(EncryptError::Source(e)) => assert_eq!(e.to_string(), "getter threw"),
        other => panic!("{other:?}"),
    }
}

/// A sink generic over its error type, as a terms sink would be, so it
/// can adopt the encrypt sink's.
struct Count<'c, E>(&'c mut usize, PhantomData<E>);

impl<E: Error> Sink for Count<'_, E> {
    type Ok = ();
    type Error = E;
    type Checked = Self;

    fn checked(self) -> Self {
        self
    }
}

impl<E: Error> TakesScalar for Count<'_, E> {
    fn scalar(self, _: Option<Logical>, _: Physical<'_>) -> Result<(), E> {
        *self.0 += 1;
        Ok(())
    }
}

impl<E: Error> TakesNull for Count<'_, E> {
    fn null(self) -> Result<(), E> {
        self.scalar(None, Physical::Null)
    }

    fn omitted_null(self) -> Result<(), E> {
        self.null()
    }

    fn typed_null(self, _: FixedType) -> Result<(), E> {
        *self.0 += 1;
        Ok(())
    }
}

impl<E: Error> TakesSeq for Count<'_, E> {
    type Seq = Self;

    fn seq(self, _: Option<usize>) -> Result<Self, E> {
        Ok(self)
    }
}

impl<E: Error> TakesMap for Count<'_, E> {
    type Map = Self;

    fn map(self, _: Option<usize>) -> Result<Self, E> {
        Ok(self)
    }
}

impl<E: Error> TakesPassthrough for Count<'_, E> {
    type Passthrough = Discard<E>;
    fn passthrough(self) -> Result<Discard<E>, E> {
        Ok(Discard::new())
    }
}

impl<E: Error> SeqSink for Count<'_, E> {
    type Ok = ();
    type Error = E;
    type Element<'s>
        = Count<'s, E>
    where
        Self: 's;
    fn element(&mut self) -> Result<Count<'_, E>, E> {
        Ok(Count(self.0, PhantomData))
    }
    fn end(self) -> Result<(), E> {
        Ok(())
    }
}

impl<E: Error> MapSink for Count<'_, E> {
    type Ok = ();
    type Error = E;
    type Entry<'s>
        = Count<'s, E>
    where
        Self: 's;
    fn entry(&mut self, _: &str) -> Result<Count<'_, E>, E> {
        Ok(Count(self.0, PhantomData))
    }
    fn end(self) -> Result<(), E> {
        Ok(())
    }
}

#[test]
fn the_sink_can_be_teed_before_any_cipher_exists() {
    let mut scalars = 0;
    let (node, ()) = vec![1u32, 2]
        .visit(Tee(
            EncryptSink::<Refused>::new(),
            Count(&mut scalars, PhantomData),
        ))
        .expect("walks");
    assert_eq!(scalars, 2);
    assert_eq!(leaves_with_aad(node, &"ctx".into_aad()).len(), 2);
}

#[test]
fn a_length_hint_is_only_a_hint() {
    struct Unsized;
    impl Encrypt for Unsized {
        fn visit<S: AnySink>(self, sink: S) -> Result<S::Ok, S::Error> {
            visit_seq(
                sink,
                None,
                vec![Int::U8(1), Int::U8(2)]
                    .into_iter()
                    .map(|i| Raw(None, Physical::Int(i))),
            )
        }
    }

    impl EncryptNull for Unsized {}
    let node = planned(Unsized).expect("plans");
    assert_eq!(leaves_with_aad(node, &"ctx".into_aad()).len(), 2);
}

/// A source that asks for a child sink and drops it unused.
#[derive(Clone)]
struct DropsAChild {
    map: bool,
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

#[test]
fn a_dropped_child_sink_is_refused_as_the_frame_writer_refuses_it() {
    for map in [false, true] {
        assert_eq!(
            refusal(planned(DropsAChild { map })),
            refused(Unencryptable::DroppedChild, "")
        );
        assert!(matches!(
            crate::frame::to_frame(DropsAChild { map }),
            Err(FrameWriteError::Unwritten)
        ));
    }
    // A dropped element is caught at the next element too.
    struct DropsThenWrites;
    impl Encrypt for DropsThenWrites {
        fn visit<S: AnySink>(self, sink: S) -> Result<S::Ok, S::Error> {
            let mut seq = sink.seq(None)?;
            let _ = seq.element()?;
            1u16.visit(seq.element()?)?;
            seq.end()
        }
    }

    impl EncryptNull for DropsThenWrites {}
    assert_eq!(
        refusal(planned(DropsThenWrites)),
        refused(Unencryptable::DroppedChild, "")
    );
    // A passthrough whose sink is dropped is a dropped child too.
    for map in [false, true] {
        assert_eq!(
            refusal(planned(DropsAPassthrough { map })),
            refused(Unencryptable::DroppedChild, ""),
            "the encrypting sink should refuse a dropped passthrough (map: {map})"
        );
        assert!(
            matches!(
                crate::frame::to_frame(DropsAPassthrough { map }),
                Err(FrameWriteError::Unwritten)
            ),
            "the frame writer should refuse it as unwritten (map: {map})"
        );
    }
    // Inside a passthrough, the frame writer writes each child. So when a
    // child drops its sink, the encrypting sink refuses the passthrough as
    // unframable.
    struct InTheClear;
    impl Encrypt for InTheClear {
        fn visit<S: AnySink>(self, sink: S) -> Result<S::Ok, S::Error> {
            DropsAPassthrough { map: false }.visit_ref(sink.passthrough()?)
        }
    }

    impl EncryptNull for InTheClear {}
    assert_eq!(
        refusal(planned(InTheClear)),
        refused(Unencryptable::UnframablePassthrough, ""),
        "a dropped passthrough inside a passthrough should be unframable"
    );
}

/// A source that opens a passthrough in a child, then drops the sink of
/// the subtree without writing to it.
#[derive(Clone)]
struct DropsAPassthrough {
    map: bool,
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
        if self.map {
            let mut map = sink.map(None)?;
            let _ = map.entry("a")?.passthrough()?;
            1u16.visit(map.entry("b")?)?;
            map.end()
        } else {
            let mut seq = sink.seq(None)?;
            1u16.visit(seq.element()?)?;
            let _ = seq.element()?.passthrough()?;
            seq.end()
        }
    }
}

impl EncryptNull for DropsAPassthrough {}

/// A passthrough that opens a container and never ends it.
#[derive(Clone)]
struct Unclosed;
/// Passthrough lends its value, so a test source walks by reference too.
impl Encrypt for &Unclosed {
    fn visit<S: AnySink>(self, sink: S) -> Result<S::Ok, S::Error> {
        self.clone().visit(sink)
    }
}

impl Encrypt for Unclosed {
    fn visit<S: AnySink>(self, sink: S) -> Result<S::Ok, S::Error> {
        let mut outer = sink.seq(None)?;
        let mut inner = outer.element()?.seq(None)?;
        1u32.visit(inner.element()?)?;
        // Dropped without `end`, so its count is never written.
        drop(inner);
        outer.end()
    }
}

impl EncryptNull for Unclosed {}

#[test]
fn a_passthrough_that_does_not_frame_is_refused_at_encryption() {
    struct Doc;
    impl Encrypt for Doc {
        fn visit<S: AnySink>(self, sink: S) -> Result<S::Ok, S::Error> {
            let mut seq = sink.seq(Some(2))?;
            1u32.visit(seq.element()?)?;
            Unclosed.visit_ref(seq.element()?.passthrough()?)?;
            seq.end()
        }
    }

    impl EncryptNull for Doc {}
    assert!(matches!(
        crate::frame::to_frame(Unclosed),
        Err(FrameWriteError::Unfinished)
    ));
    // The path names the passthrough, not a node inside it.
    assert_eq!(
        refusal(planned(Doc)),
        refused(Unencryptable::UnframablePassthrough, "[1]")
    );
}

#[derive(Clone, Copy)]
enum Kind {
    Seq,
    Map,
    Pass,
    Scalar,
}

/// `n` levels of one kind of nesting around an innermost value at
/// depth `n`: an empty sequence, or for `Scalar`, an int inside
/// sequences.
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
            return match kind {
                Kind::Scalar => 1u16.visit(sink),
                _ => sink.seq(Some(0))?.end(),
            };
        }
        let inner = Nest(kind, n - 1);
        match kind {
            Kind::Seq | Kind::Scalar => {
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
fn depth_is_bounded_as_the_transport_decoder_bounds_it() {
    // The path names the node one level too deep; a passthrough that
    // nests too deep is refused as a whole, at its own place.
    for (kind, step) in [
        (Kind::Seq, "[0]"),
        (Kind::Map, ".k"),
        (Kind::Pass, ""),
        (Kind::Scalar, "[0]"),
    ] {
        assert!(planned(Nest(kind, MAX_DEPTH)).is_ok());
        assert_eq!(
            refusal(planned(Nest(kind, MAX_DEPTH + 1))),
            refused(Unencryptable::TooDeep, &step.repeat(MAX_DEPTH + 1))
        );
    }
    // A passthrough below the top counts from the top: one level of
    // sequence around a frame that is itself `MAX_DEPTH` deep is one
    // too many.
    struct Wrapped(usize);
    impl Encrypt for Wrapped {
        fn visit<S: AnySink>(self, sink: S) -> Result<S::Ok, S::Error> {
            let mut seq = sink.seq(Some(2))?;
            1u16.visit(seq.element()?)?;
            Nest(Kind::Seq, self.0).visit_ref(seq.element()?.passthrough()?)?;
            seq.end()
        }
    }

    impl EncryptNull for Wrapped {}
    assert!(planned(Wrapped(MAX_DEPTH - 2)).is_ok());
    assert_eq!(
        refusal(planned(Wrapped(MAX_DEPTH - 1))),
        refused(Unencryptable::TooDeep, "[1]")
    );
}

/// A document whose `users` entry is a sequence of two values, the
/// second of them `bad`, beside a well-formed `id`.
struct Users<P>(P);

impl<P: Encrypt> Encrypt for Users<P> {
    fn visit<S: AnySink>(self, sink: S) -> Result<S::Ok, S::Error> {
        let mut map = sink.map(Some(2))?;
        1u32.visit(map.entry("id")?)?;
        let mut users = map.entry("users")?.seq(Some(2))?;
        "ada".visit(users.element()?)?;
        self.0.visit(users.element()?)?;
        users.end()?;
        map.end()
    }
}

impl<P: Encrypt> EncryptNull for Users<P> {}

/// A map that gives `k` twice.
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

/// A container with one passthrough in it and nothing sealed.
#[derive(Clone)]
struct OnlyPass {
    map: bool,
}

impl Encrypt for OnlyPass {
    fn visit<S: AnySink>(self, sink: S) -> Result<S::Ok, S::Error> {
        if self.map {
            let mut map = sink.map(Some(1))?;
            "public".visit_ref(map.entry("note")?.passthrough()?)?;
            map.end()
        } else {
            let mut seq = sink.seq(Some(1))?;
            "public".visit_ref(seq.element()?.passthrough()?)?;
            seq.end()
        }
    }
}

impl EncryptNull for OnlyPass {}

#[test]
fn a_refusal_names_the_node_below_the_root() {
    let invalid = Raw(Some(Logical::Uuid), Physical::Bytes(&[0; 3]));
    assert_eq!(
        refusal(planned(Users(invalid))),
        refused(Unencryptable::InvalidValue, ".users[1]")
    );
    assert_eq!(
        refusal(planned(Users(Dup))),
        refused(Unencryptable::DuplicateKey, ".users[1].k")
    );
    assert_eq!(
        refusal(planned(Users(OnlyPass { map: false }))),
        refused(Unencryptable::SequenceHasNothingSealed, ".users[1]")
    );
    assert_eq!(
        refusal(planned(Users(OnlyPass { map: true }))),
        refused(Unencryptable::MapHasNothingSealed, ".users[1]")
    );
    for map in [false, true] {
        assert_eq!(
            refusal(planned(Users(DropsAChild { map }))),
            refused(Unencryptable::DroppedChild, ".users[1]")
        );
    }
    assert_eq!(
        refusal(planned(Users(Nest(Kind::Seq, MAX_DEPTH - 1)))),
        refused(
            Unencryptable::TooDeep,
            &format!(".users[1]{}", "[0]".repeat(MAX_DEPTH - 1))
        )
    );
    // Teed with another sink, the refusal and its path are the same.
    let mut scalars = 0;
    let invalid = Raw(Some(Logical::Uuid), Physical::Bytes(&[0; 3]));
    let teed = Users(invalid).visit(Tee(
        EncryptSink::<Refused>::new(),
        Count(&mut scalars, PhantomData),
    ));
    assert_eq!(
        refusal(teed),
        refused(Unencryptable::InvalidValue, ".users[1]")
    );
}

#[test]
fn a_refusal_shows_its_path_only_on_request() {
    let err = plan::<_, &str>(Users(Dup)).expect_err("refused");
    // Neither the message nor `Debug` names a key; `Debug` keeps the
    // path's shape.
    assert_eq!(err.to_string(), "cannot encrypt: duplicate key");
    let debug = format!("{err:?}");
    assert!(!debug.contains("users"), "{debug}");
    assert!(debug.contains("DuplicateKey"), "{debug}");
    assert!(debug.contains("Index(1)"), "{debug}");
    assert!(debug.contains("Key(\"***\")"), "{debug}");
    let EncryptError::Shape(refusal) = err else {
        panic!("{err:?}")
    };
    assert_eq!(
        refusal.path().steps(),
        [
            Step::Key("users".into()),
            Step::Index(1),
            Step::Key("k".into())
        ]
    );
}

#[test]
fn errors_say_what_failed_without_the_value() {
    struct Secret;
    impl Locate for Secret {
        fn locate(&self, steps: &mut Vec<Step>) {
            steps.push(Step::Key("secret".into()));
        }
    }
    let shape = |reason| EncryptError::<&str>::Shape(refuse(&Secret, reason)).to_string();
    assert_eq!(
        shape(Unencryptable::DuplicateKey),
        "cannot encrypt: duplicate key"
    );
    assert_eq!(
        shape(Unencryptable::SequenceHasNothingSealed),
        "cannot encrypt: sequence has nothing sealed"
    );
    assert_eq!(
        shape(Unencryptable::MapHasNothingSealed),
        "cannot encrypt: map has nothing sealed"
    );
    assert_eq!(
        shape(Unencryptable::InvalidValue),
        "cannot encrypt: value is not valid for its logical type"
    );
    assert_eq!(
        shape(Unencryptable::Unwritable),
        "cannot encrypt: value cannot be written as a leaf"
    );
    assert_eq!(
        shape(Unencryptable::UnframablePassthrough),
        "cannot encrypt: passthrough subtree cannot be framed"
    );
    assert_eq!(
        shape(Unencryptable::DroppedChild),
        "cannot encrypt: a child sink was dropped without a value"
    );
    assert_eq!(
        shape(Unencryptable::TooDeep),
        "cannot encrypt: value nests deeper than 128 levels"
    );
    assert_eq!(
        EncryptError::<&str>::Cipher("down").to_string(),
        "cipher failed: down"
    );
    assert_eq!(
        EncryptError::<&str>::Source(SourceError::msg("getter threw")).to_string(),
        "source failed: getter threw"
    );
    fn is_error<E: core::error::Error>(_: &E) {}
    is_error(&EncryptError::<&str>::Cipher("down"));
    // A source's failure is the chained cause; a cipher's is only in
    // the message, so its type need not be an error.
    use core::error::Error as _;
    let sourced = EncryptError::<&str>::Source(SourceError::msg("getter threw"));
    assert_eq!(
        sourced.source().map(|cause| cause.to_string()),
        Some("getter threw".into())
    );
    assert!(EncryptError::<&str>::Cipher("down").source().is_none());
}
