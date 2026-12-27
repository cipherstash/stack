use super::*;
use crate::plaintext::kinds::{Int, Width};
use crate::plaintext::record::{record, Event, Owned, RecordError};
use crate::plaintext::{
    AnySink, Discard, EncryptRef, Error, SeqSink, SourceError, Step, TakesMap, TakesNull,
    TakesPassthrough, TakesScalar, TakesSeq,
};

fn scalar(v: Owned) -> Event {
    Event::Scalar(None, v)
}

#[test]
fn primitives_are_scalars() {
    assert_eq!(
        record(34u32).expect("ok"),
        [scalar(Owned::Int(Int::U32(34)))]
    );
    assert_eq!(record(-1i8).expect("ok"), [scalar(Owned::Int(Int::I8(-1)))]);
    assert_eq!(record(true).expect("ok"), [scalar(Owned::Bool(true))]);
    assert_eq!(
        record(1.5f64).expect("ok"),
        [scalar(Owned::Float(Float::F64(1.5)))]
    );
    assert_eq!(
        record("hi").expect("ok"),
        [scalar(Owned::Text("hi".into()))]
    );
    assert_eq!(
        record(String::from("hi")).expect("ok"),
        [scalar(Owned::Text("hi".into()))]
    );
}

// The borrows are the point: each one picks the reference impl.
#[allow(clippy::needless_borrows_for_generic_args, clippy::op_ref)]
#[test]
fn floats_and_borrowed_scalars_are_scalars() {
    assert_eq!(
        record(1.5f32).expect("ok"),
        [scalar(Owned::Float(Float::F32(1.5)))]
    );
    assert_eq!(record(&1.5f32).expect("ok"), record(1.5f32).expect("ok"));
    assert_eq!(record(&1.5f64).expect("ok"), record(1.5f64).expect("ok"));
    assert_eq!(record(&true).expect("ok"), record(true).expect("ok"));
    assert_eq!(record(&7u64).expect("ok"), record(7u64).expect("ok"));
    let owned = String::from("hi");
    assert_eq!(
        record(&owned).expect("ok"),
        [scalar(Owned::Text("hi".into()))]
    );
}

/// The error of a getter that failed, with its cause.
#[derive(Debug)]
struct Getter(std::io::Error);

impl core::fmt::Display for Getter {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("getter threw")
    }
}

impl core::error::Error for Getter {
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        Some(&self.0)
    }
}

#[test]
fn a_source_error_keeps_its_cause() {
    use core::error::Error as _;

    let err = SourceError::new(Getter(std::io::Error::other("disk gone")));
    assert_eq!(err.to_string(), "getter threw");
    assert!(err.inner().is::<Getter>());
    assert_eq!(
        err.source().map(|cause| cause.to_string()),
        Some("disk gone".into())
    );
    assert!(SourceError::msg("plain").source().is_none());
}

/// `downcast` gives the wrapped error, owned, when it is of the type asked
/// for. The location of the source error comes with it.
#[test]
fn a_source_error_gives_back_an_error_of_its_type() {
    let err = SourceError::new(Getter(std::io::Error::other("disk gone")))
        .under(Step::Key(String::from("email")));

    let owned = err.downcast::<Getter>().ok();

    assert_eq!(
        owned.map(|(getter, location)| (getter.0.to_string(), location.steps().to_vec())),
        Some((
            String::from("disk gone"),
            vec![Step::Key(String::from("email"))]
        )),
        "the owned error should be the error that the source error wraps, at its location"
    );
}

/// `downcast` to another type gives the source error back, unchanged: its
/// error and its location.
#[test]
fn a_source_error_of_another_type_comes_back_unchanged() {
    let err = SourceError::new(Getter(std::io::Error::other("disk gone"))).under(Step::Index(2));

    let back = err.downcast::<std::fmt::Error>().err();

    assert_eq!(
        back.map(|err| (
            err.to_string(),
            err.inner().is::<Getter>(),
            err.location().steps().to_vec(),
            format!("{err:?}")
        )),
        Some((
            String::from("getter threw"),
            true,
            vec![Step::Index(2)],
            String::from("SourceError(..)")
        )),
        "the source error should come back with its error and its location, and Debug should print no error"
    );
}

/// A source error starts with no steps. Each step goes in front of its location,
/// and the text of the error does not change.
#[test]
fn a_source_error_takes_the_steps_of_its_place() {
    let err = SourceError::msg("refused");
    assert!(
        err.location().steps().is_empty(),
        "a new error should have no steps"
    );

    let placed = err
        .under(Step::Index(3))
        .under(Step::Key(String::from("tags")));

    assert_eq!(
        (placed.to_string(), placed.location().steps().to_vec()),
        (
            String::from("refused"),
            vec![Step::Key(String::from("tags")), Step::Index(3)]
        ),
        "the outer step should come first, and the text should not change"
    );
    assert_eq!(
        format!("{placed:?}"),
        "SourceError(..)",
        "`Debug` should print neither the error nor the location"
    );
}

/// `Debug` prints a placeholder and none of the wrapped error's text, in
/// the plain form and the pretty form. A type that contains a
/// `SourceError` and derives `Debug` prints the placeholder in the same
/// location.
#[test]
fn a_source_error_prints_no_text_in_debug() {
    #[derive(Debug)]
    #[allow(dead_code, reason = "only `Debug` reads the fields")]
    struct Holder {
        row: usize,
        cause: SourceError,
    }

    let error = SourceError::msg("the getter saw marker-value");
    assert_eq!(format!("{error:?}"), "SourceError(..)");
    assert_eq!(format!("{error:#?}"), "SourceError(..)");
    assert_eq!(error.to_string(), "the getter saw marker-value");

    let holder = Holder {
        row: 2,
        cause: error,
    };
    assert_eq!(
        format!("{holder:?}"),
        "Holder { row: 2, cause: SourceError(..) }"
    );
    assert_eq!(
        format!("{holder:#?}"),
        "Holder {\n    row: 2,\n    cause: SourceError(..),\n}"
    );
}

#[test]
fn byte_strings_are_byte_leaves_not_sequences() {
    assert_eq!(
        record(vec![1u8, 2]).expect("ok"),
        [scalar(Owned::Bytes(vec![1, 2]))]
    );
    assert_eq!(
        record([1u8, 2]).expect("ok"),
        [scalar(Owned::Bytes(vec![1, 2]))]
    );
    assert_eq!(
        record(&[1u8, 2][..]).expect("ok"),
        [scalar(Owned::Bytes(vec![1, 2]))]
    );
    assert_eq!(
        record(Bytes(&[9])).expect("ok"),
        [scalar(Owned::Bytes(vec![9]))]
    );
}

#[test]
fn protected_leaves_reach_the_sink_still_wrapped() {
    // The sink sees the bytes; the only copy is inside `Protected`.
    assert_eq!(
        record(Protected::new(vec![1u8, 2])).expect("ok"),
        [scalar(Owned::Bytes(vec![1, 2]))]
    );
    assert_eq!(
        record(Protected::new(String::from("pw"))).expect("ok"),
        [scalar(Owned::Text("pw".into()))]
    );
    assert_eq!(
        record(Protected::new([7u8; 4])).expect("ok"),
        [scalar(Owned::Bytes(vec![7; 4]))]
    );
    // A composite takes the default path: unwrap, then walk.
    assert_eq!(
        record(Protected::new(vec![1u16, 2])).expect("ok"),
        [
            Event::Seq(Some(2)),
            Event::Element,
            scalar(Owned::Int(Int::U16(1))),
            Event::Element,
            scalar(Owned::Int(Int::U16(2))),
            Event::EndSeq,
        ]
    );
}

/// A leaf that wraps itself the way the byte leaves do, and counts
/// its wipes, so a test can see whether a container's protected path
/// reaches it.
#[derive(Clone, Default)]
struct Counted(std::rc::Rc<std::cell::Cell<usize>>);

impl Zeroize for Counted {
    fn zeroize(&mut self) {
        self.0.set(self.0.get() + 1);
    }
}

impl Encrypt for Counted {
    fn visit<S: AnySink>(self, sink: S) -> Result<S::Ok, S::Error> {
        Protected::new(self).visit(sink)
    }
}

impl EncryptNull for Counted {}

impl Encrypt for &Counted {
    fn visit<S: AnySink>(self, sink: S) -> Result<S::Ok, S::Error> {
        sink.scalar(None, Physical::Null)
    }
}

#[test]
fn a_protected_container_wipes_each_leaf() {
    let wipes = Counted::default();
    record(Protected::new(vec![wipes.clone(), wipes.clone()])).expect("ok");
    assert_eq!(wipes.0.get(), 2);

    let wipes = Counted::default();
    record(Protected::new(Some(wipes.clone()))).expect("ok");
    assert_eq!(wipes.0.get(), 1);
}

/// A borrowed protected value is walked as a borrow of what it wraps,
/// so nothing leaves the wrapper.
#[test]
fn a_borrowed_protected_value_walks_as_its_borrow() {
    let secret = Protected::new(String::from("pw"));
    assert_eq!(
        record(&secret).expect("records"),
        [scalar(Owned::Text("pw".into()))]
    );
    let key = Protected::new([7u8; 4]);
    assert_eq!(
        record(&key).expect("records"),
        [scalar(Owned::Bytes(vec![7; 4]))]
    );
    assert_eq!(secret.risky_ref(), "pw");
}

/// A protected borrow walks exactly as `&Protected<T>` does, for
/// scalars, text, bytes, containers and fixed-width nulls.
#[test]
fn a_protected_ref_walks_as_the_borrowed_protected_value() {
    use vitaminc_protected::AsProtectedRef;

    // A generic helper, bounded on `EncryptRef`: the bound generic code
    // can write over a borrowed plaintext.
    fn same<T: Zeroize + EncryptRef>(value: T) {
        let owner = Protected::new(value);
        let by_ref = record(&owner).expect("records");
        assert_eq!(record(owner.as_protected_ref()).expect("records"), by_ref);
        // The borrow is the point: this walks `&ProtectedRef`, a separate impl.
        #[allow(clippy::needless_borrows_for_generic_args)]
        let borrowed = record(&owner.as_protected_ref()).expect("records");
        assert_eq!(borrowed, by_ref);
        assert_eq!(
            record(Some(owner.as_protected_ref())).expect("records"),
            by_ref
        );
    }
    macro_rules! same {
        ($value:expr) => {
            same($value)
        };
    }

    same!(42i32);
    same!(1.5f64);
    same!(true);
    same!(String::from("pw"));
    same!(vec![1u8, 2]);
    same!([7u8; 4]);
    same!(vec![1u32, 2]);
    same!(vec![String::from("a"), String::from("b")]);
    same!(Some(3u64));
    same!(None::<u64>);
    same!(None::<String>);
    same!(vec![vec![1i64], vec![]]);
    same!(vec![Some(1u16), None]);

    // Unsized borrows: a protected `String` narrows to text or to
    // bytes, and the caller has to say which.
    let owner = Protected::new(String::from("pw"));
    let text: ProtectedRef<'_, str> = owner.as_protected_ref().as_deref();
    assert_eq!(record(text).expect("records"), record("pw").expect("ok"));
    let text: ProtectedRef<'_, str> = owner.as_protected_ref().as_ref_of();
    assert_eq!(record(text).expect("records"), record("pw").expect("ok"));
    let bytes: ProtectedRef<'_, [u8]> = owner.as_protected_ref().as_ref_of();
    assert_eq!(
        record(bytes).expect("records"),
        [scalar(Owned::Bytes(b"pw".to_vec()))]
    );

    // A `None` behind the borrow is typed, as it is behind `&Protected`.
    let none = Protected::new(None::<u32>);
    assert_eq!(
        record(none.as_protected_ref()).expect("records"),
        [Event::TypedNull(
            FixedType::plain(Width::U32).expect("fixed")
        )]
    );
    assert_eq!(
        record(None::<ProtectedRef<'_, u32>>).expect("records"),
        [Event::TypedNull(
            FixedType::plain(Width::U32).expect("fixed")
        )]
    );
}

/// The borrow carries the borrowed type's depth and fixed type.
#[test]
fn a_protected_ref_keeps_the_borrowed_metadata() {
    fn meta<P: Encrypt>() -> (Option<usize>, SealedNull) {
        (P::DEPTH, P::SEALED_NULL)
    }
    type R<'a, T> = ProtectedRef<'a, T>;
    assert_eq!(meta::<R<'_, u32>>(), meta::<&Protected<u32>>());
    assert_eq!(meta::<&R<'_, u32>>(), meta::<&Protected<u32>>());
    assert_eq!(
        meta::<R<'_, Option<i16>>>(),
        meta::<&Protected<Option<i16>>>()
    );
    assert_eq!(
        meta::<R<'_, Vec<Vec<u8>>>>(),
        meta::<&Protected<Vec<Vec<u8>>>>()
    );
    assert_eq!(meta::<R<'_, String>>(), meta::<&Protected<String>>());
    assert_eq!(meta::<R<'_, [u8]>>(), meta::<&[u8]>());
    assert_eq!(
        meta::<R<'_, u32>>().1,
        SealedNull::Typed(FixedType::plain(Width::U32).expect("fixed")),
        "fixed width survives the borrow"
    );
    assert_eq!(meta::<R<'_, Vec<Vec<u8>>>>().0, Some(1));
}

/// Walking a protected borrow wipes nothing; the owner wipes everything
/// when it drops, whether the walk finished or failed part way.
#[test]
fn a_protected_ref_leaves_the_wiping_to_its_owner() {
    use vitaminc_protected::AsProtectedRef;

    let wipes = Tracked::default();
    let owner = Protected::new(vec![wipes.clone(), wipes.clone()]);
    record(owner.as_protected_ref()).expect("records");
    assert_eq!(wipes.0.get(), 0, "the walk does not wipe the owner");
    drop(owner);
    assert_eq!(wipes.0.get(), 2);

    let wipes = Tracked::default();
    let owner = Protected::new(vec![wipes.clone(), wipes.clone(), wipes.clone()]);
    owner
        .as_protected_ref()
        .visit(StopAfter::new(1))
        .expect_err("should stop");
    assert_eq!(wipes.0.get(), 0, "a failed walk does not wipe the owner");
    drop(owner);
    assert_eq!(wipes.0.get(), 3);
}

/// A leaf that counts its wipes but does not wrap itself when visited,
/// so only zeroizing the container it sits in can wipe it.
#[derive(Clone, Default)]
struct Tracked(std::rc::Rc<std::cell::Cell<usize>>);

impl Zeroize for Tracked {
    fn zeroize(&mut self) {
        self.0.set(self.0.get() + 1);
    }
}

impl Encrypt for Tracked {
    fn visit<S: AnySink>(self, sink: S) -> Result<S::Ok, S::Error> {
        sink.scalar(None, Physical::Null)
    }
}

impl EncryptNull for Tracked {}

impl Encrypt for &Tracked {
    fn visit<S: AnySink>(self, sink: S) -> Result<S::Ok, S::Error> {
        sink.scalar(None, Physical::Null)
    }
}

/// A sink that hands out `elements` element sinks in all, across every
/// sequence in the walk, and fails on the next one.
struct StopAfter(std::rc::Rc<std::cell::Cell<usize>>);

impl StopAfter {
    fn new(elements: usize) -> Self {
        Self(std::rc::Rc::new(std::cell::Cell::new(elements)))
    }
}

impl Sink for StopAfter {
    type Ok = ();
    type Error = RecordError;
    type Checked = Self;

    fn checked(self) -> Self {
        self
    }
}

impl TakesScalar for StopAfter {
    fn scalar(self, _: Option<Logical>, _: Physical<'_>) -> Result<(), RecordError> {
        Ok(())
    }
}

impl TakesNull for StopAfter {
    fn null(self) -> Result<(), RecordError> {
        self.scalar(None, Physical::Null)
    }

    fn typed_null(self, _: FixedType) -> Result<(), RecordError> {
        Ok(())
    }
}

impl TakesSeq for StopAfter {
    type Seq = Self;

    fn seq(self, _: Option<usize>) -> Result<Self, RecordError> {
        Ok(self)
    }
}

impl TakesMap for StopAfter {
    type Map = Self;

    fn map(self, _: Option<usize>) -> Result<Self, RecordError> {
        Ok(self)
    }
}

impl TakesPassthrough for StopAfter {
    type Passthrough = Discard<RecordError>;

    fn passthrough(self) -> Result<Self::Passthrough, RecordError> {
        Ok(Discard::new())
    }
}

impl SeqSink for StopAfter {
    type Ok = ();
    type Error = RecordError;
    type Element<'s> = Self;

    fn element(&mut self) -> Result<Self, RecordError> {
        match self.0.get() {
            0 => Err(RecordError("stopped".into())),
            left => {
                self.0.set(left - 1);
                Ok(Self(self.0.clone()))
            }
        }
    }

    fn end(self) -> Result<(), RecordError> {
        Ok(())
    }
}

impl MapSink for StopAfter {
    type Ok = ();
    type Error = RecordError;
    type Entry<'s> = Self;

    fn entry(&mut self, _: &str) -> Result<Self, RecordError> {
        Ok(Self(self.0.clone()))
    }

    fn end(self) -> Result<(), RecordError> {
        Ok(())
    }
}

#[test]
fn a_protected_vec_zeroizes_what_a_failed_walk_did_not_reach() {
    // One element is visited, then the sink fails. The walk borrowed,
    // so all three are still inside the `Protected` and are zeroized
    // with it.
    let wipes = Tracked::default();
    let items = Protected::new(vec![wipes.clone(), wipes.clone(), wipes.clone()]);
    items.visit(StopAfter::new(1)).expect_err("should stop");
    assert_eq!(wipes.0.get(), 3);

    // A failure before the first element leaves everything protected.
    let wipes = Tracked::default();
    let items = Protected::new(vec![wipes.clone(), wipes.clone()]);
    items.visit(StopAfter::new(0)).expect_err("should stop");
    assert_eq!(wipes.0.get(), 2);
}

#[test]
fn a_protected_vec_wipes_every_leaf_when_the_walk_fails() {
    // Nothing leaves the vector during the walk, so all three are
    // zeroized with it, visited or not.
    let wipes = Counted::default();
    let items = Protected::new(vec![wipes.clone(), wipes.clone(), wipes.clone()]);
    items.visit(StopAfter::new(1)).expect_err("should stop");
    assert_eq!(wipes.0.get(), 3);
}

#[test]
fn a_failed_walk_still_wipes_the_owned_leaves_it_did_not_reach() {
    // Nested in a protected vector, the inner vector is walked bare
    // once taken out, and fails after its first element. The tests of a
    // bare `Vec` are in `given_a_vec_whose_walk_fails`.
    let wipes = Counted::default();
    let items = Protected::new(vec![vec![wipes.clone(), wipes.clone(), wipes.clone()]]);
    items.visit(StopAfter::new(2)).expect_err("should stop");
    assert_eq!(wipes.0.get(), 3);
}

#[test]
fn discarding_walks_every_kind_of_node() {
    // Containers, scalars and passthrough all go to the discarding
    // sink without failing.
    let mut map = BTreeMap::new();
    map.insert("k", vec![String::from("v")]);
    let discard = Discard::<Discarded>::new;
    assert!(map.visit(discard()).is_ok());
    assert!(Failing.visit(discard()).is_err());
    assert!(discard()
        .passthrough()
        .and_then(|sink| 1u32.visit(sink))
        .is_ok());
    assert!(discard().map(None).and_then(MapSink::end).is_ok());
}

// The borrows are the point: each one picks the reference impl.
#[allow(clippy::needless_borrows_for_generic_args)]
#[test]
fn borrowed_containers_are_sources() {
    let ints = vec![1u32, 2];
    assert_eq!(
        record(&ints).expect("ok"),
        record(ints.clone()).expect("ok")
    );
    assert_eq!(record(&ints[..]).expect("ok"), record(ints).expect("ok"));
    assert_eq!(
        record(&vec![true]).expect("ok"),
        record(vec![true]).expect("ok")
    );
    assert_eq!(
        record(&Some(1.5f64)).expect("ok"),
        record(Some(1.5f64)).expect("ok")
    );
    assert_eq!(
        record(&None::<i8>).expect("ok"),
        [Event::TypedNull(
            FixedType::plain(Width::I8).expect("fixed")
        )]
    );
    assert_eq!(record(&None::<&str>).expect("ok"), [scalar(Owned::Null)]);
    // A borrowed `Vec<u8>` is still a byte leaf, not a sequence.
    assert_eq!(
        record(&vec![1u8, 2]).expect("ok"),
        [scalar(Owned::Bytes(vec![1, 2]))]
    );
    assert_eq!(
        record(&[1u8, 2]).expect("ok"),
        [scalar(Owned::Bytes(vec![1, 2]))]
    );
    let mut hash = HashMap::new();
    hash.insert(String::from("k"), vec![String::from("v")]);
    let borrowed = record(&hash).expect("ok");
    assert_eq!(borrowed, record(hash).expect("ok"));
    let mut tree = BTreeMap::new();
    tree.insert("a", 1i64);
    tree.insert("b", 2i64);
    let borrowed = record(&tree).expect("ok");
    assert_eq!(borrowed, record(tree).expect("ok"));
}

#[test]
fn option_none_is_null() {
    assert_eq!(record(None::<String>).expect("ok"), [scalar(Owned::Null)]);
    assert_eq!(
        record(None::<bool>).expect("ok"),
        [scalar(Owned::Null)],
        "a bool's null is as short as a bool"
    );
    assert_eq!(record(None::<Vec<u32>>).expect("ok"), [scalar(Owned::Null)]);
    assert_eq!(record(None::<Vec<u8>>).expect("ok"), [scalar(Owned::Null)]);
    assert_eq!(
        record(None::<BTreeMap<String, i32>>).expect("ok"),
        [scalar(Owned::Null)]
    );
    assert_eq!(
        record(Some(1u32)).expect("ok"),
        [scalar(Owned::Int(Int::U32(1)))]
    );
}

/// A fixed-width `None` names its type, at every layer that wraps it.
// The borrows are the point: each one picks the reference impl.
#[allow(clippy::needless_borrows_for_generic_args)]
#[test]
fn a_fixed_width_none_is_a_typed_null() {
    let typed = |w| [Event::TypedNull(FixedType::plain(w).expect("fixed"))];
    assert_eq!(record(None::<u32>).expect("ok"), typed(Width::U32));
    assert_eq!(record(None::<i128>).expect("ok"), typed(Width::I128));
    assert_eq!(record(None::<f32>).expect("ok"), typed(Width::F32));
    assert_eq!(record(&None::<f64>).expect("ok"), typed(Width::F64));
    assert_eq!(record(None::<Option<i16>>).expect("ok"), typed(Width::I16));
    assert_eq!(record(Some(None::<i16>)).expect("ok"), typed(Width::I16));
    assert_eq!(
        record(Protected::new(None::<u64>)).expect("ok"),
        typed(Width::U64)
    );
    assert_eq!(record(&&None::<i64>).expect("ok"), typed(Width::I64));
}

/// An `Option` of a scalar, walked as a scalar or a null, gives the null
/// that `visit` gives: typed when the scalar has a fixed width, and plain
/// otherwise. A `Some` gives the scalar.
#[test]
fn an_option_of_a_scalar_walks_as_a_scalar_or_a_null() {
    use crate::plaintext::record::Record;
    use crate::plaintext::ScalarOrNull;

    fn walked<V: ScalarOrNull>(value: V) -> Vec<Event> {
        let mut log = Vec::new();
        value
            .visit_scalar_or_null(Record(&mut log))
            .expect("records");
        log
    }

    assert_eq!(walked(None::<u32>), record(None::<u32>).expect("ok"));
    assert_eq!(
        walked(None::<u32>),
        [Event::TypedNull(
            FixedType::plain(Width::U32).expect("fixed")
        )]
    );
    assert_eq!(walked(None::<&str>), [Event::Scalar(None, Owned::Null)]);
    assert_eq!(walked(None::<bool>), [Event::Scalar(None, Owned::Null)]);
    assert_eq!(walked(Some(7u32)), record(7u32).expect("ok"));
    assert_eq!(walked(7u32), record(7u32).expect("ok"));
}

#[test]
fn containers_push_each_child_into_its_own_sink() {
    let mut map = BTreeMap::new();
    map.insert("a", vec![1i32]);
    map.insert("b", vec![]);
    assert_eq!(
        record(map).expect("ok"),
        [
            Event::Map(Some(2)),
            Event::Entry("a".into()),
            Event::Seq(Some(1)),
            Event::Element,
            scalar(Owned::Int(Int::I32(1))),
            Event::EndSeq,
            Event::Entry("b".into()),
            Event::Seq(Some(0)),
            Event::EndSeq,
            Event::EndMap,
        ]
    );
    let mut hash = HashMap::new();
    hash.insert(String::from("k"), 2u64);
    assert_eq!(
        record(hash).expect("ok"),
        [
            Event::Map(Some(1)),
            Event::Entry("k".into()),
            scalar(Owned::Int(Int::U64(2))),
            Event::EndMap,
        ]
    );
}

#[test]
fn raw_passes_the_logical_type_through() {
    assert_eq!(
        record(Raw(Some(Logical::Uuid), Physical::Bytes(&[0; 16]))).expect("ok"),
        [Event::Scalar(
            Some(Logical::Uuid),
            Owned::Bytes(vec![0; 16])
        )]
    );
}

/// A source that fails part way through, as a host getter might.
struct Failing;

impl Encrypt for Failing {
    fn visit<S: AnySink>(self, sink: S) -> Result<S::Ok, S::Error> {
        let mut seq = sink.seq(None)?;
        1u32.visit(seq.element()?)?;
        Err(S::Error::source(SourceError::msg("getter threw")))
    }
}

impl EncryptNull for Failing {}

#[test]
fn a_source_can_stop_the_walk_with_its_own_error() {
    let err = record(Failing).expect_err("should fail");
    assert_eq!(err.0, "getter threw");
}

#[cfg(feature = "jiff")]
#[test]
fn jiff_types_are_logical_types_over_an_int() {
    use crate::plaintext::kinds::TimeUnit;
    use ::jiff::{civil::Date, Timestamp};
    let date = Date::constant(2000, 3, 1);
    assert_eq!(
        record(date).expect("ok"),
        [Event::Scalar(
            Some(Logical::Date),
            Owned::Int(Int::I32(11_017))
        )]
    );
    let ts = Timestamp::new(1, 5).expect("ok");
    assert_eq!(
        record(ts).expect("ok"),
        [Event::Scalar(
            Some(Logical::Timestamp(TimeUnit::Nanos)),
            Owned::Int(Int::I128(1_000_000_005))
        )]
    );
}

// The borrows are the point: each one picks the reference impl.
#[allow(clippy::needless_borrows_for_generic_args)]
#[cfg(all(feature = "jiff", feature = "rust_decimal", feature = "uuid"))]
#[test]
fn borrowed_logical_sources_walk_as_the_owned_ones() {
    let date = ::jiff::civil::Date::constant(2000, 3, 1);
    assert_eq!(record(&date).expect("ok"), record(date).expect("ok"));
    let ts = ::jiff::Timestamp::new(1, 5).expect("ok");
    assert_eq!(record(&ts).expect("ok"), record(ts).expect("ok"));
    let d: rust_decimal::Decimal = "-1.50".parse().expect("ok");
    assert_eq!(record(&d).expect("ok"), record(d).expect("ok"));
    let id = uuid::Uuid::from_bytes([3; 16]);
    assert_eq!(record(&id).expect("ok"), record(id).expect("ok"));
}

#[cfg(feature = "rust_decimal")]
#[test]
fn decimal_is_a_scale_and_a_mantissa() {
    let d: rust_decimal::Decimal = "1.50".parse().expect("ok");
    assert_eq!(
        record(d).expect("ok"),
        [Event::Scalar(
            Some(Logical::Decimal { scale: 2 }),
            Owned::Int(Int::I128(150))
        )]
    );
}

#[cfg(feature = "uuid")]
#[test]
fn uuid_is_sixteen_bytes() {
    let id = uuid::Uuid::from_bytes([3; 16]);
    assert_eq!(
        record(id).expect("ok"),
        [Event::Scalar(
            Some(Logical::Uuid),
            Owned::Bytes(vec![3; 16])
        )]
    );
}

mod given_a_kind_of_value {
    use super::*;
    use crate::plaintext::ValueKind;

    /// `SEALED_NULL` of each Rust type that this crate gives of `kind`.
    /// A kind with no such type here gives an empty list.
    fn sealed_nulls_of(kind: ValueKind) -> Vec<SealedNull> {
        match kind {
            ValueKind::Bool => vec![bool::SEALED_NULL, <&bool>::SEALED_NULL],
            ValueKind::Int8 => vec![i8::SEALED_NULL],
            ValueKind::Int16 => vec![i16::SEALED_NULL],
            ValueKind::Int32 => vec![i32::SEALED_NULL, <&i32>::SEALED_NULL],
            ValueKind::Int64 => vec![i64::SEALED_NULL],
            ValueKind::Int128 => vec![i128::SEALED_NULL],
            // A `u8` is not a source: a `Vec<u8>` is bytes.
            ValueKind::UInt8 => vec![],
            ValueKind::UInt16 => vec![u16::SEALED_NULL],
            ValueKind::UInt32 => vec![u32::SEALED_NULL, Protected::<u32>::SEALED_NULL],
            ValueKind::UInt64 => vec![u64::SEALED_NULL],
            ValueKind::UInt128 => vec![u128::SEALED_NULL],
            ValueKind::Float32 => vec![f32::SEALED_NULL],
            ValueKind::Float64 => vec![f64::SEALED_NULL],
            #[cfg(feature = "rust_decimal")]
            ValueKind::Decimal => vec![
                rust_decimal::Decimal::SEALED_NULL,
                crate::Decimal::SEALED_NULL,
            ],
            #[cfg(feature = "jiff")]
            ValueKind::Date => vec![::jiff::civil::Date::SEALED_NULL, crate::Date::SEALED_NULL],
            #[cfg(feature = "jiff")]
            ValueKind::Timestamp => vec![
                ::jiff::Timestamp::SEALED_NULL,
                crate::Timestamp::SEALED_NULL,
            ],
            #[cfg(feature = "uuid")]
            ValueKind::Uuid => vec![uuid::Uuid::SEALED_NULL, crate::Uuid::SEALED_NULL],
            #[cfg(not(feature = "rust_decimal"))]
            ValueKind::Decimal => vec![],
            #[cfg(not(feature = "jiff"))]
            ValueKind::Date | ValueKind::Timestamp => vec![],
            #[cfg(not(feature = "uuid"))]
            ValueKind::Uuid => vec![],
            ValueKind::String => vec![
                String::SEALED_NULL,
                <&str>::SEALED_NULL,
                Protected::<String>::SEALED_NULL,
            ],
            ValueKind::Bytes => vec![
                Vec::<u8>::SEALED_NULL,
                <&[u8]>::SEALED_NULL,
                <[u8; 4]>::SEALED_NULL,
                Bytes::SEALED_NULL,
            ],
            ValueKind::Array => vec![Vec::<i32>::SEALED_NULL, Vec::<String>::SEALED_NULL],
            ValueKind::Object => vec![
                BTreeMap::<String, i32>::SEALED_NULL,
                HashMap::<String, u32>::SEALED_NULL,
            ],
            // The JSON document type is `stack-encrypt`'s, and its test
            // checks it against this kind.
            ValueKind::Json => vec![],
        }
    }

    /// The one rule: every Rust type seals its null as its kind says. So a
    /// declaration and a host value of the same kind store the same null.
    #[test]
    fn each_type_seals_its_null_as_its_kind_says() {
        for kind in ValueKind::ALL {
            for sealed in sealed_nulls_of(kind) {
                assert_eq!(sealed, kind.sealed_null(), "{kind}");
            }
        }
    }
}

/// An iterator that gives `1` and `2`, then `None`, then `3` and `4`, then
/// `None` for good. The contract of `Iterator::next` allows items after a
/// `None`. Each item that the iterator gives adds one to `drawn`.
fn resumes_after_a_none(drawn: &std::cell::Cell<usize>) -> impl Iterator<Item = u32> + '_ {
    let mut calls = 0;
    std::iter::from_fn(move || {
        calls += 1;
        let item = match calls {
            1 => Some(1),
            2 => Some(2),
            4 => Some(3),
            5 => Some(4),
            _ => None,
        };
        drawn.set(drawn.get() + usize::from(item.is_some()));
        item
    })
}

mod given_an_iterator_in_a_seq {
    use super::*;
    use crate::{to_frame, Decrypt, EncryptSeq, Seq};

    /// The events after the start of the sequence: its elements and its
    /// end.
    fn after_the_start(events: Vec<Event>) -> Vec<Event> {
        events.into_iter().skip(1).collect()
    }

    #[test]
    fn walks_each_item_as_one_element_in_the_order_of_the_iterator() {
        let names = ["ada", "grace"];

        assert_eq!(
            record(Seq(names.into_iter())).expect("ok"),
            [
                Event::Seq(None),
                Event::Element,
                scalar(Owned::Text("ada".into())),
                Event::Element,
                scalar(Owned::Text("grace".into())),
                Event::EndSeq,
            ],
            "each item should be one element, in order"
        );
    }

    #[test]
    fn gives_the_elements_that_a_vec_of_the_same_items_gives() {
        let rows = || vec![vec![1u32, 2], Vec::new(), vec![3]];

        assert_eq!(
            after_the_start(record(Seq(rows().into_iter())).expect("ok")),
            after_the_start(record(rows()).expect("ok")),
            "the elements should be those of a `Vec`"
        );
    }

    #[test]
    fn ends_at_the_first_none_as_collect_does() {
        let collected: Vec<u32> = resumes_after_a_none(&std::cell::Cell::new(0)).collect();
        let drawn = std::cell::Cell::new(0);

        let events = record(Seq(resumes_after_a_none(&drawn))).expect("ok");

        assert_eq!(
            after_the_start(events),
            after_the_start(record(collected).expect("ok")),
            "the elements should be those of the `Vec` that `collect` gives"
        );
        assert_eq!(
            drawn.get(),
            2,
            "the walk should draw no item after the first `None`"
        );
    }

    #[test]
    fn opens_the_sequence_with_no_length() {
        // `size_hint` is exact here, and the walk still gives no length.
        let events = record(Seq(vec![1u32, 2].into_iter())).expect("ok");

        assert_eq!(
            events.first(),
            Some(&Event::Seq(None)),
            "the walk should not trust the hint of the iterator"
        );
    }

    /// The bytes of the frame of `value`.
    fn frame_of(value: impl Encrypt) -> Vec<u8> {
        to_frame(value)
            .expect("the value has a frame")
            .risky_ref()
            .to_vec()
    }

    #[test]
    fn writes_the_frame_of_a_vec_of_the_same_items() {
        let names = || vec![String::from("ada"), String::from("grace")];

        assert_eq!(
            frame_of(Seq(names())),
            frame_of(names()),
            "the frame writer should write the bytes that it writes for a `Vec`"
        );
    }

    #[test]
    fn reads_back_into_a_vec() {
        let rows = [" ada ", " grace "];

        let read = Seq(rows.iter().map(|row| row.trim())).visit_seq(Vec::<String>::sink());

        assert_eq!(
            read.ok(),
            Some(vec![String::from("ada"), String::from("grace")])
        );
    }

    #[test]
    fn has_the_depth_and_the_null_type_of_a_vec() {
        type Rows = Seq<std::vec::IntoIter<Vec<u32>>>;

        assert_eq!(<Rows as Encrypt>::DEPTH, <Vec<Vec<u32>> as Encrypt>::DEPTH);
        assert_eq!(<Rows as EncryptNull>::SEALED_NULL, SealedNull::Plain);
    }

    #[test]
    fn prints_no_item_in_debug() {
        let names = Seq(["marker-value"]);

        assert!(
            !format!("{names:?}").contains("marker-value"),
            "`Debug` should not print an item"
        );
    }
}

/// Where a [`FailsAt`] sink fails.
#[derive(Clone, Copy)]
enum FailAt {
    /// Nowhere: the walk ends well.
    Nowhere,
    /// At `seq`.
    Seq,
    /// At the element with this index, counted from 0.
    Element(usize),
    /// At `end`.
    End,
}

/// A sink of a sequence that fails at one step. The sink counts the
/// element sinks that it gives out. Each element sink keeps nothing.
struct FailsAt {
    at: FailAt,
    elements: std::rc::Rc<std::cell::Cell<usize>>,
}

impl Sink for FailsAt {
    type Ok = ();
    type Error = RecordError;
    type Checked = crate::plaintext::Checked<Self, crate::plaintext::SeqOnly>;

    fn checked(self) -> Self::Checked {
        crate::plaintext::Checked::<Self, crate::plaintext::SeqOnly>::new(self)
    }
}

impl TakesSeq for FailsAt {
    type Seq = Self;

    fn seq(self, _: Option<usize>) -> Result<Self, RecordError> {
        match self.at {
            FailAt::Seq => Err(RecordError("refused at seq".into())),
            _ => Ok(self),
        }
    }
}

impl SeqSink for FailsAt {
    type Ok = ();
    type Error = RecordError;
    type Element<'s> = Discard<RecordError>;

    fn element(&mut self) -> Result<Discard<RecordError>, RecordError> {
        let index = self.elements.get();
        match self.at {
            FailAt::Element(refused) if refused == index => {
                Err(RecordError("refused at an element".into()))
            }
            _ => {
                self.elements.set(index + 1);
                Ok(Discard::new())
            }
        }
    }

    fn end(self) -> Result<(), RecordError> {
        match self.at {
            FailAt::End => Err(RecordError("refused at end".into())),
            _ => Ok(()),
        }
    }
}

/// An item of a sequence. The walk of an item adds one to its count, as
/// the wipe of an owned scalar does. An item that fails walks its count
/// into a discarding sink, then fails.
enum Item {
    Walks(Counted),
    Fails(Counted),
}

impl Encrypt for Item {
    fn visit<S: AnySink>(self, sink: S) -> Result<S::Ok, S::Error> {
        match self {
            Self::Walks(wipes) => wipes.visit(sink),
            Self::Fails(wipes) => {
                discard_one(wipes);
                Err(S::Error::source(SourceError::msg("the item fails")))
            }
        }
    }
}

impl EncryptNull for Item {}

/// What a walk of four items did: how many items were walked, how many
/// element sinks the sink gave out, and the error.
#[derive(Debug, PartialEq)]
struct Walked {
    walked: usize,
    elements: usize,
    error: Option<String>,
}

/// Walk four items into a sink that fails `at` one step. The item at the
/// index `failing` fails its own walk. `source` makes the sequence from
/// the items.
fn walk_four<Src: EncryptSeq>(
    source: fn(Vec<Item>) -> Src,
    at: FailAt,
    failing: Option<usize>,
) -> Walked {
    let wipes = Counted::default();
    let items = (0..4)
        .map(|index| {
            if failing == Some(index) {
                Item::Fails(wipes.clone())
            } else {
                Item::Walks(wipes.clone())
            }
        })
        .collect();
    let elements = std::rc::Rc::default();
    let sink = FailsAt {
        at,
        elements: std::rc::Rc::clone(&elements),
    };

    let error = source(items).visit_seq(sink).err().map(|error| error.0);

    Walked {
        walked: wipes.0.get(),
        elements: elements.get(),
        error,
    }
}

/// The same tests for each owning sequence, so that each fails in the
/// same way. Each item is walked exactly once, whatever step fails.
macro_rules! an_owning_sequence {
    ($name:ident, $source:path) => {
        mod $name {
            use super::*;

            #[test]
            fn walks_each_item_once_when_the_walk_ends_well() {
                assert_eq!(
                    walk_four($source, FailAt::Nowhere, None),
                    Walked {
                        walked: 4,
                        elements: 4,
                        error: None
                    },
                    "each item should go into its own element"
                );
            }

            #[test]
            fn walks_each_item_once_when_the_sink_refuses_the_second_element() {
                assert_eq!(
                    walk_four($source, FailAt::Element(1), None),
                    Walked {
                        walked: 4,
                        elements: 1,
                        error: Some("refused at an element".into())
                    },
                    "the first item should go into its element, and the other three should be discarded"
                );
            }

            #[test]
            fn walks_each_item_once_when_the_walk_of_an_item_fails() {
                assert_eq!(
                    walk_four($source, FailAt::Nowhere, Some(1)),
                    Walked {
                        walked: 4,
                        elements: 2,
                        error: Some("the item fails".into())
                    },
                    "the first two items should go into their elements, and the other two should be discarded"
                );
            }

            #[test]
            fn walks_each_item_once_when_the_sink_refuses_the_sequence() {
                assert_eq!(
                    walk_four($source, FailAt::Seq, None),
                    Walked {
                        walked: 4,
                        elements: 0,
                        error: Some("refused at seq".into())
                    },
                    "every item should be discarded"
                );
            }

            #[test]
            fn walks_each_item_once_when_the_sink_refuses_the_end() {
                assert_eq!(
                    walk_four($source, FailAt::End, None),
                    Walked {
                        walked: 4,
                        elements: 4,
                        error: Some("refused at end".into())
                    },
                    "each item should go into its own element before the end"
                );
            }

            #[test]
            fn wipes_every_item_when_the_sink_refuses_the_first_element() {
                let wipes = Counted::default();
                let items = vec![wipes.clone(), wipes.clone()];

                $source(items)
                    .visit(StopAfter::new(0))
                    .expect_err("should stop");

                assert_eq!(wipes.0.get(), 2, "every owned item should be wiped");
            }

            #[test]
            fn wipes_the_rest_of_an_item_that_stopped_inside_its_own_walk() {
                // The first item is a sequence of three. The walk of that
                // item stops after its first element. The walk does not
                // reach the second item.
                let wipes = Counted::default();
                let items = vec![
                    vec![wipes.clone(), wipes.clone(), wipes.clone()],
                    vec![wipes.clone()],
                ];

                $source(items)
                    .visit(StopAfter::new(2))
                    .expect_err("should stop");

                assert_eq!(wipes.0.get(), 4, "every owned item should be wiped");
            }
        }
    };
}

/// The items as a `Vec`.
fn as_vec<T>(items: Vec<T>) -> Vec<T> {
    items
}

/// The items as an iterator in a `Seq`.
fn as_seq<T>(items: Vec<T>) -> crate::Seq<std::vec::IntoIter<T>> {
    crate::Seq(items.into_iter())
}

an_owning_sequence!(given_a_vec_whose_walk_fails, as_vec);
an_owning_sequence!(given_a_seq_whose_walk_fails, as_seq);

mod given_a_seq_whose_walk_stops {
    use super::*;
    use crate::Seq;

    #[test]
    fn draws_every_item_of_the_iterator() {
        let drawn = std::cell::Cell::new(0);
        let items = (0..4u32).inspect(|_| drawn.set(drawn.get() + 1));

        Seq(items)
            .visit(StopAfter::new(1))
            .expect_err("should stop");

        assert_eq!(
            drawn.get(),
            4,
            "the walk should draw the items it did not reach"
        );
    }

    #[test]
    fn draws_the_items_left_up_to_the_first_none_and_no_more() {
        // The sink refuses the first element. The walk discards the item
        // drawn for it, then draws the second item and discards it. Then
        // the iterator gives `None`.
        let drawn = std::cell::Cell::new(0);

        Seq(resumes_after_a_none(&drawn))
            .visit(StopAfter::new(0))
            .expect_err("should stop");

        assert_eq!(
            drawn.get(),
            2,
            "the walk should draw the items left up to the first `None`, and no more"
        );
    }

    #[test]
    fn draws_no_item_after_the_first_none_of_an_inner_seq_that_ended() {
        // Each item is an inner `Seq`. The walk of the first inner `Seq`
        // reaches its `None` and ends. Then the sink refuses the second
        // element of the outer `Seq`. The walk gives the second inner
        // `Seq` to the discarding sink. That walk reaches its own `None`
        // too.
        let drawn = std::cell::Cell::new(0);
        let items = [resumes_after_a_none(&drawn), resumes_after_a_none(&drawn)].map(Seq);

        Seq(items)
            .visit(StopAfter::new(3))
            .expect_err("should stop");

        assert_eq!(
            drawn.get(),
            4,
            "each inner walk should draw no item after its first `None`"
        );
    }
}

/// Where a [`MapFailsAt`] sink fails.
#[derive(Clone, Copy)]
enum MapFailAt {
    /// Nowhere: the walk ends well.
    Nowhere,
    /// At `map`.
    Map,
    /// At the entry with this index, counted from 0.
    Entry(usize),
    /// At `end`.
    End,
}

/// A sink of a map that fails at one step. The sink counts the entry
/// sinks that it gives out. Each entry sink keeps nothing.
struct MapFailsAt {
    at: MapFailAt,
    entries: std::rc::Rc<std::cell::Cell<usize>>,
}

impl Sink for MapFailsAt {
    type Ok = ();
    type Error = RecordError;
    type Checked = crate::plaintext::Checked<Self, crate::plaintext::MapOnly>;

    fn checked(self) -> Self::Checked {
        crate::plaintext::Checked::<Self, crate::plaintext::MapOnly>::new(self)
    }
}

impl TakesMap for MapFailsAt {
    type Map = Self;

    fn map(self, _: Option<usize>) -> Result<Self, RecordError> {
        match self.at {
            MapFailAt::Map => Err(RecordError("refused at map".into())),
            _ => Ok(self),
        }
    }
}

impl MapSink for MapFailsAt {
    type Ok = ();
    type Error = RecordError;
    type Entry<'s> = Discard<RecordError>;

    fn entry(&mut self, _: &str) -> Result<Discard<RecordError>, RecordError> {
        let index = self.entries.get();
        match self.at {
            MapFailAt::Entry(refused) if refused == index => {
                Err(RecordError("refused at an entry".into()))
            }
            _ => {
                self.entries.set(index + 1);
                Ok(Discard::new())
            }
        }
    }

    fn end(self) -> Result<(), RecordError> {
        match self.at {
            MapFailAt::End => Err(RecordError("refused at end".into())),
            _ => Ok(()),
        }
    }
}

/// A value of a map. The walk of a value adds one to its count, as the
/// wipe of an owned scalar does.
///
/// The values of one map share a count of the walks that started. The
/// walk with the index `failing` walks its count into a discarding sink,
/// then fails. So the value that fails is the one walked at that location,
/// whatever order the map gives its entries in.
struct Value {
    wipes: Counted,
    started: std::rc::Rc<std::cell::Cell<usize>>,
    failing: Option<usize>,
}

impl Encrypt for Value {
    fn visit<S: AnySink>(self, sink: S) -> Result<S::Ok, S::Error> {
        let index = self.started.get();
        self.started.set(index + 1);
        if self.failing == Some(index) {
            discard_one(self.wipes);
            Err(S::Error::source(SourceError::msg("the value fails")))
        } else {
            self.wipes.visit(sink)
        }
    }
}

impl EncryptNull for Value {}

/// A map of four entries with `&str` keys, walked with
/// [`visit_map`](crate::plaintext::visit_map).
struct Entries(Vec<(&'static str, Value)>);

impl EncryptMap for Entries {
    fn visit_map<S: TakesMap>(self, sink: S) -> Result<S::Ok, S::Error> {
        let len = Some(self.0.len());
        crate::plaintext::visit_map(sink, len, self.0)
    }
}

impl Encrypt for Entries {
    fn visit<S: AnySink>(self, sink: S) -> Result<S::Ok, S::Error> {
        self.visit_map(sink)
    }
}

impl EncryptNull for Entries {}

/// What a walk of four entries did: how many values were walked, how many
/// entry sinks the sink gave out, and the error.
#[derive(Debug, PartialEq)]
struct WalkedMap {
    walked: usize,
    entries: usize,
    error: Option<String>,
}

/// Walk a map of four entries into a sink that fails `at` one step. The
/// value walked at the index `failing` fails its own walk. `source` makes
/// the map from the entries.
fn walk_four_entries<Src: EncryptMap>(
    source: fn(Vec<(&'static str, Value)>) -> Src,
    at: MapFailAt,
    failing: Option<usize>,
) -> WalkedMap {
    let wipes = Counted::default();
    let started = std::rc::Rc::default();
    let entries = ["a", "b", "c", "d"]
        .into_iter()
        .map(|key| {
            let value = Value {
                wipes: wipes.clone(),
                started: std::rc::Rc::clone(&started),
                failing,
            };
            (key, value)
        })
        .collect();
    let given = std::rc::Rc::default();
    let sink = MapFailsAt {
        at,
        entries: std::rc::Rc::clone(&given),
    };

    let error = source(entries).visit_map(sink).err().map(|error| error.0);

    WalkedMap {
        walked: wipes.0.get(),
        entries: given.get(),
        error,
    }
}

/// The same tests for each owning map, so that each fails in the same
/// way. Each value is walked exactly once, whatever step fails.
macro_rules! an_owning_map {
    ($name:ident, $source:path) => {
        mod $name {
            use super::*;

            #[test]
            fn walks_each_value_once_when_the_walk_ends_well() {
                assert_eq!(
                    walk_four_entries($source, MapFailAt::Nowhere, None),
                    WalkedMap {
                        walked: 4,
                        entries: 4,
                        error: None
                    },
                    "each value should go into its own entry"
                );
            }

            #[test]
            fn walks_each_value_once_when_the_sink_refuses_the_map() {
                assert_eq!(
                    walk_four_entries($source, MapFailAt::Map, None),
                    WalkedMap {
                        walked: 4,
                        entries: 0,
                        error: Some("refused at map".into())
                    },
                    "every value should be discarded"
                );
            }

            #[test]
            fn walks_each_value_once_when_the_sink_refuses_the_second_entry() {
                assert_eq!(
                    walk_four_entries($source, MapFailAt::Entry(1), None),
                    WalkedMap {
                        walked: 4,
                        entries: 1,
                        error: Some("refused at an entry".into())
                    },
                    "the first value should go into its entry, and the other three should be discarded"
                );
            }

            #[test]
            fn walks_each_value_once_when_the_walk_of_a_value_fails() {
                assert_eq!(
                    walk_four_entries($source, MapFailAt::Nowhere, Some(1)),
                    WalkedMap {
                        walked: 4,
                        entries: 2,
                        error: Some("the value fails".into())
                    },
                    "the first two values should go into their entries, and the other two should be discarded"
                );
            }

            #[test]
            fn walks_each_value_once_when_the_sink_refuses_the_end() {
                assert_eq!(
                    walk_four_entries($source, MapFailAt::End, None),
                    WalkedMap {
                        walked: 4,
                        entries: 4,
                        error: Some("refused at end".into())
                    },
                    "each value should go into its own entry before the end"
                );
            }
        }
    };
}

/// The entries as a `BTreeMap` with `String` keys.
fn as_btree_map(entries: Vec<(&'static str, Value)>) -> BTreeMap<String, Value> {
    entries
        .into_iter()
        .map(|(key, value)| (key.to_owned(), value))
        .collect()
}

/// The entries as a `HashMap` with `String` keys.
fn as_hash_map(entries: Vec<(&'static str, Value)>) -> HashMap<String, Value> {
    entries
        .into_iter()
        .map(|(key, value)| (key.to_owned(), value))
        .collect()
}

/// The entries in a source that walks with `visit_map`.
fn as_entries(entries: Vec<(&'static str, Value)>) -> Entries {
    Entries(entries)
}

an_owning_map!(given_a_btree_map_whose_walk_fails, as_btree_map);
an_owning_map!(given_a_hash_map_whose_walk_fails, as_hash_map);
an_owning_map!(given_entries_whose_walk_fails, as_entries);
