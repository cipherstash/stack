//! Tests of the typed output: what a visitor is given, and in which order.

use super::{
    list, AnyLabel, AnyTerm, Concat, Encrypted, Entry, EntryVisitor, Get, HCons, HList, HNil,
    Label, Map, MapReader, OutputVisitor, OutputsReader, Reader, SequenceReader, Term, Under,
    UnsupportedShape, Visitor,
};
use crate::frame::PassthroughFrame;
use std::marker::PhantomData;

/// The sealed leaf of these tests.
#[derive(Debug, Clone, PartialEq)]
struct Sealed(&'static str);

#[derive(Debug, Clone, PartialEq)]
struct TenantId(u64);

impl Label for TenantId {
    const KEY: &'static str = "tenant_id";
    type Value = u64;

    fn value(&self) -> &u64 {
        &self.0
    }
}

/// A label whose value is not sized, to show that `Label::Value` can be.
#[derive(Debug, Clone, PartialEq)]
struct Region(&'static str);

impl Label for Region {
    const KEY: &'static str = "region";
    type Value = str;

    fn value(&self) -> &str {
        self.0
    }
}

#[derive(Debug, Clone, PartialEq)]
struct UniqueId(u64);

impl Label for UniqueId {
    const KEY: &'static str = "unique_id";
    type Value = u64;

    fn value(&self) -> &u64 {
        &self.0
    }
}

#[derive(Debug, Clone, PartialEq)]
struct EqualityTerm(Vec<u8>);

impl Term for EqualityTerm {
    const KEY: &'static str = "eq";

    fn into_bytes(self) -> Vec<u8> {
        self.0
    }
}

#[derive(Debug, Clone, PartialEq)]
struct MatchTerm(Vec<u8>);

impl Term for MatchTerm {
    const KEY: &'static str = "match";

    fn into_bytes(self) -> Vec<u8> {
        self.0
    }
}

/// A label whose kind is known only when the code runs.
#[derive(Debug, Clone, PartialEq)]
enum DynamicLabel {
    TenantId(TenantId),
    Region(Region),
    UniqueId(UniqueId),
}

impl AnyLabel for DynamicLabel {
    fn read_label<Leaf, V: OutputVisitor<Leaf>>(&self, visitor: V) -> Result<V, V::Error> {
        match self {
            Self::TenantId(label) => visitor.label(label),
            Self::Region(label) => visitor.label(label),
            Self::UniqueId(label) => visitor.label(label),
        }
    }
}

/// A term whose kind is known only when the code runs.
#[derive(Debug, Clone, PartialEq)]
enum DynamicTerm {
    Equality(EqualityTerm),
    Match(MatchTerm),
    Tagged(Tagged<Eql>),
}

impl AnyTerm for DynamicTerm {
    fn read_term<Leaf, V: OutputVisitor<Leaf>>(self, visitor: V) -> Result<V, V::Error> {
        match self {
            Self::Equality(term) => visitor.term(term),
            Self::Match(term) => visitor.term(term),
            Self::Tagged(term) => visitor.term(term),
        }
    }
}

/// A kind of term with a type parameter. Each parameter is its own kind.
#[derive(Debug, Clone, PartialEq)]
struct Tagged<O>(Vec<u8>, PhantomData<O>);

impl<O> Tagged<O> {
    fn new(bytes: Vec<u8>) -> Self {
        Self(bytes, PhantomData)
    }

    /// A method of the real type. Only a downcast reaches it.
    fn tag_bytes(&self) -> &[u8] {
        &self.0
    }
}

impl<O: 'static> Term for Tagged<O> {
    const KEY: &'static str = "tagged";

    fn into_bytes(self) -> Vec<u8> {
        self.0
    }
}

/// The parameter of the kind that `Kinds` stores.
#[derive(Debug, Clone, PartialEq)]
struct Eql;

/// Another parameter of the same kind.
#[derive(Debug, Clone, PartialEq)]
struct Other;

/// The error of the visitors here.
#[derive(Debug, PartialEq)]
enum Refused {
    Shape,
    Term(&'static str),
}

impl From<UnsupportedShape> for Refused {
    fn from(_: UnsupportedShape) -> Self {
        Self::Shape
    }
}

/// Writes down each call that it is given, in order, for every shape.
/// The log refuses a term of the kind `refuse`.
#[derive(Clone, Copy, Default)]
struct Log {
    refuse: Option<&'static str>,
}

impl Visitor<Sealed> for Log {
    type Value = Vec<String>;
    type Error = Refused;

    fn encrypted<R: OutputsReader<Sealed>>(self, outputs: R) -> Result<Vec<String>, Refused> {
        let parts = Parts {
            calls: Vec::new(),
            refuse: self.refuse,
        };
        Ok(outputs.read_outputs(parts)?.calls)
    }

    fn sequence<R: SequenceReader<Sealed>>(self, mut items: R) -> Result<Vec<String>, Refused> {
        let mut calls = vec!["sequence".to_owned()];
        while let Some(item) = items.next() {
            calls.extend(item.read(self)?);
        }
        calls.push("end sequence".to_owned());
        Ok(calls)
    }

    fn map<R: MapReader<Sealed>>(self, entries: R) -> Result<Vec<String>, Refused> {
        let entries = entries.read_entries(Entries {
            calls: vec!["map".to_owned()],
            log: self,
        })?;
        let mut calls = entries.calls;
        calls.push("end map".to_owned());
        Ok(calls)
    }

    fn passthrough(self, frame: PassthroughFrame) -> Result<Vec<String>, Refused> {
        Ok(vec![format!("passthrough {:?}", frame.0)])
    }
}

struct Parts {
    calls: Vec<String>,
    refuse: Option<&'static str>,
}

impl OutputVisitor<Sealed> for Parts {
    type Error = Refused;

    fn sealed(mut self, sealed: Sealed) -> Result<Self, Refused> {
        self.calls.push(format!("sealed {}", sealed.0));
        Ok(self)
    }

    fn path(mut self, segments: Vec<String>) -> Result<Self, Refused> {
        self.calls.push(format!("path {}", segments.join(".")));
        Ok(self)
    }

    fn label<L: Label>(mut self, label: &L) -> Result<Self, Refused> {
        let value = serde_json::to_string(label.value()).expect("a label value writes as JSON");
        self.calls.push(format!("label {}={value}", L::KEY));
        Ok(self)
    }

    fn term<T: Term>(mut self, term: T) -> Result<Self, Refused> {
        if self.refuse == Some(T::KEY) {
            return Err(Refused::Term(T::KEY));
        }
        self.calls
            .push(format!("term {}={:?}", T::KEY, term.into_bytes()));
        Ok(self)
    }
}

struct Entries {
    calls: Vec<String>,
    log: Log,
}

impl EntryVisitor<Sealed> for Entries {
    type Error = Refused;

    fn entry<R: Reader<Sealed>>(mut self, key: &str, node: R) -> Result<Self, Refused> {
        self.calls.push(format!("entry {key}"));
        self.calls.extend(node.read(self.log)?);
        Ok(self)
    }
}

/// Takes one value, and refuses every other shape by default.
struct OnlyEncrypted;

impl Visitor<Sealed> for OnlyEncrypted {
    type Value = &'static str;
    type Error = UnsupportedShape;

    fn encrypted<R: OutputsReader<Sealed>>(
        self,
        outputs: R,
    ) -> Result<&'static str, UnsupportedShape> {
        outputs
            .read_outputs(SealedOnly(None))?
            .0
            .ok_or(UnsupportedShape)
    }
}

struct SealedOnly(Option<&'static str>);

impl OutputVisitor<Sealed> for SealedOnly {
    type Error = UnsupportedShape;

    fn sealed(self, sealed: Sealed) -> Result<Self, UnsupportedShape> {
        Ok(Self(Some(sealed.0)))
    }

    fn path(self, _: Vec<String>) -> Result<Self, UnsupportedShape> {
        Ok(self)
    }

    fn label<L: Label>(self, _: &L) -> Result<Self, UnsupportedShape> {
        Ok(self)
    }

    fn term<T: Term>(self, _: T) -> Result<Self, UnsupportedShape> {
        Ok(self)
    }
}

/// Implements no method, so it refuses every shape.
struct Nothing;

impl Visitor<Sealed> for Nothing {
    type Value = ();
    type Error = UnsupportedShape;
}

fn segments(path: &[&str]) -> Vec<String> {
    path.iter().map(|segment| (*segment).to_owned()).collect()
}

fn calls(expected: &[&str]) -> Vec<String> {
    segments(expected)
}

/// A value with no path, no term, and no label.
fn bare(sealed: &'static str) -> Encrypted<Sealed> {
    Encrypted::from_parts(Sealed(sealed), Vec::new(), HNil, HNil)
}

type Email = Encrypted<Sealed, HList![EqualityTerm, MatchTerm], HList![UniqueId, Region]>;

fn email() -> Email {
    Encrypted::from_parts(
        Sealed("ada"),
        segments(&["email", "address"]),
        list![EqualityTerm(vec![1]), MatchTerm(vec![2, 3])],
        list![UniqueId(7), Region("eu")],
    )
}

mod given_one_value {
    use super::*;

    #[test]
    fn the_visitor_is_given_the_leaf_then_the_path_then_each_label_then_each_term() {
        assert_eq!(
            email().read(Log::default()),
            Ok(calls(&[
                "sealed ada",
                "path email.address",
                "label unique_id=7",
                "label region=\"eu\"",
                "term eq=[1]",
                "term match=[2, 3]",
            ])),
            "the parts should come in the order of the reader, each list in its own order",
        );
    }

    #[test]
    fn a_value_with_no_path_segment_has_no_path_call() {
        assert_eq!(
            bare("ada").read(Log::default()),
            Ok(calls(&["sealed ada"])),
            "a value with no segment should be given only its leaf",
        );
    }

    #[test]
    fn a_refused_term_stops_the_reading() {
        assert_eq!(
            email().read(Log { refuse: Some("eq") }),
            Err(Refused::Term("eq")),
            "the visitor's own error should come back",
        );
    }

    #[test]
    fn the_last_term_can_be_refused() {
        assert_eq!(
            email().read(Log {
                refuse: Some("match")
            }),
            Err(Refused::Term("match")),
            "the error of the last term should come back",
        );
    }

    #[test]
    fn into_parts_gives_back_what_from_parts_was_given() {
        let (sealed, path, terms, labels) = email().into_parts();
        assert_eq!(sealed, Sealed("ada"), "the leaf should come back");
        assert_eq!(
            path,
            segments(&["email", "address"]),
            "the path should come back"
        );
        assert_eq!(
            terms,
            list![EqualityTerm(vec![1]), MatchTerm(vec![2, 3])],
            "the terms should come back"
        );
        assert_eq!(
            labels,
            list![UniqueId(7), Region("eu")],
            "the labels should come back"
        );
    }
}

mod given_a_label_or_a_term_by_its_type {
    use super::*;

    #[test]
    fn each_label_is_found_by_its_type() {
        let stored = email();
        let unique: &UniqueId = stored.label();
        let region: &Region = stored.label();
        assert_eq!(unique, &UniqueId(7), "the first label should be found");
        assert_eq!(region, &Region("eu"), "the second label should be found");
    }

    #[test]
    fn each_term_is_found_by_its_type() {
        let stored = email();
        let equality: &EqualityTerm = stored.term();
        let matching: &MatchTerm = stored.term();
        assert_eq!(
            equality,
            &EqualityTerm(vec![1]),
            "the first term should be found"
        );
        assert_eq!(
            matching,
            &MatchTerm(vec![2, 3]),
            "the second term should be found"
        );
    }

    #[test]
    fn an_item_deep_in_a_list_is_found() {
        let items = list![1u8, "two", 3u32, TenantId(4)];
        let tenant: &TenantId = items.get();
        let number: &u32 = items.get();
        assert_eq!(tenant, &TenantId(4), "the last item should be found");
        assert_eq!(number, &3, "an item in the middle should be found");
    }

    #[test]
    fn the_path_is_the_segments_of_the_value() {
        assert_eq!(
            email().path(),
            segments(&["email", "address"]),
            "the path should be the value's own segments, in order",
        );
    }
}

mod given_two_levels_of_under {
    use super::*;

    type Inner = Under<HList![TenantId], Email>;

    fn nested() -> Under<HList![Region], Inner> {
        Under::new(
            segments(&["app"]),
            list![Region("ap")],
            Under::new(segments(&["users", "row"]), list![TenantId(42)], email()),
        )
    }

    #[test]
    fn the_path_is_outermost_first_then_the_value_s_own() {
        assert_eq!(
            nested().read(Log::default()),
            Ok(calls(&[
                "sealed ada",
                "path app.users.row.email.address",
                "label region=\"ap\"",
                "label tenant_id=42",
                "label unique_id=7",
                "label region=\"eu\"",
                "term eq=[1]",
                "term match=[2, 3]",
            ])),
            "the parts of the outer under should come first, then the inner, then the value's",
        );
    }

    #[test]
    fn an_under_with_no_path_gives_its_labels() {
        let stored = Under::new(Vec::new(), list![TenantId(42)], bare("ada"));
        assert_eq!(
            stored.read(Log::default()),
            Ok(calls(&["sealed ada", "label tenant_id=42"])),
            "an under with labels and no segment should give its labels and no path",
        );
    }

    #[test]
    fn an_under_with_no_label_gives_its_path() {
        let stored = Under::new(segments(&["users"]), HNil, bare("ada"));
        assert_eq!(
            stored.read(Log::default()),
            Ok(calls(&["sealed ada", "path users"])),
            "an under with a segment and no label should give its path",
        );
    }

    #[test]
    fn the_under_keeps_its_own_parts() {
        let (path, labels, inner) = nested().into_parts();
        assert_eq!(
            path,
            segments(&["app"]),
            "the outer path should be stored once"
        );
        assert_eq!(
            labels,
            list![Region("ap")],
            "the outer label should be stored once"
        );
        assert_eq!(
            inner.path(),
            segments(&["users", "row"]),
            "the inner path should stay inside"
        );
        assert_eq!(
            inner.labels(),
            &list![TenantId(42)],
            "the inner label should stay inside"
        );
    }

    #[test]
    fn a_value_taken_out_has_only_its_own_parts() {
        let (_, _, inner) = nested().into_parts();
        let (_, _, value) = inner.into_parts();
        assert_eq!(
            value.read(Log::default()),
            email().read(Log::default()),
            "a value taken out of its unders should read as the value alone",
        );
    }
}

mod given_a_record_inside_a_sequence_inside_an_under {
    use super::*;

    type Tags = Vec<Encrypted<Sealed>>;
    type Row = Map<HList![Entry<Email>, Entry<Tags>]>;

    fn row(tags: Tags) -> Row {
        Map::new(list![
            Entry::new("email", email()),
            Entry::new("tags", tags)
        ])
    }

    fn rows() -> Under<HList![TenantId], Vec<Row>> {
        Under::new(
            segments(&["users"]),
            list![TenantId(42)],
            vec![row(vec![bare("a"), bare("b")]), row(Vec::new())],
        )
    }

    #[test]
    fn each_value_is_given_what_is_outside_the_sequence() {
        assert_eq!(
            rows().read(Log::default()),
            Ok(calls(&[
                "sequence",
                "map",
                "entry email",
                "sealed ada",
                "path users.email.address",
                "label tenant_id=42",
                "label unique_id=7",
                "label region=\"eu\"",
                "term eq=[1]",
                "term match=[2, 3]",
                "entry tags",
                "sequence",
                "sealed a",
                "path users",
                "label tenant_id=42",
                "sealed b",
                "path users",
                "label tenant_id=42",
                "end sequence",
                "end map",
                "map",
                "entry email",
                "sealed ada",
                "path users.email.address",
                "label tenant_id=42",
                "label unique_id=7",
                "label region=\"eu\"",
                "term eq=[1]",
                "term match=[2, 3]",
                "entry tags",
                "sequence",
                "end sequence",
                "end map",
                "end sequence",
            ])),
            "every value should be given the tenant and the path of the under, in the order of the shapes",
        );
    }

    #[test]
    fn a_record_keeps_its_entries_in_order() {
        let map = row(Vec::new());
        assert_eq!(
            map.entries().0.key(),
            "email",
            "the entries should be readable in place"
        );
        let HCons(email_entry, HCons(tags_entry, HNil)) = map.into_entries();
        assert_eq!(
            email_entry.key(),
            "email",
            "the first field should be first"
        );
        assert_eq!(
            tags_entry.key(),
            "tags",
            "the second field should be second"
        );
        assert_eq!(
            email_entry.value(),
            &email(),
            "the entry should have its value"
        );
        assert_eq!(
            tags_entry.into_parts(),
            ("tags", Vec::new()),
            "the entry should give back its key and value"
        );
    }

    #[test]
    fn a_record_alone_is_read_with_nothing_outside_it() {
        assert_eq!(
            Map::new(list![Entry::new("tags", vec![bare("a")])]).read(Log::default()),
            Ok(calls(&[
                "map",
                "entry tags",
                "sequence",
                "sealed a",
                "end sequence",
                "end map"
            ])),
            "a record with nothing outside should give no path and no label",
        );
    }

    #[test]
    fn a_refusal_inside_a_record_comes_back() {
        assert_eq!(
            rows().read(Log {
                refuse: Some("match")
            }),
            Err(Refused::Term("match")),
            "an error of a value deep inside should come back from the read",
        );
    }
}

mod given_a_visitor_of_one_value {
    use super::*;

    #[test]
    fn it_reads_one_value() {
        assert_eq!(
            bare("ada").read(OnlyEncrypted),
            Ok("ada"),
            "one value should be read"
        );
    }

    #[test]
    fn it_reads_one_value_under_labels() {
        let stored = Under::new(segments(&["users"]), list![TenantId(42)], bare("ada"));
        assert_eq!(
            stored.read(OnlyEncrypted),
            Ok("ada"),
            "an under should need no method of its own"
        );
    }

    #[test]
    fn it_refuses_a_sequence() {
        assert_eq!(
            vec![bare("ada")].read(OnlyEncrypted),
            Err(UnsupportedShape),
            "a sequence should be refused by default",
        );
    }

    #[test]
    fn it_refuses_a_map() {
        assert_eq!(
            Map::new(list![Entry::new("email", bare("ada"))]).read(OnlyEncrypted),
            Err(UnsupportedShape),
            "a map should be refused by default",
        );
    }

    #[test]
    fn it_refuses_a_sequence_under_labels() {
        let stored = Under::new(Vec::new(), list![TenantId(42)], vec![bare("ada")]);
        assert_eq!(
            stored.read(OnlyEncrypted),
            Err(UnsupportedShape),
            "a sequence inside an under should be refused by default",
        );
    }

    #[test]
    fn it_refuses_passthrough() {
        assert_eq!(
            OnlyEncrypted.passthrough(PassthroughFrame(vec![0])),
            Err(UnsupportedShape),
            "passthrough should be refused by default",
        );
    }

    #[test]
    fn a_visitor_with_no_method_refuses_one_value() {
        assert_eq!(
            bare("ada").read(Nothing),
            Err(UnsupportedShape),
            "one value should be refused by default",
        );
    }

    #[test]
    fn a_refusal_converts_to_the_visitor_s_error() {
        assert_eq!(
            vec![bare("ada")].read(Nothing),
            Err(UnsupportedShape),
            "a sequence should be refused by default",
        );
        assert_eq!(
            Refused::from(UnsupportedShape),
            Refused::Shape,
            "the refusal should convert to the error of the visitor",
        );
    }

    #[test]
    fn an_overridden_passthrough_is_given_the_frame() {
        assert_eq!(
            Log::default().passthrough(PassthroughFrame(vec![9])),
            Ok(calls(&["passthrough [9]"])),
            "a visitor that takes passthrough should be given the frame",
        );
    }

    #[test]
    fn the_refusal_says_what_was_refused() {
        assert_eq!(
            UnsupportedShape.to_string(),
            "destination does not support this encrypted output shape",
            "the message should say that the shape is not supported",
        );
    }
}

mod given_lists_filled_when_the_code_runs {
    use super::*;

    type Dynamic = Encrypted<Sealed, Vec<DynamicTerm>, Vec<DynamicLabel>>;

    fn dynamic_email() -> Dynamic {
        Encrypted::from_parts(
            Sealed("ada"),
            segments(&["email", "address"]),
            vec![
                DynamicTerm::Equality(EqualityTerm(vec![1])),
                DynamicTerm::Match(MatchTerm(vec![2, 3])),
            ],
            vec![
                DynamicLabel::UniqueId(UniqueId(7)),
                DynamicLabel::Region(Region("eu")),
            ],
        )
    }

    #[test]
    fn a_vec_gives_the_same_calls_as_a_list_of_types() {
        let from_vec = dynamic_email().read(Log::default());
        assert_eq!(
            from_vec,
            email().read(Log::default()),
            "a Vec of kinds should give the visitor the same calls as a list of types",
        );
        assert_eq!(
            from_vec.map(|calls| calls.len()),
            Ok(6),
            "every part should be given",
        );
    }

    #[test]
    fn a_vec_of_labels_on_an_under_gives_the_same_calls() {
        let from_vec = Under::new(
            segments(&["users"]),
            vec![DynamicLabel::TenantId(TenantId(42))],
            vec![dynamic_email()],
        );
        let from_types = Under::new(segments(&["users"]), list![TenantId(42)], vec![email()]);
        assert_eq!(
            from_vec.read(Log::default()),
            from_types.read(Log::default()),
            "an under with a Vec of labels should read as one with a list of types",
        );
    }

    #[test]
    fn a_refused_term_in_a_vec_comes_back() {
        assert_eq!(
            dynamic_email().read(Log { refuse: Some("eq") }),
            Err(Refused::Term("eq")),
            "the visitor's error should come back from a Vec of terms",
        );
    }
}

mod given_two_lists {
    use super::*;

    #[test]
    fn concat_gives_the_items_of_the_first_then_the_second() {
        let joined: HList![TenantId, Region, UniqueId] =
            list![TenantId(1)].concat(list![Region("eu"), UniqueId(2)]);
        assert_eq!(
            joined,
            list![TenantId(1), Region("eu"), UniqueId(2)],
            "the first list's items should come first",
        );
    }

    #[test]
    fn concat_with_an_empty_list_is_the_other_list() {
        assert_eq!(
            HNil.concat(list![TenantId(1)]),
            list![TenantId(1)],
            "an empty first list should give the second list",
        );
        assert_eq!(
            list![TenantId(1)].concat(HNil),
            list![TenantId(1)],
            "an empty second list should give the first list",
        );
    }

    #[test]
    fn concatenated_labels_are_read_in_order() {
        let labels = list![TenantId(1)].concat(list![UniqueId(2)]);
        let stored: Encrypted<Sealed, HNil, HList![TenantId, UniqueId]> =
            Encrypted::from_parts(Sealed("ada"), Vec::new(), HNil, labels);
        assert_eq!(
            stored.read(Log::default()),
            Ok(calls(&[
                "sealed ada",
                "label tenant_id=1",
                "label unique_id=2"
            ])),
            "the labels should be read in the order of the joined list",
        );
    }
}

/// Names each term by its real type: an equality term, a `Tagged<Eql>`,
/// or another kind by its key.
struct Kinds;

impl Visitor<Sealed> for Kinds {
    type Value = Vec<String>;
    type Error = Refused;

    fn encrypted<R: OutputsReader<Sealed>>(self, outputs: R) -> Result<Vec<String>, Refused> {
        Ok(outputs.read_outputs(KindParts(Vec::new()))?.0)
    }
}

struct KindParts(Vec<String>);

impl OutputVisitor<Sealed> for KindParts {
    type Error = Refused;

    fn sealed(self, _: Sealed) -> Result<Self, Refused> {
        Ok(self)
    }

    fn path(self, _: Vec<String>) -> Result<Self, Refused> {
        Ok(self)
    }

    fn label<L: Label>(self, _: &L) -> Result<Self, Refused> {
        Ok(self)
    }

    fn term<T: Term>(mut self, term: T) -> Result<Self, Refused> {
        let call = match term.downcast::<EqualityTerm>() {
            Ok(equality) => format!("equality {:?}", equality.0),
            Err(term) => match term.downcast::<Tagged<Eql>>() {
                Ok(tagged) => format!("tagged eql {:?}", tagged.tag_bytes()),
                Err(_) => format!("other {}", T::KEY),
            },
        };
        self.0.push(call);
        Ok(self)
    }
}

mod given_a_term_read_by_its_real_type {
    use super::*;

    fn expected() -> Vec<String> {
        calls(&["equality [1]", "tagged eql [5]", "other match"])
    }

    #[test]
    fn a_list_of_types_gives_the_real_type() {
        let terms: HList![EqualityTerm, Tagged<Eql>, MatchTerm] = list![
            EqualityTerm(vec![1]),
            Tagged::new(vec![5]),
            MatchTerm(vec![2])
        ];
        let stored = Encrypted::from_parts(Sealed("ada"), Vec::new(), terms, HNil);
        assert_eq!(
            stored.read(Kinds),
            Ok(expected()),
            "each term should downcast to its own kind and no other",
        );
    }

    #[test]
    fn a_vec_of_an_enum_gives_the_same_real_type() {
        let stored: Encrypted<Sealed, Vec<DynamicTerm>> = Encrypted::from_parts(
            Sealed("ada"),
            Vec::new(),
            vec![
                DynamicTerm::Equality(EqualityTerm(vec![1])),
                DynamicTerm::Tagged(Tagged::new(vec![5])),
                DynamicTerm::Match(MatchTerm(vec![2])),
            ],
            HNil,
        );
        assert_eq!(
            stored.read(Kinds),
            Ok(expected()),
            "a term from a Vec should downcast as the same term from a list of types does",
        );
    }

    #[test]
    fn a_kind_with_another_parameter_is_another_kind() {
        let stored: Encrypted<Sealed, HList![Tagged<Other>]> =
            Encrypted::from_parts(Sealed("ada"), Vec::new(), list![Tagged::new(vec![5])], HNil);
        assert_eq!(
            stored.read(Kinds),
            Ok(calls(&["other tagged"])),
            "Tagged<Other> should not downcast to Tagged<Eql>",
        );
    }

    #[test]
    fn a_term_of_the_kind_asked_for_comes_back_as_that_kind() {
        assert_eq!(
            EqualityTerm(vec![1, 2]).downcast::<EqualityTerm>(),
            Ok(EqualityTerm(vec![1, 2])),
            "a term should downcast to its own kind",
        );
    }

    #[test]
    fn a_term_of_another_kind_comes_back_unchanged() {
        assert_eq!(
            EqualityTerm(vec![1, 2]).downcast::<MatchTerm>(),
            Err(EqualityTerm(vec![1, 2])),
            "a term of another kind should come back as it was",
        );
    }
}
