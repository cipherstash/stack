//! Tests of the typed output: what a visitor is given, and in which order.

use super::{
    list, AnyLabel, Concat, Encrypted, EncryptedQuery, Entry, EntryVisitor, Get, HCons, HList,
    HNil, IntoLeaf, IntoOutput, Label, Map, MapReader, MaybeTerm, NoCiphertext, OutputVisitor,
    OutputsReader, Passthrough, Path, PathError, PathSegment, Push, Reader, SegmentError,
    SequenceReader, Term, Transcode, Tree, UnderContext, UnsupportedShape, Visitor,
};
use crate::frame::PassthroughFrame;
use crate::plaintext::Sink as _;
use crate::{Decrypt as _, Encrypt, OwnedFrame};
use std::marker::PhantomData;

/// The leaf of these tests: the sealed bytes of one value, as text.
#[derive(Debug, Clone, PartialEq)]
struct Sealed(&'static str);

/// Most tests store the leaf itself as the ciphertext.
impl IntoLeaf for Sealed {
    type Leaf = Sealed;

    fn into_leaf(self) -> Sealed {
        self
    }
}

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

impl Term for EqualityTerm {}

#[derive(Debug, Clone, PartialEq)]
struct MatchTerm(Vec<u8>);

impl Term for MatchTerm {}

/// A label whose kind is known only when the code runs.
#[derive(Debug, Clone, PartialEq)]
enum DynamicLabel {
    TenantId(TenantId),
    Region(Region),
    UniqueId(UniqueId),
}

impl AnyLabel for DynamicLabel {
    fn read_label<LEAF, VISITOR: OutputVisitor<LEAF>>(
        &self,
        visitor: VISITOR,
    ) -> Result<VISITOR, VISITOR::Error> {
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

impl MaybeTerm for DynamicTerm {
    fn read_term<LEAF, VISITOR: OutputVisitor<LEAF>>(
        self,
        visitor: VISITOR,
    ) -> Result<VISITOR, VISITOR::Error> {
        match self {
            Self::Equality(term) => visitor.term(term),
            Self::Match(term) => visitor.term(term),
            Self::Tagged(term) => visitor.term(term),
        }
    }
}

/// A kind of term with a type parameter. Each parameter is its own kind.
#[derive(Debug, Clone, PartialEq)]
struct Tagged<PARAMETER>(Vec<u8>, PhantomData<PARAMETER>);

impl<PARAMETER> Tagged<PARAMETER> {
    fn new(bytes: Vec<u8>) -> Self {
        Self(bytes, PhantomData)
    }

    /// A method of the real type. Only a downcast reaches it.
    fn tag_bytes(&self) -> &[u8] {
        &self.0
    }
}

impl<PARAMETER: 'static> Term for Tagged<PARAMETER> {}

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

    fn encrypted<READER: OutputsReader<Sealed>>(
        self,
        outputs: READER,
    ) -> Result<Vec<String>, Refused> {
        let parts = Parts {
            calls: Vec::new(),
            refuse: self.refuse,
        };
        Ok(outputs.read_outputs(parts)?.calls)
    }

    fn sequence<READER: SequenceReader<Sealed>>(
        self,
        mut items: READER,
    ) -> Result<Vec<String>, Refused> {
        let mut calls = vec!["sequence".to_owned()];
        while let Some(item) = items.next() {
            calls.extend(item.read(self)?);
        }
        calls.push("end sequence".to_owned());
        Ok(calls)
    }

    fn map<READER: MapReader<Sealed>>(self, entries: READER) -> Result<Vec<String>, Refused> {
        let entries = entries.read_entries(Entries {
            calls: vec!["map".to_owned()],
            log: self,
        })?;
        let mut calls = entries.calls;
        calls.push("end map".to_owned());
        Ok(calls)
    }

    /// Writes down the type of the value. A typed output gives the value as
    /// its own type, and a tree gives its frame.
    fn passthrough<VALUE>(self, _: VALUE) -> Result<Vec<String>, Refused>
    where
        VALUE: Encrypt,
    {
        Ok(vec![format!("passthrough {}", short_type_name::<VALUE>())])
    }
}

/// The name of `VALUE` without its module path, such as `u64` or
/// `PassthroughFrame`.
fn short_type_name<VALUE>() -> &'static str {
    let name = core::any::type_name::<VALUE>();
    name.rsplit("::").next().unwrap_or(name)
}

/// Reads a value in the clear as a `u64`, and refuses every other shape.
struct ReadsU64;

impl Visitor<Sealed> for ReadsU64 {
    type Value = u64;
    type Error = UnsupportedShape;

    fn passthrough<VALUE>(self, value: VALUE) -> Result<u64, UnsupportedShape>
    where
        VALUE: Encrypt,
    {
        value
            .visit(u64::sink().checked())
            .map_err(|_| UnsupportedShape)
    }
}

struct Parts {
    calls: Vec<String>,
    refuse: Option<&'static str>,
}

impl OutputVisitor<Sealed> for Parts {
    type Error = Refused;

    fn ciphertext(mut self, ciphertext: Sealed) -> Result<Self, Refused> {
        self.calls.push(format!("ciphertext {}", ciphertext.0));
        Ok(self)
    }

    fn path(mut self, path: Path) -> Result<Self, Refused> {
        let segments: Vec<&str> = path.segments().iter().map(PathSegment::as_str).collect();
        self.calls.push(format!("path {}", segments.join(".")));
        Ok(self)
    }

    fn label<LABEL: Label>(mut self, label: &LABEL) -> Result<Self, Refused> {
        let value = serde_json::to_string(label.value()).expect("a label value writes as JSON");
        self.calls.push(format!("label {}={value}", LABEL::KEY));
        Ok(self)
    }

    fn term<TERM: Term>(mut self, term: TERM) -> Result<Self, Refused> {
        let (name, bytes) = named(term);
        if self.refuse == Some(name) {
            return Err(Refused::Term(name));
        }
        self.calls.push(format!("term {name}={bytes:?}"));
        Ok(self)
    }
}

/// The short name and the bytes of a term of a kind of these tests. A term
/// has no name and no bytes of its own, so each kind is found with a
/// downcast.
fn named<TERM: Term>(term: TERM) -> (&'static str, Vec<u8>) {
    match term.downcast::<EqualityTerm>() {
        Ok(equality) => ("eq", equality.0),
        Err(term) => match term.downcast::<MatchTerm>() {
            Ok(matching) => ("match", matching.0),
            Err(term) => match term.downcast::<Tagged<Eql>>() {
                Ok(tagged) => ("tagged", tagged.0),
                Err(_) => panic!("a term of a kind that these tests do not have"),
            },
        },
    }
}

struct Entries {
    calls: Vec<String>,
    log: Log,
}

impl EntryVisitor<Sealed> for Entries {
    type Error = Refused;

    fn entry<READER: Reader<Sealed>>(mut self, key: &str, node: READER) -> Result<Self, Refused> {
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

    fn encrypted<READER: OutputsReader<Sealed>>(
        self,
        outputs: READER,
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

    fn ciphertext(self, ciphertext: Sealed) -> Result<Self, UnsupportedShape> {
        Ok(Self(Some(ciphertext.0)))
    }

    fn path(self, _: Path) -> Result<Self, UnsupportedShape> {
        Ok(self)
    }

    fn label<LABEL: Label>(self, _: &LABEL) -> Result<Self, UnsupportedShape> {
        Ok(self)
    }

    fn term<TERM: Term>(self, _: TERM) -> Result<Self, UnsupportedShape> {
        Ok(self)
    }
}

/// Implements no method, so it refuses every shape.
struct Nothing;

impl Visitor<Sealed> for Nothing {
    type Value = ();
    type Error = UnsupportedShape;
}

fn segments(path: &[&'static str]) -> Path {
    Path::from_texts(path.iter().copied()).expect("each test segment follows the rule")
}

fn calls(expected: &[&str]) -> Vec<String> {
    expected.iter().map(|call| (*call).to_owned()).collect()
}

/// A value with no path, no term, and no label.
fn bare(ciphertext: &'static str) -> Encrypted<Sealed> {
    Encrypted::from_parts(Sealed(ciphertext), Path::empty(), HNil, HNil)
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
    fn the_visitor_is_given_the_ciphertext_then_the_path_then_each_label_then_each_term() {
        assert_eq!(
            email().read(Log::default()),
            Ok(calls(&[
                "ciphertext ada",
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
            Ok(calls(&["ciphertext ada"])),
            "a value with no segment should be given only its ciphertext",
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
        let (ciphertext, path, terms, labels) = email().into_parts();
        assert_eq!(ciphertext, Sealed("ada"), "the ciphertext should come back");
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
            &segments(&["email", "address"]),
            "the path should be the value's own segments, in order",
        );
    }
}

mod given_a_value_with_no_ciphertext {
    use super::*;

    /// A document stored as the one term of its value, with a label of its
    /// own. The value has no ciphertext.
    type Profile = Encrypted<NoCiphertext, HList![EqualityTerm], HList![UniqueId]>;

    fn profile() -> Profile {
        Encrypted::from_parts(
            NoCiphertext,
            segments(&["profile"]),
            list![EqualityTerm(vec![9])],
            list![UniqueId(7)],
        )
    }

    /// A row of the `users` table for one tenant: a sealed email, and a
    /// profile with no ciphertext.
    type Row = UnderContext<HList![TenantId], Map<HList![Entry<Email>, Entry<Profile>]>>;

    /// The row of Ada, for the tenant 42.
    fn row() -> Row {
        UnderContext::new(
            segments(&["users"]),
            list![TenantId(42)],
            Map::new(list![
                Entry::new("email", email()),
                Entry::new("profile", profile())
            ]),
        )
    }

    #[test]
    fn the_visitor_is_given_the_path_each_label_and_each_term_and_no_ciphertext() {
        assert_eq!(
            profile().read(Log::default()),
            Ok(calls(&["path profile", "label unique_id=7", "term eq=[9]"])),
            "a value with no ciphertext should give its other parts, and no ciphertext",
        );
    }

    #[test]
    fn a_value_with_no_path_segment_gives_only_its_labels_and_terms() {
        let stored: Encrypted<NoCiphertext, HList![EqualityTerm]> = Encrypted::from_parts(
            NoCiphertext,
            Path::empty(),
            list![EqualityTerm(vec![9])],
            HNil,
        );
        assert_eq!(
            stored.read(Log::default()),
            Ok(calls(&["term eq=[9]"])),
            "a value with no segment and no ciphertext should give only its term",
        );
    }

    #[test]
    fn one_visitor_reads_a_record_with_a_sealed_value_and_a_value_with_no_ciphertext() {
        assert_eq!(
            row().read(Log::default()),
            Ok(calls(&[
                "map",
                "entry email",
                "ciphertext ada",
                "path users.email.address",
                "label tenant_id=42",
                "label unique_id=7",
                "label region=\"eu\"",
                "term eq=[1]",
                "term match=[2, 3]",
                "entry profile",
                "path users.profile",
                "label tenant_id=42",
                "label unique_id=7",
                "term eq=[9]",
                "end map",
            ])),
            "each field should have the full path and the labels of the record, and only the sealed field a ciphertext",
        );
    }

    #[test]
    fn each_element_of_a_sequence_has_the_context_of_the_sequence() {
        let stored = UnderContext::new(segments(&["users"]), list![TenantId(42)], vec![profile()]);
        assert_eq!(
            stored.read(Log::default()),
            Ok(calls(&[
                "sequence",
                "path users.profile",
                "label tenant_id=42",
                "label unique_id=7",
                "term eq=[9]",
                "end sequence",
            ])),
            "an element with no ciphertext should be given the context of the sequence",
        );
    }

    #[test]
    fn a_visitor_of_a_query_reads_it_too() {
        struct Terms(Vec<String>);

        impl Visitor<NoCiphertext> for Terms {
            type Value = Vec<String>;
            type Error = Refused;

            fn encrypted<READER: OutputsReader<NoCiphertext>>(
                self,
                outputs: READER,
            ) -> Result<Vec<String>, Refused> {
                Ok(outputs.read_outputs(self)?.0)
            }
        }

        impl OutputVisitor<NoCiphertext> for Terms {
            type Error = Refused;

            fn ciphertext(mut self, _: NoCiphertext) -> Result<Self, Refused> {
                self.0.push("ciphertext".to_owned());
                Ok(self)
            }

            fn path(self, _: Path) -> Result<Self, Refused> {
                Ok(self)
            }

            fn label<LABEL: Label>(self, _: &LABEL) -> Result<Self, Refused> {
                Ok(self)
            }

            fn term<TERM: Term>(mut self, term: TERM) -> Result<Self, Refused> {
                let (name, bytes) = named(term);
                self.0.push(format!("term {name}={bytes:?}"));
                Ok(self)
            }
        }

        assert_eq!(
            profile().read(Terms(Vec::new())),
            Ok(calls(&["term eq=[9]"])),
            "a visitor of the leaf `NoCiphertext` should read the value, and not be given a ciphertext",
        );
    }
}

mod given_two_levels_of_context {
    use super::*;

    type Inner = UnderContext<HList![TenantId], Email>;

    fn nested() -> UnderContext<HList![Region], Inner> {
        UnderContext::new(
            segments(&["app"]),
            list![Region("ap")],
            UnderContext::new(segments(&["users", "row"]), list![TenantId(42)], email()),
        )
    }

    #[test]
    fn the_path_is_outermost_first_then_the_value_s_own() {
        assert_eq!(
            nested().read(Log::default()),
            Ok(calls(&[
                "ciphertext ada",
                "path app.users.row.email.address",
                "label region=\"ap\"",
                "label tenant_id=42",
                "label unique_id=7",
                "label region=\"eu\"",
                "term eq=[1]",
                "term match=[2, 3]",
            ])),
            "the parts of the outer context should come first, then the inner, then the value's",
        );
    }

    #[test]
    fn a_context_with_no_path_gives_its_labels() {
        let stored = UnderContext::new(Path::empty(), list![TenantId(42)], bare("ada"));
        assert_eq!(
            stored.read(Log::default()),
            Ok(calls(&["ciphertext ada", "label tenant_id=42"])),
            "a context with labels and no segment should give its labels and no path",
        );
    }

    #[test]
    fn a_context_with_no_label_gives_its_path() {
        let stored = UnderContext::new(segments(&["users"]), HNil, bare("ada"));
        assert_eq!(
            stored.read(Log::default()),
            Ok(calls(&["ciphertext ada", "path users"])),
            "a context with a segment and no label should give its path",
        );
    }

    #[test]
    fn a_context_stores_its_own_parts_once() {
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
            &segments(&["users", "row"]),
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
            "a value taken out of its contexts should read as the value alone",
        );
    }
}

mod given_a_record_inside_a_sequence_inside_a_context {
    use super::*;

    type Tags = Vec<Encrypted<Sealed>>;
    type Row = Map<HList![Entry<Email>, Entry<Tags>]>;

    fn row(tags: Tags) -> Row {
        Map::new(list![
            Entry::new("email", email()),
            Entry::new("tags", tags)
        ])
    }

    fn rows() -> UnderContext<HList![TenantId], Vec<Row>> {
        UnderContext::new(
            segments(&["users"]),
            list![TenantId(42)],
            vec![row(vec![bare("a"), bare("b")]), row(Vec::new())],
        )
    }

    #[test]
    fn each_value_is_given_the_context_that_encloses_the_sequence() {
        assert_eq!(
            rows().read(Log::default()),
            Ok(calls(&[
                "sequence",
                "map",
                "entry email",
                "ciphertext ada",
                "path users.email.address",
                "label tenant_id=42",
                "label unique_id=7",
                "label region=\"eu\"",
                "term eq=[1]",
                "term match=[2, 3]",
                "entry tags",
                "sequence",
                "ciphertext a",
                "path users",
                "label tenant_id=42",
                "ciphertext b",
                "path users",
                "label tenant_id=42",
                "end sequence",
                "end map",
                "map",
                "entry email",
                "ciphertext ada",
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
            "every value should be given the tenant and the path of the context, in the order of the shapes",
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
    fn a_record_alone_is_read_with_no_enclosing_context() {
        assert_eq!(
            Map::new(list![Entry::new("tags", vec![bare("a")])]).read(Log::default()),
            Ok(calls(&[
                "map",
                "entry tags",
                "sequence",
                "ciphertext a",
                "end sequence",
                "end map"
            ])),
            "a record with no enclosing context should give no path and no label",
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

mod given_a_record_with_a_passthrough_field {
    use super::*;

    type Record = Map<HList![Entry<Passthrough<u64>>, Entry<Email>]>;

    fn record() -> UnderContext<HList![TenantId], Record> {
        UnderContext::new(
            segments(&["users"]),
            list![TenantId(42)],
            Map::new(list![
                Entry::new("id", Passthrough::new(7u64)),
                Entry::new("email", email())
            ]),
        )
    }

    #[test]
    fn gives_the_passthrough_field_its_value_and_no_context() {
        assert_eq!(
            record().read(Log::default()),
            Ok(calls(&[
                "map",
                "entry id",
                "passthrough u64",
                "entry email",
                "ciphertext ada",
                "path users.email.address",
                "label tenant_id=42",
                "label unique_id=7",
                "label region=\"eu\"",
                "term eq=[1]",
                "term match=[2, 3]",
                "end map",
            ])),
            "the passthrough field should be given its `u64`, and the email its context",
        );
    }
}

mod given_a_passthrough_alone {
    use super::*;

    #[test]
    fn gives_the_value_as_its_own_type() {
        assert_eq!(
            Passthrough::new(7u64).read(Log::default()),
            Ok(calls(&["passthrough u64"])),
            "the visitor should be given the `u64`, and no frame",
        );
    }

    #[test]
    fn a_visitor_that_builds_a_u64_reads_the_value() {
        assert_eq!(
            Passthrough::new(7u64).read(ReadsU64),
            Ok(7),
            "the walk of the value should build the `u64`",
        );
    }

    #[test]
    fn a_visitor_without_the_passthrough_method_refuses_it() {
        assert_eq!(
            Passthrough::new(7u64).read(OnlyEncrypted),
            Err(UnsupportedShape),
            "a value in the clear should be refused by default",
        );
    }
}

mod given_ciphertexts_that_record_their_plaintext_type {
    use super::*;

    /// A ciphertext of text: its type records that the plaintext is text.
    struct TextCiphertext(Sealed);

    impl IntoLeaf for TextCiphertext {
        type Leaf = Sealed;

        fn into_leaf(self) -> Sealed {
            self.0
        }
    }

    /// A ciphertext of a number: its type records that the plaintext is a
    /// number.
    struct NumberCiphertext(Sealed);

    impl IntoLeaf for NumberCiphertext {
        type Leaf = Sealed;

        fn into_leaf(self) -> Sealed {
            self.0
        }
    }

    type User = Map<
        HList![
            Entry<Encrypted<TextCiphertext>>,
            Entry<Encrypted<NumberCiphertext>>
        ],
    >;

    fn user() -> User {
        Map::new(list![
            Entry::new(
                "email",
                Encrypted::from_parts(
                    TextCiphertext(Sealed("ada")),
                    Path::empty(),
                    list![],
                    list![]
                )
            ),
            Entry::new(
                "age",
                Encrypted::from_parts(
                    NumberCiphertext(Sealed("36")),
                    Path::empty(),
                    list![],
                    list![]
                )
            ),
        ])
    }

    /// Counts the encrypted values in any shape, for every leaf type.
    struct Count;

    impl<LEAF> Visitor<LEAF> for Count {
        type Value = usize;
        type Error = UnsupportedShape;

        fn encrypted<READER: OutputsReader<LEAF>>(
            self,
            _: READER,
        ) -> Result<usize, UnsupportedShape> {
            Ok(1)
        }

        fn sequence<READER: SequenceReader<LEAF>>(
            self,
            mut elements: READER,
        ) -> Result<usize, UnsupportedShape> {
            let mut count = 0;
            while let Some(element) = elements.next() {
                count += element.read(Count)?;
            }
            Ok(count)
        }

        fn map<READER: MapReader<LEAF>>(self, record: READER) -> Result<usize, UnsupportedShape> {
            Ok(record.read_entries(Sum(0))?.0)
        }
    }

    struct Sum(usize);

    impl<LEAF> EntryVisitor<LEAF> for Sum {
        type Error = UnsupportedShape;

        fn entry<READER: Reader<LEAF>>(
            self,
            _: &str,
            field: READER,
        ) -> Result<Self, UnsupportedShape> {
            Ok(Sum(self.0 + field.read(Count)?))
        }
    }

    #[test]
    fn a_visitor_of_every_leaf_reads_a_record_without_naming_the_leaf() {
        assert_eq!(
            user().read(Count),
            Ok(2),
            "each field of the record should be counted"
        );
    }

    #[test]
    fn a_visitor_of_every_leaf_reads_a_sequence_without_naming_the_leaf() {
        let tags = vec![
            Encrypted::from_parts(TextCiphertext(Sealed("a")), Path::empty(), list![], list![]),
            Encrypted::from_parts(TextCiphertext(Sealed("b")), Path::empty(), list![], list![]),
        ];
        assert_eq!(
            tags.read(Count),
            Ok(2),
            "each element of the sequence should be counted"
        );
    }

    #[test]
    fn one_visitor_reads_fields_of_two_ciphertext_types_with_one_leaf_type() {
        assert_eq!(
            user().read(Log::default()),
            Ok(calls(&[
                "map",
                "entry email",
                "ciphertext ada",
                "entry age",
                "ciphertext 36",
                "end map"
            ])),
            "the visitor should be given the leaf of each field, whatever its plaintext type",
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
    fn it_reads_one_value_in_a_context_with_labels() {
        let stored = UnderContext::new(segments(&["users"]), list![TenantId(42)], bare("ada"));
        assert_eq!(
            stored.read(OnlyEncrypted),
            Ok("ada"),
            "a context should need no method of its own"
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
    fn it_refuses_a_sequence_in_a_context_with_labels() {
        let stored = UnderContext::new(Path::empty(), list![TenantId(42)], vec![bare("ada")]);
        assert_eq!(
            stored.read(OnlyEncrypted),
            Err(UnsupportedShape),
            "a sequence inside a context should be refused by default",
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
    fn a_vec_of_labels_on_a_context_gives_the_same_calls() {
        let from_vec = UnderContext::new(
            segments(&["users"]),
            vec![DynamicLabel::TenantId(TenantId(42))],
            vec![dynamic_email()],
        );
        let from_types =
            UnderContext::new(segments(&["users"]), list![TenantId(42)], vec![email()]);
        assert_eq!(
            from_vec.read(Log::default()),
            from_types.read(Log::default()),
            "a context with a Vec of labels should read as one with a list of types",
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

    #[test]
    fn a_vec_of_one_kind_of_term_gives_each_term() {
        let stored: Encrypted<Sealed, Vec<EqualityTerm>> = Encrypted::from_parts(
            Sealed("ada"),
            Path::empty(),
            vec![EqualityTerm(vec![1]), EqualityTerm(vec![2])],
            HNil,
        );
        assert_eq!(
            stored.read(Log::default()),
            Ok(calls(&["ciphertext ada", "term eq=[1]", "term eq=[2]"])),
            "a Vec of one kind should give each term, in order",
        );
    }

    #[test]
    fn a_vec_of_terms_that_may_be_absent_gives_only_those_present() {
        let stored: Encrypted<Sealed, Vec<Option<EqualityTerm>>> = Encrypted::from_parts(
            Sealed("ada"),
            Path::empty(),
            vec![None, Some(EqualityTerm(vec![2]))],
            HNil,
        );
        assert_eq!(
            stored.read(Log::default()),
            Ok(calls(&["ciphertext ada", "term eq=[2]"])),
            "a Vec of Options should give the term of each Some, and nothing for None",
        );
    }

    #[test]
    fn a_vec_of_one_kind_of_label_gives_each_label() {
        let stored: Encrypted<Sealed, HNil, Vec<Region>> = Encrypted::from_parts(
            Sealed("ada"),
            Path::empty(),
            HNil,
            vec![Region("eu"), Region("us")],
        );
        assert_eq!(
            stored.read(Log::default()),
            Ok(calls(&[
                "ciphertext ada",
                "label region=\"eu\"",
                "label region=\"us\""
            ])),
            "a Vec of one kind should give each label, in order",
        );
    }
}

mod given_a_tree {
    use super::*;

    /// A tree with lists filled when the code runs.
    type Dynamic = Tree<Sealed, Vec<DynamicTerm>, Vec<DynamicLabel>>;

    /// The email of `email()`, as one value of a tree.
    fn dynamic_email() -> Dynamic {
        Tree::Value(Encrypted::from_parts(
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
        ))
    }

    /// `inner` under `depth` nested `Tree::UnderContext` variants, each with
    /// a segment and a tenant of its depth.
    fn nested(depth: u64, inner: Dynamic) -> Dynamic {
        (0..depth).rev().fold(inner, |inner, level| {
            Tree::UnderContext(UnderContext::new(
                Path::from_texts([format!("level{level}")]).expect("the segment follows the rule"),
                vec![DynamicLabel::TenantId(TenantId(level))],
                Box::new(inner),
            ))
        })
    }

    #[test]
    fn reads_as_the_typed_output_of_the_same_shape() {
        let typed = UnderContext::new(
            segments(&["app"]),
            list![Region("ap")],
            UnderContext::new(segments(&["users", "row"]), list![TenantId(42)], email()),
        );
        let tree: Dynamic = Tree::UnderContext(UnderContext::new(
            segments(&["app"]),
            vec![DynamicLabel::Region(Region("ap"))],
            Box::new(Tree::UnderContext(UnderContext::new(
                segments(&["users", "row"]),
                vec![DynamicLabel::TenantId(TenantId(42))],
                Box::new(dynamic_email()),
            ))),
        ));

        assert_eq!(
            tree.read(Log::default()),
            typed.read(Log::default()),
            "a visitor should be given the same calls from a tree as from a typed output",
        );
    }

    #[test]
    fn gives_every_label_and_the_full_path_outermost_first_at_any_depth() {
        let leaf = Tree::Value(Encrypted::from_parts(
            Sealed("ada"),
            segments(&["email"]),
            Vec::new(),
            Vec::new(),
        ));

        let read = nested(4, leaf).read(Log::default());

        assert_eq!(
            read,
            Ok(calls(&[
                "ciphertext ada",
                "path level0.level1.level2.level3.email",
                "label tenant_id=0",
                "label tenant_id=1",
                "label tenant_id=2",
                "label tenant_id=3",
            ])),
            "each `Tree::UnderContext` should give its segment and its label, outermost first",
        );
    }

    #[test]
    fn reads_a_record_inside_a_sequence_under_a_context() {
        let row = |sealed| {
            Tree::Map(vec![(
                "email".to_owned(),
                Tree::Value(Encrypted::from_parts(
                    Sealed(sealed),
                    segments(&["email"]),
                    Vec::new(),
                    Vec::new(),
                )),
            )])
        };
        let rows: Dynamic = nested(1, Tree::Sequence(vec![row("ada"), row("grace")]));

        assert_eq!(
            rows.read(Log::default()),
            Ok(calls(&[
                "sequence",
                "map",
                "entry email",
                "ciphertext ada",
                "path level0.email",
                "label tenant_id=0",
                "end map",
                "map",
                "entry email",
                "ciphertext grace",
                "path level0.email",
                "label tenant_id=0",
                "end map",
                "end sequence",
            ])),
            "each value in each row should be given what the `Tree::UnderContext` states",
        );
    }

    #[test]
    fn inside_a_typed_shape_is_read_under_what_is_outside_it() {
        let rows: UnderContext<HList![Region], Vec<Dynamic>> = UnderContext::new(
            segments(&["app"]),
            list![Region("ap")],
            vec![nested(1, dynamic_email())],
        );

        assert_eq!(
            rows.read(Log::default()),
            Ok(calls(&[
                "sequence",
                "ciphertext ada",
                "path app.level0.email.address",
                "label region=\"ap\"",
                "label tenant_id=0",
                "label unique_id=7",
                "label region=\"eu\"",
                "term eq=[1]",
                "term match=[2, 3]",
                "end sequence",
            ])),
            "the typed context should come first, then each `Tree::UnderContext`, then the value's own",
        );
    }

    #[test]
    fn gives_a_value_in_the_clear_its_frame() {
        let tree: Dynamic = Tree::Passthrough(PassthroughFrame(vec![1, 2]));

        assert_eq!(
            tree.read(Log::default()),
            Ok(calls(&["passthrough PassthroughFrame"])),
            "a value in the clear should be given its frame",
        );
    }

    #[test]
    fn a_visitor_that_builds_a_u64_reads_it_from_the_frame() {
        let frame = OwnedFrame::of(7u64).expect("a u64 should have a frame");
        let tree: Dynamic = Tree::Passthrough(PassthroughFrame(frame.frame().as_bytes().to_vec()));

        assert_eq!(
            tree.read(ReadsU64),
            Ok(7),
            "the walk of the frame should build the `u64`",
        );
    }

    #[test]
    fn a_visitor_that_stores_no_value_in_the_clear_refuses_it() {
        let tree: Dynamic = nested(2, Tree::Passthrough(PassthroughFrame(vec![1])));

        assert_eq!(
            tree.read(Nothing),
            Err(UnsupportedShape),
            "the default of `passthrough` should refuse the shape",
        );
    }

    #[test]
    fn a_refusal_inside_a_map_stops_the_reading() {
        let tree: Dynamic = Tree::Map(vec![
            ("email".to_owned(), dynamic_email()),
            (
                "id".to_owned(),
                Tree::Passthrough(PassthroughFrame(vec![1])),
            ),
        ]);

        assert_eq!(
            tree.read(Log {
                refuse: Some("match")
            }),
            Err(Refused::Term("match")),
            "the error of the visitor of a field should come back from the map",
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
            Encrypted::from_parts(Sealed("ada"), Path::empty(), HNil, labels);
        assert_eq!(
            stored.read(Log::default()),
            Ok(calls(&[
                "ciphertext ada",
                "label tenant_id=1",
                "label unique_id=2"
            ])),
            "the labels should be read in the order of the joined list",
        );
    }
}

/// Names each term by its real type: an equality term, a `Tagged<Eql>`,
/// or another kind by its Rust type name.
struct Kinds;

impl Visitor<Sealed> for Kinds {
    type Value = Vec<String>;
    type Error = Refused;

    fn encrypted<READER: OutputsReader<Sealed>>(
        self,
        outputs: READER,
    ) -> Result<Vec<String>, Refused> {
        Ok(outputs.read_outputs(KindParts(Vec::new()))?.0)
    }
}

struct KindParts(Vec<String>);

impl OutputVisitor<Sealed> for KindParts {
    type Error = Refused;

    fn ciphertext(self, _: Sealed) -> Result<Self, Refused> {
        Ok(self)
    }

    fn path(self, _: Path) -> Result<Self, Refused> {
        Ok(self)
    }

    fn label<LABEL: Label>(self, _: &LABEL) -> Result<Self, Refused> {
        Ok(self)
    }

    fn term<TERM: Term>(mut self, term: TERM) -> Result<Self, Refused> {
        let call = match term.downcast::<EqualityTerm>() {
            Ok(equality) => format!("equality {:?}", equality.0),
            Err(term) => match term.downcast::<Tagged<Eql>>() {
                Ok(tagged) => format!("tagged eql {:?}", tagged.tag_bytes()),
                Err(_) => format!("other {}", std::any::type_name::<TERM>()),
            },
        };
        self.0.push(call);
        Ok(self)
    }
}

mod given_a_list_and_an_item_to_push {
    use super::*;

    #[test]
    fn push_onto_an_empty_list_gives_a_list_of_the_item() {
        assert_eq!(
            HNil.push(TenantId(1)),
            list![TenantId(1)],
            "the item should be the only item",
        );
    }

    #[test]
    fn push_onto_a_list_of_one_item_puts_the_item_after_it() {
        assert_eq!(
            list![TenantId(1)].push(UniqueId(2)),
            list![TenantId(1), UniqueId(2)],
            "the item should come after the first item",
        );
    }

    #[test]
    fn push_onto_a_list_of_two_items_puts_the_item_last() {
        assert_eq!(
            list![TenantId(1), Region("eu")].push(UniqueId(2)),
            list![TenantId(1), Region("eu"), UniqueId(2)],
            "the item should come after the last item",
        );
    }

    #[test]
    fn pop_gives_the_list_and_the_item_that_was_pushed() {
        assert_eq!(
            HNil::pop(HNil.push(UniqueId(2))),
            (HNil, UniqueId(2)),
            "an empty list should pop to no items and the item",
        );
        assert_eq!(
            <HList![TenantId]>::pop(list![TenantId(1)].push(UniqueId(2))),
            (list![TenantId(1)], UniqueId(2)),
            "a list of one item should pop to that item and the item",
        );
        assert_eq!(
            <HList![TenantId, Region]>::pop(list![TenantId(1), Region("eu")].push(UniqueId(2))),
            (list![TenantId(1), Region("eu")], UniqueId(2)),
            "a list of two items should pop to those items and the item",
        );
    }
}

mod given_a_term_read_by_its_real_type {
    use super::*;

    fn expected() -> Vec<String> {
        vec![
            "equality [1]".to_owned(),
            "tagged eql [5]".to_owned(),
            format!("other {}", std::any::type_name::<MatchTerm>()),
        ]
    }

    #[test]
    fn a_list_of_types_gives_the_real_type() {
        let terms: HList![EqualityTerm, Tagged<Eql>, MatchTerm] = list![
            EqualityTerm(vec![1]),
            Tagged::new(vec![5]),
            MatchTerm(vec![2])
        ];
        let stored = Encrypted::from_parts(Sealed("ada"), Path::empty(), terms, HNil);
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
            Path::empty(),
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
        let stored: Encrypted<Sealed, HList![Tagged<Other>]> = Encrypted::from_parts(
            Sealed("ada"),
            Path::empty(),
            list![Tagged::new(vec![5])],
            HNil,
        );
        assert_eq!(
            stored.read(Kinds),
            Ok(vec![format!(
                "other {}",
                std::any::type_name::<Tagged<Other>>()
            )]),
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

mod given_a_term_that_may_be_absent {
    use super::*;

    type Optional = Encrypted<Sealed, HList![EqualityTerm, Option<MatchTerm>], HNil>;

    fn with_match(matching: Option<MatchTerm>) -> Optional {
        Encrypted::from_parts(
            Sealed("ada"),
            Path::empty(),
            list![EqualityTerm(vec![1]), matching],
            HNil,
        )
    }

    #[test]
    fn the_visitor_is_given_the_term_of_some() {
        assert_eq!(
            with_match(Some(MatchTerm(vec![2, 3]))).read(Log::default()),
            Ok(calls(&[
                "ciphertext ada",
                "term eq=[1]",
                "term match=[2, 3]"
            ])),
            "the term in Some should be given as its own kind",
        );
    }

    #[test]
    fn the_visitor_is_given_nothing_for_none() {
        assert_eq!(
            with_match(None).read(Log::default()),
            Ok(calls(&["ciphertext ada", "term eq=[1]"])),
            "None should give the visitor no term, and the other terms as before",
        );
    }

    #[test]
    fn a_refused_term_in_some_comes_back() {
        assert_eq!(
            with_match(Some(MatchTerm(vec![2]))).read(Log {
                refuse: Some("match")
            }),
            Err(Refused::Term("match")),
            "the visitor's error for the term in Some should come back",
        );
    }

    #[test]
    fn none_is_not_given_to_a_visitor_that_refuses_its_kind() {
        assert_eq!(
            with_match(None).read(Log {
                refuse: Some("match")
            }),
            Ok(calls(&["ciphertext ada", "term eq=[1]"])),
            "None should not reach the visitor, so the visitor should not refuse it",
        );
    }

    #[test]
    fn the_item_is_found_by_the_option_type() {
        let stored = with_match(Some(MatchTerm(vec![2, 3])));
        let matching: &Option<MatchTerm> = stored.term();
        assert_eq!(
            matching,
            &Some(MatchTerm(vec![2, 3])),
            "the Option should be found by its type",
        );
    }

    #[test]
    fn the_real_type_of_the_term_in_some_is_given() {
        let terms: HList![Option<Tagged<Eql>>, Option<Tagged<Eql>>] =
            list![Some(Tagged::new(vec![5])), None];
        let stored = Encrypted::from_parts(Sealed("ada"), Path::empty(), terms, HNil);
        assert_eq!(
            stored.read(Kinds),
            Ok(calls(&["tagged eql [5]"])),
            "the term in Some should downcast to its kind, and None should give nothing",
        );
    }
}

mod given_text_for_a_path_segment {
    use super::*;

    /// The same cases as the fixture of path segments that Stack Encrypt
    /// reads, so the rule here is the rule there.
    const SEGMENTS: [&str; 12] = [
        "users",
        "email",
        "first name",
        "a b c",
        "2fa_secret",
        "a/b",
        "users (old)",
        "b64:dXNlcnM",
        "-1",
        "café",
        "名前",
        "a\u{200b}b",
    ];

    const NOT_SEGMENTS: [(&str, SegmentError); 17] = [
        ("", SegmentError::Empty),
        (" ", SegmentError::LeadingOrTrailingWhitespace),
        (" name", SegmentError::LeadingOrTrailingWhitespace),
        ("name ", SegmentError::LeadingOrTrailingWhitespace),
        ("\tname", SegmentError::ControlCharacter),
        ("name\n", SegmentError::ControlCharacter),
        ("a\tb", SegmentError::ControlCharacter),
        ("a\nb", SegmentError::ControlCharacter),
        ("a\rb", SegmentError::ControlCharacter),
        ("a\0b", SegmentError::ControlCharacter),
        ("\0", SegmentError::ControlCharacter),
        ("a\u{7f}b", SegmentError::ControlCharacter),
        ("a\u{85}b", SegmentError::ControlCharacter),
        ("\u{a0}name", SegmentError::LeadingOrTrailingWhitespace),
        ("name\u{a0}", SegmentError::LeadingOrTrailingWhitespace),
        ("\u{3000}name", SegmentError::LeadingOrTrailingWhitespace),
        ("name\u{2028}", SegmentError::LeadingOrTrailingWhitespace),
    ];

    /// The rule runs when the program compiles.
    const USERS_BREAKS: Option<SegmentError> = SegmentError::for_text("users");
    const USERS: PathSegment = PathSegment::from_static("users");

    #[test]
    fn a_segment_follows_the_rule() {
        for text in SEGMENTS {
            assert_eq!(
                SegmentError::for_text(text),
                None,
                "{text:?} should be a segment"
            );
            assert_eq!(
                PathSegment::from_text(text)
                    .as_ref()
                    .map(PathSegment::as_str),
                Ok(text),
                "{text:?} should be a segment with its text unchanged"
            );
        }
    }

    #[test]
    fn text_that_breaks_the_rule_is_refused_with_the_rule() {
        for (text, why) in NOT_SEGMENTS {
            assert_eq!(
                SegmentError::for_text(text),
                Some(why),
                "{text:?} should break the rule {why:?}"
            );
            assert_eq!(
                PathSegment::from_text(String::from(text)),
                Err(why),
                "{text:?} should be refused with the rule {why:?}"
            );
        }
    }

    #[test]
    fn a_control_character_is_what_char_is_control_says() {
        for found in (0..=0x10FFFF).filter_map(char::from_u32) {
            let text = format!("a{found}b");
            assert_eq!(
                SegmentError::for_text(&text) == Some(SegmentError::ControlCharacter),
                found.is_control(),
                "U+{:04X} should be refused as a control character exactly when char::is_control says so",
                found as u32
            );
        }
    }

    #[test]
    fn whitespace_at_either_end_is_what_char_is_whitespace_says() {
        for found in (0..=0x10FFFF)
            .filter_map(char::from_u32)
            .filter(|found| !found.is_control())
        {
            for text in [format!("{found}b"), format!("a{found}")] {
                assert_eq!(
                    SegmentError::for_text(&text) == Some(SegmentError::LeadingOrTrailingWhitespace),
                    found.is_whitespace(),
                    "U+{:04X} at an end should be refused as whitespace exactly when char::is_whitespace says so",
                    found as u32
                );
            }
        }
    }

    #[test]
    fn a_segment_compares_as_its_text() {
        let users = PathSegment::from_static("users");
        assert_eq!(
            users.as_ref(),
            "users",
            "a segment should give its text as a str"
        );
        assert!(users == *"users", "a segment should equal its text");
        assert!(users != *"email", "a segment should not equal other text");
        assert!(
            users == "users",
            "a segment should equal a reference to its text"
        );
        assert!(
            users != "email",
            "a segment should not equal a reference to other text"
        );
    }

    #[test]
    fn a_control_character_is_reported_before_whitespace_at_the_ends() {
        assert_eq!(
            SegmentError::for_text(" a\tb "),
            Some(SegmentError::ControlCharacter),
            "the control character should be reported, as Stack Encrypt reports it"
        );
    }

    #[test]
    fn the_rule_and_a_segment_can_be_made_when_the_program_compiles() {
        assert_eq!(USERS_BREAKS, None, "the rule should run in a const item");
        assert_eq!(USERS, "users", "a const segment should have its text");
    }

    #[test]
    #[should_panic(expected = "a path segment begins or ends with whitespace")]
    fn a_static_segment_that_breaks_the_rule_panics_when_the_program_runs() {
        let text: &'static str = "email ";
        let _ = PathSegment::from_static(text);
    }
}

mod given_texts_for_a_path {
    use super::*;

    #[test]
    fn the_path_reads_back_from_its_text() {
        let path = segments(&["users", "first name", "email"]);
        let texts: Vec<String> = path
            .segments()
            .iter()
            .map(|segment| segment.as_str().to_owned())
            .collect();
        assert_eq!(
            Path::from_texts(texts),
            Ok(path),
            "the path should read back from its text unchanged"
        );
    }

    #[test]
    fn no_text_is_the_empty_path() {
        assert_eq!(
            Path::from_texts(Vec::<String>::new()),
            Ok(Path::empty()),
            "no text should be a path with no segment"
        );
        assert!(Path::empty().is_empty(), "the empty path should be empty");
    }

    #[test]
    fn the_first_text_that_breaks_the_rule_is_refused_with_its_index() {
        let refused = Path::from_texts(["users", "", "email\n"])
            .expect_err("an empty segment should be refused");
        assert_eq!(
            refused.index(),
            1,
            "the index of the first refused text should be given"
        );
        assert_eq!(
            refused.why(),
            SegmentError::Empty,
            "the rule that the text breaks should be given"
        );
        assert_eq!(
            refused.to_string(),
            "segment 1 of the path is refused: a path segment is empty",
            "the message should name the index and the rule, not the text"
        );
    }

    #[test]
    fn checked_segments_make_a_path_with_no_check() {
        const EMAIL: PathSegment = PathSegment::from_static("email");
        let path = Path::from_segments(vec![EMAIL]);
        assert_eq!(
            path.into_segments(),
            vec![EMAIL],
            "the segments should come back as they were given"
        );
    }

    #[test]
    fn a_refused_first_text_has_the_index_zero() {
        let refused: PathError =
            Path::from_texts([" users", "email"]).expect_err("a leading space should be refused");
        assert_eq!(
            (refused.index(), refused.why()),
            (0, SegmentError::LeadingOrTrailingWhitespace),
            "the first text should be refused at the index zero"
        );
    }
}

/// A stored type of one bare value: the text of its ciphertext. The text
/// `"refused"` is refused both ways, as a value that the type does not
/// store.
#[derive(Debug, PartialEq)]
struct StoredText(&'static str);

impl Transcode<Sealed, Encrypted<Sealed>> for StoredText {
    type Visitor = StoredTextVisitor;

    fn visitor() -> StoredTextVisitor {
        StoredTextVisitor
    }
}

impl IntoOutput<Encrypted<Sealed>> for StoredText {
    type Error = Refused;

    fn into_output(self) -> Result<Encrypted<Sealed>, Refused> {
        match self.0 {
            "refused" => Err(Refused::Shape),
            text => Ok(bare(text)),
        }
    }
}

struct StoredTextVisitor;

impl Visitor<Sealed> for StoredTextVisitor {
    type Value = StoredText;
    type Error = Refused;

    fn encrypted<READER: OutputsReader<Sealed>>(
        self,
        outputs: READER,
    ) -> Result<StoredText, Refused> {
        match outputs.read_outputs(SealedOnly(None))?.0 {
            Some("refused") => Err(Refused::Term("refused")),
            Some(text) => Ok(StoredText(text)),
            None => Err(Refused::Shape),
        }
    }
}

/// The text of the ciphertext of each output, in order.
fn texts(outputs: Vec<Encrypted<Sealed>>) -> Vec<&'static str> {
    outputs
        .into_iter()
        .map(|output| output.into_parts().0 .0)
        .collect()
}

mod given_a_vec_of_stored_types {
    use super::*;

    #[test]
    fn each_element_is_built_in_order_through_the_sequence() {
        let built = vec![bare("ada"), bare("grace")].transcode::<Vec<StoredText>>();
        assert_eq!(
            built,
            Ok(vec![StoredText("ada"), StoredText("grace")]),
            "each element should be built by the visitor of its type, in order"
        );
    }

    #[test]
    fn an_empty_vec_builds_an_empty_vec() {
        let built = Vec::<Encrypted<Sealed>>::new().transcode::<Vec<StoredText>>();
        assert_eq!(
            built,
            Ok(Vec::new()),
            "an empty sequence should build an empty vec"
        );
    }

    #[test]
    fn the_refusal_of_one_element_is_the_error_of_the_vec() {
        let built =
            vec![bare("ada"), bare("refused"), bare("grace")].transcode::<Vec<StoredText>>();
        assert_eq!(
            built,
            Err(Refused::Term("refused")),
            "the error of the element's visitor should be the error of the whole vec"
        );
    }

    #[test]
    fn a_shape_that_is_not_a_sequence_is_refused() {
        let visitor = <Vec<StoredText> as Transcode<Sealed, Vec<Encrypted<Sealed>>>>::visitor();
        assert_eq!(
            bare("ada").read(visitor),
            Err(Refused::Shape),
            "one value should be refused as a shape that a vec does not store"
        );
    }

    #[test]
    fn into_output_gives_each_output_back_in_order() {
        let outputs: Result<Vec<Encrypted<Sealed>>, Refused> =
            vec![StoredText("ada"), StoredText("grace")].into_output();
        assert_eq!(
            outputs.map(texts),
            Ok(vec!["ada", "grace"]),
            "each element should give back its output, in order"
        );
    }

    #[test]
    fn into_output_gives_the_error_of_an_element() {
        let outputs: Result<Vec<Encrypted<Sealed>>, Refused> =
            vec![StoredText("ada"), StoredText("refused")].into_output();
        assert_eq!(
            outputs.map(texts),
            Err(Refused::Shape),
            "the error of an element should be the error of the whole vec"
        );
    }
}

mod given_the_output_of_a_query {
    use super::*;

    /// Writes down each call that a query output gives, in order.
    struct QueryLog;

    impl Visitor<NoCiphertext> for QueryLog {
        type Value = Vec<String>;
        type Error = Refused;

        fn encrypted<READER: OutputsReader<NoCiphertext>>(
            self,
            outputs: READER,
        ) -> Result<Vec<String>, Refused> {
            Ok(outputs.read_outputs(QueryParts(Vec::new()))?.0)
        }
    }

    struct QueryParts(Vec<String>);

    impl OutputVisitor<NoCiphertext> for QueryParts {
        type Error = Refused;

        fn ciphertext(self, _: NoCiphertext) -> Result<Self, Refused> {
            // A query has no ciphertext, so no reader calls this method.
            Ok(self)
        }

        fn path(mut self, path: Path) -> Result<Self, Refused> {
            let segments: Vec<&str> = path.segments().iter().map(PathSegment::as_str).collect();
            self.0.push(format!("path {}", segments.join(".")));
            Ok(self)
        }

        fn label<LABEL: Label>(mut self, _: &LABEL) -> Result<Self, Refused> {
            self.0.push(format!("label {}", LABEL::KEY));
            Ok(self)
        }

        fn term<TERM: Term>(mut self, term: TERM) -> Result<Self, Refused> {
            let (name, bytes) = named(term);
            if name == "match" {
                return Err(Refused::Term(name));
            }
            self.0.push(format!("term {name}={bytes:?}"));
            Ok(self)
        }
    }

    /// A stored query: its path, and the bytes of its equality term.
    #[derive(Debug, PartialEq)]
    struct EmailQuery {
        path: Path,
        hm: Vec<u8>,
    }

    impl Transcode<NoCiphertext, EncryptedQuery<HList![EqualityTerm]>> for EmailQuery {
        type Visitor = EmailQueryVisitor;

        fn visitor() -> EmailQueryVisitor {
            EmailQueryVisitor::default()
        }
    }

    /// Takes the path and one equality term, and refuses every other term.
    #[derive(Default)]
    struct EmailQueryVisitor {
        path: Option<Path>,
        hm: Option<Vec<u8>>,
    }

    impl Visitor<NoCiphertext> for EmailQueryVisitor {
        type Value = EmailQuery;
        type Error = Refused;

        fn encrypted<READER: OutputsReader<NoCiphertext>>(
            self,
            outputs: READER,
        ) -> Result<EmailQuery, Refused> {
            let read = outputs.read_outputs(self)?;
            match (read.path, read.hm) {
                (Some(path), Some(hm)) => Ok(EmailQuery { path, hm }),
                _ => Err(Refused::Shape),
            }
        }
    }

    impl OutputVisitor<NoCiphertext> for EmailQueryVisitor {
        type Error = Refused;

        fn ciphertext(self, _: NoCiphertext) -> Result<Self, Refused> {
            // A query has no ciphertext, so no reader calls this method.
            Ok(self)
        }

        fn path(mut self, path: Path) -> Result<Self, Refused> {
            self.path = Some(path);
            Ok(self)
        }

        fn label<LABEL: Label>(self, _: &LABEL) -> Result<Self, Refused> {
            Err(Refused::Shape)
        }

        fn term<TERM: Term>(mut self, term: TERM) -> Result<Self, Refused> {
            let term = term
                .downcast::<EqualityTerm>()
                .map_err(|_| Refused::Term(std::any::type_name::<TERM>()))?;
            self.hm = Some(term.0);
            Ok(self)
        }
    }

    fn email_query() -> EncryptedQuery<HList![EqualityTerm]> {
        EncryptedQuery::from_parts(segments(&["users", "email"]), list![EqualityTerm(vec![7])])
    }

    #[test]
    fn the_visitor_is_given_the_path_then_each_term() {
        let query: EncryptedQuery<HList![EqualityTerm, Tagged<Eql>]> = EncryptedQuery::from_parts(
            segments(&["users", "email"]),
            list![EqualityTerm(vec![7]), Tagged::new(vec![8])],
        );

        assert_eq!(
            query.read(QueryLog),
            Ok(calls(&[
                "path users.email",
                "term eq=[7]",
                "term tagged=[8]"
            ])),
            "the path should come first, then each term in the order of the list",
        );
    }

    #[test]
    fn a_query_with_no_path_segment_has_no_path_call() {
        let query: EncryptedQuery<HList![EqualityTerm]> =
            EncryptedQuery::from_parts(Path::empty(), list![EqualityTerm(vec![7])]);

        assert_eq!(
            query.read(QueryLog),
            Ok(calls(&["term eq=[7]"])),
            "a query with no segment should be given only its terms",
        );
    }

    #[test]
    fn a_refused_term_stops_the_reading() {
        let query: EncryptedQuery<HList![MatchTerm, EqualityTerm]> = EncryptedQuery::from_parts(
            segments(&["users", "bio"]),
            list![MatchTerm(vec![1]), EqualityTerm(vec![7])],
        );

        assert_eq!(
            query.read(QueryLog),
            Err(Refused::Term("match")),
            "the error of the visitor should come back, and no later term be given",
        );
    }

    #[test]
    fn a_term_that_may_be_absent_is_given_only_when_present() {
        let absent: EncryptedQuery<HList![Option<EqualityTerm>]> =
            EncryptedQuery::from_parts(segments(&["users"]), list![None]);

        assert_eq!(
            absent.read(QueryLog),
            Ok(calls(&["path users"])),
            "an absent term should not be given to the visitor",
        );
    }

    #[test]
    fn a_stored_query_is_built_with_the_visitor_that_it_names() {
        assert_eq!(
            email_query().transcode::<EmailQuery>(),
            Ok(EmailQuery {
                path: segments(&["users", "email"]),
                hm: vec![7],
            }),
            "the stored query should be built from the path and the term",
        );
    }

    #[test]
    fn a_term_is_found_by_its_type() {
        let query = email_query();
        let term: &EqualityTerm = query.term();

        assert_eq!(
            term,
            &EqualityTerm(vec![7]),
            "the term should be found by its type"
        );
        assert_eq!(
            query.path(),
            &segments(&["users", "email"]),
            "the path should be the path of the query"
        );
    }

    #[test]
    fn into_parts_gives_back_what_from_parts_was_given() {
        let (path, terms) = email_query().into_parts();

        assert_eq!(
            path,
            segments(&["users", "email"]),
            "the path should come back"
        );
        assert_eq!(
            terms,
            list![EqualityTerm(vec![7])],
            "the terms should come back"
        );
    }
}
