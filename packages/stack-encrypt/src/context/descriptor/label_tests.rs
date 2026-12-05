use std::collections::HashMap;

use vitaminc_protected::nonempty;

use super::*;

fn label(segments: &[&str]) -> Label {
    Label::new(segments).expect("a plain label")
}

#[test]
fn a_label_renders_as_its_display_and_parses_back() {
    for segments in [
        &["users"][..],
        &["users", "email"],
        &["documents", "v2", "body"],
        &["naïve", "ünïcode", "with space"],
    ] {
        let label = label(segments);
        let text = label.to_string();
        assert_eq!(text, segments.join("/"));
        assert_eq!(Descriptor::of(&label).as_str(), text, "{label}");
        assert_eq!(Descriptor::of(label.clone()).as_str(), text, "{label}");
        assert_eq!(label.descriptor().as_str(), text, "{label}");
        assert_eq!(Label::parse(&text).as_ref(), Ok(&label), "{text}");
        assert_eq!(text.parse::<Label>().as_ref(), Ok(&label), "{text}");
    }
}

#[test]
fn a_label_is_the_same_context_as_the_literal_and_the_pair() {
    // One segment is the bare literal; two are the pair a `struct = ..`
    // derive binds. Same parts, so the AEAD and the descriptor agree.
    assert_eq!(label(&["users"]).to_context(), "users".into_context());
    assert_eq!(
        label(&["users", "email"]).to_context(),
        nonempty!("users").with("email").into_context()
    );
    assert_eq!(
        Descriptor::of(label(&["users", "email"])),
        Descriptor::of(nonempty!("users").with("email"))
    );
    // Extended like any head: the row-scoped pair.
    assert_eq!(
        Descriptor::of(NonEmpty::from(label(&["users", "email"])).with(7u64)).as_str(),
        "(users/email)/7u64"
    );
    // Three segments are a flat list, which the nesting chain is not.
    assert_eq!(Descriptor::of(label(&["a", "b", "c"])).as_str(), "a/b/c");
    assert_eq!(
        Descriptor::of(nonempty!("a").with("b").with("c")).as_str(),
        "(a/b)/c"
    );
}

#[test]
fn a_label_never_collides_with_text_that_contains_the_separator() {
    let pair = Descriptor::of(label(&["users", "email"]));
    assert_eq!(pair.as_str(), "users/email");
    assert_ne!(Descriptor::of("users/email"), pair);
    assert_ne!(Descriptor::of(nonempty!("users/email")), pair);
    assert_eq!(
        Label::new(["users/email"]),
        Err(LabelError::Separator { index: 0 })
    );
}

#[test]
fn every_way_a_segment_is_not_plain_is_named() {
    assert_eq!(Label::new(Vec::<&str>::new()), Err(LabelError::Empty));
    assert_eq!(Label::parse(""), Err(LabelError::EmptySegment { index: 0 }));
    assert_eq!(
        Label::parse("users//email"),
        Err(LabelError::EmptySegment { index: 1 })
    );
    assert_eq!(
        Label::parse("users/"),
        Err(LabelError::EmptySegment { index: 1 })
    );
    assert_eq!(
        Label::new(["users", "a/b"]),
        Err(LabelError::Separator { index: 1 })
    );
    assert_eq!(
        Label::new(["b64:x"]),
        Err(LabelError::ReservedPrefix { index: 0 })
    );
    assert_eq!(
        Label::new(["users", "7"]),
        Err(LabelError::ReservedPrefix { index: 1 })
    );
    assert_eq!(
        Label::new(["-x"]),
        Err(LabelError::ReservedPrefix { index: 0 })
    );
    assert_eq!(
        Label::new(["a(b"]),
        Err(LabelError::Reserved {
            index: 0,
            found: '('
        })
    );
    assert_eq!(
        Label::new(["a)b"]),
        Err(LabelError::Reserved {
            index: 0,
            found: ')'
        })
    );
    assert_eq!(
        Label::new(["a\tb"]),
        Err(LabelError::Reserved {
            index: 0,
            found: '\t'
        })
    );
    assert_eq!(
        Label::new(["a\u{85}b"]),
        Err(LabelError::Reserved {
            index: 0,
            found: '\u{85}'
        })
    );
}

/// A context field's label is record data, so a refusal names the
/// segment and never the character it refused.
#[test]
fn a_reserved_character_is_not_quoted() {
    let error = Label::new(["tenants", "acme(marker"]).unwrap_err();
    let shown = format!(
        "{error} {}",
        serde_json::Value::Object(crate::ErrorPayload::payload(&error))
    );
    assert_eq!(
        shown,
        r#"label segment 1 contains a character the descriptor reserves {"segment":1}"#
    );
}

/// The one fixture both suites read; the Go label test reads the same
/// file, so the Rust and Go rules cannot drift apart silently.
fn segment_fixture() -> (Vec<String>, Vec<String>) {
    let json: serde_json::Value =
        serde_json::from_str(include_str!("../../../tests/fixtures/label_segments.json"))
            .expect("a valid fixture");
    let list = |key: &str| {
        json[key]
            .as_array()
            .expect("an array")
            .iter()
            .map(|v| v.as_str().expect("a string").to_owned())
            .collect::<Vec<_>>()
    };
    (list("plain"), list("not_plain"))
}

#[test]
fn plain_text_and_label_segments_are_one_rule() {
    // The renderer writes verbatim exactly what a label accepts: tie the
    // two so neither can be loosened alone, on the fixture Go reads too.
    let (plain, not_plain) = segment_fixture();
    assert!(!plain.is_empty() && !not_plain.is_empty());
    for text in &plain {
        assert!(Descriptor::is_plain(text), "{text:?}");
        assert!(Label::new([text]).is_ok(), "{text:?}");
        // And verbatim means verbatim: a plain text's descriptor is itself.
        assert_eq!(Descriptor::of(text.as_str()).as_str(), text);
    }
    for text in &not_plain {
        assert!(!Descriptor::is_plain(text), "{text:?}");
        assert!(Label::new([text]).is_err(), "{text:?}");
        if !text.is_empty() {
            assert_ne!(Descriptor::of(text.as_str()).as_str(), text);
        }
    }
}

#[test]
fn distinct_labels_render_apart() {
    // Every label of up to three segments over a small alphabet,
    // including segments that look like each other's joins: no two
    // render the same, and none renders like a literal containing `/`.
    let alphabet = ["a", "b", "ab", "a_b", "ba"];
    let mut seen: HashMap<String, Label> = HashMap::new();
    let mut labels = Vec::new();
    for x in alphabet {
        labels.push(label(&[x]));
        for y in alphabet {
            labels.push(label(&[x, y]));
            for z in alphabet {
                labels.push(label(&[x, y, z]));
            }
        }
    }
    for l in labels {
        let rendered = Descriptor::of(&l).as_str().to_owned();
        if let Some(other) = seen.insert(rendered.clone(), l.clone()) {
            panic!("{l} and {other} both render {rendered}");
        }
        // A literal spelling the joined string is a different context —
        // except the one-segment label, which *is* the literal.
        if l.segments().len() > 1 {
            assert_ne!(
                Descriptor::of(rendered.as_str()).as_str(),
                rendered.as_str(),
                "{l}"
            );
            assert_ne!(Descriptor::of(rendered.as_str()), Descriptor::of(&l), "{l}");
        } else {
            assert_eq!(Descriptor::of(rendered.as_str()), Descriptor::of(&l), "{l}");
        }
    }
    assert_eq!(seen.len(), 5 + 25 + 125);
}

struct Column {
    table: &'static str,
    name: &'static str,
}

impl Describe for Column {
    fn describe(&self) -> Description {
        Description::text(self.table).then_text(self.name)
    }
}

struct Tenant(u64);

impl Describe for Tenant {
    fn describe(&self) -> Description {
        Description::text("tenant").then(self.0)
    }
}

struct One;

impl Describe for One {
    fn describe(&self) -> Description {
        Description::text("users")
    }
}

#[test]
fn a_describe_implementor_goes_through_the_one_renderer() {
    let email = Column {
        table: "users",
        name: "email",
    };
    assert_eq!(email.descriptor().as_str(), "users/email");
    assert_eq!(email.descriptor(), label(&["users", "email"]).descriptor());
    assert_eq!(
        Descriptor::from_piece(&email.to_context()),
        email.descriptor()
    );
    // Parts it gives that are not plain are escaped, never read as
    // structure: the implementor cannot smuggle a separator in.
    let odd = Column {
        table: "users/email",
        name: "x",
    };
    assert_eq!(odd.descriptor().as_str(), "b64:dXNlcnMvZW1haWw=/x");
    let paren = Column {
        table: "(users",
        name: "email)",
    };
    assert_eq!(paren.descriptor().as_str(), "b64:KHVzZXJz/b64:ZW1haWwp");
    // Any context part: an integer renders by its width.
    assert_eq!(Tenant(7).descriptor().as_str(), "tenant/7u64");
    // One part is the bare part, the same context as the literal.
    assert_eq!(One.to_context(), "users".into_context());
    assert_eq!(One.descriptor().as_str(), "users");
    // A description starting from a non-text part, and bytes as a part.
    let bytes_first = Description::part(b"users".as_slice()).then_text("email");
    assert_eq!(Descriptor::of(bytes_first).as_str(), "users/email");
    assert_eq!(Descriptor::of(Description::part(7u64)).as_str(), "7u64");
}

#[test]
fn the_rendering_is_frozen() {
    // Golden renderings. Changing any of these re-keys every value ever
    // sealed under the shape, so a change here is a migration, not a
    // refactor.
    let cases: [(ContextPiece<'static>, &str); 11] = [
        ("users".into_context(), "users"),
        (label(&["users", "email"]).to_context(), "users/email"),
        (label(&["a", "b", "c"]).to_context(), "a/b/c"),
        (
            NonEmpty::from(label(&["users", "email"]))
                .with(7u64)
                .into_context(),
            "(users/email)/7u64",
        ),
        (nonempty!("a").with("b").with("c").into_context(), "(a/b)/c"),
        ("users/email".into_context(), "b64:dXNlcnMvZW1haWw="),
        (7u64.into_context(), "7u64"),
        ((-3i32).into_context(), "4294967293u32"),
        // A list inside a description nests, as it does anywhere: an
        // implementor that returns one does not get a flat label.
        (
            Description::text("a")
                .then(nonempty!("b").with("c"))
                .into_context(),
            "a/(b/c)",
        ),
        // A description's parts are not checked: the empty text part
        // alone is the empty descriptor, and an absent part is `()`.
        (Description::text(String::new()).into_context(), ""),
        (Description::part(None::<&str>).into_context(), "()"),
    ];
    for (piece, want) in cases {
        assert_eq!(Descriptor::from_piece(&piece).as_str(), want);
    }
}
