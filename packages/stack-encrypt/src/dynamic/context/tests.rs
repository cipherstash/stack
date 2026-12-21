use super::*;
use crate::dynamic::test_frame::frame_of;
use crate::dynamic::test_frame::Tree;
use crate::{nonempty, Descriptor, IntoAad, IntoPrfContext};
use recipher_frame::serde::to_vec;

fn owned(value: &Tree) -> OwnedFrame {
    OwnedFrame::of(value).expect("in the model")
}

#[test]
fn text_reads_as_a_label_and_nothing_else_does() {
    let tenant = owned(&Tree::String("tenants/acme".into()));
    let label = Label::parse("tenants/acme").expect("a label");
    assert_eq!((&tenant).into_label().expect("a label"), label);
    assert_eq!(tenant.into_label().expect("a label"), label);
    assert!(matches!(
        owned(&Tree::UInt32(7)).into_label(),
        Err(LabelError::NotText)
    ));
    assert!(owned(&Tree::String(String::new())).into_label().is_err());
}
use vitaminc_protected::AsProtectedRef as _;
use vitaminc_protected::Protected;

fn s(value: &str) -> Tree {
    Tree::String(value.into())
}

/// The context `value` spells, read from its frame.
fn ctx(value: Tree) -> Result<NonEmpty<ContextPiece<'static>>, Error> {
    context(frame_of(&value).as_protected_ref().as_deref())
}

/// `borrowed` is a view, so it must be the same context for every
/// variant: one list holding each integer width, each byte-bearing
/// piece, and a nested list is its own borrowed view. A variant this
/// match forgot would fall to the cloning arm and still compare equal,
/// so the test also pins that no payload was copied where a borrow was
/// due — the text and bytes come back as `Cow::Borrowed`.
#[test]
fn a_borrowed_view_is_the_same_context_for_every_piece() {
    let owned = ContextPiece::List(vec![
        ContextPiece::Text(Cow::Owned("users/age".to_string())),
        ContextPiece::Bytes(Cow::Owned(vec![1, 2, 3])),
        ContextPiece::Encoded(Cow::Owned(vec![4, 5, 6])),
        ContextPiece::U8(8),
        ContextPiece::U16(16),
        ContextPiece::U32(32),
        ContextPiece::U64(64),
        ContextPiece::U128(128),
        ContextPiece::I8(-8),
        ContextPiece::I16(-16),
        ContextPiece::I32(-32),
        ContextPiece::I64(-64),
        ContextPiece::I128(-128),
        ContextPiece::List(vec![ContextPiece::Text(Cow::Owned("t".to_string()))]),
    ]);

    let view = borrowed(&owned);
    assert_eq!(view, owned, "the view is the same context");

    let ContextPiece::List(parts) = &view else {
        panic!("the view of a list is a list");
    };
    assert!(
        matches!(&parts[0], ContextPiece::Text(Cow::Borrowed(_))),
        "text is borrowed, not copied"
    );
    assert!(
        matches!(&parts[1], ContextPiece::Bytes(Cow::Borrowed(_))),
        "bytes are borrowed, not copied"
    );
    assert!(
        matches!(&parts[2], ContextPiece::Encoded(Cow::Borrowed(_))),
        "encoded bytes are borrowed, not copied"
    );
}

#[test]
fn a_bare_string_is_the_flat_context() {
    let parsed = ctx(s("users/age")).expect("flat context");
    assert_eq!(
        parsed.get(),
        &ContextPiece::Text(Cow::Borrowed("users/age")),
        "a bare string is one text part, not a one-element list"
    );
    assert_eq!(
        parsed.into_inner().into_aad().as_bytes(),
        "users/age".into_aad().as_bytes(),
        "the AAD is the string's own, unframed"
    );
}

#[test]
fn a_list_encodes_as_the_tuple_on_both_sides() {
    let parsed = ctx(Tree::Array(vec![s("users/age"), Tree::UInt64(7)])).expect("extended context");
    let tuple = nonempty!("users/age").with(7u64);
    assert_eq!(
        parsed.clone().into_inner().into_aad().as_bytes(),
        tuple.into_aad().as_bytes(),
        "a two-element list is the pair on the AAD side"
    );
    assert_eq!(
        parsed.into_inner().into_prf_context().as_bytes(),
        tuple.into_prf_context().as_bytes(),
        "a two-element list is the pair on the PRF side"
    );
}

#[test]
fn a_list_renders_the_descriptor_the_tuple_does() {
    let parsed = ctx(Tree::Array(vec![s("users"), s("age")])).expect("a pair");
    assert_eq!(
        Descriptor::of(parsed.into_inner()).as_str(),
        "users/age",
        "the list renders its parts joined by `/`"
    );
    assert_eq!(
        Descriptor::of(nonempty!("users").with("age")).as_str(),
        "users/age",
        "the tuple renders the same descriptor"
    );
    let parsed = ctx(Tree::Array(vec![
        Tree::Array(vec![s("users"), s("age")]),
        Tree::UInt64(7),
    ]))
    .expect("an extended pair");
    assert_eq!(
        Descriptor::of(parsed.into_inner()).as_str(),
        "(users/age)/7u64"
    );
    assert_eq!(
        Descriptor::of(nonempty!("users").with("age").with(7u64)).as_str(),
        "(users/age)/7u64",
        "`with` nests to the left, as the list does"
    );
}

#[test]
fn a_nested_list_encodes_as_the_nested_tuple() {
    let parsed = ctx(Tree::Array(vec![
        s("users/age"),
        Tree::Array(vec![s("t"), Tree::Int32(-3)]),
    ]))
    .expect("nested context");
    let tuple = ("users/age", ("t", -3i32));
    assert_eq!(
        parsed.clone().into_inner().into_aad().as_bytes(),
        tuple.into_aad().as_bytes(),
        "a nested list is the nested tuple on the AAD side"
    );
    assert_eq!(
        parsed.into_inner().into_prf_context().as_bytes(),
        tuple.into_prf_context().as_bytes(),
        "a nested list is the nested tuple on the PRF side"
    );
}

/// The borrowed view is the same context as the owned tree.
#[test]
fn the_borrowed_view_encodes_as_the_owned_tree() {
    let parsed = ctx(Tree::Array(vec![
        s("users/age"),
        Tree::Array(vec![Tree::Bytes(b"k".to_vec()), Tree::Int64(-1)]),
    ]))
    .expect("context");
    let owned = parsed.clone().into_inner();
    let view =
        NonEmpty::new(borrowed(parsed.get())).expect("a non-empty context borrows non-empty");
    assert_eq!(view.get(), &owned, "the view is a different tree");
    assert_eq!(
        view.clone().into_inner().into_aad().as_bytes(),
        owned.clone().into_aad().as_bytes(),
        "AAD bytes differ between the borrowed view and the owned tree"
    );
    assert_eq!(
        view.into_inner().into_prf_context().as_bytes(),
        owned.into_prf_context().as_bytes(),
        "PRF bytes differ between the borrowed view and the owned tree"
    );
}

/// `NonEmpty::with` nests to the left, so a `.with().with()` chain is
/// the left-nested list; a flat list of three is a different context.
#[test]
fn a_left_nested_list_is_the_with_chain() {
    let chain = nonempty!("a").with(7u64).with("eu");
    let nested = ctx(Tree::Array(vec![
        Tree::Array(vec![s("a"), Tree::UInt64(7)]),
        s("eu"),
    ]))
    .expect("nested")
    .into_inner();
    let flat = ctx(Tree::Array(vec![s("a"), Tree::UInt64(7), s("eu")]))
        .expect("flat")
        .into_inner();
    assert_eq!(
        nested.clone().into_aad().as_bytes(),
        chain.into_aad().as_bytes(),
        "the left-nested list is not the with-chain on the AAD side"
    );
    assert_eq!(
        nested.clone().into_prf_context().as_bytes(),
        chain.into_prf_context().as_bytes(),
        "the left-nested list is not the with-chain on the PRF side"
    );
    assert_ne!(
        flat.clone().into_aad().as_bytes(),
        nested.clone().into_aad().as_bytes(),
        "a flat three-part list must not collide with the nested pair"
    );
    assert_ne!(
        flat.into_prf_context().as_bytes(),
        nested.into_prf_context().as_bytes(),
        "a flat three-part list must not collide with the nested pair"
    );
}

/// `[x]` is `Some(x)` on the AAD, the descriptor and the PRF side
/// (vitaminc 0.4.0 made the `Option` PRF context follow its parts view).
#[test]
fn a_one_element_list_is_some() {
    let list = ctx(Tree::Array(vec![Tree::UInt64(7)]))
        .expect("list")
        .into_inner();
    let some = Some(7u64);
    assert_eq!(
        list.clone().into_aad().as_bytes(),
        some.into_aad().as_bytes(),
        "[x] and Some(x) share AAD bytes"
    );
    assert_eq!(
        Descriptor::of(list.clone()).as_str(),
        Descriptor::of(some).as_str(),
        "[x] and Some(x) render the same descriptor"
    );
    assert_eq!(
        list.into_prf_context().as_bytes(),
        some.into_prf_context().as_bytes(),
        "[x] and Some(x) share the PRF context"
    );
}

#[test]
fn a_one_element_list_is_not_the_bare_part() {
    let list = ctx(Tree::Array(vec![s("a")])).expect("list");
    let bare = ctx(s("a")).expect("bare");
    assert_ne!(
        list.clone().into_inner().into_aad().as_bytes(),
        bare.clone().into_inner().into_aad().as_bytes(),
        "[x] is PAE-framed and x is not, so their AAD differs"
    );
    assert_ne!(
        list.into_inner().into_prf_context().as_bytes(),
        bare.into_inner().into_prf_context().as_bytes(),
        "[x] is PAE-framed and x is not, so their PRF context differs"
    );
}

/// Text and bytes are typed leaves, so the same content is two contexts
/// on both sides (vitaminc 0.5; before it they shared AAD bytes).
#[test]
fn text_and_bytes_are_distinct_contexts_on_both_sides() {
    let text = ctx(s("ab")).expect("text").into_inner();
    let bytes = ctx(Tree::Bytes(b"ab".to_vec()))
        .expect("bytes")
        .into_inner();
    assert_ne!(
        text.clone().into_aad().as_bytes(),
        bytes.clone().into_aad().as_bytes(),
        "text and bytes of the same content are distinct AAD"
    );
    assert_ne!(
        text.into_prf_context().as_bytes(),
        bytes.into_prf_context().as_bytes(),
        "text and bytes are distinct PRF encodings"
    );
}

#[test]
fn emptiness_follows_the_tuple_rule() {
    for (label, empty) in [
        ("an empty string", s("")),
        ("empty bytes", Tree::Bytes(Vec::new())),
        ("an empty list", Tree::Array(vec![])),
        ("a list of one empty string", Tree::Array(vec![s("")])),
        (
            "a list of empties",
            Tree::Array(vec![Tree::Array(vec![]), s("")]),
        ),
    ] {
        assert!(
            matches!(ctx(empty), Err(Error::Context { .. })),
            "{label} is empty by the tuple rule and must be refused"
        );
    }
    for (label, non_empty) in [
        ("a zero integer", Tree::UInt64(0)),
        (
            "an empty string beside an integer",
            Tree::Array(vec![s(""), Tree::Int32(0)]),
        ),
        (
            "a nested non-empty list",
            Tree::Array(vec![Tree::Array(vec![s("x")])]),
        ),
    ] {
        assert!(
            ctx(non_empty).is_ok(),
            "{label} carries bytes and must be accepted"
        );
    }
}

#[test]
fn non_context_values_are_encoding_errors() {
    for (label, bad) in [
        ("null", Tree::Null),
        ("undefined", Tree::Undefined),
        ("a boolean", Tree::Bool(true)),
        ("a float32", Tree::Float32(1.0)),
        ("a float64", Tree::Float64(1.0)),
        ("an object", Tree::Object(vec![("k".to_string(), s("v"))])),
        (
            "a list with a boolean in it",
            Tree::Array(vec![s("ok"), Tree::Bool(false)]),
        ),
    ] {
        assert!(
            matches!(ctx(bad), Err(Error::Context { .. })),
            "{label} is not a context and must be refused"
        );
    }
}

/// An integer's width is its identity, so only the four widths a
/// context takes are read, each at its own width; the others are
/// refused rather than widened.
#[test]
fn an_integer_is_read_at_its_own_width() {
    let read = |frame: vitaminc_protected::Buffer| {
        context(frame.as_protected_ref()).map(NonEmpty::into_inner)
    };
    assert_eq!(read(to_vec(&7i32).unwrap()).unwrap(), ContextPiece::I32(7));
    assert_eq!(read(to_vec(&7i64).unwrap()).unwrap(), ContextPiece::I64(7));
    assert_eq!(read(to_vec(&7u32).unwrap()).unwrap(), ContextPiece::U32(7));
    assert_eq!(read(to_vec(&7u64).unwrap()).unwrap(), ContextPiece::U64(7));
    for (label, frame) in [
        ("an i8", to_vec(&7i8).unwrap()),
        ("an i16", to_vec(&7i16).unwrap()),
        ("a u8", to_vec(&7u8).unwrap()),
        ("a u16", to_vec(&7u16).unwrap()),
        ("an i128", to_vec(&7i128).unwrap()),
        ("a u128", to_vec(&7u128).unwrap()),
        ("a u8 in a list", to_vec(&("users", 7u8)).unwrap()),
    ] {
        assert!(
            matches!(
                read(frame),
                Err(Error::Context {
                    reason: Reason::ContextKind,
                    ..
                })
            ),
            "{label} is not a context"
        );
    }
}

/// The value of a partition or a bind in the data form of a declaration
/// reads every width. The context of a dynamic call still refuses a width
/// other than 32 or 64 bits, as the conformance cases say.
#[test]
fn an_integer_of_8_16_or_128_bits_is_still_refused_when_the_value_reads_it() {
    for (label, frame, piece) in [
        ("a u8", to_vec(&7u8).unwrap(), ContextPiece::U8(7)),
        ("an i16", to_vec(&-7i16).unwrap(), ContextPiece::I16(-7)),
        ("a u128", to_vec(&7u128).unwrap(), ContextPiece::U128(7)),
    ] {
        let value: Option<crate::dynamic::DynamicValue> =
            recipher_frame::serde::from_slice(frame.as_protected_ref().risky_ref()).ok();
        let context = context(frame.as_protected_ref());

        assert_eq!(
            value.map(|value| crate::IntoNonEmpty::into_non_empty(value).into_inner()),
            Some(piece),
            "the value of a partition or a bind should read {label}"
        );
        assert!(
            matches!(
                context,
                Err(Error::Context {
                    reason: Reason::ContextKind,
                    ..
                })
            ),
            "the context of a dynamic call should refuse {label}, got: {context:?}"
        );
    }
}

/// What a frame declares is reserved only up to a bound, whatever it
/// declares.
#[test]
fn a_declared_count_reserves_at_most_the_bound() {
    assert_eq!(reserved(None), 0);
    assert_eq!(reserved(Some(3)), 3);
    assert_eq!(reserved(Some(RESERVED)), RESERVED);
    assert_eq!(reserved(Some(u32::MAX as usize)), RESERVED);
}

/// A list that declares more parts than its frame holds is refused
/// when the parts run out, without reserving room for the count it
/// declared: four billion parts would abort the guest on allocation.
#[test]
fn a_list_that_declares_more_parts_than_it_holds_is_refused() {
    let mut bytes = vec![recipher_aead::frame::ARRAY];
    bytes.extend_from_slice(&u32::MAX.to_le_bytes());
    assert!(matches!(
        context(Protected::new(bytes.to_vec()).as_protected_ref().as_deref()),
        Err(Error::Context {
            reason: Reason::ContextKind,
            ..
        })
    ));
}

/// Bytes that are not one frame are not a context.
#[test]
fn bytes_that_are_not_a_frame_are_refused() {
    for bytes in [
        &[][..],
        &[0xff, 1, 2],
        &crate::Controlled::risky_ref(&to_vec(&"a").unwrap())[..2],
    ] {
        assert!(matches!(
            context(Protected::new(bytes.to_vec()).as_protected_ref().as_deref()),
            Err(Error::Context {
                reason: Reason::ContextKind,
                ..
            })
        ));
    }
}
