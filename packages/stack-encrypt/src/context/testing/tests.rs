use super::*;

fn column() -> ContextTree {
    ContextTree::List(vec![Expect::from("users").0, Expect::from("email").0])
}

fn one(parts: &[Expect]) -> Stated<'_> {
    Stated::One(parts)
}

#[test]
fn a_matching_context_passes() {
    check_single(
        &column(),
        one(&[Expect::from("users"), Expect::from("email")]),
    )
    .unwrap();
}

/// A one-segment label is a list of one part, `(email)`. An array of
/// one part states the bare part, so the list is stated with `list`.
#[test]
fn a_one_part_list_is_stated_with_list() {
    let one_part = ContextTree::List(vec![Expect::from("email").0]);
    check_single(&one_part, one(&[list(["email"])])).unwrap();
    let message = check_single(&one_part, one(&[Expect::from("email")])).unwrap_err();
    assert!(
        message.contains("expected `email`, found `(email)`"),
        "{message}"
    );
    let nested = ContextTree::List(vec![one_part.clone(), Expect::from(42u64).0]);
    check_single(&nested, one(&[list(["email"]), Expect::from(42u64)])).unwrap();
    let bare = Expect::from("users").0;
    check_single(&bare, one(&[Expect::from("users")])).unwrap();
    assert!(check_single(&bare, one(&[list(["users"])])).is_err());
}

#[test]
fn the_first_differing_part_is_named() {
    let message = check_single(
        &column(),
        one(&[Expect::from("users"), Expect::from("name")]),
    )
    .unwrap_err();
    assert!(
        message.starts_with("the context differs at part 2: expected `name`, found `email`"),
        "{message}"
    );
}

#[test]
fn a_missing_part_is_named_as_nothing() {
    let message = check_single(&column(), one(&[Expect::from("users")])).unwrap_err();
    assert!(
        message.contains("expected `users`, found `users / email`"),
        "{message}"
    );
    let message = check_single(
        &column(),
        one(&[
            Expect::from("users"),
            Expect::from("email"),
            Expect::from(7u64),
        ]),
    )
    .unwrap_err();
    assert!(
        message.contains("part 3: expected `7u64`, found `nothing`"),
        "{message}"
    );
}

#[test]
fn a_nested_array_states_a_nested_list() {
    let tree = ContextTree::List(vec![column(), Expect::from(caller_scope()).0]);
    check_single(
        &tree,
        one(&[
            Expect::from(["users", "email"]),
            Expect::from(caller_scope()),
        ]),
    )
    .unwrap();
    let message = check_single(
        &tree,
        one(&[Expect::from(["users", "email"]), Expect::from(7u64)]),
    )
    .unwrap_err();
    assert!(
        message.contains("part 2: expected `7u64`, found `{scope?: CallerContext}`"),
        "{message}"
    );
}

#[test]
fn every_literal_becomes_the_part_it_names() {
    use recipher_aead::IntoContext;
    fn part<'a>(value: impl IntoContext<'a>) -> ContextTree {
        ContextTree::from_piece(&value.into_context())
    }
    assert_eq!(Expect::from("users").0, part("users"));
    assert_eq!(Expect::from(String::from("users")).0, part("users"));
    assert_eq!(Expect::from(vec![7u8]).0, part(vec![7u8]));
    assert_eq!(Expect::from(()).0, part(()));
    assert_eq!(Expect::from(1u8).0, part(1u8));
    assert_eq!(Expect::from(2u16).0, part(2u16));
    assert_eq!(Expect::from(3u32).0, part(3u32));
    assert_eq!(Expect::from(4u64).0, part(4u64));
    assert_eq!(Expect::from(5u128).0, part(5u128));
    assert_eq!(Expect::from(-1i8).0, part(-1i8));
    assert_eq!(Expect::from(-2i16).0, part(-2i16));
    assert_eq!(Expect::from(-3i32).0, part(-3i32));
    assert_eq!(Expect::from(-4i64).0, part(-4i64));
    assert_eq!(Expect::from(-5i128).0, part(-5i128));
    assert_eq!(Expect::from(column()).0, column());
    assert_eq!(Expect::from(["users"]).0, part("users"));
    assert_eq!(Expect::from(["users", "email"]).0, column());
}

#[test]
fn the_placeholder_helpers_name_their_parts() {
    assert_eq!(required::<u64>(), Placeholder::of::<u64>());
    assert_eq!(optional::<u64>(), Placeholder::optional("context", "u64"));
    assert_eq!(
        caller_scope(),
        Placeholder::optional("scope", "CallerContext")
    );
    assert_eq!(scope::<u64>("tenant").to_string(), "{tenant: u64}");
    assert_eq!(bind::<u128>("row").to_string(), "{row: u128}");
    assert_eq!(
        bind::<u128>("row").kind(),
        crate::context::display::Kind::Bind
    );
    assert_eq!(
        stored_scope::<u64>("tenant"),
        Placeholder::from_plaintext("tenant", "u64")
    );
    assert_eq!(
        stored_bind::<u128>("id").kind(),
        crate::context::display::Kind::Bind
    );
    assert_eq!(
        stored_bind::<u128>("id").to_string(),
        "{id: u128, from the plaintext}"
    );
    assert_eq!(
        from_plaintext::<u64>("tenant"),
        stored_scope::<u64>("tenant")
    );
}

#[test]
fn a_subject_without_one_context_says_why() {
    let none = CallContexts::from_pieces(&[], false);
    let message = check_single(&none, one(&[Expect::from("users")])).unwrap_err();
    // Exactly this: the call's own `Display` says "the call seals and
    // indexes nothing" too, so a looser check would pass with the
    // several-contexts message.
    assert_eq!(
        message,
        "the call seals and indexes nothing, so it has no context"
    );
    let failed = CallContexts::from_pieces(&[], true);
    let message = check_single(&failed, one(&[Expect::from("users")])).unwrap_err();
    assert!(message.contains("the call has failed"), "{message}");
    let a = Expect::from("a").0.piece();
    let b = Expect::from("b").0.piece();
    let several = CallContexts::from_pieces(&[(a.clone(), a), (b.clone(), b)], false);
    let message = check_single(&several, one(&[Expect::from("a")])).unwrap_err();
    assert!(
        message.starts_with("the call uses several contexts:"),
        "{message}"
    );

    let empty =
        crate::context::display::resolve(Vec::new(), crate::context::display::CallerShape::none());
    let message = check_single(&empty, one(&[Expect::from("users")])).unwrap_err();
    assert!(
        message.contains("the declaration seals and indexes nothing"),
        "{message}"
    );
    let named = crate::context::display::resolve(
        crate::context::display::name(crate::context::display::caller_leaf(), "email"),
        crate::context::display::CallerShape::none(),
    );
    let message = check_single(&named, one(&[Expect::from("users")])).unwrap_err();
    assert!(
        message.starts_with("the declaration names its fields"),
        "{message}"
    );
    let message = check_field(&named, "name", one(&[Expect::from("users")])).unwrap_err();
    assert!(
        message.starts_with("the declaration has no field `name`; its fields are [\"email\"]"),
        "{message}"
    );
    let message = check_field(&named, "email", one(&[Expect::from("users")])).unwrap_err();
    assert!(
        message.starts_with("field `email`: the context differs at the whole context"),
        "{message}"
    );
}

#[test]
fn each_context_of_a_call_is_checked_in_order() {
    let column = ContextPiece::List(vec![
        Expect::from("users").0.piece(),
        Expect::from("email").0.piece(),
    ]);
    let bound = ContextPiece::List(vec![column.clone(), Expect::from(7u128).0.piece()]);
    let call = CallContexts::from_pieces(
        &[
            (column.clone(), bound),
            (
                Expect::from("acme").0.piece(),
                Expect::from("acme").0.piece(),
            ),
        ],
        false,
    );
    check_nth(
        &call,
        0,
        Stated::Both {
            query: &[Expect::from("users"), Expect::from("email")],
            stored: &[Expect::from(["users", "email"]), Expect::from(7u128)],
        },
    )
    .unwrap();
    check_nth(&call, 1, one(&[Expect::from("acme")])).unwrap();
    check_count(&call, 2).unwrap();

    let message = check_nth(
        &call,
        0,
        one(&[Expect::from("users"), Expect::from("email")]),
    )
    .unwrap_err();
    assert!(
        message.starts_with("context 1: the context has a binding"),
        "{message}"
    );
    let message = check_nth(&call, 1, one(&[Expect::from("globex")])).unwrap_err();
    assert!(
        message.starts_with(
            "context 2: the context differs at the whole context: expected `globex`, found `acme`"
        ),
        "{message}"
    );
    let message = check_nth(&call, 2, one(&[Expect::from(7u64)])).unwrap_err();
    assert!(
        message.starts_with("the call uses 2 contexts, and context 3 was stated:"),
        "{message}"
    );
    let message = check_count(&call, 1).unwrap_err();
    assert!(
        message.starts_with("the call uses 2 contexts, and 1 were stated:"),
        "{message}"
    );
}

#[test]
fn a_binding_needs_both_contexts_stated() {
    let own = crate::nonempty!("users").with("email");
    let with_binding = crate::context::display::resolve(
        crate::context::display::substitute(
            crate::context::display::caller_leaf(),
            &crate::context::display::Shape::under(
                crate::context::display::piece_of(own).into_inner(),
            ),
        ),
        crate::context::display::CallerShape::bind(Placeholder::bind::<u128>()),
    );
    let leaf = with_binding.single().unwrap();
    let message = check_single(leaf, one(&[Expect::from("users")])).unwrap_err();
    assert!(
        message.starts_with("the context has a binding"),
        "{message}"
    );
    check_single(
        leaf,
        Stated::Both {
            query: &[Expect::from("users"), Expect::from("email")],
            stored: &[
                Expect::from(["users", "email"]),
                Expect::from(bind::<u128>("bind")),
            ],
        },
    )
    .unwrap();
    let message = check_single(
        leaf,
        Stated::Both {
            query: &[Expect::from("users"), Expect::from("email")],
            stored: &[Expect::from(["users", "email"]), Expect::from(7u64)],
        },
    )
    .unwrap_err();
    assert!(
        message.starts_with("stored context: the context differs at part 2"),
        "{message}"
    );
    let unbound = LeafContext::one(column());
    check_single(
        &unbound,
        one(&[Expect::from("users"), Expect::from("email")]),
    )
    .unwrap();
}

#[test]
fn a_typed_integer_differs_from_another_width() {
    let tree = Expect::from(7u64).0;
    check_single(&tree, one(&[Expect::from(7u64)])).unwrap();
    let message = check_single(&tree, one(&[Expect::from(7i64)])).unwrap_err();
    assert!(
        message.contains("expected `7i64`, found `7u64`"),
        "{message}"
    );
}
