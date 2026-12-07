use super::*;
use recipher_aead::IntoContext;

fn shown<'a>(value: impl IntoContext<'a>) -> String {
    ContextTree::from_piece(&value.into_context()).to_string()
}
use vitaminc_protected::NonEmpty;

#[test]
fn short_type_names_drop_every_module_path() {
    assert_eq!(short_type_name::<NonEmpty<String>>(), "NonEmpty<String>");
    assert_eq!(short_type_name::<u64>(), "u64");
    assert_eq!(short_type_name::<&str>(), "&str");
    assert_eq!(short_type_name::<(u64, Vec<u8>)>(), "(u64, Vec<u8>)");
}

#[test]
fn leaves_render_with_their_types() {
    let column = NonEmpty::<&str>::new("users").unwrap().with("email");
    assert_eq!(shown(column), "users / email");
    let row = NonEmpty::<&str>::new("users")
        .unwrap()
        .with("email")
        .with(7u64);
    assert_eq!(shown(row), "(users / email) / 7u64");
    assert_eq!(shown(7i64), "7i64");
    assert_eq!(shown("7"), "\"7\"");
    assert_eq!(shown(b"7".to_vec()), "0x37");
    assert_eq!(shown(()), "()");
    assert_eq!(shown("a/b"), "\"a/b\"");
    // Text that would read as a placeholder or an encoded context is
    // quoted, with this module's own escapes.
    assert_eq!(shown("{context: u64}"), "\"{context: u64}\"");
    assert_eq!(shown("encoded:0x01"), "\"encoded:0x01\"");
    // Plain text with quotes renders as it is. Text that is not plain
    // is quoted, and its quotes and backslashes are escaped.
    assert_eq!(shown("say \"hi\""), "say \"hi\"");
    assert_eq!(shown("a/\"b\"\\"), "\"a/\\\"b\\\"\\\\\"");
    assert_eq!(shown("tab\there"), "\"tab\\u{9}here\"");
    assert_eq!(shown("a\u{200B}b"), "\"a\\u{200b}b\"");
}

#[test]
fn every_integer_width_renders_with_its_own_suffix() {
    assert_eq!(shown(1u8), "1u8");
    assert_eq!(shown(2u16), "2u16");
    assert_eq!(shown(3u32), "3u32");
    assert_eq!(shown(4u64), "4u64");
    assert_eq!(shown(5u128), "5u128");
    assert_eq!(shown(-1i8), "-1i8");
    assert_eq!(shown(-2i16), "-2i16");
    assert_eq!(shown(-3i32), "-3i32");
    assert_eq!(shown(-4i64), "-4i64");
    assert_eq!(shown(-5i128), "-5i128");
    assert_eq!(shown(Vec::<u8>::new()), "0x");
    assert_eq!(shown(vec![0xAB_u8, 0x01]), "0xab01");
    assert_eq!(shown(""), "\"\"");
    let encoded = ContextPiece::Encoded(Cow::Owned(vec![1, 2]));
    assert_eq!(
        ContextTree::from_piece(&encoded).to_string(),
        "encoded:0x0102"
    );
    let nested = ContextTree::from_piece(
        &NonEmpty::<&str>::new("a")
            .unwrap()
            .with(NonEmpty::<&str>::new("b").unwrap().with("c"))
            .into_context(),
    );
    assert_eq!(nested.to_string(), "a / (b / c)");
    assert!(matches!(nested, ContextTree::List(ref parts) if parts.len() == 2));
    assert!(!nested.has_placeholder());
    let with = ContextTree::List(vec![
        nested,
        ContextTree::Placeholder(Placeholder::of::<u64>()),
    ]);
    assert!(with.has_placeholder());
    let one = ContextTree::List(vec![ContextTree::Placeholder(Placeholder::of::<u64>())]);
    assert_eq!(one.to_string(), "({context: u64})");
}

#[test]
fn placeholders_show_their_name_type_kind_and_optionality() {
    assert_eq!(Placeholder::of::<u64>().to_string(), "{context: u64}");
    assert_eq!(Placeholder::scope::<u64>().to_string(), "{scope: u64}");
    assert_eq!(Placeholder::bind::<u128>().to_string(), "{bind: u128}");
    assert_eq!(Placeholder::bind::<u128>().kind(), Kind::Bind);
    assert_eq!(
        Placeholder::optional("scope", "CallerContext").to_string(),
        "{scope?: CallerContext}"
    );
    assert_eq!(
        Placeholder::from_plaintext("column", "Identifier").to_string(),
        "{column: Identifier, from the plaintext}"
    );
    let placeholder = Placeholder::from_plaintext("column", "Identifier");
    assert_eq!(placeholder.name(), "column");
    assert_eq!(placeholder.type_name(), "Identifier");
    assert!(!placeholder.is_optional());
    assert_eq!(placeholder.supplier(), Supplier::Plaintext);
    assert_eq!(placeholder.kind(), Kind::Scope);
    let renamed = Placeholder::scope::<u64>().renamed("tenant").as_optional();
    assert_eq!(renamed.to_string(), "{tenant?: u64}");
    assert_eq!(renamed.supplier(), Supplier::Caller);
}

fn own() -> ContextPiece<'static> {
    NonEmpty::<&str>::new("users")
        .unwrap()
        .with("email")
        .into_context()
        .into_owned()
}

#[test]
fn a_leaf_under_a_known_context_shows_the_caller_as_an_extension() {
    let leaf = substitute(caller_leaf(), &Shape::under(own()));
    let alone = resolve(leaf.clone(), CallerShape::none());
    assert_eq!(alone.to_string(), "context: users / email\n");
    let extended = resolve(leaf, CallerShape::scope(Placeholder::of::<u64>()));
    assert_eq!(
        extended.to_string(),
        "context: (users / email) / {context: u64}\n"
    );
}

#[test]
fn a_binding_shows_a_query_context_and_a_stored_context() {
    let leaf = substitute(caller_leaf(), &Shape::under(own()));
    let bound = resolve(
        leaf.clone(),
        CallerShape::both(Placeholder::scope::<u64>(), Placeholder::bind::<u128>()),
    );
    assert_eq!(
        bound.to_string(),
        "query context:  (users / email) / {scope: u64}\n\
             stored context: ((users / email) / {scope: u64}) / {bind: u128}\n"
    );
    let single = bound.single().unwrap();
    assert!(single.has_binding());
    assert_eq!(single.query().to_string(), "(users / email) / {scope: u64}");
    let bind_only = resolve(leaf, CallerShape::bind(Placeholder::bind::<u128>()));
    assert_eq!(
        bind_only.to_string(),
        "query context:  users / email\nstored context: (users / email) / {bind: u128}\n"
    );
}

#[test]
fn a_record_names_the_callers_parts() {
    let leaf = substitute(
        substitute(caller_leaf(), &Shape::under(own())),
        &Shape::named_caller(Some("tenant"), Some("row")),
    );
    let shown = resolve(
        leaf,
        CallerShape::both(Placeholder::scope::<u64>(), Placeholder::bind::<u128>()),
    );
    assert_eq!(
        shown.to_string(),
        "query context:  (users / email) / {tenant: u64}\n\
             stored context: ((users / email) / {tenant: u64}) / {row: u128}\n"
    );
}

#[test]
fn stored_parts_come_before_the_callers() {
    let leaf = substitute(
        substitute(caller_leaf(), &Shape::under(own())),
        &Shape::stored_parts(Some(("tenant", "u64".to_owned())), None),
    );
    let shown = resolve(leaf, CallerShape::bind(Placeholder::bind::<u128>()));
    assert_eq!(
        shown.to_string(),
        "query context:  (users / email) / {tenant: u64, from the plaintext}\n\
             stored context: ((users / email) / {tenant: u64, from the plaintext}) / {bind: u128}\n"
    );
}

#[test]
fn a_known_extension_nests_each_part_to_the_left() {
    let leaf = substitute(caller_leaf(), &Shape::under(own()));
    let none = resolve_under(leaf.clone(), &DeclaredContext::default());
    assert_eq!(none.to_string(), "context: users / email\n");
    let two = resolve_under(
        leaf.clone(),
        &DeclaredContext::default()
            .with(7u64)
            .with(NonEmpty::<&str>::new("eu").unwrap()),
    );
    assert_eq!(two.to_string(), "context: ((users / email) / 7u64) / eu\n");
    let bound = resolve_under(
        leaf,
        &DeclaredContext::default().with(Scope::new(7u64).bind(9u128)),
    );
    assert_eq!(
        bound.to_string(),
        "query context:  (users / email) / 7u64\nstored context: ((users / email) / 7u64) / 9u128\n"
    );
}

#[test]
fn a_nested_record_prefixes_the_names_of_its_fields() {
    let leaves = name(name(caller_leaf(), "email"), "owner");
    let contexts = resolve(leaves, CallerShape::scope(Placeholder::of::<u64>()));
    assert_eq!(contexts.fields()[0].name(), Some("owner.email"));
}

#[test]
fn leaves_with_one_name_and_one_context_collapse() {
    let piece = ContextPiece::Text(Cow::Borrowed("users"));
    let mut leaves = substitute(caller_leaf(), &Shape::under(piece.clone()));
    leaves.extend(substitute(caller_leaf(), &Shape::under(piece)));
    let contexts = resolve(name(leaves, "email"), CallerShape::none());
    assert_eq!(contexts.fields().len(), 1);
    assert_eq!(contexts.to_string(), "email\n  context: users\n");
}

#[test]
fn contexts_are_read_by_field_name() {
    let leaves = name(caller_leaf(), "email");
    let contexts = resolve(leaves, CallerShape::scope(Placeholder::of::<u64>()));
    assert_eq!(contexts.fields().len(), 1);
    assert_eq!(contexts.fields()[0].name(), Some("email"));
    let expected = LeafContext::one(ContextTree::Placeholder(Placeholder::of::<u64>()));
    assert_eq!(contexts.get("email"), Some(&expected));
    assert_eq!(contexts.get("name"), None);
    assert!(contexts.single().is_none());
    assert!(!contexts.is_empty());

    let unnamed = resolve(caller_leaf(), CallerShape::scope(Placeholder::of::<u64>()));
    assert_eq!(unnamed.single(), Some(&expected));
    assert_eq!(unnamed.fields()[0].name(), None);

    let none = resolve(Vec::new(), CallerShape::none());
    assert!(none.is_empty());
    assert_eq!(none.to_string(), "no field is sealed or indexed\n");
}

#[test]
fn a_caller_that_supplies_nothing_leaves_a_bare_leaf_as_the_unit_context() {
    let contexts = resolve(caller_leaf(), CallerShape::none());
    assert_eq!(contexts.to_string(), "context: ()\n");
}

#[test]
fn the_supplied_context_of_each_input_is_what_the_caller_passes() {
    assert_eq!(NoCallerContext::supplies(), CallerShape::none());
    assert_eq!(DeclaredScopes::supplies(), CallerShape::none());
    assert_eq!(
        DeclaredContext::supplies(),
        CallerShape::scope(Placeholder::optional("scope", "CallerContext"))
    );
    assert_eq!(
        RequiredContext::<u64>::supplies(),
        CallerShape::scope(Placeholder::required("context", "u64"))
    );
    assert_eq!(
        RequiredContext::<Scope<u64>>::supplies(),
        CallerShape::scope(Placeholder::scope::<u64>())
    );
    assert_eq!(
        RequiredContext::<Parts<Scope<u64>, Bind<u128>>>::supplies(),
        CallerShape::both(Placeholder::scope::<u64>(), Placeholder::bind::<u128>())
    );
    assert_eq!(
        RequiredContext::<Parts<Option<Scope<u64>>, Bind<u128>>>::supplies(),
        CallerShape::both(Placeholder::scope::<u64>(), Placeholder::bind::<u128>())
    );
    assert_eq!(
        OptionalContext::<Parts<Option<Scope<u64>>, crate::context::NoBind>>::supplies(),
        CallerShape::scope(Placeholder::scope::<u64>().as_optional())
    );
    assert_eq!(
        OptionalContext::<u64>::supplies(),
        CallerShape::scope(Placeholder::optional("context", "u64"))
    );
    assert_eq!(
        CallerContext::supplies(),
        CallerShape::scope(Placeholder::required("context", "CallerContext"))
    );
    assert_eq!(
        AeadContext::supplies(),
        CallerShape::scope(Placeholder::required("context", "AeadContext"))
    );
    let shape = RequiredContext::<Bind<u128>>::supplies();
    assert!(shape.scope_placeholder().is_none());
    assert_eq!(
        shape.bind_placeholder().map(Placeholder::kind),
        Some(Kind::Bind)
    );
}

#[test]
fn a_label_placeholder_joins_the_identity_it_is_given() {
    let with = substitute(
        caller_leaf(),
        &Shape::under_label(Placeholder::required("context", "Label"), Some("email")),
    );
    assert_eq!(
        resolve(with, CallerShape::none()).to_string(),
        "context: {context: Label} / email\n"
    );
    let without = substitute(
        caller_leaf(),
        &Shape::under_label(Placeholder::required("context", "Label"), None),
    );
    assert_eq!(
        resolve(without, CallerShape::none()).to_string(),
        "context: {context: Label}\n"
    );
}

#[test]
fn call_contexts_list_each_distinct_context_once() {
    let a = "users".into_context().into_owned();
    let b = "orders".into_context().into_owned();
    let call = CallContexts::from_pieces(
        &[
            (a.clone(), a.clone()),
            (a.clone(), a.clone()),
            (b.clone(), b),
        ],
        false,
    );
    assert_eq!(call.contexts().len(), 2);
    assert_eq!(call.to_string(), "context: users\ncontext: orders\n");
    assert!(call.single().is_none());
    assert!(!call.is_empty());

    let one = CallContexts::from_pieces(&[(a.clone(), a.clone())], false);
    assert_eq!(
        one.single(),
        Some(&LeafContext::one(ContextTree::Part(a.clone())))
    );

    let bound = CallContexts::from_pieces(
        &[(
            a.clone(),
            ContextPiece::List(vec![a.clone(), ContextPiece::U128(9)]),
        )],
        false,
    );
    assert_eq!(
        bound.to_string(),
        "query context:  users\nstored context: users / 9u128\n"
    );
    assert!(bound.single().unwrap().has_binding());
    // A leaf context prints on its own as it prints in the call.
    assert_eq!(
        bound.single().unwrap().to_string(),
        "query context:  users\nstored context: users / 9u128\n"
    );
    assert_eq!(
        LeafContext::one(ContextTree::from_piece(&a)).to_string(),
        "context: users\n"
    );
    // A ciphertext sealed under the same stored context is the other
    // half of that field, not a context of its own.
    let stored = ContextPiece::List(vec![a.clone(), ContextPiece::U128(9)]);
    let with_ciphertext = CallContexts::from_pieces(
        &[(stored.clone(), stored.clone()), (a.clone(), stored)],
        false,
    );
    assert_eq!(with_ciphertext, bound);

    let none = CallContexts::from_pieces(&[], false);
    assert!(none.is_empty());
    assert!(none.single().is_none());
    assert!(!none.has_failed());
    assert_eq!(
        none.to_string(),
        "no context: the call seals and indexes nothing\n"
    );
    let failed = CallContexts::from_pieces(&[], true);
    assert!(failed.has_failed());
    assert_eq!(
        failed.to_string(),
        "no context: the call has failed; await it for the error\n"
    );
}

/// A caller shape names the placeholders it holds, and only those.
#[test]
fn a_caller_shape_holds_its_placeholders() {
    let none = CallerShape::none();
    assert!(none.scope_placeholder().is_none());
    assert!(none.bind_placeholder().is_none());
    let scope = CallerShape::scope(Placeholder::scope::<u64>());
    assert_eq!(
        scope.scope_placeholder().map(Placeholder::to_string),
        Some("{scope: u64}".to_owned())
    );
    assert!(scope.bind_placeholder().is_none());
    let bind = CallerShape::bind(Placeholder::bind::<u128>());
    assert!(bind.scope_placeholder().is_none());
    assert_eq!(
        bind.bind_placeholder().map(Placeholder::to_string),
        Some("{bind: u128}".to_owned())
    );
    let both = CallerShape::both(Placeholder::scope::<u64>(), Placeholder::bind::<u128>());
    assert!(both.scope_placeholder().is_some() && both.bind_placeholder().is_some());
}
