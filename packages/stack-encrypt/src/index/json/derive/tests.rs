use super::*;

/// A sealed root is sealed only if opening reads it back: each of its
/// numbers must be one by the rules opening parses the root with.
#[test]
fn a_number_opens_when_it_is_a_64_bit_integer_or_a_double() {
    for text in [
        "0",
        "-1",
        "18446744073709551615",
        "-9223372036854775808",
        "1.5e3",
        "1e308",
    ] {
        assert!(number_text_opens(text), "{text} opens");
    }
    // What a `Value` can hold with serde_json's `arbitrary_precision`,
    // and text that is not one number.
    for text in [
        "123456789012345678901234567890",
        "18446744073709551616",
        "1e400",
        "",
        "1 2",
        "\"1\"",
        "[1]",
        "null",
    ] {
        assert!(!number_text_opens(text), "{text:?} does not open");
    }
}

#[test]
fn every_number_is_checked_at_any_depth() {
    use serde_json::json;
    let not_two = |number: &serde_json::Number| number.as_u64() != Some(2);
    for value in [
        json!(null),
        json!("2"),
        json!(1),
        json!([1, 3]),
        json!({"a": [1, {"b": 3.5}], "c": "x"}),
    ] {
        assert!(every_number(&value, &not_two), "{value} holds no 2");
    }
    for value in [
        json!(2),
        json!([1, 2]),
        json!({"a": 1, "b": 2}),
        json!({"a": [1, {"b": [3, 2]}]}),
        json!([{"a": 2}, 1]),
    ] {
        assert!(!every_number(&value, &not_two), "{value} holds a 2");
    }
}

/// The text of the widest numbers is the number's own, and fits the
/// buffer it is written to.
#[test]
fn a_numbers_text_is_written_without_growing() {
    for text in [
        f64::MIN.to_string(),
        f64::MIN_POSITIVE.to_string(),
        u64::MAX.to_string(),
        i64::MIN.to_string(),
        "0".to_owned(),
    ] {
        let number: serde_json::Number = text.parse().unwrap();
        let written = number_text(&number).expect("a number writes");
        assert_eq!(*written, number.to_string());
        assert!(written.len() <= NUMBER_TEXT_LEN, "{number}");
        assert_eq!(written.capacity(), NUMBER_TEXT_LEN, "{number} did not grow");
        assert!(number_text_opens(&written), "{number} opens");
    }
}
use serde_json::json;
use vitaminc_prf::PrfKeyInit;

fn prf() -> HmacSha256Prf {
    HmacSha256Prf::new(Protected::new([7; 32]))
}

fn open_root() -> JsonOptions {
    JsonOptions {
        sealed_root: false,
        ..JsonOptions::new()
    }
}

fn rng() -> SafeRand {
    SafeRand::from_controlled_seed(Protected::new([5; 32]))
}

/// The walk of `value` and the terms derived from it, as sealing makes
/// them.
fn walk(
    value: &Value,
    options: &JsonOptions,
    prf: &HmacSha256Prf,
    context: &Context<'_>,
    rng: &mut SafeRand,
) -> Result<Walked, TermError> {
    TermInputs::walk(value, options, rng)?.derive(prf, context)
}

fn terms(value: &Value, options: &JsonOptions) -> JsonTerms {
    walk(
        value,
        options,
        &prf(),
        &Context::from_encoded(b"users/profile"),
        &mut rng(),
    )
    .unwrap()
    .terms
}

/// The wiped framing is byte for byte the PAE vitaminc writes, so a
/// value selector does not move.
#[test]
fn the_wiped_framing_is_vitamincs_pae() {
    for pieces in [
        vec![],
        vec![&b""[..]],
        vec![&b"a"[..], &b""[..], &b"key name"[..]],
        vec![&[7u8; 16][..], &b"x".repeat(300)[..]],
    ] {
        let wiped = pae_wiped(&pieces);
        assert_eq!(&wiped[..], Context::pae(&pieces).as_bytes());
        assert_eq!(wiped.len(), wiped.capacity(), "sized before it is written");
    }
}

#[test]
fn numbers_canonicalise_by_value() {
    let n = |text: &str| -> Number { text.parse().unwrap() };
    assert_eq!(canonical_number(&n("2")), canonical_number(&n("2.0")));
    assert_eq!(canonical_number(&n("0")), canonical_number(&n("-0.0")));
    assert_ne!(canonical_number(&n("2")), canonical_number(&n("2.5")));
    assert_ne!(canonical_number(&n("1")), canonical_number(&n("-1")));
    assert_eq!(
        canonical_number(&n("18446744073709551615")),
        canonical_number(&n("18446744073709551615"))
    );
    // A value selector is stored, so where an integral float stops
    // reading as an integer is part of the stored form: below 1e38 it
    // is the `i128`, from 1e38 up the `f64`.
    assert_eq!(canonical_number(&n("9.9e37"))[0], b'i');
    assert_eq!(canonical_number(&n("1e38"))[0], b'f');
    assert_eq!(canonical_number(&n("-1e38"))[0], b'f');
}

#[test]
fn the_terms_name_a_node_by_its_path() {
    let t = terms(&json!({"a": [1, {"b": 2}]}), &JsonOptions::default());
    // $, $.a, $.a[0], $.a[1], $.a[1].b
    assert_eq!(t.len(), 5);
    assert!(!t.is_empty());
    let at = |path: &str| t.selector(&JsonPath::parse(path).unwrap());
    assert_eq!(at("$.a[1].b"), Some(JsonSelector(t.nodes()[4].s)));
    assert_eq!(at("$.a"), Some(JsonSelector(t.nodes()[1].s)));
    assert_eq!(at("$.a[0]"), at("$.a[1]"), "every element shares one");
    assert_eq!(at("$.c"), None, "no node there");
    assert_eq!(at("$.a[2]"), None, "no third element");
}

#[test]
fn the_terms_print_neither_key_names_nor_tokens() {
    let t = terms(
        &json!({"alice@example.com": {"ssn": "123"}}),
        &JsonOptions::default(),
    );
    let printed = format!("{t:?}");
    assert_eq!(printed, "JsonTerms { nodes: 3, .. }");
    assert!(!printed.contains("alice"));
}

#[test]
fn every_element_of_an_array_shares_a_selector_and_values_do_not() {
    let t = terms(&json!({"a": [1, 2, 1]}), &JsonOptions::default());
    let nodes = t.nodes();
    assert_eq!(nodes.len(), 5);
    assert_eq!(nodes[2].s, nodes[3].s);
    assert_eq!(nodes[2].s, nodes[4].s);
    assert_eq!(nodes[2].vs, nodes[4].vs, "equal values at one path");
    assert_ne!(nodes[2].vs, nodes[3].vs);
}

#[test]
fn every_node_has_a_token_and_only_what_chains_has_an_ordinal() {
    let sealed = terms(&json!({"a": {"b": 1}}), &JsonOptions::default());
    let open = terms(&json!({"a": {"b": 1}}), &open_root());
    let root = prf16(
        &prf(),
        TOKEN_DOMAIN,
        &Context::from_encoded(b"users/profile"),
        &[],
    )
    .unwrap();
    assert_eq!(
        sealed.nodes()[0].token,
        root,
        "the sealed root's token is the PRF of `$`"
    );
    assert_eq!(open.nodes()[0].token, root, "and so is the open root's");
    assert!(
        sealed.nodes()[1].ordinal.is_none(),
        "a head chains from nothing under the sealed root"
    );
    assert!(
        sealed.nodes()[2].ordinal.is_some(),
        "below a head, everything chains"
    );
    assert!(
        open.nodes()[1].ordinal.is_some(),
        "under an open root, a top-level field chains"
    );
    assert_eq!(
        open.nodes()[1].token,
        member_token(&root, &open.nodes()[1].s),
        "a top-level field under an open root is a member of the root"
    );
    // The chain below a head is the same rule either way, but the heads
    // differ: one is a PRF of the path, the other a hash under the
    // root's token.
    assert_ne!(
        sealed.nodes()[1].token,
        open.nodes()[1].token,
        "the heads differ"
    );
    assert_eq!(
        sealed.nodes()[2].token,
        member_token(&sealed.nodes()[1].token, &sealed.nodes()[2].s),
        "a member's token is one hash under its parent's"
    );
}

fn key_for(options: &JsonOptions, path: &str, bound: u32) -> Result<JsonSubtreeKey, TermError> {
    subtree_key_for(
        Selectors::for_tests(),
        options,
        &JsonPath::parse(path).unwrap(),
        bound,
    )
}

fn node<'t>(t: &'t JsonTerms, path: &str) -> &'t TermNode {
    t.nodes()
        .iter()
        .find(|n| n.positional == JsonPath::parse(path).unwrap())
        .unwrap_or_else(|| panic!("the document has {path}"))
}

/// The `Debug` of a term node masks its path, its selectors, its token, and
/// its ordering term. A key name is plaintext. A token is a capability.
#[test]
fn a_term_nodes_debug_shows_its_place_and_masks_the_rest() {
    let options = JsonOptions::default()
        .ordering(["$.salary"])
        .expect("the path should order");
    let t = terms(&json!({"salary": 90000}), &options);
    let salary = node(&t, "$.salary");
    let op = salary
        .op
        .as_ref()
        .expect("an ordered leaf should have an ordering term");

    let shown = format!("{salary:?}");

    assert_eq!(
        shown,
        format!(
            "stack_encrypt::index::json::derive::TermNode {{ positional: \"***\", s: \"***\", \
             vs: \"***\", token: \"***\", op: \"***\", parent: {:?}, ordinal: {:?}, \
             element: None, container_element: false }}",
            salary.parent, salary.ordinal
        ),
        "Debug should show the parent, the ordinal, and the element, and mask the rest"
    );
    assert!(
        !shown.contains("salary"),
        "Debug should not show a key name: {shown}"
    );
    for bytes in [&salary.s[..], &salary.vs[..], &salary.token[..], &op[..]] {
        let hex: String = bytes.iter().map(|byte| format!("{byte:02x}")).collect();
        assert!(
            !shown.contains(&hex),
            "Debug should not show the bytes in hex: {shown}"
        );
        assert!(
            !shown.contains(&format!("{bytes:?}")),
            "Debug should not show the bytes as a list: {shown}"
        );
    }
}

mod given_a_path_with_no_wildcard {
    use super::*;

    #[test]
    fn the_key_sends_exactly_the_token_of_the_node_at_the_path() {
        let value = json!({"a": {"b": [1, {"c": 2}], "": {"$": [[3]]}}, "l": [[0], 1]});
        for options in [JsonOptions::default(), open_root()] {
            let t = terms(&value, &options);
            for path in [
                "$",
                "$.a",
                "$.a.b",
                "$.a.b[0]",
                "$.a.b[1]",
                "$.a.b[1].c",
                "$.l",
                "$.l[0]",
                "$.l[0][0]",
                "$.l[1]",
                r#"$.a[""]"#,
                r#"$.a[""]["$"][0][0]"#,
            ] {
                let key = key_for(&options, path, 64).unwrap();
                assert_eq!(
                    key.token_bytes(),
                    [node(&t, path).token],
                    "{path} under {options:?}: one token, the node's own"
                );
                assert!(
                    key.probes().is_empty(),
                    "{path}: no probe without a wildcard"
                );
            }
        }
    }

    #[test]
    fn the_root_is_a_read_under_the_sealed_root_too() {
        let key = key_for(&JsonOptions::default(), "$", 64).unwrap();
        assert_eq!(key.reads.len(), 1, "one token");
        assert_eq!(key.reads[0].path, JsonPath::root(), "the root's");
    }

    #[test]
    fn a_position_past_postgres_integer_is_refused_not_sent() {
        for path in [
            "$.a.b[2147483648]",
            "$.a[2147483648]",
            "$[2147483648]",
            "$.a[4294967296]",
        ] {
            assert!(
                matches!(
                    key_for(&JsonOptions::default(), path, 64),
                    Err(TermError::JsonTooWide)
                ),
                "{path}: no stored document has an element there"
            );
        }
        let last = key_for(&JsonOptions::default(), "$.a.b[2147483647]", 64).unwrap();
        assert_eq!(
            last.reads.len(),
            1,
            "the last position PostgreSQL's integer holds"
        );
        assert_eq!(fit_ordinal(i32::MAX.unsigned_abs()).unwrap(), 2_147_483_647);
        assert!(matches!(
            fit_ordinal(2_147_483_648_u64),
            Err(TermError::JsonTooWide)
        ));
    }

    #[test]
    fn a_path_deeper_than_any_document_is_refused() {
        let deepest = format!("${}", "[0]".repeat(MAX_DEPTH));
        assert!(
            key_for(&JsonOptions::default(), &deepest, 64).is_ok(),
            "the deepest path a sealed document has"
        );
        let deeper = format!("${}", "[0]".repeat(MAX_DEPTH + 1));
        assert!(
            matches!(
                key_for(&JsonOptions::default(), &deeper, 64),
                Err(TermError::JsonTooDeep)
            ),
            "one step deeper names no node of any document"
        );
    }
}

mod given_a_path_with_a_wildcard {
    use super::*;

    #[test]
    fn the_key_sends_each_position_below_the_bound_and_a_probe_at_it() {
        let t = terms(
            &json!({"a": [{"b": 1}, {"b": 2}, {"b": 3}]}),
            &JsonOptions::default(),
        );
        let key = key_for(&JsonOptions::default(), "$.a[*].b", 2).unwrap();
        let paths: Vec<String> = key.reads.iter().map(|r| r.path.to_string()).collect();
        assert_eq!(
            paths,
            ["$.a[0].b", "$.a[1].b", "$.a[2]"],
            "N + 1, in document order"
        );
        assert_eq!(key.probes(), [2], "the probe last, the element itself");
        assert_eq!(key.bound(), 2);
        for read in &key.reads {
            assert_eq!(
                read.token,
                node(&t, &read.path.to_string()).token,
                "{}: the token the stored node carries",
                read.path
            );
        }
    }

    #[test]
    fn nested_wildcards_multiply() {
        for bound in [0, 1, 3, 64] {
            let key = key_for(&JsonOptions::default(), "$.a[*].b[*]", bound).unwrap();
            let n = bound as usize;
            assert_eq!(key.reads.len(), n * n + n + 1, "N² + N + 1 at N = {bound}");
            assert_eq!(key.probes().len(), n + 1, "N inner probes and one outer");
            assert_eq!(
                key.reads.last().map(|r| r.path.to_string()),
                Some(format!("$.a[{bound}]")),
                "the outer probe last"
            );
            let mut tokens: Vec<Tag> = key.token_bytes();
            tokens.sort_unstable();
            tokens.dedup();
            assert_eq!(tokens.len(), key.reads.len(), "every token distinct");
        }
    }

    #[test]
    fn a_wildcard_head_expands_under_the_sealed_root() {
        let t = terms(&json!([{"x": 1}, {"x": 2}]), &JsonOptions::default());
        let key = key_for(&JsonOptions::default(), "$[*].x", 2).unwrap();
        let paths: Vec<String> = key.reads.iter().map(|r| r.path.to_string()).collect();
        assert_eq!(paths, ["$[0].x", "$[1].x", "$[2]"]);
        assert_eq!(key.reads[0].token, node(&t, "$[0].x").token, "below a head");
        assert_eq!(
            key.reads[2].token,
            prf16(
                &prf(),
                TOKEN_DOMAIN,
                &Context::from_encoded(b"users/profile"),
                &JsonPath::parse("$[2]").unwrap().token_bytes().unwrap(),
            )
            .unwrap(),
            "the probe is the head at the bound"
        );
    }

    #[test]
    fn an_expansion_past_the_token_limit_is_refused() {
        assert_eq!(
            read_tokens(2, 64),
            Some(4_161),
            "two levels at the default bound"
        );
        assert_eq!(read_tokens(2, 90), Some(8_191), "two levels at 90");
        assert_eq!(read_tokens(2, 91), None, "two levels at 91 is past 8,192");
        assert_eq!(
            read_tokens(3, 64),
            None,
            "three levels at the default bound"
        );
        assert_eq!(
            read_tokens(0, u32::MAX),
            Some(1),
            "no wildcard is one token"
        );
        assert_eq!(read_tokens(1, 8_191), Some(8_192), "the limit itself");
        assert_eq!(read_tokens(1, 8_192), None, "one past the limit");
        assert!(
            matches!(
                key_for(&JsonOptions::default(), "$.a[*].b[*].c[*]", 64),
                Err(TermError::JsonWildcardTooWide)
            ),
            "refused before any token is derived"
        );
        assert!(
            matches!(
                key_for(&JsonOptions::default(), "$.a[*]", 2_147_483_648),
                Err(TermError::JsonWildcardTooWide)
            ),
            "a bound past PostgreSQL's integer is past the token cap first"
        );
        let unused = key_for(&JsonOptions::default(), "$.a.b", u32::MAX).unwrap();
        assert_eq!(
            unused.reads.len(),
            1,
            "a path with no wildcard uses no bound, so any bound is taken"
        );
    }
}

#[test]
fn a_hit_takes_the_rule_its_self_tag_matches() {
    let iv = [3; 16];
    let parent = [5; 16];
    let s = [6; 16];
    let entry = |x: crate::index::json::SelfTag| JsonEntry {
        s,
        c: vec![],
        x,
        p: None,
        op: None,
    };
    let member = member_token(&parent, &s);
    let element = element_token(&parent, &s, 2);
    assert_eq!(
        hit_token(&iv, &parent, &entry(self_tag(&iv, &member)), 2),
        Some(member)
    );
    assert_eq!(
        hit_token(&iv, &parent, &entry(self_tag(&iv, &element)), 2),
        Some(element)
    );
    assert_eq!(
        hit_token(&iv, &parent, &entry(self_tag(&iv, &element)), 3),
        None,
        "the element rule takes the hit's own ordinal"
    );
    assert_eq!(
        hit_token(&iv, &parent, &entry([0; 8]), 2),
        None,
        "neither rule"
    );
    assert_ne!(
        member,
        element_token(&parent, &s, 0),
        "a member is never an element"
    );
    assert_ne!(
        self_tag(&iv, &member),
        self_tag(&[4; 16], &member),
        "salted by the iv"
    );
}

/// A member's token is the same in every row, whatever its siblings:
/// the property the change exists for, and what makes a read of
/// `$.a.b` send `$.a.b`'s token alone.
mod given_random_documents {
    use super::*;
    use proptest::prelude::*;

    fn key_name() -> impl Strategy<Value = String> {
        prop_oneof![
            Just(String::new()),
            Just("0".to_owned()),
            Just("a.b".to_owned()),
            Just("[*]".to_owned()),
            Just("$".to_owned()),
            Just("\"\\".to_owned()),
            Just("é✓".to_owned()),
            "[a-d]{1,3}",
        ]
    }

    fn siblings() -> impl Strategy<Value = Vec<(String, i64)>> {
        prop::collection::vec((key_name(), any::<i64>()), 0..12)
    }

    proptest! {
        #[test]
        fn a_members_token_ignores_its_siblings(
            left in siblings(),
            right in siblings(),
            sealed in any::<bool>(),
        ) {
            let options = JsonOptions { sealed_root: sealed, ..JsonOptions::new() };
            let row = |siblings: &[(String, i64)], b: Value| {
                let mut a: Map<String, Value> = siblings
                    .iter()
                    .filter(|(k, _)| k != "b" && k != "c")
                    .map(|(k, v)| (k.clone(), json!(v)))
                    .collect();
                let _ = a.insert("b".into(), b);
                terms(&json!({"a": a, "z": 1}), &options)
            };
            let one = row(&left, json!({"c": 1}));
            let two = row(&right, json!([true]));
            prop_assert_eq!(node(&one, "$.a.b").token, node(&two, "$.a.b").token);
            let key = key_for(&options, "$.a.b", 64).unwrap();
            prop_assert_eq!(key.token_bytes(), vec![node(&one, "$.a.b").token]);
            prop_assert_ne!(node(&one, "$.a.b").token, node(&one, "$.a.b.c").token);
            let c = key_for(&options, "$.a.c", 64).unwrap();
            prop_assert_ne!(c.token_bytes(), key.token_bytes(), "$.a.b and $.a.c differ");
        }

        #[test]
        fn element_tokens_differ_by_index_and_from_every_member(
            len in 1usize..20,
            keys in prop::collection::btree_set(key_name(), 0..8),
        ) {
            let options = JsonOptions::default();
            let array = terms(&json!({"a": vec![0; len]}), &options);
            let object: Map<String, Value> = keys.iter().map(|k| (k.clone(), json!(0))).collect();
            let object = terms(&json!({"a": object}), &options);
            let mut elements: Vec<Tag> = (0..len)
                .map(|i| node(&array, &format!("$.a[{i}]")).token)
                .collect();
            for member in object.nodes().iter().skip(2) {
                prop_assert!(!elements.contains(&member.token), "a member is never an element");
            }
            elements.sort_unstable();
            elements.dedup();
            prop_assert_eq!(elements.len(), len, "every index its own token");
        }

        #[test]
        fn every_concrete_path_the_document_has_keys_its_own_token(
            value in arbitrary_json(),
            sealed in any::<bool>(),
        ) {
            let options = JsonOptions { sealed_root: sealed, ..JsonOptions::new() };
            let t = terms(&value, &options);
            for n in t.nodes() {
                let key = subtree_key_for(Selectors::for_tests(), &options, &n.positional, 4).unwrap();
                prop_assert_eq!(key.token_bytes(), vec![n.token], "{}", n.positional);
            }
        }
    }

    proptest! {
        /// A query sent in a shuffled order matches exactly the stored
        /// selector sets the query in the walk's order matched, stored
        /// in either order: `jsonb @>` is set containment over arrays.
        #[test]
        fn a_shuffled_query_matches_what_the_unshuffled_one_did(
            stored in arbitrary_json(),
            asked in arbitrary_json(),
            seed in any::<[u8; 32]>(),
        ) {
            let options = JsonOptions::default();
            let selectors = |value: &Value| group_of(terms(value, &options).nodes(), None);
            let mut rng = SafeRand::from_controlled_seed(Protected::new(seed));
            let walked = selectors(&asked);
            let mut shuffled = walked.clone();
            shuffled.shuffle(&mut rng);
            let mut stored_shuffled = selectors(&stored);
            stored_shuffled.shuffle(&mut rng);
            prop_assert_eq!(&shuffled, &walked, "one query, as sets");
            for target in [selectors(&stored), stored_shuffled] {
                prop_assert_eq!(target.contains(&shuffled), target.contains(&walked));
            }
            prop_assert!(selectors(&asked).contains(&shuffled), "a query's set contains itself in any order");
        }
    }

    /// Small documents over the keys that stress the path encoding.
    pub(super) fn arbitrary_json() -> impl Strategy<Value = Value> {
        let leaf = prop_oneof![
            Just(Value::Null),
            any::<bool>().prop_map(Value::Bool),
            any::<i64>().prop_map(|n| json!(n)),
            Just(json!(2.0)),
            Just(json!(-0.0)),
            "[a-z]{0,4}".prop_map(Value::String),
        ];
        leaf.prop_recursive(4, 32, 5, |inner| {
            prop_oneof![
                prop::collection::vec(inner.clone(), 0..5).prop_map(Value::Array),
                prop::collection::btree_map(key_name(), inner, 0..5)
                    .prop_map(|m| Value::Object(m.into_iter().collect())),
            ]
        })
    }
}

#[test]
fn a_root_scalar_carries_its_element_selectors_as_alt() {
    let scalar = terms(&json!("a"), &JsonOptions::default());
    let array = terms(&json!(["a"]), &JsonOptions::default());
    assert_eq!(
        scalar.alt(),
        Some((array.nodes()[1].s, array.nodes()[1].vs)),
        "the alt pair is the stored array element's"
    );
    assert!(terms(&json!({}), &JsonOptions::default()).alt().is_none());
}

#[test]
fn container_elements_group_what_sits_inside_them() {
    let t = terms(&json!({"a": [{"x": 1}, 2, [3]]}), &JsonOptions::default());
    let nodes = t.nodes();
    // $, $.a, $.a[0], $.a[0].x, $.a[1], $.a[2], $.a[2][0]
    assert!(nodes[2].container_element);
    assert_eq!(nodes[3].element, Some(2));
    assert!(
        !nodes[4].container_element,
        "a scalar element groups nothing"
    );
    assert_eq!(nodes[4].element, None);
    assert!(nodes[5].container_element);
    assert_eq!(nodes[6].element, Some(5));
}

/// An object's members get a random permutation of `0..n` as their
/// ordinals, drawn afresh for every object: the same object sealed
/// twice gets two.
#[test]
fn member_ordinals_are_a_random_permutation_per_object() {
    let map: Map<String, Value> = ["a", "b", "c", "d", "e", "f"]
        .iter()
        .map(|k| (k.to_string(), json!(1)))
        .collect();
    let mut rng = rng();
    let ordinals = member_ordinals(&map, &mut rng).unwrap();
    let mut seen: Vec<u32> = ordinals.values().copied().collect();
    seen.sort_unstable();
    assert_eq!(seen, [0, 1, 2, 3, 4, 5], "a permutation of 0..n");
    assert_eq!(ordinals.len(), map.len(), "every member has one");
    let again = member_ordinals(&map, &mut rng).unwrap();
    assert_ne!(
        ordinals, again,
        "the same object drawn twice (with overwhelming probability)"
    );
}

/// The plain bytes of a node's encoding, for the test to inspect.
fn bytes(plain: &Protected<Vec<u8>>) -> Vec<u8> {
    plain.risky_ref().clone()
}

fn key_of(label: &Label) -> Option<String> {
    match label {
        Label::Key(key) => Some(key.risky_ref().clone()),
        _ => None,
    }
}

#[test]
fn a_node_encodes_and_decodes() {
    for (label, value, kind) in [
        (LabelRef::Root, json!({}), Kind::Object),
        (LabelRef::Key("k"), json!("v"), Kind::String),
        (LabelRef::Index(3), json!(1.5), Kind::Number),
        (LabelRef::Index(0), json!(true), Kind::Bool),
        (LabelRef::Key("n"), Value::Null, Kind::Null),
        (LabelRef::Key("a"), json!([]), Kind::Array),
    ] {
        let opened = decode_node(&encode_node(kind, 2, label, &value)).unwrap();
        match (label, &opened.label) {
            (LabelRef::Root, Label::Root) => {}
            (LabelRef::Index(a), Label::Index(b)) => assert_eq!(a, *b),
            (LabelRef::Key(a), Label::Key(_)) => {
                assert_eq!(key_of(&opened.label).as_deref(), Some(a))
            }
            _ => panic!("{kind:?}: the label changed kind"),
        }
        assert_eq!(opened.kind, kind);
        let scalar = opened.scalar.map(|s| s.risky_unwrap().into_value());
        assert_eq!(scalar, (!kind.is_container()).then_some(value));
        assert_eq!(opened.children, 2);
    }
    assert!(decode_node(&Protected::new(vec![])).is_err());
    assert!(decode_node(&Protected::new(vec![9, 0, 0, 0, 0, 0])).is_err());

    // The empty key is a key: its label is the tag and a zero length,
    // and nothing after it.
    let encoded = encode_node(Kind::Object, 0, LabelRef::Key(""), &json!({}));
    assert_eq!(encoded.risky_ref().len(), 1 + 4 + 1 + 4);
    assert_eq!(
        key_of(&decode_node(&encoded).unwrap().label).as_deref(),
        Some("")
    );
    // The encoding is allocated once at its size: nothing reallocated
    // and left a copy behind.
    for (label, value) in [
        (LabelRef::Key("key"), json!("a string value")),
        (LabelRef::Index(9), json!(-12.25)),
        (LabelRef::Root, json!(false)),
        (LabelRef::Key("z"), Value::Null),
        (LabelRef::Root, json!({"a": 1})),
    ] {
        let plain = encode_node(Kind::of(&value), 0, label, &value);
        let number = match &value {
            Value::Number(n) => Some(Protected::new(n.to_string())),
            _ => None,
        };
        assert_eq!(
            encoded_len(label, &value, number.as_ref()),
            plain.risky_ref().len(),
            "measured before it is written"
        );
        assert_eq!(plain.risky_ref().len(), plain.risky_ref().capacity());
    }
    // Every truncation of a labelled node is refused, not read past.
    let keyed = bytes(&encode_node(
        Kind::Array,
        1,
        LabelRef::Key("key"),
        &json!([]),
    ));
    let indexed = bytes(&encode_node(
        Kind::Object,
        1,
        LabelRef::Index(7),
        &json!({}),
    ));
    let encoded = bytes(&encoded);
    for whole in [&keyed, &indexed, &encoded] {
        for len in 0..whole.len() {
            assert!(
                decode_node(&Protected::new(whole[..len].to_vec())).is_err(),
                "{len} of {whole:?}"
            );
        }
    }
}

#[test]
fn a_sealed_root_plaintext_is_the_document_allocated_once() {
    let value = json!({"a": [1, "two", {"three": null}], "b": "x".repeat(300)});
    let plain = sealed_root_plaintext(&value).unwrap();
    assert_eq!(plain.risky_ref()[0], SEALED_ROOT);
    assert_eq!(
        serde_json::from_slice::<Value>(&plain.risky_ref()[1..]).unwrap(),
        value
    );
    assert_eq!(plain.risky_ref().len(), plain.risky_ref().capacity());
    let opened = decode_node(&plain).unwrap();
    assert!(matches!(opened.label, Label::Root));
    assert_eq!(opened.kind, Kind::Object);
    assert_eq!(
        opened
            .whole
            .map(hand_over)
            .as_ref()
            .map(JsonPlaintext::value),
        Some(&value)
    );
}

#[test]
fn a_key_tag_must_fit_the_header() {
    let value = json!({"a": 1});
    let context = Context::from_encoded(b"users/profile");
    let sealed = |tag_len: usize| {
        let walked = walk(
            &value,
            &JsonOptions::default(),
            &prf(),
            &context,
            &mut rng(),
        )
        .unwrap();
        let key = stack_kms::DataKeyWithTag {
            key: stack_kms::DataKey {
                iv: [1; 16],
                key: [2; 32],
            },
            tag: vec![3; tag_len],
            decryption_policy: None,
        };
        seal(
            walked,
            Some(sealed_root_plaintext(&value).unwrap()),
            Uuid::from_u128(1),
            key,
            &context,
            true,
            SafeRand::from_controlled_seed(Protected::new([0; 32])),
        )
    };
    let longest = usize::from(u16::MAX);
    let doc = sealed(longest).unwrap();
    assert_eq!(doc.header().tag().len(), longest);
    assert_eq!(
        &JsonHeader::from_bytes(&doc.header().to_bytes()).unwrap(),
        doc.header(),
        "the longest tag the field holds round-trips"
    );
    assert!(matches!(sealed(longest + 1), Err(Error::Other(_))));
}

mod given_a_walked_row {
    use super::*;

    fn path(text: &str) -> JsonPath {
        JsonPath::parse(text).unwrap()
    }

    fn key(text: &str) -> Label {
        Label::Key(Protected::new(text.to_owned()))
    }

    #[test]
    fn a_childs_selector_bytes_are_its_paths() {
        let parent = path("$.a[3]").protected_selector_bytes();
        for (label, child) in [(key("b"), "$.a[*].b"), (Label::Index(7), "$.a[*][*]")] {
            let bytes = child_selector_bytes(&parent, &label).expect("a child");
            assert_eq!(
                bytes.risky_ref(),
                &*path(child).selector_bytes(),
                "{child}: the parent's bytes and the child's step"
            );
            assert_eq!(
                bytes.risky_ref().len(),
                bytes.risky_ref().capacity(),
                "{child}: sized before it is written"
            );
        }
        assert!(
            child_selector_bytes(&parent, &Label::Root).is_none(),
            "the root is no node's child"
        );
    }

    #[test]
    fn the_last_step_of_a_path_names_the_label_it_reaches() {
        assert!(names(&path("$.a[2]"), &Label::Index(2)), "the position");
        assert!(!names(&path("$.a[2]"), &Label::Index(1)), "another one");
        assert!(!names(&path("$.a[2]"), &key("2")), "a member");
        assert!(names(&path("$.a.b"), &key("b")), "the member");
        assert!(!names(&path("$.a.b"), &key("c")), "another member");
        assert!(!names(&path("$.a.b"), &Label::Index(0)), "not an element");
        assert!(names(&path("$"), &Label::Root), "the root");
        assert!(!names(&path("$"), &key("a")), "only the root");
        assert!(!names(&path("$.a"), &Label::Root), "the root is no member");
    }

    #[test]
    fn a_childs_token_follows_its_label() {
        let (parent, s) = ([1; 16], [2; 16]);
        assert_eq!(
            labelled_token(&parent, &s, &key("k")),
            Some(member_token(&parent, &s))
        );
        assert_eq!(
            labelled_token(&parent, &s, &Label::Index(3)),
            Some(element_token(&parent, &s, 3))
        );
        assert_eq!(
            labelled_token(&parent, &s, &Label::Root),
            None,
            "the root is no child"
        );
        assert_eq!(
            labelled_token(&parent, &s, &Label::Index(u64::from(u32::MAX) + 1)),
            None,
            "no element sits past u32"
        );
    }

    #[test]
    fn selectors_are_the_ones_the_key_derives_and_compare_by_keyset_and_column() {
        let selectors = Selectors::for_tests();
        let at = |text: &str| {
            prf16(
                &prf(),
                SELECTOR_DOMAIN,
                &Context::from_encoded(b"users/profile"),
                &path(text).selector_bytes(),
            )
            .unwrap()
        };
        assert_eq!(
            selectors
                .of(path("$.a.b").protected_selector_bytes())
                .unwrap(),
            at("$.a.b"),
            "a protected input derives what its bytes do"
        );
        assert!(
            selectors == Selectors::for_tests(),
            "same keyset, same column"
        );
        let other_column = Selectors::new(
            Arc::clone(&selectors.keyset),
            Context::from_encoded(b"users/bio").into_owned(),
        );
        assert!(selectors != other_column, "another column");
        let other_keyset = Selectors::new(
            Arc::new(KeysetState {
                id: Uuid::from_u128(2),
                name: None,
                prf: prf(),
            }),
            selectors.context.clone(),
        );
        assert!(selectors != other_keyset, "another keyset");
    }
}

/// Seal `value` with its root open, under a fixed key, after `forge`
/// has had the walked nodes' plaintexts, and open it whole: what a
/// sealer that wrote a node's plaintext wrongly would leave behind.
fn seal_forged_and_open(
    value: &Value,
    forge: impl FnOnce(&mut Vec<Protected<Vec<u8>>>),
) -> Result<Value, Error> {
    let context = Context::from_encoded(b"users/profile");
    let mut walked = walk(value, &open_root(), &prf(), &context, &mut rng()).unwrap();
    forge(&mut walked.plain);
    let key = stack_kms::DataKeyWithTag {
        key: stack_kms::DataKey {
            iv: [1; 16],
            key: [2; 32],
        },
        tag: vec![3; 8],
        decryption_policy: None,
    };
    let aes = leaf_cipher(&key.key).unwrap();
    let doc = seal(
        walked,
        None,
        Uuid::from_u128(1),
        key,
        &context,
        false,
        SafeRand::from_controlled_seed(Protected::new([5; 32])),
    )
    .unwrap();
    open_whole_chain(doc, &aes, &context, Selectors::for_tests())
        .map(|opened| opened.value().clone())
}

#[test]
fn a_document_opens_whole_from_its_chain() {
    let value = json!({"a": [1, {"b": null}], "c": "d"});
    assert_eq!(seal_forged_and_open(&value, |_| {}).unwrap(), value);
}

/// A container whose plaintext claims more children than it was sealed
/// over opens (its AAD covers the children the chain found) and is
/// refused by its child count; no honest sealing writes one.
#[test]
fn a_container_claiming_another_child_count_is_refused() {
    let value = json!({"a": [1, 2]});
    let refused = seal_forged_and_open(&value, |plain| {
        // `$.a`, the second node walked: kind, then the child count.
        plain[1] = encode_node(Kind::Array, 3, LabelRef::Key("a"), &json!([]));
    });
    assert!(
        matches!(
            refused,
            Err(Error::JsonWrongEntry {
                expected: "a container with the children it was sealed over"
            })
        ),
        "{refused:?}"
    );
}

/// The whole document opened under another column's PRF context finds
/// no entry carrying the root's token, and the cipher refuses its first
/// entry under the column's AAD.
#[test]
fn a_document_of_another_column_is_refused_by_the_cipher() {
    let value = json!({"a": 1});
    let context = Context::from_encoded(b"users/profile");
    let walked = walk(&value, &open_root(), &prf(), &context, &mut rng()).unwrap();
    let key = stack_kms::DataKeyWithTag {
        key: stack_kms::DataKey {
            iv: [1; 16],
            key: [2; 32],
        },
        tag: vec![3; 8],
        decryption_policy: None,
    };
    let aes = leaf_cipher(&key.key).unwrap();
    let doc = seal(
        walked,
        None,
        Uuid::from_u128(1),
        key,
        &context,
        false,
        SafeRand::from_controlled_seed(Protected::new([5; 32])),
    )
    .unwrap();
    let other = Context::from_encoded(b"users/bio");
    let selectors = Selectors::new(Arc::clone(&Selectors::for_tests().keyset), other.clone());
    assert!(matches!(
        open_whole_chain(doc, &aes, &other, selectors),
        Err(Error::Aead)
    ));
}

#[test]
fn too_deep_a_document_is_refused() {
    // The innermost scalar of `n` nested arrays sits at depth `n`.
    let nested = |n: usize| {
        let mut value = json!(1);
        for _ in 0..n {
            value = json!([value]);
        }
        value
    };
    assert!(walk(
        &nested(MAX_DEPTH),
        &JsonOptions::default(),
        &prf(),
        &Context::empty(),
        &mut rng()
    )
    .is_ok());
    assert!(matches!(
        walk(
            &nested(MAX_DEPTH + 1),
            &JsonOptions::default(),
            &prf(),
            &Context::empty(),
            &mut rng()
        ),
        Err(TermError::JsonTooDeep)
    ));
}
