use super::*;

use crate::index::json::MAX_DEPTH;
use crate::index::TermError;
use stack_encrypt_jsonpath::predicate::MAX_NESTING;

use serde_json::json;

/// A field ordering `$.age`, `$.name` and every contact's `calls` and
/// `relationship`.
fn options() -> JsonOptions {
    JsonOptions::new()
        .ordering([
            "$.age",
            "$.name",
            "$.contacts[*].calls",
            "$.contacts[*].relationship",
        ])
        .unwrap()
}

fn compiled(text: &str, vars: Value) -> Result<Node, Error> {
    compile(text, &vars, &options(), 4)
}

/// A compiled tree written out: each leaf its operator and its input.
fn written(node: &Node) -> String {
    let list = |children: &[Node]| children.iter().map(written).collect::<Vec<_>>().join(", ");
    match node {
        Node::And(children) => format!("and({})", list(children)),
        Node::Or(children) => format!("or({})", list(children)),
        Node::Not(child) => format!("not({})", written(child)),
        Node::Leaf(input @ Input::EqAt(at)) => {
            format!("{}({}, {})", input.name(), at.path(), at.value())
        }
        Node::Leaf(input @ Input::Ordering(_, at)) => {
            format!("{}({}, {})", input.name(), at.path(), at.value())
        }
        Node::Leaf(input @ Input::Selector(path)) => format!("{}({path})", input.name()),
        Node::Leaf(input @ Input::Elements(bound, predicates)) => {
            let members: Vec<String> = predicates
                .iter()
                .map(|p| match &p.bounds {
                    Bounds::One(compare, value) => {
                        format!("{} {compare:?} {}", p.path, value.0)
                    }
                    Bounds::Between(low, high) => {
                        format!("{} in {}..{}", p.path, low.0, high.0)
                    }
                })
                .collect();
            format!("{}({bound}, [{}])", input.name(), members.join("; "))
        }
        Node::Leaf(input) => input.name().to_owned(),
    }
}

fn compiles_to(text: &str, vars: Value, want: &str) {
    let node = compiled(text, vars).unwrap_or_else(|error| panic!("{text}: {error}"));
    assert_eq!(written(&node), want, "{text}");
}

/// The refusal `text` meets: its reason, construct and offset.
fn refusal(text: &str, vars: Value) -> (Reason, &'static str, usize) {
    match compiled(text, vars) {
        Err(Error::Predicate {
            reason,
            construct,
            at,
            ..
        }) => (reason, construct, at),
        Err(other) => panic!("{text}: not a predicate refusal: {other:?}"),
        Ok(node) => panic!("{text}: compiled to {}", written(&node)),
    }
}

mod given_the_grammar_it_reads {
    use super::*;

    /// Each comparison compiles onto the operators whose operands
    /// answer it as jsonpath does: `==` containment; `!=` a node that is
    /// not the value; an ordering a node, not null, whose leaf compares;
    /// and at a wildcard, an element's field.
    #[test]
    fn each_comparison_compiles_onto_its_operators() {
        for (text, want) in [
            (r#"$.name == "Ann""#, r#"eq_at($.name, "Ann")"#),
            ("$.age == 3", "eq_at($.age, 3)"),
            ("$.ok == true", "eq_at($.ok, true)"),
            ("$.gone == null", "eq_at($.gone, null)"),
            ("$.age != 3", "and(selector($.age), not(eq_at($.age, 3)))"),
            (
                "$.age != null",
                "and(selector($.age), not(eq_at($.age, null)))",
            ),
            ("$.age < 3", "and(selector($.age), lt_at($.age, 3))"),
            ("$.age <= 3", "and(selector($.age), lte_at($.age, 3))"),
            ("$.age > 3", "and(selector($.age), gt_at($.age, 3))"),
            ("$.age >= 3", "and(selector($.age), gte_at($.age, 3))"),
            ("$.tags[*] == \"x\"", r#"eq_at($.tags[*], "x")"#),
            (
                "$.contacts[*].calls > 5",
                "element_match(4, [$.contacts[*].calls Gt 5])",
            ),
            ("exists($.a.b)", "selector($.a.b)"),
            ("exists($.tags[*])", "selector($.tags[*])"),
        ] {
            compiles_to(text, json!({}), want);
        }
    }

    /// A value on the left is the comparison turned round, `<>` is
    /// `!=`, and a variable is its value in `vars`, of any JSON type a
    /// comparison takes.
    #[test]
    fn operands_are_read_in_either_order_and_by_variable() {
        for (text, want) in [
            ("3 < $.age", "and(selector($.age), gt_at($.age, 3))"),
            ("3 >= $.age", "and(selector($.age), lte_at($.age, 3))"),
            ("3 == $.age", "eq_at($.age, 3)"),
            ("$.age <> 3", "and(selector($.age), not(eq_at($.age, 3)))"),
            ("$.name == $who", r#"eq_at($.name, "Ann")"#),
            (r#"$.name == $"who""#, r#"eq_at($.name, "Ann")"#),
            ("$.age < $n", "and(selector($.age), lt_at($.age, 7))"),
            ("$.ok == $yes", "eq_at($.ok, true)"),
            ("$.gone == $nothing", "eq_at($.gone, null)"),
        ] {
            compiles_to(
                text,
                json!({"who": "Ann", "n": 7, "yes": true, "nothing": null}),
                want,
            );
        }
    }

    /// Paths read as PostgreSQL reads them: quoted keys with JSON's
    /// escapes, keys that are words of the grammar, and space between
    /// steps; and literals as JSON reads them.
    #[test]
    fn paths_and_literals_read_as_postgres_reads_them() {
        for (text, want) in [
            (r#"$."first name" == 1"#, "eq_at($.first name, 1)"),
            (r#"$.  "a b".c == 1"#, "eq_at($.a b.c, 1)"),
            (r#"$."a\"b" == 1"#, r#"eq_at($["a\"b"], 1)"#),
            (r#"$."a" == 1"#, "eq_at($.a, 1)"),
            ("$.exists == 1", "eq_at($.exists, 1)"),
            ("$.size == 1", "eq_at($.size, 1)"),
            ("$.true == 1", "eq_at($.true, 1)"),
            ("$.é == 1", "eq_at($.é, 1)"),
            ("$ . a [ * ] . b == 1", "eq_at($.a[*].b, 1)"),
            ("  $.a==1  ", "eq_at($.a, 1)"),
            ("$.a == 1 /* why */", "eq_at($.a, 1)"),
            ("$.a == -1.5e3", "eq_at($.a, -1500.0)"),
            ("$.a == 0", "eq_at($.a, 0)"),
            ("$.a == 1.25", "eq_at($.a, 1.25)"),
            ("$.a == 10.125E+2", "eq_at($.a, 1012.5)"),
            ("$.a == 2e-1", "eq_at($.a, 0.2)"),
            (r#"$.a == "x\ty""#, r#"eq_at($.a, "x\ty")"#),
            ("$ == 1", "eq_at($, 1)"),
        ] {
            compiles_to(text, json!({}), want);
        }
    }

    /// `&&` binds tighter than `||`, parentheses group, `!` takes a
    /// group or `exists`, and the tree is flattened: an `and` in an
    /// `and` lifted, a repeated child dropped, `not` of `not` removed.
    #[test]
    fn the_boolean_structure_is_kept_and_flattened() {
        for (text, want) in [
            (
                "$.a == 1 && $.b == 2 || $.c == 3",
                "or(and(eq_at($.a, 1), eq_at($.b, 2)), eq_at($.c, 3))",
            ),
            (
                "$.a == 1 && ($.b == 2 || $.c == 3)",
                "and(eq_at($.a, 1), or(eq_at($.b, 2), eq_at($.c, 3)))",
            ),
            ("!($.a == 1)", "not(eq_at($.a, 1))"),
            ("! exists($.a)", "not(selector($.a))"),
            ("!(!($.a == 1))", "eq_at($.a, 1)"),
            ("((($.a == 1)))", "eq_at($.a, 1)"),
            (
                "$.a == 1 && ($.b == 2 && $.c == 3)",
                "and(eq_at($.a, 1), eq_at($.b, 2), eq_at($.c, 3))",
            ),
            (
                "$.a == 1 || ($.b == 2 || $.c == 3)",
                "or(eq_at($.a, 1), eq_at($.b, 2), eq_at($.c, 3))",
            ),
            ("$.a == 1 || $.a == 1", "eq_at($.a, 1)"),
            ("$.a == 1 && $.a == 1", "eq_at($.a, 1)"),
            (
                "$.age > 1 && $.age < 9",
                "and(selector($.age), gt_at($.age, 1), lt_at($.age, 9))",
            ),
            (
                "EXISTS($.a) && Exists($.b)",
                "and(selector($.a), selector($.b))",
            ),
        ] {
            compiles_to(text, json!({}), want);
        }
    }

    /// An ordering at one node carries the `null` needle only under an
    /// odd number of `!`, where it changes which rows match; elsewhere
    /// the selector and the ordering pick jsonpath's rows without it.
    #[test]
    fn an_ordering_sends_the_null_needle_only_under_an_odd_number_of_negations() {
        let needle = "not(eq_at($.age, null))";
        for (text, want) in [
            ("$.age < 3", "and(selector($.age), lt_at($.age, 3))"),
            (
                "!($.age < 3)",
                "not(and(selector($.age), not(eq_at($.age, null)), lt_at($.age, 3)))",
            ),
            ("!(!($.age < 3))", "and(selector($.age), lt_at($.age, 3))"),
            (
                "!($.b == 1 || $.age >= 3)",
                "not(or(eq_at($.b, 1), and(selector($.age), not(eq_at($.age, null)), gte_at($.age, 3))))",
            ),
            (
                "!(!($.age > 3) && $.b == 1)",
                "not(and(not(and(selector($.age), gt_at($.age, 3))), eq_at($.b, 1)))",
            ),
            (
                "$.b == 1 && !($.age <= 3) || $.age > 9",
                "or(and(eq_at($.b, 1), not(and(selector($.age), not(eq_at($.age, null)), lte_at($.age, 3)))), and(selector($.age), gt_at($.age, 9)))",
            ),
        ] {
            compiles_to(text, json!({}), want);
        }
        // A filter's conditions and an ordering at a wildcard are
        // element leaves, which carry no needle under any `!`.
        for text in [
            "!($.contacts[*].calls > 5)",
            "!(exists($.contacts[*] ? (@.calls > 5 && @.calls < 9)))",
        ] {
            let tree = written(&compiled(text, json!({})).unwrap());
            assert!(tree.starts_with("not(element_match("), "{text}: {tree}");
            assert!(!tree.contains(needle), "{text}: {tree}");
        }
    }

    /// A compiled tree prints its structure and operators, never the
    /// values or paths it holds.
    #[test]
    fn a_compiled_tree_prints_no_value() {
        let node = compiled(
            r#"!($."zq-secret" == "zq-secret") || exists($.age)"#,
            json!({}),
        )
        .unwrap();
        let shown = format!("{node:?}");
        assert_eq!(shown, "Or([Not(Leaf(EqAt)), Leaf(Selector)])");
    }

    /// `exists(path ? (…))`: one equality is containment at its field,
    /// exact; anything else is `element_match`, every condition on one
    /// element, read to the input's bound.
    #[test]
    fn a_filter_compiles_to_containment_or_an_element_match() {
        for (text, want) in [
            (
                "exists($.contacts[*] ? (@.relationship == $r))",
                r#"eq_at($.contacts[*].relationship, "Sibling")"#,
            ),
            (
                "exists($.tags[*] ? (@ == $r))",
                r#"eq_at($.tags[*], "Sibling")"#,
            ),
            ("exists($.tags[*] ? (1 == @))", "eq_at($.tags[*], 1)"),
            (
                "exists($.contacts[*] ? (@.relationship == $r && @.calls > 5))",
                r#"element_match(4, [$.contacts[*].relationship Eq "Sibling"; $.contacts[*].calls Gt 5])"#,
            ),
            (
                "exists($.contacts[*] ? ((@.calls >= 1) && (@.calls < 9)))",
                "element_match(4, [$.contacts[*].calls Gte 1; $.contacts[*].calls Lt 9])",
            ),
            (
                "exists($.contacts[*] ? (@.calls < 2))",
                "element_match(4, [$.contacts[*].calls Lt 2])",
            ),
        ] {
            compiles_to(text, json!({"r": "Sibling"}), want);
        }
    }
}

mod given_text_it_refuses {
    use super::*;

    use Reason::{
        JsonPathNoWildcard, JsonPathPosition, JsonPathWildcard, JsonPredicateNotEqualAtWildcard,
        JsonPredicateSyntax, JsonPredicateTooDeep, JsonPredicateUnknownVariable,
        JsonPredicateUnsupported, JsonPredicateValueType, JsonSyntax,
    };

    /// Each construct the index cannot answer is refused by name, at
    /// the byte in the caller's text where it starts.
    #[test]
    fn names_each_unsupported_construct_at_its_offset() {
        for (text, construct, at) in [
            ("strict $.a == 1", construct::MODE, 0),
            ("STRICT $.a == 1", construct::MODE, 0),
            ("$.a == Lax", construct::MODE, 7),
            (r#"$.a LIKE_REGEX "x""#, construct::LIKE_REGEX, 4),
            (r#"$.a Starts with "x""#, construct::STARTS_WITH, 4),
            ("$.a IS unknown", construct::IS_UNKNOWN, 4),
            ("$.a[LAST] == 1", construct::LAST, 3),
            ("$.a == LAST", construct::LAST, 7),
            (r#"exists($.a like_regex "x")"#, construct::LIKE_REGEX, 11),
            ("exists($.a + 1)", construct::ARITHMETIC, 11),
            (
                "exists($.a[*] ? (@ == 1) starts with \"x\")",
                construct::STARTS_WITH,
                25,
            ),
            ("  lax $.a == 1", construct::MODE, 2),
            ("$.a + 1 == 2", construct::ARITHMETIC, 4),
            ("$.a == 1 - 2", construct::ARITHMETIC, 9),
            ("$.a == +1", construct::ARITHMETIC, 7),
            (r#"$.a like_regex "x""#, construct::LIKE_REGEX, 4),
            (r#"$.a starts with "x""#, construct::STARTS_WITH, 4),
            ("$.a is unknown", construct::IS_UNKNOWN, 4),
            ("$.a.size() == 1", construct::METHOD, 3),
            ("$.a.type () == 1", construct::METHOD, 3),
            ("$.* == 1", construct::ANY_MEMBER, 1),
            ("$.** == 1", construct::ANY_DEPTH, 1),
            ("$.a[1 to 2] == 1", construct::SLICE, 3),
            ("$.a[1, 2] == 1", construct::SLICE, 3),
            ("$.a[last] == 1", construct::LAST, 3),
            ("$.a == last", construct::LAST, 7),
            ("$.a == lax", construct::MODE, 7),
            ("$.a[$i] == 1", construct::SUBSCRIPT, 3),
            ("@ == 1", construct::AT_OUTSIDE, 0),
            ("$.a == $.b", construct::TWO_PATHS, 4),
            ("1 == 1", construct::TWO_VALUES, 2),
            ("$x == $y", construct::TWO_VALUES, 3),
            ("$.a", construct::ALONE, 3),
            ("$.a && $.b == 1", construct::ALONE, 4),
            ("true", construct::ALONE, 4),
            ("$.a[*] ? (@ == 1) == 1", construct::FILTER_OUTSIDE, 7),
            ("exists($.a[*] ? (@ == 1).b)", construct::AFTER_FILTER, 24),
            (
                "exists($.a[*] ? (@ == 1) ? (@ == 2))",
                construct::FILTER_OUTSIDE,
                24,
            ),
            ("exists($.a == 1)", construct::IN_EXISTS, 7),
            ("exists(@)", construct::AT_OUTSIDE, 7),
            (
                "exists($.a[*] ? (@.b == 1 || @.c == 2))",
                construct::OR_IN_FILTER,
                26,
            ),
            (
                "exists($.a[*] ? (!(@.b == 1)))",
                construct::NOT_IN_FILTER,
                17,
            ),
            (
                "exists($.a[*] ? (@.b != 1))",
                construct::NOT_EQUAL_IN_FILTER,
                21,
            ),
            (
                "exists($.a[*] ? (exists(@.b)))",
                construct::EXISTS_IN_FILTER,
                17,
            ),
            (
                "exists($.a[*] ? ($.b == 1))",
                construct::DOLLAR_IN_FILTER,
                17,
            ),
            ("$.v == $x.y", construct::VARIABLE_PATH, 9),
            ("$.tags[*] < 1", construct::ELEMENTS_THEMSELVES, 10),
            (
                "exists($.contacts[*] ? (@ > 1 && @.calls < 2))",
                construct::ELEMENTS_THEMSELVES,
                24,
            ),
            (
                "exists($.contacts[*] ? (@ == 1 && @.calls < 2))",
                construct::WHOLE_ELEMENT,
                24,
            ),
        ] {
            assert_eq!(
                refusal(text, json!({"x": 1, "y": 2})),
                (JsonPredicateUnsupported, construct, at),
                "{text}"
            );
        }
    }

    /// Text that is not a predicate is refused where reading stops.
    #[test]
    fn refuses_text_that_is_not_a_predicate_where_reading_stops() {
        for (text, construct, at) in [
            ("", construct::TEXT, 0),
            ("$.a == 1 &&", construct::TEXT, 11),
            ("$.a = 1", construct::TEXT, 4),
            ("$.a === 1", construct::TEXT, 6),
            ("$.a > 1 > 2", construct::TRAILING, 8),
            ("$.a == 1 2", construct::TRAILING, 9),
            ("($.a == 1) is unknown", construct::TRAILING, 11),
            ("!$.a == 1", construct::TEXT, 1),
            ("!!($.a == 1)", construct::TEXT, 1),
            ("($.a == 1", construct::TEXT, 9),
            ("$.a == 01", construct::NUMBER, 7),
            ("$.a == 1.", construct::NUMBER, 7),
            ("$.a == 1e", construct::NUMBER, 7),
            ("$.a == .5", construct::TEXT, 7),
            ("$.a == 'x'", construct::TEXT, 7),
            (r#"$.a == "x"#, construct::STRING, 7),
            (r#"$."a == 1"#, construct::STRING, 2),
            ("$.a == TRUE", construct::TEXT, 7),
            ("$.1a == 1", construct::TEXT, 2),
            ("$. == 1", construct::TEXT, 3),
            ("$.a == 1 /* open", construct::TEXT, 9),
            ("exists $.a", construct::TEXT, 7),
            ("$.a == $1", construct::TEXT, 8),
        ] {
            assert_eq!(
                refusal(text, json!({})),
                (JsonPredicateSyntax, construct, at),
                "{text}"
            );
        }
    }

    /// A value is refused at its offset when no variable holds it, its
    /// type is not one the comparison takes, or its text is not JSON.
    #[test]
    fn refuses_a_value_the_comparison_cannot_take_at_its_offset() {
        let vars = json!({"doc": {"a": 1}, "list": [1], "n": 1, "flag": true, "none": null});
        for (text, reason, at) in [
            ("$.a == $missing", JsonPredicateUnknownVariable, 7),
            ("$missing < $.age", JsonPredicateUnknownVariable, 0),
            ("$.a == $doc", JsonPredicateValueType, 7),
            ("$.a != $list", JsonPredicateValueType, 7),
            ("$.age < $doc", JsonPredicateValueType, 8),
            ("$list <= $.age", JsonPredicateValueType, 0),
            ("$.age < true", JsonPredicateValueType, 8),
            ("$.age < $flag", JsonPredicateValueType, 8),
            ("$.age >= null", JsonPredicateValueType, 9),
            ("$.age >= $none", JsonPredicateValueType, 9),
            (
                "exists($.contacts[*] ? (@.calls == $n && @.relationship == $flag))",
                JsonPredicateValueType,
                59,
            ),
            (r#"$.a == "\x41""#, JsonPredicateSyntax, 7),
            (r#"$.a == 1e999"#, JsonSyntax, 7),
        ] {
            let (got, _, offset) = refusal(text, vars.clone());
            assert_eq!((got, offset), (reason, at), "{text}");
        }
    }

    /// What the index's paths cannot name: a position, `!=` at a
    /// wildcard, a filter on a path with no wildcard, a wildcard in a
    /// filter's member, and nesting or paths past the limits.
    #[test]
    fn refuses_paths_the_index_cannot_name() {
        let deep = format!(
            "{} $.a == 1{}",
            "(".repeat(MAX_NESTING + 1),
            ")".repeat(MAX_NESTING + 1)
        );
        let long = format!("$.{} == 1", vec!["a"; MAX_DEPTH + 1].join("."));
        for (text, want) in [
            ("$.a[2] == 1", (JsonPathPosition, construct::POSITION, 3)),
            (
                "exists($.a[ 0 ])",
                (JsonPathPosition, construct::POSITION, 10),
            ),
            (
                "$.a[*] != 1",
                (JsonPredicateNotEqualAtWildcard, construct::NOT_EQUAL, 7),
            ),
            (
                "$.a[*].b != null",
                (JsonPredicateNotEqualAtWildcard, construct::NOT_EQUAL, 9),
            ),
            (
                "exists($.a ? (@ == 1))",
                (JsonPathNoWildcard, construct::FILTER_WILDCARD, 7),
            ),
            (
                "exists($.a[*] ? (@.b[*] == 1))",
                (JsonPathWildcard, construct::MEMBER_WILDCARD, 17),
            ),
            (
                deep.as_str(),
                (JsonPredicateTooDeep, construct::NESTING, MAX_NESTING + 1),
            ),
            (long.as_str(), (JsonPredicateTooDeep, construct::NESTING, 0)),
        ] {
            assert_eq!(refusal(text, json!({})), want, "{text}");
        }
        let at_limit = format!(
            "{}$.a == 1{}",
            "(".repeat(MAX_NESTING),
            ")".repeat(MAX_NESTING)
        );
        assert!(compiled(&at_limit, json!({})).is_ok(), "the limit is read");
        // A filter's equality is at the base and the member joined, as
        // deep as a document at most.
        let member =
            |steps: usize| format!("exists($.a[*] ? (@.{} == 1))", vec!["b"; steps].join("."));
        assert!(
            compiled(&member(MAX_DEPTH - 2), json!({})).is_ok(),
            "a filter's full path as deep as a document"
        );
        assert_eq!(
            refusal(&member(MAX_DEPTH - 1), json!({})),
            (JsonPredicateTooDeep, construct::NESTING, 7),
            "one equality: a filter's full path deeper than a document"
        );
        let members = |steps: usize| {
            format!(
                "exists($.contacts[*] ? (@.calls > 1 && @.{} < 2))",
                vec!["b"; steps].join(".")
            )
        };
        assert_eq!(
            refusal(&members(MAX_DEPTH - 1), json!({})),
            (JsonPredicateTooDeep, construct::NESTING, 7),
            "two conditions: a member's full path deeper than a document"
        );
        assert!(
            matches!(
                compiled(&members(MAX_DEPTH - 2), json!({})),
                Err(Error::Cipher(crate::Error::Term(
                    TermError::JsonPathNotOrdered
                )))
            ),
            "as deep as a document is read, and refused only as unordered"
        );
        let deepest = format!("$.{} == 1", vec!["a"; MAX_DEPTH].join("."));
        assert!(
            compiled(&deepest, json!({})).is_ok(),
            "a path as deep as a document"
        );
        // A step past a document's depth is refused before it is read.
        let past = format!("$.{}.** == 1", vec!["a"; MAX_DEPTH].join("."));
        assert_eq!(
            refusal(&past, json!({})),
            (JsonPredicateTooDeep, construct::NESTING, 0),
            "the step past the depth is not read"
        );
        // Nesting is depth, not count: siblings past the limit, each
        // in its own group or under its own `!` or `exists`, are read.
        for sibling in ["($.a == 1)", "!($.a == 1)", "exists($.a)"] {
            let wide = vec![sibling; MAX_NESTING + 1].join(" && ");
            assert!(compiled(&wide, json!({})).is_ok(), "{sibling} side by side");
        }
        let filters = vec!["exists($.contacts[*] ? ((@.calls > 1)))"; MAX_NESTING + 1].join(" || ");
        assert!(
            compiled(&filters, json!({})).is_ok(),
            "filters side by side"
        );
    }

    /// The index's own refusals of the leaves' inputs come through as
    /// the operators give them: an ordering at a path the field does not
    /// order, here or at an element's field.
    #[test]
    fn refuses_an_ordering_at_a_path_the_field_does_not_order() {
        for text in [
            "$.height > 1",
            "$.contacts[*].note > 1",
            "exists($.contacts[*] ? (@.note > 1 && @.calls < 2))",
        ] {
            assert!(
                matches!(
                    compiled(text, json!({})),
                    Err(Error::Cipher(crate::Error::Term(
                        TermError::JsonPathNotOrdered
                    )))
                ),
                "{text}"
            );
        }
    }

    /// A refusal carries the construct and the offset, never text from
    /// the predicate.
    #[test]
    fn a_refusal_quotes_no_text_of_the_predicate() {
        let secret = "zq-secret-key-name";
        for text in [
            format!(r#"$."{secret}" like_regex "x""#),
            format!(r#"$.{secret} == "{secret}" + 1"#),
            format!(r#"$.{secret} == ${secret}"#),
            format!(r#"$.{secret} == "{secret}" {secret}"#),
        ] {
            let error = compiled(&text, json!({})).unwrap_err();
            let shown = format!("{error} {:?}", crate::ErrorPayload::payload(&error));
            assert!(!shown.contains(secret), "{shown}");
        }
    }
}
