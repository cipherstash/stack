use super::*;
use crate::dynamic::test_frame::Tree;
use crate::dynamic::test_frame::{frame_of, value_of};
use vitaminc_protected::AsProtectedRef as _;

fn operator_value(operator: Op, index: &IndexSpec) -> Tree {
    value_of(&OperatorEntry::new(operator, index))
}

/// Statistics as a binding sends them.
fn stats_frame(value: &Tree) -> Result<Stats, Error> {
    Stats::from_frame(
        crate::dynamic::test_frame::frame_of(value)
            .as_protected_ref()
            .as_deref(),
    )
}
use crate::dynamic::{record, NoTargets, TargetError};
use crate::field_reference::{FieldReference, Root};
use crate::index::{EqualityTerm, MatchTerms, OpeTerm, OreTerm};
use crate::op::Probabilistic as _;
use crate::{Label, StackCipher};
use stack_kms::FakeDataKeySource;

/// The reference to the field `name` of a record with `scope = "users"`,
/// whose target is `T`, as the derive emits it. A typed query starts
/// from it, and derives under the label `users/<name>`, which is the
/// label the data plan of [`users`] gives the field.
fn reference<T>(name: &'static str) -> FieldReference<Root<()>, T> {
    FieldReference::new(name, "users", name, || {
        unreachable!("these tests do not read a field reference's contexts")
    })
}

async fn cipher() -> StackCipher<FakeDataKeySource> {
    StackCipher::builder()
        .kms(FakeDataKeySource::new())
        .init()
        .await
        .expect("build cipher")
}

fn text(s: &str) -> Tree {
    Tree::String(s.into())
}

fn vf(value: &Tree) -> OwnedFrame {
    OwnedFrame::of(value).expect("a value")
}

/// One field of `users`, as a binding spells it.
fn field(name: &str, kind: &str, outputs: Vec<Tree>) -> (String, Tree) {
    (
        name.to_owned(),
        Tree::Object(vec![
            (
                "context".into(),
                Tree::Array(vec![text("users"), text(name)]),
            ),
            ("outputs".into(), Tree::Array(outputs)),
            ("type".into(), text(kind)),
        ]),
    )
}

/// The plan every test queries: an email with equality, a name with
/// match, an age with ORE and OPE, a score with OPE alone, a nickname
/// with ORE over text, and a case-sensitive handle.
fn users() -> Plan {
    let case_sensitive = Tree::Object(vec![(
        "match".into(),
        Tree::Object(vec![("downcase".into(), Tree::Bool(false))]),
    )]);
    record::Plan::from_frame(
        frame_of(&Tree::Object(vec![
            field("email", "string", vec![text("c"), text("eq")]),
            field("name", "string", vec![text("c"), text("match")]),
            field("age", "uint32", vec![text("c"), text("ore")]),
            field("score", "int64", vec![text("ope")]),
            field("nickname", "string", vec![text("c"), text("ore")]),
            field("handle", "string", vec![text("c"), case_sensitive]),
            field("ratio", "float32", vec![text("c"), text("ore")]),
            field("rating", "float64", vec![text("c"), text("ope")]),
        ]))
        .as_protected_ref()
        .as_deref(),
    )
    .expect("the plan parses")
}

async fn query(
    keyset: &KeysetCipher<'_, FakeDataKeySource>,
    name: &str,
    operator: Op,
    input: impl Encrypt,
) -> Result<QueryTerm, Error> {
    query_term(keyset, &users(), name, operator, input, &NoTargets)?
        .await
        .map_err(Error::Cipher)
}

fn reason_of(error: &Error) -> (Option<&str>, Option<Reason>) {
    (error.field(), error.reason())
}

fn term_error(error: &Error) -> Option<&TermError> {
    match error {
        Error::Cipher(crate::Error::Term(term)) => Some(term),
        _ => None,
    }
}

#[test]
fn an_operator_reads_back_from_its_name_and_no_other() {
    for op in Op::ALL {
        assert_eq!(Op::parse(op.name()), Some(op), "{op}");
        assert_eq!(op.to_string(), op.name());
    }
    let names: std::collections::BTreeSet<&str> = Op::ALL.iter().map(|op| op.name()).collect();
    assert_eq!(names.len(), Op::ALL.len(), "names are distinct");
    for not_one in ["Eq", "=", "", "Contains", "at_path", "matches ", "eq-at"] {
        assert_eq!(Op::parse(not_one), None, "{not_one:?}");
    }
}

#[test]
fn only_matches_is_probabilistic_and_only_between_takes_a_pair() {
    for op in Op::ALL {
        assert_eq!(
            op.fidelity() == Fidelity::Probabilistic,
            op == Op::Matches,
            "{op}"
        );
        assert_eq!(op.takes_pair(), op == Op::Between, "{op}");
    }
    assert_eq!(Fidelity::Exact.name(), "exact");
    assert_eq!(Fidelity::Probabilistic.name(), "probabilistic");
}

/// The index declarations, read over kinds: equality answers `eq`,
/// match answers `matches` over text, and an order index answers the
/// orderings over the kinds that have an order term. A field declares
/// one order index, so there is no priority between them: a set that
/// declares two is refused when the plan is built, which
/// `overlapping` is the rule for.
#[test]
fn the_answering_index_is_the_typed_paths_default() {
    let all = [
        IndexSpec::Equality,
        IndexSpec::Match(MatchOptions::default()),
        IndexSpec::Ore,
    ];
    assert_eq!(
        crate::target::index::overlapping(&[IndexSpec::Ope, IndexSpec::Ore])
            .map(|(first, second, op)| (first.output_key(), second.output_key(), op)),
        Some(("ope", "ore", Op::Lt)),
        "two order indexes declare one operator"
    );
    assert_eq!(
        crate::target::index::overlapping(&[IndexSpec::Ore, IndexSpec::OreBlock])
            .map(|(_, _, op)| op),
        Some(Op::Lt)
    );
    assert_eq!(
        crate::target::index::overlapping(&[
            IndexSpec::Match(MatchOptions::default()),
            IndexSpec::Match(MatchOptions {
                downcase: false,
                ..MatchOptions::default()
            }),
        ])
        .map(|(_, _, op)| op),
        Some(Op::Matches)
    );
    assert_eq!(crate::target::index::overlapping(&all), None);
    let answered = |op: Op, kind, indexes: &[IndexSpec]| op.answered_by(kind, indexes).cloned();
    assert_eq!(
        answered(Op::Eq, ValueKind::String, &all),
        Some(IndexSpec::Equality)
    );
    assert_eq!(
        answered(Op::Eq, ValueKind::Bool, &all),
        None,
        "a boolean has no equality term"
    );
    assert_eq!(
        answered(Op::Matches, ValueKind::String, &all),
        Some(IndexSpec::Match(MatchOptions::default()))
    );
    assert_eq!(answered(Op::Matches, ValueKind::UInt64, &all), None);
    for op in [Op::Lt, Op::Lte, Op::Gt, Op::Gte, Op::Between] {
        for kind in [ValueKind::Int8, ValueKind::UInt8, ValueKind::Bool] {
            assert_eq!(
                answered(op, kind, &all),
                None,
                "{op} {kind}: an 8-bit integer has no order term, as a boolean has none"
            );
        }
        for kind in [
            ValueKind::Int16,
            ValueKind::Int32,
            ValueKind::Int64,
            ValueKind::Int128,
            ValueKind::UInt16,
            ValueKind::UInt32,
            ValueKind::UInt64,
            ValueKind::UInt128,
            ValueKind::Float32,
            ValueKind::Float64,
            ValueKind::String,
            ValueKind::Decimal,
            ValueKind::Date,
            ValueKind::Timestamp,
        ] {
            assert_eq!(
                answered(op, kind, &all),
                Some(IndexSpec::Ore),
                "{op} {kind}"
            );
            assert_eq!(
                answered(op, kind, &[IndexSpec::Ope]),
                Some(IndexSpec::Ope),
                "{op} {kind}"
            );
            assert_eq!(
                answered(op, kind, &[IndexSpec::Equality]),
                None,
                "{op} {kind}"
            );
        }
        for kind in [ValueKind::Bytes, ValueKind::Bool] {
            assert_eq!(
                answered(op, kind, &all),
                None,
                "{op} is not answered over {kind}"
            );
        }
    }
    // A decimal, a date and a timestamp answer `eq` through equality.
    for kind in [ValueKind::Decimal, ValueKind::Date, ValueKind::Timestamp] {
        assert_eq!(
            answered(Op::Eq, kind, &all),
            Some(IndexSpec::Equality),
            "{kind}"
        );
    }
    for op in Op::ALL {
        assert_eq!(
            answered(op, ValueKind::UInt32, &[]),
            None,
            "no index answers nothing"
        );
    }
}

#[tokio::test]
async fn eq_derives_the_typed_paths_equality_term() {
    let cipher = cipher().await;
    let keyset = cipher.default_keyset();
    let term = query(&keyset, "email", Op::Eq, text("bob@example.com"))
        .await
        .unwrap();
    let typed = reference::<EqualityTerm>("email")
        .eq("bob@example.com")
        .encrypt(&keyset)
        .await
        .unwrap();
    assert_eq!(term.operand(), &Operand::One(typed.to_bytes()));
    assert_eq!(term.operator(), Op::Eq);
    assert_eq!(term.fidelity(), Fidelity::Exact);
    assert_eq!(term.index(), &IndexSpec::Equality);
    assert_eq!(term.domain(), None, "a field with indexes binds bytes");
}

#[tokio::test]
async fn an_ordering_derives_the_typed_paths_ore_term_and_reads_the_input_as_the_fields_kind() {
    let cipher = cipher().await;
    let keyset = cipher.default_keyset();
    let typed = reference::<OreTerm<u32>>("age")
        .lt(40u32)
        .encrypt(&keyset)
        .await
        .unwrap();
    for input in [Tree::UInt32(40), Tree::Float64(40.0), Tree::Int64(40)] {
        let term = query(&keyset, "age", Op::Lt, input).await.unwrap();
        assert_eq!(term.operand(), &Operand::One(typed.to_bytes()));
        assert_eq!(term.index(), &IndexSpec::Ore, "ORE before OPE");
    }
}

#[tokio::test]
async fn between_derives_both_bounds_under_one_context_as_the_typed_range() {
    let cipher = cipher().await;
    let keyset = cipher.default_keyset();
    let typed = reference::<OreTerm<u32>>("age")
        .between(18u32, 65)
        .encrypt(&keyset)
        .await
        .unwrap();
    let term = query(
        &keyset,
        "age",
        Op::Between,
        Tree::Array(vec![Tree::UInt32(18), Tree::UInt32(65)]),
    )
    .await
    .unwrap();
    assert_eq!(
        term.operand(),
        &Operand::Range {
            lo: typed.lo().to_bytes(),
            hi: typed.hi().to_bytes()
        }
    );
    let one = query(
        &keyset,
        "age",
        Op::Between,
        Tree::Array(vec![Tree::UInt32(7), Tree::UInt32(7)]),
    )
    .await;
    assert!(one.is_ok(), "(v, v) is one value: {one:?}");

    let typed = reference::<OpeTerm<i64>>("score")
        .between(-5i64, 5)
        .encrypt(&keyset)
        .await
        .unwrap();
    let term = query(
        &keyset,
        "score",
        Op::Between,
        Tree::Array(vec![Tree::Int64(-5), Tree::Int64(5)]),
    )
    .await
    .unwrap();
    assert_eq!(
        term.index(),
        &IndexSpec::Ope,
        "OPE when the field declares no ORE"
    );
    assert_eq!(
        term.operand(),
        &Operand::Range {
            lo: typed.lo().to_bytes(),
            hi: typed.hi().to_bytes()
        }
    );
}

#[tokio::test]
async fn matches_derives_the_typed_paths_filter() {
    let cipher = cipher().await;
    let keyset = cipher.default_keyset();
    let typed = reference::<MatchTerms>("name")
        .matches("alice")
        .encrypt(&keyset)
        .await
        .unwrap();
    let term = query(&keyset, "name", Op::Matches, text("alice"))
        .await
        .unwrap();
    assert_eq!(term.operand(), &Operand::One(typed.to_bytes()));
    assert_eq!(term.fidelity(), Fidelity::Probabilistic);
}

/// The typed path's term refusals (text with no normal form, text that
/// cuts no token, block ORE's length and NUL rules) are shared
/// query-refusal cases, run through the check and the derivation alike.
/// What stays here is what a refusal table cannot say: two spellings
/// that fold to one key derive one term.
#[tokio::test]
async fn folded_equivalents_derive_one_term() {
    let cipher = cipher().await;
    let keyset = cipher.default_keyset();
    // The terms of folded equivalents are one term.
    let cafe = query(&keyset, "nickname", Op::Lt, "cafe").await.unwrap();
    let folded = query(&keyset, "nickname", Op::Lt, "CAF\u{c9}")
        .await
        .unwrap();
    assert_eq!(folded.operand, cafe.operand);

    // A float32 orders as the f64 it widens to: `-0.0` ties `0.0`, so
    // the two are one term.
    let zero = query(&keyset, "ratio", Op::Lt, 0.0f32).await.unwrap();
    let negative_zero = query(&keyset, "ratio", Op::Lt, -0.0f32).await.unwrap();
    assert_eq!(negative_zero.operand, zero.operand);
}

/// Block ORE's refusals and the text it accepts are shared query-refusal
/// cases; a refusal table records only that a case is accepted. What
/// stays here is which index answers: the longest text, text with an
/// interior NUL and empty text derive a block ORE term, either bound of
/// a range included.
#[tokio::test]
async fn accepted_block_ore_text_derives_a_block_ore_term() {
    let cipher = cipher().await;
    let keyset = cipher.default_keyset();
    let plan = record::Plan::from_frame(
        frame_of(&Tree::Object(vec![field(
            "title",
            "string",
            vec![text("c"), text("ore_block")],
        )]))
        .as_protected_ref()
        .as_deref(),
    )
    .expect("the plan parses");
    let one = |text: &str| OwnedFrame::of(text).expect("a value");
    let two = |lo: &str, hi: &str| OwnedFrame::of(vec![lo, hi]).expect("a value");
    let longest = "a".repeat(1023);
    let accepted = [
        (Op::Lt, one(&longest)),
        (Op::Lt, one("a\0b")),
        (Op::Lt, one("")),
        (Op::Between, two("", &longest)),
        (Op::Between, two("a\0b", "b")),
    ];
    for (op, input) in accepted {
        let term = query_term(&keyset, &plan, "title", op, &input, &NoTargets)
            .expect("a query")
            .await
            .expect("a term");
        assert_eq!(term.index, IndexSpec::OreBlock, "{op:?}");
    }
}

/// A plan whose context is a field of each record has no context a
/// query could derive under; the binding sends the plan under the
/// context it names.
#[tokio::test]
async fn a_plan_whose_context_is_a_record_field_is_refused() {
    let cipher = cipher().await;
    let keyset = cipher.default_keyset();
    let one = |name: &str, kind: &str, output: &str| {
        (
            name.to_owned(),
            Tree::Object(vec![
                ("context".into(), Tree::Array(vec![text(name)])),
                ("outputs".into(), Tree::Array(vec![text(output)])),
                ("type".into(), text(kind)),
            ]),
        )
    };
    let plan = record::Plan::from_frame(
        frame_of(&Tree::Object(vec![
            ("context_field".into(), text("tenant")),
            one("tenant", "string", "passthrough"),
            one("email", "string", "eq"),
        ]))
        .as_protected_ref()
        .as_deref(),
    )
    .unwrap();
    let error = query_term(&keyset, &plan, "email", Op::Eq, text("a"), &NoTargets)
        .map(drop)
        .unwrap_err();
    assert_eq!(
        reason_of(&error),
        (Some("email"), Some(Reason::QueryContextField))
    );
    let checked = check_query(&plan, "email", Op::Eq, text("a"), &NoTargets).unwrap_err();
    assert_eq!(
        reason_of(&checked),
        (Some("email"), Some(Reason::QueryContextField))
    );
    // Verifying derives nothing, so it needs no context.
    let error = verify(
        &plan,
        "email",
        Op::Eq,
        text("a"),
        Vec::<Tree>::new(),
        &NoTargets,
    )
    .unwrap_err();
    assert_eq!(
        reason_of(&error),
        (Some("email"), Some(Reason::ExactOperator)),
        "refused for its operator, not its context"
    );
}

/// `verify` is the typed `MatchQuery::verify`, value for value, under
/// the options the field declares, and needs no key.
#[tokio::test]
async fn verify_answers_as_the_typed_match_query() {
    let cipher = cipher().await;
    let keyset = cipher.default_keyset();
    let typed = reference::<MatchTerms>("name")
        .matches("alice")
        .encrypt(&keyset)
        .await
        .unwrap();
    let page = ["Alice Smith", "alicia", "Bob", "MALICE", "", "ali ce"];
    let values: Vec<Tree> = page.iter().map(|v| text(v)).collect();
    let verified = verify(
        &users(),
        "name",
        Op::Matches,
        text("alice"),
        &values,
        &NoTargets,
    )
    .unwrap();
    let expected: Vec<bool> = page.iter().map(|v| typed.verify(v)).collect();
    assert_eq!(verified, expected);
    assert!(
        verified.contains(&true) && verified.contains(&false),
        "{verified:?}"
    );

    let nulls = verify(
        &users(),
        "name",
        Op::Matches,
        text("alice"),
        &[Tree::Null],
        &NoTargets,
    )
    .unwrap();
    assert_eq!(nulls, [false], "a null holds no token");
    let empty = verify(
        &users(),
        "name",
        Op::Matches,
        text("alice"),
        Vec::<Tree>::new(),
        &NoTargets,
    )
    .unwrap();
    assert!(empty.is_empty());
}

#[test]
fn verify_cuts_tokens_under_the_fields_own_options() {
    let sensitive = |input: &str, value: &str| {
        verify(
            &users(),
            "handle",
            Op::Matches,
            text(input),
            &[text(value)],
            &NoTargets,
        )
        .unwrap()[0]
    };
    assert!(sensitive("Alice", "Alice"));
    assert!(
        !sensitive("Alice", "alice"),
        "the handle's index does not fold case"
    );
    let folding = verify(
        &users(),
        "name",
        Op::Matches,
        text("Alice"),
        &[text("alice")],
        &NoTargets,
    )
    .unwrap();
    assert_eq!(folding, [true], "the name's index folds case");
}

#[test]
fn verify_refuses_what_it_cannot_answer() {
    let refused = |name: &str, op: Op, input: Tree, values: &[Tree]| {
        verify(&users(), name, op, input, values, &NoTargets).unwrap_err()
    };
    let error = refused("email", Op::Eq, text("a"), &[text("a")]);
    assert_eq!(
        reason_of(&error),
        (Some("email"), Some(Reason::ExactOperator))
    );
    let error = refused("age", Op::Lt, Tree::UInt32(1), &[]);
    assert_eq!(
        reason_of(&error),
        (Some("age"), Some(Reason::ExactOperator))
    );
    let error = refused("email", Op::Matches, text("abc"), &[]);
    assert_eq!(
        reason_of(&error),
        (Some("email"), Some(Reason::OperatorNotAnswered))
    );
    let error = refused("name", Op::Matches, text("alice"), &[Tree::UInt32(1)]);
    assert_eq!(reason_of(&error), (Some("name"), Some(Reason::FieldType)));
    let error = refused("name", Op::Matches, Tree::UInt32(1), &[]);
    assert_eq!(reason_of(&error), (Some("name"), Some(Reason::FieldType)));
    let error = refused("name", Op::Matches, text("al"), &[text("al")]);
    assert!(
        matches!(term_error(&error), Some(TermError::EmptyTermText)),
        "{error:?}"
    );
}

/// Match options on a field plan built by hand are not checked when the
/// plan is, so the query refuses them before it cuts a token: an
/// n-gram length of zero would otherwise panic in the tokenizer.
#[test]
fn invalid_match_options_are_refused_before_tokenising() {
    let options = MatchOptions {
        tokenizer: crate::index::Tokenizer::Ngram { length: 0 },
        ..MatchOptions::default()
    };
    let context = crate::dynamic::context(
        recipher_frame::serde::to_vec(&("users", "name"))
            .expect("frames")
            .as_protected_ref(),
    )
    .expect("context");
    let field = FieldPlan::new(
        "name",
        context,
        vec![record::Output::Term(IndexSpec::Match(options))],
    )
    .and_then(|field| field.with_type(ValueKind::String))
    .expect("the field");
    let plan = Plan::new(vec![field]).expect("the plan");
    let invalid = |error: Error| {
        assert!(
            matches!(term_error(&error), Some(TermError::InvalidOptions(_))),
            "{error:?}"
        );
    };
    invalid(check_query(&plan, "name", Op::Matches, text("alice"), &NoTargets).unwrap_err());
    invalid(
        verify(
            &plan,
            "name",
            Op::Matches,
            text("alice"),
            &[text("alice")],
            &NoTargets,
        )
        .unwrap_err(),
    );
}

/// `target_limit` is the typed `MatchQuery::target_limit` for the term
/// `query_term` returned, read from its bytes.
#[tokio::test]
async fn target_limit_answers_as_the_typed_match_query() {
    let cipher = cipher().await;
    let keyset = cipher.default_keyset();
    let typed = reference::<MatchTerms>("name")
        .matches("ali")
        .encrypt(&keyset)
        .await
        .unwrap();
    let term = query(&keyset, "name", Op::Matches, text("ali"))
        .await
        .unwrap();
    let Operand::One(bytes) = term.operand() else {
        panic!("one term");
    };
    let measured = Stats::measured(1_000_000, [(40, 500_000), (120, 500_000)]);
    for stats in [
        measured.clone(),
        measured.clone().with_confidence(0.5),
        Stats::declared(1_000_000),
    ] {
        let limit =
            target_limit(&users(), "name", Op::Matches, bytes, 10, &stats, &NoTargets).unwrap();
        assert_eq!(limit, typed.target_limit(10, &stats), "{stats:?}");
    }
    assert!(matches!(
        target_limit(&users(), "name", Op::Matches, bytes, 10, &measured, &NoTargets),
        Ok(Limit::Rows(rows)) if rows > 10
    ));
    assert_eq!(
        target_limit(
            &users(),
            "name",
            Op::Matches,
            bytes,
            10,
            &Stats::declared(1_000_000),
            &NoTargets
        )
        .unwrap(),
        Limit::Unbounded,
        "a data plan's match index declares no prior"
    );
}

#[test]
fn target_limit_refuses_a_term_its_index_would_not_derive() {
    let stats = Stats::measured(100, [(10, 100)]);
    let limit = |name: &str, op: Op, term: &[u8]| {
        target_limit(&users(), name, op, term, 1, &stats, &NoTargets)
    };
    let positions = |p: &[u16]| p.iter().flat_map(|p| p.to_le_bytes()).collect::<Vec<u8>>();
    assert!(limit("name", Op::Matches, &positions(&[1, 2, 255])).is_ok());
    for (what, bytes) in [
        ("none", positions(&[])),
        ("half a position", vec![1, 0, 2]),
        ("outside the filter", positions(&[1, 256])),
        ("out of order", positions(&[2, 1])),
        ("repeated", positions(&[2, 2])),
    ] {
        let error = limit("name", Op::Matches, &bytes).unwrap_err();
        assert_eq!(
            reason_of(&error),
            (Some("name"), Some(Reason::NotAQueryTerm)),
            "{what}"
        );
    }
    let error = limit("email", Op::Eq, &[0; 32]).unwrap_err();
    assert_eq!(
        reason_of(&error),
        (Some("email"), Some(Reason::ExactOperator))
    );
    // A stored filter under the same options reads as a term too: the
    // bytes say nothing of which side derived them, and the limit is a
    // number, not a query.
    let stored = MatchTerms::<crate::index::DefaultMatch>::from_positions(vec![3, 9]).unwrap();
    assert!(limit("name", Op::Matches, &stored.to_bytes()).is_ok());
}

#[test]
fn statistics_read_from_their_wire_form() {
    let object = |entries: Vec<(&str, Tree)>| {
        Tree::Object(
            entries
                .into_iter()
                .map(|(k, v)| (k.to_owned(), v))
                .collect(),
        )
    };
    let pair = |bits: u32, rows: u64| Tree::Array(vec![Tree::UInt32(bits), Tree::UInt64(rows)]);
    assert_eq!(
        stats_frame(&object(vec![("rows", Tree::UInt64(9))])).unwrap(),
        Stats::declared(9)
    );
    assert_eq!(
        stats_frame(&object(vec![
            ("rows", Tree::Int64(9)),
            ("histogram", Tree::Null),
            ("confidence", Tree::Null),
        ]))
        .unwrap(),
        Stats::declared(9)
    );
    assert_eq!(
        stats_frame(&object(vec![
            ("histogram", Tree::Array(vec![pair(3, 4), pair(5, 6)])),
            ("confidence", Tree::Float64(0.9)),
            ("rows", Tree::UInt32(10)),
        ]))
        .unwrap(),
        Stats::measured(10, [(3, 4), (5, 6)]).with_confidence(0.9)
    );
    for (what, bad) in [
        ("not an object", Tree::UInt64(9)),
        ("an array by position", Tree::Array(vec![Tree::UInt64(9)])),
        (
            "every key by position",
            Tree::Array(vec![
                Tree::UInt64(9),
                Tree::Array(vec![pair(3, 4)]),
                Tree::Float64(0.5),
            ]),
        ),
        ("no rows", object(vec![])),
        ("null rows", object(vec![("rows", Tree::Null)])),
        ("negative rows", object(vec![("rows", Tree::Int64(-1))])),
        ("float rows", object(vec![("rows", Tree::Float64(9.0))])),
        (
            "rows twice",
            object(vec![("rows", Tree::UInt64(1)), ("rows", Tree::UInt64(1))]),
        ),
        (
            "unknown key",
            object(vec![("rows", Tree::UInt64(1)), ("want", Tree::Null)]),
        ),
        (
            "bucket not a pair",
            object(vec![
                ("rows", Tree::UInt64(1)),
                ("histogram", Tree::Array(vec![Tree::UInt32(3)])),
            ]),
        ),
        (
            "bits too wide",
            object(vec![
                ("rows", Tree::UInt64(1)),
                (
                    "histogram",
                    Tree::Array(vec![Tree::Array(vec![
                        Tree::UInt64(u64::from(u32::MAX) + 1),
                        Tree::UInt64(1),
                    ])]),
                ),
            ]),
        ),
        (
            "confidence as text",
            object(vec![
                ("rows", Tree::UInt64(1)),
                ("confidence", text("high")),
            ]),
        ),
        (
            "confidence as an integer",
            object(vec![
                ("rows", Tree::UInt64(1)),
                ("confidence", Tree::UInt64(1)),
            ]),
        ),
    ] {
        let error = stats_frame(&bad).unwrap_err();
        assert_eq!(reason_of(&error), (None, Some(Reason::NotStats)), "{what}");
    }
}

/// The new kinds query as the typed path does: an `int8` field's
/// orderings are the typed `i8` ORE terms, whatever integer width the
/// host sends; an `int128` field's range is the typed `i128` range; a
/// date, timestamp and decimal answer `eq` with the equality term the
/// record path stores; and an integer reads as a decimal, so `34`
/// finds `34.00`.
#[tokio::test]
async fn the_new_kinds_derive_the_typed_paths_terms() {
    use recipher_aead::plaintext::{Int, Logical, Physical, Raw, TimeUnit};
    let cipher = cipher().await;
    let keyset = cipher.default_keyset();
    let plan = record::Plan::from_frame(
        frame_of(&Tree::Object(vec![
            field("tiny", "int16", vec![text("c"), text("ore")]),
            field("huge", "int128", vec![text("c"), text("ope")]),
            field("day", "date", vec![text("c"), text("eq")]),
            field("at", "timestamp", vec![text("c"), text("eq")]),
            field("price", "decimal", vec![text("c"), text("eq")]),
        ]))
        .as_protected_ref()
        .as_deref(),
    )
    .expect("the plan parses");
    let frame =
        |ty: Option<Logical>, value: Physical<'_>| OwnedFrame::of(Raw(ty, value)).expect("a value");
    let int = |int: Int| frame(None, Physical::Int(int));
    let ask = |name: &'static str, operator: Op, input: OwnedFrame| {
        let plan = &plan;
        let keyset = &keyset;
        async move {
            query_term(keyset, plan, name, operator, input, &NoTargets)?
                .await
                .map_err(Error::Cipher)
        }
    };

    let typed = reference::<OreTerm<i16>>("tiny")
        .lt(-8i16)
        .encrypt(&keyset)
        .await
        .unwrap();
    for input in [
        int(Int::I8(-8)),
        vf(&Tree::Int64(-8)),
        vf(&Tree::Float64(-8.0)),
    ] {
        let term = ask("tiny", Op::Lt, input).await.unwrap();
        assert_eq!(term.operand(), &Operand::One(typed.to_bytes()));
    }
    let refused = ask("tiny", Op::Lt, vf(&Tree::Int64(70_000))).await;
    assert!(
        matches!(&refused, Err(error) if reason_of(error) == (Some("tiny"), Some(Reason::FieldType))),
        "70000 is no int16: {refused:?}"
    );

    let typed = reference::<OpeTerm<i128>>("huge")
        .between(i128::MIN, i128::MAX)
        .encrypt(&keyset)
        .await
        .unwrap();
    let bounds = OwnedFrame::of(vec![
        Raw(None, Physical::Int(Int::I128(i128::MIN))),
        Raw(None, Physical::Int(Int::I128(i128::MAX))),
    ])
    .unwrap();
    let term = ask("huge", Op::Between, bounds).await.unwrap();
    assert_eq!(
        term.operand(),
        &Operand::Range {
            lo: typed.lo().to_bytes(),
            hi: typed.hi().to_bytes(),
        }
    );
    let inverted = OwnedFrame::of(vec![
        Raw(None, Physical::Int(Int::I128(1))),
        Raw(None, Physical::Int(Int::I128(0))),
    ])
    .unwrap();
    assert!(
        ask("huge", Op::Between, inverted).await.is_ok(),
        "an inverted 128-bit range is not refused"
    );

    let stored = |value: &OwnedFrame, name: &'static str| {
        let keyset = &keyset;
        let ctx = super::super::context(
            recipher_frame::serde::to_vec(&("users", name))
                .expect("frames")
                .as_protected_ref(),
        )
        .expect("context");
        // A frame is not `Clone`: the future owns a frame of the same bytes.
        let mut bytes = vitaminc_protected::Buffer::new();
        bytes.extend_from_slice(value.frame().as_bytes());
        let value = OwnedFrame::from_buffer(bytes).expect("a frame");
        async move {
            super::super::term(keyset, &value, &IndexSpec::Equality, ctx)
                .await
                .unwrap()
        }
    };
    let day = frame(Some(Logical::Date), Physical::Int(Int::I32(19_782)));
    let expected = stored(&day, "day").await;
    let term = ask("day", Op::Eq, day).await.unwrap();
    assert_eq!(term.operand(), &Operand::One(expected));
    let at = frame(
        Some(Logical::Timestamp(TimeUnit::Nanos)),
        Physical::Int(Int::I128(1_760_662_923_123_456_789)),
    );
    let expected = stored(&at, "at").await;
    let term = ask("at", Op::Eq, at).await.unwrap();
    assert_eq!(term.operand(), &Operand::One(expected));
    let price = frame(
        Some(Logical::Decimal { scale: 2 }),
        Physical::Int(Int::I64(3400)),
    );
    let thirty_four = stored(&price, "price").await;
    for input in [
        frame(
            Some(Logical::Decimal { scale: 0 }),
            Physical::Int(Int::I64(34)),
        ),
        vf(&Tree::Int32(34)),
        int(Int::U8(34)),
    ] {
        let term = ask("price", Op::Eq, input).await.unwrap();
        assert_eq!(
            term.operand(),
            &Operand::One(thirty_four.clone()),
            "34 is 34.00"
        );
    }
    for (name, operator) in [("day", Op::Lt), ("at", Op::Gt), ("price", Op::Between)] {
        let refused = ask(name, operator, vf(&Tree::Int32(1))).await;
        assert!(
            matches!(&refused, Err(error) if reason_of(error) == (Some(name), Some(Reason::OperatorNotAnswered))),
            "{name} answers no ordering: {refused:?}"
        );
    }
    let operators = |name: &str| {
        field_operators(&plan, name, &NoTargets)
            .unwrap()
            .into_iter()
            .map(|(op, _)| op)
            .collect::<Vec<_>>()
    };
    assert_eq!(operators("day"), [Op::Eq]);
    assert_eq!(operators("price"), [Op::Eq]);
    assert_eq!(
        operators("tiny"),
        [Op::Lt, Op::Lte, Op::Gt, Op::Gte, Op::Between]
    );
}

/// A range whose low bound is above its high bound is not refused, as
/// SQL's `BETWEEN` is not: it is checked, and its terms derived, like
/// any other range, and matches nothing.
#[tokio::test]
async fn an_inverted_range_is_a_query_like_any_other() {
    let cipher = cipher().await;
    let keyset = cipher.default_keyset();
    // `score` declares OPE alone, whose terms compare as bytes.
    let inverted = Tree::Array(vec![Tree::Int64(65), Tree::Int64(18)]);
    assert!(check_query(&users(), "score", Op::Between, vf(&inverted), &NoTargets).is_ok());
    let term = query(&keyset, "score", Op::Between, inverted)
        .await
        .expect("derived");
    let Operand::Range { lo, hi } = term.operand() else {
        panic!("a range");
    };
    assert!(lo > hi, "the bounds as given, and the terms in their order");
}

#[test]
fn a_count_is_read_at_any_width_and_never_negative() {
    let rows = |value: Tree| stats_frame(&Tree::Object(vec![("rows".into(), value)]));
    for value in [
        Tree::Int32(7),
        Tree::Int64(7),
        Tree::UInt32(7),
        Tree::UInt64(7),
    ] {
        assert_eq!(rows(value).unwrap(), Stats::declared(7));
    }
    for value in [Tree::Int32(-7), Tree::Int64(-7), Tree::Float64(7.0)] {
        assert!(rows(value).is_err());
    }
    let confidence = stats_frame(&Tree::Object(vec![
        ("rows".into(), Tree::Int32(3)),
        ("confidence".into(), Tree::Float32(0.5)),
    ]))
    .unwrap();
    assert_eq!(confidence, Stats::declared(3).with_confidence(0.5));
}

#[test]
fn a_limit_is_its_rows_or_null() {
    assert!(matches!(
        value_of(&Limit::Rows(11).rows()),
        Tree::UInt64(11)
    ));
    assert!(matches!(value_of(&Limit::Unbounded.rows()), Tree::Null));
}

#[tokio::test]
async fn a_query_term_writes_every_key_in_order() {
    let cipher = cipher().await;
    let keyset = cipher.default_keyset();
    let term = query(
        &keyset,
        "age",
        Op::Between,
        Tree::Array(vec![Tree::UInt32(1), Tree::UInt32(2)]),
    )
    .await
    .unwrap();
    let Tree::Object(entries) = value_of(&term) else {
        panic!("an object");
    };
    let keys: Vec<&str> = entries.iter().map(|(k, _)| k.as_str()).collect();
    assert_eq!(
        keys,
        ["operator", "fidelity", "index", "domain", "encoding", "term"]
    );
    assert!(matches!(&entries[0].1, Tree::String(s) if s.as_bytes() == b"between"));
    assert!(matches!(&entries[1].1, Tree::String(s) if s.as_bytes() == b"exact"));
    assert!(matches!(&entries[2].1, Tree::String(s) if s.as_bytes() == b"ore"));
    assert!(matches!(&entries[3].1, Tree::Null));
    assert!(matches!(&entries[4].1, Tree::String(s) if s.as_bytes() == b"bytes"));
    let Operand::Range { lo, hi } = term.operand() else {
        panic!("a range");
    };
    assert!(matches!(
        &entries[5].1,
        Tree::Array(bounds) if matches!(
            bounds.as_slice(),
            [Tree::Bytes(l), Tree::Bytes(h)] if l.as_slice() == lo && h.as_slice() == hi
        )
    ));
}

fn descriptor(
    kind: Option<ValueKind>,
    indexes: &[&str],
    query: bool,
    producible: bool,
) -> TargetDescriptor {
    TargetDescriptor::new(
        "Some",
        "some",
        "",
        kind,
        "public.some",
        indexes.iter().map(|i| (*i).to_owned()).collect(),
        query.then(|| "SomeQuery".to_owned()),
        query.then(|| "eql_v3.query_some".to_owned()),
        producible,
        (!producible).then(|| "not yet".to_owned()),
    )
}

/// A type answers the exact operators of one value its indexes answer,
/// and only once the engine produces it and it has a query twin.
#[test]
fn a_target_answers_the_exact_single_value_operators_of_its_indexes() {
    let string = Some(ValueKind::String);
    let int = Some(ValueKind::Int64);
    assert_eq!(
        descriptor(string, &["eq"], true, true).operators(),
        [Op::Eq]
    );
    assert_eq!(
        descriptor(int, &["eq", "ore"], true, true).operators(),
        [Op::Eq, Op::Lt, Op::Lte, Op::Gt, Op::Gte],
        "no between: the twin is one value"
    );
    assert!(
        descriptor(string, &["match"], true, true)
            .operators()
            .is_empty(),
        "no probabilistic operator until the descriptor carries the index's options"
    );
    let options = eql_match();
    let with_options =
        descriptor(string, &["match"], true, true).with_match_options(options.clone());
    assert_eq!(with_options.operators(), [Op::Matches]);
    assert_eq!(
        target_operators(&with_options),
        [(Op::Matches, IndexSpec::Match(options))],
        "the type's match index answers under the type's options"
    );
    assert!(descriptor(string, &["eq"], true, false)
        .operators()
        .is_empty());
    assert!(descriptor(string, &["eq"], false, true)
        .operators()
        .is_empty());
    assert!(descriptor(None, &["eq"], true, true).operators().is_empty());
    assert!(descriptor(Some(ValueKind::Object), &["json"], true, true)
        .operators()
        .is_empty());
}

#[test]
fn a_targets_operators_are_listed_in_its_wire_form() {
    let Tree::Object(entries) = value_of(&descriptor(Some(ValueKind::Int64), &["ore"], true, true))
    else {
        panic!("an object");
    };
    let (key, Tree::Array(operators)) = &entries[10] else {
        panic!("a list");
    };
    assert_eq!(key, "operators");
    assert_eq!(operators.len(), 4);
    let Tree::Object(first) = &operators[0] else {
        panic!("an object");
    };
    let first: Vec<(&str, &[u8])> = first
        .iter()
        .map(|(k, v)| match v {
            Tree::String(s) => (k.as_str(), s.as_bytes()),
            _ => panic!("{k} is a string"),
        })
        .collect();
    assert_eq!(
        first,
        [
            ("operator", b"lt".as_slice()),
            ("fidelity", b"exact".as_slice()),
            ("arity", b"one".as_slice()),
            ("index", b"ore".as_slice()),
            ("input", b"value".as_slice())
        ]
    );
}

/// What a field is said to answer is what a query on it finds: every
/// listed operator derives a term through the listed index, and every
/// other is refused as not answered.
#[tokio::test]
async fn a_fields_operators_are_exactly_the_queries_it_answers() {
    let cipher = cipher().await;
    let keyset = cipher.default_keyset();
    let input = |kind: &str, op: Op| {
        let one = if kind == "string" {
            text("alice smith")
        } else {
            Tree::UInt32(7)
        };
        if op.takes_pair() {
            Tree::Array(vec![one.clone(), one])
        } else {
            one
        }
    };
    for (name, kind, want) in [
        ("email", "string", vec![(Op::Eq, IndexSpec::Equality)]),
        (
            "name",
            "string",
            vec![(Op::Matches, IndexSpec::Match(MatchOptions::default()))],
        ),
        (
            "age",
            "uint32",
            vec![
                (Op::Lt, IndexSpec::Ore),
                (Op::Lte, IndexSpec::Ore),
                (Op::Gt, IndexSpec::Ore),
                (Op::Gte, IndexSpec::Ore),
                (Op::Between, IndexSpec::Ore),
            ],
        ),
        (
            "nickname",
            "string",
            vec![
                (Op::Lt, IndexSpec::Ore),
                (Op::Lte, IndexSpec::Ore),
                (Op::Gt, IndexSpec::Ore),
                (Op::Gte, IndexSpec::Ore),
                (Op::Between, IndexSpec::Ore),
            ],
        ),
    ] {
        let listed = field_operators(&users(), name, &NoTargets).unwrap();
        assert_eq!(listed, want, "{name}");
        for op in Op::ALL {
            let found = query(&keyset, name, op, input(kind, op)).await;
            match (listed.iter().find(|(listed, _)| *listed == op), found) {
                (Some((_, index)), Ok(term)) => {
                    assert_eq!(term.index(), index, "{name} {op}");
                }
                (Some(_), Err(error)) => panic!("{name} {op} is listed and refused: {error}"),
                (None, Ok(_)) => panic!("{name} {op} is not listed and answered"),
                (None, Err(error)) => assert_eq!(
                    reason_of(&error),
                    (Some(name), Some(Reason::OperatorNotAnswered)),
                    "{name} {op}"
                ),
            }
        }
    }
}

#[test]
fn a_field_the_plan_lacks_has_no_operators() {
    let error = field_operators(&users(), "phone", &NoTargets).unwrap_err();
    assert_eq!(
        reason_of(&error),
        (Some("phone"), Some(Reason::NoSuchField))
    );
}

#[test]
fn an_operator_is_written_with_every_key_in_order() {
    let Tree::Object(entries) = operator_value(Op::Between, &IndexSpec::Ope) else {
        panic!("an object");
    };
    let entries: Vec<(&str, &[u8])> = entries
        .iter()
        .map(|(k, v)| match v {
            Tree::String(s) => (k.as_str(), s.as_bytes()),
            _ => panic!("{k} is a string"),
        })
        .collect();
    assert_eq!(
        entries,
        [
            ("operator", b"between".as_slice()),
            ("fidelity", b"exact".as_slice()),
            ("arity", b"pair".as_slice()),
            ("index", b"ope".as_slice()),
            ("input", b"pair".as_slice())
        ]
    );
    let Tree::Object(entries) =
        operator_value(Op::Matches, &IndexSpec::Match(MatchOptions::default()))
    else {
        panic!("an object");
    };
    assert!(matches!(&entries[1].1, Tree::String(s) if s.as_bytes() == b"probabilistic"));
    assert!(matches!(&entries[2].1, Tree::String(s) if s.as_bytes() == b"one"));
}

/// EQL's match options: not the default, so a test that passes under
/// them did not fall back to the default by mistake.
fn eql_match() -> MatchOptions {
    MatchOptions {
        k: 6,
        m: 2048,
        ..MatchOptions::default()
    }
}

/// A resolver holding one type with a match index built under
/// [`eql_match`], whose query twin is a fixed JSON value with a `bf`.
struct MatchType;

impl TargetResolver for MatchType {
    fn targets(&self) -> Vec<TargetDescriptor> {
        vec![descriptor(Some(ValueKind::String), &["match"], true, true)
            .with_match_options(eql_match())]
    }
    fn encrypt<'a, K: 'static>(
        &self,
        _: &str,
        _: Option<&crate::dynamic::TargetOptions>,
        _: &'a KeysetCipher<'_, K>,
        _: &Label,
        _: &crate::context::DeclaredContext,
        _: Frame<'_>,
    ) -> Result<Pending<'a, Vec<u8>, K>, TargetError> {
        unreachable!("a query encrypts nothing")
    }
    fn decrypt<'a, K: 'static>(
        &self,
        _: &str,
        _: &'a crate::StackCipher<K>,
        _: &Label,
        _: &crate::context::DeclaredContext,
        _: &[u8],
    ) -> Result<Pending<'a, OwnedFrame, K>, TargetError> {
        unreachable!("a query decrypts nothing")
    }
    fn query<'a, K: 'static>(
        &self,
        _: &str,
        _: &IndexSpec,
        keyset: &'a KeysetCipher<'_, K>,
        _: &Label,
        _: &crate::context::DeclaredContext,
        _: Frame<'_>,
    ) -> Result<Pending<'a, Vec<u8>, K>, TargetError> {
        Ok(Pending::ready(keyset, Ok(br#"{"bf":[1,5,2047]}"#.to_vec())))
    }
}

fn match_type_plan() -> Plan {
    record::Plan::from_frame_with(
        frame_of(&Tree::Object(vec![(
            "name".into(),
            Tree::Object(vec![
                (
                    "context".into(),
                    Tree::Array(vec![text("users"), text("name")]),
                ),
                ("target".into(), text("Some")),
            ]),
        )]))
        .as_protected_ref()
        .as_deref(),
        &MatchType,
    )
    .unwrap()
}

/// A type whose match options are known answers `matches` through its
/// twin: the term is the twin's JSON under its query domain, the
/// query's refusals come first, and `verify` and `target_limit` run
/// under the type's options, reading the twin's `bf`.
#[tokio::test]
async fn a_target_with_match_options_answers_matches_through_its_twin() {
    let cipher = cipher().await;
    let keyset = cipher.default_keyset();
    let plan = match_type_plan();
    assert_eq!(
        field_operators(&plan, "name", &MatchType).unwrap(),
        [(Op::Matches, IndexSpec::Match(eql_match()))]
    );
    let term = query_term(
        &keyset,
        &plan,
        "name",
        Op::Matches,
        text("Alice"),
        &MatchType,
    )
    .unwrap()
    .await
    .unwrap();
    assert_eq!(
        term.operand(),
        &Operand::One(br#"{"bf":[1,5,2047]}"#.to_vec())
    );
    assert_eq!(term.domain(), Some("eql_v3.query_some"));
    assert_eq!(term.fidelity(), Fidelity::Probabilistic);

    // Text that cuts no token is refused before the twin is asked for.
    let error = query_term(&keyset, &plan, "name", Op::Matches, text("al"), &MatchType)
        .map(drop)
        .unwrap_err();
    assert!(
        matches!(
            error,
            Error::Cipher(crate::Error::Term(TermError::EmptyTermText))
        ),
        "{error:?}"
    );
    let error = query_term(&keyset, &plan, "name", Op::Eq, text("Alice"), &MatchType)
        .map(drop)
        .unwrap_err();
    assert_eq!(
        reason_of(&error),
        (Some("name"), Some(Reason::OperatorNotAnswered))
    );

    assert_eq!(
        verify(
            &plan,
            "name",
            Op::Matches,
            text("ALICE"),
            &[text("say alice nguyen"), text("alison"), Tree::Null],
            &MatchType,
        )
        .unwrap(),
        [true, false, false]
    );

    let stats = Stats::declared(1_000_000);
    let options = eql_match();
    assert_eq!(
        target_limit(
            &plan,
            "name",
            Op::Matches,
            br#"{"bf":[1,5,2047]}"#,
            10,
            &stats,
            &MatchType
        )
        .unwrap(),
        match_limit(3, &options, None, 10, &stats),
        "three positions read from the twin's bf"
    );
    for refused in [
        br#"{"bf":[]}"#.as_slice(),
        br#"{"bf":[5,1]}"#,
        br#"{"bf":[5,5]}"#,
        br#"{"bf":[1,2048]}"#,
        br#"{"bf":[-1]}"#,
        br#"{"hm":"00"}"#,
        br#"[1,5]"#,
        &[1, 0, 5, 0],
    ] {
        let error =
            target_limit(&plan, "name", Op::Matches, refused, 10, &stats, &MatchType).unwrap_err();
        assert_eq!(
            reason_of(&error),
            (Some("name"), Some(Reason::NotAQueryTerm)),
            "{}",
            String::from_utf8_lossy(refused)
        );
    }
}

/// A resolver holding one type that answers `eq`, whose query is a
/// fixed JSON value: what a target field's query term carries.
struct OneType;

impl TargetResolver for OneType {
    fn targets(&self) -> Vec<TargetDescriptor> {
        vec![descriptor(Some(ValueKind::String), &["eq"], true, true)]
    }
    fn encrypt<'a, K: 'static>(
        &self,
        _: &str,
        _: Option<&crate::dynamic::TargetOptions>,
        _: &'a KeysetCipher<'_, K>,
        _: &Label,
        _: &crate::context::DeclaredContext,
        _: Frame<'_>,
    ) -> Result<Pending<'a, Vec<u8>, K>, TargetError> {
        unreachable!("a query encrypts nothing")
    }
    fn decrypt<'a, K: 'static>(
        &self,
        _: &str,
        _: &'a crate::StackCipher<K>,
        _: &Label,
        _: &crate::context::DeclaredContext,
        _: &[u8],
    ) -> Result<Pending<'a, OwnedFrame, K>, TargetError> {
        unreachable!("a query decrypts nothing")
    }
    fn query<'a, K: 'static>(
        &self,
        _: &str,
        _: &IndexSpec,
        keyset: &'a KeysetCipher<'_, K>,
        _: &Label,
        _: &crate::context::DeclaredContext,
        _: Frame<'_>,
    ) -> Result<Pending<'a, Vec<u8>, K>, TargetError> {
        Ok(Pending::ready(keyset, Ok(br#"{"hm":"00"}"#.to_vec())))
    }
}

#[tokio::test]
async fn a_target_field_answers_with_its_types_query_and_domain() {
    let cipher = cipher().await;
    let keyset = cipher.default_keyset();
    let plan = record::Plan::from_frame_with(
        frame_of(&Tree::Object(vec![(
            "email".into(),
            Tree::Object(vec![
                (
                    "context".into(),
                    Tree::Array(vec![text("users"), text("email")]),
                ),
                ("target".into(), text("Some")),
            ]),
        )]))
        .as_protected_ref()
        .as_deref(),
        &OneType,
    )
    .unwrap();
    let term = query_term(&keyset, &plan, "email", Op::Eq, text("a"), &OneType)
        .unwrap()
        .await
        .unwrap();
    assert_eq!(term.operand(), &Operand::One(br#"{"hm":"00"}"#.to_vec()));
    assert_eq!(term.domain(), Some("eql_v3.query_some"));
    assert_eq!(term.index(), &IndexSpec::Equality);
    assert_eq!(
        field_operators(&plan, "email", &OneType).unwrap(),
        [(Op::Eq, IndexSpec::Equality)],
        "a target field answers what its type lists"
    );
    for op in [Op::Lt, Op::Matches, Op::Between] {
        let error = query_term(&keyset, &plan, "email", op, text("a"), &OneType)
            .map(drop)
            .unwrap_err();
        assert_eq!(
            reason_of(&error),
            (Some("email"), Some(Reason::OperatorNotAnswered)),
            "{op}"
        );
    }
    let error = verify(
        &plan,
        "email",
        Op::Eq,
        text("a"),
        Vec::<Tree>::new(),
        &OneType,
    )
    .unwrap_err();
    assert_eq!(
        reason_of(&error),
        (Some("email"), Some(Reason::ExactOperator))
    );
}

/// A resolver holding one text type with an equality and a block ORE
/// index, whose query twin carries both terms when `every_term` is set
/// and the answering index's alone otherwise.
struct OrderedText {
    every_term: bool,
}

impl TargetResolver for OrderedText {
    fn targets(&self) -> Vec<TargetDescriptor> {
        let descriptor = descriptor(Some(ValueKind::String), &["eq", "ore_block"], true, true);
        vec![if self.every_term {
            descriptor.with_query_carrying_every_term()
        } else {
            descriptor
        }]
    }
    fn encrypt<'a, K: 'static>(
        &self,
        _: &str,
        _: Option<&crate::dynamic::TargetOptions>,
        _: &'a KeysetCipher<'_, K>,
        _: &Label,
        _: &crate::context::DeclaredContext,
        _: Frame<'_>,
    ) -> Result<Pending<'a, Vec<u8>, K>, TargetError> {
        unreachable!("a query encrypts nothing")
    }
    fn decrypt<'a, K: 'static>(
        &self,
        _: &str,
        _: &'a crate::StackCipher<K>,
        _: &Label,
        _: &crate::context::DeclaredContext,
        _: &[u8],
    ) -> Result<Pending<'a, OwnedFrame, K>, TargetError> {
        unreachable!("a query decrypts nothing")
    }
    fn query<'a, K: 'static>(
        &self,
        _: &str,
        _: &IndexSpec,
        keyset: &'a KeysetCipher<'_, K>,
        _: &Label,
        _: &crate::context::DeclaredContext,
        _: Frame<'_>,
    ) -> Result<Pending<'a, Vec<u8>, K>, TargetError> {
        Ok(Pending::ready(
            keyset,
            Ok(br#"{"hm":"00","ob":"00"}"#.to_vec()),
        ))
    }
}

/// A plan with one field, `email`, naming [`OrderedText`]'s type.
fn ordered_text_plan(resolver: &OrderedText) -> Plan {
    record::Plan::from_frame_with(
        frame_of(&Tree::Object(vec![(
            "email".into(),
            Tree::Object(vec![
                (
                    "context".into(),
                    Tree::Array(vec![text("users"), text("email")]),
                ),
                ("target".into(), text("Some")),
            ]),
        )]))
        .as_protected_ref()
        .as_deref(),
        resolver,
    )
    .unwrap()
}

mod given_a_twin_that_carries_every_term {
    use super::*;

    /// `eq` derives the block ORE term too, so text block ORE cannot
    /// order is refused at a binding's boundary and before the twin is
    /// asked for, as for an ordering.
    #[tokio::test]
    async fn eq_is_refused_for_what_the_order_index_refuses() {
        let resolver = OrderedText { every_term: true };
        let plan = ordered_text_plan(&resolver);
        let cipher = cipher().await;
        let keyset = cipher.default_keyset();
        for op in [Op::Eq, Op::Lt] {
            let checked = check_query(&plan, "email", op, text("ab\0"), &resolver);
            ordered_text_assertions::trailing_nul(&checked, &format!("{op} at the boundary"));
            let derived =
                query_term(&keyset, &plan, "email", op, text("ab\0"), &resolver).map(drop);
            ordered_text_assertions::trailing_nul(&derived, &format!("{op} before the twin"));
            assert!(
                check_query(&plan, "email", op, text("bob"), &resolver).is_ok(),
                "{op}: text both indexes take is a query"
            );
        }
    }
}

mod given_a_twin_that_carries_the_answering_term_alone {
    use super::*;

    /// Nothing derives a block ORE term for `eq`, so text block ORE
    /// cannot order is an `eq` query, and still no ordering.
    #[tokio::test]
    async fn eq_is_answered_for_text_the_order_index_refuses() {
        let resolver = OrderedText { every_term: false };
        let plan = ordered_text_plan(&resolver);
        let cipher = cipher().await;
        let keyset = cipher.default_keyset();
        assert!(
            check_query(&plan, "email", Op::Eq, text("ab\0"), &resolver).is_ok(),
            "the boundary passes `eq`"
        );
        assert!(
            query_term(&keyset, &plan, "email", Op::Eq, text("ab\0"), &resolver).is_ok(),
            "`eq` is derived"
        );
        let checked = check_query(&plan, "email", Op::Lt, text("ab\0"), &resolver);
        ordered_text_assertions::trailing_nul(&checked, "lt at the boundary");
    }
}

mod ordered_text_assertions {
    use super::*;

    pub(super) fn trailing_nul<T: fmt::Debug>(result: &Result<T, Error>, what: &str) {
        assert!(
            matches!(
                result,
                Err(Error::Cipher(crate::Error::Term(
                    TermError::OreBlockTrailingNul
                )))
            ),
            "{what}: refused as block ORE text ending in NUL: {result:?}"
        );
    }
}
