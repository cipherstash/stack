//! The query fixture: a query a binding names by operator derives the term
//! the field reference of the same field of a derived record derives, and a
//! probabilistic term's two questions answer as the typed `MatchQuery`
//! answers them (ADR-0009; ADR-0007, amended 2026-10-16).
//! `tests/fixtures/query_operators.json` records each query's term, a page
//! of verified values and a few fetch limits, so the Go SDK's tests can hold
//! the guest's `se_query_term`, `se_verify` and `se_target_limit` exports to
//! the same results; its README gives the schema.
//!
//! Every query derives under the deterministic key source the record
//! fixture uses, whose index key is `FakeDataKeySource`'s, so nothing in the
//! file depends on a nonce: a run that derives other bytes fails, and
//! `STACK_ENCRYPT_UPDATE_FIXTURES=1 cargo test --test query_operators
//! --all-features` rewrites the file when a derivation changes on purpose.
#![cfg(feature = "dynamic")]

mod common;

use stack_encrypt::AsProtectedRef as _;
use std::path::PathBuf;

use common::frames::{frame, object};
use common::{deterministic_cipher, DeterministicSource};
use recipher_aead::plaintext::{Physical, Raw};
use serde_json::{json, Value as Json};
use stack_encrypt::dynamic::{self, frame::OwnedFrame, record, NoTargets, Op, Operand, QueryTerm};
use stack_encrypt::index::{EqualityTerm, MatchQuery, MatchTerms, OreTerm};
use stack_encrypt::op::{Limit, Probabilistic, Stats};
use stack_encrypt::target::EncryptTarget;
use stack_encrypt::{Encrypted, KeysetCipher};
use zeroize::Zeroize;

const SEED: [u8; 32] = *b"stack-encrypt record fixture v1 ";

/// The declaration every query runs on, in the data grammar.
fn plan_json() -> Json {
    json!({
        "email": { "context": ["users", "email"], "outputs": ["c", "eq"], "type": "string" },
        "age": { "context": ["users", "age"], "outputs": ["c", "eq", "ore"], "type": "uint32" },
        "name": { "context": ["users", "name"], "outputs": ["c", "match"], "type": "string" },
        "score": { "context": ["users", "score"], "outputs": ["c", "ore"], "type": "float64" }
    })
}

#[derive(Clone, Zeroize)]
struct User {
    email: String,
    age: u32,
    name: String,
    score: f64,
}

/// The declaration every query runs on, as a derived record: the scope,
/// the field names and the indexes of [`plan_json`], so each field's
/// field reference derives under the label the data plan gives the field.
#[derive(EncryptTarget)]
#[stash(struct = User, scope = "users")]
#[allow(dead_code)]
struct EncryptedUser {
    email: Encrypted<EqualityTerm>,
    age: Encrypted<(EqualityTerm, OreTerm<u32>)>,
    name: Encrypted<MatchTerms>,
    score: Encrypted<OreTerm<f64>>,
}

/// Each query: a field, an operator and its input, as a binding sends them.
fn queries() -> Vec<(&'static str, Op, Json)> {
    vec![
        ("email", Op::Eq, json!("bob@example.com")),
        ("age", Op::Eq, json!(34)),
        ("age", Op::Lt, json!(40)),
        ("age", Op::Lte, json!(40)),
        ("age", Op::Gt, json!(18)),
        ("age", Op::Gte, json!(18)),
        ("age", Op::Between, json!([18, 65])),
        ("name", Op::Matches, json!("alice")),
        ("name", Op::Matches, json!("ali")),
        ("score", Op::Lt, json!(1.5)),
        ("score", Op::Between, json!([-0.5, 2.5])),
    ]
}

/// The page `verify` answers for `matches "alice"` on `name`.
fn page() -> Json {
    json!(["Alice Smith", "alicia", "Bob", "malice", "ALICE", null])
}

/// The statistics each recorded limit is sized under.
fn stats_cases() -> Vec<(Json, Stats)> {
    vec![
        (
            json!({ "rows": 1_000_000, "histogram": [[40, 500_000], [120, 500_000]] }),
            Stats::measured(1_000_000, [(40, 500_000), (120, 500_000)]),
        ),
        (
            json!({ "rows": 1_000_000, "histogram": [[40, 1_000_000]], "confidence": 0.5 }),
            Stats::measured(1_000_000, [(40, 1_000_000)]).with_confidence(0.5),
        ),
        (json!({ "rows": 1_000_000 }), Stats::declared(1_000_000)),
    ]
}

/// A plan written as JSON, as frame bytes: what a binding sends.
fn frame_of_json(value: &Json) -> vitaminc_protected::Buffer {
    recipher_frame::serde::to_vec(value).expect("frames")
}

/// A JSON value as the frame a binding sends: a number is a `u64` when it
/// is one, else an `f64`.
fn frame_of_value(value: &Json) -> OwnedFrame {
    match value {
        Json::Null => frame(Raw(None, Physical::Null)),
        Json::String(s) => frame(s.as_str()),
        Json::Array(items) => frame(items.iter().map(frame_of_value).collect::<Vec<_>>()),
        Json::Object(entries) => object(
            entries
                .iter()
                .map(|(k, v)| (k.as_str(), frame_of_value(v)))
                .collect(),
        ),
        Json::Number(n) => match n.as_u64() {
            Some(n) => frame(n),
            None => frame(n.as_f64().expect("a number")),
        },
        Json::Bool(b) => frame(*b),
    }
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// A query term as the fixture holds it: the wire form's keys, the bytes in
/// hex.
fn json_of_term(term: &QueryTerm) -> Json {
    json!({
        "operator": term.operator().name(),
        "fidelity": term.fidelity().name(),
        "index": term.index().output_key(),
        "domain": term.domain(),
        "term": match term.operand() {
            Operand::One(bytes) => json!(hex(bytes)),
            Operand::Range { lo, hi } => json!([hex(lo), hex(hi)]),
            Operand::Text(text) => json!(text),
            Operand::TextList(texts) => json!(texts),
        },
    })
}

fn limit_json(limit: Limit) -> Json {
    limit.rows().map_or(Json::Null, |rows| json!(rows))
}

/// The term of the field's reference for the same query, as the operand's
/// bytes: the proof that the data path derives what a Rust caller does.
async fn typed_operand(
    keyset: &KeysetCipher<'_, DeterministicSource>,
    field: &str,
    operator: Op,
    input: &Json,
) -> Operand {
    let int = |value: &Json| u32::try_from(value.as_u64().expect("an integer")).expect("a u32");
    let float = |value: &Json| value.as_f64().expect("a number");
    let text = |value: &Json| value.as_str().expect("text").to_owned();
    let one = Operand::One;
    match (field, operator) {
        ("email", Op::Eq) => one(EncryptedUser::EMAIL
            .eq(text(input))
            .encrypt(keyset)
            .await
            .expect("eq")
            .to_bytes()),
        ("age", Op::Eq) => one(EncryptedUser::AGE
            .eq(int(input))
            .encrypt(keyset)
            .await
            .expect("eq")
            .to_bytes()),
        ("age", Op::Lt) => one(EncryptedUser::AGE
            .lt(int(input))
            .encrypt(keyset)
            .await
            .expect("lt")
            .to_bytes()),
        ("age", Op::Lte) => one(EncryptedUser::AGE
            .lte(int(input))
            .encrypt(keyset)
            .await
            .expect("lte")
            .to_bytes()),
        ("age", Op::Gt) => one(EncryptedUser::AGE
            .gt(int(input))
            .encrypt(keyset)
            .await
            .expect("gt")
            .to_bytes()),
        ("age", Op::Gte) => one(EncryptedUser::AGE
            .gte(int(input))
            .encrypt(keyset)
            .await
            .expect("gte")
            .to_bytes()),
        ("age", Op::Between) => {
            let range = EncryptedUser::AGE
                .between(int(&input[0]), int(&input[1]))
                .encrypt(keyset)
                .await
                .expect("between");
            Operand::Range {
                lo: range.lo().to_bytes(),
                hi: range.hi().to_bytes(),
            }
        }
        ("name", Op::Matches) => one(typed_match(keyset, &text(input)).await.to_bytes()),
        ("score", Op::Lt) => one(EncryptedUser::SCORE
            .lt(float(input))
            .encrypt(keyset)
            .await
            .expect("lt")
            .to_bytes()),
        ("score", Op::Between) => {
            let range = EncryptedUser::SCORE
                .between(float(&input[0]), float(&input[1]))
                .encrypt(keyset)
                .await
                .expect("between");
            Operand::Range {
                lo: range.lo().to_bytes(),
                hi: range.hi().to_bytes(),
            }
        }
        other => panic!("no typed query for {other:?}"),
    }
}

async fn typed_match(keyset: &KeysetCipher<'_, DeterministicSource>, input: &str) -> MatchQuery {
    EncryptedUser::NAME
        .matches(input)
        .encrypt(keyset)
        .await
        .expect("matches")
}

async fn data_term(
    keyset: &KeysetCipher<'_, DeterministicSource>,
    plan: &record::Plan,
    field: &str,
    operator: Op,
    input: &Json,
) -> QueryTerm {
    dynamic::query_term(
        keyset,
        plan,
        field,
        operator,
        frame_of_value(input),
        &NoTargets,
    )
    .expect("the query is answered")
    .await
    .expect("the term derives")
}

/// The fixture as this run derives it, checked against the typed path as
/// it is built.
async fn derived() -> Json {
    let cipher = deterministic_cipher(SEED).await;
    let keyset = cipher.default_keyset();
    let plan = record::Plan::from_frame(frame_of_json(&plan_json()).as_protected_ref())
        .expect("the plan parses");

    let mut terms = Vec::new();
    for (field, operator, input) in queries() {
        let term = data_term(&keyset, &plan, field, operator, &input).await;
        assert_eq!(
            term.operand(),
            &typed_operand(&keyset, field, operator, &input).await,
            "{operator} on {field}: the data path derives the field reference's term"
        );
        terms.push(json!({
            "field": field,
            "operator": operator.name(),
            "input": input,
            "term": json_of_term(&term),
        }));
    }

    let typed = typed_match(&keyset, "alice").await;
    let values: Vec<OwnedFrame> = page()
        .as_array()
        .expect("a list")
        .iter()
        .map(frame_of_value)
        .collect();
    let verified = dynamic::verify(
        &plan,
        "name",
        Op::Matches,
        frame_of_value(&json!("alice")),
        &values,
        &NoTargets,
    )
    .expect("verify");
    let typed_verified: Vec<bool> = page()
        .as_array()
        .expect("a list")
        .iter()
        .map(|value| value.as_str().is_some_and(|text| typed.verify(text)))
        .collect();
    assert_eq!(verified, typed_verified, "verify is the typed MatchQuery's");

    let mut limits = Vec::new();
    for input in ["ali", "alice"] {
        let term = data_term(&keyset, &plan, "name", Op::Matches, &json!(input)).await;
        let Operand::One(bytes) = term.operand() else {
            panic!("a match term is one term");
        };
        let typed = typed_match(&keyset, input).await;
        for (stats_json, stats) in stats_cases() {
            let read =
                Stats::from_frame(frame_of_value(&stats_json).into_buffer().as_protected_ref())
                    .expect("stats read");
            assert_eq!(read, stats, "the wire form reads as the typed stats");
            let limit =
                dynamic::target_limit(&plan, "name", Op::Matches, bytes, 10, &read, &NoTargets)
                    .expect("a limit");
            assert_eq!(
                limit,
                typed.target_limit(10, &stats),
                "target_limit is the typed MatchQuery's"
            );
            limits.push(json!({
                "field": "name",
                "operator": "matches",
                "input": input,
                "term": hex(bytes),
                "want": 10,
                "stats": stats_json,
                "limit": limit_json(limit),
            }));
        }
    }

    // The comment is part of the committed fixture, and is compared with it
    // as every other key is: it keeps the wording the fixture was written
    // with.
    json!({
        "_comment": "Query terms derived by operator through the data path (stack_encrypt::dynamic::query_term), each equal to the typed query chain's, with a verified page and fetch limits. Read by tests/query_operators.rs and the Go SDK's tests; the schema is in README.md beside this file. Regenerate with STACK_ENCRYPT_UPDATE_FIXTURES=1; do not edit by hand. After regenerating, run pnpm run code:fix.",
        "key_source": { "kind": "deterministic-sha256", "seed": hex(&SEED) },
        "keyset_id": keyset.keyset_id().await.unwrap().to_string(),
        "plan": plan_json(),
        "queries": terms,
        "verify": {
            "field": "name",
            "operator": "matches",
            "input": "alice",
            "values": page(),
            "verified": verified,
        },
        "target_limit": limits,
    })
}

fn fixture_path() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/query_operators.json")
}

/// The committed fixture is what this run derives. With
/// `STACK_ENCRYPT_UPDATE_FIXTURES=1` it is written first. Updates panic when
/// `STACK_CONFORMANCE_REQUIRED=1`.
#[tokio::test]
async fn the_committed_query_fixture_is_what_the_engine_derives() {
    let update = common::fixture_updates_requested_or_panic();
    let now = derived().await;
    let path = fixture_path();
    if update {
        let mut text = serde_json::to_string_pretty(&now).expect("serialise");
        text.push('\n');
        std::fs::write(&path, text).expect("write the fixture");
    }
    let committed: Json =
        serde_json::from_str(&std::fs::read_to_string(&path).expect("the fixture is committed"))
            .expect("the fixture is JSON");
    assert_eq!(committed, now, "the committed query fixture is today's");
}

/// The fixture pins more than one answer of each kind: a verified page
/// with both outcomes, and limits both finite and unbounded.
#[tokio::test]
async fn the_fixture_pins_both_outcomes() {
    let now = derived().await;
    let verified = now["verify"]["verified"].as_array().expect("a list");
    assert!(verified.contains(&json!(true)) && verified.contains(&json!(false)));
    let limits: Vec<&Json> = now["target_limit"]
        .as_array()
        .expect("a list")
        .iter()
        .map(|case| &case["limit"])
        .collect();
    assert!(limits.iter().any(|limit| limit.is_u64()));
    assert!(limits.iter().any(|limit| limit.is_null()));
}

#[test]
fn enrolled_fixture_tests_are_compiled_and_enabled() {
    common::assert_fixture_tests_registered("query_operators");
}
