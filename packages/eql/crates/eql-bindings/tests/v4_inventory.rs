//! Every v4 inventory entry is the eql-domains catalog domain it claims,
//! under its `eql_v4` name and schema id, and a v4 type admits only `"v": 4`.
//! The expected names and ids are written as literals rather than through the
//! helpers they check.

// `eql_bindings::v4` exists only with the `stack-encrypt` feature.
#![cfg(feature = "stack-encrypt")]

use eql_bindings::v4;
use eql_domains::{Term, CATALOG};
use serde_json::{json, Value};

/// The catalog's scalar domains under their v4 names, in catalog order, then
/// each document family's stored document. v4 has no SteVec bindings, so
/// only scalar domains appear from `CATALOG`. The catalog spells each name
/// with the `eql_v3_` prefix, which is swapped for v4's; a document family
/// is v4 only and spells its own.
fn expected_v4_domains() -> Vec<String> {
    let documents = eql_domains::DOCUMENT_FAMILIES.iter().flat_map(|f| {
        f.domains
            .iter()
            .filter(|d| d.role == eql_domains::DocumentRole::Stored)
            .map(|d| d.sql_domain.trim_start_matches("public.").to_owned())
    });
    CATALOG
        .iter()
        .flat_map(|spec| {
            spec.domains
                .iter()
                .filter(|d| d.is_scalar())
                .map(move |d| spec.domain_name(d))
        })
        .map(|name| {
            let bare = name
                .strip_prefix(eql_domains::PUBLIC_TYPNAME_PREFIX)
                .unwrap_or_else(|| panic!("{name} does not carry the catalog typname prefix"));
            format!("{}{bare}", v4::PUBLIC_TYPNAME_PREFIX)
        })
        .chain(documents)
        .collect()
}

#[test]
fn inventory_covers_the_scalar_catalog_in_order() {
    let actual: Vec<String> = v4::all().iter().map(|e| e.domain().to_string()).collect();
    assert_eq!(
        actual,
        expected_v4_domains(),
        "v4::all() must list the catalog's scalar domains, as eql_v4_*, in catalog \
         order — regenerate with `mise run types:generate`"
    );
}

#[test]
fn stored_entries_name_public_v4_domains_and_v4_schema_ids() {
    for entry in v4::all() {
        let name = entry.domain();
        assert_eq!(entry.sql_domain(), format!("public.{name}"));
        assert!(name.starts_with("eql_v4_"), "{name}");
        assert_eq!(
            entry.schema_id(),
            format!("https://schemas.cipherstash.com/eql/v4/{name}.json")
        );
    }
}

#[test]
fn query_entries_live_in_the_eql_v4_schema() {
    for entry in v4::all_query() {
        let sql = entry.sql_domain();
        assert!(sql.starts_with("eql_v4.query_"), "{sql}");
    }
}

#[test]
fn term_keys_match_the_catalog() {
    let entries = v4::all();
    for spec in CATALOG {
        for domain in spec.domains.iter().filter(|d| d.is_scalar()) {
            let catalog_name = spec.domain_name(domain);
            let name = catalog_name.replacen("eql_v3_", "eql_v4_", 1);
            let entry = entries
                .iter()
                .find(|e| e.domain() == name)
                .unwrap_or_else(|| panic!("no v4 inventory entry for {name}"));
            assert_eq!(
                entry.term_json_keys().map(<[&str]>::to_vec),
                Some(Term::term_json_keys(domain.terms)),
                "{name}"
            );
        }
    }
}

fn text_eq(version: u16) -> Value {
    json!({
        "v": version,
        "i": { "t": "users", "c": "email" },
        "c": "stack-encrypt:1:ciphertext",
        "hm": "a".repeat(64),
    })
}

/// The payload is otherwise well-formed, so only the version can be what
/// refuses it.
#[test]
fn a_v4_type_admits_only_version_4() {
    assert!(serde_json::from_value::<v4::text::TextEq>(text_eq(4)).is_ok());
    for version in [0, 3, 5] {
        let err = serde_json::from_value::<v4::text::TextEq>(text_eq(version)).unwrap_err();
        assert!(
            err.to_string().contains(&format!(
                "unsupported EQL schema version {version} (expected 4)"
            )),
            "{err}"
        );
    }

    // And through the inventory, which is how a caller holding only a name
    // validates a payload.
    let entry = v4::all()
        .into_iter()
        .find(|e| e.domain() == "eql_v4_text_eq")
        .expect("eql_v4_text_eq in v4::all()");
    assert!(entry.parse_value(&text_eq(4)).is_ok());
    assert!(entry.parse_value(&text_eq(3)).is_err());
}

/// A `TextEq` with `labels` under `l`.
fn text_eq_with_labels(labels: Value) -> Value {
    let mut value = text_eq(4);
    value["l"] = labels;
    value
}

#[test]
fn a_text_eq_reads_and_writes_its_labels_after_hm() {
    let stored: v4::text::TextEq = serde_json::from_value(text_eq_with_labels(
        json!({ "tenant_id": 42, "unique_id": "ada" }),
    ))
    .expect("a TextEq with labels");

    assert_eq!(
        stored.l.keys().collect::<Vec<_>>(),
        ["tenant_id", "unique_id"],
        "`l` should have both labels"
    );
    assert_eq!(
        serde_json::to_string(&stored).expect("a TextEq is JSON"),
        format!(
            r#"{{"v":4,"i":{{"t":"users","c":"email"}},"c":"stack-encrypt:1:ciphertext","hm":"{}","l":{{"tenant_id":42,"unique_id":"ada"}}}}"#,
            "a".repeat(64)
        ),
        "`l` should be the last key"
    );
}

#[test]
fn a_text_eq_with_a_tenant_writes_l_as_plain_json() {
    let mut stored: v4::text::TextEq = serde_json::from_value(text_eq(4)).expect("a TextEq");
    stored.l = v4::Labels::default()
        .with_label(&stack_encrypt::context::TenantId(42u64))
        .expect("a tenant should be written");

    assert_eq!(
        serde_json::to_string(&stored).expect("a TextEq is JSON"),
        format!(
            r#"{{"v":4,"i":{{"t":"users","c":"email"}},"c":"stack-encrypt:1:ciphertext","hm":"{}","l":{{"tenant_id":42}}}}"#,
            "a".repeat(64)
        ),
        "the tenant 42 should be the JSON number 42, under `l`, last"
    );
}

#[test]
fn a_text_eq_with_no_labels_leaves_l_out() {
    let stored: v4::text::TextEq = serde_json::from_value(text_eq(4)).expect("a TextEq");

    assert!(
        stored.l.is_empty(),
        "a TextEq with no `l` should have no labels"
    );
    assert_eq!(
        serde_json::to_value(&stored).expect("a TextEq is JSON"),
        text_eq(4),
        "the JSON should have no `l`"
    );
}

#[test]
fn a_text_eq_reads_an_empty_l_as_no_labels() {
    let stored: v4::text::TextEq =
        serde_json::from_value(text_eq_with_labels(json!({}))).expect("a TextEq");

    assert!(stored.l.is_empty(), "an empty `l` should be no labels");
    assert_eq!(
        serde_json::to_value(&stored).expect("a TextEq is JSON"),
        text_eq(4),
        "the JSON should have no `l`"
    );
}

/// Each stored v4 type of a scalar domain takes `l`, as its JSON Schema
/// says. No query type takes it. The stored document of the JSON tree has
/// no `l`: its type is written by hand.
#[test]
fn every_stored_scalar_type_and_no_query_type_takes_l() {
    let documents: Vec<&str> = eql_domains::DOCUMENT_FAMILIES
        .iter()
        .flat_map(|f| f.domains.iter())
        .map(|d| d.sql_domain.trim_start_matches("public."))
        .collect();
    let scalars = v4::all()
        .into_iter()
        .filter(|entry| !documents.contains(&entry.domain()));
    for entry in scalars {
        let properties = entry.schema().as_value()["properties"].clone();
        assert!(
            properties.get("l").is_some(),
            "{}: the schema should have `l`",
            entry.domain()
        );
        let required = entry.schema().as_value()["required"].clone();
        assert!(
            !required
                .as_array()
                .is_some_and(|keys| keys.contains(&json!("l"))),
            "{}: `l` should be optional",
            entry.domain()
        );
    }
    for entry in v4::all_query().into_iter().chain(v4::all_range_query()) {
        let properties = entry.schema().as_value()["properties"].clone();
        assert!(
            properties.get("l").is_none(),
            "{}: a query type should have no `l`",
            entry.domain()
        );
    }
}

/// The TypeScript type of a stored v4 type has `l` as an optional key, as
/// its JSON does. One type of each family file is checked: the generator
/// writes the field of every stored type with one rule.
#[test]
fn the_typescript_type_of_a_stored_type_has_an_optional_l() {
    use ts_rs::TS;

    for (name, declaration) in [
        ("Bigint", v4::bigint::Bigint::decl()),
        ("Boolean", v4::boolean::Boolean::decl()),
        ("DateEq", v4::date::DateEq::decl()),
        ("DoubleEq", v4::double::DoubleEq::decl()),
        ("IntegerEq", v4::integer::IntegerEq::decl()),
        ("Json", v4::json::Json::decl()),
        ("NumericEq", v4::numeric::NumericEq::decl()),
        ("RealEq", v4::real::RealEq::decl()),
        ("SmallintEq", v4::smallint::SmallintEq::decl()),
        ("TextEq", v4::text::TextEq::decl()),
        ("TimestampEq", v4::timestamp::TimestampEq::decl()),
    ] {
        assert!(
            declaration.contains("l?: Labels,"),
            "{name}: `l` should be optional in TypeScript, got: {declaration}"
        );
    }
}

#[test]
fn a_text_eq_refuses_an_l_that_is_not_an_object_of_labels() {
    for labels in [
        json!(["tenant_id"]),
        json!(42),
        json!({ "tenant_id": null }),
    ] {
        let refused =
            serde_json::from_value::<v4::text::TextEq>(text_eq_with_labels(labels.clone()));

        assert!(refused.is_err(), "{labels} should not be read as `l`");
    }
}

#[test]
fn a_text_eq_query_refuses_l() {
    let mut query = text_eq(4);
    query.as_object_mut().expect("an object").remove("c");
    assert!(
        serde_json::from_value::<v4::text::TextEqQuery>(query.clone()).is_ok(),
        "the query with no `l` should be read"
    );

    query["l"] = json!({ "tenant_id": 42 });

    assert!(
        serde_json::from_value::<v4::text::TextEqQuery>(query).is_err(),
        "a query should refuse `l`"
    );
}

#[test]
fn a_v3_text_eq_refuses_l() {
    let mut v3 = text_eq(3);
    assert!(
        serde_json::from_value::<eql_bindings::v3::text::TextEq>(v3.clone()).is_ok(),
        "the v3 value with no `l` should be read"
    );

    v3["l"] = json!({ "tenant_id": 42 });

    assert!(
        serde_json::from_value::<eql_bindings::v3::text::TextEq>(v3).is_err(),
        "a v3 value should refuse `l`"
    );
}
