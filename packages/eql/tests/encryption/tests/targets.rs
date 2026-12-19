//! EQL types as plan field targets, reached by name: the dispatch in
//! `eql_bindings::encryption::targets` must run the same encryption the
//! typed call runs (`value.encrypt_into_with_context::<TextEq, _>(..)`),
//! refuse what the table says it cannot produce, and the table must be the
//! catalog.

mod common;

use eql_bindings::encryption::targets::{self as targets, Opener, Target, TargetError};
use eql_bindings::v4::text::{TextEq, TextEqQuery};
use eql_bindings::{v4, Identifier};
use eql_domains::{Term, CATALOG};
use stack_encrypt::dynamic::{frame::OwnedFrame, plaintext::Sink as _, ValueKind};
use stack_encrypt::{Decrypt, DecryptFrom, Encrypt, EncryptInto, Label};

/// A Rust value as the engine's runtime plaintext: its frame.
fn frame<T: Encrypt>(value: T) -> OwnedFrame {
    OwnedFrame::of(value).unwrap()
}

fn email() -> Label {
    Label::new(["users", "email"]).unwrap()
}

fn column() -> stack_encrypt::NonEmpty<Identifier> {
    Identifier::for_column("users", "email").unwrap()
}

fn text(value: &str) -> OwnedFrame {
    frame(value)
}

/// An opened frame read as text; any other kind fails the test.
fn opened(value: OwnedFrame) -> String {
    let kind = value.frame().kind();
    value
        .visit(String::sink().checked())
        .unwrap_or_else(|_| panic!("a text target opens to a string, not {kind:?}"))
}

/// The refusal a dispatch returned. `Pending` has no `Debug`, so this stands
/// in for `unwrap_err`; an accepted call is the test's failure.
fn refused<T>(result: Result<T, TargetError>) -> TargetError {
    match result {
        Err(error) => error,
        Ok(_) => panic!("the dispatch accepted what it should have refused"),
    }
}

mod given_text_eq {
    use super::*;

    /// The dispatch and the typed call run the same encryption: same
    /// identifier, same equality term, and each side's value opens through
    /// the other. The ciphertexts differ because every write seals under a
    /// fresh key, so byte identity is asserted on everything but `c`.
    #[tokio::test]
    async fn produces_what_the_typed_call_produces() {
        let (cipher, calls) = common::cipher().await;
        let keyset = cipher.default_keyset();
        for value in ["alice@example.com", "", "雪☃", "cafe\u{301}"] {
            let by_name = targets::encrypt("TextEq", &keyset, &email(), text(value).frame())
                .unwrap()
                .await
                .unwrap();
            let by_name: TextEq = serde_json::from_slice(&by_name).unwrap();
            let typed: TextEq = value
                .to_owned()
                .encrypt_into_with_context(&keyset, column())
                .await
                .unwrap();
            assert_eq!(by_name.v, typed.v, "{value:?}: same envelope version");
            assert_eq!(
                by_name.i, typed.i,
                "{value:?}: the label is the stored identifier"
            );
            assert_eq!(by_name.hm, typed.hm, "{value:?}: same equality term");
            assert_ne!(
                by_name.c, typed.c,
                "{value:?}: each write seals under a fresh key"
            );

            let typed_opened =
                String::decrypt_from_with_context(by_name.clone(), &cipher, column())
                    .await
                    .unwrap();
            assert_eq!(
                typed_opened, value,
                "{value:?}: the typed path opens the named value"
            );
            let named_opened = targets::decrypt(
                "TextEq",
                &cipher,
                &email(),
                &serde_json::to_vec(&typed).unwrap(),
            )
            .unwrap()
            .await
            .unwrap();
            assert_eq!(
                opened(named_opened),
                value,
                "{value:?}: the named path opens the typed value"
            );
        }
        let calls = calls.lock().unwrap();
        assert!(
            calls.generate.iter().flatten().all(|d| d == "users/email"),
            "both paths mint under the column's descriptor: {:?}",
            calls.generate
        );
        assert!(
            calls.retrieve.iter().flatten().all(|d| d == "users/email"),
            "both paths retrieve under the column's descriptor: {:?}",
            calls.retrieve
        );
    }

    #[tokio::test]
    async fn round_trips_through_both_openers() {
        let (cipher, _) = common::cipher().await;
        let keyset = cipher.default_keyset();
        let stored = targets::encrypt("TextEq", &keyset, &email(), text("secret").frame())
            .unwrap()
            .await
            .unwrap();
        let through_client = targets::decrypt("TextEq", Opener::Client(&cipher), &email(), &stored)
            .unwrap()
            .await
            .unwrap();
        assert_eq!(
            opened(through_client),
            "secret",
            "the client opens its keyset's value"
        );
        let through_keyset = targets::decrypt("TextEq", &keyset, &email(), &stored)
            .unwrap()
            .await
            .unwrap();
        assert_eq!(
            opened(through_keyset),
            "secret",
            "the keyset opens its own value"
        );
    }

    /// A keyset opener refuses a value another keyset sealed, before any key
    /// is retrieved; the client opens it. If `Opener::Keyset` opened through
    /// the client, one tenant's cipher would read another's column.
    #[tokio::test]
    async fn a_keyset_opener_refuses_a_value_from_another_keyset() {
        use stack_kms::IdentifiedBy;
        let (cipher, calls) = common::cipher().await;
        let named = |n: &str| IdentifiedBy::Name(n.to_string().into());
        let acme = cipher.keyset(named("acme"));
        let globex = cipher.keyset(named("globex"));
        let stored = targets::encrypt("TextEq", &acme, &email(), text("secret").frame())
            .unwrap()
            .await
            .unwrap();
        let result = targets::decrypt("TextEq", &globex, &email(), &stored)
            .unwrap()
            .await;
        match result {
            Err(stack_encrypt::Error::ForeignKeyset { .. }) => {}
            Err(other) => panic!("refused, but not as a foreign keyset: {other}"),
            Ok(_) => panic!("globex opened acme's value"),
        }
        assert!(
            calls.lock().unwrap().retrieve.is_empty(),
            "nothing was retrieved"
        );
        let own = targets::decrypt("TextEq", &acme, &email(), &stored)
            .unwrap()
            .await
            .expect("its own keyset opens it");
        assert_eq!(opened(own), "secret");
        let through_client = targets::decrypt("TextEq", &cipher, &email(), &stored)
            .unwrap()
            .await
            .expect("the client opens any of its keysets' values");
        assert_eq!(opened(through_client), "secret");
    }

    #[tokio::test]
    async fn query_bytes_are_the_typed_query_twin() {
        let (cipher, calls) = common::cipher().await;
        let keyset = cipher.default_keyset();
        let by_name = targets::query(
            "TextEq",
            &common::index_of("TextEq"),
            &keyset,
            &email(),
            text("alice@example.com").frame(),
        )
        .unwrap()
        .await
        .unwrap();
        let typed: TextEqQuery = "alice@example.com"
            .to_owned()
            .encrypt_into_with_context(&keyset, column())
            .await
            .unwrap();
        assert_eq!(
            by_name,
            serde_json::to_vec(&typed).unwrap(),
            "a query has no fresh key in it, so the bytes are identical"
        );
        let stored = targets::encrypt(
            "TextEq",
            &keyset,
            &email(),
            text("alice@example.com").frame(),
        )
        .unwrap()
        .await
        .unwrap();
        let stored: TextEq = serde_json::from_slice(&stored).unwrap();
        assert_eq!(typed.hm, stored.hm, "the query matches the stored value");
        let calls = calls.lock().unwrap();
        assert_eq!(
            calls.generate.len(),
            1,
            "only the stored value minted a key"
        );
        assert!(calls.retrieve.is_empty(), "a query retrieves nothing");
    }

    #[tokio::test]
    async fn opens_under_the_expected_column_only() {
        let (cipher, calls) = common::cipher().await;
        let keyset = cipher.default_keyset();
        let stored = targets::encrypt("TextEq", &keyset, &email(), text("secret").frame())
            .unwrap()
            .await
            .unwrap();
        let other = Label::new(["users", "name"]).unwrap();
        let result = targets::decrypt("TextEq", &cipher, &other, &stored)
            .unwrap()
            .await;
        match result {
            Err(error) => assert!(
                matches!(error, stack_encrypt::Error::ContextMismatch { .. }),
                "a different expected column is refused before any key is retrieved: {error}"
            ),
            Ok(_) => panic!("a value stored under another column opened"),
        }
        assert!(
            calls.lock().unwrap().retrieve.is_empty(),
            "nothing was retrieved"
        );
    }

    #[tokio::test]
    async fn refuses_a_value_of_another_kind_before_minting() {
        let (cipher, calls) = common::cipher().await;
        let keyset = cipher.default_keyset();
        let error = refused(targets::encrypt(
            "TextEq",
            &keyset,
            &email(),
            frame(34u64).frame(),
        ));
        assert!(
            matches!(
                error,
                TargetError::Plaintext {
                    target: "TextEq",
                    expected: ValueKind::String,
                    found: Some(ValueKind::UInt64)
                }
            ),
            "{error}"
        );
        let error = refused(targets::query(
            "TextEq",
            &common::index_of("TextEq"),
            &keyset,
            &email(),
            frame(vec![34u64]).frame(),
        ));
        assert!(
            matches!(
                error,
                TargetError::Plaintext {
                    found: Some(ValueKind::Array),
                    ..
                }
            ),
            "{error}"
        );
        // A null is a query of its own: the stored nulls' equality term
        // (#1298).
        assert!(targets::query(
            "TextEq",
            &common::index_of("TextEq"),
            &keyset,
            &email(),
            frame(None::<String>).frame(),
        )
        .is_ok());
        assert!(
            calls.lock().unwrap().generate.is_empty(),
            "nothing was minted"
        );
    }

    #[tokio::test]
    async fn refuses_bytes_that_are_not_the_type() {
        let (cipher, _) = common::cipher().await;
        for bytes in [
            &b"not json"[..],
            br#"{"v":3,"i":{"t":"users","c":"email"},"hm":"00"}"#,
        ] {
            let error = refused(targets::decrypt("TextEq", &cipher, &email(), bytes));
            assert!(
                matches!(
                    error,
                    TargetError::Stored {
                        target: "TextEq",
                        ..
                    }
                ),
                "{error}"
            );
        }
    }

    /// Earlier builds wrote Stack Encrypt payloads with `"v": 3` and the same
    /// ciphertext prefix. A real, well-formed v4 payload with only its version
    /// changed is refused, so the version alone is what refuses it.
    #[tokio::test]
    async fn refuses_a_stored_payload_of_the_other_version() {
        let (cipher, _) = common::cipher().await;
        let keyset = cipher.default_keyset();
        let stored = targets::encrypt("TextEq", &keyset, &email(), text("secret").frame())
            .unwrap()
            .await
            .unwrap();
        let mut payload: serde_json::Value = serde_json::from_slice(&stored).unwrap();
        assert_eq!(payload["v"], 4);
        payload["v"] = 3.into();
        let as_v3 = serde_json::to_vec(&payload).unwrap();

        let error = refused(targets::decrypt("TextEq", &cipher, &email(), &as_v3));
        let TargetError::Stored {
            target: "TextEq",
            source,
        } = &error
        else {
            panic!("{error}");
        };
        // The parser's error names the version it refused. The message
        // gives the parser's error by kind and position only, because the
        // parser's own text can quote the stored bytes.
        assert!(source.to_string().contains("version 3"), "{source}");
        assert!(
            error
                .to_string()
                .starts_with("stored value is not a TextEq: "),
            "{error}"
        );
    }

    #[tokio::test]
    async fn refuses_a_label_that_is_not_a_column() {
        let (cipher, _) = common::cipher().await;
        let keyset = cipher.default_keyset();
        let tenant = Label::new(["tenant", "users", "email"]).unwrap();
        let error = refused(targets::encrypt(
            "TextEq",
            &keyset,
            &tenant,
            text("x").frame(),
        ));
        assert!(
            matches!(&error, TargetError::Context { label } if label == "tenant/users/email"),
            "{error}"
        );
    }
}

mod given_an_unknown_name {
    use super::*;

    #[tokio::test]
    async fn every_entry_point_says_no_such_type() {
        let (cipher, _) = common::cipher().await;
        let keyset = cipher.default_keyset();
        for name in ["Nope", "texteq", "text_eq", "TextEqQuery", ""] {
            let unknown = |error: TargetError| {
                assert!(
                    matches!(&error, TargetError::Unknown { name: n } if n == name),
                    "{name:?}: {error}"
                );
            };
            unknown(refused(targets::encrypt(
                name,
                &keyset,
                &email(),
                text("x").frame(),
            )));
            unknown(refused(targets::query(
                name,
                &common::index_of(name),
                &keyset,
                &email(),
                text("x").frame(),
            )));
            unknown(refused(targets::decrypt(name, &cipher, &email(), b"{}")));
        }
        assert_eq!(
            refused(targets::encrypt(
                "Nope",
                &keyset,
                &email(),
                text("x").frame()
            ))
            .to_string(),
            "no such EQL type: Nope"
        );
    }

    /// The name is checked first: a name with no type is refused as that,
    /// whatever its label and value are, and no key is touched.
    #[tokio::test]
    async fn the_name_is_refused_before_the_label_or_the_value_is_read() {
        let (cipher, calls) = common::cipher().await;
        let keyset = cipher.default_keyset();
        let not_a_column = Label::new(["one"]).unwrap();
        let error = refused(targets::encrypt(
            "Nope",
            &keyset,
            &not_a_column,
            frame(None::<i32>).frame(),
        ));
        assert!(matches!(error, TargetError::Unknown { .. }), "{error}");
        let error = refused(targets::decrypt(
            "Nope",
            &cipher,
            &not_a_column,
            b"not json",
        ));
        assert!(matches!(error, TargetError::Unknown { .. }), "{error}");
        // The same label and value under a real type are refused for
        // themselves.
        let error = refused(targets::encrypt(
            "TextEq",
            &keyset,
            &not_a_column,
            frame(None::<i32>).frame(),
        ));
        assert!(matches!(error, TargetError::Context { .. }), "{error}");
        let calls = calls.lock().unwrap();
        assert!(
            calls.generate.is_empty() && calls.retrieve.is_empty(),
            "no key was touched"
        );
    }
}

mod the_table {
    use super::*;

    /// The stored domains of the catalog, in catalog order: every scalar
    /// domain — the rows the table must have before the document families'.
    /// The SteVec document is EQL v3 only: in v4 its domain name,
    /// `json_search`, is the JSON tree family's stored type.
    fn stored_domains() -> Vec<(
        &'static eql_domains::DomainFamily,
        &'static eql_domains::Domain,
    )> {
        CATALOG
            .iter()
            .flat_map(|f| f.domains.iter().map(move |d| (f, d)))
            .filter(|(_, d)| d.is_scalar())
            .collect()
    }

    fn index_key(term: Term) -> &'static str {
        match term {
            Term::Hm => "eq",
            Term::Bloom => "match",
            Term::Ore => "ore_block",
            Term::Ope => "ope",
        }
    }

    /// The shared resolver lists the catalog's types and no other: each
    /// scalar domain as its struct name, then each document family's
    /// stored type, in catalog order. A program that installs it holds
    /// every EQL type the catalog has.
    #[test]
    fn the_resolver_lists_the_catalogs_types_in_order() {
        use stack_encrypt::dynamic::TargetResolver as _;
        let catalog: Vec<String> = stored_domains()
            .iter()
            .map(|(family, domain)| domain.rust_struct_name(family.name))
            .chain(eql_domains::DOCUMENT_FAMILIES.iter().map(|family| {
                family
                    .domain(eql_domains::DocumentRole::Stored)
                    .unwrap()
                    .name
                    .to_owned()
            }))
            .collect();
        let resolver = eql_bindings::encryption::EqlTargets;
        let listed: Vec<String> = resolver.targets().into_iter().map(|t| t.name).collect();
        assert_eq!(listed, catalog);
        // A plan may name exactly the types the table marks producible.
        for row in targets::targets() {
            assert_eq!(
                resolver.resolve(row.name).is_ok(),
                row.producible,
                "{}",
                row.name
            );
        }
    }

    #[test]
    fn names_every_stored_catalog_domain_in_order() {
        let all = targets::targets();
        let expected = stored_domains();
        // The document families' stored types follow the catalog's, one
        // each, named as their contract names, with their plaintext kind,
        // their index and their needle.
        let (table, documents) = all.split_at(expected.len());
        assert_eq!(documents.len(), eql_domains::DOCUMENT_FAMILIES.len());
        for (row, family) in documents.iter().zip(eql_domains::DOCUMENT_FAMILIES) {
            let stored = family.domain(eql_domains::DocumentRole::Stored).unwrap();
            let query = family.domain(eql_domains::DocumentRole::Query).unwrap();
            assert_eq!(row.name, stored.name);
            assert_eq!(row.family, family.name);
            assert_eq!(row.sql_domain, stored.sql_domain);
            assert_eq!(row.plaintext, family.plaintext.parse().ok());
            assert_eq!(row.indexes, [family.index]);
            assert_eq!(row.query, Some(query.name));
            assert_eq!(row.query_sql_domain, Some(query.sql_domain));
            assert!(row.producible && row.reason.is_none());
        }
        assert_eq!(
            table.iter().map(|t| t.name).collect::<Vec<_>>(),
            expected
                .iter()
                .map(|(f, d)| d.rust_struct_name(f.name))
                .collect::<Vec<_>>(),
            "one row per stored domain, named as its struct, in catalog order"
        );
        for (row, (family, domain)) in table.iter().zip(&expected) {
            let name = row.name;
            assert_eq!(row.family, family.name, "{name}: family");
            assert_eq!(
                row.sql_domain,
                format!("public.eql_v4_{}", domain.full_name(family.name)),
                "{name}: stored domain"
            );
            let indexes: Vec<&str> = Term::payload_terms(domain.terms)
                .into_iter()
                .map(index_key)
                .collect();
            assert_eq!(row.indexes, indexes.as_slice(), "{name}: indexes");
            let suffix: String = domain
                .name
                .split('_')
                .filter(|s| !s.is_empty())
                .map(|s| {
                    let mut c = s.chars();
                    c.next().unwrap().to_uppercase().collect::<String>() + c.as_str()
                })
                .collect();
            assert_eq!(row.suffix, suffix, "{name}: suffix");
            let kind = match family.name {
                "text" => Some(ValueKind::String),
                "smallint" => Some(ValueKind::Int16),
                "integer" => Some(ValueKind::Int32),
                "bigint" => Some(ValueKind::Int64),
                "boolean" => Some(ValueKind::Bool),
                "real" => Some(ValueKind::Float32),
                "double" => Some(ValueKind::Float64),
                "date" => Some(ValueKind::Date),
                "timestamp" => Some(ValueKind::Timestamp),
                "numeric" => Some(ValueKind::Decimal),
                "json" => Some(ValueKind::Json),
                // A family added later has no Rust plaintext type in
                // eql-bindings until it is given one.
                _ => None,
            };
            assert_eq!(row.plaintext, kind, "{name}: the family's plaintext kind");
            if domain.terms.is_empty() {
                assert_eq!(
                    (row.query, row.query_sql_domain),
                    (None, None),
                    "{name}: storage-only"
                );
            } else {
                assert_eq!(
                    row.query.map(str::to_owned),
                    Some(format!("{}Query", domain.struct_ident(family.name))),
                    "{name}: query twin"
                );
                assert_eq!(
                    row.query_sql_domain.map(str::to_owned),
                    Some(format!("eql_v4.{}", domain.query_name(family.name))),
                    "{name}: query domain"
                );
            }
        }
    }

    #[test]
    fn every_row_is_a_compiled_domain_type_and_so_is_its_query() {
        let stored: Vec<&str> = v4::all().iter().map(|d| d.sql_domain()).collect();
        let queries: Vec<&str> = v4::all_query().iter().map(|d| d.sql_domain()).collect();
        for row in targets::targets() {
            assert!(
                stored.contains(&row.sql_domain),
                "{}: {} is in all()",
                row.name,
                row.sql_domain
            );
            if let Some(query) = row.query_sql_domain {
                assert!(
                    queries.contains(&query),
                    "{}: {query} is a compiled domain type",
                    row.name
                );
            }
        }
    }

    /// The types the engine produces in EQL v4 today: the storage and
    /// equality domains of every family whose plaintext eql-bindings names,
    /// the ordered domains (OPE and block ORE) of those the engine derives
    /// an order term for, and text match and search.
    #[test]
    fn the_producible_types_are_the_ones_with_a_rust_plaintext() {
        let producible: Vec<&str> = targets::targets()
            .iter()
            .filter(|t| t.producible)
            .map(|t| t.name)
            .collect();
        assert_eq!(
            producible,
            [
                "Integer",
                "IntegerEq",
                "IntegerOrdOre",
                "IntegerOrd",
                "IntegerOrdOpe",
                "Smallint",
                "SmallintEq",
                "SmallintOrdOre",
                "SmallintOrd",
                "SmallintOrdOpe",
                "Bigint",
                "BigintEq",
                "BigintOrdOre",
                "BigintOrd",
                "BigintOrdOpe",
                "Date",
                "DateEq",
                "DateOrdOre",
                "DateOrd",
                "DateOrdOpe",
                "Timestamp",
                "TimestampEq",
                "TimestampOrdOre",
                "TimestampOrd",
                "TimestampOrdOpe",
                "Numeric",
                "NumericEq",
                "NumericOrdOre",
                "NumericOrd",
                "NumericOrdOpe",
                "Text",
                "TextEq",
                "TextMatch",
                "TextOrdOre",
                "TextOrd",
                "TextOrdOpe",
                "TextSearchOre",
                "TextSearch",
                "Boolean",
                "Real",
                "RealEq",
                "RealOrdOre",
                "RealOrd",
                "RealOrdOpe",
                "Double",
                "DoubleEq",
                "DoubleOrdOre",
                "DoubleOrd",
                "DoubleOrdOpe",
                "Json",
                "JsonSearch"
            ],
        );
        // That is every row: no type waits for an encoding today. A type
        // added as not producible fails here. Give it a test that
        // `encrypt`, `query` and `decrypt` each refuse it with its reason.
        for row in targets::targets() {
            assert!(row.producible, "{}", row.name);
            assert_eq!(row.reason, None, "{}", row.name);
        }
    }

    /// The `se_targets` wire format, pinned on one row: a field renamed or
    /// dropped here is a change every reader of the export sees.
    #[test]
    fn serializes_as_the_documented_wire_format() {
        let row: &Target = targets::target("TextEq").unwrap();
        assert_eq!(
            serde_json::to_value(row).unwrap(),
            serde_json::json!({
                "name": "TextEq",
                "family": "text",
                "suffix": "Eq",
                "plaintext": "string",
                "sql_domain": "public.eql_v4_text_eq",
                "indexes": ["eq"],
                "query": "TextEqQuery",
                "query_sql_domain": "eql_v4.query_text_eq",
                "producible": true,
                "reason": null
            })
        );
        // A storage-only type: its query fields are null, not absent.
        let row = targets::target("Json").unwrap();
        assert_eq!(
            serde_json::to_value(row).unwrap(),
            serde_json::json!({
                "name": "Json",
                "family": "json",
                "suffix": "",
                "plaintext": "json",
                "sql_domain": "public.eql_v4_json",
                "indexes": [],
                "query": null,
                "query_sql_domain": null,
                "producible": true,
                "reason": null
            })
        );
        // The whole table serializes as a list, the shape of the export.
        let all = serde_json::to_value(targets::targets()).unwrap();
        assert_eq!(all.as_array().unwrap().len(), targets::targets().len());
    }
}

mod the_cross_language_fixture {
    use super::*;
    use std::path::PathBuf;

    /// `fixtures/text_eq_query.json`: the `TextEqQuery` for one plaintext
    /// under the key source every test in the repository derives terms
    /// under (`FakeDataKeySource`'s index key, keyset nil), as the Rust
    /// dispatch produces it. The Go SDK's hermetic test seals the same
    /// plaintext through generated code over the deterministic guest build
    /// — whose index key is the same — and asserts its `Fields.Email.Query`
    /// bytes equal these, which is the cross-language half of the proof
    /// that a Go `encrypt_into=TextEq` field runs this plan and no other.
    /// Regenerate with `EQL_UPDATE_FIXTURES=1`; the bytes must not change
    /// otherwise.
    fn fixture_path() -> PathBuf {
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("fixtures/text_eq_query.json")
    }

    const PLAINTEXT: &str = "bob@example.com";

    #[tokio::test]
    async fn the_text_eq_query_fixture_is_what_the_dispatch_derives() {
        let (cipher, calls) = common::cipher().await;
        let keyset = cipher.default_keyset();
        let query = targets::query(
            "TextEq",
            &common::index_of("TextEq"),
            &keyset,
            &email(),
            text(PLAINTEXT).frame(),
        )
        .unwrap()
        .await
        .unwrap();
        assert!(
            calls.lock().unwrap().generate.is_empty(),
            "a query mints nothing"
        );
        let fixture = serde_json::json!({
            "_comment": "The TextEqQuery eql-bindings derives for the plaintext under FakeDataKeySource's index key (keyset nil), read by the Go SDK's hermetic test; regenerate with EQL_UPDATE_FIXTURES=1, do not edit. After regenerating, run pnpm run code:fix.",
            "table": "users",
            "column": "email",
            "plaintext": PLAINTEXT,
            "query": String::from_utf8(query.clone()).unwrap(),
        });
        let rendered = serde_json::to_string_pretty(&fixture).unwrap() + "\n";
        if std::env::var_os("EQL_UPDATE_FIXTURES").is_some() {
            std::fs::write(fixture_path(), &rendered).unwrap();
        }
        // Parsed, not as text: the file is committed as Biome formats it.
        let committed: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(fixture_path()).expect(
                "fixtures/text_eq_query.json is committed; EQL_UPDATE_FIXTURES=1 writes it",
            ))
            .expect("the fixture is JSON");
        assert_eq!(
            committed, fixture,
            "the committed fixture is what the dispatch derives today"
        );
        let typed: TextEqQuery = PLAINTEXT
            .to_owned()
            .encrypt_into_with_context(&keyset, column())
            .await
            .unwrap();
        assert_eq!(
            query,
            serde_json::to_vec(&typed).unwrap(),
            "and what the typed path derives"
        );
    }
}
