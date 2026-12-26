mod common;

use base64::{engine::general_purpose::STANDARD, Engine as _};
use eql_bindings::encryption::NativeCiphertextVisitor as NativeLeaf;
use eql_bindings::v3::terms::{Ciphertext, Hmac256};
use eql_bindings::v4::text::{TextEq, TextEqQuery};
use eql_bindings::v4::SchemaVersion;
use eql_bindings::Identifier;
use recipher_aead::plaintext::AnySink;
use stack_encrypt::index::EqualityTerm;
use stack_encrypt::sealed::{Reader, Transcode};
use stack_encrypt::{DecryptFrom, Encrypt, EncryptInto, EncryptNull, NonEmpty};
use zeroize::Zeroize;

fn column() -> NonEmpty<Identifier> {
    Identifier::for_column("users", "email").unwrap()
}

#[tokio::test]
async fn text_round_trips_through_json_and_both_canonical_directions() {
    let (cipher, _) = common::cipher().await;
    let keyset = cipher.default_keyset();
    for text in [
        "alice@example.com",
        "",
        "雪☃",
        "caf\u{e9}",
        "cafe\u{301}",
        "a\0b",
    ] {
        let value = text.to_owned();
        let stored: TextEq = value
            .clone()
            .encrypt_into_with_context(&keyset, column())
            .await
            .unwrap();
        let json = serde_json::to_value(&stored).unwrap();
        assert_eq!(json["v"], 4, "Stack Encrypt writes EQL v4");
        assert_eq!(json["i"], serde_json::json!({"t":"users", "c":"email"}));
        assert_eq!(json.as_object().unwrap().len(), 4);
        // The marker is what separates this producer profile from
        // cipherstash-client ciphertext inside the payload; the `eql_v4`
        // domain separates them in the database. The literal is pinned here
        // for two reasons. Rows already stored start with it. And a reader
        // takes more than one prefix, so a round trip passes whichever of
        // them the writer writes. A value is still written with
        // `stack-encrypt:1:`: a reader that takes only that prefix cannot
        // open `rc:1:`.
        let encoded = json["c"].as_str().unwrap();
        assert!(
            encoded.starts_with("stack-encrypt:1:"),
            "the stored ciphertext carries the producer and version marker: {encoded}"
        );
        let stored: TextEq = serde_json::from_value(json).unwrap();
        let native = stored.c.clone().read(NativeLeaf).unwrap();
        let opened: String = cipher.decrypt(native, column()).await.unwrap();
        assert_eq!(
            opened, value,
            "EQL adds no plaintext encoding or envelope-field AAD"
        );
        let opened = String::decrypt_from(stored, &cipher).await.unwrap();
        assert_eq!(opened, value);

        let native = keyset.encrypt_tree(value.clone(), column()).await.unwrap();
        let stored = TextEq {
            v: SchemaVersion::CURRENT,
            i: column().into_inner(),
            c: native.read(Ciphertext::visitor()).unwrap(),
            hm: value
                .clone()
                .encrypt_into_with_context::<EqualityTerm, _>(&keyset, column())
                .await
                .unwrap()
                .read(Hmac256::visitor())
                .unwrap(),
            l: Default::default(),
        };
        let opened = String::decrypt_from_with_context(stored, &cipher, column())
            .await
            .unwrap();
        assert_eq!(
            opened, value,
            "native ciphertext opens through the EQL target"
        );
    }
}

#[tokio::test]
async fn repeated_text_encryption_uses_distinct_ciphertexts_and_one_equality_term() {
    // The two properties equality search rests on: `hm` is the same for the
    // same value and column, so a query finds every matching row, and `c`
    // differs on every write, so an observer of the column cannot see which
    // rows hold the same value. A seal that reused a nonce would keep every
    // single-write round trip green.
    let (cipher, _) = common::cipher().await;
    let keyset = cipher.default_keyset();
    let value = "alice@example.com".to_owned();
    let first: TextEq = value
        .clone()
        .encrypt_into_with_context(&keyset, column())
        .await
        .unwrap();
    let second: TextEq = value
        .clone()
        .encrypt_into_with_context(&keyset, column())
        .await
        .unwrap();
    assert_ne!(first.c, second.c, "each write seals under a fresh data key");
    assert_eq!(first.hm, second.hm, "equality search matches through hm");
    for record in [first, second] {
        let opened = String::decrypt_from_with_context(record, &cipher, column())
            .await
            .unwrap();
        assert_eq!(opened, value);
    }
}

#[tokio::test]
async fn independent_queries_match_native_terms_without_requesting_data_keys() {
    let (writer, _) = common::cipher().await;
    let (reader, calls) = common::cipher().await;
    let value = "café".to_owned();
    let stored: TextEq = value
        .clone()
        .encrypt_into_with_context(&writer.default_keyset(), column())
        .await
        .unwrap();
    let query: TextEqQuery = value
        .clone()
        .encrypt_into_with_context(&reader.default_keyset(), column())
        .await
        .unwrap();
    assert_eq!(query.hm, stored.hm);
    let canonical = value
        .clone()
        .encrypt_into_with_context::<EqualityTerm, _>(&reader.default_keyset(), column())
        .await
        .unwrap()
        .read(Hmac256::visitor())
        .unwrap();
    assert_eq!(query.hm, canonical);
    assert_eq!(query.hm.0.len(), 64);
    assert!(query.hm.0.bytes().all(|b| b.is_ascii_hexdigit()));
    let json = serde_json::to_value(&query).unwrap();
    assert!(json.get("c").is_none());
    assert_eq!(serde_json::from_value::<TextEqQuery>(json).unwrap(), query);
    let probe = |text: &str| {
        let text = text.to_owned();
        let keyset = reader.default_keyset();
        async move {
            let probe: TextEqQuery = text
                .encrypt_into_with_context(&keyset, column())
                .await
                .unwrap();
            probe.hm
        }
    };
    // Unicode 16 NFC: the same text in its other normal form is one value.
    assert_eq!(
        probe("cafe\u{301}").await,
        probe("caf\u{e9}").await,
        "text is compared in NFC"
    );
    for different in ["CAFÉ", "café "] {
        assert_ne!(
            query.hm,
            probe(different).await,
            "no case folding or trimming"
        );
    }
    let calls = calls.lock().unwrap();
    assert!(calls.generate.is_empty());
    assert!(calls.retrieve.is_empty());
}

#[tokio::test]
async fn identifier_components_are_nonempty_and_keep_their_boundaries() {
    assert!(Identifier::for_column("", "email").is_err());
    assert!(Identifier::for_column("users", "").is_err());
    let (cipher, calls) = common::cipher().await;
    let keyset = cipher.default_keyset();
    let value = "text".to_owned();
    let mut outputs = Vec::new();
    for (t, c) in [
        ("ab", "c"),
        ("a", "bc"),
        ("users", "email"),
        ("users", "name"),
        ("other", "email"),
    ] {
        let stored: TextEq = value
            .clone()
            .encrypt_into_with_context(&keyset, Identifier::for_column(t, c).unwrap())
            .await
            .unwrap();
        for previous in &outputs {
            assert_ne!(previous, &stored.hm);
        }
        outputs.push(stored.hm);
    }
    let calls = calls.lock().unwrap();
    let descriptors: std::collections::HashSet<_> = calls.generate.iter().flatten().collect();
    assert_eq!(
        descriptors.len(),
        5,
        "ZeroKMS descriptors also preserve identifier boundaries"
    );
}

#[tokio::test]
async fn context_and_encoding_failures_are_rejected_before_retrieving_keys() {
    let (cipher, calls) = common::cipher().await;
    let stored: TextEq = "secret"
        .to_owned()
        .encrypt_into_with_context(&cipher.default_keyset(), column())
        .await
        .unwrap();
    let wrong = Identifier::for_column("users", "name").unwrap();
    assert!(
        String::decrypt_from_with_context(stored.clone(), &cipher, wrong.clone())
            .await
            .is_err()
    );
    for empty_table in [true, false] {
        let mut invalid = stored.clone();
        if empty_table {
            invalid.i.t.clear();
        } else {
            invalid.i.c.clear();
        }
        assert!(String::decrypt_from(invalid, &cipher).await.is_err());
    }
    // A payload the TypeScript stack wrote carries no marker. The README says
    // decryption rejects it with an error that names the producer; if the
    // marker check moved behind the base64 decode, the user would read
    // "invalid base64" instead, and `is_err()` alone would not notice.
    let mut legacy = stored.clone();
    legacy.c = Ciphertext("legacy-ciphertext".into());
    let error = String::decrypt_from(legacy, &cipher).await.unwrap_err();
    assert!(
        error
            .to_string()
            .contains("unsupported EQL ciphertext producer or version"),
        "a legacy payload is refused by name, not by a decode error: {error}"
    );
    // A prefix that no reader takes is refused by name. A prefix that a
    // reader takes, with a body that is not a sealed leaf, is refused by the
    // decoder: the error is not the one about the prefix. `is_err()` alone
    // would pass both ways round.
    const UNSUPPORTED: &str = "unsupported EQL ciphertext producer or version";
    for (encoded, refused_by_name) in [
        ("stack-encrypt:2:00000", true),
        ("rc:2:00000", true),
        ("stack-encrypt:1:", false),
        ("stack-encrypt:1:~", false),
        ("stack-encrypt:1:00000", false),
        ("stack-encrypt:1:AAAA", false),
        ("stack-encrypt:1:雪", false),
        ("rc:1:", false),
        ("rc:1:~", false),
        ("rc:1:00000", false),
        ("rc:1:AAAA", false),
        ("rc:1:雪", false),
    ] {
        let mut invalid = stored.clone();
        invalid.c = Ciphertext(encoded.into());
        let error = String::decrypt_from(invalid, &cipher).await.unwrap_err();
        assert_eq!(
            error.to_string().contains(UNSUPPORTED),
            refused_by_name,
            "{encoded} is refused with: {error}"
        );
    }
    assert!(calls.lock().unwrap().retrieve.is_empty());
    let mut moved = stored;
    moved.i = wrong.into_inner();
    assert!(
        String::decrypt_from(moved, &cipher).await.is_err(),
        "a different nonempty stored identifier fails authentication"
    );
    assert_eq!(calls.lock().unwrap().retrieve.len(), 1);
}

/// The stored `c` with its prefix replaced by `prefix`, and the same body.
fn with_prefix(c: &Ciphertext, prefix: &str) -> Ciphertext {
    let body =
        c.0.strip_prefix("stack-encrypt:1:")
            .expect("a new value is written with the old prefix");
    Ciphertext(format!("{prefix}{body}"))
}

#[tokio::test]
async fn a_value_under_the_rc_prefix_opens_to_the_same_plaintext() {
    let (cipher, _) = common::cipher().await;
    let keyset = cipher.default_keyset();
    for text in ["alice@example.com", "", "雪☃"] {
        let stored: TextEq = text
            .to_owned()
            .encrypt_into_with_context(&keyset, column())
            .await
            .unwrap();
        let mut renamed = stored.clone();
        renamed.c = with_prefix(&stored.c, "rc:1:");
        // Through the JSON a database hands back.
        let renamed: TextEq =
            serde_json::from_value(serde_json::to_value(&renamed).unwrap()).unwrap();
        assert!(renamed.c.0.starts_with("rc:1:"));
        let old = String::decrypt_from(stored, &cipher).await.unwrap();
        let new = String::decrypt_from(renamed, &cipher).await.unwrap();
        assert_eq!(old, text, "the value under the old prefix still opens");
        assert_eq!(new, text, "the value under `rc:1:` opens to the same text");
    }
}

#[tokio::test]
async fn a_valid_body_under_another_prefix_is_refused_by_name() {
    let (cipher, calls) = common::cipher().await;
    let stored: TextEq = "secret"
        .to_owned()
        .encrypt_into_with_context(&cipher.default_keyset(), column())
        .await
        .unwrap();
    for prefix in ["xx:1:", "rc:2:", "RC:1:", "stack-encrypt:2:"] {
        let mut other = stored.clone();
        other.c = with_prefix(&stored.c, prefix);
        let error = String::decrypt_from(other, &cipher).await.unwrap_err();
        assert!(
            error
                .to_string()
                .contains("unsupported EQL ciphertext producer or version"),
            "prefix {prefix:?}: {error}"
        );
    }
    assert!(
        calls.lock().unwrap().retrieve.is_empty(),
        "a refused prefix requests no data key"
    );
}

#[tokio::test]
async fn one_changed_byte_in_a_valid_body_fails_authentication() {
    // Every rejected input above is structurally invalid and never reaches the
    // authentication tag. This one does: the body decodes, the leaf parses,
    // the key is retrieved, and the AEAD refuses it — which is the only test
    // that the base64 transcoding carries the sealed bytes through unchanged.
    // A transcoding that truncated or reordered them would surface as a wrong
    // plaintext or a decode error in a customer database, not here.
    let (cipher, calls) = common::cipher().await;
    let stored: TextEq = "secret"
        .to_owned()
        .encrypt_into_with_context(&cipher.default_keyset(), column())
        .await
        .unwrap();
    let body = stored.c.0.strip_prefix("stack-encrypt:1:").unwrap();
    let mut bytes = STANDARD.decode(body).unwrap();
    let last = bytes.len() - 1;
    bytes[last] ^= 1;
    for (prefix, retrieved) in [("stack-encrypt:1:", 1), ("rc:1:", 2)] {
        let mut tampered = stored.clone();
        tampered.c = Ciphertext(format!("{prefix}{}", STANDARD.encode(&bytes)));
        assert!(
            String::decrypt_from_with_context(tampered, &cipher, column())
                .await
                .is_err()
        );
        assert_eq!(
            calls.lock().unwrap().retrieve.len(),
            retrieved,
            "under {prefix:?}, the tampered body was decoded and parsed; the failure is authentication"
        );
    }
    let opened = String::decrypt_from_with_context(stored, &cipher, column())
        .await
        .unwrap();
    assert_eq!(opened, "secret", "the untouched record still opens");
}

#[tokio::test]
async fn a_column_batches_generation_and_retrieval_under_the_same_descriptors() {
    let (cipher, calls) = common::cipher().await;
    let values = vec!["one".to_owned(), "two".to_owned(), "three".to_owned()];
    let records: Vec<TextEq> = values
        .clone()
        .encrypt_into_with_context(&cipher.default_keyset(), column())
        .await
        .unwrap();
    let json = serde_json::to_string(&records).unwrap();
    let records: Vec<TextEq> = serde_json::from_str(&json).unwrap();
    let opened = Vec::<String>::decrypt_from_with_context(records, &cipher, column())
        .await
        .unwrap();
    assert_eq!(opened, values);
    let calls = calls.lock().unwrap();
    assert_eq!(calls.generate.len(), 1);
    assert_eq!(calls.retrieve.len(), 1);
    assert_eq!(calls.generate[0].len(), 3);
    assert_eq!(calls.generate, calls.retrieve);
}

#[derive(Clone, Zeroize)]
struct WithoutSerde(String);
impl Encrypt for WithoutSerde {
    fn visit<S: AnySink>(self, sink: S) -> Result<S::Ok, S::Error> {
        self.0.visit(sink)
    }
}

impl EncryptNull for WithoutSerde {}
impl Encrypt for &WithoutSerde {
    fn visit<S: AnySink>(self, sink: S) -> Result<S::Ok, S::Error> {
        (&self.0).visit(sink)
    }
}
#[tokio::test]
async fn leaf_transcoding_requires_no_serde_and_refuses_container_shapes() {
    let (cipher, _) = common::cipher().await;
    let keyset = cipher.default_keyset();
    let leaf: Ciphertext = WithoutSerde("native".into())
        .encrypt_into_with_context(&keyset, column())
        .await
        .unwrap();
    let text = String::decrypt_from_with_context(leaf, &cipher, column())
        .await
        .unwrap();
    assert_eq!(text, "native");
    assert!(vec!["one".to_owned()]
        .encrypt_into_with_context::<Ciphertext, _>(&keyset, column())
        .await
        .is_err());
}

/// Needs an EQL v4 installation; uses fresh real ciphertext with a fake key source.
#[test]
#[ignore = "requires EQL_TEST_DATABASE_URL pointing to an EQL v4 database"]
fn postgres_stores_queries_indexes_and_returns_decryptable_text() {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let (cipher, _) = runtime.block_on(common::cipher());
    let keyset = cipher.default_keyset();
    let mut db = postgres::Client::connect(
        &std::env::var("EQL_TEST_DATABASE_URL").expect("EQL_TEST_DATABASE_URL"),
        postgres::NoTls,
    )
    .unwrap();
    db.batch_execute(
        "CREATE TEMP TABLE text_eq_roundtrip (id int PRIMARY KEY, email public.eql_v4_text_eq);
        CREATE INDEX text_eq_email_idx ON text_eq_roundtrip (eql_v4.eq_term(email));",
    )
    .unwrap();
    for (id, value) in [
        (1, "alice@example.com"),
        (2, "bob@example.com"),
        (3, "alice@example.com"),
        (4, "ALICE@example.com"),
    ] {
        let record: TextEq = runtime
            .block_on(async {
                value
                    .to_owned()
                    .encrypt_into_with_context(&keyset, column())
                    .await
            })
            .unwrap();
        let json = serde_json::to_string(&record).unwrap();
        db.execute(
            "INSERT INTO text_eq_roundtrip VALUES ($1, $2::text::jsonb::public.eql_v4_text_eq)",
            &[&id, &json],
        )
        .unwrap();
    }
    let (query_cipher, _) = runtime.block_on(common::cipher());
    let query: TextEqQuery = runtime
        .block_on(async {
            "alice@example.com"
                .to_owned()
                .encrypt_into_with_context(&query_cipher.default_keyset(), column())
                .await
        })
        .unwrap();
    let json = serde_json::to_string(&query).unwrap();
    let rows = db.query("SELECT id, email::text FROM text_eq_roundtrip WHERE email = $1::text::jsonb::eql_v4.query_text_eq ORDER BY id", &[&json]).unwrap();
    assert_eq!(
        rows.iter().map(|r| r.get::<_, i32>(0)).collect::<Vec<_>>(),
        [1, 3]
    );
    for row in rows {
        let record: TextEq = serde_json::from_str(row.get::<_, &str>(1)).unwrap();
        let value = runtime
            .block_on(async { String::decrypt_from_with_context(record, &cipher, column()).await })
            .unwrap();
        assert_eq!(value, "alice@example.com");
    }
    let different = db.query("SELECT id FROM text_eq_roundtrip WHERE email <> $1::text::jsonb::eql_v4.query_text_eq ORDER BY id", &[&json]).unwrap();
    assert_eq!(
        different
            .iter()
            .map(|r| r.get::<_, i32>(0))
            .collect::<Vec<_>>(),
        [2, 4]
    );
    db.batch_execute("SET enable_seqscan = off").unwrap();
    let plan = db.query("EXPLAIN SELECT * FROM text_eq_roundtrip WHERE email = $1::text::jsonb::eql_v4.query_text_eq", &[&json]).unwrap();
    assert!(
        plan.iter()
            .any(|r| r.get::<_, &str>(0).contains("text_eq_email_idx")),
        "equality can use the extractor index"
    );
}
