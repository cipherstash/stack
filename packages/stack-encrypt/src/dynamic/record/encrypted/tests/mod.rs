use proptest::prelude::*;
use proptest::test_runner::{Config, TestRunner};
use stack_kms::FakeDataKeySource;
use vitaminc_aead::frame::MAX_DEPTH;
use vitaminc_protected::AsProtectedRef as _;

use super::*;
use crate::dynamic::record::tests::given_a_target_field::FakeEql;
use crate::dynamic::record::{decrypt, decrypt_with, encrypt, encrypt_with, plan, plan_with, Plan};
use crate::dynamic::test_frame::{frame_of, Tree};
use crate::{DecryptFrom as _, EncryptInto as _, KeysetCipher, StackCipher};

// ---- the plan and the values, as a binding spells them ------------------------

fn s(text: &str) -> Tree {
    Tree::String(text.to_owned())
}

fn obj(entries: Vec<(&str, Tree)>) -> Tree {
    Tree::Object(
        entries
            .into_iter()
            .map(|(k, v)| (k.to_owned(), v))
            .collect(),
    )
}

fn strings(items: &[&str]) -> Tree {
    Tree::Array(items.iter().map(|item| s(item)).collect())
}

fn label(field: &str) -> Tree {
    strings(&["users", field])
}

fn spec(field: &str, outputs: &[&str]) -> Tree {
    obj(vec![
        ("context", label(field)),
        ("outputs", strings(outputs)),
    ])
}

fn typed(field: &str, outputs: &[&str], ty: &str) -> Tree {
    obj(vec![
        ("context", label(field)),
        ("outputs", strings(outputs)),
        ("type", s(ty)),
    ])
}

fn nullable(field: &str, outputs: &[&str], ty: &str, null: &str) -> Tree {
    obj(vec![
        ("context", label(field)),
        ("outputs", strings(outputs)),
        ("type", s(ty)),
        ("null", s(null)),
    ])
}

fn plan_of(declaration: Tree) -> Plan {
    plan(frame_of(&declaration).as_protected_ref().as_deref()).expect("the plan parses")
}

/// Every output kind: sealed and indexed by each index, sealed alone,
/// indexed alone and passed through.
fn every_output() -> Plan {
    plan_of(obj(vec![
        ("age", typed("age", &["c", "eq", "ore"], "uint32")),
        ("score", typed("score", &["c", "ope"], "int64")),
        ("email", typed("email", &["c", "match"], "string")),
        ("bio", spec("bio", &["c"])),
        ("nick", typed("nick", &["match"], "string")),
        ("id", spec("id", &["passthrough"])),
    ]))
}

fn every_output_row() -> Tree {
    obj(vec![
        ("age", Tree::UInt32(34)),
        ("score", Tree::Int64(-7)),
        ("email", s("ada@example.com")),
        ("bio", s("a secret bio")),
        ("nick", s("al smith")),
        ("id", Tree::UInt64(7)),
    ])
}

/// The fields of [`every_output_row`] that decrypt: an index alone does not.
fn every_output_opened() -> Tree {
    obj(vec![
        ("age", Tree::UInt32(34)),
        ("score", Tree::Int64(-7)),
        ("email", s("ada@example.com")),
        ("bio", s("a secret bio")),
        ("id", Tree::UInt64(7)),
    ])
}

// ---- running Stack Encrypt ------------------------------------------------------

async fn cipher() -> StackCipher<FakeDataKeySource> {
    StackCipher::builder()
        .kms(FakeDataKeySource::new())
        .init()
        .await
        .expect("build cipher")
}

async fn seal<T: EncryptedForm>(
    keyset: &KeysetCipher<'_, FakeDataKeySource>,
    source: &Tree,
    plan: &Plan,
) -> T {
    encrypt(keyset, source, plan)
        .expect("the source fits the plan")
        .await
        .expect("encrypt")
}

async fn open(
    cipher: &StackCipher<FakeDataKeySource>,
    record: impl StoredForm,
    plan: &Plan,
) -> Tree {
    let opened = decrypt(cipher, record, plan, None)
        .expect("the record fits the plan")
        .await
        .expect("decrypt");
    tree(&opened)
}

fn tree(frame: &OwnedFrame) -> Tree {
    Tree::from_frame(frame.frame().as_bytes()).expect("a value")
}

/// A record through its frame and back, as a binding moves it.
fn through_frame(record: &EncryptedRecord) -> EncryptedRecord {
    let frame = record.to_frame().expect("written");
    let back = EncryptedRecord::from_frame(frame.frame()).expect("read back");
    assert_eq!(
        back.to_frame().expect("written again").frame().as_bytes(),
        frame.frame().as_bytes(),
        "the record read back writes the same frame"
    );
    back
}

/// The frame `bytes` hold, read as a record.
fn read_record(bytes: &Tree) -> Result<EncryptedRecord, Error> {
    let bytes = frame_of(bytes);
    EncryptedRecord::from_frame(Frame::parse(bytes.risky_ref()).expect("a frame"))
}

fn read_batch(bytes: &Tree) -> Result<Vec<EncryptedRecord>, Error> {
    let bytes = frame_of(bytes);
    EncryptedRecord::batch_from_frame(Frame::parse(bytes.risky_ref()).expect("a frame"))
}

/// A sealed value's bytes, from a record Stack Encrypt sealed.
async fn sealed_bytes() -> Vec<u8> {
    let cipher = cipher().await;
    let plan = plan_of(obj(vec![("bio", spec("bio", &["c"]))]));
    let record: EncryptedRecord =
        seal(&cipher.default_keyset(), &obj(vec![("bio", s("x"))]), &plan).await;
    record
        .field("bio")
        .and_then(EncryptedField::ciphertext)
        .expect("a sealed value")
        .to_bytes()
}

/// Text a refusal must never contain: a value, or a key a caller wrote.
const SECRET: &str = "forged-secret";

fn assert_refused(
    error: &Error,
    field: Option<&str>,
    output: Option<&str>,
    row: Option<usize>,
    reason: Reason,
) {
    assert_eq!(error.reason(), Some(reason), "{error}");
    assert_eq!(error.field(), field, "{error}");
    assert_eq!(error.output(), output, "{error}");
    assert_eq!(error.row(), row, "{error}");
    // The message names the output, as the error does.
    let message = error.to_string();
    match output {
        Some(output) => assert!(
            message.contains(&format!(" (output {output:?})")),
            "{message}"
        ),
        None => assert!(!message.contains("(output "), "{message}"),
    }
    let shown = format!("{error} {error:?}");
    assert!(!shown.contains(SECRET), "{shown}");
}

// ---- the typed record ---------------------------------------------------------

mod given_a_record_with_every_output {
    use super::*;

    #[tokio::test]
    async fn it_holds_each_output_under_stack_encrypts_key() {
        let cipher = cipher().await;
        let record: EncryptedRecord = seal(
            &cipher.default_keyset(),
            &every_output_row(),
            &every_output(),
        )
        .await;
        let outputs: Vec<(&str, Vec<&str>)> = record
            .fields()
            .map(|(name, field)| (name, field.outputs().collect()))
            .collect();
        assert_eq!(
            outputs,
            [
                ("age", vec!["c", "eq", "ore"]),
                ("score", vec!["c", "ope"]),
                ("email", vec!["c", "match"]),
                ("bio", vec!["c"]),
                ("nick", vec!["match"]),
                ("id", vec!["passthrough"]),
            ]
        );
        let age = record.field("age").expect("age");
        assert!(age.term("eq").is_some() && age.term("ore").is_some());
        assert!(age.term("ope").is_none() && age.term("json").is_none());
        assert!(record.field("missing").is_none());
        let id = record.field("id").and_then(EncryptedField::passthrough);
        assert_eq!(
            Tree::from_frame(&id.expect("a passthrough").0).expect("a value"),
            Tree::UInt64(7)
        );
    }

    #[tokio::test]
    async fn its_frame_is_an_object_of_fields_each_an_object_of_outputs() {
        let cipher = cipher().await;
        let record: EncryptedRecord = seal(
            &cipher.default_keyset(),
            &every_output_row(),
            &every_output(),
        )
        .await;
        let Tree::Object(fields) = tree(&record.to_frame().expect("written")) else {
            panic!("an object of fields")
        };
        for (name, outputs) in &fields {
            let field = record.field(name).expect("the field");
            let Tree::Object(outputs) = outputs else {
                panic!("{name}: an object of outputs")
            };
            for (key, value) in outputs {
                let expected = match key.as_str() {
                    "c" => Tree::Bytes(field.ciphertext().expect("c").to_bytes()),
                    "passthrough" => Tree::UInt64(7),
                    key => Tree::Bytes(field.term(key).expect("a term").as_bytes().to_vec()),
                };
                assert_eq!(value, &expected, "{name}.{key}");
            }
        }
    }

    #[tokio::test]
    async fn it_reads_back_from_its_frame_and_decrypts_as_the_tree_does() {
        let cipher = cipher().await;
        let keyset = cipher.default_keyset();
        let plan = every_output();
        let record: EncryptedRecord = seal(&keyset, &every_output_row(), &plan).await;
        let tree_form: StackCipherText = seal(&keyset, &every_output_row(), &plan).await;
        let back = through_frame(&record);
        assert_eq!(open(&cipher, back, &plan).await, every_output_opened());
        assert_eq!(open(&cipher, tree_form, &plan).await, every_output_opened());
    }

    #[tokio::test]
    async fn its_debug_names_outputs_and_no_value() {
        let cipher = cipher().await;
        let row = obj(vec![
            ("age", Tree::UInt32(34)),
            ("score", Tree::Int64(-7)),
            ("email", s(SECRET)),
            ("bio", s(SECRET)),
            ("nick", s(SECRET)),
            ("id", s(SECRET)),
        ]);
        let record: EncryptedRecord = seal(&cipher.default_keyset(), &row, &every_output()).await;
        let shown = format!("{record:?}");
        assert!(
            shown.contains("\"age\"") && shown.contains("\"eq\""),
            "{shown}"
        );
        assert!(!shown.contains(SECRET), "{shown}");
        let bytes = record.field("age").and_then(EncryptedField::ciphertext);
        let hex: String = bytes
            .expect("c")
            .to_bytes()
            .iter()
            .take(4)
            .map(|b| format!("{b}"))
            .collect::<Vec<_>>()
            .join(", ");
        assert!(!shown.contains(&hex), "{shown}");
    }

    #[tokio::test]
    async fn one_field_moves_as_its_own_frame() {
        let cipher = cipher().await;
        let record: EncryptedRecord = seal(
            &cipher.default_keyset(),
            &every_output_row(),
            &every_output(),
        )
        .await;
        let Tree::Object(fields) = tree(&record.to_frame().expect("written")) else {
            panic!("an object of fields")
        };
        for ((name, field), (_, in_record)) in record.fields().zip(fields) {
            let frame = field.to_frame().expect("written");
            assert_eq!(tree(&frame), in_record, "{name}");
            let back = EncryptedField::from_frame(frame.frame()).expect("read back");
            assert_eq!(
                back.to_frame().expect("written").frame().as_bytes(),
                frame.frame().as_bytes(),
                "{name}"
            );
        }
    }
}

mod given_a_batch {
    use super::*;

    #[tokio::test]
    async fn it_moves_as_an_array_and_decrypts_row_by_row() {
        let cipher = cipher().await;
        let plan = every_output();
        let rows = Tree::Array(vec![every_output_row(), every_output_row()]);
        let records: Vec<EncryptedRecord> = seal(&cipher.default_keyset(), &rows, &plan).await;
        assert_eq!(records.len(), 2);
        let frame = EncryptedRecord::batch_to_frame(&records).expect("written");
        assert!(matches!(tree(&frame), Tree::Array(items) if items.len() == 2));
        let back = EncryptedRecord::batch_from_frame(frame.frame()).expect("read back");
        assert_eq!(
            open(&cipher, back, &plan).await,
            Tree::Array(vec![every_output_opened(), every_output_opened()])
        );
    }

    #[tokio::test]
    async fn an_empty_batch_is_an_empty_array() {
        let cipher = cipher().await;
        let records: Vec<EncryptedRecord> = seal(
            &cipher.default_keyset(),
            &Tree::Array(vec![]),
            &every_output(),
        )
        .await;
        assert!(records.is_empty());
        let frame = EncryptedRecord::batch_to_frame(&records).expect("written");
        assert_eq!(tree(&frame), Tree::Array(vec![]));
    }

    #[tokio::test]
    async fn one_record_and_a_batch_are_not_taken_for_each_other() {
        let cipher = cipher().await;
        let keyset = cipher.default_keyset();
        let plan = every_output();
        let one = encrypt::<Vec<EncryptedRecord>, _>(&keyset, every_output_row(), &plan)
            .err()
            .expect("refused before the pending exists");
        assert_refused(&one, None, None, None, Reason::BatchShape);
        let batch = Tree::Array(vec![every_output_row()]);
        let error = encrypt::<EncryptedRecord, _>(&keyset, batch, &plan)
            .err()
            .expect("refused before the pending exists");
        assert_refused(&error, None, None, None, Reason::BatchShape);
    }

    #[tokio::test]
    async fn a_refusal_of_a_typed_row_names_the_row() {
        let cipher = cipher().await;
        let keyset = cipher.default_keyset();
        let plan = every_output();
        let rows = Tree::Array(vec![every_output_row(), every_output_row()]);
        let mut records: Vec<EncryptedRecord> = seal(&keyset, &rows, &plan).await;
        let mut fields = std::mem::take(&mut records[1]).into_fields();
        fields.retain(|(name, _)| name != "age");
        records[1] = EncryptedRecord::new(fields);
        let error = decrypt(&cipher, records, &plan, None)
            .err()
            .expect("refused before any key is retrieved");
        assert_refused(&error, Some("age"), None, Some(1), Reason::FieldMissing);
    }
}

mod given_a_null {
    use super::*;

    fn plan() -> Plan {
        plan_of(obj(vec![
            ("email", nullable("email", &["c", "eq"], "string", "sql")),
            ("age", nullable("age", &["c", "eq"], "uint32", "sealed")),
            ("id", spec("id", &["passthrough"])),
        ]))
    }

    #[tokio::test]
    async fn a_sql_null_has_no_entry_and_a_sealed_one_is_sealed() {
        let cipher = cipher().await;
        let plan = plan();
        let row = obj(vec![
            ("email", Tree::Null),
            ("age", Tree::Null),
            ("id", Tree::Null),
        ]);
        let record: EncryptedRecord = seal(&cipher.default_keyset(), &row, &plan).await;
        let names: Vec<&str> = record.fields().map(|(name, _)| name).collect();
        assert_eq!(names, ["age", "id"]);
        let age = record.field("age").expect("age");
        assert!(age.ciphertext().is_some() && age.term("eq").is_some());
        assert_eq!(open(&cipher, through_frame(&record), &plan).await, row);
    }

    #[test]
    fn a_null_field_in_a_frame_is_not_a_record_of_outputs() {
        let error = read_record(&obj(vec![("email", Tree::Null)])).expect_err("refused");
        assert_refused(&error, Some("email"), None, None, Reason::OutputsNotMap);
    }
}

mod given_a_target_field {
    use super::*;

    #[tokio::test]
    async fn its_value_is_under_target_and_reads_back() {
        let cipher = cipher().await;
        let declaration = obj(vec![
            (
                "email",
                obj(vec![("context", label("email")), ("target", s("TextEq"))]),
            ),
            ("id", spec("id", &["passthrough"])),
        ]);
        let plan = plan_with(
            frame_of(&declaration).as_protected_ref().as_deref(),
            &FakeEql,
        )
        .expect("the plan parses");
        let row = obj(vec![
            ("email", s("ada@example.com")),
            ("id", Tree::UInt64(7)),
        ]);
        let record: EncryptedRecord = encrypt_with(&cipher.default_keyset(), &row, &plan, &FakeEql)
            .expect("fits")
            .await
            .expect("encrypt");
        let email = record.field("email").expect("email");
        assert_eq!(email.outputs().collect::<Vec<_>>(), ["target"]);
        let Tree::Object(fields) = tree(&record.to_frame().expect("written")) else {
            panic!("an object of fields")
        };
        assert!(matches!(&fields[0].1, Tree::Object(outputs)
            if matches!(&outputs[..], [(key, Tree::Bytes(_))] if key == "target")));
        let opened = decrypt_with(&cipher, through_frame(&record), &plan, None, &FakeEql)
            .expect("fits")
            .await
            .expect("decrypt");
        assert_eq!(tree(&opened), row);
    }
}

mod given_the_owned_api {
    use super::*;
    use crate::dynamic::Planned;

    #[tokio::test]
    async fn a_planned_record_encrypts_to_and_decrypts_from_a_typed_record() {
        let cipher = cipher().await;
        let keyset = cipher.default_keyset();
        let plan = every_output();
        let row = crate::dynamic::test_frame::owned_frame_of(&every_output_row());
        let record: EncryptedRecord = Planned::new(&plan, row)
            .encrypt_into(&keyset)
            .await
            .expect("encrypt");
        let opened = OwnedFrame::decrypt_from(Planned::new(&plan, record), &keyset)
            .await
            .expect("decrypt");
        assert_eq!(tree(&opened), every_output_opened());
    }
}

// ---- one sealed value under c ------------------------------------------------

mod given_a_sealed_field_whose_value_is_a_list_or_a_map {
    use super::*;

    fn values() -> Vec<Tree> {
        vec![
            Tree::Array(vec![s(SECRET)]),
            obj(vec![(SECRET, s(SECRET))]),
            Tree::Array(vec![]),
            obj(vec![]),
        ]
    }

    #[tokio::test]
    async fn a_typed_record_refuses_it_before_any_key_is_requested() {
        let cipher = cipher().await;
        let keyset = cipher.default_keyset();
        for ty in [None, Some("array"), Some("object")] {
            for value in values() {
                let matching = match (&value, ty) {
                    (_, None) => true,
                    (Tree::Array(_), Some(ty)) => ty == "array",
                    (_, Some(ty)) => ty == "object",
                };
                if !matching {
                    continue;
                }
                let field = match ty {
                    Some(ty) => typed("doc", &["c"], ty),
                    None => spec("doc", &["c"]),
                };
                let plan = plan_of(obj(vec![
                    ("doc", field),
                    ("id", spec("id", &["passthrough"])),
                ]));
                let row = || obj(vec![("doc", value.clone()), ("id", Tree::UInt64(1))]);
                let error = encrypt::<EncryptedRecord, _>(&keyset, row(), &plan)
                    .err()
                    .expect("refused before the pending exists");
                assert_refused(&error, Some("doc"), None, None, Reason::NotOneValue);

                // A first row that fits, where the field's type has one
                // that seals as one value.
                let (batch, at) = match ty {
                    None => (
                        Tree::Array(vec![
                            obj(vec![("doc", s("one")), ("id", Tree::UInt64(1))]),
                            row(),
                        ]),
                        1,
                    ),
                    Some(_) => (Tree::Array(vec![row()]), 0),
                };
                let error = encrypt::<Vec<EncryptedRecord>, _>(&keyset, batch, &plan)
                    .err()
                    .expect("refused before the pending exists");
                assert_refused(&error, Some("doc"), None, Some(at), Reason::NotOneValue);

                // The stored tree takes it as it is.
                let sealed: StackCipherText = seal(&keyset, &row(), &plan).await;
                assert_eq!(open(&cipher, sealed, &plan).await, row());
            }
        }
    }

    #[tokio::test]
    async fn a_passthrough_field_may_hold_one() {
        let cipher = cipher().await;
        let plan = plan_of(obj(vec![("id", spec("id", &["passthrough"]))]));
        for value in values() {
            let row = obj(vec![("id", value)]);
            let record: EncryptedRecord = seal(&cipher.default_keyset(), &row, &plan).await;
            assert_eq!(open(&cipher, through_frame(&record), &plan).await, row);
        }
    }
}

// ---- reading a frame ------------------------------------------------------------

mod reading_a_frame {
    use super::*;

    #[test]
    fn it_refuses_a_frame_that_is_not_an_object_of_fields() {
        let error = read_record(&s(SECRET)).expect_err("refused");
        assert_refused(&error, None, None, None, Reason::NotAnObject);
        assert_eq!(
            error.found(),
            Some(Found::Kind(crate::dynamic::ValueKind::String))
        );

        let error = read_batch(&obj(vec![])).expect_err("refused");
        assert_refused(&error, None, None, None, Reason::NotAnObject);
        assert_eq!(
            error.found(),
            Some(Found::Kind(crate::dynamic::ValueKind::Object))
        );

        let error =
            read_batch(&Tree::Array(vec![obj(vec![]), Tree::Int32(5)])).expect_err("refused");
        assert_refused(&error, None, None, Some(1), Reason::NotAnObject);
        assert_eq!(
            error.found(),
            Some(Found::Kind(crate::dynamic::ValueKind::Int32))
        );
    }

    #[test]
    fn it_refuses_a_field_that_is_not_an_object_of_outputs() {
        for value in [
            Tree::Bytes(vec![1]),
            Tree::Array(vec![]),
            s(SECRET),
            Tree::Null,
        ] {
            let error = read_record(&obj(vec![("age", value)])).expect_err("refused");
            assert_refused(&error, Some("age"), None, None, Reason::OutputsNotMap);
        }
    }

    #[test]
    fn it_refuses_a_key_that_is_not_an_output_without_repeating_it() {
        for key in [SECRET, "json", "eql", "C"] {
            let field = obj(vec![(key, Tree::Bytes(vec![1]))]);
            let error = read_record(&obj(vec![("age", field.clone())])).expect_err("refused");
            assert_refused(&error, Some("age"), None, None, Reason::NotAnOutput);
            let error = read_batch(&Tree::Array(vec![obj(vec![]), obj(vec![("age", field)])]))
                .expect_err("refused");
            assert_refused(&error, Some("age"), None, Some(1), Reason::NotAnOutput);
        }
    }

    #[tokio::test]
    async fn it_refuses_anything_under_c_but_one_sealed_values_bytes() {
        let sealed = sealed_bytes().await;
        for c in [
            Tree::Bytes(SECRET.as_bytes().to_vec()),
            s(SECRET),
            Tree::Null,
            Tree::Array(vec![Tree::Bytes(sealed.clone())]),
            obj(vec![("v", Tree::Bytes(sealed.clone()))]),
            Tree::Array(vec![s("empty_seq"), Tree::Bytes(sealed.clone())]),
            Tree::Passthrough(Box::new(Tree::Bytes(sealed.clone()))),
        ] {
            let error = read_record(&obj(vec![("age", obj(vec![("c", c)]))])).expect_err("refused");
            assert_refused(&error, Some("age"), Some("c"), None, Reason::NotSealed);
        }
        assert!(read_record(&obj(vec![("age", obj(vec![("c", Tree::Bytes(sealed))]))])).is_ok());
    }

    #[test]
    fn it_refuses_a_term_or_a_target_value_that_is_not_bytes() {
        for key in ["eq", "match", "ore", "ope", "ore_block", "target"] {
            for value in [s(SECRET), Tree::Null, Tree::UInt32(1), obj(vec![])] {
                let error =
                    read_record(&obj(vec![("age", obj(vec![(key, value)]))])).expect_err("refused");
                assert_refused(&error, Some("age"), Some(key), None, Reason::NotPassthrough);
            }
        }
    }

    #[test]
    fn a_passthrough_is_any_node_and_reads_as_it_is() {
        for value in [
            Tree::Null,
            s("text"),
            Tree::Array(vec![]),
            obj(vec![("k", Tree::Int8(1))]),
            Tree::Typed(
                vitaminc_aead::plaintext::Logical::Date,
                Box::new(Tree::Int32(19_000)),
            ),
            Tree::Passthrough(Box::new(s("inner"))),
        ] {
            let record = read_record(&obj(vec![(
                "id",
                obj(vec![("passthrough", value.clone())]),
            )]))
            .expect("read");
            let payload = record
                .field("id")
                .and_then(EncryptedField::passthrough)
                .expect("a passthrough");
            assert_eq!(payload.0, frame_of(&value).risky_unwrap());
        }
    }

    #[test]
    fn one_fields_frame_is_refused_as_a_records_field_is() {
        let field = |tree: &Tree| {
            let bytes = frame_of(tree);
            EncryptedField::from_frame(Frame::parse(bytes.risky_ref()).expect("a frame"))
        };
        let error = field(&s(SECRET)).expect_err("refused");
        assert_refused(&error, None, None, None, Reason::OutputsNotMap);
        let error = field(&obj(vec![(SECRET, Tree::Null)])).expect_err("refused");
        assert_refused(&error, None, None, None, Reason::NotAnOutput);
        let error = field(&obj(vec![("c", s(SECRET))])).expect_err("refused");
        assert_refused(&error, None, Some("c"), None, Reason::NotSealed);
    }
}

// ---- decrypting a typed record that does not fit the plan -------------------------

mod decrypting_a_record_that_does_not_fit {
    use super::*;

    #[tokio::test]
    async fn it_names_the_field_and_ignores_outputs_the_plan_does_not_open() {
        let cipher = cipher().await;
        let plan = every_output();
        let record: EncryptedRecord =
            seal(&cipher.default_keyset(), &every_output_row(), &plan).await;
        let without = |name: &str, output: &str| {
            let fields = record
                .clone()
                .into_fields()
                .into_iter()
                .map(|(field, mut outputs)| {
                    if field == name {
                        match output {
                            "c" => drop(outputs.take_ciphertext()),
                            "passthrough" => drop(outputs.take_passthrough()),
                            _ => {}
                        }
                    }
                    (field, outputs)
                })
                .collect();
            EncryptedRecord::new(fields)
        };
        let error = decrypt(&cipher, without("age", "c"), &plan, None)
            .err()
            .expect("refused");
        assert_refused(&error, Some("age"), None, None, Reason::NoCiphertextNode);
        let error = decrypt(&cipher, without("id", "passthrough"), &plan, None)
            .err()
            .expect("refused");
        assert_refused(&error, Some("id"), None, None, Reason::NoPassthroughNode);

        // A term is not read, so a record without one still decrypts.
        let mut fields = record.clone().into_fields();
        fields[0].1 = {
            let mut age = EncryptedField::default();
            age.set_ciphertext(fields[0].1.ciphertext().expect("c").clone());
            age
        };
        assert_eq!(
            open(&cipher, EncryptedRecord::new(fields), &plan).await,
            every_output_opened()
        );
    }

    #[tokio::test]
    async fn a_passthrough_of_another_kind_is_refused() {
        let cipher = cipher().await;
        let plan = plan_of(obj(vec![("id", typed("id", &["passthrough"], "uint64"))]));
        let record =
            read_record(&obj(vec![("id", obj(vec![("passthrough", s(SECRET))]))])).expect("read");
        let error = decrypt(&cipher, record, &plan, None)
            .err()
            .expect("refused");
        assert_refused(&error, Some("id"), None, None, Reason::FieldType);
    }

    #[tokio::test]
    async fn a_target_field_without_its_value_is_refused() {
        let cipher = cipher().await;
        let declaration = obj(vec![(
            "email",
            obj(vec![("context", label("email")), ("target", s("TextEq"))]),
        )]);
        let plan = plan_with(
            frame_of(&declaration).as_protected_ref().as_deref(),
            &FakeEql,
        )
        .expect("the plan parses");
        let record = read_record(&obj(vec![("email", obj(vec![]))])).expect("read");
        let error = decrypt_with(&cipher, record, &plan, None, &FakeEql)
            .err()
            .expect("refused");
        assert_refused(&error, Some("email"), None, None, Reason::NoEqlNode);
    }
}

// ---- writing a frame --------------------------------------------------------------

#[tokio::test]
async fn a_passthrough_too_deep_for_the_frame_is_refused_naming_its_place() {
    let cipher = cipher().await;
    let plan = plan_of(obj(vec![
        ("bio", spec("bio", &["c"])),
        ("id", spec("id", &["passthrough"])),
    ]));
    // A value as deep as a row allows: its root at depth 1. In the record's
    // frame it sits one level lower, under the field's outputs.
    let deep = (0..MAX_DEPTH - 1).fold(Tree::Null, |inner, _| Tree::Array(vec![inner]));
    let row = obj(vec![("bio", s("x")), ("id", deep)]);
    let record: EncryptedRecord = seal(&cipher.default_keyset(), &row, &plan).await;
    let error = record.to_frame().expect_err("too deep");
    assert_refused(
        &error,
        Some("id"),
        Some("passthrough"),
        None,
        Reason::Unframeable,
    );
    let error = EncryptedRecord::batch_to_frame(&[EncryptedRecord::default(), record])
        .expect_err("too deep");
    assert_refused(
        &error,
        Some("id"),
        Some("passthrough"),
        Some(1),
        Reason::Unframeable,
    );
}

/// Another serde format reads a record too, and its errors say what each
/// part of the record should be.
#[test]
fn another_format_says_what_it_expected() {
    for (json, expected) in [
        ("1", "an object of fields"),
        (r#"{"f":{"c":1}}"#, "a sealed value's bytes"),
        (r#"{"f":{"eq":1}}"#, "a term's bytes"),
    ] {
        let Err(error) = serde_json::from_str::<EncryptedRecord>(json) else {
            panic!("{json} read as a record");
        };
        assert!(error.to_string().contains(expected), "{json}: {error}");
    }
}

// ---- any record, any frame ------------------------------------------------------

/// Any value a frame holds: scalars, logical scalars, and lists and maps.
fn value() -> impl Strategy<Value = Tree> {
    use vitaminc_aead::plaintext::{kinds, Logical, TimeUnit};
    let typed = |logical: Logical, value: Tree| Tree::Typed(logical, Box::new(value));
    let scalar = prop_oneof![
        Just(Tree::Null),
        any::<bool>().prop_map(Tree::Bool),
        any::<i64>().prop_map(Tree::Int64),
        any::<u128>().prop_map(Tree::UInt128),
        any::<f64>().prop_map(Tree::Float64),
        ".{0,8}".prop_map(Tree::String),
        proptest::collection::vec(any::<u8>(), 0..8).prop_map(Tree::Bytes),
        (kinds::MIN_DATE_DAYS..=kinds::MAX_DATE_DAYS)
            .prop_map(move |days| typed(Logical::Date, Tree::Int32(days))),
        (kinds::MIN_TIMESTAMP_NANOS..=kinds::MAX_TIMESTAMP_NANOS)
            .prop_map(move |at| typed(Logical::Timestamp(TimeUnit::Nanos), Tree::Int128(at))),
        any::<[u8; 16]>().prop_map(move |id| typed(Logical::Uuid, Tree::Bytes(id.to_vec()))),
    ];
    scalar.prop_recursive(3, 16, 3, |inner| {
        prop_oneof![
            proptest::collection::vec(inner.clone(), 0..3).prop_map(Tree::Array),
            proptest::collection::btree_map(".{0,4}", inner, 0..3)
                .prop_map(|entries| Tree::Object(entries.into_iter().collect())),
        ]
    })
}

/// Any record of any outputs: record → frame → record writes the same
/// frame, and the outputs read back as they were.
#[test]
fn any_record_round_trips_through_its_frame() {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("a runtime");
    let sealed = runtime.block_on(sealed_bytes());
    let field = (
        any::<bool>(),
        proptest::collection::btree_map(
            prop_oneof![
                Just("eq"),
                Just("match"),
                Just("ore"),
                Just("ope"),
                Just("ore_block")
            ],
            proptest::collection::vec(any::<u8>(), 0..8),
            0..3,
        ),
        proptest::option::of(value()),
        proptest::option::of(proptest::collection::vec(any::<u8>(), 0..8)),
    );
    let record = proptest::collection::btree_map(".{1,6}", field, 0..4);
    let mut runner = TestRunner::new(Config {
        cases: 128,
        ..Config::default()
    });
    runner
        .run(&record, |fields| {
            let mut outputs = Vec::new();
            for (name, (c, terms, passthrough, target)) in &fields {
                let mut field = EncryptedField::default();
                if *c {
                    field.set_ciphertext(Ciphertext::from_bytes(&sealed).expect("sealed"));
                }
                for (key, bytes) in terms {
                    prop_assert!(field.set_term(key, TermBytes::from_bytes(bytes.clone())));
                    prop_assert_eq!(
                        field.term(key).map(|term| term.as_bytes().to_vec()),
                        Some(bytes.clone())
                    );
                }
                if let Some(value) = passthrough {
                    field.set_passthrough(PassthroughFrame(frame_of(value).risky_unwrap()));
                }
                if let Some(bytes) = target {
                    field.set_target(bytes.clone());
                    prop_assert_eq!(field.target(), Some(bytes.as_slice()));
                }
                outputs.push((name.clone(), field));
            }
            let record = EncryptedRecord::new(outputs);
            let back = through_frame(&record);
            prop_assert_eq!(back.fields().len(), record.fields().len());
            for ((name, a), (other, b)) in record.fields().zip(back.fields()) {
                prop_assert_eq!(name, other);
                prop_assert_eq!(
                    a.outputs().collect::<Vec<_>>(),
                    b.outputs().collect::<Vec<_>>()
                );
                prop_assert_eq!(
                    a.passthrough().map(|p| p.0.clone()),
                    b.passthrough().map(|p| p.0.clone())
                );
                prop_assert_eq!(a.target(), b.target());
                for key in ["eq", "match", "ore", "ope", "ore_block"] {
                    prop_assert_eq!(a.term(key), b.term(key));
                }
            }
            Ok(())
        })
        .expect("every record round-trips");
}

proptest! {
    /// Reading never panics, whatever the frame holds.
    #[test]
    fn reading_any_frame_never_panics(bytes in proptest::collection::vec(any::<u8>(), 0..64)) {
        if let Ok(frame) = Frame::parse(&bytes) {
            let _ = EncryptedRecord::from_frame(frame);
            let _ = EncryptedRecord::batch_from_frame(frame);
            let _ = EncryptedField::from_frame(frame);
        }
    }

    /// Reading never panics on a frame built from any value either: those
    /// are well formed far more often than random bytes are.
    #[test]
    fn reading_any_value_never_panics(value in value()) {
        let bytes = frame_of(&value);
        let frame = Frame::parse(bytes.risky_ref()).expect("a frame");
        let _ = EncryptedRecord::from_frame(frame);
        let _ = EncryptedRecord::batch_from_frame(frame);
        let _ = EncryptedField::from_frame(frame);
    }
}
