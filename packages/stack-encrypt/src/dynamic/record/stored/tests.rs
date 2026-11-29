use proptest::prelude::*;
use proptest::test_runner::{Config, TestRunner};
use stack_kms::FakeDataKeySource;
use vitaminc_protected::{AsProtectedRef as _, Controlled as _};

use super::*;
use crate::dynamic::record::tests::given_a_target_field::FakeEql;
use crate::dynamic::record::{decrypt, decrypt_with, encrypt, encrypt_with, plan, plan_with};
use crate::dynamic::test_frame::{frame_of, Tree};
use crate::{KeysetCipher, StackCipher};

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

/// Every output a field declares: sealed and indexed, matched, ordered
/// both ways, sealed alone, indexed alone and passed through.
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

// ---- running the engine ---------------------------------------------------------

async fn cipher() -> StackCipher<FakeDataKeySource> {
    StackCipher::builder()
        .kms(FakeDataKeySource::new())
        .init()
        .await
        .expect("build cipher")
}

async fn seal(
    keyset: &KeysetCipher<'_, FakeDataKeySource>,
    source: &Tree,
    plan: &Plan,
) -> StackCipherText {
    encrypt(keyset, source, plan)
        .expect("the source fits the plan")
        .await
        .expect("encrypt")
}

async fn open(
    cipher: &StackCipher<FakeDataKeySource>,
    record: StackCipherText,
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

/// The frame of `record`, its bytes.
fn frame_bytes(record: &StackCipherText, plan: &Plan) -> Vec<u8> {
    stored_frame(record, plan)
        .expect("written")
        .frame()
        .as_bytes()
        .to_vec()
}

/// `record` through its frame and back: what a binding hands `decrypt`.
fn through_frame(record: &StackCipherText, plan: &Plan) -> StackCipherText {
    let frame = stored_frame(record, plan).expect("written");
    let back = read_stored(frame.frame(), plan).expect("read back");
    assert_eq!(
        frame_bytes(&back, plan),
        frame.frame().as_bytes(),
        "the record read back writes the same frame"
    );
    back
}

/// The frame that `node` is expected to have. Each sealed value is its
/// bytes, each container is its frame, and each passthrough is its value.
fn expected(node: &StackCipherText) -> Tree {
    match node {
        CipherText::Single(leaf) => Tree::Bytes(leaf.to_bytes()),
        CipherText::Sequence(items) => Tree::Array(items.iter().map(expected).collect()),
        CipherText::Map(entries) => Tree::Object(
            entries
                .iter()
                .map(|(key, item)| (key.clone(), expected(item)))
                .collect(),
        ),
        CipherText::EmptySequence(leaf) => {
            Tree::Array(vec![s("empty_seq"), Tree::Bytes(leaf.to_bytes())])
        }
        CipherText::EmptyMap(leaf) => {
            Tree::Array(vec![s("empty_map"), Tree::Bytes(leaf.to_bytes())])
        }
        CipherText::Passthrough(payload) => Tree::from_frame(&payload.0).expect("a value"),
    }
}

fn entries(node: StackCipherText) -> Vec<(String, StackCipherText)> {
    match node {
        CipherText::Map(entries) => entries,
        _ => panic!("expected a map node"),
    }
}

fn take(entries: &mut Vec<(String, StackCipherText)>, key: &str) -> StackCipherText {
    let at = entries
        .iter()
        .position(|(name, _)| name == key)
        .unwrap_or_else(|| panic!("no {key} node"));
    entries.remove(at).1
}

/// A sealed value's bytes, from a record the engine sealed.
async fn leaf_bytes(keyset: &KeysetCipher<'_, FakeDataKeySource>) -> Vec<u8> {
    let plan = plan_of(obj(vec![("bio", spec("bio", &["c"]))]));
    let sealed = seal(keyset, &obj(vec![("bio", s("x"))]), &plan).await;
    match take(&mut entries(take(&mut entries(sealed), "bio")), "c") {
        CipherText::Single(leaf) => leaf.to_bytes(),
        _ => panic!("a scalar seals as one leaf"),
    }
}

fn leaf(bytes: &[u8]) -> SealedValue {
    SealedValue::from_bytes(bytes).expect("a sealed value")
}

/// A passthrough node carrying `value`.
fn clear(value: &Tree) -> StackCipherText {
    CipherText::Passthrough(PassthroughFrame(frame_of(value).risky_unwrap()))
}

// ---- the frame form ---------------------------------------------------------

mod given_a_record_with_every_output {
    use super::*;

    #[tokio::test]
    async fn its_frame_keeps_every_key_and_carries_each_node_as_its_bytes_or_value() {
        let cipher = cipher().await;
        let plan = every_output();
        let stored = seal(&cipher.default_keyset(), &every_output_row(), &plan).await;

        let frame = stored_frame(&stored, &plan).expect("written");
        let written = tree(&frame);
        assert_eq!(written, expected(&stored));

        let Tree::Object(fields) = written else {
            panic!("an object of fields")
        };
        let keys: Vec<(&str, Vec<&str>)> = fields
            .iter()
            .map(|(name, outputs)| match outputs {
                Tree::Object(outputs) => (
                    name.as_str(),
                    outputs.iter().map(|(key, _)| key.as_str()).collect(),
                ),
                _ => panic!("an object of outputs"),
            })
            .collect();
        assert_eq!(
            keys,
            [
                ("age", vec!["c", "eq", "ore"]),
                ("score", vec!["c", "ope"]),
                ("email", vec!["c", "match"]),
                ("bio", vec!["c"]),
                ("nick", vec!["match"]),
                ("id", vec!["passthrough"]),
            ],
            "the keys are the plan's, unchanged"
        );
        let id = &fields[5].1;
        assert_eq!(id, &obj(vec![("passthrough", Tree::UInt64(7))]));
    }

    #[tokio::test]
    async fn its_frame_reads_back_to_a_record_that_decrypts_as_the_original() {
        let cipher = cipher().await;
        let plan = every_output();
        let stored = seal(&cipher.default_keyset(), &every_output_row(), &plan).await;

        let back = through_frame(&stored, &plan);
        let original = open(&cipher, stored, &plan).await;
        let opened = open(&cipher, back, &plan).await;
        assert_eq!(opened, original);
        assert_eq!(
            opened,
            obj(vec![
                ("age", Tree::UInt32(34)),
                ("score", Tree::Int64(-7)),
                ("email", s("ada@example.com")),
                ("bio", s("a secret bio")),
                ("id", Tree::UInt64(7)),
            ])
        );
    }

    #[tokio::test]
    async fn each_fields_node_converts_as_its_entry_in_the_records_frame() {
        let cipher = cipher().await;
        let plan = every_output();
        let stored = seal(&cipher.default_keyset(), &every_output_row(), &plan).await;
        let Tree::Object(fields) = tree(&stored_frame(&stored, &plan).expect("written")) else {
            panic!("an object of fields")
        };

        for ((name, node), (_, in_record)) in entries(stored).into_iter().zip(fields) {
            let frame = stored_field_frame(&node, &plan, &name).expect("written");
            assert_eq!(tree(&frame), in_record, "{name}");
            let back = read_stored_field(frame.frame(), &plan, &name).expect("read back");
            assert_eq!(
                stored_field_frame(&back, &plan, &name)
                    .expect("written")
                    .frame()
                    .as_bytes(),
                frame.frame().as_bytes(),
                "{name}"
            );
        }
    }

    /// The fields read back keep the frame's order, and a field the record
    /// stores without `c` (an index alone) converts like any other.
    #[tokio::test]
    async fn a_record_whose_frame_leaves_out_an_index_alone_still_decrypts() {
        let cipher = cipher().await;
        let plan = every_output();
        let stored = seal(&cipher.default_keyset(), &every_output_row(), &plan).await;
        let mut fields = entries(stored);
        let _ = take(&mut fields, "nick");
        let back = through_frame(&CipherText::Map(fields), &plan);
        let opened = open(&cipher, back, &plan).await;
        assert_eq!(opened, open_row_without_nick());
    }

    fn open_row_without_nick() -> Tree {
        obj(vec![
            ("age", Tree::UInt32(34)),
            ("score", Tree::Int64(-7)),
            ("email", s("ada@example.com")),
            ("bio", s("a secret bio")),
            ("id", Tree::UInt64(7)),
        ])
    }
}

mod given_a_composite_field {
    use super::*;

    fn plan() -> Plan {
        plan_of(obj(vec![
            ("doc", typed("doc", &["c"], "object")),
            ("list", typed("list", &["c"], "array")),
            ("loose", spec("loose", &["c"])),
        ]))
    }

    fn row() -> Tree {
        obj(vec![
            (
                "doc",
                obj(vec![
                    ("home", s("a@x")),
                    ("tags", Tree::Array(vec![])),
                    ("extra", obj(vec![])),
                    (
                        "nested",
                        Tree::Array(vec![
                            Tree::Array(vec![]),
                            obj(vec![]),
                            Tree::Array(vec![s("x"), Tree::Null]),
                        ]),
                    ),
                ]),
            ),
            ("list", Tree::Array(vec![])),
            ("loose", obj(vec![])),
        ])
    }

    #[tokio::test]
    async fn its_lists_maps_and_empty_markers_take_the_frame_form() {
        let cipher = cipher().await;
        let plan = plan();
        let stored = seal(&cipher.default_keyset(), &row(), &plan).await;
        let written = tree(&stored_frame(&stored, &plan).expect("written"));
        assert_eq!(written, expected(&stored));

        let Tree::Object(fields) = written else {
            panic!("an object of fields")
        };
        let c = |at: usize| match &fields[at].1 {
            Tree::Object(outputs) => outputs[0].1.clone(),
            _ => panic!("an object of outputs"),
        };
        let marker = |tree: &Tree| match tree {
            Tree::Array(items) => match &items[..] {
                [Tree::String(tag), Tree::Bytes(_)] => tag.clone(),
                _ => panic!("a marker is its tag and its bytes"),
            },
            _ => panic!("a marker is an array"),
        };
        assert_eq!(marker(&c(1)), "empty_seq");
        assert_eq!(marker(&c(2)), "empty_map");
        let Tree::Object(doc) = c(0) else {
            panic!("an object field's c is an object")
        };
        assert!(matches!(doc[0].1, Tree::Bytes(_)));
        assert_eq!(marker(&doc[1].1), "empty_seq");
        assert_eq!(marker(&doc[2].1), "empty_map");
    }

    #[tokio::test]
    async fn it_reads_back_and_decrypts_as_the_original() {
        let cipher = cipher().await;
        let plan = plan();
        let stored = seal(&cipher.default_keyset(), &row(), &plan).await;
        let back = through_frame(&stored, &plan);
        let original = open(&cipher, stored, &plan).await;
        assert_eq!(open(&cipher, back, &plan).await, original);
        assert_eq!(original, row());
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

    fn row() -> Tree {
        obj(vec![
            ("email", Tree::Null),
            ("age", Tree::Null),
            ("id", Tree::Null),
        ])
    }

    #[tokio::test]
    async fn a_sql_null_has_no_entry_and_a_sealed_one_is_sealed() {
        let cipher = cipher().await;
        let plan = plan();
        let stored = seal(&cipher.default_keyset(), &row(), &plan).await;
        let Tree::Object(fields) = tree(&stored_frame(&stored, &plan).expect("written")) else {
            panic!("an object of fields")
        };
        let names: Vec<&str> = fields.iter().map(|(name, _)| name.as_str()).collect();
        assert_eq!(names, ["age", "id"], "the sql null has no entry");
        assert!(matches!(&fields[0].1, Tree::Object(outputs) if outputs.len() == 2));
        assert_eq!(fields[1].1, obj(vec![("passthrough", Tree::Null)]));
    }

    #[tokio::test]
    async fn a_sql_field_left_out_or_given_as_null_reads_as_no_entry() {
        let cipher = cipher().await;
        let plan = plan();
        let stored = seal(&cipher.default_keyset(), &row(), &plan).await;
        let left_out = stored_frame(&stored, &plan).expect("written");

        let Tree::Object(mut fields) = tree(&left_out) else {
            panic!("an object of fields")
        };
        fields.insert(0, ("email".to_owned(), Tree::Null));
        let as_null = frame_of(&Tree::Object(fields));
        let as_null = Frame::parse(as_null.risky_ref()).expect("a frame");

        for frame in [left_out.frame(), as_null] {
            let back = read_stored(frame, &plan).expect("read back");
            assert_eq!(frame_bytes(&back, &plan), left_out.frame().as_bytes());
            assert_eq!(open(&cipher, back, &plan).await, row());
        }
    }

    #[test]
    fn a_null_for_a_field_with_no_sql_null_is_refused() {
        let plan = plan();
        for field in ["age", "id"] {
            let frame = frame_of(&obj(vec![(field, Tree::Null)]));
            let frame = Frame::parse(frame.risky_ref()).expect("a frame");
            let error = read_stored(frame, &plan).expect_err("refused");
            assert_refused(&error, Some(field), Reason::OutputsNotMap);
        }
        let frame = frame_of(&Tree::Null);
        let frame = Frame::parse(frame.risky_ref()).expect("a frame");
        let error = read_stored_field(frame, &plan, "email").expect_err("no node");
        assert_refused(&error, Some("email"), Reason::OutputsNotMap);
    }
}

mod given_a_batch {
    use super::*;

    #[tokio::test]
    async fn its_frame_is_an_array_of_records_that_reads_back() {
        let cipher = cipher().await;
        let plan = every_output();
        let rows = Tree::Array(vec![every_output_row(), every_output_row()]);
        let stored = seal(&cipher.default_keyset(), &rows, &plan).await;

        let written = tree(&stored_frame(&stored, &plan).expect("written"));
        assert!(matches!(&written, Tree::Array(items) if items.len() == 2));
        assert_eq!(written, expected(&stored));

        let back = through_frame(&stored, &plan);
        let original = open(&cipher, stored, &plan).await;
        assert_eq!(open(&cipher, back, &plan).await, original);
    }

    #[tokio::test]
    async fn an_empty_batch_is_an_empty_array() {
        let cipher = cipher().await;
        let plan = every_output();
        let stored = seal(&cipher.default_keyset(), &Tree::Array(vec![]), &plan).await;
        assert_eq!(
            tree(&stored_frame(&stored, &plan).expect("written")),
            Tree::Array(vec![])
        );
        assert!(matches!(
            through_frame(&stored, &plan),
            CipherText::Sequence(rows) if rows.is_empty()
        ));
    }
}

mod given_a_target_field {
    use super::*;

    pub(super) fn plan() -> Plan {
        let declaration = obj(vec![
            (
                "email",
                obj(vec![("context", label("email")), ("target", s("TextEq"))]),
            ),
            ("id", spec("id", &["passthrough"])),
        ]);
        plan_with(
            frame_of(&declaration).as_protected_ref().as_deref(),
            &FakeEql,
        )
        .expect("the plan parses")
    }

    fn row() -> Tree {
        obj(vec![
            ("email", s("ada@example.com")),
            ("id", Tree::UInt64(7)),
        ])
    }

    #[tokio::test]
    async fn its_eql_value_is_bytes_in_the_frame_and_reads_back() {
        let cipher = cipher().await;
        let plan = plan();
        let stored = encrypt_with(&cipher.default_keyset(), row(), &plan, &FakeEql)
            .expect("fits")
            .await
            .expect("encrypt");

        let written = tree(&stored_frame(&stored, &plan).expect("written"));
        let Tree::Object(fields) = &written else {
            panic!("an object of fields")
        };
        assert!(matches!(
            &fields[0].1,
            Tree::Object(outputs) if matches!(&outputs[..], [(key, Tree::Bytes(_))] if key == "eql")
        ));

        let back = through_frame(&stored, &plan);
        let opened = decrypt_with(&cipher, back, &plan, None, &FakeEql)
            .expect("fits")
            .await
            .expect("decrypt");
        assert_eq!(tree(&opened), row());
    }

    #[test]
    fn a_c_output_on_it_is_undeclared() {
        let frame = frame_of(&obj(vec![(
            "email",
            obj(vec![("c", Tree::Bytes(vec![1]))]),
        )]));
        let frame = Frame::parse(frame.risky_ref()).expect("a frame");
        let error = read_stored(frame, &plan()).expect_err("refused");
        assert_refused(&error, Some("email"), Reason::UndeclaredOutput);
    }
}

// ---- any value -------------------------------------------------------------------

/// Any value that a frame can contain and a record can seal. The values
/// are every scalar kind, the logical kinds, and lists and maps of them.
/// Empty lists and maps are included.
fn value() -> impl Strategy<Value = Tree> {
    use vitaminc_aead::plaintext::{kinds, Logical, TimeUnit};
    let typed = |logical: Logical, value: Tree| Tree::Typed(logical, Box::new(value));
    let scalar = prop_oneof![
        Just(Tree::Null),
        Just(Tree::Undefined),
        any::<bool>().prop_map(Tree::Bool),
        any::<i8>().prop_map(Tree::Int8),
        any::<i16>().prop_map(Tree::Int16),
        any::<i32>().prop_map(Tree::Int32),
        any::<i64>().prop_map(Tree::Int64),
        any::<i128>().prop_map(Tree::Int128),
        any::<u8>().prop_map(Tree::UInt8),
        any::<u16>().prop_map(Tree::UInt16),
        any::<u32>().prop_map(Tree::UInt32),
        any::<u64>().prop_map(Tree::UInt64),
        any::<u128>().prop_map(Tree::UInt128),
        any::<f32>().prop_map(Tree::Float32),
        any::<f64>().prop_map(Tree::Float64),
        ".{0,12}".prop_map(Tree::String),
        proptest::collection::vec(any::<u8>(), 0..12).prop_map(Tree::Bytes),
        (kinds::MIN_DATE_DAYS..=kinds::MAX_DATE_DAYS)
            .prop_map(move |days| typed(Logical::Date, Tree::Int32(days))),
        (kinds::MIN_TIMESTAMP_NANOS..=kinds::MAX_TIMESTAMP_NANOS)
            .prop_map(move |at| typed(Logical::Timestamp(TimeUnit::Nanos), Tree::Int128(at))),
        (0u8..=28, any::<i64>()).prop_map(move |(scale, int)| typed(
            Logical::Decimal { scale },
            Tree::Int128(i128::from(int))
        )),
        any::<[u8; 16]>().prop_map(move |id| typed(Logical::Uuid, Tree::Bytes(id.to_vec()))),
    ];
    scalar.prop_recursive(4, 32, 4, |inner| {
        prop_oneof![
            proptest::collection::vec(inner.clone(), 0..4).prop_map(Tree::Array),
            proptest::collection::btree_map(".{0,6}", inner, 0..4)
                .prop_map(|entries| Tree::Object(entries.into_iter().collect())),
        ]
    })
}

/// A value sealed under `c` and the same value passed through comes back
/// from a frame read back as the original record decrypts.
#[test]
fn any_value_sealed_or_passed_through_decrypts_the_same_after_the_frame() {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("a runtime");
    let cipher = runtime.block_on(cipher());
    let keyset = cipher.default_keyset();
    let plan = plan_of(obj(vec![
        ("sealed", spec("sealed", &["c"])),
        ("clear", spec("clear", &["passthrough"])),
    ]));
    let mut runner = TestRunner::new(Config {
        cases: 64,
        ..Config::default()
    });
    runner
        .run(&(value(), value()), |(sealed, clear)| {
            let row = obj(vec![("sealed", sealed), ("clear", clear)]);
            let stored = runtime.block_on(seal(&keyset, &row, &plan));
            let back = through_frame(&stored, &plan);
            let original = runtime.block_on(open(&cipher, stored, &plan));
            let opened = runtime.block_on(open(&cipher, back, &plan));
            prop_assert_eq!(&opened, &original);
            prop_assert_eq!(&opened, &row);
            Ok(())
        })
        .expect("every value round-trips");
}

/// Any shape of sealed node under `c`, built from one sealed value: the
/// frame reads back to a record that writes the same frame. Lists and maps
/// with no entries are among them, beside the empty markers.
#[test]
fn any_sealed_shape_reads_back_from_its_frame() {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("a runtime");
    let bytes = runtime.block_on(async { leaf_bytes(&cipher().await.default_keyset()).await });

    #[derive(Debug, Clone)]
    enum Shape {
        Leaf,
        EmptySequence,
        EmptyMap,
        Sequence(Vec<Shape>),
        Map(std::collections::BTreeMap<String, Shape>),
    }
    fn build(shape: &Shape, bytes: &[u8]) -> StackCipherText {
        match shape {
            Shape::Leaf => CipherText::Single(leaf(bytes)),
            Shape::EmptySequence => CipherText::EmptySequence(leaf(bytes)),
            Shape::EmptyMap => CipherText::EmptyMap(leaf(bytes)),
            Shape::Sequence(items) => {
                CipherText::Sequence(items.iter().map(|item| build(item, bytes)).collect())
            }
            Shape::Map(entries) => CipherText::Map(
                entries
                    .iter()
                    .map(|(key, item)| (key.clone(), build(item, bytes)))
                    .collect(),
            ),
        }
    }
    let shape = prop_oneof![
        Just(Shape::Leaf),
        Just(Shape::EmptySequence),
        Just(Shape::EmptyMap),
    ]
    .prop_recursive(5, 48, 4, |inner| {
        prop_oneof![
            proptest::collection::vec(inner.clone(), 0..4).prop_map(Shape::Sequence),
            proptest::collection::btree_map(".{0,6}", inner, 0..4).prop_map(Shape::Map),
        ]
    });

    let plan = plan_of(obj(vec![("bio", spec("bio", &["c"]))]));
    let mut runner = TestRunner::new(Config {
        cases: 256,
        ..Config::default()
    });
    runner
        .run(&shape, |shape| {
            let node = build(&shape, &bytes);
            let written = expected(&node);
            let record = CipherText::Map(vec![(
                "bio".to_owned(),
                CipherText::Map(vec![("c".to_owned(), node)]),
            )]);
            let frame = stored_frame(&record, &plan).expect("written");
            prop_assert_eq!(tree(&frame), obj(vec![("bio", obj(vec![("c", written)]))]));
            let back = through_frame(&record, &plan);
            prop_assert_eq!(frame_bytes(&back, &plan), frame.frame().as_bytes().to_vec());
            Ok(())
        })
        .expect("every shape reads back");
}

// ---- refusals --------------------------------------------------------------------

/// Text a refusal must never contain: a passthrough's value, and a key
/// inside a sealed node.
const SECRET: &str = "forged-secret";

fn assert_refused(error: &Error, field: Option<&str>, reason: Reason) {
    assert_eq!(error.field(), field, "{error}");
    assert_eq!(
        error.output().is_some(),
        format!("{error}").contains("(output "),
        "the message names the output when the error does: {error}"
    );
    assert_eq!(error.reason(), Some(reason), "{error}");
    let message = error.to_string();
    assert!(!message.contains(SECRET), "{message}");
    assert!(!format!("{error:?}").contains(SECRET), "{error:?}");
}

mod reading_a_frame_back {
    use super::*;

    fn refused(frame: &Tree) -> Error {
        let bytes = frame_of(frame);
        let frame = Frame::parse(bytes.risky_ref()).expect("a frame");
        read_stored(frame, &every_output()).expect_err("refused")
    }

    /// A record whose `age` has `outputs` and nothing else.
    fn age(outputs: Vec<(&str, Tree)>) -> Tree {
        obj(vec![("age", obj(outputs))])
    }

    #[test]
    fn it_refuses_a_frame_that_is_not_a_record_or_a_batch() {
        let error = refused(&s(SECRET));
        assert_refused(&error, None, Reason::NotAnObject);
        assert_eq!(
            error.found(),
            Some(Found::Kind(crate::dynamic::ValueKind::String))
        );
        assert_eq!(error.row(), None);
        assert!(matches!(error, Error::Record { .. }));

        let error = refused(&Tree::Array(vec![obj(vec![]), Tree::Int32(5)]));
        assert_refused(&error, None, Reason::NotAnObject);
        assert_eq!(error.row(), Some(1));
        assert_eq!(
            error.found(),
            Some(Found::Kind(crate::dynamic::ValueKind::Int32))
        );

        let error = refused(&Tree::Passthrough(Box::new(obj(vec![]))));
        assert_eq!(error.found(), Some(Found::Passthrough));
    }

    #[test]
    fn it_refuses_a_field_the_plan_does_not_name() {
        let error = refused(&obj(vec![("zzz", obj(vec![]))]));
        assert_refused(&error, Some("zzz"), Reason::UnknownField);
        assert_eq!(error.output(), None);
    }

    #[test]
    fn it_refuses_a_field_that_is_not_an_object_of_outputs() {
        for value in [Tree::Bytes(vec![1]), Tree::Array(vec![]), s(SECRET)] {
            let error = refused(&obj(vec![("age", value)]));
            assert_refused(&error, Some("age"), Reason::OutputsNotMap);
            assert_eq!(error.output(), None);
        }
    }

    #[test]
    fn it_refuses_an_output_the_field_does_not_declare() {
        for key in ["ope", "passthrough", "eql", "foo"] {
            let error = refused(&age(vec![(key, Tree::Bytes(vec![1]))]));
            assert_refused(&error, Some("age"), Reason::UndeclaredOutput);
            assert_eq!(error.output(), Some(key), "the error names the key");
        }
    }

    #[test]
    fn it_refuses_a_passthrough_anywhere_under_c() {
        let forged = Tree::Passthrough(Box::new(s(SECRET)));
        for c in [
            forged.clone(),
            obj(vec![(SECRET, forged.clone())]),
            Tree::Array(vec![forged]),
        ] {
            let error = refused(&age(vec![("c", c)]));
            assert_refused(&error, Some("age"), Reason::Passthrough);
            assert_eq!(error.output(), Some("c"));
        }
    }

    #[tokio::test]
    async fn it_refuses_a_node_under_c_that_is_not_sealed() {
        let bytes = leaf_bytes(&cipher().await.default_keyset()).await;
        let sealed = || Tree::Bytes(bytes.clone());
        for c in [
            s(SECRET),
            Tree::UInt32(3),
            Tree::Null,
            Tree::Bytes(b"forged-secret, not a sealed value".to_vec()),
            Tree::Array(vec![s("empty_seq")]),
            Tree::Array(vec![s("empty_seq"), sealed(), sealed()]),
            Tree::Array(vec![s(SECRET), sealed()]),
            Tree::Array(vec![s("empty_map"), s("x")]),
            Tree::Array(vec![s("empty_map"), Tree::Bytes(vec![0])]),
            Tree::Array(vec![sealed(), s("empty_seq")]),
            obj(vec![(SECRET, Tree::Int64(1))]),
        ] {
            let error = refused(&age(vec![("c", c.clone())]));
            assert_refused(&error, Some("age"), Reason::NotSealed);
            assert_eq!(error.output(), Some("c"));
        }
    }

    /// A term and an EQL value are bytes. A passthrough field's value is
    /// any value, so it is not checked.
    #[tokio::test]
    async fn it_refuses_a_term_or_an_eql_value_that_is_not_bytes() {
        let bytes = leaf_bytes(&cipher().await.default_keyset()).await;
        for term in [s(SECRET), Tree::Null, obj(vec![]), Tree::UInt32(1)] {
            for key in ["eq", "ore"] {
                let error = refused(&age(vec![
                    ("c", Tree::Bytes(bytes.clone())),
                    (key, term.clone()),
                ]));
                assert_refused(&error, Some("age"), Reason::NotPassthrough);
                assert_eq!(error.output(), Some(key));
            }
        }

        let target = super::given_a_target_field::plan();
        let frame = frame_of(&obj(vec![("email", obj(vec![("eql", s(SECRET))]))]));
        let frame = Frame::parse(frame.risky_ref()).expect("a frame");
        let error = read_stored(frame, &target).expect_err("refused");
        assert_refused(&error, Some("email"), Reason::NotPassthrough);
        assert_eq!(error.output(), Some("eql"));

        let frame = frame_of(&obj(vec![(
            "id",
            obj(vec![("passthrough", s("any value"))]),
        )]));
        let frame = Frame::parse(frame.risky_ref()).expect("a frame");
        assert!(read_stored(frame, &every_output()).is_ok());
    }

    /// In a batch, every refusal names the row, as well as the field and
    /// the output.
    #[tokio::test]
    async fn it_names_the_row_of_a_refusal_in_a_batch() {
        let cipher = cipher().await;
        let plan = every_output();
        let rows = Tree::Array(vec![every_output_row(), every_output_row()]);
        let stored = seal(&cipher.default_keyset(), &rows, &plan).await;
        let Tree::Array(mut rows) = tree(&stored_frame(&stored, &plan).expect("written")) else {
            panic!("an array of records")
        };
        let Tree::Object(fields) = &mut rows[1] else {
            panic!("an object of fields")
        };
        let Tree::Object(age) = &mut fields[0].1 else {
            panic!("an object of outputs")
        };
        age.push(("foo".to_owned(), Tree::Bytes(vec![1])));
        let error = refused(&Tree::Array(rows.clone()));
        assert_refused(&error, Some("age"), Reason::UndeclaredOutput);
        assert_eq!(error.row(), Some(1));
        assert_eq!(error.output(), Some("foo"));

        rows.swap(0, 1);
        let error = refused(&Tree::Array(rows));
        assert_eq!(error.row(), Some(0));
    }

    #[test]
    fn it_refuses_a_field_the_plan_does_not_have_for_one_fields_node() {
        let bytes = frame_of(&obj(vec![]));
        let frame = Frame::parse(bytes.risky_ref()).expect("a frame");
        let error = read_stored_field(frame, &every_output(), "zzz").expect_err("refused");
        assert!(matches!(error, Error::Plan { .. }));
        assert_refused(&error, Some("zzz"), Reason::NoSuchField);
    }
}

mod writing_a_frame {
    use super::*;

    async fn sealed_fields() -> Vec<(String, StackCipherText)> {
        let cipher = cipher().await;
        entries(
            seal(
                &cipher.default_keyset(),
                &every_output_row(),
                &every_output(),
            )
            .await,
        )
    }

    fn refused(record: &StackCipherText) -> Error {
        stored_frame(record, &every_output()).expect_err("refused")
    }

    /// The record with `age`'s outputs changed by `change`.
    async fn with_age(change: impl FnOnce(&mut Vec<(String, StackCipherText)>)) -> StackCipherText {
        let mut fields = sealed_fields().await;
        let mut outputs = entries(take(&mut fields, "age"));
        change(&mut outputs);
        fields.push(("age".to_owned(), CipherText::Map(outputs)));
        CipherText::Map(fields)
    }

    #[tokio::test]
    async fn it_refuses_a_record_that_is_not_a_map_or_a_sequence_of_maps() {
        let mut fields = sealed_fields().await;
        let mut age = entries(take(&mut fields, "age"));
        let c = take(&mut age, "c");
        let error = refused(&c);
        assert_refused(&error, None, Reason::NotAnObject);
        assert_eq!(error.found(), Some(Found::Sealed));

        let error = refused(&CipherText::Sequence(vec![CipherText::Map(fields), c]));
        assert_refused(&error, None, Reason::NotAnObject);
        assert_eq!(error.row(), Some(1));
        assert_eq!(error.found(), Some(Found::Sealed));
    }

    #[tokio::test]
    async fn it_refuses_a_field_the_plan_does_not_name_or_a_field_twice() {
        let mut fields = sealed_fields().await;
        fields.push(("zzz".to_owned(), CipherText::Map(vec![])));
        assert_refused(
            &refused(&CipherText::Map(fields)),
            Some("zzz"),
            Reason::UnknownField,
        );

        let mut fields = sealed_fields().await;
        let mut again = sealed_fields().await;
        fields.push(("age".to_owned(), take(&mut again, "age")));
        assert_refused(
            &refused(&CipherText::Map(fields)),
            Some("age"),
            Reason::FieldRepeated,
        );
    }

    #[tokio::test]
    async fn it_refuses_a_field_that_is_not_a_map_of_outputs() {
        let mut fields = sealed_fields().await;
        let mut age = entries(take(&mut fields, "age"));
        fields.push(("age".to_owned(), take(&mut age, "c")));
        let error = refused(&CipherText::Map(fields));
        assert_refused(&error, Some("age"), Reason::OutputsNotMap);
    }

    #[tokio::test]
    async fn it_refuses_an_output_undeclared_or_given_twice() {
        let record =
            with_age(|age| age.push(("foo".to_owned(), clear(&Tree::Bytes(vec![1]))))).await;
        let error = refused(&record);
        assert_refused(&error, Some("age"), Reason::UndeclaredOutput);
        assert_eq!(error.output(), Some("foo"));

        let mut again = entries(take(&mut sealed_fields().await, "age"));
        let older = take(&mut again, "c");
        let record = with_age(|age| age.push(("c".to_owned(), older))).await;
        let error = refused(&record);
        assert_refused(&error, Some("age"), Reason::RepeatedKey);
        assert_eq!(error.output(), Some("c"));
    }

    #[tokio::test]
    async fn it_refuses_a_passthrough_anywhere_under_c() {
        for nested in [false, true] {
            let record = with_age(|age| {
                let _ = take(age, "c");
                let forged = clear(&s(SECRET));
                let c = if nested {
                    CipherText::Sequence(vec![forged])
                } else {
                    forged
                };
                age.push(("c".to_owned(), c));
            })
            .await;
            let error = refused(&record);
            assert_refused(&error, Some("age"), Reason::Passthrough);
            assert_eq!(error.output(), Some("c"));
        }
    }

    #[tokio::test]
    async fn it_refuses_a_map_under_c_that_repeats_a_key() {
        let mut again = entries(take(&mut sealed_fields().await, "age"));
        let older = take(&mut again, "c");
        let record = with_age(|age| {
            let current = take(age, "c");
            age.push((
                "c".to_owned(),
                CipherText::Map(vec![
                    (SECRET.to_owned(), current),
                    (SECRET.to_owned(), older),
                ]),
            ));
        })
        .await;
        assert_refused(&refused(&record), Some("age"), Reason::RepeatedKey);
    }

    #[tokio::test]
    async fn it_refuses_an_output_in_the_clear_that_is_not_one_frame() {
        let mut again = entries(take(&mut sealed_fields().await, "age"));
        let sealed = take(&mut again, "c");
        let record = with_age(|age| {
            let _ = take(age, "eq");
            age.push(("eq".to_owned(), sealed));
        })
        .await;
        assert_refused(&refused(&record), Some("age"), Reason::NotPassthrough);

        let record = with_age(|age| {
            let _ = take(age, "eq");
            age.push((
                "eq".to_owned(),
                CipherText::Passthrough(PassthroughFrame(SECRET.as_bytes().to_vec())),
            ));
        })
        .await;
        assert_refused(&refused(&record), Some("age"), Reason::NotPassthrough);

        // A term is bytes: a passthrough of another kind under `eq` is not
        // one.
        let record = with_age(|age| {
            let _ = take(age, "eq");
            age.push(("eq".to_owned(), clear(&s(SECRET))));
        })
        .await;
        let error = refused(&record);
        assert_refused(&error, Some("age"), Reason::NotPassthrough);
        assert_eq!(error.output(), Some("eq"));
    }

    /// In a batch, every refusal names the row.
    #[tokio::test]
    async fn it_names_the_row_of_a_refusal_in_a_batch() {
        let good = CipherText::Map(sealed_fields().await);
        let mut fields = sealed_fields().await;
        fields.push(("zzz".to_owned(), CipherText::Map(vec![])));
        let error = refused(&CipherText::Sequence(vec![good, CipherText::Map(fields)]));
        assert_refused(&error, Some("zzz"), Reason::UnknownField);
        assert_eq!(error.row(), Some(1));
    }

    #[tokio::test]
    async fn it_refuses_a_record_deeper_than_a_frame_carries() {
        let mut again = entries(take(&mut sealed_fields().await, "age"));
        let CipherText::Single(sealed) = take(&mut again, "c") else {
            panic!("a scalar seals as one leaf")
        };
        let deep = (0..vitaminc_aead::frame::MAX_DEPTH)
            .fold(CipherText::Single(sealed), |inner, _| {
                CipherText::Sequence(vec![inner])
            });
        let record = with_age(|age| {
            let _ = take(age, "c");
            age.push(("c".to_owned(), deep));
        })
        .await;
        let error = refused(&record);
        assert_refused(&error, Some("age"), Reason::Unframeable);
        assert_eq!(error.output(), Some("c"));
    }

    #[tokio::test]
    async fn it_refuses_a_field_the_plan_does_not_have_for_one_fields_node() {
        let mut fields = sealed_fields().await;
        let age = take(&mut fields, "age");
        let error = stored_field_frame(&age, &every_output(), "zzz").expect_err("refused");
        assert!(matches!(error, Error::Plan { .. }));
        assert_refused(&error, Some("zzz"), Reason::NoSuchField);
    }
}
