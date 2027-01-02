use recipher_frame::{write_nodes, CodecError, NodeWriter, WrittenNode};
use serde_json::json;
use vitaminc_protected::Controlled as _;

use super::*;
use crate::dynamic::write_transport;
use crate::encrypt::EncryptionDeclaration as _;
use crate::output::PathSegment;
use crate::tests::cipher;

fn data(data: serde_json::Value) -> DynamicDeclaration {
    serde_json::from_value(data).expect("the data is a declaration")
}

/// A ciphertext of text at `path`.
fn text_at(path: serde_json::Value) -> serde_json::Value {
    json!({ "ciphertext": { "path": path, "plaintext": { "kind": "string" } } })
}

/// The bytes of a sealed value with a plaintext of `len` bytes.
async fn sealed(len: usize) -> Vec<u8> {
    let cipher = cipher().await;
    let output = data(text_at(json!(["email"])))
        .encrypt("a".repeat(len), &cipher.default_keyset())
        .typed()
        .await
        .expect("text should encrypt");
    let Tree::Value(value) = output else {
        panic!("one value should be a value")
    };
    recipher_aead::output::IntoLeaf::into_leaf(value.into_parts().0).to_bytes()
}

/// Writes one node, as a closure that a list can have.
type Write<'w> = Box<dyn for<'n> Fn(NodeWriter<'n>) -> Result<WrittenNode<'n>, CodecError> + 'w>;

fn leaf(bytes: &[u8]) -> Write<'_> {
    Box::new(move |node| node.leaf(bytes))
}

fn term<'w>() -> Write<'w> {
    Box::new(|node| node.term(&[7; 32]))
}

/// The frame of `value` as JSON reads it.
fn frame_of(value: serde_json::Value) -> Vec<u8> {
    recipher_frame::serde::to_vec(&value)
        .expect("the value has a frame")
        .risky_unwrap()
}

fn label<'w>(value: serde_json::Value) -> Write<'w> {
    let value = frame_of(value);
    Box::new(move |node| node.label(Frame::parse(&value).expect("the bytes are a frame")))
}

fn clear<'w>(value: serde_json::Value) -> Write<'w> {
    let value = frame_of(value);
    Box::new(move |node| node.passthrough(Frame::parse(&value).expect("the bytes are a frame")))
}

fn map<'w>(entries: Vec<(&'w str, Write<'w>)>) -> Write<'w> {
    Box::new(move |node| {
        let mut map = node.map()?;
        for (key, write) in &entries {
            map.entry(key, write)?;
        }
        map.end()
    })
}

fn sequence<'w>(elements: Vec<Write<'w>>) -> Write<'w> {
    Box::new(move |node| {
        let mut sequence = node.sequence()?;
        for write in &elements {
            sequence.element(write)?;
        }
        sequence.end()
    })
}

fn bytes(write: Write<'_>) -> Vec<u8> {
    write_nodes(write)
        .expect("the nodes are written")
        .risky_unwrap()
}

/// What `read_transport` gives for the nodes of `write`.
fn read(declaration: &DynamicDeclaration, write: Write<'_>) -> Result<DynamicOutput, Error> {
    declaration.read_transport(&bytes(write))
}

/// The reason and the field of a refusal of the input.
fn reason<T>(result: Result<T, Error>) -> Option<(Option<Reason>, Option<String>)> {
    match result {
        Err(Error::Input(refusal)) => Some((refusal.reason(), refusal.field().map(str::to_owned))),
        _ => None,
    }
}

/// What the input was expected to be, for the error of another shape.
fn expected<T>(result: Result<T, Error>) -> Option<&'static str> {
    match result {
        Err(Error::OpenedType { expected }) => Some(expected),
        _ => None,
    }
}

const CIPHERTEXT: &str = "a ciphertext in transport bytes";
const PARTS: &str = "an encrypted value with its labels and terms";
const FIELDS: &str = "a record with one entry for each field of the declaration";

fn segments(path: &Path) -> Vec<&str> {
    path.segments().iter().map(PathSegment::as_str).collect()
}

/// The labels of `labels`, each as its key and its value in a context.
fn in_a_context(labels: Vec<DynamicLabel>) -> Vec<(&'static str, ContextPiece<'static>)> {
    labels.into_iter().map(DynamicLabel::into_context).collect()
}

mod given_one_encrypted_value {
    use super::*;

    #[tokio::test]
    async fn reads_its_leaf_path_and_labels_and_drops_each_term() {
        let sealed = sealed(3).await;

        let output = read(
            &data(text_at(json!({ "label": ["users", "email"] }))),
            map(vec![
                ("c", leaf(&sealed)),
                ("path", label(json!(["users", "email"]))),
                ("tenant_id", label(json!(42))),
                ("unique_id", label(json!("row"))),
                ("eq", term()),
                ("another", term()),
            ]),
        );

        let Ok(Tree::Value(value)) = output else {
            panic!("the nodes are one value, got: {output:?}")
        };
        let (ciphertext, path, terms, labels) = value.into_parts();
        assert_eq!(
            recipher_aead::output::IntoLeaf::into_leaf(ciphertext).to_bytes(),
            sealed,
            "the leaf should be the one in the bytes"
        );
        assert_eq!(segments(&path), ["users", "email"], "the whole path");
        assert!(terms.is_empty(), "decryption reads no term, got: {terms:?}");
        assert_eq!(
            in_a_context(labels),
            [
                ("tenant_id", ContextPiece::U64(42)),
                ("unique_id", ContextPiece::Text("row".into()))
            ],
            "each label should have its value"
        );
    }

    #[tokio::test]
    async fn refuses_a_part_that_it_does_not_have() {
        let sealed = sealed(3).await;
        let email = data(text_at(json!(["email"])));
        let with = |key, write| map(vec![("c", leaf(&sealed)), (key, write)]);

        for (name, part) in [
            ("a leaf", leaf(&sealed)),
            ("a value in the clear", clear(json!(7))),
            ("a map", map(Vec::new())),
            ("a sequence of terms", sequence(vec![term(), term()])),
        ] {
            assert_eq!(
                expected(read(&email, with("eq", part))),
                Some(PARTS),
                "{name} should be refused"
            );
        }
        assert_eq!(
            expected(read(&email, map(vec![("c", clear(json!(7)))]))),
            Some(PARTS),
            "a ciphertext should be a leaf"
        );
    }

    #[tokio::test]
    async fn refuses_a_label_with_a_value_that_no_label_has() {
        let sealed = sealed(3).await;
        let email = data(text_at(json!(["email"])));

        for (key, value) in [
            ("tenant_id", json!(true)),
            ("tenant_id", json!("")),
            ("region", json!("eu")),
            ("path", json!("email")),
            ("path", json!([7])),
            ("path", json!(["email "])),
        ] {
            let refused = read(
                &email,
                map(vec![("c", leaf(&sealed)), (key, label(value.clone()))]),
            );

            assert_eq!(
                reason(refused),
                Some((Some(Reason::NotLabel), None)),
                "{key} = {value} should be refused"
            );
        }
    }

    #[test]
    fn refuses_a_value_with_no_ciphertext() {
        let email = data(text_at(json!(["email"])));

        for parts in [Vec::new(), vec![("eq", term())], vec![("c", term())]] {
            assert_eq!(
                reason(read(&email, map(parts))),
                Some((Some(Reason::NoCiphertextNode), None)),
                "there should be a sealed leaf under `c`"
            );
        }
    }

    #[tokio::test]
    async fn refuses_a_leaf_that_is_not_a_sealed_value_of_the_plaintext() {
        let (text, mut newer) = (sealed(8).await, sealed(3).await);
        newer[0] = 0xff;
        let age = data(json!({ "ciphertext": {
            "path": ["age"], "plaintext": { "kind": "uint32" },
        } }));

        assert_eq!(
            reason(read(&age, map(vec![("c", leaf(&text))]))),
            Some((Some(Reason::FieldType), None)),
            "eight letters are not as long as a `u32`"
        );
        for bytes in [&newer[..], &text[..10], &[]] {
            assert_eq!(
                expected(read(&age, map(vec![("c", leaf(bytes))]))),
                Some("a sealed value that this build can read"),
                "{} bytes should be refused",
                bytes.len()
            );
        }
    }

    #[test]
    fn needs_a_stated_plaintext() {
        let unstated = data(json!({ "ciphertext": { "path": ["email"] } }));

        assert_eq!(
            reason(read(&unstated, map(Vec::new()))),
            Some((Some(Reason::NoPlaintext), None)),
            "the bytes do not say the kind of the plaintext"
        );
    }
}

mod given_a_value_in_the_clear {
    use super::*;

    fn id() -> DynamicDeclaration {
        data(json!({ "passthrough": { "plaintext": { "kind": "uint64" } } }))
    }

    #[test]
    fn reads_its_frame() {
        let output = read(&id(), map(vec![("passthrough", clear(json!(7)))]));

        let Ok(Tree::Passthrough(frame)) = output else {
            panic!("the node is a value in the clear, got: {output:?}")
        };
        assert_eq!(frame.0, frame_of(json!(7)), "the frame is the value");
    }

    #[test]
    fn refuses_another_node() {
        let clear = || ("passthrough", clear(json!(7)));

        assert_eq!(
            [map(Vec::new()), map(vec![("passthrough", term())]), term(),]
                .map(|node| reason(read(&id(), node)).and_then(|(reason, _)| reason)),
            [
                Some(Reason::NoPassthroughNode),
                Some(Reason::NotPassthrough),
                Some(Reason::OutputsNotMap),
            ],
            "the value should be under `passthrough`"
        );
        for more in [
            map(vec![clear(), ("eq", term())]),
            map(vec![("eq", term())]),
        ] {
            assert_eq!(
                expected(read(&id(), more)),
                Some("a value in the clear, with no other part"),
                "the value should be the only part"
            );
        }
    }
}

mod given_another_shape {
    use super::*;

    #[test]
    fn refuses_it_with_the_shape_of_the_declaration() {
        let tags = || data(json!({ "sequence": { "each": text_at(json!(["tags"])) } }));
        let users = || {
            data(json!({ "record": { "path": ["users"], "fields": [
                { "name": "email", "declaration": text_at(json!(["email"])) },
            ] } }))
        };
        let email = || data(text_at(json!(["email"])));

        for (declaration, node, why) in [
            (tags(), map(Vec::new()), Reason::NotAnArray),
            (users(), sequence(Vec::new()), Reason::NotAnObject),
            (email(), sequence(Vec::new()), Reason::OutputsNotMap),
            (email(), leaf(&[]), Reason::OutputsNotMap),
        ] {
            assert_eq!(
                reason(read(&declaration, node)),
                Some((Some(why), None)),
                "{declaration:?} should refuse the node"
            );
        }
    }
}

mod given_bytes_that_are_not_one_ciphertext {
    use super::*;

    #[test]
    fn refuses_them() {
        let email = data(text_at(json!(["email"])));
        let whole = bytes(map(vec![("eq", term())]));
        let mut longer = whole.clone();
        longer.push(0);
        // A map with the entry `a` twice.
        let twice: Vec<u8> = [
            &[4, 2, 0, 0, 0][..],
            &[1, 0, 0, 0, b'a', 8, 0, 0, 0, 0].repeat(2),
        ]
        .concat();
        let deep: Vec<u8> = [&[3, 1, 0, 0, 0].repeat(200)[..], &[8, 0, 0, 0, 0]].concat();

        for (name, bytes) in [
            ("no byte", &[][..]),
            ("a part of the bytes", &whole[..whole.len() - 1]),
            ("a byte left over", &longer),
            ("an unknown kind", &[2, 0, 0, 0, 0]),
            ("a key twice", &twice),
            ("a node that is too deep", &deep),
        ] {
            assert_eq!(
                expected(email.read_transport(bytes)),
                Some(CIPHERTEXT),
                "{name} should be refused"
            );
        }
    }
}

mod given_a_record {
    use super::*;

    /// A record with a labelled path and the two labels `partition` and
    /// `bind`. Its list of tags is before its email.
    fn users(partition: serde_json::Value, bind: serde_json::Value) -> DynamicDeclaration {
        data(json!({ "record": {
            "path": { "label": ["app", "users"] },
            "partition": { "label": partition },
            "bind": { "label": bind },
            "fields": [
                { "name": "tags", "declaration": { "sequence": {
                    "each": text_at(json!({ "label": ["tags"] })),
                } } },
                { "name": "email", "declaration": text_at(json!({ "label": ["email"] })) },
            ],
        } }))
    }

    fn of_a_call() -> DynamicDeclaration {
        users(
            json!({ "given": "tenant_id" }),
            json!({ "given": "unique_id" }),
        )
    }

    /// One encrypted value of the record, for the tenant `tenant`.
    fn value<'w>(sealed: &'w [u8], path: serde_json::Value, tenant: u64) -> Write<'w> {
        map(vec![
            ("c", leaf(sealed)),
            ("path", label(path)),
            ("tenant_id", label(json!(tenant))),
            ("unique_id", label(json!(9))),
        ])
    }

    /// The record in `output`: its path, its labels, and its fields.
    fn parts(
        output: Result<DynamicOutput, Error>,
    ) -> (Path, Vec<DynamicLabel>, Vec<(String, DynamicOutput)>) {
        let Ok(Tree::UnderContext(under)) = output else {
            panic!("a record has its context around it, got: {output:?}")
        };
        let (path, labels, inside) = under.into_parts();
        let Tree::Map(fields) = *inside else {
            panic!("a record is a map, got: {inside:?}")
        };
        (path, labels, fields)
    }

    /// The fields are in another order in the bytes. So the first value of
    /// the record is the first tag, and not the email.
    #[tokio::test]
    async fn has_the_labels_of_its_first_value_once() {
        let sealed = sealed(3).await;
        let nodes = map(vec![
            ("email", value(&sealed, json!(["app", "users", "email"]), 7)),
            (
                "tags",
                sequence(vec![
                    value(&sealed, json!(["app", "users", "tags"]), 42),
                    value(&sealed, json!(["app", "users", "tags"]), 43),
                ]),
            ),
        ]);

        let (path, labels, fields) = parts(read(&of_a_call(), nodes));

        assert_eq!(segments(&path), ["app", "users"], "the path of the record");
        assert_eq!(
            in_a_context(labels),
            [
                ("tenant_id", ContextPiece::U64(42)),
                ("unique_id", ContextPiece::U64(9))
            ],
            "the record should have the labels of the first tag"
        );
        let names: Vec<_> = fields.iter().map(|(name, _)| name.as_str()).collect();
        assert_eq!(names, ["tags", "email"], "the order of the declaration");
        let values = fields.into_iter().flat_map(|(_, field)| match field {
            Tree::Sequence(elements) => elements,
            other => vec![other],
        });
        for (value, own) in values.zip(["tags", "tags", "email"]) {
            let Tree::Value(value) = value else {
                panic!("each field is encrypted, got: {value:?}")
            };
            let (_, path, _, labels) = value.into_parts();
            assert_eq!(segments(&path), [own], "a value has its own segment only");
            assert!(labels.is_empty(), "the record has each label: {labels:?}");
        }
    }

    #[tokio::test]
    async fn leaves_a_field_the_labels_that_the_field_states() {
        let sealed = sealed(3).await;
        let notes = data(json!({ "record": { "path": ["notes"], "fields": [
            { "name": "note", "declaration": { "ciphertext": {
                "path": ["note"],
                "partition": { "label": { "tenant_id": 42 } },
                "plaintext": { "kind": "string" },
            } } },
        ] } }));

        let (path, labels, fields) = parts(read(
            &notes,
            map(vec![(
                "note",
                map(vec![("c", leaf(&sealed)), ("tenant_id", label(json!(42)))]),
            )]),
        ));

        assert!(path.is_empty() && labels.is_empty(), "the record has none");
        let Some((_, Tree::Value(note))) = fields.into_iter().next() else {
            panic!("the record has one encrypted field")
        };
        assert_eq!(
            in_a_context(note.into_parts().3),
            [("tenant_id", ContextPiece::U64(42))],
            "the tenant should be on the field"
        );
    }

    #[test]
    fn with_no_value_has_the_labels_of_the_declaration() {
        let empty = || {
            data(json!({ "record": {
                "path": { "label": ["users"] },
                "partition": { "label": { "tenant_id": 42 } },
                "bind": { "label": { "given": "unique_id" } },
                "fields": [{ "name": "tags", "declaration": { "sequence": {
                    "each": text_at(json!({ "label": ["tags"] })),
                } } }],
            } }))
        };

        let (path, labels, _) = parts(read(&empty(), map(vec![("tags", sequence(Vec::new()))])));

        assert_eq!(segments(&path), ["users"], "the path is in the declaration");
        assert_eq!(
            in_a_context(labels),
            [("tenant_id", ContextPiece::U64(42))],
            "the value of a given label is not in the declaration"
        );
    }

    #[tokio::test]
    async fn refuses_another_list_of_fields() {
        let sealed = sealed(3).await;
        let tags = || ("tags", sequence(Vec::new()));
        let email = || {
            (
                "email",
                value(&sealed, json!(["app", "users", "email"]), 42),
            )
        };

        for fields in [
            Vec::new(),
            vec![tags()],
            vec![tags(), email(), ("name", term())],
            vec![tags(), ("name", term())],
        ] {
            assert_eq!(
                expected(read(&of_a_call(), map(fields))),
                Some(FIELDS),
                "a record has one entry for each field"
            );
        }
    }

    #[tokio::test]
    async fn refuses_a_value_with_another_path_or_none() {
        let sealed = sealed(3).await;
        let with = |email| map(vec![("tags", sequence(Vec::new())), ("email", email)]);

        for path in [json!(["app"]), json!(["app", "teams", "email"])] {
            let refused = read(&of_a_call(), with(value(&sealed, path.clone(), 42)));

            assert!(
                matches!(refused, Err(Error::ContextMismatch { .. })),
                "{path} is not in the record, got: {refused:?}"
            );
        }
        assert_eq!(
            reason(read(&of_a_call(), with(map(vec![("c", leaf(&sealed))])))),
            Some((Some(Reason::NoLabelNode), Some("email".to_owned()))),
            "a value should have the path of its record"
        );
    }

    #[test]
    fn names_the_field_that_it_refuses() {
        let refused = read(
            &of_a_call(),
            map(vec![
                ("tags", sequence(vec![map(Vec::new())])),
                ("email", term()),
            ]),
        );

        assert_eq!(
            reason(refused),
            Some((Some(Reason::NoCiphertextNode), Some("tags".to_owned()))),
            "the first field that is refused should be named"
        );
    }
}

mod given_an_output_that_this_crate_wrote {
    use super::*;

    #[tokio::test]
    async fn reads_it_back() {
        let cipher = cipher().await;
        let email = data(text_at(json!({ "label": ["users", "email"] })));
        let output = email
            .clone()
            .encrypt("ada@example.com", &cipher.default_keyset())
            .typed()
            .await
            .expect("text should encrypt");
        let shown = format!("{output:?}");
        let written = write_transport(output).expect("the output has transport bytes");

        let read = email
            .read_transport(written.risky_ref())
            .expect("the bytes are the output of the declaration");

        assert_eq!(format!("{read:?}"), shown, "each part should come back");
        let again = write_transport(read).expect("the output has transport bytes");
        assert_eq!(
            again.risky_ref(),
            written.risky_ref(),
            "with the same bytes"
        );
    }
}
