#![no_main]

use std::sync::LazyLock;

use libfuzzer_sys::fuzz_target;
use recipher_aead::{CipherText, Node};
use recipher_frame::{decode_ciphertext, decode_ciphertext_with, encode_ciphertext, TransportNode};
use stack_encrypt::context::fuzz_value_in;
use stack_encrypt::dynamic::{write_transport, DynamicDeclaration};
use stack_encrypt::SealedValue;
use vitaminc_protected::Controlled as _;

// A record with every part that the reader of an output looks for: a labelled
// path, a label, a value in the clear, a value, and a sequence.
static USERS: LazyLock<DynamicDeclaration> = LazyLock::new(|| {
    serde_json::from_str(
        r#"{ "record": {
            "path": { "label": ["users"] },
            "partition": { "label": { "given": "tenant_id" } },
            "fields": [
                { "name": "id", "declaration": { "passthrough": {
                    "plaintext": { "kind": "uint64" }
                } } },
                { "name": "email", "declaration": { "ciphertext": {
                    "path": { "label": ["email"] },
                    "plaintext": { "kind": "string" }
                } } },
                { "name": "tags", "declaration": { "sequence": { "each": { "ciphertext": {
                    "path": { "label": ["tags"] },
                    "plaintext": { "kind": "string" }
                } } } } }
            ]
        } }"#,
    )
    .expect("the data is a declaration")
});

// Fuzz the transport decoder of a ciphertext tree. A binding hands a stored
// tree to Stack Encrypt in these bytes, so they are attacker-controlled, and
// a label node is not authenticated. Decoding must never panic.
//
// The codec is canonical. So a tree that it accepts must be written back as
// the same bytes. The value of each label in an accepted tree is then read
// as decryption reads it, which must not panic either.
//
// The reader of one node at a time must take the same bytes as the codec. The
// reader of an output, `read_transport`, must not panic. An output that it
// reads must be written, and read back as the same bytes.
fuzz_target!(|bytes: &[u8]| {
    let whole = decode_ciphertext::<Vec<u8>>(bytes);
    assert_eq!(
        TransportNode::parse(bytes).is_ok(),
        whole.is_ok(),
        "the two readers of the bytes do not agree"
    );
    if let Ok(tree) = whole {
        let mut written = Vec::new();
        encode_ciphertext(&tree, &mut written).expect("a tree the codec read is written again");
        assert_eq!(written, bytes, "the ciphertext codec is not canonical");
        read_each_label(tree);
    }
    // The leaves as sealed values, as a stored tree is read.
    let _ = decode_ciphertext_with(bytes, SealedValue::from_bytes);
    if let Ok(output) = USERS.read_transport(bytes) {
        let written = write_transport(output).expect("an output that is read is written");
        let again = USERS
            .read_transport(written.risky_ref())
            .and_then(write_transport)
            .expect("an output that is written is read");
        assert_eq!(
            again.risky_ref(),
            written.risky_ref(),
            "an output is not read back as it was written"
        );
    }
});

/// Read the value of each label in `tree`. A stack, not recursion: the codec
/// bounds the depth of a tree, and this does not depend on it.
fn read_each_label(tree: Node<Vec<u8>>) {
    let mut nodes = vec![tree];
    while let Some(node) = nodes.pop() {
        match node {
            CipherText::Map(entries) => nodes.extend(entries.into_iter().map(|(_, node)| node)),
            CipherText::Sequence(items) => nodes.extend(items),
            CipherText::Label(frame) => {
                let _ = fuzz_value_in(&frame.0);
            }
            _ => {}
        }
    }
}
