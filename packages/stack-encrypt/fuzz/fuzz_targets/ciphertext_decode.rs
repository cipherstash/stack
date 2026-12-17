#![no_main]

use libfuzzer_sys::fuzz_target;
use recipher_aead::{CipherText, Node};
use recipher_frame::{decode_ciphertext, decode_ciphertext_with, encode_ciphertext};
use stack_encrypt::context::fuzz_value_in;
use stack_encrypt::SealedValue;

// Fuzz the transport decoder of a ciphertext tree. A binding hands a stored
// tree to Stack Encrypt in these bytes, so they are attacker-controlled, and
// a label node is not authenticated. Decoding must never panic.
//
// The codec is canonical. So a tree that it accepts must be written back as
// the same bytes. The value of each label in an accepted tree is then read
// as decryption reads it, which must not panic either.
fuzz_target!(|bytes: &[u8]| {
    if let Ok(tree) = decode_ciphertext::<Vec<u8>>(bytes) {
        let mut written = Vec::new();
        encode_ciphertext(&tree, &mut written).expect("a tree the codec read is written again");
        assert_eq!(written, bytes, "the ciphertext codec is not canonical");
        read_each_label(tree);
    }
    // The leaves as sealed values, as a stored tree is read.
    let _ = decode_ciphertext_with(bytes, SealedValue::from_bytes);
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
