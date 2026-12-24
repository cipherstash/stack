//! A query of a JSON tree takes the value that its operator takes.
//! Containment takes a document. A query at a path takes a path and a
//! value. An ordering takes a number or text. A path is text.
use stack_encrypt::encrypt::{json_tree, Declaration as _, EncryptionDeclaration as _};
use stack_encrypt::{op, segment, KeysetCipher};

fn query<K: 'static>(keyset: &KeysetCipher<'_, K>) {
    // A number is not a document.
    let _ = json_tree()
        .path(segment!("profile"))
        .query::<op::Contains>()
        .encrypt(34u32, keyset);

    // A boolean has no order.
    let _ = json_tree()
        .path(segment!("profile"))
        .query::<op::AtPath<op::Gt>>()
        .encrypt(("$.active", true), keyset);

    // A path is text.
    let _ = json_tree()
        .path(segment!("profile"))
        .query::<op::AtPath<op::Eq>>()
        .encrypt((7u32, "Ada"), keyset);

    // A query at a path takes the path and the value, not the value alone.
    let _ = json_tree()
        .path(segment!("profile"))
        .query::<op::AtPath<op::Eq>>()
        .encrypt("Ada", keyset);
}

fn main() {}
