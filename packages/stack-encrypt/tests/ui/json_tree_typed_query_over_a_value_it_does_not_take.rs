//! The typed route of a query of a JSON tree takes the value that the
//! operator takes, as the tree route does. An ordering takes a number or
//! text, and a range takes two bounds of one type.
use stack_encrypt::encrypt::{json_tree, Declaration as _, EncryptionDeclaration as _};
use stack_encrypt::{op, segment, KeysetCipher};

async fn query<K: 'static>(keyset: &KeysetCipher<'_, K>) {
    // A boolean has no order.
    let _ = json_tree()
        .of::<serde_json::Value>()
        .path(segment!("profile"))
        .query::<op::AtPath<op::Gt>>()
        .encrypt(("$.active", true), keyset)
        .typed()
        .await;

    // A range takes two bounds, not one.
    let _ = json_tree()
        .of::<serde_json::Value>()
        .path(segment!("profile"))
        .query::<op::AtPath<op::Between>>()
        .encrypt(("$.age", 30), keyset)
        .typed()
        .await;
}

fn main() {}
