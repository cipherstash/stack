//! The declarations and the calls that take a path from the caller.
//!
//! `tests/ui/given_path_misuse.rs` and `tests/ui/given_path_call_misuse.rs`
//! have the ones that the compiler refuses.
use stack_encrypt::context::{given, label, PathSegment, TenantId, UniqueId};
use stack_encrypt::decrypt::DecryptionDeclaration as _;
use stack_encrypt::encrypt::{
    ciphertext, equality, json_tree, matching, ore, sequence, Declaration as _,
    EncryptionDeclaration as _,
};
use stack_encrypt::index::json::JsonPlaintext;
use stack_encrypt::kms::FakeDataKeySource;
use stack_encrypt::{op, Error, StackCipher, StackCipherText};

async fn calls(cipher: &StackCipher<FakeDataKeySource>, table: String) -> Result<(), Error> {
    let keyset = &cipher.default_keyset();
    let column = ciphertext()
        .index(equality())
        .index(ore::<String>())
        .index(matching())
        .path(label(given::<PathSegment>()))
        .path(label(given::<PathSegment>()));

    // The text of each segment: a `&str`, a `String`, or a `&String`.
    let stored: StackCipherText = column
        .clone()
        .encrypt("ada@example.com", keyset)
        .with_path((&table, "email"))
        .await?;
    let _: StackCipherText = column
        .clone()
        .encrypt("ada@example.com", keyset)
        .with_path((table.clone(), String::from("email")))
        .await?;

    // A query takes the path, as an encrypt call does.
    let _: StackCipherText = column
        .clone()
        .query::<op::Eq>()
        .encrypt("ada@example.com", keyset)
        .with_path(("users", "email"))
        .await?;

    // Decryption takes no path. It can expect one.
    let _: String = column
        .decrypt(stored, cipher)
        .expect_path(("users", "email"))
        .await?;

    // One segment, as the text alone.
    let _: StackCipherText = ciphertext()
        .path(label(given::<PathSegment>()))
        .encrypt("ada@example.com", keyset)
        .with_path("users")
        .await?;

    // Four segments.
    let _: StackCipherText = ciphertext()
        .path(label(given::<PathSegment>()))
        .path(label(given::<PathSegment>()))
        .path(label(given::<PathSegment>()))
        .path(label(given::<PathSegment>()))
        .encrypt("ada@example.com", keyset)
        .with_path(("a", "b", "c", "d"))
        .await?;

    // With a partition and a bind from the caller, in any order.
    let _: StackCipherText = ciphertext()
        .path(label(given::<PathSegment>()))
        .partition(given::<TenantId<u64>>())
        .bind(given::<UniqueId<u128>>())
        .encrypt("ada@example.com", keyset)
        .with_bind(UniqueId(7))
        .with_path("users")
        .with_partition(TenantId(42))
        .await?;

    // Each element of a sequence.
    let _: StackCipherText = sequence()
        .each(ciphertext().path(label(given::<PathSegment>())))
        .encrypt(vec!["admin", "staff"], keyset)
        .with_path("tags")
        .await?;

    // A JSON tree, and its query.
    let profile = || {
        json_tree()
            .path(label(given::<PathSegment>()))
            .path(label(given::<PathSegment>()))
    };
    let _: StackCipherText = profile()
        .encrypt(JsonPlaintext::from(serde_json::json!({"name": "Ada"})), keyset)
        .with_path(("customers", "profile"))
        .await?;
    let _: StackCipherText = profile()
        .query::<op::Contains>()
        .encrypt(serde_json::json!({"name": "Ada"}), keyset)
        .with_path(("customers", "profile"))
        .await?;
    Ok(())
}

fn main() {
    let _ = calls;
}
