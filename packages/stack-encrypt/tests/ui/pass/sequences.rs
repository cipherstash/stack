//! The sequences that compile: what a sequence goes over, where it goes,
//! what it encrypts, and what it decrypts into.
//!
//! `tests/ui/sequence_misuse.rs` has the calls that the compiler refuses.
use stack_encrypt::context::{given, label, TenantId, UniqueId};
use stack_encrypt::decrypt::DecryptionDeclaration as _;
use stack_encrypt::encrypt::{
    ciphertext, equality, passthrough, record, sequence, Declaration as _, ElementDeclaration,
    EncryptionDeclaration, Encrypts, RecordDeclaration as _,
};
use stack_encrypt::{
    segment, Decrypt, Encrypt, KeysetCipher, Protected, Seq, StackCipher, StackCipherText,
};
use vitaminc_protected::AsProtectedRef;
use zeroize::Zeroize;

#[derive(Encrypt, Decrypt, Zeroize)]
struct User {
    email: String,
    tags: Vec<String>,
}

/// A tag, from a function that names the traits of the declaration.
fn element() -> impl EncryptionDeclaration<GivenPartitions = (), GivenBinds = (), GivenPaths = ()>
       + Encrypts<&'static str>
       + ElementDeclaration
       + Clone {
    ciphertext().path(segment!("users")).path(segment!("tags"))
}

fn user() -> User {
    User {
        email: String::from("ada@example.com"),
        tags: vec![String::from("admin")],
    }
}

/// What a sequence encrypts.
fn encrypts<K>(keyset: &KeysetCipher<'_, K>)
where
    K: 'static,
{
    let tag = || ciphertext().path(segment!("users")).path(segment!("tags"));
    let users = || {
        record()
            .path(segment!("users"))
            .field("email", ciphertext().path(segment!("email")))
            .field("tags", sequence().each(ciphertext().path(segment!("tags"))))
    };

    // A sequence, by value or by reference, and a slice.
    let tags = vec!["admin", "staff"];
    let _ = sequence().each(tag()).encrypt(&tags, keyset);
    let _ = sequence().each(tag()).encrypt(&tags[..], keyset);
    let _ = sequence().each(tag()).encrypt(tags, keyset);

    // An iterator in a `Seq`: each item is one element.
    let _ = sequence()
        .each(tag())
        .encrypt(Seq(["admin", "staff"].into_iter()), keyset);
    let _ = sequence()
        .each(tag())
        .encrypt(Seq(["Admin"].iter().map(|tag| tag.to_lowercase())), keyset);

    // A protected sequence: by value, by reference, and as a
    // `ProtectedRef`.
    let _ = sequence()
        .each(tag())
        .encrypt(Protected::new(vec![String::from("admin")]), keyset);
    let protected = Protected::new(vec![String::from("admin")]);
    let _ = sequence().each(tag()).encrypt(&protected, keyset);
    let _ = sequence().each(tag()).encrypt(protected.as_protected_ref(), keyset);
    let _ = sequence()
        .each(tag())
        .encrypt(&protected.as_protected_ref(), keyset);

    // A sequence of sequences.
    let _ = sequence()
        .each(sequence().each(tag()))
        .encrypt(vec![vec![1u64], vec![2, 3]], keyset);

    // A record with a sequence as a field.
    let _ = users().encrypt(user(), keyset);

    // A batch of records.
    let _ = sequence().each(users()).encrypt(vec![user()], keyset);

    // A sequence of values in the clear.
    let _ = sequence().each(passthrough()).encrypt(vec![1u64, 2], keyset);

    // A sequence of ciphertexts with an index, and a sequence of terms
    // alone.
    let _ = sequence()
        .each(ciphertext().index(equality()).path(segment!("tags")))
        .encrypt(vec!["admin"], keyset);
    let _ = sequence()
        .each(equality().path(segment!("tags")))
        .encrypt(vec!["admin"], keyset);

    // A declaration that a function returns, with `ElementDeclaration` in
    // its type.
    let _ = sequence().each(element()).encrypt(vec!["admin"], keyset);

    // The declaration inside has a partition and a bind in it.
    let _ = sequence()
        .each(tag().partition(TenantId(42u64)).bind(UniqueId(9u64)))
        .encrypt(vec!["admin"], keyset);

    // The caller gives the partition and the bind once, for every element.
    let _ = sequence()
        .each(
            tag()
                .partition(given::<TenantId<u64>>())
                .bind(given::<UniqueId<u64>>()),
        )
        .encrypt(vec!["admin"], keyset)
        .with_partition(TenantId(42))
        .with_bind(UniqueId(9))
        .pending();

    // A sequence as a field of a record with a partition and a bind.
    let _ = record()
        .path(segment!("users"))
        .partition(given::<TenantId<u64>>())
        .bind(UniqueId(9u64))
        .field("email", ciphertext().path(segment!("email")))
        .field("tags", sequence().each(ciphertext().path(segment!("tags"))))
        .encrypt(user(), keyset)
        .with_partition(TenantId(42))
        .pending();
}

/// What a sequence decrypts into.
fn decrypts<K>(encrypted: impl Fn() -> StackCipherText, cipher: &StackCipher<K>) {
    let tag = || ciphertext().path(segment!("users")).path(segment!("tags"));
    let users = || {
        record()
            .path(segment!("users"))
            .field("email", ciphertext().path(segment!("email")))
            .field("tags", sequence().each(ciphertext().path(segment!("tags"))))
    };

    // A type that is built from a sequence.
    let _ = sequence().each(tag()).decrypt::<Vec<String>, _>(encrypted(), cipher);
    let _ = sequence()
        .each(sequence().each(tag()))
        .decrypt::<Vec<Vec<u64>>, _>(encrypted(), cipher);

    // A record with a sequence as a field, and a batch of records.
    let _ = users().decrypt::<User, _>(encrypted(), cipher);
    let _ = sequence().each(users()).decrypt::<Vec<User>, _>(encrypted(), cipher);

    // The caller says the tenant that it expects of every element.
    let _ = sequence()
        .each(tag().partition(label(given::<TenantId<u64>>())))
        .decrypt::<Vec<String>, _>(encrypted(), cipher)
        .expect(TenantId(42u64))
        .pending();
}

fn main() {}
