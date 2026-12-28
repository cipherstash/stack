//! Every record that a declaration allows.
//!
//! The calls of a record go in one order: its paths, if it has any, then
//! its partition, then its bind, then its fields. `tests/ui/record_out_of_order.rs` and
//! `tests/ui/record_field_misuse.rs` have the records that the compiler
//! refuses.
use stack_encrypt::context::{given, label, TenantId, UniqueId};
use stack_encrypt::decrypt::DecryptionDeclaration;
use stack_encrypt::encrypt::{
    ciphertext, passthrough, record, Declaration as _, EncryptionDeclaration, RecordDeclaration as _,
};
use stack_encrypt::{segment, Decrypt, KeysetCipher, StackCipher, StackCipherText};
use zeroize::Zeroize;

/// What a record decrypts into: a type that is built from a map.
#[derive(Decrypt, Zeroize)]
struct User {
    email: String,
}

/// A declaration that can encrypt and decrypt, with no value from the
/// caller.
fn runs(
    _: impl EncryptionDeclaration<GivenPartitions = (), GivenBinds = ()>
        + DecryptionDeclaration<DecryptPartitions = (), DecryptBinds = ()>,
) {
}

/// An encrypted value, for a call that is only compiled.
fn encrypted_record() -> StackCipherText {
    stack_encrypt::CipherText::Map(Vec::new())
}

/// The calls of a record with components that the caller gives.
fn given_components<K>(keyset: &KeysetCipher<'_, K>, cipher: &StackCipher<K>)
where
    K: 'static,
{
    let user = record()
        .path(segment!("users"))
        .partition(given::<TenantId<u64>>())
        .bind(given::<UniqueId<u128>>())
        .field("email", ciphertext().path(segment!("email")))
        .passthrough("id");

    let _ = user
        .encrypt(std::collections::BTreeMap::<&str, &str>::new(), keyset)
        .with_partition(TenantId(42u64))
        .with_bind(UniqueId(9u128))
        .pending();
    let _ = user
        .decrypt::<User, _>(encrypted_record(), cipher)
        .with_partition(TenantId(42u64))
        .with_bind(UniqueId(9u128))
        .pending();

    // A bind that is a label: the caller gives it to encrypt. To decrypt,
    // the caller gives nothing, or says what it expects.
    let labelled = record()
        .path(segment!("users"))
        .bind(label(given::<UniqueId<u128>>()))
        .field("email", ciphertext().path(segment!("email")));
    let _ = labelled
        .encrypt(std::collections::BTreeMap::<&str, &str>::new(), keyset)
        .with_bind(UniqueId(9u128))
        .pending();
    let _ = labelled
        .decrypt::<User, _>(encrypted_record(), cipher)
        .pending();
    let _ = labelled
        .decrypt::<User, _>(encrypted_record(), cipher)
        .expect(UniqueId(9u128))
        .pending();
}

fn main() {
    let email = ciphertext().path(segment!("email"));

    // One field.
    runs(record().path(segment!("users")).field("email", email));

    // The same field in another record: a field does not name its record.
    runs(record().path(segment!("teams")).field("email", email));

    // Two paths, and a field in the clear.
    runs(
        record()
            .path(segment!("org"))
            .path(segment!("users"))
            .field("email", email)
            .passthrough("id"),
    );

    // `passthrough()` as the declaration of a field.
    runs(
        record()
            .path(segment!("users"))
            .field("id", passthrough()),
    );

    // A partition, a bind, and both, before the fields.
    runs(
        record()
            .path(segment!("users"))
            .partition(TenantId(42u64))
            .field("email", email),
    );
    runs(
        record()
            .path(segment!("users"))
            .bind(UniqueId(9u64))
            .field("email", email),
    );
    runs(
        record()
            .path(segment!("users"))
            .partition(TenantId(42u64))
            .bind(UniqueId(9u64))
            .field("email", email)
            .passthrough("id"),
    );

    // A field in the clear, in a record with a partition and a bind. It
    // has no context, so it takes neither.
    runs(
        record()
            .path(segment!("users"))
            .partition(TenantId(42u64))
            .bind(UniqueId(9u64))
            .field("id", passthrough()),
    );

    // A field with a partition of its own, in a record with a bind.
    runs(
        record()
            .path(segment!("users"))
            .bind(UniqueId(9u64))
            .field("email", email.partition(TenantId(42u64))),
    );

    // A field with a partition and a bind of its own, in a record with
    // neither.
    runs(
        record().path(segment!("users")).field(
            "email",
            email.partition(TenantId(42u64)).bind(UniqueId(9u64)),
        ),
    );

    // A partition and a bind that are labels.
    runs(
        record()
            .path(segment!("users"))
            .partition(label(TenantId(42u64)))
            .bind(label(UniqueId(9u64)))
            .field("email", email),
    );

    // A path that is a label, in the record and in the field.
    runs(
        record()
            .path(label(segment!("users")))
            .field("email", ciphertext().path(label(segment!("email")))),
    );

    // A record with no path. The field states the whole path.
    let users_email = ciphertext().path(segment!("users")).path(segment!("email"));
    runs(record().field("email", users_email));

    // A record with no path, and a field in the clear only.
    runs(record().passthrough("id"));

    // A record with no path, with a partition, a bind, and both.
    runs(record().partition(TenantId(42u64)).field("email", users_email));
    runs(record().bind(UniqueId(9u64)).field("email", users_email));
    runs(
        record()
            .partition(TenantId(42u64))
            .bind(UniqueId(9u64))
            .field("email", users_email)
            .passthrough("id"),
    );

    // A record with no path, and a field with a path that is a label.
    runs(
        record().field(
            "email",
            ciphertext()
                .path(label(segment!("users")))
                .path(label(segment!("email"))),
        ),
    );

    // A record with no path. One field labels its path, and the other
    // does not.
    runs(
        record()
            .field(
                "email",
                ciphertext()
                    .path(label(segment!("users")))
                    .path(label(segment!("email"))),
            )
            .field("name", ciphertext().path(segment!("users")).path(segment!("name"))),
    );

    let _ = given_components::<()>;
    let _ = given_components_of_a_record_with_no_path::<()>;
}

/// The calls of a record with no path, with components that the caller
/// gives.
fn given_components_of_a_record_with_no_path<K>(keyset: &KeysetCipher<'_, K>, cipher: &StackCipher<K>)
where
    K: 'static,
{
    let user = record()
        .partition(given::<TenantId<u64>>())
        .bind(given::<UniqueId<u128>>())
        .field(
            "email",
            ciphertext().path(segment!("users")).path(segment!("email")),
        )
        .passthrough("id");

    let _ = user
        .encrypt(std::collections::BTreeMap::<&str, &str>::new(), keyset)
        .with_partition(TenantId(42u64))
        .with_bind(UniqueId(9u128))
        .pending();
    let _ = user
        .decrypt::<User, _>(encrypted_record(), cipher)
        .with_partition(TenantId(42u64))
        .with_bind(UniqueId(9u128))
        .pending();
}
