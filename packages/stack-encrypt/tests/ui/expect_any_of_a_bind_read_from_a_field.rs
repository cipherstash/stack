//! A bind that a record reads from a field takes no `expect`, so it takes no
//! `any`, with a label or without one. Each record has its own value.
use stack_encrypt::context::{from_field, label, UniqueId};
use stack_encrypt::decrypt::{any, DecryptionDeclaration as _};
use stack_encrypt::encrypt::{
    ciphertext, passthrough, record, Declaration as _, RecordDeclaration as _,
};
use stack_encrypt::output::{Encrypted, Entry, HList, HNil, Map, Passthrough, UnderContext};
use stack_encrypt::{segment, Decrypt, StackCipher};

#[derive(Decrypt, zeroize::Zeroize)]
struct User {
    id: u64,
    email: String,
}

type Fields = Map<HList![Entry<Passthrough<u64>>, Entry<Encrypted<String>>]>;

fn with_no_label<K>(stored: UnderContext<HNil, Fields>, cipher: &StackCipher<K>) {
    let _ = record()
        .path(segment!("users"))
        .bind(from_field::<UniqueId<u64>>("id"))
        .field("id", passthrough().of::<u64>())
        .field("email", ciphertext().of::<String>().path(segment!("email")))
        .decrypt_typed::<User, _>(stored, cipher)
        .expect(any::<UniqueId<u64>>());
}

fn with_a_label<K>(stored: UnderContext<HList![UniqueId<u64>], Fields>, cipher: &StackCipher<K>) {
    let _ = record()
        .path(segment!("users"))
        .bind(label(from_field::<UniqueId<u64>>("id")))
        .field("id", passthrough().of::<u64>())
        .field("email", ciphertext().of::<String>().path(segment!("email")))
        .decrypt_typed::<User, _>(stored, cipher)
        .expect(any::<UniqueId<u64>>());
}

fn main() {}
