//! A label whose value is in the declaration takes no `expect`. The call
//! compares the label with that value. So `expect` does not compile on a
//! typed call or a stored call, with a value or with `any`.
use stack_encrypt::context::{given, label, TenantId, UniqueId};
use stack_encrypt::decrypt::{any, DecryptionDeclaration as _};
use stack_encrypt::encrypt::{ciphertext, record, Declaration as _, RecordDeclaration as _};
use stack_encrypt::kms::FakeDataKeySource;
use stack_encrypt::output::{Encrypted, Entry, HList, HNil, Map, UnderContext};
use stack_encrypt::target::EncryptTarget;
use stack_encrypt::{segment, Decrypt, SealedValue, StackCipher};

#[path = "support/stored_error.rs"]
mod stored_error;
use stored_error::StoredError;

type OfATenant = Encrypted<String, HNil, HList![TenantId<u64>]>;

fn a_tenant<K>(stored: OfATenant, cipher: &StackCipher<K>) {
    let _ = ciphertext()
        .of::<String>()
        .path(segment!("users"))
        .partition(label(TenantId(42u64)))
        .decrypt_typed::<String, _>(stored, cipher)
        .expect(TenantId(42u64));
}

fn any_tenant<K>(stored: OfATenant, cipher: &StackCipher<K>) {
    let _ = ciphertext()
        .of::<String>()
        .path(segment!("users"))
        .partition(label(TenantId(42u64)))
        .decrypt_typed::<String, _>(stored, cipher)
        .expect(any::<TenantId<u64>>());
}

/// The caller gives the unique ID, so the call must expect that one only.
fn a_tenant_beside_a_given_bind<K>(
    stored: Encrypted<String, HNil, HList![TenantId<u64>, UniqueId<u64>]>,
    cipher: &StackCipher<K>,
) {
    let _ = ciphertext()
        .of::<String>()
        .path(segment!("users"))
        .partition(label(TenantId(42u64)))
        .bind(label(given::<UniqueId<u64>>()))
        .decrypt_typed::<String, _>(stored, cipher)
        .expect(any::<TenantId<u64>>());
}

fn any_unique_id<K>(
    stored: Encrypted<String, HNil, HList![UniqueId<u64>]>,
    cipher: &StackCipher<K>,
) {
    let _ = ciphertext()
        .of::<String>()
        .path(segment!("users"))
        .bind(label(UniqueId(7u64)))
        .decrypt_typed::<String, _>(stored, cipher)
        .expect(any::<UniqueId<u64>>());
}

#[derive(Decrypt, zeroize::Zeroize)]
struct User {
    email: String,
}

fn any_unique_id_of_a_record<K>(
    stored: UnderContext<HList![UniqueId<u64>], Map<HList![Entry<Encrypted<String>>]>>,
    cipher: &StackCipher<K>,
) {
    let _ = record()
        .path(segment!("users"))
        .bind(label(UniqueId(7u64)))
        .field("email", ciphertext().of::<String>().path(segment!("email")))
        .decrypt_typed::<User, _>(stored, cipher)
        .expect(any::<UniqueId<u64>>());
}

/// A note of the tenant 42. The declaration has the tenant.
#[derive(EncryptTarget)]
#[stash(plaintext = String, error = StoredError)]
#[stash(path = "notes", partition(label, TenantId<u64> = 42))]
struct Note {
    sealed: SealedValue,
    tenant: TenantId<u64>,
}

fn a_tenant_of_a_stored_struct(cipher: &StackCipher<FakeDataKeySource>, note: Note) {
    let _ = cipher
        .decrypt_stored::<Note, String>(note)
        .expect(TenantId(42u64));
}

fn any_tenant_of_a_stored_struct(cipher: &StackCipher<FakeDataKeySource>, note: Note) {
    let _ = cipher
        .decrypt_stored::<Note, String>(note)
        .expect(any::<TenantId<u64>>());
}

fn main() {}
