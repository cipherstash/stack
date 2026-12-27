//! A typed decrypt call of a record checks the label that the caller gave
//! around the record at encryption. A call with no `expect` for the tenant
//! has no `Pending`.
use stack_encrypt::context::{given, label, TenantId};
use stack_encrypt::decrypt::DecryptionDeclaration as _;
use stack_encrypt::encrypt::{ciphertext, record, Declaration as _, RecordDeclaration as _};
use stack_encrypt::output::{Encrypted, Entry, HList, Map, UnderContext};
use stack_encrypt::{segment, Decrypt, Encrypt, Pending, StackCipher};

#[derive(Encrypt, Decrypt, zeroize::Zeroize)]
struct User {
    email: String,
}

type Row = UnderContext<HList![TenantId<u64>], Map<HList![Entry<Encrypted<String>>]>>;

fn open<K>(stored: Row, cipher: &StackCipher<K>) -> Pending<'_, User, K> {
    record()
        .path(segment!("users"))
        .partition(label(given::<TenantId<u64>>()))
        .field("email", ciphertext().of::<String>().path(segment!("email")))
        .decrypt_typed(stored, cipher)
        .pending()
}

fn main() {}
