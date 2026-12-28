//! The developer opens a stored output that has no label with a record that
//! states a tenant. The compiler refuses the call. The note of the error
//! names the two lists of labels: the one that the record expects, and the
//! one that the stored output has.
use stack_encrypt::context::{label, TenantId};
use stack_encrypt::decrypt::DecryptionDeclaration as _;
use stack_encrypt::encrypt::{ciphertext, record, Declaration as _, RecordDeclaration as _};
use stack_encrypt::output::{Encrypted, Entry, HList, Map, UnderContext};
use stack_encrypt::{segment, Decrypt, StackCipher};
use zeroize::Zeroize;

#[derive(Decrypt, Zeroize)]
struct User {
    email: String,
}

fn open<K>(
    cipher: &StackCipher<K>,
    stored: UnderContext<HList![], Map<HList![Entry<Encrypted<String>>]>>,
) {
    let _ = record()
        .path(segment!("users"))
        .partition(label(TenantId(42u64)))
        .field("email", ciphertext().of::<String>().path(segment!("email")))
        .decrypt_typed::<User, _>(stored, cipher);
}

fn main() {}
