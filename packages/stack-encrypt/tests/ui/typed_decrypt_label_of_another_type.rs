//! A typed output opens only with a declaration whose labels have the same
//! types. A tenant of an `i64` is not a tenant of a `u64`.
use stack_encrypt::context::{label, TenantId};
use stack_encrypt::decrypt::DecryptionDeclaration as _;
use stack_encrypt::encrypt::{ciphertext, Declaration as _};
use stack_encrypt::output::{Encrypted, HList, HNil};
use stack_encrypt::{segment, StackCipher};

fn open<K>(stored: Encrypted<u64, HNil, HList![TenantId<i64>]>, cipher: &StackCipher<K>) {
    let _ = ciphertext()
        .of::<u64>()
        .path(segment!("users"))
        .partition(label(TenantId(42u64)))
        .decrypt_typed::<u64, _>(stored, cipher);
}

fn main() {}
