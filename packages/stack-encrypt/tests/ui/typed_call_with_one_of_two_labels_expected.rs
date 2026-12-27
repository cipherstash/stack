//! A typed decrypt call checks each label that the caller gave at
//! encryption. A call that expects the unique ID and not the tenant has no
//! `Pending`, and the compiler names the tenant.
use stack_encrypt::context::{given, label, TenantId, UniqueId};
use stack_encrypt::decrypt::DecryptionDeclaration as _;
use stack_encrypt::encrypt::{ciphertext, Declaration as _};
use stack_encrypt::output::{Encrypted, HList, HNil};
use stack_encrypt::{segment, Pending, StackCipher};

fn open<K>(
    stored: Encrypted<String, HNil, HList![TenantId<u64>, UniqueId<u64>]>,
    cipher: &StackCipher<K>,
) -> Pending<'_, String, K> {
    ciphertext()
        .of::<String>()
        .path(segment!("users"))
        .partition(label(given::<TenantId<u64>>()))
        .bind(label(given::<UniqueId<u64>>()))
        .decrypt_typed(stored, cipher)
        .expect(UniqueId(7u64))
        .pending()
}

fn main() {}
