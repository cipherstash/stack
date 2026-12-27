//! A typed decrypt call checks each label that the caller gave at
//! encryption. A call with no `expect` for the tenant has no `Pending`.
use stack_encrypt::context::{given, label, TenantId};
use stack_encrypt::decrypt::DecryptionDeclaration as _;
use stack_encrypt::encrypt::{ciphertext, Declaration as _};
use stack_encrypt::output::{Encrypted, HList, HNil};
use stack_encrypt::{segment, Pending, StackCipher};

fn open<K>(
    stored: Encrypted<String, HNil, HList![TenantId<u64>]>,
    cipher: &StackCipher<K>,
) -> Pending<'_, String, K> {
    ciphertext()
        .of::<String>()
        .path(segment!("users"))
        .partition(label(given::<TenantId<u64>>()))
        .decrypt_typed(stored, cipher)
        .pending()
}

fn main() {}
