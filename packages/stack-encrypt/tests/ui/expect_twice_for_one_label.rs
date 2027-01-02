//! A typed call takes one `expect` for each label. So `any` does not replace
//! a value that the call expects, and a value does not replace `any`.
use stack_encrypt::context::{given, label, TenantId};
use stack_encrypt::decrypt::{any, DecryptionDeclaration as _};
use stack_encrypt::encrypt::{ciphertext, Declaration as _};
use stack_encrypt::output::{Encrypted, HList, HNil};
use stack_encrypt::{segment, StackCipher};

fn open<K>(stored: Encrypted<String, HNil, HList![TenantId<u64>]>, cipher: &StackCipher<K>) {
    let _ = ciphertext()
        .of::<String>()
        .path(segment!("users"))
        .partition(label(given::<TenantId<u64>>()))
        .decrypt_typed::<String, _>(stored, cipher)
        .expect(TenantId(42u64))
        .expect(any::<TenantId<u64>>());
}

fn main() {}
