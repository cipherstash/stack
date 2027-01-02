//! `any` names the kind and the type of the label in the declaration. The
//! label here is a partition of a `u64`.
use stack_encrypt::context::{given, label, TenantId, UniqueId};
use stack_encrypt::decrypt::{any, DecryptionDeclaration as _};
use stack_encrypt::encrypt::{ciphertext, Declaration as _};
use stack_encrypt::output::{Encrypted, HList, HNil};
use stack_encrypt::{segment, StackCipher};

type OfATenant = Encrypted<String, HNil, HList![TenantId<u64>]>;

macro_rules! call {
    ($stored:expr, $cipher:expr) => {
        ciphertext()
            .of::<String>()
            .path(segment!("users"))
            .partition(label(given::<TenantId<u64>>()))
            .decrypt_typed::<String, _>($stored, $cipher)
    };
}

fn a_bind<K>(stored: OfATenant, cipher: &StackCipher<K>) {
    let _ = call!(stored, cipher).expect(any::<UniqueId<u64>>());
}

fn a_tenant_of_another_width<K>(stored: OfATenant, cipher: &StackCipher<K>) {
    let _ = call!(stored, cipher).expect(any::<TenantId<u32>>());
}

fn a_type_that_is_not_a_kind<K>(stored: OfATenant, cipher: &StackCipher<K>) {
    let _ = call!(stored, cipher).expect(any::<u64>());
}

fn main() {}
