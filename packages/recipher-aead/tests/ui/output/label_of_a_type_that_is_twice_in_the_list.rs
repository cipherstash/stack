//! A list with two labels of one kind gives no answer to a lookup of that
//! kind: the compiler cannot choose between them.

use recipher_aead::output::{list, Encrypted, HList, Label, Path};

struct TenantId(u64);

impl Label for TenantId {
    const KEY: &'static str = "tenant_id";
    type Value = u64;

    fn value(&self) -> &u64 {
        &self.0
    }
}

fn main() {
    let stored: Encrypted<&str, HList![], HList![TenantId, TenantId]> =
        Encrypted::from_parts("ciphertext", Path::empty(), list![], list![TenantId(1), TenantId(2)]);
    let _tenant: &TenantId = stored.label();
}
