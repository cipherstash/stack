//! A lookup in a list of one label finds that label, so a lookup of another
//! kind is a mismatch of types.

use recipher_aead::output::{list, Encrypted, HList, Label, Path};

struct TenantId(u64);

impl Label for TenantId {
    const KEY: &'static str = "tenant_id";
    type Value = u64;

    fn value(&self) -> &u64 {
        &self.0
    }
}

struct UniqueId(u64);

impl Label for UniqueId {
    const KEY: &'static str = "unique_id";
    type Value = u64;

    fn value(&self) -> &u64 {
        &self.0
    }
}

fn main() {
    let stored: Encrypted<&str, HList![], HList![TenantId]> =
        Encrypted::from_parts("ciphertext", Path::empty(), list![], list![TenantId(1)]);
    let _unique: &UniqueId = stored.label();
    let _ = UniqueId(2).value();
}
