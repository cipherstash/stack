//! A query from a field reference takes the record's scope and no binding: a
//! binding is in no query context, so the query type has no `bind` method,
//! and `scope` takes the scope's type, which a `Bind` is not.
use stack_encrypt::index::EqualityTerm;
use stack_encrypt::context::{Bind, Scope};
use stack_encrypt::target::EncryptTarget;
use stack_encrypt::Encrypted;
use zeroize::Zeroize;

#[derive(Clone, Zeroize)]
struct User {
    email: String,
}

#[derive(EncryptTarget)]
#[stash(struct = User, scope = "users", scope(tenant: u64), bind(row: u128))]
struct EncryptedUser {
    email: Encrypted<EqualityTerm>,
}

fn main() {
    let _ = EncryptedUser::EMAIL
        .eq("ada@example.com")
        .scope(Scope::new(42u64))
        .bind(9u128);
    let _ = EncryptedUser::EMAIL
        .eq("ada@example.com")
        .scope(Bind::new(9u128));
}
