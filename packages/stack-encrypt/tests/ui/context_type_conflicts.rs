//! `context_type` names what the caller passes to a record whose fields take
//! the caller's context. The two shapes that settle the context themselves
//! refuse it, and like every other singular attribute it is given once.
use stack_encrypt::target::EncryptTarget;
use stack_encrypt::StackCipherText;

#[derive(EncryptTarget)]
#[stash(struct = User, scope = "users", context_type = stack_encrypt::context::AeadContext)]
struct ByField {
    name: StackCipherText,
}

#[derive(EncryptTarget)]
#[stash(plaintext = String, context_type = stack_encrypt::context::AeadContext)]
struct Stored {
    #[stash(context_field)]
    tenant: String,
    c: StackCipherText,
}

#[derive(EncryptTarget)]
#[stash(context_type = stack_encrypt::context::AeadContext, context_type = stack_encrypt::context::AeadContext)]
struct Twice {
    c: StackCipherText,
}

fn main() {}
