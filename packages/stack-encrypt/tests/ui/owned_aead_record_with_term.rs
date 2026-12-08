//! An owned record with `plaintext` and `context_type = AeadContext` requires
//! an AEAD-only context. A term cannot be derived under that context, so the
//! term field is a compile error where it is declared.
use stack_encrypt::index::EqualityTerm;
use stack_encrypt::context::AeadContext;
use stack_encrypt::target::EncryptTarget;
use stack_encrypt::SealedValue;

#[derive(EncryptTarget)]
#[stash(plaintext = String, context_type = AeadContext)]
struct SealedAndIndexed {
    c: SealedValue,
    hm: EqualityTerm,
}

fn main() {}
