//! The stored record and the query structs of the `query_struct_*` cases.
//! A person of a tenant that the caller gives has an email with an
//! equality index, and an age with an ORE index. Each case includes this
//! file with `#[path]`.
//!
//! Each query struct derives `QueryTarget`. `AgeQuery` states that it
//! answers `op::Lt` on an age, but its one term field takes an equality
//! term.
#![allow(dead_code)]

use stack_encrypt::context::TenantId;
use stack_encrypt::index::{EqualityTerm, OreTerm};
use stack_encrypt::output::stored::TranscodeError;
use stack_encrypt::output::Path;
use stack_encrypt::target::{EncryptTarget, QueryTarget};
use stack_encrypt::{op, Decrypt, Encrypt, SealedValue};

/// An email as a field of a record stores it, with an equality term.
#[derive(EncryptTarget)]
#[stash(plaintext = String, error = TranscodeError)]
pub struct Email {
    path: Path,
    sealed: SealedValue,
    tenant: TenantId<u64>,
    hm: EqualityTerm,
}

/// An age as a field of a record stores it, with an ORE term.
#[derive(EncryptTarget)]
#[stash(plaintext = u32, error = TranscodeError)]
pub struct Age {
    path: Path,
    sealed: SealedValue,
    tenant: TenantId<u64>,
    ore: OreTerm<u32>,
}

/// The plaintext of one person.
#[derive(Encrypt, Decrypt, zeroize::Zeroize)]
pub struct Person {
    pub id: u64,
    pub email: String,
    pub age: u32,
}

/// One person as a stored record of `people`, of a tenant that the caller
/// gives.
#[derive(EncryptTarget)]
#[stash(record = Person, path = "people", partition(label, TenantId<u64>))]
pub struct EncryptedPerson {
    #[stash(passthrough)]
    pub id: u64,
    pub email: Email,
    pub age: Age,
}

/// The operand of `=` on an email.
#[derive(QueryTarget)]
#[stash(plaintext = String, satisfies(op::Eq = Email))]
pub struct EmailQuery {
    pub i: Path,
    pub hm: EqualityTerm,
}

/// A query struct that states that it answers `op::Lt` on an age. Its one
/// term field takes an equality term, and the query of `op::Lt` derives
/// an ORE term.
#[derive(QueryTarget)]
#[stash(plaintext = u32, satisfies(op::Lt = Age))]
pub struct AgeQuery {
    pub i: Path,
    pub hm: EqualityTerm,
}
