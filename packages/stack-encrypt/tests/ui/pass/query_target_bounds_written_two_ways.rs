//! The two bounds of a range have one type. The derive reads the text of
//! a type, so it takes `OreTerm<u32>` and
//! `stack_encrypt::index::OreTerm<u32>` as one type written two ways. The
//! compiler checks that they are one type.
use stack_encrypt::context::TenantId;
use stack_encrypt::index::OreTerm;
use stack_encrypt::output::stored::TranscodeError;
use stack_encrypt::output::Path;
use stack_encrypt::target::{EncryptTarget, QueryTarget};
use stack_encrypt::{op, SealedValue};

#[derive(EncryptTarget)]
#[stash(plaintext = u32, error = TranscodeError)]
pub struct Age {
    pub path: Path,
    pub sealed: SealedValue,
    pub tenant: TenantId<u64>,
    pub ore: OreTerm<u32>,
}

#[derive(QueryTarget)]
#[stash(plaintext = (u32, u32), satisfies(op::Between = Age))]
pub struct AgeRange {
    pub i: Path,
    #[stash(low)]
    pub lo: OreTerm<u32>,
    #[stash(high)]
    pub hi: stack_encrypt::index::OreTerm<u32>,
}

fn main() {}
