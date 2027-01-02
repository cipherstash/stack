//! The stored record and the query structs of the `query_struct_*` cases.
//! A person of a tenant that the caller gives has an email with an
//! equality index, and an age with an ORE index. Each case includes this
//! file with `#[path]`.
//!
//! Each query struct has the impls that a derive of a query struct writes:
//! `Satisfies`, `DeclaredQuery`, and `Transcode` with its visitor.
//! `AgeQuery` states that it answers `op::Lt` on an age, but its one term
//! field takes an equality term.
#![allow(dead_code)]

use stack_encrypt::context::TenantId;
use stack_encrypt::encrypt::{DeclaredOutput, Encrypts, Queries};
use stack_encrypt::index::{EqualityTerm, OreTerm};
use stack_encrypt::output::stored::{DeclaredQuery, Satisfies, TranscodeError};
use stack_encrypt::output::{
    HList, HNil, Label, NoCiphertext, OutputVisitor, OutputsReader, Path, EncryptedQuery, Term,
    Transcode, Visitor,
};
use stack_encrypt::target::EncryptTarget;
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

/// A query struct with a path and one equality term, `hm`.
pub struct EqualityVisitor(Option<Path>, Option<EqualityTerm>);

impl OutputVisitor<NoCiphertext> for EqualityVisitor {
    type Error = TranscodeError;

    fn ciphertext(self, leaf: NoCiphertext) -> Result<Self, TranscodeError> {
        match leaf {}
    }

    fn path(self, path: Path) -> Result<Self, TranscodeError> {
        Ok(Self(Some(path), self.1))
    }

    fn label<LABEL: Label>(self, _: &LABEL) -> Result<Self, TranscodeError> {
        Err(TranscodeError::LabelNotStored { key: LABEL::KEY })
    }

    fn term<TERM: Term>(self, term: TERM) -> Result<Self, TranscodeError> {
        match term.downcast::<EqualityTerm>() {
            Ok(term) => Ok(Self(self.0, Some(term))),
            Err(_) => Err(TranscodeError::TermNotStored { term: std::any::type_name::<TERM>() }),
        }
    }
}

impl EqualityVisitor {
    /// The path and the equality term.
    fn parts<READER: OutputsReader<NoCiphertext>>(
        reader: READER,
    ) -> Result<(Path, EqualityTerm), TranscodeError> {
        let Self(path, hm) = reader.read_outputs(Self(None, None))?;
        Ok((
            path.ok_or(TranscodeError::PathMissing)?,
            hm.ok_or(TranscodeError::TermMissing { field: "hm" })?,
        ))
    }
}

/// The operand of `=` on an email.
pub struct EmailQuery {
    pub i: Path,
    pub hm: EqualityTerm,
}

impl Satisfies<op::Eq, EmailQuery> for Email {}

impl<FIELD> DeclaredQuery<FIELD, op::Eq, String> for EmailQuery
where
    FIELD: Queries<op::Eq> + Clone,
    FIELD::Query: DeclaredOutput<HNil, HNil> + Encrypts<String>,
{
    type Declaration = FIELD::Query;

    fn declaration(field: FIELD) -> FIELD::Query {
        field.query::<op::Eq>()
    }
}

pub struct EmailQueryVisitor;

impl Visitor<NoCiphertext> for EmailQueryVisitor {
    type Value = EmailQuery;
    type Error = TranscodeError;

    fn encrypted<READER: OutputsReader<NoCiphertext>>(
        self,
        reader: READER,
    ) -> Result<EmailQuery, TranscodeError> {
        let (i, hm) = EqualityVisitor::parts(reader)?;
        Ok(EmailQuery { i, hm })
    }
}

impl Transcode<NoCiphertext, EncryptedQuery<HList![EqualityTerm]>> for EmailQuery {
    type Visitor = EmailQueryVisitor;

    fn visitor() -> EmailQueryVisitor {
        EmailQueryVisitor
    }
}

/// A query struct that states that it answers `op::Lt` on an age. Its one
/// term field takes an equality term, and the query of `op::Lt` derives
/// an ORE term.
pub struct AgeQuery {
    pub i: Path,
    pub hm: EqualityTerm,
}

impl Satisfies<op::Lt, AgeQuery> for Age {}

impl<FIELD> DeclaredQuery<FIELD, op::Lt, u32> for AgeQuery
where
    FIELD: Queries<op::Lt> + Clone,
    FIELD::Query: DeclaredOutput<HNil, HNil> + Encrypts<u32>,
{
    type Declaration = FIELD::Query;

    fn declaration(field: FIELD) -> FIELD::Query {
        field.query::<op::Lt>()
    }
}

pub struct AgeQueryVisitor;

impl Visitor<NoCiphertext> for AgeQueryVisitor {
    type Value = AgeQuery;
    type Error = TranscodeError;

    fn encrypted<READER: OutputsReader<NoCiphertext>>(
        self,
        reader: READER,
    ) -> Result<AgeQuery, TranscodeError> {
        let (i, hm) = EqualityVisitor::parts(reader)?;
        Ok(AgeQuery { i, hm })
    }
}

impl Transcode<NoCiphertext, EncryptedQuery<HList![EqualityTerm]>> for AgeQuery {
    type Visitor = AgeQueryVisitor;

    fn visitor() -> AgeQueryVisitor {
        AgeQueryVisitor
    }
}
