//! A stored struct stores its labels in one field of every label, or in one
//! field for each label. A field of one label beside a field of every label
//! does not compile.
use stack_encrypt::context::TenantId;
use stack_encrypt::output::{DeserializeLabel, Label};
use stack_encrypt::output::stored::{EncryptedFrom, StoredLabels};
use stack_encrypt::target::EncryptTarget;
use stack_encrypt::SealedValue;

#[path = "support/stored_error.rs"]
mod stored_error;
use stored_error::StoredError;

/// Every label, of any kind.
#[derive(Default)]
struct Labels;

impl StoredLabels for Labels {
    type Error = StoredError;

    fn with_label<LABEL>(self, _: &LABEL) -> Result<Self, StoredError>
    where
        LABEL: Label,
    {
        Ok(self)
    }

    fn label<LABEL>(&self) -> Result<LABEL, StoredError>
    where
        LABEL: DeserializeLabel,
    {
        Err(StoredError)
    }
}

impl<T> EncryptedFrom<T> for Labels {
    type Component = Labels;
    type Error = StoredError;

    fn from_component(labels: Labels) -> Result<Self, StoredError> {
        Ok(labels)
    }

    fn try_into_component(self) -> Result<Labels, StoredError> {
        Ok(self)
    }
}

#[derive(EncryptTarget)]
#[stash(plaintext = String, error = StoredError)]
struct Email {
    sealed: SealedValue,
    labels: Labels,
    tenant: TenantId<u64>,
}

fn main() {}
