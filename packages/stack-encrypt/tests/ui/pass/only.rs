//! The field reference of a field of a stored record has the visibility of
//! the field. A program that uses none of them, or only some, compiles
//! with no warning.
#![deny(warnings)]

mod users {
    use stack_encrypt::context::TenantId;
    use stack_encrypt::index::EqualityTerm;
    use stack_encrypt::output::stored::TranscodeError;
    use stack_encrypt::output::Path;
    use stack_encrypt::target::EncryptTarget;
    use stack_encrypt::{Decrypt, Encrypt, SealedValue};

    /// A text as a field of a record stores it.
    #[derive(EncryptTarget)]
    #[stash(plaintext = String, error = TranscodeError)]
    pub struct Text {
        path: Path,
        sealed: SealedValue,
        tenant: TenantId<u64>,
        hm: EqualityTerm,
    }

    /// The plaintext of one user.
    #[derive(Encrypt, Decrypt, zeroize::Zeroize)]
    pub struct User {
        pub email: String,
        pub note: String,
    }

    /// One user, with a public email and a private note.
    #[derive(EncryptTarget)]
    #[stash(record = User, path = "users", partition(label, TenantId<u64>))]
    pub struct EncryptedUser {
        pub email: Text,
        note: Text,
    }

    impl EncryptedUser {
        /// The note. Only this module reads it.
        pub fn note(&self) -> &Text {
            &self.note
        }
    }
}

fn main() {
    let email = users::EncryptedUser::EMAIL;
    assert_eq!(email.name(), "email");
}
