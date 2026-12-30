//! The generated sink, and the `FieldOf` impl of each field, name each
//! field's type in a public associated type. So a field's type has to be at
//! least as visible as the struct (E0446): each derive refuses it.
//! A type that should stay unreachable can be `pub` inside a private module.

mod inner {
    use recipher_aead::Decrypt;
    use recipher_aead::Encrypt;

    #[derive(Encrypt, Decrypt)]
    pub(crate) struct Private {
        a: u32,
    }

    #[derive(Encrypt, Decrypt)]
    pub struct Public {
        p: Private,
    }
}

fn main() {}
