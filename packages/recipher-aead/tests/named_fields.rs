//! `FieldOf` and `NamedFields`: the type and the name of each field of a
//! struct. `#[derive(Encrypt)]` writes them. The unit tests of the derive
//! test the code that it writes. These tests compile it.

use recipher_aead::{field_key, Encrypt, FieldOf, NamedFields};

/// A field of `T` named by `KEY` has the type `F`.
fn field_of<T, F, const KEY: u64>()
where
    T: FieldOf<KEY, Type = F>,
{
}

mod given_a_struct_beside_a_local_type_named_str {
    use super::*;

    /// A local type that shadows the name `str`. The derive names the
    /// primitive by its full path, so the names of the fields are still
    /// text.
    #[allow(non_camel_case_types, dead_code)]
    type str = u64;

    #[derive(Encrypt)]
    struct User {
        email: String,
        age: i32,
    }

    #[test]
    fn names_each_field() {
        assert_eq!(
            User::NAMES,
            ["email", "age"],
            "a struct beside a local `str` should name each of its fields"
        );
        field_of::<User, String, { field_key("email") }>();
        field_of::<User, i32, { field_key("age") }>();
        let _ = User {
            email: String::new(),
            age: 0,
        };
    }
}
