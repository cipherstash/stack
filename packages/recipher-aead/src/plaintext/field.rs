//! The type of each field of a struct, by name: [`FieldOf`].
//!
//! `#[derive(Encrypt)]` on a struct with named fields writes one
//! `FieldOf` impl for each field that the struct stores. It also writes
//! one [`NamedFields`] impl. Its `NAMES` lists the name of each of those
//! fields. Code that names a field of the struct then names its type when
//! the program compiles, with no value of the struct. A stored record of
//! `stack-encrypt` is one such
//! caller: each of its fields stores the encrypted form of the plaintext
//! field of the same name, or the plaintext field in the clear.
//!
//! The items are public because the code that the derives write names
//! them. They are hidden from the docs: no program names them itself.

/// The key of the field `name`: the 64-bit FNV-1a (Fowler–Noll–Vo) hash of
/// its UTF-8 bytes.
///
/// A trait takes no text as a parameter on stable Rust. So the parameter
/// of [`FieldOf`] names a field by this key. A `const` item, or the
/// parameter of a type, calls it.
///
/// ```
/// use recipher_aead::field_key;
///
/// const EMAIL: u64 = field_key("email");
/// assert_eq!(EMAIL, 0x1234_67b4_19ac_bc07, "the key should be the FNV-1a hash of `email`");
/// assert_ne!(field_key("email"), field_key("age"), "two names should have two keys");
/// ```
#[must_use]
pub const fn field_key(name: &str) -> u64 {
    const OFFSET_BASIS: u64 = 0xcbf2_9ce4_8422_2325;
    const PRIME: u64 = 0x0000_0100_0000_01b3;
    let bytes = name.as_bytes();
    let mut hash = OFFSET_BASIS;
    let mut at = 0;
    while at < bytes.len() {
        hash ^= bytes[at] as u64;
        hash = hash.wrapping_mul(PRIME);
        at += 1;
    }
    hash
}

/// A struct with named fields, and the name of each field in its map.
///
/// `#[derive(Encrypt)]` writes the impl for a struct with at least one
/// named field in its map. A scalar type, a tuple struct, and an enum have
/// none.
///
/// A caller reads [`NAMES`](Self::NAMES) to check that it covers each field
/// of the struct, when the program compiles. A stored record of
/// `stack-encrypt` is one such caller: it has a field for each name. A
/// caller also asks for the trait to refuse a type that has no fields,
/// such as a `String`, with a message of its own.
///
/// ```
/// use recipher_aead::{Encrypt, NamedFields};
///
/// #[derive(Encrypt)]
/// struct User {
///     email: String,
///     #[aead(rename = "years")]
///     age: i32,
///     #[aead(skip)]
///     cache: Vec<u8>,
///     #[aead(passthrough)]
///     id: u64,
/// }
///
/// assert_eq!(
///     User::NAMES,
///     ["email", "years", "id"],
///     "the names should be the names in the map, in the order of the struct"
/// );
/// # let _ = User { email: String::new(), age: 0, cache: Vec::new(), id: 0 };
/// ```
#[diagnostic::on_unimplemented(
    message = "`{Self}` is not a struct with named fields",
    label = "`{Self}` has no named fields",
    note = "`#[derive(Encrypt)]` writes this trait for a struct with at least one named field in its map"
)]
pub trait NamedFields {
    /// The name of each field in the map of the struct, in the order of
    /// the struct. The name of a field is its own name, or the name of
    /// `#[aead(rename = "..")]`. A field marked `#[aead(skip)]` has no
    /// entry in the map, so it has no name here.
    const NAMES: &'static [&'static str];
}

/// A struct with a field of the key `KEY`, and the type of that field.
///
/// `KEY` is [`field_key`] of the name of the field in the map of the
/// struct: the field's own name, or the name of `#[aead(rename = "..")]`.
/// `#[derive(Encrypt)]` writes one impl for each field that has an entry
/// in the map. A field marked `#[aead(skip)]` has no entry, so it has no
/// impl. A tuple struct, an enum, and a struct with no field have none
/// either.
///
/// Two names with one key give two impls of one trait, and the struct does
/// not compile. No two names of one struct are likely to share a key.
///
/// ```
/// use recipher_aead::{field_key, Encrypt, FieldOf};
///
/// #[derive(Encrypt)]
/// struct User {
///     email: String,
///     age: i32,
/// }
///
/// /// The type of the plaintext field `age` of a `User`.
/// type Age = <User as FieldOf<{ field_key("age") }>>::Type;
///
/// let age: Age = 36;
/// assert_eq!(age, 36_i32, "the field `age` should be an `i32`");
/// # let _ = User { email: String::new(), age };
/// ```
#[diagnostic::on_unimplemented(
    message = "`{Self}` has no field of this name",
    label = "`{Self}` has no field of this name",
    note = "`#[derive(Encrypt)]` writes one impl for each named field of a struct, under the `field_key` of its name"
)]
pub trait FieldOf<const KEY: u64> {
    /// The type of the field.
    type Type;
}

#[cfg(test)]
mod tests {
    use super::*;

    mod given_a_name {
        use super::*;

        #[test]
        fn has_the_fnv_1a_hash_of_its_bytes_as_its_key() {
            // The vectors of the FNV reference: `a` and `foobar`.
            assert_eq!(
                field_key("a"),
                0xaf63_dc4c_8601_ec8c,
                "`a` should have the reference hash"
            );
            assert_eq!(
                field_key("foobar"),
                0x8594_4171_f739_67e8,
                "`foobar` should have the reference hash"
            );
            assert_eq!(
                field_key("email"),
                0x1234_67b4_19ac_bc07,
                "`email` should have the hash that the doc example shows"
            );
        }

        #[test]
        fn has_a_key_of_its_own_beside_a_name_of_one_more_byte() {
            assert_ne!(
                field_key("email"),
                field_key("emails"),
                "two names should have two keys"
            );
        }
    }
}
