//! An `Option` of a type of no fixed width does not encrypt as one
//! `Ciphertext`. Its `None` would be sealed shorter than a `Some`, so the
//! length of the ciphertext would show that the value is absent.
use stack_encrypt::json::JsonPlaintext;

fn unsupported<K: 'static>(keyset: &stack_encrypt::KeysetCipher<'_, K>) {
    let _ = keyset.encrypt(None::<String>);
    let _ = keyset.encrypt(Some(String::from("ada")));
    let _ = keyset.encrypt(None::<Vec<u8>>);
    let _ = keyset.encrypt_with_context(None::<JsonPlaintext>, "users/profile");
}
fn main() {}
