use stack_encrypt::{SealedValue, EncryptInto};
fn moved<K: 'static>(keyset: &stack_encrypt::KeysetCipher<'_, K>) {
    let value = String::from("secret");
    let _ = value.encrypt_into::<SealedValue, _>(keyset);
    drop(value);
}
fn main() {}
