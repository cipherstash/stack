//! An `Option` of a type of fixed width encrypts as one `Ciphertext`. Its
//! `None` is sealed as long as a `Some`. Each must compile:
//!
//! - `bool`, every integer other than `u8`, and both floats
//! - the date, timestamp, decimal, and UUID values
//!
//! `tests/ui/scalar_nullable_variable_width.rs` pins the `Option`s that
//! must not compile.
use stack_encrypt::value::{Date, Decimal, Timestamp, Uuid};
use stack_encrypt::{Ciphertext, KeysetCipher, OpaqueEncode, Pending};
use stack_kms::FakeDataKeySource;

fn seals<S: OpaqueEncode>() {}

fn types() {
    seals::<Option<bool>>();
    seals::<Option<i8>>();
    seals::<Option<i16>>();
    seals::<Option<i32>>();
    seals::<Option<i64>>();
    seals::<Option<i128>>();
    seals::<Option<u16>>();
    seals::<Option<u32>>();
    seals::<Option<u64>>();
    seals::<Option<u128>>();
    seals::<Option<f32>>();
    seals::<Option<f64>>();
    seals::<Option<Date>>();
    seals::<Option<Timestamp>>();
    seals::<Option<Decimal>>();
    seals::<Option<Uuid>>();
}

fn calls(keyset: &KeysetCipher<'_, FakeDataKeySource>) {
    let _: Pending<'_, Ciphertext, _> = keyset.encrypt(Some(42i32));
    let _: Pending<'_, Ciphertext, _> = keyset.encrypt(None::<i32>);
    let _: Pending<'_, Ciphertext, _> = keyset.encrypt_with_context(None::<u64>, ("users", "age"));
}

fn main() {
    let _ = types;
    let _ = calls;
}
