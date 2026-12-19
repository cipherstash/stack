//! A newtype that derives `Encrypt` has the shape of its inner type, with
//! no other code. Each call here must compile:
//!
//! - a newtype over a scalar goes to `ciphertext()`, and to `keyset.encrypt`
//! - a newtype over an integer goes to `keyset.encrypt` and to
//!   `keyset.encrypt_with_context`
//! - a newtype over a sequence goes to `sequence()`
//! - a newtype over a struct goes to a record
//! - a newtype over a newtype, a newtype with a type parameter, and a
//!   `Protected` newtype each have the shape of what is inside
//!
//! Each newtype decrypts from the declaration that encrypts it.
//!
//! The calls that do not compile are in the files of `tests/ui` whose names
//! start with `derived_newtype`.
use stack_encrypt::decrypt::DecryptionDeclaration as _;
use stack_encrypt::encrypt::{
    ciphertext, record, sequence, Declaration as _, EncryptionDeclaration as _,
    RecordDeclaration as _,
};
use stack_encrypt::{
    segment, Decrypt, Encrypt, KeysetCipher, Protected, StackCipher, StackCipherText,
};
use zeroize::Zeroize;

/// An email address, sealed as the text inside it.
#[derive(Encrypt, Decrypt, Zeroize)]
struct Email(String);

/// The age of a user, sealed as the integer inside it.
#[derive(Encrypt, Decrypt, Zeroize)]
struct Age(u64);

/// The tags of a user, sealed as a sequence.
#[derive(Encrypt, Decrypt, Zeroize)]
struct Tags(Vec<String>);

/// A user, sealed as a record.
#[derive(Encrypt, Decrypt, Zeroize)]
struct User {
    email: String,
}

/// A user under another name.
#[derive(Encrypt, Decrypt, Zeroize)]
struct Account(User);

/// An email address at work: a newtype over a newtype.
#[derive(Encrypt, Decrypt, Zeroize)]
struct Work(Email);

/// A newtype with a type parameter.
#[derive(Encrypt, Decrypt, Zeroize)]
struct Wrapper<T>(T);

fn email() -> Email {
    Email(String::from("ada@example.com"))
}

fn encrypts<K>(keyset: &KeysetCipher<'_, K>)
where
    K: 'static,
{
    let address = || ciphertext().path(segment!("users")).path(segment!("email"));
    let tag = || ciphertext().path(segment!("users")).path(segment!("tags"));
    let users = || {
        record()
            .path(segment!("users"))
            .field("email", ciphertext().path(segment!("email")))
    };

    // A newtype over a scalar, by value, by reference, and in an `Option`.
    let _ = address().encrypt(email(), keyset);
    let _ = address().encrypt(&email(), keyset);
    let _ = address().encrypt(Some(email()), keyset);
    let _ = address().encrypt(None::<Email>, keyset);

    // A newtype over a newtype, a newtype with a type parameter, and a
    // `Protected` newtype.
    let _ = address().encrypt(Work(email()), keyset);
    let _ = address().encrypt(Wrapper(String::from("ada@example.com")), keyset);
    let _ = address().encrypt(Protected::new(email()), keyset);

    // A newtype over a sequence, by value and by reference.
    let tags = Tags(vec![String::from("admin")]);
    let _ = sequence().each(tag()).encrypt(&tags, keyset);
    let _ = sequence().each(tag()).encrypt(tags, keyset);
    let _ = sequence()
        .each(address())
        .encrypt(Wrapper(vec![email()]), keyset);

    // A newtype over a struct.
    let account = Account(User {
        email: String::from("ada@example.com"),
    });
    let _ = users().encrypt(&account, keyset);
    let _ = users().encrypt(account, keyset);

    // The older call, with one value.
    let _ = keyset.encrypt(email());
    let _ = keyset.encrypt(Work(email()));
    let _ = keyset.encrypt(Age(34));
    let _ = keyset.encrypt_with_context(Age(34), ("users", "age"));
}

fn decrypts<K>(encrypted: impl Fn() -> StackCipherText, cipher: &StackCipher<K>) {
    let address = || ciphertext().path(segment!("users")).path(segment!("email"));
    let tag = || ciphertext().path(segment!("users")).path(segment!("tags"));
    let users = || {
        record()
            .path(segment!("users"))
            .field("email", ciphertext().path(segment!("email")))
    };

    let _ = address().decrypt::<Email, _>(encrypted(), cipher);
    let _ = address().decrypt::<Option<Email>, _>(encrypted(), cipher);
    let _ = sequence()
        .each(tag())
        .decrypt::<Tags, _>(encrypted(), cipher);
    let _ = users().decrypt::<Account, _>(encrypted(), cipher);
}

fn main() {}
