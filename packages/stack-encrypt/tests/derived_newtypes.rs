//! A newtype that derives `Encrypt` has the shape of its inner type. The
//! developer writes the derive and nothing else.
//!
//! | The newtype | The declaration that encrypts it |
//! |---|---|
//! | `Email(String)` | `ciphertext()`, and `keyset.encrypt` |
//! | `Tags(Vec<String>)` | `sequence()` |
//! | `Account(User)`, where `User` is a struct | A record |
//!
//! A newtype adds nothing to what is stored. So the value that a newtype
//! encrypts decrypts into its inner type, and the value that its inner type
//! encrypts decrypts into the newtype.
//!
//! The calls that do not compile are in `tests/ui/derived_newtype_*.rs`.

mod common;

use common::recording_cipher;
use stack_encrypt::decrypt::DecryptionDeclaration as _;
use stack_encrypt::encrypt::{
    ciphertext, record, sequence, Declaration as _, EncryptionDeclaration as _,
    RecordDeclaration as _,
};
use stack_encrypt::{segment, Decrypt, Encrypt, Protected};
use zeroize::Zeroize;

/// The value that the tests seal.
const EMAIL: &str = "ada@example.com";

/// An email address: a newtype over a scalar.
#[derive(Encrypt, Decrypt, Debug, PartialEq, Zeroize)]
struct Email(String);

/// The tags of a user: a newtype over a sequence.
#[derive(Encrypt, Decrypt, Debug, PartialEq, Zeroize)]
struct Tags(Vec<String>);

/// A user: a struct, so a map.
#[derive(Encrypt, Decrypt, Debug, PartialEq, Zeroize)]
struct User {
    email: String,
}

/// A user under another name: a newtype over a struct.
#[derive(Encrypt, Decrypt, Debug, PartialEq, Zeroize)]
struct Account(User);

/// An email address at work: a newtype over a newtype.
#[derive(Encrypt, Decrypt, Debug, PartialEq, Zeroize)]
struct Work(Email);

/// A newtype with a type parameter.
#[derive(Encrypt, Decrypt, Debug, PartialEq, Zeroize)]
struct Wrapper<T>(T);

fn email() -> Email {
    Email(String::from(EMAIL))
}

fn tags() -> Tags {
    Tags(vec![String::from("admin"), String::from("staff")])
}

mod given_a_newtype_over_a_scalar {
    use super::*;

    #[tokio::test]
    async fn a_ciphertext_encrypts_it() {
        let (cipher, _) = recording_cipher().await;
        let address = || ciphertext().path(segment!("users")).path(segment!("email"));
        let encrypted = address()
            .encrypt(email(), &cipher.default_keyset())
            .await
            .expect("a newtype over a scalar should encrypt");

        let opened: Email = address()
            .decrypt(encrypted, &cipher)
            .await
            .expect("the ciphertext should decrypt into the newtype");

        assert_eq!(
            opened,
            email(),
            "the ciphertext should decrypt back into the `Email` that it encrypts"
        );
    }

    #[tokio::test]
    async fn a_ciphertext_encrypts_an_option_of_it() {
        let (cipher, _) = recording_cipher().await;
        let address = || ciphertext().path(segment!("users")).path(segment!("email"));
        let keyset = cipher.default_keyset();
        let some = address()
            .encrypt(Some(email()), &keyset)
            .await
            .expect("a `Some` of the newtype should encrypt");
        let none = address()
            .encrypt(None::<Email>, &keyset)
            .await
            .expect("a `None` of the newtype should encrypt");

        let opened_some: Option<Email> = address()
            .decrypt(some, &cipher)
            .await
            .expect("the ciphertext of a `Some` should decrypt");
        let opened_none: Option<Email> = address()
            .decrypt(none, &cipher)
            .await
            .expect("the ciphertext of a `None` should decrypt");

        assert_eq!(
            (opened_some, opened_none),
            (Some(email()), None),
            "a `Some` and a `None` should each decrypt back into itself"
        );
    }

    #[tokio::test]
    async fn a_ciphertext_encrypts_it_by_reference_and_in_a_protected() {
        let (cipher, _) = recording_cipher().await;
        let address = || ciphertext().path(segment!("users")).path(segment!("email"));
        let keyset = cipher.default_keyset();
        let borrowed = email();
        let by_reference = address()
            .encrypt(&borrowed, &keyset)
            .await
            .expect("a borrowed newtype should encrypt");
        let protected = address()
            .encrypt(Protected::new(email()), &keyset)
            .await
            .expect("a protected newtype should encrypt");

        let opened_by_reference: Email = address()
            .decrypt(by_reference, &cipher)
            .await
            .expect("the ciphertext of a borrow should decrypt");
        let opened_protected: Email = address()
            .decrypt(protected, &cipher)
            .await
            .expect("the ciphertext of a protected newtype should decrypt");

        assert_eq!(
            (opened_by_reference, opened_protected),
            (borrowed, email()),
            "a borrowed newtype and a protected newtype should each decrypt into the `Email`"
        );
    }

    #[tokio::test]
    async fn a_ciphertext_encrypts_a_newtype_over_it_and_a_generic_newtype() {
        let (cipher, _) = recording_cipher().await;
        let address = || ciphertext().path(segment!("users")).path(segment!("email"));
        let keyset = cipher.default_keyset();
        let work = address()
            .encrypt(Work(email()), &keyset)
            .await
            .expect("a newtype over a newtype should encrypt");
        let wrapped = address()
            .encrypt(Wrapper(42u64), &keyset)
            .await
            .expect("a generic newtype over a scalar should encrypt");

        let opened_work: Work = address()
            .decrypt(work, &cipher)
            .await
            .expect("the ciphertext should decrypt into the outer newtype");
        let opened_wrapped: Wrapper<u64> = address()
            .decrypt(wrapped, &cipher)
            .await
            .expect("the ciphertext should decrypt into the generic newtype");

        assert_eq!(
            (opened_work, opened_wrapped),
            (Work(email()), Wrapper(42)),
            "a newtype over a newtype and a generic newtype should each decrypt into itself"
        );
    }

    #[tokio::test]
    async fn what_it_encrypts_decrypts_into_its_inner_type() {
        let (cipher, _) = recording_cipher().await;
        let address = || ciphertext().path(segment!("users")).path(segment!("email"));
        let keyset = cipher.default_keyset();
        let from_the_newtype = address()
            .encrypt(email(), &keyset)
            .await
            .expect("the newtype should encrypt");
        let from_the_inner_type = address()
            .encrypt(String::from(EMAIL), &keyset)
            .await
            .expect("the inner type should encrypt");

        let as_the_inner_type: String = address()
            .decrypt(from_the_newtype, &cipher)
            .await
            .expect("the newtype's ciphertext should decrypt into its inner type");
        let as_the_newtype: Email = address()
            .decrypt(from_the_inner_type, &cipher)
            .await
            .expect("the inner type's ciphertext should decrypt into the newtype");

        assert_eq!(
            (as_the_inner_type, as_the_newtype),
            (String::from(EMAIL), email()),
            "the newtype and its inner type should each decrypt what the other encrypts"
        );
    }

    #[tokio::test]
    async fn the_older_call_encrypts_it() {
        let (cipher, _) = recording_cipher().await;
        let keyset = cipher.default_keyset();
        let encrypted = keyset
            .encrypt(email())
            .await
            .expect("`keyset.encrypt` should encrypt a newtype over a scalar");

        let opened: Email = keyset
            .decrypt(encrypted)
            .await
            .expect("the ciphertext should decrypt into the newtype");

        assert_eq!(
            opened,
            email(),
            "`keyset.decrypt` should give back the `Email` that `keyset.encrypt` encrypts"
        );
    }
}

mod given_a_newtype_over_a_sequence {
    use super::*;

    #[tokio::test]
    async fn a_sequence_encrypts_it() {
        let (cipher, _) = recording_cipher().await;
        let tag = || ciphertext().path(segment!("users")).path(segment!("tags"));
        let encrypted = sequence()
            .each(tag())
            .encrypt(tags(), &cipher.default_keyset())
            .await
            .expect("a newtype over a sequence should encrypt");

        let opened: Tags = sequence()
            .each(tag())
            .decrypt(encrypted, &cipher)
            .await
            .expect("the sequence should decrypt into the newtype");

        assert_eq!(
            opened,
            tags(),
            "the sequence should decrypt back into the `Tags` that it encrypts"
        );
    }

    #[tokio::test]
    async fn what_it_encrypts_decrypts_into_its_inner_type() {
        let (cipher, _) = recording_cipher().await;
        let tag = || ciphertext().path(segment!("users")).path(segment!("tags"));
        let borrowed = tags();
        let encrypted = sequence()
            .each(tag())
            .encrypt(&borrowed, &cipher.default_keyset())
            .await
            .expect("a borrowed newtype over a sequence should encrypt");

        let opened: Vec<String> = sequence()
            .each(tag())
            .decrypt(encrypted, &cipher)
            .await
            .expect("the sequence should decrypt into its inner type");

        assert_eq!(
            opened, borrowed.0,
            "the sequence of a `Tags` should decrypt into the `Vec<String>` inside it"
        );
    }
}

mod given_a_newtype_over_a_struct {
    use super::*;

    fn account() -> Account {
        Account(User {
            email: String::from(EMAIL),
        })
    }

    #[tokio::test]
    async fn a_record_encrypts_it() {
        let (cipher, _) = recording_cipher().await;
        let users = || {
            record()
                .path(segment!("users"))
                .field("email", ciphertext().path(segment!("email")))
        };
        let encrypted = users()
            .encrypt(account(), &cipher.default_keyset())
            .await
            .expect("a newtype over a struct should encrypt");

        let opened: Account = users()
            .decrypt(encrypted, &cipher)
            .await
            .expect("the record should decrypt into the newtype");

        assert_eq!(
            opened,
            account(),
            "the record should decrypt back into the `Account` that it encrypts"
        );
    }
}
