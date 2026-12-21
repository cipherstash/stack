//! The traits that contain the declaration of a built-in target are sealed
//! for each built-in target too. Code outside the crate cannot add a source
//! to a target of the crate, even a source of its own.

use stack_encrypt::cipher::CipherRef;
use stack_encrypt::context::{GivenSegments, PathSegment};
use stack_encrypt::index::json::{JsonDocument, JsonOptions, JsonPlaintext};
use stack_encrypt::index::EqualityTerm;
use stack_encrypt::target::{DeclaredJsonTarget, DeclaredSource, DeclaredTarget, Encrypted};
use stack_encrypt::{Error, KeysetCipher, Pending, StackCipherText};

type Segment = (PathSegment, ());

struct Mine;

// The declaration of a ciphertext under one segment.
type Ciphertext = <StackCipherText as DeclaredTarget<String, Segment>>::Declaration;

/// A target of the crate, encrypted from `Mine`.
macro_rules! declared_target_from_mine {
    ($target:ty) => {
        impl DeclaredTarget<Mine, Segment> for $target {
            type Declaration = Ciphertext;
            type Stored = StackCipherText;

            fn declaration() -> Ciphertext {
                <StackCipherText as DeclaredTarget<String, Segment>>::declaration()
            }

            fn from_stored(_: StackCipherText) -> Result<Self, Error> {
                unimplemented!()
            }

            fn encrypt_declared<'a, K, V>(
                _: Mine,
                _: &'a KeysetCipher<'_, K>,
                _: V,
            ) -> Pending<'a, Self, K>
            where
                K: 'static,
                V: GivenSegments<Segment>,
            {
                unimplemented!()
            }
        }
    };
}

/// A target of the crate, decrypted into `Mine`.
macro_rules! declared_source_into_mine {
    ($target:ty) => {
        impl DeclaredSource<Mine, Segment> for $target {
            type Declaration = Ciphertext;
            type Stored = StackCipherText;

            fn declaration() -> Ciphertext {
                <StackCipherText as DeclaredTarget<String, Segment>>::declaration()
            }

            fn into_stored<V>(self, _: V) -> Result<StackCipherText, Error>
            where
                V: GivenSegments<Segment> + Clone,
            {
                unimplemented!()
            }

            fn decrypt_declared<'a, K, V>(
                self,
                _: impl Into<CipherRef<'a, K>>,
                _: V,
            ) -> Pending<'a, Mine, K>
            where
                K: 'a,
                V: GivenSegments<Segment> + Clone,
            {
                unimplemented!()
            }
        }
    };
}

// `Mine` is not an `Option` or a `Vec`.
declared_target_from_mine!(Option<StackCipherText>);
declared_target_from_mine!(Vec<StackCipherText>);

// A ciphertext does not open into `Mine`, and a term does not open at all.
declared_source_into_mine!(StackCipherText);
declared_source_into_mine!(EqualityTerm);
declared_source_into_mine!(Encrypted<EqualityTerm>);
declared_source_into_mine!(Option<StackCipherText>);
declared_source_into_mine!(Vec<StackCipherText>);

// The declaration of a JSON document under one segment.
type Document = <JsonDocument as DeclaredTarget<JsonPlaintext, Segment>>::Declaration;

// A JSON document is not encrypted from `Mine`, under any options.
impl DeclaredJsonTarget<Mine, Segment> for JsonDocument {
    fn json_declaration(_: JsonOptions) -> Document {
        <JsonDocument as DeclaredTarget<JsonPlaintext, Segment>>::declaration()
    }

    fn encrypt_json_declared<'a, K, V>(
        _: Mine,
        _: &'a KeysetCipher<'_, K>,
        _: V,
        _: JsonOptions,
    ) -> Pending<'a, Self, K>
    where
        K: 'static,
        V: GivenSegments<Segment>,
    {
        unimplemented!()
    }
}

fn main() {}
