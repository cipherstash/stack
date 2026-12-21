//! Only stack-encrypt implements the traits that contain the declaration
//! of a built-in target. Each has a sealed supertrait. So code outside the
//! crate cannot implement one, even for a type of its own.

use stack_encrypt::cipher::CipherRef;
use stack_encrypt::context::{GivenSegments, PathSegment};
use stack_encrypt::index::{EqualityTerm, TermBytesError};
use stack_encrypt::target::{DeclaredSource, DeclaredTarget, DeclaredTerm};
use stack_encrypt::{Error, KeysetCipher, Pending, StackCipherText};

type Segment = (PathSegment, ());

struct Mine;

// The declaration of a ciphertext under one segment.
type Ciphertext = <StackCipherText as DeclaredTarget<String, Segment>>::Declaration;

impl DeclaredTarget<String, Segment> for Mine {
    type Declaration = Ciphertext;
    type Stored = Mine;

    fn declaration() -> Ciphertext {
        <StackCipherText as DeclaredTarget<String, Segment>>::declaration()
    }

    fn from_stored(stored: Mine) -> Result<Self, Error> {
        Ok(stored)
    }

    fn encrypt_declared<'a, K, V>(
        _: String,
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

impl DeclaredSource<String, Segment> for Mine {
    type Declaration = Ciphertext;
    type Stored = Mine;

    fn declaration() -> Ciphertext {
        <StackCipherText as DeclaredTarget<String, Segment>>::declaration()
    }

    fn into_stored<V>(self, _: V) -> Result<Mine, Error>
    where
        V: GivenSegments<Segment> + Clone,
    {
        Ok(self)
    }

    fn decrypt_declared<'a, K, V>(
        self,
        _: impl Into<CipherRef<'a, K>>,
        _: V,
    ) -> Pending<'a, String, K>
    where
        K: 'a,
        V: GivenSegments<Segment> + Clone,
    {
        unimplemented!()
    }
}

// The index of an equality term. `Mine` claims to be an equality term.
type Index = <EqualityTerm as DeclaredTerm>::Index;

impl DeclaredTerm for Mine {
    type Index = Index;

    fn index() -> Index {
        EqualityTerm::index()
    }

    fn from_term_bytes(_: Vec<u8>) -> Result<Self, TermBytesError> {
        Ok(Mine)
    }

    fn into_term_bytes(self) -> Vec<u8> {
        Vec::new()
    }
}

fn main() {}
