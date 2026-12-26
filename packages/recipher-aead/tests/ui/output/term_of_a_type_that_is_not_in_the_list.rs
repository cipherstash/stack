//! A lookup of a kind of term that the list does not have does not compile.

use recipher_aead::output::{list, Encrypted, HList, Path, Term};

struct EqualityTerm(Vec<u8>);

impl Term for EqualityTerm {
    const KEY: &'static str = "eq";

    fn into_bytes(self) -> Vec<u8> {
        self.0
    }
}

struct MatchTerm(Vec<u8>);

impl Term for MatchTerm {
    const KEY: &'static str = "match";

    fn into_bytes(self) -> Vec<u8> {
        self.0
    }
}

struct OreTerm(Vec<u8>);

impl Term for OreTerm {
    const KEY: &'static str = "ore";

    fn into_bytes(self) -> Vec<u8> {
        self.0
    }
}

fn main() {
    let stored: Encrypted<&str, HList![EqualityTerm, MatchTerm], HList![]> = Encrypted::from_parts(
        "ciphertext",
        Path::empty(),
        list![EqualityTerm(vec![1]), MatchTerm(vec![2])],
        list![],
    );
    let _term: &OreTerm = stored.term();
    let _ = OreTerm(Vec::new()).into_bytes();
}
