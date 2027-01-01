//! A lookup of a kind of term that the list does not have does not compile.

use recipher_aead::output::{list, Encrypted, HList, Path, Term};

struct EqualityTerm;

impl Term for EqualityTerm {}

struct MatchTerm;

impl Term for MatchTerm {}

struct OreTerm;

impl Term for OreTerm {}

fn main() {
    let stored: Encrypted<&str, HList![EqualityTerm, MatchTerm], HList![]> = Encrypted::from_parts(
        "ciphertext",
        Path::empty(),
        list![EqualityTerm, MatchTerm],
        list![],
    );
    let _term: &OreTerm = stored.term();
    let _ = OreTerm;
}
