//! A typed output gives a term only of a kind in its list. A declaration
//! with no order index has no order term to read.
use stack_encrypt::index::{EqualityTerm, MatchTerms, OreTerm};
use stack_encrypt::encrypt::MatchIndex;
use stack_encrypt::output::{Encrypted, HList, HNil};

fn read(stored: Encrypted<String, HList![EqualityTerm, MatchTerms<MatchIndex>], HNil>) {
    let _: &OreTerm<String> = stored.term();
}

fn main() {}
