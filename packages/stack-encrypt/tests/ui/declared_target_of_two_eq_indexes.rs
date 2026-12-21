//! An order index of an integer answers `op::Eq`, as the equality index
//! does. A declaration has one index for each operator. So an `Encrypted`
//! of the equality term and the order term of an integer has no
//! declaration. The order term of text answers no `op::Eq`, so it has one.

use stack_encrypt::context::PathSegment;
use stack_encrypt::index::{EqualityTerm, OreTerm};
use stack_encrypt::target::{DeclaredTarget, Encrypted};

type Segment = (PathSegment, ());

fn declaration<T: DeclaredTarget<S, Segment>, S>() -> T::Declaration {
    T::declaration()
}

fn main() {
    // The order term of text answers no `op::Eq`, so this compiles.
    let _ = declaration::<Encrypted<(EqualityTerm, OreTerm<String>)>, &str>();
    // The order term of an integer answers `op::Eq`, so this does not.
    let _ = declaration::<Encrypted<(EqualityTerm, OreTerm<u32>)>, u32>();
}
