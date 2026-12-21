//! A ciphertext with terms has a declaration only when each operator has
//! one index at most. Two order terms answer the same operators, and two
//! equality terms answer `op::Eq` twice. Neither has a declaration.

use stack_encrypt::context::PathSegment;
use stack_encrypt::index::{EqualityTerm, OpeTerm, OreTerm};
use stack_encrypt::target::{DeclaredTarget, Encrypted};

type Column = (PathSegment, (PathSegment, ()));

fn two_order_terms() {
    let _ = <Encrypted<(OreTerm<u32>, OpeTerm<u32>)> as DeclaredTarget<u32, Column>>::declaration();
}

fn two_equality_terms() {
    let _ = <Encrypted<(EqualityTerm, EqualityTerm)> as DeclaredTarget<String, Column>>::declaration();
}

/// The two order terms come first, so the last index alone breaks no
/// rule. The declaration still has none.
fn two_order_terms_before_another() {
    let _ = <Encrypted<(OreTerm<u32>, OpeTerm<u32>, EqualityTerm)> as DeclaredTarget<u32, Column>>::declaration();
}

fn main() {}
