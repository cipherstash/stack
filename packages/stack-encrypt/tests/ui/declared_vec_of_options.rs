//! A `Vec` is `sequence().each(..)` of the declaration of its element. A
//! `None` stores nothing, and no declaration stores nothing for an
//! element. So a `Vec` of `Option`s has no declaration: it would seal
//! each `None` as a null.

use stack_encrypt::context::PathSegment;
use stack_encrypt::target::DeclaredTarget;
use stack_encrypt::StackCipherText;

type Column = (PathSegment, (PathSegment, ()));

fn column() {
    let _ = <Vec<Option<StackCipherText>> as DeclaredTarget<Vec<Option<String>>, Column>>::declaration();
}

fn main() {}
