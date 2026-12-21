//! The declarations that the compiler refuses for a path from the caller.
//!
//! The segments of a path are all of one kind. A path that the caller
//! gives is a label. A record and a field of a record take no path from
//! the caller. A declaration takes at most four segments from the caller.
//! `tests/ui/pass/given_paths.rs` has the declarations that compile.
use stack_encrypt::context::{given, label, PathSegment};
use stack_encrypt::encrypt::{ciphertext, record, Declaration as _, RecordDeclaration as _};
use stack_encrypt::segment;

fn main() {
    // A segment in the declaration, then one from the caller.
    let _ = ciphertext()
        .path(segment!("users"))
        .path(label(given::<PathSegment>()));

    // A labelled segment in the declaration, then one from the caller.
    let _ = ciphertext()
        .path(label(segment!("users")))
        .path(label(given::<PathSegment>()));

    // A segment from the caller, then a labelled one in the declaration.
    let _ = ciphertext()
        .path(label(given::<PathSegment>()))
        .path(label(segment!("email")));

    // A segment from the caller that is not a label.
    let _ = ciphertext().path(given::<PathSegment>());

    // The path of a record, from the caller.
    let _ = record().path(label(given::<PathSegment>()));

    // A field with a path from the caller.
    let _ = record()
        .path(label(segment!("users")))
        .field("email", ciphertext().path(label(given::<PathSegment>())));

    // A fifth segment from the caller.
    let _ = ciphertext()
        .path(label(given::<PathSegment>()))
        .path(label(given::<PathSegment>()))
        .path(label(given::<PathSegment>()))
        .path(label(given::<PathSegment>()))
        .path(label(given::<PathSegment>()));
}
