//! A path segment is any text that is not empty.
//!
//! The key descriptor prints some of these segments as `b64:` and the
//! base64 of the text. A segment does not have to be text that the
//! descriptor prints as it is. `tests/ui/segment_misuse.rs` has what
//! `segment!` refuses.
use stack_encrypt::context::label;
use stack_encrypt::decrypt::DecryptionDeclaration;
use stack_encrypt::encrypt::{ciphertext, Declaration as _, EncryptionDeclaration};
use stack_encrypt::segment;

/// A declaration that can encrypt and decrypt.
fn runs(
    _: impl EncryptionDeclaration<GivenPartitions = (), GivenBinds = ()> + DecryptionDeclaration<DecryptPartitions = (), DecryptBinds = ()>,
) {
}

fn main() {
    // A segment that begins with a digit.
    runs(ciphertext().path(segment!("users")).path(segment!("2fa_secret")));

    // A segment with the separator of the descriptor.
    runs(ciphertext().path(segment!("a/b")));

    // A segment with a space and parentheses.
    runs(ciphertext().path(segment!("users (old)")));

    // A segment that begins with `-`, and one that begins with `b64:`.
    runs(ciphertext().path(segment!("-1")).path(segment!("b64:dXNlcnM")));

    // A labelled path with such a segment.
    runs(
        ciphertext()
            .path(label(segment!("users")))
            .path(label(segment!("2fa_secret"))),
    );
}
