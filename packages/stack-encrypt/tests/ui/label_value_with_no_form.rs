//! A label takes a value whose type has a form beside the ciphertext.
//!
//! Encryption writes the value of a label beside the ciphertext. An
//! integer, and text or bytes in a `NonEmpty`, have a form there. A type
//! of the caller's own does not compile as the value of a labelled
//! partition or bind, in the declaration or `given`.
//!
//! `tests/ui/pass/label_values.rs` has the values that compile. It also
//! has a partition and a bind of the caller's own type that are not
//! labels.
use stack_encrypt::context::{given, label, TenantId, UniqueId};
use stack_encrypt::encrypt::{ciphertext, Declaration as _};
use stack_encrypt::{segment, ContextPiece, IntoContext, MaybeEmpty, NonEmpty};

/// A region of the caller's own. The context of a region is text. The
/// compiler cannot tell that from the type.
struct Region;

impl IntoContext<'static> for Region {
    fn into_context(self) -> ContextPiece<'static> {
        ContextPiece::Text("eu".into())
    }
}

impl MaybeEmpty for Region {
    fn is_empty(&self) -> bool {
        false
    }
}

fn region() -> NonEmpty<Region> {
    NonEmpty::new(Region).expect("a region is not empty")
}

fn main() {
    // A labelled partition in the declaration.
    let _ = ciphertext()
        .path(segment!("users"))
        .partition(label(TenantId(region())));

    // A labelled partition that the caller gives.
    let _ = ciphertext()
        .path(segment!("users"))
        .partition(label(given::<TenantId<NonEmpty<Region>>>()));

    // A labelled bind in the declaration.
    let _ = ciphertext()
        .path(segment!("users"))
        .bind(label(UniqueId(region())));

    // A labelled bind that the caller gives.
    let _ = ciphertext()
        .path(segment!("users"))
        .bind(label(given::<UniqueId<NonEmpty<Region>>>()));
}
