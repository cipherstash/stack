//! Each kind of value that a label takes, and a partition and a bind of
//! the caller's own type that are not labels.
//!
//! `tests/ui/label_value_with_no_form.rs` has the labels that the compiler
//! refuses.
use std::borrow::Cow;

use stack_encrypt::context::{given, label, TenantId, UniqueId};
use stack_encrypt::decrypt::DecryptionDeclaration;
use stack_encrypt::encrypt::{ciphertext, Declaration as _, EncryptionDeclaration};
use stack_encrypt::{nonempty, segment, ContextPiece, IntoContext, IntoNonEmpty as _, MaybeEmpty, NonEmpty};

/// A declaration that can encrypt and decrypt, with no value from the
/// caller.
fn runs(
    _: impl EncryptionDeclaration<GivenPartitions = (), GivenBinds = (), GivenPaths = ()> + DecryptionDeclaration<DecryptPartitions = (), DecryptBinds = ()>,
) {
}

/// A declaration that can encrypt and decrypt.
fn runs_with_given(_: impl EncryptionDeclaration + DecryptionDeclaration) {}

/// `value` as a non-empty value.
fn proof<T: MaybeEmpty>(value: T) -> NonEmpty<T> {
    NonEmpty::new(value).ok().expect("the value is not empty")
}

/// A region of the caller's own.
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

fn main() {
    let users = || ciphertext().path(segment!("users"));

    // Each integer.
    runs(users().partition(label(TenantId(7u8))).bind(label(UniqueId(7u16))));
    runs(users().partition(label(TenantId(7u32))).bind(label(UniqueId(7u64))));
    runs(users().partition(label(TenantId(7u128))).bind(label(UniqueId(-7i8))));
    runs(users().partition(label(TenantId(-7i16))).bind(label(UniqueId(-7i32))));
    runs(users().partition(label(TenantId(-7i64))).bind(label(UniqueId(-7i128))));

    // An integer in a `NonEmpty`.
    runs(users().partition(label(TenantId(42u64.into_non_empty()))));

    // Text in a `NonEmpty`.
    runs(users().partition(label(TenantId(nonempty!("acme")))));
    runs(users().bind(label(UniqueId(proof(String::from("acme"))))));

    // Bytes in a `NonEmpty`.
    let bytes: &'static [u8] = &[1, 2, 3];
    runs(users().partition(label(TenantId(proof(bytes)))));
    runs(users().partition(label(TenantId(proof(vec![1u8, 2, 3])))));
    runs(users().partition(label(TenantId(proof(Cow::Borrowed(bytes))))));
    runs(users().bind(label(UniqueId(proof([1u8, 2, 3])))));
    runs(users().bind(label(UniqueId(proof(&[1u8, 2, 3])))));

    // A value read from data.
    let tenant: stack_encrypt::dynamic::DynamicValue =
        serde_json::from_str("42").expect("a JSON number is a value");
    runs(users().partition(label(TenantId(tenant))));

    // Each kind, given by the caller.
    runs_with_given(users().partition(label(given::<TenantId<u64>>())));
    runs_with_given(users().partition(label(given::<TenantId<NonEmpty<u64>>>())));
    runs_with_given(users().partition(label(given::<TenantId<NonEmpty<&'static str>>>())));
    runs_with_given(users().partition(label(given::<TenantId<NonEmpty<String>>>())));
    runs_with_given(users().bind(label(given::<UniqueId<NonEmpty<&'static [u8]>>>())));
    runs_with_given(users().bind(label(given::<UniqueId<NonEmpty<Vec<u8>>>>())));
    runs_with_given(users().bind(label(given::<UniqueId<NonEmpty<Cow<'static, [u8]>>>>())));
    runs_with_given(users().bind(label(given::<UniqueId<NonEmpty<[u8; 3]>>>())));
    runs_with_given(users().bind(label(given::<UniqueId<NonEmpty<&'static [u8; 3]>>>())));
    runs_with_given(users().partition(label(given::<TenantId<stack_encrypt::dynamic::DynamicValue>>())));
    runs_with_given(users().bind(label(given::<UniqueId<stack_encrypt::dynamic::DynamicValue>>())));

    // A partition and a bind of the caller's own type that are not labels.
    runs(users().partition(TenantId(proof(Region))).bind(UniqueId(proof(Region))));
    runs_with_given(users().partition(given::<TenantId<NonEmpty<Region>>>()));
    runs_with_given(users().bind(given::<UniqueId<NonEmpty<Region>>>()));
}
