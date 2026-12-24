//! A struct or a map that is encrypted as a JSON document: [`AsJson`].

use recipher_aead::plaintext::{AnySink, EncryptRef};
use recipher_aead::SealedNull;
use vitaminc_protected::OpaqueDebug;

use crate::{Encrypt, EncryptNull};

/// Treat this struct or this map as a JSON document.
///
/// A [`json_tree()`](crate::encrypt::json_tree()) takes a
/// `serde_json::Value` at the top of a call. It takes a struct or a map
/// there only inside `AsJson`.
///
/// The declaration walks the value into the document. Each field is a
/// member. Each sequence is an array. Each `String` is a JSON string.
///
/// ```
/// # async fn example() -> Result<(), stack_encrypt::Error> {
/// use stack_encrypt::decrypt::DecryptionDeclaration as _;
/// use stack_encrypt::encrypt::{json_tree, Declaration as _, EncryptionDeclaration as _};
/// use stack_encrypt::{segment, AsJson, Encrypt, StackCipher};
///
/// #[derive(Encrypt)]
/// struct Profile {
///     name: String,
///     tags: Vec<String>,
/// }
///
/// // `with_detected_credentials` reads the credentials from the environment,
/// // or from the profile that `npx stash auth login` writes.
/// # #[cfg(feature = "http")]
/// # async fn with_zerokms() -> Result<(), stack_encrypt::Error> {
/// let cipher = StackCipher::with_detected_credentials().await?;
/// # drop(cipher); Ok(()) }
/// # let cipher = StackCipher::builder().kms(stack_encrypt::kms::FakeDataKeySource::new()).init().await?;
/// let keyset = cipher.default_keyset();
/// let profiles = json_tree().path(segment!("users")).path(segment!("profile"));
///
/// let profile = Profile {
///     name: "Ada".into(),
///     tags: vec!["maths".into()],
/// };
/// let stored = profiles.clone().encrypt(AsJson(profile), &keyset).await?;
///
/// let opened: serde_json::Value = profiles.decrypt(stored, &cipher).await?;
/// assert_eq!(opened["tags"][0], "maths");
/// # Ok(())
/// # }
/// # tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap().block_on(example()).unwrap();
/// ```
///
/// A struct or a map below the top of a call needs no `AsJson`. It is
/// walked into the document as it is: in a field, an element of a
/// sequence, or a member of a struct. `AsJson` there walks as the
/// value inside it, and adds nothing to what is stored.
///
/// The value inside is plaintext. `Debug` does not print it. A walk by
/// value wipes each text and bytes leaf of the value as it goes, as for
/// the value alone.
///
/// The type has no `Clone`, because a copy would be one more plaintext to
/// wipe. It has no `PartialEq`, because `==` would compare plaintext in
/// variable time.
#[derive(OpaqueDebug)]
pub struct AsJson<M>(pub M);

/// The null of the value inside.
impl<M: EncryptNull> EncryptNull for AsJson<M> {
    const SEALED_NULL: SealedNull = M::SEALED_NULL;
}

/// The walk of the value inside.
impl<M: Encrypt> Encrypt for AsJson<M> {
    const DEPTH: Option<usize> = M::DEPTH;

    fn visit<S: AnySink>(self, sink: S) -> Result<S::Ok, S::Error> {
        self.0.visit(sink)
    }
}

/// The walk of a borrow of the value inside. A struct that derives
/// `Encrypt` needs it for each field.
impl<M: EncryptRef> Encrypt for &AsJson<M> {
    const DEPTH: Option<usize> = M::REF_DEPTH;

    fn visit<S: AnySink>(self, sink: S) -> Result<S::Ok, S::Error> {
        self.0.visit_ref(sink)
    }
}
