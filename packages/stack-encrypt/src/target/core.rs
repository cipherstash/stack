//! Canonical execution shared by the cipher-directed and declaration APIs.
use crate::cipher::{open_plaintext, open_tree, seal_tree, CipherRef, Request};
use crate::Pending;
use crate::{Descriptor, Error, KeysetCipher, StackCipher, StackCipherText};
use recipher_aead::seal::{check_shape, leaves};
use recipher_aead::{
    Context, Decrypt, Encrypt, IntoAad, IntoContext, Node, Plaintext, Unspecified,
};

/// Internal term operation. It is deliberately inaccessible to target authors.
///
/// `S` is what the operation is handed, by value: the PRF and ORE schemes
/// consume their input, so a term that needs the plaintext takes it, and one
/// that only reads it (a match term) is handed a reference as its `S`.
pub(crate) trait Term<S, K, Ctx>: Sized {
    fn encrypt_from<'a>(
        source: S,
        cipher: &'a KeysetCipher<'_, K>,
        context: Ctx,
    ) -> Pending<'a, Self, K>
    where
        Self: 'a;
}

/// Seal `source` under the context, which may be empty.
///
/// The walk of `source` stages the value for encryption. It seals nothing
/// and uses no context. The context is applied when the staged value is
/// sealed.
///
/// The context is checked before anything else. When it is refused, an
/// owned `source` is still walked into a staged value. The staged value
/// wipes its plaintext when it is dropped. So a refusal never frees a plaintext
/// without wiping it. A borrowed `source` is walked the same way, and the
/// caller keeps the value it lent.
pub(crate) fn encrypt_opaque<'a, 'c, S: Encrypt, K, T: IntoContext<'c>>(
    source: S,
    cipher: &'a KeysetCipher<'_, K>,
    context: T,
) -> Pending<'a, StackCipherText, K> {
    let context = context.into_context();
    let descriptor = Descriptor::from_piece(&context);
    if let Err(error) = descriptor.check() {
        // Dropping the staged value wipes its leaves.
        drop(recipher_aead::plan::<_, Unspecified>(source));
        return Pending::failed(cipher, error);
    }
    let piece = context.clone().into_owned();
    let aad = context.into_aad().into_owned();
    // A value the walk refuses (a map with a repeated key, a container
    // whose every child is a passthrough, a nesting deeper than the
    // transport carries) is `Aead`, as it is when it is sealed in one step.
    match recipher_aead::plan::<_, Unspecified>(source) {
        Ok(tree) => seal_pending(cipher, tree, aad, descriptor).under_context(piece.clone(), piece),
        Err(_) => Pending::ready(cipher, Err(Error::Aead)),
    }
}
/// The opening half of [`encrypt_opaque`].
pub(crate) fn open_opaque<'a, 'c, P: Decrypt + Send + 'static, K, T: IntoContext<'c>>(
    tree: StackCipherText,
    cipher: &'a StackCipher<K>,
    context: T,
) -> Pending<'a, P, K> {
    let context = context.into_context();
    let descriptor = Descriptor::from_piece(&context);
    let piece = context.clone().into_owned();
    let aad = context.into_aad().into_owned();
    open_pending(cipher, tree, aad, descriptor).under_context(piece.clone(), piece)
}

/// Seal a staged value. One request under `descriptor` generates a data
/// key for each leaf. Then one pass seals every leaf under the AAD its
/// place derives from `aad`.
pub(crate) fn seal_pending<'a, K>(
    cipher: &'a KeysetCipher<'_, K>,
    tree: Node<Plaintext>,
    aad: Context<'static>,
    descriptor: Descriptor,
) -> Pending<'a, StackCipherText, K> {
    // Fast path: refuse an over-long descriptor before a single request
    // exists, not after one per leaf has been built. `dispatch` is the gate
    // proper, and checks every request's descriptor.
    if let Err(e) = descriptor.check() {
        return Pending::ready(cipher, Err(e));
    }
    // The id every sealed leaf carries. A keyset that is not loaded yet
    // may have none to give here: the pending asks for the keyset,
    // and reads its id when it settles.
    let known = cipher.loaded_state().map(|keyset| keyset.id);
    let mut requests: Vec<Request> =
        std::iter::repeat_with(|| Request::generate_under(descriptor.clone()))
            .take(tree.leaf_count())
            .collect();
    if known.is_none() {
        requests.push(Request::selected_keyset());
    }
    Pending::request(cipher, requests, move |responses| {
        let keyset_id = match known {
            Some(keyset_id) => keyset_id,
            None => responses.next_keyset()?.id,
        };
        seal_tree(tree, &aad, keyset_id, &mut responses.drain_generated()).map_err(Error::from)
    })
}

/// Open an encrypted value into `T`. One request under `descriptor`
/// retrieves every leaf's data key. Then one pass opens every leaf under
/// the AAD its place derives from `aad`.
pub(crate) fn open_pending<'a, T: Decrypt + 'a, K>(
    cipher_ref: impl Into<CipherRef<'a, K>>,
    tree: StackCipherText,
    aad: Context<'static>,
    descriptor: Descriptor,
) -> Pending<'a, T, K> {
    let cipher_ref: CipherRef<'a, K> = cipher_ref.into();
    match opening_requests(&tree, &descriptor) {
        Ok(requests) => Pending::request(cipher_ref, requests, move |responses| {
            open_tree(tree, &aad, &mut responses.drain_retrieved())
        }),
        Err(error) => Pending::failed(cipher_ref, error),
    }
}

/// Open an encrypted value into its plaintext. The requests and the
/// refusals are those of [`open_pending`]. Nothing has read the plaintext
/// when the pending settles.
pub(crate) fn open_plaintext_pending<'a, K>(
    cipher_ref: impl Into<CipherRef<'a, K>>,
    tree: StackCipherText,
    aad: Context<'static>,
    descriptor: Descriptor,
) -> Pending<'a, Node<Plaintext>, K> {
    let cipher_ref: CipherRef<'a, K> = cipher_ref.into();
    match opening_requests(&tree, &descriptor) {
        Ok(requests) => Pending::request(cipher_ref, requests, move |responses| {
            open_plaintext(tree, &aad, &mut responses.drain_retrieved())
        }),
        Err(error) => Pending::failed(cipher_ref, error),
    }
}

/// The key requests that open `tree` under `descriptor`, or why the tree
/// is not opened.
fn opening_requests(
    tree: &StackCipherText,
    descriptor: &Descriptor,
) -> Result<Vec<Request>, Error> {
    // Fast path, as in `seal_pending`; `dispatch` is the gate.
    descriptor.check()?;
    // A malformed tree is refused here, before a key is requested for any
    // of its leaves. `open_tree` would refuse it too, but only once the
    // keys had come back.
    if check_shape(tree).is_err() {
        return Err(Error::Aead);
    }
    Ok(retrieve_requests(tree, descriptor))
}

/// One request for each leaf's data key, in the order the leaves are
/// opened in.
fn retrieve_requests(tree: &StackCipherText, descriptor: &Descriptor) -> Vec<Request> {
    leaves(tree)
        .into_iter()
        .map(|leaf| {
            Request::retrieve_under(
                *leaf.iv(),
                leaf.tag().to_vec(),
                descriptor.clone(),
                leaf.keyset_id(),
            )
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::Arc;

    use recipher_aead::plaintext::AnySink;
    use recipher_aead::Encrypt;
    use stack_kms::FakeDataKeySource;

    use crate::{Descriptor, Error, StackCipher};

    /// A source that records whether it was walked. An owned plaintext is
    /// wiped by its walk, so a source that is never walked is freed with
    /// its plaintext still in it.
    struct Walked(Arc<AtomicBool>);

    impl Encrypt for Walked {
        fn visit<S: AnySink>(self, sink: S) -> Result<S::Ok, S::Error> {
            self.0.store(true, Ordering::SeqCst);
            "secret".visit(sink)
        }
    }

    impl crate::EncryptNull for Walked {}

    #[tokio::test]
    async fn a_refused_context_still_walks_an_owned_source() {
        let cipher = StackCipher::builder()
            .kms(FakeDataKeySource::new())
            .init()
            .await
            .unwrap();
        let keyset = cipher.default_keyset();
        let walked = Arc::new(AtomicBool::new(false));
        let context = "a".repeat(Descriptor::MAX_LEN + 1);
        let refused = keyset
            .encrypt_tree(Walked(Arc::clone(&walked)), context.as_str())
            .await;
        assert!(
            matches!(refused, Err(Error::DescriptorTooLong { .. })),
            "an over-long context is refused"
        );
        assert!(
            walked.load(Ordering::SeqCst),
            "the refused source was walked, so its plaintext was wiped"
        );
    }
}
