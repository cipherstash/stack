//! Canonical execution shared by the cipher-directed and declaration APIs.
use super::{CipherRef, Pending, Request};
use crate::cipher::{open_tree, seal_tree};
use crate::{Descriptor, Error, KeysetCipher, StackCipher, StackCipherText};
use vitaminc_aead::seal::leaves;
use vitaminc_aead::shape::Root;
use vitaminc_aead::{
    Context, Decrypt, Encrypt, EncryptSink, IntoAad, IntoContext, Node, Plaintext, Unspecified,
};
use vitaminc_protected::NonEmpty;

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

/// Seal `source` into the native tree. It is consumed, as Vitamin C's
/// by-value [`Encrypt`] walk consumes it: a caller holding only a borrow
/// clones before it gets here (see [`ConsumeSource`](super::ConsumeSource)),
/// and one holding the value hands it over without a copy. The walk happens
/// here, before any request exists, so the pending holds only the planned
/// leaves.
pub(crate) fn encrypt_native<'a, 'c, S: Encrypt, K, T: IntoContext<'c>>(
    source: S,
    cipher: &'a KeysetCipher<'_, K>,
    context: NonEmpty<T>,
) -> Pending<'a, StackCipherText, K> {
    encrypt_opaque(source, cipher, context)
}
/// The opening half of [`encrypt_native`]; the context is nonempty.
pub(crate) fn open_native<'a, 'c, P: Decrypt + Send + 'static, K, T: IntoContext<'c>>(
    tree: StackCipherText,
    cipher: &'a StackCipher<K>,
    context: NonEmpty<T>,
) -> Pending<'a, P, K> {
    open_opaque(tree, cipher, context)
}
/// [`encrypt_native`] for the opaque scalar operation, whose context may
/// be empty. Mapping its encrypted output preserves that policy. Structural
/// target operations use `encrypt_native` and retain its nonempty requirement.
///
/// A refused context drops `source` as it is. Every caller passes a borrow,
/// or checks the context first ([`ciphertext`](super::ciphertext) does), so
/// no plaintext copy reaches that path.
pub(crate) fn encrypt_opaque<'a, 'c, S: Encrypt, K, T: IntoContext<'c>>(
    source: S,
    cipher: &'a KeysetCipher<'_, K>,
    context: T,
) -> Pending<'a, StackCipherText, K> {
    let context = context.into_context();
    let descriptor = Descriptor::from_piece(&context);
    if let Err(error) = descriptor.check() {
        return Pending::failed(cipher, error);
    }
    let piece = context.clone().into_owned();
    let aad = context.into_aad().into_owned();
    // The one walk of the value. It stages the value for encryption:
    // nothing is sealed, and the sink holds no context.
    match source.visit(EncryptSink::<Root, Unspecified>::new()) {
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
/// Seal a walked value: one data key for each leaf, all generated in one
/// request under `descriptor`, then every leaf sealed in one pass under the
/// AAD its place derives from `aad`.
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
        let mut sealing_keys = responses.drain_generated();
        seal_tree(tree, &aad, keyset_id, &mut sealing_keys).map_err(Error::from)
    })
}

/// Open a stored value into `T`: every leaf's data key retrieved in one
/// request under `descriptor`, then every leaf opened in one pass under the
/// AAD its place derives from `aad`.
pub(crate) fn open_pending<'a, T: Decrypt + 'a, K>(
    cipher_ref: impl Into<CipherRef<'a, K>>,
    tree: StackCipherText,
    aad: Context<'static>,
    descriptor: Descriptor,
) -> Pending<'a, T, K> {
    let cipher_ref: CipherRef<'a, K> = cipher_ref.into();
    // Fast path, as in `seal_pending`; `dispatch` is the gate.
    if let Err(e) = descriptor.check() {
        return Pending::failed(cipher_ref, e);
    }
    let requests = retrieve_requests(&tree, &descriptor);
    Pending::request(cipher_ref, requests, move |responses| {
        open_tree(tree, &aad, &mut responses.drain_retrieved())
    })
}

/// One request for each leaf's data key, in the order vitaminc visits the
/// leaves when it opens them.
pub(crate) fn retrieve_requests(tree: &StackCipherText, descriptor: &Descriptor) -> Vec<Request> {
    leaves(tree)
        .into_iter()
        .map(|leaf: &crate::SealedValue| {
            Request::retrieve_under(
                *leaf.iv(),
                leaf.tag().to_vec(),
                descriptor.clone(),
                leaf.keyset_id(),
            )
        })
        .collect()
}
