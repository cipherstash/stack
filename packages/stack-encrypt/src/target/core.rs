//! Canonical execution shared by the cipher-directed and declaration APIs.
use crate::cipher::{bind_keys, open_keyed, KeyedCipherText, PendingStackCipherText};
use crate::cipher::{CipherRef, Request, Responses};
use crate::Pending;
use crate::{Descriptor, Error, KeysetCipher, StackCipher, StackCipherText};
use recipher_aead::{CipherText, Decrypt, Encrypt, IntoAad, IntoContext};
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
    match PendingStackCipherText::plan(source, aad) {
        Ok(tree) => seal_pending(cipher, tree, descriptor).under_context(piece.clone(), piece),
        Err(error) => Pending::ready(cipher, Err(error)),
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
    // Fast path, as in `seal_pending`; `dispatch` is the gate.
    if let Err(e) = descriptor.check() {
        return Pending::ready(cipher, Err(e));
    }
    let requests = retrieve_requests(&tree, &descriptor);
    let piece = context.clone().into_owned();
    let aad = context.into_aad().into_owned();
    Pending::request(cipher, requests, move |responses| {
        let keyed = keyed_from_responses(tree, responses)?;
        open_keyed(keyed, aad)
    })
    .under_context(piece.clone(), piece)
}
pub(crate) fn seal_pending<'a, K>(
    cipher: &'a KeysetCipher<'_, K>,
    tree: PendingStackCipherText,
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
            .take(tree.key_count())
            .collect();
    if known.is_none() {
        requests.push(Request::selected_keyset());
    }
    Pending::request(cipher, requests, move |responses| {
        let keyset_id = match known {
            Some(keyset_id) => keyset_id,
            None => responses.next_keyset()?.id,
        };
        tree.seal_with(keyset_id, responses.drain_generated())
            .map_err(Error::from)
    })
}

/// Retrieve every leaf's data key and bind it onto its leaf, ready for
/// [`open_keyed`].
pub(crate) fn bind_pending<'a, K>(
    cipher_ref: impl Into<CipherRef<'a, K>>,
    ciphertext: StackCipherText,
    descriptor: Descriptor,
) -> Pending<'a, KeyedCipherText, K> {
    let cipher_ref: CipherRef<'a, K> = cipher_ref.into();
    // Fast path, as in `seal_pending`; `dispatch` is the gate.
    if let Err(e) = descriptor.check() {
        return Pending::ready(cipher_ref, Err(e));
    }
    let requests = retrieve_requests(&ciphertext, &descriptor);
    Pending::request(cipher_ref, requests, move |responses| {
        keyed_from_responses(ciphertext, responses)
    })
}

fn keyed_from_responses(
    ciphertext: StackCipherText,
    responses: &mut Responses,
) -> Result<KeyedCipherText, Error> {
    let mut keys = responses.drain_retrieved();
    // Too few keys for the tree, or keys left over once it is bound, both
    // mean `retrieve_requests` and `bind_keys` disagreed about the tree's
    // shape: a composition bug in this module, not a data error — so
    // `ResponseShape`, never `Aead`, which would read as tampering.
    let keyed = bind_keys(ciphertext, &mut keys).map_err(|_| Error::ResponseShape)?;
    if keys.next().is_some() {
        return Err(Error::ResponseShape);
    }
    Ok(keyed)
}

fn retrieve_requests(ciphertext: &StackCipherText, descriptor: &Descriptor) -> Vec<Request> {
    let mut out = Vec::new();
    collect_retrieve_requests(ciphertext, descriptor, &mut out);
    out
}

fn collect_retrieve_requests(
    ciphertext: &StackCipherText,
    descriptor: &Descriptor,
    out: &mut Vec<Request>,
) {
    match ciphertext {
        CipherText::Single(leaf) | CipherText::EmptySequence(leaf) | CipherText::EmptyMap(leaf) => {
            out.push(Request::retrieve_under(
                *leaf.iv(),
                leaf.tag().to_vec(),
                descriptor.clone(),
                leaf.keyset_id(),
            ));
        }
        CipherText::Sequence(items) => {
            for item in items {
                collect_retrieve_requests(item, descriptor, out);
            }
        }
        CipherText::Map(entries) => {
            for (_, value) in entries {
                collect_retrieve_requests(value, descriptor, out);
            }
        }
        CipherText::Passthrough(_) | CipherText::Term(_) | CipherText::Label(_) => {}
    }
}
