//! The ZeroKMS work a [`Pending`](super::Pending) carries, and the responses
//! it settles against.
//!
//! A [`Request`] is one unit of work — "generate a data key", "re-derive the
//! data key identified by this `iv` + `tag`". Requests accumulate as pendings
//! are combined, and awaiting the combined [`Pending`](super::Pending) turns
//! the whole accumulated list into **one** ZeroKMS call per kind.
//! [`Responses`] is what comes back: one queue per kind, in request order.
//!
//! The two halves are deliberately dumb — no I/O, no cipher, no futures — so
//! the response-scoping rules that keep one fulfilment from consuming a
//! sibling's key material are unit-testable on their own.

use crate::context::AeadContext;
use std::sync::Arc;

use stack_kms::{DataKey, DataKeyWithTag, Iv};
use uuid::Uuid;
use vitaminc_protected::OpaqueDebug;

use crate::cipher::keyset::KeysetState;
use crate::{Descriptor, Error};

/// One unit of ZeroKMS work a [`Pending`](super::Pending) needs:
/// constructible, otherwise opaque, so new request kinds (a PRF derivation, a
/// keyset override, a keyset's index key) can be added without breaking
/// implementations.
///
/// `Debug` ([`OpaqueDebug`]) shows the kind of the request, its descriptor,
/// and its keyset. The `iv` and the `tag` of a retrieve request are masked:
/// with the descriptor, they are what ZeroKMS needs to give the data key.
#[derive(Clone, OpaqueDebug)]
pub struct Request(#[non_sensitive] RequestKind);

/// The kind of a [`Request`], with what each kind needs. `Debug`
/// ([`OpaqueDebug`]) masks the `iv` and the `tag`.
#[derive(Clone, OpaqueDebug)]
pub(super) enum RequestKind {
    /// Generate one fresh data key under the pending's keyset, bound to
    /// `descriptor`.
    GenerateDataKey {
        #[non_sensitive]
        descriptor: Descriptor,
    },
    /// Re-derive the data key identified by `iv` + `tag`, under the
    /// `descriptor` it was generated with, from the keyset it was minted
    /// under.
    RetrieveDataKey {
        iv: Iv,
        tag: Vec<u8>,
        #[non_sensitive]
        descriptor: Descriptor,
        #[non_sensitive]
        keyset_id: Uuid,
    },
    /// The loaded state of the keyset `keyset_id`, its index-key PRF: from
    /// the cipher's keyset cache, or loaded from ZeroKMS and cached on a
    /// miss, as [`StackCipher::keyset`](crate::StackCipher::keyset) loads
    /// one.
    ///
    /// A request kind rather than a call: opening a JSON document whose
    /// root is open derives the root's token under the keyset's PRF, and
    /// that open runs inside a pending's fulfilment, after dispatch, with
    /// no way to await a ZeroKMS round trip of its own. Dispatch is the one
    /// place a pending reaches ZeroKMS, so the keyset is asked for as a
    /// request and answered beside the document's data key.
    LoadKeyset {
        #[non_sensitive]
        keyset_id: Uuid,
    },
    /// The loaded state of the keyset the pending works under, asked for
    /// by a pending that was built before the cipher had loaded that
    /// keyset. Settling the pending loads the keyset and replaces this
    /// with [`LoadKeyset`](Self::LoadKeyset) for its id, so dispatch never
    /// sees it.
    SelectedKeyset,
}

impl Request {
    /// Request one fresh data key (encrypt side), minted under `context`.
    ///
    /// The [`Descriptor`] is rendered here rather than supplied, so a request
    /// cannot carry a descriptor that disagrees with its own `context`.
    /// ZeroKMS HMACs the descriptor into the key `tag`, so the key
    /// re-derives only under the same one. What this does
    /// not relate is the request to the leaf sealed with the key: a
    /// [`SealedValue`](crate::SealedValue) is still assembled from raw parts
    /// at the extension point, and its AEAD context is the caller's to keep
    /// in agreement with this one.
    ///
    /// A descriptor is rendered from the context's parts, so the context
    /// need only convert into an [`AeadContext`]: any `IntoContext` type a
    /// [`StackCipherText`](crate::StackCipherText) seals under can request
    /// the key it seals with, and a [`CallerContext`](crate::context::CallerContext)
    /// converts as it is.
    pub fn generate_data_key(context: impl Into<AeadContext>) -> Self {
        Self::generate_under(Descriptor::of(context.into()))
    }

    /// Request re-derivation of the data key identified by `iv` + `tag`
    /// (decrypt side), under `context` — which must be the one the key was
    /// generated under, or ZeroKMS refuses — from `keyset_id`, the keyset it
    /// was minted under (a [`SealedValue`] carries it).
    ///
    /// [`SealedValue`]: crate::SealedValue
    pub fn retrieve_data_key(
        iv: Iv,
        tag: Vec<u8>,
        context: impl Into<AeadContext>,
        keyset_id: Uuid,
    ) -> Self {
        Self::retrieve_under(iv, tag, Descriptor::of(context.into()), keyset_id)
    }

    /// [`generate_data_key`](Self::generate_data_key) over a descriptor that
    /// has already been rendered.
    ///
    /// Crate-internal: the batching paths derive one descriptor from one
    /// context and reuse it across every leaf of a tree, and re-rendering it
    /// per request would cost a context encoding per leaf. The public
    /// constructor takes the context so that a request's descriptor and the
    /// context it was asked for under cannot disagree.
    pub(crate) fn generate_under(descriptor: Descriptor) -> Self {
        Self(RequestKind::GenerateDataKey { descriptor })
    }

    /// [`retrieve_data_key`](Self::retrieve_data_key) over an already
    /// rendered descriptor. Crate-internal, as
    /// [`generate_under`](Self::generate_under).
    pub(crate) fn retrieve_under(
        iv: Iv,
        tag: Vec<u8>,
        descriptor: Descriptor,
        keyset_id: Uuid,
    ) -> Self {
        Self(RequestKind::RetrieveDataKey {
            iv,
            tag,
            descriptor,
            keyset_id,
        })
    }

    /// Request the loaded state of the keyset `keyset_id` (crate-internal:
    /// the state holds the keyset's index-key PRF, which never leaves the
    /// crate).
    pub(crate) fn load_keyset(keyset_id: Uuid) -> Self {
        Self(RequestKind::LoadKeyset { keyset_id })
    }

    /// Request the loaded state of the keyset the pending works under,
    /// for a pending built through a keyset that the cipher had not loaded
    /// yet. Settling the pending loads the keyset and turns this into
    /// [`load_keyset`](Self::load_keyset) for its id
    /// ([`resolve_selected_keyset`](Self::resolve_selected_keyset)).
    pub(crate) fn selected_keyset() -> Self {
        Self(RequestKind::SelectedKeyset)
    }

    /// Whether this asks for the pending's keyset before its id is known.
    pub(super) fn is_selected_keyset(&self) -> bool {
        matches!(self.0, RequestKind::SelectedKeyset)
    }

    /// Name the pending's keyset by its id, `keyset_id`, once it is
    /// loaded. Every other request is left as it is.
    pub(super) fn resolve_selected_keyset(&mut self, keyset_id: Uuid) {
        if self.is_selected_keyset() {
            self.0 = RequestKind::LoadKeyset { keyset_id };
        }
    }

    /// Whether this needs the pending to work under a keyset: it mints a
    /// data key under it, or it asks for its loaded state.
    pub(super) fn needs_keyset(&self) -> bool {
        matches!(
            self.0,
            RequestKind::GenerateDataKey { .. } | RequestKind::SelectedKeyset
        )
    }

    /// Consume the request, yielding what it asks for.
    pub(super) fn into_kind(self) -> RequestKind {
        self.0
    }

    /// The keyset a retrieve or keyset request names; `None` for a generate
    /// request, which mints under the pending's keyset, and for a request
    /// for the pending's own keyset, whose id may not be known yet.
    pub(super) fn retrieve_keyset(&self) -> Option<Uuid> {
        match &self.0 {
            RequestKind::GenerateDataKey { .. } | RequestKind::SelectedKeyset => None,
            RequestKind::RetrieveDataKey { keyset_id, .. }
            | RequestKind::LoadKeyset { keyset_id } => Some(*keyset_id),
        }
    }
}

/// How many requests of each kind `requests` holds, as
/// `(generate, retrieve, keyset)` — the shape a fulfilment is scoped to.
pub(super) fn tally(requests: &[Request]) -> (usize, usize, usize) {
    let (mut generate, mut retrieve, mut keyset) = (0usize, 0usize, 0usize);
    for request in requests {
        match request.0 {
            RequestKind::GenerateDataKey { .. } => generate += 1,
            RequestKind::RetrieveDataKey { .. } => retrieve += 1,
            RequestKind::LoadKeyset { .. } | RequestKind::SelectedKeyset => keyset += 1,
        }
    }
    (generate, retrieve, keyset)
}

/// What a keyset request settles to: the keyset's loaded state, or the
/// error its load ended in, shared by every request in the batch that named
/// that keyset. A failed load fails those requests' fulfilments and no
/// other.
#[derive(Clone)]
pub(super) struct KeysetAnswer {
    pub(super) keyset_id: Uuid,
    pub(super) outcome: Result<Arc<KeysetState>, Arc<Error>>,
}

/// The responses a fulfilment draws from — one queue per request kind, in
/// request order. A fulfilment sees exactly the responses its own requests
/// asked for (never a neighbour's), and drawing past that is
/// [`Error::ResponseShape`].
pub struct Responses {
    generated: Queue<DataKeyWithTag>,
    retrieved: Queue<DataKey>,
    keysets: Queue<KeysetAnswer>,
}

/// One kind's responses, drawn front first. A response is handed out as a
/// clone and the original stays where it is until the queue drops, so it
/// drops in place: a data key wipes itself on drop, and one moved out of the
/// buffer would leave its bytes behind in the freed allocation.
struct Queue<T> {
    items: Vec<T>,
    next: usize,
}

impl<T: Clone> Queue<T> {
    fn new(items: Vec<T>) -> Self {
        Self { items, next: 0 }
    }

    fn len(&self) -> usize {
        self.items.len() - self.next
    }

    fn is_empty(&self) -> bool {
        self.len() == 0
    }

    fn pop_front(&mut self) -> Option<T> {
        let item = self.items.get(self.next).cloned()?;
        self.next += 1;
        Some(item)
    }

    /// The first `n`, as a queue of their own; `n` must not pass the end.
    fn split_front(&mut self, n: usize) -> Self {
        let front = self.items[self.next..self.next + n].to_vec();
        self.next += n;
        Self::new(front)
    }

    /// Every response left, front first.
    fn drain(&mut self) -> impl Iterator<Item = T> + '_ {
        let rest = &self.items[self.next..];
        self.next = self.items.len();
        rest.iter().cloned()
    }
}

impl Responses {
    /// The full response set of one batched dispatch, in request order.
    pub(super) fn new(generated: Vec<DataKeyWithTag>, retrieved: Vec<DataKey>) -> Self {
        Self {
            generated: Queue::new(generated),
            retrieved: Queue::new(retrieved),
            keysets: Queue::new(Vec::new()),
        }
    }

    /// These responses with the answers to the keyset requests, in request
    /// order.
    pub(super) fn with_keysets(mut self, keysets: Vec<KeysetAnswer>) -> Self {
        self.keysets = Queue::new(keysets);
        self
    }

    /// The next generated data key, in [`Request::generate_data_key`] order.
    pub fn next_generated_key(&mut self) -> Result<DataKeyWithTag, Error> {
        self.generated.pop_front().ok_or(Error::ResponseShape)
    }

    /// The next retrieved data key, in [`Request::retrieve_data_key`] order.
    pub fn next_retrieved_key(&mut self) -> Result<DataKey, Error> {
        self.retrieved.pop_front().ok_or(Error::ResponseShape)
    }

    /// The next loaded keyset, in [`Request::load_keyset`] order, or
    /// [`Error::KeysetLoad`] when the cipher could not load it.
    pub(crate) fn next_keyset(&mut self) -> Result<Arc<KeysetState>, Error> {
        let answer = self.keysets.pop_front().ok_or(Error::ResponseShape)?;
        answer.outcome.map_err(|source| Error::KeysetLoad {
            keyset_id: answer.keyset_id,
            source,
        })
    }

    /// Split off the first `generated` + `retrieved` + `keysets` responses — the
    /// per-fulfilment view [`Pending::request`](super::Pending::request)
    /// scopes each fulfilment to. Short of either count is
    /// [`Error::ResponseShape`], and nothing is consumed.
    pub(super) fn split_front(
        &mut self,
        generated: usize,
        retrieved: usize,
        keysets: usize,
    ) -> Result<Responses, Error> {
        if self.generated.len() < generated
            || self.retrieved.len() < retrieved
            || self.keysets.len() < keysets
        {
            return Err(Error::ResponseShape);
        }
        Ok(Responses {
            generated: self.generated.split_front(generated),
            retrieved: self.retrieved.split_front(retrieved),
            keysets: self.keysets.split_front(keysets),
        })
    }

    /// Whether every response in this view has been drawn. Checked after a
    /// fulfilment returns: a fulfilment that asked for a key and left it
    /// behind is a composition bug, not a cheaper request.
    pub(super) fn is_exhausted(&self) -> bool {
        self.generated.is_empty() && self.retrieved.is_empty() && self.keysets.is_empty()
    }

    pub(crate) fn drain_generated(&mut self) -> impl Iterator<Item = DataKeyWithTag> + '_ {
        self.generated.drain()
    }

    pub(crate) fn drain_retrieved(&mut self) -> impl Iterator<Item = DataKey> + '_ {
        self.retrieved.drain()
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::panic)]

    use std::borrow::Cow;

    use stack_kms::{DataKeySource, FakeDataKeySource, GenerateKeyPayload, RetrieveKeyPayload};

    use super::*;
    use crate::{ContextPiece, IntoContext, MaybeEmpty, NonEmpty};

    fn d() -> Descriptor {
        Descriptor::of("test/field")
    }

    /// `n` real generated keys, plus the retrieved keys for the same `n`
    /// (`iv`, `tag`) pairs — the stub round-trips, which is all these tests
    /// need from it.
    async fn key_pairs(n: usize) -> (Vec<DataKeyWithTag>, Vec<DataKey>) {
        let kms = FakeDataKeySource::new();
        let generated = kms
            .generate_keys(
                (0..n)
                    .map(|_| GenerateKeyPayload::new("", Cow::Owned(Vec::new())))
                    .collect(),
                None,
                None,
            )
            .await
            .unwrap();
        let retrieved = kms
            .retrieve_keys(
                generated
                    .iter()
                    .map(|key| RetrieveKeyPayload::new(key.key.iv, "", &key.tag))
                    .collect(),
                None,
                None,
            )
            .await
            .unwrap();
        (generated, retrieved)
    }

    fn ks() -> Uuid {
        Uuid::from_u128(7)
    }

    async fn responses(generated: usize, retrieved: usize) -> Responses {
        let (g, _) = key_pairs(generated).await;
        let (_, r) = key_pairs(retrieved).await;
        Responses::new(g, r)
    }

    #[test]
    fn tally_counts_nothing_for_no_requests() {
        assert_eq!(tally(&[]), (0, 0, 0));
    }

    #[test]
    fn tally_separates_the_three_kinds() {
        let requests = vec![
            Request::generate_under(d()),
            Request::retrieve_under(Iv::default(), vec![1], d(), ks()),
            Request::generate_under(d()),
            Request::retrieve_under(Iv::default(), vec![2], d(), ks()),
            Request::generate_under(d()),
            Request::load_keyset(ks()),
        ];
        assert_eq!(tally(&requests), (3, 2, 1));
    }

    /// The public constructors render the descriptor themselves, from the
    /// context, so a request cannot carry one that disagrees with its own
    /// context — and rendering through an
    /// `AeadContext` preserves the context's structured identity.
    #[test]
    fn a_public_request_renders_its_descriptor_from_its_context() {
        let context = crate::nonempty!("users/email").with(7u64);
        let expected = Descriptor::of(context);
        match Request::generate_data_key(context).into_kind() {
            RequestKind::GenerateDataKey { descriptor } => assert_eq!(descriptor, expected),
            _ => panic!("expected a generate request"),
        }
        match Request::retrieve_data_key(Iv::default(), vec![1], context, ks()).into_kind() {
            RequestKind::RetrieveDataKey { descriptor, .. } => assert_eq!(descriptor, expected),
            _ => panic!("expected a retrieve request"),
        }
    }

    /// A plain `IntoContext` type, as an `AeadContext` target declares.
    #[derive(Clone)]
    struct Tenant(String);
    impl MaybeEmpty for Tenant {
        fn is_empty(&self) -> bool {
            self.0.is_empty()
        }
    }
    impl<'a> IntoContext<'a> for Tenant {
        fn into_context(self) -> ContextPiece<'a> {
            self.0.into_context()
        }
    }

    /// A descriptor is rendered from the context's parts, so the context a
    /// `StackCipherText` seals under — any `IntoContext` type, as an
    /// `AeadContext` — can request the data key it seals with. Requiring a
    /// `CallerContext` here would shut an `AeadContext` target out of the
    /// `Pending::request` extension point for no reason.
    #[test]
    fn an_aead_only_context_can_request_a_data_key() {
        let context = NonEmpty::new(Tenant("acme".into())).unwrap();
        match Request::generate_data_key(context.clone()).into_kind() {
            RequestKind::GenerateDataKey { descriptor } => assert_eq!(descriptor.as_str(), "acme"),
            _ => panic!("expected a generate request"),
        }
        match Request::retrieve_data_key(Iv::default(), vec![1], context, ks()).into_kind() {
            RequestKind::RetrieveDataKey { descriptor, .. } => {
                assert_eq!(descriptor.as_str(), "acme")
            }
            _ => panic!("expected a retrieve request"),
        }
    }

    #[test]
    fn a_generate_request_carries_its_descriptor() {
        match Request::generate_under(d()).into_kind() {
            RequestKind::GenerateDataKey { descriptor } => assert_eq!(descriptor, d()),
            _ => panic!("expected a generate request"),
        }
    }

    #[test]
    fn a_retrieve_request_carries_its_iv_tag_and_descriptor() {
        let request = Request::retrieve_under(Iv::default(), vec![7, 8, 9], d(), ks());
        match request.into_kind() {
            RequestKind::RetrieveDataKey {
                iv,
                tag,
                descriptor,
                keyset_id,
            } => {
                assert_eq!(keyset_id, ks());
                assert_eq!(iv, Iv::default());
                assert_eq!(tag, vec![7, 8, 9]);
                assert_eq!(descriptor, d());
            }
            _ => panic!("expected a retrieve request"),
        }
    }

    mod given_a_retrieve_request {
        use base64ct::{Base64, Encoding};

        use super::*;

        /// An `iv` with bytes that no other part of the text has.
        const IV: Iv = [
            0xa1, 0xa2, 0xa3, 0xa4, 0xa5, 0xa6, 0xa7, 0xa8, 0xa9, 0xaa, 0xab, 0xac, 0xad, 0xae,
            0xaf, 0xb0,
        ];

        /// A key `tag` with bytes that no other part of the text has.
        fn tag() -> Vec<u8> {
            (0xc1..=0xe0).collect()
        }

        /// Asserts that `shown` has none of the hex form, the list form,
        /// and the base64 form of `bytes`.
        fn assert_shows_none_of(shown: &str, bytes: &[u8], what: &str) {
            let hex: String = bytes.iter().map(|byte| format!("{byte:02x}")).collect();
            assert!(
                !shown.contains(&hex),
                "Debug should not show the {what} in hex: {shown}"
            );
            let list = format!("{bytes:?}");
            assert!(
                !shown.contains(&list),
                "Debug should not show the {what} as a list: {shown}"
            );
            let base64 = Base64::encode_string(bytes);
            assert!(
                !shown.contains(&base64),
                "Debug should not show the {what} in base64: {shown}"
            );
        }

        #[test]
        fn debug_shows_neither_its_iv_nor_its_tag() {
            let shown = format!("{:?}", Request::retrieve_under(IV, tag(), d(), ks()));

            assert_shows_none_of(&shown, &IV, "iv");
            assert_shows_none_of(&shown, &tag(), "tag");
        }

        #[test]
        fn debug_shows_its_kind_descriptor_and_keyset() {
            let shown = format!("{:?}", Request::retrieve_under(IV, tag(), d(), ks()));

            assert_eq!(
                shown,
                "stack_encrypt::cipher::pending::request::Request(\
                 stack_encrypt::cipher::pending::request::RequestKind::RetrieveDataKey { \
                 iv: \"***\", tag: \"***\", descriptor: Descriptor(\"b64:dGVzdC9maWVsZA==\"), \
                 keyset_id: 00000000-0000-0000-0000-000000000007 })",
                "Debug should mask the iv and the tag, and show the rest"
            );
        }
    }

    mod given_a_generate_request {
        use super::*;

        #[test]
        fn debug_shows_its_kind_and_descriptor() {
            let shown = format!("{:?}", Request::generate_under(d()));

            assert_eq!(
                shown,
                "stack_encrypt::cipher::pending::request::Request(\
                 stack_encrypt::cipher::pending::request::RequestKind::GenerateDataKey { \
                 descriptor: Descriptor(\"b64:dGVzdC9maWVsZA==\") })",
                "Debug should show the kind and the descriptor"
            );
        }
    }

    #[tokio::test]
    async fn generated_keys_come_back_in_request_order() {
        let (generated, _) = key_pairs(3).await;
        let tags: Vec<Vec<u8>> = generated.iter().map(|key| key.tag.clone()).collect();
        let mut responses = Responses::new(generated, Vec::new());

        for tag in tags {
            assert_eq!(responses.next_generated_key().unwrap().tag, tag);
        }
    }

    #[tokio::test]
    async fn retrieved_keys_come_back_in_request_order() {
        let (_, retrieved) = key_pairs(3).await;
        let ivs: Vec<Iv> = retrieved.iter().map(|key| key.iv).collect();
        let mut responses = Responses::new(Vec::new(), retrieved);

        for iv in ivs {
            assert_eq!(responses.next_retrieved_key().unwrap().iv, iv);
        }
    }

    #[tokio::test]
    async fn drawing_a_generated_key_past_the_end_is_a_response_shape_error() {
        let mut responses = responses(1, 0).await;
        assert!(responses.next_generated_key().is_ok());
        assert!(matches!(
            responses.next_generated_key(),
            Err(Error::ResponseShape)
        ));
    }

    #[tokio::test]
    async fn drawing_a_retrieved_key_past_the_end_is_a_response_shape_error() {
        let mut responses = responses(0, 1).await;
        assert!(responses.next_retrieved_key().is_ok());
        assert!(matches!(
            responses.next_retrieved_key(),
            Err(Error::ResponseShape)
        ));
    }

    /// The kinds are separate queues: a generate response can never be drawn
    /// as a retrieve response, however many of the other kind are waiting.
    #[tokio::test]
    async fn the_two_kinds_do_not_substitute_for_each_other() {
        let mut generated_only = responses(2, 0).await;
        assert!(matches!(
            generated_only.next_retrieved_key(),
            Err(Error::ResponseShape)
        ));

        let mut retrieved_only = responses(0, 2).await;
        assert!(matches!(
            retrieved_only.next_generated_key(),
            Err(Error::ResponseShape)
        ));
    }

    #[tokio::test]
    async fn split_front_takes_exactly_what_was_asked_for() {
        let mut responses = responses(3, 2).await;
        let own = responses.split_front(2, 1, 0).unwrap();

        assert_eq!((own.generated.len(), own.retrieved.len()), (2, 1));
        assert_eq!(
            (responses.generated.len(), responses.retrieved.len()),
            (1, 1)
        );
    }

    /// The scoping guarantee: a fulfilment's view holds *its* responses, and
    /// the responses left behind are the ones its siblings will draw.
    #[tokio::test]
    async fn split_front_takes_from_the_front_and_leaves_the_rest() {
        let (generated, _) = key_pairs(3).await;
        let tags: Vec<Vec<u8>> = generated.iter().map(|key| key.tag.clone()).collect();
        let mut responses = Responses::new(generated, Vec::new());

        let mut first = responses.split_front(1, 0, 0).unwrap();
        assert_eq!(first.next_generated_key().unwrap().tag, tags[0]);

        let mut rest = responses.split_front(2, 0, 0).unwrap();
        assert_eq!(rest.next_generated_key().unwrap().tag, tags[1]);
        assert_eq!(rest.next_generated_key().unwrap().tag, tags[2]);
    }

    #[tokio::test]
    async fn split_front_of_nothing_yields_an_empty_view() {
        let mut responses = responses(2, 2).await;
        let mut own = responses.split_front(0, 0, 0).unwrap();

        assert!(matches!(
            own.next_generated_key(),
            Err(Error::ResponseShape)
        ));
        assert!(matches!(
            own.next_retrieved_key(),
            Err(Error::ResponseShape)
        ));
        // The siblings' responses are untouched.
        assert_eq!(
            (responses.generated.len(), responses.retrieved.len()),
            (2, 2)
        );
    }

    #[tokio::test]
    async fn split_front_short_of_generated_responses_errors_without_consuming() {
        let mut responses = responses(1, 0).await;
        assert!(matches!(
            responses.split_front(2, 0, 0),
            Err(Error::ResponseShape)
        ));
        assert_eq!(responses.generated.len(), 1);
    }

    #[tokio::test]
    async fn split_front_short_of_retrieved_responses_errors_without_consuming() {
        let mut responses = responses(2, 1).await;
        assert!(matches!(
            responses.split_front(2, 2, 0),
            Err(Error::ResponseShape)
        ));
        // Neither queue was drained: the check happens before the split.
        assert_eq!(
            (responses.generated.len(), responses.retrieved.len()),
            (2, 1)
        );
    }

    #[tokio::test]
    async fn draining_consumes_every_response_of_that_kind() {
        let mut responses = responses(3, 2).await;

        assert_eq!(responses.drain_generated().count(), 3);
        assert_eq!(responses.retrieved.len(), 2);
        assert_eq!(responses.drain_retrieved().count(), 2);

        assert!(matches!(
            responses.next_generated_key(),
            Err(Error::ResponseShape)
        ));
        assert!(matches!(
            responses.next_retrieved_key(),
            Err(Error::ResponseShape)
        ));
    }

    fn keyset(id: u128) -> KeysetAnswer {
        use vitaminc_prf::PrfKeyInit;
        KeysetAnswer {
            keyset_id: Uuid::from_u128(id),
            outcome: Ok(Arc::new(KeysetState {
                id: Uuid::from_u128(id),
                name: None,
                prf: vitaminc_hmac::HmacSha256Prf::new(vitaminc_protected::Protected::new([1; 32])),
            })),
        }
    }

    /// A keyset request answered with a failed load names the keyset and
    /// carries the load's error; the next request's answer is its own.
    #[test]
    fn a_failed_load_answers_its_request_with_the_keyset_and_the_cause() {
        let failed = KeysetAnswer {
            keyset_id: Uuid::from_u128(9),
            outcome: Err(Arc::new(Error::Aead)),
        };
        let mut responses =
            Responses::new(Vec::new(), Vec::new()).with_keysets(vec![failed, keyset(1)]);
        let refused = responses.next_keyset().map(|state| state.id);
        assert!(
            matches!(
                &refused,
                Err(Error::KeysetLoad { keyset_id, source })
                    if *keyset_id == Uuid::from_u128(9) && matches!(**source, Error::Aead)
            ),
            "{refused:?}"
        );
        assert_eq!(
            responses.next_keyset().unwrap().id,
            Uuid::from_u128(1),
            "the next request's keyset is unaffected"
        );
    }

    #[test]
    fn a_keyset_request_names_its_keyset() {
        let request = Request::load_keyset(ks());
        assert_eq!(request.retrieve_keyset(), Some(ks()), "held to the scope");
        match request.into_kind() {
            RequestKind::LoadKeyset { keyset_id } => assert_eq!(keyset_id, ks()),
            _ => panic!("expected a keyset request"),
        }
    }

    #[test]
    fn keysets_come_back_in_request_order_and_not_past_the_end() {
        let mut responses =
            Responses::new(Vec::new(), Vec::new()).with_keysets(vec![keyset(1), keyset(2)]);
        assert!(!responses.is_exhausted());
        assert_eq!(responses.next_keyset().unwrap().id, Uuid::from_u128(1));
        assert_eq!(responses.next_keyset().unwrap().id, Uuid::from_u128(2));
        assert!(responses.is_exhausted());
        assert!(matches!(responses.next_keyset(), Err(Error::ResponseShape)));
    }

    #[test]
    fn split_front_takes_keysets_and_refuses_short_of_them() {
        let mut responses = Responses::new(Vec::new(), Vec::new()).with_keysets(vec![
            keyset(1),
            keyset(2),
            keyset(3),
        ]);
        assert!(matches!(
            responses.split_front(0, 0, 4),
            Err(Error::ResponseShape)
        ));
        assert_eq!(responses.keysets.len(), 3, "nothing consumed");
        let mut own = responses.split_front(0, 0, 2).unwrap();
        assert_eq!(own.next_keyset().unwrap().id, Uuid::from_u128(1));
        assert_eq!(own.next_keyset().unwrap().id, Uuid::from_u128(2));
        assert_eq!(responses.keysets.len(), 1, "the sibling's keyset is left");
        assert!(!responses.is_exhausted());
    }
}
