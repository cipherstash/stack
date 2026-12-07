//! Implementation of [`StackCipher`]. For usage, start at the crate docs; this
//! module documents the internals.
//!
//! `StackCipher` belongs to one ZeroKMS client; a [`KeysetCipher`] — the
//! cipher bound to one of that client's keysets — seals values whose
//! per-leaf keys are ZeroKMS data keys, minted under that keyset, rather
//! than one fixed key. The value side is vitaminc's: a value describes
//! itself once ([`Encrypt`]), vitaminc plans it into a tree of pending
//! leaves, each with its tagged plaintext and the AAD its place derives,
//! and a bytes-only [`Cipher`] seals and opens one leaf at a time. The
//! result is a ciphertext tree ([`StackCipherText`], the analog of
//! `AesCipherText`) whose leaves ([`SealedValue`]) each carry the ZeroKMS
//! metadata for their own data key — the keyset it was minted under
//! included, which is why decrypting needs no keyset named and lives on the
//! client's `StackCipher`.
//!
//! ## Batching the key fetch
//!
//! Data-key generation/retrieval is an async ZeroKMS round-trip, and each
//! leaf needs its own key, so the keys are fetched for the whole tree
//! before any leaf is sealed or opened. The AES work stays in vitaminc's
//! synchronous walk:
//!
//! * **Encrypt** — [`PendingStackCipherText::plan`] walks the value into
//!   vitaminc's pending tree and does no I/O. A single
//!   [`PendingStackCipherText::into_pending`] (or the [`KeysetCipher::encrypt_tree`]
//!   convenience) then batches **one** `generate_keys` call for the whole
//!   tree, under the handle's keyset, and seals every leaf through
//!   `MintedKeys`, the sealing half of this crate's [`Cipher`], one key per
//!   leaf in walk order.
//! * **Decrypt** — [`StackCipher::decrypt`] batches **one** `retrieve_keys`
//!   call per keyset the leaves were sealed under and zips each key onto
//!   its leaf. vitaminc's [`decrypt`](fn@recipher_aead::decrypt) then opens
//!   every leaf through `BoundKeys`, the opening half, and walks the opened
//!   tree into the value's [`Decrypt`] sink.
//!
//! Neither half is vitaminc's `AsyncCipher`. Its `seal_many` batches the
//! leaves of one document, but a ZeroKMS request names the descriptor of
//! the context the whole tree is sealed under, which a leaf's derived AAD
//! does not carry, and the target layer merges the key requests of many
//! documents (the fields of a record, the rows of a column) into one call
//! (RFC 0002). So the fetch is the target layer's
//! [`Pending`](crate::Pending), and the cipher vitaminc drives is
//! the synchronous one.
//!
//! ## AAD derivation
//!
//! vitaminc derives each leaf's AAD from the caller's, on both sides, with
//! the same domain-separated derivations every vitaminc cipher gets, so the
//! container *shape* is authenticated:
//!
//! * sequence elements are sealed under [`Context::for_sequence_element`];
//! * map values under [`Context::for_map_entry`] of their cleartext key (so
//!   swapping or renaming keys fails decryption);
//! * empty sequences/maps under [`Context::for_empty_sequence`] /
//!   [`Context::for_empty_map`], each sealing an *empty* plaintext,
//!   verified as empty on open. An absent value (`None`) is a null leaf like
//!   any other scalar.
//!
//! This crate binds its own envelope on top of that, per leaf (below).
//!
//! ## Leaf crypto and wire format
//!
//! Each leaf ([`SealedValue`]) stores the ZeroKMS keyset id, `iv` and key
//! `tag` — enough to retrieve the data key — plus a vitaminc
//! [`LocalCipherText`](recipher_aead::LocalCipherText) sealed under that key by
//! [`recipher_aead::aes::Aes256Cipher`] (AES-256-GCM via vitaminc's backend:
//! `aws-lc-rs` on native, RustCrypto on wasm32; vitaminc's own random nonce
//! and versioned leaf layout). The leaf AAD is the labelled derivation
//! `leaf_aad` (private):
//! `PAE("stack-encrypt/leaf", version, keyset_id, derived_aad, tag)`, with
//! [`SealedValue::FORMAT_VERSION`] — the version byte that prefixes the
//! leaf's frozen byte encoding ([`SealedValue::to_bytes`]) — and the keyset
//! id bound under the tag, so a stored leaf relabelled with a different
//! version byte fails verification instead of selecting different parsing
//! rules, and one re-pointed at another keyset fails instead of asking that
//! keyset for a key it never minted. The `tag` is always bound, so the
//! ciphertext is cryptographically tied to its ZeroKMS data key (key
//! binding); a caller AAD (e.g. a [`ContextTag`](recipher_aead::ContextTag))
//! adds a further binding layer.
//! Every data key is requested under a ZeroKMS **descriptor**: the context
//! the tree is sealed under, rendered as a string by
//! [`Descriptor`]. ZeroKMS HMACs the descriptor into the
//! key `tag` and demands the same descriptor to re-derive the key, so the
//! binding the leaf AAD makes locally is enforced at ZeroKMS as well, and
//! the descriptor is what ZeroKMS logs per retrieval. The lock context on
//! each request is empty.
//!
//! This is a fresh framing and is intentionally **not** byte-compatible with
//! `cipherstash-client`'s `EncryptedRecord` AAD (a raw `descriptor || tag`
//! concatenation). A compatibility module can be added later to read existing
//! records as customers of `cipherstash-client` migrate.

pub mod audit;
mod builder;
pub mod credential;
pub mod keyset;
pub(crate) mod pending;

#[cfg(feature = "http")]
pub use builder::WithAuthStrategy;
pub use builder::{NoKms, StackCipherBuilder, WithKeySource};
pub(crate) use pending::KeysetSelector;
pub use pending::{CipherRef, PendingFuture, Request, Responses};
#[cfg(feature = "dynamic")]
pub(crate) use pending::{Step, YIELD_EVERY};

use std::cell::RefCell;
use std::sync::{Arc, Mutex, OnceLock, PoisonError};

use recipher_aead::aes::{Aes256Cipher, Key as AesKey};
use recipher_aead::seal::seal_all;
use recipher_aead::{
    Cipher, CipherText, Context, DecodeError, Decrypt, DecryptError, Encrypt, IntoAad, IntoContext,
    Node, Pending, Unspecified,
};
use stack_kms::{DataKey, DataKeyWithTag, IdentifiedBy};
#[cfg(feature = "http")]
use stack_kms::{EnvKeyProvider, StackKms, StackKmsBuilder};
#[cfg(all(feature = "http", not(target_arch = "wasm32")))]
use stack_kms::{FallbackKeyProvider, ProfileKeyProvider};
use uuid::Uuid;
use vitaminc_protected::Protected;

use crate::cipher::credential::KeySource;
use crate::cipher::keyset::{KeysetCache, KeysetCipher, KeysetState, Lookup, Selected};
use crate::sealed::{SealedValue, StackCipherText};
use crate::Descriptor;
use crate::Error;

/// The CipherStash cipher, for one client: a ZeroKMS client (a
/// [`DataKeySource`](stack_kms::DataKeySource) — production: [`kms::StackKms`](crate::kms::StackKms); tests:
/// `stack_encrypt::kms::FakeDataKeySource`) and the keysets that client uses.
///
/// Per-leaf keying is deliberate: every value access requires its own data-key
/// retrieval, so individual value accesses are visible (and auditable) as
/// ZeroKMS key-retrieval events.
///
/// # Keysets
///
/// Sealing values, sealing records and deriving index terms all happen
/// under a keyset, and a client may use many — one per tenant, say. So
/// those operations bind to a [`KeysetCipher`], the cipher bound to one
/// keyset: [`default_keyset`](Self::default_keyset) for the client's
/// default — the keyset a ZeroKMS administrator set for this client —
/// [`keyset`](Self::keyset) for any other, by id or by name. Keysets load lazily, through a bounded
/// least-recently-used cache: the first selection of a keyset is one
/// ZeroKMS round trip (its index key, which
/// [Searchable Encrypted Metadata](crate::index) terms are derived from),
/// and every later one is a lookup. A backend that cannot supply an index
/// key is not a Stack Encrypt backend; plain AEAD with no indexing is what
/// `vitaminc` alone provides.
///
/// Decrypting is not bound to a keyset: a sealed leaf carries the id of the
/// keyset it was sealed under, and retrieving its data key needs nothing
/// more than that and the client. So [`decrypt`](Self::decrypt) lives here
/// and opens leaves from any keyset the client is authorised for, in one
/// batch. The same method on a [`KeysetCipher`] adds a constraint: it
/// refuses a leaf from any other keyset before any key is retrieved.
///
/// # Construction
///
// `with_detected_credentials()` builds the ZeroKMS client from the
// environment, so it exists only with `http`; the builder path below works in
// either shape.
#[cfg_attr(
    feature = "http",
    doc = r#"[`with_detected_credentials`](Self::with_detected_credentials)
reads the credentials from the environment, or from the CLI's login if the
variables are not set:

```no_run
# async fn example() -> Result<(), stack_encrypt::Error> {
use stack_encrypt::StackCipher;

let cipher = StackCipher::with_detected_credentials().await?;
# Ok(())
# }
```

To name the credentials yourself, or to set other options, use
[`builder`](Self::builder):"#
)]
#[cfg_attr(
    not(feature = "http"),
    doc = "Build with [`builder`](Self::builder), over an explicit data-key source:"
)]
///
/// ```
/// # async fn example() -> Result<(), stack_encrypt::Error> {
/// use stack_encrypt::StackCipher;
/// use stack_encrypt::kms::FakeDataKeySource;
///
/// let cipher = StackCipher::builder()
///     .kms(FakeDataKeySource::new())
///     .init()
///     .await?;
/// # Ok(())
/// # }
/// # tokio_test_block_on(example()).unwrap();
/// # fn tokio_test_block_on<F: std::future::Future>(f: F) -> F::Output {
/// #     tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap().block_on(f)
/// # }
/// ```
///
/// This example passes `FakeDataKeySource`, the in-memory source for tests.
/// Do not use it for real data.
#[cfg_attr(
    feature = "http",
    doc = "Without `.kms(..)`, [`init`](StackCipherBuilder::init) uses ZeroKMS."
)]
///
/// Construction is async because it resolves the client's default keyset
/// and loads its index key — one ZeroKMS round-trip, paid once, so a
/// misconfigured client fails here rather than on first use.
///
/// A key source that takes a credential with each call cannot make that
/// round trip at startup, because no call has brought one yet. `init` then
/// makes no request, and each keyset is loaded by the first call on it
/// that is awaited, with that call's credential. The default keyset is
/// loaded the same way. See [`init`](StackCipherBuilder::init),
/// and [`Pending::with_credential`](crate::Pending::with_credential) for a
/// call made with a credential. Such a key source has no other way to
/// make a call: see [`KeySource`].
pub struct StackCipher<K> {
    kms: K,
    /// The client's default keyset, set once by its load: by `init`, or by
    /// the first call on the default keyset when `init` had no credential
    /// to load it with. It is never evicted. Not the caller's to choose:
    /// see [`StackCipher::default_keyset`].
    default: OnceLock<Arc<KeysetState>>,
    /// Held across the load of the default keyset, so that callers that
    /// arrive together make one load between them: the first loads, and
    /// the rest find it loaded. A load that fails, or a caller that stops
    /// waiting for it, leaves the cipher as it was for the next caller.
    loading: futures::lock::Mutex<()>,
    /// Every keyset this cipher has selected, least recently used first
    /// out. See [`StackCipher::keyset`]. It is there from the start, so a
    /// keyset selected by id or by name is loaded without the default
    /// keyset. Once the default keyset is loaded the cache holds it too,
    /// apart from the bound.
    keysets: Mutex<KeysetCache>,
    /// Where the JSON index draws its permutations from (a document's stored
    /// order, the order a query's selectors are sent in): fresh entropy per
    /// document or query, outside tests.
    json_randomness: crate::index::json::Randomness,
}

impl<K> StackCipher<K> {
    fn keysets(&self) -> std::sync::MutexGuard<'_, KeysetCache> {
        // The cache holds no invariant a panic mid-update could break (an
        // insert is two map writes, and a stale name entry only points at
        // a still-valid state), so a poisoned lock is recovered, not
        // propagated.
        self.keysets.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

#[cfg(feature = "http")]
impl StackCipher<StackKms<stack_auth::AutoStrategy>> {
    /// Build a cipher with credentials read from the environment, or from
    /// the CLI's login if the variables are not set.
    ///
    /// This is the only way to build a cipher that reads credentials you did
    /// not name. It reads both of the credentials that ZeroKMS needs:
    ///
    /// - **The token.** [`stack_auth::AutoStrategy`] uses
    ///   `CS_CLIENT_ACCESS_KEY` with `CS_WORKSPACE_CRN`. If
    ///   `CS_CLIENT_ACCESS_KEY` is not set, it uses the login that
    ///   `npx stash auth login` saved.
    /// - **The client key.** `CS_CLIENT_ID` and `CS_CLIENT_KEY`. If they are
    ///   not set, the `secretkey.json` that `npx stash auth login` saved, for
    ///   the workspace `CS_WORKSPACE_CRN` names, or else the CLI's current
    ///   workspace. On wasm32 there is no profile, so only the variables are
    ///   read.
    ///
    /// The CLI saves its login in `~/.cipherstash`, unless `CS_CONFIG_PATH`
    /// names another directory. So on a developer machine, logging in with
    /// the CLI is enough. In CI, set the four variables.
    ///
    /// Use it where the environment is the program's own to configure. Where
    /// it is not, name the credentials with
    /// [`StackCipherBuilder::auth_strategy`] and
    /// [`StackCipherBuilder::key_provider`]. That builder also takes the
    /// other options, such as
    /// [`keyset_cache_size`](StackCipherBuilder::keyset_cache_size). On a
    /// native target, this builds the same cipher as
    /// `with_detected_credentials`:
    ///
    /// ```no_run
    /// # async fn example() -> Result<(), Box<dyn std::error::Error>> {
    /// use stack_auth::AutoStrategy;
    /// use stack_encrypt::StackCipher;
    /// use stack_encrypt::kms::{EnvKeyProvider, FallbackKeyProvider, ProfileKeyProvider};
    ///
    /// let cipher = StackCipher::builder()
    ///     .auth_strategy(AutoStrategy::detect()?)
    ///     .key_provider(FallbackKeyProvider::new(
    ///         EnvKeyProvider,
    ///         ProfileKeyProvider::for_detected_workspace(),
    ///     ))
    ///     .init()
    ///     .await?;
    /// # Ok(())
    /// # }
    /// ```
    ///
    /// `ProfileKeyProvider` exists on native targets only. On wasm32 there is
    /// no profile, so the same cipher is `.key_provider(EnvKeyProvider)`.
    ///
    /// Both forms take the ZeroKMS endpoint from `CS_ZEROKMS_HOST` if it is
    /// set. To choose it in code, see
    /// [`auth_strategy`](StackCipherBuilder::auth_strategy).
    ///
    /// The cipher uses the client's default keyset.
    ///
    /// # Errors
    ///
    /// - [`Error::Config`] if no token or no client key is configured, or if
    ///   `CS_WORKSPACE_CRN` is not a CRN.
    /// - [`Error::Kms`] if ZeroKMS refuses the request that loads the default
    ///   keyset.
    pub async fn with_detected_credentials() -> Result<Self, Error> {
        let kms = StackKmsBuilder::auto()?
            .with_key_provider(client_key_provider())
            .build()
            .await?;
        StackCipher::builder().kms(kms).init().await
    }
}

impl StackCipher<NoKms> {
    /// Start building a cipher: name its data-key source, and set its
    /// options.
    ///
    /// A convenience alias for [`StackCipherBuilder::new`], which is the
    /// canonical entry point. This one is anchored on `StackCipher<NoKms>`
    /// purely so `StackCipher::builder()` names a single concrete `K` and
    /// resolves without a type annotation; `StackCipher<NoKms>` is never
    /// constructed.
    pub fn builder() -> StackCipherBuilder {
        StackCipherBuilder::new()
    }
}

/// Opaque: the default keyset's identity (`None` until it is loaded) and
/// the data-key source's type name, and nothing else. A cipher reaches the
/// whole keyset cache — every
/// loaded keyset's index-key PRF — and, through its backend, the client key
/// and access token; none of that is printable, and a `Debug` that walked
/// the cache would also take its lock.
impl<K> std::fmt::Debug for StackCipher<K> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let default = self.default.get();
        f.debug_struct("StackCipher")
            .field("default_keyset_id", &default.map(|default| default.id))
            .field(
                "default_keyset_name",
                &default.and_then(|default| default.name.as_deref()),
            )
            .field("kms", &std::any::type_name::<K>())
            .finish_non_exhaustive()
    }
}

impl<K> StackCipher<K> {
    /// The underlying data-key source.
    pub fn kms(&self) -> &K {
        &self.kms
    }

    /// Where this cipher draws the JSON index's permutations from.
    pub(crate) fn json_randomness(&self) -> &crate::index::json::Randomness {
        &self.json_randomness
    }
}

impl<K> StackCipher<K> {
    /// The cipher bound to the client's default keyset: the one a ZeroKMS
    /// administrator set for this client, which is what naming no keyset
    /// resolves to.
    ///
    /// Always that keyset, whatever else the cipher has selected — the
    /// default is the workspace's statement about this client, not a
    /// preference a caller can override. To work under another keyset,
    /// select it with [`keyset`](Self::keyset).
    ///
    /// This makes no request and cannot fail.
    /// [`init`](StackCipherBuilder::init) loads the default keyset, so the
    /// handle is on a loaded keyset.
    ///
    /// The exception is a key source that takes a credential with each
    /// call, such as one over a `stack_auth::OidcFederationStrategy` built
    /// with `credential_per_call`. `init` has no credential to load the
    /// keyset with, so it loads nothing. This method still returns the
    /// handle. The first call on it that is awaited loads the keyset, with
    /// one request to ZeroKMS, made with the credential of that call
    /// ([`Pending::with_credential`](crate::Pending::with_credential)).
    /// See [`KeysetCipher`] for what the handle offers before the keyset
    /// is loaded.
    pub fn default_keyset(&self) -> KeysetCipher<'_, K> {
        KeysetCipher::selected(self, Selected::Default)
    }

    /// The cipher bound to a keyset, by id or by name.
    ///
    /// This makes no request and cannot fail. A keyset this cipher has not
    /// seen (or has evicted) is loaded from ZeroKMS by the first call on
    /// the handle that is awaited: its id resolved and its index key
    /// fetched, and cached. Every later call finds it loaded. The handle
    /// keeps that keyset loaded for as long as it is held, so a request
    /// handler that selects its tenant's keyset once pays once within the
    /// request.
    ///
    /// ```
    /// # async fn example() -> Result<(), stack_encrypt::Error> {
    /// use stack_encrypt::{nonempty, StackCipher};
    /// use stack_encrypt::kms::IdentifiedBy;
    ///
    /// // With no `.kms(..)`, the cipher uses ZeroKMS. It reads credentials from
    /// // the environment, or from the profile that `npx stash auth login` writes.
    /// let cipher = StackCipher::builder()
    /// #     .kms(stack_encrypt::kms::FakeDataKeySource::new())
    ///     .init()
    ///     .await?;
    /// let tenant = cipher.keyset(IdentifiedBy::Name("acme".to_string().into()));
    /// let sealed = tenant.encrypt_tree("hello".to_string(), nonempty!("greeting")).await?;
    /// # Ok(())
    /// # }
    /// # tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap().block_on(example()).unwrap();
    /// ```
    ///
    /// A keyset ZeroKMS does not know, or has disabled, is
    /// [`Error::Kms`], from the call that loads it. The name-to-id
    /// resolution is ZeroKMS's: a keyset selected by name reports the
    /// resolved id from [`KeysetCipher::keyset_id`], and a name the cipher
    /// resolved earlier is trusted for a bounded window
    /// ([`keyset_name_ttl`](StackCipherBuilder::keyset_name_ttl)) before it
    /// is asked again — ZeroKMS allows renames, and a running process
    /// notices one within that window. A keyset selected by id is never
    /// asked for twice.
    ///
    /// The cache belongs to the cipher, and a call that finds the keyset in
    /// the cache does not ask ZeroKMS for it. So with a per-user auth
    /// strategy, such as `stack_auth::OidcFederationStrategy`, the ZeroKMS
    /// log shows the load of a keyset once, under the caller that needed
    /// it first. Access does not differ between users: ZeroKMS grants a
    /// keyset to a client, and a cipher has one client.
    pub fn keyset(&self, keyset: impl Into<IdentifiedBy>) -> KeysetCipher<'_, K> {
        KeysetCipher::selected(self, Selected::By(keyset.into()))
    }

    /// The loaded state of the default keyset, or `None` if no call has
    /// loaded it yet.
    pub(crate) fn loaded_default(&self) -> Option<&Arc<KeysetState>> {
        self.default.get()
    }

    /// The loaded state of the keyset `keyset`, or `None` if the cipher
    /// has to ask ZeroKMS for it: the keyset is not in the cache, or its
    /// name is past the window it is trusted for.
    pub(crate) fn loaded_keyset(&self, keyset: &IdentifiedBy) -> Option<Arc<KeysetState>> {
        match self.keysets().get(keyset) {
            Lookup::Hit(state) => Some(state),
            // The ticket is not used: the call that loads the keyset takes
            // its own.
            Lookup::Stale(_) | Lookup::Miss(_) => None,
        }
    }
}

impl<K> StackCipher<K> {
    /// The loaded state of the default keyset. If no call has loaded it
    /// yet, this call loads it, as `identity`.
    pub(crate) async fn default_state<I>(&self, identity: &I) -> Result<&Arc<KeysetState>, Error>
    where
        K: KeySource<I>,
    {
        if let Some(default) = self.default.get() {
            return Ok(default);
        }
        let _loading = self.loading.lock().await;
        // A caller that held the lock first may have loaded it.
        if let Some(default) = self.default.get() {
            return Ok(default);
        }
        // Boxed: see `keyset_state`.
        let default = Box::pin(load_default_keyset(&self.kms, identity)).await?;
        // The cache holds it from here on, so a selection of its id finds
        // the default keyset and does not load it again.
        self.keysets().hold_default(Arc::clone(&default));
        Ok(self.default.get_or_init(|| default))
    }

    /// The loaded state of the keyset `selected`: the default keyset's, or
    /// that of a keyset selected by id or by name. A keyset that is not
    /// loaded is loaded here, as `identity`.
    pub(crate) async fn selected_state<I>(
        &self,
        selected: &Selected,
        identity: &I,
    ) -> Result<Arc<KeysetState>, Error>
    where
        K: KeySource<I>,
    {
        match selected {
            Selected::Default => Ok(Arc::clone(self.default_state(identity).await?)),
            Selected::By(keyset) => self.keyset_state_for(keyset.clone(), identity).await,
        }
    }

    /// The loaded state of the keyset `keyset`, by id or by name: from the
    /// cache, or loaded from ZeroKMS and cached on a miss. What the first
    /// call on a handle from [`keyset`](Self::keyset) settles through.
    async fn keyset_state_for<I>(
        &self,
        keyset: IdentifiedBy,
        identity: &I,
    ) -> Result<Arc<KeysetState>, Error>
    where
        K: KeySource<I>,
    {
        // Bound first, so the cache's lock is released before the await.
        let lookup = self.keysets().get(&keyset);
        let resolution = match lookup {
            Lookup::Hit(state) => return Ok(state),
            // A name past its window: the keyset is still loaded, but
            // whether the name still means it is ZeroKMS's to say.
            Lookup::Stale(resolution) | Lookup::Miss(resolution) => resolution,
        };
        // Loaded outside the lock: a round trip must not hold up every other
        // selection. Two selections racing on the same miss load twice; the
        // cache keeps both keysets by id, and the name follows the later
        // lookup whichever answer lands first — and so does this caller,
        // who is handed the answer that won, not the one that lost.
        let asked_name = match &keyset {
            IdentifiedBy::Name(name) => Some(name.to_string()),
            IdentifiedBy::Uuid(_) => None,
        };
        // Boxed: see `keyset_state`.
        let state = match Box::pin(load_keyset(&self.kms, keyset, identity)).await {
            Ok(state) => state,
            Err(error) => {
                // ZeroKMS's own answer that no keyset has this name is an
                // answer about the name, and the cache orders it like one:
                // the binding an earlier lookup made goes, and an earlier
                // positive answer still in flight cannot bind the name after
                // it. A lookup that got no answer (transport, auth) says
                // nothing about the name and leaves the cache as it was.
                if let (Some(name), true) = (&asked_name, is_keyset_not_found(&error)) {
                    self.keysets().forget(name, resolution);
                }
                return Err(error);
            }
        };
        Ok(self.keysets().insert(state, resolution))
    }

    /// The loaded state of the keyset `id`: from the cache, or loaded from
    /// ZeroKMS and cached on a miss, as [`keyset`](Self::keyset) selects a
    /// keyset by id. What a keyset request settles to
    /// ([`Request::load_keyset`](crate::cipher::Request)). A load is made
    /// as `identity`, the one of the pending that asked.
    pub(crate) async fn keyset_state<I>(
        &self,
        id: Uuid,
        identity: &I,
    ) -> Result<Arc<KeysetState>, Error>
    where
        K: KeySource<I>,
    {
        // Bound first, so the cache's lock is released before the await.
        let lookup = self.keysets().get(&IdentifiedBy::Uuid(id));
        let resolution = match lookup {
            Lookup::Hit(state) => return Ok(state),
            Lookup::Stale(resolution) | Lookup::Miss(resolution) => resolution,
        };
        // Boxed: this runs after a batch's data keys have been through the
        // stack, and a future is built on the stack and moved with every
        // byte it does not initialise (see `dispatch`).
        let state = Box::pin(load_keyset(&self.kms, IdentifiedBy::Uuid(id), identity)).await?;
        // Asked by id, ZeroKMS answers for that id. A source that answers for
        // another would have the document walked under another keyset's PRF,
        // and cached under an id no later lookup asks for.
        if state.id != id {
            return Err(Error::KeysetMismatch {
                left: id,
                right: state.id,
            });
        }
        Ok(self.keysets().insert(state, resolution))
    }
}

/// Resolve a keyset at ZeroKMS and build the state the cipher holds for it:
/// its resolved id, the name it was selected by (a selection by id has
/// none), and the PRF keyed by its index key. The one round trip a keyset
/// costs, shared by eager loading at
/// [`init`](StackCipherBuilder::init) and lazy loading in
/// [`StackCipher::keyset`] so both hold a keyset in exactly the same shape.
/// ZeroKMS answered a load with "no such keyset" — as opposed to not
/// answering at all.
fn is_keyset_not_found(error: &Error) -> bool {
    matches!(
        error,
        Error::Kms(stack_kms::Error::LoadKeyset(
            stack_kms::LoadKeysetError::KeysetNotFound(_)
        ))
    )
}

async fn load_keyset<K: KeySource<I>, I>(
    kms: &K,
    keyset: IdentifiedBy,
    identity: &I,
) -> Result<Arc<KeysetState>, Error> {
    let name = match &keyset {
        IdentifiedBy::Name(name) => Some(name.to_string()),
        IdentifiedBy::Uuid(_) => None,
    };
    let (id, index_key) =
        crate::cipher::credential::load_index_key(kms, identity, Some(keyset)).await?;
    Ok(keyset_state_of(id, name, &index_key))
}

/// The state the cipher holds for a loaded keyset: its id, the name it was
/// selected by, and the PRF keyed by its index key. One construction for
/// every way a keyset is loaded.
fn keyset_state_of(
    id: Uuid,
    name: Option<String>,
    index_key: &stack_kms::IndexKey,
) -> Arc<KeysetState> {
    Arc::new(KeysetState {
        id,
        name,
        prf: hmac_prf_from_index_key(index_key),
    })
}

/// The client's own default keyset — the one a ZeroKMS administrator set for
/// this client — asked for by naming nothing. Loaded once: by
/// [`init`](StackCipherBuilder::init) as the key source's own identity, or
/// by the first call on the default keyset, with that call's credential,
/// when `init` had none. It is not the caller's to choose, so there is no id or
/// name to carry.
async fn load_default_keyset<K: KeySource<I>, I>(
    kms: &K,
    identity: &I,
) -> Result<Arc<KeysetState>, Error> {
    let (id, index_key) = crate::cipher::credential::load_index_key(kms, identity, None).await?;
    Ok(keyset_state_of(id, None, &index_key))
}

/// Returns the client key provider for
/// [`StackCipher::with_detected_credentials`].
///
/// The provider reads `CS_CLIENT_ID` and `CS_CLIENT_KEY` first. If they are
/// not set, the provider reads `secretkey.json` in the profile directory.
/// The workspace is the one `CS_WORKSPACE_CRN` names if that variable is
/// set, and the CLI's current workspace otherwise.
#[cfg(all(feature = "http", not(target_arch = "wasm32")))]
fn client_key_provider() -> FallbackKeyProvider<EnvKeyProvider, ProfileKeyProvider> {
    FallbackKeyProvider::new(EnvKeyProvider, ProfileKeyProvider::for_detected_workspace())
}

/// wasm32 has no filesystem, so no profile: the environment is the only source.
#[cfg(all(feature = "http", target_arch = "wasm32"))]
fn client_key_provider() -> EnvKeyProvider {
    EnvKeyProvider
}

/// Build the local HMAC-SHA256 PRF from a per-keyset
/// [`IndexKey`](crate::kms::IndexKey), wiping the intermediate stack copy of the
/// raw key bytes.
fn hmac_prf_from_index_key(index_key: &stack_kms::IndexKey) -> vitaminc_hmac::HmacSha256Prf {
    use zeroize::Zeroize;

    // `[u8; 32]` is `Copy`: the move into `Protected` leaves this stack copy
    // behind, so wipe it before returning.
    let mut key = *index_key.key();
    let prf = <vitaminc_hmac::HmacSha256Prf as vitaminc_prf::PrfKeyInit>::new(Protected::new(key));
    key.zeroize();
    prf
}

impl<K> KeysetCipher<'_, K> {
    /// Encrypt a value into a tree of individually sealed leaves.
    ///
    /// For one opaque scalar use
    /// [`Self::encrypt`] or [`Self::encrypt_with_context`].
    ///
    /// Encrypt a value, binding `context`, and seal it against fresh ZeroKMS
    /// data keys in a single batched `generate_keys` call under this keyset.
    /// Every key is requested under the [`Descriptor`] of `context`.
    ///
    /// Returns a [`Pending`](crate::Pending): await it, or first attach
    /// [audit metadata](crate::Pending::audit) for the key request. A value
    /// that cannot be planned fails when awaited, before any request.
    pub fn encrypt_tree<'a, T, A>(
        &self,
        value: T,
        context: A,
    ) -> crate::Pending<'_, StackCipherText, K>
    where
        T: Encrypt,
        A: IntoContext<'a>,
    {
        let context = context.into_context();
        match PendingStackCipherText::plan(value, context.clone()) {
            Ok(pending) => pending.into_pending(self, context),
            Err(error) => crate::Pending::failed(self, error),
        }
    }

    /// Decrypt a tree of individually sealed leaves.
    ///
    /// Like [`StackCipher::decrypt`], constrained to this keyset: a leaf sealed
    /// under any other is [`Error::ForeignKeyset`], refused before any key
    /// is retrieved.
    ///
    /// # Audit metadata
    ///
    /// ZeroKMS logs every key request with the identity that made it. To
    /// provide additional context for the audit log, call `.audit(..)`
    /// before you await the result. `.audit(..)` takes an
    /// [`AuditMetadata`](crate::AuditMetadata): facts about the call, such
    /// as its purpose or a request id.
    ///
    /// ```
    /// use stack_encrypt::{AuditMetadata, Controlled, Protected, StackCipher};
    ///
    /// # tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap().block_on(async {
    /// // With no `.kms(..)`, the cipher uses ZeroKMS. It reads credentials from
    /// // the environment, or from the profile that `npx stash auth login` writes.
    /// let cipher = StackCipher::builder()
    /// #     .kms(stack_encrypt::kms::FakeDataKeySource::new())
    ///     .init()
    ///     .await?;
    /// let keyset = cipher.default_keyset();
    /// let stored = keyset.encrypt_tree(String::from("alice"), "users/name").await?;
    ///
    /// let name: Protected<String> = keyset
    ///     .decrypt_tree(stored, "users/name")
    ///     .audit(AuditMetadata::new().with("purpose", "profile page"))
    ///     .await?;
    /// assert_eq!(name.risky_ref(), "alice");
    /// # Ok::<(), stack_encrypt::Error>(())
    /// # }).unwrap();
    /// ```
    ///
    /// ZeroKMS records the facts as given and does not verify them. The
    /// decrypt does not need them. The facts can differ from those sent
    /// with the encrypt. ZeroKMS writes the facts to its logs, so do not
    /// send plaintext or secrets.
    pub fn decrypt_tree<'s, 'a, T, A>(
        &'s self,
        ciphertext: StackCipherText,
        context: A,
    ) -> crate::Pending<'s, T, K>
    where
        T: Decrypt + 's,
        A: IntoContext<'a>,
    {
        decrypt_through(self.into(), ciphertext, context)
    }
}

/// `decrypt`, for either cipher: retrieve every leaf's data key under
/// `aad`'s descriptor, bind them onto the ciphertext, and open it into `T`
/// under the same `aad`. The work is the same through both — one
/// descriptor, one pending, one settle — and the cipher is the whole
/// difference: a [`KeysetCipher`] constrains the leaves to its keyset, a
/// [`StackCipher`] constrains nothing.
///
/// One `aad` goes to both halves, and that is the point: every leaf's AAD
/// is a derivation of the descriptor its key was minted under —
/// `for_sequence_element`, `for_map_entry`, `for_leaf` — and that
/// derivation is the library's to compute, never the caller's to supply.
pub(crate) fn decrypt_through<'s, 'a, T, K: 's>(
    cipher_ref: crate::cipher::CipherRef<'s, K>,
    ciphertext: StackCipherText,
    aad: impl IntoContext<'a>,
) -> crate::Pending<'s, T, K>
where
    T: Decrypt + 's,
{
    let context = aad.into_context().into_owned();
    crate::target::bind_pending(cipher_ref, ciphertext, Descriptor::of(context.clone()))
        .try_map(move |keyed| open_keyed(keyed, context))
}

impl<K> StackCipher<K> {
    /// Decrypt a [`StackCipherText`] into `T`, authenticating against
    /// `context`.
    ///
    /// One batched `retrieve_keys` call per keyset the leaves were sealed
    /// under, every key under the [`Descriptor`] of `context`, then vitaminc
    /// opens every leaf under the AAD it derives from the *same* `context` and
    /// walks the result into `T`'s [`Decrypt`] sink — exactly as
    /// `recipher_aead::decrypt` does over an `Aes256Cipher`. One context in,
    /// and every leaf's AAD derived from it; there is no form of this call
    /// that takes two.
    ///
    /// Not bound to a keyset: each leaf carries the id of the keyset it was
    /// sealed under, and this opens leaves from any keyset the client is
    /// authorised for. To insist on one keyset, decrypt through its
    /// [`KeysetCipher::decrypt_tree`] instead. For an owned scalar
    /// [`Ciphertext`](crate::Ciphertext), use [`DecryptFrom`](crate::DecryptFrom):
    /// `i32::decrypt_from(ciphertext, &cipher)`.
    ///
    /// # Fan-out
    ///
    /// The retrieve calls are one per *distinct keyset* among the leaves,
    /// issued in sequence, and the keyset ids come from the ciphertext —
    /// so their number is the input's to decide, up to the keysets this
    /// client can retrieve from (ZeroKMS refuses a retrieve whose tag it
    /// did not mint, and the first refusal ends the batch). A ciphertext
    /// assembled from many tenants' leaves costs a round trip per tenant to
    /// open here, whoever assembled it. A service opening rows it does not
    /// trust — one tenant's data at a time — should hold that tenant's
    /// [`KeysetCipher::decrypt_tree`], which is one round trip at most and refuses
    /// a foreign leaf before any.
    ///
    /// # Audit metadata
    ///
    /// ZeroKMS logs every key request with the identity that made it. To
    /// provide additional context for the audit log, call `.audit(..)`
    /// before you await the result. `.audit(..)` takes an
    /// [`AuditMetadata`](crate::AuditMetadata): facts about the call, such
    /// as its purpose or a request id.
    ///
    /// ```
    /// use stack_encrypt::{AuditMetadata, Controlled, Protected, StackCipher};
    ///
    /// # tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap().block_on(async {
    /// // With no `.kms(..)`, the cipher uses ZeroKMS. It reads credentials from
    /// // the environment, or from the profile that `npx stash auth login` writes.
    /// let cipher = StackCipher::builder()
    /// #     .kms(stack_encrypt::kms::FakeDataKeySource::new())
    ///     .init()
    ///     .await?;
    /// let keyset = cipher.default_keyset();
    /// let stored = keyset.encrypt_tree(String::from("alice"), "users/name").await?;
    ///
    /// let name: Protected<String> = cipher
    ///     .decrypt(stored, "users/name")
    ///     .audit(AuditMetadata::new().with("purpose", "profile page"))
    ///     .await?;
    /// assert_eq!(name.risky_ref(), "alice");
    /// # Ok::<(), stack_encrypt::Error>(())
    /// # }).unwrap();
    /// ```
    ///
    /// ZeroKMS records the facts as given and does not verify them. The
    /// decrypt does not need them. The facts can differ from those sent
    /// with the encrypt. ZeroKMS writes the facts to its logs, so do not
    /// send plaintext or secrets.
    ///
    /// This call makes one key request for each keyset the leaves were sealed
    /// under. Each request is sent with the same facts.
    pub fn decrypt<'s, 'a, T, A>(
        &'s self,
        ciphertext: StackCipherText,
        context: A,
    ) -> crate::Pending<'s, T, K>
    where
        T: Decrypt + 's,
        A: IntoContext<'a>,
    {
        decrypt_through(self.into(), ciphertext, context)
    }
}

/// A leaf with its retrieved data key bound alongside. Produced by
/// [`bind_keys`] once the batched `retrieve_keys` call has returned; opened
/// by [`BoundKeys`] under the AAD vitaminc's walk derives for its place.
pub(crate) struct KeyedLeaf {
    leaf: SealedValue,
    key: DataKey,
}

/// [`StackCipherText`] with a [`DataKey`] zipped onto every keyed leaf.
pub(crate) type KeyedCipherText = Node<KeyedLeaf>;

/// Zip retrieved keys onto the tree in the same depth-first order the
/// target layer requested them (`retrieve_requests`), so each leaf carries
/// its own key and opening it makes no assumption about the order vitaminc
/// visits leaves in.
pub(crate) fn bind_keys(
    ciphertext: StackCipherText,
    keys: &mut impl Iterator<Item = DataKey>,
) -> Result<KeyedCipherText, Unspecified> {
    fn bind(
        leaf: SealedValue,
        keys: &mut impl Iterator<Item = DataKey>,
    ) -> Result<KeyedLeaf, Unspecified> {
        let key = keys.next().ok_or(Unspecified)?;
        Ok(KeyedLeaf { leaf, key })
    }

    match ciphertext {
        CipherText::Single(leaf) => Ok(CipherText::Single(bind(leaf, keys)?)),
        CipherText::EmptySequence(leaf) => Ok(CipherText::EmptySequence(bind(leaf, keys)?)),
        CipherText::EmptyMap(leaf) => Ok(CipherText::EmptyMap(bind(leaf, keys)?)),
        CipherText::Sequence(items) => {
            let mut out = Vec::with_capacity(items.len());
            for item in items {
                out.push(bind_keys(item, keys)?);
            }
            Ok(CipherText::Sequence(out))
        }
        CipherText::Map(entries) => {
            let mut out = Vec::with_capacity(entries.len());
            for (k, v) in entries {
                out.push((k, bind_keys(v, keys)?));
            }
            Ok(CipherText::Map(out))
        }
        CipherText::Passthrough(value) => Ok(CipherText::Passthrough(value)),
        CipherText::Term(term) => Ok(CipherText::Term(term)),
        CipherText::Label(label) => Ok(CipherText::Label(label)),
    }
}

// =============================================================================
// Pending tree — planned synchronously, sealed asynchronously
// =============================================================================

/// A value planned for sealing: vitaminc's tree of pending leaves, each
/// holding its tagged plaintext and the AAD its place in the value derives,
/// with no ZeroKMS I/O done yet. [`into_pending`](Self::into_pending)
/// turns it into a [`StackCipherText`].
///
/// [`plan`](Self::plan) walks the value once, through vitaminc's
/// `EncryptSink`, which owns every container rule (element and entry AAD,
/// the empty markers, duplicate keys, a container with nothing sealed in
/// it). This crate decides only where each leaf's key comes from.
pub struct PendingStackCipherText(Node<Pending>);

impl PendingStackCipherText {
    /// Plan `value` for sealing under `context`. No key is requested.
    ///
    /// A value vitaminc refuses to encrypt as given (a map with a repeated
    /// key, a container whose every child is a passthrough, a nesting deeper
    /// than the transport carries) is [`Error::Aead`], as it is when the
    /// value is sealed in one step.
    pub fn plan<'a, P: Encrypt>(value: P, context: impl IntoAad<'a>) -> Result<Self, Error> {
        recipher_aead::plan::<_, Unspecified, _>(value, context)
            .map(Self)
            .map_err(|_| Error::Aead)
    }

    /// Number of leaves that need a ZeroKMS data key: every leaf, the empty
    /// markers included; a passthrough, a term or a label needs none.
    pub(crate) fn key_count(&self) -> usize {
        fn count(node: &Node<Pending>) -> usize {
            match node {
                CipherText::Single(_) | CipherText::EmptySequence(_) | CipherText::EmptyMap(_) => 1,
                CipherText::Sequence(items) => items.iter().map(count).sum(),
                CipherText::Map(entries) => entries.iter().map(|(_, v)| count(v)).sum(),
                CipherText::Passthrough(_) | CipherText::Term(_) | CipherText::Label(_) => 0,
            }
        }
        count(&self.0)
    }

    /// Seal the whole tree. The result is a
    /// [`Pending`](crate::Pending). Awaiting it generates one data
    /// key for each keyed leaf, then seals every leaf. All the keys come
    /// from one batched ZeroKMS call, under the [`Descriptor`] of `context`.
    /// A tree that has only passthrough leaves makes no call.
    ///
    /// `context` is the context the tree was planned under — the value passed to
    /// [`plan`](Self::plan), in the same shape (see the
    /// [descriptor docs](crate::context::descriptor)). The tree itself only carries
    /// the *derived* per-leaf AADs, so the root is named here; nothing can
    /// check that the two agree, which is why [`KeysetCipher::encrypt_tree`], which
    /// does both steps from one value, is the form to prefer.
    ///
    /// Await the result. To send audit metadata with the key request, call
    /// [`.audit(..)`](crate::Pending::audit) on the result first.
    ///
    /// A caller can have *several* trees that were planned independently,
    /// such as one for each record field in a language binding. Merge them
    /// with [`Pending::zip`](crate::Pending::zip) or
    /// [`Pending::all`](crate::Pending::all). The whole assembly
    /// then seals in **one** batched `generate_keys` call.
    ///
    /// This method settles through [`seal_pending`](crate::target), the
    /// request carrier of the target layer. `encrypt_into_with_context`
    /// into a `StackCipherText` settles through it too. So a tree is sealed
    /// in one way, through one path to ZeroKMS.
    ///
    /// **Context contract.** The cipher-directed path deliberately accepts
    /// *any* AAD, including none at all (`()`) — it mirrors
    /// `Aes256Cipher`, where AAD-less sealing is a legitimate AEAD use,
    /// opened symmetrically by [`StackCipher::decrypt`]. But a tree that
    /// will be opened through the target layer's
    /// [`DecryptSource`](crate::target::DecryptSource) — a per-field record
    /// assembly in an FFI front-end, say — is bound by that layer's rule: it
    /// opens only under a [`NonEmpty`](crate::NonEmpty) context, so seal
    /// under one here (a `NonEmpty<T>` is an [`IntoContext`] like any other, and
    /// encodes exactly as `T` does) or the ciphertext can never be read that
    /// way.
    pub fn into_pending<'c, 'a, K>(
        self,
        cipher: &'a KeysetCipher<'_, K>,
        context: impl IntoContext<'c>,
    ) -> crate::Pending<'a, StackCipherText, K> {
        let context = context.into_context();
        crate::target::seal_pending(cipher, self, Descriptor::from_piece(&context))
            .under_context(context.clone().into_owned(), context.into_owned())
    }

    /// Seal under `keyset_id`, drawing one key per leaf from `keys` in
    /// vitaminc's walk order. A leaf with no key left is refused.
    pub(crate) fn seal_with(
        self,
        keyset_id: Uuid,
        mut keys: impl Iterator<Item = DataKeyWithTag>,
    ) -> Result<StackCipherText, Unspecified> {
        let minted = MintedKeys {
            keyset_id,
            keys: RefCell::new(&mut keys),
        };
        seal_all(&minted, self.0).map_err(|_| Unspecified)
    }
}

// =============================================================================
// Leaf crypto
// =============================================================================

/// Build the per-leaf vitaminc cipher from a ZeroKMS data key.
///
/// Each leaf has its own data key, so each leaf gets its own
/// [`Aes256Cipher`] (and with it a fresh random nonce — the ZeroKMS IV is a
/// key identifier only, never reused as a nonce).
fn leaf_cipher(key: &DataKey) -> Result<Aes256Cipher, Unspecified> {
    // `Key::from` moves the 32 bytes straight into a `Protected`; the source
    // `DataKey` is wiped on its own drop.
    Aes256Cipher::new(&AesKey::from(*key.key()))
}

/// Derives the effective AAD every leaf is sealed against — and opened
/// under — binding the caller's derived AAD, the ZeroKMS key `tag`, the
/// keyset the key was minted under, and the [`SealedValue::FORMAT_VERSION`]
/// byte that prefixes the leaf's frozen byte encoding.
///
/// The labelled five-piece PAE can never collide with a caller's own
/// composite AAD (a tuple encodes with no leading domain label) or with
/// vitaminc's internal derivations (different labels). Binding the format
/// version and the keyset id under the tag is what makes those bytes in
/// [`SealedValue::to_bytes`] more than parse hints: bytes relabelled with a
/// different version fail verification instead of selecting different
/// parsing and derivation rules — mirroring vitaminc's `Context::for_leaf`,
/// which binds the *inner* [`LocalCipherText`](recipher_aead::LocalCipherText) wire version the same way —
/// and a leaf re-pointed at another keyset fails verification instead of
/// asking that keyset for a key it never minted.
///
/// The domain label deliberately carries no `/v1` suffix: the version is a
/// *parameter* here, not part of the label.
///
/// # Breaking change
///
/// This derivation has changed twice while the crate is `publish = false`
/// (an unlabelled `PAE(aad, tag)` tuple; then a four-piece labelled form
/// without the keyset id), each time without a version bump, because only
/// dev-persisted data existed. A leaf sealed under an earlier form fails
/// authentication in `open_leaf` with a plain AEAD error, indistinguishable
/// from tampering; re-encrypt anything that matters.
fn leaf_aad(aad: &Context<'_>, keyset_id: Uuid, tag: &[u8]) -> Context<'static> {
    const LEAF_AAD_DOMAIN: &[u8] = b"stack-encrypt/leaf";
    Context::pae(&[
        LEAF_AAD_DOMAIN,
        &[SealedValue::FORMAT_VERSION],
        keyset_id.as_bytes(),
        aad.as_bytes(),
        tag,
    ])
}

/// Seal one leaf's tagged plaintext under a freshly generated data key.
///
/// The AAD is the [`leaf_aad`] derivation of the AAD vitaminc derived for
/// the leaf's place, the keyset the key was minted under, and the key
/// `tag` — `tag` is always bound, so the leaf is cryptographically tied to
/// its ZeroKMS data key.
fn seal_leaf(
    plaintext: Protected<Vec<u8>>,
    aad: &Context<'_>,
    keyset_id: Uuid,
    key: DataKeyWithTag,
) -> Result<SealedValue, Unspecified> {
    // The `DataKeySource` is caller-supplied, so the key tag is not trusted
    // to fit the frozen byte format's `u16` length field: an oversized tag
    // must fail here — the last construction site — or `to_bytes` would emit
    // a length field that no longer frames the tag and `from_bytes` would
    // stop inverting it.
    SealedValue::tag_fits_length_field(&key.tag).map_err(|_| Unspecified)?;
    let iv = key.key.iv;
    let cipher = leaf_cipher(&key.key)?;
    let ciphertext = cipher.seal(plaintext, &leaf_aad(aad, keyset_id, &key.tag))?;
    Ok(SealedValue {
        keyset_id,
        iv,
        tag: key.tag,
        ciphertext,
    })
}

/// Open one keyed leaf under `aad`, returning its tagged plaintext.
fn open_leaf(keyed: KeyedLeaf, aad: &Context<'_>) -> Result<Protected<Vec<u8>>, Unspecified> {
    let KeyedLeaf { leaf, key } = keyed;
    let cipher = leaf_cipher(&key)?;
    cipher.open(leaf.ciphertext, &leaf_aad(aad, leaf.keyset_id, &leaf.tag))
}

// =============================================================================
// The vitaminc ciphers: one leaf at a time, keys already in hand
// =============================================================================

/// The sealing half of this crate's vitaminc [`Cipher`]: seals each leaf
/// under the next of a batch of data keys ZeroKMS has already generated,
/// in the order vitaminc's [`seal_all`] visits the leaves.
///
/// The batch is fetched before the walk, in one `generate_keys` call per
/// pending (see [`PendingStackCipherText::into_pending`]), so the walk itself is
/// synchronous. A leaf for which no key is left is refused.
struct MintedKeys<'k, I> {
    keyset_id: Uuid,
    keys: RefCell<&'k mut I>,
}

impl<I: Iterator<Item = DataKeyWithTag>> Cipher for MintedKeys<'_, I> {
    type Leaf = SealedValue;
    type Error = Unspecified;

    fn seal(
        &self,
        plaintext: Protected<Vec<u8>>,
        aad: &Context<'_>,
    ) -> Result<SealedValue, Unspecified> {
        let key = self.keys.borrow_mut().next().ok_or(Unspecified)?;
        seal_leaf(plaintext, aad, self.keyset_id, key)
    }

    /// Opening goes through [`BoundKeys`], whose leaves carry their
    /// retrieved keys. A minted key is never used to open.
    fn open(&self, _: SealedValue, _: &Context<'_>) -> Result<Protected<Vec<u8>>, Unspecified> {
        Err(Unspecified)
    }
}

/// The opening half of this crate's vitaminc [`Cipher`]: opens a leaf
/// whose retrieved data key [`bind_keys`] has already bound to it, under
/// the AAD vitaminc's walk derives for the leaf's place. vitaminc then
/// checks the empty markers and the container rules and hands each
/// scalar to the sink, so the decrypt side has one definition of the
/// per-node AAD, shared with every other vitaminc cipher.
pub(crate) struct BoundKeys;

impl Cipher for BoundKeys {
    type Leaf = KeyedLeaf;
    type Error = Unspecified;

    /// Sealing goes through [`MintedKeys`]: a leaf is sealed under a key
    /// generated for it, never one retrieved for another leaf.
    fn seal(&self, _: Protected<Vec<u8>>, _: &Context<'_>) -> Result<KeyedLeaf, Unspecified> {
        Err(Unspecified)
    }

    fn open(&self, leaf: KeyedLeaf, aad: &Context<'_>) -> Result<Protected<Vec<u8>>, Unspecified> {
        open_leaf(leaf, aad)
    }
}

/// Open a key-bound tree into `T` under `aad`. A wrong key or AAD, a
/// tampered leaf or marker, and a malformed tree are [`Error::Aead`]. A tree
/// that opens but holds a value that is not a `T` is [`Error::OpenedType`]:
/// every leaf authenticated, so it was sealed as another type, not altered.
///
/// Each leaf authenticates on its own, under its context and its place's
/// AAD (a map entry's key). Which entries a map holds and the order of a
/// sequence are deliberately not authenticated: stored values map to rows
/// and columns that a database returns in any order and a query selects in
/// part. A refusal of a container's shape is therefore `OpenedType` like any
/// other, not `Aead`. Authenticating membership may suit other uses later;
/// it is not what this crate does.
pub(crate) fn open_keyed<'a, T: Decrypt>(
    keyed: KeyedCipherText,
    aad: impl IntoAad<'a>,
) -> Result<T, Error> {
    recipher_aead::decrypt(&BoundKeys, keyed, aad).map_err(opened_error::<T>)
}

/// What a failed open is to the caller. Only the sink's refusal is told
/// apart, and only by the type it wanted: the `DecodeError` itself can name
/// a map key, which is not repeated.
fn opened_error<T>(error: DecryptError<DecodeError, Unspecified>) -> Error {
    match error {
        DecryptError::Sink(DecodeError::Expected(expected)) => Error::OpenedType { expected },
        DecryptError::Sink(_) => Error::OpenedType {
            expected: std::any::type_name::<T>(),
        },
        _ => Error::Aead,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A failed open is `Aead` unless the leaves authenticated and only the
    /// sink refused: then it is `OpenedType`, naming the kind the sink
    /// wanted, or the target type when the refusal names no kind (and never
    /// the map key a refusal can carry).
    #[test]
    fn only_a_sink_refusal_is_told_apart_from_aead() {
        let opened = |error| opened_error::<u32>(error);
        assert!(matches!(
            opened(DecryptError::Sink(DecodeError::Expected("i32"))),
            Error::OpenedType { expected: "i32" }
        ));
        for refusal in [
            DecodeError::MissingField("age"),
            DecodeError::unknown_key("ssn"),
            DecodeError::duplicate_key("ssn"),
        ] {
            assert!(matches!(
                opened(DecryptError::Sink(refusal)),
                Error::OpenedType { expected: "u32" }
            ));
        }
        for failure in [
            DecryptError::Cipher(Unspecified),
            DecryptError::Auth,
            DecryptError::Malformed,
        ] {
            assert!(matches!(opened(failure), Error::Aead));
        }
    }

    /// Through a real open: a leaf of another kind, and a container whose
    /// shape the target refuses, are both `OpenedType`. Membership and order
    /// are not authenticated, by design (see `open_keyed`), so a container
    /// the target cannot read is a shape mismatch, not tampering.
    #[tokio::test]
    async fn a_leaf_or_a_container_of_another_shape_is_opened_type() {
        let cipher = StackCipher::builder()
            .kms(stack_kms::FakeDataKeySource::new())
            .init()
            .await
            .unwrap();
        let keyset = cipher.default_keyset();
        let leaf = keyset.encrypt_tree(7u32, "users/age").await.unwrap();
        let opened: Result<String, _> = cipher.decrypt(leaf, "users/age").await;
        assert!(
            matches!(opened, Err(Error::OpenedType { .. })),
            "{opened:?}"
        );
        let seq = keyset
            .encrypt_tree(vec![7u32, 8], "users/age")
            .await
            .unwrap();
        let opened: Result<u32, _> = cipher.decrypt(seq, "users/age").await;
        assert!(
            matches!(opened, Err(Error::OpenedType { .. })),
            "{opened:?}"
        );
    }

    /// A cipher's `Debug` — and a keyset handle's — names the keyset and the
    /// source's type and stops there: the cache behind a cipher holds every
    /// loaded keyset's index key, a handle carries its keyset's, and the
    /// backend holds the credentials.
    #[tokio::test]
    async fn debug_shows_the_keyset_and_the_source_type_only() {
        let cipher = StackCipher::builder()
            .kms(stack_kms::FakeDataKeySource::new())
            .init()
            .await
            .unwrap();
        let keyset = cipher.default_keyset();
        let keyset_id = keyset.keyset_id().await.unwrap().to_string();

        for (debug, type_name) in [
            (format!("{cipher:?}"), "StackCipher {"),
            (format!("{keyset:?}"), "KeysetCipher {"),
        ] {
            assert!(debug.starts_with(type_name), "{debug}");
            assert!(debug.contains(&keyset_id), "{debug}");
            assert!(debug.contains("FakeDataKeySource"), "{debug}");
            assert!(debug.ends_with(", .. }"), "non-exhaustive: {debug}");
        }
    }

    /// Each half of the cipher does one thing: a minted key never opens a
    /// leaf, and a key bound to a leaf for opening never seals one.
    #[test]
    fn each_half_of_the_cipher_refuses_the_other_halfs_work() {
        let leaf =
            SealedValue::from_parts(Uuid::nil(), [0; 16], vec![1; 4], vec![2; 32]).expect("a leaf");
        let mut keys = std::iter::empty::<DataKeyWithTag>();
        let minted = MintedKeys {
            keyset_id: Uuid::nil(),
            keys: RefCell::new(&mut keys),
        };
        let aad = Context::from_encoded(b"aad");
        assert!(minted.open(leaf, &aad).is_err(), "a minted key never opens");
        assert!(
            minted.seal(Protected::new(vec![1]), &aad).is_err(),
            "and seals nothing once the batch is spent"
        );
        assert!(
            BoundKeys.seal(Protected::new(vec![1]), &aad).is_err(),
            "a bound key never seals"
        );
    }

    /// Byte-level pin for the [`leaf_aad`] derivation. This is part of the
    /// frozen leaf format: a change to the domain label, the version byte,
    /// the keyset id's place, the piece order, or the PAE framing makes
    /// every stored leaf fail authentication, so it must be deliberate —
    /// and, once anything is stored, must come with a
    /// [`SealedValue::FORMAT_VERSION`] bump, which this pin forces into view.
    #[test]
    fn leaf_aad_bytes_are_pinned() {
        let keyset = Uuid::from_bytes(*b"keyset-fixture16");
        let aad = leaf_aad(&Context::from_encoded(b"caller-aad"), keyset, b"key-tag");
        let hex: String = aad.as_bytes().iter().map(|b| format!("{b:02x}")).collect();
        // PAE: LE64 count (5) ‖ per piece LE64 length ‖ piece, the pieces
        // being "stack-encrypt/leaf", [FORMAT_VERSION], the keyset id's 16
        // bytes, the caller AAD, and the key tag.
        assert_eq!(
            hex,
            "05000000000000001200000000000000737461636b2d656e63727970742f6c65616601000000000000000110000000000000006b65797365742d6669787475726531360a0000000000000063616c6c65722d61616407000000000000006b65792d746167"
        );
    }
}
