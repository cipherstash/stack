//! Keysets: the one thing a client holds more than one of.
//!
//! A [`StackCipher`] belongs to a client — one ZeroKMS client, one client
//! key — and a client may use any number of keysets: one per tenant is the
//! common shape. A [`KeysetCipher`] is the cipher bound to one of them, and
//! it is what every operation that *mints* something binds to: sealing
//! values, sealing records, deriving index terms. Decrypting is not bound
//! to a keyset (a sealed leaf carries the id of the keyset it was sealed
//! under). For an owned scalar, import [`DecryptFrom`](crate::DecryptFrom)
//! and use `i32::decrypt_from(ciphertext, &cipher)`; [`KeysetCipher::decrypt`]
//! adds the keyset constraint. For a structural tree, [`StackCipher::decrypt`]
//! opens across keysets and [`KeysetCipher::decrypt_tree`] adds that constraint.
//!
//! Keysets load lazily. [`StackCipher::keyset`] selects a keyset by id or
//! by name, makes no request and cannot fail. The first call on the handle
//! that is awaited resolves the keyset through a bounded cache and loads
//! it from ZeroKMS on a miss: one round trip, paid once per keyset per
//! process (or again after eviction). The default keyset — the one named
//! on the builder, else the client's — is loaded eagerly by
//! [`init`](crate::StackCipherBuilder::init), so a misconfigured client
//! fails at startup, and never evicts. A key source that takes a
//! credential with each call is the exception: `init` has no credential
//! to load the default keyset with, so the first call on the default
//! keyset that is awaited loads it ([`StackCipher::default_keyset`]). A
//! call on any other keyset loads that keyset, and not the default one.
//!
//! # Ids are identity; names are looked up
//!
//! A keyset's id is its identity: a sealed leaf carries it, and an id
//! selection never needs re-checking. A name is a lookup ZeroKMS answers,
//! and ZeroKMS lets a keyset be renamed, so a name the cipher resolved
//! earlier can point at a different keyset later. The cache therefore
//! treats a name-to-id binding as fresh for a bounded time
//! ([`DEFAULT_NAME_TTL`], `StackCipherBuilder::keyset_name_ttl`) and
//! re-asks ZeroKMS after that — the way a resolver treats a DNS record.
//! Within the window a rename is invisible; a `Duration::ZERO` window makes
//! every name selection a round trip. The default keyset's builder-time
//! name is bound the same way: after the window, selecting it by name asks
//! ZeroKMS again.
//!
//! A keyset has one name at a time in ZeroKMS, so the cache keeps one name
//! per keyset: resolving a keyset under a new name means its old name was
//! renamed away, and that binding goes. And because resolutions run outside
//! the lock, their answers can land in any order; a binding follows the
//! *later lookup*, whichever answer arrives first, so an answer from before
//! a rename cannot overwrite one from after it — neither under the same
//! name, nor by taking back the name the keyset has since left, nor by
//! arriving after eviction has forgotten the answer it would have lost to,
//! nor after ZeroKMS has answered a later lookup that the name is bound to
//! nothing.

use std::collections::HashMap;
use std::fmt;
use std::num::NonZeroUsize;
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};

use stack_kms::IdentifiedBy;
use uuid::Uuid;
use vitaminc_hmac::HmacSha256Prf;

#[cfg(test)]
use crate::credential::KeySource;
use crate::StackCipher;

/// How long a name-to-id binding is trusted before a selection by that
/// name asks ZeroKMS again. Five minutes bounds how long a rename can go
/// unnoticed by a running process; `StackCipherBuilder::keyset_name_ttl`
/// changes it.
pub const DEFAULT_NAME_TTL: Duration = Duration::from_secs(5 * 60);

/// What the cipher holds per loaded keyset: its resolved id, the name it was
/// loaded under if any, and the PRF keyed by its index key.
pub(crate) struct KeysetState {
    pub(crate) id: Uuid,
    pub(crate) name: Option<String>,
    pub(crate) prf: HmacSha256Prf,
}

/// A loaded keyset in the cache, with the name it is currently bound under
/// if any — kept across replacement so the binding is dropped when the id
/// is evicted, however the entry was last loaded — and the lookup whose
/// answer last spoke for it.
///
/// The default keyset is an `Entry` too, held apart from the bound rather
/// than shaped differently: its state never changes and it never evicts, but
/// its name binding ages, moves and reorders like any other, and every
/// accessor on [`KeysetCache`] reaches it through the same two lines
/// ([`entry`](KeysetCache::entry) / [`entry_mut`](KeysetCache::entry_mut)).
struct Entry {
    state: Arc<KeysetState>,
    last_used: u64,
    name: Option<String>,
    resolution: Resolution,
}

/// A name-to-id binding: when ZeroKMS last confirmed it, and which lookup
/// asked.
struct Alias {
    id: Uuid,
    resolved_at: Instant,
    resolution: Resolution,
}

impl Alias {
    /// Whether the binding is still trusted at `now`. Strictly within the
    /// window: a zero window is never fresh, whatever the clock's
    /// resolution — even read at the very instant it was bound, which is
    /// what a coarse clock reports for a binding made moments ago.
    fn is_fresh_at(&self, now: Instant, ttl: Duration) -> bool {
        now.saturating_duration_since(self.resolved_at) < ttl
    }
}

/// A lookup's place in the order of lookups that went to ZeroKMS. The
/// caller carries it from [`get`](KeysetCache::get) to
/// [`insert`](KeysetCache::insert), where an answer is applied only if it is
/// later than the one that already spoke for that keyset, and its name only
/// if it is later than the one that produced that name's binding — answers
/// land in any order, and a later question has the later answer.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct Resolution(u64);

impl Resolution {
    /// Whether this lookup came after `other`: the one comparison every
    /// ordering rule in [`KeysetCache`] is written in. Strict — each lookup
    /// takes its own ticket, so two answers never share one, and "later"
    /// never includes the answer itself.
    fn is_later_than(self, other: Resolution) -> bool {
        self > other
    }
}

/// What a lookup found.
pub(crate) enum Lookup {
    /// A loaded keyset, and (for a name) a binding within its window.
    Hit(Arc<KeysetState>),
    /// A name binding past its window (the keyset it named may still be
    /// loaded, but whether the name still means it is ZeroKMS's to say): the
    /// caller re-resolves the name with ZeroKMS and [`insert`]s the result
    /// with this ticket, which refreshes the binding — or moves it, if the
    /// name did.
    ///
    /// [`insert`]: KeysetCache::insert
    Stale(Resolution),
    /// Nothing loaded for this id, or no binding for this name: the caller
    /// loads it and [`insert`]s the result with this ticket.
    ///
    /// [`insert`]: KeysetCache::insert
    Miss(Resolution),
}

/// The bounded, least-recently-used cache of loaded keysets behind
/// [`StackCipher::keyset`].
///
/// Entries are keyed by id, with a name index beside them for the names
/// each id has been resolved under. Eviction drops the least recently
/// *used* entry, where a use is any lookup hit, together with every name
/// bound to it; nothing stored depends on the cache (a sealed leaf carries
/// its keyset id, and terms carry nothing), so eviction is invisible except
/// for the round trip the next lookup pays. The default keyset is held
/// apart and never evicts, though its name binding ages like any other.
///
/// Hits are `O(1)`; an insert into a full cache scans for the oldest entry,
/// `O(n)` in the bound, which is the rare case by construction. The name
/// index is bounded by the entries it serves: one binding per cached id at
/// most, plus the default's, and a binding goes when its id does or when
/// the keyset is resolved under another name. What an evicted entry — or a
/// name ZeroKMS answered is bound to nothing — leaves behind is one
/// watermark, not a record per name: see [`watermark`](Self::watermark).
pub(crate) struct KeysetCache {
    capacity: NonZeroUsize,
    name_ttl: Duration,
    /// Monotonic use counter; an entry's tick is the last time it was hit.
    tick: u64,
    /// Monotonic lookup counter; see [`Resolution`].
    resolutions: u64,
    /// The default keyset's entry, held apart from the bound: it never
    /// evicts, and [`insert`](Self::insert) never replaces its state.
    /// `None` until the default keyset is loaded
    /// ([`hold_default`](Self::hold_default)). A cipher whose key source
    /// takes a credential with each call selects keysets before that.
    default: Option<Entry>,
    /// The latest lookup whose answer the cache holds nothing of to order
    /// an older answer against: one eviction has forgotten, or one ZeroKMS
    /// answered with "no keyset has this name".
    ///
    /// A keyset carries the order of the answers that spoke for it, and a
    /// binding the order of the lookup that made it; evicting the keyset
    /// drops both, and an answer older than what went would then find
    /// nothing left to say it is the older one. So every eviction leaves the
    /// entry's place here — its own bindings never sat later in the order
    /// than it does, since the insert that binds a name is the insert that
    /// stamps the entry — and no binding is made from an answer older than
    /// this. A negative answer is the same case from the start: it is an
    /// answer about a name that the cache holds no binding for, so it too
    /// leaves its place here ([`forget`](Self::forget)), and an earlier
    /// positive answer still in flight cannot bind the name after it. The
    /// name is the only thing an answer too old to order can get wrong: an
    /// id's key material is the same whichever lookup asked, so it still
    /// caches.
    ///
    /// It is one watermark for all names rather than one per forgotten name
    /// — a cache whose whole contract is a bound must not grow a record per
    /// name it has evicted or been told is unbound — so it also refuses some
    /// bindings an older lookup could have made safely. That costs a round
    /// trip on the next selection by such a name, in the eviction regime
    /// that is already paying them.
    watermark: Resolution,
    by_id: HashMap<Uuid, Entry>,
    by_name: HashMap<String, Alias>,
}

impl KeysetCache {
    /// The bound a [`StackCipher`] uses unless the builder says otherwise:
    /// a thousand-tenant process pays ZeroKMS once per tenant per cold
    /// start and then not again.
    pub(crate) const DEFAULT_CAPACITY: NonZeroUsize = NonZeroUsize::MIN.saturating_add(1023);

    /// An empty cache. The default keyset is not loaded yet.
    pub(crate) fn new(capacity: NonZeroUsize, name_ttl: Duration) -> Self {
        Self {
            capacity,
            name_ttl,
            tick: 0,
            resolutions: 0,
            watermark: Resolution(0),
            default: None,
            by_id: HashMap::new(),
            by_name: HashMap::new(),
        }
    }

    /// The default keyset is loaded: hold `default` apart from the bound
    /// from now on. The first call decides, and a second changes nothing.
    ///
    /// A selection by id or by name may have loaded this keyset already,
    /// as one of the bounded entries. That entry leaves the bound. It
    /// keeps its name binding and its place in the order of lookups, and
    /// takes the state given here, so every later lookup is answered with
    /// the state the cipher holds as its default.
    ///
    /// Otherwise the entry is new, and its builder-time name, if any, is
    /// bound now, as the answer older than every lookup.
    pub(crate) fn hold_default(&mut self, default: Arc<KeysetState>) {
        if self.default.is_some() {
            return;
        }
        if let Some(entry) = self.by_id.remove(&default.id) {
            self.default = Some(Entry {
                state: default,
                ..entry
            });
            return;
        }
        let (id, name) = (default.id, default.name.clone());
        self.default = Some(Entry {
            state: default,
            last_used: 0,
            name: None,
            resolution: Resolution(0),
        });
        if let Some(name) = name {
            let _ = self.bind(&name, id, Resolution(0));
        }
    }

    /// The ticket for a lookup that is about to go to ZeroKMS.
    fn resolution(&mut self) -> Resolution {
        self.resolutions += 1;
        Resolution(self.resolutions)
    }

    /// Whether `id` is the keyset held apart from the bound.
    fn is_default(&self, id: Uuid) -> bool {
        self.default
            .as_ref()
            .is_some_and(|default| default.state.id == id)
    }

    /// The entry for `id`, whether it is the default's or one of the bounded
    /// ones. This and [`entry_mut`](Self::entry_mut) are the only two places
    /// that know the default is held apart, so every rule below — ordering,
    /// binding, forgetting a name — is written once and applies to it too.
    fn entry(&self, id: Uuid) -> Option<&Entry> {
        if self.is_default(id) {
            self.default.as_ref()
        } else {
            self.by_id.get(&id)
        }
    }

    /// [`entry`](Self::entry), mutably.
    fn entry_mut(&mut self, id: Uuid) -> Option<&mut Entry> {
        if self.is_default(id) {
            self.default.as_mut()
        } else {
            self.by_id.get_mut(&id)
        }
    }

    /// Mark `id` most recently used and hand back its state, if the cache
    /// holds it at all.
    fn touch(&mut self, id: Uuid) -> Option<Arc<KeysetState>> {
        let tick = self.tick + 1;
        let entry = self.entry_mut(id)?;
        entry.last_used = tick;
        let state = Arc::clone(&entry.state);
        self.tick = tick;
        Some(state)
    }

    /// Look a keyset up by id or name, marking it most recently used.
    pub(crate) fn get(&mut self, by: &IdentifiedBy) -> Lookup {
        let (id, fresh) = match by {
            IdentifiedBy::Uuid(id) => (*id, true),
            IdentifiedBy::Name(name) => match self.by_name.get::<str>(name) {
                Some(alias) => (alias.id, alias.is_fresh_at(Instant::now(), self.name_ttl)),
                None => return Lookup::Miss(self.resolution()),
            },
        };
        let Some(state) = self.touch(id) else {
            return Lookup::Miss(self.resolution());
        };
        if fresh {
            Lookup::Hit(state)
        } else {
            Lookup::Stale(self.resolution())
        }
    }

    /// Record a keyset ZeroKMS just resolved for the lookup `resolution`,
    /// evicting the least recently used entry first if the cache is full
    /// and the id is new. Resolving the default keyset again never replaces
    /// its state.
    ///
    /// The name it was resolved under (if any) is bound to its id as of now
    /// — refreshing a binding that had aged, or moving one whose keyset was
    /// renamed — unless a later lookup has already bound that name, in
    /// which case this answer is the older one and the binding stands. A
    /// keyset has one name, so binding it under a new name drops the old
    /// one; and a name that moved to this keyset is dropped from the keyset
    /// it used to name. No binding outlives the id it names.
    ///
    /// An answer older than the one this keyset already holds is dropped
    /// whole. It has nothing newer to say about the keyset, and applying it
    /// would undo what a later lookup applied — restoring, under a full
    /// window, a name the keyset has since been renamed away from.
    ///
    /// Returns what the lookup should be answered with, which is not always
    /// what ZeroKMS said: when a later lookup has already spoken — for the
    /// name this one asked under first, else for this keyset — the caller
    /// gets that later answer, the same one every selection after it gets.
    /// The name comes first because it is what the caller asked: an answer
    /// older than what its keyset holds *and* than what its name is bound
    /// to is answered by the name, since the keyset's later answer may have
    /// come under another name. The answer that lost is not handed out even
    /// once, and that is decided before this insert evicts anything: the
    /// entry it evicts can be the very winner. An answer nothing later
    /// contradicts is returned as it is, whether or not its name bound (an
    /// answer older than the watermark has no binding left to lose to, and
    /// is still the latest thing the cache knows about its name).
    pub(crate) fn insert(
        &mut self,
        state: Arc<KeysetState>,
        resolution: Resolution,
    ) -> Arc<KeysetState> {
        // A name lookup is answered with whatever the name means now: when
        // a later lookup has already bound it — to this keyset or another —
        // the caller gets that keyset (held, since no binding outlives its
        // id), and `bind` below refuses this answer as the older one. Taken
        // first: before the keyset's own order is consulted, since the name
        // is what was asked, and before eviction, which can take that very
        // binding with the entry it evicts and leave this answer looking
        // uncontradicted.
        let later = state
            .name
            .as_deref()
            .and_then(|name| self.by_name.get(name))
            .filter(|alias| alias.resolution.is_later_than(resolution))
            .and_then(|alias| self.entry(alias.id))
            .map(|entry| Arc::clone(&entry.state));
        if let Some(entry) = self.entry(state.id) {
            if entry.resolution.is_later_than(resolution) {
                return later.unwrap_or_else(|| Arc::clone(&entry.state));
            }
        }
        // Evict before binding: the entry that goes may be the one whose
        // answer this one is older than, and its place in the order must be
        // on the watermark before `bind` consults it — or an answer from
        // before a rename binds a name it should have lost to the entry its
        // own insert evicts.
        if !self.is_default(state.id)
            && !self.by_id.contains_key(&state.id)
            && self.by_id.len() >= self.capacity.get()
        {
            self.evict_oldest();
        }
        // `bind` gives the entry the name it binds, when the cache already
        // holds one; a first insert carries it over below instead.
        let bound = match &state.name {
            Some(name) => self.bind(name, state.id, resolution),
            None => false,
        };
        let answer = later.unwrap_or_else(|| Arc::clone(&state));
        if self.is_default(state.id) {
            if let Some(default) = &mut self.default {
                default.resolution = resolution;
            }
            return answer;
        }
        self.tick += 1;
        match self.by_id.get_mut(&state.id) {
            Some(entry) => {
                entry.state = state;
                entry.last_used = self.tick;
                entry.resolution = resolution;
            }
            None => {
                let name = bound.then(|| state.name.clone()).flatten();
                let _ = self.by_id.insert(
                    state.id,
                    Entry {
                        state,
                        last_used: self.tick,
                        name,
                        resolution,
                    },
                );
            }
        }
        answer
    }

    /// Bind `name` to `id` for the lookup `resolution`; false if a later
    /// lookup already bound it, or if this answer is older than a place in
    /// the order the cache has since let go of ([`watermark`]). Also
    /// unbinds the name this id was bound under before, and unbinds this
    /// name from the id it named before.
    ///
    /// [`watermark`]: Self::watermark
    fn bind(&mut self, name: &str, id: Uuid, resolution: Resolution) -> bool {
        if self.watermark.is_later_than(resolution) {
            return false;
        }
        if let Some(alias) = self.by_name.get(name) {
            if alias.resolution.is_later_than(resolution) {
                return false;
            }
            if alias.id != id {
                self.forget_name_of(alias.id, name);
            }
        }
        if let Some(previous) = self.current_name_of(id) {
            if previous != name {
                let _ = self.by_name.remove(&previous);
            }
        }
        let _ = self.by_name.insert(
            name.to_owned(),
            Alias {
                id,
                resolved_at: Instant::now(),
                resolution,
            },
        );
        // The keyset claims the name it is now bound under, so eviction can
        // take the binding with it. An id the cache does not hold yet is
        // about to be inserted by `insert`, which carries the name over.
        if let Some(entry) = self.entry_mut(id) {
            entry.name = Some(name.to_owned());
        }
        true
    }

    /// The name `id` is currently bound under, if any.
    fn current_name_of(&self, id: Uuid) -> Option<String> {
        self.entry(id).and_then(|entry| entry.name.clone())
    }

    /// ZeroKMS answered the lookup `resolution` for `name` with "no keyset
    /// has this name". That is an answer about the name, and it orders
    /// like one: a binding an earlier lookup made goes (a later lookup's
    /// stands — the name may have been given out again since), and the
    /// [`watermark`](Self::watermark) rises to this lookup, so an earlier
    /// positive answer still in flight cannot bind the name after ZeroKMS
    /// has said it is bound to nothing. Only ZeroKMS's own answer counts:
    /// a lookup that failed to get one (transport, auth) says nothing about
    /// the name and must not come here.
    pub(crate) fn forget(&mut self, name: &str, resolution: Resolution) {
        self.watermark = self.watermark.max(resolution);
        let Some(alias) = self.by_name.get(name) else {
            return;
        };
        if alias.resolution.is_later_than(resolution) {
            return;
        }
        let id = alias.id;
        let _ = self.by_name.remove(name);
        self.forget_name_of(id, name);
    }

    /// `name` moved away from `id`: the id no longer claims it.
    fn forget_name_of(&mut self, id: Uuid, name: &str) {
        if let Some(entry) = self.entry_mut(id) {
            if entry.name.as_deref() == Some(name) {
                entry.name = None;
            }
        }
    }

    fn evict_oldest(&mut self) {
        let Some(oldest) = self
            .by_id
            .iter()
            .min_by_key(|(_, entry)| entry.last_used)
            .map(|(id, _)| *id)
        else {
            return;
        };
        if let Some(entry) = self.by_id.remove(&oldest) {
            // The entry's place in the order outlives it as a watermark:
            // once it is gone there is nothing left to order an older answer
            // for this keyset against. It is taken whether or not the entry
            // still owns a name — a keyset whose name has already moved to
            // another keyset is precisely the one an older answer would
            // rebind, and the binding it would have lost to is no longer
            // here to say so.
            self.watermark = self.watermark.max(entry.resolution);
            if let Some(name) = entry.name {
                // A name that has since moved to another id keeps its
                // binding: only this id's binding goes with it.
                if self
                    .by_name
                    .get(&name)
                    .is_some_and(|alias| alias.id == oldest)
                {
                    let _ = self.by_name.remove(&name);
                }
            }
        }
    }

    /// Insert as a fresh, in-order resolution — what every test that is not
    /// about ordering wants.
    #[cfg(test)]
    pub(crate) fn load(&mut self, state: Arc<KeysetState>) {
        let resolution = self.resolution();
        let _ = self.insert(state, resolution);
    }

    #[cfg(test)]
    pub(crate) fn len(&self) -> usize {
        self.by_id.len()
    }

    #[cfg(test)]
    pub(crate) fn names(&self) -> usize {
        self.by_name.len()
    }
}

/// A [`StackCipher`] bound to one keyset: what sealing and term derivation
/// bind to, and what a decrypt that must stay within one keyset binds to.
///
/// Obtained from [`StackCipher::keyset`] (any keyset, by id or by name) or
/// [`StackCipher::default_keyset`]. Cheap to clone and to hold: a reference
/// to the cipher plus a shared handle on the keyset's loaded state, so a
/// request handler can take one per tenant and hand it around.
///
/// # Taking a handle makes no request
///
/// Neither method loads anything. A handle is on a keyset the cipher has
/// loaded, or on one it has not loaded yet. Every call on the handle works
/// either way: awaiting the call loads the keyset first, once for the
/// cipher, and the handle then keeps that keyset loaded for as long as it
/// is held. A keyset that ZeroKMS does not know, or has disabled, is that
/// call's [`Error::Kms`](crate::Error::Kms).
///
/// The default keyset is loaded by
/// [`init`](crate::StackCipherBuilder::init), unless the key source takes
/// a credential with each call. Any other keyset is loaded by the first
/// call that uses it.
///
/// What reads the loaded keyset is a call too, for the same reason:
/// [`keyset_id`](Self::keyset_id), [`keyset_name`](Self::keyset_name) and
/// [`with_prf`](Self::with_prf) each return a
/// [`Pending`](crate::Pending).
///
/// The type a caller holds states the guarantee it gets. A `KeysetCipher`
/// for tenant A mints every data key under A's keyset, derives every term
/// under A's index key, and refuses — before any data key is requested —
/// to open a leaf sealed under any other keyset
/// ([`Error::ForeignKeyset`]). The [`StackCipher`] it came from opens
/// leaves from any keyset the client is authorised for.
///
/// [`Error::ForeignKeyset`]: crate::Error::ForeignKeyset
pub struct KeysetCipher<'k, K> {
    cipher: &'k StackCipher<K>,
    /// Which keyset this is a handle on.
    selected: Selected,
    /// The keyset's loaded state, from the first time this handle found
    /// the keyset loaded: see [`loaded_state`](Self::loaded_state). Shared
    /// with this handle's clones, and with every call built through it
    /// before the keyset was loaded.
    state: Kept,
}

/// The loaded state a [`KeysetCipher`] keeps once its keyset is loaded.
///
/// A call built through the handle before the load shares it
/// ([`KeysetSelector::not_loaded`](crate::target::KeysetSelector)). The
/// first of those calls to settle loads the keyset and sets it. Every
/// other one then settles under that keyset, and does not resolve the
/// handle's id or name again. So everything made through one handle is
/// under one keyset, whatever a name comes to mean in between.
pub(crate) type Kept = Arc<OnceLock<Arc<KeysetState>>>;

/// The keyset a handle was taken for.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Selected {
    /// The client's default keyset.
    Default,
    /// The keyset with this id, or of this name.
    By(IdentifiedBy),
}

impl<K> Clone for KeysetCipher<'_, K> {
    fn clone(&self) -> Self {
        Self {
            cipher: self.cipher,
            selected: self.selected.clone(),
            state: Arc::clone(&self.state),
        }
    }
}

/// Opaque: the keyset's identity (which is in every sealed leaf already, and
/// in ZeroKMS's own logs) and nothing else. The index-key PRF this handle
/// carries is key material and never appears, and neither does the cipher —
/// whose own [`Debug`](fmt::Debug) is opaque for the same reason. The
/// identity is `None` until the keyset is loaded.
impl<K> fmt::Debug for KeysetCipher<'_, K> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let state = self.loaded_state();
        f.debug_struct("KeysetCipher")
            .field("keyset_id", &state.map(|state| state.id))
            .field(
                "keyset_name",
                &state.and_then(|state| state.name.as_deref()),
            )
            .field("kms", &std::any::type_name::<K>())
            .finish_non_exhaustive()
    }
}

impl<'k, K> KeysetCipher<'k, K> {
    /// A handle on a keyset that is loaded.
    pub(crate) fn new(cipher: &'k StackCipher<K>, state: Arc<KeysetState>) -> Self {
        Self {
            cipher,
            selected: Selected::By(IdentifiedBy::Uuid(state.id)),
            state: Arc::new(OnceLock::from(state)),
        }
    }

    /// A handle on the keyset `selected`, whether or not the cipher has
    /// loaded it. No request is made.
    pub(crate) fn selected(cipher: &'k StackCipher<K>, selected: Selected) -> Self {
        Self {
            cipher,
            selected,
            state: Kept::default(),
        }
    }

    /// The keyset's loaded state, or `None` for a keyset that the cipher
    /// has not loaded yet. A handle taken before the load finds the state
    /// in the cipher once a call has loaded it, and keeps it from then on.
    pub(crate) fn loaded_state(&self) -> Option<&Arc<KeysetState>> {
        if let Some(state) = self.state.get() {
            return Some(state);
        }
        let found = match &self.selected {
            Selected::Default => self.cipher.loaded_default().cloned(),
            Selected::By(keyset) => self.cipher.loaded_keyset(keyset),
        }?;
        Some(self.state.get_or_init(|| found))
    }

    /// The keyset's loaded state, for a caller that has already read
    /// [`loaded_state`](Self::loaded_state) and found the keyset loaded,
    /// or was handed this handle by a call that loaded it. A handle keeps
    /// the state it found, so this does not fail for that caller.
    pub(crate) fn loaded_now(&self) -> Result<&Arc<KeysetState>, crate::Error> {
        self.loaded_state().ok_or_else(|| {
            crate::Error::Other("a keyset was read before the call loaded it".into())
        })
    }

    /// The keyset a pending built through this handle works under.
    pub(crate) fn selector(&self) -> crate::target::KeysetSelector {
        match self.loaded_state() {
            Some(state) => crate::target::KeysetSelector::keyset(state.id),
            None => crate::target::KeysetSelector::not_loaded(
                self.selected.clone(),
                Arc::clone(&self.state),
            ),
        }
    }

    /// A value that is derived from this keyset's loaded state, such as a
    /// term under its index key, for a keyset that is not loaded yet. The
    /// pending asks for the keyset, and `derive` runs when the pending
    /// settles and has loaded it. So `derive` owns what it reads.
    ///
    /// A caller reads [`loaded_state`](Self::loaded_state) first, and
    /// derives at once when the keyset is loaded. That path does not come
    /// through here, so a call on a loaded keyset moves its plaintext
    /// through no extra frame.
    pub(crate) fn deferred<'s, T, F>(&'s self, derive: F) -> crate::target::Pending<'s, T, K>
    where
        T: stack_kms::MaybeSend + 's,
        F: FnOnce(&Arc<KeysetState>) -> Result<T, crate::Error> + stack_kms::MaybeSend + 's,
    {
        crate::target::Pending::request(
            self,
            vec![crate::target::Request::selected_keyset()],
            move |responses| derive(&responses.next_keyset()?),
        )
    }

    /// A value read from this keyset's loaded state: now when the keyset
    /// is loaded, and when the pending has loaded it otherwise.
    fn reading<'s, T, F>(&'s self, read: F) -> crate::target::Pending<'s, T, K>
    where
        T: stack_kms::MaybeSend + 's,
        F: FnOnce(&Arc<KeysetState>) -> Result<T, crate::Error> + stack_kms::MaybeSend + 's,
    {
        match self.loaded_state() {
            Some(state) => crate::target::Pending::ready(self, read(state)),
            None => self.deferred(read),
        }
    }

    /// The client's cipher, which this keyset belongs to.
    pub fn cipher(&self) -> &'k StackCipher<K> {
        self.cipher
    }

    /// The keyset every data key this handle mints is generated under, and
    /// whose index key its terms are derived under. Resolved: a keyset
    /// selected by name reports its id here.
    ///
    /// A [`Pending`](crate::Pending), because a keyset that the cipher has
    /// not loaded yet is loaded when it is awaited. With the keyset
    /// loaded, awaiting it makes no request.
    ///
    /// # Errors
    ///
    /// Awaiting fails with [`Error::Kms`](crate::Error::Kms) if the keyset
    /// is not loaded yet and the load fails.
    pub fn keyset_id(&self) -> crate::target::Pending<'_, Uuid, K> {
        self.reading(|keyset| Ok(keyset.id))
    }

    /// The name this keyset's loaded state was last resolved under, if any.
    /// That is the name of the lookup that loaded (or last refreshed) it,
    /// not necessarily of the selection that produced this handle: a
    /// selection by id returns state another selection may have loaded by
    /// name, and the default keyset knows its name only when the builder
    /// named it. A label from the time of loading, not an identity: see the
    /// [module docs](self#ids-are-identity-names-are-looked-up).
    ///
    /// A [`Pending`](crate::Pending), and it fails, as
    /// [`keyset_id`](Self::keyset_id) does.
    pub fn keyset_name(&self) -> crate::target::Pending<'_, Option<String>, K> {
        self.reading(|keyset| Ok(keyset.name.clone()))
    }

    /// A value derived under this keyset's index key: `derive` is handed
    /// the PRF that index terms are derived from.
    ///
    /// For other crates that implement their own term types against this
    /// cipher (see [`crate::sem`]). With the keyset loaded, `derive` runs
    /// now and the pending carries no request. With a keyset that is not
    /// loaded yet, it runs when the pending is awaited and has loaded the
    /// keyset. So `derive` owns what it reads.
    pub fn with_prf<'s, T, F>(&'s self, derive: F) -> crate::target::Pending<'s, T, K>
    where
        T: stack_kms::MaybeSend + 's,
        F: FnOnce(&HmacSha256Prf) -> Result<T, crate::Error> + stack_kms::MaybeSend + 's,
    {
        self.reading(move |keyset| derive(&keyset.prf))
    }

    /// The underlying data-key source.
    pub fn kms(&self) -> &'k K {
        self.cipher.kms()
    }
}

#[cfg(test)]
impl<'k, K> KeysetCipher<'k, K> {
    /// This handle, on a keyset that is loaded, for a test that reads the
    /// keyset's state. A keyset that is not loaded yet is loaded here, as
    /// `identity`.
    pub(crate) async fn loaded<I>(self, identity: &I) -> Result<Self, crate::Error>
    where
        K: KeySource<I>,
    {
        if self.loaded_state().is_none() {
            let state = self.cipher.selected_state(&self.selected, identity).await?;
            let _ = self.state.set(state);
        }
        Ok(self)
    }
}

#[cfg(test)]
mod tests;
