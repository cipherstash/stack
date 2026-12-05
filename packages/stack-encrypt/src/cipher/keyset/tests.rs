#![allow(clippy::unwrap_used)]

use super::*;
use vitaminc_prf::PrfKeyInit;
use vitaminc_protected::Protected;

fn state(id: u128, name: Option<&str>) -> Arc<KeysetState> {
    Arc::new(KeysetState {
        id: Uuid::from_u128(id),
        name: name.map(str::to_owned),
        prf: HmacSha256Prf::new(Protected::new([id as u8; 32])),
    })
}

fn name(name: &str) -> IdentifiedBy {
    IdentifiedBy::Name(name.to_string().into())
}

fn id(id: u128) -> IdentifiedBy {
    IdentifiedBy::Uuid(Uuid::from_u128(id))
}

/// A cache that holds `default` as its default keyset from the start,
/// as the cache of a cipher whose `init` loaded it.
fn holding(capacity: NonZeroUsize, name_ttl: Duration, default: Arc<KeysetState>) -> KeysetCache {
    let mut cache = KeysetCache::new(capacity, name_ttl);
    cache.hold_default(default);
    cache
}

/// A cache whose default is keyset 0 (unnamed) and whose name window
/// never closes.
fn cache(capacity: usize) -> KeysetCache {
    holding(
        NonZeroUsize::new(capacity).unwrap(),
        Duration::MAX,
        state(0, None),
    )
}

fn hit(lookup: Lookup) -> Option<Uuid> {
    match lookup {
        Lookup::Hit(state) => Some(state.id),
        Lookup::Stale(_) | Lookup::Miss(_) => None,
    }
}

fn ticket(lookup: Lookup) -> Resolution {
    match lookup {
        Lookup::Stale(r) | Lookup::Miss(r) => r,
        Lookup::Hit(_) => panic!("expected a lookup that goes to ZeroKMS"),
    }
}

#[test]
fn a_keyset_is_found_by_id_and_by_the_name_it_loaded_under() {
    let mut cache = cache(4);
    cache.load(state(1, Some("customers")));

    assert_eq!(
        hit(cache.get(&id(1))),
        Some(Uuid::from_u128(1)),
        "a loaded keyset is found by its id"
    );
    assert_eq!(
        hit(cache.get(&name("customers"))),
        Some(Uuid::from_u128(1)),
        "and by the name it loaded under"
    );
    assert!(
        matches!(cache.get(&name("staff")), Lookup::Miss(_)),
        "a name nothing was loaded under is a miss"
    );
    assert!(
        matches!(cache.get(&id(2)), Lookup::Miss(_)),
        "an id nothing was loaded under is a miss"
    );
}

#[test]
fn a_keyset_loaded_by_id_is_not_found_by_name() {
    let mut cache = cache(4);
    cache.load(state(1, None));

    assert!(
        matches!(cache.get(&id(1)), Lookup::Hit(_)),
        "the id it loaded under finds it"
    );
    assert!(
        matches!(cache.get(&name("customers")), Lookup::Miss(_)),
        "a load by id binds no name, so no name finds it"
    );
}

/// The documented bound on how long a rename can go unnoticed.
#[test]
fn a_name_binding_is_trusted_for_five_minutes_by_default() {
    assert_eq!(
        DEFAULT_NAME_TTL,
        Duration::from_secs(300),
        "name bindings should be trusted for five minutes by default"
    );
}

/// Every ordering rule in the cache is written in `is_later_than`, so
/// its strictness is pinned here once: a lookup is not later than
/// itself, nor than one after it.
#[test]
fn later_is_strictly_later() {
    assert!(
        Resolution(2).is_later_than(Resolution(1)),
        "a later resolution should compare later"
    );
    assert!(
        !Resolution(1).is_later_than(Resolution(1)),
        "a resolution should not be later than itself"
    );
    assert!(
        !Resolution(1).is_later_than(Resolution(2)),
        "an earlier resolution should not compare later"
    );
}

/// A binding is fresh strictly inside its window. The zero-window case
/// is read at the very instant of binding — what a coarse clock (a
/// millisecond `performance.now()`, say) reports for a binding made
/// moments ago — and is still stale.
#[test]
fn a_binding_is_fresh_strictly_within_its_window() {
    let bound = Instant::now();
    let alias = Alias {
        id: Uuid::from_u128(1),
        resolved_at: bound,
        resolution: Resolution(1),
    };
    let ttl = Duration::from_secs(60);

    assert!(
        alias.is_fresh_at(bound, ttl),
        "a binding should be fresh at its start"
    );
    assert!(
        alias.is_fresh_at(bound + ttl - Duration::from_nanos(1), ttl),
        "a binding should be fresh just before expiry"
    );
    assert!(
        !alias.is_fresh_at(bound + ttl, ttl),
        "the window's end is outside it"
    );
    assert!(
        !alias.is_fresh_at(bound, Duration::ZERO),
        "a zero window is never fresh"
    );
}

/// No two uses are ever tied for least recently used — a load is newer
/// than every use before it, and so is a hit — so eviction takes the
/// same keyset in every cache, whatever order its hasher's seed happens
/// to iterate the entries in.
#[test]
fn eviction_follows_use_order_not_hash_order() {
    for _ in 0..64 {
        let (mut loads, mut hits) = (cache(2), cache(2));

        loads.load(state(1, None));
        loads.load(state(2, None));
        loads.load(state(3, None));
        assert!(
            matches!(loads.get(&id(1)), Lookup::Miss(_)),
            "the first loaded is the least recently used"
        );
        assert!(
            matches!(loads.get(&id(2)), Lookup::Hit(_)),
            "the second loaded keyset should remain cached"
        );

        hits.load(state(1, None));
        hits.load(state(2, None));
        assert!(
            matches!(hits.get(&id(1)), Lookup::Hit(_)),
            "the first keyset should be cached before its hit"
        );
        hits.load(state(3, None));
        assert!(
            matches!(hits.get(&id(2)), Lookup::Miss(_)),
            "a hit makes 1 newer than the 2 loaded after it"
        );
        assert!(
            matches!(hits.get(&id(1)), Lookup::Hit(_)),
            "the recently used keyset should survive eviction"
        );
    }
}

/// A name that moved to another keyset is no longer the old keyset's to
/// give up: renaming the old keyset afterwards must not unbind the name
/// from the keyset that now answers to it.
#[test]
fn renaming_the_keyset_a_name_left_does_not_take_the_name() {
    let mut cache = cache(4);
    cache.load(state(1, Some("acme")));
    cache.load(state(2, Some("acme")));
    cache.load(state(1, Some("legacy")));

    assert_eq!(
        hit(cache.get(&name("acme"))),
        Some(Uuid::from_u128(2)),
        "the name stays with the keyset it moved to"
    );
    assert_eq!(
        hit(cache.get(&name("legacy"))),
        Some(Uuid::from_u128(1)),
        "and the old keyset answers to its new name"
    );
    assert_eq!(
        cache.names(),
        2,
        "both names should remain bound after the rename"
    );
}

/// A cipher whose key source takes a credential with each call selects
/// keysets before its default keyset is loaded. The cache works with no
/// default: every keyset is in the bound, the nil id included.
#[test]
fn a_cache_with_no_default_holds_every_keyset_in_the_bound() {
    let mut cache = KeysetCache::new(NonZeroUsize::new(2).unwrap(), Duration::MAX);
    assert_eq!(hit(cache.get(&id(0))), None, "nothing is held apart yet");

    cache.load(state(0, None));
    cache.load(state(1, Some("tenant")));
    assert_eq!(cache.len(), 2);
    assert_eq!(hit(cache.get(&id(0))), Some(Uuid::from_u128(0)));
    assert_eq!(hit(cache.get(&name("tenant"))), Some(Uuid::from_u128(1)));

    // The bound applies to all of them: a third keyset evicts the one
    // used least recently, which is keyset 0.
    cache.load(state(2, None));
    assert_eq!(cache.len(), 2);
    assert_eq!(hit(cache.get(&id(0))), None, "evicted like any other");
    assert_eq!(hit(cache.get(&name("tenant"))), Some(Uuid::from_u128(1)));
}

/// The default keyset is loaded after other keysets were selected. It
/// is held apart from then on, and what the cache held stays.
#[test]
fn a_default_loaded_late_is_held_apart_from_the_keysets_already_cached() {
    let mut cache = KeysetCache::new(NonZeroUsize::new(1).unwrap(), Duration::MAX);
    cache.load(state(1, Some("tenant")));

    cache.hold_default(state(7, None));
    assert_eq!(cache.len(), 1, "the default takes no slot of the bound");
    assert_eq!(hit(cache.get(&id(7))), Some(Uuid::from_u128(7)));
    assert_eq!(hit(cache.get(&name("tenant"))), Some(Uuid::from_u128(1)));

    // Filling the one slot evicts the tenant keyset, never the default.
    cache.load(state(2, None));
    assert_eq!(cache.len(), 1);
    assert_eq!(hit(cache.get(&id(1))), None);
    assert_eq!(hit(cache.get(&id(7))), Some(Uuid::from_u128(7)));
}

/// A selection by name loaded the keyset that turns out to be the
/// default. Its entry leaves the bound and keeps its name, and lookups
/// are answered with the state the cipher holds as its default.
#[test]
fn a_cached_keyset_that_is_the_default_leaves_the_bound_and_keeps_its_name() {
    let mut cache = KeysetCache::new(NonZeroUsize::new(1).unwrap(), Duration::MAX);
    cache.load(state(7, Some("primary")));
    assert_eq!(cache.len(), 1);

    let default = state(7, None);
    cache.hold_default(Arc::clone(&default));
    assert_eq!(cache.len(), 0, "the entry left the bound");
    assert_eq!(cache.names(), 1, "and kept its name binding");
    for by in [id(7), name("primary")] {
        match cache.get(&by) {
            Lookup::Hit(state) => assert!(
                Arc::ptr_eq(&state, &default),
                "answered with the default's state"
            ),
            Lookup::Stale(_) | Lookup::Miss(_) => panic!("the default is held"),
        }
    }

    // The slot it left is free, and filling it twice over evicts
    // nothing of the default's.
    cache.load(state(1, None));
    cache.load(state(2, None));
    assert_eq!(cache.len(), 1);
    assert_eq!(hit(cache.get(&id(7))), Some(Uuid::from_u128(7)));
    assert_eq!(hit(cache.get(&name("primary"))), Some(Uuid::from_u128(7)));
}

/// A cached keyset that becomes the default keeps its place in the
/// order of lookups. An answer from before its rename, landing after,
/// is still the older one: it does not bring the old name back.
#[test]
fn a_cached_keyset_that_is_the_default_keeps_its_place_in_the_order() {
    let mut cache = KeysetCache::new(NonZeroUsize::new(2).unwrap(), Duration::MAX);
    let Lookup::Miss(before_rename) = cache.get(&name("old")) else {
        panic!("nothing is cached yet");
    };
    let Lookup::Miss(after_rename) = cache.get(&name("new")) else {
        panic!("nothing is cached yet");
    };
    let _ = cache.insert(state(7, Some("new")), after_rename);

    cache.hold_default(state(7, None));
    let _ = cache.insert(state(7, Some("old")), before_rename);

    assert_eq!(hit(cache.get(&name("new"))), Some(Uuid::from_u128(7)));
    assert_eq!(
        hit(cache.get(&name("old"))),
        None,
        "the older answer must not bind the name the keyset left"
    );
}

/// The default keyset is decided once. A second answer changes nothing.
#[test]
fn the_default_is_decided_by_the_first_load() {
    let mut cache = KeysetCache::new(NonZeroUsize::new(1).unwrap(), Duration::MAX);
    cache.hold_default(state(7, None));
    cache.hold_default(state(8, None));

    assert_eq!(hit(cache.get(&id(7))), Some(Uuid::from_u128(7)));
    assert_eq!(hit(cache.get(&id(8))), None, "keyset 8 was never held");
}

/// The default here is keyset 7, not the nil id the other tests' caches
/// default to: a cache that mistook the nil id for its default would
/// pass every test whose default *is* nil.
#[test]
fn the_default_is_found_by_id_and_its_builder_name_but_never_stored() {
    let mut cache = holding(
        NonZeroUsize::new(1).unwrap(),
        Duration::MAX,
        state(7, Some("primary")),
    );
    assert_eq!(
        hit(cache.get(&id(7))),
        Some(Uuid::from_u128(7)),
        "the default is found by its id"
    );
    assert_eq!(
        hit(cache.get(&name("primary"))),
        Some(Uuid::from_u128(7)),
        "and by the name the builder gave it"
    );

    // Filling the one slot evicts nothing of the default's.
    cache.load(state(1, None));
    cache.load(state(2, None));
    assert_eq!(cache.len(), 1, "the bounded part holds its one slot");
    assert_eq!(
        hit(cache.get(&id(7))),
        Some(Uuid::from_u128(7)),
        "the default survives an eviction that filled the bound"
    );
    assert_eq!(
        hit(cache.get(&name("primary"))),
        Some(Uuid::from_u128(7)),
        "and so does its name binding"
    );

    // Re-resolving the default by name refreshes its binding, and does
    // not put a second copy of it in the bounded part.
    cache.load(state(7, Some("primary")));
    assert_eq!(
        cache.len(),
        1,
        "re-resolving the default must not store a second copy of it"
    );

    // The default renamed: its old name no longer selects it.
    cache.load(state(7, Some("main")));
    assert_eq!(
        hit(cache.get(&name("main"))),
        Some(Uuid::from_u128(7)),
        "the default's new name selects it"
    );
    assert!(
        matches!(cache.get(&name("primary")), Lookup::Miss(_)),
        "the name it was renamed away from no longer selects it"
    );
    assert_eq!(cache.names(), 1, "a keyset holds one name at a time");
}

#[test]
fn the_least_recently_used_keyset_is_evicted_with_its_names() {
    let mut cache = cache(2);
    cache.load(state(1, Some("one")));
    cache.load(state(2, Some("two")));
    // Touch 1 so 2 is the oldest.
    assert!(
        matches!(cache.get(&id(1)), Lookup::Hit(_)),
        "touching 1 makes 2 the least recently used"
    );

    cache.load(state(3, Some("three")));

    assert_eq!(cache.len(), 2, "the cache stays at its bound");
    assert!(matches!(cache.get(&id(2)), Lookup::Miss(_)), "2 was oldest");
    assert!(
        matches!(cache.get(&name("two")), Lookup::Miss(_)),
        "the evicted keyset's name goes with it"
    );
    assert!(
        matches!(cache.get(&id(1)), Lookup::Hit(_)),
        "the touched keyset stayed"
    );
    assert!(
        matches!(cache.get(&id(3)), Lookup::Hit(_)),
        "and the newly loaded one is held"
    );
}

/// The order two cold lookups on the same keyset can land in: by name
/// first, then by id. The id load carries no name, but must not shed
/// the binding the name load made — or eviction would later leave that
/// binding pointing at an id the cache no longer holds.
#[test]
fn a_reload_by_id_keeps_the_names_a_keyset_was_bound_under() {
    let mut cache = cache(1);
    cache.load(state(1, Some("one")));
    cache.load(state(1, None));
    assert_eq!(cache.len(), 1, "the same id replaces, never adds");
    assert_eq!(
        hit(cache.get(&name("one"))),
        Some(Uuid::from_u128(1)),
        "a reload by id must not shed the binding the name load made"
    );

    // Evicting 1 takes "one" with it, whichever load was last.
    cache.load(state(2, None));
    assert!(
        matches!(cache.get(&id(1)), Lookup::Miss(_)),
        "1 was evicted by 2"
    );
    assert!(
        matches!(cache.get(&name("one")), Lookup::Miss(_)),
        "no binding outlives the id it names"
    );
    assert_eq!(cache.names(), 0, "the name index emptied with the entry");

    // And reloading 1 by id does not resurrect the binding.
    cache.load(state(1, None));
    assert!(
        matches!(cache.get(&name("one")), Lookup::Miss(_)),
        "a reload by id binds no name"
    );
}

/// Bindings never outnumber the keysets they name: churning names
/// through a one-slot cache leaves one binding, not a thousand.
#[test]
fn the_name_index_is_bounded_by_the_cache() {
    let mut cache = cache(1);
    for i in 1..=1000u128 {
        cache.load(state(i, Some(&format!("tenant-{i}"))));
        cache.load(state(i, None));
    }
    assert_eq!(cache.len(), 1, "the cache holds its bound, not 1000");
    assert_eq!(
        cache.names(),
        1,
        "the name index is bounded by the entries it serves"
    );
    assert_eq!(
        hit(cache.get(&name("tenant-1000"))),
        Some(Uuid::from_u128(1000)),
        "the surviving binding is the last one made"
    );
}

/// A keyset has one name at a time: resolved under a new one, its old
/// name was renamed away and no longer selects it. The index therefore
/// never holds more bindings than keysets, however often one is renamed.
#[test]
fn a_keysets_newer_name_replaces_its_older_one() {
    let mut cache = cache(1);
    cache.load(state(1, Some("one")));
    cache.load(state(1, Some("uno")));
    assert_eq!(
        hit(cache.get(&name("uno"))),
        Some(Uuid::from_u128(1)),
        "the newer name selects the keyset"
    );
    assert!(
        matches!(cache.get(&name("one")), Lookup::Miss(_)),
        "the older name was renamed away and no longer selects it"
    );
    assert_eq!(cache.names(), 1, "one name per keyset");

    for i in 0..1000 {
        cache.load(state(1, Some(&format!("name-{i}"))));
    }
    assert_eq!(
        cache.names(),
        1,
        "a thousand renames of one keyset leave one binding"
    );

    cache.load(state(2, None));
    assert_eq!(
        cache.names(),
        0,
        "evicting the keyset takes its one binding with it"
    );
}

/// Resolutions run outside the lock and their answers land in any
/// order. The binding follows the later lookup: an answer from before a
/// rename that arrives after the answer from after it must not move the
/// name back. Key material is cached by id either way.
#[test]
fn a_binding_follows_the_later_lookup_whichever_answer_lands_first() {
    let mut cache = cache(4);
    let earlier = ticket(cache.get(&name("acme")));
    let later = ticket(cache.get(&name("acme")));

    cache.insert(state(2, Some("acme")), later);
    cache.insert(state(1, Some("acme")), earlier);

    assert_eq!(
        hit(cache.get(&name("acme"))),
        Some(Uuid::from_u128(2)),
        "the binding follows the later lookup, not the later arrival"
    );
    assert!(
        matches!(cache.get(&id(1)), Lookup::Hit(_)),
        "the older answer's key material still caches, by id"
    );
    assert_eq!(cache.names(), 1, "one binding for the one name");

    // In order, the later answer moves it as usual.
    let next = ticket(cache.get(&name("other")));
    cache.insert(state(1, Some("acme")), next);
    assert_eq!(
        hit(cache.get(&name("acme"))),
        Some(Uuid::from_u128(1)),
        "a genuinely later answer moves the binding"
    );
    assert_eq!(cache.names(), 1, "2 no longer claims the name");
}

/// The same race with the two lookups asking *different* names, which
/// is the shape a rename actually takes: a selection by the old name
/// starts, the keyset is renamed, a selection by the new name starts
/// and answers first. The older answer must not take the old name back
/// — it would route that name, which ZeroKMS may have given to another
/// keyset, here for a whole window.
#[test]
fn an_older_answer_does_not_restore_a_name_the_keyset_has_left() {
    let mut cache = cache(4);
    cache.load(state(1, Some("acme")));

    cache.name_ttl = Duration::ZERO;
    let earlier = ticket(cache.get(&name("acme")));
    let later = ticket(cache.get(&name("acme-corp")));
    cache.name_ttl = Duration::MAX;

    cache.insert(state(1, Some("acme-corp")), later);
    cache.insert(state(1, Some("acme")), earlier);

    assert_eq!(
        hit(cache.get(&name("acme-corp"))),
        Some(Uuid::from_u128(1)),
        "the later answer's name stands"
    );
    assert!(
        matches!(cache.get(&name("acme")), Lookup::Miss(_)),
        "the name the keyset was renamed away from is not bound again"
    );
    assert_eq!(cache.names(), 1, "and it was not bound alongside");
}

/// And the default keyset, held apart from the bound, orders its
/// answers the same way.
#[test]
fn the_defaults_binding_also_follows_the_later_lookup() {
    let mut cache = holding(
        NonZeroUsize::new(4).unwrap(),
        Duration::ZERO,
        state(0, Some("primary")),
    );

    let earlier = ticket(cache.get(&name("primary")));
    let later = ticket(cache.get(&name("main")));
    cache.name_ttl = Duration::MAX;

    cache.insert(state(0, Some("main")), later);
    cache.insert(state(0, Some("primary")), earlier);

    assert_eq!(
        hit(cache.get(&name("main"))),
        Some(Uuid::from_u128(0)),
        "the default's binding follows the later lookup too"
    );
    assert!(
        matches!(cache.get(&name("primary")), Lookup::Miss(_)),
        "the older answer does not restore the builder-time name"
    );
    assert_eq!(cache.names(), 1, "one name for the default as well");
}

/// A rename: the name now resolves to another id. The binding moves,
/// and evicting the id it used to name does not take it away.
#[test]
fn a_name_that_moved_to_another_keyset_follows_it() {
    let mut cache = cache(2);
    cache.load(state(1, Some("acme")));
    cache.load(state(2, Some("acme")));
    assert_eq!(
        hit(cache.get(&name("acme"))),
        Some(Uuid::from_u128(2)),
        "the name moved to the keyset that now answers to it"
    );

    // Evict 1 (the oldest): "acme" belongs to 2 now and stays.
    assert!(matches!(cache.get(&id(2)), Lookup::Hit(_)), "touch 2");
    cache.load(state(3, None));
    assert!(
        matches!(cache.get(&id(1)), Lookup::Miss(_)),
        "1 was the least recently used and went"
    );
    assert_eq!(
        hit(cache.get(&name("acme"))),
        Some(Uuid::from_u128(2)),
        "evicting the keyset a name has left must not take the binding"
    );
}

/// Eviction must not lose the order either: the keyset the later answer
/// named can be evicted — taking the binding, and the entry that ordered
/// it — while the earlier answer is still in flight. Landing in a cache
/// that holds neither id and no binding for the name, it must still not
/// bind the name it asked under.
#[test]
fn an_older_answer_does_not_bind_a_name_eviction_has_forgotten() {
    let mut cache = cache(1);
    let earlier = ticket(cache.get(&name("acme")));
    let later = ticket(cache.get(&name("acme")));

    cache.insert(state(2, Some("acme")), later);
    // 2 is evicted, and "acme" goes with it.
    cache.load(state(3, None));
    assert_eq!(cache.names(), 0, "the binding went with the entry");

    cache.insert(state(1, Some("acme")), earlier);
    assert!(
        matches!(cache.get(&name("acme")), Lookup::Miss(_)),
        "the name the later lookup moved away is not taken back"
    );
    assert_eq!(cache.names(), 0, "and nothing else was bound either");

    // A lookup later than the evicted binding still binds: the watermark
    // does not close the name index for good.
    let next = ticket(cache.get(&name("acme")));
    cache.insert(state(1, Some("acme")), next);
    assert_eq!(
        hit(cache.get(&name("acme"))),
        Some(Uuid::from_u128(1)),
        "a lookup later than the watermark binds as usual"
    );
}

/// An entry carries its place in the order whether or not it still owns
/// a name, and eviction must leave that place behind either way. A
/// keyset whose name has already moved to another keyset is exactly the
/// one an old answer would rebind: here three lookups resolve `old` to
/// keyset 1, then `new` to keyset 1, then `new` to keyset 2, and the
/// first answer — from before either rename — lands last, into a cache
/// that evicted keyset 1 after taking `new` off it.
#[test]
fn an_evicted_keyset_leaves_its_place_in_the_order_with_or_without_a_name() {
    let mut cache = cache(1);
    let oldest = ticket(cache.get(&name("old")));
    let middle = ticket(cache.get(&name("new")));
    let newest = ticket(cache.get(&name("new")));

    // `new` meant 1, then 2: binding the later answer takes the name off
    // 1, and caching 2 evicts 1 with no name of its own to leave behind.
    cache.insert(state(1, Some("new")), middle);
    cache.insert(state(2, Some("new")), newest);
    assert_eq!(
        hit(cache.get(&name("new"))),
        Some(Uuid::from_u128(2)),
        "`new` means keyset 2 after the second rename"
    );

    cache.insert(state(1, Some("old")), oldest);
    assert!(
        matches!(cache.get(&name("old")), Lookup::Miss(_)),
        "a name from before two renames is not bound by the answer that lands last"
    );
    assert_eq!(cache.names(), 0, "and no other binding was made");
}

/// The entry an old answer's own insert evicts can be the very one its
/// binding should lose to, so eviction must happen before the binding
/// is tried: with room for one, `old` resolves to keyset 1, then to
/// keyset 2, then keyset 2 is renamed `new`, and the first answer lands
/// last — into a cache that holds keyset 2 under `new` and has no
/// binding for `old` at all. Caching keyset 1 evicts keyset 2; the
/// watermark that eviction leaves is what refuses the stale `old`.
#[test]
fn an_older_answer_does_not_bind_a_name_past_the_entry_its_own_insert_evicts() {
    let mut cache = cache(1);
    let oldest = ticket(cache.get(&name("old")));
    let middle = ticket(cache.get(&name("old")));
    let _ = cache.insert(state(2, Some("old")), middle);
    let newest = ticket(cache.get(&name("new")));
    let _ = cache.insert(state(2, Some("new")), newest);
    assert!(
        matches!(cache.get(&name("old")), Lookup::Miss(_)),
        "renaming keyset 2 to `new` took `old` off it"
    );

    let answer = cache.insert(state(1, Some("old")), oldest);
    assert_eq!(
        answer.id,
        Uuid::from_u128(1),
        "nothing later is known about `old`, so the answer stands for this lookup"
    );
    assert_eq!(
        hit(cache.get(&id(1))),
        Some(Uuid::from_u128(1)),
        "and keyset 1 is cached by id, evicting keyset 2"
    );
    assert!(
        matches!(cache.get(&name("old")), Lookup::Miss(_)),
        "but an answer older than the entry its insert evicted binds no name"
    );
    assert_eq!(cache.names(), 0, "and no other binding was made");
}

/// The caller of a lookup whose answer lost to a later one is answered
/// with the later one — the keyset every selection after it gets — not
/// with the answer that lost, which would mint under a keyset the name
/// has since left.
#[test]
fn a_lookup_whose_answer_lost_is_answered_with_the_one_that_won() {
    let mut cache = cache(4);
    let earlier = ticket(cache.get(&name("acme")));
    let later = ticket(cache.get(&name("acme")));

    // `acme` moved from keyset 1 to keyset 2 between the two lookups,
    // and the later answer lands first.
    let _ = cache.insert(state(2, Some("acme")), later);
    let answer = cache.insert(state(1, Some("acme")), earlier);
    assert_eq!(
        answer.id,
        Uuid::from_u128(2),
        "the earlier lookup is answered with what `acme` means now"
    );
    assert_eq!(
        hit(cache.get(&id(1))),
        Some(Uuid::from_u128(1)),
        "keyset 1 is still cached by id: its key material is right whichever lookup asked"
    );

    // The same keyset resolved under a newer name: the older answer is
    // dropped whole, and its caller gets the state the keyset holds.
    let earlier = ticket(cache.get(&name("acme-corp")));
    let later = ticket(cache.get(&name("acme-corp")));
    let _ = cache.insert(state(3, Some("acme-corp")), later);
    let answer = cache.insert(state(3, Some("acme")), earlier);
    assert_eq!(
        answer.name.as_deref(),
        Some("acme-corp"),
        "an answer older than the keyset's own is replaced by the keyset's"
    );
}

/// The later answer reaches the earlier caller even when caching the
/// earlier one evicts it: what the name means is decided before the
/// eviction, or the eviction the losing insert triggers would take the
/// winner — alias and all — and leave the loser as the only answer.
#[test]
fn a_lookup_whose_answer_lost_is_answered_with_the_winner_its_own_insert_evicts() {
    let mut cache = cache(1);
    let earlier = ticket(cache.get(&name("acme")));
    let later = ticket(cache.get(&name("acme")));
    let _ = cache.insert(state(2, Some("acme")), later);

    let answer = cache.insert(state(1, Some("acme")), earlier);
    assert_eq!(
        answer.id,
        Uuid::from_u128(2),
        "the earlier lookup is answered with what `acme` means now, though caching its answer evicted keyset 2"
    );
    assert_eq!(
        hit(cache.get(&id(1))),
        Some(Uuid::from_u128(1)),
        "keyset 1 is cached by id all the same"
    );
    assert!(
        matches!(cache.get(&name("acme")), Lookup::Miss(_)),
        "and the loser bound no name: it is older than the watermark keyset 2 left"
    );
}

/// Newer information can exist for both the name asked and the keyset
/// answered: `old` resolves to keyset 1, then `old` moves to keyset 2,
/// then keyset 1 is resolved under `new`, and the first answer lands
/// last. It is older than what keyset 1 holds, so it is dropped whole —
/// but its caller asked for `old`, and `old` means keyset 2 now.
#[test]
fn a_dropped_answer_is_answered_by_its_name_before_its_keyset() {
    let mut cache = cache(4);
    let oldest = ticket(cache.get(&name("old")));
    let middle = ticket(cache.get(&name("old")));
    let newest = ticket(cache.get(&name("new")));
    let _ = cache.insert(state(2, Some("old")), middle);
    let _ = cache.insert(state(1, Some("new")), newest);

    let answer = cache.insert(state(1, Some("old")), oldest);
    assert_eq!(
        answer.id,
        Uuid::from_u128(2),
        "the caller asked for `old`, which means keyset 2 now — not keyset 1, whose own later answer came under `new`"
    );
    assert_eq!(
        hit(cache.get(&name("old"))),
        Some(Uuid::from_u128(2)),
        "`old` still means keyset 2"
    );
    assert_eq!(
        hit(cache.get(&name("new"))),
        Some(Uuid::from_u128(1)),
        "and `new` still means keyset 1"
    );
    assert_eq!(cache.names(), 2, "no other binding was made");
}

/// ZeroKMS answering "no keyset has this name" is an answer about the
/// name: the binding an earlier lookup made goes, an earlier positive
/// answer still in flight cannot bind the name after it, a later lookup
/// binds as usual, and a negative answer older than the binding that
/// stands leaves it standing. A zero window, so every name lookup is a
/// lookup with a ticket and a bound name reads as `Stale`.
#[test]
fn a_negative_answer_unbinds_a_name_and_refuses_earlier_answers_for_it() {
    let mut cache = holding(
        NonZeroUsize::new(4).unwrap(),
        Duration::ZERO,
        state(0, None),
    );
    cache.load(state(1, Some("acme")));
    let earlier = ticket(cache.get(&name("acme")));
    let negative = ticket(cache.get(&name("acme")));

    cache.forget("acme", negative);
    assert!(
        matches!(cache.get(&name("acme")), Lookup::Miss(_)),
        "the binding the earlier load made is gone"
    );
    assert_eq!(
        hit(cache.get(&id(1))),
        Some(Uuid::from_u128(1)),
        "the keyset itself stays cached: only the name was answered"
    );

    let answer = cache.insert(state(1, Some("acme")), earlier);
    assert_eq!(
        answer.id,
        Uuid::from_u128(1),
        "nothing later positive is known about `acme`, so the answer stands for its own caller"
    );
    assert!(
        matches!(cache.get(&name("acme")), Lookup::Miss(_)),
        "but it binds no name: ZeroKMS has since said `acme` is bound to nothing"
    );

    let later = ticket(cache.get(&name("acme")));
    let _ = cache.insert(state(2, Some("acme")), later);
    assert!(
        matches!(cache.get(&name("acme")), Lookup::Stale(_)),
        "a lookup later than the negative answer binds as usual"
    );

    let stale_negative = ticket(cache.get(&name("acme")));
    let fresher = ticket(cache.get(&name("acme")));
    let _ = cache.insert(state(3, Some("acme")), fresher);
    cache.forget("acme", stale_negative);
    assert!(
        matches!(cache.get(&name("acme")), Lookup::Stale(_)),
        "a negative answer older than the binding that stands says nothing about it"
    );
}

/// Past the window a name lookup is stale — the keyset is still there,
/// the binding is not trusted — and a re-resolution refreshes it.
#[test]
fn a_name_binding_ages_out_and_is_refreshed_by_reinsertion() {
    let mut cache = holding(
        NonZeroUsize::new(4).unwrap(),
        Duration::ZERO,
        state(0, Some("primary")),
    );
    cache.load(state(1, Some("one")));

    assert!(
        matches!(cache.get(&name("one")), Lookup::Stale(_)),
        "past its window a name binding is not trusted"
    );
    assert!(
        matches!(cache.get(&name("primary")), Lookup::Stale(_)),
        "the default's builder-time name ages the same way"
    );
    assert!(
        matches!(cache.get(&id(1)), Lookup::Hit(_)),
        "an id never ages"
    );

    // A zero window is stale again immediately after a refresh — with
    // no time elapsed at all, on the coarsest clock — which is the point
    // of a zero window; a wide one is fresh.
    cache.load(state(1, Some("one")));
    assert!(
        matches!(cache.get(&name("one")), Lookup::Stale(_)),
        "a zero window is stale again the instant it is refreshed"
    );
    cache.name_ttl = Duration::MAX;
    assert!(
        matches!(cache.get(&name("one")), Lookup::Hit(_)),
        "a wide window is fresh"
    );
}
