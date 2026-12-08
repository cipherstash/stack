use super::*;
use crate::dynamic::test_frame::{frame_of, Tree};
use crate::StackCipher;
use stack_kms::FakeDataKeySource;
use vitaminc_protected::AsProtectedRef as _;

fn s(value: &str) -> Tree {
    Tree::String(value.into())
}
fn obj(entries: Vec<(&str, Tree)>) -> Tree {
    Tree::Object(
        entries
            .into_iter()
            .map(|(k, v)| (k.to_string(), v))
            .collect(),
    )
}
fn strings(items: &[&str]) -> Tree {
    Tree::Array(items.iter().map(|item| s(item)).collect())
}
fn field<'a>(name: &'a str, outputs: &[&str], ty: &str) -> (&'a str, Tree) {
    (
        name,
        obj(vec![
            ("context", strings(&["users", name])),
            ("outputs", strings(outputs)),
            ("type", s(ty)),
        ]),
    )
}
/// A sealed field and a passthrough, both typed.
fn the_plan() -> Plan {
    let value = obj(vec![
        field("age", &["c", "eq"], "uint32"),
        field("id", &["passthrough"], "uint64"),
    ]);
    crate::dynamic::record::Plan::from_frame(frame_of(&value).as_protected_ref().as_deref())
        .expect("parses")
}
/// Two sealed fields, so a row that leaves out neither asks for two
/// data keys.
fn two_sealed() -> Plan {
    let value = obj(vec![
        field("age", &["c", "eq"], "uint32"),
        field("id", &["c"], "uint64"),
    ]);
    crate::dynamic::record::Plan::from_frame(frame_of(&value).as_protected_ref().as_deref())
        .expect("parses")
}
async fn cipher() -> StackCipher<FakeDataKeySource> {
    StackCipher::builder()
        .kms(FakeDataKeySource::new())
        .init()
        .await
        .expect("build cipher")
}
fn frame(value: Tree) -> OwnedFrame {
    OwnedFrame::of(&value).expect("a frame")
}
fn values(age: Option<Tree>, id: Option<Tree>) -> FieldValues {
    let mut values = FieldValues::new();
    if let Some(age) = age {
        let _ = values.insert("age", frame(age));
    }
    if let Some(id) = id {
        let _ = values.insert("id", frame(id));
    }
    values
}
fn reason(error: crate::Error) -> PlanError {
    match error {
        crate::Error::Plan(error) => error,
        other => panic!("not a plan refusal: {other:?}"),
    }
}

/// Build `rows` a chunk at a time, as a wasm guest does, and say how
/// many rows were built once each chunk was. A build that never says it
/// is done fails here instead of hanging the test.
fn chunks<'a, R, T: 'a, K>(
    rows: &mut BatchRows<'a, R, T, K>,
    row: &mut impl FnMut(&Absent, R) -> Pending<'a, T, K>,
) -> Vec<usize> {
    let mut built = Vec::new();
    for _ in 0..1_000 {
        let more = rows.build(YIELD_EVERY, row);
        built.push(rows.groups.iter().map(|group| group.built.len()).sum());
        if !more {
            return built;
        }
    }
    panic!(
        "the build still had rows to build after {} chunks",
        built.len()
    );
}

/// A batch's rows are built a chunk at a time, each chunk ending once
/// its rows ask for [`YIELD_EVERY`] data keys: the rows of the shared
/// plan seal one value each, so 200 rows are built 64 at a time, and a
/// wasm guest yields three times while it builds them. The rows come
/// back in order, each group's apart, and settle as one call.
#[tokio::test]
async fn a_batch_is_built_a_chunk_of_yield_every_keys_at_a_time() {
    let cipher = cipher().await;
    let keyset = cipher.default_keyset();
    let plan = the_plan();
    let extend = plan.declared_context();
    let row = |i: u32| values(Some(Tree::UInt32(i)), Some(Tree::UInt64(i.into())));
    let mut no_id = Absent::new();
    let _ = no_id.insert("id".to_owned());
    // Two groups: 150 whole rows, then 50 that leave out `id`.
    let (mut rows, positions) = BatchRows::new(vec![
        (
            Absent::new(),
            (0..150).collect(),
            (0..150).map(row).collect(),
        ),
        (
            no_id,
            (150..200).collect(),
            (150..200)
                .map(|i| values(Some(Tree::UInt32(i)), None))
                .collect(),
        ),
    ]);
    assert_eq!(positions[1], (150..200).collect::<Vec<usize>>());
    let mut build = |absent: &Absent, values: FieldValues| {
        let description = compose::<FakeDataKeySource>(&plan, absent).expect("lowers");
        keyset.run(description, values, extend.clone())
    };
    let chunks = chunks(&mut rows, &mut build);
    assert_eq!(chunks, [64, 128, 192, 200]);
    let yields = chunks.len() - 1;
    assert_eq!(yields, 200 / YIELD_EVERY, "a yield between each two chunks");

    let groups = rows.into_built();
    assert_eq!(groups.iter().map(Vec::len).collect::<Vec<_>>(), [150, 50]);
    let runs = groups
        .into_iter()
        .map(|rows| Pending::all(&keyset, rows))
        .collect();
    let sealed = Pending::all(&keyset, runs).await.expect("seals");
    assert_eq!(sealed[0].len() + sealed[1].len(), 200);
}

/// A chunk is weighed in data keys, not rows: rows that seal two values
/// each are built 32 at a time.
#[tokio::test]
async fn a_chunk_ends_at_yield_every_keys_whatever_each_row_asks_for() {
    let cipher = cipher().await;
    let keyset = cipher.default_keyset();
    let plan = two_sealed();
    let extend = plan.declared_context();
    let (mut rows, _) = BatchRows::new(vec![(
        Absent::new(),
        (0..100).collect(),
        (0..100u32)
            .map(|i| values(Some(Tree::UInt32(i)), Some(Tree::UInt64(i.into()))))
            .collect(),
    )]);
    let mut build = |absent: &Absent, values: FieldValues| {
        let description = compose::<FakeDataKeySource>(&plan, absent).expect("lowers");
        let pending = keyset.run(description, values, extend.clone());
        assert_eq!(
            pending.key_count(),
            2,
            "a row asks for a key per sealed value"
        );
        pending
    };
    assert_eq!(chunks(&mut rows, &mut build), [32, 64, 96, 100]);
}

/// A batch that ends on a chunk's boundary is done with that chunk: no
/// empty chunk, so no yield, after it.
#[tokio::test]
async fn a_batch_that_fills_its_last_chunk_is_done_with_it() {
    let cipher = cipher().await;
    let keyset = cipher.default_keyset();
    let mut build = |_: &Absent, i: usize| Pending::ready(&keyset, Ok(i));
    let (mut rows, _) = BatchRows::new(vec![
        (Absent::new(), (0..100).collect(), (0..100).collect()),
        (Absent::new(), (100..128).collect(), (100..128).collect()),
    ]);
    assert_eq!(chunks(&mut rows, &mut build), [64, 128]);
}

/// A row with no data key weighs one, so a batch that seals nothing is
/// chunked too; and a row that failed ends the build, with the rows
/// after it never built, as a column stops at it.
#[tokio::test]
async fn a_batch_build_weighs_a_row_with_no_key_and_stops_at_a_failed_row() {
    let cipher = cipher().await;
    let keyset = cipher.default_keyset();
    let built = std::cell::Cell::new(0);
    let mut build = |_: &Absent, i: usize| {
        built.set(built.get() + 1);
        if i == 100 {
            Pending::failed(&keyset, crate::Error::ResponseShape)
        } else {
            Pending::ready(&keyset, Ok(i))
        }
    };
    let (mut rows, _) = BatchRows::new(vec![(
        Absent::new(),
        (0..200).collect(),
        (0..200).collect(),
    )]);
    assert!(
        rows.build(YIELD_EVERY, &mut build),
        "64 rows that weigh one each"
    );
    assert_eq!(built.get(), 64);
    assert!(
        !rows.build(YIELD_EVERY, &mut build),
        "the failed row ends the build"
    );
    assert_eq!(built.get(), 101, "no row after the failed one is built");
    let column = Pending::all(&keyset, rows.into_built().remove(0)).await;
    assert!(matches!(column, Err(crate::Error::ResponseShape)));
}

/// A batch built in steps through [`in_chunks`], as a wasm guest builds it:
/// no row is built before the pending settles, each step builds a chunk
/// of [`YIELD_EVERY`] data keys' worth of rows and then yields, and the
/// rows settle in order, each group apart. A row of the first group
/// seals two values and a row of the second group one, so the 111 rows
/// are built 32, then 32, then the last 47.
#[tokio::test]
async fn a_batch_built_in_steps_yields_between_chunks_and_settles_in_row_order() {
    use std::future::IntoFuture as _;
    use std::sync::atomic::{AtomicUsize, Ordering::SeqCst};
    use std::task::{Context, Poll, Waker};

    let cipher = cipher().await;
    let keyset = cipher.default_keyset();
    let plan = two_sealed();
    let extend = plan.declared_context();
    let mut no_id = Absent::new();
    let _ = no_id.insert("id".to_owned());
    // Every third row leaves out `id`, so the two groups interleave.
    let (whole, part): (Vec<usize>, Vec<usize>) = (0..111).partition(|i| i % 3 != 2);
    let input = |at: &[usize], id: bool| -> Vec<(usize, FieldValues)> {
        at.iter()
            .map(|&i| {
                let age = Tree::UInt32(u32::try_from(i).expect("small"));
                let id = id.then(|| Tree::UInt64(u64::try_from(i).expect("small")));
                (i, values(Some(age), id))
            })
            .collect()
    };
    let (rows, positions) = BatchRows::new(vec![
        (Absent::new(), whole.clone(), input(&whole, true)),
        (no_id.clone(), part.clone(), input(&part, false)),
    ]);
    assert_eq!(positions, [whole.clone(), part.clone()]);

    let built = Arc::new(AtomicUsize::new(0));
    let row = {
        let (plan, extend, built, keyset) = (plan.clone(), extend.clone(), built.clone(), &keyset);
        move |absent: &Absent, (at, values): (usize, FieldValues)| {
            let _ = built.fetch_add(1, SeqCst);
            let description = compose::<FakeDataKeySource>(&plan, absent).expect("lowers");
            let pending = keyset.run(description, values, extend.clone());
            pending.map(move |sealed| (at, sealed))
        }
    };
    let finish = {
        let keyset = &keyset;
        move |groups: Vec<Vec<_>>| {
            let runs = groups
                .into_iter()
                .map(|rows| Pending::all(keyset, rows))
                .collect();
            Pending::all(keyset, runs)
        }
    };
    let pending = in_chunks(&keyset, rows, row, finish);
    assert_eq!(built.load(SeqCst), 0, "no row is built before it settles");

    // Settled by hand: each time the future is not ready is a yield
    // between two chunks. A build that never ends fails here instead of
    // hanging the test.
    let mut settle = pending.into_future();
    let mut cx = Context::from_waker(Waker::noop());
    let mut chunks = Vec::new();
    let groups = loop {
        match settle.as_mut().poll(&mut cx) {
            Poll::Ready(groups) => break groups.expect("seals"),
            Poll::Pending => {
                chunks.push(built.load(SeqCst));
                assert!(chunks.len() < 1_000, "the build never ended");
            }
        }
    };
    chunks.push(built.load(SeqCst));
    // In a wasm guest a column also yields while it seals. Here it yields
    // twice more, after every row is built.
    #[cfg(target_arch = "wasm32")]
    assert_eq!(chunks, [32, 64, 111, 111, 111]);
    #[cfg(not(target_arch = "wasm32"))]
    assert_eq!(chunks, [32, 64, 111]);

    let order = |group: &[(usize, FieldValues)]| -> Vec<usize> {
        group.iter().map(|(at, _)| *at).collect()
    };
    assert_eq!(groups.len(), 2);
    assert_eq!(order(&groups[0]), whole);
    assert_eq!(order(&groups[1]), part);
    // Each sealed row opens to its own row's values.
    for (absent, group) in [Absent::new(), no_id].iter().zip(groups) {
        for (at, sealed) in group {
            let opened = keyset
                .run_decryption(opening::<FakeDataKeySource>(
                    &plan,
                    sealed,
                    None,
                    extend.clone(),
                    absent,
                ))
                .await
                .expect("opens");
            let age = Tree::UInt32(u32::try_from(at).expect("small"));
            assert_eq!(
                opened.get::<OwnedFrame>("age").map(OwnedFrame::frame),
                Some(frame(age).frame())
            );
            let id = (!absent.contains("id"))
                .then(|| frame(Tree::UInt64(u64::try_from(at).expect("small"))));
            assert_eq!(
                opened.get::<OwnedFrame>("id").map(OwnedFrame::frame),
                id.as_ref().map(OwnedFrame::frame)
            );
        }
    }
}

/// An empty batch built in chunks, as a wasm guest builds a batch, asks
/// for nothing, as it does natively: through a keyset handle that is not
/// loaded yet, the keyset stays unloaded. A decrypt confines each group
/// of rows to the caller's keyset, and an empty batch has no group.
#[tokio::test]
async fn an_empty_batch_built_in_chunks_loads_no_keyset() {
    let cipher = cipher().await;
    let handle = cipher.keyset(stack_kms::IdentifiedBy::Name("acme".to_string().into()));
    let (rows, positions) = BatchRows::new(Vec::new());
    assert!(positions.is_empty());
    let (cipher, handle) = (&cipher, &handle);
    let finish = move |groups: Vec<Vec<_>>| {
        let groups = groups
            .into_iter()
            .map(|rows| Pending::all(handle, rows))
            .collect();
        Pending::all(cipher, groups)
    };
    let row = move |_: &Absent, at: usize| Pending::ready(handle, Ok(at));
    let batch = in_chunks(handle, rows, row, finish).await;
    assert!(batch.expect("settles").is_empty());
    assert!(handle.loaded_state().is_none(), "the keyset is not loaded");
}

/// What `check_source` asks without a cipher refuses what the
/// description refuses: a field the plan does not name, a field the
/// plan names that the values leave out, and a field at another type.
#[test]
fn the_values_are_checked_against_the_plan_both_ways() {
    let plan = the_plan();
    let absent = Absent::new();
    let full = || values(Some(Tree::UInt32(34)), Some(Tree::UInt64(7)));
    assert!(check_values(&plan, &full(), &absent).is_ok());

    let mut extra = full();
    let _ = extra.insert("name", frame(s("ada")));
    assert!(matches!(
        reason(check_values(&plan, &extra, &absent).unwrap_err()),
        PlanError::NotInPlan { field } if field == "name"
    ));

    let missing = values(Some(Tree::UInt32(34)), None);
    assert!(matches!(
        reason(check_values(&plan, &missing, &absent).unwrap_err()),
        PlanError::NotInValue { field } if field == "id"
    ));

    let mut typed = values(None, Some(Tree::UInt64(7)));
    let _ = typed.insert("age", 34u32);
    assert!(matches!(
        reason(check_values(&plan, &typed, &absent).unwrap_err()),
        PlanError::FieldType { field, expected, .. }
            if field == "age" && expected == type_name::<OwnedFrame>()
    ));

    // A field the row leaves out is not expected.
    let mut absent_id = Absent::new();
    let _ = absent_id.insert("id".to_owned());
    assert!(check_values(&plan, &missing, &absent_id).is_ok());
}

/// A stored record's values are checked at the types the opening reads:
/// a ciphertext for a sealed field, a frame for a passthrough. A sealed
/// slot may hold the ciphertext alone, as a stored record does, or the
/// whole `Encrypted` with its terms, and either opens.
#[tokio::test]
async fn the_stored_values_are_checked_against_the_plan() {
    let cipher = cipher().await;
    let keyset = cipher.default_keyset();
    let plan = the_plan();
    let absent = Absent::new();
    let seal = || async {
        let description = compose::<FakeDataKeySource>(&plan, &absent).expect("composes");
        keyset
            .run(
                description,
                values(Some(Tree::UInt32(34)), Some(Tree::UInt64(7))),
                DeclaredContext::default(),
            )
            .await
            .expect("seals")
    };
    let mut sealed = seal().await;
    assert!(check_stored(&plan, &sealed, &absent).is_ok());

    let encrypted: Encrypted<Vec<TermBytes>> = sealed.take("age").expect("the age");
    let ciphertext = seal()
        .await
        .take::<Encrypted<Vec<TermBytes>>>("age")
        .expect("the age")
        .ciphertext;
    let stored = |age: Slot| {
        FieldValues::from_slots(vec![
            (Arc::from("age"), age),
            (Arc::from("id"), Slot::new(frame(Tree::UInt64(7)))),
        ])
    };
    let whole = stored(Slot::new(encrypted));
    assert!(check_stored(&plan, &whole, &absent).is_ok());
    let opened = cipher
        .run_decryption(opening::<FakeDataKeySource>(
            &plan,
            whole,
            None,
            DeclaredContext::default(),
            &absent,
        ))
        .await
        .expect("opens");
    assert_eq!(
        opened.get::<OwnedFrame>("age").map(OwnedFrame::frame),
        Some(frame(Tree::UInt32(34)).frame())
    );

    // A sealed field holding a frame, an extra field, a missing field.
    let swapped = stored(Slot::new(frame(Tree::UInt32(34))));
    assert!(matches!(
        reason(check_stored(&plan, &swapped, &absent).unwrap_err()),
        PlanError::FieldType { field, expected, .. }
            if field == "age" && expected == type_name::<StackCipherText>()
    ));
    let mut extra = stored(Slot::new(ciphertext));
    let _ = extra.insert("name", frame(s("ada")));
    assert!(matches!(
        reason(check_stored(&plan, &extra, &absent).unwrap_err()),
        PlanError::NotInPlan { field } if field == "name"
    ));
    let missing =
        FieldValues::from_slots(vec![(Arc::from("id"), Slot::new(frame(Tree::UInt64(7))))]);
    assert!(matches!(
        reason(check_stored(&plan, &missing, &absent).unwrap_err()),
        PlanError::NotInValue { field } if field == "age"
    ));
}

/// Zeroizing a planned value wipes the value it holds: the frame's bytes
/// are wiped and it is left holding the plain null.
#[test]
fn zeroizing_a_planned_value_leaves_a_null() {
    let plan = the_plan();
    let mut planned = Planned::new(&plan, frame(obj(vec![("age", Tree::UInt32(34))])));
    assert!(!planned.value.frame().is_null());
    planned.zeroize();
    assert!(planned.value.frame().is_null());
    assert_eq!(planned.value.frame(), OwnedFrame::null().frame());
}

/// `Debug` names the wrapper and the handle's field, and shows no value.
#[test]
fn debug_names_the_wrapper_and_the_field_but_no_value() {
    let plan = the_plan();
    let shown = format!(
        "{:?}",
        Planned::new(&plan, frame(obj(vec![("age", Tree::UInt32(34))])))
    );
    assert!(shown.starts_with("Planned"), "{shown}");
    assert!(!shown.contains("34"), "{shown}");
    let handle = plan.field("age").expect("the field");
    let shown = format!("{handle:?}");
    assert!(shown.starts_with("FieldHandle"), "{shown}");
    assert!(shown.contains("age"), "{shown}");
}
