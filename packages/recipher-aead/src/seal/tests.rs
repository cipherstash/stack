use super::mock::{Leaf, Mock, Refused, Remote};
use super::*;
use crate::frame::PassthroughFrame;
use crate::plaintext::record::{record, Event, Owned};
use crate::{decrypt_into, encrypt, encrypt_async, plan, walk, EncryptError, Int, IntoAad};
use core::sync::atomic::{AtomicUsize, Ordering};
use futures_executor::block_on;
use std::collections::BTreeMap;
use vitaminc_protected::Controlled;

fn sample() -> BTreeMap<&'static str, Vec<Option<u32>>> {
    let mut m = BTreeMap::new();
    m.insert("a", vec![Some(1), None, Some(3)]);
    m.insert("b", vec![]);
    m.insert("c", vec![Some(4)]);
    m
}

#[test]
fn leaves_come_out_in_walk_order_with_their_own_aad() {
    let planned = plan::<_, Refused, _>(sample(), "ctx").expect("plans");
    let leaves = leaves_with_aad(planned, &"ctx".into_aad());
    // a: three elements, b: one empty marker, c: one element.
    assert_eq!(leaves.len(), 5);
    let a = "ctx".into_aad().for_map_entry("a").for_sequence_element();
    assert_eq!(leaves[0].1, a);
    assert_eq!(leaves[1].1, a);
    assert_eq!(leaves[2].1, a);
    assert_eq!(
        leaves[3].1,
        "ctx".into_aad().for_map_entry("b").for_empty_sequence()
    );
    assert_eq!(
        leaves[4].1,
        "ctx".into_aad().for_map_entry("c").for_sequence_element()
    );
    // The marker is empty; the absent `u32` is a typed null, as long
    // as the `u32` leaves beside it.
    assert!(leaves[3].0.plaintext.risky_ref().is_empty());
    assert_eq!(leaves[1].0.plaintext.risky_ref(), &[0x15, 0x06, 0, 0, 0]);
    assert_eq!(leaves[0].0.plaintext.risky_ref().len(), 5);
    // And the plan's AAD is what the sealed leaf is bound under.
    let sealed = encrypt(sample(), &Mock, "ctx").expect("encrypts");
    let sealed = leaves_with_aad(sealed, &"ctx".into_aad());
    assert!(sealed.iter().all(|(leaf, aad)| leaf.aad == aad.as_bytes()));
}

#[test]
fn open_then_walk_is_the_original() {
    let sealed = encrypt(sample(), &Mock, "ctx").expect("encrypts");
    let opened = open_all(&Mock, sealed, &"ctx".into_aad()).expect("opens");
    let mut log = Vec::new();
    walk(opened, crate::plaintext::record::Record(&mut log)).expect("walks");
    assert_eq!(log, record(sample()).expect("records"));
}

#[test]
fn a_wrong_aad_fails_to_open() {
    let sealed = encrypt(sample(), &Mock, "ctx").expect("encrypts");
    assert_eq!(
        open_all(&Mock, sealed, &"other".into_aad()).err(),
        Some(OpenError::Cipher(Refused))
    );
}

/// Counts opens, so a test can see that a malformed tree costs none.
struct Counting(core::cell::Cell<usize>);

impl Cipher for Counting {
    type Leaf = Leaf;
    type Error = Refused;
    fn seal(&self, plaintext: Protected<Vec<u8>>, aad: &Context<'_>) -> Result<Leaf, Refused> {
        Mock.seal(plaintext, aad)
    }
    fn open(&self, leaf: Leaf, aad: &Context<'_>) -> Result<Protected<Vec<u8>>, Refused> {
        self.0.set(self.0.get() + 1);
        Mock.open(leaf, aad)
    }
}

fn term() -> Node<Leaf> {
    CipherText::Term(crate::Term::new(vec![0xAB; 4]))
}

#[test]
fn a_term_entry_is_kept_through_sealing_and_is_no_leaf() {
    let CipherText::Single(pending) = plan::<_, Refused, _>(1u16, "ctx").expect("plans") else {
        unreachable!()
    };
    // The term sits beside the leaf, as a record keeps an index term.
    let tree: Node<Pending> = CipherText::Map(vec![
        ("eq".into(), CipherText::Term(crate::Term::new(vec![7; 3]))),
        ("c".into(), CipherText::Single(pending)),
    ]);
    let sealed = seal_all(&Mock, tree).expect("seals");
    let CipherText::Map(entries) = &sealed else {
        panic!("a map")
    };
    assert!(matches!(&entries[0].1, CipherText::Term(t) if t.as_bytes() == [7; 3]));
    assert!(matches!(&entries[1].1, CipherText::Single(_)));
    // One leaf, and the term keeps its place when the leaves go back in.
    assert_eq!(leaves_with_aad(sealed, &"ctx".into_aad()).len(), 1);
}

#[test]
fn a_term_beside_a_leaf_opens_and_the_sink_never_sees_it() {
    let leaf = match encrypt(1u16, &Mock, "ctx".into_aad().for_map_entry("c")).expect("encrypts") {
        CipherText::Single(leaf) => leaf,
        _ => unreachable!(),
    };
    let tree: Node<Leaf> = CipherText::Map(vec![
        ("eq".into(), term()),
        ("c".into(), CipherText::Single(leaf)),
        ("ore".into(), term()),
    ]);
    let opened = open_all(&Mock, tree, &"ctx".into_aad()).expect("opens");
    let mut log = Vec::new();
    walk(opened, crate::plaintext::record::Record(&mut log)).expect("walks");
    // The map's length counts the one entry that is not a term.
    assert_eq!(
        log,
        [
            Event::Map(Some(1)),
            Event::Entry("c".into()),
            Event::Scalar(None, Owned::Int(Int::U16(1))),
            Event::EndMap,
        ]
    );
}

/// A label node. `0x00` is the frame of a null.
fn label() -> Node<Leaf> {
    CipherText::Label(PassthroughFrame(vec![0x00]))
}

#[test]
fn a_label_entry_is_kept_through_sealing_and_is_no_leaf() {
    let CipherText::Single(pending) = plan::<_, Refused, _>(1u16, "ctx").expect("plans") else {
        unreachable!()
    };
    // The label sits beside the leaf that it is bound to.
    let tree: Node<Pending> = CipherText::Map(vec![
        (
            "path".into(),
            CipherText::Label(PassthroughFrame(vec![0x00])),
        ),
        ("c".into(), CipherText::Single(pending)),
    ]);
    let sealed = seal_all(&Mock, tree).expect("seals");
    let CipherText::Map(entries) = &sealed else {
        panic!("a map")
    };
    assert!(
        matches!(&entries[0].1, CipherText::Label(frame) if frame.0 == [0x00]),
        "the label keeps its frame"
    );
    assert!(matches!(&entries[1].1, CipherText::Single(_)), "the leaf");
    // One leaf, and the label keeps its place when the leaves go back in.
    assert_eq!(leaves_with_aad(sealed, &"ctx".into_aad()).len(), 1);
}

#[test]
fn a_label_beside_a_leaf_opens_and_the_sink_never_sees_it() {
    let leaf = match encrypt(1u16, &Mock, "ctx".into_aad().for_map_entry("c")).expect("encrypts") {
        CipherText::Single(leaf) => leaf,
        _ => unreachable!(),
    };
    let tree: Node<Leaf> = CipherText::Map(vec![
        ("path".into(), label()),
        ("c".into(), CipherText::Single(leaf)),
    ]);
    let opened = open_all(&Mock, tree, &"ctx".into_aad()).expect("opens");
    let mut log = Vec::new();
    walk(opened, crate::plaintext::record::Record(&mut log)).expect("walks");
    // The map's length counts the one entry that is not a label.
    assert_eq!(
        log,
        [
            Event::Map(Some(1)),
            Event::Entry("c".into()),
            Event::Scalar(None, Owned::Int(Int::U16(1))),
            Event::EndMap,
        ]
    );
}

#[test]
fn a_label_is_refused_anywhere_but_as_an_entry_of_a_map() {
    let leaf = || match encrypt(1u16, &Mock, "ctx").expect("encrypts") {
        CipherText::Single(leaf) => leaf,
        _ => unreachable!(),
    };
    let refused: [Node<Leaf>; 4] = [
        // At the root.
        label(),
        // As an element of a sequence.
        CipherText::Sequence(vec![CipherText::Single(leaf()), label()]),
        // In a map with nothing sealed beside it.
        CipherText::Map(vec![("path".into(), label())]),
        // With bytes that are not one frame.
        CipherText::Map(vec![
            (
                "path".into(),
                CipherText::Label(PassthroughFrame(vec![0xEF])),
            ),
            ("c".into(), CipherText::Single(leaf())),
        ]),
    ];
    for tree in refused {
        assert!(
            matches!(
                open_all(&Mock, tree, &"ctx".into_aad()),
                Err(OpenError::Malformed)
            ),
            "a label out of place is malformed"
        );
    }
}

#[test]
fn a_malformed_tree_is_refused_before_any_leaf_is_opened() {
    let leaf = || match encrypt(1u16, &Mock, "ctx").expect("encrypts") {
        CipherText::Single(leaf) => leaf,
        _ => unreachable!(),
    };
    let passthrough = || CipherText::Passthrough(PassthroughFrame(vec![0x00]));
    let malformed: [Node<Leaf>; 10] = [
        CipherText::Map(vec![
            ("k".into(), CipherText::Single(leaf())),
            ("k".into(), CipherText::Single(leaf())),
        ]),
        CipherText::Sequence(vec![passthrough(), passthrough()]),
        CipherText::Sequence(vec![]),
        CipherText::Sequence(vec![
            CipherText::Single(leaf()),
            CipherText::Passthrough(PassthroughFrame(vec![0xEF])),
        ]),
        // A map whose value is a sequence with nothing sealed in it.
        CipherText::Map(vec![
            ("a".into(), CipherText::Single(leaf())),
            ("b".into(), CipherText::Sequence(vec![passthrough()])),
        ]),
        // A term at the root.
        term(),
        // A term as an element of a sequence.
        CipherText::Sequence(vec![CipherText::Single(leaf()), term()]),
        // A map of terms alone, and of a term and a passthrough: nothing
        // in either is sealed.
        CipherText::Map(vec![("eq".into(), term())]),
        CipherText::Map(vec![("eq".into(), term()), ("p".into(), passthrough())]),
        // A term entry does not stop the other entries being checked.
        CipherText::Map(vec![
            ("eq".into(), term()),
            ("b".into(), CipherText::Sequence(vec![passthrough()])),
        ]),
    ];
    for node in malformed {
        let cipher = Counting(core::cell::Cell::new(0));
        assert_eq!(
            open_all(&cipher, node, &"ctx".into_aad()).err(),
            Some(OpenError::Malformed)
        );
        assert_eq!(cipher.0.get(), 0);
    }
}

#[test]
fn a_provider_error_on_open_is_not_reported_as_tampering() {
    struct Down;
    impl AsyncCipher for Down {
        type Leaf = Leaf;
        type Error = &'static str;
        async fn seal(
            &self,
            p: Protected<Vec<u8>>,
            aad: Context<'static>,
        ) -> Result<Leaf, &'static str> {
            Mock.seal(p, &aad).map_err(|_| "refused")
        }
        async fn open(
            &self,
            _: Leaf,
            _: Context<'static>,
        ) -> Result<Protected<Vec<u8>>, &'static str> {
            Err("kms unavailable")
        }
    }
    let sealed = encrypt(34u32, &Mock, ()).expect("encrypts");
    let mut log = Vec::new();
    assert!(matches!(
        block_on(crate::decrypt_into_async(
            &Down,
            sealed,
            (),
            crate::plaintext::record::Record(&mut log)
        )),
        Err(crate::DecryptError::Cipher("kms unavailable"))
    ));
}

/// Tracks how many leaves are in flight at once through the default
/// `seal_many`/`open_many`. Each call yields once, so the stream has to
/// hold several open to make progress.
#[derive(Default)]
struct Concurrency {
    now: AtomicUsize,
    max: AtomicUsize,
}

struct YieldOnce(bool);

impl Future for YieldOnce {
    type Output = ();
    fn poll(
        mut self: core::pin::Pin<&mut Self>,
        cx: &mut core::task::Context<'_>,
    ) -> core::task::Poll<()> {
        if self.0 {
            return core::task::Poll::Ready(());
        }
        self.0 = true;
        cx.waker().wake_by_ref();
        core::task::Poll::Pending
    }
}

impl Concurrency {
    async fn one<T>(&self, f: impl FnOnce() -> T) -> T {
        let now = self.now.fetch_add(1, Ordering::SeqCst) + 1;
        self.max.fetch_max(now, Ordering::SeqCst);
        YieldOnce(false).await;
        self.now.fetch_sub(1, Ordering::SeqCst);
        f()
    }
}

impl AsyncCipher for Concurrency {
    type Leaf = Leaf;
    type Error = Refused;
    async fn seal(&self, p: Protected<Vec<u8>>, aad: Context<'static>) -> Result<Leaf, Refused> {
        self.one(|| Mock.seal(p, &aad)).await
    }
    async fn open(&self, l: Leaf, aad: Context<'static>) -> Result<Protected<Vec<u8>>, Refused> {
        self.one(|| Mock.open(l, &aad)).await
    }
}

/// Each call waits longer than the one after it, so leaves finish in
/// the reverse of the order they started.
struct LastFirst(AtomicUsize);

impl LastFirst {
    async fn one<T>(&self, f: impl FnOnce() -> T) -> T {
        let wait = 64usize.saturating_sub(self.0.fetch_add(1, Ordering::SeqCst));
        for _ in 0..wait {
            YieldOnce(false).await;
        }
        f()
    }
}

impl AsyncCipher for LastFirst {
    type Leaf = Leaf;
    type Error = Refused;
    async fn seal(&self, p: Protected<Vec<u8>>, aad: Context<'static>) -> Result<Leaf, Refused> {
        self.one(|| Mock.seal(p, &aad)).await
    }
    async fn open(&self, l: Leaf, aad: Context<'static>) -> Result<Protected<Vec<u8>>, Refused> {
        self.one(|| Mock.open(l, &aad)).await
    }
}

#[test]
fn the_default_batch_keeps_walk_order_when_leaves_finish_out_of_order() {
    let values = vec![1u32, 2, 3, 4];
    let cipher = LastFirst(AtomicUsize::new(0));
    let sealed = block_on(encrypt_async(values.clone(), &cipher, "ctx")).expect("encrypts");
    let opened = open_all(&Mock, sealed, &"ctx".into_aad()).expect("opens");
    let mut log = Vec::new();
    walk(opened, crate::plaintext::record::Record(&mut log)).expect("walks");
    assert_eq!(log, record(values.clone()).expect("records"));

    let sealed = encrypt(values.clone(), &Mock, "ctx").expect("encrypts");
    let mut log = Vec::new();
    block_on(crate::decrypt_into_async(
        &cipher,
        sealed,
        "ctx",
        crate::plaintext::record::Record(&mut log),
    ))
    .expect("decrypts");
    assert_eq!(log, record(values).expect("records"));
}

#[test]
fn a_malformed_tree_costs_an_async_cipher_no_round_trip() {
    let leaf = || match encrypt(1u16, &Mock, "ctx").expect("encrypts") {
        CipherText::Single(leaf) => leaf,
        _ => unreachable!(),
    };
    let duplicate_keys: Node<Leaf> = CipherText::Map(vec![
        ("k".into(), CipherText::Single(leaf())),
        ("k".into(), CipherText::Single(leaf())),
    ]);
    let remote = Remote::new(true);
    assert_eq!(
        block_on(open_all_async(&remote, duplicate_keys, &"ctx".into_aad())).err(),
        Some(OpenError::Malformed)
    );
    assert_eq!(remote.calls(), 0);
}

#[test]
fn seal_and_open_errors_say_what_failed() {
    assert_eq!(LeafCount::TooFew.to_string(), "too few leaves");
    assert_eq!(LeafCount::TooMany.to_string(), "too many leaves");
    assert_eq!(
        SealError::<&str>::Cipher("down").to_string(),
        "cipher failed: down"
    );
    assert_eq!(
        SealError::<&str>::Count(LeafCount::TooMany).to_string(),
        "cipher returned too many leaves"
    );
    assert_eq!(
        OpenError::<&str>::Cipher("down").to_string(),
        "cipher failed: down"
    );
    assert_eq!(
        OpenError::<&str>::Malformed.to_string(),
        "malformed ciphertext"
    );
    assert_eq!(
        OpenError::<&str>::Count(LeafCount::TooFew).to_string(),
        "cipher returned too few leaves"
    );
    fn is_error<E: core::error::Error>(_: &E) {}
    is_error(&SealError::<&str>::Cipher("down"));
    is_error(&OpenError::<&str>::Malformed);
}

#[test]
fn the_default_batch_bounds_how_many_leaves_are_in_flight() {
    let cipher = Concurrency::default();
    let many: Vec<u32> = (0..200).collect();
    let sealed = block_on(encrypt_async(many.clone(), &cipher, "ctx")).expect("encrypts");
    let max = cipher.max.load(Ordering::SeqCst);
    assert!(max > 1 && max <= DEFAULT_CONCURRENCY, "{max}");
    let mut log = Vec::new();
    block_on(crate::decrypt_into_async(
        &cipher,
        sealed,
        "ctx",
        crate::plaintext::record::Record(&mut log),
    ))
    .expect("decrypts");
    assert!(cipher.max.load(Ordering::SeqCst) <= DEFAULT_CONCURRENCY);
    assert_eq!(log, record(many).expect("records"));
}

#[test]
fn encrypt_async_walks_before_returning_a_send_future() {
    // A source a JavaScript binding might hand over: not `Send`.
    #[derive(Clone)]
    struct Local(std::rc::Rc<u32>);
    impl crate::Encrypt for Local {
        fn visit<S: crate::Sink>(self, sink: S) -> Result<S::Ok, S::Error> {
            (*self.0).visit(sink)
        }
    }
    fn assert_send<T: Send>(t: T) -> T {
        t
    }
    let remote = Remote::new(true);
    let future = assert_send(encrypt_async(Local(std::rc::Rc::new(34)), &remote, "ctx"));
    assert_eq!(remote.calls(), 0);
    block_on(future).expect("encrypts");
    assert_eq!(remote.calls(), 1);
}

#[test]
fn a_cipher_that_miscounts_is_refused() {
    struct DropsOne;
    impl Cipher for DropsOne {
        type Leaf = Leaf;
        type Error = Refused;
        fn seal(&self, plaintext: Protected<Vec<u8>>, aad: &Context<'_>) -> Result<Leaf, Refused> {
            Mock.seal(plaintext, aad)
        }
        fn open(&self, leaf: Leaf, aad: &Context<'_>) -> Result<Protected<Vec<u8>>, Refused> {
            Mock.open(leaf, aad)
        }
    }
    struct Extra(Remote);
    impl AsyncCipher for Extra {
        type Leaf = Leaf;
        type Error = Refused;
        async fn seal(
            &self,
            plaintext: Protected<Vec<u8>>,
            aad: Context<'static>,
        ) -> Result<Leaf, Refused> {
            self.0.seal(plaintext, aad).await
        }
        async fn open(
            &self,
            leaf: Leaf,
            aad: Context<'static>,
        ) -> Result<Protected<Vec<u8>>, Refused> {
            self.0.open(leaf, aad).await
        }
        async fn seal_many(&self, leaves: Vec<Pending>) -> Result<Vec<Leaf>, Refused> {
            let mut out = self.0.seal_many(leaves).await?;
            out.push(out[0].clone());
            Ok(out)
        }
        async fn open_many(
            &self,
            mut leaves: Vec<(Leaf, Context<'static>)>,
        ) -> Result<Vec<Protected<Vec<u8>>>, Refused> {
            leaves.pop();
            self.0.open_many(leaves).await
        }
    }
    let extra = Extra(Remote::new(true));
    assert!(matches!(
        block_on(encrypt_async(sample(), &extra, "ctx")),
        Err(EncryptError::Count(LeafCount::TooMany))
    ));
    let sealed = encrypt(sample(), &DropsOne, "ctx").expect("encrypts");
    assert_eq!(
        block_on(open_all_async(&extra, sealed, &"ctx".into_aad())).err(),
        Some(OpenError::<Refused>::Count(LeafCount::TooFew))
    );
}

#[test]
fn a_batching_cipher_makes_one_round_trip_each_way() {
    let remote = Remote::new(true);
    let sealed = block_on(encrypt_async(sample(), &remote, "ctx")).expect("encrypts");
    assert_eq!(remote.calls(), 1);
    let mut log = Vec::new();
    block_on(crate::decrypt_into_async(
        &remote,
        sealed,
        "ctx",
        crate::plaintext::record::Record(&mut log),
    ))
    .expect("decrypts");
    assert_eq!(remote.calls(), 2);
    assert_eq!(log, record(sample()).expect("records"));
}

#[test]
fn a_document_with_no_leaves_makes_no_cipher_call() {
    // A top-level passthrough seals nothing, so a batching provider is
    // not asked for an empty batch either way.
    struct Pass;
    impl crate::Encrypt for Pass {
        fn visit<S: crate::Sink>(self, sink: S) -> Result<S::Ok, S::Error> {
            sink.passthrough(&"public")
        }
    }
    let remote = Remote::new(true);
    let sealed = block_on(encrypt_async(Pass, &remote, "ctx")).expect("encrypts");
    assert!(matches!(sealed, CipherText::Passthrough(_)));
    let mut log = Vec::new();
    block_on(crate::decrypt_into_async(
        &remote,
        sealed,
        "ctx",
        crate::plaintext::record::Record(&mut log),
    ))
    .expect("decrypts");
    assert_eq!(remote.calls(), 0);
    assert_eq!(log, record(Pass).expect("records"));
}

#[test]
fn without_a_batch_api_each_leaf_is_its_own_call() {
    let remote = Remote::new(false);
    let sealed = block_on(encrypt_async(sample(), &remote, "ctx")).expect("encrypts");
    assert_eq!(remote.calls(), 5);
    let mut log = Vec::new();
    block_on(crate::decrypt_into_async(
        &remote,
        sealed,
        "ctx",
        crate::plaintext::record::Record(&mut log),
    ))
    .expect("decrypts");
    assert_eq!(remote.calls(), 10);
}

#[test]
fn sync_and_async_ciphers_read_each_others_leaves() {
    let remote = Remote::new(true);
    let sealed = block_on(encrypt_async(34u32, &remote, ())).expect("encrypts");
    let mut log = Vec::new();
    decrypt_into(
        &Mock,
        sealed,
        (),
        crate::plaintext::record::Record(&mut log),
    )
    .expect("decrypts");
    assert_eq!(log, [Event::Scalar(None, Owned::Int(Int::U32(34)))]);
}

#[test]
fn a_cipher_failure_fails_the_document() {
    struct Down;
    impl AsyncCipher for Down {
        type Leaf = Leaf;
        type Error = &'static str;
        async fn seal(
            &self,
            _: Protected<Vec<u8>>,
            _: Context<'static>,
        ) -> Result<Leaf, &'static str> {
            Err("key provider unavailable")
        }
        async fn open(
            &self,
            _: Leaf,
            _: Context<'static>,
        ) -> Result<Protected<Vec<u8>>, &'static str> {
            Err("key provider unavailable")
        }
    }
    assert!(matches!(
        block_on(encrypt_async(34u32, &Down, ())),
        Err(EncryptError::Cipher("key provider unavailable"))
    ));
}

#[test]
fn a_terms_debug_output_shows_none_of_its_bytes() {
    let shown = format!("{:?}", crate::Term::new(vec![0xAB, 0xCD]));
    for bytes in ["171", "205", "ab", "AB", "cd", "CD"] {
        assert!(!shown.contains(bytes), "{shown} shows a byte");
    }
}
