use super::mock::{Leaf, Mock, Refused};
use super::*;
use crate::frame::PassthroughFrame;
use crate::plaintext::record::{record, Event, Owned};
use crate::plaintext::{AnySink, EncryptRef};
use crate::{decrypt_into, encrypt, plan, walk, EncryptError, Int, IntoAad};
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
    let planned = plan::<_, Refused>(sample()).expect("plans");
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
    assert!(leaves[3].0.risky_ref().is_empty());
    assert_eq!(leaves[1].0.risky_ref(), &[0x15, 0x06, 0, 0, 0]);
    assert_eq!(leaves[0].0.risky_ref().len(), 5);
    // And the plan's AAD is what the sealed leaf is bound under.
    let sealed = encrypt(sample(), &Mock, "ctx").expect("encrypts");
    let sealed = leaves_with_aad(sealed, &"ctx".into_aad());
    assert!(sealed.iter().all(|(leaf, aad)| leaf.aad == aad.as_bytes()));
}

#[test]
fn open_then_walk_is_the_original() {
    let sealed = encrypt(sample(), &Mock, "ctx").expect("encrypts");
    let opened =
        open_with(sealed, &"ctx".into_aad(), |leaf, aad| Mock.open(leaf, aad)).expect("opens");
    let mut log = Vec::new();
    walk(opened, crate::plaintext::record::Record(&mut log)).expect("walks");
    assert_eq!(log, record(sample()).expect("records"));
}

#[test]
fn a_wrong_aad_fails_to_open() {
    let sealed = encrypt(sample(), &Mock, "ctx").expect("encrypts");
    assert_eq!(
        open_with(sealed, &"other".into_aad(), |leaf, aad| Mock
            .open(leaf, aad))
        .err(),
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
    let CipherText::Single(pending) = plan::<_, Refused>(1u16).expect("plans") else {
        unreachable!()
    };
    // The term sits beside the leaf, as a record keeps an index term.
    let tree: Node<Plaintext> = CipherText::Map(vec![
        ("eq".into(), CipherText::Term(crate::Term::new(vec![7; 3]))),
        ("c".into(), CipherText::Single(pending)),
    ]);
    let sealed = tree
        .seal(&"ctx".into_aad(), |plaintext, aad| {
            Mock.seal(plaintext, aad)
        })
        .expect("seals");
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
    let opened =
        open_with(tree, &"ctx".into_aad(), |leaf, aad| Mock.open(leaf, aad)).expect("opens");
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
    let CipherText::Single(pending) = plan::<_, Refused>(1u16).expect("plans") else {
        unreachable!()
    };
    // The label sits beside the leaf that it is bound to.
    let tree: Node<Plaintext> = CipherText::Map(vec![
        (
            "path".into(),
            CipherText::Label(PassthroughFrame(vec![0x00])),
        ),
        ("c".into(), CipherText::Single(pending)),
    ]);
    let sealed = tree
        .seal(&"ctx".into_aad(), |plaintext, aad| {
            Mock.seal(plaintext, aad)
        })
        .expect("seals");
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
    let opened =
        open_with(tree, &"ctx".into_aad(), |leaf, aad| Mock.open(leaf, aad)).expect("opens");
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
    let leaf = || match encrypt(1u16, &Mock, "ctx".into_aad()).expect("encrypts") {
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
                open_with(tree, &"ctx".into_aad(), |leaf, aad| Mock.open(leaf, aad)),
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
            open_with(node, &"ctx".into_aad(), |leaf, aad| cipher.open(leaf, aad)).err(),
            Some(OpenError::Malformed)
        );
        assert_eq!(cipher.0.get(), 0);
    }
}

#[test]
fn a_provider_error_on_open_is_not_reported_as_tampering() {
    struct Down;
    impl Cipher for Down {
        type Leaf = Leaf;
        type Error = &'static str;
        fn seal(&self, p: Protected<Vec<u8>>, aad: &Context<'_>) -> Result<Leaf, &'static str> {
            Mock.seal(p, aad).map_err(|_| "refused")
        }
        fn open(&self, _: Leaf, _: &Context<'_>) -> Result<Protected<Vec<u8>>, &'static str> {
            Err("kms unavailable")
        }
    }
    let sealed = encrypt(34u32, &Mock, ()).expect("encrypts");
    let mut log = Vec::new();
    assert!(matches!(
        decrypt_into(
            &Down,
            sealed,
            (),
            crate::plaintext::record::Record(&mut log)
        ),
        Err(crate::DecryptError::Cipher("kms unavailable"))
    ));
}

#[test]
fn open_errors_say_what_failed() {
    assert_eq!(
        OpenError::<&str>::Cipher("down").to_string(),
        "cipher failed: down"
    );
    assert_eq!(
        OpenError::<&str>::Malformed.to_string(),
        "malformed ciphertext"
    );
    fn is_error<E: core::error::Error>(_: &E) {}
    is_error(&OpenError::<&str>::Malformed);
}

#[test]
fn a_document_with_no_leaves_makes_no_cipher_call() {
    // A top-level passthrough seals nothing, so the cipher is not called
    // either way.
    struct Pass;
    impl crate::Encrypt for Pass {
        fn visit<S: AnySink>(self, sink: S) -> Result<S::Ok, S::Error> {
            "public".visit_ref(sink.passthrough()?)
        }
    }

    impl crate::EncryptNull for Pass {}
    /// Counts seals and opens.
    struct Calls(core::cell::Cell<usize>);
    impl Cipher for Calls {
        type Leaf = Leaf;
        type Error = Refused;
        fn seal(&self, plaintext: Protected<Vec<u8>>, aad: &Context<'_>) -> Result<Leaf, Refused> {
            self.0.set(self.0.get() + 1);
            Mock.seal(plaintext, aad)
        }
        fn open(&self, leaf: Leaf, aad: &Context<'_>) -> Result<Protected<Vec<u8>>, Refused> {
            self.0.set(self.0.get() + 1);
            Mock.open(leaf, aad)
        }
    }
    let cipher = Calls(core::cell::Cell::new(0));
    let sealed = encrypt(Pass, &cipher, "ctx").expect("encrypts");
    assert!(matches!(sealed, CipherText::Passthrough(_)));
    let mut log = Vec::new();
    decrypt_into(
        &cipher,
        sealed,
        "ctx",
        crate::plaintext::record::Record(&mut log),
    )
    .expect("decrypts");
    assert_eq!(cipher.0.get(), 0);
    assert_eq!(log, record(Pass).expect("records"));
}

#[test]
fn a_cipher_failure_fails_the_document() {
    struct Down;
    impl Cipher for Down {
        type Leaf = Leaf;
        type Error = &'static str;
        fn seal(&self, _: Protected<Vec<u8>>, _: &Context<'_>) -> Result<Leaf, &'static str> {
            Err("key provider unavailable")
        }
        fn open(&self, _: Leaf, _: &Context<'_>) -> Result<Protected<Vec<u8>>, &'static str> {
            Err("key provider unavailable")
        }
    }
    assert!(matches!(
        encrypt(34u32, &Down, ()),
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

#[test]
fn leaves_and_leaf_count_skip_passthroughs_and_terms() {
    // a: three elements, b: one empty marker, c: one element.
    let sealed = encrypt(sample(), &Mock, "ctx").expect("encrypts");
    assert_eq!(sealed.leaf_count(), 5);
    let listed: Vec<Vec<u8>> = leaves(&sealed).into_iter().map(|l| l.aad.clone()).collect();
    let walked: Vec<Vec<u8>> = leaves_with_aad(sealed, &"ctx".into_aad())
        .into_iter()
        .map(|(l, _)| l.aad)
        .collect();
    assert_eq!(listed, walked, "both list the leaves in walk order");

    let leaf = match encrypt(1u16, &Mock, "ctx").expect("encrypts") {
        CipherText::Single(leaf) => leaf,
        _ => unreachable!(),
    };
    let tree: Node<Leaf> = CipherText::Map(vec![
        ("eq".into(), term()),
        ("c".into(), CipherText::Single(leaf)),
        (
            "p".into(),
            CipherText::Passthrough(PassthroughFrame(vec![0x00])),
        ),
    ]);
    assert_eq!(tree.leaf_count(), 1);
    assert_eq!(leaves(&tree).len(), 1);
}

#[test]
fn sealing_stops_at_the_first_error() {
    let mut calls = 0;
    let planned = plan::<_, Refused>(sample()).expect("plans");
    let sealed = planned.seal(&"ctx".into_aad(), |plaintext, aad| {
        calls += 1;
        match calls {
            2 => Err(Refused),
            _ => Mock.seal(plaintext, aad),
        }
    });
    assert_eq!(sealed.err(), Some(Refused));
    assert_eq!(calls, 2, "no leaf is sealed after the error");
}

#[test]
fn opening_stops_at_the_first_error() {
    let sealed = encrypt(sample(), &Mock, "ctx").expect("encrypts");
    let mut calls = 0;
    let opened = open_with(sealed, &"ctx".into_aad(), |leaf, aad| {
        calls += 1;
        match calls {
            2 => Err(Refused),
            _ => Mock.open(leaf, aad),
        }
    });
    assert_eq!(opened.err(), Some(OpenError::Cipher(Refused)));
    assert_eq!(calls, 2, "no leaf is opened after the error");
}
