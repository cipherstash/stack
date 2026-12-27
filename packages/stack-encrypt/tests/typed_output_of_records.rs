//! The typed output of a record and of a sequence.
//!
//! `sequence().each(..)` returns a `Vec` with the typed output of each
//! element. A sequence states nothing, so nothing is stored around the
//! `Vec`.
//!
//! The typed route and the tree route seal each value under the same key
//! descriptor and the same AAD, with the same number of key requests.

mod common;

use std::sync::atomic::Ordering;

use common::{counting_cipher, recording_cipher};
use stack_encrypt::context::label;
use stack_encrypt::decrypt::DecryptionDeclaration as _;
use stack_encrypt::encrypt::{ciphertext, sequence, Declaration as _, EncryptionDeclaration as _};
use stack_encrypt::output::Encrypted;
use stack_encrypt::segment;

/// One text, with the path segment that it states.
type Text = Encrypted<String>;

mod given_a_sequence_of_scalars {
    use super::*;

    /// The tags of a user: each tag stores the labelled segment `tags`.
    macro_rules! tags {
        () => {
            sequence().each(ciphertext().of::<String>().path(label(segment!("tags"))))
        };
    }

    fn some_tags() -> Vec<String> {
        vec!["admin".to_owned(), "staff".to_owned(), "ops".to_owned()]
    }

    #[tokio::test]
    async fn returns_one_output_for_each_element() {
        let (cipher, _) = recording_cipher().await;

        let tags: Vec<Text> = tags!()
            .encrypt(some_tags(), &cipher.default_keyset())
            .typed()
            .await
            .expect("the typed call should seal the tags");

        assert_eq!(tags.len(), 3, "each tag should have its own output");
        assert!(
            tags.iter().all(|tag| tag.path() == ["tags"]),
            "each tag should store its own labelled segment"
        );
    }

    #[tokio::test]
    async fn opens_every_element() {
        let (cipher, _) = recording_cipher().await;
        let tags = tags!()
            .encrypt(some_tags(), &cipher.default_keyset())
            .typed()
            .await
            .expect("the typed call should seal the tags");

        let opened: Vec<String> = tags!()
            .decrypt_typed(tags, &cipher)
            .await
            .expect("the declaration should open its tags");

        assert_eq!(
            opened,
            some_tags(),
            "the tags should open to the sealed values"
        );
    }

    #[tokio::test]
    async fn opens_no_element() {
        let (cipher, _) = recording_cipher().await;
        let tags: Vec<Text> = tags!()
            .encrypt(Vec::<String>::new(), &cipher.default_keyset())
            .typed()
            .await
            .expect("the typed call should seal no tag");

        let opened: Vec<String> = tags!()
            .decrypt_typed(tags, &cipher)
            .await
            .expect("the declaration should open no tag");

        assert!(opened.is_empty(), "no tag should open to no tag");
    }

    #[tokio::test]
    async fn sends_as_many_key_requests_as_the_tree_route() {
        let (cipher, generates, retrieves) = counting_cipher().await;
        let keyset = cipher.default_keyset();
        let many: Vec<String> = (0..200).map(|n| n.to_string()).collect();

        let tree = tags!()
            .encrypt(many.clone(), &keyset)
            .await
            .expect("the tree route should seal the tags");
        let _: Vec<String> = tags!()
            .decrypt(tree, &cipher)
            .await
            .expect("the tree route should open the tags");
        let by_the_tree = (
            generates.load(Ordering::SeqCst),
            retrieves.load(Ordering::SeqCst),
        );

        let typed = tags!()
            .encrypt(many, &keyset)
            .typed()
            .await
            .expect("the typed route should seal the tags");
        let _: Vec<String> = tags!()
            .decrypt_typed(typed, &cipher)
            .await
            .expect("the typed route should open the tags");
        let both = (
            generates.load(Ordering::SeqCst),
            retrieves.load(Ordering::SeqCst),
        );

        assert_eq!(
            by_the_tree,
            (1, 1),
            "the tree route should send one request each way"
        );
        assert_eq!(
            (both.0 - by_the_tree.0, both.1 - by_the_tree.1),
            by_the_tree,
            "the typed route should send as many requests as the tree route"
        );
    }
}
