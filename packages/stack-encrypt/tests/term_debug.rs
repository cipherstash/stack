//! The `Debug` output of each kind of term, and of each query.
//!
//! A term is not secret. But two equal values have the same equality term,
//! and order terms show the order of their values. A query's term is the
//! term of each row that it matches. So a log of terms or of queries would
//! show which values are equal, their order, or which rows a query matched.
//! `Debug` shows the type and the length of the bytes only, or masks them.

use base64ct::{Base64, Encoding};
use stack_encrypt::eql_simulator;
use stack_encrypt::index::json::{JsonDocument, JsonLeafQuery, JsonPlaintext, JsonSelector};
use stack_encrypt::index::{
    DefaultMatch, EqualityTerm, MatchTerms, OpeTerm, OreBlockTerm, OreTerm,
};
use stack_encrypt::target::EncryptTarget;
use stack_encrypt::{nonempty, EncryptInto, StackCipher};
use stack_kms::FakeDataKeySource;
use zeroize::Zeroize;

async fn cipher() -> StackCipher<FakeDataKeySource> {
    StackCipher::builder()
        .kms(FakeDataKeySource::new())
        .init()
        .await
        .expect("the cipher should build")
}

/// Asserts that `shown` has none of the hex form, the list form, and the
/// base64 form of `bytes`.
fn assert_shows_none_of(shown: &str, bytes: &[u8]) {
    let hex: String = bytes.iter().map(|byte| format!("{byte:02x}")).collect();
    assert!(
        !shown.contains(&hex),
        "Debug should not show the bytes in hex: {shown}"
    );
    let list = format!("{bytes:?}");
    assert!(
        !shown.contains(&list),
        "Debug should not show the bytes as a list: {shown}"
    );
    let base64 = Base64::encode_string(bytes);
    assert!(
        !shown.contains(&base64),
        "Debug should not show the bytes in base64: {shown}"
    );
}

mod given_an_equality_term {
    use super::*;

    #[tokio::test]
    async fn debug_shows_its_length_only() {
        let cipher = cipher().await;
        let term: EqualityTerm = "alice"
            .to_string()
            .encrypt_into_with_context(&cipher.default_keyset(), nonempty!("users/email"))
            .await
            .expect("the equality term should derive");

        let shown = format!("{term:?}");

        assert_eq!(
            shown, "EqualityTerm { len: 32 }",
            "Debug should show the type and the length"
        );
        assert_shows_none_of(&shown, term.as_bytes());
    }
}

mod given_an_ore_term {
    use super::*;

    #[tokio::test]
    async fn debug_shows_its_length_only() {
        let cipher = cipher().await;
        let term: OreTerm<u32> = 42u32
            .encrypt_into_with_context(&cipher.default_keyset(), nonempty!("users/age"))
            .await
            .expect("the ORE term should derive");

        let shown = format!("{term:?}");

        assert_eq!(
            shown,
            format!("OreTerm {{ len: {} }}", term.as_bytes().len()),
            "Debug should show the type and the length"
        );
        assert_shows_none_of(&shown, term.as_bytes());
    }

    /// Under a plaintext that can be null, a typed output has an
    /// `Option` of the term. The `Debug` of the `Option` shows the
    /// term's text.
    #[tokio::test]
    async fn debug_of_some_term_shows_its_length_only() {
        let cipher = cipher().await;
        let term: OreTerm<u32> = 42u32
            .encrypt_into_with_context(&cipher.default_keyset(), nonempty!("users/age"))
            .await
            .expect("the ORE term should derive");
        let bytes = term.to_bytes();

        let shown = format!("{:?}", Some(term));

        assert_eq!(
            shown,
            format!("Some(OreTerm {{ len: {} }})", bytes.len()),
            "Debug should show the type and the length"
        );
        assert_shows_none_of(&shown, &bytes);
    }
}

mod given_an_ope_term {
    use super::*;

    #[tokio::test]
    async fn debug_shows_its_length_only() {
        let cipher = cipher().await;
        let term: OpeTerm<u32> = 42u32
            .encrypt_into_with_context(&cipher.default_keyset(), nonempty!("users/age"))
            .await
            .expect("the OPE term should derive");

        let shown = format!("{term:?}");

        assert_eq!(
            shown,
            format!("OpeTerm {{ len: {} }}", term.as_bytes().len()),
            "Debug should show the type and the length"
        );
        assert_shows_none_of(&shown, term.as_bytes());
    }
}

mod given_a_block_ore_term {
    use super::*;

    #[tokio::test]
    async fn debug_shows_its_length_only() {
        let cipher = cipher().await;
        let term: OreBlockTerm<u32> = 42u32
            .encrypt_into_with_context(&cipher.default_keyset(), nonempty!("users/age"))
            .await
            .expect("the block ORE term should derive");

        let shown = format!("{term:?}");

        assert_eq!(
            shown,
            format!("OreBlockTerm {{ len: {} }}", term.as_bytes().len()),
            "Debug should show the type and the length"
        );
        assert_shows_none_of(&shown, term.as_bytes());
    }
}

mod given_match_terms {
    use super::*;

    #[tokio::test]
    async fn debug_shows_their_length_only() {
        let cipher = cipher().await;
        let terms: MatchTerms<DefaultMatch> = "alice smith"
            .to_string()
            .encrypt_into_with_context(&cipher.default_keyset(), nonempty!("users/name"))
            .await
            .expect("the match terms should derive");
        let bytes = terms.to_bytes();

        let shown = format!("{terms:?}");

        assert_eq!(
            shown,
            format!("MatchTerms {{ len: {} }}", bytes.len()),
            "Debug should show the type and the length of the encoding"
        );
        assert_shows_none_of(&shown, &bytes);
        let positions = format!("{:?}", terms.positions());
        assert!(
            !shown.contains(&positions),
            "Debug should not show the positions: {shown}"
        );
    }
}

#[cfg(feature = "dynamic")]
mod given_a_query_term {
    use super::*;
    use serde_json::json;
    use stack_encrypt::dynamic::{self, frame::OwnedFrame, record, NoTargets, Op, Operand};
    use stack_encrypt::AsProtectedRef as _;

    #[tokio::test]
    async fn debug_shows_the_operator_index_and_domain_and_masks_the_operand() {
        let cipher = cipher().await;
        let keyset = cipher.default_keyset();
        let plan_json = json!({
            "email": { "context": ["users", "email"], "outputs": ["c", "eq"], "type": "string" }
        });
        let plan_frame = recipher_frame::serde::to_vec(&plan_json).expect("the plan should frame");
        let plan =
            record::Plan::from_frame(plan_frame.as_protected_ref()).expect("the plan should parse");
        let term = dynamic::query_term(
            &keyset,
            &plan,
            "email",
            Op::Eq,
            OwnedFrame::of("alice").expect("the input should frame"),
            &NoTargets,
        )
        .expect("the field should answer eq")
        .await
        .expect("the query term should derive");

        let shown = format!("{term:?}");

        assert_eq!(
            shown,
            "stack_encrypt::dynamic::query::QueryTerm { operator: Eq, index: Equality, \
             domain: None, operand: \"***\" }",
            "Debug should show the operator, the index, and the domain"
        );
        let Operand::One(bytes) = term.operand() else {
            panic!("an equality query should have one term")
        };
        assert_shows_none_of(&shown, bytes);
    }
}

#[cfg(feature = "dynamic")]
mod given_an_operand {
    use super::*;
    use stack_encrypt::dynamic::Operand;

    #[test]
    fn debug_of_one_term_shows_its_length_only() {
        let bytes: Vec<u8> = (100..132).collect();
        let shown = format!("{:?}", Operand::One(bytes.clone()));

        assert_eq!(
            shown, "One { len: 32 }",
            "Debug should show the variant and the length"
        );
        assert_shows_none_of(&shown, &bytes);
    }

    #[test]
    fn debug_of_a_range_shows_the_length_of_each_bound_only() {
        let lo: Vec<u8> = (100..140).collect();
        let hi: Vec<u8> = (150..198).collect();
        let shown = format!(
            "{:?}",
            Operand::Range {
                lo: lo.clone(),
                hi: hi.clone()
            }
        );

        assert_eq!(
            shown, "Range { lo_len: 40, hi_len: 48 }",
            "Debug should show the variant and the length of each bound"
        );
        assert_shows_none_of(&shown, &lo);
        assert_shows_none_of(&shown, &hi);
    }

    #[test]
    fn debug_of_text_shows_its_length_only() {
        let selector = "q83vEjRWeJCrze8SNFZ4kA==";
        let shown = format!("{:?}", Operand::Text(selector.to_string()));

        assert_eq!(
            shown, "Text { len: 24 }",
            "Debug should show the variant and the length of the text"
        );
        assert!(
            !shown.contains(selector),
            "Debug should not show the text: {shown}"
        );
    }

    #[test]
    fn debug_of_a_text_list_shows_its_number_of_tokens_only() {
        let tokens = ["q83vEjRWeJCrze8SNFZ4kA==", "EjRWeJCrze8SNFZ4kKvN7w=="];
        let shown = format!(
            "{:?}",
            Operand::TextList(tokens.iter().map(|token| token.to_string()).collect())
        );

        assert_eq!(
            shown, "TextList { len: 2 }",
            "Debug should show the variant and the number of tokens"
        );
        for token in tokens {
            assert!(
                !shown.contains(token),
                "Debug should not show a token: {shown}"
            );
        }
    }
}

/// A customer whose profile is a JSON document.
#[derive(Zeroize)]
struct Customer {
    profile: JsonPlaintext,
}

/// The profile is stored under `customers/profile`, with an order term on
/// `$.age`.
#[derive(EncryptTarget)]
#[stash(struct = Customer, scope = "customers")]
struct EncryptedCustomer {
    #[stash(json(ordered = { "$.age": u32 }))]
    profile: JsonDocument,
}

/// The stored profile of a customer of 35.
async fn stored_profile(cipher: &StackCipher<FakeDataKeySource>) -> JsonDocument {
    let customer = Customer {
        profile: serde_json::json!({"name": "Ada", "age": 35}).into(),
    };
    let stored: EncryptedCustomer = customer
        .encrypt_into(&cipher.default_keyset())
        .await
        .expect("the record should seal");
    stored.profile
}

/// The selector of `$.age`.
async fn age_selector(cipher: &StackCipher<FakeDataKeySource>) -> JsonSelector {
    EncryptedCustomer::PROFILE
        .at_text_path("$.age")
        .selector()
        .encrypt(&cipher.default_keyset())
        .await
        .expect("the selector should derive")
}

/// The slot of the entry at `selector` in `doc`.
fn slot_of(doc: &JsonDocument, selector: &JsonSelector) -> usize {
    doc.entries()
        .iter()
        .position(|entry| entry.selector() == selector.as_bytes())
        .expect("the document should have an entry at the selector")
}

mod given_a_json_selector {
    use super::*;

    #[tokio::test]
    async fn debug_shows_its_length_only() {
        let cipher = cipher().await;
        let selector = age_selector(&cipher).await;

        let shown = format!("{selector:?}");

        assert_eq!(
            shown, "JsonSelector { len: 16 }",
            "Debug should show the type and the length"
        );
        assert_shows_none_of(&shown, selector.as_bytes());
        assert_eq!(
            selector.to_string(),
            Base64::encode_string(selector.as_bytes()),
            "Display should still write the base64 of the selector"
        );
    }
}

mod given_a_json_leaf_query {
    use super::*;

    #[tokio::test]
    async fn debug_shows_the_lengths_only() {
        let cipher = cipher().await;
        let query: JsonLeafQuery = EncryptedCustomer::PROFILE
            .at_text_path("$.age")
            .gt(30)
            .encrypt(&cipher.default_keyset())
            .await
            .expect("the ordering should derive");

        let shown = format!("{query:?}");

        assert_eq!(
            shown,
            format!(
                "JsonLeafQuery {{ s_len: 16, op_len: {} }}",
                query.ordering_term().len()
            ),
            "Debug should show the type and the lengths"
        );
        assert_shows_none_of(&shown, query.selector().as_bytes());
        assert_shows_none_of(&shown, query.ordering_term());
    }
}

mod given_a_json_entry {
    use super::*;

    #[tokio::test]
    async fn debug_shows_the_length_of_each_field_only() {
        let cipher = cipher().await;
        let doc = stored_profile(&cipher).await;
        let entry = &doc.entries()[slot_of(&doc, &age_selector(&cipher).await)];
        let ordering_term = entry
            .ordering_term()
            .expect("the entry at an ordered path should have an order term");

        let shown = format!("{entry:?}");

        assert_eq!(
            shown,
            format!(
                "JsonEntry {{ s_len: 16, c_len: {}, x_len: 8, p_len: {:?}, op_len: Some({}) }}",
                entry.ciphertext().len(),
                entry.parent_tag().map(|tag| tag.len()),
                ordering_term.len()
            ),
            "Debug should show the type and the length of each field"
        );
        assert_shows_none_of(&shown, entry.selector());
        assert_shows_none_of(&shown, entry.ciphertext());
        assert_shows_none_of(&shown, entry.self_tag());
        assert_shows_none_of(&shown, ordering_term);
    }

    /// A document shows each of its entries in the same way.
    #[tokio::test]
    async fn debug_of_a_document_shows_none_of_the_entry_bytes() {
        let cipher = cipher().await;
        let doc = stored_profile(&cipher).await;

        let shown = format!("{doc:?}");

        for entry in doc.entries() {
            assert_shows_none_of(&shown, entry.selector());
            assert_shows_none_of(&shown, entry.ciphertext());
            assert_shows_none_of(&shown, entry.self_tag());
            if let Some(ordering_term) = entry.ordering_term() {
                assert_shows_none_of(&shown, ordering_term);
            }
        }
    }
}

mod given_an_extracted_entry {
    use super::*;

    #[tokio::test]
    async fn debug_shows_the_row_and_masks_the_selector() {
        let cipher = cipher().await;
        let doc = stored_profile(&cipher).await;
        let selector = age_selector(&cipher).await;
        let node = eql_simulator::entry_row(&doc, slot_of(&doc, &selector))
            .expect("the slot should have a row");
        let extracted = selector.open(node);

        let shown = format!("{extracted:?}");

        assert_eq!(
            shown,
            format!(
                "stack_encrypt::index::json::JsonExtracted {{ node: {:?}, selector: \"***\" }}",
                extracted.node()
            ),
            "Debug should show the row and mask the selector"
        );
        assert_shows_none_of(&shown, selector.as_bytes());
    }
}
