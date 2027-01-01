//! The visitor of an EQL type reads the typed output of a static
//! declaration, and the dynamic output.
//!
//! The declaration of the column `users`, `email` states a `String`, with a
//! path of two labels. The tenant is a label too.
//!
//! Each test encrypts the value twice. The first encryption is under the
//! static declaration. The second is under the same declaration as a
//! `DynamicDeclaration`. The visitor that the derive writes for the EQL
//! type, such as `TextVisitor`, reads each output with `Reader::read`.
//!
//! The two EQL values must be equal, apart from the bytes of `c`. Two
//! encryptions of one value have other sealed bytes.
//!
//! A label of a dynamic declaration has a dynamic value, such as a
//! `TenantId<DynamicValue>`. The JSON of that label in `l` must be the JSON
//! of the static value, such as the JSON number `42` of a `u64`.
//!
//! The declaration of the column has no index. So these tests compare
//! `Text`, the EQL type with no terms.
//!
//! The match terms of a dynamic output have the type of the terms of
//! `matching()`, not the type of the match terms of EQL. So the visitors
//! of `TextMatch`, `TextSearch`, and `TextSearchOre` refuse a dynamic
//! output. The tests of a declaration with the match index of EQL check
//! this refusal.
//!
//! A host can build a dynamic output itself, from terms that it already
//! has. The last tests build that output by hand, from the encrypted
//! components of a static output:
//!
//! - its sealed value, as a `CiphertextOfKind`;
//! - its path;
//! - its terms, as `DynamicTerm`s;
//! - its tenant, as a `DynamicLabel`.
//!
//! The visitors of `TextEq` and `TextOrdOre` read it. Each EQL value must
//! equal the one from the static output, `c` included, since both have the
//! same sealed value.

mod common;

use eql_bindings::encryption::{EqlMatch, OutputError};
use eql_bindings::v4::text::{
    Text, TextEqVisitor, TextMatchVisitor, TextOrdOreVisitor, TextSearchOreVisitor,
    TextSearchVisitor, TextVisitor,
};
use stack_encrypt::context::{label, TenantId};
use stack_encrypt::dynamic::{
    DynamicDeclaration, DynamicEncrypted, DynamicLabel, DynamicOutput, DynamicTerm, DynamicValue,
    OrderTerms,
};
use stack_encrypt::encrypt::{
    ciphertext, equality, matching, ope, ore_block, Declaration as _, EncryptionDeclaration as _,
    MatchIndex,
};
use stack_encrypt::index::MatchTerms;
use stack_encrypt::output::{CiphertextOfKind, HCons, HNil, Reader as _, Tree};
use stack_encrypt::{segment, NonEmpty};

/// The value that each test seals.
const EMAIL: &str = "ada@example.com";

/// The declaration of the column `users`, `email` in the partition of
/// `$tenant`. Each segment of the path is a label. The tenant is a label
/// too.
macro_rules! email {
    ($tenant:expr) => {
        ciphertext()
            .of::<String>()
            .path(label(segment!("users")))
            .path(label(segment!("email")))
            .partition(label(TenantId($tenant)))
    };
}

/// The two `Text` values that `TextVisitor` builds: from the output of
/// [`email!`], and from that declaration as a `DynamicDeclaration`.
macro_rules! from_each_declaration {
    ($cipher:expr, $tenant:expr) => {{
        let keyset = $cipher.default_keyset();
        let from_static = email!($tenant)
            .encrypt(EMAIL, &keyset)
            .typed()
            .await
            .expect("the static declaration should seal the value")
            .read(TextVisitor::<String>::new())
            .expect("the visitor should build the Text from the static output");
        let dynamic: DynamicOutput = DynamicDeclaration::from_declaration(email!($tenant))
            .expect("each label of the declaration should have a dynamic form")
            .encrypt(EMAIL, &keyset)
            .typed()
            .await
            .expect("the dynamic declaration should seal the value");
        let from_dynamic = dynamic
            .read(TextVisitor::<String>::new())
            .expect("the visitor should build the Text from the dynamic output");
        (from_static, from_dynamic)
    }};
}

/// `text` with the sealed bytes of `c` taken from `other`. Two encryptions
/// of one value have other sealed bytes, so the tests compare the rest.
fn with_the_sealed_bytes_of(text: &Text, other: &Text) -> Text {
    Text {
        c: other.c.clone(),
        ..text.clone()
    }
}

mod given_a_declaration_with_a_tenant {
    use super::*;

    #[tokio::test]
    async fn the_visitor_builds_an_equal_text_from_each_declaration_apart_from_c() {
        let (cipher, _) = common::cipher().await;

        let (from_static, from_dynamic) = from_each_declaration!(cipher, 42u64);

        assert_eq!(
            with_the_sealed_bytes_of(&from_dynamic, &from_static),
            from_static,
            "the dynamic output should give the Text of the static output, apart from the bytes of c"
        );
        assert_eq!(
            from_dynamic.i, from_static.i,
            "the dynamic output should give the identifier of the static output"
        );
    }

    #[tokio::test]
    async fn the_json_of_a_label_of_the_dynamic_declaration_is_the_json_of_its_value() {
        let (cipher, _) = common::cipher().await;

        let (u64_static, u64_dynamic) = from_each_declaration!(cipher, 42u64);
        let (u128_static, u128_dynamic) = from_each_declaration!(cipher, u128::MAX);
        let (text_static, text_dynamic) =
            from_each_declaration!(cipher, NonEmpty::new("acme".to_owned()).expect("text"));
        let (bytes_static, bytes_dynamic) =
            from_each_declaration!(cipher, NonEmpty::new(vec![1u8, 2, 255]).expect("bytes"));

        for (from_static, from_dynamic, expected, name) in [
            (&u64_static, &u64_dynamic, serde_json::json!(42), "a u64"),
            (
                &u128_static,
                &u128_dynamic,
                serde_json::json!(u128::MAX.to_string()),
                "a u128",
            ),
            (
                &text_static,
                &text_dynamic,
                serde_json::json!("acme"),
                "text",
            ),
            (
                &bytes_static,
                &bytes_dynamic,
                serde_json::json!("AQL/"),
                "bytes",
            ),
        ] {
            let json = |text: &Text| serde_json::to_value(&text.l).expect("the JSON of l");
            assert_eq!(
                json(from_static),
                serde_json::json!({ "tenant_id": expected }),
                "the static Text should store the tenant of {name} as plain JSON"
            );
            assert_eq!(
                json(from_dynamic),
                json(from_static),
                "the tenant of {name} from the dynamic declaration should have the JSON of the static value"
            );
        }
    }
}

mod given_terms_that_a_host_puts_in_a_dynamic_output {
    use super::*;

    /// The declaration of [`email!`] with each `$index`, in the partition of
    /// the tenant 42.
    macro_rules! indexed_email {
        ($($index:expr),+) => {
            ciphertext()
                .of::<String>()
                $(.index($index))+
                .path(label(segment!("users")))
                .path(label(segment!("email")))
                .partition(label(TenantId(42u64)))
        };
    }

    /// The tenant 42 as a label of the dynamic output. serde reads the JSON
    /// number `42` as a `u64`, as [`email!`] states it.
    fn tenant() -> Vec<DynamicLabel> {
        let value: DynamicValue =
            serde_json::from_value(serde_json::json!(42)).expect("a u64 is a dynamic value");
        vec![DynamicLabel::Tenant(TenantId(value))]
    }

    #[tokio::test]
    async fn the_visitor_of_text_eq_builds_the_value_of_the_static_output() {
        let (cipher, _) = common::cipher().await;
        let output = indexed_email!(equality())
            .encrypt(EMAIL, &cipher.default_keyset())
            .typed()
            .await
            .expect("the declaration should seal the value");
        let (sealed, path, HCons(term, HNil), labels) = output.into_parts();
        let dynamic: DynamicOutput = Tree::Value(DynamicEncrypted::from_parts(
            CiphertextOfKind::from(sealed.clone()),
            path.clone(),
            vec![DynamicTerm::Equality(term.clone())],
            tenant(),
        ));

        let from_dynamic = dynamic
            .read(TextEqVisitor::<String>::new())
            .expect("the visitor should build the TextEq from the dynamic output");
        let from_static =
            stack_encrypt::output::Encrypted::from_parts(sealed, path, HCons(term, HNil), labels)
                .read(TextEqVisitor::<String>::new())
                .expect("the visitor should build the TextEq from the static output");

        assert_eq!(
            from_dynamic, from_static,
            "the dynamic output should give the TextEq of the static output, c included"
        );
    }

    #[tokio::test]
    async fn the_visitor_of_text_ord_ore_builds_the_value_of_the_static_output() {
        let (cipher, _) = common::cipher().await;
        let output = indexed_email!(equality(), ore_block::<String>())
            .encrypt(EMAIL, &cipher.default_keyset())
            .typed()
            .await
            .expect("the declaration should seal the value");
        let (sealed, path, HCons(equal, HCons(order, HNil)), labels) = output.into_parts();
        let dynamic: DynamicOutput = Tree::Value(DynamicEncrypted::from_parts(
            CiphertextOfKind::from(sealed.clone()),
            path.clone(),
            vec![
                DynamicTerm::Equality(equal.clone()),
                DynamicTerm::OreBlock(OrderTerms::String(order.clone())),
            ],
            tenant(),
        ));

        let from_dynamic = dynamic
            .read(TextOrdOreVisitor::<String>::new())
            .expect("the visitor should build the TextOrdOre from the dynamic output");
        let from_static = stack_encrypt::output::Encrypted::from_parts(
            sealed,
            path,
            HCons(equal, HCons(order, HNil)),
            labels,
        )
        .read(TextOrdOreVisitor::<String>::new())
        .expect("the visitor should build the TextOrdOre from the static output");

        assert_eq!(
            from_dynamic, from_static,
            "the dynamic output should give the TextOrdOre of the static output, c included"
        );
    }
}

mod given_a_dynamic_declaration_with_the_match_index_of_eql {
    use super::*;

    /// The declaration of [`email!`] with each `$index`, then the match
    /// index under the options of EQL, in the partition of the tenant 42.
    macro_rules! matched_email {
        ($($index:expr),*) => {
            ciphertext()
                .of::<String>()
                $(.index($index))*
                .index(matching().under::<EqlMatch>())
                .path(label(segment!("users")))
                .path(label(segment!("email")))
                .partition(label(TenantId(42u64)))
        };
    }

    /// The output of `$declaration` as a `DynamicDeclaration`.
    macro_rules! dynamic_output {
        ($cipher:expr, $declaration:expr) => {{
            let dynamic: DynamicOutput = DynamicDeclaration::from_declaration($declaration)
                .expect("each index and label of the declaration should have a dynamic form")
                .encrypt(EMAIL, &$cipher.default_keyset())
                .typed()
                .await
                .expect("the dynamic declaration should seal the value");
            dynamic
        }};
    }

    /// The output of `$declaration` itself.
    macro_rules! static_output {
        ($cipher:expr, $declaration:expr) => {
            $declaration
                .encrypt(EMAIL, &$cipher.default_keyset())
                .typed()
                .await
                .expect("the static declaration should seal the value")
        };
    }

    /// Whether `result` is the refusal of the match terms of a dynamic
    /// output.
    fn refuses_the_match_terms<T>(result: &Result<T, OutputError>) -> bool {
        matches!(
            result,
            Err(OutputError::TermNotStored { term })
                if *term == std::any::type_name::<MatchTerms<MatchIndex>>()
        )
    }

    #[tokio::test]
    async fn the_visitor_of_text_match_refuses_the_dynamic_output() {
        let (cipher, _) = common::cipher().await;

        let from_static =
            static_output!(cipher, matched_email!()).read(TextMatchVisitor::<String>::new());
        let from_dynamic =
            dynamic_output!(cipher, matched_email!()).read(TextMatchVisitor::<String>::new());

        assert!(
            from_static.is_ok(),
            "the visitor should build the TextMatch from the static output, got: {:?}",
            from_static.err()
        );
        assert!(
            refuses_the_match_terms(&from_dynamic),
            "the match terms of a dynamic output have the type of another match index, got: {:?}",
            from_dynamic.err()
        );
    }

    #[tokio::test]
    async fn the_visitor_of_text_search_refuses_the_dynamic_output() {
        let (cipher, _) = common::cipher().await;

        let from_static = static_output!(cipher, matched_email!(equality(), ope::<String>()))
            .read(TextSearchVisitor::<String>::new());
        let from_dynamic = dynamic_output!(cipher, matched_email!(equality(), ope::<String>()))
            .read(TextSearchVisitor::<String>::new());

        assert!(
            from_static.is_ok(),
            "the visitor should build the TextSearch from the static output, got: {:?}",
            from_static.err()
        );
        assert!(
            refuses_the_match_terms(&from_dynamic),
            "the match terms of a dynamic output have the type of another match index, got: {:?}",
            from_dynamic.err()
        );
    }

    #[tokio::test]
    async fn the_visitor_of_text_search_ore_refuses_the_dynamic_output() {
        let (cipher, _) = common::cipher().await;

        let from_static = static_output!(cipher, matched_email!(equality(), ore_block::<String>()))
            .read(TextSearchOreVisitor::<String>::new());
        let from_dynamic =
            dynamic_output!(cipher, matched_email!(equality(), ore_block::<String>()))
                .read(TextSearchOreVisitor::<String>::new());

        assert!(
            from_static.is_ok(),
            "the visitor should build the TextSearchOre from the static output, got: {:?}",
            from_static.err()
        );
        assert!(
            refuses_the_match_terms(&from_dynamic),
            "the match terms of a dynamic output have the type of another match index, got: {:?}",
            from_dynamic.err()
        );
    }
}
