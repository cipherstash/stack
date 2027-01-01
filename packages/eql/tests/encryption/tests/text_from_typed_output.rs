//! An EQL v4 text type built from the typed output of a declaration.
//!
//! The declaration has a path of two segments, each one a label: the
//! table, then the column. `transcode` builds the stored type from the
//! typed output.
//!
//! For one keyset, value, and column, the `TextEq` of the declaration has
//! the `v`, the `i`, and the `hm` of the older target. A sealed value has
//! a new nonce each time, so the bytes of `c` are not compared. The older
//! target opens the `c` of the declaration instead. The test of the other
//! way is in `text_opened_by_a_declaration.rs`.
//!
//! A label other than the path is stored in `l`, as the JSON of its
//! value. A declaration with no such label gives a value with no `l`.

mod common;

use eql_bindings::encryption::OutputError;
use eql_bindings::v4::terms::Ciphertext;
use eql_bindings::v4::text::{TextEq, TextEqVisitor, TextOrd, TextOrdOre};
use eql_bindings::v4::LabelError;
use eql_bindings::Identifier;
use stack_encrypt::context::{label, TenantId, UniqueId};
use stack_encrypt::encrypt::{
    ciphertext, equality, ope, ore_block, Declaration as _, EncryptionDeclaration as _,
};
use stack_encrypt::index::{EqualityTerm, OreBlockTerm};
use stack_encrypt::output::{list, Encrypted, HCons, HList, HNil, LabelList, Reader as _};
use stack_encrypt::{segment, DecryptFrom as _, EncryptInto as _, NonEmpty, StackCipher};

/// The value that each test seals.
const EMAIL: &str = "ada@example.com";

/// The cipher of the tests.
type Cipher = StackCipher<common::RecordingKeySource>;

/// The declaration of the column `users`, `email`: a ciphertext with an
/// equality index, and an order index when one is given. Each segment of
/// the path is a label.
macro_rules! email {
    () => {
        ciphertext()
            .of::<String>()
            .index(equality())
            .path(label(segment!("users")))
            .path(label(segment!("email")))
    };
    ($order:expr) => {
        ciphertext()
            .of::<String>()
            .index(equality())
            .index($order)
            .path(label(segment!("users")))
            .path(label(segment!("email")))
    };
}

/// The column `users`, `email`, as the older target takes it.
fn users_email() -> NonEmpty<Identifier> {
    Identifier::for_column("users", "email").expect("a column")
}

/// [`EMAIL`], stored by [`email!`].
async fn declared(cipher: &Cipher) -> TextEq {
    email!()
        .encrypt(EMAIL, &cipher.default_keyset())
        .typed()
        .await
        .expect("the declaration should seal the value")
        .transcode()
        .expect("a TextEq")
}

/// [`EMAIL`], stored by [`email!`] in the partition of tenant 42, bound to
/// the row 9. The partition and the bind are labels.
async fn tenant_declared(cipher: &Cipher) -> TextEq {
    email!()
        .partition(label(TenantId(42u64)))
        .bind(label(UniqueId(9u64)))
        .encrypt(EMAIL, &cipher.default_keyset())
        .typed()
        .await
        .expect("the declaration should seal the value")
        .transcode()
        .expect("a TextEq")
}

/// [`EMAIL`], as the older target stores it in the column `users`,
/// `email`.
async fn older(cipher: &Cipher) -> TextEq {
    EMAIL
        .to_owned()
        .encrypt_into_with_context(&cipher.default_keyset(), users_email())
        .await
        .expect("the older target should seal the value")
}

/// `stored` as JSON text, with a placeholder in place of `c`.
fn json_without_c(stored: &TextEq) -> String {
    let placeholder = TextEq {
        c: Ciphertext("<c>".to_owned()),
        ..stored.clone()
    };
    serde_json::to_string(&placeholder).expect("a TextEq is JSON")
}

/// The output of [`email!`] with `labels` in place of its own.
///
/// The value is sealed under no label. So use it only to test how `l` is
/// written and read. A test that decrypts seals through a declaration with
/// its labels.
async fn labelled<LABELS>(
    labels: LABELS,
    cipher: &Cipher,
) -> Encrypted<String, HList![EqualityTerm], LABELS>
where
    LABELS: LabelList,
{
    let (sealed, path, terms, _) = email!()
        .encrypt(EMAIL, &cipher.default_keyset())
        .typed()
        .await
        .expect("the declaration should seal the value")
        .into_parts();
    Encrypted::from_parts(sealed, path, terms, labels)
}

mod given_a_declaration_with_an_equality_index {
    use super::*;

    #[tokio::test]
    async fn builds_the_v_the_i_and_the_hm_of_the_older_target() {
        let (cipher, _) = common::cipher().await;

        let declared = declared(&cipher).await;
        let older = older(&cipher).await;

        assert_eq!(declared.v, older.v, "the two should have one `v`");
        assert_eq!(declared.i, older.i, "the two should have one `i`");
        assert_eq!(declared.hm, older.hm, "the two should have one `hm`");
    }

    #[tokio::test]
    async fn writes_the_json_of_the_older_target_but_for_c() {
        let (cipher, _) = common::cipher().await;

        let declared = declared(&cipher).await;
        let older = older(&cipher).await;

        assert_eq!(
            json_without_c(&declared),
            json_without_c(&older),
            "the two should have the same keys, in the same order, and the same value under each key but `c`"
        );
        assert_eq!(
            json_without_c(&declared),
            r#"{"v":4,"i":{"t":"users","c":"email"},"c":"<c>","hm":"#.to_owned()
                + &serde_json::to_string(&older.hm).expect("hm is JSON")
                + "}",
            "the keys should be `v`, `i`, `c`, then `hm`, with no `l`"
        );
    }

    #[tokio::test]
    async fn writes_c_with_the_prefix_of_the_older_target() {
        let (cipher, _) = common::cipher().await;

        let declared = declared(&cipher).await;

        assert!(
            declared.c.0.starts_with("stack-encrypt:1:"),
            "`c` should start with the prefix that the older target writes, got: {}",
            declared.c.0
        );
    }

    #[tokio::test]
    async fn is_opened_by_the_older_target() {
        let (cipher, _) = common::cipher().await;

        let opened =
            String::decrypt_from_with_context(declared(&cipher).await, &cipher, users_email())
                .await
                .expect("the older target should open the TextEq of the declaration");

        assert_eq!(
            opened, EMAIL,
            "the older target should open the sealed value"
        );
    }
}

mod given_a_declaration_with_labels {
    use super::*;

    #[tokio::test]
    async fn stores_each_label_in_l_last_as_plain_json() {
        let (cipher, _) = common::cipher().await;

        let stored = tenant_declared(&cipher).await;

        let text = serde_json::to_string(&stored).expect("a TextEq is JSON");
        assert!(
            text.ends_with(r#","l":{"tenant_id":42,"unique_id":9}}"#),
            "`l` should be the last key, with the number of each label, got: {text}"
        );
    }

    #[tokio::test]
    async fn stores_the_json_of_each_kind_of_value() {
        let (cipher, _) = common::cipher().await;
        let text = TenantId(NonEmpty::new("acme".to_owned()).expect("text"));
        let bytes = TenantId(NonEmpty::new(vec![1u8, 2, 255]).expect("bytes"));

        let cases: [(TextEq, serde_json::Value, &str); 5] = [
            (
                labelled(list![TenantId(42u32)], &cipher)
                    .await
                    .transcode()
                    .expect("a TextEq"),
                serde_json::json!({ "tenant_id": 42 }),
                "a u32",
            ),
            (
                labelled(list![TenantId(-42i64)], &cipher)
                    .await
                    .transcode()
                    .expect("a TextEq"),
                serde_json::json!({ "tenant_id": -42 }),
                "an i64",
            ),
            (
                labelled(list![TenantId(u128::MAX)], &cipher)
                    .await
                    .transcode()
                    .expect("a TextEq"),
                serde_json::json!({ "tenant_id": "340282366920938463463374607431768211455" }),
                "a u128",
            ),
            (
                labelled(list![text], &cipher)
                    .await
                    .transcode()
                    .expect("a TextEq"),
                serde_json::json!({ "tenant_id": "acme" }),
                "text",
            ),
            (
                labelled(list![bytes], &cipher)
                    .await
                    .transcode()
                    .expect("a TextEq"),
                serde_json::json!({ "tenant_id": "AQL/" }),
                "bytes",
            ),
        ];

        for (stored, expected, name) in cases {
            assert_eq!(
                serde_json::to_value(&stored.l).expect("labels are JSON"),
                expected,
                "the label of {name} should be stored as its plain JSON"
            );
        }
    }

    #[tokio::test]
    async fn writes_a_u64_above_2_to_the_53_as_the_exact_number() {
        let (cipher, _) = common::cipher().await;

        let stored: TextEq = labelled(list![TenantId(u64::MAX)], &cipher)
            .await
            .transcode()
            .expect("a TextEq");

        assert!(
            serde_json::to_string(&stored)
                .expect("a TextEq is JSON")
                .ends_with(r#""l":{"tenant_id":18446744073709551615}}"#),
            "the value should be the number with all of its digits"
        );
    }

    #[tokio::test]
    async fn is_refused_by_the_older_target_that_has_no_tenant() {
        let (cipher, _) = common::cipher().await;

        let result = String::decrypt_from_with_context(
            tenant_declared(&cipher).await,
            &cipher,
            users_email(),
        )
        .await;

        assert!(
            result.is_err(),
            "the older target seals and opens with no tenant, so it should not open a value sealed for one, got: {result:?}"
        );
    }
}

mod given_a_path_that_is_not_a_table_and_a_column {
    use super::*;

    #[tokio::test]
    async fn refuses_a_path_of_one_label() {
        let (cipher, _) = common::cipher().await;
        let output = ciphertext()
            .of::<String>()
            .index(equality())
            .path(label(segment!("email")))
            .encrypt(EMAIL, &cipher.default_keyset())
            .typed()
            .await
            .expect("the declaration should seal the value");

        let refused = output.transcode::<TextEq>();

        assert!(
            matches!(refused, Err(OutputError::PathLength { segments: 1 })),
            "a path of one label should be refused, got: {refused:?}"
        );
    }

    #[tokio::test]
    async fn refuses_a_path_of_three_labels() {
        let (cipher, _) = common::cipher().await;
        let output = ciphertext()
            .of::<String>()
            .index(equality())
            .path(label(segment!("public")))
            .path(label(segment!("users")))
            .path(label(segment!("email")))
            .encrypt(EMAIL, &cipher.default_keyset())
            .typed()
            .await
            .expect("the declaration should seal the value");

        let refused = output.transcode::<TextEq>();

        assert!(
            matches!(refused, Err(OutputError::PathLength { segments: 3 })),
            "a path of three labels should be refused, got: {refused:?}"
        );
    }

    #[tokio::test]
    async fn refuses_a_column_of_more_than_63_bytes() {
        let (cipher, _) = common::cipher().await;
        let output = ciphertext()
            .of::<String>()
            .index(equality())
            .path(label(segment!("users")))
            .path(label(segment!(
                "a_column_name_of_sixty_four_bytes_that_postgresql_would_cut_shor"
            )))
            .encrypt(EMAIL, &cipher.default_keyset())
            .typed()
            .await
            .expect("the declaration should seal the value");

        let refused = output.transcode::<TextEq>();

        assert!(
            matches!(refused, Err(OutputError::Column(_))),
            "a column of 64 bytes should be refused, got: {refused:?}"
        );
    }

    #[tokio::test]
    async fn refuses_a_path_that_is_not_a_label() {
        let (cipher, _) = common::cipher().await;
        let output = ciphertext()
            .of::<String>()
            .index(equality())
            .path(segment!("users"))
            .path(segment!("email"))
            .encrypt(EMAIL, &cipher.default_keyset())
            .typed()
            .await
            .expect("the declaration should seal the value");

        let refused = output.transcode::<TextEq>();

        assert!(
            matches!(refused, Err(OutputError::NoPath)),
            "a path with no label should be refused, got: {refused:?}"
        );
    }
}

mod given_an_output_that_the_type_does_not_name {
    use super::*;

    #[tokio::test]
    async fn the_visitor_refuses_a_term_that_the_type_has_no_key_for() {
        let (cipher, _) = common::cipher().await;
        let output = email!(ore_block::<String>())
            .encrypt(EMAIL, &cipher.default_keyset())
            .typed()
            .await
            .expect("the declaration should seal the value");

        // `transcode::<TextEq>()` does not compile for this output: the
        // visitor alone is what refuses it when the code runs.
        let refused = output.read(TextEqVisitor::<String>::new());

        assert!(
            matches!(
                refused,
                Err(OutputError::TermNotStored { term })
                    if term == std::any::type_name::<OreBlockTerm<String>>()
            ),
            "a term that `TextEq` has no key for should be refused, got: {refused:?}"
        );
    }

    #[tokio::test]
    async fn the_visitor_refuses_an_output_with_no_term_for_hm() {
        let (cipher, _) = common::cipher().await;
        let output = ciphertext()
            .of::<String>()
            .path(label(segment!("users")))
            .path(label(segment!("email")))
            .encrypt(EMAIL, &cipher.default_keyset())
            .typed()
            .await
            .expect("the declaration should seal the value");

        let refused = output.read(TextEqVisitor::<String>::new());

        assert!(
            matches!(refused, Err(OutputError::TermMissing { key: "hm" })),
            "an output with no equality term should be refused, got: {refused:?}"
        );
    }

    #[tokio::test]
    async fn the_visitor_refuses_two_equality_terms() {
        let (cipher, _) = common::cipher().await;
        let (sealed, path, terms, labels) = email!()
            .encrypt(EMAIL, &cipher.default_keyset())
            .typed()
            .await
            .expect("the declaration should seal the value")
            .into_parts();
        // A declaration with two equality indexes does not compile, so the
        // output is built from its encrypted components.
        let HCons(term, HNil) = terms;
        let output = Encrypted::from_parts(sealed, path, list![term.clone(), term], labels);

        let refused = output.read(TextEqVisitor::<String>::new());

        assert!(
            matches!(
                refused,
                Err(OutputError::TermNotStored { term })
                    if term == std::any::type_name::<EqualityTerm>()
            ),
            "a second equality term should be refused, got: {refused:?}"
        );
    }

    #[tokio::test]
    async fn refuses_two_labels_with_one_key() {
        let (cipher, _) = common::cipher().await;

        let refused = labelled(list![TenantId(1u64), TenantId(2u64)], &cipher)
            .await
            .transcode::<TextEq>();

        assert!(
            matches!(
                refused,
                Err(OutputError::Label(LabelError::Repeated {
                    key: "tenant_id"
                }))
            ),
            "two labels with one key should be refused, got: {refused:?}"
        );
    }
}

mod given_a_declaration_with_an_order_index {
    use super::*;

    #[tokio::test]
    async fn builds_a_text_ord_ore_whose_ob_orders_with_the_ob_of_the_older_target() {
        let (cipher, _) = common::cipher().await;

        let declared: TextOrdOre = email!(ore_block::<String>())
            .encrypt("bob", &cipher.default_keyset())
            .typed()
            .await
            .expect("the declaration should seal the value")
            .transcode()
            .expect("a TextOrdOre");
        let older: TextOrdOre = "alice"
            .to_owned()
            .encrypt_into_with_context(&cipher.default_keyset(), users_email())
            .await
            .expect("the older target should seal the value");

        let ob = |stored: &TextOrdOre| serde_json::to_value(&stored.ob).expect("ob is JSON");
        assert_eq!(
            common::ob_order("TextOrdOre", &ob(&older), &ob(&declared)),
            std::cmp::Ordering::Less,
            "the `ob` of `alice` from the older target should order before the `ob` of `bob` from the declaration"
        );
        assert_eq!(declared.i, older.i, "the two should have one `i`");
    }

    #[tokio::test]
    async fn builds_a_text_ord_whose_op_is_the_op_of_the_older_target() {
        let (cipher, _) = common::cipher().await;

        let declared: TextOrd = email!(ope::<String>())
            .encrypt(EMAIL, &cipher.default_keyset())
            .typed()
            .await
            .expect("the declaration should seal the value")
            .transcode()
            .expect("a TextOrd");
        let older: TextOrd = EMAIL
            .to_owned()
            .encrypt_into_with_context(&cipher.default_keyset(), users_email())
            .await
            .expect("the older target should seal the value");

        assert_eq!(declared.op, older.op, "the two should have one `op`");
        assert_eq!(declared.hm, older.hm, "the two should have one `hm`");
    }
}

mod given_a_declaration_of_an_option_of_text {
    use super::*;

    /// The declaration of the column `users`, `email`, over text that can
    /// be null.
    macro_rules! nullable_email {
        () => {
            ciphertext()
                .of::<Option<String>>()
                .index(equality())
                .path(label(segment!("users")))
                .path(label(segment!("email")))
        };
    }

    #[tokio::test]
    async fn builds_the_hm_of_the_older_target_for_present_text() {
        let (cipher, _) = common::cipher().await;
        let keyset = cipher.default_keyset();

        let declared: TextEq = nullable_email!()
            .encrypt(Some(EMAIL), &keyset)
            .typed()
            .await
            .expect("the declaration should seal the value")
            .transcode()
            .expect("a TextEq should be built from the output of an Option<String>");
        let older: TextEq = Some(EMAIL.to_owned())
            .encrypt_into_with_context(&keyset, users_email())
            .await
            .expect("the older target should seal the value");

        assert_eq!(declared.i, older.i, "the two should have one `i`");
        assert_eq!(declared.hm, older.hm, "the two should have one `hm`");
    }

    #[tokio::test]
    async fn builds_the_hm_of_the_older_target_for_a_null() {
        let (cipher, _) = common::cipher().await;
        let keyset = cipher.default_keyset();

        let declared: TextEq = nullable_email!()
            .encrypt(None::<String>, &keyset)
            .typed()
            .await
            .expect("the declaration should seal the null")
            .transcode()
            .expect("a TextEq should be built from the output of a null");
        let older: TextEq = None::<String>
            .encrypt_into_with_context(&keyset, users_email())
            .await
            .expect("the older target should seal the null");

        assert_eq!(
            declared.hm, older.hm,
            "a null should have the `hm` of the older null"
        );
        let opened = Option::<String>::decrypt_from_with_context(declared, &cipher, users_email())
            .await
            .expect("the older target should open the null of the declaration");
        assert_eq!(
            opened, None,
            "the null of the declaration should open as a null"
        );
    }
}
