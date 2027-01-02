use serde::Serialize;
use serde_json::json;

use super::*;
use crate::context::{label, TenantId, UniqueId};
use crate::encrypt::{ciphertext, passthrough};
use crate::error::refusal::Reason;
use crate::tests::cipher;
use crate::{nonempty, segment, CipherText, Error};

/// The key of each output of `encrypted`, in order.
fn keys(encrypted: StackCipherText) -> Vec<String> {
    match encrypted {
        CipherText::Map(outputs) => outputs.into_iter().map(|(key, _)| key).collect(),
        other => panic!("expected a map of outputs, got: {other:?}"),
    }
}

/// The declaration that `data` says, or the reason that serde refuses
/// it.
fn read(data: serde_json::Value) -> Result<DynamicDeclaration, String> {
    serde_json::from_value(data).map_err(|refused| refused.to_string())
}

/// The data of a passthrough that states no plaintext.
fn in_the_clear() -> DynamicDeclaration {
    DynamicDeclaration::from_declaration(passthrough()).expect("a passthrough has data")
}

/// Checks that `in_rust` and `data` give one context: each one decrypts
/// what the other encrypted.
async fn each_decrypts_what_the_other_encrypted<D>(in_rust: D, data: DynamicDeclaration)
where
    D: EncryptionDeclaration<GivenPartitions = (), GivenBinds = ()>
        + Encrypts<u64>
        + DecryptionDeclaration<DecryptPartitions = (), DecryptBinds = ()>
        + Decrypts<u64>
        + Clone,
{
    let cipher = cipher().await;
    let keyset = cipher.default_keyset();

    let from_rust = in_rust
        .clone()
        .encrypt(7u64, &keyset)
        .await
        .expect("the static declaration should encrypt");
    let opened: Result<u64, _> = data.clone().decrypt(from_rust, &cipher).await;
    assert_eq!(
        opened.ok(),
        Some(7),
        "the data should decrypt what the static declaration encrypted: {data:?}"
    );

    let from_data = data
        .clone()
        .encrypt(7u64, &keyset)
        .await
        .expect("the data should encrypt");
    let opened: Result<u64, _> = in_rust.decrypt(from_data, &cipher).await;
    assert_eq!(
        opened.ok(),
        Some(7),
        "the static declaration should decrypt what the data encrypted: {data:?}"
    );
}

mod given_data_for_a_ciphertext {
    use super::*;

    #[test]
    fn is_the_declaration_that_rust_writes_with_the_same_values() {
        let read = read(json!({ "ciphertext": {
            "path": ["users"],
            "partition": { "tenant_id": 42 },
            "bind": { "unique_id": "record-7" },
        } }));
        let in_rust = ciphertext()
            .path(segment!("users"))
            .partition(TenantId(42u64))
            .bind(UniqueId(nonempty!("record-7")));

        assert_eq!(
            read.ok(),
            DynamicDeclaration::from_declaration(in_rust).ok(),
            "the data should be the declaration with the three kinds"
        );
    }

    #[test]
    fn is_its_own_data() {
        let data = read(json!({ "ciphertext": {
            "path": ["users", "email"],
            "partition": { "tenant_id": 42 },
            "bind": { "unique_id": "record-7" },
        } }))
        .expect("the data should be read");

        assert_eq!(
            DynamicDeclaration::from_declaration(data.clone()).ok(),
            Some(data),
            "the data of a declaration that was read should be that declaration"
        );
    }

    #[tokio::test]
    async fn gives_the_output_of_a_ciphertext() {
        let cipher = cipher().await;
        let data = read(json!({ "ciphertext": { "path": ["users"] } })).expect("the data is read");

        let encrypted = data
            .encrypt(7u64, &cipher.default_keyset())
            .await
            .expect("the data should encrypt");

        assert_eq!(
            keys(encrypted),
            ["c"],
            "the one output should be the sealed value"
        );
    }

    /// Why the call refused the caller's input, if it did.
    fn reason_of<T>(result: &Result<T, Error>) -> Option<Reason> {
        match result {
            Err(Error::Input(refusal)) => refusal.reason(),
            _ => None,
        }
    }

    #[tokio::test]
    async fn refuses_a_sequence_as_not_a_scalar() {
        let cipher = cipher().await;
        let data = read(json!({ "ciphertext": { "path": ["users"] } })).expect("the data is read");

        let refused = data.encrypt(vec![1u64, 2], &cipher.default_keyset()).await;

        assert_eq!(
            reason_of(&refused),
            Some(Reason::NotAScalar),
            "one ciphertext contains one scalar, got: {refused:?}"
        );
    }

    #[tokio::test]
    async fn refuses_a_map_as_not_a_scalar() {
        let cipher = cipher().await;
        let data = read(json!({ "ciphertext": { "path": ["users"] } })).expect("the data is read");
        let map = std::collections::BTreeMap::from([("email", "ada@example.com")]);

        let refused = data.encrypt(map, &cipher.default_keyset()).await;

        assert_eq!(
            reason_of(&refused),
            Some(Reason::NotAScalar),
            "one ciphertext contains one scalar, got: {refused:?}"
        );
    }

    #[tokio::test]
    async fn seals_a_null() {
        let cipher = cipher().await;
        let data = read(json!({ "ciphertext": { "path": ["users"] } })).expect("the data is read");

        let encrypted = data
            .clone()
            .encrypt(None::<u64>, &cipher.default_keyset())
            .await
            .expect("a null should be sealed");
        let opened: Option<u64> = data
            .decrypt(encrypted, &cipher)
            .await
            .expect("the null should decrypt");

        assert_eq!(opened, None);
    }
}

mod given_data_for_a_passthrough {
    use super::*;

    #[test]
    fn reads_it() {
        assert_eq!(
            read(json!("passthrough")).ok(),
            Some(in_the_clear()),
            "the text `passthrough` should be a passthrough"
        );
    }

    #[test]
    fn is_its_own_data() {
        assert_eq!(
            DynamicDeclaration::from_declaration(in_the_clear()).ok(),
            Some(in_the_clear()),
            "the data of a passthrough that was read should be a passthrough"
        );
    }

    #[tokio::test]
    async fn gives_the_output_of_a_passthrough() {
        let cipher = cipher().await;

        let encrypted = in_the_clear()
            .encrypt(7u64, &cipher.default_keyset())
            .await
            .expect("a passthrough should encrypt");

        assert_eq!(
            keys(encrypted),
            ["passthrough"],
            "the one output should be the value in the clear"
        );
    }

    #[test]
    fn refuses_a_context_on_it() {
        let refused = read(json!({ "passthrough": { "path": ["users"] } }));

        assert!(
            refused.is_err(),
            "a value in the clear should take no context, got: {refused:?}"
        );
    }

    #[tokio::test]
    async fn reads_the_value_back() {
        let cipher = cipher().await;
        let encrypted = in_the_clear()
            .encrypt(7u64, &cipher.default_keyset())
            .await
            .expect("a passthrough should encrypt");

        let read: Result<u64, _> = in_the_clear().decrypt(encrypted, &cipher).await;

        assert_eq!(
            read.ok(),
            Some(7),
            "a passthrough as data should read its value back"
        );
    }

    #[tokio::test]
    async fn reads_what_a_passthrough_in_rust_kept_and_the_reverse() {
        each_decrypts_what_the_other_encrypted(passthrough(), in_the_clear()).await;
    }
}

mod given_a_staged_value_of_the_other_operation {
    use super::*;

    // No public call reaches this case: the sink of the same data stages
    // the value. The test calls the fold itself.

    #[tokio::test]
    async fn refuses_it_as_an_internal_error() {
        let cipher = cipher().await;
        let data = read(json!({ "ciphertext": { "path": ["users"] } })).expect("the data is read");
        let staged = in_the_clear()
            .stage(7u64)
            .expect("a passthrough takes every value");

        let refused = data
            .fold_encrypt(staged, &cipher.default_keyset(), OuterContext::empty())
            .await;

        assert!(
            matches!(
                &refused,
                Err(Error::Other(error))
                    if matches!(error.downcast_ref::<refusal::Error>(), Some(refusal::Error::Internal))
            ),
            "a staged value of a passthrough should not be folded as a ciphertext, got: {refused:?}"
        );
    }
}

mod given_one_declaration_in_rust_and_as_data {
    use super::*;

    /// Checks that `in_rust` and its data give one context: each one
    /// decrypts what the other encrypted.
    async fn both_decrypt_what_the_other_encrypted<D>(in_rust: D)
    where
        D: EncryptionDeclaration<GivenPartitions = (), GivenBinds = ()>
            + Encrypts<u64>
            + DecryptionDeclaration<DecryptPartitions = (), DecryptBinds = ()>
            + Decrypts<u64>
            + Serialize
            + Clone,
    {
        let written = serde_json::to_string(&in_rust).expect("the declaration has data");
        let data = serde_json::from_str(&written).expect("the data should be read back");

        each_decrypts_what_the_other_encrypted(in_rust, data).await;
    }

    #[tokio::test]
    async fn agree_with_one_path() {
        both_decrypt_what_the_other_encrypted(ciphertext().path(segment!("users"))).await;
    }

    #[tokio::test]
    async fn agree_with_three_paths() {
        both_decrypt_what_the_other_encrypted(
            ciphertext()
                .path(segment!("app"))
                .path(segment!("users"))
                .path(segment!("email")),
        )
        .await;
    }

    #[tokio::test]
    async fn agree_with_a_partition() {
        both_decrypt_what_the_other_encrypted(
            ciphertext()
                .path(segment!("users"))
                .partition(TenantId(nonempty!("acme"))),
        )
        .await;
    }

    #[tokio::test]
    async fn agree_with_a_bind() {
        both_decrypt_what_the_other_encrypted(
            ciphertext().path(segment!("users")).bind(UniqueId(9u64)),
        )
        .await;
    }

    #[tokio::test]
    async fn agree_with_a_partition_and_a_bind() {
        both_decrypt_what_the_other_encrypted(
            ciphertext()
                .path(segment!("users"))
                .path(segment!("email"))
                .partition(TenantId(42u64))
                .bind(UniqueId(nonempty!("record-7"))),
        )
        .await;
    }

    #[tokio::test]
    async fn agree_with_a_labelled_path() {
        both_decrypt_what_the_other_encrypted(
            ciphertext()
                .path(label(segment!("users")))
                .path(label(segment!("email"))),
        )
        .await;
    }

    #[tokio::test]
    async fn agree_with_a_labelled_partition() {
        both_decrypt_what_the_other_encrypted(
            ciphertext()
                .path(segment!("users"))
                .partition(label(TenantId(nonempty!("acme")))),
        )
        .await;
    }

    #[tokio::test]
    async fn agree_with_a_labelled_bind() {
        both_decrypt_what_the_other_encrypted(
            ciphertext()
                .path(segment!("users"))
                .bind(label(UniqueId(9u64))),
        )
        .await;
    }

    #[tokio::test]
    async fn agree_with_every_label() {
        both_decrypt_what_the_other_encrypted(
            ciphertext()
                .path(label(segment!("users")))
                .path(label(segment!("email")))
                .partition(label(TenantId(42u64)))
                .bind(label(UniqueId(nonempty!("record-7")))),
        )
        .await;
    }

    #[tokio::test]
    async fn write_the_same_outputs_with_every_label() {
        let cipher = cipher().await;
        let keyset = cipher.default_keyset();
        let in_rust = ciphertext()
            .path(label(segment!("users")))
            .partition(label(TenantId(42u64)))
            .bind(label(UniqueId(9u64)));
        let data = DynamicDeclaration::from_declaration(in_rust).expect("it has data");

        let from_rust = in_rust
            .encrypt(7u64, &keyset)
            .await
            .expect("the static declaration should encrypt");
        let from_data = data
            .encrypt(7u64, &keyset)
            .await
            .expect("the data should encrypt");

        assert_eq!(
            keys(from_data),
            keys(from_rust),
            "the data should write the outputs that the static declaration writes, in the same order"
        );
    }

    #[tokio::test]
    async fn do_not_agree_when_the_data_has_another_tenant() {
        let cipher = cipher().await;
        let encrypted = ciphertext()
            .path(segment!("users"))
            .partition(TenantId(42u64))
            .encrypt(7u64, &cipher.default_keyset())
            .await
            .expect("the static declaration should encrypt");
        let other = read(json!({ "ciphertext": {
            "path": ["users"],
            "partition": { "tenant_id": 43 },
        } }))
        .expect("the data should be read");

        let refused: Result<u64, _> = other.decrypt(encrypted, &cipher).await;

        assert!(
            matches!(refused, Err(Error::Aead)),
            "expected `Error::Aead` for another tenant, got: {refused:?}"
        );
    }
}

mod given_an_integer_that_is_not_64_bits_wide {
    use vitaminc_protected::Controlled as _;

    use super::*;

    /// A static declaration with a tenant ID of 32 bits.
    fn in_rust() -> impl EncryptionDeclaration<GivenPartitions = (), GivenBinds = ()>
           + Encrypts<u64>
           + DecryptionDeclaration<DecryptPartitions = (), DecryptBinds = ()>
           + Decrypts<u64>
           + Serialize
           + Clone {
        ciphertext()
            .path(segment!("users"))
            .partition(TenantId(42u32))
    }

    #[tokio::test]
    async fn keeps_its_width_in_a_frame() {
        let cipher = cipher().await;
        let frame =
            recipher_frame::serde::to_vec(&in_rust()).expect("the data should have a frame");
        let data: DynamicDeclaration =
            recipher_frame::serde::from_slice(frame.risky_ref()).expect("the frame is read back");
        let encrypted = in_rust()
            .encrypt(7u64, &cipher.default_keyset())
            .await
            .expect("the static declaration should encrypt");

        let opened: Result<u64, _> = data.decrypt(encrypted, &cipher).await;

        assert_eq!(
            opened.ok(),
            Some(7),
            "a frame should keep the width of the integer"
        );
    }

    #[test]
    fn is_not_written_as_json() {
        // JSON would read `42` as a `u64`, which is another context. So the
        // declaration is not written as JSON.
        let refused = serde_json::to_string(&in_rust()).err();

        assert!(
            refused.is_some_and(|refused| refused.to_string().contains("no form in JSON")),
            "a `u32` should not be written as JSON"
        );
    }
}

mod given_a_value_of_each_kind_and_width {
    use vitaminc_protected::Controlled as _;

    use super::*;
    use crate::dynamic::DynamicValue;
    use crate::ContextPiece;

    /// Checks that `in_rust`, written to a frame and read back, is the data
    /// of `in_rust`, and that the two give one context.
    async fn reads_back_from_a_frame<D>(in_rust: D)
    where
        D: EncryptionDeclaration<GivenPartitions = (), GivenBinds = ()>
            + Encrypts<u64>
            + DecryptionDeclaration<DecryptPartitions = (), DecryptBinds = ()>
            + Decrypts<u64>
            + Serialize
            + Clone,
    {
        let expected = DynamicDeclaration::from_declaration(in_rust.clone())
            .expect("the declaration has a form as data");
        let frame = recipher_frame::serde::to_vec(&in_rust).expect("the data has a frame");
        let data: DynamicDeclaration =
            recipher_frame::serde::from_slice(frame.risky_ref()).expect("the frame is read back");

        assert_eq!(
            data, expected,
            "the frame should read back as the same data"
        );
        each_decrypts_what_the_other_encrypted(in_rust, data).await;
    }

    /// Checks the same for JSON.
    async fn reads_back_from_json<D>(in_rust: D)
    where
        D: EncryptionDeclaration<GivenPartitions = (), GivenBinds = ()>
            + Encrypts<u64>
            + DecryptionDeclaration<DecryptPartitions = (), DecryptBinds = ()>
            + Decrypts<u64>
            + Serialize
            + Clone,
    {
        let expected = DynamicDeclaration::from_declaration(in_rust.clone())
            .expect("the declaration has a form as data");
        let json = serde_json::to_string(&in_rust).expect("the data has JSON");
        let data: DynamicDeclaration = serde_json::from_str(&json).expect("the JSON is read back");

        assert_eq!(data, expected, "the JSON should read back as the same data");
        each_decrypts_what_the_other_encrypted(in_rust, data).await;
    }

    /// `piece` as the value of a partition or a bind.
    fn value(piece: ContextPiece<'static>) -> DynamicValue {
        DynamicValue::new(&piece).expect("the piece is not empty")
    }

    fn users() -> crate::encrypt::Path<crate::encrypt::Ciphertext, crate::context::PathSegment> {
        ciphertext().path(segment!("users"))
    }

    /// A test for each integer type. Each value of the type is a partition
    /// and a bind, with and without a label. Each declaration is written to
    /// a frame and read back.
    macro_rules! reads_each_value_back_from_a_frame {
        ($($name:ident: $($value:expr),+;)*) => {$(
            #[tokio::test]
            async fn $name() {
                $(
                    reads_back_from_a_frame(users().partition(TenantId($value))).await;
                    reads_back_from_a_frame(users().partition(label(TenantId($value)))).await;
                    reads_back_from_a_frame(users().bind(UniqueId($value))).await;
                    reads_back_from_a_frame(users().bind(label(UniqueId($value)))).await;
                )+
            }
        )*};
    }

    reads_each_value_back_from_a_frame! {
        reads_a_u8_back_from_a_frame: u8::MIN, 7u8, u8::MAX;
        reads_a_u16_back_from_a_frame: u16::MIN, 7u16, u16::MAX;
        reads_a_u32_back_from_a_frame: u32::MIN, 7u32, u32::MAX;
        reads_a_u64_back_from_a_frame: u64::MIN, 7u64, u64::MAX;
        reads_a_u128_back_from_a_frame:
            u128::MIN, 7u128, u128::from(u64::MAX) + 1, u128::MAX;
        reads_an_i8_back_from_a_frame: i8::MIN, 0i8, i8::MAX;
        reads_an_i16_back_from_a_frame: i16::MIN, 0i16, i16::MAX;
        reads_an_i32_back_from_a_frame: i32::MIN, 0i32, i32::MAX;
        reads_an_i64_back_from_a_frame: i64::MIN, 0i64, i64::MAX;
        reads_an_i128_back_from_a_frame:
            i128::MIN, i128::from(i64::MIN) - 1, 0i128, i128::from(u64::MAX) + 1, i128::MAX;
    }

    #[tokio::test]
    async fn reads_text_and_bytes_back_from_a_frame() {
        reads_back_from_a_frame(users().partition(TenantId(nonempty!("acme")))).await;
        let bytes = ContextPiece::Bytes(vec![1, 2, 3].into());
        reads_back_from_a_frame(users().partition(TenantId(value(bytes)))).await;
    }

    #[tokio::test]
    async fn reads_text_a_u64_and_a_negative_i64_back_from_json() {
        reads_back_from_json(users().partition(TenantId(nonempty!("acme")))).await;
        reads_back_from_json(users().partition(TenantId(7u64))).await;
        reads_back_from_json(users().partition(TenantId(-7i64))).await;
        reads_back_from_json(users().bind(label(UniqueId(u64::MAX)))).await;
    }

    #[test]
    fn writes_no_json_for_a_value_that_json_reads_as_another() {
        let bytes = ContextPiece::Bytes(vec![1, 2, 3].into());
        let refusals = [
            serde_json::to_string(&users().partition(TenantId(7u32))).err(),
            serde_json::to_string(&users().partition(TenantId(-7i32))).err(),
            serde_json::to_string(&users().partition(TenantId(7i64))).err(),
            serde_json::to_string(&users().partition(TenantId(value(bytes)))).err(),
            serde_json::to_string(&users().partition(TenantId(7u8))).err(),
            serde_json::to_string(&users().partition(TenantId(-7i16))).err(),
            serde_json::to_string(&users().bind(UniqueId(7u128))).err(),
            serde_json::to_string(&users().bind(label(UniqueId(-7i128)))).err(),
        ];

        for refused in refusals {
            assert!(
                refused.is_some_and(|refused| refused.to_string().contains("no form in JSON")),
                "a value that JSON reads as another value should not be written as JSON"
            );
        }
    }
}

mod given_a_label_of_8_or_128_bits_from_a_frame {
    use vitaminc_protected::Controlled as _;

    use super::*;
    use crate::dynamic::test_frame::{frame_of, Tree};

    /// The data for `users`, with the labelled unique ID `id`, read from a
    /// frame that a binding writes.
    fn data(id: Tree) -> DynamicDeclaration {
        let tree = Tree::Object(vec![(
            "ciphertext".into(),
            Tree::Object(vec![
                (
                    "path".into(),
                    Tree::Array(vec![Tree::String("users".into())]),
                ),
                (
                    "bind".into(),
                    Tree::Object(vec![(
                        "label".into(),
                        Tree::Object(vec![("unique_id".into(), id)]),
                    )]),
                ),
            ]),
        )]);
        recipher_frame::serde::from_slice(frame_of(&tree).risky_ref())
            .expect("the frame should be read")
    }

    /// The frame of the label node `unique_id` of `encrypted`, read back.
    fn stored_label(encrypted: &StackCipherText) -> Tree {
        match encrypted {
            CipherText::Map(outputs) => outputs
                .iter()
                .find_map(|(key, node)| match node {
                    CipherText::Label(frame) if key == "unique_id" => {
                        Some(Tree::from_frame(&frame.0).expect("the label has a frame"))
                    }
                    _ => None,
                })
                .expect("the value should have a label node `unique_id`"),
            other => panic!("expected a map of outputs, got: {other:?}"),
        }
    }

    /// Checks that the data with the label `id` stores a copy of `id` at
    /// its width. The data and `in_rust` each decrypt what the other
    /// encrypted.
    async fn stores_a_copy_at_its_width<D>(id: Tree, in_rust: D)
    where
        D: EncryptionDeclaration<GivenPartitions = (), GivenBinds = ()>
            + Encrypts<u64>
            + DecryptionDeclaration<DecryptPartitions = (), DecryptBinds = ()>
            + Decrypts<u64>
            + Clone,
    {
        let cipher = cipher().await;
        let data = data(id.clone());

        let encrypted = data
            .clone()
            .encrypt(7u64, &cipher.default_keyset())
            .await
            .expect("the data should encrypt");

        assert_eq!(
            stored_label(&encrypted),
            id,
            "the stored copy of the label should be the value at its width"
        );
        let opened: Result<u64, _> = data.clone().decrypt(encrypted, &cipher).await;
        assert_eq!(
            opened.ok(),
            Some(7),
            "the data should decrypt what it encrypted"
        );
        each_decrypts_what_the_other_encrypted(in_rust, data).await;
    }

    /// Checks that a value that the data with the label `id` encrypted
    /// does not decrypt with the label `other`.
    async fn refuses_another_label(id: Tree, other: Tree) {
        let cipher = cipher().await;
        let encrypted = data(id)
            .encrypt(7u64, &cipher.default_keyset())
            .await
            .expect("the data should encrypt");

        let refused: Result<u64, _> = data(other.clone()).decrypt(encrypted, &cipher).await;

        assert!(
            matches!(refused, Err(Error::ContextMismatch { .. })),
            "expected `Error::ContextMismatch` for the label {other:?}, got: {refused:?}"
        );
    }

    #[tokio::test]
    async fn stores_a_u8_as_a_u8() {
        stores_a_copy_at_its_width(
            Tree::UInt8(7),
            ciphertext()
                .path(segment!("users"))
                .bind(label(UniqueId(7u8))),
        )
        .await;
    }

    #[tokio::test]
    async fn stores_a_u128_as_a_u128() {
        let above_a_u64 = u128::from(u64::MAX) + 1;

        stores_a_copy_at_its_width(
            Tree::UInt128(above_a_u64),
            ciphertext()
                .path(segment!("users"))
                .bind(label(UniqueId(above_a_u64))),
        )
        .await;
    }

    #[tokio::test]
    async fn refuses_the_same_number_at_another_width_for_a_u8() {
        refuses_another_label(Tree::UInt8(7), Tree::UInt16(7)).await;
        refuses_another_label(Tree::UInt8(7), Tree::UInt64(7)).await;
        refuses_another_label(Tree::UInt8(7), Tree::Int8(7)).await;
    }

    #[tokio::test]
    async fn refuses_the_same_number_at_another_width_for_a_u128() {
        refuses_another_label(Tree::UInt128(7), Tree::UInt64(7)).await;
        refuses_another_label(Tree::UInt128(7), Tree::Int128(7)).await;
    }
}

mod given_any_paths_partition_and_bind {
    use proptest::prelude::*;
    use vitaminc_protected::Controlled as _;

    use super::*;
    use crate::context::PathSegment;
    use crate::dynamic::test_frame::{frame_of, Tree};
    use crate::dynamic::DynamicValue;
    use crate::encrypt::{BindDeclaration, PartitionDeclaration};
    use crate::{ContextPiece, IntoContext as _};

    /// Segments that `segment!` checked, each with its text. The last
    /// four are segments that the key descriptor escapes.
    fn segments() -> [(PathSegment, &'static str); 9] {
        [
            (segment!("app"), "app"),
            (segment!("users"), "users"),
            (segment!("email"), "email"),
            (segment!("café"), "café"),
            (segment!("a_b"), "a_b"),
            (segment!("2fa_secret"), "2fa_secret"),
            (segment!("a/b"), "a/b"),
            (segment!("users (old)"), "users (old)"),
            (segment!("b64:dXNlcnM"), "b64:dXNlcnM"),
        ]
    }

    /// The value of a partition or a bind: text, bytes, or an integer of
    /// any width. Each value is the context that its Rust type gives.
    #[derive(Clone, Debug)]
    struct Value(ContextPiece<'static>);

    impl Value {
        /// The value, as the frame of the data has it.
        fn as_tree(&self) -> Tree {
            match &self.0 {
                ContextPiece::Text(text) => Tree::String(text.to_string()),
                ContextPiece::Bytes(bytes) => Tree::Bytes(bytes.to_vec()),
                ContextPiece::U8(number) => Tree::UInt8(*number),
                ContextPiece::U16(number) => Tree::UInt16(*number),
                ContextPiece::U32(number) => Tree::UInt32(*number),
                ContextPiece::U64(number) => Tree::UInt64(*number),
                ContextPiece::U128(number) => Tree::UInt128(*number),
                ContextPiece::I8(number) => Tree::Int8(*number),
                ContextPiece::I16(number) => Tree::Int16(*number),
                ContextPiece::I32(number) => Tree::Int32(*number),
                ContextPiece::I64(number) => Tree::Int64(*number),
                ContextPiece::I128(number) => Tree::Int128(*number),
                other => panic!("no value of this kind is generated: {other:?}"),
            }
        }

        /// The value, as the JSON of the data has it, or `None` when JSON
        /// would read it back as another value.
        fn as_json(&self) -> Option<serde_json::Value> {
            match &self.0 {
                ContextPiece::Text(text) => Some(json!(text)),
                ContextPiece::U64(number) => Some(json!(number)),
                ContextPiece::I64(number) if *number < 0 => Some(json!(number)),
                _ => None,
            }
        }

        /// The value, as a partition or a bind of a static declaration
        /// takes it. A
        /// labelled partition or bind takes a `DynamicValue`, as it takes
        /// a typed value, so one type serves each kind of value.
        fn in_rust(&self) -> DynamicValue {
            DynamicValue::new(&self.0).expect("no generated value is empty")
        }
    }

    /// Text that is not empty, bytes that are not empty, or an integer of
    /// each width, signed and unsigned. Each one is the context of its
    /// Rust type.
    fn value() -> impl Strategy<Value = Value> {
        prop_oneof![
            "\\PC{1,12}".prop_map(|text| text.into_context()),
            proptest::collection::vec(any::<u8>(), 1..8).prop_map(|bytes| bytes.into_context()),
            any::<u8>().prop_map(|number| number.into_context()),
            any::<u16>().prop_map(|number| number.into_context()),
            any::<u32>().prop_map(|number| number.into_context()),
            any::<u64>().prop_map(|number| number.into_context()),
            any::<u128>().prop_map(|number| number.into_context()),
            any::<i8>().prop_map(|number| number.into_context()),
            any::<i16>().prop_map(|number| number.into_context()),
            any::<i32>().prop_map(|number| number.into_context()),
            any::<i64>().prop_map(|number| number.into_context()),
            any::<i128>().prop_map(|number| number.into_context()),
        ]
        .prop_map(Value)
    }

    /// Checks that `in_rust` and `data` are one declaration.
    async fn are_one_declaration<D>(in_rust: D, data: DynamicDeclaration)
    where
        D: EncryptionDeclaration<GivenPartitions = (), GivenBinds = ()>
            + Encrypts<u64>
            + DecryptionDeclaration<DecryptPartitions = (), DecryptBinds = ()>
            + Decrypts<u64>
            + Clone,
    {
        assert_eq!(
            DynamicDeclaration::from_declaration(in_rust.clone()).ok(),
            Some(data.clone()),
            "the data of the static declaration should be the data that was read"
        );
        each_decrypts_what_the_other_encrypted(in_rust, data).await;
    }

    /// A value of a partition or a bind, and whether it is a label.
    type MaybeLabel = Option<(Value, bool)>;

    /// Checks `declaration` with `bind` against `data`. A bind, a labelled
    /// bind, and no bind are three types in a static declaration.
    async fn with_a_bind<A>(declaration: A, bind: MaybeLabel, data: DynamicDeclaration)
    where
        A: BindDeclaration
            + EncryptionDeclaration<GivenPartitions = (), GivenBinds = ()>
            + Encrypts<u64>
            + DecryptionDeclaration<DecryptPartitions = (), DecryptBinds = ()>
            + Decrypts<u64>
            + Clone,
    {
        let unique = |value: Value| UniqueId(value.in_rust());
        match bind {
            None => are_one_declaration(declaration, data).await,
            Some((bind, false)) => {
                are_one_declaration(declaration.bind(unique(bind)), data).await;
            }
            Some((bind, true)) => {
                are_one_declaration(declaration.bind(label(unique(bind))), data).await;
            }
        }
    }

    /// Checks `paths` with `partition` and `bind` against `data`. Each mix
    /// of the two is a type of its own in a static declaration. So is each
    /// label.
    async fn with_a_partition_and_a_bind<A>(
        paths: A,
        partition: MaybeLabel,
        bind: MaybeLabel,
        data: DynamicDeclaration,
    ) where
        A: PartitionDeclaration
            + BindDeclaration
            + EncryptionDeclaration<GivenPartitions = (), GivenBinds = ()>
            + Encrypts<u64>
            + DecryptionDeclaration<DecryptPartitions = (), DecryptBinds = ()>
            + Decrypts<u64>
            + Clone,
    {
        let tenant = |value: Value| TenantId(value.in_rust());
        match partition {
            None => with_a_bind(paths, bind, data).await,
            Some((partition, false)) => {
                with_a_bind(paths.partition(tenant(partition)), bind, data).await;
            }
            Some((partition, true)) => {
                with_a_bind(paths.partition(label(tenant(partition))), bind, data).await;
            }
        }
    }

    /// Checks one generated case. Each count of segments is a type of its
    /// own in a static declaration.
    async fn case(
        chosen: Vec<usize>,
        path_is_a_label: bool,
        partition: MaybeLabel,
        bind: MaybeLabel,
        plaintext: bool,
    ) {
        /// `data` under the key `label` when it is a label.
        fn maybe_label(data: serde_json::Value, is_a_label: bool) -> serde_json::Value {
            if is_a_label {
                json!({ "label": data })
            } else {
                data
            }
        }

        /// The same, for the frame of the data.
        fn maybe_label_tree(data: Tree, is_a_label: bool) -> Tree {
            if is_a_label {
                Tree::Object(vec![("label".into(), data)])
            } else {
                data
            }
        }

        let segments = segments();
        let texts: Vec<&str> = chosen.iter().map(|&index| segments[index].1).collect();

        // The data as a frame, as a binding writes it.
        let mut in_a_frame = vec![(
            "path".to_owned(),
            maybe_label_tree(
                Tree::Array(
                    texts
                        .iter()
                        .map(|text| Tree::String((*text).into()))
                        .collect(),
                ),
                path_is_a_label,
            ),
        )];
        if let Some((partition, is_a_label)) = &partition {
            in_a_frame.push((
                "partition".to_owned(),
                maybe_label_tree(
                    Tree::Object(vec![("tenant_id".into(), partition.as_tree())]),
                    *is_a_label,
                ),
            ));
        }
        if let Some((bind, is_a_label)) = &bind {
            in_a_frame.push((
                "bind".to_owned(),
                maybe_label_tree(
                    Tree::Object(vec![("unique_id".into(), bind.as_tree())]),
                    *is_a_label,
                ),
            ));
        }
        if plaintext {
            in_a_frame.push((
                "plaintext".to_owned(),
                Tree::Object(vec![("kind".into(), Tree::String("uint64".into()))]),
            ));
        }
        let frame = frame_of(&Tree::Object(vec![(
            "ciphertext".into(),
            Tree::Object(in_a_frame),
        )]));
        let data: DynamicDeclaration = recipher_frame::serde::from_slice(frame.risky_ref())
            .expect("the frame of the data should be read");

        // The same data as JSON, when JSON has each of its values.
        let as_json = |value: &MaybeLabel| match value {
            None => Some(None),
            Some((value, is_a_label)) => value.as_json().map(|json| Some((json, *is_a_label))),
        };
        if let (Some(partition), Some(bind)) = (as_json(&partition), as_json(&bind)) {
            let mut ciphertext_data = serde_json::Map::new();
            ciphertext_data.insert(
                "path".to_owned(),
                maybe_label(json!(texts), path_is_a_label),
            );
            if let Some((partition, is_a_label)) = partition {
                ciphertext_data.insert(
                    "partition".to_owned(),
                    maybe_label(json!({ "tenant_id": partition }), is_a_label),
                );
            }
            if let Some((bind, is_a_label)) = bind {
                ciphertext_data.insert(
                    "bind".to_owned(),
                    maybe_label(json!({ "unique_id": bind }), is_a_label),
                );
            }
            if plaintext {
                ciphertext_data.insert("plaintext".to_owned(), json!({ "kind": "uint64" }));
            }
            assert_eq!(
                read(json!({ "ciphertext": ciphertext_data })).ok(),
                Some(data.clone()),
                "the JSON should be read as the data in the frame"
            );
        }

        let segment = |index: usize| segments[index].0;
        // Each count of segments, each label, and each stated plaintext is
        // a type of its own in a static declaration.
        macro_rules! with_the_paths {
            ($base:expr) => {
                match (chosen.as_slice(), path_is_a_label) {
                    (&[a], false) => {
                        let paths = $base.path(segment(a));
                        with_a_partition_and_a_bind(paths, partition, bind, data).await;
                    }
                    (&[a], true) => {
                        let paths = $base.path(label(segment(a)));
                        with_a_partition_and_a_bind(paths, partition, bind, data).await;
                    }
                    (&[a, b], false) => {
                        let paths = $base.path(segment(a)).path(segment(b));
                        with_a_partition_and_a_bind(paths, partition, bind, data).await;
                    }
                    (&[a, b], true) => {
                        let paths = $base.path(label(segment(a))).path(label(segment(b)));
                        with_a_partition_and_a_bind(paths, partition, bind, data).await;
                    }
                    (&[a, b, c], false) => {
                        let paths = $base.path(segment(a)).path(segment(b)).path(segment(c));
                        with_a_partition_and_a_bind(paths, partition, bind, data).await;
                    }
                    (&[a, b, c], true) => {
                        let paths = $base
                            .path(label(segment(a)))
                            .path(label(segment(b)))
                            .path(label(segment(c)));
                        with_a_partition_and_a_bind(paths, partition, bind, data).await;
                    }
                    (other, _) => panic!("expected one to three segments, got: {other:?}"),
                }
            };
        }
        match plaintext {
            false => with_the_paths!(ciphertext()),
            true => with_the_paths!(ciphertext().of::<u64>()),
        }
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(32))]

        /// Take any paths, partition, and bind, each with or without a
        /// label. The data in a frame is what the static declaration writes
        /// with the same values. The value of a partition or a bind is
        /// text, bytes, or an integer of any width. The data states the
        /// plaintext `uint64` when the declaration states `u64`, and no
        /// plaintext when it states none. Each side decrypts what the
        /// other encrypted. When JSON has each value, the JSON is the same
        /// data.
        #[test]
        fn the_data_is_the_declaration_in_rust(
            chosen in proptest::collection::vec(0..9usize, 1..=3),
            path_is_a_label in any::<bool>(),
            partition in proptest::option::of((value(), any::<bool>())),
            bind in proptest::option::of((value(), any::<bool>())),
            plaintext in any::<bool>(),
        ) {
            tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .expect("the runtime should start")
                .block_on(case(chosen, path_is_a_label, partition, bind, plaintext));
        }
    }
}

mod given_a_call_that_both_sides_refuse {
    use super::*;

    /// The data and the static declaration for `users`, with the tenant
    /// `tenant`.
    fn both(
        tenant: u64,
    ) -> (
        DynamicDeclaration,
        impl EncryptionDeclaration<GivenPartitions = (), GivenBinds = ()>
            + Encrypts<u64>
            + DecryptionDeclaration<DecryptPartitions = (), DecryptBinds = ()>
            + Decrypts<u64>,
    ) {
        let data = read(json!({ "ciphertext": {
            "path": ["users"],
            "partition": { "tenant_id": tenant },
        } }))
        .expect("the data should be read");
        let in_rust = ciphertext()
            .path(segment!("users"))
            .partition(TenantId(tenant));
        (data, in_rust)
    }

    #[tokio::test]
    async fn refuse_a_value_of_another_tenant_with_the_same_error() {
        let cipher = cipher().await;
        let keyset = cipher.default_keyset();
        let (data, in_rust) = both(42);
        let (other_data, other_in_rust) = both(43);
        let for_the_data = in_rust
            .encrypt(7u64, &keyset)
            .await
            .expect("the static declaration should encrypt");
        let for_rust = data
            .encrypt(7u64, &keyset)
            .await
            .expect("the data should encrypt");

        let by_the_data: Result<u64, _> = other_data.decrypt(for_the_data, &cipher).await;
        let by_rust: Result<u64, _> = other_in_rust.decrypt(for_rust, &cipher).await;

        assert!(
            matches!(by_the_data, Err(Error::Aead)),
            "expected `Error::Aead` from the data, got: {by_the_data:?}"
        );
        assert!(
            matches!(by_rust, Err(Error::Aead)),
            "expected `Error::Aead` from the static declaration, got: {by_rust:?}"
        );
    }

    #[tokio::test]
    async fn refuse_an_encrypted_value_with_no_ciphertext_with_the_same_error() {
        let cipher = cipher().await;
        let keyset = cipher.default_keyset();
        let (data, in_rust) = both(42);
        let in_the_clear = || async {
            passthrough()
                .encrypt(7u64, &keyset)
                .await
                .expect("a passthrough should encrypt")
        };

        let by_the_data: Result<u64, _> = data.decrypt(in_the_clear().await, &cipher).await;
        let by_rust: Result<u64, _> = in_rust.decrypt(in_the_clear().await, &cipher).await;

        let by_the_data = by_the_data.expect_err("the data should refuse a value with no `c`");
        let by_rust = by_rust.expect_err("the static declaration should refuse the same value");
        assert_eq!(
            by_the_data.to_string(),
            by_rust.to_string(),
            "both sides should refuse a value with no ciphertext with the same error"
        );
    }

    #[tokio::test]
    async fn refuse_an_encrypted_value_with_no_value_in_the_clear_with_the_same_error() {
        let cipher = cipher().await;
        let keyset = cipher.default_keyset();
        let sealed = || async {
            ciphertext()
                .path(segment!("users"))
                .encrypt(7u64, &keyset)
                .await
                .expect("a ciphertext should encrypt")
        };

        let by_the_data: Result<u64, _> = in_the_clear().decrypt(sealed().await, &cipher).await;
        let by_rust: Result<u64, _> = passthrough().decrypt(sealed().await, &cipher).await;

        let by_the_data =
            by_the_data.expect_err("the data should refuse a value with no `passthrough`");
        let by_rust = by_rust.expect_err("the static passthrough should refuse the same value");
        assert_eq!(
            by_the_data.to_string(),
            by_rust.to_string(),
            "both sides should refuse a value with no value in the clear with the same error"
        );
    }

    /// The data and the static declaration for `users`, with the
    /// labelled unique ID `id`.
    fn both_with_a_label(
        id: u64,
    ) -> (
        DynamicDeclaration,
        impl EncryptionDeclaration<GivenPartitions = (), GivenBinds = ()>
            + Encrypts<u64>
            + DecryptionDeclaration<DecryptPartitions = (), DecryptBinds = ()>
            + Decrypts<u64>,
    ) {
        let data = read(json!({ "ciphertext": {
            "path": ["users"],
            "bind": { "label": { "unique_id": id } },
        } }))
        .expect("the data should be read");
        let in_rust = ciphertext()
            .path(segment!("users"))
            .bind(label(UniqueId(id)));
        (data, in_rust)
    }

    #[tokio::test]
    async fn refuse_a_label_that_differs_with_the_same_error() {
        let cipher = cipher().await;
        let keyset = cipher.default_keyset();
        let (data, in_rust) = both_with_a_label(9);
        let (other_data, other_in_rust) = both_with_a_label(10);
        let for_the_data = in_rust
            .encrypt(7u64, &keyset)
            .await
            .expect("the static declaration should encrypt");
        let for_rust = data
            .encrypt(7u64, &keyset)
            .await
            .expect("the data should encrypt");

        let by_the_data: Result<u64, _> = other_data.decrypt(for_the_data, &cipher).await;
        let by_rust: Result<u64, _> = other_in_rust.decrypt(for_rust, &cipher).await;

        assert!(
            matches!(by_the_data, Err(Error::ContextMismatch { .. })),
            "expected `Error::ContextMismatch` from the data, got: {by_the_data:?}"
        );
        assert_eq!(
            by_the_data.map_err(|refused| refused.to_string()),
            by_rust.map_err(|refused| refused.to_string()),
            "both sides should refuse a label that differs with the same error"
        );
    }

    #[tokio::test]
    async fn refuse_an_encrypted_value_with_no_label_with_the_same_error() {
        let cipher = cipher().await;
        let keyset = cipher.default_keyset();
        let (data, in_rust) = both_with_a_label(9);
        let with_no_label = || async {
            ciphertext()
                .path(segment!("users"))
                .bind(UniqueId(9u64))
                .encrypt(7u64, &keyset)
                .await
                .expect("a declaration with no label should encrypt")
        };

        let by_the_data: Result<u64, _> = data.decrypt(with_no_label().await, &cipher).await;
        let by_rust: Result<u64, _> = in_rust.decrypt(with_no_label().await, &cipher).await;

        let by_the_data = by_the_data.expect_err("the data should refuse a value with no label");
        let by_rust = by_rust.expect_err("the static declaration should refuse the same value");
        assert_eq!(
            by_the_data.to_string(),
            by_rust.to_string(),
            "both sides should refuse a value with no label with the same error"
        );
    }

    #[tokio::test]
    async fn refuse_a_labelled_path_that_differs_with_the_same_error() {
        let cipher = cipher().await;
        let keyset = cipher.default_keyset();
        let encrypted = || async {
            ciphertext()
                .path(label(segment!("users")))
                .path(label(segment!("email")))
                .encrypt(7u64, &keyset)
                .await
                .expect("a declaration with a labelled path should encrypt")
        };
        let data = read(json!({ "ciphertext": { "path": { "label": ["users", "name"] } } }))
            .expect("the data should be read");
        let in_rust = ciphertext()
            .path(label(segment!("users")))
            .path(label(segment!("name")));

        let by_the_data: Result<u64, _> = data.decrypt(encrypted().await, &cipher).await;
        let by_rust: Result<u64, _> = in_rust.decrypt(encrypted().await, &cipher).await;

        assert!(
            matches!(by_the_data, Err(Error::ContextMismatch { .. })),
            "expected `Error::ContextMismatch` from the data, got: {by_the_data:?}"
        );
        assert_eq!(
            by_the_data.map_err(|refused| refused.to_string()),
            by_rust.map_err(|refused| refused.to_string()),
            "both sides should refuse a path label that differs with the same error"
        );
    }
}

mod given_data_with_a_null_or_a_list_in_place_of_a_value {
    use serde_json::Value as Json;
    use vitaminc_protected::Controlled as _;

    use super::*;

    /// Each documented form: every key, alone and as a label, and the least
    /// data that is a declaration.
    fn documented() -> [Json; 22] {
        [
            json!({ "record": {
                "path": ["users"],
                "bind": { "field": "id" },
                "fields": [{ "name": "id", "declaration": { "passthrough": {
                    "plaintext": { "kind": "uint32" },
                } } }],
            } }),
            json!({ "record": {
                "path": ["users"],
                "partition": { "label": { "field": "tenant" } },
                "bind": { "label": { "field": "id" } },
                "fields": [
                    { "name": "tenant", "declaration": { "passthrough": {
                        "plaintext": { "kind": "uint64" },
                    } } },
                    { "name": "id", "declaration": { "passthrough": {
                        "plaintext": { "kind": "int128" },
                    } } },
                ],
            } }),
            json!("passthrough"),
            json!({ "passthrough": { "plaintext": { "kind": "uint64" } } }),
            json!({ "passthrough": { "plaintext": { "kind": "string", "nullable": true } } }),
            json!({ "sequence": { "each": "passthrough" } }),
            json!({ "sequence": { "each": { "ciphertext": {
                "path": ["users", "tags"],
                "partition": { "given": "tenant_id" },
                "plaintext": { "kind": "string" },
                "index": ["equality"],
            } } } }),
            json!({ "sequence": { "each": { "sequence": { "each": {
                "passthrough": { "plaintext": { "kind": "uint64" } },
            } } } } }),
            json!({ "record": {
                "path": ["users"],
                "fields": [{ "name": "id", "declaration": "passthrough" }],
            } }),
            json!({ "record": {
                "path": ["users"],
                "partition": { "label": { "given": "tenant_id" } },
                "bind": { "unique_id": 9 },
                "fields": [
                    { "name": "id", "declaration": { "passthrough": {
                        "plaintext": { "kind": "uint64" },
                    } } },
                    { "name": "email", "declaration": { "ciphertext": {
                        "path": ["email"],
                        "plaintext": { "kind": "string" },
                        "index": ["equality"],
                    } } },
                    { "name": "tags", "declaration": { "sequence": { "each": {
                        "ciphertext": { "path": ["tags"] },
                    } } } },
                ],
            } }),
            json!({ "record": {
                "path": { "label": ["app", "users"] },
                "partition": { "given": "tenant_id" },
                "bind": { "label": { "given": "unique_id" } },
                "fields": [{ "name": "email", "declaration": { "ciphertext": {
                    "path": { "label": ["email"] },
                } } }],
            } }),
            json!({ "sequence": { "each": { "record": {
                "path": ["users"],
                "bind": { "label": { "unique_id": 9 } },
                "fields": [{ "name": "email", "declaration": { "ciphertext": {
                    "path": ["email"],
                    "partition": { "tenant_id": 42 },
                } } }],
            } } } }),
            json!({ "ciphertext": { "path": ["users"] } }),
            json!({ "ciphertext": {
                "path": ["users", "email"],
                "partition": { "tenant_id": 42 },
                "bind": { "unique_id": 9 },
                "plaintext": { "kind": "uint32", "nullable": true },
            } }),
            json!({ "ciphertext": {
                "path": { "label": ["users", "email"] },
                "partition": { "label": { "tenant_id": 42 } },
                "bind": { "label": { "unique_id": "record-7" } },
                "plaintext": { "kind": "string" },
            } }),
            json!({ "ciphertext": {
                "path": ["users"],
                "partition": { "given": "tenant_id" },
                "bind": { "given": "unique_id" },
            } }),
            json!({ "ciphertext": {
                "path": ["users"],
                "partition": { "label": { "given": "tenant_id" } },
                "bind": { "label": { "given": "unique_id" } },
            } }),
            json!({ "ciphertext": {
                "path": ["users"],
                "partition": { "tenant_id": ["eu", 7] },
            } }),
            json!({ "ciphertext": {
                "path": ["users"],
                "bind": { "unique_id": -7 },
            } }),
            json!({ "ciphertext": {
                "path": ["users"],
                "index": ["equality", "matching"],
            } }),
            json!({ "ciphertext": {
                "path": ["users"],
                "plaintext": { "kind": "string" },
                "index": ["equality", { "ore": "string" }, { "matching": {
                    "tokenizer": { "ngram": 4 },
                    "filters": ["downcase", "short_words"],
                    "bloom_filter": { "k": 6, "m": 2048 },
                    "expected_tokens": 20,
                } }],
            } }),
            json!({ "ciphertext": {
                "path": ["users"],
                "plaintext": { "kind": "uint32", "nullable": true },
                "index": [{ "ope": "uint32" }],
            } }),
        ]
    }

    /// [`read`], from the frame of `data`.
    fn read_frame(data: &Json) -> Result<DynamicDeclaration, String> {
        let frame = recipher_frame::serde::to_vec(data).expect("the data has a frame");
        recipher_frame::serde::from_slice(frame.risky_ref()).map_err(|refused| refused.to_string())
    }

    /// The JSON pointer of each position in `data`, the root included.
    fn positions(data: &Json) -> Vec<String> {
        let below = |step: String, value: &Json| {
            positions(value)
                .into_iter()
                .map(move |rest| format!("/{step}{rest}"))
                .collect::<Vec<_>>()
        };
        let inside: Vec<String> = match data {
            Json::Object(entries) => entries
                .iter()
                .flat_map(|(key, value)| below(key.clone(), value))
                .collect(),
            Json::Array(values) => values
                .iter()
                .enumerate()
                .flat_map(|(index, value)| below(index.to_string(), value))
                .collect(),
            _ => Vec::new(),
        };
        std::iter::once(String::new()).chain(inside).collect()
    }

    /// `data` with `change` applied to the value at `position`.
    fn changed(data: &Json, position: &str, change: impl FnOnce(&Json) -> Json) -> Json {
        let mut data = data.clone();
        let value = data
            .pointer_mut(position)
            .expect("the position is in the data");
        *value = change(value);
        data
    }

    /// Whether the value at `position` is the value of a tenant ID or of a
    /// unique ID, or is in one. A list is such a value.
    fn is_a_context_value(position: &str) -> bool {
        position.contains("/tenant_id") || position.contains("/unique_id")
    }

    /// Checks that `data` is refused, from JSON text, from a JSON value, and
    /// from a frame.
    fn assert_refused(data: &Json) {
        let from_text = serde_json::from_str::<DynamicDeclaration>(&data.to_string())
            .map_err(|e| e.to_string());
        for (route, result) in [
            ("JSON text", from_text),
            ("a JSON value", read(data.clone())),
            ("a frame", read_frame(data)),
        ] {
            assert!(
                result.is_err(),
                "{data} should be refused from {route}, got: {result:?}"
            );
        }
    }

    #[test]
    fn reads_each_documented_form_and_writes_it_unchanged() {
        for data in documented() {
            let from_json = read(data.clone()).expect("a documented form should be read");

            assert_eq!(
                read_frame(&data).as_ref(),
                Ok(&from_json),
                "a frame should give the declaration that JSON gives: {data}"
            );
            assert_eq!(
                serde_json::to_value(&from_json).ok(),
                Some(data.clone()),
                "a documented form should be written as it was read: {data}"
            );
        }
    }

    #[test]
    fn refuses_a_null_at_each_position() {
        for data in documented() {
            for position in positions(&data) {
                assert_refused(&changed(&data, &position, |_| Json::Null));
            }
        }
    }

    #[test]
    fn refuses_a_standard_tokenizer_that_is_a_map_to_a_null() {
        assert_refused(&json!({ "ciphertext": {
            "path": ["users"],
            "index": [{ "matching": { "tokenizer": { "standard": null } } }],
        } }));
    }

    #[test]
    fn refuses_a_list_of_the_values_in_place_of_each_map() {
        for data in documented() {
            for position in positions(&data) {
                if let Some(Json::Object(entries)) = data.pointer(&position) {
                    let values: Vec<Json> = entries.values().cloned().collect();
                    assert_refused(&changed(&data, &position, |_| Json::Array(values)));
                    assert_refused(&changed(&data, &position, |_| json!([])));
                }
            }
        }
    }

    #[test]
    fn refuses_a_list_around_each_value_that_is_not_the_value_of_an_id() {
        for data in documented() {
            for position in positions(&data) {
                if !is_a_context_value(&position) {
                    assert_refused(&changed(&data, &position, |value| json!([value])));
                }
            }
        }
    }

    #[test]
    fn refuses_a_ciphertext_whose_values_are_in_the_order_of_the_keys() {
        for ciphertext in [
            json!([["users"]]),
            json!([["users"], null, null, { "kind": "string" }]),
            json!([["users"], { "tenant_id": 42 }, { "unique_id": 9 }, { "kind": "string" }]),
        ] {
            assert_refused(&json!({ "ciphertext": ciphertext }));
        }
    }

    #[test]
    fn says_which_form_it_expected() {
        for (data, expected) in [
            (
                json!({ "ciphertext": [["users"]] }),
                "invalid type: sequence, expected a map with the key `path`",
            ),
            (
                json!({ "ciphertext": null }),
                "invalid type: null, expected a map with the key `path`",
            ),
            (
                json!({ "ciphertext": { "path": ["users"], "partition": null } }),
                "invalid type: null, expected a value of a context, or a map with the one key",
            ),
            (
                json!({ "ciphertext": { "path": ["users"], "bind": null } }),
                "invalid type: null, expected a value of a context, or a map with the one key",
            ),
            (
                json!({ "ciphertext": { "path": ["users"], "partition": { "given": null } } }),
                "invalid type: null, expected a string",
            ),
            (
                json!({ "ciphertext": { "path": ["users"], "bind": ["unique_id"] } }),
                "invalid type: sequence, expected a map with the one key `unique_id` or `given`",
            ),
            (
                json!({ "ciphertext": { "path": ["users"], "plaintext": null } }),
                "invalid type: null, expected a map with the key `kind`",
            ),
            (
                json!({ "ciphertext": { "path": ["users"], "index": null } }),
                "invalid type: null, expected a sequence",
            ),
            (
                json!({ "ciphertext": { "path": ["users"], "index": [{ "matching": [] }] } }),
                "invalid type: sequence, expected a map with the optional keys `tokenizer`",
            ),
            (
                json!({ "ciphertext": { "path": ["users"], "index": [
                    { "matching": { "tokenizer": { "standard": null } } },
                ] } }),
                "unknown field `standard`, expected `ngram`",
            ),
            (
                json!({ "passthrough": null }),
                "invalid type: null, expected the text `\"passthrough\"` alone",
            ),
            (
                json!({ "passthrough": [{ "kind": "uint64" }] }),
                "invalid type: sequence, expected the text `\"passthrough\"` alone",
            ),
            (json!({ "passthrough": {} }), "missing field `plaintext`"),
            (
                json!({ "passthrough": { "plaintext": null } }),
                "invalid type: null, expected a map with the key `kind`",
            ),
            (
                json!({ "passthrough": { "path": ["users"] } }),
                "unknown field `path`, expected `plaintext`",
            ),
            (
                json!({ "sequence": null }),
                "invalid type: null, expected a map with the key `each`",
            ),
            (
                json!({ "sequence": ["passthrough"] }),
                "invalid type: sequence, expected a map with the key `each`",
            ),
            (json!({ "sequence": {} }), "missing field `each`"),
            (
                json!({ "sequence": { "each": null } }),
                "invalid type: null, expected `\"passthrough\"`, or a map with the one key",
            ),
            (
                json!({ "sequence": { "each": "passthrough", "path": ["users"] } }),
                "unknown field `path`, expected `each`",
            ),
            (
                json!({ "record": null }),
                "invalid type: null, expected a map with the keys `path` and `fields`",
            ),
            (
                json!({ "record": [["users"], []] }),
                "invalid type: sequence, expected a map with the keys `path` and `fields`",
            ),
            (
                json!({ "record": { "fields": [] } }),
                "missing field `path`",
            ),
            (
                json!({ "record": { "path": ["users"] } }),
                "missing field `fields`",
            ),
            (
                json!({ "record": { "path": "users", "fields": [] } }),
                "invalid type: string \"users\", expected a value of a context",
            ),
            (
                json!({ "record": { "path": ["users"], "fields": null } }),
                "invalid type: null, expected a sequence",
            ),
            (
                json!({ "record": { "path": ["users"], "fields": [["id", "passthrough"]] } }),
                "invalid type: sequence, expected a map with the keys `name` and `declaration`",
            ),
            (
                json!({ "record": { "path": ["users"], "partition": null, "fields": [] } }),
                "invalid type: null, expected a value of a context, or a map with the one key",
            ),
            (
                json!({ "record": { "path": ["users"], "index": [], "fields": [] } }),
                "unknown field `index`, expected one of `path`, `partition`, `bind`, `fields`",
            ),
            (
                json!({ "ciphertext": { "path": ["users"], "bind": { "field": "id" } } }),
                "unknown key `field`, expected `unique_id`",
            ),
            (
                json!({ "record": {
                    "path": ["users"], "bind": { "field": null }, "fields": [],
                } }),
                "invalid type: null, expected a string",
            ),
            (
                json!({ "record": {
                    "path": ["users"], "bind": { "field": "id" }, "fields": [],
                } }),
                "a record needs at least one field",
            ),
            (
                json!(null),
                "invalid type: null, expected `\"passthrough\"`, or a map with the one key",
            ),
        ] {
            let refused = read(data.clone()).err();

            assert!(
                refused
                    .as_deref()
                    .is_some_and(|message| message.contains(expected)),
                "{data} should be refused with `{expected}`, got: {refused:?}"
            );
        }
    }

    #[test]
    fn refuses_a_map_with_two_operations() {
        assert_refused(&json!({
            "sequence": { "each": "passthrough" },
            "ciphertext": { "path": ["users"] },
        }));
        assert_refused(&json!({
            "ciphertext": { "path": ["users"] },
            "passthrough": null,
        }));
    }

    #[test]
    fn refuses_a_ciphertext_or_a_sequence_with_no_data() {
        assert_refused(&json!("ciphertext"));
        assert_refused(&json!("sequence"));
        assert_refused(&json!("record"));
    }

    /// The cases of `says_which_form_it_expected`. A frame starts the message
    /// with the path of the value. In that path, `{0}` is the value of the
    /// first key of a map whose reader takes a text or a map.
    #[test]
    fn says_which_form_it_expected_in_a_frame() {
        for (data, expected) in [
            (
                json!({ "ciphertext": [["users"]] }),
                "{0}: expected a map with the key `path`",
            ),
            (
                json!({ "ciphertext": null }),
                "{0}: expected a map with the key `path`",
            ),
            (
                json!({ "ciphertext": { "path": ["users"], "partition": null } }),
                "{0}.partition: expected a value of a context, or a map with the one key",
            ),
            (
                json!({ "ciphertext": { "path": ["users"], "bind": null } }),
                "{0}.bind: expected a value of a context, or a map with the one key",
            ),
            (
                json!({ "ciphertext": { "path": ["users"], "partition": { "given": null } } }),
                "{0}.partition{0}: expected a string",
            ),
            (
                json!({ "ciphertext": { "path": ["users"], "bind": ["unique_id"] } }),
                "{0}.bind: expected a map with the one key `unique_id` or `given`",
            ),
            (
                json!({ "ciphertext": { "path": ["users"], "plaintext": null } }),
                "{0}.plaintext: expected a map with the key `kind`",
            ),
            (
                json!({ "ciphertext": { "path": ["users"], "index": null } }),
                "{0}.index: expected a sequence",
            ),
            (
                json!({ "ciphertext": { "path": ["users"], "index": [{ "matching": [] }] } }),
                "{0}.index[0]{0}: expected a map with the optional keys `tokenizer`",
            ),
            (
                json!({ "ciphertext": { "path": ["users"], "index": [
                    { "matching": { "tokenizer": { "standard": null } } },
                ] } }),
                "{0}.index[0]{0}.tokenizer: an unknown key, expected one of ngram",
            ),
            (
                json!({ "passthrough": null }),
                "{0}: expected the text `\"passthrough\"` alone",
            ),
            (
                json!(null),
                "expected `\"passthrough\"`, or a map with the one key",
            ),
            (
                json!({ "sequence": ["passthrough"] }),
                "{0}: expected a map with the key `each`",
            ),
            (
                json!({ "sequence": { "each": { "ciphertext": null } } }),
                "{0}.each{0}: expected a map with the key `path`",
            ),
            (
                json!({ "record": [["users"], []] }),
                "{0}: expected a map with the keys `path` and `fields`",
            ),
            (
                json!({ "record": { "path": "users", "fields": [] } }),
                "{0}.path: expected a value of a context",
            ),
            (
                json!({ "record": { "path": ["users"], "fields": [["id", "passthrough"]] } }),
                "{0}.fields[0]: expected a map with the keys `name` and `declaration`",
            ),
        ] {
            let refused = read_frame(&data).err();

            assert!(
                refused
                    .as_deref()
                    .is_some_and(|message| message.starts_with(expected)),
                "{data} should be refused with `{expected}`, got: {refused:?}"
            );
        }
    }
}

mod given_a_sequence_inside_many_sequences {
    //! The type of the data has no last level, so a caller can nest it. The
    //! readers of JSON and of a frame each have a limit.
    use vitaminc_protected::Controlled as _;

    use super::*;

    /// The JSON of a passthrough inside `depth` sequences.
    fn nested(depth: usize) -> String {
        let (open, close) = (r#"{"sequence":{"each":"#, "}}");
        format!(
            "{}\"passthrough\"{}",
            open.repeat(depth),
            close.repeat(depth)
        )
    }

    #[tokio::test]
    async fn reads_and_runs_the_deepest_data_that_json_takes() {
        const DEEPEST: usize = 63;
        let data: DynamicDeclaration =
            serde_json::from_str(&nested(DEEPEST)).expect("JSON takes this depth");
        let frame = recipher_frame::serde::to_vec(&data).expect("a frame takes it too");
        let value = (1..DEEPEST).fold(json!([7]), |inside, _| json!([inside]));

        let encrypted = data
            .clone()
            .encrypt(
                recipher_aead::OwnedFrame::from_buffer(
                    recipher_frame::serde::to_vec(&value).expect("the value has a frame"),
                )
                .expect("the frame is whole"),
                &cipher().await.default_keyset(),
            )
            .await;

        assert_eq!(
            recipher_frame::serde::from_slice(frame.risky_ref()).ok(),
            Some(data),
            "the frame should read back as the data"
        );
        assert!(
            encrypted.is_ok(),
            "a value of the same depth should be kept, got: {encrypted:?}"
        );
    }

    #[test]
    fn refuses_deeper_data_with_an_error() {
        for depth in [64, 1_000] {
            let refused = read_text(&nested(depth));

            assert!(
                refused
                    .as_ref()
                    .is_err_and(|message| message.contains("recursion limit exceeded")),
                "{depth} sequences should be refused, got: {refused:?}"
            );
        }
    }

    fn read_text(json: &str) -> Result<DynamicDeclaration, String> {
        serde_json::from_str(json).map_err(|refused| refused.to_string())
    }
}

mod given_an_operation_that_is_not_a_record {
    use super::*;

    #[test]
    fn takes_no_field() {
        for data in [
            json!("passthrough"),
            json!({ "ciphertext": { "path": ["users"] } }),
            json!({ "sequence": { "each": "passthrough" } }),
        ] {
            let refused = read(data.clone())
                .expect("the data is read")
                .with_field("id", in_the_clear());

            assert!(
                matches!(refused, Err(NotDynamic::Kind)),
                "{data} should take no field, got: {refused:?}"
            );
        }
    }
}

mod given_a_field_of_a_record {
    use super::*;
    use crate::encrypt::{equality, sequence};

    /// Checks that the data of `in_rust` says of a field what `in_rust` says.
    fn assert_one_field<D>(in_rust: D)
    where
        D: Declaration + FieldContext + Clone,
    {
        let data = DynamicDeclaration::from_declaration(in_rust.clone()).expect("it has data");
        let outer = OuterContext::empty;

        assert_eq!(
            data.field_context(outer()),
            in_rust.field_context(outer()),
            "the context of the field should agree: {data:?}"
        );
    }

    #[test]
    fn has_the_context_of_the_static_field() {
        let email = || ciphertext().path(segment!("users")).path(segment!("email"));

        assert_one_field(passthrough());
        assert_one_field(passthrough().of::<u64>());
        assert_one_field(email());
        assert_one_field(ciphertext().index(equality()).path(segment!("email")));
        assert_one_field(ciphertext().path(label(segment!("email"))));
        assert_one_field(email().partition(TenantId(42u64)));
        assert_one_field(email().bind(label(UniqueId(9u64))));
        assert_one_field(
            email()
                .partition(label(TenantId(42u64)))
                .bind(UniqueId(9u64)),
        );
        assert_one_field(sequence().each(email().bind(UniqueId(9u64))));
        assert_one_field(sequence().each(passthrough()));
    }

    #[test]
    fn has_a_context_when_it_is_a_record() {
        // The reader refuses a record as a field. If it did not, `None` would
        // say that the record is in the clear.
        let record = read(json!({ "record": {
            "path": ["users"],
            "fields": [{ "name": "id", "declaration": "passthrough" }],
        } }))
        .expect("the data is read");

        assert!(
            record.field_context(OuterContext::empty()).is_some(),
            "a record has a context"
        );
    }
}
