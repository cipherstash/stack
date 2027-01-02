//! A static declaration, written as a dynamic declaration.
//!
//! Each adapter adds its own to an `OuterContext` and asks the declaration
//! inside it, as the adapters do for encryption. A `ciphertext()` then
//! reads the context back. Text is a path. A pair is a partition or a
//! bind.

use serde::ser::Error as _;
use serde::{Serialize, Serializer};

use super::{DynamicDeclaration, PathError};
use crate::context::OuterContext;
use crate::encrypt::{Bind, Declaration, Each, Partition, Passthrough, Path, WithField};

/// Why a static declaration has no form as a dynamic declaration.
///
/// No variant is for the value of a partition or a bind. The data takes
/// an integer of each width, text, bytes, and a list of those. A value
/// whose context has another part, such as the unit context `()` in a
/// tuple, is refused when the data is written: see [`DynamicValue`].
///
/// [`DynamicValue`]: super::DynamicValue
#[derive(Debug, thiserror::Error)]
pub enum NotDynamic {
    /// The path of the declaration has no segment, or one of its segments
    /// breaks the rule of a segment. The data would not read back.
    /// [`segment!`](crate::segment) refuses such text when the program
    /// compiles, so only a segment made without the macro is refused here.
    #[error("the path has no form as data: {0}")]
    Path(#[source] PathError),
    /// The data has no form for this kind of declaration yet.
    #[error("this kind of declaration has no form as data yet")]
    Kind,
}

impl DynamicDeclaration {
    /// The data for `declaration`. Each `given` partition or bind of it is
    /// `given` in the data.
    ///
    /// # Errors
    ///
    /// A [`NotDynamic`] when the declaration has no form as data. The
    /// value of a partition or a bind is not checked here. Writing the
    /// data checks it.
    pub fn from_declaration<D>(declaration: D) -> Result<Self, NotDynamic>
    where
        D: Declaration,
    {
        declaration
            .to_dynamic(OuterContext::empty())?
            .with_a_field_in_each_record()
    }
}

/// `declaration` as data, written by `serializer`.
fn serialize_as_data<D, S>(declaration: &D, serializer: S) -> Result<S::Ok, S::Error>
where
    D: Declaration + Clone,
    S: Serializer,
{
    DynamicDeclaration::from_declaration(declaration.clone())
        .map_err(S::Error::custom)?
        .serialize(serializer)
}

impl<T> Serialize for Passthrough<T> {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serialize_as_data(self, serializer)
    }
}

impl<D> Serialize for Each<D>
where
    Self: Declaration + Clone,
{
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serialize_as_data(self, serializer)
    }
}

/// A record with two fields of one name, or of one context, is not written:
/// its data would not read back.
impl<A, D> Serialize for WithField<A, D>
where
    Self: Declaration + Clone,
{
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serialize_as_data(self, serializer)
    }
}

impl<A, P> Serialize for Path<A, P>
where
    Self: Declaration + Clone,
{
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serialize_as_data(self, serializer)
    }
}

impl<A, P> Serialize for Partition<A, P>
where
    Self: Declaration + Clone,
{
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serialize_as_data(self, serializer)
    }
}

impl<A, B> Serialize for Bind<A, B>
where
    Self: Declaration + Clone,
{
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serialize_as_data(self, serializer)
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;
    use crate::context::{from_field, given, label, SegmentError, TenantId, UniqueId};
    use crate::encrypt::{
        ciphertext, downcase, equality, json_tree, matching, ope, ore, ore_block, passthrough,
        record, sequence, RecordDeclaration as _,
    };
    use crate::{segment, ContextPiece, NonEmpty};

    /// The data of a passthrough that states no plaintext.
    fn in_the_clear() -> DynamicDeclaration {
        DynamicDeclaration::from_declaration(passthrough()).expect("a passthrough has data")
    }

    mod given_a_declaration_in_rust {
        use super::*;

        #[test]
        fn is_written_with_each_kind_under_its_name() {
            let in_rust = ciphertext()
                .path(segment!("users"))
                .path(segment!("email"))
                .partition(TenantId(42u64))
                .bind(UniqueId(9u64));

            assert_eq!(
                serde_json::to_value(in_rust).ok(),
                Some(json!({ "ciphertext": {
                    "path": ["users", "email"],
                    "partition": { "tenant_id": 42 },
                    "bind": { "unique_id": 9 },
                } })),
                "the data should have the paths, the partition and the bind"
            );
        }

        #[test]
        fn is_written_with_each_label_under_the_key_label() {
            let in_rust = ciphertext()
                .path(label(segment!("users")))
                .path(label(segment!("email")))
                .partition(label(TenantId(42u64)))
                .bind(label(UniqueId(9u64)));

            assert_eq!(
                serde_json::to_value(in_rust).ok(),
                Some(json!({ "ciphertext": {
                    "path": { "label": ["users", "email"] },
                    "partition": { "label": { "tenant_id": 42 } },
                    "bind": { "label": { "unique_id": 9 } },
                } })),
                "each label should be the same data under `label`"
            );
        }

        #[test]
        fn is_written_with_a_label_for_the_bind_alone() {
            let in_rust = ciphertext()
                .path(segment!("users"))
                .partition(TenantId(42u64))
                .bind(label(UniqueId(9u64)));

            assert_eq!(
                serde_json::to_value(in_rust).ok(),
                Some(json!({ "ciphertext": {
                    "path": ["users"],
                    "partition": { "tenant_id": 42 },
                    "bind": { "label": { "unique_id": 9 } },
                } })),
                "only the bind should be under `label`"
            );
        }

        #[test]
        fn has_data_with_an_integer_of_each_width() {
            let users = || ciphertext().path(segment!("users"));
            let declarations = [
                DynamicDeclaration::from_declaration(users().partition(TenantId(7u8))),
                DynamicDeclaration::from_declaration(users().partition(TenantId(7u16))),
                DynamicDeclaration::from_declaration(users().partition(TenantId(7u128))),
                DynamicDeclaration::from_declaration(users().partition(TenantId(-7i8))),
                DynamicDeclaration::from_declaration(users().partition(TenantId(-7i16))),
                DynamicDeclaration::from_declaration(users().partition(TenantId(-7i128))),
                DynamicDeclaration::from_declaration(users().bind(UniqueId(7u8))),
                DynamicDeclaration::from_declaration(users().bind(label(UniqueId(7u128)))),
            ];

            for declaration in declarations {
                assert!(
                    declaration.is_ok(),
                    "an integer of each width should have a form as data, got: {declaration:?}"
                );
            }
        }

        #[test]
        fn leaves_out_a_partition_and_a_bind_that_it_does_not_have() {
            let in_rust = ciphertext().path(segment!("users"));

            assert_eq!(
                serde_json::to_value(in_rust).ok(),
                Some(json!({ "ciphertext": { "path": ["users"] } })),
                "the data should have the path alone"
            );
        }

        #[test]
        fn is_written_as_the_text_passthrough_for_a_value_in_the_clear() {
            assert_eq!(
                serde_json::to_value(passthrough()).ok(),
                Some(json!("passthrough")),
                "a passthrough should be the text `passthrough`"
            );
        }

        #[test]
        fn is_written_with_the_stated_plaintext_of_a_value_in_the_clear() {
            let id = passthrough().of::<Option<u64>>();

            assert_eq!(
                serde_json::to_value(id).ok(),
                Some(json!({ "passthrough": {
                    "plaintext": { "kind": "uint64", "nullable": true },
                } })),
                "the data should have the kind, and that it can be null"
            );
            assert_written_and_read_back(id);
            assert_written_and_read_back(passthrough().of::<String>());
        }

        #[test]
        fn is_written_as_a_sequence_with_the_data_of_an_element() {
            let tags = sequence().each(
                ciphertext()
                    .of::<String>()
                    .index(equality())
                    .path(segment!("tags"))
                    .partition(given::<TenantId<u64>>()),
            );

            assert_eq!(
                serde_json::to_value(tags).ok(),
                Some(json!({ "sequence": { "each": { "ciphertext": {
                    "path": ["tags"],
                    "partition": { "given": "tenant_id" },
                    "plaintext": { "kind": "string" },
                    "index": ["equality"],
                } } } })),
                "the data of an element should be under `each`"
            );
            assert_written_and_read_back(tags);
        }

        #[test]
        fn is_written_as_a_record_with_the_data_of_each_field() {
            let users = record()
                .path(segment!("app"))
                .path(segment!("users"))
                .partition(label(given::<TenantId<u64>>()))
                .bind(UniqueId(9u64))
                .passthrough("any")
                .field("id", passthrough().of::<u64>())
                .field(
                    "email",
                    ciphertext()
                        .of::<String>()
                        .index(equality())
                        .path(segment!("email")),
                );

            assert_eq!(
                serde_json::to_value(users).ok(),
                Some(json!({ "record": {
                    "path": ["app", "users"],
                    "partition": { "label": { "given": "tenant_id" } },
                    "bind": { "unique_id": 9 },
                    "fields": [
                        { "name": "any", "declaration": "passthrough" },
                        { "name": "id", "declaration": {
                            "passthrough": { "plaintext": { "kind": "uint64" } },
                        } },
                        { "name": "email", "declaration": { "ciphertext": {
                            "path": ["email"],
                            "plaintext": { "kind": "string" },
                            "index": ["equality"],
                        } } },
                    ],
                } })),
                "the fields should be in the order of the calls"
            );
            assert_written_and_read_back(users);
            assert_written_and_read_back(sequence().each(users));
        }

        #[test]
        fn is_written_with_the_components_that_a_field_states() {
            let users = record()
                .path(label(segment!("users")))
                .bind(label(UniqueId(9u64)))
                .field(
                    "tags",
                    sequence().each(
                        ciphertext()
                            .path(label(segment!("tags")))
                            .partition(label(TenantId(42u64))),
                    ),
                );

            assert_eq!(
                serde_json::to_value(users).ok(),
                Some(json!({ "record": {
                    "path": { "label": ["users"] },
                    "bind": { "label": { "unique_id": 9 } },
                    "fields": [{ "name": "tags", "declaration": { "sequence": { "each": {
                        "ciphertext": {
                            "path": { "label": ["tags"] },
                            "partition": { "label": { "tenant_id": 42 } },
                        },
                    } } } }],
                } })),
                "the components of the record should not be on the field"
            );
            assert_written_and_read_back(users);
        }

        #[test]
        fn is_written_and_read_back_with_a_sequence_in_a_sequence() {
            assert_written_and_read_back(
                sequence().each(sequence().each(passthrough().of::<u64>())),
            );
        }

        #[test]
        fn is_written_and_read_back_with_an_index() {
            let in_rust = ciphertext()
                .index(equality())
                .path(segment!("users"))
                .path(segment!("email"));

            assert_written_and_read_back(in_rust);
        }

        #[test]
        fn is_written_and_read_back_with_an_order_index() {
            let in_rust = ciphertext()
                .index(ore::<u32>())
                .path(segment!("users"))
                .path(segment!("age"));

            assert_written_and_read_back(in_rust);
        }

        #[test]
        fn is_written_with_each_index_in_the_order_of_the_calls() {
            let in_rust = ciphertext()
                .of::<Option<String>>()
                .index(ope::<String>())
                .index(
                    matching()
                        .with_filter(downcase())
                        .with_bloom_filter(6, 2048)
                        .with_expected_tokens(20),
                )
                .index(equality())
                .path(segment!("users"))
                .partition(TenantId(42u64))
                .bind(UniqueId(9u64));

            assert_eq!(
                serde_json::to_value(&in_rust).ok(),
                Some(json!({ "ciphertext": {
                    "path": ["users"],
                    "partition": { "tenant_id": 42 },
                    "bind": { "unique_id": 9 },
                    "plaintext": { "kind": "string", "nullable": true },
                    "index": [
                        { "ope": "string" },
                        { "matching": {
                            "filters": ["downcase"],
                            "bloom_filter": { "k": 6, "m": 2048 },
                            "expected_tokens": 20,
                        } },
                        "equality",
                    ],
                } })),
                "the data should have each index, with its kind and its options"
            );
            assert_written_and_read_back(in_rust);
        }

        #[test]
        fn is_written_with_an_order_index_of_each_scheme() {
            fn index<D>(in_rust: D) -> Option<serde_json::Value>
            where
                D: Declaration + Serialize,
            {
                let data = serde_json::to_value(in_rust).ok()?;
                Some(data["ciphertext"]["index"].clone())
            }
            let age = segment!("age");

            assert_eq!(
                [
                    index(ciphertext().index(ore::<u32>()).path(age)),
                    index(ciphertext().index(ope::<i64>()).path(age)),
                    index(ciphertext().index(ore_block::<f64>()).path(age)),
                ],
                [
                    Some(json!([{ "ore": "uint32" }])),
                    Some(json!([{ "ope": "int64" }])),
                    Some(json!([{ "ore_block": "float64" }])),
                ],
                "each scheme should be written under its name, with its own kind"
            );
        }

        #[test]
        #[ignore = "a JSON tree has no form as data yet"]
        fn is_written_and_read_back_with_a_json_tree() {
            let in_rust = json_tree()
                .path(segment!("users"))
                .path(segment!("profile"));

            assert_written_and_read_back(in_rust);
        }

        /// `in_rust` has data. Its JSON is the JSON of the data, and the
        /// JSON reads back as the same data.
        fn assert_written_and_read_back<D: Declaration + Serialize>(in_rust: D) {
            let as_json =
                serde_json::to_string(&in_rust).expect("the declaration should be written as JSON");
            let data = DynamicDeclaration::from_declaration(in_rust)
                .expect("the declaration should have data");
            let read_back = serde_json::from_str::<DynamicDeclaration>(&as_json)
                .expect("the JSON should be read back as data");

            assert_eq!(
                serde_json::to_string(&data).ok(),
                Some(as_json),
                "the JSON of the declaration should be the JSON of its data"
            );
            assert_eq!(
                read_back, data,
                "the JSON should read back as the data of the declaration"
            );
        }
    }

    mod given_a_declaration_with_no_form_as_data {
        use super::*;

        #[test]
        fn says_that_a_sequence_of_an_element_with_no_data_has_none() {
            let documents = sequence().each(json_tree().path(segment!("users")));

            let refused = DynamicDeclaration::from_declaration(documents).err();

            assert!(
                matches!(refused, Some(NotDynamic::Kind)),
                "expected `NotDynamic::Kind`, got: {refused:?}"
            );
        }

        #[test]
        fn says_that_a_record_with_no_data_has_none() {
            let users = || record().path(segment!("users"));
            let refusals = [
                (
                    "no path",
                    NotDynamic::Path(PathError::NoSegment),
                    DynamicDeclaration::from_declaration(record()),
                ),
                (
                    "no field",
                    NotDynamic::Kind,
                    DynamicDeclaration::from_declaration(users()),
                ),
                (
                    "a batch of records with no field",
                    NotDynamic::Kind,
                    DynamicDeclaration::from_declaration(sequence().each(users())),
                ),
                (
                    "a field with no data",
                    NotDynamic::Kind,
                    DynamicDeclaration::from_declaration(
                        users().field("profile", json_tree().path(segment!("profile"))),
                    ),
                ),
                (
                    "a bind that is read from a field",
                    NotDynamic::Kind,
                    DynamicDeclaration::from_declaration(
                        users()
                            .bind(from_field::<UniqueId<u64>>("id"))
                            .field("id", passthrough().of::<u64>()),
                    ),
                ),
                (
                    "a labelled partition that is read from a field",
                    NotDynamic::Kind,
                    DynamicDeclaration::from_declaration(
                        users()
                            .partition(label(from_field::<TenantId<u64>>("id")))
                            .field("id", passthrough().of::<u64>()),
                    ),
                ),
            ];

            for (case, why, refused) in refusals {
                assert_eq!(
                    refused.err().map(|refused| refused.to_string()),
                    Some(why.to_string()),
                    "{case} should be refused with its own reason"
                );
            }
        }

        #[test]
        fn is_not_written_when_two_fields_have_one_context() {
            let users = record()
                .path(segment!("users"))
                .field("email", ciphertext().path(segment!("email")))
                .field("backup", ciphertext().path(segment!("email")));

            let refused = serde_json::to_string(&users).err().map(|e| e.to_string());

            assert!(
                refused.as_deref().is_some_and(|why| why.contains("backup")),
                "the second field should be named, got: {refused:?}"
            );
            assert!(
                recipher_frame::serde::to_vec(&users).is_err(),
                "a frame should not be written"
            );
        }

        #[test]
        fn says_that_a_ciphertext_with_no_path_has_none() {
            let refused = DynamicDeclaration::from_declaration(ciphertext()).err();

            assert!(
                matches!(refused, Some(NotDynamic::Path(PathError::NoSegment))),
                "expected `NotDynamic::Path` with no segment, got: {refused:?}"
            );
        }

        #[test]
        fn says_that_a_segment_that_breaks_the_rule_has_none() {
            // `segment!` refuses this text when the program compiles. A
            // segment made without the macro is the only way to get here.
            let email = crate::context::PathSegment::unchecked("email ");
            let in_rust = ciphertext().path(segment!("users")).path(email);

            let refused = DynamicDeclaration::from_declaration(in_rust).err();

            assert!(
                matches!(
                    refused,
                    Some(NotDynamic::Path(PathError::Segment {
                        index: 1,
                        why: SegmentError::LeadingOrTrailingWhitespace
                    }))
                ),
                "expected `NotDynamic::Path` for the second segment, got: {refused:?}"
            );
        }

        #[test]
        fn names_the_rule_of_the_path_in_the_message() {
            let email = crate::context::PathSegment::unchecked("email ");
            let in_rust = ciphertext().path(segment!("users")).path(email);
            let refusals = [
                DynamicDeclaration::from_declaration(ciphertext()).err(),
                DynamicDeclaration::from_declaration(in_rust).err(),
            ];

            assert_eq!(
                refusals.map(|refused| refused.map(|refused| refused.to_string())),
                [
                    Some(
                        "the path has no form as data: a path needs at least one segment"
                            .to_owned()
                    ),
                    Some(
                        "the path has no form as data: segment 1 of the path is refused: \
                         a path segment begins or ends with whitespace"
                            .to_owned()
                    ),
                ],
                "the message should name the rule that the path breaks"
            );
        }

        #[test]
        fn is_not_written_with_a_value_that_has_a_part_with_no_form_as_data() {
            // The unit context has no form in a frame or in JSON. A
            // partition that is not a label takes it in a list.
            let value = ContextPiece::List(vec![ContextPiece::U64(7), ContextPiece::Unit]);
            let value = NonEmpty::new(value).expect("the list has an integer in it");
            let in_rust = ciphertext()
                .path(segment!("users"))
                .partition(TenantId(value));

            let data = DynamicDeclaration::from_declaration(in_rust.clone());
            let as_json = serde_json::to_string(&in_rust).err().map(|e| e.to_string());
            // A frame does not print the message of the value.
            let as_a_frame = recipher_frame::serde::to_vec(&in_rust).err();

            assert!(
                data.is_ok(),
                "the declaration should have data, and only writing it should fail, got: {data:?}"
            );
            assert!(
                as_json.as_deref().is_some_and(|refused| refused
                    .contains("this value of a partition or a bind has no form as data")),
                "the declaration should not be written as JSON, got: {as_json:?}"
            );
            assert!(
                as_a_frame.is_some(),
                "the declaration should not be written to a frame"
            );
        }

        #[test]
        fn says_that_the_term_of_an_index_alone_has_none() {
            let in_rust = equality().path(segment!("users"));

            let refused = DynamicDeclaration::from_declaration(in_rust).err();

            assert!(
                matches!(refused, Some(NotDynamic::Kind)),
                "expected `NotDynamic::Kind`, got: {refused:?}"
            );
        }

        // The refusal is the behaviour until a JSON tree has a form as data.
        // `is_written_and_read_back_with_a_json_tree` is the test of that
        // form.
        #[test]
        fn says_that_a_json_tree_has_none_yet() {
            let in_rust = json_tree()
                .path(segment!("users"))
                .path(segment!("profile"));

            let refused = DynamicDeclaration::from_declaration(in_rust.clone()).err();
            let as_json = serde_json::to_string(&in_rust).err().map(|e| e.to_string());

            assert!(
                matches!(refused, Some(NotDynamic::Kind)),
                "expected `NotDynamic::Kind`, got: {refused:?}"
            );
            assert_eq!(
                as_json.as_deref(),
                Some("this kind of declaration has no form as data yet"),
                "the declaration of a JSON tree should not be written as JSON"
            );
        }

        #[test]
        fn is_an_error_of_the_serializer() {
            let refused = serde_json::to_string(&equality().path(segment!("users"))).err();

            assert!(
                refused.is_some(),
                "a declaration with no form as data should not be written"
            );
        }
    }

    mod given_a_declaration_that_takes_values_from_the_caller {
        use vitaminc_protected::Controlled as _;

        use super::*;

        #[test]
        fn is_written_with_the_name_of_each_kind_under_given() {
            let in_rust = ciphertext()
                .path(segment!("users"))
                .partition(given::<TenantId<u64>>())
                .bind(given::<UniqueId<u128>>());

            assert_eq!(
                serde_json::to_value(in_rust).ok(),
                Some(json!({ "ciphertext": {
                    "path": ["users"],
                    "partition": { "given": "tenant_id" },
                    "bind": { "given": "unique_id" },
                } })),
                "each given component should be written as its kind"
            );
        }

        #[test]
        fn is_written_with_a_given_label_under_label() {
            let in_rust = ciphertext()
                .of::<String>()
                .index(equality())
                .path(label(segment!("users")))
                .partition(label(given::<TenantId<u64>>()))
                .bind(label(given::<UniqueId<u128>>()));

            assert_eq!(
                serde_json::to_value(in_rust).ok(),
                Some(json!({ "ciphertext": {
                    "path": { "label": ["users"] },
                    "partition": { "label": { "given": "tenant_id" } },
                    "bind": { "label": { "given": "unique_id" } },
                    "plaintext": { "kind": "string" },
                    "index": ["equality"],
                } })),
                "a given label should be under `label`, beside the rest of the data"
            );
        }

        #[test]
        fn is_written_with_a_stated_value_beside_a_given_one() {
            let users = || ciphertext().path(segment!("users"));

            assert_eq!(
                [
                    serde_json::to_value(
                        users()
                            .partition(TenantId(42u64))
                            .bind(given::<UniqueId<u64>>())
                    )
                    .ok(),
                    serde_json::to_value(
                        users()
                            .partition(given::<TenantId<u64>>())
                            .bind(label(UniqueId(9u64)))
                    )
                    .ok(),
                ],
                [
                    Some(json!({ "ciphertext": {
                        "path": ["users"],
                        "partition": { "tenant_id": 42 },
                        "bind": { "given": "unique_id" },
                    } })),
                    Some(json!({ "ciphertext": {
                        "path": ["users"],
                        "partition": { "given": "tenant_id" },
                        "bind": { "label": { "unique_id": 9 } },
                    } })),
                ],
                "only the component of the caller should be `given`"
            );
        }

        #[test]
        fn reads_back_as_the_same_data() {
            let in_rust = ciphertext()
                .path(segment!("users"))
                .partition(label(given::<TenantId<u64>>()))
                .bind(given::<UniqueId<u64>>());
            let as_json = serde_json::to_string(&in_rust).expect("the declaration is written");
            let as_a_frame =
                recipher_frame::serde::to_vec(&in_rust).expect("the declaration is written");
            let data = DynamicDeclaration::from_declaration(in_rust)
                .expect("the declaration has a form as data");

            assert_eq!(
                serde_json::from_str(&as_json).ok(),
                Some(data.clone()),
                "the JSON should read back as the data of the declaration"
            );
            assert_eq!(
                recipher_frame::serde::from_slice(as_a_frame.risky_ref()).ok(),
                Some(data),
                "the frame should read back as the data of the declaration"
            );
        }

        #[test]
        fn is_the_data_of_its_data() {
            let data = DynamicDeclaration::from_declaration(
                ciphertext()
                    .index(equality())
                    .path(segment!("users"))
                    .partition(label(given::<TenantId<u64>>()))
                    .bind(given::<UniqueId<u64>>()),
            )
            .expect("the declaration has a form as data");

            assert_eq!(
                DynamicDeclaration::from_declaration(data.clone()).ok(),
                Some(data),
                "the data of the data should keep each `given` component"
            );
        }

        #[test]
        fn has_no_data_for_a_kind_that_the_data_does_not_have() {
            let users = || {
                DynamicDeclaration::from_declaration(ciphertext().path(segment!("users")))
                    .expect("the declaration has a form as data")
            };

            for refused in [
                users().with_given_partition("unique_id", false),
                users().with_given_bind("tenant_id", true),
                in_the_clear().with_given_partition("tenant_id", false),
                DynamicDeclaration::from_declaration(sequence().each(users()))
                    .expect("a sequence has data")
                    .with_given_partition("tenant_id", false),
            ] {
                assert!(
                    matches!(refused, Err(NotDynamic::Kind)),
                    "expected `NotDynamic::Kind`, got: {refused:?}"
                );
            }
        }

        #[test]
        fn has_no_data_with_no_path() {
            // The compiler takes no partition on a `ciphertext()` with no
            // path, so this declaration is made of the adapter itself.
            let in_rust = Partition(ciphertext(), given::<TenantId<u64>>());

            let refused = DynamicDeclaration::from_declaration(in_rust).err();

            assert!(
                matches!(refused, Some(NotDynamic::Path(PathError::NoSegment))),
                "expected `NotDynamic::Path` with no segment, got: {refused:?}"
            );
        }
    }
}
