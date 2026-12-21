//! A declaration in Rust, written as data.
//!
//! Each adapter adds its own to an `OuterContext` and asks the declaration
//! inside it, as the adapters do for encryption. A `ciphertext()` then
//! reads the context back. Text is a path. A pair is a partition or a
//! bind.

use serde::ser::Error as _;
use serde::{Serialize, Serializer};

use super::{DynamicDeclaration, PathError};
use crate::context::OuterContext;
use crate::encrypt::{Bind, Declaration, Partition, Passthrough, Path};

/// Why a declaration in Rust has no form as data.
///
/// No variant is for the value of a partition or a bind. The data takes
/// an integer of each width, text, bytes, and a list of those. A value
/// whose context has another part, such as the unit context `()` in a
/// tuple, is refused when the data is written: see [`DynamicValue`].
///
/// [`DynamicValue`]: super::DynamicValue
#[derive(Debug, thiserror::Error)]
pub enum NotDynamic {
    /// The declaration has a `given` value. The data has no form yet for
    /// a value that comes with a call.
    #[error("a declaration with a `given` value has no form as data yet")]
    GivenValue,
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
    /// The data for `declaration`.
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
        declaration.to_dynamic(OuterContext::empty())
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

impl Serialize for Passthrough {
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
    use crate::context::{given, label, PathSegment, SegmentError, TenantId, UniqueId};
    use crate::encrypt::{ciphertext, equality, json_tree, ore, passthrough};
    use crate::{segment, ContextPiece, NonEmpty};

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

        // An index has no form as data yet. These tests check what that
        // form must give: the declaration has data, and its JSON reads back
        // as the same data. Until then, the tests of the refusal below
        // check the behaviour of today.

        #[test]
        #[ignore = "an index has no form as data yet"]
        fn is_written_and_read_back_with_an_index() {
            let in_rust = ciphertext()
                .index(equality())
                .path(segment!("users"))
                .path(segment!("email"));

            assert_written_and_read_back(in_rust);
        }

        #[test]
        #[ignore = "an order index has no form as data yet"]
        fn is_written_and_read_back_with_an_order_index() {
            let in_rust = ciphertext()
                .index(ore::<u32>())
                .path(segment!("users"))
                .path(segment!("age"));

            assert_written_and_read_back(in_rust);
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
        fn says_that_a_given_value_has_none() {
            let in_rust = ciphertext()
                .path(segment!("users"))
                .partition(given::<TenantId<u64>>());

            let refused = DynamicDeclaration::from_declaration(in_rust).err();

            assert!(
                matches!(refused, Some(NotDynamic::GivenValue)),
                "expected `NotDynamic::GivenValue`, got: {refused:?}"
            );
        }

        #[test]
        fn says_that_a_given_label_has_none() {
            let in_rust = ciphertext()
                .path(segment!("users"))
                .bind(label(given::<UniqueId<u64>>()));

            let refused = DynamicDeclaration::from_declaration(in_rust).err();

            assert!(
                matches!(refused, Some(NotDynamic::GivenValue)),
                "expected `NotDynamic::GivenValue`, got: {refused:?}"
            );
        }

        #[test]
        fn says_that_a_path_from_the_caller_has_none() {
            let in_rust = ciphertext()
                .path(label(given::<PathSegment>()))
                .path(label(given::<PathSegment>()));

            let refused = DynamicDeclaration::from_declaration(in_rust).err();

            assert!(
                matches!(refused, Some(NotDynamic::GivenValue)),
                "expected `NotDynamic::GivenValue`, got: {refused:?}"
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
            let email = crate::context::PathSegment::__checked(crate::nonempty!("email "));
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
            let email = crate::context::PathSegment::__checked(crate::nonempty!("email "));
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

        // The refusal is the behaviour until an index has a form as data.
        // `is_written_and_read_back_with_an_index` is the test of that form.
        #[test]
        fn says_that_an_index_has_none_yet() {
            let in_rust = ciphertext()
                .index(equality())
                .path(segment!("users"))
                .path(segment!("email"));

            let refused = DynamicDeclaration::from_declaration(in_rust).err();
            let as_json = serde_json::to_string(&in_rust).err().map(|e| e.to_string());

            assert!(
                matches!(refused, Some(NotDynamic::Kind)),
                "expected `NotDynamic::Kind`, got: {refused:?}"
            );
            assert_eq!(
                as_json.as_deref(),
                Some("this kind of declaration has no form as data yet"),
                "the declaration with an index should not be written as JSON"
            );
        }

        // The refusal is the behaviour until an order index has a form as
        // data. `is_written_and_read_back_with_an_order_index` is the test
        // of that form.
        #[test]
        fn says_that_an_order_index_has_none_yet() {
            let in_rust = ciphertext()
                .index(ore::<u32>())
                .path(segment!("users"))
                .path(segment!("age"));

            let refused = DynamicDeclaration::from_declaration(in_rust).err();
            let as_json = serde_json::to_string(&in_rust).err().map(|e| e.to_string());

            assert!(
                matches!(refused, Some(NotDynamic::Kind)),
                "expected `NotDynamic::Kind`, got: {refused:?}"
            );
            assert_eq!(
                as_json.as_deref(),
                Some("this kind of declaration has no form as data yet"),
                "the declaration with an order index should not be written as JSON"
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
            let in_rust = ciphertext()
                .path(segment!("users"))
                .partition(given::<TenantId<u64>>());

            let refused = serde_json::to_string(&in_rust).err();

            assert!(
                refused.is_some(),
                "a declaration with no form as data should not be written"
            );
        }
    }
}
