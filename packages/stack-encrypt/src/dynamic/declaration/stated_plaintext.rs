//! The plaintext that the ciphertext of a dynamic declaration states:
//! [`DynamicPlaintext`].

use recipher_aead::output::{CiphertextOfKind, SealedLeaf};
use recipher_aead::plaintext::ValueKind;
use serde::Deserialize;

use crate::dynamic::serde::StrictMap;
use crate::encrypt::StatedPlaintext;

/// The plaintext that the ciphertext of a dynamic declaration states: the
/// name of its kind, and whether it can be null.
///
/// ```json
/// { "kind": "uint32", "nullable": true }
/// ```
///
/// | Key | Needed | What it is |
/// |---|---|---|
/// | `kind` | Yes | The name of a kind, such as `uint32` or `string`. A kind that no Rust type has is refused: `uint8`, `array`, `object`, and `json` |
/// | `nullable` | No | `true` when the plaintext can be null, as an `Option` can be. It is `false` when it is absent |
///
/// The data is a map. A list of the two values is refused. A key is
/// absent, or it has a value. A null is refused.
///
/// The data of `ciphertext().of::<Option<u32>>()` is the example above.
/// The data of `of::<u32>()` is `{ "kind": "uint32" }`.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Deserialize)]
#[cfg_attr(
    feature = "test-support",
    derive(serde::Serialize),
    serde(into = "PlaintextData")
)]
#[serde(try_from = "StrictMap<PlaintextData>")]
pub(super) struct DynamicPlaintext {
    kind: ValueKind,
    nullable: bool,
}

impl DynamicPlaintext {
    /// The data of `plaintext`. `None` when it states no kind.
    pub(super) fn of(plaintext: StatedPlaintext) -> Option<Self> {
        plaintext.kind().map(|kind| Self {
            kind,
            nullable: plaintext.is_nullable(),
        })
    }

    /// The plaintext that this data states.
    pub(super) fn stated(self) -> StatedPlaintext {
        StatedPlaintext::of_kind(self.kind, self.nullable)
    }

    /// `leaf` as a ciphertext of this plaintext, after the check of its
    /// length. A typed output of the data stores it.
    ///
    /// # Errors
    ///
    /// Returns the error of `LEAF` if this plaintext never seals a leaf of
    /// that length. The sink of the data took a value of this plaintext
    /// alone, so the error is a fault of the engine.
    pub(super) fn ciphertext_of<LEAF>(
        self,
        leaf: LEAF,
    ) -> Result<CiphertextOfKind<LEAF>, LEAF::Error>
    where
        LEAF: SealedLeaf,
    {
        if self.nullable {
            CiphertextOfKind::try_from_nullable_leaf(leaf, self.kind)
        } else {
            CiphertextOfKind::try_from_leaf(leaf, self.kind)
        }
    }

    /// Whether `ciphertext` is a ciphertext of this plaintext: the same
    /// kind, and null or not as this plaintext is.
    pub(super) fn states<LEAF>(self, ciphertext: &CiphertextOfKind<LEAF>) -> bool {
        ciphertext.kind() == self.kind && ciphertext.is_nullable() == self.nullable
    }
}

/// The data as serde has it: the kind by its name.
#[derive(Deserialize)]
#[cfg_attr(feature = "test-support", derive(serde::Serialize))]
#[serde(
    deny_unknown_fields,
    expecting = "a map with the key `kind`, and the optional key `nullable`"
)]
pub(super) struct PlaintextData {
    kind: String,
    #[serde(default, skip_serializing_if = "is_false")]
    nullable: bool,
}

/// Whether `nullable` is `false`, so that the data leaves it out.
#[cfg(feature = "test-support")]
#[allow(
    clippy::trivially_copy_pass_by_ref,
    reason = "serde passes a reference"
)]
fn is_false(nullable: &bool) -> bool {
    !nullable
}

/// Why the data of a plaintext is refused.
#[derive(Debug, thiserror::Error)]
pub(super) enum PlaintextError {
    /// The name is not the name of a kind.
    #[error("`{0}` is not the name of a kind")]
    NotAKind(String),
    /// No Rust type has the kind, so a static declaration cannot state it.
    #[error("no Rust type has the kind `{0}`, so a declaration cannot state it")]
    NoType(ValueKind),
}

impl TryFrom<StrictMap<PlaintextData>> for DynamicPlaintext {
    type Error = PlaintextError;

    fn try_from(StrictMap(data): StrictMap<PlaintextData>) -> Result<Self, PlaintextError> {
        let kind: ValueKind = data
            .kind
            .parse()
            .map_err(|_| PlaintextError::NotAKind(data.kind.clone()))?;
        if !StatedPlaintext::is_stated_by_a_type(kind) {
            return Err(PlaintextError::NoType(kind));
        }
        Ok(Self {
            kind,
            nullable: data.nullable,
        })
    }
}

#[cfg(feature = "test-support")]
impl From<DynamicPlaintext> for PlaintextData {
    fn from(plaintext: DynamicPlaintext) -> Self {
        Self {
            kind: plaintext.kind.name().to_owned(),
            nullable: plaintext.nullable,
        }
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    fn read(data: serde_json::Value) -> Result<DynamicPlaintext, String> {
        serde_json::from_value(data).map_err(|refused| refused.to_string())
    }

    mod given_the_name_of_a_kind {
        use super::*;

        #[test]
        fn reads_the_kind_and_whether_it_can_be_null() {
            let read = read(json!({ "kind": "uint32", "nullable": true }));

            assert_eq!(
                read.map(DynamicPlaintext::stated),
                Ok(StatedPlaintext::of::<Option<u32>>()),
                "the data should state the plaintext of `Option<u32>`"
            );
        }

        #[test]
        fn is_never_null_when_the_data_does_not_say() {
            let read = read(json!({ "kind": "string" }));

            assert_eq!(
                read.map(DynamicPlaintext::stated),
                Ok(StatedPlaintext::of::<String>()),
                "the data should state the plaintext of `String`"
            );
        }

        #[test]
        fn writes_the_data_that_it_reads() {
            for data in [
                json!({ "kind": "uint32", "nullable": true }),
                json!({ "kind": "timestamp" }),
            ] {
                let read = read(data.clone()).expect("the data should be read");

                assert_eq!(
                    serde_json::to_value(read).ok(),
                    Some(data.clone()),
                    "the data should be written as it was read: {data}"
                );
            }
        }
    }

    mod given_data_that_is_not_a_plaintext {
        use super::*;

        #[test]
        fn refuses_a_name_that_is_not_a_kind() {
            let refused = read(json!({ "kind": "u32" })).err();

            assert!(
                refused
                    .as_deref()
                    .is_some_and(|message| message.contains("`u32` is not the name of a kind")),
                "a Rust type name should be refused: {refused:?}"
            );
        }

        #[test]
        fn refuses_each_kind_that_no_rust_type_has() {
            for name in ["uint8", "array", "object", "json"] {
                let refused = read(json!({ "kind": name })).err();

                assert!(
                    refused
                        .as_deref()
                        .is_some_and(|message| message.contains("no Rust type has the kind")),
                    "`{name}` should be refused: {refused:?}"
                );
            }
        }

        #[test]
        fn refuses_a_list_of_the_values() {
            for data in [json!(["string", true]), json!(["string"]), json!([])] {
                let refused = read(data.clone()).err();

                assert!(
                    refused.as_deref().is_some_and(|message| message
                        .contains("invalid type: sequence, expected a map with the key `kind`")),
                    "{data} should be refused as not a map: {refused:?}"
                );
            }
        }

        #[test]
        fn refuses_a_null_under_each_key() {
            for data in [
                json!({ "kind": null }),
                json!({ "kind": "string", "nullable": null }),
            ] {
                let refused = read(data.clone()).err();

                assert!(
                    refused
                        .as_deref()
                        .is_some_and(|message| message.contains("invalid type: null")),
                    "{data} should be refused for its null: {refused:?}"
                );
            }
        }

        #[test]
        fn refuses_a_key_that_it_does_not_know() {
            let refused = read(json!({ "kind": "uint32", "null": true })).err();

            assert!(
                refused.is_some(),
                "a key other than `kind` and `nullable` should be refused"
            );
        }
    }
}
