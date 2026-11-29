//! `SchemaVersion` with no version named is v3, as the released type was.
//!
//! The type is generic over the wire version, and Rust does not apply a
//! default const parameter in an expression. These calls name no version,
//! so each one compiles only if the crate picks v3 for it.

use eql_bindings::SchemaVersion;

#[test]
fn plain_current_is_v3() {
    let v = SchemaVersion::CURRENT;
    assert_eq!(v.get(), 3);
    assert_eq!(v, eql_bindings::v3::SchemaVersion::CURRENT);
}

#[test]
fn plain_default_is_v3() {
    let v = SchemaVersion::default();
    assert_eq!(v.get(), 3);
}

#[test]
fn default_of_another_version_is_that_version() {
    let v: SchemaVersion<4> = Default::default();
    assert_eq!(v.get(), 4);
    assert_eq!(SchemaVersion::<4>::default().get(), 4);
}

#[cfg(feature = "stack-encrypt")]
#[test]
fn v4_default_is_v4() {
    assert_eq!(eql_bindings::v4::SchemaVersion::default().get(), 4);
}

#[test]
fn plain_type_reads_only_v3() {
    let v: SchemaVersion = serde_json::from_str("3").expect("3 is v3");
    assert_eq!(v, SchemaVersion::CURRENT);
    assert!(serde_json::from_str::<SchemaVersion>("4").is_err());
    let v4: SchemaVersion<4> = serde_json::from_str("4").expect("4 is v4");
    assert_eq!(v4.get(), 4);
}
