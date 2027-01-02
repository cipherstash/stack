//! The contexts a target declares, and the parts a caller supplies.
//!
//! Every part of a context is a **scope** or a **binding**. The declaration
//! supplies the first scopes: the record's name, then the field's name. The
//! caller supplies the rest.
//!
//! - The **query context** is all the scopes: the declared ones, then the
//!   caller's. Search terms derive under it. A query supplies the same
//!   scopes, and matches every row stored under the same query context.
//! - The **stored context** is the query context followed by the bindings.
//!   The data key and the AAD derive under it. A binding ties a ciphertext
//!   to one row, such as a row ID. A query does not know it, so a binding
//!   does not narrow a query.
//!
//! The kind of a part is not in any derivation. Only the values and their
//! order are. So a record with no binding stores exactly the bytes it
//! stored before bindings existed.
//!
//! A caller passes its parts as [`Scope::new(..)`](Scope::new),
//! [`Bind::new(..)`](Bind::new), or [`Scope::new(..).bind(..)`](Scope::bind).
//! A declaration lists the parts the caller must supply, with kind and
//! type, as its context input: `RequiredContext<Parts<Scope<u64>, Bind<u128>>>`
//! for a tenant scope and a row binding. A part the declaration does not
//! list does not compile.
//!
//! The types here are the core-owned ones: each holds the parts view of a
//! context, the one tree both the AEAD and the PRF encode from, so the
//! structured identity of its descriptor survives the trip into a boxed
//! operation description. A record that stores its own identifier declares
//! `NonEmpty<T>` instead.

// `legacy` has the context types of the combinators in `target` and of the
// plan in `dynamic`. A declaration in `encrypt` uses `outer`, `path`,
// `partition` and `bind`, and none of the types in `legacy`.
pub mod bind;
pub mod descriptor;
pub mod display;
mod from_field;
mod given;
mod label;
mod legacy;
pub(crate) mod named;
mod outer;
pub mod partition;
mod path;
#[cfg(feature = "testing")]
pub mod testing;

pub use bind::{IntoBind, UniqueId};
#[cfg(feature = "dynamic")]
pub(crate) use from_field::passthrough_field;
pub use from_field::{from_field, FromField};
pub(crate) use from_field::{FieldValue, FieldValues};
#[doc(hidden)]
pub use from_field::{ForAnOnlyField, NotReadFromAField, PartOf, ReadFromAField};
pub(crate) use given::OnceInferred;
pub use given::{
    given, AtMostFour, BindToGive, Given, GivenComponents, GivenValues, NothingGiven,
    PartitionToGive, TakesBinds, TakesPartitions,
};
#[cfg(feature = "dynamic")]
pub(crate) use label::LABEL;
pub(crate) use label::{frame_of, value_in};
#[cfg(feature = "fuzz")]
#[doc(hidden)]
pub use label::{fuzz_frame_of, fuzz_value_in};
pub use label::{label, Label, LabelValue, LabelValueFromForm, Labelled};
pub use legacy::*;
pub use outer::OuterContext;
pub use partition::{IntoPartition, TenantId};
#[cfg(feature = "dynamic")]
pub use path::SegmentError;
#[cfg(feature = "dynamic")]
pub(crate) use path::{labelled_segment_preceding, segment_preceding, PATH};
pub use path::{IntoPath, PathSegment};
