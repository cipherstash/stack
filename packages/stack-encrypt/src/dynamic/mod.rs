//! Encrypting values whose type is known only at runtime.
//!
//! Everything else in this crate is typed: a target names its source type,
//! and the operations it composes are reached through bounds — `Encrypt` for
//! a ciphertext or an equality term, `AsRef<str>` for a match term. That is what makes a term a cross-language
//! contract. `34u32` encrypted into an `EqualityTerm` derives the same bytes
//! wherever it is encrypted, because `34u32` is the same value everywhere.
//!
//! An FFI binding cannot reach those bounds. Its field types arrive as wire
//! data, so there is no Rust type to name — and no dynamic value can satisfy
//! `AsRef<str>`, which is total. Something has to look at the value and pick
//! the typed operation. This module is that something, written once here
//! rather than once per language binding.
//!
//! A term is derived from anything that describes itself to vitaminc
//! ([`Encrypt`](crate::Encrypt)), walked to its one scalar: a guest
//! walks the transport frame it was handed in place, with no tree built.
//! A plaintext the engine holds is an [`OwnedFrame`](frame::OwnedFrame),
//! vitaminc's: one value as its transport frame, in a buffer wiped when it
//! drops. A record's source is
//! walked once and split into one frame per field; a field is sealed and
//! indexed by walking its frame into the encrypting sink and the term
//! derivers; and a record opens straight into a frame (a value describes
//! itself once, and sinks consume it). A binding's control
//! data (a plan, a context, query statistics) is read from its frame by
//! serde (`recipher_frame::serde`) into a typed message, with no tree
//! built.
//!
//! # What is here
//!
//! * [`context`](context()) — a frame read as an encryption context.
//! * [`frame::OwnedFrame`] — the engine's plaintext for a value whose type
//!   is known only at run time: vitaminc's, re-exported with the rest of the
//!   frame.
//! * [`value`] — encrypts one value in a frame as one
//!   [`SealedValue`](crate::SealedValue), and decrypts it again.
//!   [`KeysetCipher::encrypt`](crate::KeysetCipher::encrypt) and
//!   [`KeysetCipher::decrypt`](crate::KeysetCipher::decrypt) do the same for
//!   a value of a Rust type.
//! * [`term`](term()) — one index term for a value, derived at the one
//!   scalar it is walked to.
//! * [`DynamicDeclaration`] — a declaration that is read from data: a
//!   ciphertext, a passthrough, a sequence, or a record. A test can write a
//!   static declaration as this data, with the `test-support` feature.
//! * [`write_transport`] and [`DynamicDeclaration::read_transport`]: the
//!   typed output of a declaration as transport bytes, and back. A language
//!   SDK sends an output to its language in these bytes.
//! * [`record`] — a [`Plan`] for a record, *lowered* into the
//!   combinators in [`target`](crate::target) and run by the engine. The
//!   derive composes the same combinators. So a record written from any
//!   language is the same bytes. The one step that stays dynamic is
//!   dispatching a value whose type is known only at run time to the typed
//!   term operation, which [`IndexSpec`](crate::target::IndexSpec)'s `Index` impls do.
//! * [`read_json`] and [`json_frame`] — a `json` field's document, from
//!   the JSON text a binding hands over and back to it.
//! * [`TargetResolver`] — the EQL types a build holds, installed by the host
//!   that links them, so a plan field may name one as its target and the
//!   lowering runs that type's own plan in the same request; [`NoTargets`]
//!   is the build without them.
//! * [`TermBytes`] — the term a field lowered from data derives, as its
//!   frozen bytes. Such a field's plaintext is an [`OwnedFrame`](frame::OwnedFrame).
//! * [`query_term`], [`verify`] and [`target_limit`] — a query named by
//!   operator ([`Op`]) on a plan field, and a probabilistic term's two
//!   questions, over a page of decrypted values and over [`Stats`](crate::op::Stats),
//!   and [`field_operators`], the operators a plan field answers, for a
//!   generator to ask before the program runs.
//! * [`CipherRef`](crate::CipherRef) — the cipher that a decrypt
//!   operation runs through. Pass `&cipher`, or pass `&keyset` to limit
//!   the operation to one keyset.
//!
//! # What is not here
//!
//! Encrypting a whole value as a tree of leaves is not here. An
//! [`OwnedFrame`](frame::OwnedFrame) implements `Encrypt` already, like any
//! source. So `keyset.encrypt_tree(value, aad)` encrypts it, and needs
//! nothing from this module. [`value`] encrypts one scalar as one opaque
//! ciphertext. That is a different stored form.
//!
//! A second executor is not here either: nothing in this module calls the
//! term functions or the seal path to produce a record. When a data plan
//! needs a capability that the combinators lack, add it to the combinators,
//! once.
//!
//! # Stability
//!
//! The output keys this module spells (`"c"`, `"eq"`, `"match"`, `"ore"`,
//! `"ope"`, `"passthrough"`) are **wire format**, not just API: they are map
//! keys in stored ciphertext, so a row written under one spelling is read
//! under the same spelling or not at all. They are fixed here so that
//! bindings in different languages agree on them by construction rather
//! than by each re-deriving them. Their long-term home is beside vitaminc's
//! frozen tag table, which already owns this class of constant.
//!
//! A plan field's `"type"` names (`"int64"`, `"string"`, …) are wire format
//! in the same way: a binding spells them, and a stored row opens only under
//! the type it was sealed as. A declared type is a [`ValueKind`], whose
//! names are frozen. What a kind means to an index ([`admits`]) and to a
//! query value ([`read`]) is stated over it; the bytes are vitaminc's, from
//! the tagged leaf a value of the kind seals as ([`record`]). Every field with a term output declares one;
//! a plan whose indexed field has none is refused when it is built
//! ([`Error::UntypedIndex`], naming the field).
//!
//! For the same reason the enums that spell them — [`Output`],
//! [`IndexSpec`](crate::target::IndexSpec) and [`ValueKind`] — are *not* `#[non_exhaustive]`, against this workspace's
//! usual rule for public enums: a new output is a wire-format addition every
//! binding has to be taught, and an exhaustive match is how the compiler
//! tells a binding author that.
mod context;
mod declaration;
mod json;
mod json_query;
mod kind;
mod label;
mod one_or_many;
mod query;
pub mod record;

/// How to build a language integration on this module: the binding, what
/// crosses it, the operations, the plan grammar, plaintext hygiene, keys and
/// authentication, errors, versioning, one integer traced end to end with
/// its real bytes, and a checklist built on the conformance suite. The Go
/// SDK is the reference.
pub mod guide {
    #![doc = include_str!("../../docs/language-integration.md")]
}
pub(crate) mod serde;
mod target;
mod term;
#[cfg(test)]
mod test_frame;
mod transport;
mod typed_output;
pub mod value;

/// The document a `json` field's value holds, as [`read_json`] returns it:
/// [`crate::index::json::JsonPlaintext`], named here for a binding that reaches
/// the engine through this module.
pub use crate::index::json::JsonPlaintext;
pub use context::{borrowed, context};
#[cfg(feature = "test-support")]
pub(crate) use declaration::DynamicIndex;
#[doc(hidden)]
pub use declaration::LabelForm;
#[cfg(feature = "test-support")]
pub use declaration::NotDynamic;
pub use declaration::{
    DynamicCiphertext, DynamicDeclaration, DynamicGivenValues, DynamicPassthrough, DynamicRecord,
    DynamicSequence, DynamicValue, GivenError, PathError,
};
pub use json::{json_frame, read_json, JsonValueError};
pub use kind::{admits, not_admitted, read};
pub use label::IntoLabel;
pub use query::{
    check_json_open, check_query, field_operators, json_open, query_term, target_limit, verify,
    Fidelity, Op, Operand, OperatorEntry, QueryTerm,
};
/// The value kinds, the type a plan field declares in its `"type"` key:
/// vitaminc's. A kind's names are frozen wire format; see [`admits`] and
/// [`read`] for what a kind means to this engine.
pub use recipher_aead::plaintext::{ParseValueKindError, ValueKind};
pub use record::planned::{DynamicQuery, FieldHandle, Planned, QueryPlan, QueryValue};
pub use record::{FieldPlan, NullMode, Output, Plan};
pub use target::{NoTargets, TargetDescriptor, TargetError, TargetOptions, TargetResolver};
pub(crate) use term::TokenizerWire;
pub use term::{term, TermBytes};
pub use transport::write_transport;
pub use typed_output::{DynamicEncrypted, DynamicLabel, DynamicOutput, DynamicTerm, OrderTerms};

/// vitaminc's value model, the sinks and scalar types a value describes
/// itself through. A binding implements [`Encrypt`](crate::Encrypt) for its
/// own values with it, as [`read`] takes them. Re-exported so a binding
/// builds against the vitaminc this crate does. Two versions of vitaminc in
/// one build do not fail loudly: an [`OwnedFrame`](frame::OwnedFrame) stops
/// meeting the other version's `Decrypt` bound.
pub use recipher_aead::plaintext;
/// vitaminc's transport frame and ciphertext codec (`recipher-frame`,
/// with its `serde` module): the bytes a binding hands this module, and the
/// codec its ciphertexts cross in. Re-exported for the same reason as
/// [`plaintext`].
pub use recipher_frame as frame;

/// Bytes, written as a frame's bytes leaf rather than a list of integers.
struct WireBytes<'a>(&'a [u8]);

impl ::serde::Serialize for WireBytes<'_> {
    fn serialize<S: ::serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_bytes(self.0)
    }
}

pub use crate::error::refusal::{Error, Found, Reason};
