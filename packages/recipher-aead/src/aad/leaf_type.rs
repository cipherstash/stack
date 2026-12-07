//! Binding an expected leaf type into the AAD.
//!
//! [`LeafTypeAad`] is for a **schema-aware** caller, one that already knows
//! what type a field must hold. It binds that expectation into the AAD at
//! both ends, so a ciphertext of the wrong type fails authentication before
//! any plaintext is released. A type confusion becomes an ordinary AEAD
//! failure.
//!
//! Binding is opt-in, and stays so. If every leaf's type were bound by
//! default, a reader would need the type to open the data: a JavaScript or
//! Go reader with no schema, which decodes whatever the leaf's tag says,
//! could no longer open rows a Rust writer sealed. Self-describing data
//! that any binding can read is the default; a caller that holds a schema
//! on both sides adds this binding on top.
//!
//! The self-describing path never binds it. A sealed leaf carries its own
//! tag inside the AEAD, which is knowable only *after* decryption; AAD must
//! be known *before*, so it can only carry an expectation the caller
//! already holds. The two are complementary: the inner tag makes a value
//! self-describing, and this binding lets a schema enforce a type up front.
//!
//! The expectation a schema holds is "this column is a date", not "this
//! column is an int", so what is bound is the physical kind **and** the
//! logical id. An int's width is not part of it: width is a hint end to
//! end, and a column of `i32`s and a column of `i64`s are both int columns.
//! The logical type's parameter is not bound either: a decimal's scale
//! varies from value to value within one column, and binding it would
//! refuse `1.50` next to `1.5`. The parameter is still validated after
//! opening, by [`Logical::admits`](crate::plaintext::Logical::admits).
//!
//! A known logical type is stored as exactly one kind, so
//! [`LeafTypeAad::logical`] derives the kind from it rather than taking
//! one: a pair that disagrees, such as text bound as a date, cannot be
//! written, and a column with a logical type has one binding, not one per
//! kind a caller might pick. Only for a logical id this build does not know
//! ([`LeafTypeAad::unknown`]) does the caller name the kind, since nothing
//! here can know it.
//!
//! The binding is a declaration, not a check. Nothing compares it with the
//! value being sealed, so a writer that binds a date and seals text has
//! made a ciphertext that opens, as text, under the date binding and under
//! nothing else. What the binding authenticates is that writer and reader
//! agree on the type; what the value is, the leaf's own tag says.

use std::borrow::Cow;

use crate::plaintext::kinds::id;
use crate::{ContextPiece, IntoContext, Kind, KnownLogical, UnknownLogicalId};

/// Domain-separation label for the leaf-type binding. Leading the list
/// keeps the context disjoint from a caller binding `(base, kind, id)` as a
/// list of its own. Replaces `vitaminc/aead-value/leaf-type/v1`, which
/// bound the leaf tag alone; a ciphertext bound under that label does not
/// open under this one.
const LEAF_TYPE_DOMAIN: &[u8] = b"vitaminc/aead/leaf-type/v2";

/// A context that binds an expected leaf type onto a base context.
///
/// Built on a base context (anything implementing [`IntoContext`],
/// typically the caller's schema context) by one of three constructors,
/// one per shape of column:
///
/// - [`physical`](Self::physical): a [`Kind`] with no logical type;
/// - [`logical`](Self::logical): a [`KnownLogical`], over the one kind it is
///   stored as;
/// - [`unknown`](Self::unknown): an [`UnknownLogicalId`] from a newer build,
///   over a kind the caller names.
///
/// None takes a logical type's parameter, which is never bound, and none
/// can pair a known logical type with a kind it is not stored as, so there
/// is nothing to check and nothing to fail.
///
/// As a context it is the four-part list `(domain, base, kind, id)`, with
/// the base's own parts intact, the kind's wire byte as a `u8` leaf and
/// the id as a `u8` leaf, `0` for no logical type. The same binding must
/// be supplied on decrypt or authentication fails.
///
/// ```
/// use recipher_aead::{Kind, KnownLogical, LeafTypeAad, UnknownLogicalId};
///
/// // A column of plain integers, of any width.
/// let age = LeafTypeAad::physical(("users", "age"), Kind::Int);
/// // A column of dates, bound over int, the kind a date is stored as.
/// let signed_up = LeafTypeAad::logical(("users", "signed_up"), KnownLogical::Date);
/// // A column of decimals, of any scale.
/// let price = LeafTypeAad::logical(("orders", "price"), KnownLogical::Decimal);
/// // A column whose logical type is newer than this build.
/// let id = UnknownLogicalId::new(200).expect("above the last known id");
/// let future = LeafTypeAad::unknown(("orders", "eta"), Kind::Int, id);
/// ```
///
/// A schema that stores each column's kind and logical id, as a
/// cross-language one does, picks the constructor from the id:
///
/// ```
/// use recipher_aead::{Kind, KnownLogical, LeafTypeAad, UnknownLogicalId};
///
/// fn column(name: &str, kind: Kind, logical_id: u8) -> LeafTypeAad<'_> {
///     if let Some(known) = KnownLogical::from_id(logical_id) {
///         // A known logical type brings its own kind.
///         LeafTypeAad::logical(name, known)
///     } else if let Some(unknown) = UnknownLogicalId::new(logical_id) {
///         LeafTypeAad::unknown(name, kind, unknown)
///     } else {
///         LeafTypeAad::physical(name, kind)
///     }
/// }
/// # let _ = column("price", Kind::Int, 4);
/// ```
///
/// The binding is associated data, not a secret, so it is `Debug` and
/// `Clone`: a caller can keep one per column and clone it for each row.
#[derive(Clone, Debug)]
pub struct LeafTypeAad<'a> {
    base: ContextPiece<'a>,
    kind: Kind,
    id: u8,
}

impl<'a> LeafTypeAad<'a> {
    /// Bind `kind`, with no logical type, as the expected leaf type onto
    /// `base`: a column of plain values of that kind.
    pub fn physical(base: impl IntoContext<'a>, kind: Kind) -> Self {
        Self::bind(base, kind, id::NONE)
    }

    /// Bind `logical`, over the kind it is stored as
    /// ([`KnownLogical::kind`]), as the expected leaf type onto `base`: a
    /// column of that logical type, whatever each value's parameter, such
    /// as a decimal's scale or a timestamp's unit.
    pub fn logical(base: impl IntoContext<'a>, logical: KnownLogical) -> Self {
        Self::bind(base, logical.kind(), logical.id())
    }

    /// Bind the logical id `logical`, from a build newer than this one,
    /// over `kind` as the expected leaf type onto `base`. This build cannot
    /// know what kind that logical type is stored as, so the caller names
    /// it; it must be the kind the newer build derives, or the two do not
    /// agree on the binding.
    pub fn unknown(base: impl IntoContext<'a>, kind: Kind, logical: UnknownLogicalId) -> Self {
        Self::bind(base, kind, logical.get())
    }

    fn bind(base: impl IntoContext<'a>, kind: Kind, id: u8) -> Self {
        Self {
            base: base.into_context(),
            kind,
            id,
        }
    }
}

impl<'a> IntoContext<'a> for LeafTypeAad<'a> {
    fn into_context(self) -> ContextPiece<'a> {
        ContextPiece::List(vec![
            ContextPiece::Bytes(Cow::Borrowed(LEAF_TYPE_DOMAIN)),
            self.base,
            ContextPiece::U8(self.kind.to_wire()),
            ContextPiece::U8(self.id),
        ])
    }
}

#[cfg(test)]
mod tests;
