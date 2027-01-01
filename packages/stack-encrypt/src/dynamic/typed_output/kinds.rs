//! The kinds of term and of label that the dynamic output has:
//! [`DynamicTerm`] and [`DynamicLabel`].
//!
//! Each variant has the real type of its kind. So a visitor is given the
//! same type from the dynamic output as from the output of a static
//! declaration. Match terms under a
//! [`MatchConfig`](crate::index::MatchConfig) are the exception. The
//! variant [`DynamicTerm::Match`] has the type of the terms of
//! `matching()`, `MatchTerms<MatchIndex>`. A static declaration of
//! `matching().under::<C>()` gives `MatchTerms<C>`.

use recipher_aead::output::{AnyLabel, Label, MaybeTerm, OutputVisitor};

use crate::context::{TenantId, UniqueId};
use crate::dynamic::DynamicValue;
use crate::encrypt::operations::{order_value_types, OrderScheme};
use crate::encrypt::MatchIndex;
use crate::index::{EqualityTerm, MatchTerms};
use crate::target::{Ope, Ore, OreBlock};
use crate::value::{Date, Decimal, Timestamp};
use crate::{ContextPiece, IntoContext};

/// A label of the dynamic output: a kind of label, as its own type.
///
/// The value of a label in the dynamic output is a [`DynamicValue`]. A
/// visitor is given a `TenantId<DynamicValue>`, with the same key as the
/// `TenantId<u64>` of a static declaration. Its [`value`](Label::value)
/// serializes as the value of the same label of a static declaration does,
/// in every format. So a visitor that writes JSON writes `7` for the tenant
/// 7, from a `TenantId<u32>` and from a `TenantId<DynamicValue>`.
///
/// A variant is not named after the type of its label. Two items would
/// then have the same name. The compiler would write every `TenantId` and
/// `UniqueId` in a diagnostic with its full path.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum DynamicLabel {
    /// A tenant.
    Tenant(TenantId<DynamicValue>),
    /// A unique ID, such as the ID of a row.
    Unique(UniqueId<DynamicValue>),
}

impl DynamicLabel {
    /// The key of the kind of this label: `tenant_id` or `unique_id`.
    pub fn key(&self) -> &'static str {
        match self {
            Self::Tenant(_) => <TenantId<DynamicValue> as Label>::KEY,
            Self::Unique(_) => <UniqueId<DynamicValue> as Label>::KEY,
        }
    }

    /// The label under `key` with `value`, as they are in a context, or
    /// `None` when no label has that key or that value.
    pub(crate) fn from_context(key: &str, value: &ContextPiece<'static>) -> Option<Self> {
        let value = DynamicValue::new(value)?;
        if key == <TenantId<DynamicValue> as Label>::KEY {
            Some(Self::Tenant(TenantId(value)))
        } else if key == <UniqueId<DynamicValue> as Label>::KEY {
            Some(Self::Unique(UniqueId(value)))
        } else {
            None
        }
    }

    /// The key of this label and its value in a context, as decryption
    /// reads it.
    pub(crate) fn into_context(self) -> (&'static str, ContextPiece<'static>) {
        let key = self.key();
        match self {
            Self::Tenant(TenantId(value)) | Self::Unique(UniqueId(value)) => {
                (key, value.into_context())
            }
        }
    }
}

/// Each variant gives the visitor the label of its own kind.
impl AnyLabel for DynamicLabel {
    fn read_label<LEAF, VISITOR>(&self, visitor: VISITOR) -> Result<VISITOR, VISITOR::Error>
    where
        VISITOR: OutputVisitor<LEAF>,
    {
        match self {
            Self::Tenant(label) => visitor.label(label),
            Self::Unique(label) => visitor.label(label),
        }
    }
}

/// A term of the dynamic output: a kind of term, as its own type.
///
/// An order term has the type of its plaintext as a parameter. So
/// `OreTerm<String>` is one kind, and `OreTerm<u32>` another. Each order
/// scheme has one variant, with an [`OrderTerms`]. It has one variant for
/// each type that an order index takes.
///
/// Its `Debug` is the `Debug` of the term in it.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub enum DynamicTerm {
    /// The term of [`equality()`](crate::encrypt::equality()).
    Equality(EqualityTerm),
    /// The terms of [`matching()`](crate::encrypt::matching()).
    Match(MatchTerms<MatchIndex>),
    /// The term of [`ore()`](crate::encrypt::ore()).
    Ore(OrderTerms<Ore>),
    /// The term of [`ope()`](crate::encrypt::ope()).
    Ope(OrderTerms<Ope>),
    /// The term of [`ore_block()`](crate::encrypt::ore_block()).
    OreBlock(OrderTerms<OreBlock>),
}

/// Each variant gives the visitor the term of its own kind. A visitor gets
/// the real type with [`Term::downcast`](crate::output::Term::downcast), as
/// for a term of a static declaration.
impl MaybeTerm for DynamicTerm {
    fn read_term<LEAF, VISITOR>(self, visitor: VISITOR) -> Result<VISITOR, VISITOR::Error>
    where
        VISITOR: OutputVisitor<LEAF>,
    {
        match self {
            Self::Equality(term) => visitor.term(term),
            Self::Match(terms) => visitor.term(terms),
            Self::Ore(terms) => terms.read_term(visitor),
            Self::Ope(terms) => terms.read_term(visitor),
            Self::OreBlock(terms) => terms.read_term(visitor),
        }
    }
}

/// Writes [`OrderTerms`] from the list of the types that an order index
/// takes, [`order_value_types`]. The variant of each is the name of its
/// [`ValueKind`](crate::dynamic::ValueKind), so a binding maps the kind of a
/// value to its variant.
///
/// The `dynamic` feature turns on each feature that the list names. So the
/// enum has every type in the list, and does not use the `cfg` of an entry.
macro_rules! order_kinds {
    ($($(#[$gate:meta])? $variant:ident: $value:ty),* $(,)?) => {
        /// An order term of the scheme `SCHEME`, as its own type: one variant
        /// for each type that an order index takes.
        ///
        /// A visitor is given the term with its full type, such as
        /// `OreTerm<String>`, and gets it with
        /// [`downcast`](crate::output::Term::downcast). Its `Debug` is
        /// the `Debug` of the term in it.
        #[derive(Debug, Clone)]
        #[non_exhaustive]
        pub enum OrderTerms<SCHEME>
        where
            SCHEME: OrderScheme,
        {
            $(
                #[doc = concat!("The term of a `", stringify!($value), "`.")]
                $variant(SCHEME::Term<$value>),
            )*
        }

        impl<SCHEME> OrderTerms<SCHEME>
        where
            SCHEME: OrderScheme,
        {
            /// Gives `visitor` this term, as its own type.
            fn read_term<LEAF, VISITOR>(self, visitor: VISITOR) -> Result<VISITOR, VISITOR::Error>
            where
                VISITOR: OutputVisitor<LEAF>,
            {
                match self {
                    $(Self::$variant(term) => visitor.term(term),)*
                }
            }
        }
    };
}

order_value_types!(order_kinds);

#[cfg(test)]
mod tests {
    use super::*;

    mod given_a_label_in_a_context {
        use super::*;

        #[test]
        fn is_the_label_of_its_key_with_the_same_value() {
            for key in ["tenant_id", "unique_id"] {
                let label = DynamicLabel::from_context(key, &ContextPiece::U32(42));

                assert_eq!(
                    label.map(DynamicLabel::into_context),
                    Some((key, ContextPiece::U32(42))),
                    "the label should keep its key and the width of its value"
                );
            }
        }

        #[test]
        fn is_no_label_under_another_key_or_with_an_empty_value() {
            assert_eq!(
                [
                    DynamicLabel::from_context("path", &ContextPiece::U32(42)),
                    DynamicLabel::from_context("tenant_id", &ContextPiece::Unit),
                ],
                [None, None],
                "only a tenant ID and a unique ID with a value should be a label"
            );
        }
    }
}
