//! The kinds of term and of label that the dynamic output has:
//! [`DynamicTerm`] and [`DynamicLabel`].
//!
//! Each variant has the real type of its kind. So a visitor is given the
//! same type from the dynamic output as from the output of a static
//! declaration.

use recipher_aead::output::{AnyLabel, Label, MaybeTerm, OutputVisitor};

use crate::context::{TenantId, UniqueId};
use crate::dynamic::DynamicValue;
use crate::encrypt::operations::OrderScheme;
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

/// The list of the types that an order index takes. The variant of each is
/// the name of its [`ValueKind`](crate::dynamic::ValueKind), so a binding
/// maps the kind of a value to its variant.
macro_rules! order_kinds {
    ($($variant:ident: $value:ty),* $(,)?) => {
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

order_kinds!(
    Int16: i16,
    UInt16: u16,
    Int32: i32,
    UInt32: u32,
    Int64: i64,
    UInt64: u64,
    Int128: i128,
    UInt128: u128,
    Float32: f32,
    Float64: f64,
    String: String,
    Date: Date,
    Timestamp: Timestamp,
    Decimal: Decimal,
);
