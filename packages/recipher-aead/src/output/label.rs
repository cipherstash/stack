//! Labels: the kinds of label, and the lists of labels that one encrypted
//! value or one [`UnderContext`](crate::output::UnderContext) has.
//!
//! A label is a part of the encryption context that is stored in the clear
//! beside the ciphertext, such as the tenant of a row. The engine gives each
//! encrypted value its labels, and an [`OutputVisitor`] is given each label
//! in turn.

use serde::{Deserializer, Serialize};

use super::hlist::{HCons, HNil};
use super::visitor::OutputVisitor;

/// A kind of label: a part of the encryption context that is stored in the
/// clear, such as the tenant of a row.
///
/// Each kind is its own type. A new kind is one impl of this trait. This
/// crate names no kind: the engine names them. A label is not encrypted and
/// not authenticated. An [`OutputVisitor`] decides how a label is stored:
/// it is given the label as its own type, and it picks the encoding of the
/// value.
///
/// Every `Label` is also an [`AnyLabel`], so it can be an item of either
/// kind of [`LabelList`].
///
/// ```
/// use recipher_aead::output::Label;
///
/// struct TenantId(u64);
///
/// impl Label for TenantId {
///     const KEY: &'static str = "tenant_id";
///     type Value = u64;
///
///     fn value(&self) -> &u64 {
///         &self.0
///     }
/// }
///
/// let label = TenantId(42);
/// let json = serde_json::to_string(label.value()).expect("a number writes as JSON");
/// assert_eq!((TenantId::KEY, json.as_str()), ("tenant_id", "42"), "the label should give its key and value");
/// ```
pub trait Label {
    /// The name of this kind of label, such as `tenant_id`.
    const KEY: &'static str;

    /// The type of the value of this kind of label, such as `u64` for a
    /// tenant id.
    type Value: Serialize + ?Sized;

    /// Returns the value of the label.
    fn value(&self) -> &Self::Value;
}

/// A kind of label that is read back from the form that a visitor stored
/// its value in: the way back of [`Label::value`].
///
/// A visitor stores a label of an output in a form of its own, such as the
/// JSON number `42` for the tenant 42. The program that opens the stored
/// value needs the label back, as its own type. The kind of label
/// implements this trait, and the stored form calls `deserialize_label`
/// on the form it wrote. A form of another type is refused, such as text
/// for a label of a `u64`.
///
/// ```
/// use recipher_aead::output::{DeserializeLabel, Label};
/// use serde::{Deserialize, Deserializer};
///
/// #[derive(Debug, PartialEq)]
/// struct TenantId(u64);
///
/// impl Label for TenantId {
///     const KEY: &'static str = "tenant_id";
///     type Value = u64;
///
///     fn value(&self) -> &u64 {
///         &self.0
///     }
/// }
///
/// impl DeserializeLabel for TenantId {
///     fn deserialize_label<'de, DESERIALIZER: Deserializer<'de>>(
///         deserializer: DESERIALIZER,
///     ) -> Result<Self, DESERIALIZER::Error> {
///         u64::deserialize(deserializer).map(TenantId)
///     }
/// }
///
/// let stored = serde_json::to_value(TenantId(42).value()).expect("a number writes as JSON");
/// let read = TenantId::deserialize_label(&stored).expect("the label should read back");
/// assert_eq!(read, TenantId(42), "the label should be the one that was stored");
/// assert!(TenantId::deserialize_label(&serde_json::json!("acme")).is_err(), "text should be refused");
/// ```
pub trait DeserializeLabel: Label + Sized {
    /// Reads the label from the form of its value.
    ///
    /// # Errors
    ///
    /// Returns the error of `deserializer` when the form is not a value of
    /// the type of the label.
    fn deserialize_label<'de, DESERIALIZER>(
        deserializer: DESERIALIZER,
    ) -> Result<Self, DESERIALIZER::Error>
    where
        DESERIALIZER: Deserializer<'de>;
}

/// The labels of one encrypted value, or of one
/// [`UnderContext`](crate::output::UnderContext).
///
/// The labels can be a list of kinds known when the code is compiled. They
/// can also be a `Vec` that is filled when the code runs.
///
/// Either list has items of an [`AnyLabel`] type: a [`Label`] type, or an
/// enum of kinds. An [`OutputVisitor`] is given each label in the order of
/// the list, and the same calls for either list.
///
/// A label is borrowed, because one label of an `UnderContext` applies to
/// every encrypted value inside it.
///
/// ```
/// use recipher_aead::output::{list, HList, Label, LabelList};
///
/// struct TenantId(u64);
///
/// impl Label for TenantId {
///     const KEY: &'static str = "tenant_id";
///     type Value = u64;
///
///     fn value(&self) -> &u64 {
///         &self.0
///     }
/// }
///
/// fn has_labels<LABELS: LabelList>(_: &LABELS) {}
///
/// let labels: HList![TenantId] = list![TenantId(42)];
/// has_labels(&labels);
/// ```
pub trait LabelList {
    /// Gives `visitor` each label, in the order of the list.
    ///
    /// # Errors
    ///
    /// Returns the first error that the visitor returns. No later label is
    /// given to the visitor.
    fn read_labels<LEAF, VISITOR: OutputVisitor<LEAF>>(
        &self,
        visitor: VISITOR,
    ) -> Result<VISITOR, VISITOR::Error>;
}

impl LabelList for HNil {
    fn read_labels<LEAF, VISITOR: OutputVisitor<LEAF>>(
        &self,
        visitor: VISITOR,
    ) -> Result<VISITOR, VISITOR::Error> {
        Ok(visitor)
    }
}

impl<LABEL: AnyLabel, REST: LabelList> LabelList for HCons<LABEL, REST> {
    fn read_labels<LEAF, VISITOR: OutputVisitor<LEAF>>(
        &self,
        visitor: VISITOR,
    ) -> Result<VISITOR, VISITOR::Error> {
        self.1.read_labels(self.0.read_label(visitor)?)
    }
}

impl<LABEL: AnyLabel> LabelList for Vec<LABEL> {
    fn read_labels<LEAF, VISITOR: OutputVisitor<LEAF>>(
        &self,
        visitor: VISITOR,
    ) -> Result<VISITOR, VISITOR::Error> {
        self.iter()
            .try_fold(visitor, |visitor, label| label.read_label(visitor))
    }
}

/// One item of a list of labels: a label, or a label whose kind is chosen
/// when the code runs.
///
/// Every [`Label`] is an `AnyLabel`: it gives the visitor itself.
///
/// A label whose kind is chosen when the code runs is an enum. The crate
/// that has the kinds implements this trait for the enum, with one variant
/// for each kind. Each variant gives the visitor the label of its own kind,
/// so the visitor is given the same type as from a list of kinds. A `Vec` of
/// the enum is a [`LabelList`].
///
/// ```
/// use recipher_aead::output::{AnyLabel, Label, LabelList, OutputVisitor};
///
/// struct TenantId(u64);
///
/// impl Label for TenantId {
///     const KEY: &'static str = "tenant_id";
///     type Value = u64;
///
///     fn value(&self) -> &u64 {
///         &self.0
///     }
/// }
///
/// enum DynamicLabel {
///     TenantId(TenantId),
/// }
///
/// impl AnyLabel for DynamicLabel {
///     fn read_label<LEAF, VISITOR: OutputVisitor<LEAF>>(
///         &self,
///         visitor: VISITOR,
///     ) -> Result<VISITOR, VISITOR::Error> {
///         match self {
///             Self::TenantId(label) => visitor.label(label),
///         }
///     }
/// }
///
/// fn has_labels<LABELS: LabelList>(_: &LABELS) {}
///
/// has_labels(&vec![DynamicLabel::TenantId(TenantId(42))]);
/// has_labels(&vec![TenantId(7), TenantId(8)]);
/// ```
pub trait AnyLabel {
    /// Gives `visitor` this label, as its own kind.
    ///
    /// # Errors
    ///
    /// Returns the error that the visitor returns.
    fn read_label<LEAF, VISITOR: OutputVisitor<LEAF>>(
        &self,
        visitor: VISITOR,
    ) -> Result<VISITOR, VISITOR::Error>;
}

impl<LABEL: Label> AnyLabel for LABEL {
    fn read_label<LEAF, VISITOR: OutputVisitor<LEAF>>(
        &self,
        visitor: VISITOR,
    ) -> Result<VISITOR, VISITOR::Error> {
        visitor.label(self)
    }
}
