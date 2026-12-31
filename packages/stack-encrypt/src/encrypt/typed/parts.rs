//! What each part of a declaration adds to a typed output: a labelled
//! path segment, a label, or nothing.
//!
//! In the example of
//! [`TypedEncryptCall`](crate::encrypt::TypedEncryptCall#a-typed-call-step-by-step),
//! the segment `users` adds nothing, because it is not a label. The partition
//! adds the label `TenantId(42)`. The bind adds the label `UniqueId(7)`, from
//! the value that the caller gave.

use recipher_aead::output::{Encrypted, HCons, HNil};

use recipher_aead::Decrypt;

use crate::context::{
    FieldValues, FromField, Given, IntoPath, LabelValue, Labelled, PathSegment, TenantId, UniqueId,
};
use crate::output::Label;
use crate::{ContextPiece, Error, IntoContext, IntoNonEmpty};

/// A path segment, and what it adds to the path that a typed output
/// stores.
///
/// A segment is in the context in either case. A labelled segment, such as
/// `label(segment!("users"))`, is also stored with the output.
///
/// In the example of
/// [`TypedEncryptCall`](crate::encrypt::TypedEncryptCall#a-typed-call-step-by-step),
/// `segment!("users")` is not a label, so the stored path is empty.
///
/// The path adapter uses it to add the segment to the `PATH` list of the
/// [`EnclosingContext`](super::EnclosingContext). So the output type says
/// whether the output stores a path.
pub trait PathLabels: IntoPath {
    /// The list of the segments that the output stores: the segment when
    /// it is a label, or nothing.
    type Segments;

    /// The segments that the output stores.
    fn labelled_segments(&self) -> Self::Segments;
}

/// A segment that is not a label is in the context only.
impl PathLabels for PathSegment {
    type Segments = HNil;

    fn labelled_segments(&self) -> HNil {
        HNil
    }
}

/// A labelled segment is stored with the output.
impl PathLabels for Labelled<PathSegment> {
    type Segments = HCons<PathSegment, HNil>;

    fn labelled_segments(&self) -> Self::Segments {
        HCons(self.0, HNil)
    }
}

/// A list of labelled path segments, as the path that an output stores.
///
/// The ciphertext calls it on the `PATH` list of its
/// [`EnclosingContext`](super::EnclosingContext), to build the stored
/// [`Path`](crate::output::Path) of its output. For the declaration
/// `ciphertext().of::<String>().path(label(segment!("users"))).path(label(segment!("email")))`,
/// the stored path is `users`, then `email`. In the example of
/// [`TypedEncryptCall`](crate::encrypt::TypedEncryptCall#a-typed-call-step-by-step),
/// the list is empty, so the stored path is empty.
pub trait IntoStoredPath {
    /// Each segment, outermost first.
    fn into_stored_segments(self) -> Vec<crate::output::PathSegment>;

    /// The path that the output stores.
    fn into_stored_path(self) -> crate::output::Path
    where
        Self: Sized,
    {
        crate::output::Path::from_segments(self.into_stored_segments())
    }

    /// `output` with these segments before every segment of its path. A
    /// field alone puts the path of its record before the path of the
    /// field.
    fn preceding<CIPHERTEXT, TERMS, LABELS>(
        self,
        output: Encrypted<CIPHERTEXT, TERMS, LABELS>,
    ) -> Encrypted<CIPHERTEXT, TERMS, LABELS>
    where
        Self: Sized,
    {
        let (ciphertext, own, terms, labels) = output.into_parts();
        let mut path = self.into_stored_segments();
        path.extend(own.into_segments());
        Encrypted::from_parts(
            ciphertext,
            crate::output::Path::from_segments(path),
            terms,
            labels,
        )
    }
}

impl IntoStoredPath for HNil {
    fn into_stored_segments(self) -> Vec<crate::output::PathSegment> {
        Vec::new()
    }
}

impl<REST> IntoStoredPath for HCons<PathSegment, REST>
where
    REST: IntoStoredPath,
{
    fn into_stored_segments(self) -> Vec<crate::output::PathSegment> {
        let HCons(segment, rest) = self;
        std::iter::once(segment.into_output_segment())
            .chain(rest.into_stored_segments())
            .collect()
    }
}

/// A partition or a bind, and the labels that it adds to a typed output.
///
/// A partition or a bind that is a label adds the type of its value. One that
/// is not a label adds nothing. In the example of
/// [`TypedEncryptCall`](crate::encrypt::TypedEncryptCall#a-typed-call-step-by-step),
/// `label(TenantId(42u64))` adds `HList![TenantId<u64>]`, and
/// `label(given::<UniqueId<u64>>())` adds `HList![UniqueId<u64>]`.
///
/// The adapters use it to build the `LABELS` list of the
/// [`EnclosingContext`](super::EnclosingContext), so the output type lists
/// each label.
pub trait OutputLabels {
    /// The list of the labels: the kind of the value when it is a label,
    /// or nothing.
    type Labels;

    /// The list of the labels that a typed decrypt call must expect.
    ///
    /// Each kind of label says what it needs from the decrypt call. A
    /// `TenantId` or a `UniqueId` that the caller gives at encryption needs
    /// a value from the caller, with
    /// [`expect`](crate::decrypt::TypedDecryptCall::expect). So
    /// `label(given::<TenantId<u64>>())` adds `HList![TenantId<u64>]`. A
    /// label whose value is in the declaration adds nothing, because the
    /// call compares it with that value. A partition or a bind that is not
    /// a label adds nothing.
    ///
    /// The adapters build the list of the declaration from it, in
    /// [`DecryptOutputFold::Expected`](super::DecryptOutputFold::Expected).
    type Expected;
}

/// A partition or a bind, and what it takes from the given values of a
/// typed call.
///
/// `VALUES` is the list of the given values that no adapter outside has
/// taken. A given partition or bind takes the first one, and leaves the
/// rest to the adapters inside. A partition or a bind with a value in the
/// declaration takes nothing.
///
/// In the example of
/// [`TypedEncryptCall`](crate::encrypt::TypedEncryptCall#a-typed-call-step-by-step),
/// the bind is given `VALUES = (UniqueId<u64>, ())`, with the value 7. The bind
/// takes `UniqueId(7)`, and leaves `()`. The partition has the value 42 in the
/// declaration, so it takes nothing.
///
/// Each adapter calls it as it folds, so the values reach the adapters in
/// the order of the declaration, as their own types.
///
/// A partition or a bind read from a field takes its value as a given one
/// does. Only a record puts that value in the list.
pub trait TakesGiven<VALUES>: OutputLabels {
    /// The list of the given values that are left for the adapters inside.
    type Rest;

    /// The component of the context, the labels for the output, and the
    /// values that are left.
    fn take_given(self, values: VALUES) -> (ContextPiece<'static>, Self::Labels, Self::Rest);
}

/// The four forms of a kind of partition or bind: the value in the
/// declaration, a given value, and a label of each. A label needs `Clone`,
/// because its value goes into the context and into the output. A typed
/// decrypt call must expect the label that the caller gives.
macro_rules! a_kind_takes_given_values {
    ($kind:ident) => {
        impl<VALUE> OutputLabels for $kind<VALUE> {
            type Labels = HNil;
            type Expected = HNil;
        }

        impl<'c, VALUE, VALUES> TakesGiven<VALUES> for $kind<VALUE>
        where
            VALUE: IntoNonEmpty,
            VALUE::Value: IntoContext<'c>,
        {
            type Rest = VALUES;

            fn take_given(self, values: VALUES) -> (ContextPiece<'static>, HNil, VALUES) {
                (self.into_component(), HNil, values)
            }
        }

        impl<VALUE> OutputLabels for Given<$kind<VALUE>> {
            type Labels = HNil;
            type Expected = HNil;
        }

        impl<VALUE, REST> TakesGiven<($kind<VALUE>, REST)> for Given<$kind<VALUE>>
        where
            $kind<VALUE>: IntoContext<'static>,
        {
            type Rest = REST;

            fn take_given(
                self,
                values: ($kind<VALUE>, REST),
            ) -> (ContextPiece<'static>, HNil, REST) {
                let (value, rest) = values;
                (value.into_context(), HNil, rest)
            }
        }

        impl<VALUE> OutputLabels for Labelled<$kind<VALUE>> {
            type Labels = HCons<$kind<VALUE>, HNil>;
            type Expected = HNil;
        }

        impl<'c, VALUE, VALUES> TakesGiven<VALUES> for Labelled<$kind<VALUE>>
        where
            VALUE: IntoNonEmpty + Clone,
            VALUE::Value: IntoContext<'c>,
        {
            type Rest = VALUES;

            fn take_given(self, values: VALUES) -> (ContextPiece<'static>, Self::Labels, VALUES) {
                let Labelled(label) = self;
                (label.clone().into_component(), HCons(label, HNil), values)
            }
        }

        impl<VALUE> OutputLabels for Labelled<Given<$kind<VALUE>>> {
            type Labels = HCons<$kind<VALUE>, HNil>;
            type Expected = HCons<$kind<VALUE>, HNil>;
        }

        impl<VALUE, REST> TakesGiven<($kind<VALUE>, REST)> for Labelled<Given<$kind<VALUE>>>
        where
            VALUE: Clone,
            $kind<VALUE>: IntoContext<'static>,
        {
            type Rest = REST;

            fn take_given(
                self,
                values: ($kind<VALUE>, REST),
            ) -> (ContextPiece<'static>, Self::Labels, REST) {
                let (label, rest) = values;
                (label.clone().into_context(), HCons(label, HNil), rest)
            }
        }
    };
}

a_kind_takes_given_values!(TenantId);
a_kind_takes_given_values!(UniqueId);

/// A tenant read from a field adds no label. A typed decrypt call expects
/// the tenant: the record compares it with the field of each stored record.
impl<VALUE> OutputLabels for FromField<TenantId<VALUE>> {
    type Labels = HNil;
    type Expected = HCons<TenantId<VALUE>, HNil>;
}

/// A labelled one adds its kind, and a typed decrypt call expects it.
impl<VALUE> OutputLabels for Labelled<FromField<TenantId<VALUE>>> {
    type Labels = HCons<TenantId<VALUE>, HNil>;
    type Expected = HCons<TenantId<VALUE>, HNil>;
}

/// A unique ID read from a field adds no label. Each record has its own,
/// so a call expects none.
impl<VALUE> OutputLabels for FromField<UniqueId<VALUE>> {
    type Labels = HNil;
    type Expected = HNil;
}

/// A labelled one adds its kind. The record compares the label with the
/// field, so a call expects none.
impl<VALUE> OutputLabels for Labelled<FromField<UniqueId<VALUE>>> {
    type Labels = HCons<UniqueId<VALUE>, HNil>;
    type Expected = HNil;
}

/// The given values of a typed call, with the value that a part of a record
/// reads from a field.
///
/// `VALUES` is the list of the given values that no adapter outside has
/// taken. A part read from a field puts its value in front. Its
/// [`TakesGiven`] then takes that value, as a given part takes the value of
/// the caller. Every other part leaves the list as it is.
///
/// For `bind(from_field::<UniqueId<u64>>("id"))` and a record with the `id`
/// 7, the bind is given `VALUES = ()`, and makes `(UniqueId<u64>, ())` with
/// the value 7.
pub trait WithFieldValue<VALUES> {
    /// The given values, with the value of the field in front when this
    /// part reads one.
    type Values;

    /// `values`, with the value of the field from `fields` in front when
    /// this part reads one.
    ///
    /// # Errors
    ///
    /// The refusal of the value of the field, as
    /// [`from_field`](crate::context::from_field()) lists them.
    fn with_field_value(
        &self,
        values: VALUES,
        fields: &FieldValues<'_>,
    ) -> Result<Self::Values, Error>;
}

/// A kind in the declaration reads no field.
macro_rules! a_kind_reads_no_field {
    ($($kind:ident),*) => {$(
        impl<VALUE, VALUES> WithFieldValue<VALUES> for $kind<VALUE> {
            type Values = VALUES;

            fn with_field_value(&self, values: VALUES, _: &FieldValues<'_>) -> Result<VALUES, Error> {
                Ok(values)
            }
        }
    )*};
}

a_kind_reads_no_field!(TenantId, UniqueId, Given);

/// A label reads its value as the part inside it does.
impl<PART, VALUES> WithFieldValue<VALUES> for Labelled<PART>
where
    PART: WithFieldValue<VALUES>,
{
    type Values = PART::Values;

    fn with_field_value(
        &self,
        values: VALUES,
        fields: &FieldValues<'_>,
    ) -> Result<PART::Values, Error> {
        self.0.with_field_value(values, fields)
    }
}

/// A kind read from a field puts the value of the field in front, and takes
/// it as a given kind takes its value.
macro_rules! a_kind_reads_a_field {
    ($kind:ident) => {
        impl<VALUE, VALUES> WithFieldValue<VALUES> for FromField<$kind<VALUE>>
        where
            VALUE: Decrypt + Clone + 'static,
        {
            type Values = ($kind<VALUE>, VALUES);

            fn with_field_value(
                &self,
                values: VALUES,
                fields: &FieldValues<'_>,
            ) -> Result<Self::Values, Error> {
                self.read(fields, $kind).map(|value| (value, values))
            }
        }

        impl<VALUE, REST> TakesGiven<($kind<VALUE>, REST)> for FromField<$kind<VALUE>>
        where
            $kind<VALUE>: IntoContext<'static>,
        {
            type Rest = REST;

            fn take_given(
                self,
                values: ($kind<VALUE>, REST),
            ) -> (ContextPiece<'static>, HNil, REST) {
                let (value, rest) = values;
                (value.into_context(), HNil, rest)
            }
        }

        impl<VALUE, REST> TakesGiven<($kind<VALUE>, REST)> for Labelled<FromField<$kind<VALUE>>>
        where
            VALUE: Clone,
            $kind<VALUE>: IntoContext<'static>,
        {
            type Rest = REST;

            fn take_given(
                self,
                values: ($kind<VALUE>, REST),
            ) -> (ContextPiece<'static>, Self::Labels, REST) {
                let (label, rest) = values;
                (label.clone().into_context(), HCons(label, HNil), rest)
            }
        }
    };
}

a_kind_reads_a_field!(TenantId);
a_kind_reads_a_field!(UniqueId);

/// A list of the labels of a typed output, as the context pieces that
/// decryption checks.
///
/// To decrypt, the ciphertext turns its typed labels into the key and the value
/// of each label in a context. The tree route reads the same pieces from the
/// stored copies of its labels. So both routes run the same checks, through the
/// crate-private `OutputLabelContexts`. In the example of
/// [`TypedEncryptCall`](crate::encrypt::TypedEncryptCall#a-typed-call-step-by-step),
/// the list `HList![TenantId<u64>, UniqueId<u64>]` becomes `("tenant_id", 42)`
/// and `("unique_id", 7)`.
///
/// This use goes away when the typed route and the tree route are one:
/// then decryption checks the typed labels themselves. A visitor never
/// reads these pieces. It reads each label as its type.
pub trait LabelContexts {
    /// Each label as its key and its value in a context, in the order of
    /// the list. The value is the one that the tree route reads from a
    /// stored copy.
    fn into_contexts(self) -> Vec<(&'static str, ContextPiece<'static>)>;
}

impl LabelContexts for HNil {
    fn into_contexts(self) -> Vec<(&'static str, ContextPiece<'static>)> {
        Vec::new()
    }
}

/// A kind of label in a context: its key, and its value without its name.
macro_rules! a_kind_has_label_contexts {
    ($kind:ident) => {
        impl<'c, VALUE, REST> LabelContexts for HCons<$kind<VALUE>, REST>
        where
            VALUE: LabelValue + IntoNonEmpty,
            VALUE::Value: IntoContext<'c>,
            REST: LabelContexts,
        {
            fn into_contexts(self) -> Vec<(&'static str, ContextPiece<'static>)> {
                let HCons(label, rest) = self;
                std::iter::once((<$kind<VALUE> as Label>::KEY, label.into_label_context()))
                    .chain(rest.into_contexts())
                    .collect()
            }
        }
    };
}

a_kind_has_label_contexts!(TenantId);
a_kind_has_label_contexts!(UniqueId);
