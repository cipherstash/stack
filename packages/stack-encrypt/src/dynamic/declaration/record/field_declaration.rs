//! Which fields a record takes, when the record is read from data.
//!
//! The traits of a static field have the rules:
//! [`FieldDeclaration`], [`TakesThePartition`], and [`TakesTheBind`]. The
//! compiler refuses a field whose type does not have them. The type of a
//! field in the data does not say what the field states.
//!
//! So each function here names the static type that says what the field
//! states. It then asks the compiler whether that type has the trait. The
//! answer is a constant, so a change to a trait changes the answer here.

use core::marker::PhantomData;

use crate::context::{Given, Labelled, PathSegment, TenantId, UniqueId};
use crate::encrypt::record::{
    FieldDeclaration, Has, IsALabel, NotALabel, TakesTheBind, TakesThePartition,
};
use crate::encrypt::{Bind, Ciphertext, Partition, Path};

/// Why a record in the data does not take one of its fields. The message is
/// the message of the compiler for a static field.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum FieldError {
    /// The field is a record, or a sequence of records.
    #[error("a record is not a field of a record")]
    Record,
    /// The field has a `given` partition or bind.
    #[error(
        "a field of a record has no `given` value of its own: put the `given` partition or bind \
         on the record"
    )]
    Given,
    /// One of the two paths is a label, and the other is not.
    #[error(
        "a path is a label as a whole, or not at all: label the path of the field when the path \
         of the record is a label, and only then"
    )]
    Path,
    /// The record has a partition, and the field has a partition or a bind.
    #[error(
        "the field does not take the partition of its record: it has a partition or a bind of \
         its own"
    )]
    Partition,
    /// The record has a bind, and the field has one too.
    #[error("the field does not take the bind of its record: it has a bind of its own")]
    Bind,
}

/// A static field with a path alone.
type OfAPath = Path<Ciphertext, PathSegment>;
/// A static field with a labelled path alone.
type OfALabelledPath = Path<Ciphertext, Labelled<PathSegment>>;
/// A static field with a path and a partition.
type WithAPartition = Partition<OfAPath, TenantId<u64>>;
/// A static field with a path and a bind.
type WithABind = Bind<OfAPath, UniqueId<u64>>;
/// A static field with a path, a partition, and a bind.
type WithBoth = Bind<WithAPartition, UniqueId<u64>>;

/// The answer for a type that does not have the trait of a rule.
///
/// Each rule below is a type with a constant `HOLDS` of its own. That
/// constant is there only for a `FIELD` with the trait of the rule. The
/// compiler takes it when it is there, and this one when it is not.
trait Otherwise {
    const HOLDS: bool = false;
}

/// Whether `FIELD` can be a field of a record. `LABEL` says whether the path
/// of the record is a label.
struct IsAField<FIELD, LABEL>(PhantomData<(FIELD, LABEL)>);

impl<FIELD, LABEL> Otherwise for IsAField<FIELD, LABEL> {}

impl<FIELD, LABEL> IsAField<FIELD, LABEL>
where
    FIELD: FieldDeclaration<LABEL>,
{
    const HOLDS: bool = true;
}

/// Whether `FIELD` takes the partition of a record that has one.
struct TakesPartition<FIELD>(PhantomData<FIELD>);

impl<FIELD> Otherwise for TakesPartition<FIELD> {}

impl<FIELD> TakesPartition<FIELD>
where
    FIELD: TakesThePartition<Has>,
{
    const HOLDS: bool = true;
}

/// Whether `FIELD` takes the bind of a record that has one.
struct TakesBind<FIELD>(PhantomData<FIELD>);

impl<FIELD> Otherwise for TakesBind<FIELD> {}

impl<FIELD> TakesBind<FIELD>
where
    FIELD: TakesTheBind<Has>,
{
    const HOLDS: bool = true;
}

/// Whether a field can have a partition of its own, when the value of the
/// partition is `given` or not.
pub(in crate::dynamic::declaration) fn has_a_partition(given: bool) -> bool {
    match given {
        true => IsAField::<Partition<OfAPath, Given<TenantId<u64>>>, NotALabel>::HOLDS,
        false => IsAField::<WithAPartition, NotALabel>::HOLDS,
    }
}

/// Whether a field can have a bind of its own, when the value of the bind is
/// `given` or not.
pub(in crate::dynamic::declaration) fn has_a_bind(given: bool) -> bool {
    match given {
        true => IsAField::<Bind<OfAPath, Given<UniqueId<u64>>>, NotALabel>::HOLDS,
        false => IsAField::<WithABind, NotALabel>::HOLDS,
    }
}

/// Whether a field can have a path of its own, when the path of the field is
/// a label or not, and the path of the record is a label or not.
pub(in crate::dynamic::declaration) fn takes_a_path(
    field_is_a_label: bool,
    record_is_a_label: bool,
) -> bool {
    match (field_is_a_label, record_is_a_label) {
        (false, false) => IsAField::<OfAPath, NotALabel>::HOLDS,
        (false, true) => IsAField::<OfAPath, IsALabel>::HOLDS,
        (true, false) => IsAField::<OfALabelledPath, NotALabel>::HOLDS,
        (true, true) => IsAField::<OfALabelledPath, IsALabel>::HOLDS,
    }
}

/// The components that a field states, beside its path.
#[derive(Clone, Copy)]
pub(in crate::dynamic::declaration) struct States {
    /// Whether the field has a partition of its own.
    pub(in crate::dynamic::declaration) partition: bool,
    /// Whether the field has a bind of its own.
    pub(in crate::dynamic::declaration) bind: bool,
}

impl States {
    /// Whether such a field takes the partition of its record.
    pub(in crate::dynamic::declaration) fn takes_the_partition(self) -> bool {
        match (self.partition, self.bind) {
            (false, false) => TakesPartition::<OfAPath>::HOLDS,
            (true, false) => TakesPartition::<WithAPartition>::HOLDS,
            (false, true) => TakesPartition::<WithABind>::HOLDS,
            (true, true) => TakesPartition::<WithBoth>::HOLDS,
        }
    }

    /// Whether such a field takes the bind of its record.
    pub(in crate::dynamic::declaration) fn takes_the_bind(self) -> bool {
        match (self.partition, self.bind) {
            (false, false) => TakesBind::<OfAPath>::HOLDS,
            (true, false) => TakesBind::<WithAPartition>::HOLDS,
            (false, true) => TakesBind::<WithABind>::HOLDS,
            (true, true) => TakesBind::<WithBoth>::HOLDS,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const ALL: [(bool, bool); 4] = [(false, false), (false, true), (true, false), (true, true)];

    mod given_a_static_field {
        use super::*;

        #[test]
        fn takes_a_value_in_the_declaration_only() {
            assert_eq!(
                [
                    [false, true].map(has_a_partition),
                    [false, true].map(has_a_bind)
                ],
                [[true, false]; 2],
                "a field has no `given` value of its own"
            );
        }

        #[test]
        fn takes_a_path_that_is_a_label_when_the_path_of_the_record_is_one() {
            assert_eq!(
                ALL.map(|(field, record)| takes_a_path(field, record)),
                [true, false, false, true],
                "a path is a label as a whole, or not at all"
            );
        }

        #[test]
        fn takes_the_partition_of_its_record_with_no_partition_and_no_bind() {
            assert_eq!(
                ALL.map(|(partition, bind)| States { partition, bind }.takes_the_partition()),
                [true, false, false, false],
                "the partition of the record goes after the path of the field"
            );
        }

        #[test]
        fn takes_the_bind_of_its_record_with_no_bind() {
            assert_eq!(
                ALL.map(|(partition, bind)| States { partition, bind }.takes_the_bind()),
                [true, false, true, false],
                "the bind of the record goes after the partition of the field"
            );
        }
    }
}
