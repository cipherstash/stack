//! The sink of the walk of a record: [`RecordSink`].

use recipher_aead::plaintext::{Checked, Location, MapOnly, MapSink, Sink, Step, TakesMap};
use recipher_aead::{EncryptError, Refusal, Unencryptable};

use crate::encrypt::record::with_field::{FieldNotStaged, RecordEncryptFold};
use crate::encrypt::WalkError;

/// The error of a walk that a record refuses for `reason`. `key` is the
/// key of the entry that the reason is about.
fn refused(reason: Unencryptable, key: Option<&str>) -> WalkError {
    let steps = key.map(|key| Step::Key(key.to_owned()));
    EncryptError::Shape(Refusal::new(
        reason,
        Location::new(steps.into_iter().collect()),
    ))
}

/// The sink of a record. The value must be a map. Each entry of the map
/// is walked into the sink of the field of that name. The sink returns
/// what the sink of each field returned.
///
/// The walk fails when:
///
/// - the value is not a map;
/// - the map has an entry that no field takes;
/// - the map has one entry twice;
/// - the map lacks a field.
pub struct RecordSink<'s, R>
where
    R: RecordEncryptFold,
{
    record: &'s R,
}

impl<'s, R> RecordSink<'s, R>
where
    R: RecordEncryptFold,
{
    pub(crate) fn new(record: &'s R) -> Self {
        Self { record }
    }
}

/// A record takes a map. Its checked sink refuses every other shape as
/// not a map.
impl<'s, R> Sink for RecordSink<'s, R>
where
    R: RecordEncryptFold,
{
    type Ok = R::Staged;
    type Error = WalkError;
    type Checked = Checked<Self, MapOnly>;

    fn checked(self) -> Self::Checked {
        Checked::refusing(self, |_| refused(Unencryptable::NotAMap, None))
    }
}

impl<'s, R> TakesMap for RecordSink<'s, R>
where
    R: RecordEncryptFold,
{
    type Map = RecordMap<'s, R>;

    fn map(self, _: Option<usize>) -> Result<RecordMap<'s, R>, WalkError> {
        Ok(RecordMap {
            record: self.record,
            slots: R::Slots::default(),
        })
    }
}

/// The entries of a record. It has a place for each field, and the sink
/// of each entry writes into the place of its field. See [`RecordSink`].
pub struct RecordMap<'s, R>
where
    R: RecordEncryptFold,
{
    record: &'s R,
    slots: R::Slots,
}

impl<R> MapSink for RecordMap<'_, R>
where
    R: RecordEncryptFold,
{
    type Ok = R::Staged;
    type Error = WalkError;
    type Entry<'e>
        = R::Entry<'e>
    where
        Self: 'e;

    fn entry(&mut self, key: &str) -> Result<Self::Entry<'_>, WalkError> {
        self.record
            .entry(&mut self.slots, key)
            .map_err(|reason| refused(reason, Some(key)))
    }

    /// What the sink of each field returned.
    ///
    /// # Errors
    ///
    /// `MissingKey`, with the name of the first field that has nothing
    /// staged: the map had no entry for it, or the source dropped the sink
    /// of its entry before the sink finished.
    fn end(self) -> Result<R::Staged, WalkError> {
        self.record
            .staged(self.slots)
            .map_err(FieldNotStaged::into_walk_error)
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use recipher_aead::plaintext::{AnySink, Logical, Physical, SeqSink as _};

    use super::*;
    use crate::encrypt::{
        ciphertext, record, sequence, Declaration as _, EncryptFold, RecordDeclaration as _,
    };
    use crate::{segment, Encrypt, EncryptNull};

    /// A value that is stored in the clear: a passthrough.
    struct InTheClear;

    impl Encrypt for InTheClear {
        fn visit<S: AnySink>(self, sink: S) -> Result<S::Ok, S::Error> {
            7u64.visit(sink.passthrough()?)
        }
    }

    impl EncryptNull for InTheClear {}

    /// Text that says it is a date. The text is not a valid date.
    struct NotADate;

    impl Encrypt for NotADate {
        fn visit<S: AnySink>(self, sink: S) -> Result<S::Ok, S::Error> {
            sink.scalar(Some(Logical::Date), Physical::Text("not a date"))
        }
    }

    impl EncryptNull for NotADate {}

    /// A sequence of one element. The source drops the sink of the element
    /// before the sink finishes, and ends the sequence.
    struct DropsItsElement;

    impl Encrypt for DropsItsElement {
        fn visit<S: AnySink>(self, sink: S) -> Result<S::Ok, S::Error> {
            let mut seq = sink.seq(Some(1))?;
            drop(seq.element()?);
            seq.end()
        }
    }

    impl EncryptNull for DropsItsElement {}

    /// Why the record refuses `value`, if it does. The record has one
    /// field, `tags`. The field is a sequence of ciphertexts.
    fn refusal_of_tags(value: impl Encrypt) -> Option<(Unencryptable, Vec<Step>)> {
        let user = record()
            .path(segment!("users"))
            .field("tags", sequence().each(ciphertext().path(segment!("tags"))));
        match value.visit(EncryptFold::sink(&user).checked()) {
            Err(EncryptError::Shape(refusal)) => {
                Some((refusal.reason(), refusal.location().steps().to_vec()))
            }
            _ => None,
        }
    }

    /// Why the walk of `value` is refused, if it is: the reason, and the key
    /// that it is about. The record has the one field `email`.
    fn refusal_of(value: impl Encrypt) -> Option<(Unencryptable, Vec<Step>)> {
        let user = record()
            .path(segment!("users"))
            .field("email", ciphertext().path(segment!("email")));
        match value.visit(EncryptFold::sink(&user).checked()) {
            Err(EncryptError::Shape(refusal)) => {
                Some((refusal.reason(), refusal.location().steps().to_vec()))
            }
            _ => None,
        }
    }

    /// The path of an entry with the key `key`.
    fn at(key: &str) -> Vec<Step> {
        vec![Step::Key(key.to_owned())]
    }

    mod given_a_map_with_the_fields_of_the_record {
        use super::*;

        #[test]
        fn takes_the_walk() {
            let refused = refusal_of(BTreeMap::from([("email", "ada@example.com")]));

            assert_eq!(refused, None, "a map with each field should be taken");
        }
    }

    mod given_a_value_that_is_not_a_map {
        use super::*;

        #[test]
        fn refuses_a_scalar() {
            assert_eq!(
                refusal_of(7u64),
                Some((Unencryptable::NotAMap, Vec::new())),
                "a scalar should be refused as not a map"
            );
        }

        #[test]
        fn refuses_a_sequence() {
            assert_eq!(
                refusal_of(vec![1u64, 2]),
                Some((Unencryptable::NotAMap, Vec::new())),
                "a sequence should be refused as not a map"
            );
        }

        #[test]
        fn refuses_a_null() {
            assert_eq!(
                refusal_of(None::<u64>),
                Some((Unencryptable::NotAMap, Vec::new())),
                "a null should be refused as not a map"
            );
        }
    }

    mod given_a_field_whose_value_has_the_wrong_shape {
        use super::*;

        #[test]
        fn names_the_field_with_a_ciphertext_that_has_a_sequence() {
            assert_eq!(
                refusal_of(BTreeMap::from([("email", vec!["ada@example.com"])])),
                Some((Unencryptable::NotAScalar, at("email"))),
                "a sequence in a field with a ciphertext should be refused by the name of the field"
            );
        }

        #[test]
        fn names_the_field_with_a_ciphertext_that_has_a_map() {
            let nested = BTreeMap::from([("home", "ada@example.com")]);

            assert_eq!(
                refusal_of(BTreeMap::from([("email", nested)])),
                Some((Unencryptable::NotAScalar, at("email"))),
                "a map in a field with a ciphertext should be refused by the name of the field"
            );
        }

        #[test]
        fn names_the_field_with_a_ciphertext_that_has_a_value_in_the_clear() {
            assert_eq!(
                refusal_of(BTreeMap::from([("email", InTheClear)])),
                Some((Unencryptable::NotAScalar, at("email"))),
                "a value in the clear in a field with a ciphertext should be refused by the name of the field"
            );
        }

        #[test]
        fn names_the_field_with_a_sequence_that_has_a_scalar() {
            assert_eq!(
                refusal_of_tags(BTreeMap::from([("tags", "admin")])),
                Some((Unencryptable::NotASequence, at("tags"))),
                "a scalar in a field with a sequence should be refused by the name of the field"
            );
        }

        #[test]
        fn names_the_field_with_a_sequence_that_has_a_null() {
            assert_eq!(
                refusal_of_tags(BTreeMap::from([("tags", None::<u64>)])),
                Some((Unencryptable::NotASequence, at("tags"))),
                "a null in a field with a sequence should be refused by the name of the field"
            );
        }

        #[test]
        fn names_the_field_with_a_sequence_that_has_a_map() {
            let nested = BTreeMap::from([("first", "admin")]);

            assert_eq!(
                refusal_of_tags(BTreeMap::from([("tags", nested)])),
                Some((Unencryptable::NotASequence, at("tags"))),
                "a map in a field with a sequence should be refused by the name of the field"
            );
        }

        #[test]
        fn takes_a_null_in_a_field_with_a_ciphertext() {
            assert_eq!(
                refusal_of(BTreeMap::from([("email", None::<&str>)])),
                None,
                "a ciphertext seals a null"
            );
        }
    }

    mod given_a_refusal_from_inside_the_value_of_a_field {
        use super::*;

        /// The path of the element at `position` of the field `tags`.
        fn in_tags(position: usize) -> Vec<Step> {
            vec![Step::Key(String::from("tags")), Step::Index(position)]
        }

        #[test]
        fn names_the_field_and_the_element_of_a_sequence() {
            assert_eq!(
                refusal_of_tags(BTreeMap::from([("tags", vec![vec!["admin"]])])),
                Some((Unencryptable::NotAScalar, in_tags(0))),
                "the refusal of an element should name the field, then the element"
            );
        }

        #[test]
        fn names_the_element_by_its_position() {
            let tags = vec![vec!["admin"], vec!["staff"]];
            let refused = refusal_of_tags(BTreeMap::from([("tags", tags)]));

            assert_eq!(
                refused,
                Some((Unencryptable::NotAScalar, in_tags(0))),
                "the walk stops at the first element that it refuses"
            );
            assert_eq!(
                refusal_of_tags(BTreeMap::from([("tags", vec![None, Some(vec!["staff"])])])),
                Some((Unencryptable::NotAScalar, in_tags(1))),
                "the second element is refused, and a null is a value of a ciphertext"
            );
        }

        #[test]
        fn names_the_field_and_the_element_that_the_source_dropped() {
            assert_eq!(
                refusal_of_tags(BTreeMap::from([("tags", DropsItsElement)])),
                Some((Unencryptable::DroppedChild, in_tags(0))),
                "the dropped element should be named under its field"
            );
        }

        #[test]
        fn names_the_field_of_a_scalar_that_is_not_valid() {
            assert_eq!(
                refusal_of(BTreeMap::from([("email", NotADate)])),
                Some((Unencryptable::InvalidValue, at("email"))),
                "a refusal of a scalar should name its field"
            );
        }

        #[test]
        fn names_each_element_of_a_sequence_in_a_sequence() {
            let user = record().path(segment!("users")).field(
                "tags",
                sequence().each(sequence().each(ciphertext().path(segment!("tags")))),
            );
            let tags = vec![vec![Some(vec!["admin"])], vec![None, Some(vec!["staff"])]];
            let value = BTreeMap::from([("tags", tags)]);

            let refused = match value.visit(EncryptFold::sink(&user).checked()) {
                Err(EncryptError::Shape(refusal)) => {
                    Some((refusal.reason(), refusal.location().steps().to_vec()))
                }
                _ => None,
            };
            assert_eq!(
                refused,
                Some((
                    Unencryptable::NotAScalar,
                    vec![
                        Step::Key(String::from("tags")),
                        Step::Index(0),
                        Step::Index(0)
                    ]
                )),
                "the refusal should name the field, then each element from the outside in"
            );
        }
    }

    mod given_an_entry_that_no_field_takes {
        use super::*;

        #[test]
        fn refuses_the_walk_and_names_the_entry() {
            let refused = refusal_of(BTreeMap::from([
                ("email", "ada@example.com"),
                ("name", "Ada"),
            ]));

            assert_eq!(
                refused,
                Some((Unencryptable::UnknownKey, at("name"))),
                "an entry with no field should be refused by its key"
            );
        }
    }

    mod given_a_map_that_lacks_a_field {
        use super::*;

        #[test]
        fn refuses_the_walk_and_names_the_field() {
            let refused = refusal_of(BTreeMap::<&str, &str>::new());

            assert_eq!(
                refused,
                Some((Unencryptable::MissingKey, at("email"))),
                "a map with no `email` should be refused by the name of the field"
            );
        }
    }
}
