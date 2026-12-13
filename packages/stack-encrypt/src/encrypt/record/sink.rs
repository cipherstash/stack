//! The sink of the walk of a record: [`RecordSink`].

use recipher_aead::decrypt::Never;
use recipher_aead::plaintext::{
    EncryptRef, FixedType, Logical, MapSink, Path, Physical, Sink, Step,
};
use recipher_aead::{EncryptError, Refusal, Unencryptable};

use crate::encrypt::record::field::RecordEncryptFold;
use crate::encrypt::WalkError;

/// The error of a walk that a record refuses for `reason`. `key` is the
/// key of the entry that the reason is about.
fn refused(reason: Unencryptable, key: Option<&str>) -> WalkError {
    let steps = key.map(|key| Step::Key(key.to_owned()));
    EncryptError::Shape(Refusal::new(reason, Path::new(steps.into_iter().collect())))
}

/// The sink of a record. The value must be a map. Each entry of the map
/// is walked into the sink of the field of that name.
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
    staged: &'s mut R::Staged,
}

impl<'s, R> RecordSink<'s, R>
where
    R: RecordEncryptFold,
{
    pub(super) fn new(record: &'s R, staged: &'s mut R::Staged) -> Self {
        Self { record, staged }
    }
}

impl<'s, R> Sink for RecordSink<'s, R>
where
    R: RecordEncryptFold,
{
    type Ok = ();
    type Error = WalkError;
    type Seq = Never<(), WalkError>;
    type Map = RecordMap<'s, R>;

    fn scalar(self, _: Option<Logical>, _: Physical<'_>) -> Result<(), WalkError> {
        Err(refused(Unencryptable::NotAMap, None))
    }

    fn typed_null(self, _: FixedType) -> Result<(), WalkError> {
        Err(refused(Unencryptable::NotAMap, None))
    }

    fn seq(self, _: Option<usize>) -> Result<Never<(), WalkError>, WalkError> {
        Err(refused(Unencryptable::NotAMap, None))
    }

    fn map(self, _: Option<usize>) -> Result<RecordMap<'s, R>, WalkError> {
        Ok(RecordMap {
            record: self.record,
            staged: self.staged,
        })
    }

    fn passthrough<P>(self, _: &P) -> Result<(), WalkError>
    where
        P: ?Sized + EncryptRef,
    {
        Err(refused(Unencryptable::NotAMap, None))
    }
}

/// The entries of a record. See [`RecordSink`].
pub struct RecordMap<'s, R>
where
    R: RecordEncryptFold,
{
    record: &'s R,
    staged: &'s mut R::Staged,
}

impl<R> MapSink for RecordMap<'_, R>
where
    R: RecordEncryptFold,
{
    type Ok = ();
    type Error = WalkError;
    type Entry<'e>
        = R::Entry<'e>
    where
        Self: 'e;

    fn entry(&mut self, key: &str) -> Result<Self::Entry<'_>, WalkError> {
        self.record
            .entry(self.staged, key)
            .map_err(|reason| refused(reason, Some(key)))
    }

    fn end(self) -> Result<(), WalkError> {
        match self.record.missing(self.staged) {
            Some(field) => Err(refused(Unencryptable::MissingKey, Some(field))),
            None => Ok(()),
        }
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use super::*;
    use crate::encrypt::{
        ciphertext, record, Declaration as _, EncryptFold, RecordDeclaration as _,
    };
    use crate::{segment, Encrypt};

    /// Why the walk of `value` is refused, if it is: the reason, and the key
    /// that it is about. The record has the one field `email`.
    fn refusal_of(value: impl Encrypt) -> Option<(Unencryptable, Vec<Step>)> {
        let user = record()
            .path(segment!("users"))
            .field("email", ciphertext().path(segment!("email")));
        let mut staged = Default::default();
        match value.visit(EncryptFold::sink(&user, &mut staged)) {
            Err(EncryptError::Shape(refusal)) => {
                Some((refusal.reason(), refusal.path().steps().to_vec()))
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
