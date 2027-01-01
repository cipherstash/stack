//! The ready-made error of a stored struct.

use core::convert::Infallible;

use super::{LabelValueError, VisitorError};
use crate::output::UnsupportedShape;
use crate::SealedValueError;

/// Why a stored struct or a stored record was not built from an output, or
/// an output was not built back from one.
///
/// It is the error of both ways of a stored struct: of the visitor that
/// the derive writes, and so of `transcode`, and of `into_output`. Name it
/// with `#[stash(error = TranscodeError)]`, and the struct needs no error
/// type of its own.
///
/// It is always the error of a stored record: a struct with
/// `#[stash(record = User)]`. The error of each field type converts into
/// it. The variants from [`NotARecord`](TranscodeError::NotARecord) to
/// [`PassthroughRefused`](TranscodeError::PassthroughRefused) are the
/// refusals of a stored record.
///
/// The messages of `TranscodeError` quote no value. A message names a
/// field, the Rust type of a term, the key of a label, or the encrypted
/// component that is missing.
///
/// The [`Field`](TranscodeError::Field) variant keeps the error of a field
/// type as its source. `Debug` and the source chain show that error. So the
/// crate that writes a field type gives it an error that quotes no value.
///
/// ```
/// use stack_encrypt::index::EqualityTerm;
/// use stack_encrypt::output::stored::TranscodeError;
/// use stack_encrypt::output::{Encrypted, HList, HNil, IntoOutput as _, Path};
/// use stack_encrypt::target::EncryptTarget;
/// use stack_encrypt::SealedValue;
///
/// /// An email as a row stores it.
/// #[derive(EncryptTarget)]
/// #[stash(plaintext = String, error = TranscodeError)]
/// struct EmailRow {
///     #[stash(default = Self::VERSION)]
///     version: u8,
///     path: Path,
///     sealed: SealedValue,
///     hm: EqualityTerm,
/// }
///
/// impl EmailRow {
///     /// The version of each stored email.
///     const VERSION: u8 = 1;
/// }
///
/// /// The way back gives a `TranscodeError` too.
/// fn into_output(
///     row: EmailRow,
/// ) -> Result<Encrypted<String, HList![EqualityTerm], HNil>, TranscodeError> {
///     row.into_output()
/// }
/// # let _ = into_output;
/// ```
///
/// # The error of a field type of another crate
///
/// A crate that stores an encrypted component in a form of its own gives
/// its field type an error of its own. A struct that names
/// `TranscodeError` converts it. The crate writes the conversion with
/// [`TranscodeError::field`]. It keeps
/// the error as the source:
///
/// ```
/// use stack_encrypt::output::stored::TranscodeError;
///
/// /// Hex that is not an equality term.
/// #[derive(Debug, thiserror::Error)]
/// #[error("the text is not the hex of an equality term")]
/// struct NotATerm;
///
/// impl From<NotATerm> for TranscodeError {
///     fn from(error: NotATerm) -> Self {
///         TranscodeError::field(error)
///     }
/// }
///
/// let error = TranscodeError::from(NotATerm);
/// assert!(matches!(error, TranscodeError::Field(_)), "the error of the field type should be kept");
/// ```
///
/// The message of such an error is the crate's own. `Debug` and the
/// source chain of the `TranscodeError` show it. So the error of a field
/// type must quote no value.
///
/// A caller whose errors are Stack Encrypt's uses `?`: `TranscodeError`
/// converts into [`crate::Error`].
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum TranscodeError {
    /// The output is not one value: it is a sequence or a record.
    #[error("a stored struct is built from one value, not from a sequence or a record")]
    NotOneValue,
    /// The output has no sealed value.
    #[error("the output has no sealed value")]
    SealedValueMissing,
    /// The struct stores a labelled path, and the output has none.
    #[error("the stored struct has a field for the labelled path, and the output has no path")]
    PathMissing,
    /// The struct has no field for the labelled path of the output.
    #[error("the output has a labelled path, and the stored struct has no field for it")]
    PathNotStored,
    /// The output has no term for a field of the struct.
    #[error("the output has no term for the field `{field}`")]
    TermMissing {
        /// The name of the field, such as `hm`.
        field: &'static str,
    },
    /// No field of the struct takes a term of the output. Either no field
    /// stores its kind, or each field of its kind already has a term.
    #[error("no field of the stored struct stores the term of the type `{term}`")]
    TermNotStored {
        /// The Rust type of the term, from [`std::any::type_name`], such as
        /// the path of `OreBlockTerm<u32>`.
        term: &'static str,
    },
    /// The output has no label for a field of the struct. A second field
    /// of one kind of label has none when the output has one label of that
    /// kind.
    #[error("the output has no label `{key}`")]
    LabelMissing {
        /// The key of the label, such as `tenant_id`.
        key: &'static str,
    },
    /// No field of the struct takes a label of the output. Either no field
    /// stores its kind, or each field of its kind already has a label.
    #[error("no field of the stored struct stores the label `{key}`")]
    LabelNotStored {
        /// The key of the label, such as `tenant_id`.
        key: &'static str,
    },
    /// A label is not a value of the type of the field that stores it.
    #[error(transparent)]
    LabelValueRefused(#[from] LabelValueError),
    /// The way back refused the sealed value, such as a sealed value of
    /// another width for a plaintext of a fixed width.
    #[error(transparent)]
    SealedValueRefused(#[from] SealedValueError),
    /// The output of a stored record is not a record: it is one value or a
    /// sequence.
    #[error("a stored record is built from a record, not from one value or a sequence")]
    NotARecord,
    /// The output of a stored record has no entry for a field.
    #[error("the output has no entry for the field `{field}` of the stored record")]
    FieldMissing {
        /// The name of the field, such as `email`.
        field: &'static str,
    },
    /// The output of a stored record has an entry that no field takes.
    /// The stored record has no field of its name.
    #[error("the output has the entry `{key}`, and no field of the stored record takes it")]
    EntryNotAField {
        /// The key of the entry, such as `phone`.
        key: String,
    },
    /// The output of a stored record has two entries for one field. A
    /// field of the record takes one entry.
    #[error("the output has two entries for the field `{field}` of the stored record")]
    EntryRepeated {
        /// The name of the field, such as `email`.
        field: &'static str,
    },
    /// On the way back from a stored record, a field has other labels than
    /// the first encrypted field. The record stores one list of labels.
    #[error(
        "the field `{field}` has other labels than the first encrypted field of the stored record"
    )]
    LabelsDiffer {
        /// The name of the field, such as `name`.
        field: &'static str,
    },
    /// On the way back from a stored record, the path of a field does not
    /// begin with the path of the record.
    #[error("the path of the field `{field}` does not begin with the path of the stored record")]
    PathOutsideRecord {
        /// The name of the field, such as `email`.
        field: &'static str,
    },
    /// A passthrough field of a stored record is not a value of its type.
    /// The walk of its entry does not build a value of that type.
    #[error("the passthrough field `{field}` is not a value of its type")]
    PassthroughRefused {
        /// The name of the field, such as `id`.
        field: &'static str,
    },
    /// The field type of another crate refused its encrypted component.
    /// Build it with [`TranscodeError::field`].
    #[error("the type of a field refused its component of the output")]
    Field(#[source] Box<dyn std::error::Error + Send + Sync + 'static>),
}

impl TranscodeError {
    /// The error of a field type of another crate, kept as the source.
    ///
    /// A crate whose field type has an error of its own writes
    /// `impl From<ItsError> for TranscodeError` with this method. Then a
    /// stored struct that names `TranscodeError` can have a field of that
    /// type.
    ///
    /// `Debug` and the source chain of the result show `error`. So the crate
    /// that writes the field type gives it an error that quotes no value.
    pub fn field<ERROR>(error: ERROR) -> Self
    where
        ERROR: std::error::Error + Send + Sync + 'static,
    {
        Self::Field(Box::new(error))
    }
}

/// The refusals of the visitor that the derive writes.
impl VisitorError for TranscodeError {
    fn path_missing() -> Self {
        Self::PathMissing
    }

    fn path_not_stored() -> Self {
        Self::PathNotStored
    }

    fn ciphertext_missing() -> Self {
        Self::SealedValueMissing
    }

    fn term_missing(field: &'static str) -> Self {
        Self::TermMissing { field }
    }

    fn term_not_stored(term: &'static str) -> Self {
        Self::TermNotStored { term }
    }

    fn label_missing(key: &'static str) -> Self {
        Self::LabelMissing { key }
    }

    fn label_not_stored(key: &'static str) -> Self {
        Self::LabelNotStored { key }
    }
}

/// The visitor of a stored struct refuses a sequence or a record.
impl From<UnsupportedShape> for TranscodeError {
    fn from(_: UnsupportedShape) -> Self {
        Self::NotOneValue
    }
}

/// An engine type that stores itself cannot fail.
impl From<Infallible> for TranscodeError {
    fn from(never: Infallible) -> Self {
        match never {}
    }
}

/// A caller whose errors are Stack Encrypt's can use `?` on the result of
/// `transcode` and of `into_output`.
impl From<TranscodeError> for crate::Error {
    fn from(error: TranscodeError) -> Self {
        crate::Error::Other(Box::new(error))
    }
}

#[cfg(test)]
mod tests {
    use std::error::Error as _;

    use super::*;

    /// An error of a field type of another crate.
    #[derive(Debug, thiserror::Error)]
    #[error("the text is not the hex of a term")]
    struct NotATerm;

    mod given_a_refusal_of_the_visitor {
        use super::*;

        #[test]
        fn path_missing_is_path_missing() {
            assert!(matches!(
                TranscodeError::path_missing(),
                TranscodeError::PathMissing
            ));
        }

        #[test]
        fn path_not_stored_is_path_not_stored() {
            assert!(matches!(
                TranscodeError::path_not_stored(),
                TranscodeError::PathNotStored
            ));
        }

        #[test]
        fn a_missing_sealed_value_is_sealed_value_missing() {
            assert!(matches!(
                TranscodeError::ciphertext_missing(),
                TranscodeError::SealedValueMissing
            ));
        }

        #[test]
        fn term_missing_names_the_field() {
            assert!(matches!(
                TranscodeError::term_missing("hm"),
                TranscodeError::TermMissing { field: "hm" }
            ));
        }

        #[test]
        fn term_not_stored_names_the_type_of_the_term() {
            let expected = std::any::type_name::<crate::index::OreBlockTerm<u32>>();
            assert!(matches!(
                TranscodeError::term_not_stored(expected),
                TranscodeError::TermNotStored { term } if term == expected
            ));
        }

        #[test]
        fn label_missing_names_the_key() {
            assert!(matches!(
                TranscodeError::label_missing("tenant_id"),
                TranscodeError::LabelMissing { key: "tenant_id" }
            ));
        }

        #[test]
        fn label_not_stored_names_the_key() {
            assert!(matches!(
                TranscodeError::label_not_stored("tenant_id"),
                TranscodeError::LabelNotStored { key: "tenant_id" }
            ));
        }

        #[test]
        fn each_message_names_the_field_the_term_or_the_key() {
            for (error, name) in [
                (TranscodeError::term_missing("hm"), "`hm`"),
                (
                    TranscodeError::term_not_stored("OreBlockTerm<u32>"),
                    "`OreBlockTerm<u32>`",
                ),
                (TranscodeError::label_missing("tenant_id"), "`tenant_id`"),
                (TranscodeError::label_not_stored("tenant_id"), "`tenant_id`"),
            ] {
                assert!(
                    error.to_string().contains(name),
                    "the message should name {name}: {error}"
                );
            }
        }
    }

    mod given_an_error_that_it_converts {
        use super::*;

        #[test]
        fn a_refused_shape_is_not_one_value() {
            assert!(matches!(
                TranscodeError::from(UnsupportedShape),
                TranscodeError::NotOneValue
            ));
        }

        #[test]
        fn a_refused_label_keeps_its_key() {
            let error = TranscodeError::from(LabelValueError::new("tenant_id"));

            assert!(
                matches!(&error, TranscodeError::LabelValueRefused(label) if label.key() == "tenant_id"),
                "the label error should be kept: {error:?}"
            );
            assert_eq!(
                error.to_string(),
                LabelValueError::new("tenant_id").to_string(),
                "the message should be the label error's"
            );
        }

        #[test]
        fn a_refused_sealed_value_is_kept() {
            let error = TranscodeError::from(SealedValueError::Truncated);

            assert!(
                matches!(
                    error,
                    TranscodeError::SealedValueRefused(SealedValueError::Truncated)
                ),
                "the sealed value error should be kept: {error:?}"
            );
        }

        #[test]
        fn the_error_of_a_field_type_is_the_source() {
            let error = TranscodeError::field(NotATerm);

            assert!(matches!(error, TranscodeError::Field(_)));
            assert_eq!(
                error.source().map(ToString::to_string),
                Some(NotATerm.to_string()),
                "the error of the field type should be the source"
            );
        }

        #[test]
        fn each_refusal_of_a_stored_record_names_the_field_or_the_key() {
            for (error, name) in [
                (TranscodeError::FieldMissing { field: "email" }, "`email`"),
                (
                    TranscodeError::EntryNotAField {
                        key: "phone".to_owned(),
                    },
                    "`phone`",
                ),
                (TranscodeError::EntryRepeated { field: "email" }, "`email`"),
                (TranscodeError::LabelsDiffer { field: "name" }, "`name`"),
                (
                    TranscodeError::PathOutsideRecord { field: "email" },
                    "`email`",
                ),
                (TranscodeError::PassthroughRefused { field: "id" }, "`id`"),
            ] {
                assert!(
                    error.to_string().contains(name),
                    "the message should name {name}: {error}"
                );
            }
        }

        #[test]
        fn it_converts_into_the_error_of_stack_encrypt() {
            let error = crate::Error::from(TranscodeError::term_missing("hm"));

            assert!(
                matches!(&error, crate::Error::Other(inner) if inner.is::<TranscodeError>()),
                "the error should be kept as it is: {error:?}"
            );
            assert_eq!(
                error.to_string(),
                TranscodeError::term_missing("hm").to_string(),
                "the message should be the error's own"
            );
        }
    }
}
