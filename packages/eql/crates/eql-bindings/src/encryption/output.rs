//! The encrypted components of a stored EQL v4 value, as the derives of
//! Stack Encrypt store them. Also the error of the visitor that the derive
//! writes.
//!
//! `eql-codegen` gives the typed half of the derives to each stored scalar
//! type of a family in `eql_codegen::bindings::TYPED_OUTPUT_FAMILIES`. The
//! families are `text`, `boolean`, `smallint`, `integer`, `bigint`, `real`,
//! `double`, `numeric`, `date`, and `timestamp`. The derive writes the
//! visitor of the type, such as `TextEqVisitor<T>`, its `Transcode` impl,
//! and its `IntoOutput` impl. The type of each field says which encrypted
//! component it stores, through [`EncryptedFrom`]:
//!
//! | Key | Type | Its component | In the EQL value |
//! |---|---|---|---|
//! | `v` | [`SchemaVersion`] | none | the version of the stored form |
//! | `c` | [`Ciphertext`] | the sealed value | the prefix `stack-encrypt:1:`, then the sealed value in base64 |
//! | `i` | [`Identifier`] | the path | the first labelled segment is the table, and the second is the column |
//! | `hm` | [`Hmac256`] | an equality term | the equality term in hex |
//! | `ob`, `op` | `OreBlockTerm<T>`, `OpeTerm<T>` | an order term | the term as it is, for its own plaintext only |
//! | `bf` | [`BloomFilter`] | the match terms under [`EqlMatch`] | each position of the filter as a `smallint`, for text only |
//! | `l` | [`Labels`] | every label | the JSON of each label under its key, such as `"tenant_id":42` |
//!
//! The stored document of a `json_tree()`, `JsonTreeDocument`, is built from
//! its typed output by a visitor written by hand. It uses the encodings of
//! `v`, `i`, and `l` here, and [`OutputError`] for its refusals.
//!
//! The engine implements [`EncryptedFrom`] for the order terms. This module
//! implements it for the rest. The encodings of `c` and `hm` are the ones
//! that the older target writes, and so is the encoding of `bf`.
//! [`OutputError`] is the error of each visitor.
//!
//! The older half reads `v` and `l` with `#[stash(default)]`. The typed
//! half reads no `default` on a type with both halves. So `v` has the
//! encrypted component `Nothing`, and the typed half builds it from no
//! component.

use std::convert::Infallible;

use stack_encrypt::index::{EqualityTerm, MatchTerms};
use stack_encrypt::output::stored::{
    EncryptedFrom, LabelValueError, Nothing, StoredLabels, TranscodeError, VisitorError,
};
use stack_encrypt::output::{
    DeserializeLabel, Label, Path, PathError, PathSegment, UnsupportedShape,
};
use stack_encrypt::{SealedValue, SealedValueError};

use super::{EqlMatch, IdentifierError};
use crate::v4::terms::{BloomFilter, Ciphertext, Hmac256, QueryBloomFilter};
use crate::v4::{LabelError, Labels};
use crate::{Identifier, SchemaVersion};

/// Why an EQL v4 value was not built from the typed output of a
/// declaration, or the typed output was not built back from it.
///
/// It is the error of the visitor that the derive writes for each stored
/// scalar type, such as `TextEqVisitor`, and of its `into_output`.
///
/// The visitor of a query type, such as `TextEqQueryVisitor`, returns a
/// [`TranscodeError`]. When
/// a field of the query type refuses its component, the `TranscodeError`
/// has this error as its source.
///
/// No message quotes the value of a label, a term, or a name.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum OutputError {
    /// The output is not one value: it is a sequence or a record.
    #[error("an EQL value is built from one value, not from a sequence or a record")]
    NotOneValue,
    /// The output has no labelled path segment.
    #[error(
        "the output has no labelled path. An EQL value needs a path of two labelled \
         segments: the table, then the column"
    )]
    NoPath,
    /// The type has no place for the labelled path of the output.
    ///
    /// Each stored EQL v4 type stores the path in `i`, so no type of this
    /// crate returns it.
    #[error("the type has no place for the labelled path of the output")]
    PathNotStored,
    /// The labelled path does not have two segments.
    #[error(
        "the labelled path has {segments} segments. An EQL value needs two: the table, then \
         the column"
    )]
    PathLength {
        /// The number of labelled segments.
        segments: usize,
    },
    /// [`Identifier::for_column`] refused the table or the column.
    #[error("the labelled path does not name a column")]
    Column(#[source] IdentifierError),
    /// The output has a term that the EQL type does not store. The term is
    /// one of these:
    ///
    /// - a term of a kind that the type has no key for;
    /// - a second term of one kind;
    /// - a term of the right kind, but of another type. A `TextMatch`
    ///   stores only the match terms under [`EqlMatch`]. So it refuses the
    ///   match terms of `matching()`.
    #[error("the output has a term of the type `{term}` that the EQL type does not store")]
    TermNotStored {
        /// The Rust type of the term, from [`std::any::type_name`], such as
        /// the path of `OreBlockTerm<i32>`.
        term: &'static str,
    },
    /// The EQL type stores a term that the output does not have.
    #[error("there is no term for the key `{key}` of the EQL type")]
    TermMissing {
        /// The key of the term in the EQL value, such as `hm`.
        key: &'static str,
    },
    /// A term of the output cannot be written to its key of the EQL type.
    ///
    /// A `bf` stores each position of a filter as a `smallint`. Each
    /// position of a filter under [`EqlMatch`] is below 2048, so it fits a
    /// `smallint`. So no stored type returns this error.
    ///
    /// A [`QueryBloomFilter`] returns it for match terms with no position.
    /// EQL's SQL raises on a query whose filter is empty. A match query of
    /// text with no token does not reach it: the engine refuses that text
    /// first.
    #[error("a term of the type `{term}` cannot be written to the EQL type")]
    TermNotWritten {
        /// The Rust type of the term, from [`std::any::type_name`], such as
        /// the path of `MatchTerms<EqlMatch>` for `bf`.
        term: &'static str,
    },
    /// A term of the stored value cannot be read as its kind of term, such
    /// as an `hm` that is not hex.
    #[error("a stored term of the type `{term}` cannot be read")]
    TermNotRead {
        /// The Rust type of the term, from [`std::any::type_name`], such as
        /// the path of `EqualityTerm` for `hm`.
        term: &'static str,
    },
    /// A label could not be written to `l`, or read from it.
    #[error(transparent)]
    Label(#[from] LabelError),
    /// The output has a label that the type has no place for.
    ///
    /// Each stored EQL v4 type stores every label in `l`, so no type of
    /// this crate returns it.
    #[error("the type has no place for the label `{key}`")]
    LabelNotStored {
        /// The key of the label, such as `tenant_id`.
        key: &'static str,
    },
    /// A label of the output is not of the type of the field that stores
    /// its kind.
    ///
    /// Each stored EQL v4 type stores every label in `l`, as JSON, so no
    /// type of this crate returns it.
    #[error("the label `{key}` is not of the type that stores it")]
    LabelNotRead {
        /// The key of the label, such as `tenant_id`.
        key: &'static str,
    },
    /// `c` cannot be read as a sealed value.
    #[error("`c` cannot be read as a sealed value")]
    Ciphertext(#[source] stack_encrypt::Error),
    /// `c` is a sealed value that is refused before a key is requested.
    /// The version of its local ciphertext is not known. Or its length is
    /// not one that the plaintext seals to, such as a sealed `i64` for an
    /// output of an `i32`.
    ///
    /// Only a plaintext of a fixed width has a length to compare. Text has
    /// no fixed width, so a sealed `i64` in the `c` of a `TextEq` is not
    /// refused here. Decryption refuses it with
    /// [`Error::OpenedType`](stack_encrypt::Error::OpenedType), after a
    /// key request.
    #[error("`c` is not a sealed value of the plaintext of the output")]
    SealedValue(#[from] SealedValueError),
    /// The table or the column of `i` is not a path segment, such as a
    /// name that ends in a space.
    #[error("the table or the column of `i` is not a path segment")]
    StoredPath(#[source] PathError),
}

/// A visitor refuses a sequence or a record.
impl From<UnsupportedShape> for OutputError {
    fn from(_: UnsupportedShape) -> Self {
        Self::NotOneValue
    }
}

/// An encrypted component that is stored as it is cannot fail.
impl From<Infallible> for OutputError {
    fn from(never: Infallible) -> Self {
        match never {}
    }
}

/// A label that is not of the type of its field.
impl From<LabelValueError> for OutputError {
    fn from(error: LabelValueError) -> Self {
        Self::LabelNotRead { key: error.key() }
    }
}

/// The refusals of the visitor that the derive writes.
impl VisitorError for OutputError {
    fn path_missing() -> Self {
        Self::NoPath
    }

    fn path_not_stored() -> Self {
        Self::PathNotStored
    }

    /// A reader gives the sealed value first, so an output with none is not
    /// one value.
    fn ciphertext_missing() -> Self {
        Self::NotOneValue
    }

    /// The field of a term is named for its key, such as `hm`.
    fn term_missing(field: &'static str) -> Self {
        Self::TermMissing { key: field }
    }

    fn term_not_stored(term: &'static str) -> Self {
        Self::TermNotStored { term }
    }

    fn label_missing(key: &'static str) -> Self {
        Self::Label(LabelError::Missing { key })
    }

    fn label_not_stored(key: &'static str) -> Self {
        Self::LabelNotStored { key }
    }
}

/// A caller whose errors are Stack Encrypt's can use `?` on the result of
/// `transcode` and of `into_output`.
impl From<OutputError> for stack_encrypt::Error {
    fn from(error: OutputError) -> Self {
        stack_encrypt::Error::Other(Box::new(error))
    }
}

/// A stored record of EQL types names `TranscodeError`, the error of
/// every stored record. The error of an EQL value converts into it, kept
/// as its source.
impl From<OutputError> for TranscodeError {
    fn from(error: OutputError) -> Self {
        TranscodeError::field(error)
    }
}

/// `v`: the version of the stored form. It stores no encrypted component.
/// The typed half builds it with its default, and the way back drops it.
impl<T, const VERSION: u16> EncryptedFrom<T> for SchemaVersion<VERSION> {
    type Component = Nothing;
    type Error = Infallible;

    fn from_component(_: Nothing) -> Result<Self, Infallible> {
        Ok(SchemaVersion::default())
    }

    fn try_into_component(self) -> Result<Nothing, Infallible> {
        Ok(Nothing)
    }
}

/// `c`: the prefix `stack-encrypt:1:`, then the sealed value in base64,
/// for every plaintext. The way back reads a `c` that starts with `rc:1:`
/// too.
impl<T> EncryptedFrom<T> for Ciphertext {
    type Component = SealedValue;
    type Error = OutputError;

    fn from_component(leaf: SealedValue) -> Result<Self, OutputError> {
        Ok(Ciphertext::from_sealed(&leaf))
    }

    /// # Errors
    ///
    /// [`OutputError::Ciphertext`] for a `c` of another prefix, or one
    /// whose base64 or layout cannot be read.
    fn try_into_component(self) -> Result<SealedValue, OutputError> {
        self.to_sealed().map_err(OutputError::Ciphertext)
    }
}

/// `i`: a labelled path of two segments, the table, then the column, for
/// every plaintext.
impl<T> EncryptedFrom<T> for Identifier {
    type Component = Path;
    type Error = OutputError;

    /// # Errors
    ///
    /// [`OutputError::PathLength`] for a path of another length, and
    /// [`OutputError::Column`] when [`Identifier::for_column`] refuses it.
    fn from_component(path: Path) -> Result<Self, OutputError> {
        let [table, column] =
            <[PathSegment; 2]>::try_from(path.into_segments()).map_err(|segments| {
                OutputError::PathLength {
                    segments: segments.len(),
                }
            })?;
        let (table, column) = (table.as_str().to_owned(), column.as_str().to_owned());
        Identifier::for_column(table, column)
            .map(stack_encrypt::NonEmpty::into_inner)
            .map_err(OutputError::Column)
    }

    /// # Errors
    ///
    /// [`OutputError::StoredPath`] when the table or the column is not a
    /// path segment.
    fn try_into_component(self) -> Result<Path, OutputError> {
        Path::from_texts([self.t, self.c]).map_err(OutputError::StoredPath)
    }
}

/// `hm`: the equality term in hex, for every plaintext. A null has an
/// equality term too.
impl<T> EncryptedFrom<T> for Hmac256 {
    type Component = EqualityTerm;
    type Error = OutputError;

    fn from_component(term: EqualityTerm) -> Result<Self, OutputError> {
        Ok(super::hmac256(&term))
    }

    /// # Errors
    ///
    /// [`OutputError::TermNotRead`] of an [`EqualityTerm`] when `hm` is not hex,
    /// or not the length of an equality term.
    fn try_into_component(self) -> Result<EqualityTerm, OutputError> {
        let not_read = || OutputError::TermNotRead {
            term: std::any::type_name::<EqualityTerm>(),
        };
        let bytes = hex::decode(&self.0).map_err(|_| not_read())?;
        EqualityTerm::try_from(bytes.as_slice()).map_err(|_| not_read())
    }
}

/// `bf`: each position of the match terms under [`EqlMatch`], as a
/// `smallint`, for a plaintext of `String` only. A null has no match
/// terms. So a stored type with a `bf` is built from text, and never from
/// an `Option` of text.
impl EncryptedFrom<String> for BloomFilter {
    type Component = MatchTerms<EqlMatch>;
    type Error = OutputError;

    /// # Errors
    ///
    /// [`OutputError::TermNotWritten`] of the match terms for a position
    /// that does not fit a `smallint`. No filter under [`EqlMatch`] has
    /// one.
    fn from_component(terms: MatchTerms<EqlMatch>) -> Result<Self, OutputError> {
        super::bloom_filter(terms.positions()).map_err(|_| OutputError::TermNotWritten {
            term: std::any::type_name::<MatchTerms<EqlMatch>>(),
        })
    }

    /// # Errors
    ///
    /// [`OutputError::TermNotRead`] of the match terms for a negative
    /// position. The same error refuses a position of 2048 or more, the
    /// size of the filter of [`EqlMatch`].
    fn try_into_component(self) -> Result<MatchTerms<EqlMatch>, OutputError> {
        let not_read = || OutputError::TermNotRead {
            term: std::any::type_name::<MatchTerms<EqlMatch>>(),
        };
        let positions = self
            .0
            .into_iter()
            .map(|position| u16::try_from(position).map_err(|_| not_read()))
            .collect::<Result<Vec<u16>, OutputError>>()?;
        MatchTerms::from_positions(positions).map_err(|_| not_read())
    }
}

/// `bf` of a query: each position of the match terms of the query under
/// [`EqlMatch`], as a `smallint`. A query of the match index takes a
/// `String`, and sends these terms.
impl EncryptedFrom<String> for QueryBloomFilter {
    type Component = MatchTerms<EqlMatch>;
    type Error = OutputError;

    /// # Errors
    ///
    /// [`OutputError::TermNotWritten`] of the match terms when they have no
    /// position. EQL's SQL raises on a query whose filter is empty, and the
    /// engine refuses the text of such a query before any key request.
    /// The same error refuses a position that does not fit a `smallint`.
    fn from_component(terms: MatchTerms<EqlMatch>) -> Result<Self, OutputError> {
        let not_written = || OutputError::TermNotWritten {
            term: std::any::type_name::<MatchTerms<EqlMatch>>(),
        };
        if terms.positions().is_empty() {
            return Err(not_written());
        }
        super::bloom_filter(terms.positions())
            .map(QueryBloomFilter)
            .map_err(|_| not_written())
    }

    /// # Errors
    ///
    /// [`OutputError::TermNotRead`] of the match terms, as for the `bf` of
    /// a stored type.
    fn try_into_component(self) -> Result<MatchTerms<EqlMatch>, OutputError> {
        <BloomFilter as EncryptedFrom<String>>::try_into_component(self.0)
    }
}

/// `l`: each label as the JSON of its value, under its key. See
/// [`Labels::with_label`] and [`Labels::label`].
impl StoredLabels for Labels {
    type Error = LabelError;

    fn with_label<LABEL>(self, label: &LABEL) -> Result<Self, LabelError>
    where
        LABEL: Label,
    {
        Labels::with_label(self, label)
    }

    fn label<LABEL>(&self) -> Result<LABEL, LabelError>
    where
        LABEL: DeserializeLabel,
    {
        Labels::label(self)
    }
}

/// `l` is its own encrypted component, for every plaintext.
impl<T> EncryptedFrom<T> for Labels {
    type Component = Labels;
    type Error = Infallible;

    fn from_component(labels: Labels) -> Result<Self, Infallible> {
        Ok(labels)
    }

    fn try_into_component(self) -> Result<Labels, Infallible> {
        Ok(self)
    }
}

#[cfg(test)]
mod tests {
    use stack_encrypt::index::{OpeTerm, OreBlockTerm};
    use stack_encrypt::output::{Encrypted, HCons, HNil, Transcode};
    use stack_encrypt::Orderable;

    use super::*;
    use crate::v4::plaintext::{Date, Decimal, Timestamp};
    use crate::v4::DomainType;
    use crate::v4::{
        bigint, boolean, date, double, integer, numeric, real, smallint, text, timestamp,
    };

    /// The JSON key of an EQL value that stores a kind of term. A term has
    /// no key of its own, so the test names the key of each kind.
    trait JsonKey {
        const JSON_KEY: &'static str;
    }

    impl JsonKey for EqualityTerm {
        const JSON_KEY: &'static str = "hm";
    }

    impl JsonKey for MatchTerms<EqlMatch> {
        const JSON_KEY: &'static str = "bf";
    }

    impl<T: Orderable> JsonKey for OreBlockTerm<T> {
        const JSON_KEY: &'static str = "ob";
    }

    impl<T: Orderable> JsonKey for OpeTerm<T> {
        const JSON_KEY: &'static str = "op";
    }

    /// The keys of a list of terms, as the JSON keys of an EQL value.
    trait JsonKeys {
        fn json_keys() -> Vec<&'static str>;
    }

    impl JsonKeys for HNil {
        fn json_keys() -> Vec<&'static str> {
            Vec::new()
        }
    }

    impl<TERM, REST> JsonKeys for HCons<TERM, REST>
    where
        TERM: JsonKey,
        REST: JsonKeys,
    {
        fn json_keys() -> Vec<&'static str> {
            [TERM::JSON_KEY]
                .into_iter()
                .chain(REST::json_keys())
                .collect()
        }
    }

    /// The terms of `STORED` as the visitor that the derive writes reads
    /// them for the plaintext `T`, and as the catalog names them.
    fn terms_of<STORED, T, TERMS>() -> (Vec<&'static str>, Vec<&'static str>)
    where
        STORED: Transcode<SealedValue, Encrypted<T, TERMS, HNil>> + DomainType,
        TERMS: JsonKeys,
    {
        (
            TERMS::json_keys(),
            STORED::term_json_keys_static()
                .expect("a scalar type names its terms")
                .to_vec(),
        )
    }

    /// The name and the terms of each stored type that is built from a
    /// typed output. The visitor reads the first list of terms. The catalog
    /// names the second.
    macro_rules! terms_of_each {
        ($($family:ident($plaintext:ty): [$($type:ident),+]),+ $(,)?) => {
            [$($((stringify!($type), terms_of::<$family::$type, $plaintext, _>())),+),+]
        };
    }

    #[test]
    fn each_stored_type_reads_the_terms_that_the_catalog_names_in_its_order() {
        let types = terms_of_each![
            text(String): [
                Text, TextEq, TextMatch, TextOrdOre, TextOrd, TextOrdOpe, TextSearchOre, TextSearch
            ],
            boolean(bool): [Boolean],
            smallint(i16): [Smallint, SmallintEq, SmallintOrdOre, SmallintOrd, SmallintOrdOpe],
            integer(i32): [Integer, IntegerEq, IntegerOrdOre, IntegerOrd, IntegerOrdOpe],
            bigint(i64): [Bigint, BigintEq, BigintOrdOre, BigintOrd, BigintOrdOpe],
            real(f32): [Real, RealEq, RealOrdOre, RealOrd, RealOrdOpe],
            double(f64): [Double, DoubleEq, DoubleOrdOre, DoubleOrd, DoubleOrdOpe],
            numeric(Decimal): [Numeric, NumericEq, NumericOrdOre, NumericOrd, NumericOrdOpe],
            date(Date): [Date, DateEq, DateOrdOre, DateOrd, DateOrdOpe],
            timestamp(Timestamp): [Timestamp, TimestampEq, TimestampOrdOre, TimestampOrd, TimestampOrdOpe],
        ];

        assert_eq!(
            types.len(),
            49,
            "text should have eight stored types, eight families five each, and boolean one"
        );
        for (name, (read, catalog)) in types {
            assert_eq!(
                read, catalog,
                "{name}: the visitor should read the catalog's terms"
            );
        }
    }

    mod given_an_hm_that_is_not_an_equality_term {
        use super::*;

        #[test]
        fn is_refused_as_an_equality_term() {
            for (hm, why) in [("zz", "not hex"), ("abcd", "too short")] {
                let refused =
                    <Hmac256 as EncryptedFrom<String>>::try_into_component(Hmac256(hm.into()));

                assert_eq!(
                    refused.err().and_then(|error| match error {
                        OutputError::TermNotRead { term } => Some(term),
                        _ => None,
                    }),
                    Some(std::any::type_name::<EqualityTerm>()),
                    "an `hm` that is {why} should be refused as an equality term"
                );
            }
        }
    }

    mod given_a_stored_bf {
        use proptest::prelude::*;

        use super::*;

        /// The size of the filter of [`EqlMatch`].
        const FILTER_SIZE: i16 = 2048;

        /// A stored position. Most are in the filter. Some are at its
        /// edges, or anywhere.
        fn position() -> impl Strategy<Value = i16> {
            prop_oneof![
                8 => 0..FILTER_SIZE,
                1 => Just(-1),
                1 => Just(FILTER_SIZE),
                1 => any::<i16>(),
            ]
        }

        proptest! {
            /// `MatchTerms::from_positions` sorts the positions and drops
            /// each duplicate. It has no rule on the count of positions.
            #[test]
            fn is_read_exactly_when_each_position_is_in_the_filter(
                positions in prop::collection::vec(position(), 0..64),
            ) {
                let in_filter = positions
                    .iter()
                    .all(|position| (0..FILTER_SIZE).contains(position));

                let read = <BloomFilter as EncryptedFrom<String>>::try_into_component(BloomFilter(
                    positions.clone(),
                ));

                match read {
                    Ok(terms) => {
                        prop_assert!(in_filter, "a position outside the filter should be refused");
                        let mut expected = positions;
                        expected.sort_unstable();
                        expected.dedup();
                        let read_back: Vec<i16> = terms
                            .positions()
                            .iter()
                            .map(|&position| i16::try_from(position).expect("below 2048"))
                            .collect();
                        prop_assert_eq!(
                            read_back,
                            expected,
                            "the terms should be the positions, sorted, with no duplicate"
                        );
                    }
                    Err(error) => {
                        prop_assert!(!in_filter, "positions in the filter should be read");
                        prop_assert!(
                            matches!(
                                error,
                                OutputError::TermNotRead { term }
                                    if term == std::any::type_name::<MatchTerms<EqlMatch>>()
                            ),
                            "a position outside the filter should be refused as match terms, \
                             got: {:?}",
                            error
                        );
                    }
                }
            }
        }
    }

    mod given_the_match_terms_of_a_query {
        use super::*;

        /// `terms` of a query, as a `bf` of a query.
        fn query_bloom_filter(positions: Vec<u16>) -> Result<QueryBloomFilter, OutputError> {
            let terms = MatchTerms::<EqlMatch>::from_positions(positions)
                .expect("each position should be in the filter");
            <QueryBloomFilter as EncryptedFrom<String>>::from_component(terms)
        }

        #[test]
        fn with_no_position_are_refused_as_not_written() {
            let refused = query_bloom_filter(Vec::new());

            assert!(
                matches!(
                    refused,
                    Err(OutputError::TermNotWritten { term })
                        if term == std::any::type_name::<MatchTerms<EqlMatch>>()
                ),
                "match terms with no position should be refused as not written, got: \
                 {refused:?}"
            );
        }

        #[test]
        fn with_positions_are_written_as_each_position() {
            let written = query_bloom_filter(vec![7, 3, 2047]);

            assert_eq!(
                written.ok().map(|filter| filter.0 .0),
                Some(vec![3, 7, 2047]),
                "the `bf` should have each position, sorted"
            );
        }
    }

    mod given_an_identifier {
        use super::*;

        #[test]
        fn gives_back_the_path_that_it_was_built_from() {
            let path = Path::from_texts(["users", "email"]).expect("two segments");

            let identifier = <Identifier as EncryptedFrom<String>>::from_component(path.clone())
                .expect("a table and a column");

            assert_eq!(
                (identifier.t.as_str(), identifier.c.as_str()),
                ("users", "email"),
                "`i` should be the table, then the column"
            );
            assert_eq!(
                <Identifier as EncryptedFrom<String>>::try_into_component(identifier)
                    .expect("two path segments"),
                path,
                "`i` should give back the path"
            );
        }

        #[test]
        fn refuses_a_path_of_one_segment() {
            let refused = <Identifier as EncryptedFrom<String>>::from_component(
                Path::from_texts(["users"]).expect("a segment"),
            );

            assert!(
                matches!(refused, Err(OutputError::PathLength { segments: 1 })),
                "a path of one segment should be refused, got: {refused:?}"
            );
        }
    }
}
