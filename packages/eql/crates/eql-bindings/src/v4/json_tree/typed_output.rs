//! A [`JsonTreeDocument`] built from the typed output of a `json_tree()`,
//! and the way back.
//!
//! The output of `json_tree().of::<T>()` has no sealed value. Its one term
//! is the stored tree, a [`JsonDocument`]. The visitor writes the three
//! keys of that one term, `h`, `sv`, and `q`. The derive writes one key for
//! each term, so this visitor and its impls are written by hand.
//!
//! The visitor reads the labelled path into `i` and every label into `l`,
//! as the visitor of each generated stored type does.

use serde_json::Value;
use stack_encrypt::index::json::JsonDocument;
use stack_encrypt::output::stored::{EncryptedFrom, LabelsFromStored};
use stack_encrypt::output::{
    list, EncryptedTerms, HList, IntoOutput, Label, NoCiphertext, OutputVisitor, OutputsReader,
    Path, Term, Transcode, Visitor,
};
use stack_encrypt::SealedValue;

use super::JsonTreeDocument;
use crate::encryption::OutputError;
use crate::v4::{LabelError, Labels};
use crate::Identifier;

/// The key of the entries of a stored document. An output with no
/// document is refused as a missing term under this key.
const DOCUMENT_KEY: &str = "sv";

/// The visitor that builds a [`JsonTreeDocument`] from one output of a
/// `json_tree()`: the labelled path, the labels, and the document.
///
/// The type is public in a private module. So the `Transcode` impl can
/// name it. No other crate can name it.
#[derive(Default)]
pub struct JsonSearchVisitor {
    path: Option<Path>,
    document: Option<JsonDocument>,
    labels: Labels,
}

impl JsonSearchVisitor {
    /// The document of each part that the visitor read.
    ///
    /// # Errors
    ///
    /// [`OutputError::NoPath`] with no labelled path,
    /// [`OutputError::PathLength`] and [`OutputError::Column`] as
    /// [`Identifier`] gives them, and [`OutputError::TermMissing`] of `sv`
    /// with no document.
    fn into_document(self) -> Result<JsonTreeDocument, OutputError> {
        let path = self.path.ok_or(OutputError::NoPath)?;
        let i = <Identifier as EncryptedFrom<Value>>::from_component(path)?;
        let document = self
            .document
            .ok_or(OutputError::TermMissing { key: DOCUMENT_KEY })?;
        JsonTreeDocument::from_document(i, &document, self.labels).map_err(|_| {
            OutputError::TermNotWritten {
                term: std::any::type_name::<JsonDocument>(),
            }
        })
    }
}

impl Visitor<SealedValue> for JsonSearchVisitor {
    type Value = JsonTreeDocument;
    type Error = OutputError;

    fn encrypted<READER>(self, reader: READER) -> Result<JsonTreeDocument, OutputError>
    where
        READER: OutputsReader<SealedValue>,
    {
        reader.read_outputs(self)?.into_document()
    }
}

impl OutputVisitor<SealedValue> for JsonSearchVisitor {
    type Error = OutputError;

    /// A document has no sealed value of its own. The visitor of a stored
    /// type with no field for a sealed value refuses it the same way.
    fn ciphertext(self, _: SealedValue) -> Result<Self, OutputError> {
        Err(OutputError::NotOneValue)
    }

    fn path(self, path: Path) -> Result<Self, OutputError> {
        if self.path.is_some() {
            return Err(OutputError::PathNotStored);
        }
        Ok(Self {
            path: Some(path),
            ..self
        })
    }

    fn label<LABEL>(self, label: &LABEL) -> Result<Self, OutputError>
    where
        LABEL: Label,
    {
        Ok(Self {
            labels: self.labels.with_label(label)?,
            ..self
        })
    }

    fn term<TERM>(self, term: TERM) -> Result<Self, OutputError>
    where
        TERM: Term,
    {
        let not_stored = || OutputError::TermNotStored {
            term: std::any::type_name::<TERM>(),
        };
        if self.document.is_some() {
            return Err(not_stored());
        }
        let document = term.downcast::<JsonDocument>().map_err(|_| not_stored())?;
        Ok(Self {
            document: Some(document),
            ..self
        })
    }
}

/// A document is built from the output of a `json_tree()` that states its
/// document, with any labels. `l` stores every label.
impl<LABELS> Transcode<SealedValue, EncryptedTerms<HList![JsonDocument], LABELS>>
    for JsonTreeDocument
{
    type Visitor = JsonSearchVisitor;

    fn visitor() -> JsonSearchVisitor {
        JsonSearchVisitor::default()
    }
}

/// A stored document gives back the output that it was built from, with
/// each label of `LABELS` read from `l`. It requests no key.
impl<LABELS> IntoOutput<EncryptedTerms<HList![JsonDocument], LABELS>> for JsonTreeDocument
where
    LABELS: for<'a> LabelsFromStored<&'a Labels, Error = LabelError>,
{
    type Error = OutputError;

    /// # Errors
    ///
    /// [`OutputError::StoredPath`] when the table or the column of `i` is
    /// not a path segment. [`OutputError::Label`] when `l` lacks a label of
    /// `LABELS`, or has one of another type. [`OutputError::TermNotRead`]
    /// of a [`JsonDocument`] when `h`, `sv`, and `q` are not a document.
    fn into_output(self) -> Result<EncryptedTerms<HList![JsonDocument], LABELS>, OutputError> {
        let document = self.document().map_err(|_| OutputError::TermNotRead {
            term: std::any::type_name::<JsonDocument>(),
        })?;
        let labels = LABELS::from_stored(&self.l)?;
        let path = <Identifier as EncryptedFrom<Value>>::try_into_component(self.i)?;
        Ok(EncryptedTerms::from_parts(
            NoCiphertext,
            path,
            list![document],
            labels,
        ))
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;
    use stack_encrypt::context::TenantId;
    use stack_encrypt::index::EqualityTerm;
    use stack_encrypt::output::{HNil, Reader as _};

    use super::*;
    use crate::encoding::{Base64Text, Base85Text};

    /// The wire form of a stored tree of one node: a header with no tag,
    /// one entry, and its projection.
    fn tree() -> Value {
        let mut header = vec![1, 1];
        header.extend([0; 4 + 16 + 16 + 2]);
        json!({
            "h": Base64Text::encode(header).as_str(),
            "sv": [{
                "s": Base64Text::encode([0xaa; 16]).as_str(),
                "c": Base85Text::encode([0; 28]).as_str(),
                "x": Base64Text::encode([0xcc; 8]).as_str(),
            }],
            "q": {"sv": [{
                "s": Base64Text::encode([0xaa; 16]).as_str(),
                "vs": Base64Text::encode([0xbb; 16]).as_str(),
            }], "el": []},
        })
    }

    /// The stored tree of [`tree`].
    fn document() -> JsonDocument {
        serde_json::from_value(tree()).expect("the wire form of a stored tree")
    }

    /// The output of a document, with the labels `LABELS`.
    type Document<LABELS = HNil> = EncryptedTerms<HList![JsonDocument], LABELS>;

    /// A path of the segments `texts`.
    fn path<const N: usize>(texts: [&'static str; N]) -> Path {
        Path::from_texts(texts).expect("each text is a path segment")
    }

    /// The output of the column `users`, `profile`, with the labels
    /// `labels`.
    fn output<LABELS>(labels: LABELS) -> Document<LABELS> {
        EncryptedTerms::from_parts(
            NoCiphertext,
            path(["users", "profile"]),
            list![document()],
            labels,
        )
    }

    mod given_the_output_of_a_document {
        use super::*;

        #[test]
        fn writes_the_column_and_the_tree_with_no_l() {
            let stored = output(list![])
                .transcode::<JsonTreeDocument>()
                .expect("the output of a document");

            let mut expected = tree();
            let object = expected.as_object_mut().expect("an object");
            let _ = object.insert("v".into(), json!(4));
            let _ = object.insert("i".into(), json!({"t": "users", "c": "profile"}));
            assert_eq!(
                serde_json::to_value(&stored).expect("a document is written"),
                expected,
                "the document should be `v`, `i`, and the tree, with no `l`"
            );
        }

        #[test]
        fn writes_each_label_to_l() {
            let stored = output(list![TenantId(42u64)])
                .transcode::<JsonTreeDocument>()
                .expect("the output of a document");

            assert_eq!(
                serde_json::to_value(&stored).expect("a document is written")["l"],
                json!({"tenant_id": 42}),
                "`l` should have the tenant"
            );
        }

        #[test]
        fn gives_back_the_output() {
            let stored = output(list![TenantId(42u64)])
                .transcode::<JsonTreeDocument>()
                .expect("the output of a document");

            let back: Document<HList![TenantId<u64>]> =
                stored.into_output().expect("the stored document");

            let (NoCiphertext, path_back, terms, labels) = back.into_parts();
            assert_eq!(
                (path_back, terms, labels),
                (
                    path(["users", "profile"]),
                    list![document()],
                    list![TenantId(42u64)]
                ),
                "the path, the document, and the tenant should come back"
            );
        }
    }

    mod given_an_output_to_refuse {
        use super::*;

        /// The output `output` read by the visitor of a document.
        fn read<READER>(output: READER) -> Result<JsonTreeDocument, OutputError>
        where
            READER: stack_encrypt::output::Reader<SealedValue>,
        {
            output.read(JsonSearchVisitor::default())
        }

        #[test]
        fn refuses_no_labelled_path() {
            let pathless =
                EncryptedTerms::from_parts(NoCiphertext, Path::empty(), list![document()], list![]);

            let refused = pathless.transcode::<JsonTreeDocument>();

            assert!(
                matches!(refused, Err(OutputError::NoPath)),
                "an output with no labelled path should be refused, got: {refused:?}"
            );
        }

        #[test]
        fn refuses_a_path_of_one_segment() {
            let short = EncryptedTerms::from_parts(
                NoCiphertext,
                path(["profile"]),
                list![document()],
                list![],
            );

            let refused = short.transcode::<JsonTreeDocument>();

            assert!(
                matches!(refused, Err(OutputError::PathLength { segments: 1 })),
                "a path of one segment should be refused, got: {refused:?}"
            );
        }

        #[test]
        fn refuses_a_column_longer_than_a_name_of_postgresql() {
            let long: &'static str = "c".repeat(64).leak();
            let refused = EncryptedTerms::from_parts(
                NoCiphertext,
                path(["users", long]),
                list![document()],
                list![],
            )
            .transcode::<JsonTreeDocument>();

            assert!(
                matches!(refused, Err(OutputError::Column(_))),
                "a column of 64 bytes should be refused, got: {refused:?}"
            );
        }

        #[test]
        fn refuses_an_output_with_no_document() {
            let refused = read(EncryptedTerms::<HNil>::from_parts(
                NoCiphertext,
                path(["users", "profile"]),
                HNil,
                list![],
            ));

            assert!(
                matches!(refused, Err(OutputError::TermMissing { key: "sv" })),
                "an output with no document should be refused, got: {refused:?}"
            );
        }

        #[test]
        fn refuses_a_second_document() {
            let refused = read(
                EncryptedTerms::<HList![JsonDocument, JsonDocument]>::from_parts(
                    NoCiphertext,
                    path(["users", "profile"]),
                    list![document(), document()],
                    list![],
                ),
            );

            assert!(
                matches!(
                    refused,
                    Err(OutputError::TermNotStored { term })
                        if term == std::any::type_name::<JsonDocument>()
                ),
                "a second document should be refused, got: {refused:?}"
            );
        }

        #[test]
        fn refuses_a_term_that_is_not_a_document() {
            let term = EqualityTerm::try_from([7u8; 32].as_slice()).expect("32 bytes");
            let refused = read(EncryptedTerms::<HList![EqualityTerm]>::from_parts(
                NoCiphertext,
                path(["users", "profile"]),
                list![term],
                list![],
            ));

            assert!(
                matches!(
                    refused,
                    Err(OutputError::TermNotStored { term })
                        if term == std::any::type_name::<EqualityTerm>()
                ),
                "an equality term should be refused, got: {refused:?}"
            );
        }
    }

    mod given_a_stored_document_to_refuse {
        use super::*;

        /// The stored document of the output with no label.
        fn stored() -> JsonTreeDocument {
            output(list![])
                .transcode::<JsonTreeDocument>()
                .expect("the output of a document")
        }

        #[test]
        fn refuses_a_label_that_l_does_not_have() {
            let refused: Result<Document<HList![TenantId<u64>]>, _> = stored().into_output();

            assert!(
                matches!(
                    refused,
                    Err(OutputError::Label(LabelError::Missing { key: "tenant_id" }))
                ),
                "a tenant that `l` does not have should be refused, got: {:?}",
                refused.err()
            );
        }

        #[test]
        fn refuses_a_column_that_is_not_a_path_segment() {
            let mut stored = stored();
            stored.i.c = "profile ".to_owned();

            let refused: Result<Document, _> = stored.into_output();

            assert!(
                matches!(refused, Err(OutputError::StoredPath(_))),
                "a column that ends in a space should be refused, got: {:?}",
                refused.err()
            );
        }

        #[test]
        fn refuses_a_header_that_is_not_a_header() {
            let mut stored = stored();
            stored.h = serde_json::from_value(json!("AA==")).expect("base64");

            let refused: Result<Document, _> = stored.into_output();

            assert!(
                matches!(
                    refused,
                    Err(OutputError::TermNotRead { term })
                        if term == std::any::type_name::<JsonDocument>()
                ),
                "a header of one byte should be refused, got: {:?}",
                refused.err()
            );
        }
    }
}
