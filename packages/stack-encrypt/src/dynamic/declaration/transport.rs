//! The reader of transport bytes: [`DynamicDeclaration::read_transport`].
//!
//! The bytes of an encrypted value do not say the kind of its plaintext, or
//! which labels a record states once. The declaration says both. So the
//! reader walks the declaration and the nodes together.
//!
//! The bytes come from a store, so they can be anything. The codec checks
//! their structure before the walk. The walk then checks the shape of each
//! node. It opens nothing and compares no label: `decrypt_typed` does.
//!
//! The walk calls itself once for each level of the nodes. The codec refuses
//! bytes that nest past [`MAX_DEPTH`](recipher_frame::MAX_DEPTH) before the
//! walk starts. So the walk and the output that it makes have that bound too.
//! The fields of a record and the elements of a sequence are read in a loop.

use recipher_aead::output::{Encrypted, Tree, UnderContext};
use recipher_aead::{Frame, PassthroughFrame};
use recipher_frame::TransportNode;

use super::adapters::Components;
use super::{DynamicCiphertext, DynamicDeclaration, DynamicRecord};
use crate::context::{value_in, OuterContext, PATH};
use crate::dynamic::{DynamicEncrypted, DynamicLabel, DynamicOutput};
use crate::encrypt::{outputs, EnclosingContext};
use crate::error::refusal::{self, Reason};
use crate::output::Path;
use crate::{ContextPiece, Error, SealedValue, SealedValueError};

impl DynamicDeclaration {
    /// Reads the output of this declaration from transport bytes, so that
    /// [`decrypt_typed`](crate::decrypt::DecryptionDeclaration::decrypt_typed)
    /// can open it.
    ///
    /// [`write_transport`](crate::dynamic::write_transport) writes the bytes.
    /// The output is the one that was written, with two differences:
    ///
    /// - It has no term. Decryption reads none. A term in the bytes is
    ///   dropped, whether this declaration has its index or not. So a caller
    ///   can leave the terms out of the bytes.
    /// - A record has the labels of its first encrypted value, in the order
    ///   of the declaration. The bytes have a copy of each label in every
    ///   encrypted value of the record. The copies are not compared. A value
    ///   that was sealed under other labels does not open. The error is then
    ///   [`Error::Aead`].
    ///
    /// The bytes can nest [`MAX_DEPTH`](recipher_frame::MAX_DEPTH) levels deep.
    /// No limit is on the number of bytes, fields, or elements. The time and
    /// the memory of this call are in proportion to the number of bytes and of
    /// fields in this declaration.
    ///
    /// This call requests no key and authenticates nothing. Only decryption
    /// says that a value is genuine.
    ///
    /// # Records with no encrypted value
    ///
    /// The bytes of such a record have no label. An example is a record whose
    /// only encrypted field is an empty sequence. The output then has each
    /// label whose value is in this declaration. It lacks a label that the
    /// caller gives on each call, so `decrypt_typed` refuses the record.
    ///
    /// # Errors
    ///
    /// - [`Error::OpenedType`] when the bytes are not one ciphertext. They
    ///   are nested too deep, repeat a key, have an unknown kind of node, or
    ///   have bytes left over.
    /// - [`Error::OpenedType`] when a sealed value is not one that this build
    ///   can read.
    /// - [`Error::OpenedType`] when a record lacks a field of this
    ///   declaration, or has an entry that no field names. It is the error for
    ///   a part of an encrypted value that is not a ciphertext, a label, or a
    ///   term too.
    /// - [`Error::Input`] with the reason `outputs_not_map`, `not_an_array`,
    ///   or `not_an_object` when a node has another shape than this
    ///   declaration.
    /// - [`Error::Input`] with the reason `no_ciphertext_node`,
    ///   `no_passthrough_node`, or `no_label_node` when a part is missing.
    /// - [`Error::Input`] with the reason `not_passthrough` or `not_label`
    ///   when a part is not the part that its key names.
    /// - [`Error::Input`] with the reason `field_type` when a sealed value has
    ///   another length than a value of the stated plaintext.
    /// - [`Error::Input`] with the reason `no_plaintext` when an encrypted
    ///   value has no stated plaintext.
    /// - [`Error::ContextMismatch`] when the path of a value in a record does
    ///   not start with the labelled path of the record.
    ///
    /// # Examples
    ///
    /// ```
    /// use stack_encrypt::decrypt::DecryptionDeclaration as _;
    /// use stack_encrypt::dynamic::{write_transport, DynamicDeclaration};
    /// use stack_encrypt::encrypt::EncryptionDeclaration as _;
    /// use stack_encrypt::{Controlled as _, StackCipher};
    ///
    /// # tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap().block_on(async {
    /// // `with_detected_credentials` reads the credentials from the
    /// // environment, or from the profile that `npx stash auth login` writes.
    /// # #[cfg(feature = "http")]
    /// # async fn with_zerokms() -> Result<(), stack_encrypt::Error> {
    /// let cipher = StackCipher::with_detected_credentials().await?;
    /// # drop(cipher); Ok(()) }
    /// # let cipher = StackCipher::builder().kms(stack_encrypt::kms::FakeDataKeySource::new()).init().await?;
    /// let email: DynamicDeclaration = serde_json::from_str(
    ///     r#"{ "ciphertext": {
    ///         "path": ["users", "email"],
    ///         "plaintext": { "kind": "string" }
    ///     } }"#,
    /// )?;
    /// let output = email
    ///     .clone()
    ///     .encrypt("ada@example.com", &cipher.default_keyset())
    ///     .typed()
    ///     .await?;
    /// let bytes = write_transport(output)?;
    ///
    /// let output = email.read_transport(bytes.risky_ref())?;
    /// let opened: String = email.decrypt_typed(output, &cipher).await?;
    ///
    /// assert_eq!(opened, "ada@example.com");
    /// # Ok::<(), Box<dyn std::error::Error>>(())
    /// # }).unwrap();
    /// ```
    pub fn read_transport(&self, bytes: &[u8]) -> Result<DynamicOutput, Error> {
        let root = TransportNode::parse(bytes).map_err(|_| Error::OpenedType {
            expected: "a ciphertext in transport bytes",
        })?;
        self.read_node(root, &mut OfTheRecord::none())
    }

    /// The output of this declaration in `node`. `record` is the record that
    /// this declaration is a field of.
    fn read_node(
        &self,
        node: TransportNode<'_>,
        record: &mut OfTheRecord<'_>,
    ) -> Result<DynamicOutput, Error> {
        match self {
            Self::Ciphertext(data) => data.read_node(node, record).map(Tree::Value),
            Self::Passthrough(_) => read_passthrough(node).map(Tree::Passthrough),
            Self::Sequence(data) => {
                let TransportNode::Sequence(elements) = node else {
                    return Err(refused(Reason::NotAnArray));
                };
                elements
                    .into_iter()
                    .map(|element| data.each().read_node(element, record))
                    .collect::<Result<_, _>>()
                    .map(Tree::Sequence)
            }
            Self::Record(data) => data.read_node(node).map(Tree::UnderContext),
        }
    }
}

impl DynamicCiphertext {
    /// The value in `node`. The labels of `record` go to `record`.
    fn read_node(
        &self,
        node: TransportNode<'_>,
        record: &mut OfTheRecord<'_>,
    ) -> Result<DynamicEncrypted, Error> {
        let plaintext = self.typed_plaintext()?;
        let parts = Parts::read(node)?;
        let sealed = parts
            .sealed
            .ok_or_else(|| refused(Reason::NoCiphertextNode))?;
        let sealed = SealedValue::from_bytes(sealed)
            .and_then(|sealed| plaintext.ciphertext_of(sealed))
            .map_err(not_a_sealed_value)?;
        let path = record.own_path(parts.path)?;
        let labels = record.own_labels(parts.labels);
        Ok(Encrypted::from_parts(sealed, path, Vec::new(), labels))
    }
}

impl DynamicRecord {
    /// The record in `node`, with each of its labels once.
    fn read_node(
        &self,
        node: TransportNode<'_>,
    ) -> Result<UnderContext<Vec<DynamicLabel>, Box<DynamicOutput>>, Error> {
        let TransportNode::Map(entries) = node else {
            return Err(refused(Reason::NotAnObject));
        };
        let nodes = self.one_for_each_field(entries)?;
        let mut record = OfTheRecord::of(self.components())?;
        let fields = self
            .declared_fields()
            .zip(nodes)
            .map(|((name, field), node)| {
                field
                    .read_node(node, &mut record)
                    .map(|output| (name.to_owned(), output))
                    .map_err(|error| in_field(error, name))
            })
            .collect::<Result<_, _>>()?;
        let (path, labels) = record.into_parts()?;
        Ok(UnderContext::new(path, labels, Box::new(Tree::Map(fields))))
    }
}

/// The value in the clear in `node`.
fn read_passthrough(node: TransportNode<'_>) -> Result<PassthroughFrame, Error> {
    let TransportNode::Map(outputs) = node else {
        return Err(refused(Reason::OutputsNotMap));
    };
    match &outputs[..] {
        [(outputs::PASSTHROUGH, TransportNode::Passthrough(frame))] => Ok(owned(*frame)),
        [(outputs::PASSTHROUGH, _)] => Err(refused(Reason::NotPassthrough)),
        [] => Err(refused(Reason::NoPassthroughNode)),
        _ => Err(Error::OpenedType {
            expected: "a value in the clear, with no other part",
        }),
    }
}

/// The parts of one encrypted value, as the bytes have them.
#[derive(Default)]
struct Parts<'b> {
    /// The bytes of the sealed value.
    sealed: Option<&'b [u8]>,
    /// The full labelled path.
    path: Path,
    /// Every label, those of the record included.
    labels: Vec<DynamicLabel>,
}

impl<'b> Parts<'b> {
    /// The parts in `node`. The codec refused a map with a key twice, so each
    /// part is there once.
    fn read(node: TransportNode<'b>) -> Result<Self, Error> {
        let TransportNode::Map(parts) = node else {
            return Err(refused(Reason::OutputsNotMap));
        };
        parts
            .into_iter()
            .try_fold(Self::default(), |parts, (key, node)| parts.with(key, node))
    }

    fn with(mut self, key: &str, node: TransportNode<'b>) -> Result<Self, Error> {
        match (key, node) {
            (outputs::CIPHERTEXT, TransportNode::Single(bytes)) => self.sealed = Some(bytes),
            (PATH, TransportNode::Label(segments)) => self.path = read_path(segments)?,
            (key, TransportNode::Label(value)) => self.labels.push(read_label(key, value)?),
            // Decryption reads no term.
            (_, TransportNode::Term(_)) => {}
            _ => {
                return Err(Error::OpenedType {
                    expected: "an encrypted value with its labels and terms",
                })
            }
        }
        Ok(self)
    }
}

/// The path in the frame `segments`: a list of segments.
fn read_path(segments: Frame<'_>) -> Result<Path, Error> {
    let not_a_path = || refused(Reason::NotLabel);
    let Some(ContextPiece::List(segments)) = value_in(&owned(segments)) else {
        return Err(not_a_path());
    };
    let texts = segments
        .into_iter()
        .map(|segment| match segment {
            ContextPiece::Text(text) => Ok(text),
            _ => Err(not_a_path()),
        })
        .collect::<Result<Vec<_>, _>>()?;
    Path::from_texts(texts).map_err(|_| not_a_path())
}

/// The label under `key`, with the value in the frame `value`.
fn read_label(key: &str, value: Frame<'_>) -> Result<DynamicLabel, Error> {
    value_in(&owned(value))
        .and_then(|value| DynamicLabel::from_context(key, &value))
        .ok_or_else(|| refused(Reason::NotLabel))
}

/// What a record states once, taken out of the values that the reader reads.
struct OfTheRecord<'d> {
    /// The components of the record. `None` outside a record.
    components: Option<&'d Components>,
    /// The labelled path of the record.
    path: Path,
    /// The labels of the record in its first encrypted value. `None` until
    /// one is read.
    labels: Option<Vec<DynamicLabel>>,
}

impl<'d> OfTheRecord<'d> {
    /// No record. A value keeps its whole path and every label.
    fn none() -> Self {
        Self {
            components: None,
            path: Path::empty(),
            labels: None,
        }
    }

    fn of(components: &'d Components) -> Result<Self, Error> {
        Ok(Self {
            components: Some(components),
            path: components.output_path()?,
            labels: None,
        })
    }

    /// `path`, the full path of a value, without the path of the record.
    ///
    /// # Errors
    ///
    /// - `no_label_node` for a value with no path in a record with a labelled
    ///   one;
    /// - [`Error::ContextMismatch`] when `path` does not start with the path
    ///   of the record.
    fn own_path(&self, path: Path) -> Result<Path, Error> {
        let record = self.path.segments();
        if path.is_empty() && !record.is_empty() {
            return Err(refused(Reason::NoLabelNode));
        }
        let mut segments = path.into_segments();
        if !segments.starts_with(record) {
            let texts = segments
                .into_iter()
                .map(|segment| ContextPiece::Text(segment.as_str().to_owned().into()));
            return Err(Error::context_mismatch(&ContextPiece::List(
                texts.collect(),
            )));
        }
        Ok(Path::from_segments(segments.split_off(record.len())))
    }

    /// `labels`, every label of a value, without the labels of the record. The
    /// record keeps those of its first value.
    fn own_labels(&mut self, labels: Vec<DynamicLabel>) -> Vec<DynamicLabel> {
        let (of_the_record, own) = labels.into_iter().partition(|label| {
            self.components
                .is_some_and(|components| components.states_the_label(label.key()))
        });
        let _first = self.labels.get_or_insert(of_the_record);
        own
    }

    /// The path and the labels of the record. When no encrypted value was
    /// read, the labels are those with a value in the declaration.
    fn into_parts(self) -> Result<(Path, Vec<DynamicLabel>), Error> {
        let labels = match (self.labels, self.components) {
            (Some(labels), _) => labels,
            (None, None) => Vec::new(),
            (None, Some(components)) => {
                // A label with no value is left out of a context for
                // decryption.
                let call = OuterContext::empty().at_decryption();
                let call = EnclosingContext::of_the_call(call, (), ());
                let (_, labels, _) = components.clone().enclosing_of_a_field(call)?;
                labels
            }
        };
        Ok((self.path, labels))
    }
}

/// A copy of `frame`, for an output.
fn owned(frame: Frame<'_>) -> PassthroughFrame {
    PassthroughFrame(frame.as_bytes().to_vec())
}

/// The error for a leaf that is not a sealed value of the stated plaintext.
fn not_a_sealed_value(error: SealedValueError) -> Error {
    match error {
        SealedValueError::PlaintextLength { .. } => refused(Reason::FieldType),
        _ => Error::OpenedType {
            expected: "a sealed value that this build can read",
        },
    }
}

/// A refusal of the bytes that the caller gave.
fn refused(reason: Reason) -> Error {
    refusal::Error::bad_record(reason).into()
}

/// `error`, with the name of the field that it is about when it is a refusal
/// of the input.
fn in_field(error: Error, name: &str) -> Error {
    match error {
        Error::Input(refusal) => Error::Input(Box::new(refusal.in_field(name))),
        other => other,
    }
}

#[cfg(test)]
mod tests;
