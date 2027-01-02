//! An output as transport bytes: [`write_transport`].
//!
//! A language SDK runs this crate behind an interface that passes bytes. It
//! sends the output of encryption to its language as the transport bytes of
//! a ciphertext ([`frame::write_nodes`](crate::dynamic::frame::write_nodes)).
//! [`DynamicDeclaration::read_transport`](crate::dynamic::DynamicDeclaration::read_transport)
//! reads them back.
//!
//! A visitor writes the bytes, so this is the same code for the output of a
//! static declaration and for a [`DynamicOutput`](crate::dynamic::DynamicOutput).
//! The visitor is in this crate because a term gives neither its key nor its
//! bytes. Only code that names each kind of term can write one.

use recipher_aead::{to_frame, Encrypt, Frame};
use recipher_frame::serde::to_vec;
use recipher_frame::{CodecError, MapWriter, NodeWriter, WrittenNode};
use vitaminc_protected::{Buffer, Controlled as _};

use crate::context::PATH;
use crate::encrypt::operations::{order_value_types, OrderScheme};
use crate::encrypt::{outputs, MatchIndex};
use crate::index::{EqualityTerm, MatchOptions, MatchTerms};
use crate::output::{
    EntryVisitor, Label, MapReader, OutputVisitor, OutputsReader, Path, PathSegment, Reader,
    SequenceReader, Term, UnsupportedShape, Visitor,
};
use crate::target::{IndexSpec, Ope, Ore, OreBlock};
use crate::value::{Date, Decimal, Timestamp};
use crate::{Error, SealedValue};

/// Writes `output` as the transport bytes of a ciphertext.
///
/// It takes the output of a declaration as data, and the typed output of a
/// static declaration:
///
/// | The output | The node |
/// |---|---|
/// | One encrypted value | A map of its parts, each under its key |
/// | A value in the clear | A map with its frame under `passthrough` |
/// | A sequence | A sequence of its elements |
/// | A record | A map of its fields, each under its name |
///
/// The parts of a value are in this order:
///
/// | The part | Its key | Its node |
/// |---|---|---|
/// | The ciphertext | `c` | A sealed leaf: [`SealedValue::to_bytes`] |
/// | The labelled path | `path` | A label: a list of the segments |
/// | A label | The key of its kind, such as `tenant_id` | A label: its value |
/// | A term | The key of its index: `eq`, `match`, `ore`, `ope`, or `ore_block` | A term: its bytes |
///
/// An output states the label of a record once, around its fields. The bytes
/// have a copy in each encrypted value, and the full path of the value. So a
/// reader of one field has its whole context.
///
/// A record with no encrypted value has no place for a label of its own. An
/// example is a record whose only encrypted field is an empty sequence.
///
/// A value in the clear can be plaintext. So the bytes are in a [`Buffer`]. The
/// buffer is wiped when it is dropped.
///
/// # Errors
///
/// [`Error::UnsupportedShape`] when the output has no form in the transport
/// bytes:
///
/// - a term is not of an index in the table, or is of the match index of a
///   [`MatchConfig`](crate::index::MatchConfig) type
///   (`matching().under::<C>()`);
/// - the output is nested too deep;
/// - two parts of one value, or two fields of one record, have one key.
///
/// # Examples
///
/// ```
/// use stack_encrypt::dynamic::{write_transport, DynamicDeclaration};
/// use stack_encrypt::encrypt::EncryptionDeclaration as _;
/// use stack_encrypt::StackCipher;
///
/// # tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap().block_on(async {
/// // `with_detected_credentials` reads the credentials from the environment,
/// // or from the profile that `npx stash auth login` writes.
/// # #[cfg(feature = "http")]
/// # async fn with_zerokms() -> Result<(), stack_encrypt::Error> {
/// let cipher = StackCipher::with_detected_credentials().await?;
/// # drop(cipher); Ok(()) }
/// # let cipher = StackCipher::builder().kms(stack_encrypt::kms::FakeDataKeySource::new()).init().await?;
/// let email: DynamicDeclaration = serde_json::from_str(
///     r#"{ "ciphertext": {
///         "path": ["users", "email"],
///         "plaintext": { "kind": "string" },
///         "index": ["equality"]
///     } }"#,
/// )?;
///
/// let output = email
///     .encrypt("ada@example.com", &cipher.default_keyset())
///     .typed()
///     .await?;
/// let bytes = write_transport(output)?;
/// # assert!(!bytes.is_empty());
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// # }).unwrap();
/// ```
pub fn write_transport<OUTPUT>(output: OUTPUT) -> Result<Buffer, Error>
where
    OUTPUT: Reader<SealedValue>,
{
    recipher_frame::write_nodes(|root| output.read(ToTransport(root)))
        .map_err(|NoForm| Error::UnsupportedShape)
}

/// The refusal of an output that has no form in the transport bytes.
#[derive(Debug)]
struct NoForm;

impl From<UnsupportedShape> for NoForm {
    fn from(_: UnsupportedShape) -> Self {
        Self
    }
}

impl From<CodecError> for NoForm {
    fn from(_: CodecError) -> Self {
        Self
    }
}

/// Writes one shape of an output as one node.
struct ToTransport<'n>(NodeWriter<'n>);

impl<'n> Visitor<SealedValue> for ToTransport<'n> {
    type Value = WrittenNode<'n>;
    type Error = NoForm;

    fn encrypted<READER>(self, parts: READER) -> Result<WrittenNode<'n>, NoForm>
    where
        READER: OutputsReader<SealedValue>,
    {
        let parts = parts.read_outputs(Parts(self.0.map()?))?;
        Ok(parts.0.end()?)
    }

    fn sequence<READER>(self, mut elements: READER) -> Result<WrittenNode<'n>, NoForm>
    where
        READER: SequenceReader<SealedValue>,
    {
        let mut sequence = self.0.sequence()?;
        while let Some(element) = elements.next() {
            sequence.element(|node| element.read(ToTransport(node)))?;
        }
        Ok(sequence.end()?)
    }

    fn map<READER>(self, fields: READER) -> Result<WrittenNode<'n>, NoForm>
    where
        READER: MapReader<SealedValue>,
    {
        let fields = fields.read_entries(Fields(self.0.map()?))?;
        Ok(fields.0.end()?)
    }

    fn passthrough<VALUE>(self, value: VALUE) -> Result<WrittenNode<'n>, NoForm>
    where
        VALUE: Encrypt,
    {
        let value = to_frame(value).map_err(|_| NoForm)?;
        let mut outputs = self.0.map()?;
        outputs.entry(outputs::PASSTHROUGH, |node| {
            node.passthrough(frame_in(&value)?).map_err(NoForm::from)
        })?;
        Ok(outputs.end()?)
    }
}

/// Writes the fields of a record.
struct Fields<'n>(MapWriter<'n>);

impl EntryVisitor<SealedValue> for Fields<'_> {
    type Error = NoForm;

    fn entry<READER>(mut self, name: &str, field: READER) -> Result<Self, NoForm>
    where
        READER: Reader<SealedValue>,
    {
        self.0.entry(name, |node| field.read(ToTransport(node)))?;
        Ok(self)
    }
}

/// Writes the parts of one encrypted value.
struct Parts<'n>(MapWriter<'n>);

impl Parts<'_> {
    /// The parts with a label under `key`.
    fn with_label<VALUE>(mut self, key: &str, value: &VALUE) -> Result<Self, NoForm>
    where
        VALUE: serde::Serialize + ?Sized,
    {
        let value = to_vec(value).map_err(|_| NoForm)?;
        self.0.entry(key, |node| {
            node.label(frame_in(&value)?).map_err(NoForm::from)
        })?;
        Ok(self)
    }
}

impl OutputVisitor<SealedValue> for Parts<'_> {
    type Error = NoForm;

    fn ciphertext(mut self, sealed: SealedValue) -> Result<Self, NoForm> {
        self.0
            .entry(outputs::CIPHERTEXT, |node| node.leaf(&sealed))?;
        Ok(self)
    }

    fn path(self, path: Path) -> Result<Self, NoForm> {
        let segments: Vec<&str> = path.segments().iter().map(PathSegment::as_str).collect();
        self.with_label(PATH, &segments)
    }

    fn label<LABEL>(self, label: &LABEL) -> Result<Self, NoForm>
    where
        LABEL: Label,
    {
        self.with_label(LABEL::KEY, label.value())
    }

    fn term<TERM>(mut self, term: TERM) -> Result<Self, NoForm>
    where
        TERM: Term,
    {
        let (key, bytes) = key_and_bytes(term).ok_or(NoForm)?;
        self.0.entry(key, |node| node.term(&bytes))?;
        Ok(self)
    }
}

/// The frame in `value`. A writer of frames wrote it.
fn frame_in(value: &Buffer) -> Result<Frame<'_>, NoForm> {
    Frame::parse(value.risky_ref()).map_err(|_| NoForm)
}

/// The key of the index of `term`, and the bytes of `term`. `None` for a kind
/// of term that no index in the data of a declaration derives.
fn key_and_bytes<TERM>(term: TERM) -> Option<(&'static str, Vec<u8>)>
where
    TERM: Term,
{
    let term = match term.downcast::<EqualityTerm>() {
        Ok(equality) => return Some((IndexSpec::Equality.output_key(), equality.into())),
        Err(term) => term,
    };
    let term = match term.downcast::<MatchTerms<MatchIndex>>() {
        Ok(terms) => {
            let index = IndexSpec::Match(MatchOptions::default());
            return Some((index.output_key(), terms.into()));
        }
        Err(term) => term,
    };
    order_bytes(Ore, term)
        .or_else(|term| order_bytes(Ope, term))
        .or_else(|term| order_bytes(OreBlock, term))
        .ok()
}

/// The key of `scheme`, and the bytes of `term`, when `term` is an order term
/// of `scheme`. Otherwise `term`.
fn order_bytes<SCHEME, TERM>(scheme: SCHEME, term: TERM) -> Result<(&'static str, Vec<u8>), TERM>
where
    SCHEME: OrderScheme,
    TERM: Term,
{
    /// Tries each type that an order index takes.
    macro_rules! of_each_type {
        ($($(#[$gate:meta])? $variant:ident: $value:ty),* $(,)?) => {{
            $(
                let term = match term.downcast::<SCHEME::Term<$value>>() {
                    Ok(term) => return Ok((scheme.spec().output_key(), term.into())),
                    Err(term) => term,
                };
            )*
            Err(term)
        }};
    }
    order_value_types!(of_each_type)
}

#[cfg(test)]
mod tests {
    use recipher_aead::output::{list, Encrypted, HNil};
    use recipher_aead::plaintext::ValueKind;
    use recipher_aead::PassthroughFrame;
    use recipher_frame::{TransportNode, ARRAY, MAX_DEPTH};

    use super::*;
    use crate::context::{label, TenantId};
    use crate::encrypt::{ciphertext, Declaration as _, EncryptionDeclaration as _};
    use crate::index::DefaultMatch;
    use crate::output::{CiphertextOfKind, IntoLeaf as _, Tree};
    use crate::segment;
    use crate::tests::cipher;

    /// A tree with no label that a test puts a term in.
    type Clear = Tree<CiphertextOfKind<SealedValue>, Vec<EqualityTerm>, Vec<TenantId<u64>>>;

    fn is_unsupported<T>(result: Result<T, Error>) -> bool {
        matches!(result, Err(Error::UnsupportedShape))
    }

    /// A sealed text.
    async fn sealed() -> SealedValue {
        let cipher = cipher().await;
        let output = ciphertext()
            .of::<String>()
            .path(segment!("email"))
            .encrypt("ada", &cipher.default_keyset())
            .typed()
            .await
            .expect("text should encrypt");
        output.into_parts().0.into_leaf()
    }

    fn of_text(sealed: SealedValue) -> CiphertextOfKind<SealedValue> {
        CiphertextOfKind::try_from_leaf(sealed, ValueKind::String).expect("the leaf is text")
    }

    mod given_a_term {
        use super::*;

        #[test]
        fn has_the_key_of_its_index_and_its_own_bytes() {
            assert_eq!(
                key_and_bytes(EqualityTerm::from_bytes([7; 32])),
                Some(("eq", vec![7; 32])),
                "an equality term is its 32 bytes"
            );
        }

        #[test]
        fn has_no_key_when_no_index_in_data_derives_it() {
            struct Another;
            impl Term for Another {}

            assert_eq!(key_and_bytes(Another), None, "a kind of another crate");
            assert_eq!(
                key_and_bytes(
                    MatchTerms::<DefaultMatch>::from_bytes(&[3, 0]).expect("the position is set")
                ),
                None,
                "match terms of a type of options"
            );
        }

        #[tokio::test]
        async fn that_has_no_key_is_refused() {
            struct Another;
            impl Term for Another {}
            let output: Encrypted<_, _, HNil> = Encrypted::from_parts(
                of_text(sealed().await),
                Path::empty(),
                list![Another],
                list![],
            );

            assert!(
                is_unsupported(write_transport(output)),
                "a term with no key should be refused"
            );
        }
    }

    mod given_two_parts_of_one_key {
        use super::*;

        #[tokio::test]
        async fn refuses_them() {
            let output = Encrypted::from_parts(
                of_text(sealed().await),
                Path::empty(),
                Vec::<EqualityTerm>::new(),
                vec![TenantId(1u64), TenantId(2u64)],
            );

            assert!(
                is_unsupported(write_transport(output)),
                "a key is in a map once"
            );
        }

        #[test]
        fn refuses_two_fields_of_one_name() {
            let id = || {
                let null = PassthroughFrame(vec![recipher_frame::tags::NULL]);
                ("id".to_owned(), Clear::Passthrough(null))
            };

            assert!(
                is_unsupported(write_transport(Clear::Map(vec![id(), id()]))),
                "a field is in a record once"
            );
        }
    }

    mod given_a_value_at_the_limit_of_the_depth {
        use super::*;

        /// A value in the clear of `n` lists, one in another.
        fn lists(n: usize) -> Clear {
            let mut frame = [ARRAY, 1, 0, 0, 0].repeat(n);
            frame.push(recipher_frame::tags::NULL);
            Clear::Passthrough(PassthroughFrame(frame))
        }

        /// The map of the value is one level. Its node is another.
        #[test]
        fn refuses_one_level_more() {
            assert!(
                write_transport(lists(MAX_DEPTH - 2)).is_ok(),
                "the limit should be allowed"
            );
            assert!(
                is_unsupported(write_transport(lists(MAX_DEPTH - 1))),
                "a reader would refuse the bytes"
            );
        }
    }

    mod given_bytes_that_are_not_a_frame {
        use super::*;

        #[test]
        fn refuses_the_value_in_the_clear() {
            let two = Clear::Passthrough(PassthroughFrame(vec![recipher_frame::tags::NULL; 2]));

            assert!(
                is_unsupported(write_transport(two)),
                "a value in the clear is one frame"
            );
        }
    }

    mod given_the_output_of_a_static_declaration {
        use super::*;

        #[tokio::test]
        async fn writes_each_part_under_its_key_in_order() {
            let cipher = cipher().await;
            let output = ciphertext()
                .of::<String>()
                .index(crate::encrypt::equality())
                .path(label(segment!("email")))
                .partition(label(TenantId(42u64)))
                .encrypt("ada", &cipher.default_keyset())
                .typed()
                .await
                .expect("text should encrypt");

            let bytes = write_transport(output).expect("the output has transport bytes");

            match TransportNode::parse(bytes.risky_ref()).expect("the bytes are one ciphertext") {
                TransportNode::Map(parts) => assert!(
                    matches!(
                        &parts[..],
                        [
                            ("c", TransportNode::Single(_)),
                            ("path", TransportNode::Label(_)),
                            ("tenant_id", TransportNode::Label(_)),
                            ("eq", TransportNode::Term(_)),
                        ]
                    ),
                    "the ciphertext, the path, the label, then the term, got: {:?}",
                    parts.iter().map(|(key, _)| key).collect::<Vec<_>>()
                ),
                other => panic!("one value should be a map, got: {other:?}"),
            }
        }
    }
}
