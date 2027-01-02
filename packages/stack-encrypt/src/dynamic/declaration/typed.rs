//! The typed route of a dynamic declaration: it returns a
//! [`DynamicOutput`], a [`Tree`] of the typed output structs.
//!
//! A dynamic declaration has the same context as the static declaration
//! that it is written from. So it seals under the same key descriptor and
//! the same AAD, and stores the same labels and labelled path. The two call
//! the same steps of [`Ciphertext`]:
//! `seal_scalar` and `open_scalar`. Only the parts that a type names in a
//! static declaration differ: the kind of the value, and the lists. They
//! are filled when the code runs.

use recipher_aead::decrypt::Either;
use recipher_aead::output::{Encrypted, HNil, IntoLeaf as _, Tree};
use recipher_aead::{Node, Plaintext};

use super::adapters::index::StagedIndexes;
use super::stated_plaintext::DynamicPlaintext;
use super::{DynamicCiphertext, DynamicDeclaration};
use crate::cipher::CipherRef;
use crate::context::OuterContext;
use crate::dynamic::{DynamicEncrypted, DynamicLabel, DynamicOutput};
use crate::encrypt::operations::CiphertextStaged;
use crate::encrypt::{
    outputs, Ciphertext, DeclaredOutput, DecryptOutputFold, EnclosingContext, EncryptOutputFold,
    LabelContexts as _,
};
use crate::error::refusal::{self, Reason};
use crate::kms::MaybeSend;
use crate::output::Path;
use crate::{Error, KeysetCipher, Pending};

/// The output of data is a tree, whatever the data declares.
impl DeclaredOutput<HNil, HNil> for DynamicDeclaration {
    type Output = DynamicOutput;
}

/// A ciphertext seals as a [`Ciphertext`] of
/// the stated plaintext does, under the context that the data has. The
/// output is a [`Tree::Value`]. It stores the path when it is labelled, and
/// each labelled partition and bind. It has the term of each index, in the
/// order of the data.
///
/// A passthrough is the frame of the tree route, as a
/// [`Tree::Passthrough`]. A passthrough with a stated plaintext is that
/// frame too.
///
/// A sequence is a [`Tree::Sequence`] of the output of each element, in the
/// order of the elements.
///
/// A record is a [`Tree::UnderContext`] over a [`Tree::Map`]. The map has the
/// output of each field under its name, in the order of the declaration. The
/// `UnderContext` has the labelled path and the labels of the record, once. A
/// field stores only what it states itself.
///
/// # Errors
///
/// Each of these is refused before any key request:
///
/// - `no_plaintext` when the ciphertext states no plaintext;
/// - a [`GivenError`](super::GivenError) when the values of the call do not
///   fit the data.
///
/// A sequence with no element is refused for the same reasons. A record is
/// refused with `no_plaintext` when one of its fields states no plaintext, a
/// passthrough field included. A static record with such a field has no typed
/// output.
impl EncryptOutputFold<HNil, HNil, ((), ())> for DynamicDeclaration {
    fn fold_encrypt_output<'a, K>(
        self,
        staged: Self::StagedPlaintext,
        cipher: &'a KeysetCipher<'_, K>,
        enclosing: EnclosingContext<HNil, HNil, ((), ())>,
    ) -> Pending<'a, DynamicOutput, K>
    where
        K: 'static,
        DynamicOutput: MaybeSend + 'a,
    {
        match (self, staged) {
            (Self::Ciphertext(data), Either::Left(staged)) => data
                .encrypt_output(staged, cipher, enclosing.context)
                .map(Tree::Value),
            (Self::Passthrough(data), Either::Right(Either::Left(staged))) => data
                .fold_encrypt(staged, cipher, enclosing.context)
                .try_map(|stored| outputs::into_passthrough(stored).map(Tree::Passthrough)),
            (Self::Sequence(data), Either::Right(Either::Right(Either::Left(staged)))) => data
                .fold_encrypt_output(staged, cipher, enclosing)
                .map(Tree::Sequence),
            (Self::Record(data), Either::Right(Either::Right(Either::Right(staged)))) => data
                .fold_encrypt_output(staged, cipher, enclosing)
                .map(Tree::UnderContext),
            // The sink of the same data stages the value. A staged value of
            // another operation is a bug of this crate.
            _ => Pending::failed(cipher, refusal::Error::Internal.into()),
        }
    }
}

/// A ciphertext opens as a [`Ciphertext`] of
/// the stated plaintext does. The labels of the output are read with the
/// checks of the typed route, before any key request. The terms of the
/// output are dropped, as a static declaration drops them.
///
/// A [`Tree::UnderContext`] stores a path and labels over a value, as the
/// [`UnderContext`](crate::output::UnderContext) of a static record does.
/// They are read before the labels of the value, with the same checks. A
/// passthrough has no context, so a `Tree::UnderContext` over a passthrough
/// is refused. A sequence states no context of its own, so one over a
/// sequence is refused too.
///
/// A sequence opens the output of each element, as a static sequence does.
///
/// A record opens one `Tree::UnderContext` over a [`Tree::Map`]. The map has
/// one entry for each field of the data, in any order.
///
/// # Errors
///
/// Each of these is refused before any key request:
///
/// - `no_plaintext` when the ciphertext states no plaintext, or when a field
///   of a record states none;
/// - a [`GivenError`](super::GivenError) when the values of the call do not
///   fit the data;
/// - a [`GivenError`](super::GivenError) when the call has no `expect` for a
///   `given` label, or for a partition that is read from a field;
/// - [`Error::OpenedType`] when the map of a record lacks a field of the
///   data, has an entry that no field names, or has a name twice;
/// - `field_type` when the value is of another kind than the stated
///   plaintext, or is null or not as the plaintext is not;
/// - `no_ciphertext_node`, `not_passthrough`, `not_an_array`, or
///   `not_an_object` when the tree has another shape than the data, a
///   `Tree::UnderContext` over a passthrough or a sequence included;
/// - [`Error::ContextMismatch`] when a label
///   or the labelled path differs from the data.
///
/// After the leaf is authenticated, the opened value is refused with
/// [`Error::OpenedType`] when it is not of the
/// stated plaintext. A [`CiphertextOfKind`](crate::output::CiphertextOfKind)
/// built by hand can state a kind that its leaf does not have. A value in
/// the clear is refused so too, when the data states its plaintext and the
/// value is of another kind.
impl DecryptOutputFold<HNil, HNil> for DynamicDeclaration {
    /// The type of the data does not say which labels are `given`. So this
    /// list is empty, and the fold checks that the call has an `expect` for
    /// each `given` label.
    type Expected = HNil;

    fn fold_decrypt_output<'a, K>(
        self,
        stored: DynamicOutput,
        cipher: CipherRef<'a, K>,
        outer: OuterContext,
    ) -> Pending<'a, Node<Plaintext>, K>
    where
        K: 'a,
    {
        match (self, stored) {
            (declaration @ Self::Ciphertext(_), Tree::UnderContext(under)) => {
                let (path, labels, inside) = under.into_parts();
                let outer = outer.inside_stored(path, labels.into_contexts());
                declaration.fold_decrypt_output(*inside, cipher, outer)
            }
            (Self::Ciphertext(data), Tree::Value(value)) => {
                data.decrypt_output(value, cipher, outer)
            }
            (Self::Passthrough(data), Tree::Passthrough(frame)) => {
                data.fold_decrypt(outputs::passthrough(frame), cipher, outer)
            }
            (Self::Sequence(data), Tree::Sequence(elements)) => {
                data.fold_decrypt_output(elements, cipher, outer)
            }
            (Self::Record(data), Tree::UnderContext(under)) => {
                data.fold_decrypt_output(under, cipher, outer)
            }
            // A tree of another shape is refused as the tree route refuses
            // a stored value of another shape. Nothing is opened.
            (Self::Ciphertext(_), _) => Pending::failed(
                cipher,
                refusal::Error::bad_record(Reason::NoCiphertextNode).into(),
            ),
            (Self::Passthrough(_), _) => Pending::failed(
                cipher,
                refusal::Error::bad_record(Reason::NotPassthrough).into(),
            ),
            (Self::Sequence(_), _) => Pending::failed(
                cipher,
                refusal::Error::bad_record(Reason::NotAnArray).into(),
            ),
            (Self::Record(_), _) => Pending::failed(
                cipher,
                refusal::Error::bad_record(Reason::NotAnObject).into(),
            ),
        }
    }
}

/// The labels that a typed output stores for one declaration: the labels
/// that `outer` has and `enclosing` does not. `outer` is `enclosing` with
/// the components of the declaration added. The label of a path is not
/// here: an output stores its path apart from its labels.
///
/// The labels are read from the context, where the adapters of a static
/// declaration put them. So a label has the value that the caller gave, or
/// the value in the data.
///
/// # Errors
///
/// An internal error for a label of a kind that the output does not have.
pub(super) fn labels_to_store(
    outer: &OuterContext,
    enclosing: &OuterContext,
) -> Result<Vec<DynamicLabel>, Error> {
    outer
        .labels_inside(enclosing)
        .map(|(key, value)| {
            DynamicLabel::from_context(key, &value).ok_or_else(|| refusal::Error::Internal.into())
        })
        .collect()
}

/// What the typed output of a [`DynamicCiphertext`] is made from.
struct OutputParts {
    /// The plaintext that the data states.
    plaintext: DynamicPlaintext,
    /// The path that the output stores.
    path: Path,
    /// The labels that the output stores.
    labels: Vec<DynamicLabel>,
    /// The ciphertext, with no context.
    ciphertext: Ciphertext,
    /// The context of the data.
    outer: OuterContext,
}

impl DynamicCiphertext {
    /// The parts of the typed output of this data inside `outer`.
    ///
    /// The labels are the ones that this data states. `outer` can have the
    /// labels of a record. The record stores those once, around its fields.
    ///
    /// # Errors
    ///
    /// - `no_plaintext` when this data states no plaintext;
    /// - a [`GivenError`](super::GivenError) when the values of the call do
    ///   not fit this data.
    fn output_parts(self, outer: OuterContext) -> Result<OutputParts, Error> {
        let plaintext = self.typed_plaintext()?;
        let path = self.components().output_path()?;
        let enclosing = outer.clone();
        let (ciphertext, outer) = self.inside(outer)?;
        let labels = labels_to_store(&outer, &enclosing)?;
        Ok(OutputParts {
            plaintext,
            path,
            labels,
            ciphertext,
            outer,
        })
    }

    /// The plaintext of a typed output of this data, when the call has an
    /// `expect` for each `given` label, and for no label of the data.
    ///
    /// # Errors
    ///
    /// - `no_plaintext` when this data states no plaintext;
    /// - a [`GivenError`](super::GivenError) for a `given` label with no
    ///   `expect`, or for an `expect` of a label whose value is in the data.
    pub(super) fn typed_plaintext_to_open(
        &self,
        outer: &OuterContext,
    ) -> Result<DynamicPlaintext, Error> {
        let plaintext = self.typed_plaintext()?;
        self.components().check_expected_values(outer)?;
        Ok(plaintext)
    }

    /// The typed output of `staged`, sealed under the context of this data
    /// inside `outer`, with the term of each index.
    fn encrypt_output<'a, K>(
        self,
        staged: (CiphertextStaged, StagedIndexes),
        cipher: &'a KeysetCipher<'_, K>,
        outer: OuterContext,
    ) -> Pending<'a, DynamicEncrypted, K>
    where
        K: 'static,
    {
        let OutputParts {
            plaintext,
            path,
            labels,
            ciphertext,
            outer,
        } = match self.output_parts(outer) {
            Ok(parts) => parts,
            Err(refused) => return Pending::failed(cipher, refused),
        };
        let (staged, indexes) = staged;
        // Each term is derived under the same outer context, as in a static
        // declaration with an index.
        let terms = indexes.output_terms(cipher, &outer);
        ciphertext
            .seal_scalar(staged, cipher, outer)
            .zip(terms)
            .try_map(move |(scalar, terms)| {
                // The sink of the data took a value of the stated plaintext
                // alone, so the leaf has its length. A refusal here is a
                // fault of the engine.
                plaintext
                    .ciphertext_of(scalar)
                    .map(|scalar| Encrypted::from_parts(scalar, path, terms, labels))
                    .map_err(|_| refusal::Error::Internal.into())
            })
    }

    /// The plaintext of `stored`, opened under the context of this data
    /// inside `outer`.
    fn decrypt_output<'a, K>(
        self,
        stored: DynamicEncrypted,
        cipher: CipherRef<'a, K>,
        outer: OuterContext,
    ) -> Pending<'a, Node<Plaintext>, K>
    where
        K: 'a,
    {
        let plaintext = match self.typed_plaintext_to_open(&outer) {
            Ok(plaintext) => plaintext,
            Err(refused) => return Pending::failed(cipher, refused),
        };
        let (sealed, path, _terms, labels) = stored.into_parts();
        if !plaintext.states(&sealed) {
            return Pending::failed(cipher, refusal::Error::bad_record(Reason::FieldType).into());
        }
        let (ciphertext, outer) = match self.inside(outer) {
            Ok(parts) => parts,
            Err(refused) => return Pending::failed(cipher, refused.into()),
        };
        ciphertext
            .open_scalar(
                sealed.into_leaf(),
                cipher,
                outer.with_typed_labels_read(path, labels.into_contexts()),
            )
            .try_map(move |opened| plaintext.stated().opened(opened))
    }
}
