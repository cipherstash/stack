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

use super::given::with_no_component;
use super::index::StagedIndexes;
use super::plaintext::DynamicPlaintext;
use super::{DynamicCiphertext, DynamicDeclaration};
use crate::cipher::CipherRef;
use crate::context::{OuterContext, PATH};
use crate::decrypt::DecryptFold;
use crate::dynamic::{DynamicEncrypted, DynamicLabel, DynamicOutput};
use crate::encrypt::operations::CiphertextStaged;
use crate::encrypt::{
    outputs, passthrough, Ciphertext, DeclaredOutput, DecryptOutputFold, EnclosingContext,
    EncryptFold, EncryptOutputFold, LabelContexts as _,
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
/// [`Tree::Passthrough`].
///
/// # Errors
///
/// Each of these is refused before any key request:
///
/// - `no_plaintext` when the ciphertext states no plaintext;
/// - a [`GivenError`](super::GivenError) when the values of the call do not
///   fit the data.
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
            (Self::Passthrough, Either::Right(staged)) => {
                match with_no_component(enclosing.context) {
                    Ok(outer) => passthrough()
                        .fold_encrypt(staged, cipher, outer)
                        .try_map(|stored| outputs::into_passthrough(stored).map(Tree::Passthrough)),
                    Err(refused) => Pending::failed(cipher, refused.into()),
                }
            }
            // The sink of the same data stages the value. A staged value of
            // the other operation is a bug of this crate.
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
/// is refused.
///
/// # Errors
///
/// Each of these is refused before any key request:
///
/// - `no_plaintext` when the ciphertext states no plaintext;
/// - a [`GivenError`](super::GivenError) when the values of the call do not
///   fit the data, or when the call does not expect a `given` label;
/// - `field_type` when the value is of another kind than the stated
///   plaintext, or is null or not as the plaintext is not;
/// - `no_ciphertext_node` or `not_passthrough` when the tree has another
///   shape than the data, a `Tree::UnderContext` over a passthrough
///   included;
/// - [`Error::ContextMismatch`] when a label
///   or the labelled path differs from the data.
///
/// After the leaf is authenticated, the opened value is refused with
/// [`Error::OpenedType`] when it is not of the
/// stated plaintext. A [`CiphertextOfKind`](crate::output::CiphertextOfKind)
/// built by hand can state a kind that its leaf does not have.
impl DecryptOutputFold<HNil, HNil> for DynamicDeclaration {
    /// The type of the data does not say which labels are `given`. So this
    /// list is empty, and the fold checks that the call expects each `given`
    /// label.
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
            (Self::Passthrough, Tree::Passthrough(frame)) => match with_no_component(outer) {
                Ok(outer) => passthrough().fold_decrypt(outputs::passthrough(frame), cipher, outer),
                Err(refused) => Pending::failed(cipher, refused.into()),
            },
            // A tree of another shape is refused as the tree route refuses
            // a stored value of another shape. Nothing is opened.
            (Self::Ciphertext(_), _) => Pending::failed(
                cipher,
                refusal::Error::bad_record(Reason::NoCiphertextNode).into(),
            ),
            (Self::Passthrough, _) => Pending::failed(
                cipher,
                refusal::Error::bad_record(Reason::NotPassthrough).into(),
            ),
        }
    }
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
    /// The labels are read from the context, where the adapters of a static
    /// declaration put them. So a label has the value that the caller gave,
    /// or the value in the data. `outer` has no label of its own: only a
    /// call or a sequence is outside a dynamic declaration. Neither has a
    /// label.
    ///
    /// # Errors
    ///
    /// - `no_plaintext` when this data states no plaintext;
    /// - a [`GivenError`](super::GivenError) when the values of the call do
    ///   not fit this data.
    fn output_parts(self, outer: OuterContext) -> Result<OutputParts, Error> {
        let plaintext = self.typed_plaintext()?;
        let path = self.output_path()?;
        let (ciphertext, outer) = self.inside(outer)?;
        let labels = outer
            .labels()
            .into_iter()
            .filter(|(key, _)| *key != PATH)
            .map(|(key, value)| {
                DynamicLabel::from_context(key, &value)
                    .ok_or_else(|| refusal::Error::Internal.into())
            })
            .collect::<Result<_, Error>>()?;
        Ok(OutputParts {
            plaintext,
            path,
            labels,
            ciphertext,
            outer,
        })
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
        let plaintext = match self.typed_plaintext() {
            Ok(plaintext) => plaintext,
            Err(refused) => return Pending::failed(cipher, refused),
        };
        if let Err(refused) = self.expects_each_given_label(&outer) {
            return Pending::failed(cipher, refused.into());
        }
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
