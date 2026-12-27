//! The typed route through a sequence.
//!
//! A sequence returns a `Vec` with the output of each element, in the order
//! of the elements. A sequence takes no path, no partition, and no bind. So
//! a sequence states nothing, and nothing is stored around it.
//!
//! Each element is folded under a clone of the enclosing context of the
//! sequence. The tree route folds each element under a clone of its context
//! too. Each element is sealed as a single value. Nothing binds its
//! position.

use recipher_aead::output::HNil;
use recipher_aead::{Node, Plaintext};

use super::{DeclaredOutput, DecryptOutputFold, EnclosingContext, EncryptOutputFold};
use crate::cipher::CipherRef;
use crate::context::OuterContext;
use crate::decrypt::DecryptFold;
use crate::encrypt::operations::sequence_of;
use crate::encrypt::{Each, EncryptFold};
use crate::kms::MaybeSend;
use crate::{KeysetCipher, Pending};

/// The output of a sequence: the output of each element.
impl<ELEMENT> DeclaredOutput<HNil, HNil> for Each<ELEMENT>
where
    ELEMENT: DeclaredOutput<HNil, HNil>,
{
    type Output = Vec<ELEMENT::Output>;
}

/// A sequence seals every element. The returned `Pending` has the key
/// requests of every element, so the call makes one request for them all,
/// as on the tree route.
///
/// A given value of the declaration given to `each(..)` is cloned for each
/// element, as the tree route clones the context.
impl<ELEMENT, GIVEN> EncryptOutputFold<HNil, HNil, GIVEN> for Each<ELEMENT>
where
    Each<ELEMENT>: EncryptFold<StagedPlaintext = Vec<ELEMENT::StagedPlaintext>>,
    ELEMENT: EncryptOutputFold<HNil, HNil, GIVEN> + Clone,
    ELEMENT::Output: MaybeSend + 'static,
    GIVEN: Clone,
{
    fn fold_encrypt_output<'a, K>(
        self,
        staged: Self::StagedPlaintext,
        cipher: &'a KeysetCipher<'_, K>,
        enclosing: EnclosingContext<HNil, HNil, GIVEN>,
    ) -> Pending<'a, Self::Output, K>
    where
        K: 'static,
        Self::Output: MaybeSend + 'a,
    {
        let Each(each) = self;
        let elements = staged.into_iter().map(|staged| {
            each.clone()
                .fold_encrypt_output(staged, cipher, enclosing.clone())
        });
        Pending::collect(cipher, elements)
    }
}

/// A sequence opens every element. An empty sequence opens to the marker
/// of an empty sequence, as on the tree route.
impl<ELEMENT> DecryptOutputFold<HNil, HNil> for Each<ELEMENT>
where
    Each<ELEMENT>: DecryptFold,
    ELEMENT: DecryptOutputFold<HNil, HNil> + Clone,
{
    /// The value of `expect` is compared with the label of each element.
    type Expected = ELEMENT::Expected;

    fn fold_decrypt_output<'a, K>(
        self,
        stored: Self::Output,
        cipher: CipherRef<'a, K>,
        outer: OuterContext,
    ) -> Pending<'a, Node<Plaintext>, K>
    where
        K: 'a,
    {
        let Each(each) = self;
        let opened = stored.into_iter().map(|element| {
            each.clone()
                .fold_decrypt_output(element, cipher.clone(), outer.clone())
        });
        Pending::collect(cipher.clone(), opened).map(sequence_of)
    }
}
