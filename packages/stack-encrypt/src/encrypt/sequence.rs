//! A sequence: a value with elements, where one declaration encrypts each
//! element.
//!
//! A sequence is not an operation: it has no output of its own. It is not
//! an adapter of the context: it adds no component. It has one declaration
//! inside it, and that declaration encrypts every element.

use recipher_aead::plaintext::{Checked, Path as PlacePath, SeqOnly, SeqSink, Sink, TakesSeq};
use recipher_aead::{Decrypt, EncryptError, EncryptSeq, Node, Plaintext, Refusal, Unencryptable};

use crate::__private::PrivateTrait;
use crate::cipher::CipherRef;
use crate::context::OuterContext;
use crate::decrypt::{DecryptFold, DecryptionDeclaration, Decrypts, ExpectsBind, ExpectsPartition};
use crate::encrypt::record::{FieldContext, Has, TakesTheBind, TakesThePartition};
use crate::encrypt::{
    outputs, Declaration, EncryptFold, EncryptionDeclaration, Encrypts, FieldDeclaration,
    PathLabelling, WalkError,
};
use crate::{CipherText, ContextPiece, KeysetCipher, Pending, Protected, StackCipherText};

/// The start of a sequence. [`sequence()`] returns it.
///
/// A `Sequence` has no declaration for its elements yet, so it encrypts
/// nothing. [`each`](Self::each) gives it one.
#[derive(Clone, Copy)]
pub struct Sequence;

/// A sequence: a value with elements, such as a `Vec`. One declaration
/// encrypts each element.
///
/// ```
/// use stack_encrypt::decrypt::DecryptionDeclaration as _;
/// use stack_encrypt::encrypt::{ciphertext, sequence, Declaration as _, EncryptionDeclaration as _};
/// use stack_encrypt::kms::FakeDataKeySource;
/// use stack_encrypt::{segment, CipherText, StackCipher};
///
/// # tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap().block_on(async {
/// let cipher = StackCipher::builder()
///     .kms(FakeDataKeySource::new())
///     .init()
///     .await?;
///
/// // The context of each tag is `(users, tags)`.
/// let tags = || sequence().each(ciphertext().path(segment!("users")).path(segment!("tags")));
///
/// // One key request, for the two tags.
/// let encrypted = tags()
///     .encrypt(vec!["admin", "staff"], &cipher.default_keyset())
///     .await?;
///
/// // The encrypted value is a sequence. Each element is the outputs of
/// // the declaration inside: here, a map with the sealed tag under `c`.
/// assert!(matches!(&encrypted, CipherText::Sequence(elements) if elements.len() == 2));
///
/// let opened: Vec<String> = tags().decrypt(encrypted, &cipher).await?;
/// assert_eq!(opened, ["admin", "staff"]);
/// # Ok::<(), stack_encrypt::Error>(())
/// # }).unwrap();
/// ```
///
/// # The context of an element
///
/// A sequence has no context of its own. Every element is encrypted under
/// the context of the declaration inside. So a sequence takes no path, no
/// partition and no bind:
///
/// ```compile_fail,E0277
/// use stack_encrypt::encrypt::{ciphertext, sequence, Declaration as _};
/// use stack_encrypt::segment;
///
/// // The path goes on the declaration inside.
/// let tags = sequence()
///     .each(ciphertext().path(segment!("tags")))
///     .path(segment!("users"));
/// ```
///
/// A [`given`](crate::context::given()) partition or bind of the
/// declaration inside is given once, with the call. It is the partition
/// or the bind of every element.
///
/// # A sequence is a batch, and each element is stored alone
///
/// A sequence is many values in one call, such as many rows of a table.
/// The call seals each element alone, as a single value. The declaration
/// inside `each(..)` then opens one element without the others.
///
/// So nothing in the encrypted value is about the sequence itself. An
/// element is not tied to its position, to the other elements, or to this
/// sequence. An empty sequence is an empty list, with no marker in it.
///
/// Anyone who can write the stored values can do these things, and
/// decryption reports no error:
///
/// - reorder the elements;
/// - remove one element, or every element;
/// - repeat an element;
/// - move an element to another sequence that has the same context, or to
///   a single value that has the same context.
///
/// Every stored list and map follows this rule, because stored values are
/// the rows and the columns of a database. A query returns rows in any
/// order, and often returns only some of them.
///
/// To tie every element to one row, give the declaration inside a bind,
/// such as the ID of the row. An element then does not open under the ID
/// of another row. A bind does not tie an element to its position.
///
/// A sequence never binds positions. A caller who needs a list
/// authenticated as a whole, with its order and its length, will ask for
/// that with a wrapper type. That type does not exist yet. Until it does,
/// put the position or the count in the value of each element.
///
/// # Where a sequence goes
///
/// | Place | Example |
/// |---|---|
/// | The whole value | `sequence().each(ciphertext().path(segment!("tags")))` |
/// | A field of a record | `record().path(..).field("tags", sequence().each(ciphertext().path(segment!("tags"))))` |
/// | A batch of records | `sequence().each(record().path(..).field(..))` |
///
/// As a field of a record, the declaration inside follows the rules of a
/// field: see [`FieldDeclaration`].
///
/// A sequence is not a side of a [`zip`](Declaration::zip), and it has no
/// form as data: a `DynamicDeclaration` is never a sequence.
//
// For maintainers: two decision records give the reasons for the rule in
// "Each element is stored alone". A doc comment must not name a record, so
// the paths are here:
//
// - `packages/stack-encrypt/docs/adr/0010-what-a-stored-value-authenticates.md`
// - `packages/recipher-aead/docs/adr/0002-leaves-are-authenticated-container-membership-and-order-are-not.md`
pub fn sequence() -> Sequence {
    Sequence
}

impl Sequence {
    /// This sequence, with `each` as the declaration of every element.
    ///
    /// The value to encrypt is a sequence, such as a `Vec`. Each element
    /// is walked into the sink of `each`. The encrypted value is a
    /// sequence too: each element is the outputs of `each` for that
    /// element.
    pub fn each<D>(self, each: D) -> Each<D>
    where
        D: Declaration,
    {
        Each(each)
    }
}

impl PrivateTrait for Sequence {}

/// A sequence with no declaration for its elements is a declaration that
/// takes no adapter. So `.path(..)` on it is a trait that is not
/// implemented, and the compiler says the text of that trait.
impl Declaration for Sequence {
    type GivenPartitions = ();
    type GivenBinds = ();
}

/// A sequence takes no path. So only
/// [`PathDeclaration`](crate::encrypt::PathDeclaration) refuses one.
impl<Segment> PathLabelling<Segment> for Sequence {}

/// A sequence whose elements are each encrypted by one declaration.
/// [`each`](Sequence::each) returns it.
#[derive(Clone, Copy)]
pub struct Each<D>(pub(crate) D);

impl<D> PrivateTrait for Each<D> {}

/// A sequence has no value from the caller of its own. So it takes what
/// the declaration inside takes, once for every element.
impl<D> Declaration for Each<D>
where
    D: Declaration,
{
    type GivenPartitions = D::GivenPartitions;
    type GivenBinds = D::GivenBinds;
}

/// A sequence takes no path. So only
/// [`PathDeclaration`](crate::encrypt::PathDeclaration) refuses one.
impl<D, Segment> PathLabelling<Segment> for Each<D> where D: Declaration {}

/// The error of a walk that a sequence refuses for `reason`.
fn refused(reason: Unencryptable) -> WalkError {
    EncryptError::Shape(Refusal::new(reason, PlacePath::new(Vec::new())))
}

/// The sink of a sequence. The value must be a sequence. Each element is
/// walked into the sink of the declaration inside.
pub struct SequenceSink<'s, D>
where
    D: EncryptFold,
{
    each: &'s D,
    staged: &'s mut Vec<D::StagedPlaintext>,
}

/// A sequence takes a sequence. Its checked sink refuses every other
/// shape as not a sequence.
impl<D> Sink for SequenceSink<'_, D>
where
    D: EncryptFold,
{
    type Ok = ();
    type Error = WalkError;
    type Checked = Checked<Self, SeqOnly>;

    fn checked(self) -> Self::Checked {
        Checked::refusing(self, |_| refused(Unencryptable::NotASequence))
    }
}

impl<'s, D> TakesSeq for SequenceSink<'s, D>
where
    D: EncryptFold,
{
    type Seq = SequenceElements<'s, D>;

    fn seq(self, _: Option<usize>) -> Result<SequenceElements<'s, D>, WalkError> {
        Ok(SequenceElements {
            each: self.each,
            staged: self.staged,
        })
    }
}

/// The elements of a sequence. See [`SequenceSink`].
pub struct SequenceElements<'s, D>
where
    D: EncryptFold,
{
    each: &'s D,
    staged: &'s mut Vec<D::StagedPlaintext>,
}

impl<D> SeqSink for SequenceElements<'_, D>
where
    D: EncryptFold,
{
    type Ok = ();
    type Error = WalkError;
    type Element<'e>
        = <D::Sink<'e> as Sink>::Checked
    where
        Self: 'e;

    fn element(&mut self) -> Result<Self::Element<'_>, WalkError> {
        // The value of an element has any shape, so the sink of the
        // declaration inside checks the shape when the code runs.
        self.staged.push(D::StagedPlaintext::default());
        let place = self.staged.len() - 1;
        Ok(self.each.sink(&mut self.staged[place]).checked())
    }

    fn end(self) -> Result<(), WalkError> {
        Ok(())
    }
}

impl<D> EncryptFold for Each<D>
where
    D: EncryptFold + Clone,
{
    /// What the walk staged for each element, in the order of the
    /// elements.
    type StagedPlaintext = Vec<D::StagedPlaintext>;
    type Sink<'s>
        = SequenceSink<'s, D>
    where
        Self: 's;

    fn sink<'s>(&'s self, staged: &'s mut Self::StagedPlaintext) -> Self::Sink<'s> {
        SequenceSink {
            each: &self.0,
            staged,
        }
    }

    /// Fold the declaration inside once for each element, under the same
    /// outer context. The outputs of the elements go into a sequence, in
    /// the order of the elements.
    ///
    /// The returned `Pending` has the key requests of every element, so
    /// the call makes one request for them all. It fails, before any key
    /// is requested, with what the first element that fails gives.
    fn fold_encrypt<'a, K>(
        self,
        staged: Self::StagedPlaintext,
        cipher: &'a KeysetCipher<'_, K>,
        outer: OuterContext,
    ) -> Pending<'a, StackCipherText, K>
    where
        K: 'static,
    {
        let Each(each) = self;
        let elements = staged
            .into_iter()
            .map(|staged| each.clone().fold_encrypt(staged, cipher, outer.clone()));
        Pending::collect(cipher, elements).map(CipherText::Sequence)
    }

    /// The call reads one element at a time, and stops at the first
    /// element that it refuses. So the row in progress is the last element
    /// that the call started to read.
    fn row_in_progress(staged: &Self::StagedPlaintext) -> Option<usize> {
        staged.len().checked_sub(1)
    }
}

/// A sequence encrypts when the declaration inside does: each ciphertext
/// in it has a context.
impl<D> EncryptionDeclaration for Each<D> where D: EncryptionDeclaration + Clone {}

/// A sequence encrypts a sequence, such as a `Vec`. The compiler checks
/// the walk of the value against a sink that takes a sequence, and
/// nothing else.
///
/// The value of each element has any shape for the compiler. The sink of
/// the declaration inside checks it when the code runs.
// The compiler reports this impl's own bound, with the text of the trait,
// and does not go on to the bound inside it.
#[diagnostic::do_not_recommend]
impl<D, V> Encrypts<V> for Each<D>
where
    D: EncryptFold + Clone,
    V: EncryptSeq,
{
    fn stage(&self, value: V, staged: &mut Self::StagedPlaintext) -> Result<(), WalkError> {
        value.visit_seq(self.sink(staged))
    }
}

/// The plaintext of a sequence: `elements`, in order.
///
/// A sequence with no element is the marker of an empty sequence, with
/// nothing in it. The walk into the type of the caller reads that marker
/// as a sequence of no elements.
fn sequence_of(elements: Vec<Node<Plaintext>>) -> Node<Plaintext> {
    match elements.is_empty() {
        true => CipherText::EmptySequence(Protected::new(Vec::new())),
        false => CipherText::Sequence(elements),
    }
}

impl<D> DecryptFold for Each<D>
where
    D: DecryptFold + Clone,
{
    type DecryptPartitions = D::DecryptPartitions;
    type DecryptBinds = D::DecryptBinds;

    /// Fold the declaration inside once for each element of the encrypted
    /// sequence, under the same outer context. The plaintext of the
    /// elements goes into a sequence, in the order of the elements.
    ///
    /// The returned `Pending` fails, before any key is requested, with:
    ///
    /// - `not_an_array` when the encrypted value is not a sequence;
    /// - what the first element that fails gives.
    fn fold_decrypt<'a, K>(
        self,
        encrypted: &mut StackCipherText,
        cipher: CipherRef<'a, K>,
        outer: OuterContext,
    ) -> Pending<'a, Node<Plaintext>, K>
    where
        K: 'a,
    {
        let elements = match outputs::take_elements(encrypted) {
            Ok(elements) => elements,
            Err(error) => return Pending::failed(cipher, error),
        };
        let Each(each) = self;
        let opened = elements.into_iter().map(|mut element| {
            each.clone()
                .fold_decrypt(&mut element, cipher.clone(), outer.clone())
        });
        Pending::collect(cipher.clone(), opened).map(sequence_of)
    }
}

/// A sequence decrypts when the declaration inside does.
impl<D> DecryptionDeclaration for Each<D> where D: DecryptionDeclaration + Clone {}

/// A sequence decrypts into a type that is built from a sequence, such as
/// a `Vec`.
///
/// The type of each element is not checked by the compiler. The sink of
/// that type checks each element when the code runs.
// The compiler reports this impl's own bound, with the text of the trait,
// and does not go on to the bound inside it.
#[diagnostic::do_not_recommend]
impl<D, T> Decrypts<T> for Each<D>
where
    D: DecryptFold + Clone,
    T: Decrypt,
    T::Sink: TakesSeq,
{
}

/// A sequence is a field of a record when the declaration inside is one.
impl<D, PathLabel> FieldDeclaration<PathLabel> for Each<D> where D: FieldDeclaration<PathLabel> {}

/// The context of a field with a sequence is the context of the
/// declaration inside: every element is sealed under it. So a record
/// refuses two fields with sequences of one context, as it refuses two
/// ciphertext fields of one context.
impl<D> FieldContext for Each<D>
where
    D: FieldContext,
{
    fn field_context(&self, outer: OuterContext) -> Option<ContextPiece<'static>> {
        self.0.field_context(outer)
    }
}

/// A sequence takes the partition of its record when the declaration
/// inside does. The partition is then the partition of every element.
impl<D> TakesThePartition<Has> for Each<D> where D: TakesThePartition<Has> {}

/// A sequence takes the bind of its record when the declaration inside
/// does. The bind is then the bind of every element.
impl<D> TakesTheBind<Has> for Each<D> where D: TakesTheBind<Has> {}

/// The caller says what it expects the labelled partition of the
/// declaration inside to be. The same is expected of every element.
impl<D, V> ExpectsPartition<V> for Each<D>
where
    D: ExpectsPartition<V>,
    Each<D>: DecryptFold,
{
}

/// The caller says what it expects the labelled bind of the declaration
/// inside to be. The same is expected of every element.
impl<D, V> ExpectsBind<V> for Each<D>
where
    D: ExpectsBind<V>,
    Each<D>: DecryptFold,
{
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use recipher_aead::plaintext::{AnySink, Step};

    use super::*;
    use crate::encrypt::{ciphertext, passthrough};
    use crate::{segment, Controlled as _, Encrypt};

    /// A value that is a subtree in the clear.
    struct InTheClear;

    impl Encrypt for InTheClear {
        fn visit<S: AnySink>(self, sink: S) -> Result<S::Ok, S::Error> {
            7u64.visit(sink.passthrough()?)
        }
    }

    /// Why the walk of `value` is refused, if it is: the reason, and where.
    /// The sequence has one ciphertext for each element.
    fn refusal_of(value: impl Encrypt) -> Option<(Unencryptable, Vec<Step>)> {
        let tags = sequence().each(ciphertext().path(segment!("tags")));
        let mut staged = Vec::new();
        match value.visit(EncryptFold::sink(&tags, &mut staged).checked()) {
            Err(EncryptError::Shape(refusal)) => {
                Some((refusal.reason(), refusal.path().steps().to_vec()))
            }
            _ => None,
        }
    }

    /// How many elements the walk of `value` stages.
    fn staged_by(value: impl Encrypt) -> Option<usize> {
        let values = sequence().each(passthrough());
        let mut staged = Vec::new();
        let walked = value.visit(EncryptFold::sink(&values, &mut staged).checked());
        walked.is_ok().then_some(staged.len())
    }

    mod given_a_sequence {
        use super::*;

        #[test]
        fn takes_the_walk() {
            assert_eq!(
                refusal_of(vec!["admin", "staff"]),
                None,
                "a sequence should be taken"
            );
        }

        #[test]
        fn stages_one_value_for_each_element() {
            assert_eq!(
                staged_by(vec![1u64, 2, 3]),
                Some(3),
                "each element should have a staged value of its own"
            );
        }

        #[test]
        fn stages_nothing_for_a_sequence_with_no_element() {
            assert_eq!(
                staged_by(Vec::<u64>::new()),
                Some(0),
                "a sequence with no element should stage nothing"
            );
        }
    }

    mod given_a_walk_that_stopped {
        use super::*;

        type Tags = Each<crate::encrypt::Passthrough>;

        /// The row in progress after the walk of `value` into a sequence
        /// that takes every element.
        fn row_after(value: impl Encrypt) -> Option<usize> {
            let values = sequence().each(passthrough());
            let mut staged = Vec::new();
            let _ = value.visit(EncryptFold::sink(&values, &mut staged).checked());
            <Tags as EncryptFold>::row_in_progress(&staged)
        }

        #[test]
        fn is_in_the_last_row_that_it_started() {
            assert_eq!(
                row_after(vec![1u64, 2, 3]),
                Some(2),
                "the third element is the last that the walk started"
            );
        }

        #[test]
        fn is_in_no_row_when_it_read_no_element() {
            assert_eq!(
                row_after(Vec::<u64>::new()),
                None,
                "a sequence with no element has no row in progress"
            );
        }
    }

    mod given_a_value_that_is_not_a_sequence {
        use super::*;

        #[test]
        fn refuses_a_scalar() {
            assert_eq!(
                refusal_of(7u64),
                Some((Unencryptable::NotASequence, Vec::new())),
                "a scalar should be refused as not a sequence"
            );
        }

        #[test]
        fn refuses_a_map() {
            assert_eq!(
                refusal_of(BTreeMap::from([("tag", "admin")])),
                Some((Unencryptable::NotASequence, Vec::new())),
                "a map should be refused as not a sequence"
            );
        }

        #[test]
        fn refuses_a_null() {
            assert_eq!(
                refusal_of(None::<u64>),
                Some((Unencryptable::NotASequence, Vec::new())),
                "a null should be refused as not a sequence"
            );
        }

        #[test]
        fn refuses_a_value_in_the_clear() {
            assert_eq!(
                refusal_of(InTheClear),
                Some((Unencryptable::NotASequence, Vec::new())),
                "a value in the clear should be refused as not a sequence"
            );
        }
    }

    mod given_the_plaintext_of_the_elements {
        use super::*;

        #[test]
        fn is_the_marker_of_an_empty_sequence_when_there_is_none() {
            let opened = sequence_of(Vec::new());

            assert!(
                matches!(&opened, CipherText::EmptySequence(marker) if marker.risky_ref().is_empty()),
                "no element should be the empty marker, which the walk reads as an empty sequence"
            );
        }

        #[test]
        fn is_a_sequence_of_the_elements_when_there_is_one() {
            let opened = sequence_of(vec![sequence_of(Vec::new())]);

            assert!(
                matches!(&opened, CipherText::Sequence(elements) if elements.len() == 1),
                "one element should be a sequence of one"
            );
        }
    }
}
