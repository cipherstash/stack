//! The typed route through an adapter: a path, a partition, a bind, or an
//! index.
//!
//! An adapter adds its part to the enclosing context, and folds the
//! declaration inside it. The output of the adapter is the output of that
//! declaration. To decrypt, an adapter adds its part to the context as the
//! tree route does.
//!
//! In the example of
//! [`TypedEncryptCall`](crate::encrypt::TypedEncryptCall#a-typed-call-step-by-step),
//! the bind adds the unique ID first. Then the partition adds the tenant, and
//! the path adds `users`.
//!
//! An index is inside every other adapter, so the enclosing context of an
//! index is the whole context. The index derives its term under that
//! context. The term goes after the terms of the declaration inside the
//! index.

use recipher_aead::output::{Concat, Encrypted, Push};
use recipher_aead::plaintext::AsValueKind;
use recipher_aead::{Node, Plaintext};

use super::{
    Concatenated, DeclaredOutput, DecryptOutputFold, EnclosingContext, EncryptOutputFold,
    OutputLabels, PathLabels, TakesGiven,
};
use crate::cipher::CipherRef;
use crate::context::{IntoBind, IntoPartition, OuterContext};
use crate::decrypt::DecryptFold;
use crate::encrypt::{Bind, EncryptFold, IndexDeclaration, Indexed, Nullness, Partition, Path};
use crate::kms::MaybeSend;
use crate::{KeysetCipher, Pending, SealedValue};

/// A path adds its labelled segments before the segments so far.
impl<INNER, SEGMENT, PATH, LABELS> DeclaredOutput<PATH, LABELS> for Path<INNER, SEGMENT>
where
    SEGMENT: PathLabels,
    SEGMENT::Segments: Concat<PATH>,
    INNER: DeclaredOutput<Concatenated<SEGMENT::Segments, PATH>, LABELS>,
{
    type Output = INNER::Output;
}

impl<INNER, SEGMENT, PATH, LABELS, PARTITIONS, BINDS>
    EncryptOutputFold<PATH, LABELS, (PARTITIONS, BINDS)> for Path<INNER, SEGMENT>
where
    Path<INNER, SEGMENT>: EncryptFold<StagedPlaintext = INNER::StagedPlaintext>,
    SEGMENT: PathLabels,
    SEGMENT::Segments: Concat<PATH>,
    INNER: EncryptOutputFold<Concatenated<SEGMENT::Segments, PATH>, LABELS, (PARTITIONS, BINDS)>,
{
    fn fold_encrypt_output<'a, K>(
        self,
        staged: Self::StagedPlaintext,
        cipher: &'a KeysetCipher<'_, K>,
        enclosing: EnclosingContext<PATH, LABELS, (PARTITIONS, BINDS)>,
    ) -> Pending<'a, Self::Output, K>
    where
        K: 'static,
        Self::Output: MaybeSend + 'a,
    {
        let Path(inside, segment) = self;
        inside.fold_encrypt_output(staged, cipher, enclosing.preceded_by_path(segment))
    }
}

impl<INNER, SEGMENT, PATH, LABELS> DecryptOutputFold<PATH, LABELS> for Path<INNER, SEGMENT>
where
    Path<INNER, SEGMENT>: DecryptFold,
    SEGMENT: PathLabels,
    SEGMENT::Segments: Concat<PATH>,
    INNER: DecryptOutputFold<Concatenated<SEGMENT::Segments, PATH>, LABELS>,
{
    type Expected = INNER::Expected;

    fn fold_decrypt_output<'a, K>(
        self,
        stored: Self::Output,
        cipher: CipherRef<'a, K>,
        outer: OuterContext,
    ) -> Pending<'a, Node<Plaintext>, K>
    where
        K: 'a,
    {
        let (inside, outer) = self.inside(outer);
        inside.fold_decrypt_output(stored, cipher, outer)
    }
}

/// A partition adds its label before the labels so far.
impl<INNER, PARTITION, PATH, LABELS> DeclaredOutput<PATH, LABELS> for Partition<INNER, PARTITION>
where
    PARTITION: OutputLabels,
    PARTITION::Labels: Concat<LABELS>,
    INNER: DeclaredOutput<PATH, Concatenated<PARTITION::Labels, LABELS>>,
{
    type Output = INNER::Output;
}

impl<INNER, PARTITION, PATH, LABELS, PARTITIONS, BINDS>
    EncryptOutputFold<PATH, LABELS, (PARTITIONS, BINDS)> for Partition<INNER, PARTITION>
where
    Partition<INNER, PARTITION>: EncryptFold<StagedPlaintext = INNER::StagedPlaintext>,
    PARTITION: IntoPartition + TakesGiven<PARTITIONS>,
    PARTITION::Labels: Concat<LABELS>,
    INNER:
        EncryptOutputFold<PATH, Concatenated<PARTITION::Labels, LABELS>, (PARTITION::Rest, BINDS)>,
{
    fn fold_encrypt_output<'a, K>(
        self,
        staged: Self::StagedPlaintext,
        cipher: &'a KeysetCipher<'_, K>,
        enclosing: EnclosingContext<PATH, LABELS, (PARTITIONS, BINDS)>,
    ) -> Pending<'a, Self::Output, K>
    where
        K: 'static,
        Self::Output: MaybeSend + 'a,
    {
        let Partition(inside, partition) = self;
        inside.fold_encrypt_output(staged, cipher, enclosing.preceded_by_partition(partition))
    }
}

impl<INNER, PARTITION, PATH, LABELS> DecryptOutputFold<PATH, LABELS> for Partition<INNER, PARTITION>
where
    Partition<INNER, PARTITION>: DecryptFold,
    PARTITION: IntoPartition + OutputLabels,
    PARTITION::Labels: Concat<LABELS>,
    INNER: DecryptOutputFold<PATH, Concatenated<PARTITION::Labels, LABELS>>,
    INNER::Expected: Concat<PARTITION::Expected>,
{
    type Expected = Concatenated<INNER::Expected, PARTITION::Expected>;

    fn fold_decrypt_output<'a, K>(
        self,
        stored: Self::Output,
        cipher: CipherRef<'a, K>,
        outer: OuterContext,
    ) -> Pending<'a, Node<Plaintext>, K>
    where
        K: 'a,
    {
        let (inside, outer) = self.inside(outer);
        inside.fold_decrypt_output(stored, cipher, outer)
    }
}

/// A bind adds its label before the labels so far.
impl<INNER, BIND, PATH, LABELS> DeclaredOutput<PATH, LABELS> for Bind<INNER, BIND>
where
    BIND: OutputLabels,
    BIND::Labels: Concat<LABELS>,
    INNER: DeclaredOutput<PATH, Concatenated<BIND::Labels, LABELS>>,
{
    type Output = INNER::Output;
}

impl<INNER, BIND, PATH, LABELS, PARTITIONS, BINDS>
    EncryptOutputFold<PATH, LABELS, (PARTITIONS, BINDS)> for Bind<INNER, BIND>
where
    Bind<INNER, BIND>: EncryptFold<StagedPlaintext = INNER::StagedPlaintext>,
    BIND: IntoBind + TakesGiven<BINDS>,
    BIND::Labels: Concat<LABELS>,
    INNER: EncryptOutputFold<PATH, Concatenated<BIND::Labels, LABELS>, (PARTITIONS, BIND::Rest)>,
{
    fn fold_encrypt_output<'a, K>(
        self,
        staged: Self::StagedPlaintext,
        cipher: &'a KeysetCipher<'_, K>,
        enclosing: EnclosingContext<PATH, LABELS, (PARTITIONS, BINDS)>,
    ) -> Pending<'a, Self::Output, K>
    where
        K: 'static,
        Self::Output: MaybeSend + 'a,
    {
        let Bind(inside, bind) = self;
        inside.fold_encrypt_output(staged, cipher, enclosing.preceded_by_bind(bind))
    }
}

impl<INNER, BIND, PATH, LABELS> DecryptOutputFold<PATH, LABELS> for Bind<INNER, BIND>
where
    Bind<INNER, BIND>: DecryptFold,
    BIND: IntoBind + OutputLabels,
    BIND::Labels: Concat<LABELS>,
    INNER: DecryptOutputFold<PATH, Concatenated<BIND::Labels, LABELS>>,
    INNER::Expected: Concat<BIND::Expected>,
{
    type Expected = Concatenated<INNER::Expected, BIND::Expected>;

    fn fold_decrypt_output<'a, K>(
        self,
        stored: Self::Output,
        cipher: CipherRef<'a, K>,
        outer: OuterContext,
    ) -> Pending<'a, Node<Plaintext>, K>
    where
        K: 'a,
    {
        let (inside, outer) = self.inside(outer);
        inside.fold_decrypt_output(stored, cipher, outer)
    }
}

/// An index adds its term after the terms of the declaration inside it.
/// The declaration inside is a ciphertext, or a ciphertext with indexes.
///
/// The item of the term follows the stated plaintext `T`. Under a `T` that
/// can be null, the item of an order index or of the match index is an
/// `Option`. Under a `T` that is never null, it is the term.
///
/// A declaration that states no plaintext has no typed output. The
/// compiler then reports `DeclaredOutput`, and not a bound of this impl.
#[diagnostic::do_not_recommend]
impl<INNER, INDEX, T, PATH, LABELS, TERMS> DeclaredOutput<PATH, LABELS> for Indexed<INNER, INDEX>
where
    INDEX: IndexDeclaration,
    T: AsValueKind<Null: Nullness>,
    INNER: DeclaredOutput<
        PATH,
        LABELS,
        Output = Encrypted<crate::output::Ciphertext<T, SealedValue>, TERMS, LABELS>,
    >,
    TERMS: Push<INDEX::OutputTerm<T::Null>>,
{
    type Output = Encrypted<crate::output::Ciphertext<T, SealedValue>, TERMS::Output, LABELS>;
}

/// The term is derived under the same context as on the tree route: the
/// whole context, less the bind. The declaration inside is folded first
/// and the term second, as on the tree route. So the call has the same
/// contexts in the same order.
impl<INNER, INDEX, T, PATH, LABELS, TERMS, GIVEN> EncryptOutputFold<PATH, LABELS, GIVEN>
    for Indexed<INNER, INDEX>
where
    Indexed<INNER, INDEX>:
        EncryptFold<StagedPlaintext = (INNER::StagedPlaintext, INDEX::StagedPlaintext)>,
    INDEX: IndexDeclaration,
    T: AsValueKind<Null: Nullness>,
    INNER: EncryptOutputFold<
        PATH,
        LABELS,
        GIVEN,
        Output = Encrypted<crate::output::Ciphertext<T, SealedValue>, TERMS, LABELS>,
    >,
    TERMS: Push<INDEX::OutputTerm<T::Null>> + MaybeSend + 'static,
    LABELS: MaybeSend,
{
    fn fold_encrypt_output<'a, K>(
        self,
        staged: Self::StagedPlaintext,
        cipher: &'a KeysetCipher<'_, K>,
        enclosing: EnclosingContext<PATH, LABELS, GIVEN>,
    ) -> Pending<'a, Self::Output, K>
    where
        K: 'static,
        Self::Output: MaybeSend + 'a,
    {
        let Indexed(inside, index) = self;
        let (inside_staged, index_staged) = staged;
        let context = enclosing.context.clone();
        inside
            .fold_encrypt_output(inside_staged, cipher, enclosing)
            .zip(index.derive_output_term::<T::Null, K>(index_staged, cipher, &context))
            .map(|(output, term)| {
                let (sealed, path, terms, labels) = output.into_parts();
                Encrypted::from_parts(sealed, path, terms.push(term), labels)
            })
    }
}

/// A term opens nothing. The term is taken off the output, and the
/// declaration inside opens the rest. The tree route does not read a term
/// either.
impl<INNER, INDEX, T, PATH, LABELS, TERMS> DecryptOutputFold<PATH, LABELS> for Indexed<INNER, INDEX>
where
    INDEX: IndexDeclaration,
    T: AsValueKind<Null: Nullness>,
    INNER: DecryptOutputFold<
        PATH,
        LABELS,
        Output = Encrypted<crate::output::Ciphertext<T, SealedValue>, TERMS, LABELS>,
    >,
    TERMS: Push<INDEX::OutputTerm<T::Null>>,
{
    type Expected = INNER::Expected;

    fn fold_decrypt_output<'a, K>(
        self,
        stored: Self::Output,
        cipher: CipherRef<'a, K>,
        outer: OuterContext,
    ) -> Pending<'a, Node<Plaintext>, K>
    where
        K: 'a,
    {
        let (sealed, path, terms, labels) = stored.into_parts();
        let (terms, _term) = TERMS::pop(terms);
        self.0.fold_decrypt_output(
            Encrypted::from_parts(sealed, path, terms, labels),
            cipher,
            outer,
        )
    }
}
