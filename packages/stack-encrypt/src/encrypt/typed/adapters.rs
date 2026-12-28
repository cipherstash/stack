//! The typed route through an adapter: a path, a partition, or a bind.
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

use recipher_aead::output::Concat;
use recipher_aead::{Node, Plaintext};

use super::{
    Concatenated, DeclaredOutput, DecryptOutputFold, EnclosingContext, EncryptOutputFold,
    OutputLabels, PathLabels, TakesGiven,
};
use crate::cipher::CipherRef;
use crate::context::{IntoBind, IntoPartition, OuterContext};
use crate::decrypt::DecryptFold;
use crate::encrypt::{Bind, EncryptFold, Partition, Path};
use crate::kms::MaybeSend;
use crate::{KeysetCipher, Pending};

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
