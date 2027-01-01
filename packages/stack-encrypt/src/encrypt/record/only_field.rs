//! One field of a record, alone: [`OnlyField`].

use recipher_aead::output::{Concat, Encrypted, EncryptedQuery, HCons, HNil};
use recipher_aead::{Node, Plaintext};

use crate::__private::PrivateTrait;
use crate::cipher::CipherRef;
use crate::context::{FieldValues, OuterContext};
use crate::decrypt::{DecryptFold, DecryptionDeclaration, Decrypts, ExpectsBind, ExpectsPartition};
use crate::encrypt::record::with_field::{RecordExpectsBind, RecordExpectsPartition};
use crate::encrypt::record::RecordBase;
use crate::encrypt::traits::StageError;
use crate::encrypt::typed::{
    IntoStoredPath, LabelContexts, RecordContext, RecordEncryptContext, RecordExpected,
};
use crate::encrypt::{
    Declaration, DeclaredOutput, DecryptOutputFold, EnclosingContext, EncryptFold,
    EncryptOutputFold, EncryptionDeclaration, Encrypts, Queries,
};
use crate::kms::MaybeSend;
use crate::op::Operator;
use crate::output::Path;
use crate::{Error, KeysetCipher, Pending, StackCipherText};

/// The labels of the record `RECORD`. Its field alone stores them before
/// any labels of the field.
type LabelsOf<RECORD> = <RECORD as RecordContext<HNil>>::Labels;

/// A list of labels that starts with the list `START`. The labels of a
/// field alone start with the labels of its record. Decryption splits
/// them, as the whole record stores them apart.
///
/// Only this crate implements this trait, and only this crate calls its
/// method.
#[doc(hidden)]
pub trait StartsWith<START> {
    /// The labels after `START`.
    type Rest;

    /// `START`, and the labels after it.
    fn split(self) -> (START, Self::Rest);
}

/// Every list starts with the empty list.
impl<LIST> StartsWith<HNil> for LIST {
    type Rest = LIST;

    fn split(self) -> (HNil, LIST) {
        (HNil, self)
    }
}

/// A list starts with `HCons<HEAD, TAIL>` when its first label is `HEAD`
/// and the labels after it start with `TAIL`.
impl<HEAD, TAIL, REST> StartsWith<HCons<HEAD, TAIL>> for HCons<HEAD, REST>
where
    REST: StartsWith<TAIL>,
{
    type Rest = REST::Rest;

    fn split(self) -> (HCons<HEAD, TAIL>, REST::Rest) {
        let HCons(head, rest) = self;
        let (tail, after) = rest.split();
        (HCons(head, tail), after)
    }
}

/// One field of a record, alone. It is the only field of its record.
/// [`only`](crate::encrypt::RecordDeclaration::only) returns it.
///
/// It has the record before the field, and the declaration of the field.
/// The record has a path. It may have a partition and a bind. It has no
/// field. The path of the field comes from the declaration of the field.
///
/// The caller gives each partition and bind that the whole record reads
/// from a field. So `RECORD` has [`given`](crate::context::given()) in
/// place of each [`from_field`](crate::context::from_field()). The field
/// alone has no field to compare a label of those with. So a decryption
/// must expect each such label. A call with no `expect(..)` for one is
/// refused with [`Error::ContextMismatch`] before any key is requested.
///
/// The field seals and opens with the context that it has as a field of
/// the whole record. So a value of the field sealed alone opens as that
/// field of the whole record, and a field of the whole record opens alone.
///
/// The typed output is the output of the field, with the labels of the
/// record, then any labels of the field. Its path is the labelled path of
/// the record, then the labelled path of the field. An EQL type of the
/// field is built from that output.
#[derive(Clone, Copy)]
pub struct OnlyField<RECORD, FIELD>(
    pub(crate) RECORD,
    pub(crate) FIELD,
    pub(crate) LabelsToExpect,
);

/// The keys of the labels of the record of a field alone that a
/// decryption of the field alone must expect.
///
/// The whole record compares a label that it reads from a field, such as
/// `label(from_field::<TenantId<u64>>("tenant"))`, with that field. The
/// record of the field alone has `label(given::<TenantId<u64>>())` in its
/// place, and no field to compare the label with. That record has the type
/// of a record that states `label(given::<TenantId<u64>>())` itself, so its
/// type cannot state this rule. A field alone has these keys instead.
/// Decryption then refuses a call that expects no value for one of them.
///
/// A record has at most one partition and at most one bind. So a field
/// alone has at most two such keys.
#[derive(Clone, Copy)]
pub struct LabelsToExpect {
    /// The key of the label of the partition, when the caller must expect
    /// it.
    partition: Option<&'static str>,
    /// The key of the label of the bind, when the caller must expect it.
    bind: Option<&'static str>,
}

impl LabelsToExpect {
    /// No label to expect.
    pub(crate) fn none() -> Self {
        Self {
            partition: None,
            bind: None,
        }
    }

    /// These keys, with `key` as the key of the label of the partition.
    pub(crate) fn with_partition(self, key: Option<&'static str>) -> Self {
        Self {
            partition: key,
            ..self
        }
    }

    /// These keys, with `key` as the key of the label of the bind.
    pub(crate) fn with_bind(self, key: Option<&'static str>) -> Self {
        Self { bind: key, ..self }
    }

    /// `outer` with each of these keys as the key of a label that the
    /// caller must expect.
    fn required_in(self, outer: OuterContext) -> OuterContext {
        [self.partition, self.bind]
            .into_iter()
            .flatten()
            .fold(outer, OuterContext::with_a_label_to_expect)
    }
}

impl<RECORD, FIELD> PrivateTrait for OnlyField<RECORD, FIELD> {}

impl<RECORD, FIELD> OnlyField<RECORD, FIELD>
where
    RECORD: RecordBase,
{
    /// The field, and `outer` with what the record adds for it: the
    /// partition, the bind, and the paths of the record, and the keys of
    /// the labels that the caller must expect. Encryption and decryption
    /// both call it, so the two add the same components.
    ///
    /// # Errors
    ///
    /// The refusal that `outer` records, such as a label that differs
    /// from the one that the caller expects.
    fn inside(self, outer: OuterContext) -> Result<(FIELD, OuterContext), Error> {
        let OnlyField(record, field, labels) = self;
        outer.check_refusal()?;
        Ok((field, labels.required_in(record.for_a_field(outer))))
    }
}

/// The caller gives what the record takes. A field takes no given value
/// of its own.
impl<RECORD, FIELD> Declaration for OnlyField<RECORD, FIELD>
where
    RECORD: Declaration,
    FIELD: Declaration,
{
    type GivenPartitions = RECORD::GivenPartitions;
    type GivenBinds = RECORD::GivenBinds;
}

/// The field walks the value. The record adds its partition, its bind,
/// and its paths to the context of the field. It does the same for each
/// field of the whole record.
impl<RECORD, FIELD> EncryptFold for OnlyField<RECORD, FIELD>
where
    Self: Declaration,
    RECORD: RecordBase,
    FIELD: EncryptFold,
{
    type StagedPlaintext = FIELD::StagedPlaintext;
    type Sink<'s>
        = FIELD::Sink<'s>
    where
        Self: 's;

    fn sink(&self) -> Self::Sink<'_> {
        self.1.sink()
    }

    /// The returned `Pending` fails, before any key is requested, with the
    /// refusal that `outer` records.
    fn fold_encrypt<'a, K>(
        self,
        staged: Self::StagedPlaintext,
        cipher: &'a KeysetCipher<'_, K>,
        outer: OuterContext,
    ) -> Pending<'a, StackCipherText, K>
    where
        K: 'static,
    {
        match self.inside(outer) {
            Ok((field, outer)) => field.fold_encrypt(staged, cipher, outer),
            Err(refused) => Pending::failed(cipher, refused),
        }
    }
}

/// A field alone encrypts what its field encrypts: the value of the field,
/// and not a map.
impl<RECORD, FIELD, V> Encrypts<V> for OnlyField<RECORD, FIELD>
where
    Self: EncryptFold<StagedPlaintext = FIELD::StagedPlaintext>,
    FIELD: Encrypts<V>,
{
    fn stage(&self, value: V) -> Result<Self::StagedPlaintext, StageError> {
        self.1.stage(value)
    }
}

/// A field alone encrypts, as a query of it does.
impl<RECORD, FIELD> EncryptionDeclaration for OnlyField<RECORD, FIELD> where Self: EncryptFold {}

impl<RECORD, FIELD> DecryptFold for OnlyField<RECORD, FIELD>
where
    Self: Declaration,
    RECORD: RecordBase,
    FIELD: DecryptFold,
{
    type DecryptPartitions = RECORD::DecryptPartitions;
    type DecryptBinds = RECORD::DecryptBinds;

    /// The returned `Pending` fails, before any key is requested, with the
    /// refusal that `outer` records.
    fn fold_decrypt<'a, K>(
        self,
        encrypted: StackCipherText,
        cipher: CipherRef<'a, K>,
        outer: OuterContext,
    ) -> Pending<'a, Node<Plaintext>, K>
    where
        K: 'a,
    {
        match self.inside(outer) {
            Ok((field, outer)) => field.fold_decrypt(encrypted, cipher, outer),
            Err(refused) => Pending::failed(cipher, refused),
        }
    }
}

impl<RECORD, FIELD> DecryptionDeclaration for OnlyField<RECORD, FIELD> where Self: DecryptFold {}

/// A field alone decrypts into what its field decrypts into.
impl<RECORD, FIELD, T> Decrypts<T> for OnlyField<RECORD, FIELD>
where
    Self: DecryptFold,
    FIELD: Decrypts<T>,
{
    type Opened = FIELD::Opened;
}

/// The output of a field, as the output of the field alone. A value and a
/// query of it take the record in different ways, so a field alone asks
/// its output how.
///
/// For the output of a value, [`Encrypted`], the path of the record goes
/// before the path of the field. The labels of the record `LABELS` go
/// before the labels of the field. For the output of a query,
/// [`EncryptedQuery`], the path of the record goes before the path of the
/// field. A query output has no label, so the labels of the record are
/// dropped. The record has already put them into the context of each term.
///
/// Only this crate implements this trait, and only this crate calls its
/// method.
#[doc(hidden)]
pub trait OutputAlone<LABELS> {
    /// The output of the field alone.
    type Alone;

    /// This output, after the labelled path `path` and the labels
    /// `labels` of the record.
    fn alone<PATH: IntoStoredPath>(self, path: PATH, labels: LABELS) -> Self::Alone;
}

/// The labels of the record, then the labels of the field.
impl<CIPHERTEXT, TERMS, OWN, LABELS> OutputAlone<LABELS> for Encrypted<CIPHERTEXT, TERMS, OWN>
where
    LABELS: Concat<OWN>,
{
    type Alone = Encrypted<CIPHERTEXT, TERMS, LABELS::Output>;

    fn alone<PATH: IntoStoredPath>(self, path: PATH, labels: LABELS) -> Self::Alone {
        let (ciphertext, path, terms, own) = path.preceding(self).into_parts();
        Encrypted::from_parts(ciphertext, path, terms, labels.concat(own))
    }
}

/// The path of the record, then the path of the query. No label.
impl<TERMS, LABELS> OutputAlone<LABELS> for EncryptedQuery<TERMS> {
    type Alone = EncryptedQuery<TERMS>;

    fn alone<PATH: IntoStoredPath>(self, path: PATH, _: LABELS) -> Self::Alone {
        let (own, terms) = self.into_parts();
        let mut segments = path.into_stored_segments();
        segments.extend(own.into_segments());
        EncryptedQuery::from_parts(Path::from_segments(segments), terms)
    }
}

/// The output of the field under the path and the labels of the record.
/// The output of the field is one value: an [`Encrypted`], or the
/// [`EncryptedQuery`] of a query. The labels of an `Encrypted` are the
/// labels of the record, then any labels that the field states itself. The whole
/// record has its labels in the same order: its own around the map, then
/// those of the field in the entry.
impl<RECORD, FIELD> DeclaredOutput<HNil, HNil> for OnlyField<RECORD, FIELD>
where
    RECORD: RecordContext<HNil>,
    FIELD: DeclaredOutput<HNil, HNil>,
    FIELD::Output: OutputAlone<LabelsOf<RECORD>>,
{
    type Output = <FIELD::Output as OutputAlone<LabelsOf<RECORD>>>::Alone;
}

/// The record gives the field its context, as it gives it to each field
/// of the whole record. The field seals under that context. The path of
/// the output is the labelled path of the record, then the labelled path
/// of the field. An [`Encrypted`] has the labels of the record, then those
/// of the field. An [`EncryptedQuery`] has no label.
impl<RECORD, FIELD, GIVEN> EncryptOutputFold<HNil, HNil, GIVEN> for OnlyField<RECORD, FIELD>
where
    Self: EncryptFold<StagedPlaintext = FIELD::StagedPlaintext>
        + DeclaredOutput<HNil, HNil, Output = <FIELD::Output as OutputAlone<LabelsOf<RECORD>>>::Alone>,
    RECORD: RecordEncryptContext<HNil, GIVEN, Rest = ((), ())>,
    RECORD::Path: IntoStoredPath + MaybeSend + 'static,
    FIELD: EncryptOutputFold<HNil, HNil, ((), ())>,
    FIELD::Output: OutputAlone<LabelsOf<RECORD>> + MaybeSend + 'static,
    LabelsOf<RECORD>: MaybeSend + 'static,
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
        let OnlyField(record, field, _) = self;
        match record.enclosing_of_a_field(enclosing, &FieldValues::none()) {
            Ok((segments, labels, enclosing)) => {
                let enclosing = EnclosingContext {
                    context: enclosing.context,
                    path: HNil,
                    labels: HNil,
                    given: enclosing.given,
                };
                field
                    .fold_encrypt_output(staged, cipher, enclosing)
                    .map(move |output| output.alone(segments, labels))
            }
            Err(refused) => Pending::failed(cipher, refused),
        }
    }
}

/// The labels of the record come off the front of the output. The record
/// stores them around the field, as the whole record stores them around
/// its map. The field reads them, and then its own, with the checks that
/// the field of a whole record makes. A label that differs is refused
/// before any key request.
///
/// The returned `Pending` fails, before any key is requested, with the
/// refusal that `outer` records.
impl<RECORD, FIELD, CIPHERTEXT, TERMS, LABELS, OWN> DecryptOutputFold<HNil, HNil>
    for OnlyField<RECORD, FIELD>
where
    Self: DecryptFold + DeclaredOutput<HNil, HNil, Output = Encrypted<CIPHERTEXT, TERMS, LABELS>>,
    RECORD: RecordBase + RecordContext<HNil> + RecordExpected,
    FIELD: DecryptOutputFold<HNil, HNil, Output = Encrypted<CIPHERTEXT, TERMS, OWN>>,
    LABELS: StartsWith<LabelsOf<RECORD>, Rest = OWN>,
    LabelsOf<RECORD>: LabelContexts,
    RECORD::Expected: Concat<FIELD::Expected>,
{
    type Expected = <RECORD::Expected as Concat<FIELD::Expected>>::Output;

    fn fold_decrypt_output<'a, K>(
        self,
        stored: Self::Output,
        cipher: CipherRef<'a, K>,
        outer: OuterContext,
    ) -> Pending<'a, Node<Plaintext>, K>
    where
        K: 'a,
    {
        let (ciphertext, path, terms, labels) = stored.into_parts();
        let (record, own) = labels.split();
        let outer = outer.inside_stored(Path::default(), record.into_contexts());
        match self.inside(outer) {
            Ok((field, outer)) => {
                let stored = Encrypted::from_parts(ciphertext, path, terms, own);
                field.fold_decrypt_output(stored, cipher, outer)
            }
            Err(refused) => Pending::failed(cipher, refused),
        }
    }
}

/// A partition of the record that is a label. The caller says what it
/// expects that label to be, with `expect`.
impl<RECORD, FIELD, V> ExpectsPartition<V> for OnlyField<RECORD, FIELD>
where
    Self: DecryptFold,
    RECORD: RecordExpectsPartition<V>,
{
    type Expected = RECORD::Expected;
}

/// A bind of the record that is a label. The caller says what it expects
/// that label to be, with `expect`.
impl<RECORD, FIELD, V> ExpectsBind<V> for OnlyField<RECORD, FIELD>
where
    Self: DecryptFold,
    RECORD: RecordExpectsBind<V>,
{
    type Expected = RECORD::Expected;
}

/// The query of a field alone is the query of the field. It has the
/// paths of the record and the partition of the record. A term is never
/// derived under a bind, so the query has no bind.
impl<Op, RECORD, FIELD> Queries<Op> for OnlyField<RECORD, FIELD>
where
    Op: Operator,
    RECORD: RecordBase + Declaration,
    FIELD: Queries<Op>,
    RECORD::Query: Declaration<GivenPartitions = RECORD::GivenPartitions, GivenBinds = ()>,
{
    type Query = OnlyField<RECORD::Query, FIELD::Query>;

    fn into_query(self) -> Self::Query {
        let OnlyField(record, field, labels) = self;
        OnlyField(record.into_query(), field.into_query(), labels)
    }
}
