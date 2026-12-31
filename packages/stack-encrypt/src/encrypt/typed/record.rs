//! The typed route through a record.
//!
//! A record returns a [`Map`] with one [`Entry`] for each field, in the
//! order of the declaration. Each entry has the output of its field. What
//! the record states before its first field is stored once, in an
//! [`UnderContext`] around the map: its labelled path segments and its labels. A
//! field stores only what it states itself.
//!
//! A record that states no labelled segment and no label has an
//! [`UnderContext`] too, with an empty path and an empty list of labels. So
//! every record has one output shape.
//!
//! The adapters of a record take every given value of the call. A field
//! has no given value of its own, so each field is folded with empty lists
//! of given values.
//!
//! The context of each field is the one that the tree route builds. So a
//! field seals under the same key descriptor and the same AAD on both
//! routes.

use recipher_aead::output::{Concat, Entry, HNil, Map, Push, UnderContext};
use recipher_aead::{Node, Plaintext};

use super::{
    Concatenated, DeclaredOutput, DecryptOutputFold, EnclosingContext, EncryptOutputFold,
    IntoStoredPath, LabelContexts, OutputLabels, PathLabels, TakesGiven, WithFieldValue,
};
use crate::cipher::CipherRef;
use crate::context::{FieldValue, FieldValues, IntoBind, IntoPartition, OuterContext};
use crate::decrypt::DecryptFold;
use crate::encrypt::record::{
    FieldContext, FoldedFields, Record, RecordBase, RecordDecryptFold, RecordEncryptFold,
    RecordFields, RecordPaths,
};
use crate::encrypt::{Bind, EncryptFold, Partition, Path, WithField};
use crate::kms::MaybeSend;
use crate::{Error, KeysetCipher, Pending};

/// The enclosing context of each field of a record: the context of the
/// record, and nothing for the field to store. `REST` is the pair of the
/// lists of the given values that the adapters of the record did not take.
type ForAField<REST> = EnclosingContext<HNil, HNil, REST>;

/// What a record gives its fields, or the refusal of a value that the
/// record reads from a field. A record gives the labelled path segments,
/// the labels that it stores, and the enclosing context of each field.
type EnclosingOrRefusal<PATH, LABELS, REST> = Result<(PATH, LABELS, ForAField<REST>), Error>;

/// The entries of a record, folded, or the refusal of a value that the
/// record reads from a field.
type FoldedEntriesOrRefusal<'a, PATH, LABELS, ENTRIES, SOURCE> =
    Result<FoldedEntries<'a, PATH, LABELS, ENTRIES, SOURCE>, Error>;

/// The list of entries `ENTRIES`, and then one entry of a value of `VALUE`.
type WithEntry<ENTRIES, VALUE> = <ENTRIES as Push<Entry<VALUE>>>::Output;

/// The paths of a record, and the list of the segments of them that are
/// labels.
pub trait RecordPathLabels: RecordPaths {
    /// The list of the labelled segments, in the order of the declaration.
    type Segments;

    /// The labelled segments of the paths of this record.
    fn record_segments(&self) -> Self::Segments;
}

impl RecordPathLabels for Record {
    type Segments = HNil;

    fn record_segments(&self) -> HNil {
        HNil
    }
}

/// A path of a record adds its labelled segment after the segments of the
/// paths before it.
impl<RECORD, PATH> RecordPathLabels for Path<RECORD, PATH>
where
    Self: RecordPaths,
    RECORD: RecordPathLabels,
    PATH: PathLabels,
    RECORD::Segments: Concat<PATH::Segments>,
{
    type Segments = Concatenated<RECORD::Segments, PATH::Segments>;

    fn record_segments(&self) -> Self::Segments {
        self.0.record_segments().concat(self.1.labelled_segments())
    }
}

/// The types of what a record states before its first field: the list of
/// its labelled path segments, and the list of its labels.
///
/// For `record().path(label(segment!("users"))).partition(label(given::<TenantId<u64>>()))`,
/// `Path` is `HList![PathSegment]`. `Labels` is `HList![TenantId<u64>]`.
///
/// The last call of a declaration is its outermost type, so the walk meets
/// the labels in reverse. `LABELS` is the list collected so far. Each
/// partition and bind puts its own label in front, and the path ends the
/// walk. Start the walk with `HNil`.
pub trait RecordContext<LABELS>: RecordBase {
    /// The list of the labelled path segments of the record.
    type Path;

    /// The list of the labels of the record.
    type Labels;
}

impl<RECORD, PATH, LABELS> RecordContext<LABELS> for Path<RECORD, PATH>
where
    Self: RecordBase + RecordPathLabels,
{
    type Path = <Self as RecordPathLabels>::Segments;
    type Labels = LABELS;
}

impl<RECORD, PARTITION, LABELS> RecordContext<LABELS> for Partition<RECORD, PARTITION>
where
    Self: RecordBase,
    PARTITION: OutputLabels,
    PARTITION::Labels: Concat<LABELS>,
    RECORD: RecordContext<Concatenated<PARTITION::Labels, LABELS>>,
{
    type Path = RECORD::Path;
    type Labels = RECORD::Labels;
}

impl<RECORD, BIND, LABELS> RecordContext<LABELS> for Bind<RECORD, BIND>
where
    Self: RecordBase,
    BIND: OutputLabels,
    BIND::Labels: Concat<LABELS>,
    RECORD: RecordContext<Concatenated<BIND::Labels, LABELS>>,
{
    type Path = RECORD::Path;
    type Labels = RECORD::Labels;
}

/// The labels of a record, before its first field, that a typed decrypt
/// call must expect, in the order of the declaration. Each partition and
/// bind adds its [`OutputLabels::Expected`]. Only decryption reads this
/// list.
pub trait RecordExpected: RecordBase {
    /// The list of the labels that the call must expect.
    type Expected;
}

impl<RECORD, PATH> RecordExpected for Path<RECORD, PATH>
where
    Self: RecordBase,
{
    type Expected = HNil;
}

impl<RECORD, PARTITION> RecordExpected for Partition<RECORD, PARTITION>
where
    Self: RecordBase,
    PARTITION: OutputLabels,
    RECORD: RecordExpected,
    RECORD::Expected: Concat<PARTITION::Expected>,
{
    type Expected = Concatenated<RECORD::Expected, PARTITION::Expected>;
}

impl<RECORD, BIND> RecordExpected for Bind<RECORD, BIND>
where
    Self: RecordBase,
    BIND: OutputLabels,
    RECORD: RecordExpected,
    RECORD::Expected: Concat<BIND::Expected>,
{
    type Expected = Concatenated<RECORD::Expected, BIND::Expected>;
}

/// The typed route through the adapters of a record, before its first
/// field. `GIVEN` is the pair of the lists of the given values that no
/// adapter around it has taken.
pub trait RecordEncryptContext<LABELS, GIVEN>: RecordContext<LABELS> {
    /// The given values that are left for the fields.
    type Rest;

    /// The labelled path segments and the labels that the record stores.
    /// Then the enclosing context of each field: the context of a field of
    /// this record, with nothing for the field to store.
    ///
    /// A partition or a bind read from a field takes its value from
    /// `fields`, as a given one takes the value that the caller gives.
    ///
    /// # Errors
    ///
    /// The refusal of a value read from a field.
    fn enclosing_of_a_field(
        self,
        enclosing: EnclosingContext<HNil, LABELS, GIVEN>,
        fields: &FieldValues<'_>,
    ) -> EnclosingOrRefusal<Self::Path, Self::Labels, Self::Rest>;
}

/// The paths of a record go before the paths of each field. The context of
/// a field is the one that [`RecordBase::for_a_field`] builds on the tree
/// route.
impl<RECORD, PATH, LABELS, GIVEN> RecordEncryptContext<LABELS, GIVEN> for Path<RECORD, PATH>
where
    Self: RecordBase + RecordPathLabels,
{
    type Rest = GIVEN;

    fn enclosing_of_a_field(
        self,
        enclosing: EnclosingContext<HNil, LABELS, GIVEN>,
        _: &FieldValues<'_>,
    ) -> Result<(Self::Path, LABELS, EnclosingContext<HNil, HNil, GIVEN>), Error> {
        let segments = self.record_segments();
        let EnclosingContext {
            context,
            labels,
            given,
            ..
        } = enclosing;
        let field = EnclosingContext {
            context: self.for_a_field(context),
            path: HNil,
            labels: HNil,
            given,
        };
        Ok((segments, labels, field))
    }
}

/// A partition read from a field puts the value of the field in front of
/// the given partitions. It then takes that value as a given partition
/// takes its value.
impl<RECORD, PARTITION, LABELS, PARTITIONS, BINDS> RecordEncryptContext<LABELS, (PARTITIONS, BINDS)>
    for Partition<RECORD, PARTITION>
where
    Self: RecordBase,
    PARTITION: IntoPartition + WithFieldValue<PARTITIONS>,
    PARTITION: TakesGiven<PARTITION::Values>,
    PARTITION::Labels: Concat<LABELS>,
    RECORD: RecordEncryptContext<
        Concatenated<PARTITION::Labels, LABELS>,
        (<PARTITION as TakesGiven<PARTITION::Values>>::Rest, BINDS),
    >,
{
    type Rest = RECORD::Rest;

    fn enclosing_of_a_field(
        self,
        enclosing: EnclosingContext<HNil, LABELS, (PARTITIONS, BINDS)>,
        fields: &FieldValues<'_>,
    ) -> Result<(Self::Path, Self::Labels, ForAField<RECORD::Rest>), Error> {
        let Partition(record, partition) = self;
        let EnclosingContext {
            context,
            path,
            labels,
            given: (partitions, binds),
        } = enclosing;
        let enclosing = EnclosingContext {
            context,
            path,
            labels,
            given: (partition.with_field_value(partitions, fields)?, binds),
        };
        record.enclosing_of_a_field(enclosing.preceded_by_partition(partition), fields)
    }
}

/// A bind read from a field puts the value of the field in front of the
/// given binds, as a partition does.
impl<RECORD, BIND, LABELS, PARTITIONS, BINDS> RecordEncryptContext<LABELS, (PARTITIONS, BINDS)>
    for Bind<RECORD, BIND>
where
    Self: RecordBase,
    BIND: IntoBind + WithFieldValue<BINDS>,
    BIND: TakesGiven<BIND::Values>,
    BIND::Labels: Concat<LABELS>,
    RECORD: RecordEncryptContext<
        Concatenated<BIND::Labels, LABELS>,
        (PARTITIONS, <BIND as TakesGiven<BIND::Values>>::Rest),
    >,
{
    type Rest = RECORD::Rest;

    fn enclosing_of_a_field(
        self,
        enclosing: EnclosingContext<HNil, LABELS, (PARTITIONS, BINDS)>,
        fields: &FieldValues<'_>,
    ) -> Result<(Self::Path, Self::Labels, ForAField<RECORD::Rest>), Error> {
        let Bind(record, bind) = self;
        let EnclosingContext {
            context,
            path,
            labels,
            given: (partitions, binds),
        } = enclosing;
        let enclosing = EnclosingContext {
            context,
            path,
            labels,
            given: (partitions, bind.with_field_value(binds, fields)?),
        };
        record.enclosing_of_a_field(enclosing.preceded_by_bind(bind), fields)
    }
}

/// A record as types: what it states, and the list of its entries.
pub trait RecordOutput {
    /// The list of the labelled path segments that the record states.
    type Path;

    /// The list of the labels that the record states.
    type Labels;

    /// The list of the entries: one [`Entry`] for each field, in the order
    /// of the declaration.
    type Entries;
}

/// A record with no field has no entry.
impl<RECORD> RecordOutput for RECORD
where
    RECORD: RecordContext<HNil>,
{
    type Path = RECORD::Path;
    type Labels = RECORD::Labels;
    type Entries = HNil;
}

/// A field adds its entry after the entries of the fields before it.
impl<RECORD, FIELD> RecordOutput for WithField<RECORD, FIELD>
where
    RECORD: RecordOutput,
    FIELD: DeclaredOutput<HNil, HNil>,
    RECORD::Entries: Push<Entry<FIELD::Output>>,
{
    type Path = RECORD::Path;
    type Labels = RECORD::Labels;
    type Entries = WithEntry<RECORD::Entries, FIELD::Output>;
}

/// The output of a record: its map, under what the record states.
impl<RECORD, FIELD> DeclaredOutput<HNil, HNil> for WithField<RECORD, FIELD>
where
    Self: RecordOutput,
{
    type Output =
        UnderContext<<Self as RecordOutput>::Labels, Map<<Self as RecordOutput>::Entries>>;
}

/// What the typed fold of the fields of a record returns. It has what the
/// record stores and the enclosing context of each field. It also has what
/// is pending for the entries folded so far.
///
/// It is public only because a method of [`RecordEncryptOutputFold`]
/// returns it. No code outside this crate can make one.
pub struct FoldedEntries<'a, PATH, LABELS, ENTRIES, SOURCE> {
    /// The labelled path segments that the record stores.
    path: PATH,
    /// The labels that the record stores.
    labels: LABELS,
    /// The enclosing context of each field.
    enclosing: EnclosingContext<HNil, HNil, ((), ())>,
    /// The entries of the fields folded so far, once each is sealed.
    pending: Pending<'a, ENTRIES, SOURCE>,
}

impl<'a, PATH, LABELS, ENTRIES, SOURCE> FoldedEntries<'a, PATH, LABELS, ENTRIES, SOURCE>
where
    ENTRIES: 'a,
{
    /// These entries and the entry `key`, after them. The key requests of
    /// the new entry merge with the requests of the others.
    fn with_entry<VALUE>(
        self,
        key: &'static str,
        value: Pending<'a, VALUE, SOURCE>,
    ) -> FoldedEntries<'a, PATH, LABELS, WithEntry<ENTRIES, VALUE>, SOURCE>
    where
        VALUE: 'a,
        ENTRIES: Push<Entry<VALUE>>,
        WithEntry<ENTRIES, VALUE>: 'a,
    {
        let Self {
            path,
            labels,
            enclosing,
            pending,
        } = self;
        let pending = pending
            .zip(value)
            .map(move |(entries, value)| entries.push(Entry::new(key, value)));
        FoldedEntries {
            path,
            labels,
            enclosing,
            pending,
        }
    }

    /// The output of the record: the map of the entries, under what the
    /// record states.
    fn into_output(self) -> Pending<'a, UnderContext<LABELS, Map<ENTRIES>>, SOURCE>
    where
        PATH: IntoStoredPath,
        LABELS: MaybeSend + 'a,
        UnderContext<LABELS, Map<ENTRIES>>: 'a,
    {
        let Self {
            path,
            labels,
            pending,
            ..
        } = self;
        let path = path.into_stored_path();
        pending.map(move |entries| UnderContext::new(path, labels, Map::new(entries)))
    }
}

/// The typed fold of encryption for the fields of a record. Only this crate
/// implements this trait, and only this crate calls its method.
pub trait RecordEncryptOutputFold<GIVEN>: RecordEncryptFold + RecordOutput {
    /// Fold each field, in the order of the declaration, and return what
    /// the record stores with the entries. `fields` has the staged value of
    /// each field after this record, for a partition or a bind that is
    /// read from a field.
    ///
    /// # Errors
    ///
    /// The refusal of a value read from a field, before any field is
    /// folded.
    fn fold_encrypt_entries<'a, SOURCE>(
        self,
        staged: Self::Staged,
        cipher: &'a KeysetCipher<'_, SOURCE>,
        enclosing: EnclosingContext<HNil, HNil, GIVEN>,
        fields: FieldValues<'_>,
    ) -> FoldedEntriesOrRefusal<'a, Self::Path, Self::Labels, Self::Entries, SOURCE>
    where
        SOURCE: 'static;
}

/// The adapters of a record take every given value. Nothing is pending
/// before the first field.
impl<RECORD, GIVEN> RecordEncryptOutputFold<GIVEN> for RECORD
where
    RECORD: RecordEncryptContext<HNil, GIVEN, Rest = ((), ())> + RecordEncryptFold<Staged = ()>,
{
    fn fold_encrypt_entries<'a, SOURCE>(
        self,
        (): (),
        cipher: &'a KeysetCipher<'_, SOURCE>,
        enclosing: EnclosingContext<HNil, HNil, GIVEN>,
        fields: FieldValues<'_>,
    ) -> Result<FoldedEntries<'a, Self::Path, Self::Labels, HNil, SOURCE>, Error>
    where
        SOURCE: 'static,
    {
        let (path, labels, enclosing) = self.enclosing_of_a_field(enclosing, &fields)?;
        Ok(FoldedEntries {
            path,
            labels,
            enclosing,
            pending: Pending::ready(cipher, Ok(HNil)),
        })
    }
}

impl<RECORD, FIELD, GIVEN> RecordEncryptOutputFold<GIVEN> for WithField<RECORD, FIELD>
where
    RECORD: RecordEncryptOutputFold<GIVEN>,
    FIELD: EncryptOutputFold<HNil, HNil, ((), ())> + FieldContext,
    FIELD::Output: MaybeSend + 'static,
    RECORD::Entries: Push<Entry<FIELD::Output>> + 'static,
    WithEntry<RECORD::Entries, FIELD::Output>: 'static,
{
    fn fold_encrypt_entries<'a, SOURCE>(
        self,
        staged: Self::Staged,
        cipher: &'a KeysetCipher<'_, SOURCE>,
        enclosing: EnclosingContext<HNil, HNil, GIVEN>,
        fields: FieldValues<'_>,
    ) -> Result<FoldedEntries<'a, RECORD::Path, RECORD::Labels, Self::Entries, SOURCE>, Error>
    where
        SOURCE: 'static,
    {
        let WithField(record, name, field) = self;
        let (before, staged) = staged;
        let fields = fields.with_field(name, FieldValue::staged(FIELD::PASSTHROUGH, &staged));
        let folded = record.fold_encrypt_entries(before, cipher, enclosing, fields)?;
        let value = field.fold_encrypt_output(staged, cipher, folded.enclosing.clone());
        Ok(folded.with_entry(name, value))
    }
}

/// A record seals each field under the context that the tree route
/// gives it.
///
/// The returned `Pending` fails, before any key is requested, with:
///
/// - `shared_identity` when two ciphertext fields have one context;
/// - what a field fails with.
///
/// Two fields of one name never reach this fold. Staging the value refuses
/// them first: a record alone with `duplicate_field`, and each row of a
/// sequence because no row can fill both fields.
impl<RECORD, FIELD, GIVEN> EncryptOutputFold<HNil, HNil, GIVEN> for WithField<RECORD, FIELD>
where
    Self: EncryptFold<StagedPlaintext = <Self as RecordEncryptFold>::Staged>
        + RecordEncryptOutputFold<GIVEN>
        + RecordFields,
    <Self as RecordOutput>::Path: IntoStoredPath,
    <Self as RecordOutput>::Labels: MaybeSend + 'static,
    <Self as RecordOutput>::Entries: 'static,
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
        self.declared()
            .check_fields()
            .map_err(Error::from)
            .and_then(|()| {
                self.fold_encrypt_entries(staged, cipher, enclosing, FieldValues::none())
            })
            .map(FoldedEntries::into_output)
            .unwrap_or_else(|error| Pending::failed(cipher, error))
    }
}

/// The typed fold of decryption for the fields of a record. Only this crate
/// implements this trait, and only this crate calls its method.
pub trait RecordDecryptOutputFold: RecordDecryptFold + RecordOutput {
    /// The labels that a typed decrypt call of the record must expect.
    /// The labels of the record come first, then those of each field, in
    /// the order of the declaration.
    type Expected;

    /// Fold each field with its entry, in the order of the declaration.
    /// The entries are taken apart by position: no key is looked up.
    ///
    /// The labels and the labelled path stored around the record are
    /// checked first, once, before any field is folded.
    ///
    /// # Errors
    ///
    /// - [`Error::ContextMismatch`] when a stored label or the stored
    ///   labelled path differs from the declaration, or a label differs
    ///   from what the caller expects;
    /// - [`Error::ContextMismatch`] when a path is stored around the record
    ///   where the declaration labels no path segment;
    /// - `bad_record` when a label that the declaration names cannot be
    ///   read;
    /// - an internal error when a component has no value;
    /// - the refusal of a value read from a field. `fields` has the typed
    ///   output of each field after this record.
    fn fold_decrypt_entries<'a, SOURCE>(
        self,
        entries: Self::Entries,
        cipher: CipherRef<'a, SOURCE>,
        outer: OuterContext,
        fields: FieldValues<'_>,
    ) -> Result<FoldedFields<'a, Node<Plaintext>, SOURCE>, Error>
    where
        SOURCE: 'a;
}

impl<RECORD> RecordDecryptOutputFold for RECORD
where
    RECORD: RecordContext<HNil> + RecordExpected,
{
    type Expected = <RECORD as RecordExpected>::Expected;

    fn fold_decrypt_entries<'a, SOURCE>(
        self,
        HNil: HNil,
        _: CipherRef<'a, SOURCE>,
        outer: OuterContext,
        fields: FieldValues<'_>,
    ) -> Result<FoldedFields<'a, Node<Plaintext>, SOURCE>, Error>
    where
        SOURCE: 'a,
    {
        let outer = self.with_field_values(outer, &fields)?;
        let outer = self.for_a_field(outer).with_stored_labels_read();
        outer.check().map(|()| FoldedFields::empty(outer))
    }
}

impl<RECORD, FIELD> RecordDecryptOutputFold for WithField<RECORD, FIELD>
where
    RECORD: RecordDecryptOutputFold,
    FIELD: DecryptOutputFold<HNil, HNil> + FieldContext,
    FIELD::Output: 'static,
    RECORD::Entries: Push<Entry<FIELD::Output>>,
    <RECORD as RecordDecryptOutputFold>::Expected: Concat<FIELD::Expected>,
{
    type Expected = Concatenated<<RECORD as RecordDecryptOutputFold>::Expected, FIELD::Expected>;

    fn fold_decrypt_entries<'a, SOURCE>(
        self,
        entries: Self::Entries,
        cipher: CipherRef<'a, SOURCE>,
        outer: OuterContext,
        fields: FieldValues<'_>,
    ) -> Result<FoldedFields<'a, Node<Plaintext>, SOURCE>, Error>
    where
        SOURCE: 'a,
    {
        let WithField(record, name, field) = self;
        let (before, entry) = RECORD::Entries::pop(entries);
        let (_, value) = entry.into_parts();
        let fields = fields.with_field(name, FieldValue::output(FIELD::PASSTHROUGH, &value));
        let folded = record.fold_decrypt_entries(before, cipher.clone(), outer, fields)?;
        let opened = field.fold_decrypt_output(value, cipher, folded.outer.clone());
        Ok(folded.with_field(name, opened))
    }
}

/// A record reads what it stores around itself once, and checks it before
/// any field is folded. So a record with no scalar is checked too, such as
/// a record whose every field is an empty sequence. Each field reads those
/// labels again, and then its own. The checks of each label are the ones
/// that the tree route makes.
///
/// The returned `Pending` fails, before any key is requested, with:
///
/// - `duplicate_field` when two fields have one name;
/// - `shared_identity` when two ciphertext fields have one context;
/// - [`Error::ContextMismatch`] when a label or the labelled path differs
///   from the declaration, or a label differs from what the caller expects;
/// - [`Error::ContextMismatch`] when the record, or a field, stores a path
///   where the declaration labels no path segment;
/// - what a field fails with.
impl<RECORD, FIELD> DecryptOutputFold<HNil, HNil> for WithField<RECORD, FIELD>
where
    Self: DecryptFold + RecordDecryptOutputFold + RecordFields,
    <Self as RecordOutput>::Labels: LabelContexts,
{
    type Expected = <Self as RecordDecryptOutputFold>::Expected;

    fn fold_decrypt_output<'a, K>(
        self,
        stored: Self::Output,
        cipher: CipherRef<'a, K>,
        outer: OuterContext,
    ) -> Pending<'a, Node<Plaintext>, K>
    where
        K: 'a,
    {
        if let Err(refused) = self.declared().check_fields() {
            return Pending::failed(cipher, refused.into());
        }
        let (path, labels, map) = stored.into_parts();
        let outer = outer.inside_stored(path, labels.into_contexts());
        match self.fold_decrypt_entries(
            map.into_entries(),
            cipher.clone(),
            outer,
            FieldValues::none(),
        ) {
            Ok(folded) => folded.into_opened(cipher),
            Err(refused) => Pending::failed(cipher, refused),
        }
    }
}
